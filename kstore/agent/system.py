"""Système : services systemd, réseau netplan avec retour arrière automatique, mises à jour apt, certificat TLS,
nom d'hôte / fuseau / NTP, redémarrage.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import time

from ..schema import DesiredState
from .plan import PlanError, Step, Unit
from .sysrun import fault, read, run, systemctl, unit_props, write_atomic

SERVICES = {
    'nfs': ['nfs-server.service'],
    'smb': ['smbd.service'],
    'iscsi': ['rtslib-fb-targetctl.service'],
    'nvmet': ['kstore-nvmet.service'],
    'ssh': ['ssh.service'],
    'smartd': ['smartmontools.service'],
}
EXTRA = ['winbind.service', 'chrony.service', 'kstore-api.service', 'kstore-agent.service', 'rpcbind.service',
         'lvm2-monitor.service', 'mdmonitor.service', 'zfs-mount.service']
AGENT_VAR = '/var/lib/kstore-agent'
TLS_DIR = '/etc/kstore/tls'


# --------------------------------------------------------------------------------------------- services
def services_observe() -> list[dict]:
    out = []
    for name, units in SERVICES.items():
        for u in units:
            p = unit_props(u)
            out.append({'service': name, 'unit': u, 'active': p.get('ActiveState'), 'sub': p.get('SubState'),
                        'enabled': p.get('UnitFileState'), 'loaded': p.get('LoadState')})
    for u in EXTRA:
        p = unit_props(u)
        if p.get('LoadState') == 'loaded':
            out.append({'service': None, 'unit': u, 'active': p.get('ActiveState'), 'sub': p.get('SubState'),
                        'enabled': p.get('UnitFileState'), 'loaded': 'loaded'})
    return out


def plan_services(desired: DesiredState) -> list[Unit]:
    units = []
    for s in desired.services:
        for u in SERVICES[s.name]:
            p = unit_props(u)
            if p.get('LoadState') != 'loaded':
                if s.enabled:
                    raise PlanError(f'service {s.name} : unité {u} absente')
                continue
            actif = p.get('ActiveState') == 'active'
            en = p.get('UnitFileState') in ('enabled', 'enabled-runtime', 'static', 'generated')
            if s.enabled == actif and s.enabled == en:
                continue

            def do(u=u, s=s):
                fault('service')
                systemctl('enable' if s.enabled else 'disable', '--now', u)

            def undo(u=u, actif=actif, en=en):
                systemctl('enable' if en else 'disable', u, check=False)
                systemctl('start' if actif else 'stop', u, check=False)
            units.append(Unit('service', f'Service {s.name}', [Step('service.' + ('enable' if s.enabled else 'disable'),
                                                                     u, 'actif' if actif else 'arrêté',
                                                                     'actif' if s.enabled else 'arrêté')],
                              do, undo, impact='' if s.enabled else 'clients déconnectés'))
    return units


# --------------------------------------------------------------------------------------------- syslog distant
# Méthode standard rsyslog (doc officielle « Reliable Forwarding of syslog Messages » et module omfwd) : action
# omfwd avec file d'attente LinkedList adossée au disque (queue.filename, saveOnShutdown, resumeRetryCount -1) pour ne
# rien perdre quand le serveur est absent ; TLS par le pilote gtls (paquet rsyslog-gnutls). journald transmet déjà
# tout à rsyslog (ForwardToSyslog=yes sous Debian) ; « stop » après l'envoi évite les doublons dans /var/log.
SYSLOG_CONF = '/etc/rsyslog.d/60-kstore-distant.conf'
SYSLOG_CA = '/etc/kstore/syslog-ca.pem'
SYSLOG_SPOOL = '/var/spool/rsyslog'
SEV_NUM = {'emerg': 0, 'alert': 1, 'crit': 2, 'err': 3, 'warning': 4, 'notice': 5, 'info': 6, 'debug': 7}


def syslog_conf(sl) -> str:
    """Texte du fichier rsyslog pour un réglage Syslog (schéma : hôte, port, protocole, sévérité déjà validés)."""
    opts = [f'target="{sl.host}"', f'port="{sl.port}"', f'protocol="{"udp" if sl.protocol == "udp" else "tcp"}"']
    if sl.protocol == 'tls':
        opts += ['StreamDriver="gtls"', 'StreamDriverMode="1"']
        if sl.ca:
            opts += ['StreamDriverAuthMode="x509/name"', f'StreamDriverPermittedPeers="{sl.host}"',
                     f'StreamDriver.CAFile="{SYSLOG_CA}"']
        else:
            opts += ['StreamDriverAuthMode="anon"']
    if sl.protocol == 'tls':
        opts += ['TCP_Framing="octet-counted"']      # RFC 5425 (syslog sur TLS) : trames comptées
    opts += ['template="RSYSLOG_SyslogProtocol23Format"',
             'queue.type="LinkedList"', 'queue.filename="kstore-distant"', 'queue.maxDiskSpace="512m"',
             'queue.saveOnShutdown="on"', 'action.resumeRetryCount="-1"', 'action.resumeInterval="10"']
    corps = '\n    '.join(opts)
    return ('# Généré par kstore (page Journaux) — réécrit à chaque application, ne pas modifier à la main.\n'
            f'# Envoi vers {sl.host}:{sl.port} ({sl.protocol}), sévérité {sl.severity} et plus grave.\n'
            f'if $syslogseverity <= {SEV_NUM[sl.severity]} then {{\n'
            f'  action(type="omfwd"\n    {corps})\n}}\n'
            '# journald garde tout localement : rien de plus dans /var/log\nstop\n')


def syslog_observe() -> dict:
    p = unit_props('rsyslog.service')
    return {'conf': read(SYSLOG_CONF), 'ca': read(SYSLOG_CA), 'active': p.get('ActiveState') == 'active',
            'enabled': p.get('UnitFileState') == 'enabled', 'loaded': p.get('LoadState') == 'loaded'}


def _syslog_appliquer(conf: str | None, ca: str | None):
    """Écrit (ou retire) la configuration, la valide avec rsyslogd -N1, puis démarre / arrête rsyslog."""
    if ca:
        write_atomic(SYSLOG_CA, ca, 0o644)
    elif os.path.exists(SYSLOG_CA):
        os.unlink(SYSLOG_CA)
    if conf is None:
        if os.path.exists(SYSLOG_CONF):
            os.unlink(SYSLOG_CONF)
        systemctl('disable', '--now', 'rsyslog.service', check=False)
        return
    os.makedirs(SYSLOG_SPOOL, exist_ok=True)
    write_atomic(SYSLOG_CONF, conf, 0o644)
    run(['rsyslogd', '-N1'])
    systemctl('enable', 'rsyslog.service')
    systemctl('restart', 'rsyslog.service')


def plan_syslog(desired: DesiredState) -> list[Unit]:
    sl = desired.syslog
    obs = syslog_observe()
    if sl is None:
        if obs['conf'] is None:
            return []           # jamais réglé : rien à faire (rsyslog laissé tel quel)
        voulu, ca = None, None
    else:
        if not obs['loaded']:
            raise PlanError('syslog distant : paquet rsyslog absent (apt install rsyslog rsyslog-gnutls)')
        voulu, ca = syslog_conf(sl), sl.ca
        if obs['conf'] == voulu and (obs['ca'] or None) == ca and obs['active'] and obs['enabled']:
            return []
    avant_conf, avant_ca, avant_actif = obs['conf'], obs['ca'], obs['active']

    def do():
        fault('syslog')
        _syslog_appliquer(voulu, ca)

    def undo():
        _syslog_appliquer(avant_conf, avant_ca)
        if avant_conf is not None and not avant_actif:
            systemctl('stop', 'rsyslog.service', check=False)

    def verify():
        if voulu is not None and unit_props('rsyslog.service').get('ActiveState') != 'active':
            raise RuntimeError('rsyslog ne démarre pas avec la nouvelle configuration')
    cible = f'{sl.host}:{sl.port} ({sl.protocol}, ≥ {sl.severity})' if sl else 'aucun'
    avant = 'réglé' if avant_conf else 'aucun'
    return [Unit('syslog', 'Serveur syslog distant : ' + cible,
                 [Step('syslog.' + ('set' if sl else 'remove'), 'rsyslog', avant, cible)], do, undo, verify,
                 impact='' if sl else 'plus d\'envoi des journaux au serveur syslog')]


def syslog_sync(desired: DesiredState):
    """Nœud passif d'un cluster : même envoi syslog que l'actif (réglage machine, pas une ressource répliquée)."""
    for u in plan_syslog(desired):
        u.do()


def syslog_test(actor: str) -> dict:
    """Message de test envoyé par journald → rsyslog → serveur distant, à la sévérité minimale réglée."""
    from .engine import applied
    sl = applied().syslog
    if sl is None:
        raise PlanError('aucun serveur syslog réglé (appliquer d\'abord la configuration)')
    if unit_props('rsyslog.service').get('ActiveState') != 'active':
        raise PlanError('rsyslog arrêté : appliquer la configuration syslog')
    import socket
    texte = (f'kstore {socket.gethostname()} : message de test syslog demandé par {actor} le '
             f'{time.strftime("%Y-%m-%d %H:%M:%S %Z")}')
    run(['logger', '-t', 'kstore-test', '-p', f'user.{sl.severity}', texte])
    return {'message': texte, 'cible': f'{sl.host}:{sl.port}', 'protocole': sl.protocol, 'severite': sl.severity}


def service_action(unit: str, action: str):
    connus = {u for us in SERVICES.values() for u in us} | set(EXTRA)
    if unit not in connus or action not in ('restart', 'start', 'stop', 'reload'):
        raise PlanError('service ou action non autorisés')
    if unit in ('kstore-agent.service',) and action in ('stop',):
        raise PlanError('le moteur ne peut pas s\'arrêter lui-même')
    if unit == 'kstore-api.service' and action != 'start':
        # demandé par l'API elle-même : différé de 2 s par systemd (la réponse HTTP part d'abord ; un
        # « systemctl restart » synchrone attendait la fin de cette même requête, jusqu'au SIGKILL à 90 s, bug 3)
        run(['systemd-run', '--on-active=2', '--timer-property=AccuracySec=100ms', 'systemctl', action, unit])
        return
    systemctl(action, unit)


# --------------------------------------------------------------------------------------------- mises à jour
ARCH = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(os.uname().machine, os.uname().machine)
HOLD_DEFAULT = ['samba', 'samba-common-bin', 'winbind', 'targetcli-fb', 'python3-rtslib-fb', 'lvm2', f'linux-image-{ARCH}',
                f'linux-headers-{ARCH}', 'zfs-dkms', 'zfsutils-linux'] + (['raspi-firmware'] if ARCH == 'arm64' else [])


def updates_list() -> dict:
    import apt  # python3-apt
    cache = apt.Cache()
    holds = set(run(['apt-mark', 'showhold'], quiet=True).stdout.split())
    out = []
    for pkg in cache:
        if not pkg.is_installed or not pkg.is_upgradable:
            continue
        cand = pkg.candidate
        sec = any(o.archive.endswith('-security') for o in cand.origins)
        out.append({'name': pkg.name, 'installed': pkg.installed.version, 'candidate': cand.version,
                    'security': sec, 'held': pkg.name in holds})
    out.sort(key=lambda x: (not x['security'], x['name']))
    stamp = 0
    for f in ('/var/lib/apt/periodic/update-success-stamp', '/var/lib/apt/lists/partial'):
        if os.path.exists(f):
            stamp = max(stamp, int(os.path.getmtime(f)))
    return {'packages': out, 'holds': sorted(holds), 'reboot_required': os.path.exists('/run/reboot-required'),
            'reboot_pkgs': (read('/run/reboot-required.pkgs', '') or '').split(), 'last_refresh': stamp,
            'os': _os_release()}


def _os_release():
    kv = {}
    for l in (read('/etc/os-release', '') or '').splitlines():
        if '=' in l:
            k, v = l.split('=', 1)
            kv[k] = v.strip('"')
    return {'name': kv.get('PRETTY_NAME'), 'kernel': os.uname().release}


PKG = re.compile(r'^[a-z0-9][a-z0-9+.-]{0,100}$')


def updates_refresh():
    run(['apt-get', 'update'], timeout=900, env={'DEBIAN_FRONTEND': 'noninteractive'}, stream=True)


def updates_upgrade(packages: list[str] | None):
    env = {'DEBIAN_FRONTEND': 'noninteractive', 'NEEDRESTART_MODE': 'l'}
    opts = ['-y', '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold']
    for p in packages or []:
        if not PKG.match(p):
            raise PlanError(f'paquet {p} invalide')
    from .. import usbsys
    if usbsys.actif():
        # clé USB : système en lecture seule, une installation dans la RAM serait perdue au redémarrage. Nouvelle
        # image avec les mises à jour dans l'emplacement libre, essayée au prochain redémarrage.
        return usbsys.mise_a_jour_debian(packages)
    if packages:
        argv = ['apt-get', 'install', '--only-upgrade', *opts, *packages]
    else:
        argv = ['apt-get', 'upgrade', *opts]
    from . import alertes
    try:
        run(argv, timeout=3600, env=env, stream=True)
    except Exception as e:
        # alerte par e-mail (événement envoyé une fois) : échec de mise à jour des paquets Debian
        try:
            alertes.signaler(f'maj-apt:{int(time.time())}', {'fr': 'Échec de la mise à jour des paquets Debian',
                             'en': 'Debian package update failed'}, str(e)[:4000], 'danger', evenement=True)
        except Exception:
            pass
        raise


def updates_hold(package: str, hold: bool):
    if not PKG.match(package):
        raise PlanError('paquet invalide')
    run(['apt-mark', 'hold' if hold else 'unhold', package])


def updates_changelog(package: str) -> str:
    if not PKG.match(package):
        raise PlanError('paquet invalide')
    p = run(['apt-get', 'changelog', package], check=False, timeout=120, quiet=True)
    return (p.stdout or p.stderr)[:60000]


# --------------------------------------------------------------------------------------------- accès SSH de maintenance
# Une OVA / ISO générique / image Pi livre le compte console « kstore-ops » verrouillé et sans clé : l'administrateur
# l'ouvre ici (clé publique + mot de passe sudo facultatif) pour un diagnostic root, et le referme ensuite.
# sudo (1.7.5, socle des appliances § 3.2) : hors maintenance, kstore-ops n'a le droit sudo que sur /usr/sbin/kstore-ctl
# (/etc/sudoers.d/kstore-ops, livré par le paquet) ; l'ouverture de l'accès SSH le rend membre du groupe sudo
# (diagnostic root : « sudo -i »), la fermeture l'en retire.
SSH_USER = 'kstore-ops'
SSH_KEY_RE = re.compile(r'^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|'
                        r'sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/]{60,8000}={0,3}( [!-~][ -~]{0,199})?$')


def _ssh_home():
    import pwd
    try:
        p = pwd.getpwnam(SSH_USER)
    except KeyError:
        raise PlanError(f'compte {SSH_USER} absent')
    return p, f'{p.pw_dir}/.ssh/authorized_keys'


def ssh_access_info() -> dict:
    p, ak = _ssh_home()
    cles = []
    for l in (read(ak, '') or '').splitlines():
        l = l.strip()
        if not l or l.startswith('#'):
            continue
        f = run(['ssh-keygen', '-lf', '-'], input=l + '\n', check=False, quiet=True).stdout.split()
        cles.append({'type': l.split()[0], 'fingerprint': f[1] if len(f) > 1 else '?',
                     'comment': ' '.join(l.split()[2:])[:200]})
    st = run(['passwd', '-S', SSH_USER], check=False, quiet=True).stdout.split()
    ssh = unit_props('ssh.service')
    return {'user': SSH_USER, 'keys': cles, 'password': (st[1] if len(st) > 1 else '?') == 'P',
            'ssh_active': ssh.get('ActiveState') == 'active',
            'sudo': 'complet' if _sudo_complet() else 'kstore-ctl'}


def _sudo_complet() -> bool:
    """kstore-ops membre du groupe sudo (droit root complet) ; sinon seul /usr/sbin/kstore-ctl lui est permis."""
    import grp
    try:
        return SSH_USER in grp.getgrnam('sudo').gr_mem
    except KeyError:
        return False


def ssh_access_set(keys: list, password: str | None, enabled: bool) -> dict:
    p, ak = _ssh_home()
    if not enabled:
        if os.path.lexists(ak):
            os.unlink(ak)
        # 1.7.5 : le mot de passe n'est plus verrouillé à la fermeture : c'est celui du compte console de secours
        # (même mot de passe que le compte administrateur, console.account) ; SSH refuse les mots de passe
        # (PasswordAuthentication no) et le sudo revient à « kstore-ctl reset-admin / enroll-code »
        run(['gpasswd', '-d', SSH_USER, 'sudo'], check=False)   # absent du groupe : sans effet
        return ssh_access_info()
    if not isinstance(keys, list) or not 1 <= len(keys) <= 20:
        raise PlanError('une à vingt clés publiques SSH')
    propres = []
    for k in keys:
        k = str(k).strip()
        if any(c in k for c in '\r\n\t') or not SSH_KEY_RE.match(k) or run(['ssh-keygen', '-lf', '-'], input=k + '\n', check=False,
                                          quiet=True).returncode != 0:
            raise PlanError(f'clé publique SSH invalide : {k[:40]}…')
        propres.append(k)
    if password is not None:
        if not 12 <= len(password) <= 128 or any(c in password for c in ':\n\r'):
            raise PlanError('mot de passe sudo : 12 à 128 caractères, sans « : » ni retour à la ligne')
        run(['chpasswd'], input=f'{SSH_USER}:{password}\n', secrets=(password,))
        run(['usermod', '-U', SSH_USER], check=False)
    os.makedirs(os.path.dirname(ak), mode=0o700, exist_ok=True)
    os.chown(os.path.dirname(ak), p.pw_uid, p.pw_gid)
    os.chmod(os.path.dirname(ak), 0o700)
    write_atomic(ak, ''.join(k + '\n' for k in propres), mode=0o600, owner=(p.pw_uid, p.pw_gid))
    run(['usermod', '-aG', 'sudo', SSH_USER])                   # diagnostic root : ssh kstore-ops@<ip> ; sudo -i
    systemctl('enable', '--now', 'ssh.service', check=False)
    return ssh_access_info()


def console_account(password: str | None) -> dict:
    """Compte console kstore-ops (socle des appliances § 3.2) : quand le compte admin est créé par l'assistant web
    (mot de passe OVF vide) ou change de mot de passe, kstore-ops prend le même mot de passe et est déverrouillé
    (secours : console, puis sudo kstore-ctl reset-admin). Dans tous les cas la bannière de la console est réécrite
    (plus de code d'enrôlement une fois le compte créé) et agetty la relit."""
    import pwd
    console, detail = False, 'mot de passe console inchangé'
    if password is not None:
        if not isinstance(password, str) or not 12 <= len(password) <= 128 or any(c in password for c in ':\n\r'):
            raise PlanError('mot de passe console : 12 à 128 caractères, sans « : » ni retour à la ligne')
        try:
            pwd.getpwnam(SSH_USER)
        except KeyError:
            detail = f'compte console {SSH_USER} absent : mot de passe console inchangé'
        else:
            run(['chpasswd'], input=f'{SSH_USER}:{password}\n', secrets=(password,))
            run(['usermod', '-U', SSH_USER], check=False)
            console, detail = True, f'compte console {SSH_USER} : même mot de passe que le compte administrateur'
    from .. import cli
    cli.banniere()
    return {'ok': True, 'console': console, 'detail': detail + ' ; bannière de la console réécrite'}


def reboot():
    run(['systemd-run', '--on-active=3', '--timer-property=AccuracySec=1s', 'systemctl', 'reboot'])


def poweroff():
    run(['systemd-run', '--on-active=3', '--timer-property=AccuracySec=1s', 'systemctl', 'poweroff'])


# --------------------------------------------------------------------------------------------- TLS
def tls_info() -> dict:
    from cryptography import x509
    pem = read(f'{TLS_DIR}/cert.pem')
    if not pem:
        return {'present': False}
    c = x509.load_pem_x509_certificate(pem.encode())
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [str(x.value) for x in san]
    except x509.ExtensionNotFound:
        names = []
    return {'present': True, 'subject': c.subject.rfc4514_string(), 'issuer': c.issuer.rfc4514_string(),
            'not_after': c.not_valid_after_utc.isoformat(), 'not_before': c.not_valid_before_utc.isoformat(),
            'san': names, 'self_signed': c.issuer == c.subject,
            'sha256': c.fingerprint(__import__('cryptography.hazmat.primitives.hashes',
                                               fromlist=['SHA256']).SHA256()).hex(':')}


def tls_selfsigned(force: bool = False):
    if read(f'{TLS_DIR}/cert.pem') and not force:
        return
    os.makedirs(TLS_DIR, exist_ok=True)
    host = os.uname().nodename
    san = f'DNS:{host},DNS:localhost'
    from . import network
    for a in network.observe()['interfaces']:
        for ip in a['addresses']:
            san += f',IP:{ip.split("/")[0]}'
    run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
         '-keyout', f'{TLS_DIR}/key.pem.new', '-out', f'{TLS_DIR}/cert.pem.new', '-days', '825',
         '-subj', f'/CN={host}/O=kstore', '-addext', f'subjectAltName={san}'])
    _tls_perms(f'{TLS_DIR}/key.pem.new', f'{TLS_DIR}/cert.pem.new')
    os.replace(f'{TLS_DIR}/key.pem.new', f'{TLS_DIR}/key.pem')
    os.replace(f'{TLS_DIR}/cert.pem.new', f'{TLS_DIR}/cert.pem')
    _banniere_rafraichir()


def _banniere_rafraichir():
    """Certificat remplacé : la bannière de la console (empreinte du certificat, socle § 3.1) est réécrite si elle
    existe déjà (premier démarrage : kstore-ctl firstboot l'écrit lui-même après le fichier de configuration)."""
    from .. import cli
    if not os.path.exists(cli.ISSUE):
        return
    try:
        cli.banniere()
    except Exception as e:                     # la bannière ne doit jamais faire échouer l'installation du certificat
        from .sysrun import log
        log(f'bannière de la console non réécrite : {e}')


def _tls_perms(key, cert):
    import grp
    gid = grp.getgrnam('kstore').gr_gid
    os.chown(key, 0, gid)
    os.chmod(key, 0o640)
    os.chown(cert, 0, gid)
    os.chmod(cert, 0o644)


def _tls_controler(cert_pem: str, key_pem: str):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    if len(cert_pem) > 200_000 or len(key_pem) > 50_000:
        raise PlanError('fichiers trop gros')
    try:
        certs = x509.load_pem_x509_certificates(cert_pem.encode())
        key = serialization.load_pem_private_key(key_pem.encode(), password=None)
    except ValueError as e:
        raise PlanError(f'PEM invalide : {e}')
    pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if pub(certs[0].public_key()) != pub(key.public_key()):
        raise PlanError('la clé privée ne correspond pas au certificat')


def _tls_ecrire(cert_pem: str, key_pem: str):
    _tls_controler(cert_pem, key_pem)
    os.makedirs(TLS_DIR, exist_ok=True)
    write_atomic(f'{TLS_DIR}/cert.pem.new', cert_pem)
    write_atomic(f'{TLS_DIR}/key.pem.new', key_pem, 0o600)
    _tls_perms(f'{TLS_DIR}/key.pem.new', f'{TLS_DIR}/cert.pem.new')
    os.replace(f'{TLS_DIR}/key.pem.new', f'{TLS_DIR}/key.pem')
    os.replace(f'{TLS_DIR}/cert.pem.new', f'{TLS_DIR}/cert.pem')
    _banniere_rafraichir()



def tls_install(cert_pem: str, key_pem: str):
    _tls_ecrire(cert_pem, key_pem)
    # plus de redémarrage de kstore-api : l'API recharge le certificat à chaud (kstore/api/main.py, tls_recharger)


# --------------------------------------------------------------------------------------------- certificat commun en HA
# Le plugin vCenter épingle l'empreinte SHA-256 du certificat présenté sur l'IP flottante : les nœuds d'un cluster
# présentent le même certificat. Le nœud qui porte la configuration (actif) fait foi : son certificat et sa clé partent
# avec la copie de l'état (kstore/agent/ha.py, export_state), la clé chiffrée (AES-256-GCM) par une clé tirée de la clé
# partagée du cluster (/etc/kstore/ha.key) ; le pair l'écrit et redémarre son interface (tls_recevoir).
_empreinte_cache: dict = {}


def empreinte_pem(pem: str | None) -> str | None:
    """Empreinte SHA-256 « AA:BB:… » (majuscules) du premier certificat d'un PEM."""
    import hashlib
    import ssl
    if not pem or '-----BEGIN CERTIFICATE-----' not in pem:
        return None
    try:
        bloc = pem[pem.index('-----BEGIN CERTIFICATE-----'):]
        bloc = bloc[:bloc.index('-----END CERTIFICATE-----') + len('-----END CERTIFICATE-----')] + '\n'
        der = ssl.PEM_cert_to_DER_cert(bloc)
    except ValueError:
        return None
    return ':'.join(f'{b:02X}' for b in hashlib.sha256(der).digest())


def tls_empreinte() -> str | None:
    """Empreinte du certificat de l'interface (mise en cache selon le fichier : lue à chaque état HA). Clé du cache :
    chemin, inode, date et taille — un certificat remplacé (os.replace, nouvel inode) dans le même tic d'horloge que
    l'ancien n'est pas confondu avec lui."""
    f = f'{TLS_DIR}/cert.pem'
    try:
        st = os.stat(f)
    except OSError:
        return None
    m = (f, st.st_ino, st.st_mtime_ns, st.st_size)
    if _empreinte_cache.get('m') != m:
        _empreinte_cache.update(m=m, e=empreinte_pem(read(f)))
    return _empreinte_cache.get('e')


def _cle_tls_ha(cle_ha: bytes) -> bytes:
    import hashlib
    return hashlib.sha256(b'kstore-ha-tls-v1|' + cle_ha).digest()


def tls_paquet(cle_ha: bytes) -> dict | None:
    """Certificat + clé privée chiffrée pour le pair ; None sans certificat."""
    import base64
    import secrets as _s
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    cert, key = read(f'{TLS_DIR}/cert.pem'), read(f'{TLS_DIR}/key.pem')
    if not cert or not key or not cle_ha:
        return None
    nonce = _s.token_bytes(12)
    chiffre = AESGCM(_cle_tls_ha(cle_ha)).encrypt(nonce, key.encode(), b'kstore-tls')
    return {'cert': cert, 'key_gcm': base64.b64encode(nonce + chiffre).decode(), 'sha256': empreinte_pem(cert)}


def tls_recevoir(p: dict, cle_ha: bytes, redemarrer: bool = True) -> bool:
    """Pair : certificat reçu du nœud qui fait foi. Rien si l'empreinte est déjà la même ; sinon contrôle (clé
    déchiffrée, correspondance clé / certificat), écriture et redémarrage de l'interface. Rend True si changé."""
    import base64
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not isinstance(p, dict) or not isinstance(p.get('cert'), str) or not isinstance(p.get('key_gcm'), str):
        raise PlanError('certificat du pair : paquet invalide')
    e = empreinte_pem(p['cert'])
    if not e:
        raise PlanError('certificat du pair : PEM invalide')
    if e == tls_empreinte():
        return False
    try:
        brut = base64.b64decode(p['key_gcm'], validate=True)
        key = AESGCM(_cle_tls_ha(cle_ha)).decrypt(brut[:12], brut[12:], b'kstore-tls').decode()
    except (ValueError, InvalidTag):
        raise PlanError('certificat du pair : clé privée illisible (clé du cluster différente ?)')
    _tls_ecrire(p['cert'], key)
    if redemarrer:
        run(['systemd-run', '--on-active=2', 'systemctl', 'restart', 'kstore-api.service'], check=False)
    return True


# --------------------------------------------------------------------------------------------- intégration vCenter
# Origines autorisées à afficher l'interface dans un cadre (vCenter enregistrés) : fichier lu par kstore-api (en-têtes),
# recopié au pair en HA (kstore/agent/ha.py). Absent = intégration jamais réglée (aucun cadre autorisé).
INTEGRATION = '/etc/kstore/vsphere.json'


def integration_lire() -> dict | None:
    raw = read(INTEGRATION)
    if not raw:
        return None
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def integration_ecrire(origines) -> dict:
    from ..vsphere import VsErreur, valider_origines
    try:
        o = valider_origines(origines)
    except VsErreur as e:
        raise PlanError(e.message)
    d = {'origines': o}
    write_atomic(INTEGRATION, json.dumps(d, indent=1, sort_keys=True) + '\n', 0o644)
    return d


# --------------------------------------------------------------------------------------------- identité de la machine
HOST = re.compile(r'^[a-z][a-z0-9-]{0,14}$')
TZ = re.compile(r'^[A-Za-z]+(?:/[A-Za-z0-9_+-]+){0,2}$')
NTP = re.compile(r'^[a-z0-9]([a-z0-9.-]{0,250})$')


def host_info() -> dict:
    tz = run(['timedatectl', 'show', '-p', 'Timezone', '--value'], check=False, quiet=True).stdout.strip()
    sync = run(['timedatectl', 'show', '-p', 'NTPSynchronized', '--value'], check=False, quiet=True).stdout.strip()
    srcs = (read('/etc/chrony/sources.d/kstore.sources', '') or '')
    return {'hostname': os.uname().nodename, 'timezone': tz, 'ntp_synchronized': sync == 'yes',
            'ntp_servers': [l.split()[1] for l in srcs.splitlines() if l.startswith('server ')],
            'virt': run(['systemd-detect-virt'], check=False, quiet=True).stdout.strip() or 'none',
            'uptime': float((read('/proc/uptime', '0 0') or '0').split()[0]),
            'load': os.getloadavg(), 'mem': _meminfo(), 'os': _os_release(), 'arch': ARCH, 'model': _model(),
            'temps': temperatures()}


def _model() -> str | None:
    """Modèle de la carte (device tree : « Raspberry Pi 4 Model B Rev 1.5 ») ; None sur PC / VM x86."""
    m = (read('/proc/device-tree/model', '') or '').strip('\x00 \n')
    return m or None


def temperatures() -> list[dict]:
    """Capteurs du noyau (thermal zones : cpu-thermal sur Raspberry Pi), en °C ; vide si aucun capteur."""
    out = []
    for z in sorted(glob.glob('/sys/class/thermal/thermal_zone*')):
        v = (read(f'{z}/temp', '') or '').strip()
        if v.lstrip('-').isdigit():
            out.append({'sensor': (read(f'{z}/type', '') or '').strip() or os.path.basename(z),
                        'celsius': round(int(v) / 1000, 1)})
    return out


def _meminfo():
    kv = {}
    for l in (read('/proc/meminfo', '') or '').splitlines():
        k, v = l.split(':', 1)
        kv[k] = int(v.split()[0]) * 1024
    return {'total': kv.get('MemTotal'), 'available': kv.get('MemAvailable')}


def host_set(hostname: str | None, timezone: str | None, ntp: list[str] | None):
    if hostname is not None:
        if not HOST.match(hostname):
            raise PlanError('nom d\'hôte : minuscules, chiffres, tirets, 15 caractères max')
        avant = os.uname().nodename
        run(['hostnamectl', 'set-hostname', hostname])
        if hostname != avant:
            # systemd-udevd (ProtectHostname=yes) garde le nom d'hôte de son démarrage : les règles qui en dépendent
            # (lien /dev/drbd/by-res/kha/0 de la haute disponibilité) échoueraient jusqu'au prochain redémarrage
            run(['systemctl', 'restart', 'systemd-udevd.service'], check=False)
            run(['udevadm', 'trigger', '--action=change', '--subsystem-match=block'], check=False)
        hosts = read('/etc/hosts', '') or ''
        hosts = re.sub(r'^127\.0\.1\.1\s.*$', f'127.0.1.1 {hostname}', hosts, flags=re.M)
        if '127.0.1.1' not in hosts:
            hosts += f'127.0.1.1 {hostname}\n'
        write_atomic('/etc/hosts', hosts)
    if timezone is not None:
        if not TZ.match(timezone) or not os.path.exists(f'/usr/share/zoneinfo/{timezone}'):
            raise PlanError('fuseau inconnu')
        run(['timedatectl', 'set-timezone', timezone])
    if ntp is not None:
        for s in ntp:
            if not NTP.match(s):
                raise PlanError(f'serveur NTP {s} invalide')
        os.makedirs('/etc/chrony/sources.d', exist_ok=True)
        write_atomic('/etc/chrony/sources.d/kstore.sources', ''.join(f'server {s} iburst\n' for s in ntp))
        run(['chronyc', 'reload', 'sources'], check=False)


# --------------------------------------------------------------------------------------------- mise à jour de kstore
DEBS = f'{AGENT_VAR}/debs'
SELFUPDATE_STATE = f'{AGENT_VAR}/selfupdate.json'
DEB_RE = re.compile(r'^kstore_(\d+\.\d+\.\d+(?:[~+.][A-Za-z0-9.~+]+)?)_all\.deb$')


def kstore_version() -> str | None:
    p = run(['dpkg-query', '-W', '-f', '${Version}', 'kstore'], check=False, quiet=True)
    return p.stdout.strip() or None


def selfupdate_start(path: str, sha256: str) -> dict:
    """Lance la mise à jour de kstore dans une unité systemd détachée (le paquet redémarre ce moteur)."""
    import hashlib
    base = os.path.basename(path)
    if not path.startswith('/var/lib/kstore/updates/') or not DEB_RE.match(base) or '..' in path:
        raise PlanError('paquet kstore attendu dans /var/lib/kstore/updates/')
    if not re.fullmatch(r'[0-9a-f]{64}', sha256 or ''):
        raise PlanError('empreinte SHA-256 invalide')
    h = hashlib.sha256(open(path, 'rb').read()).hexdigest()
    if h != sha256:
        raise PlanError(f'empreinte différente ({h[:12]}…) : téléchargement corrompu')
    if run(['dpkg-deb', '-f', path, 'Package'], quiet=True).stdout.strip() != 'kstore':
        raise PlanError('ce paquet n\'est pas kstore')
    new_ver = run(['dpkg-deb', '-f', path, 'Version'], quiet=True).stdout.strip()
    cur = kstore_version()
    if cur and run(['dpkg', '--compare-versions', new_ver, 'gt', cur], check=False, quiet=True).returncode != 0:
        raise PlanError(f'version {new_ver} non supérieure à {cur}')
    from .. import usbsys
    if usbsys.actif():
        # clé USB : nouvelle image construite dans l'emplacement libre puis essayée au redémarrage ; le retour arrière
        # est l'autre emplacement (pas de paquet précédent à garder). Paquet copié en RAM, jamais sur la clé.
        os.makedirs(f'{usbsys.RUN}/maj', mode=0o700, exist_ok=True)
        dst = f'{usbsys.RUN}/maj/{base}'
        shutil.copyfile(path, dst)
        unit = f'kstore-selfupdate-{int(time.time())}'
        write_atomic(SELFUPDATE_STATE, json.dumps({'state': 'running', 'mode': 'usb', 'from': cur, 'to': new_ver,
                                                   'unit': unit, 'started': int(time.time()),
                                                   'slot': usbsys.autre(usbsys.slot())}))
        run(['systemd-run', f'--unit={unit}', '--collect', '--property=TimeoutStartSec=7200', '/usr/sbin/kstore-ctl',
             'usb-update', dst])
        return {'unit': unit, 'from': cur, 'to': new_ver, 'usb': True}
    os.makedirs(DEBS, mode=0o700, exist_ok=True)
    dst = f'{DEBS}/{base}'
    shutil.copyfile(path, dst)
    prev = f'{DEBS}/kstore_{cur}_all.deb' if cur else ''
    if prev and not os.path.exists(prev):
        raise PlanError(f'paquet de la version installée ({cur}) absent de {DEBS} : retour arrière impossible, refus')
    unit = f'kstore-selfupdate-{int(time.time())}'
    write_atomic(SELFUPDATE_STATE, json.dumps({'state': 'running', 'from': cur, 'to': new_ver, 'unit': unit,
                                               'started': int(time.time())}))
    run(['systemd-run', f'--unit={unit}', '--collect', '--property=TimeoutStartSec=1800', '/usr/sbin/kstore-ctl',
         'self-update', dst, prev])
    return {'unit': unit, 'from': cur, 'to': new_ver}


def selfupdate_status() -> dict:
    st = json.loads(read(SELFUPDATE_STATE, '{}') or '{}')
    if st.get('unit'):
        p = run(['journalctl', '-u', st['unit'], '-o', 'cat', '--no-pager', '-n', '400'], check=False, quiet=True)
        st['log'] = p.stdout
    st['installed'] = kstore_version()
    st['kept'] = sorted(os.listdir(DEBS)) if os.path.isdir(DEBS) else []
    from .. import usbsys
    if usbsys.actif():
        st['usb'] = usbsys.etat()
    return st


# --------------------------------------------------------------------------------------------- matériel QNAP
def materiel_status() -> dict:
    """Façade QNAP (écran, voyants, ventilateur) : détection DMI, service kstore-hw, dernier état publié, réglages."""
    from .. import qnap
    p = unit_props('kstore-hw.service', ('ActiveState', 'SubState', 'UnitFileState', 'LoadState', 'Result'))
    etat = None
    t = read(qnap.ETAT)
    if t:
        try:
            etat = json.loads(t)
        except ValueError:
            etat = None
    if etat and time.time() - etat.get('ts', 0) > 60:
        etat['perime'] = True
    return {'modele': qnap.dmi_qnap(), 'service': {'actif': p.get('ActiveState') == 'active', 'etat': p.get('ActiveState'),
                                                   'sous_etat': p.get('SubState'), 'resultat': p.get('Result')},
            'etat': etat, 'reglages': qnap.lire_reglages(), 'defauts': qnap.DEFAUTS, 'bornes': qnap.BORNES}


def materiel_set(reglages: dict) -> dict:
    from .. import qnap
    if not qnap.dmi_qnap():
        raise PlanError('aucune façade QNAP prise en charge sur cette machine')
    try:
        r = qnap.valider(reglages)
    except qnap.ReglageInvalide as e:
        raise PlanError(str(e))
    write_atomic(qnap.REGLAGES, json.dumps(r, indent=1) + '\n', 0o644)
    return r
