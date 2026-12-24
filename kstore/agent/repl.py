"""Réplication asynchrone vers un kstore distant (sauvegarde hors site).

Source (ce kstore envoie) :
  - clé SSH dédiée /etc/kstore/repl/id_ed25519 ; cibles appairées dans /etc/kstore/repl/cibles.json (adresse, port,
    clé d'hôte épinglée dans /etc/kstore/repl/known_hosts) ;
  - une minuterie systemd par réplication (kstore-replication-<nom>.timer → kstore-ctl repl-run <nom>) ; le transfert
    tourne dans ce processus (pas dans le moteur : il ne bloque pas les autres changements) ;
  - ZFS : snapshot <pool>/<vol>@krepl-<nom>-<AAAA.MM.JJ-hh.mm.ss> (UTC), envoi incrémental depuis le dernier snapshot
    commun (zfs send -i), réception reprenable (zfs receive -s : après une coupure, zfs send -t <jeton>) ;
  - LVM fin : snapshot kstore monté en lecture seule (comme les Versions précédentes), puis rsync vers un dossier
    « .partiel » de la cible, hard-links vers la version précédente (--link-dest), renommé en version datée à la fin ;
    une coupure laisse .partiel en place (fichier interrompu compris, --partial) : le passage suivant ne renvoie que
    ce qui manque.
Cible (ce kstore reçoit, état désiré « repl_recv ») :
  - service SSH dédié kstore-repl-sshd (port 2222 par défaut, clé d'hôte propre, compte kstore-repl, aucun mot de
    passe), clés des sources dans /etc/kstore/repl/authorized_keys avec commande forcée (kstore/replserve.py, root par
    sudo limité à cette commande) et restriction d'adresse (from=) ;
  - appairage : jeton à usage unique (1 h) affiché sur la cible, collé sur la source ; la source appelle l'API HTTPS de
    la cible en épinglant l'empreinte de son certificat (contenue dans le jeton) et lui remet sa clé publique.
Restauration : rsync depuis une version de la cible (snapshot ZFS reçu, monté en lecture seule, ou dossier daté) vers
un nouveau dossier du volume, ou à la place du contenu du volume (destructif, confirmation + TOTP).
"""
from __future__ import annotations

import base64
import fcntl
import glob
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import subprocess
import time

from ..schema import NOM, DesiredState, Replication
from .plan import PlanError, Step, Unit
from .sysrun import fault, log, read, run, systemctl, unit_props, write_atomic

DIR = '/etc/kstore/repl'
KEY = f'{DIR}/id_ed25519'
CIBLES = f'{DIR}/cibles.json'
KNOWN = f'{DIR}/known_hosts'
SOURCES = f'{DIR}/sources.json'
JETONS = f'{DIR}/jetons.json'
HOSTKEY = f'{DIR}/ssh_host_ed25519_key'
SSHD_CONF = f'{DIR}/sshd_config'
AUTH = f'{DIR}/authorized_keys'
ETAT = '/var/lib/kstore-agent/repl'
SERVICE_RECV = 'kstore-repl-sshd.service'
USER = 'kstore-repl'
SERVE = '/usr/libexec/kstore/repl-serve'
UNIT_DIR = '/etc/systemd/system'
TIMER_PREFIX = 'kstore-replication-'
RECU_ZFS = 'kstore-repl'                 # <zpool>/kstore-repl/<source>/<volume>
RECU_MNT = '/srv/kstore/.repl'           # point de montage hérité des copies ZFS (lecture seule)
RECU_DIR = 'kstore-repl'                 # <volume de réception>/kstore-repl/<source>/<volume>/<version>
TLS_CERT = '/etc/kstore/tls/cert.pem'
NOM_HOTE = r'^[a-z0-9][a-z0-9-]{0,62}$'
CLE_PUB = r'^ssh-ed25519 [A-Za-z0-9+/]{68}$'
VERSION = r'^\d{4}\.\d{2}\.\d{2}-\d{2}\.\d{2}\.\d{2}$'
JETON_DUREE = 3600


def _json(path: str, defaut):
    try:
        return json.loads(read(path) or 'null') or defaut
    except ValueError:
        return defaut


def stamp() -> str:
    from .storage import snap_stamp
    return snap_stamp()


# ============================================================================================== source : clé, cibles
def pubkey() -> str:
    if not os.path.exists(KEY):
        os.makedirs(DIR, mode=0o755, exist_ok=True)
        run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'kstore-repl@{socket.gethostname()}', '-f', KEY])
        os.chmod(KEY, 0o600)
    return ' '.join((read(KEY + '.pub') or '').split()[:2])


def cibles() -> dict:
    return _json(CIBLES, {})


def _ecrire_known(c: dict):
    lignes = [f'[{x["host"]}]:{x["port"]} {x["host_key"]}' for x in c.values()]
    write_atomic(KNOWN, '\n'.join(lignes) + ('\n' if lignes else ''), 0o644)


def _hote(v: str) -> str:
    v = (v or '').strip()
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        if re.fullmatch(r'(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*', v):
            return v.lower()
    raise PlanError('adresse de la cible : IP ou nom DNS')


def cible_ajout(nom: str, host: str, port: int, host_key: str, distant: str) -> dict:
    if not re.fullmatch(NOM, nom or ''):
        raise PlanError('nom de la cible : minuscules, chiffres, tirets (31 caractères)')
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise PlanError('port de la cible invalide')
    if not re.fullmatch(CLE_PUB, ' '.join((host_key or '').split()[:2])):
        raise PlanError('clé d\'hôte de la cible : ssh-ed25519 attendue')
    if not re.fullmatch(NOM_HOTE, distant or ''):
        raise PlanError('nom de la machine cible invalide')
    c = cibles()
    c[nom] = {'host': _hote(host), 'port': port, 'host_key': ' '.join(host_key.split()[:2]), 'remote': distant,
              'since': int(time.time())}
    os.makedirs(DIR, mode=0o755, exist_ok=True)
    write_atomic(CIBLES, json.dumps(c, indent=1, sort_keys=True), 0o600)
    _ecrire_known(c)
    log(f'réplication : cible {nom} appairée ({distant}, {c[nom]["host"]}:{port})')
    return c[nom]


def cible_retirer(nom: str, desired: DesiredState) -> dict:
    c = cibles()
    if nom not in c:
        raise PlanError(f'cible {nom} inconnue')
    pris = [r.name for r in desired.replications if r.target == nom]
    if pris:
        raise PlanError(f'cible {nom} utilisée par : {", ".join(pris)} (retirer d\'abord ces réplications)')
    del c[nom]
    write_atomic(CIBLES, json.dumps(c, indent=1, sort_keys=True), 0o600)
    _ecrire_known(c)
    return {'ok': True}


def _ssh(c: dict) -> list[str]:
    return ['ssh', '-i', KEY, '-p', str(c['port']), '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', f'UserKnownHostsFile={KNOWN}', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=15',
            '-o', 'ServerAliveCountMax=4', '-o', 'LogLevel=ERROR']


def distant(c: dict, *args: str, timeout: int = 120) -> str:
    """Commande de la cible (kstore/replserve.py). Arguments contrôlés ici : aucun caractère spécial."""
    for a in args:
        if not re.fullmatch(r'[A-Za-z0-9._@:-]{1,80}', a):
            raise PlanError(f'argument distant refusé : {a!r}')
    p = run(_ssh(c) + [f'{USER}@{c["host"]}', ' '.join(args)], check=False, quiet=True, timeout=timeout)
    if p.returncode != 0:
        raise PlanError(f'cible {c["host"]} : {(p.stderr or p.stdout).strip()[-400:] or f"code {p.returncode}"}')
    return p.stdout


def cible_test(nom: str) -> dict:
    c = cibles().get(nom)
    if not c:
        raise PlanError(f'cible {nom} inconnue')
    t = time.time()
    info = json.loads(distant(c, 'info'))
    return dict(info, latence_ms=round((time.time() - t) * 1000))


# ============================================================================================== cible : appairage
def _empreinte_tls() -> str:
    pem = read(TLS_CERT)
    if not pem:
        raise PlanError('certificat TLS de kstore absent')
    import ssl
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def _adresses() -> list[str]:
    p = run(['ip', '-j', '-4', 'addr', 'show', 'scope', 'global'], check=False, quiet=True)
    out = []
    for i in json.loads(p.stdout or '[]'):
        for a in i.get('addr_info', []):
            if a.get('label', '').endswith((':ha', ':hb', ':hc')):
                continue
            out.append(a['local'])
    return out


# ============================================================================================== haute disponibilité
# fichiers recopiés au pair (kstore.agent.ha._bundle) : nom → (chemin, mode) ; jetons d'appairage exclus (usage unique)
FICHIERS_HA = {'id_ed25519': (KEY, 0o600), 'id_ed25519.pub': (KEY + '.pub', 0o644), 'cibles.json': (CIBLES, 0o600),
               'sources.json': (SOURCES, 0o600), 'ssh_host_ed25519_key': (HOSTKEY, 0o600),
               'ssh_host_ed25519_key.pub': (HOSTKEY + '.pub', 0o644)}


def bundle() -> dict:
    """Haute disponibilité (V1) : clé et cibles de la source, clé d'hôte et sources de la réception, pour le pair."""
    return {n: read(p) for n, (p, _) in FICHIERS_HA.items() if os.path.exists(p)}


def recevoir(b: dict):
    """Pair haute disponibilité : copie conforme des fichiers de réplication du porteur de la configuration (même
    identité SSH de source, mêmes cibles, même clé d'hôte de réception, mêmes sources autorisées)."""
    change = False
    for n, (p, mode) in FICHIERS_HA.items():
        v = b.get(n)
        if v is None:
            if os.path.exists(p):
                os.unlink(p)
                change = True
            continue
        if not isinstance(v, str) or len(v) > 1_000_000:
            raise PlanError(f'réplication : fichier {n} reçu invalide')
        if read(p) != v:
            os.makedirs(DIR, mode=0o755, exist_ok=True)
            write_atomic(p, v, mode)
            change = True
    if change:
        _ecrire_known(cibles())
        _ecrire_auth(sources())
        if unit_props(SERVICE_RECV).get('ActiveState') == 'active':
            systemctl('restart', SERVICE_RECV, check=False)     # clé d'hôte relue
        log('réplication : clé, cibles et sources reçues du pair haute disponibilité')


def adresses_source() -> list[str]:
    """Adresses depuis lesquelles cette source peut se connecter à une cible : en haute disponibilité, l'adresse de
    management de chaque nœud du cluster (le nœud qui sert le volume réplique, il peut changer à une bascule)."""
    from . import ha
    c = ha.conf()
    if not c:
        return []
    if ha.mode(c) == 'n3':
        out = [n.get('mgmt_ip') for n in c.get('nodes') or []]
    else:
        out = [c.get('mgmt_ip'), c.get('peer_mgmt')]
    return [str(ipaddress.ip_address(x)) for x in out if x]


def jeton(desired: DesiredState) -> dict:
    """Jeton d'appairage à usage unique (1 h) : nom, adresses, port SSH dédié, empreinte TLS de l'API, secret."""
    if not desired.repl_recv:
        raise PlanError('réception des réplications non configurée (Réplication > Recevoir)')
    if unit_props(SERVICE_RECV).get('ActiveState') != 'active':
        raise PlanError(f'{SERVICE_RECV} arrêté : appliquer d\'abord la configuration de réception')
    s = secrets.token_urlsafe(24)
    j = [x for x in _json(JETONS, []) if x['exp'] > time.time()]
    j.append({'h': hashlib.sha256(s.encode()).hexdigest(), 'exp': int(time.time()) + JETON_DUREE})
    write_atomic(JETONS, json.dumps(j), 0o600)
    corps = {'v': 1, 'n': socket.gethostname(), 'a': _adresses(), 'p': desired.repl_recv.port,
             'f': _empreinte_tls(), 's': s}
    return {'jeton': 'ksr1.' + base64.urlsafe_b64encode(json.dumps(corps, separators=(',', ':')).encode()).decode()
            .rstrip('='), 'expire': int(time.time()) + JETON_DUREE}


def lire_jeton(j: str) -> dict:
    j = (j or '').strip()
    if not j.startswith('ksr1.') or len(j) > 2000:
        raise PlanError('jeton d\'appairage non reconnu (ksr1.…)')
    try:
        b = j[5:]
        d = json.loads(base64.urlsafe_b64decode(b + '=' * (-len(b) % 4)))
    except ValueError:
        raise PlanError('jeton d\'appairage illisible')
    if not (isinstance(d, dict) and d.get('v') == 1 and re.fullmatch(NOM_HOTE, str(d.get('n', '')))
            and isinstance(d.get('p'), int) and re.fullmatch(r'[0-9a-f]{64}', str(d.get('f', '')))
            and re.fullmatch(r'[A-Za-z0-9_-]{20,64}', str(d.get('s', ''))) and isinstance(d.get('a'), list)):
        raise PlanError('jeton d\'appairage incomplet')
    d['a'] = [str(ipaddress.ip_address(x)) for x in d['a']][:16]
    return d


def accepter(secret: str, source: str, cle: str, ip: str, autres: list | None = None) -> dict:
    """Appelé par l'API de la cible (route non authentifiée, le jeton fait foi) : enregistre la source. autres :
    adresses supplémentaires de la source (cluster haute disponibilité : management des autres nœuds), 8 au plus."""
    if not re.fullmatch(r'[A-Za-z0-9_-]{20,64}', secret or ''):
        raise PlanError('jeton refusé')
    h = hashlib.sha256(secret.encode()).hexdigest()
    j = [x for x in _json(JETONS, []) if x['exp'] > time.time()]
    if not any(secrets.compare_digest(x['h'], h) for x in j):
        write_atomic(JETONS, json.dumps(j), 0o600)
        raise PlanError('jeton refusé (inconnu, déjà utilisé ou expiré)')
    write_atomic(JETONS, json.dumps([x for x in j if x['h'] != h]), 0o600)    # usage unique
    if not re.fullmatch(NOM_HOTE, source or ''):
        raise PlanError('nom de la source invalide')
    cle = ' '.join((cle or '').split()[:2])
    if not re.fullmatch(CLE_PUB, cle):
        raise PlanError('clé publique de la source : ssh-ed25519 attendue')
    ip = str(ipaddress.ip_address(ip))
    if not isinstance(autres or [], list) or len(autres or []) > 8:
        raise PlanError('adresses de la source : 8 au plus')
    try:
        ips = list(dict.fromkeys([ip] + [str(ipaddress.ip_address(str(x))) for x in autres or []]))
    except ValueError:
        raise PlanError('adresses de la source invalides') from None
    s = _json(SOURCES, {})
    s[source] = {'key': cle, 'ip': ip, 'since': int(time.time())}
    if len(ips) > 1:
        s[source]['ips'] = ips
    write_atomic(SOURCES, json.dumps(s, indent=1, sort_keys=True), 0o600)
    _ecrire_auth(s)
    log(f'réplication : source {source} ({", ".join(ips)}) appairée')
    return {'host_key': ' '.join((read(HOSTKEY + '.pub') or '').split()[:2]), 'name': socket.gethostname()}


def sources() -> dict:
    return _json(SOURCES, {})


def source_retirer(nom: str) -> dict:
    s = sources()
    if nom not in s:
        raise PlanError(f'source {nom} inconnue')
    del s[nom]
    write_atomic(SOURCES, json.dumps(s, indent=1, sort_keys=True), 0o600)
    _ecrire_auth(s)
    return {'ok': True, 'note': 'copies reçues conservées'}


def _ecrire_auth(s: dict):
    lignes = [f'restrict,from="{",".join(x.get("ips") or [x["ip"]])}",command="/usr/bin/sudo -n {SERVE} {n}" '
              f'{x["key"]} kstore-repl:{n}' for n, x in sorted(s.items())]
    os.makedirs(DIR, mode=0o755, exist_ok=True)
    write_atomic(AUTH, '\n'.join(lignes) + ('\n' if lignes else ''), 0o644)


# ============================================================================================== cible : plan
def render_sshd(port: int) -> str:
    return '\n'.join([
        '# Généré par kstore — réception des réplications (compte kstore-repl, commande forcée).',
        f'Port {port}', 'ListenAddress 0.0.0.0', f'HostKey {HOSTKEY}', 'PidFile /run/kstore-repl-sshd.pid',
        f'AuthorizedKeysFile {AUTH}', 'AuthorizedPrincipalsFile none', f'AllowUsers {USER}',
        'PermitRootLogin no', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'PubkeyAuthentication yes',
        'AuthenticationMethods publickey', 'UsePAM no', 'AllowTcpForwarding no', 'AllowStreamLocalForwarding no',
        'AllowAgentForwarding no', 'X11Forwarding no', 'PermitTunnel no', 'PermitTTY no', 'PermitUserRC no',
        'PermitUserEnvironment no', 'GatewayPorts no', 'StrictModes yes', 'ClientAliveInterval 30',
        'ClientAliveCountMax 4', 'MaxAuthTries 3', 'MaxSessions 4', 'LoginGraceTime 30', 'PrintMotd no',
        'SyslogFacility AUTH', 'LogLevel INFO']) + '\n'


def _zfs_existe(ds: str) -> bool:
    return run(['zfs', 'list', '-H', '-o', 'name', ds], check=False, quiet=True).returncode == 0


def recv_dossier(desired: DesiredState) -> str | None:
    rv = desired.repl_recv
    if not rv or not rv.volume:
        return None
    v = next(x for x in desired.volumes if x.name == rv.volume)
    return f'{v.mountpoint}/{RECU_DIR}'


def plan_recv(desired: DesiredState) -> list[Unit]:
    rv = desired.repl_recv
    p = unit_props(SERVICE_RECV)
    if p.get('LoadState') != 'loaded':
        if rv:
            raise PlanError(f'unité {SERVICE_RECV} absente (paquet kstore incomplet)')
        return []
    actif = p.get('ActiveState') == 'active'
    en = p.get('UnitFileState') == 'enabled'
    have = read(SSHD_CONF)
    if not rv:
        if not (actif or en or have):
            return []

        def do_off():
            systemctl('disable', '--now', SERVICE_RECV)
            if os.path.exists(SSHD_CONF):
                os.unlink(SSHD_CONF)
            _pare_feu()

        def undo_off():
            if have:
                write_atomic(SSHD_CONF, have, 0o644)
            systemctl('enable' if en else 'disable', SERVICE_RECV, check=False)
            if actif:
                systemctl('start', SERVICE_RECV, check=False)
        return [Unit('repl', 'Réception des réplications', [Step('service.disable', SERVICE_RECV,
                                                                   'actif' if actif else 'arrêté', 'arrêté')],
                     do_off, undo_off, impact='les sources ne peuvent plus envoyer (copies reçues conservées)')]
    want = render_sshd(rv.port)
    base_zfs = f'{rv.zpool}/{RECU_ZFS}' if rv.zpool else None
    manque_zfs = bool(base_zfs) and not _zfs_existe(base_zfs)
    dossier = recv_dossier(desired)
    manque_dir = bool(dossier) and not os.path.isdir(dossier)
    if want == have and actif and en and os.path.exists(HOSTKEY) and not manque_zfs and not manque_dir:
        return []
    steps = []
    if not os.path.exists(HOSTKEY):
        steps.append(Step('repl.hostkey', HOSTKEY, '—', 'ssh-ed25519 générée'))
    if want != have:
        steps.append(Step('repl.sshd', SSHD_CONF, 'modifié' if have else '—', f'port {rv.port}, compte {USER}'))
    if manque_zfs:
        steps.append(Step('repl.zfs', base_zfs, '—', f'copies ZFS montées en lecture seule sous {RECU_MNT}'))
    if manque_dir:
        steps.append(Step('repl.dir', dossier, '—', 'versions des volumes LVM'))
    if not (actif and en):
        steps.append(Step('service.enable', SERVICE_RECV, 'actif' if actif else 'arrêté', 'actif'))

    def do():
        fault('repl')
        os.makedirs(DIR, mode=0o755, exist_ok=True)
        if not os.path.exists(HOSTKEY):
            run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', f'kstore-repl@{socket.gethostname()}',
                 '-f', HOSTKEY])
        if not os.path.exists(AUTH):
            _ecrire_auth(sources())
        if manque_zfs:
            run(['zfs', 'create', '-p', '-o', 'canmount=off', '-o', f'mountpoint={RECU_MNT}', base_zfs])
        if manque_dir:
            os.makedirs(dossier, mode=0o700, exist_ok=True)
        tmp = SSHD_CONF + '.new'
        write_atomic(tmp, want, 0o644)
        run(['sshd', '-t', '-f', tmp], quiet=True)
        os.replace(tmp, SSHD_CONF)
        systemctl('enable', SERVICE_RECV)
        systemctl('restart' if actif else 'start', SERVICE_RECV)
        _pare_feu()

    def verify():
        for _ in range(20):
            if unit_props(SERVICE_RECV).get('ActiveState') == 'active':
                return
            time.sleep(0.5)
        raise RuntimeError(f'{SERVICE_RECV} ne démarre pas')

    def undo():
        if have:
            write_atomic(SSHD_CONF, have, 0o644)
        elif os.path.exists(SSHD_CONF):
            os.unlink(SSHD_CONF)
        systemctl('enable' if en else 'disable', SERVICE_RECV, check=False)
        systemctl('restart' if actif and have else 'stop', SERVICE_RECV, check=False)
        _pare_feu()
    return [Unit('repl', 'Réception des réplications', steps, do, undo, verify,
                 impact='redémarrage du SSH de réplication (transferts en cours repris au prochain passage)'
                 if actif and want != have else '')]


def _pare_feu():
    from . import network
    try:
        network.fw_refresh()
    except Exception as e:
        log(f'pare-feu : {e}')


# ============================================================================================== source : minuteries
def _oncalendar(r: Replication) -> str:
    return {'15min': '*:0/15', 'hourly': '*-*-* *:00:00', 'daily': f'*-*-* {r.at}:00',
            'weekly': f'{r.weekday} *-*-* {r.at}:00'}[r.schedule]


def _timer_files(r: Replication):
    svc = (f'# kstore-replication: {r.name}\n[Unit]\nDescription=kstore : réplication {r.name} ({r.volume} → '
           f'{r.target})\nAfter=kstore-agent.service network-online.target\nWants=network-online.target\n'
           f'[Service]\nType=oneshot\nExecStart=/usr/sbin/kstore-ctl repl-run {r.name}\n'
           'Nice=10\nIOSchedulingClass=best-effort\nIOSchedulingPriority=6\n')
    tim = (f'# kstore-replication: {r.name}\n[Unit]\nDescription=kstore : minuterie de la réplication {r.name}\n'
           f'[Timer]\nOnCalendar={_oncalendar(r)}\nPersistent=true\nRandomizedDelaySec=30\n'
           f'Unit={TIMER_PREFIX}{r.name}.service\n[Install]\nWantedBy=timers.target\n')
    return svc, tim


def plan(desired: DesiredState) -> list[Unit]:
    units = plan_recv(desired)
    c = cibles()
    voulus = {}
    for r in desired.replications:
        if r.target not in c:
            raise PlanError(f'réplication {r.name} : cible {r.target} non appairée sur ce kstore')
        svc, tim = _timer_files(r)
        voulus[r.name] = r
        f_svc, f_tim = f'{UNIT_DIR}/{TIMER_PREFIX}{r.name}.service', f'{UNIT_DIR}/{TIMER_PREFIX}{r.name}.timer'
        en = unit_props(f'{TIMER_PREFIX}{r.name}.timer').get('UnitFileState') == 'enabled'
        if read(f_svc) == svc and read(f_tim) == tim and en == r.enabled:
            continue
        old = (read(f_svc), read(f_tim), en)

        def do(r=r, svc=svc, tim=tim, f_svc=f_svc, f_tim=f_tim):
            fault('repl')
            write_atomic(f_svc, svc)
            write_atomic(f_tim, tim)
            systemctl('daemon-reload')
            if r.enabled:
                systemctl('enable', '--now', f'{TIMER_PREFIX}{r.name}.timer')
            else:
                systemctl('disable', '--now', f'{TIMER_PREFIX}{r.name}.timer')

        def undo(r=r, old=old, f_svc=f_svc, f_tim=f_tim):
            if old[0] is None:
                systemctl('disable', '--now', f'{TIMER_PREFIX}{r.name}.timer', check=False)
                for f in (f_svc, f_tim):
                    if os.path.exists(f):
                        os.unlink(f)
            else:
                write_atomic(f_svc, old[0])
                write_atomic(f_tim, old[1])
            systemctl('daemon-reload', check=False)
            if old[0] is not None and old[2]:
                systemctl('enable', '--now', f'{TIMER_PREFIX}{r.name}.timer', check=False)
        quand = {'15min': 'toutes les 15 min', 'hourly': 'toutes les heures', 'daily': f'chaque jour à {r.at}',
                 'weekly': f'chaque {r.weekday} à {r.at}'}[r.schedule]
        units.append(Unit('repl', f'Réplication {r.name}', [Step('repl.timer', r.name, 'existante' if old[0] else '—',
                          f'{r.volume} → {r.target} · {quand} · garder {r.keep}' + ('' if r.enabled else ' · suspendue'))],
                          do, undo))
    for f in glob.glob(f'{UNIT_DIR}/{TIMER_PREFIX}*.timer'):
        name = os.path.basename(f)[len(TIMER_PREFIX):-len('.timer')]
        if name in voulus:
            continue
        svc_old, tim_old = read(f.replace('.timer', '.service')), read(f)

        def do(name=name, f=f):
            systemctl('disable', '--now', f'{TIMER_PREFIX}{name}.timer', check=False)
            for x in (f, f.replace('.timer', '.service')):
                if os.path.exists(x):
                    os.unlink(x)
            systemctl('daemon-reload')

        def undo(name=name, f=f, svc_old=svc_old, tim_old=tim_old):
            write_atomic(f.replace('.timer', '.service'), svc_old or '')
            write_atomic(f, tim_old or '')
            systemctl('daemon-reload')
            systemctl('enable', '--now', f'{TIMER_PREFIX}{name}.timer')
        units.append(Unit('repl', f'Retrait de la réplication {name}', [Step('repl.timer.remove', name, 'active', '—')],
                          do, undo, impact='copies distantes et snapshots conservés'))
    return units


# ============================================================================================== état des tâches
def _etat_f(nom: str) -> str:
    return f'{ETAT}/{nom}.json'


def etat(nom: str) -> dict:
    return _json(_etat_f(nom), {})


def _etat_set(nom: str, **kw):
    os.makedirs(ETAT, mode=0o700, exist_ok=True)
    e = etat(nom)
    e.update(kw)
    write_atomic(_etat_f(nom), json.dumps(e, indent=1), 0o600)
    return e


def status(desired: DesiredState) -> dict:
    jobs = {}
    prochain = {}
    if desired.replications:
        # « systemctl show --timestamp=unix » ne vaut pas pour NextElapseUSecRealtime : list-timers en JSON (µs)
        p = run(['systemctl', 'list-timers', '--all', '-o', 'json', f'{TIMER_PREFIX}*.timer'], check=False, quiet=True)
        try:
            prochain = {x['unit']: int(x['next'] / 1_000_000) for x in json.loads(p.stdout or '[]') if x.get('next')}
        except (ValueError, TypeError, KeyError):
            prochain = {}
    for r in desired.replications:
        e = etat(r.name)
        p = unit_props(f'{TIMER_PREFIX}{r.name}.service')
        jobs[r.name] = dict(e, running=p.get('ActiveState') in ('active', 'activating'),
                            next=prochain.get(f'{TIMER_PREFIX}{r.name}.timer'))
    restaurations = {}
    for f in glob.glob(f'{ETAT}/restauration-*.json'):
        restaurations[os.path.basename(f)[13:-5]] = _json(f, {})
    p = unit_props(SERVICE_RECV)
    return {'pubkey': ' '.join((read(KEY + '.pub') or '').split()[:2]) or None,
            'cibles': {k: {x: v[x] for x in ('host', 'port', 'remote', 'since')} for k, v in cibles().items()},
            'sources': {k: {'ip': v['ip'], 'since': v['since'], 'key': v['key'][:24] + '…'} for k, v in sources().items()},
            'recv': {'active': p.get('ActiveState') == 'active', 'port': desired.repl_recv.port if desired.repl_recv
                     else None, 'copies': copies_recues(desired)},
            'jobs': jobs, 'restaurations': restaurations}


def copies_recues(desired: DesiredState) -> list[dict]:
    """Cible : copies reçues (ZFS et dossiers), par source et volume, avec leurs versions."""
    out = []
    rv = desired.repl_recv
    if not rv:
        return out
    if rv.zpool and _zfs_existe(f'{rv.zpool}/{RECU_ZFS}'):
        p = run(['zfs', 'list', '-H', '-p', '-r', '-t', 'filesystem,snapshot', '-o', 'name,used,creation',
                 f'{rv.zpool}/{RECU_ZFS}'], check=False, quiet=True)
        par = {}
        for l in p.stdout.splitlines():
            n, used, cr = l.split('\t')
            rel = n[len(f'{rv.zpool}/{RECU_ZFS}/'):]
            if '@' in rel:
                ds, sn = rel.split('@', 1)
                if ds in par:
                    par[ds]['versions'].append(sn)
            elif rel.count('/') == 1:
                src, vol = rel.split('/')
                par[rel] = {'source': src, 'volume': vol, 'kind': 'zfs', 'used': int(used), 'versions': []}
        out += list(par.values())
    d = recv_dossier(desired)
    if d and os.path.isdir(d):
        for src in sorted(os.listdir(d)):
            for vol in sorted(os.listdir(os.path.join(d, src))) if os.path.isdir(os.path.join(d, src)) else []:
                vs = sorted(x for x in os.listdir(os.path.join(d, src, vol)) if re.fullmatch(VERSION, x))
                out.append({'source': src, 'volume': vol, 'kind': 'files', 'versions': vs,
                            'partiel': os.path.isdir(os.path.join(d, src, vol, '.partiel'))})
    return out


# ============================================================================================== source : transfert
class _Verrou:
    def __init__(self, nom: str):
        os.makedirs('/run/kstore', exist_ok=True)
        self.f = open(f'/run/kstore/repl-{nom}.lock', 'w')

    def __enter__(self):
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PlanError('une réplication ou une restauration de ce volume est déjà en cours')
        return self

    def __exit__(self, *a):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def _job(desired: DesiredState, nom: str) -> tuple[Replication, dict, object]:
    r = next((x for x in desired.replications if x.name == nom), None)
    if not r:
        raise PlanError(f'réplication {nom} absente de l\'état appliqué')
    c = cibles().get(r.target)
    if not c:
        raise PlanError(f'cible {r.target} non appairée')
    v = next((x for x in desired.volumes if x.name == r.volume), None)
    if not v or not v.mountpoint:
        raise PlanError(f'volume {r.volume} absent')
    return r, c, v


def _pipe(envoi: list[str], reception: list[str], bwlimit_mib: int, progres) -> int:
    """envoi | reception, octets comptés (et débit plafonné) au passage."""
    a = subprocess.Popen(envoi, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    b = subprocess.Popen(reception, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    total, t0, dernier = 0, time.time(), 0.0
    try:
        while True:
            bloc = a.stdout.read(1 << 20)
            if not bloc:
                break
            b.stdin.write(bloc)
            total += len(bloc)
            if bwlimit_mib:
                attendu = total / (bwlimit_mib * 1048576)
                ecoule = time.time() - t0
                if attendu > ecoule:
                    time.sleep(attendu - ecoule)
            if time.time() - dernier > 10:
                dernier = time.time()
                progres(total)
    except BrokenPipeError:
        pass
    finally:
        for f in (b.stdin, a.stdout):       # réception arrêtée : l'envoi reçoit SIGPIPE au lieu de rester bloqué
            try:
                f.close()
            except BrokenPipeError:
                pass
    ra, rb = a.wait(), b.wait()
    ea, eb = a.stderr.read().decode(errors='replace'), b.stderr.read().decode(errors='replace')
    if ra != 0 or rb != 0:
        raise PlanError(f'transfert interrompu (envoi {ra}, réception {rb}) : {(eb or ea).strip()[-400:]}')
    return total


def _zfs_snaps(ds: str, prefixe: str) -> list[str]:
    p = run(['zfs', 'list', '-H', '-t', 'snapshot', '-o', 'name', '-s', 'createtxg', '-d', '1', ds], check=False,
            quiet=True)
    return [l.split('@', 1)[1] for l in p.stdout.splitlines() if '@' in l and l.split('@', 1)[1].startswith(prefixe)]


def _run_zfs(r: Replication, c: dict, v, progres) -> dict:
    ds = f'{v.zpool}/{v.name}'
    info = json.loads(distant(c, 'list', v.name))
    total = 0
    recv = _ssh(c) + [f'{USER}@{c["host"]}']
    if info.get('token'):
        log('reprise du transfert interrompu (zfs send -t)')
        if not re.fullmatch(r'[0-9a-zA-Z-]{10,4000}', info['token']):
            raise PlanError('jeton de reprise distant invalide')
        total += _pipe(['zfs', 'send', '-t', info['token']], recv + [f'zfs-recv {v.name} resume'], r.bwlimit_mib,
                       progres)
        info = json.loads(distant(c, 'list', v.name))
    prefixe = f'krepl-{r.name}-'
    snap = f'{prefixe}{stamp()}'
    run(['zfs', 'snapshot', f'{ds}@{snap}'])
    locaux = [s for s in _zfs_snaps(ds, prefixe) if s != snap]
    distants = {x['name'] for x in info.get('versions', [])}
    base = next((s for s in reversed(locaux) if s in distants), None)
    if base:
        log(f'envoi incrémental {base} → {snap}')
        envoi = ['zfs', 'send', '-i', f'{ds}@{base}', f'{ds}@{snap}']
        mode = 'incr'
    else:
        log(f'envoi complet de {snap}' + (' (aucun snapshot commun avec la copie distante : elle est mise de côté)'
                                           if info.get('versions') else ''))
        envoi = ['zfs', 'send', f'{ds}@{snap}']
        mode = 'full'
    total += _pipe(envoi, recv + [f'zfs-recv {v.name} {mode}'], r.bwlimit_mib, progres)
    distant(c, 'zfs-prune', v.name, str(r.keep))
    for s in locaux:                     # base commune suivante = snap ; les précédents ne servent plus
        run(['zfs', 'destroy', f'{ds}@{s}'], check=False)
    return {'version': snap, 'octets': total}


def _rsync_e(c: dict) -> str:
    return ' '.join(shlex.quote(x) for x in _ssh(c))


def _rsync_stats(out: str, sens: str = 'sent') -> int:
    """Octets transférés selon le résumé --stats (« sent » à l'envoi, « received » à la restauration)."""
    m = re.search(rf'Total bytes {sens}: ([\d,.]+)', out)
    return int(re.sub(r'[,.]', '', m.group(1))) if m else 0


def _agent(op: str, args: dict):
    from ..cli import call
    return call(op, args, actor='réplication')


def _run_files(r: Replication, c: dict, v, progres) -> dict:
    from .storage import SNAPROOT
    info = json.loads(distant(c, 'list', v.name))
    versions = [x['name'] for x in info.get('versions', [])]
    # snapshot LVM fin, monté en lecture seule (moteur : verrou des changements, fsfreeze)
    sid = _agent('repl.snap', {'volume': v.name, 'job': r.name})
    snaps = [s for s in _agent('snapshots', {}) if s['id'] == sid]
    if not snaps:
        raise PlanError('snapshot de réplication introuvable')
    gmt = snaps[0]['gmt']
    src = f'{SNAPROOT}/{v.name}/@GMT-{gmt}/'
    try:
        # --partial : après une coupure, le fichier en cours reste dans .partiel (jamais publié avant files-commit)
        # et sert de base au passage suivant, qui n'envoie que la suite (--partial-dir : rrsync l'épingle hors de
        # l'arbre et rsync le perd à une coupure brutale, constaté le 2026-12-23)
        argv = ['rsync', '-aHAXS', '--numeric-ids', '--delete', '--partial', '--stats', '-e', _rsync_e(c)]
        if versions:
            # chemin ancré à la racine de la source sur la cible (rrsync refuse « .. »)
            argv.append(f'--link-dest=/{v.name}/{versions[-1]}')
        if r.bwlimit_mib:
            argv.append(f'--bwlimit={r.bwlimit_mib * 1024}')
        argv += [src, f'{USER}@{c["host"]}:files/{v.name}/.partiel/']
        log(f'rsync {src} → {c["host"]}' + (f' (version précédente {versions[-1]})' if versions else ' (première copie)'))
        p = run(argv, check=False, timeout=7 * 86400)
        if p.returncode not in (0, 24):
            raise PlanError(f'rsync : code {p.returncode} : {(p.stderr or p.stdout).strip()[-400:]}')
        distant(c, 'files-commit', v.name, gmt, str(r.keep))
        return {'version': gmt, 'octets': _rsync_stats(p.stdout)}
    finally:
        try:
            _agent('repl.snap_del', {'id': sid})
        except BaseException as e:
            log(f'snapshot {sid} non supprimé : {e}')


def run_job(nom: str) -> dict:
    """Une réplication (minuterie ou « Lancer maintenant ») ; exécutée par kstore-ctl repl-run, en root."""
    from . import engine, ha
    desired = engine.applied()
    if ha.enabled():
        # haute disponibilité : seul le nœud qui sert le volume réplique (actif, ou détenteur de sa ressource)
        ici = any(x.name == nom for x in ha.part_locale(desired).replications) if ha.multi() \
            else ha.role() == 'active'
        if not ici:
            log(f'réplication {nom} : volume servi par l\'autre nœud, rien à faire ici')
            return {'skipped': 'passif'}
    r, c, v = _job(desired, nom)
    if not r.enabled:
        return {'skipped': 'suspendue'}
    t0 = time.time()
    with _Verrou(r.volume):
        _etat_set(nom, state='running', started=int(t0), octets=0, error=None)

        def progres(n):
            _etat_set(nom, octets=n)
        try:
            res = _run_zfs(r, c, v, progres) if v.zpool else _run_files(r, c, v, progres)
        except BaseException as e:
            _etat_set(nom, state='failed', ended=int(time.time()), error=str(e)[:600])
            log(f'réplication {nom} : échec : {e}')
            raise
        d = round(time.time() - t0, 1)
        _etat_set(nom, state='ok', ended=int(time.time()), last_ok=int(time.time()), duration=d, error=None, **res)
        log(f'réplication {nom} : version {res["version"]} envoyée ({res["octets"]} octets en {d} s)')
        return dict(res, duration=d)


def versions(desired: DesiredState, nom: str) -> dict:
    r, c, v = _job(desired, nom)
    info = json.loads(distant(c, 'list', v.name))
    return dict(info, volume=v.name, target=r.target)


def lancer(desired: DesiredState, nom: str) -> dict:
    _job(desired, nom)
    systemctl('start', '--no-block', f'{TIMER_PREFIX}{nom}.service')
    return {'ok': True}


def restaurer_demarrer(desired: DesiredState, nom: str, version: str, mode: str) -> dict:
    _job(desired, nom)
    if not re.fullmatch(VERSION, version) and not re.fullmatch(rf'krepl-{re.escape(nom)}-\d{{4}}\.\d{{2}}\.\d{{2}}-'
                                                              r'\d{2}\.\d{2}\.\d{2}', version):
        raise PlanError('version invalide')
    if mode not in ('dossier', 'ecraser'):
        raise PlanError('mode : dossier ou ecraser')
    unite = f'kstore-repl-restauration-{nom}'
    if unit_props(f'{unite}.service').get('ActiveState') in ('active', 'activating'):
        raise PlanError('restauration déjà en cours')
    run(['systemctl', 'reset-failed', f'{unite}.service'], check=False, quiet=True)
    run(['systemd-run', '--unit', unite, '--description', f'kstore : restauration {nom} {version}',
         '--property=Type=oneshot', '--no-block', '/usr/sbin/kstore-ctl', 'repl-restore', nom, version, mode])
    return {'ok': True, 'unit': unite}


def restaurer(nom: str, version: str, mode: str) -> dict:
    """Restauration (kstore-ctl repl-restore, root) : rsync depuis la cible vers un nouveau dossier du volume
    (« dossier ») ou à la place de son contenu (« ecraser », --delete)."""
    from . import engine
    desired = engine.applied()
    r, c, v = _job(desired, nom)
    info = json.loads(distant(c, 'list', v.name))
    if version not in {x['name'] for x in info.get('versions', [])}:
        raise PlanError(f'version {version} absente de la cible')
    chemin = f'zfs/{v.name}/.zfs/snapshot/{version}/' if info['kind'] == 'zfs' else f'files/{v.name}/{version}/'
    if mode == 'dossier':
        dest = f'{v.mountpoint}/restauration-{version}/'
        os.makedirs(dest, mode=0o700, exist_ok=True)
    else:
        dest = f'{v.mountpoint}/'
    f = f'{ETAT}/restauration-{nom}.json'
    os.makedirs(ETAT, mode=0o700, exist_ok=True)
    t0 = time.time()
    write_atomic(f, json.dumps({'state': 'running', 'version': version, 'mode': mode, 'dest': dest,
                                'started': int(t0)}), 0o600)
    with _Verrou(r.volume):
        argv = ['rsync', '-aHAXS', '--numeric-ids', '--stats', '-e', _rsync_e(c)]
        if mode == 'ecraser':
            argv += ['--delete', '--exclude=/restauration-*', '--exclude=/.corbeille']
        argv += [f'{USER}@{c["host"]}:{chemin}', dest]
        log(f'restauration {nom} : {version} → {dest}')
        p = run(argv, check=False, timeout=7 * 86400)
        res = {'state': 'ok' if p.returncode in (0, 24) else 'failed', 'version': version, 'mode': mode, 'dest': dest,
               'started': int(t0), 'ended': int(time.time()), 'octets': _rsync_stats(p.stdout, 'received'),
               'error': None if p.returncode in (0, 24) else (p.stderr or p.stdout).strip()[-400:]}
        write_atomic(f, json.dumps(res), 0o600)
        if res['state'] != 'ok':
            raise PlanError(f'restauration : rsync code {p.returncode} : {res["error"]}')
        log(f'restauration {nom} terminée : {res["octets"]} octets')
        return res
