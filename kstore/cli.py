"""kstore-ctl : outil console root (premier démarrage, minuteries de snapshots, mise à jour de kstore, secours).

  kstore-ctl firstboot                 secrets, certificat autosigné, code d'enrôlement affiché en console
  kstore-ctl enroll-code               (ré)affiche / régénère le code d'enrôlement si aucun admin local n'existe
  kstore-ctl reset-admin               supprime le compte admin local de secours (un nouvel enrôlement est proposé)
  kstore-ctl snapshot-run <politique>  appelé par les minuteries kstore-snap-<politique>.timer
  kstore-ctl job-run <tâche>           appelé par les minuteries kstore-job-<tâche>.timer (vérification RAID, scrub, SMART)
  kstore-ctl repl-run <réplication>   appelé par les minuteries kstore-replication-<nom>.timer (transfert en root)
  kstore-ctl repl-restore <réplication> <version> dossier|ecraser   restauration (lancée par l'interface)
  kstore-ctl recycle-purge              purge des corbeilles SMB (minuterie quotidienne kstore-recycle.timer)
  kstore-ctl nvmet-restore             rejoue /etc/kstore/nvmet.json au démarrage
  kstore-ctl self-update <deb> <deb précédent>   installe, contrôle, et revient à la version précédente si échec
  kstore-ctl seal [--poweroff]         prépare un modèle (OVA) : retire secrets, certificat, base, état du moteur,
                                       clés SSH d'hôte et de connexion, identifiant machine ; tout est régénéré au
                                       premier démarrage de chaque copie (nouveau code d'enrôlement)
  kstore-ctl alerts-report             appelé par kstore-rapport.timer : rapport programmé par e-mail (page Alertes)
  kstore-ctl call <op> [json]          appel direct du moteur (diagnostic)

  kstore sur clé USB (README « kstore sur clé USB ») :
  kstore-ctl usb-etat                  emplacements A/B, version, configuration enregistrée, écritures sur la clé
  kstore-ctl usb-save                  enregistre tout de suite la configuration sur la clé (si elle a changé)
  kstore-ctl usb-basculer <a|b>        essaie l'autre image au prochain démarrage (retour manuel)
  kstore-ctl usb-persist | usb-bootok | usb-update <deb> | usb-integrer | usb-echec-essai   (unités systemd, construction)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.request

SOCK = '/run/kstore/agent.sock'
VAR = '/var/lib/kstore'
DB = f'{VAR}/kstore.db'
ENROLL = f'{VAR}/secrets/enroll-code'
TLS_CERT = '/etc/kstore/tls/cert.pem'
ISSUE = '/etc/issue.d/kstore.issue'


def call(op: str, args: dict | None = None, actor: str = 'kstore-ctl', timeout: int = 3600):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    for _ in range(60):
        try:
            s.connect(SOCK)
            break
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(1)
    else:
        raise SystemExit(f'moteur injoignable ({SOCK})')
    s.sendall((json.dumps({'op': op, 'args': args or {}, 'actor': actor}) + '\n').encode())
    f = s.makefile('rb')
    for line in f:
        m = json.loads(line)
        if 'log' in m:
            print(m['log'], flush=True)
            continue
        s.close()
        if not m['ok']:
            raise SystemExit(f'erreur ({m.get("kind")}) : {m["error"]}')
        return m['result']
    raise SystemExit('réponse du moteur interrompue')


def _kstore_ids():
    import pwd
    p = pwd.getpwnam('kstore')
    return p.pw_uid, p.pw_gid


def _write_secret(path, data: str):
    uid, gid = _kstore_ids()
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    os.chown(os.path.dirname(path), uid, gid)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, data.encode())
    os.close(fd)
    os.chown(path, uid, gid)


def _admin_exists() -> bool:
    if not os.path.exists(DB):
        return False
    c = sqlite3.connect(DB)
    try:
        return bool(c.execute("SELECT 1 FROM local_admin LIMIT 1").fetchone())
    except sqlite3.OperationalError:
        return False
    finally:
        c.close()


def enroll_code(force=False) -> str | None:
    if _admin_exists():
        return None
    if force or not os.path.exists(ENROLL):
        code = '-'.join(secrets.token_hex(2).upper() for _ in range(4))
        _write_secret(ENROLL, code)
    return open(ENROLL).read().strip()


def _comptes() -> list[str]:
    if not os.path.exists(DB):
        return []
    c = sqlite3.connect(DB)
    try:
        return [r[0] for r in c.execute('SELECT username FROM local_admin ORDER BY username')]
    except sqlite3.OperationalError:
        return []
    finally:
        c.close()


def issue_texte(ips: list[str], code: str | None, pending: str | None = None, comptes: list[str] | None = None,
                empreinte: str | None = None) -> str:
    """Bannière de la console (/etc/issue.d/kstore.issue), en français et en anglais (règle commune des appliances,
    1.7.4) : adresse https, empreinte SHA-256 du certificat (1.7.5), compte admin, code d'enrôlement, procédure de
    secours (compte console kstore-ops)."""
    adr = [f'    https://{ip}/' for ip in ips if ':' not in ip] or ['    (aucune adresse IPv4 / no IPv4 address)']
    lines = ['', 'kstore — interface d\'administration / administration interface :'] + adr
    if empreinte:
        lines += [f'Empreinte du certificat / certificate fingerprint : {empreinte}']
    if comptes:
        lines += ['', f'Compte administrateur / Administrator account : {", ".join(comptes)}']
    if pending:
        lines += ['', f'Compte administrateur / Administrator account : {pending}',
                  '  Première connexion : identifiant + mot de passe, puis double authentification (QR code).',
                  '  First sign-in: username + password, then two-factor authentication (QR code).']
    if code:
        lines += ['', f'Code d\'enrôlement / Enrolment code : {code}',
                  '  Saisir ce code dans l\'interface web pour créer le compte administrateur.',
                  '  Enter this code in the web interface to create the administrator account.']
    lines += ['', 'Secours / Recovery : connexion en console avec le compte kstore-ops, puis',
              '                     sign in on the console with the kstore-ops account, then',
              '    sudo kstore-ctl reset-admin', '']
    return '\n'.join(lines) + '\n'


def empreinte_cert(chemin: str | None = None) -> str | None:
    """SHA-256 du certificat du serveur (premier certificat du fichier PEM), en hexadécimal majuscule séparé par
    « : » (format du navigateur et de vCenter) ; None sans certificat lisible."""
    try:
        with open(chemin or TLS_CERT, encoding='ascii') as f:
            pem = f.read()
        debut, fin = pem.index(ssl.PEM_HEADER), pem.index(ssl.PEM_FOOTER) + len(ssl.PEM_FOOTER)
        der = ssl.PEM_cert_to_DER_cert(pem[debut:fin])
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return hashlib.sha256(der).digest().hex(':').upper()


def _issue(code: str | None, pending: str | None = None):
    ips = subprocess.run(['hostname', '-I'], capture_output=True, text=True).stdout.split()
    os.makedirs(os.path.dirname(ISSUE), exist_ok=True)
    with open(ISSUE, 'w', encoding='utf-8') as f:
        f.write(issue_texte(ips, code, pending, [] if (code or pending) else _comptes(), empreinte_cert()))
    try:                                           # agetty relit /etc/issue.d sur les consoles déjà affichées
        subprocess.run(['agetty', '--reload'], check=False, capture_output=True)
    except OSError:
        pass


def banniere() -> str | None:
    """Bannière réécrite selon l'état courant : code d'enrôlement tant qu'aucun compte admin n'existe (créé au besoin),
    compte en attente d'enrôlement, sinon comptes existants. Rend le code affiché, ou None."""
    code = enroll_code()
    _issue(code, _pending_admin())
    return code


def _call_cfg(op, args=None, timeout=3600):
    """Client du moteur pour le fichier de configuration : erreur du moteur → exception ordinaire (une section en
    échec n'arrête pas les suivantes), au lieu du SystemExit de call()."""
    try:
        return call(op, args, actor='premier démarrage (fichier de configuration)', timeout=timeout)
    except SystemExit as e:
        raise RuntimeError(str(e)) from None


def _pending_admin() -> str | None:
    if not os.path.exists(DB):
        return None
    c = sqlite3.connect(DB)
    try:
        r = c.execute("SELECT value FROM setting WHERE key='pending-admin'").fetchone()
        return json.loads(r[0]).get('username') if r else None
    except sqlite3.OperationalError:
        return None
    finally:
        c.close()


def firstboot():
    os.makedirs(f'{VAR}/secrets', exist_ok=True)
    if not os.path.exists(f'{VAR}/secrets/session.key'):
        _write_secret(f'{VAR}/secrets/session.key', secrets.token_urlsafe(48))
    try:
        call('tls.selfsigned', {'force': False})
    except SystemExit as e:
        print(e, file=sys.stderr)
    # fichier de configuration (1.7.0) : ISO, URL, propriétés VMware/OVF, clé USB / CD — une seule fois
    try:
        from . import firstconfig
        firstconfig.run(_call_cfg)
    except Exception as e:
        print(f'kstore : fichier de configuration : {e}', file=sys.stderr, flush=True)
    code = enroll_code()
    _issue(code, _pending_admin())
    if code:
        print(f'kstore : code d\'enrôlement {code}', flush=True)


def self_update(new: str, prev: str):
    def ver():
        return subprocess.run(['dpkg-query', '-W', '-f', '${Version}', 'kstore'], capture_output=True, text=True).stdout
    target = subprocess.run(['dpkg-deb', '-f', new, 'Version'], capture_output=True, text=True, check=True).stdout.strip()
    state_f = '/var/lib/kstore-agent/selfupdate.json'
    st = json.load(open(state_f)) if os.path.exists(state_f) else {}
    print(f'mise à jour kstore {ver()} → {target}', flush=True)
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
    r = subprocess.run(['apt-get', 'install', '-y', '--allow-downgrades', new], env=env)
    ok = r.returncode == 0 and ver() == target and _healthy(target)
    if ok:
        st.update(state='done', ended=int(time.time()), result=f'kstore {target} installé et contrôlé')
        print(st['result'], flush=True)
    else:
        print('échec de la mise à jour : retour à la version précédente', flush=True)
        if prev and os.path.exists(prev):
            subprocess.run(['apt-get', 'install', '-y', '--allow-downgrades', prev], env=env)
        back = ver()
        if os.path.dirname(os.path.abspath(new)) == '/var/lib/kstore-agent/debs' and back != target:
            os.unlink(new)            # paquet en échec : retiré des versions conservées pour retour arrière
        st.update(state='rolled_back', ended=int(time.time()), result=f'échec ; version {back} rétablie',
                  healthy_after_rollback=_healthy(back))
        print(st['result'], flush=True)
    with open(state_f, 'w') as f:
        json.dump(st, f)
    if not ok:
        sys.exit(1)


def _healthy(version: str, wait: int = 90) -> bool:
    ctx = ssl._create_unverified_context()  # contrôle local de l'API (certificat autosigné possible)
    t0 = time.time()
    while time.time() - t0 < wait:
        try:
            with urllib.request.urlopen('https://127.0.0.1/api/health', context=ctx, timeout=5) as r:
                h = json.load(r)
            if h.get('version') == version and h.get('agent') == 'ok':
                print(f'contrôle : API {h["version"]} et moteur joignables', flush=True)
                return True
        except Exception:
            pass
        time.sleep(2)
    print('contrôle : API ou moteur injoignable après installation', flush=True)
    return False


def seal(poweroff: bool):
    import glob
    import shutil
    subprocess.run(['systemctl', 'stop', 'kstore-api.service', 'kstore-firstboot.service', 'kstore-agent.service'],
                   check=False)
    retirer = [f'{VAR}/kstore.db', f'{VAR}/kstore.db-wal', f'{VAR}/kstore.db-shm', f'{VAR}/secrets', f'{VAR}/updates',
               '/etc/kstore/tls', '/etc/kstore/secrets', '/var/lib/kstore-agent/applied.json',
               '/var/lib/kstore-agent/iscsi-chap.json', '/var/lib/kstore-agent/selfupdate.json',
               '/var/lib/kstore-agent/net-last-rollback.json', '/etc/issue.d/kstore.issue', '/var/lib/dbus/machine-id',
               '/etc/kstore/alertes', '/var/lib/kstore-agent/alertes',
               # réplication hors site (1.7.0) : clés SSH de la machine, appairages et jetons propres à chaque copie
               '/etc/kstore/repl', '/var/lib/kstore-agent/repl', '/var/lib/kstore-agent/maintenance.json',
               # fichier de configuration du premier démarrage (1.7.0) : relu par chaque copie de l'OVA
               f'{VAR}/config-firstboot.json', '/etc/kstore/install-config.yaml', '/etc/kstore/install-config.pass',
               # intégration vCenter : origines des vCenter de la machine de construction
               '/etc/kstore/vsphere.json']
    retirer += glob.glob('/etc/ssh/ssh_host_*') + glob.glob('/home/*/.ssh/authorized_keys') + \
        glob.glob('/root/.ssh/authorized_keys') + glob.glob('/var/lib/kstore-agent/netplan-avant*')
    for p in retirer:
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, ignore_errors=True)
        elif os.path.lexists(p):
            os.unlink(p)
        print('retiré :', p)
    # comptes de console : mot de passe verrouillé ; diagnostic root par l'accès SSH de maintenance (clé publique +
    # mot de passe sudo déposés par l'administrateur, page Accès & sécurité) ; l'administration passe par l'interface web
    import pwd as _pwd
    for p in _pwd.getpwall():
        if p.pw_uid >= 1000 and p.pw_dir.startswith('/home/'):
            subprocess.run(['usermod', '-L', p.pw_name], check=False)
            print('mot de passe verrouillé :', p.pw_name)
    # sudo de kstore-ops limité à /usr/sbin/kstore-ctl (/etc/sudoers.d/kstore-ops, socle des appliances § 3.2) : la
    # machine de construction l'avait dans le groupe sudo (outillage du lab) ; chaque copie de l'OVA ne l'a plus
    if subprocess.run(['gpasswd', '-d', 'kstore-ops', 'sudo'], check=False, capture_output=True).returncode == 0:
        print('retiré du groupe sudo : kstore-ops (sudo limité à kstore-ctl)')
    open('/etc/machine-id', 'w').close()           # vide : systemd en génère un nouveau au démarrage
    if shutil.which('cloud-init'):                # absent d'une installation Debian (preseed)
        subprocess.run(['cloud-init', 'clean', '--logs', '--seed'], check=False)
    # historiques et journaux de la machine modèle (adresses du réseau de construction, commandes tapées) : une OVA
    # diffusée ne doit rien en garder (1.6.1)
    traces = ['/var/log/installer', '/var/log/kstore-postinstall.log', '/root/.bash_history', '/root/.lesshst',
              '/root/.ssh/known_hosts', '/root/.wget-hsts',
              # 1.7.0 : réseau de la machine de construction (DNS du DHCP d'installation) ; 01-installation.yaml
              # (DHCP sur toutes les cartes en*) et systemd-resolved suffisent à la copie importée
              '/etc/netplan/00-installer-config.yaml', '/etc/.resolv.conf.systemd-resolved.bak']
    traces += glob.glob('/home/*/.bash_history') + glob.glob('/home/*/.lesshst') + glob.glob('/home/*/.ssh/known_hosts') \
        + glob.glob('/var/lib/dhcp/*.lease*') + glob.glob('/var/lib/systemd/network/*')
    subprocess.run(['systemctl', 'stop', 'rsyslog.service', 'syslog.socket'], check=False)
    for p in traces:
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p, ignore_errors=True)
        elif os.path.lexists(p):
            os.unlink(p)
    for racine, dossiers, fichiers in os.walk('/var/log'):
        dossiers[:] = [d for d in dossiers if d != 'journal']   # journal systemd : journalctl ci-dessous
        for f in fichiers:
            p = os.path.join(racine, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            if re.search(r'\.(gz|xz|old|\d+)$', f):
                os.unlink(p)
            else:
                open(p, 'w').close()                   # vidé, droits et propriétaire conservés
    print('journaux et historiques vidés')
    subprocess.run(['journalctl', '--rotate'], check=False)
    subprocess.run(['journalctl', '--vacuum-time=1s'], check=False)
    subprocess.run(['apt-get', 'clean'], check=False)
    subprocess.run(['fstrim', '-av'], check=False)
    print('modèle scellé : secrets et identités régénérés au premier démarrage de chaque copie')
    if poweroff:
        subprocess.run(['systemctl', 'poweroff'], check=False)


def reset_admin():
    c = sqlite3.connect(DB)
    c.execute('DELETE FROM local_admin')
    c.commit()
    c.close()
    c = sqlite3.connect(DB)
    c.execute("DELETE FROM setting WHERE key='pending-admin' OR key LIKE 'totp-off:%'")
    c.commit()
    c.close()
    code = enroll_code(force=True)
    _issue(code)
    print(f'compte admin local supprimé ; nouveau code d\'enrôlement : {code}')


def main(argv=None):
    a = argv or sys.argv[1:]
    if not a:
        print(__doc__)
        return 2
    if os.geteuid() != 0:
        raise SystemExit('kstore-ctl : root requis')
    cmd = a[0]
    if cmd == 'firstboot':
        firstboot()
    elif cmd == 'enroll-code':
        code = enroll_code(force='--new' in a)
        _issue(code, _pending_admin())
        print(code or 'un compte admin local existe déjà (kstore-ctl reset-admin pour le réinitialiser)')
    elif cmd == 'reset-admin':
        reset_admin()
    elif cmd == 'snapshot-run' and len(a) == 2:
        print(call('snapshot.run', {'policy': a[1]}, actor=f'minuterie {a[1]}'))
    elif cmd == 'job-run' and len(a) == 2:
        print(call('job.run', {'name': a[1]}, actor=f'minuterie {a[1]}'))
    elif cmd == 'alerts-report':
        print(json.dumps(call('alerts.report_timer', actor='minuterie kstore-rapport'), ensure_ascii=False, default=str))
    elif cmd in ('repl-run', 'repl-restore') and len(a) == (2 if cmd == 'repl-run' else 4):
        from .agent import repl
        from .agent.sysrun import set_logger
        set_logger(lambda m: print(m, flush=True))
        r = repl.run_job(a[1]) if cmd == 'repl-run' else repl.restaurer(a[1], a[2], a[3])
        print(json.dumps(r, ensure_ascii=False))
    elif cmd == 'recycle-purge':
        print(json.dumps(call('recycle.purge', actor='minuterie corbeille'), ensure_ascii=False))
    elif cmd == 'nvmet-restore':
        from .agent import block
        block.nvme_restore()
    elif cmd == 'self-update' and len(a) == 3:
        self_update(a[1], a[2])
    elif cmd == 'seal':
        seal('--poweroff' in a)
    elif cmd.startswith('usb-'):
        return _usb(a)
    elif cmd == 'call' and len(a) >= 2:
        print(json.dumps(call(a[1], json.loads(a[2]) if len(a) > 2 else {}), indent=1, ensure_ascii=False,
                         default=str))
    else:
        print(__doc__)
        return 2
    return 0


def _usb(a: list[str]) -> int:
    from . import usbsys
    cmd = a[0]
    if cmd == 'usb-integrer':
        usbsys.integrer(a[1] if len(a) > 1 else '/')
        return 0
    if not usbsys.actif():
        print('kstore n\'a pas démarré sur une clé USB kstore (paramètre noyau boot=kstore absent)', file=sys.stderr)
        return 0 if cmd in ('usb-persist', 'usb-bootok', 'usb-echec-essai') else 1
    if cmd == 'usb-persist':
        usbsys.persist_daemon()
    elif cmd == 'usb-bootok':
        usbsys.bootok()
    elif cmd == 'usb-echec-essai':
        usbsys.echec_essai()
    elif cmd == 'usb-save':
        r = usbsys.demander_enregistrement()
        print(json.dumps(r, ensure_ascii=False) if r else 'configuration inchangée : rien écrit sur la clé')
    elif cmd == 'usb-etat':
        print(json.dumps(usbsys.etat(), indent=1, ensure_ascii=False, default=str))
    elif cmd == 'usb-update' and len(a) == 2:
        usbsys.mise_a_jour_kstore(a[1])
    elif cmd == 'usb-basculer' and len(a) == 2:
        print(json.dumps(usbsys.basculer(a[1]), ensure_ascii=False))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
