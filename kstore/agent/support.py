"""Paquet de logs de support : archive .tar.gz des journaux et de l'état de la machine, sans aucun secret.

Contenu : journaux systemd des services kstore et de stockage (7 jours), noyau, état (stockage, réseau, HA, partages,
cibles), versions de paquets, état appliqué, journal d'audit. Chaque fichier passe par masquer() : toutes les valeurs
secrètes connues de la machine (secrets du moteur et de l'API, clé et secret DRBD de la HA, valeurs sensibles des
fichiers de configuration) sont remplacées littéralement, puis les motifs « mot de passe / secret / jeton = … »
restants sont masqués. Les fichiers qui ne contiennent que des secrets (clés, tdb Samba, blob de jonction AD) ne sont
jamais lus.

En haute disponibilité, pair=True ajoute le paquet du partenaire (demandé par kstore-ha sur le canal signé du
cluster) sous pair/ dans l'archive.
"""
from __future__ import annotations

import base64
import glob
import io
import json
import os
import re
import socket
import sqlite3
import tarfile
import time

from .plan import PlanError
from .sysrun import log, read, run

DIR = '/var/lib/kstore/support'          # lu et effacé par l'API (utilisateur kstore) après téléchargement
GARDE = 3600
MASQUE = '«masqué»'
UNITES = ['kstore-agent', 'kstore-api', 'kstore-ha', 'kstore-witness', 'kstore-drbd-arret', 'kstore-firstboot',
          'kstore-firewall', 'kstore-nvmet', 'kstore-sshkeys', 'drbd', 'smbd', 'nmbd', 'winbind', 'nfs-server',
          'nfs-mountd', 'rpc-statd', 'rpcbind', 'rtslib-fb-targetctl', 'chrony', 'rsyslog', 'systemd-networkd',
          'systemd-resolved', 'ssh', 'smartmontools', 'mdmonitor', 'lvm2-monitor', 'zfs-import-cache', 'zfs-mount',
          'zfs-zed', 'kstore-snapshot@*']
COMMANDES = {
    'systeme/uname.txt': ['uname', '-a'],
    'systeme/uptime.txt': ['uptime'],
    'systeme/memoire.txt': ['free', '-m'],
    'systeme/df.txt': ['df', '-hT'],
    'systeme/services-en-echec.txt': ['systemctl', '--failed', '--no-pager'],
    'systeme/services.txt': ['systemctl', 'list-units', '--type=service', '--all', '--no-pager'],
    'systeme/paquets.txt': ['dpkg-query', '-W', '-f', '${Package} ${Version} ${db:Status-Abbrev}\n'],
    'systeme/apt-retenus.txt': ['apt-mark', 'showhold'],
    'systeme/dmesg.txt': ['dmesg', '-T'],
    'systeme/heure.txt': ['timedatectl', 'status'],
    'systeme/chrony.txt': ['chronyc', 'tracking'],
    'stockage/lsblk.txt': ['lsblk', '-o', 'NAME,KNAME,TYPE,SIZE,FSTYPE,MOUNTPOINTS,MODEL,SERIAL,WWN,ROTA,TRAN'],
    'stockage/blkid.txt': ['blkid'],
    'stockage/pvs.txt': ['pvs', '-a', '-o', '+pv_uuid'],
    'stockage/vgs.txt': ['vgs', '-o', '+vg_uuid,vg_tags'],
    'stockage/lvs.txt': ['lvs', '-a', '-o', '+lv_uuid,lv_tags,devices'],
    'stockage/mdstat.txt': ['cat', '/proc/mdstat'],
    'stockage/zpool-status.txt': ['zpool', 'status', '-v'],
    'stockage/zfs-list.txt': ['zfs', 'list', '-t', 'all'],
    'stockage/montages.txt': ['findmnt', '-l'],
    'ha/drbd-proc.txt': ['cat', '/proc/drbd'],
    'ha/drbdadm-status.txt': ['drbdadm', 'status'],
    'reseau/ip-addr.txt': ['ip', '-d', 'addr'],
    'reseau/ip-route.txt': ['ip', 'route', 'show', 'table', 'all'],
    'reseau/ip6-route.txt': ['ip', '-6', 'route'],
    'reseau/ip-link-stats.txt': ['ip', '-s', 'link'],
    'reseau/ecoute.txt': ['ss', '-tulpn'],
    'reseau/resolution.txt': ['resolvectl', 'status'],
    'reseau/nftables.txt': ['nft', 'list', 'ruleset'],
    'reseau/bonding.txt': ['sh', '-c', 'for f in /proc/net/bonding/*; do echo "== $f"; cat "$f"; done'],
    'partages/exportfs.txt': ['exportfs', '-v'],
    'partages/testparm.txt': ['testparm', '-s', '--suppress-prompt'],
    'partages/smbstatus.txt': ['smbstatus', '-b'],
    'partages/wbinfo.txt': ['sh', '-c', 'wbinfo -t; wbinfo --online-status'],
    'bloc/targetcli.txt': ['targetcli', 'ls'],
    'bloc/nvmet.txt': ['sh', '-c', 'find /sys/kernel/config/nvmet -maxdepth 4 | sort'],
}
FICHIERS = {     # copiés (masqués) : configurations sans secret en propre
    'kstore/etat-applique.json': '/var/lib/kstore-agent/applied.json',
    'kstore/reseau.json': '/var/lib/kstore-agent/network.json',
    'kstore/ha.json': '/etc/kstore/ha.json',
    'kstore/ha-etat.json': '/var/lib/kstore-agent/ha-state.json',
    'kstore/temoin.json': '/etc/kstore/witness.json',
    'kstore/annuaire.json': '/etc/kstore/directory.json',
    'config/smb.conf': '/etc/samba/smb.conf',
    'config/exports': '/etc/exports',
    'config/krb5.conf': '/etc/krb5.conf',
    'config/netplan.yaml': '/etc/netplan/90-kstore.yaml',
    'config/rsyslog-distant.conf': '/etc/rsyslog.d/60-kstore-distant.conf',
    'config/chrony.conf': '/etc/chrony/chrony.conf',
}
CLE_SENSIBLE = re.compile(r'(?i)(pass(?:word|wd|phrase)?|secret|token|jeton|key|cl[eé]|totp|cookie|credential|'
                          r'private|bind_pw|client_secret)')
MOTIFS = [      # deux groupes chacun : ce qui précède la valeur, ce qui la suit (la valeur est remplacée)
    re.compile(r'(?i)(shared-secret\s+")[^"]*(")'),                                     # DRBD
    re.compile(r'(?i)("[a-z_-]*(?:pass(?:word|wd)?|secret|token|jeton|totp|key|cle)[a-z_-]*"\s*:\s*")[^"]*(")'),
    re.compile(r'(?i)(\b[a-z_.-]*(?:pass(?:word|wd)|secret|token|totp|api[_-]?key)\s*[=:]\s*)[^\s,;]+()'),
    re.compile(r'(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)'),
    re.compile(r'(?i)(Authorization:\s*Bearer\s+)\S+()'),
]


def _valeurs_secretes() -> list[str]:
    """Toutes les valeurs secrètes présentes sur la machine (remplacées littéralement dans chaque fichier)."""
    vals: set[str] = set()

    def ajoute(v):
        if isinstance(v, str):
            v = v.strip()
            if len(v) >= 6:
                vals.add(v)
    for d in ('/etc/kstore/secrets', '/var/lib/kstore/secrets'):
        for f in glob.glob(os.path.join(d, '*')):
            try:
                with open(f, encoding='utf-8', errors='replace') as fh:
                    contenu = fh.read()
            except OSError:
                continue
            ajoute(contenu)
            for ligne in contenu.splitlines():
                ajoute(ligne)
    for f in ('/etc/kstore/ha.key',):
        ajoute(read(f) or '')

    def parcours(o, cle=''):
        if isinstance(o, dict):
            for k, v in o.items():
                parcours(v, str(k))
        elif isinstance(o, list):
            for v in o:
                parcours(v, cle)
        elif isinstance(o, str) and CLE_SENSIBLE.search(cle):
            ajoute(o)
    for f in glob.glob('/etc/kstore/*.json'):
        try:
            parcours(json.loads(read(f) or 'null'))
        except ValueError:
            pass
    for f in ('/etc/kstore/api.env',):
        for ligne in (read(f) or '').splitlines():
            if '=' in ligne:
                k, v = ligne.split('=', 1)
                if CLE_SENSIBLE.search(k):
                    ajoute(v.strip().strip('\'"'))
    for f in glob.glob('/etc/drbd.d/*.res'):
        for m in re.finditer(r'shared-secret\s+"([^"]+)"', read(f) or ''):
            ajoute(m.group(1))
    return sorted(vals, key=len, reverse=True)


def masquer(texte: str, secrets: list[str]) -> str:
    for v in secrets:
        if v in texte:
            texte = texte.replace(v, MASQUE)
    for m in MOTIFS:
        texte = m.sub(lambda x: x.group(1) + MASQUE + x.group(2), texte)
    return texte


def _cmd(argv: list[str]) -> str:
    try:
        p = run(argv, check=False, quiet=True, timeout=120)
        return f'$ {" ".join(argv)}\n(code {p.returncode})\n{p.stdout}{p.stderr}'
    except FileNotFoundError:
        return f'$ {" ".join(argv)}\n(commande absente)\n'
    except Exception as e:
        return f'$ {" ".join(argv)}\n(erreur : {e})\n'


def _audit() -> str:
    db = '/var/lib/kstore/kstore.db'
    if not os.path.exists(db):
        return 'base de l\'API absente\n'
    try:
        con = sqlite3.connect(f'file:{db}?mode=ro', uri=True, timeout=10)
        con.row_factory = sqlite3.Row
        rows = [dict(r) for r in con.execute('SELECT * FROM audit_event ORDER BY id DESC LIMIT 5000')]
        con.close()
        return json.dumps(list(reversed(rows)), ensure_ascii=False, indent=1, default=str)
    except sqlite3.Error as e:
        return f'lecture du journal d\'audit impossible : {e}\n'


def _ajoute(tar: tarfile.TarFile, nom: str, donnees: bytes):
    ti = tarfile.TarInfo(nom)
    ti.size, ti.mtime, ti.mode = len(donnees), int(time.time()), 0o600
    tar.addfile(ti, io.BytesIO(donnees))


def _construire(pair: bool) -> tuple[str, bytes]:
    hote = socket.gethostname()
    stamp = time.strftime('%Y%m%d-%H%M%S')
    racine = f'kstore-support-{hote}-{stamp}'
    secrets = _valeurs_secretes()
    buf = io.BytesIO()
    contenu: list[str] = []
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        def ecrire(chemin: str, texte: str):
            _ajoute(tar, f'{racine}/{chemin}', masquer(texte, secrets).encode('utf-8', errors='replace'))
            contenu.append(chemin)
        log('journaux systemd (7 jours)')
        for u in UNITES:
            p = run(['journalctl', '--no-pager', '-o', 'short-iso-precise', '--since', '-7days', '-n', '50000',
                     '-u', u if u.endswith('*') else u + '.service'], check=False, quiet=True, timeout=180)
            if p.stdout.strip() and '-- No entries --' not in p.stdout:
                ecrire(f'journaux/{u.rstrip("@*").rstrip("@")}.log', p.stdout)
        ecrire('journaux/noyau-demarrage.log', run(['journalctl', '--no-pager', '-k', '-b', '-o', 'short-iso-precise'],
                                                   check=False, quiet=True, timeout=180).stdout)
        ecrire('journaux/avertissements-7j.log', run(['journalctl', '--no-pager', '-p', 'warning', '--since', '-7days',
                                                      '-o', 'short-iso-precise', '-n', '50000'],
                                                     check=False, quiet=True, timeout=180).stdout)
        ecrire('journaux/audit-kstore.json', _audit())
        log('état de la machine')
        for chemin, argv in COMMANDES.items():
            ecrire(chemin, _cmd(argv))
        for chemin, src in FICHIERS.items():
            t = read(src)
            if t is not None:
                ecrire(chemin, t)
        try:
            from . import ha
            ecrire('ha/statut.json', json.dumps(ha.status(), ensure_ascii=False, indent=1, default=str))
        except Exception as e:
            ecrire('ha/statut.json', f'indisponible : {e}\n')
        if pair:
            log('paquet du partenaire (canal du cluster)')
            try:
                r = _paquet_pair()
                for x in (r if isinstance(r, list) else [r]):      # 3 nœuds : les paquets des deux autres nœuds
                    _ajoute(tar, f'{racine}/pair/{x["name"]}', base64.b64decode(x['b64']))
                    contenu.append(f'pair/{x["name"]}')
            except Exception as e:
                ecrire('pair/ERREUR.txt', f'paquet du partenaire indisponible : {e}\n')
        lisez = (f'Paquet de support kstore — {hote} — {time.strftime("%Y-%m-%d %H:%M:%S %Z")}\n'
                 'Secrets masqués (valeurs remplacées par «masqué»). Fichiers :\n' + '\n'.join(sorted(contenu)) + '\n')
        _ajoute(tar, f'{racine}/LISEZMOI.txt', lisez.encode())
    return racine + '.tar.gz', buf.getvalue()


def _paquet_pair() -> dict:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(600)
    try:
        s.connect('/run/kstore-ha/ctl.sock')
        s.sendall((json.dumps({'op': 'support_pair', 'args': {}}) + '\n').encode())
        m = json.loads(s.makefile('rb').readline(256 << 20))
    finally:
        s.close()
    if not m.get('ok'):
        raise RuntimeError(m.get('error') or 'refusé')
    return m['result']


def _menage():
    os.makedirs(DIR, exist_ok=True)
    for f in glob.glob(os.path.join(DIR, '*.tar.gz')):
        try:
            if time.time() - os.path.getmtime(f) > GARDE:
                os.unlink(f)
        except OSError:
            pass


def bundle(pair: bool = False, inline: bool = False) -> dict:
    """inline : l'archive est rendue en base64 (demande du partenaire HA), sinon écrite pour l'API."""
    if pair and not os.path.exists('/etc/kstore/ha.json'):
        raise PlanError('ce kstore n\'est pas dans un cluster haute disponibilité : pas de partenaire à inclure')
    nom, donnees = _construire(pair and not inline)
    if inline:
        return {'name': nom, 'b64': base64.b64encode(donnees).decode(), 'size': len(donnees)}
    import grp
    import pwd
    _menage()
    chemin = os.path.join(DIR, nom)
    fd = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(donnees)
    try:
        os.chown(chemin, pwd.getpwnam('kstore').pw_uid, grp.getgrnam('kstore').gr_gid)
        os.chown(DIR, pwd.getpwnam('kstore').pw_uid, grp.getgrnam('kstore').gr_gid)
        os.chmod(DIR, 0o750)
    except KeyError:
        pass
    return {'name': nom, 'path': chemin, 'size': len(donnees)}
