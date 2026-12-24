"""repl-serve : commande forcée des sources de réplication sur un kstore qui reçoit (kstore/agent/repl.py).

Lancée par le service SSH dédié (kstore-repl-sshd) pour le compte kstore-repl, via
« sudo -n /usr/libexec/kstore/repl-serve <source> » (règle sudo limitée à cette commande, /etc/sudoers.d/kstore-repl) ;
la commande demandée par la source est dans SSH_ORIGINAL_COMMAND. Liste fermée :
  info                                  nom, capacités (ZFS, dossiers)
  list <volume>                         copie reçue : type, versions, jeton de reprise ZFS
  zfs-recv <volume> full|incr|resume    flux zfs send sur l'entrée standard → <pool>/kstore-repl/<source>/<volume>
  zfs-prune <volume> <garder>           rétention des versions ZFS reçues
  files-commit <volume> <version> <garder>   .partiel → version datée, rétention
  rsync --server …                      chemins files/<volume>/… (lecture/écriture) ou zfs/<volume>/… (lecture
                                        seule), confinés par rrsync à la source (aucun accès aux autres sources)
Chaque source ne voit que ses propres copies. Toute autre commande est refusée.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import syslog
import time

from .agent import engine, repl

VOL = r'^[a-z][a-z0-9-]{0,30}$'


def die(msg: str, code: int = 1):
    syslog.syslog(syslog.LOG_WARNING, f'refusé : {msg}')
    print(f'kstore repl-serve : {msg}', file=sys.stderr)
    sys.exit(code)


def _zfs(*args, check=True, **kw):
    p = subprocess.run(['zfs', *args], capture_output=True, text=True, **kw)
    if check and p.returncode != 0:
        die(f'zfs {args[0]} : {(p.stderr or p.stdout).strip()[-300:]}')
    return p


def _existe(ds: str) -> bool:
    return _zfs('list', '-H', '-o', 'name', ds, check=False).returncode == 0


def _snaps(ds: str) -> list[dict]:
    p = _zfs('list', '-H', '-p', '-t', 'snapshot', '-o', 'name,creation,used', '-s', 'createtxg', '-d', '1', ds,
             check=False)
    out = []
    for l in p.stdout.splitlines():
        n, cr, used = l.split('\t')
        out.append({'name': n.split('@', 1)[1], 'date': int(cr), 'used': int(used)})
    return out


def main(argv=None) -> int:
    a = argv if argv is not None else sys.argv[1:]
    syslog.openlog('kstore-repl-serve', syslog.LOG_PID, syslog.LOG_DAEMON)
    if len(a) != 1 or not re.fullmatch(repl.NOM_HOTE, a[0]):
        die('source absente')
    source = a[0]
    if source not in repl.sources():
        die(f'source {source} non appairée')
    cmd = os.environ.get('SSH_ORIGINAL_COMMAND', '')
    if len(cmd) > 8000 or '\n' in cmd:
        die('commande refusée')
    syslog.syslog(syslog.LOG_INFO, f'{source} : {cmd[:200]}')
    desired = engine.applied()
    rv = desired.repl_recv
    if not rv:
        die('réception des réplications désactivée')
    base_zfs = f'{rv.zpool}/{repl.RECU_ZFS}/{source}' if rv.zpool else None
    dossier = repl.recv_dossier(desired)
    base_dir = f'{dossier}/{source}' if dossier else None
    m = cmd.split()
    if not m:
        die('commande vide')
    if m[0] == 'rsync':
        return _rsync(cmd, source, base_zfs, base_dir)
    if m[0] not in ('info', 'list', 'zfs-recv', 'zfs-prune', 'files-commit'):
        die(f'commande inconnue : {m[0][:40]}')
    for x in m[1:]:
        if not re.fullmatch(r'[A-Za-z0-9._-]{1,80}', x):
            die('argument refusé')
    if m[0] == 'info' and len(m) == 1:
        print(json.dumps({'node': socket.gethostname(), 'zfs': bool(base_zfs), 'files': bool(base_dir)}))
        return 0
    if len(m) < 2 or not re.fullmatch(VOL, m[1]):
        die('volume invalide')
    vol = m[1]
    ds = f'{base_zfs}/{vol}' if base_zfs else None
    if m[0] == 'list' and len(m) == 2:
        if ds and _existe(ds):
            tok = _zfs('get', '-H', '-o', 'value', 'receive_resume_token', ds, check=False).stdout.strip()
            print(json.dumps({'kind': 'zfs', 'versions': _snaps(ds), 'token': None if tok in ('', '-') else tok}))
        elif base_dir and os.path.isdir(f'{base_dir}/{vol}'):
            d = f'{base_dir}/{vol}'
            vs = sorted(x for x in os.listdir(d) if re.fullmatch(repl.VERSION, x))
            print(json.dumps({'kind': 'files', 'versions': [{'name': x, 'date': int(os.lstat(f'{d}/{x}').st_mtime)}
                                                            for x in vs],
                              'partiel': os.path.isdir(f'{d}/.partiel'), 'token': None}))
        else:
            print(json.dumps({'kind': 'none', 'versions': [], 'token': None}))
        return 0
    if m[0] == 'zfs-recv' and len(m) == 3 and m[2] in ('full', 'incr', 'resume'):
        if not ds:
            die('ce kstore ne reçoit pas de copies ZFS (aucun pool de réception)')
        if not _existe(base_zfs):
            _zfs('create', '-p', '-o', 'canmount=off', base_zfs)
        if m[2] == 'full' and _existe(ds):
            tok = _zfs('get', '-H', '-o', 'value', 'receive_resume_token', ds, check=False).stdout.strip()
            if tok in ('', '-'):
                # pas de snapshot commun : l'ancienne copie est mise de côté, jamais détruite
                ancien = f'{ds}-ancien-{time.strftime("%Y%m%d%H%M%S", time.gmtime())}'
                _zfs('rename', ds, ancien)
                syslog.syslog(syslog.LOG_NOTICE, f'{source} : copie {ds} sans base commune renommée {ancien}')
        argv = ['zfs', 'receive', '-s', '-u']
        argv += {'full': ['-o', 'readonly=on'], 'incr': ['-F'], 'resume': []}[m[2]]
        p = subprocess.run(argv + [ds], stdin=sys.stdin.buffer, capture_output=True)
        if p.returncode != 0:
            die(f'zfs receive : {p.stderr.decode(errors="replace").strip()[-300:]}')
        _zfs('mount', ds, check=False)          # versions lisibles (.zfs/snapshot) pour les restaurations
        return 0
    if m[0] == 'zfs-prune' and len(m) == 3 and m[2].isdigit():
        if not ds or not _existe(ds):
            die('copie ZFS absente')
        garder = max(1, int(m[2]))
        s = _snaps(ds)
        for x in s[:-garder]:
            _zfs('destroy', f'{ds}@{x["name"]}', check=False)
        return 0
    if m[0] == 'files-commit' and len(m) == 4 and re.fullmatch(repl.VERSION, m[2]) and m[3].isdigit():
        if not base_dir:
            die('ce kstore ne reçoit pas de copies de volumes LVM (aucun volume de réception)')
        d = f'{base_dir}/{vol}'
        if not os.path.isdir(f'{d}/.partiel') or os.path.islink(f'{d}/.partiel'):
            die('aucun transfert à valider')
        if os.path.exists(f'{d}/{m[2]}'):
            die(f'version {m[2]} déjà présente')
        os.rename(f'{d}/.partiel', f'{d}/{m[2]}')
        vs = sorted(x for x in os.listdir(d) if re.fullmatch(repl.VERSION, x))
        for x in vs[:-max(1, int(m[3]))]:
            shutil.rmtree(f'{d}/{x}')
        return 0
    die(f'commande inconnue : {m[0]}')


def _rsync(cmd: str, source: str, base_zfs: str | None, base_dir: str | None) -> int:
    try:
        t = shlex.split(cmd)
    except ValueError:
        die('commande rsync illisible')
    if len(t) < 4 or t[0] != 'rsync' or t[1] != '--server':
        die('rsync : mode serveur attendu')
    chemin = t[-1]
    parts = chemin.split('/', 2)
    if len(parts) < 3 or parts[0] not in ('files', 'zfs') or not re.fullmatch(VOL, parts[1]):
        die('rsync : chemin files/<volume>/… ou zfs/<volume>/… attendu')
    genre, vol, reste = parts
    lecture = '--sender' in t
    if genre == 'zfs':
        if not base_zfs or not lecture:
            die('rsync zfs : lecture seule, sur un kstore qui reçoit des copies ZFS')
        ds = f'{base_zfs}/{vol}'
        if not _existe(ds):
            die('copie ZFS absente')
        _zfs('mount', ds, check=False)
        racine = f'{repl.RECU_MNT}/{source}'
    else:
        if not base_dir:
            die('ce kstore ne reçoit pas de copies de dossiers')
        racine = base_dir
        os.makedirs(f'{racine}/{vol}', mode=0o700, exist_ok=True)
    # rrsync (paquet rsync) confine le serveur rsync à la racine de cette source : options filtrées, chemins
    # ramenés sous la racine, liens symboliques non suivis hors de l'arbre
    t[-1] = f'{vol}/{reste}'
    env = dict(os.environ, SSH_ORIGINAL_COMMAND=' '.join(shlex.quote(x) for x in t))
    os.execve('/usr/bin/rrsync', ['rrsync'] + (['-ro'] if genre == 'zfs' else []) + [racine], env)
    return 1


if __name__ == '__main__':
    sys.exit(main())
