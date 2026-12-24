"""Partages de fichiers : NFS (exports.d + exportfs) et SMB (globales générées + partages dans le registre Samba).

Chaque domaine s'applique comme une transaction : copie de l'existant, écriture, rechargement, contrôle, et
restauration de la copie si le contrôle échoue.
"""
from __future__ import annotations

import json
import os
import pwd
import grp
import uuid

from ..schema import SRV, AclEntry, DesiredState, SmbShare
from .plan import PlanError, Step, Unit
from .sysrun import CmdError, fault, log, read, run, systemctl, unit_props, write_atomic

EXPORTS = '/etc/exports.d/kstore.exports'
NFS_CONF = '/etc/nfs.conf.d/kstore.conf'
SMB_CONF = '/etc/samba/smb.conf'
DIRECTORY = '/etc/kstore/directory.json'
SNAPROOT = f'{SRV}/.snap'
RECYCLE_DIR = '.corbeille'


# --------------------------------------------------------------------------------------------- NFS
def _fsid(state: DesiredState, volume: str, subpath: str) -> str:
    """fsid stable par export : dérivé du nom du volume et du sous-chemin (stable après restauration)."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f'kstore-nfs:{volume}/{subpath}'))


def _path(state: DesiredState, volume: str, subpath: str) -> str:
    v = next(x for x in state.volumes if x.name == volume)
    return f'{v.mountpoint}/{subpath}'.rstrip('/') if subpath else v.mountpoint


def render_exports(state: DesiredState) -> str:
    lines = ['# Généré par kstore — modifié uniquement depuis l\'interface (sinon écart signalé).']
    for e in sorted(state.nfs_exports, key=lambda x: x.key):
        path = _path(state, e.volume, e.subpath)
        opts = []
        for c in e.clients:
            o = [c.access, 'sync', 'no_subtree_check', c.squash, f'sec={c.sec}', f'fsid={_fsid(state, e.volume, e.subpath)}']
            opts.append(f'{c.host}({",".join(o)})')
        lines.append(f'{path} {" ".join(opts)}')
    return '\n'.join(lines) + '\n'


def render_nfs_conf(state: DesiredState) -> str:
    g = state.nfs_globals
    v = set(g.versions)
    return ('# Généré par kstore\n[nfsd]\n'
            f'threads={g.threads}\n' + (f'host={g.listen}\n' if g.listen else '') +
            f'vers3={"y" if "3" in v else "n"}\nvers4={"y" if v & {"4.1", "4.2"} else "n"}\n'
            'vers4.0=n\n'
            f'vers4.1={"y" if "4.1" in v else "n"}\nvers4.2={"y" if "4.2" in v else "n"}\n'
            '[mountd]\nport=20048\n[statd]\nport=32765\noutgoing-port=32766\n[lockd]\nport=32803\nudp-port=32769\n')


def exportfs_state() -> dict[str, set[str]]:
    """exportfs -s : « chemin  client(options) » — seule sortie disponible, format stable et testé."""
    out: dict[str, set[str]] = {}
    p = run(['exportfs', '-s'], check=False, quiet=True)
    cur = None
    for line in p.stdout.splitlines():
        if not line.strip():
            continue
        if line[0] not in ' \t':
            parts = line.split()
            cur = parts[0]
            out.setdefault(cur, set())
            rest = parts[1:]
        else:
            rest = line.split()
        for r in rest:
            if cur and '(' in r:
                out[cur].add(r.split('(', 1)[0])
    return out


def plan_nfs(desired: DesiredState) -> list[Unit]:
    want = render_exports(desired)
    conf = render_nfs_conf(desired)
    have, have_conf = read(EXPORTS, ''), read(NFS_CONF, '')
    # nfs-server en échec alors qu'il y a des exports : au démarrage, le générateur nfs-server-generator (nfs.systemd(7))
    # fait dépendre nfs-server du montage de chaque chemin exporté ; un volume haute disponibilité pas encore monté
    # (copie DRBD Secondary au démarrage) le fait échouer. Il faut le relancer une fois le volume monté (banc
    # actif / actif 2026-12-20 : datastore B muet après le redémarrage brutal de 01a).
    nfs_off = any(sv.name == 'nfs' and not sv.enabled for sv in desired.services)
    relancer = bool(desired.nfs_exports) and not nfs_off and \
        unit_props('nfs-server.service').get('ActiveState') != 'active'
    if want == have and conf == have_conf and not relancer:
        return []
    old_lines = {l.split()[0]: l for l in (have or '').splitlines() if l and not l.startswith('#')}
    new_lines = {l.split()[0]: l for l in want.splitlines() if l and not l.startswith('#')}
    steps = []
    for p_, l in new_lines.items():
        if p_ not in old_lines:
            steps.append(Step('nfs.export.add', p_, '—', ' '.join(x.split('(')[0] for x in l.split()[1:])))
        elif old_lines[p_] != l:
            steps.append(Step('nfs.export.set', p_, 'modifié', ' '.join(x.split('(')[0] for x in l.split()[1:])))
    for p_ in old_lines:
        if p_ not in new_lines:
            steps.append(Step('nfs.export.remove', p_, 'exporté', '—'))
    if relancer:
        steps.append(Step('nfs.server.start', 'nfs-server', 'arrêté', 'actif'))
    if conf != have_conf:
        steps.append(Step('nfs.conf.set', NFS_CONF, 'modifié' if have_conf else '—',
                          'versions ' + ', '.join(desired.nfs_globals.versions)))

    def do():
        for e in desired.nfs_exports:
            os.makedirs(_path(desired, e.volume, e.subpath), exist_ok=True)
        write_atomic(EXPORTS, want)
        if conf != have_conf:
            write_atomic(NFS_CONF, conf)
            if unit_props('nfs-server.service').get('ActiveState') == 'active':
                systemctl('restart', 'nfs-server.service')
        if relancer:
            systemctl('reset-failed', 'nfs-server.service', check=False)
            systemctl('start', 'nfs-server.service')
        run(['exportfs', '-ra'])
        fault('nfs')

    def verify():
        st = exportfs_state()
        for e in desired.nfs_exports:
            p_ = _path(desired, e.volume, e.subpath)
            if unit_props('nfs-server.service').get('ActiveState') != 'active':
                return
            if p_ not in st or not {c.host for c in e.clients} <= st[p_]:
                raise RuntimeError(f'export {p_} absent de exportfs -s après application')

    def undo():
        if have:
            write_atomic(EXPORTS, have)
        elif os.path.exists(EXPORTS):
            os.unlink(EXPORTS)
        if conf != have_conf:
            if have_conf:
                write_atomic(NFS_CONF, have_conf)
            elif os.path.exists(NFS_CONF):
                os.unlink(NFS_CONF)
            if unit_props('nfs-server.service').get('ActiveState') == 'active':
                systemctl('restart', 'nfs-server.service', check=False)
        run(['exportfs', '-ra'], check=False)
    imp = 'redémarrage nfs-server (versions/threads)' if conf != have_conf else ''
    return [Unit('nfs', 'Exports NFS', steps, do, undo, verify, impact=imp)]


# --------------------------------------------------------------------------------------------- SMB
def directory() -> dict:
    return json.loads(read(DIRECTORY, '{"mode": "local"}'))


def render_smb_conf(state: DesiredState, d: dict | None = None) -> str:
    g = state.smb_globals
    d = d if d is not None else directory()
    proto = {'SMB2': 'SMB2_10', 'SMB3': 'SMB3_00'}[g.min_protocol]
    lines = ['# Généré par kstore — globales uniquement ; partages dans le registre Samba (net conf).',
             '[global]',
             f'   server string = {g.server_string}',
             f'   server min protocol = {proto}',
             f'   server smb encrypt = {g.smb_encrypt}',
             '   disable netbios = yes', '   smb ports = 445',
             '   registry shares = yes',
             '   map to guest = never', '   restrict anonymous = 2',
             '   load printers = no', '   printing = bsd', '   printcap name = /dev/null', '   disable spoolss = yes',
             '   log level = 1', '   logging = systemd',
             '   ea support = yes', '   vfs objects = acl_xattr',
             '   map acl inherit = yes', '   store dos attributes = yes',
             '   unix extensions = no']
    if g.interfaces:
        lines += [f'   interfaces = lo {" ".join(g.interfaces)}', '   bind interfaces only = yes']
    if d.get('mode') == 'ad':
        wg = d['workgroup']
        if d.get('netbios'):
            # haute disponibilité : compte machine commun au nom du cluster, secret partagé par les deux nœuds —
            # pas de rotation automatique (un nœud qui le changerait seul couperait l'autre)
            lines += [f'   netbios name = {d["netbios"]}', '   machine password timeout = 0']
        lines += ['   security = ads', f'   realm = {d["realm"].upper()}', f'   workgroup = {wg}',
                  '   kerberos method = secrets and keytab', '   winbind use default domain = no',
                  '   winbind enum users = no', '   winbind enum groups = no', '   winbind refresh tickets = yes',
                  '   winbind offline logon = no', '   template shell = /usr/sbin/nologin',
                  '   template homedir = /nonexistent',
                  '   idmap config * : backend = tdb', '   idmap config * : range = 3000000-3999999',
                  f'   idmap config {wg} : backend = rid', f'   idmap config {wg} : range = 100000-2999999',
                  '   passdb backend = tdbsam']
    else:
        lines += ['   security = user', '   server role = standalone server', f'   workgroup = {g.workgroup}',
                  '   passdb backend = tdbsam']
    return '\n'.join(lines) + '\n'


def _smb_principal(e: AclEntry) -> str:
    n = e.principal
    if e.kind == 'group':
        return f'@"{n}"' if ' ' in n else f'@{n}'
    return f'"{n}"' if ' ' in n else n


def share_params(state: DesiredState, s: SmbShare) -> list[tuple[str, str]]:
    v = next(x for x in state.volumes if x.name == s.volume)
    path = f'{v.mountpoint}/{s.subpath}'.rstrip('/') if s.subpath else v.mountpoint
    p = [('path', path), ('comment', s.comment), ('browseable', 'yes' if s.browseable else 'no'),
         ('read only', 'yes' if s.read_only else 'no'), ('guest ok', 'yes' if s.guest_ok else 'no'),
         ('access based share enum', 'yes' if s.abe else 'no'), ('inherit acls', 'yes'),
         ('map acl inherit', 'yes')]
    vfs = []
    if v.acl_master == 'smb':
        vfs.append('acl_xattr')
    if s.shadow_copy:
        vfs.append('shadow_copy2')
        # noms des snapshots kstore (storage.snap_stamp, UTC) : ZFS <pool>/<vol>@GMT-AAAA.MM.JJ-hh.mm.ss (lus dans
        # .zfs/snapshot, relatif au point de montage du volume) ; LVM fin : montés en lecture seule sous
        # /srv/kstore/.snap/<vol>/@GMT-… (chemin absolu). Partage sur un sous-dossier : shadow:snapsharepath = chemin
        # du partage dans le snapshot (incompatible avec shadow:basedir, d'où son absence, vfs_shadow_copy2(8)).
        if v.zpool:
            p += [('shadow:snapdir', '.zfs/snapshot'), ('shadow:format', 'GMT-%Y.%m.%d-%H.%M.%S')]
        else:
            p += [('shadow:snapdir', f'{SNAPROOT}/{v.name}'), ('shadow:format', '@GMT-%Y.%m.%d-%H.%M.%S')]
        p += [('shadow:sort', 'desc'), ('shadow:localtime', 'no')]
        if s.subpath:
            p.append(('shadow:snapsharepath', s.subpath))
    if s.recycle:
        vfs.append('recycle')
        # recycle:touch : date d'accès = date de suppression, lue par la purge quotidienne (recycle_purge) ;
        # .corbeille créée par kstore en 1777 sans ACL (_corbeille_racine), puis un dossier 0700 par utilisateur :
        # chacun ne voit que ses propres fichiers supprimés
        p += [('recycle:repository', f'{RECYCLE_DIR}/%U'), ('recycle:keeptree', 'yes'), ('recycle:versions', 'yes'),
              ('recycle:touch', 'yes'), ('recycle:directory_mode', '0700')]
        if s.recycle_exclude:
            p.append(('recycle:exclude', ','.join(s.recycle_exclude)))
        if s.recycle_exclude_dir:
            p.append(('recycle:exclude_dir', ','.join(s.recycle_exclude_dir)))
        if s.recycle_maxsize_mib:
            p.append(('recycle:maxsize', str(s.recycle_maxsize_mib << 20)))
    if s.audit:
        vfs.append('full_audit')
        p += [('full_audit:prefix', '%u|%I|%S'), ('full_audit:success', 'connect disconnect mkdirat renameat unlinkat'),
              ('full_audit:failure', 'connect'), ('full_audit:facility', 'local5'), ('full_audit:priority', 'notice')]
    p.append(('vfs objects', ' '.join(vfs) if vfs else ''))
    if s.acl:
        p.append(('valid users', ' '.join(_smb_principal(e) for e in s.acl)))
        rd = [_smb_principal(e) for e in s.acl if e.perm == 'read']
        wr = [_smb_principal(e) for e in s.acl if e.perm in ('full', 'change')]
        if rd:
            p.append(('read list', ' '.join(rd)))
        if wr and s.read_only:
            p.append(('write list', ' '.join(wr)))
    return [(k, val) for k, val in p if val != '' or k == 'vfs objects']


def share_path(state: DesiredState, s: SmbShare) -> str:
    v = next(x for x in state.volumes if x.name == s.volume)
    return f'{v.mountpoint}/{s.subpath}'.rstrip('/') if s.subpath else v.mountpoint


def _corbeille_racine(path: str):
    """Dossier .corbeille d'un partage : root, 1777 (chacun y crée son dossier, sans pouvoir toucher à celui des
    autres), sans ACL héritée de la racine du partage (sinon les groupes du partage verraient toutes les corbeilles)."""
    d = f'{path}/{RECYCLE_DIR}'
    if os.path.islink(d):
        raise PlanError(f'{d} : lien symbolique refusé')
    os.makedirs(d, exist_ok=True)
    st = os.lstat(d)
    if st.st_uid != 0 or (st.st_mode & 0o7777) != 0o1777 or current_acl(d).count(':') > 6:
        run(['setfacl', '-b', '-k', d], check=False)
        os.chown(d, 0, 0)
        os.chmod(d, 0o1777)


def recycle_purge(state: DesiredState, now: float | None = None) -> dict:
    """Purge quotidienne des corbeilles (minuterie kstore-recycle.timer) : fichiers supprimés depuis plus de
    recycle_days jours (date d'accès posée à la suppression par recycle:touch), puis dossiers vides. Jamais de
    lien suivi ; rien hors de <partage>/.corbeille."""
    import time as _t
    now = now or _t.time()
    out = {}
    for s in state.smb_shares:
        if not s.recycle or not s.recycle_days:
            continue
        racine = f'{share_path(state, s)}/{RECYCLE_DIR}'
        if not os.path.isdir(racine) or os.path.islink(racine):
            continue
        limite = now - s.recycle_days * 86400
        n = octets = 0
        for d, dirs, files in os.walk(racine, topdown=False):
            for f in files:
                p = os.path.join(d, f)
                try:
                    st = os.lstat(p)
                    if st.st_atime < limite:
                        os.unlink(p)
                        n += 1
                        octets += st.st_size
                except FileNotFoundError:
                    pass
            if d != racine and os.path.dirname(d) != racine:     # arborescence recréée par keeptree, vide
                try:
                    if not os.listdir(d):
                        os.rmdir(d)
                except OSError:
                    pass
            for x in dirs:      # liens symboliques vers des dossiers : listés dans dirs, jamais parcourus
                p = os.path.join(d, x)
                if os.path.islink(p) and os.lstat(p).st_atime < limite:
                    os.unlink(p)
        out[s.name] = {'fichiers': n, 'octets': octets, 'jours': s.recycle_days}
        if n:
            log(f'corbeille {s.name} : {n} fichier(s) de plus de {s.recycle_days} j purgé(s) ({octets} octets)')
    return out


def render_registry(state: DesiredState) -> str:
    out = []
    for s in sorted(state.smb_shares, key=lambda x: x.name.lower()):
        out.append(f'[{s.name}]')
        for k, v in share_params(state, s):
            out.append(f'\t{k} = {v}')
        out.append('')
    return '\n'.join(out)


def registry_dump() -> str:
    p = run(['net', 'conf', 'list'], check=False, quiet=True)
    return p.stdout if p.returncode == 0 else ''


def _parse_conf(text: str) -> dict[str, dict[str, str]]:
    out, cur = {}, None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(('#', ';')):
            continue
        if line.startswith('[') and line.endswith(']'):
            cur = line[1:-1]
            out[cur] = {}
        elif cur is not None and '=' in line:
            k, v = line.split('=', 1)
            out[cur][k.strip().lower()] = v.strip()
    return out


def _import_registry(text: str):
    """Remplace tout le registre par text (net conf import, après test à blanc -T)."""
    tmp = '/run/kstore/smb-registry.conf'
    write_atomic(tmp, text or '\n', 0o600)
    try:
        if text.strip():
            run(['net', 'conf', 'import', '-T', tmp], quiet=True)
            run(['net', 'conf', 'import', tmp])
        else:
            run(['net', 'conf', 'drop'], check=False)
    finally:
        os.unlink(tmp)


def _reload_smb():
    if unit_props('smbd.service').get('ActiveState') == 'active':
        run(['smbcontrol', 'smbd', 'reload-config'], check=False)


def _acl_spec(e: AclEntry) -> str:
    perm = 'rwx' if e.perm in ('full', 'change') else 'r-x'
    return f'{"g" if e.kind == "group" else "u"}:{e.principal}:{perm}'


def _resolve_principal(e: AclEntry, desired: DesiredState):
    if e.principal in ({g.name for g in desired.groups} if e.kind == 'group' else {u.name for u in desired.users}):
        return                         # créé par une unité précédente du même plan
    try:
        (grp.getgrnam if e.kind == 'group' else pwd.getpwnam)(e.principal)
    except KeyError:
        raise PlanError(f'principal {e.principal} introuvable (compte local ou groupe AD résolu par winbind)')


def current_acl(path: str) -> str:
    p = run(['getfacl', '-cp', path], check=False, quiet=True)
    return p.stdout if p.returncode == 0 else ''


def plan_smb(desired: DesiredState) -> list[Unit]:
    units = []
    conf = render_smb_conf(desired)
    have_conf = read(SMB_CONF, '')
    reg = render_registry(desired)
    have_reg = registry_dump()
    vols = {v.name: v for v in desired.volumes}
    for s in desired.smb_shares:
        for e in s.acl:
            _resolve_principal(e, desired)
    if conf != have_conf or _parse_conf(reg) != _parse_conf(have_reg):
        old, new = _parse_conf(have_reg), _parse_conf(reg)
        steps = []
        if conf != have_conf:
            steps.append(Step('smb.globals.set', SMB_CONF, 'modifié' if have_conf else '—', 'généré (testparm)'))
        for n in new:
            if n not in old:
                steps.append(Step('smb.share.add', n, '—', new[n].get('path', '')))
            elif old[n] != new[n]:
                diff = [k for k in new[n] if old[n].get(k) != new[n][k]] + [k for k in old[n] if k not in new[n]]
                steps.append(Step('smb.share.set', n, 'modifié', ', '.join(sorted(set(diff)))[:120]))
        for n in old:
            if n not in new:
                steps.append(Step('smb.share.remove', n, old[n].get('path', ''), '—'))
        restart = conf != have_conf and ('interfaces' in conf or 'security' in conf) and \
            _parse_conf(conf).get('global', {}).get('security') != _parse_conf(have_conf or '').get('global', {}).get('security')

        def do():
            for s in desired.smb_shares:
                v = vols[s.volume]
                os.makedirs(f'{v.mountpoint}/{s.subpath}'.rstrip('/') if s.subpath else v.mountpoint, exist_ok=True)
                if s.recycle:
                    _corbeille_racine(share_path(desired, s))
            if conf != have_conf:
                tmp = '/etc/samba/.smb.conf.kstore-new'
                write_atomic(tmp, conf)
                run(['testparm', '-s', '--suppress-prompt', tmp], quiet=True)
                os.replace(tmp, SMB_CONF)
            _import_registry(reg)
            if restart and unit_props('smbd.service').get('ActiveState') == 'active':
                systemctl('restart', 'smbd.service')
            else:
                _reload_smb()
            fault('smb')

        def verify():
            names = set(run(['net', 'conf', 'listshares'], quiet=True).stdout.split())
            want = {s.name for s in desired.smb_shares}
            if {n.lower() for n in names} != {n.lower() for n in want}:
                raise RuntimeError(f'registre Samba : {sorted(names)} au lieu de {sorted(want)}')
            run(['testparm', '-s', '--suppress-prompt'], quiet=True)

        def undo():
            if conf != have_conf:
                if have_conf:
                    write_atomic(SMB_CONF, have_conf)
            _import_registry(have_reg)
            _reload_smb()
        units.append(Unit('smb', 'Partages SMB', steps, do, undo, verify,
                          impact='redémarrage smbd (sessions coupées)' if restart else 'rechargement à chaud'))
    # ACL POSIX racine des partages (héritage par ACL par défaut)
    for s in desired.smb_shares:
        if not s.acl:
            continue
        v = vols[s.volume]
        path = f'{v.mountpoint}/{s.subpath}'.rstrip('/') if s.subpath else v.mountpoint
        specs = [_acl_spec(e) for e in s.acl]
        voulu = _acl_text(specs)
        avant = current_acl(path) if os.path.isdir(path) else ''
        if avant and _acl_norm(avant) == _acl_norm(voulu):
            continue

        def do(path=path, specs=specs):
            fault('acl')
            os.makedirs(path, exist_ok=True)
            os.chmod(path, 0o770)
            run(['setfacl', '-b', path])
            mod = ','.join(specs + ['m::rwx'])
            run(['setfacl', '-m', mod, path])
            run(['setfacl', '-d', '-m', ','.join(specs + ['m::rwx', 'u::rwx', 'g::---', 'o::---']), path])

        def undo(path=path, avant=avant):
            if avant:
                tmp = '/run/kstore/acl.restore'
                write_atomic(tmp, f'# file: {path}\n' + avant, 0o600)
                run(['setfacl', '--restore', tmp], check=False)
                os.unlink(tmp)
        units.append(Unit('smb', f'ACL du partage {s.name}',
                          [Step('acl.set', path, 'existante' if avant else '—', ', '.join(specs))], do, undo))
    return units


def _acl_text(specs):
    return '\n'.join(specs)


def _unescape_acl(n: str) -> str:
    """getfacl échappe « \\ » en « \\\\ » et les caractères spéciaux en \\ooo (octal) : TESTAD\\\\dl-x → TESTAD\\dl-x."""
    import re
    return re.sub(r'\\(\\|[0-7]{3})', lambda m: '\\' if m.group(1) == '\\' else chr(int(m.group(1), 8)), n)


def _acl_norm(getfacl_out: str) -> set[str]:
    """Entrées nommées (group:x / user:x) effectives de getfacl — comparées aux specs voulues."""
    out = set()
    for l in getfacl_out.splitlines():
        l = l.strip()
        if l.startswith(('group:', 'user:')) and l.count(':') >= 2:
            k, n, perm = l.split(':')[:3]
            n = _unescape_acl(n)
            if n:
                out.add(f'{k[0]}:{n}:{perm.split()[0]}')
        elif l.startswith(('g:', 'u:')):
            out.add(l)
    return out


def smb_status() -> dict:
    p = run(['smbstatus', '-j'], check=False, quiet=True)
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return {}


def nfs_clients() -> list[str]:
    out = []
    if os.path.isdir('/proc/fs/nfsd/clients'):
        for d in os.listdir('/proc/fs/nfsd/clients'):
            info = read(f'/proc/fs/nfsd/clients/{d}/info', '') or ''
            for l in info.splitlines():
                if l.startswith('address:'):
                    out.append(l.split(':', 1)[1].strip().strip('"'))
    return out


def directory_principals(prefix: str = '') -> list[dict]:
    """Groupes et utilisateurs résolvables (locaux kstore + AD via winbind) pour la complétion des ACL."""
    out = []
    for g in grp.getgrall():
        if 10000 <= g.gr_gid <= 59999 and g.gr_name.lower().startswith(prefix.lower()):
            out.append({'principal': g.gr_name, 'kind': 'group', 'source': 'local'})
    if directory().get('mode') == 'ad':
        p = run(['wbinfo', '-g'], check=False, quiet=True)
        for n in p.stdout.splitlines():
            short = n.split('\\', 1)[-1]
            if short.lower().startswith(prefix.lower()) or n.lower().startswith(prefix.lower()):
                out.append({'principal': n, 'kind': 'group', 'source': 'ad'})
        out.sort(key=lambda x: (not x['principal'].split('\\')[-1].lower().startswith('dl-'), x['principal'].lower()))
    return out[:200]


__all__ = ['plan_nfs', 'plan_smb', 'recycle_purge', 'share_path', 'render_exports', 'render_smb_conf', 'render_registry', 'smb_status',
           'nfs_clients', 'directory_principals', 'exportfs_state', 'directory', 'CmdError']
