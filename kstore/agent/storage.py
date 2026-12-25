"""Stockage : disques, RAID mdadm, ZFS, LVM, volumes (ext4/XFS/bloc), montages, quotas, snapshots.

Lectures structurées : lsblk -J, lvs/vgs/pvs --reportformat json_std, mdadm --detail --export (KEY=VALUE),
zpool/zfs -H -p (mode script, séparateur tabulation), findmnt -J. Écritures : CLI en liste d'arguments.
"""
from __future__ import annotations

import datetime as dt
import glob
import json
import os
import re
import uuid

from ..schema import SRV, DesiredState, Volume
from .plan import PlanError, Step, Unit
from .sysrun import CmdError, escape_path, fault, log, read, run, run_json, systemctl, write_atomic

GIB = 1 << 30
SNAPROOT = f'{SRV}/.snap'
UNIT_DIR = '/etc/systemd/system'
MARQUE = '# kstore-volume: '
LVM_PROFILE = '/etc/lvm/profile/kstore-thin.profile'
TAG = 'kstore'


# --------------------------------------------------------------------------------------------- disques
def _byid_map() -> dict[str, str]:
    """/dev/sdX → meilleur lien /dev/disk/by-id (wwn > scsi-3 > nvme-eui > autres), partitions exclues."""
    rang = lambda n: (0 if n.startswith('wwn-') else 1 if n.startswith('scsi-3') else
                      2 if n.startswith('nvme-eui') else 3 if n.startswith(('scsi-', 'nvme-')) else 4, n)
    best: dict[str, str] = {}
    for p in glob.glob('/dev/disk/by-id/*'):
        n = os.path.basename(p)
        if '-part' in n or n.startswith(('dm-', 'lvm-', 'md-uuid-', 'md-name-')):
            continue
        dev = os.path.realpath(p)
        if dev not in best or rang(n) < rang(os.path.basename(best[dev])):
            best[dev] = p
    return best


def resolve(path: str) -> str:
    return os.path.realpath(path)


def lsblk() -> list[dict]:
    return run_json(['lsblk', '-J', '-b', '-O'])['blockdevices']


def _walk(node, fn, depth=0):
    fn(node, depth)
    for c in node.get('children') or []:
        _walk(c, fn, depth + 1)


def _os_disks(tree) -> set[str]:
    """Disques portant / , /boot, /boot/efi, /boot/firmware (Raspberry Pi) ou le swap (y compris via LVM/RAID), et la
    clé USB kstore (image système montée sous /run/kstore-usb, ESP « KSTORE-ESP », configuration « kstore-conf »)."""
    os_ = set()

    def systeme(n) -> bool:
        mp = [m for m in (n.get('mountpoints') or []) if m]
        return bool(set(mp) & {'/', '/boot', '/boot/efi', '/boot/firmware', '[SWAP]'}) or \
            any(m.startswith('/run/kstore-usb/') for m in mp) or n.get('label') in ('KSTORE-ESP', 'kstore-conf')
    for d in tree:
        # mémoire flash interne de démarrage des QNAP (« USB DISK MODULE », vue comme une clé USB de 126 / 515 Mo) :
        # porte le système QTS, jamais proposée comme disque de données (on doit pouvoir revenir à QTS sans la clé)
        if 'DISK MODULE' in (d.get('model') or '').upper():
            os_.add(d['path'])
            continue
        trouve = []
        _walk(d, lambda n, _: trouve.append(n) if systeme(n) else None)
        if trouve:
            os_.add(d['path'])
    return os_


def disks() -> list[dict]:
    tree = lsblk()
    byid = _byid_map()
    osd = _os_disks(tree)
    virt = run(['systemd-detect-virt'], check=False, quiet=True).stdout.strip() or 'none'
    out = []
    for d in tree:
        if d.get('type') != 'disk' or d['name'].startswith(('zram', 'loop', 'sr', 'ram', 'mtdblock')) \
                or MMC_AUX.match(d['name']):
            continue
        parts = []
        _walk(d, lambda n, depth: parts.append({
            'name': n['name'], 'type': n.get('type'), 'size': n.get('size'), 'fstype': n.get('fstype'),
            'label': n.get('label'), 'mountpoints': [m for m in (n.get('mountpoints') or []) if m],
            'depth': depth}) if depth > 0 else None)
        out.append({
            'name': d['name'], 'path': d['path'], 'byid': byid.get(d['path']), 'size': d.get('size'),
            'model': (d.get('model') or '').strip(), 'serial': d.get('serial'), 'wwn': d.get('wwn'),
            'rotational': bool(d.get('rota')), 'transport': d.get('tran'), 'fstype': d.get('fstype'),
            'pttype': d.get('pttype'), 'os': d['path'] in osd, 'children': parts,
            'empty': not d.get('fstype') and not d.get('pttype') and not d.get('children'),
            'virtual': virt != 'none', 'media': _media(d)})
    return out


# zones matérielles d'une eMMC (mmcblk0boot0, mmcblk0rpmb…) : jamais des disques de données
MMC_AUX = re.compile(r'^mmcblk\d+(boot\d+|rpmb|gp\d+)$')


def _media(d: dict) -> str:
    """Nature du support : sd (carte SD / eMMC), usb, nvme, autre (SATA/SAS, disque virtuel)."""
    if d['name'].startswith('mmcblk'):
        return 'sd'
    if d.get('tran') in ('usb', 'nvme'):
        return d['tran']
    return 'autre'


def smart(path: str) -> dict:
    devs = {d['path'] for d in disks()}
    if resolve(path) not in devs:
        raise PlanError('disque inconnu')
    if os.path.basename(resolve(path)).startswith('mmcblk'):
        return {'error': 'carte SD / eMMC : pas de données SMART'}
    p = run(['smartctl', '-j', '-a', resolve(path)], check=False, quiet=True)
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return {'error': p.stderr.strip() or 'smartctl sans sortie JSON'}


def rescan() -> list[str]:
    """Relit la taille des disques SCSI (après agrandissement d'un VMDK) puis les PV."""
    faits = []
    for f in glob.glob('/sys/class/block/sd*/device/rescan'):
        with open(f, 'w') as h:
            h.write('1')
        faits.append(f.split('/')[4])
    run(['udevadm', 'settle'], check=False)
    return faits


def wipe(byid: str):
    d = next((x for x in disks() if x['byid'] == byid), None)
    if not d:
        raise PlanError('disque inconnu')
    if d['os']:
        raise PlanError('disque système : refusé')
    if any(c['mountpoints'] for c in d['children']):
        raise PlanError('disque monté : refusé')
    st = observe()
    if byid in _disks_in_use(st):
        raise PlanError('disque utilisé par kstore (PV, RAID, ZFS ou volume) : retirer d\'abord')
    if d['fstype'] == 'zfs_member':
        run(['zpool', 'labelclear', '-f', d['path']], check=False)
    if d['fstype'] == 'linux_raid_member':
        run(['mdadm', '--zero-superblock', d['path']], check=False)
    run(['wipefs', '-a', d['path']])
    run(['udevadm', 'settle'], check=False)


def effacer_membre(disque: str):
    """Disque sorti d'un pool ZFS, d'un RAID md ou d'un groupe LVM détruit : rendu vide pour être reproposé (bug 9,
    2026-12-24 : après « Destruction du pool », sdd1 restait zfs_member et la table GPT en place, /api/disks le voyait
    non vide). Seulement les disques entiers /dev/disk/by-id (jamais une ressource répliquée /dev/drbd ni un RAID).
    Doc : zpool-labelclear(8) (étiquettes ZFS de la partition 1 créée par zpool sur un disque entier ; sur le disque
    seul, labelclear échoue), md(4) / mdadm --zero-superblock, wipefs(8) -a (signatures et tables GPT primaire +
    secours + PMBR ; relecture de la table par le noyau)."""
    if not disque.startswith('/dev/disk/') or not os.path.exists(disque):
        return
    for part in (disque + '-part1', disque):
        if os.path.exists(part):
            run(['zpool', 'labelclear', '-f', part], check=False, quiet=True)
    run(['mdadm', '--zero-superblock', disque], check=False, quiet=True)
    run(['wipefs', '-a', disque], check=False)
    run(['udevadm', 'settle'], check=False)


# --------------------------------------------------------------------------------------------- lecture LVM / md / zfs
def _num(v):
    """Nombre d'un rapport (lvs/vgs en json_std, zfs -p) : entier si la valeur est entière, sinon décimal. Un
    décimal déjà converti par le JSON (data_percent 0.43) reste décimal : int() le tronquerait à 0."""
    if v in (None, ''):
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return v
    try:
        return int(v)
    except (TypeError, ValueError):
        return float(v)


def _lvm(cmd, fields):
    j = run_json([cmd, '--reportformat', 'json_std', '--units', 'b', '--nosuffix', '-o', fields])
    key = {'lvs': 'lv', 'vgs': 'vg', 'pvs': 'pv'}[cmd]
    rows = j['report'][0][key] if j and j.get('report') else []
    return rows


def _tags(s):
    if isinstance(s, list):
        return s
    return [t for t in (s or '').split(',') if t]


def observe_lvm(byid):
    vgs = {}
    for r in _lvm('vgs', 'vg_name,vg_size,vg_free,vg_tags'):
        vgs[r['vg_name']] = {'name': r['vg_name'], 'size': _num(r['vg_size']), 'free': _num(r['vg_free']),
                             'tags': _tags(r['vg_tags']), 'pvs': [], 'thin_pool': None}
    for r in _lvm('pvs', 'pv_name,vg_name,pv_size,dev_size,pv_free,pv_tags,pe_start'):
        if r['vg_name'] in vgs:
            dev = resolve(r['pv_name'])
            md = next((m for m in glob.glob('/dev/md/*') + glob.glob('/dev/drbd/by-res/*/0') if resolve(m) == dev), None)
            # disque de cache lvmcache : PV marqué kstore-cache:<volume>, hors de la liste des PV déclarés du groupe
            cache_for = next((t.split(':', 1)[1] for t in _tags(r.get('pv_tags')) if t.startswith('kstore-cache:')), None)
            vgs[r['vg_name']]['pvs'].append({'dev': dev, 'id': md or byid.get(dev, r['pv_name']),
                                             'size': _num(r['pv_size']), 'dev_size': _num(r['dev_size']),
                                             'cache_for': cache_for,
                                             # début des données : 1 Mio d'ordinaire, aligné sur optimal_io_size
                                             # (32 Mio pour une LUN LIO, agrégation 2026-12-23)
                                             'pe_start': _num(r.get('pe_start')) or 0})
    lvs = []
    pools_vdo = {}
    for r in _lvm('lvs', 'lv_name,vg_name,lv_size,lv_attr,pool_lv,origin,lv_tags,data_percent,metadata_percent,'
                         'lv_path,segtype,lv_time,vdo_compression,vdo_deduplication,vdo_saving_percent,vdo_used_size,'
                         'cache_mode,cache_read_hits,cache_read_misses'):
        r = dict(r, lv_size=_num(r['lv_size']), lv_tags=_tags(r['lv_tags']),
                 data_percent=_num(r.get('data_percent')), metadata_percent=_num(r.get('metadata_percent')))
        if r['segtype'] == 'vdo-pool':
            pools_vdo[(r['vg_name'], r['lv_name'])] = r
            continue
        lvs.append(r)
        vg = vgs.get(r['vg_name'])
        if vg and r['segtype'] == 'thin-pool':
            vg['thin_pool'] = {'name': r['lv_name'], 'size': r['lv_size'], 'data_percent': r['data_percent'],
                               'metadata_percent': r['metadata_percent']}
    for r in lvs:
        if r['segtype'] == 'vdo':
            p = pools_vdo.get((r['vg_name'], r.get('pool_lv')), {})
            r['vdo'] = {'pool': r.get('pool_lv'), 'pool_size': _num(p.get('lv_size')),
                        'used': _num(p.get('vdo_used_size')), 'saving_percent': _num(p.get('vdo_saving_percent')),
                        'compression': str(p.get('vdo_compression', '')) in ('1', 'enabled', 'y'),
                        'dedup': str(p.get('vdo_deduplication', '')) in ('1', 'enabled', 'y')}
    return vgs, lvs


def _md_sysfs(link: str, f: str, default: str = '') -> str:
    return (read(f'/sys/block/{os.path.basename(resolve(link))}/md/{f}', default) or default).strip()


def md_progress(link: str) -> dict:
    """Reconstruction / vérification en cours : action, avancement (secteurs faits / total), vitesse (Kio/s)."""
    act = _md_sysfs(link, 'sync_action')
    done = _md_sysfs(link, 'sync_completed', 'none')
    out = {'action': act, 'last_action': _md_sysfs(link, 'last_sync_action'),
           'mismatch_cnt': _num(_md_sysfs(link, 'mismatch_cnt', '0')), 'percent': None, 'speed_kib': None}
    m = re.match(r'^(\d+)\s*/\s*(\d+)$', done)
    if m and int(m.group(2)):
        out['percent'] = round(100 * int(m.group(1)) / int(m.group(2)), 1)
        out['speed_kib'] = _num(_md_sysfs(link, 'sync_speed', '0') if _md_sysfs(link, 'sync_speed') != 'none' else '0')
    return out


def parse_md_export(text: str, byid: dict) -> dict:
    """mdadm --detail --export : membres actifs (rôle numérique), secours (spare), en panne (faulty)."""
    kv = dict(l.split('=', 1) for l in text.splitlines() if '=' in l)
    membres, secours, panne = [], [], []
    for k, v in kv.items():
        if k.startswith('MD_DEVICE_') and k.endswith('_DEV'):
            role = kv.get(k[:-4] + '_ROLE', '')
            ident = byid.get(v, v)
            (secours if role == 'spare' else panne if role == 'faulty' else membres).append(ident)
    return {'level': kv.get('MD_LEVEL', '').replace('raid', ''), 'disks': sorted(membres), 'spares': sorted(secours),
            'faulty': sorted(panne), 'devices_count': _num(kv.get('MD_DEVICES'))}


def md_roles_sysfs(link: str, byid: dict) -> dict | None:
    """Rôles des membres lus dans /sys/block/mdX/md/dev-*/{state,slot} : un disque en panne apparaît « spare » dans
    mdadm --detail --export (vu le 2026-12-23 après un --replace), sysfs dit « faulty »."""
    base = f'/sys/block/{os.path.basename(resolve(link))}/md'
    membres, secours, panne = [], [], []
    for d in glob.glob(f'{base}/dev-*'):
        state = (read(f'{d}/state', '') or '').strip().split(',')
        slot = (read(f'{d}/slot', 'none') or 'none').strip()
        ident = byid.get('/dev/' + os.path.basename(d)[4:], '/dev/' + os.path.basename(d)[4:])
        if 'faulty' in state:
            panne.append(ident)
        elif slot == 'none':
            secours.append(ident)
        else:
            membres.append(ident)
    if not (membres or secours or panne):
        return None
    return {'disks': sorted(membres), 'spares': sorted(secours), 'faulty': sorted(panne)}


def observe_md(byid):
    out = {}
    for link in glob.glob('/dev/md/*'):
        name = os.path.basename(link)
        p = run(['mdadm', '--detail', '--export', link], check=False, quiet=True)
        if p.returncode != 0:
            continue
        info = parse_md_export(p.stdout, byid)
        roles = md_roles_sysfs(link, byid)
        if roles:
            info.update(roles)
        size = run(['blockdev', '--getsize64', link], check=False, quiet=True).stdout.strip()
        comp = _md_sysfs(link, 'component_size', '')
        out[name] = dict(info, name=name, dev=resolve(link), size=_num(size),
                         component_size=int(comp) * 1024 if comp.isdigit() else None)   # sysfs : en Kio
        out[name]['sync_action'] = _md_sysfs(link, 'sync_action')
        out[name]['degraded'] = _md_sysfs(link, 'degraded', '0') or '0'
        out[name]['progress'] = md_progress(link)
    return out


def _zfs_ok():
    return os.path.exists('/sbin/zpool') or os.path.exists('/usr/sbin/zpool')


def _zdev(path: str, byid: dict) -> str:
    """Chemin d'un disque de pool → identifiant by-id du disque entier (partition 1 créée par ZFS retirée)."""
    if '/by-id/' in path:
        return re.sub(r'-part\d+$', '', path)
    base = re.sub(r'^(/dev/(?:sd[a-z]+|vd[a-z]+))\d+$', r'\1', resolve(path))
    base = re.sub(r'^(/dev/nvme\d+n\d+)p\d+$', r'\1', base)
    return byid.get(base, base)


def parse_zpool_status(pool: dict, byid: dict) -> dict:
    """Une entrée de zpool status -j --json-int : disques de données, secours, cache, journal, feuilles (état et
    erreurs), remplacements en cours, dernier scrub / resilver."""
    feuilles, remplacement = [], False

    def walk(v, classe, parent_type=None):
        nonlocal remplacement
        if v.get('vdev_type') in ('replacing', 'spare') and classe == 'normal':
            remplacement = remplacement or v.get('vdev_type') == 'replacing'
        enfants = v.get('vdevs') or {}
        if not enfants and v.get('vdev_type') in ('disk', 'file'):
            feuilles.append({'id': _zdev(v.get('path') or v.get('name', ''), byid), 'guid': str(v.get('guid', '')),
                             'state': v.get('state'), 'class': classe, 'parent': parent_type,
                             'read': v.get('read_errors', 0), 'write': v.get('write_errors', 0),
                             'cksum': v.get('checksum_errors', 0), 'size': v.get('phys_space')})
        for c in enfants.values():
            walk(c, classe if classe != 'normal' else ('log' if c.get('class') == 'log' else 'normal'),
                 v.get('vdev_type'))

    for v in (pool.get('vdevs') or {}).values():
        walk(v, 'normal')
    for cle, classe in (('spares', 'spare'), ('l2cache', 'cache'), ('logs', 'log')):
        for v in (pool.get(cle) or {}).values():
            walk(v, classe)
    scan = pool.get('scan_stats') or {}
    pct = None
    if scan.get('to_examine'):
        pct = round(100 * min(scan.get('examined', 0), scan['to_examine']) / scan['to_examine'], 1)
    norm = [f for f in feuilles if f['class'] == 'normal']
    return {'disks': sorted({f['id'] for f in norm}),
            'spares': sorted({f['id'] for f in feuilles if f['class'] == 'spare'}),
            'cache': sorted({f['id'] for f in feuilles if f['class'] == 'cache'}),
            'log': sorted({f['id'] for f in feuilles if f['class'] == 'log'}),
            'leaves': feuilles, 'replacing': remplacement, 'state': pool.get('state'),
            'errors': sum((f['read'] or 0) + (f['write'] or 0) + (f['cksum'] or 0) for f in feuilles),
            'error_count': _num(pool.get('error_count')) or 0,
            'scan': {'function': scan.get('function'), 'state': scan.get('state'), 'start': scan.get('start_time'),
                     'end': scan.get('end_time'), 'errors': scan.get('errors'), 'percent': pct} if scan else None}


def zpool_status(name: str, byid: dict | None = None) -> dict | None:
    p = run(['zpool', 'status', '-j', '--json-int', '-P', name], check=False, quiet=True)
    try:
        pool = json.loads(p.stdout)['pools'][name]
    except (json.JSONDecodeError, KeyError, TypeError):
        return None
    return parse_zpool_status(pool, byid if byid is not None else _byid_map())


ZFS_PROPS = ('compression', 'dedup', 'compressratio', 'refquota', 'quota', 'refreservation')


def observe_zfs(byid):
    pools, datasets, snaps = {}, {}, []
    if not _zfs_ok():
        return pools, datasets, snaps
    p = run(['zpool', 'list', '-H', '-p', '-o', 'name,size,alloc,free,health,dedupratio,autoexpand,expandsize'],
            check=False, quiet=True)
    for line in p.stdout.splitlines():
        n, size, alloc, free, health, dedupratio, autoexpand, expandsize = line.split('\t')
        pools[n] = {'name': n, 'size': _num(size), 'alloc': _num(alloc), 'free': _num(free), 'health': health,
                    'dedupratio': _num(dedupratio.rstrip('x')), 'autoexpand': autoexpand == 'on',
                    'expandsize': _num(expandsize) if expandsize not in ('-', '') else None,
                    'disks': [], 'spares': [], 'cache': [], 'log': []}
        st = zpool_status(n, byid)
        if st:
            pools[n].update(st)
    p = run(['zfs', 'list', '-H', '-p', '-t', 'filesystem,volume', '-o',
             'name,type,used,avail,refquota,volsize,mountpoint,kstore:volume'], check=False, quiet=True)
    for line in p.stdout.splitlines():
        name, typ, used, avail, refq, volsize, mp, kv = line.split('\t')
        if kv in ('-', ''):
            continue
        datasets[kv] = {'dataset': name, 'pool': name.split('/')[0], 'type': typ, 'used': _num(used),
                        'avail': _num(avail), 'refquota': _num(refq) if refq not in ('-', '0') else None,
                        'volsize': _num(volsize) if volsize != '-' else None, 'mountpoint': mp, 'props': {}}
    if datasets:
        par_ds = {d['dataset']: d for d in datasets.values()}
        p = run(['zfs', 'get', '-H', '-p', '-o', 'name,property,value,source', ','.join(ZFS_PROPS),
                 *sorted(par_ds)], check=False, quiet=True)
        for line in p.stdout.splitlines():
            f = line.split('\t')
            if len(f) == 4 and f[0] in par_ds:
                par_ds[f[0]]['props'][f[1]] = {'value': f[2], 'local': f[3] == 'local'}
    p = run(['zfs', 'list', '-H', '-p', '-t', 'snapshot', '-o', 'name,used,creation,kstore:policy'],
            check=False, quiet=True)
    for line in p.stdout.splitlines():
        name, used, creation, pol = line.split('\t')
        snaps.append({'name': name, 'used': _num(used), 'creation': _num(creation),
                      'policy': None if pol in ('-', '') else pol})
    return pools, datasets, snaps


def _unit_name(mountpoint):
    return escape_path(mountpoint) + '.mount'


def observe_mount_units():
    """Volumes à système de fichiers gérés : unités .mount générées par kstore (ligne marqueur JSON)."""
    out = {}
    for f in glob.glob(f'{UNIT_DIR}/*.mount'):
        t = read(f, '') or ''
        for line in t.splitlines():
            if line.startswith(MARQUE):
                meta = json.loads(line[len(MARQUE):])
                meta['unit'] = os.path.basename(f)
                out[meta['name']] = meta
    return out


def findmnt(path):
    p = run(['findmnt', '-J', '-b', '-o', 'TARGET,SOURCE,FSTYPE,SIZE,USED,AVAIL,OPTIONS', '--mountpoint', path],
            check=False, quiet=True)
    if p.returncode != 0 or not p.stdout.strip():
        return None
    return json.loads(p.stdout)['filesystems'][0]


def observe() -> dict:
    byid = _byid_map()
    vgs, lvs = observe_lvm(byid)
    mds = observe_md(byid)
    pools, datasets, zsnaps = observe_zfs(byid)
    units = observe_mount_units()
    vols = {}
    for lv in lvs:
        if TAG not in lv['lv_tags'] or lv['segtype'] == 'thin-pool' or 'kstore-snap' in lv['lv_tags']:
            continue
        vols[lv['lv_name']] = {'name': lv['lv_name'], 'backing': {'vg': lv['vg_name']}, 'size': lv['lv_size'],
                               'thin': lv['segtype'] == 'thin', 'dev': lv['lv_path'], 'fs': 'none',
                               'data_percent': lv['data_percent'], 'vdo': lv.get('vdo')}
        if lv['segtype'] == 'cache':
            disque = next((p['id'] for p in vgs.get(lv['vg_name'], {}).get('pvs', []) if p['cache_for'] == lv['lv_name']),
                          None)
            hits, miss = _num(lv.get('cache_read_hits')) or 0, _num(lv.get('cache_read_misses')) or 0
            vols[lv['lv_name']]['cache'] = {'disk': disque, 'mode': lv.get('cache_mode') or None,
                                            'read_hit_percent': round(100 * hits / (hits + miss), 1) if hits + miss else None}
    for name, v in vols.items():
        # volume LVM sans unité de montage (nœud passif devenu actif en haute disponibilité : les unités ne sont créées
        # qu'au montage) : système de fichiers lu sur le volume lui-même
        if name not in units and os.path.exists(v['dev']):
            t = run(['blkid', '-o', 'value', '-s', 'TYPE', v['dev']], check=False, quiet=True).stdout.strip()
            if t in ('ext4', 'xfs'):
                v['fs'], v['mounted'], v['fs_lu'] = t, False, True
    for name, ds in datasets.items():
        vols[name] = {'name': name, 'backing': {'zpool': ds['pool']}, 'dataset': ds['dataset'],
                      'size': ds['volsize'] or ds['refquota'], 'thin': False,
                      'fs': 'zfs' if ds['type'] == 'filesystem' else 'none',
                      'dev': f"/dev/zvol/{ds['dataset']}" if ds['type'] == 'volume' else None,
                      'used': ds['used'], 'avail': ds['avail'], 'mountpoint': ds['mountpoint'] if ds['type'] ==
                      'filesystem' else None, 'mounted': ds['type'] == 'filesystem' and bool(findmnt(ds['mountpoint'])),
                      'zfs': ds['props'], 'compressratio': _num((ds['props'].get('compressratio') or {}).get('value',
                                                                                                          '').rstrip('x') or None),
                      'dedupratio': pools.get(ds['pool'], {}).get('dedupratio')}
        q = ds['props'].get('quota') or {}
        if not vols[name]['size'] and q.get('value') not in (None, '0', '-', 'none'):
            vols[name]['size'] = _num(q['value'])
    for name, u in units.items():
        v = vols.setdefault(name, {'name': name, 'backing': u['backing'], 'thin': False})
        v['backing'] = u['backing']
        v['fs'] = u['fs']
        v['unit'] = u['unit']
        v['mountpoint'] = u['mountpoint']
        v['acl_master'] = u.get('acl_master', 'posix')
        v['quota'] = u.get('quota', False)
        if 'disk' in u['backing']:
            v['dev'] = resolve(u['backing']['disk'])
        elif 'md' in u['backing']:
            v['dev'] = resolve(f"/dev/md/{u['backing']['md']}")
        if 'disk' in u['backing'] or 'md' in u['backing']:
            sz = run(['blockdev', '--getsize64', v['dev']], check=False, quiet=True).stdout.strip()
            v['size'] = _num(sz)
        if 'jbod' in u['backing']:
            v['branches'] = [{'disk': d, 'mountpoint': jbod_branch(name, d), 'mounted': os.path.ismount(jbod_branch(name, d))}
                             for d in u['backing']['jbod']]
        m = findmnt(u['mountpoint'])
        v['mounted'] = bool(m)
        if m:
            v['fs_size'], v['used'], v['avail'] = _num(m['size']), _num(m['used']), _num(m['avail'])
        if v.get('dev') and ('disk' in u['backing'] or 'md' in u['backing']):
            v['fs_total'] = _fs_total(u.get('fs'), v['dev'], u['mountpoint'])
    snaps = observe_snapshots(lvs, zsnaps, datasets)
    return {'vgs': vgs, 'raids': mds, 'zpools': pools, 'volumes': vols, 'snapshots': snaps,
            'lv_raw': [l for l in lvs if TAG in l['lv_tags'] or 'kstore-snap' in l['lv_tags']]}


def _fs_total(fs: str | None, dev: str, mnt: str) -> int | None:
    """Taille réelle du système de fichiers (blocs × taille de bloc), pas la capacité utile de df."""
    if fs == 'ext4':
        p = run(['dumpe2fs', '-h', dev], check=False, quiet=True)
        f = dict(l.split(':', 1) for l in p.stdout.splitlines() if ':' in l)
        try:
            return int(f['Block count'].strip()) * int(f['Block size'].strip())
        except (KeyError, ValueError):
            return None
    if fs == 'xfs':
        p = run(['xfs_info', mnt], check=False, quiet=True)
        m = re.search(r'^data\s+=\s+bsize=(\d+)\s+blocks=(\d+)', p.stdout, re.M)
        return int(m.group(1)) * int(m.group(2)) if m else None
    return None


def _disks_in_use(st) -> set[str]:
    used = set()
    for vg in st['vgs'].values():
        used |= {p['id'] for p in vg['pvs']}
    for r in st['raids'].values():
        used |= set(r['disks']) | set(r.get('spares') or []) | set(r.get('faulty') or [])
    for z in st['zpools'].values():
        used |= set(z['disks']) | set(z.get('spares') or []) | set(z.get('cache') or []) | set(z.get('log') or [])
    for v in st['volumes'].values():
        if 'disk' in v.get('backing', {}):
            used.add(v['backing']['disk'])
        used |= set(v.get('backing', {}).get('jbod') or [])
    return used


def volume_device(v: Volume) -> str:
    if v.vg:
        return f'/dev/{v.vg}/{v.name}'
    if v.zpool:
        return f'/dev/zvol/{v.zpool}/{v.name}'
    if v.md:
        return f'/dev/md/{v.md}'
    if v.jbod:
        return None
    return v.disk


JBOD_ROOT = f'{SRV}/.jbod'
MARQUE_BRANCHE = '# kstore-jbod-branch: '


def jbod_branch(vol: str, disk: str) -> str:
    """Point de montage d'un disque d'un volume JBOD mergerfs : /srv/kstore/.jbod/<volume>/<by-id>."""
    return f'{JBOD_ROOT}/{vol}/{os.path.basename(disk)}'


# --------------------------------------------------------------------------------------------- snapshots
def snap_stamp(t: dt.datetime | None = None) -> str:
    t = t or dt.datetime.now(dt.timezone.utc)
    return t.strftime('%Y.%m.%d-%H.%M.%S')


def observe_snapshots(lvs, zsnaps, datasets):
    out = []
    for lv in lvs:
        if 'kstore-snap' not in lv['lv_tags']:
            continue
        vol = next((t.split(':', 1)[1] for t in lv['lv_tags'] if t.startswith('kstore-vol:')), lv.get('origin'))
        pol = next((t.split(':', 1)[1] for t in lv['lv_tags'] if t.startswith('kstore-policy:')), None)
        stamp = next((t.split(':', 1)[1] for t in lv['lv_tags'] if t.startswith('kstore-gmt:')), None)
        out.append({'id': f"{lv['vg_name']}/{lv['lv_name']}", 'volume': vol, 'policy': pol, 'gmt': stamp,
                    'kind': 'lvm', 'size': lv['lv_size'], 'mounted': os.path.ismount(f'{SNAPROOT}/{vol}/@GMT-{stamp}')})
    by_ds = {d['dataset']: k for k, d in datasets.items()}
    for s in zsnaps:
        ds, nm = s['name'].split('@', 1)
        if ds in by_ds and nm.startswith('GMT-'):
            out.append({'id': s['name'], 'volume': by_ds[ds], 'policy': s['policy'], 'gmt': nm[4:], 'kind': 'zfs',
                        'size': s['used'], 'mounted': True})
    out.sort(key=lambda x: (x['volume'] or '', x['gmt'] or ''), reverse=True)
    return out


def _snap_mount(vol: str, stamp: str, dev: str, fs: str):
    mp = f'{SNAPROOT}/{vol}/@GMT-{stamp}'
    os.makedirs(mp, exist_ok=True)
    if os.path.ismount(mp):
        return
    opts = 'ro,nouuid,norecovery' if fs == 'xfs' else 'ro,noload'
    run(['mount', '-t', fs, '-o', opts, dev, mp])


def snapshot_create(state: DesiredState, vol_name: str, policy: str | None, freeze: bool = True) -> str:
    v = next((x for x in state.volumes if x.name == vol_name), None)
    if not v or not ((v.vg and v.thin) or v.zpool):
        raise PlanError('snapshots : volume LVM fin ou ZFS requis')
    stamp = snap_stamp()
    if v.zpool:
        argv = ['zfs', 'snapshot']
        if policy:
            argv += ['-o', f'kstore:policy={policy}']
        run(argv + [f'{v.zpool}/{v.name}@GMT-{stamp}'])
        return f'{v.zpool}/{v.name}@GMT-{stamp}'
    lvname = f'{v.name}.s{stamp.replace(".", "").replace("-", "")}'
    tags = ['--addtag', 'kstore-snap', '--addtag', f'kstore-vol:{v.name}', '--addtag', f'kstore-gmt:{stamp}']
    if policy:
        tags += ['--addtag', f'kstore-policy:{policy}']
    gel = freeze and v.fs in ('ext4', 'xfs') and os.path.ismount(v.mountpoint)
    if gel:
        run(['fsfreeze', '--freeze', v.mountpoint])
    try:
        run(['lvcreate', '-s', '-n', lvname, *tags, f'{v.vg}/{v.name}'])
    finally:
        if gel:
            run(['fsfreeze', '--unfreeze', v.mountpoint])
    if v.fs in ('ext4', 'xfs'):
        run(['lvchange', '-ay', '-K', f'{v.vg}/{lvname}'])
        _snap_mount(v.name, stamp, f'/dev/{v.vg}/{lvname}', v.fs)
    return f'{v.vg}/{lvname}'


def snapshot_delete(snap_id: str):
    st = observe()
    s = next((x for x in st['snapshots'] if x['id'] == snap_id), None)
    if not s:
        raise PlanError('snapshot inconnu')
    if s['kind'] == 'zfs':
        run(['zfs', 'destroy', snap_id])
        return
    mp = f"{SNAPROOT}/{s['volume']}/@GMT-{s['gmt']}"
    if os.path.ismount(mp):
        run(['umount', mp])
    if os.path.isdir(mp):
        os.rmdir(mp)
    run(['lvremove', '-y', snap_id])


def snapshot_rollback(state: DesiredState, snap_id: str):
    """Remet le volume dans l'état du snapshot (destructif : les écritures postérieures sont perdues)."""
    st = observe()
    s = next((x for x in st['snapshots'] if x['id'] == snap_id), None)
    if not s:
        raise PlanError('snapshot inconnu')
    v = next((x for x in state.volumes if x.name == s['volume']), None)
    if not v:
        raise PlanError('volume inconnu')
    if s['kind'] == 'zfs':
        run(['zfs', 'rollback', '-r', snap_id])
        return
    unit = _unit_name(v.mountpoint) if v.mountpoint else None
    mp = f"{SNAPROOT}/{s['volume']}/@GMT-{s['gmt']}"
    if os.path.ismount(mp):
        run(['umount', mp])
    if unit:
        systemctl('stop', unit)
    try:
        run(['lvconvert', '--merge', '-y', snap_id])
        run(['lvchange', '-an', f'{v.vg}/{v.name}'])
        run(['lvchange', '-ay', f'{v.vg}/{v.name}'])
    finally:
        if unit:
            systemctl('start', unit)
    if os.path.isdir(mp):
        os.rmdir(mp)


def snapshot_prune(policy: str, keep: int):
    st = observe()
    mine = [s for s in st['snapshots'] if s['policy'] == policy]
    mine.sort(key=lambda s: s['gmt'], reverse=True)
    for s in mine[keep:]:
        log(f'rétention {policy} : suppression de {s["id"]}')
        snapshot_delete(s['id'])


def snapshots_remount(state: DesiredState):
    """Au démarrage du moteur : remonte en lecture seule les snapshots LVM (Versions précédentes)."""
    vols = {v.name: v for v in state.volumes}
    for s in observe()['snapshots']:
        v = vols.get(s['volume'])
        if s['kind'] == 'lvm' and v and v.fs in ('ext4', 'xfs') and not s['mounted']:
            try:
                run(['lvchange', '-ay', '-K', s['id']])
                _snap_mount(v.name, s['gmt'], f"/dev/{s['id']}", v.fs)
            except CmdError as e:
                log(f'snapshot {s["id"]} non remonté : {e}')


# --------------------------------------------------------------------------------------------- planification
def _ha():
    from . import ha
    return ha


def _agregat():
    from . import agregat
    return agregat


def _mount_unit_text(v: Volume, dev_uuid: str, backing: dict) -> str:
    meta = {'name': v.name, 'fs': v.fs, 'backing': backing, 'mountpoint': v.mountpoint,
            'acl_master': v.acl_master, 'quota': v.quota}
    opts = ['defaults']
    if v.quota:
        # quotas projet (dossiers) + quotas utilisateur (2026-12-23)
        opts += ['prjquota', 'usrquota'] if v.fs == 'ext4' else ['prjquota', 'uquota']
    if v.fs == 'ext4':
        opts.append('acl')
    if v.vdo:
        # discard : les blocs des fichiers effacés sont rendus au pool VDO tout de suite ; sans lui, le pool se remplit
        # jusqu'au prochain fstrim (hebdomadaire) et un pool plein casse le système de fichiers (vérifié 2026-12-23)
        opts.append('discard')
    after = 'mdmonitor.service' if 'md' in backing else 'lvm2-monitor.service' if 'vg' in backing else ''
    if v.vdo:
        after += ' kstore-vdo.service'       # le volume VDO n'est pas activé par le démarrage LVM (kstore-vdo.service)
    # agrégation : groupe dont un PV est une LUN iSCSI d'un membre → montage réseau (après la session iSCSI) et
    # nofail (un membre injoignable ne bloque pas le démarrage ; kstore-agent remonte le volume à son retour)
    distant = bool(v.vg) and not _ha().is_ha_vg(v.vg) and _agregat().vg_distante(v.vg)
    if distant:
        opts += ['_netdev', 'nofail']
        after = (after + ' ' if after else '') + 'iscsid.service open-iscsi.service'
    return (f'{MARQUE}{json.dumps(meta, sort_keys=True)}\n'
            '# Généré par kstore — ne pas modifier à la main (l\'écart serait signalé).\n'
            '[Unit]\n'
            f'Description=kstore volume {v.name}\n'
            f'Before=nfs-server.service smbd.service rtslib-fb-targetctl.service\n'
            + (f'After={after}\n' if after else '') + ('Requires=kstore-vdo.service\n' if v.vdo else '') +
            '[Mount]\n'
            f'What=/dev/disk/by-uuid/{dev_uuid}\n'
            f'Where={v.mountpoint}\n'
            f'Type={v.fs}\n'
            f'Options={",".join(opts)}\n'
            '[Install]\n'
            # haute disponibilité : jamais monté au démarrage (seul le nœud actif monte, sur ordre de kstore-ha)
            f'WantedBy={"kstore-ha-actif.target" if v.vg and _ha().is_ha_vg(v.vg) else "remote-fs.target" if distant else "local-fs.target"}\n')


def _backing(v: Volume) -> dict:
    return ({'vg': v.vg} if v.vg else {'disk': v.disk} if v.disk else {'md': v.md} if v.md else
            {'jbod': list(v.jbod)} if v.jbod else {'zpool': v.zpool})


# options mergerfs (doc officielle, « quickstart » et « export-support ») : noyau ≥ 6.6 → cache.files=off,
# category.create=pfrd, func.getattr=newest, dropcacheonclose=false ; NFS → inodecalc=path-hash et noforget ;
# posix_acl pour les ACL des partages (setfacl)
# minfreespace : place libre sous laquelle une branche ne reçoit plus de nouveaux fichiers ; le défaut de mergerfs (4G)
# écarte toute branche de moins de 4 Gio libres et renvoie ENOSPC sur un JBOD de petits disques (vérifié 2026-12-23)
MERGERFS_OPTS = ('allow_other', 'cache.files=off', 'category.create=pfrd', 'func.getattr=newest',
                 'dropcacheonclose=false', 'inodecalc=path-hash', 'noforget', 'posix_acl=true', 'minfreespace=1G')


def _branch_unit_text(vol: str, disk: str, fs: str, dev_uuid: str) -> str:
    mp = jbod_branch(vol, disk)
    return (f'{MARQUE_BRANCHE}{json.dumps({"volume": vol, "disk": disk}, sort_keys=True)}\n'
            '# Généré par kstore — ne pas modifier à la main.\n'
            f'[Unit]\nDescription=kstore JBOD {vol} : disque {os.path.basename(disk)}\n'
            f'[Mount]\nWhat=/dev/disk/by-uuid/{dev_uuid}\nWhere={mp}\nType={fs}\n'
            f'Options=defaults{",acl" if fs == "ext4" else ""}\n'
            '[Install]\nWantedBy=local-fs.target\n')


def _mergerfs_unit_text(v: Volume, disks: list[str]) -> str:
    meta = {'name': v.name, 'fs': v.fs, 'backing': {'jbod': list(disks)}, 'mountpoint': v.mountpoint,
            'acl_master': v.acl_master, 'quota': False}
    branches = [jbod_branch(v.name, d) for d in disks]
    return (f'{MARQUE}{json.dumps(meta, sort_keys=True)}\n'
            '# Généré par kstore — ne pas modifier à la main (l\'écart serait signalé).\n'
            '[Unit]\n'
            f'Description=kstore volume {v.name} (JBOD mergerfs)\n'
            'Before=nfs-server.service smbd.service\n'
            f'RequiresMountsFor={" ".join(branches)}\n'
            '[Mount]\n'
            f'What={":".join(branches)}\n'
            f'Where={v.mountpoint}\n'
            'Type=fuse.mergerfs\n'
            f'Options={",".join(MERGERFS_OPTS + (f"fsname=kstore-{v.name}",))}\n'
            '[Install]\nWantedBy=local-fs.target\n')


def _jbod_add_branch(v: Volume, disk: str):
    """Formate un disque du JBOD et monte sa branche (unité .mount dédiée)."""
    mp = jbod_branch(v.name, disk)
    if v.fs == 'ext4':
        run(['mkfs.ext4', '-q', '-F', '-L', f'jb-{v.name}'[:16], disk], timeout=3600)
    else:
        run(['mkfs.xfs', '-q', '-f', '-L', f'jb-{v.name}'[:12], '-m', 'reflink=1', disk], timeout=3600)
    os.makedirs(mp, exist_ok=True)
    unit = _unit_name(mp)
    write_atomic(f'{UNIT_DIR}/{unit}', _branch_unit_text(v.name, disk, v.fs, _uuid_of(disk)))
    systemctl('daemon-reload')
    systemctl('enable', '--now', unit)


def _jbod_remove_branch(vol: str, disk: str, effacer: bool = True):
    mp = jbod_branch(vol, disk)
    unit = _unit_name(mp)
    if os.path.exists(f'{UNIT_DIR}/{unit}'):
        systemctl('disable', '--now', unit, check=False)
        os.unlink(f'{UNIT_DIR}/{unit}')
        systemctl('daemon-reload')
    if os.path.isdir(mp) and not os.path.ismount(mp):
        try:
            os.rmdir(mp)
        except OSError:
            pass
    if effacer:
        run(['wipefs', '-a', disk], check=False)


def _jbod_enable(v: Volume, disks: list[str]):
    unit = _unit_name(v.mountpoint)
    os.makedirs(v.mountpoint, exist_ok=True)
    write_atomic(f'{UNIT_DIR}/{unit}', _mergerfs_unit_text(v, disks))
    systemctl('daemon-reload')
    systemctl('enable', '--now', unit)
    os.chmod(v.mountpoint, 0o755)


def _mkfs(v: Volume, dev: str):
    if v.fs == 'ext4':
        feats = 'quota,project' + (',ea_inode' if v.acl_master == 'smb' else '')
        argv = ['mkfs.ext4', '-q', '-F', '-L', v.name[:16], '-O', feats]
        ext = (['quotatype=usrquota:grpquota:prjquota'] if v.quota else []) + (['nodiscard'] if v.vdo else [])
        if ext:
            argv += ['-E', ','.join(ext)]
        run(argv + [dev], timeout=3600)
    elif v.fs == 'xfs':
        # VDO (lvmvdo(7)) : pas de discard au formatage, le volume neuf est déjà vide
        run(['mkfs.xfs', '-q', '-f', '-L', v.name[:12], '-m', 'reflink=1', *(['-K'] if v.vdo else []), dev],
            timeout=3600)


def _uuid_of(dev: str) -> str:
    run(['udevadm', 'settle'], check=False)
    u = run(['blkid', '-o', 'value', '-s', 'UUID', dev], quiet=True).stdout.strip()
    if not u:
        raise RuntimeError(f'UUID introuvable sur {dev}')
    return u


# Haute disponibilité : délai d'attente du périphérique d'un volume HA (comme x-systemd.device-timeout= de fstab, que
# systemd-fstab-generator traduit en JobRunningTimeoutSec= sur l'unité .device). Au démarrage, nfs-server-generator
# (nfs.systemd(7)) ajoute RequiresMountsFor= pour chaque chemin exporté : sur un nœud qui servait le cluster avant
# l'arrêt, le volume HA (sur DRBD, pas encore promu) était attendu 90 s (délai par défaut des périphériques) avant que
# le démarrage continue (banc lot L 2026-12-24 20:46 : local-fs.target à 1 min 31 s, « Timed out waiting for device »).
DELAI_PERIPH_HA = 10
DROPIN_HA = 'kstore-ha-delai.conf'


def _dropin_dir(dev_uuid: str) -> str:
    unit = run(['systemd-escape', '--path', '--suffix=device', f'/dev/disk/by-uuid/{dev_uuid}'],
               quiet=True).stdout.strip()
    return f'{UNIT_DIR}/{unit}.d'


def delais_ha() -> bool:
    """Délai court sur le périphérique de chaque volume HA (unités WantedBy=kstore-ha-actif.target) et de chaque volume
    d'un agrégat (LUN distantes : options _netdev,nofail), retiré pour les autres. Sans lui, un périphérique absent au
    démarrage (nœud passif, membre éteint) fait attendre 90 s nfs-server, que nfs-server-generator ordonne après les
    chemins exportés. Appelé à chaque montage et au démarrage du moteur (installations d'avant ce correctif). Vrai si
    modifié (daemon-reload à faire)."""
    voulus = set()
    for u in glob.glob(f'{UNIT_DIR}/srv-kstore-*.mount'):
        t = read(u, '') or ''
        m = re.search(r'^What=/dev/disk/by-uuid/(\S+)$', t, re.M)
        if m and (re.search(r'^WantedBy=kstore-ha-actif\.target$', t, re.M)
                  or re.search(r'^Options=.*\b_netdev\b.*\bnofail\b', t, re.M)):
            voulus.add(_dropin_dir(m.group(1)))
    texte = f'# Généré par kstore (volume haute disponibilité ou agrégat)\n[Unit]\nJobRunningTimeoutSec={DELAI_PERIPH_HA}\n'
    change = False
    for d in voulus:
        if read(f'{d}/{DROPIN_HA}') != texte:
            os.makedirs(d, exist_ok=True)
            write_atomic(f'{d}/{DROPIN_HA}', texte, 0o644)
            change = True
    for f in glob.glob(f'{UNIT_DIR}/dev-disk-by*.device.d/{DROPIN_HA}'):
        if os.path.dirname(f) not in voulus:
            os.unlink(f)
            try:
                os.rmdir(os.path.dirname(f))
            except OSError:
                pass
            change = True
    return change


def _enable_mount(v: Volume):
    dev = volume_device(v)
    unit = _unit_name(v.mountpoint)
    os.makedirs(v.mountpoint, exist_ok=True)
    write_atomic(f'{UNIT_DIR}/{unit}', _mount_unit_text(v, _uuid_of(dev), _backing(v)))
    delais_ha()
    systemctl('daemon-reload')
    systemctl('enable', '--now', unit)
    os.chmod(v.mountpoint, 0o755)


def _disable_mount(v: Volume):
    unit = _unit_name(v.mountpoint)
    if os.path.exists(f'{UNIT_DIR}/{unit}'):
        systemctl('disable', '--now', unit, check=False)
        os.unlink(f'{UNIT_DIR}/{unit}')
        delais_ha()
        systemctl('daemon-reload')
    if os.path.isdir(v.mountpoint) and not os.path.ismount(v.mountpoint):
        try:
            os.rmdir(v.mountpoint)
        except OSError:
            pass


def _gib(n):
    return f'{n / GIB:.1f} Gio' if n is not None else '—'


def _signature_free(byid: str, dks: list[dict]) -> bool:
    d = next((x for x in dks if x['byid'] == byid), None)
    if not d:
        raise PlanError(f'disque {byid} absent')
    if d['os']:
        raise PlanError(f'{byid} est le disque système')
    return d['empty']


def pv_libre(p: dict) -> int:
    """Place d'un PV gagnable par pvresize (disque agrandi) : taille du disque moins l'en-tête LVM et la taille
    utile. L'en-tête (pe_start) vaut 32 Mio sur une LUN iSCSI LIO : sans lui, une LUN neuve semblait « agrandie »
    et le plan ne se vidait jamais."""
    return (p.get('dev_size') or 0) - (p.get('pe_start') or 0) - (p.get('size') or 0)


def plan(desired: DesiredState, obs: dict, dks: list[dict]) -> list[Unit]:
    units: list[Unit] = []
    st = obs
    in_use = _disks_in_use(st)

    def libre(byid):
        if byid in in_use:
            return
        if not _signature_free(byid, dks):
            raise PlanError(f'{byid} n\'est pas vide (signature présente) : l\'effacer d\'abord dans « Disques »')

    occupes = _maint().busy_devices()     # disques engagés dans un assistant en cours (remplacement, agrandissement)
    # ---- RAID
    for r in desired.raids:
        o = st['raids'].get(r.name)
        if o:
            if o['level'] != r.level:
                raise PlanError(f'RAID {r.name} : niveau {o["level"]} existant, changement non pris en charge')
            units += _plan_raid_existant(r, o, libre, occupes, desired)
            continue
        for d in r.disks + r.spares:
            libre(d)

        def do(r=r):
            fault('raid')
            sec = [f'--spare-devices={len(r.spares)}', *r.spares] if r.spares else []
            run(['mdadm', '--create', f'/dev/md/{r.name}', '--run', '--metadata=1.2', f'--level={r.level}',
                 f'--raid-devices={len(r.disks)}', f'--name={r.name}', *r.disks, *sec], timeout=600)
            _mdadm_conf()

        def undo(r=r):
            run(['mdadm', '--stop', f'/dev/md/{r.name}'], check=False)
            for d in r.disks + r.spares:
                run(['mdadm', '--zero-superblock', d], check=False)
            _mdadm_conf()
        apres = f'RAID {r.level} sur {len(r.disks)} disques' + (f' + {len(r.spares)} de secours' if r.spares else '')
        units.append(Unit('raid', f'RAID {r.name}', [Step('md.create', f'/dev/md/{r.name}', '—', apres)], do, undo,
                          impact='aucune redondance : la perte d\'un disque perd tout le volume'
                          if r.level == '0' else ''))
    # ---- ZFS
    for z in desired.zpools:
        if z.name in st['zpools']:
            units += _plan_zpool_aux(z, st['zpools'][z.name], libre, occupes)
            continue
        for d in z.disks + z.spares + z.cache + z.log:
            if d.startswith('/dev/disk/'):
                libre(d)
        # pool sur disque répliqué (haute disponibilité) : hors du cache d'import (jamais importé au démarrage ; le
        # nœud qui détient la ressource l'importe, celui qui la rend l'exporte — kstore/agent/ha.py)
        cache = ['-o', 'cachefile=none'] if any(d.startswith('/dev/drbd/') for d in z.disks) else []

        def do(z=z, cache=cache):
            fault('zpool')
            lay = [] if z.layout == 'stripe' else [z.layout]
            run(['zpool', 'create', '-f', '-o', 'ashift=12', *cache, '-O', 'acltype=posixacl', '-O', 'xattr=sa',
                 '-O', 'compression=lz4', '-O', 'atime=off', '-m', 'none', z.name, *lay, *z.disks, *_zaux_args(z)])

        def undo(z=z):
            run(['zpool', 'destroy', '-f', z.name], check=False)
        apres = f'{z.layout} sur {len(z.disks)} disques' + ''.join(
            f' + {len(x)} {n}' for x, n in ((z.spares, 'de secours'), (z.cache, 'cache SSD'), (z.log, 'journal SSD')) if x)
        units.append(Unit('zpool', f'Pool ZFS {z.name}', [Step('zpool.create', z.name, '—', apres)], do, undo,
                          impact='aucune redondance : la perte d\'un disque perd tout le pool'
                          if z.layout == 'stripe' and len(z.disks) > 1 and not z.disks[0].startswith('/dev/drbd/')
                          else ''))
    # ---- VG
    for vg in desired.volume_groups:
        o = st['vgs'].get(vg.name)
        if o is None:
            for p in vg.pvs:
                if p.startswith('/dev/disk/'):
                    libre(p)

            def do(vg=vg):
                fault('vg')
                for p in vg.pvs:
                    run(['pvcreate', '-y', p])
                run(['vgcreate', '--addtag', TAG, vg.name, *vg.pvs])
                if vg.thin_pool:
                    _thin_create(vg)

            def undo(vg=vg):
                run(['vgremove', '-y', '-f', vg.name], check=False)
                for p in vg.pvs:
                    run(['pvremove', '-y', p], check=False)
            steps = [Step('vg.create', vg.name, '—', f'{len(vg.pvs)} PV')]
            if vg.thin_pool:
                steps.append(Step('lv.thinpool', f'{vg.name}/{vg.thin_pool.name}', '—', f'{vg.thin_pool.size_gib} Gio'))
            units.append(Unit('vg', f'Groupe {vg.name}', steps, do, undo))
            continue
        if TAG not in o['tags']:
            raise PlanError(f'groupe {vg.name} existant mais non géré par kstore')
        presents = {p['id'] for p in o['pvs']}
        for p in vg.pvs:
            if p not in presents:
                if p.startswith('/dev/disk/'):
                    libre(p)

                def do(vg=vg, p=p):
                    run(['pvcreate', '-y', p])
                    run(['vgextend', vg.name, p])

                def undo(vg=vg, p=p):
                    run(['vgreduce', vg.name, p], check=False)
                    run(['pvremove', '-y', p], check=False)
                units.append(Unit('vg', f'Groupe {vg.name} : ajout de PV', [Step('vg.extend', vg.name, '—', p)],
                                  do, undo))
        for p in o['pvs']:
            if p.get('cache_for'):
                continue        # disque de cache lvmcache d'un volume (géré avec le volume)
            if p['id'] not in vg.pvs:
                raise PlanError(f'retrait du PV {p["id"]} de {vg.name} non pris en charge (pvmove manuel)')
            if p['dev_size'] and p['size'] and pv_libre(p) > 8 * (1 << 20):
                units.append(Unit('grow', f'PV {p["id"]} agrandi', [Step('pv.resize', p['id'], _gib(p['size']),
                                                                         _gib(p['dev_size']))],
                                  lambda p=p: run(['pvresize', p['dev']])))
        if vg.thin_pool:
            tp = o['thin_pool']
            if tp is None:
                units.append(Unit('vg', f'Pool fin {vg.name}', [Step('lv.thinpool', f'{vg.name}/{vg.thin_pool.name}',
                                                                     '—', f'{vg.thin_pool.size_gib} Gio')],
                                  lambda vg=vg: _thin_create(vg),
                                  lambda vg=vg: run(['lvremove', '-y', f'{vg.name}/{vg.thin_pool.name}'], check=False)))
            elif vg.thin_pool.size_gib * GIB > tp['size'] + (64 << 20):
                units.append(Unit('grow', f'Pool fin {vg.name} agrandi',
                                  [Step('lv.extend', f'{vg.name}/{tp["name"]}', _gib(tp['size']),
                                        f'{vg.thin_pool.size_gib} Gio')],
                                  lambda vg=vg, tp=tp: run(['lvextend', '-L', f'{vg.thin_pool.size_gib}G',
                                                            f'{vg.name}/{tp["name"]}'])))
            elif vg.thin_pool.size_gib * GIB < tp['size'] - (64 << 20):
                raise PlanError('réduction d\'un pool fin impossible')
    # ---- volumes
    for v in desired.volumes:
        o = st['volumes'].get(v.name)
        if o is not None and v.fs == 'none' and o.get('fs_lu'):
            # volume bloc (LUN) que le client a formaté lui-même : le système de fichiers lu dedans est le sien, pas un
            # changement de type (banc lot L 2026-12-24 : LUN servie par le cluster, ext4 posé par le client → plan
            # refusé sur le nœud promu, « changement de système de fichiers (ext4 → none) »)
            o = {k: x for k, x in o.items() if k not in ('fs', 'mounted', 'fs_lu')} | {'fs': 'none'}
        if o is None:
            units.append(_unit_volume_create(v, libre))
            if v.cache:
                units.append(_unit_cache_attach(v, libre))
            continue
        if v.jbod and 'jbod' in o['backing']:
            units += _plan_jbod_existant(v, o, libre)
        elif o['backing'] != _backing(v):
            raise PlanError(f'volume {v.name} : changement de support non pris en charge')
        if o.get('fs') and o['fs'] != v.fs and not (v.fs == 'none' and o['fs'] == 'none'):
            raise PlanError(f'volume {v.name} : changement de système de fichiers ({o["fs"]} → {v.fs}) impossible')
        if v.vg and bool(v.vdo) != bool(o.get('vdo')):
            raise PlanError(f'volume {v.name} : conversion {"vers" if v.vdo else "depuis"} VDO impossible '
                            '(créer un nouveau volume et copier les données)')
        if v.zpool:
            u = _unit_zfs_props(v, o)
            if u:
                units.append(u)
        if v.vdo and o.get('vdo'):
            units += _plan_vdo_existant(v, o)
            u = _unit_vdo_montage(v)
            if u:
                units.append(u)
        if v.vg and not v.thin:
            units += _plan_cache_existant(v, o, libre)
        if v.vg or (v.zpool and v.fs == 'none'):
            cible = v.size_gib * GIB
            actuel = o.get('size') or 0
            if cible > actuel + (16 << 20):
                units.append(_unit_volume_grow(v, actuel))
            elif cible < actuel - (16 << 20):
                raise PlanError(f'volume {v.name} : réduction non prise en charge ({_gib(actuel)} → {v.size_gib} Gio)')
        elif (v.disk or v.md) and o.get('fs_total') and o.get('size'):
            if o['size'] - o['fs_total'] > max(64 << 20, o['size'] // 100):
                units.append(_unit_volume_grow(v, o['fs_total']))
        if v.fs in ('ext4', 'xfs') and not o.get('mounted'):
            units.append(Unit('volume', f'Montage {v.name}', [Step('mount.enable', v.mountpoint, 'démonté', 'monté')],
                              (lambda v=v: _jbod_enable(v, v.jbod)) if v.jbod else (lambda v=v: _enable_mount(v)),
                              lambda v=v: _disable_mount(v)))
    # ---- suppressions (volumes gérés absents de l'état désiré)
    voulus = {v.name for v in desired.volumes}
    for name, o in st['volumes'].items():
        if name in voulus:
            continue
        units.append(_unit_volume_delete(name, o))
    for name, o in st['vgs'].items():
        if TAG in o['tags'] and name not in {vg.name for vg in desired.volume_groups}:
            restants = [v for v in st['volumes'].values() if v['backing'].get('vg') == name and v['name'] in voulus]
            if restants:
                raise PlanError(f'groupe {name} : encore utilisé par {restants[0]["name"]}')

            def do(name=name, o=o):
                run(['vgremove', '-y', '-f', name])
                for p in o['pvs']:
                    run(['pvremove', '-y', p['dev']], check=False)
                    effacer_membre(p['id'])
            units.append(Unit('delete-vg', f'Suppression du groupe {name}', [Step('vg.remove', name, f'{len(o["pvs"])} PV', '—')],
                              do, None, impact='données détruites', confirm=[name]))
    for name in st['zpools']:
        if name not in {z.name for z in desired.zpools}:
            if any(v['backing'].get('zpool') == name and v['name'] in voulus for v in st['volumes'].values()):
                raise PlanError(f'pool {name} encore utilisé')
            z = st['zpools'][name]
            membres = sorted({*z['disks'], *(z.get('spares') or []), *(z.get('cache') or []), *(z.get('log') or [])})

            def do(name=name, membres=membres):
                run(['zpool', 'destroy', '-f', name])
                for d in membres:
                    effacer_membre(d)
            units.append(Unit('delete-pool', f'Destruction du pool {name}', [Step('zpool.destroy', name, 'présent', '—')],
                              do, None, impact='données détruites', confirm=[name]))
    vgs_gardes = {vg.name for vg in desired.volume_groups}
    for name, r in st['raids'].items():
        if name not in {x.name for x in desired.raids}:
            # un groupe posé sur ce RAID et supprimé dans le même plan (unité ci-dessus, jouée avant) ne le retient pas
            if any(p['id'] == f'/dev/md/{name}' for n, vg in st['vgs'].items() for p in vg['pvs']
                   if n in vgs_gardes or TAG not in vg['tags']):
                raise PlanError(f'RAID {name} encore utilisé par un groupe')

            def do(name=name, r=r):
                run(['mdadm', '--stop', f'/dev/md/{name}'])
                for d in sorted({*r['disks'], *(r.get('spares') or []), *(r.get('faulty') or [])}):
                    run(['mdadm', '--zero-superblock', d], check=False)
                    effacer_membre(d)
                _mdadm_conf()
            units.append(Unit('delete-pool', f'Arrêt du RAID {name}', [Step('md.stop', f'/dev/md/{name}', 'actif', '—')],
                              do, None, impact='données détruites', confirm=[name]))
    return units



def _maint():
    from . import maintenance
    return maintenance


def _md_consumer_grow(name: str):
    """Après agrandissement d'un RAID : PV agrandi (groupe LVM) ou système de fichiers étendu (volume sur le RAID)."""
    dev = f'/dev/md/{name}'
    for r in _lvm('pvs', 'pv_name,vg_name'):
        if resolve(r['pv_name']) == resolve(dev):
            run(['pvresize', dev])
            return 'pv'
    for meta in observe_mount_units().values():
        if meta.get('backing', {}).get('md') == name:
            if meta['fs'] == 'ext4':
                run(['resize2fs', dev], timeout=3600)
            elif meta['fs'] == 'xfs':
                run(['xfs_growfs', meta['mountpoint']], timeout=3600)
            return 'fs'
    return None


def _plan_raid_existant(r, o: dict, libre, occupes: set, desired: DesiredState) -> list[Unit]:
    units = []
    md = f'/dev/md/{r.name}'
    nouveaux = [d for d in r.disks if d not in o['disks'] and d not in occupes]
    if nouveaux:
        manquants = [d for d in o['disks'] if d not in r.disks and d not in occupes]
        if manquants:
            raise PlanError(f'RAID {r.name} : changer un disque passe par l\'assistant « Remplacer un disque »')
        raise PlanError(f'RAID {r.name} : ajout de disque de données non pris en charge (RAID {r.level})')
    # disques de secours
    for d in r.spares:
        if d in o.get('spares', []) or d in occupes:
            continue
        if d in o['disks']:
            continue        # secours déjà entré en service (reconstruction après une panne) : voir l'état de santé
        libre(d)

        def do(d=d):
            fault('raid')
            run(['mdadm', md, '--add-spare', d])
            _mdadm_conf()

        def undo(d=d):
            run(['mdadm', md, '--remove', d], check=False)
            run(['mdadm', '--zero-superblock', d], check=False)
        units.append(Unit('raid', f'RAID {r.name} : disque de secours', [Step('md.spare.add', md, '—', d)], do, undo))
    for d in o.get('spares', []):
        if d in r.spares or d in r.disks or d in occupes:
            continue

        def do(d=d):
            run(['mdadm', md, '--remove', d])
            run(['mdadm', '--zero-superblock', d], check=False)
            _mdadm_conf()

        def undo(d=d):
            run(['mdadm', md, '--add-spare', d], check=False)
        units.append(Unit('raid', f'RAID {r.name} : retrait du disque de secours', [Step('md.spare.remove', md, d, '—')],
                          do, undo))
    return units


def _zaux_args(z) -> list[str]:
    args = []
    if z.spares:
        args += ['spare', *z.spares]
    if z.cache:
        args += ['cache', *z.cache]
    if z.log:
        args += ['log', *(['mirror'] if len(z.log) == 2 else []), *z.log]
    return args


def _plan_zpool_aux(z, o: dict, libre, occupes: set) -> list[Unit]:
    """Disques de secours, cache (L2ARC) et journal (SLOG) d'un pool existant : ajout (zpool add) / retrait
    (zpool remove)."""
    units = []
    noms = {'spare': 'disque de secours', 'cache': 'cache SSD', 'log': 'journal SSD'}
    for role, voulus, presents in (('spare', z.spares, o.get('spares', [])), ('cache', z.cache, o.get('cache', [])),
                                   ('log', z.log, o.get('log', []))):
        ajout = [d for d in voulus if d not in presents and d not in occupes]
        retrait = [d for d in presents if d not in voulus and d not in occupes]
        if ajout:
            for d in ajout:
                libre(d)
            miroir = ['mirror'] if role == 'log' and len(ajout) == 2 else []

            def do(role=role, ajout=ajout, miroir=miroir):
                fault('zpool')
                run(['zpool', 'add', '-f', z.name, role, *miroir, *ajout])

            def undo(ajout=ajout):
                for d in ajout:
                    run(['zpool', 'remove', z.name, d], check=False)
            units.append(Unit('zpool', f'Pool ZFS {z.name} : {noms[role]}',
                              [Step(f'zpool.add.{role}', z.name, '—', ', '.join(ajout))], do, undo))
        if retrait:
            def do(retrait=retrait):
                for d in retrait:
                    run(['zpool', 'remove', z.name, d])

            def undo(role=role, retrait=retrait):
                run(['zpool', 'add', '-f', z.name, role, *retrait], check=False)
            units.append(Unit('zpool', f'Pool ZFS {z.name} : retrait {noms[role]}',
                              [Step(f'zpool.remove.{role}', z.name, ', '.join(retrait), '—')], do, undo))
    return units


def zfs_props_voulues(v: Volume) -> dict[str, str | None]:
    """Propriétés ZFS désirées d'un dataset / zvol ; None = héritée (zfs inherit) ou absente (quota « none »)."""
    p: dict[str, str | None] = {'compression': None if v.compression == 'inherit' else v.compression,
                                'dedup': 'on' if v.dedup else None}
    if v.fs == 'zfs':
        taille = f'{v.size_gib * GIB}' if v.size_gib else None
        p['refquota'] = taille if v.zfs_quota == 'refquota' else None
        p['quota'] = taille if v.zfs_quota == 'quota' else None
        p['refreservation'] = f'{v.reserve_gib * GIB}' if v.reserve_gib else None
    return p


QUOTAS_ZFS = ('refquota', 'quota', 'refreservation')


def _zfs_prop_actuelle(o: dict, prop: str) -> str | None:
    x = (o.get('zfs') or {}).get(prop) or {}
    val = x.get('value')
    if prop in QUOTAS_ZFS:
        return None if val in (None, '', '-', '0', 'none') else val
    if prop == 'dedup':
        return None if val in (None, 'off') else 'on'
    return val if x.get('local') else None


def _zfs_set(ds: str, prop: str, val: str | None):
    if val is None:
        if prop in QUOTAS_ZFS:
            run(['zfs', 'set', f'{prop}=none', ds])
        else:
            run(['zfs', 'inherit', prop, ds])
    else:
        run(['zfs', 'set', f'{prop}={val}', ds])


def _aff(prop: str, val: str | None) -> str:
    if val is None:
        return 'aucune' if prop in QUOTAS_ZFS else 'héritée' if prop == 'compression' else 'non'
    return _gib(int(val)) if prop in QUOTAS_ZFS else val


def _unit_zfs_props(v: Volume, o: dict) -> Unit | None:
    ds = o.get('dataset') or f'{v.zpool}/{v.name}'
    voulu = zfs_props_voulues(v)
    avant = {k: _zfs_prop_actuelle(o, k) for k in voulu}
    diff = {k: x for k, x in voulu.items() if x != avant[k]}
    if not diff:
        return None
    # ordre : on relâche une limite avant d'en poser une autre (quota ⇄ refquota, réservation sous la limite)
    ordre = sorted(diff, key=lambda k: (diff[k] is not None, k))

    def do():
        fault('volume')
        for k in ordre:
            _zfs_set(ds, k, diff[k])

    def undo():
        for k in reversed(ordre):
            _zfs_set(ds, k, avant[k])
    impact = ''
    if diff.get('dedup') == 'on':
        impact = ('déduplication : table en mémoire vive (compter 1 à 5 Gio de RAM par Tio de données uniques) ; '
                  's\'applique aux nouvelles écritures')
    elif 'compression' in diff:
        impact = 's\'applique aux nouvelles écritures (les données déjà écrites restent telles quelles)'
    return Unit('volume', f'Propriétés ZFS de {v.name}', [Step(f'zfs.set.{k}', ds, _aff(k, avant[k]), _aff(k, diff[k]))
                                                         for k in ordre], do, undo, impact=impact)


def _vdo_pool(v: Volume) -> str:
    return f'{v.name}_vpool'        # « _ » interdit dans les noms de volume : aucune collision possible


def _vdo_set(pool: str, avant: tuple, apres: tuple):
    # lvchange refuse une option déjà à la valeur demandée (code 5, « already uses ») : seulement ce qui change
    yn = lambda b: 'y' if b else 'n'
    argv = ['lvchange']
    if bool(avant[0]) != bool(apres[0]):
        argv += ['--compression', yn(apres[0])]
    if bool(avant[1]) != bool(apres[1]):
        argv += ['--deduplication', yn(apres[1])]
    if len(argv) > 1:
        run(argv + [pool])


def _unit_vdo_montage(v: Volume) -> Unit | None:
    """Unité de montage d'un volume VDO créée avant les correctifs du 2026-12-23 (sans « discard », sans
    kstore-vdo.service) : réécrite, puis remontage à chaud avec discard."""
    if v.fs == 'none':
        return None
    chemin = f'{UNIT_DIR}/{_unit_name(v.mountpoint)}'
    texte = read(chemin, '') or ''
    m = re.search(r'^What=/dev/disk/by-uuid/(\S+)$', texte, re.M)
    if not m:
        return None
    voulu = _mount_unit_text(v, m.group(1), _backing(v))
    if texte == voulu:
        return None

    def do():
        write_atomic(chemin, voulu)
        systemctl('daemon-reload')
        run(['mount', '-o', 'remount,discard', v.mountpoint])

    def undo():
        write_atomic(chemin, texte)
        systemctl('daemon-reload')
    return Unit('volume', f'Montage de {v.name} (VDO) mis à jour',
                [Step('mount.unit', v.mountpoint, 'ancienne unité', 'discard + activation kstore-vdo.service')],
                do, undo, impact='sans arrêt du volume ; les blocs effacés sont rendus au pool VDO')


def _plan_vdo_existant(v: Volume, o: dict) -> list[Unit]:
    units = []
    vd = o['vdo']
    pool = f'{v.vg}/{vd.get("pool") or _vdo_pool(v)}'
    comp, dedup = v.compression != 'off', v.dedup
    if (comp, dedup) != (vd.get('compression'), vd.get('dedup')):
        avant = (vd.get('compression'), vd.get('dedup'))
        yn = lambda b: 'y' if b else 'n'
        units.append(Unit('volume', f'VDO de {v.name}',
                          [Step('vdo.set', pool, f'compression {yn(avant[0])}, déduplication {yn(avant[1])}',
                                f'compression {yn(comp)}, déduplication {yn(dedup)}')],
                          lambda: _vdo_set(pool, avant, (comp, dedup)), lambda: _vdo_set(pool, (comp, dedup), avant),
                          impact='s\'applique aux nouvelles écritures'))
    taille = vd.get('pool_size') or 0
    if v.vdo_pool_gib * GIB > taille + (64 << 20):
        units.append(Unit('grow', f'Pool VDO de {v.name} agrandi',
                          [Step('lv.extend', pool, _gib(taille), f'{v.vdo_pool_gib} Gio')],
                          lambda: run(['lvextend', '-L', f'{v.vdo_pool_gib}G', pool]), None,
                          impact='irréversible : un pool VDO ne se réduit pas'))
    elif v.vdo_pool_gib * GIB < taille - (64 << 20):
        raise PlanError(f'volume {v.name} : réduction du pool VDO impossible')
    return units


def _cache_lv(v: Volume) -> str:
    return f'{v.name}_cache'


def _cache_attach(v: Volume):
    lv = f'{v.vg}/{v.name}'
    run(['pvcreate', '-y', v.cache])
    run(['vgextend', v.vg, v.cache])
    run(['pvchange', '--addtag', f'kstore-cache:{v.name}', v.cache])
    run(['lvcreate', '-y', '-n', _cache_lv(v), '-l', '100%PVS', v.vg, v.cache])
    run(['lvconvert', '-y', '--type', 'cache', '--cachevol', _cache_lv(v), '--cachemode', v.cache_mode, lv])


def _cache_detach(vg: str, vol: str, disk: str | None):
    """Détache le cache (écriture différée : vidage des blocs en attente d'abord) puis rend le disque."""
    run(['lvconvert', '-y', '--uncache', f'{vg}/{vol}'], check=False, timeout=7200)
    if disk:
        run(['vgreduce', vg, disk], check=False)
        run(['pvremove', '-y', disk], check=False)


def _unit_cache_attach(v: Volume, libre) -> Unit:
    libre(v.cache)
    return Unit('volume', f'Cache SSD de {v.name}', [Step('lvmcache.attach', f'{v.vg}/{v.name}', '—',
                                                           f'{os.path.basename(v.cache)} ({v.cache_mode})')],
                lambda: (fault('volume'), _cache_attach(v)), lambda: _cache_detach(v.vg, v.name, v.cache),
                impact='écriture différée (writeback) : la perte du SSD perd les écritures pas encore recopiées'
                if v.cache_mode == 'writeback' else '')


def _plan_cache_existant(v: Volume, o: dict, libre) -> list[Unit]:
    c = o.get('cache')
    if not v.cache and not c:
        return []
    if v.cache and not c:
        return [_unit_cache_attach(v, libre)]
    if c and not v.cache:
        return [Unit('volume', f'Retrait du cache SSD de {v.name}', [Step('lvmcache.detach', f'{v.vg}/{v.name}',
                                                                         os.path.basename(c['disk'] or '?'), '—')],
                     lambda: _cache_detach(v.vg, v.name, c['disk']), None,
                     impact='le disque de cache est rendu (vidé puis retiré du groupe)')]
    if c['disk'] != v.cache:
        raise PlanError(f'volume {v.name} : changer de disque de cache = retirer le cache puis en ajouter un')
    if c.get('mode') and c['mode'] != v.cache_mode:
        avant = c['mode']
        return [Unit('volume', f'Mode du cache SSD de {v.name}', [Step('lvmcache.mode', f'{v.vg}/{v.name}', avant,
                                                                      v.cache_mode)],
                     lambda: run(['lvchange', '-y', '--cachemode', v.cache_mode, f'{v.vg}/{v.name}'], timeout=7200),
                     lambda: run(['lvchange', '-y', '--cachemode', avant, f'{v.vg}/{v.name}'], timeout=7200))]
    return []


def _plan_jbod_existant(v: Volume, o: dict, libre) -> list[Unit]:
    actuels = o['backing']['jbod']
    retires = [d for d in actuels if d not in v.jbod]
    if retires:
        raise PlanError(f'JBOD {v.name} : un disque ne se retire pas (ses fichiers seraient perdus) : '
                        f'{", ".join(os.path.basename(d) for d in retires)}')
    nouveaux = [d for d in v.jbod if d not in actuels]
    if not nouveaux:
        return []
    for d in nouveaux:
        libre(d)

    def do():
        fault('grow')
        for d in nouveaux:
            _jbod_add_branch(v, d)
            # ajout à chaud (mergerfs : fichier de contrôle .mergerfs, attribut user.mergerfs.branches, « +> » = à la fin)
            run(['setfattr', '-n', 'user.mergerfs.branches', '-v', f'+>{jbod_branch(v.name, d)}',
                 f'{v.mountpoint}/.mergerfs'])
        write_atomic(f'{UNIT_DIR}/{_unit_name(v.mountpoint)}', _mergerfs_unit_text(v, v.jbod))
        systemctl('daemon-reload')
    return [Unit('grow', f'JBOD {v.name} agrandi', [Step('mergerfs.add', v.name, f'{len(actuels)} disques',
                                                         f'{len(v.jbod)} disques')], do, None,
                 impact='irréversible : le disque ajouté reçoit de nouveaux fichiers')]

def _thin_create(vg):
    tp = vg.thin_pool
    run(['lvcreate', '--type', 'thin-pool', '-L', f'{tp.size_gib}G', '-n', tp.name, '--addtag', TAG, vg.name])
    _thin_profile()
    run(['lvchange', '--metadataprofile', 'kstore-thin', f'{vg.name}/{tp.name}'])


def _thin_profile():
    write_atomic(LVM_PROFILE, '# kstore : extension automatique du pool fin (dmeventd)\n'
                              'activation {\n\tthin_pool_autoextend_threshold = 80\n'
                              '\tthin_pool_autoextend_percent = 20\n}\n')


def _mdadm_conf():
    scan = run(['mdadm', '--detail', '--scan'], check=False, quiet=True).stdout
    base = [l for l in (read('/etc/mdadm/mdadm.conf', '') or '').splitlines() if not l.startswith('ARRAY')]
    write_atomic('/etc/mdadm/mdadm.conf', '\n'.join(base + scan.splitlines()) + '\n')
    run(['update-initramfs', '-u'], check=False, timeout=900)


def _unit_volume_create(v: Volume, libre) -> Unit:
    if v.disk:
        libre(v.disk)
    steps = []
    if v.vg:
        steps.append(Step('lv.create', f'{v.vg}/{v.name}', '—', f'{v.size_gib} Gio' + (' fin' if v.thin else '')))
    elif v.zpool:
        steps.append(Step('zfs.create', f'{v.zpool}/{v.name}', '—',
                          f'zvol {v.size_gib} Gio' if v.fs == 'none' else 'dataset' +
                          (f' (quota {v.size_gib} Gio)' if v.size_gib else '')))
    if v.fs in ('ext4', 'xfs'):
        steps.append(Step('fs.mkfs', v.name, '—', v.fs + (' (ea_inode)' if v.fs == 'ext4' and v.acl_master == 'smb'
                                                          else '') + (' + quotas' if v.quota else '')))
        steps.append(Step('mount.enable', v.mountpoint, '—', 'monté'))

    if v.jbod:
        for d in v.jbod:
            libre(d)
        steps = [Step('fs.mkfs', f'{v.name} ({len(v.jbod)} disques)', '—', f'{v.fs} sur chaque disque'),
                 Step('mergerfs.mount', v.mountpoint, '—', f'JBOD mergerfs de {len(v.jbod)} disques')]
    if v.vdo:
        steps[0] = Step('lv.create', f'{v.vg}/{v.name}', '—', f'VDO {v.size_gib} Gio logiques sur {v.vdo_pool_gib} Gio '
                        f'(compression {"non" if v.compression == "off" else "LZ4"}, '
                        f'déduplication {"oui" if v.dedup else "non"})')
    if v.zpool:
        props = {k: x for k, x in zfs_props_voulues(v).items() if x is not None and k not in ('refquota', 'quota')}
        if props:
            steps.append(Step('zfs.props', f'{v.zpool}/{v.name}', '—', ', '.join(f'{k}={_aff(k, x)}'
                                                                               for k, x in props.items())))

    def do():
        fault('volume')
        if v.jbod:
            for d in v.jbod:
                _jbod_add_branch(v, d)
            _jbod_enable(v, v.jbod)
            return
        if v.vg and v.vdo:
            yn = lambda b: 'y' if b else 'n'
            run(['lvcreate', '-y', '--type', 'vdo', '-n', v.name, '--addtag', TAG, '-L', f'{v.vdo_pool_gib}G',
                 '-V', f'{v.size_gib}G', '--compression', yn(v.compression != 'off'), '--deduplication', yn(v.dedup),
                 f'{v.vg}/{_vdo_pool(v)}'], timeout=1800)
            # lvcreate --type vdo pose --addtag sur le pool seulement (vérifié, lvm2 2.03.31) : le volume aussi
            run(['lvchange', '--addtag', TAG, f'{v.vg}/{v.name}'])
        elif v.vg:
            argv = ['lvcreate', '-y', '-n', v.name, '--addtag', TAG]
            vgobj_thin = v.thin
            if vgobj_thin:
                pool = _thin_pool_name(v.vg)
                argv += ['-V', f'{v.size_gib}G', '--thinpool', pool, v.vg]
            else:
                argv += ['-L', f'{v.size_gib}G', '-W', 'y', v.vg]
            run(argv)
        elif v.zpool:
            opts = []
            for k, x in zfs_props_voulues(v).items():
                if x is not None:
                    opts += ['-o', f'{k}={x}']
            if v.fs == 'none':
                run(['zfs', 'create', '-V', f'{v.size_gib}G', '-o', f'kstore:volume={v.name}', *opts,
                     f'{v.zpool}/{v.name}'])
            else:
                run(['zfs', 'create', '-o', f'mountpoint={v.mountpoint}', '-o', f'kstore:volume={v.name}', *opts,
                     f'{v.zpool}/{v.name}'])
            return
        if v.fs in ('ext4', 'xfs'):
            dev = volume_device(v)
            _mkfs(v, dev)
            _enable_mount(v)

    def undo():
        if v.jbod:
            _disable_mount(v)
            for d in v.jbod:
                _jbod_remove_branch(v.name, d)
            return
        if v.mountpoint and v.fs != 'zfs':
            _disable_mount(v)
        if v.vg:
            run(['lvremove', '-y', f'{v.vg}/{v.name}'], check=False)
            if v.vdo:
                run(['lvremove', '-y', f'{v.vg}/{_vdo_pool(v)}'], check=False)
        elif v.zpool:
            run(['zfs', 'destroy', '-r', f'{v.zpool}/{v.name}'], check=False)
        elif v.disk or v.md:
            run(['wipefs', '-a', volume_device(v)], check=False)
    impact = ''
    if v.jbod:
        impact = ('aucune redondance : la perte d\'un disque perd seulement les fichiers de ce disque')
    elif v.dedup and v.zpool:
        impact = 'déduplication : table en mémoire vive (compter 1 à 5 Gio de RAM par Tio de données uniques)'
    return Unit('volume', f'Volume {v.name}', steps, do, undo, impact=impact)


def _thin_pool_name(vg):
    for r in _lvm('lvs', 'lv_name,vg_name,segtype'):
        if r['vg_name'] == vg and r['segtype'] == 'thin-pool':
            return r['lv_name']
    raise RuntimeError(f'pas de pool fin dans {vg}')


def _unit_volume_grow(v: Volume, actuel: int) -> Unit:
    cible = f'{v.size_gib} Gio' if v.size_gib else 'taille du disque'
    steps = [Step('volume.grow', v.name, _gib(actuel), cible)]

    def do():
        fault('grow')
        if v.vg:
            run(['lvextend', '-L', f'{v.size_gib}G', f'{v.vg}/{v.name}'])
        elif v.zpool:
            run(['zfs', 'set', f'volsize={v.size_gib}G', f'{v.zpool}/{v.name}'])
            return
        if v.fs == 'ext4':
            run(['resize2fs', volume_device(v)], timeout=3600)
        elif v.fs == 'xfs':
            run(['xfs_growfs', v.mountpoint], timeout=3600)
    imp = 'irréversible (XFS ne se réduit jamais ; ext4 seulement hors ligne)' if v.fs in ('ext4', 'xfs') else \
        'les clients bloc doivent relire la taille (rescan)'
    return Unit('grow', f'Agrandissement de {v.name}', steps, do, None, impact=imp)


def _unit_volume_delete(name: str, o: dict) -> Unit:
    def do():
        fault('delete-volume')
        if o.get('unit'):
            systemctl('disable', '--now', o['unit'], check=False)
            if os.path.exists(f'{UNIT_DIR}/{o["unit"]}'):
                os.unlink(f'{UNIT_DIR}/{o["unit"]}')
            systemctl('daemon-reload')
        for s in observe()['snapshots']:
            if s['volume'] == name:
                snapshot_delete(s['id'])
        b = o['backing']
        if 'vg' in b:
            if o.get('cache'):
                _cache_detach(b['vg'], name, o['cache'].get('disk'))
            run(['lvremove', '-y', f'{b["vg"]}/{name}'])
            if o.get('vdo') and o['vdo'].get('pool'):
                run(['lvremove', '-y', f'{b["vg"]}/{o["vdo"]["pool"]}'], check=False)
        elif 'zpool' in b:
            run(['zfs', 'destroy', '-r', o['dataset']])
        elif 'jbod' in b:
            for d in b['jbod']:
                _jbod_remove_branch(name, d)
            jd = f'{JBOD_ROOT}/{name}'
            if os.path.isdir(jd) and not os.listdir(jd):
                os.rmdir(jd)
        else:
            run(['wipefs', '-a', o['dev']])
        mp = o.get('mountpoint')
        if mp and os.path.isdir(mp) and not os.path.ismount(mp):
            os.rmdir(mp)
        snapdir = f'{SNAPROOT}/{name}'
        if os.path.isdir(snapdir) and not os.listdir(snapdir):
            os.rmdir(snapdir)
    return Unit('delete-volume', f'Suppression du volume {name}', [Step('volume.remove', name, _gib(o.get('size')),
                                                                       '—')],
                do, None, impact='données détruites', confirm=[name])


# --------------------------------------------------------------------------------------------- quotas
def quota_report(mountpoint: str) -> dict[int, dict]:
    p = run(['repquota', '-P', '-p', '-n', '-O', 'csv', mountpoint], check=False, quiet=True)
    out = {}
    lines = p.stdout.splitlines()
    if not lines:
        return out
    head = [h.strip() for h in lines[0].split(',')]
    for l in lines[1:]:
        f = [x.strip() for x in l.split(',')]
        row = dict(zip(head, f))
        ident = row.get('Project') or row.get('Project ID') or f[0]
        ident = ident.lstrip('#')
        if not ident.isdigit():
            continue
        out[int(ident)] = {'used_kib': _num(row.get('BlockUsed')), 'soft_kib': _num(row.get('BlockSoftLimit')),
                           'hard_kib': _num(row.get('BlockHardLimit'))}
    return out


def _project_of(path: str) -> int | None:
    p = run(['lsattr', '-pd', path], check=False, quiet=True)
    if p.returncode != 0:
        return None
    tok = p.stdout.split()
    return int(tok[0]) if tok and tok[0].isdigit() else None


def _zds(v: Volume) -> str:
    return f'{v.zpool}/{v.name}'


def zfs_get(ds: str, prop: str) -> str | None:
    p = run(['zfs', 'get', '-H', '-p', '-o', 'value', prop, ds], check=False, quiet=True)
    val = p.stdout.strip()
    return None if p.returncode or val in ('', '-', '0', 'none') else val


def _zfs_project_of(path: str) -> int | None:
    """zfs project -d <dossier> : « <identifiant> <P|-> <chemin> »."""
    p = run(['zfs', 'project', '-d', path], check=False, quiet=True)
    tok = p.stdout.split()
    return int(tok[0]) if p.returncode == 0 and tok and tok[0].isdigit() else None


def _plan_quota_zfs(q, v: Volume) -> Unit | None:
    """Quota de dossier sur un dataset ZFS : identifiant de projet hérité (zfs project -s) + projectquota@<id>."""
    path = f'{v.mountpoint}/{q.subpath}'
    ds = _zds(v)
    voulu = str(q.hard_gib * GIB)
    cur = zfs_get(ds, f'projectquota@{q.project_id}')
    proj = _zfs_project_of(path) if os.path.isdir(path) else None
    if proj == q.project_id and cur == voulu:
        return None

    def do():
        fault('quota')
        os.makedirs(path, exist_ok=True)
        run(['zfs', 'project', '-p', str(q.project_id), '-rs', path])
        run(['zfs', 'set', f'projectquota@{q.project_id}={voulu}', ds])

    def undo():
        run(['zfs', 'set', f'projectquota@{q.project_id}={cur or "none"}', ds], check=False)
    return Unit('quota', f'Quota {q.volume}/{q.subpath}',
                [Step('quota.set', f'{q.volume}/{q.subpath} (projet {q.project_id})', _aff('quota', cur),
                      f'{q.hard_gib} Gio')], do, undo)


def plan_quotas(desired: DesiredState, applied: DesiredState | None) -> list[Unit]:
    units = []
    vols = {v.name: v for v in desired.volumes}
    for q in desired.quotas:
        v = vols[q.volume]
        if v.fs == 'zfs':
            u = _plan_quota_zfs(q, v)
            if u:
                units.append(u)
            continue
        path = f'{v.mountpoint}/{q.subpath}'
        rep = quota_report(v.mountpoint) if os.path.ismount(v.mountpoint) else {}
        cur = rep.get(q.project_id)
        proj = _project_of(path) if os.path.isdir(path) else None
        soft, hard = q.soft_gib * (1 << 20), q.hard_gib * (1 << 20)
        if proj == q.project_id and cur and cur['soft_kib'] == soft and cur['hard_kib'] == hard:
            continue
        avant = f'{(cur or {}).get("hard_kib", 0) // (1 << 20)} Gio' if cur else '—'

        def do(q=q, v=v, path=path, soft=soft, hard=hard):
            fault('quota')
            os.makedirs(path, exist_ok=True)
            run(['chattr', '-R', '-p', str(q.project_id), '+P', path])
            run(['setquota', '-P', str(q.project_id), str(soft), str(hard), '0', '0', v.mountpoint])

        def undo(q=q, v=v, cur=cur):
            c = cur or {'soft_kib': 0, 'hard_kib': 0}
            run(['setquota', '-P', str(q.project_id), str(c['soft_kib'] or 0), str(c['hard_kib'] or 0), '0', '0',
                 v.mountpoint], check=False)
        units.append(Unit('quota', f'Quota {q.volume}/{q.subpath}',
                          [Step('quota.set', f'{q.volume}/{q.subpath} (projet {q.project_id})', avant,
                                f'{q.soft_gib}/{q.hard_gib} Gio')], do, undo))
    if applied:
        voulus = {(q.volume, q.project_id) for q in desired.quotas}
        for q in applied.quotas:
            if (q.volume, q.project_id) not in voulus and q.volume in vols:
                v = vols[q.volume]
                if v.fs == 'zfs':
                    units.append(Unit('quota', f'Retrait du quota {q.volume}/{q.subpath}',
                                      [Step('quota.unset', f'{q.volume}/{q.subpath}', f'{q.hard_gib} Gio', 'illimité')],
                                      lambda q=q, v=v: run(['zfs', 'set', f'projectquota@{q.project_id}=none', _zds(v)]),
                                      lambda q=q, v=v: run(['zfs', 'set', f'projectquota@{q.project_id}={q.hard_gib}G',
                                                            _zds(v)])))
                    continue
                units.append(Unit('quota', f'Retrait du quota {q.volume}/{q.subpath}',
                                  [Step('quota.unset', f'{q.volume}/{q.subpath}', f'{q.hard_gib} Gio', 'illimité')],
                                  lambda q=q, v=v: run(['setquota', '-P', str(q.project_id), '0', '0', '0', '0',
                                                        v.mountpoint]),
                                  lambda q=q, v=v: run(['setquota', '-P', str(q.project_id), str(q.soft_gib << 20),
                                                        str(q.hard_gib << 20), '0', '0', v.mountpoint])))
    return units


# --------------------------------------------------------------------------------------------- minuteries de snapshots
TIMER_PREFIX = 'kstore-snap-'


def _oncalendar(p) -> str:
    return {'15min': '*:0/15', 'hourly': '*-*-* *:00:00', 'daily': f'*-*-* {p.at}:00',
            'weekly': f'{p.weekday} *-*-* {p.at}:00'}[p.schedule]


def _timer_files(p):
    svc = (f'# kstore-policy: {p.name}\n[Unit]\nDescription=kstore : snapshots de la politique {p.name}\n'
           f'[Service]\nType=oneshot\nExecStart=/usr/sbin/kstore-ctl snapshot-run {p.name}\n')
    tim = (f'# kstore-policy: {p.name}\n[Unit]\nDescription=kstore : minuterie de la politique {p.name}\n'
           f'[Timer]\nOnCalendar={_oncalendar(p)}\nPersistent=true\nUnit={TIMER_PREFIX}{p.name}.service\n'
           '[Install]\nWantedBy=timers.target\n')
    return svc, tim


def plan_snapshot_timers(desired: DesiredState) -> list[Unit]:
    units = []
    voulus = {}
    for p in desired.snapshot_policies:
        svc, tim = _timer_files(p)
        voulus[p.name] = (svc, tim)
        f_svc, f_tim = f'{UNIT_DIR}/{TIMER_PREFIX}{p.name}.service', f'{UNIT_DIR}/{TIMER_PREFIX}{p.name}.timer'
        if read(f_svc) == svc and read(f_tim) == tim:
            continue
        old = (read(f_svc), read(f_tim))

        def do(p=p, svc=svc, tim=tim, f_svc=f_svc, f_tim=f_tim):
            fault('snapshot')
            write_atomic(f_svc, svc)
            write_atomic(f_tim, tim)
            systemctl('daemon-reload')
            systemctl('enable', '--now', f'{TIMER_PREFIX}{p.name}.timer')

        def undo(p=p, old=old, f_svc=f_svc, f_tim=f_tim):
            if old[0] is None:
                systemctl('disable', '--now', f'{TIMER_PREFIX}{p.name}.timer', check=False)
                for f in (f_svc, f_tim):
                    if os.path.exists(f):
                        os.unlink(f)
            else:
                write_atomic(f_svc, old[0])
                write_atomic(f_tim, old[1])
            systemctl('daemon-reload')
        units.append(Unit('snapshot', f'Politique {p.name}',
                          [Step('timer.set', p.name, 'existante' if old[0] else '—',
                                f'{p.volume} · {p.schedule} {p.at if p.schedule in ("daily", "weekly") else ""} '
                                f'· garder {p.keep}')], do, undo))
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
        units.append(Unit('snapshot', f'Retrait de la politique {name}', [Step('timer.remove', name, 'active', '—')],
                          do, undo, impact='les snapshots existants sont conservés'))
    return units


# --------------------------------------------------------------------------------------------- quotas utilisateur
def _quota_ligne(mountpoint: str, user: str):
    # --filesystem=chemin : ce seul système de fichiers (« -f » prendrait le nom d'utilisateur pour un point de montage)
    return run(['quota', '-v', '-w', '-p', '-u', f'--filesystem={mountpoint}', '--', user], check=False, quiet=True)


def user_quota_ext(mountpoint: str, user: str) -> tuple[int, int] | None:
    """Limites (Kio) d'un utilisateur sur un volume ext4 / XFS (quota -v : ligne affichée même sans occupation)."""
    p = _quota_ligne(mountpoint, user)
    for line in p.stdout.splitlines():
        f = line.split()
        if f and f[0].startswith('/dev/') and len(f) >= 4:
            try:
                return int(f[2].rstrip('*')), int(f[3])
            except ValueError:
                return None
    return (0, 0) if p.returncode == 0 else None


def _quota_user_on(v: Volume):
    """Quotas utilisateur appliqués : ext4 (fonction « quota ») → quotaon -u si besoin ; XFS → montage avec uquota."""
    if v.fs == 'ext4':
        etat = run(['quotaon', '-p', '-u', v.mountpoint], check=False, quiet=True).stdout
        if ' is on' not in etat:
            run(['quotaon', '-u', v.mountpoint])
    elif v.fs == 'xfs':
        etat = run(['xfs_quota', '-x', '-c', 'state -u', v.mountpoint], check=False, quiet=True).stdout
        if not re.search(r'Enforcement:\s*ON', etat):
            raise PlanError(f'volume {v.name} : quotas utilisateur XFS inactifs (volume occupé, remontage avec uquota '
                            'impossible) ; ils seront actifs après redémarrage du serveur')


def _exports_de(chemin: str) -> list[str]:
    """Clients NFS exportés pour ce chemin (exportfs -s : « <chemin> <client>(<options>) … », une ligne par chemin ;
    un chemin long est suivi du client sur la ligne suivante)."""
    p = run(['exportfs', '-s'], check=False, quiet=True)
    jetons = p.stdout.split()
    out, cur = [], None
    for t in jetons:
        if t.startswith('/'):
            cur = t
        elif cur == chemin and '(' in t:
            out.append(t.split('(', 1)[0])
    return out


def _remonter(v: Volume) -> bool:
    """Démonte puis remonte un volume (unité .mount) : XFS ne prend les options de quota qu'au montage, jamais au
    remontage (xfs(5)). Les exports NFS du volume (qui le retiennent) sont retirés le temps du remontage puis
    rétablis (exportfs -r). False si le volume est occupé (fichiers ouverts par SMB, iSCSI…)."""
    clients = _exports_de(v.mountpoint)
    for c in clients:
        run(['exportfs', '-u', f'{c}:{v.mountpoint}'], check=False)
    try:
        p = run(['systemctl', 'restart', _unit_name(v.mountpoint)], check=False)
        return p.returncode == 0 and os.path.ismount(v.mountpoint)
    finally:
        if not os.path.ismount(v.mountpoint):
            systemctl('start', _unit_name(v.mountpoint), check=False)
        if clients:
            run(['exportfs', '-r'], check=False)


def _unit_montage_quota_user(v: Volume) -> Unit | None:
    """Volume ext4 / XFS créé avant la 1.7.0 (unité de montage « defaults,prjquota ») : option de quota utilisateur
    ajoutée (ext4 usrquota, XFS uquota). Sans elle, ext4 perd l'application des quotas utilisateur au redémarrage et
    XFS ne les active jamais (V9, 2026-12-24). XFS : remontage du volume (quelques secondes, exports NFS rétablis)."""
    if v.fs not in ('ext4', 'xfs') or not v.quota or v.jbod:
        return None
    chemin = f'{UNIT_DIR}/{_unit_name(v.mountpoint)}'
    texte = read(chemin, '') or ''
    m = re.search(r'^Options=(\S*)$', texte, re.M)
    if not m:
        return None
    opts = m.group(1).split(',')
    voulue = 'usrquota' if v.fs == 'ext4' else 'uquota'
    if voulue in opts or (v.fs == 'xfs' and ({'usrquota', 'quota', 'uqnoenforce'} & set(opts))):
        return None
    nouveau = texte.replace(m.group(0), 'Options=' + ','.join(opts + [voulue]), 1)

    def do():
        write_atomic(chemin, nouveau)
        systemctl('daemon-reload')
        if v.fs == 'xfs' and os.path.ismount(v.mountpoint) and not _remonter(v):
            log(f'volume {v.name} occupé : remontage avec uquota impossible, quotas utilisateur actifs au prochain '
                'redémarrage')
    return Unit('volume', f'Montage de {v.name} : quotas utilisateur',
                [Step('mount.options', v.mountpoint, m.group(1), ','.join(opts + [voulue]))], do, None,
                impact='volume démonté puis remonté (quelques secondes)' if v.fs == 'xfs' and
                os.path.ismount(v.mountpoint) else '')


def plan_user_quotas(desired: DesiredState, applied: DesiredState | None) -> list[Unit]:
    units = []
    vols = {v.name: v for v in desired.volumes}
    for nom in sorted({q.volume for q in desired.user_quotas}):
        u = _unit_montage_quota_user(vols[nom])
        if u:
            units.append(u)
    for q in desired.user_quotas:
        v = vols[q.volume]
        if v.fs == 'zfs':
            ds, cle = _zds(v), f'userquota@{q.user}'
            cur = zfs_get(ds, cle)
            voulu = str(q.hard_gib * GIB)
            if cur == voulu:
                continue
            units.append(Unit('quota', f'Quota de {q.user} sur {q.volume}',
                              [Step('quota.user', f'{q.volume} · {q.user}', _aff('quota', cur), f'{q.hard_gib} Gio')],
                              lambda ds=ds, cle=cle, voulu=voulu: (fault('quota'), run(['zfs', 'set', f'{cle}={voulu}', ds])),
                              lambda ds=ds, cle=cle, cur=cur: run(['zfs', 'set', f'{cle}={cur or "none"}', ds],
                                                                  check=False)))
            continue
        if not os.path.ismount(v.mountpoint):
            cur = None
        else:
            cur = user_quota_ext(v.mountpoint, q.user)
        soft, hard = q.soft_gib << 20, q.hard_gib << 20
        if cur == (soft, hard):
            continue

        def do(q=q, v=v, soft=soft, hard=hard):
            fault('quota')
            _quota_user_on(v)
            run(['setquota', '-u', q.user, str(soft), str(hard), '0', '0', v.mountpoint])

        def undo(q=q, v=v, cur=cur):
            s0, h0 = cur or (0, 0)
            run(['setquota', '-u', q.user, str(s0), str(h0), '0', '0', v.mountpoint], check=False)
        units.append(Unit('quota', f'Quota de {q.user} sur {q.volume}',
                          [Step('quota.user', f'{q.volume} · {q.user}', f'{(cur or (0, 0))[1] >> 20} Gio' if cur and cur[1]
                                else 'illimité', f'{q.soft_gib}/{q.hard_gib} Gio')], do, undo))
    if applied:
        voulus = {(q.volume, q.user.lower()) for q in desired.user_quotas}
        for q in applied.user_quotas:
            if (q.volume, q.user.lower()) in voulus or q.volume not in vols:
                continue
            v = vols[q.volume]
            if v.fs == 'zfs':
                do = lambda q=q, v=v: run(['zfs', 'set', f'userquota@{q.user}=none', _zds(v)])
                undo = lambda q=q, v=v: run(['zfs', 'set', f'userquota@{q.user}={q.hard_gib}G', _zds(v)])
            else:
                do = lambda q=q, v=v: run(['setquota', '-u', q.user, '0', '0', '0', '0', v.mountpoint])
                undo = lambda q=q, v=v: run(['setquota', '-u', q.user, str(q.soft_gib << 20), str(q.hard_gib << 20),
                                             '0', '0', v.mountpoint])
            units.append(Unit('quota', f'Retrait du quota de {q.user} sur {q.volume}',
                              [Step('quota.user.unset', f'{q.volume} · {q.user}', f'{q.hard_gib} Gio', 'illimité')],
                              do, undo))
    return units


def user_quota_usage(state: DesiredState) -> list[dict]:
    """Occupation des quotas utilisateur de l'état appliqué (affichage)."""
    vols = {v.name: v for v in state.volumes}
    out = []
    for q in state.user_quotas:
        v = vols.get(q.volume)
        used = None
        if v and v.fs == 'zfs':
            u = zfs_get(_zds(v), f'userused@{q.user}')
            used = int(u) if u and u.isdigit() else 0
        elif v and v.mountpoint and os.path.ismount(v.mountpoint):
            p = _quota_ligne(v.mountpoint, q.user)
            for line in p.stdout.splitlines():
                f = line.split()
                if f and f[0].startswith('/dev/') and len(f) >= 2 and f[1].rstrip('*').isdigit():
                    used = int(f[1].rstrip('*')) * 1024
        out.append({'volume': q.volume, 'user': q.user, 'used': used, 'hard': q.hard_gib * GIB})
    return out


# --------------------------------------------------------------------------------------------- tâches planifiées
JOB_PREFIX = 'kstore-job-'


def _job_oncalendar(j) -> str:
    return {'daily': f'*-*-* {j.at}:00', 'weekly': f'{j.weekday} *-*-* {j.at}:00',
            'monthly': f'*-*-{j.day:02d} {j.at}:00'}[j.schedule]


def job_timer_files(j):
    svc = (f'# kstore-job: {j.name}\n[Unit]\nDescription=kstore : tâche planifiée {j.name} ({j.kind} {j.target})\n'
           f'[Service]\nType=oneshot\nExecStart=/usr/sbin/kstore-ctl job-run {j.name}\n')
    tim = (f'# kstore-job: {j.name}\n[Unit]\nDescription=kstore : minuterie de la tâche {j.name}\n'
           f'[Timer]\nOnCalendar={_job_oncalendar(j)}\nPersistent=true\nUnit={JOB_PREFIX}{j.name}.service\n'
           '[Install]\nWantedBy=timers.target\n')
    return svc, tim


def plan_storage_jobs(desired: DesiredState) -> list[Unit]:
    """Minuteries systemd des tâches planifiées (comme les snapshots) ; une tâche désactivée n'a pas de minuterie."""
    units = []
    voulus = set()
    noms_kind = {'md-check': 'vérification RAID', 'zfs-scrub': 'scrub ZFS', 'smart-long': 'test SMART long'}
    for j in desired.storage_jobs:
        if not j.enabled:
            continue
        voulus.add(j.name)
        svc, tim = job_timer_files(j)
        f_svc, f_tim = f'{UNIT_DIR}/{JOB_PREFIX}{j.name}.service', f'{UNIT_DIR}/{JOB_PREFIX}{j.name}.timer'
        if read(f_svc) == svc and read(f_tim) == tim:
            continue
        old = (read(f_svc), read(f_tim))

        def do(j=j, svc=svc, tim=tim, f_svc=f_svc, f_tim=f_tim):
            fault('job')
            write_atomic(f_svc, svc)
            write_atomic(f_tim, tim)
            systemctl('daemon-reload')
            systemctl('enable', '--now', f'{JOB_PREFIX}{j.name}.timer')

        def undo(j=j, old=old, f_svc=f_svc, f_tim=f_tim):
            if old[0] is None:
                systemctl('disable', '--now', f'{JOB_PREFIX}{j.name}.timer', check=False)
                for f in (f_svc, f_tim):
                    if os.path.exists(f):
                        os.unlink(f)
            else:
                write_atomic(f_svc, old[0])
                write_atomic(f_tim, old[1])
            systemctl('daemon-reload')
        quand = {'daily': f'chaque jour à {j.at}', 'weekly': f'{j.weekday} à {j.at}',
                 'monthly': f'le {j.day} du mois à {j.at}'}[j.schedule]
        units.append(Unit('job', f'Tâche {j.name}', [Step('timer.set', j.name, 'existante' if old[0] else '—',
                                                          f'{noms_kind[j.kind]} {j.target} · {quand}')], do, undo))
    for f in glob.glob(f'{UNIT_DIR}/{JOB_PREFIX}*.timer'):
        name = os.path.basename(f)[len(JOB_PREFIX):-len('.timer')]
        if name in voulus:
            continue
        svc_old, tim_old = read(f.replace('.timer', '.service')), read(f)

        def do(name=name, f=f):
            systemctl('disable', '--now', f'{JOB_PREFIX}{name}.timer', check=False)
            for x in (f, f.replace('.timer', '.service')):
                if os.path.exists(x):
                    os.unlink(x)
            systemctl('daemon-reload')

        def undo(name=name, f=f, svc_old=svc_old, tim_old=tim_old):
            write_atomic(f.replace('.timer', '.service'), svc_old or '')
            write_atomic(f, tim_old or '')
            systemctl('daemon-reload')
            systemctl('enable', '--now', f'{JOB_PREFIX}{name}.timer')
        units.append(Unit('job', f'Retrait de la minuterie {name}', [Step('timer.remove', name, 'active', '—')],
                          do, undo, impact='l\'historique des exécutions est conservé'))
    return units


def new_wwn(volume: str, host_salt: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f'kstore:{host_salt}:{volume}'))
