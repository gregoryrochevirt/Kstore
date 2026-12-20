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
    """Disques portant / , /boot, /boot/efi, /boot/firmware (Raspberry Pi) ou le swap (y compris via LVM/RAID)."""
    os_ = set()
    for d in tree:
        trouve = []
        _walk(d, lambda n, _: trouve.append(n) if set(n.get('mountpoints') or []) &
              {'/', '/boot', '/boot/efi', '/boot/firmware', '[SWAP]'} else None)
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


# --------------------------------------------------------------------------------------------- lecture LVM / md / zfs
def _num(v):
    if v in (None, ''):
        return None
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
    for r in _lvm('pvs', 'pv_name,vg_name,pv_size,dev_size,pv_free'):
        if r['vg_name'] in vgs:
            dev = resolve(r['pv_name'])
            md = next((m for m in glob.glob('/dev/md/*') + glob.glob('/dev/drbd/by-res/*/0') if resolve(m) == dev), None)
            vgs[r['vg_name']]['pvs'].append({'dev': dev, 'id': md or byid.get(dev, r['pv_name']),
                                             'size': _num(r['pv_size']), 'dev_size': _num(r['dev_size'])})
    lvs = []
    for r in _lvm('lvs', 'lv_name,vg_name,lv_size,lv_attr,pool_lv,origin,lv_tags,data_percent,metadata_percent,'
                         'lv_path,segtype,lv_time'):
        r = dict(r, lv_size=_num(r['lv_size']), lv_tags=_tags(r['lv_tags']),
                 data_percent=_num(r.get('data_percent')), metadata_percent=_num(r.get('metadata_percent')))
        lvs.append(r)
        vg = vgs.get(r['vg_name'])
        if vg and r['segtype'] == 'thin-pool':
            vg['thin_pool'] = {'name': r['lv_name'], 'size': r['lv_size'], 'data_percent': r['data_percent'],
                               'metadata_percent': r['metadata_percent']}
    return vgs, lvs


def observe_md(byid):
    out = {}
    for link in glob.glob('/dev/md/*'):
        name = os.path.basename(link)
        p = run(['mdadm', '--detail', '--export', link], check=False, quiet=True)
        if p.returncode != 0:
            continue
        kv = dict(l.split('=', 1) for l in p.stdout.splitlines() if '=' in l)
        devs = [byid.get(v, v) for k, v in kv.items() if k.startswith('MD_DEVICE_') and k.endswith('_DEV')]
        lvl = kv.get('MD_LEVEL', '').replace('raid', '')
        size = run(['blockdev', '--getsize64', link], check=False, quiet=True).stdout.strip()
        out[name] = {'name': name, 'level': lvl, 'disks': sorted(devs), 'dev': resolve(link),
                     'devices_count': _num(kv.get('MD_DEVICES')), 'size': _num(size)}
        stat = read(f'/sys/block/{os.path.basename(resolve(link))}/md/sync_action', '')
        out[name]['sync_action'] = (stat or '').strip()
        out[name]['degraded'] = (read(f'/sys/block/{os.path.basename(resolve(link))}/md/degraded', '0') or '0').strip()
    return out


def _zfs_ok():
    return os.path.exists('/sbin/zpool') or os.path.exists('/usr/sbin/zpool')


def observe_zfs(byid):
    pools, datasets, snaps = {}, {}, []
    if not _zfs_ok():
        return pools, datasets, snaps
    p = run(['zpool', 'list', '-H', '-p', '-o', 'name,size,alloc,free,health'], check=False, quiet=True)
    for line in p.stdout.splitlines():
        n, size, alloc, free, health = line.split('\t')
        pools[n] = {'name': n, 'size': _num(size), 'alloc': _num(alloc), 'free': _num(free), 'health': health,
                    'disks': []}
        st = run(['zpool', 'list', '-v', '-H', '-P', n], check=False, quiet=True).stdout
        for l in st.splitlines():
            f = l.strip().split('\t')[0]
            if f.startswith('/dev/'):
                if '/by-id/' in f:
                    pools[n]['disks'].append(re.sub(r'-part\d+$', '', f))
                else:
                    base = re.sub(r'^(/dev/(?:sd[a-z]+|vd[a-z]+))\d+$', r'\1', resolve(f))
                    base = re.sub(r'^(/dev/nvme\d+n\d+)p\d+$', r'\1', base)
                    pools[n]['disks'].append(byid.get(base, base))
    p = run(['zfs', 'list', '-H', '-p', '-t', 'filesystem,volume', '-o',
             'name,type,used,avail,refquota,volsize,mountpoint,kstore:volume'], check=False, quiet=True)
    for line in p.stdout.splitlines():
        name, typ, used, avail, refq, volsize, mp, kv = line.split('\t')
        if kv in ('-', ''):
            continue
        datasets[kv] = {'dataset': name, 'pool': name.split('/')[0], 'type': typ, 'used': _num(used),
                        'avail': _num(avail), 'refquota': _num(refq) if refq not in ('-', '0') else None,
                        'volsize': _num(volsize) if volsize != '-' else None, 'mountpoint': mp}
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
                               'data_percent': lv['data_percent']}
    for name, v in vols.items():
        # volume LVM sans unité de montage (nœud passif devenu actif en haute disponibilité : les unités ne sont créées
        # qu'au montage) : système de fichiers lu sur le volume lui-même
        if name not in units and os.path.exists(v['dev']):
            t = run(['blkid', '-o', 'value', '-s', 'TYPE', v['dev']], check=False, quiet=True).stdout.strip()
            if t in ('ext4', 'xfs'):
                v['fs'], v['mounted'] = t, False
    for name, ds in datasets.items():
        vols[name] = {'name': name, 'backing': {'zpool': ds['pool']}, 'dataset': ds['dataset'],
                      'size': ds['volsize'] or ds['refquota'], 'thin': False,
                      'fs': 'zfs' if ds['type'] == 'filesystem' else 'none',
                      'dev': f"/dev/zvol/{ds['dataset']}" if ds['type'] == 'volume' else None,
                      'used': ds['used'], 'avail': ds['avail'], 'mountpoint': ds['mountpoint'] if ds['type'] ==
                      'filesystem' else None, 'mounted': ds['type'] == 'filesystem' and bool(findmnt(ds['mountpoint']))}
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
        used |= set(r['disks'])
    for z in st['zpools'].values():
        used |= set(z['disks'])
    for v in st['volumes'].values():
        if 'disk' in v.get('backing', {}):
            used.add(v['backing']['disk'])
    return used


def volume_device(v: Volume) -> str:
    if v.vg:
        return f'/dev/{v.vg}/{v.name}'
    if v.zpool:
        return f'/dev/zvol/{v.zpool}/{v.name}'
    if v.md:
        return f'/dev/md/{v.md}'
    return v.disk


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


def _mount_unit_text(v: Volume, dev_uuid: str, backing: dict) -> str:
    meta = {'name': v.name, 'fs': v.fs, 'backing': backing, 'mountpoint': v.mountpoint,
            'acl_master': v.acl_master, 'quota': v.quota}
    opts = ['defaults']
    if v.quota:
        opts.append('prjquota')
    if v.fs == 'ext4':
        opts.append('acl')
    after = 'mdmonitor.service' if 'md' in backing else 'lvm2-monitor.service' if 'vg' in backing else ''
    return (f'{MARQUE}{json.dumps(meta, sort_keys=True)}\n'
            '# Généré par kstore — ne pas modifier à la main (l\'écart serait signalé).\n'
            '[Unit]\n'
            f'Description=kstore volume {v.name}\n'
            f'Before=nfs-server.service smbd.service rtslib-fb-targetctl.service\n'
            + (f'After={after}\n' if after else '') +
            '[Mount]\n'
            f'What=/dev/disk/by-uuid/{dev_uuid}\n'
            f'Where={v.mountpoint}\n'
            f'Type={v.fs}\n'
            f'Options={",".join(opts)}\n'
            '[Install]\n'
            # haute disponibilité : jamais monté au démarrage (seul le nœud actif monte, sur ordre de kstore-ha)
            f'WantedBy={"kstore-ha-actif.target" if v.vg and _ha().is_ha_vg(v.vg) else "local-fs.target"}\n')


def _backing(v: Volume) -> dict:
    return ({'vg': v.vg} if v.vg else {'disk': v.disk} if v.disk else {'md': v.md} if v.md else {'zpool': v.zpool})


def _mkfs(v: Volume, dev: str):
    if v.fs == 'ext4':
        feats = 'quota,project' + (',ea_inode' if v.acl_master == 'smb' else '')
        argv = ['mkfs.ext4', '-q', '-F', '-L', v.name[:16], '-O', feats]
        if v.quota:
            argv += ['-E', 'quotatype=usrquota:grpquota:prjquota']
        run(argv + [dev], timeout=3600)
    elif v.fs == 'xfs':
        run(['mkfs.xfs', '-q', '-f', '-L', v.name[:12], '-m', 'reflink=1', dev], timeout=3600)


def _uuid_of(dev: str) -> str:
    run(['udevadm', 'settle'], check=False)
    u = run(['blkid', '-o', 'value', '-s', 'UUID', dev], quiet=True).stdout.strip()
    if not u:
        raise RuntimeError(f'UUID introuvable sur {dev}')
    return u


def _enable_mount(v: Volume):
    dev = volume_device(v)
    unit = _unit_name(v.mountpoint)
    os.makedirs(v.mountpoint, exist_ok=True)
    write_atomic(f'{UNIT_DIR}/{unit}', _mount_unit_text(v, _uuid_of(dev), _backing(v)))
    systemctl('daemon-reload')
    systemctl('enable', '--now', unit)
    os.chmod(v.mountpoint, 0o755)


def _disable_mount(v: Volume):
    unit = _unit_name(v.mountpoint)
    if os.path.exists(f'{UNIT_DIR}/{unit}'):
        systemctl('disable', '--now', unit, check=False)
        os.unlink(f'{UNIT_DIR}/{unit}')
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


def plan(desired: DesiredState, obs: dict, dks: list[dict]) -> list[Unit]:
    units: list[Unit] = []
    st = obs
    in_use = _disks_in_use(st)

    def libre(byid):
        if byid in in_use:
            return
        if not _signature_free(byid, dks):
            raise PlanError(f'{byid} n\'est pas vide (signature présente) : l\'effacer d\'abord dans « Disques »')

    # ---- RAID
    for r in desired.raids:
        o = st['raids'].get(r.name)
        if o:
            if o['level'] != r.level:
                raise PlanError(f'RAID {r.name} : niveau {o["level"]} existant, changement non pris en charge')
            continue
        for d in r.disks:
            libre(d)

        def do(r=r):
            fault('raid')
            run(['mdadm', '--create', f'/dev/md/{r.name}', '--run', '--metadata=1.2', f'--level={r.level}',
                 f'--raid-devices={len(r.disks)}', f'--name={r.name}', *r.disks], timeout=600)
            _mdadm_conf()

        def undo(r=r):
            run(['mdadm', '--stop', f'/dev/md/{r.name}'], check=False)
            for d in r.disks:
                run(['mdadm', '--zero-superblock', d], check=False)
            _mdadm_conf()
        units.append(Unit('raid', f'RAID {r.name}', [Step('md.create', f'/dev/md/{r.name}', '—',
                                                          f'RAID {r.level} sur {len(r.disks)} disques')], do, undo))
    # ---- ZFS
    for z in desired.zpools:
        if z.name in st['zpools']:
            continue
        for d in z.disks:
            if d.startswith('/dev/disk/'):
                libre(d)
        # pool sur disque répliqué (haute disponibilité) : hors du cache d'import (jamais importé au démarrage ; le
        # nœud qui détient la ressource l'importe, celui qui la rend l'exporte — kstore/agent/ha.py)
        cache = ['-o', 'cachefile=none'] if any(d.startswith('/dev/drbd/') for d in z.disks) else []

        def do(z=z, cache=cache):
            fault('zpool')
            lay = [] if z.layout == 'stripe' else [z.layout]
            run(['zpool', 'create', '-f', '-o', 'ashift=12', *cache, '-O', 'acltype=posixacl', '-O', 'xattr=sa',
                 '-O', 'compression=lz4', '-O', 'atime=off', '-m', 'none', z.name, *lay, *z.disks])

        def undo(z=z):
            run(['zpool', 'destroy', '-f', z.name], check=False)
        units.append(Unit('zpool', f'Pool ZFS {z.name}', [Step('zpool.create', z.name, '—',
                                                                 f'{z.layout} sur {len(z.disks)} disques')], do, undo))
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
            if p['id'] not in vg.pvs:
                raise PlanError(f'retrait du PV {p["id"]} de {vg.name} non pris en charge (pvmove manuel)')
            if p['dev_size'] and p['size'] and p['dev_size'] - p['size'] > 8 * (1 << 20):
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
        if o is None:
            units.append(_unit_volume_create(v, libre))
            continue
        if o['backing'] != _backing(v):
            raise PlanError(f'volume {v.name} : changement de support non pris en charge')
        if o.get('fs') and o['fs'] != v.fs and not (v.fs == 'none' and o['fs'] == 'none'):
            raise PlanError(f'volume {v.name} : changement de système de fichiers ({o["fs"]} → {v.fs}) impossible')
        if v.vg or (v.zpool and v.size_gib):
            cible = v.size_gib * GIB
            actuel = o.get('size') or 0
            if cible > actuel + (16 << 20):
                units.append(_unit_volume_grow(v, actuel))
            elif cible < actuel - (16 << 20) and not (v.zpool and v.fs == 'zfs'):
                raise PlanError(f'volume {v.name} : réduction non prise en charge ({_gib(actuel)} → {v.size_gib} Gio)')
            elif v.zpool and v.fs == 'zfs' and cible != actuel:
                units.append(_unit_volume_grow(v, actuel))
        elif (v.disk or v.md) and o.get('fs_total') and o.get('size'):
            if o['size'] - o['fs_total'] > max(64 << 20, o['size'] // 100):
                units.append(_unit_volume_grow(v, o['fs_total']))
        if v.fs in ('ext4', 'xfs') and not o.get('mounted'):
            units.append(Unit('volume', f'Montage {v.name}', [Step('mount.enable', v.mountpoint, 'démonté', 'monté')],
                              lambda v=v: _enable_mount(v), lambda v=v: _disable_mount(v)))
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
            units.append(Unit('delete-vg', f'Suppression du groupe {name}', [Step('vg.remove', name, f'{len(o["pvs"])} PV', '—')],
                              do, None, impact='données détruites', confirm=[name]))
    for name in st['zpools']:
        if name not in {z.name for z in desired.zpools}:
            if any(v['backing'].get('zpool') == name and v['name'] in voulus for v in st['volumes'].values()):
                raise PlanError(f'pool {name} encore utilisé')
            units.append(Unit('delete-pool', f'Destruction du pool {name}', [Step('zpool.destroy', name, 'présent', '—')],
                              lambda name=name: run(['zpool', 'destroy', '-f', name]), None, impact='données détruites',
                              confirm=[name]))
    for name, r in st['raids'].items():
        if name not in {x.name for x in desired.raids}:
            if any(p['id'] == f'/dev/md/{name}' for vg in st['vgs'].values() for p in vg['pvs']):
                raise PlanError(f'RAID {name} encore utilisé par un groupe')

            def do(name=name, r=r):
                run(['mdadm', '--stop', f'/dev/md/{name}'])
                for d in r['disks']:
                    run(['mdadm', '--zero-superblock', d], check=False)
                _mdadm_conf()
            units.append(Unit('delete-pool', f'Arrêt du RAID {name}', [Step('md.stop', f'/dev/md/{name}', 'actif', '—')],
                              do, None, impact='données détruites', confirm=[name]))
    return units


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

    def do():
        fault('volume')
        if v.vg:
            argv = ['lvcreate', '-y', '-n', v.name, '--addtag', TAG]
            vgobj_thin = v.thin
            if vgobj_thin:
                pool = _thin_pool_name(v.vg)
                argv += ['-V', f'{v.size_gib}G', '--thinpool', pool, v.vg]
            else:
                argv += ['-L', f'{v.size_gib}G', '-W', 'y', v.vg]
            run(argv)
        elif v.zpool:
            if v.fs == 'none':
                run(['zfs', 'create', '-V', f'{v.size_gib}G', '-o', f'kstore:volume={v.name}', f'{v.zpool}/{v.name}'])
            else:
                argv = ['zfs', 'create', '-o', f'mountpoint={v.mountpoint}', '-o', f'kstore:volume={v.name}']
                if v.size_gib:
                    argv += ['-o', f'refquota={v.size_gib}G']
                run(argv + [f'{v.zpool}/{v.name}'])
            return
        if v.fs in ('ext4', 'xfs'):
            dev = volume_device(v)
            _mkfs(v, dev)
            _enable_mount(v)

    def undo():
        if v.mountpoint and v.fs != 'zfs':
            _disable_mount(v)
        if v.vg:
            run(['lvremove', '-y', f'{v.vg}/{v.name}'], check=False)
        elif v.zpool:
            run(['zfs', 'destroy', '-r', f'{v.zpool}/{v.name}'], check=False)
        elif v.disk or v.md:
            run(['wipefs', '-a', volume_device(v)], check=False)
    return Unit('volume', f'Volume {v.name}', steps, do, undo)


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
            prop = 'volsize' if v.fs == 'none' else 'refquota'
            run(['zfs', 'set', f'{prop}={v.size_gib}G', f'{v.zpool}/{v.name}'])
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
            run(['lvremove', '-y', f'{b["vg"]}/{name}'])
        elif 'zpool' in b:
            run(['zfs', 'destroy', '-r', o['dataset']])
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


def plan_quotas(desired: DesiredState, applied: DesiredState | None) -> list[Unit]:
    units = []
    vols = {v.name: v for v in desired.volumes}
    for q in desired.quotas:
        v = vols[q.volume]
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


def new_wwn(volume: str, host_salt: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f'kstore:{host_salt}:{volume}'))
