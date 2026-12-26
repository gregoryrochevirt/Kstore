#!/usr/bin/env python3
"""Instance de démonstration locale de l'interface kstore (captures d'écran publiques), sans machine kstore.

Lance la vraie API (kstore/api/main.py, base SQLite dans un dossier temporaire) devant un moteur root SIMULÉ : un
serveur sur socket Unix qui répond aux opérations de lecture avec des données inventées (noms génériques, adresses de
documentation RFC 5737 : 192.0.2.x, 198.51.100.x, 203.0.113.x). Les opérations d'écriture sont refusées.
Un compte local de démonstration est créé et son cookie de session écrit dans <dossier>/cookie.

Usage : ~/.local/kstore-tools/venv/bin/python tools/demo/demo.py <dossier> [port=19100]
        KSTORE_DEMO_ENROLEMENT=1 : aucun compte admin, code d'enrôlement ABCD-EF01-2345-6789 (assistant de premier
        démarrage, tools/demo/captures-acces-admin.py)
puis http://127.0.0.1:<port>/ (Chromium accepte le cookie « Secure » sur 127.0.0.1) ; captures :
tools/demo/captures.py <dossier> [port].
"""
import json
import os
import socket
import sys
import threading
import time

DOSSIER = os.path.abspath(sys.argv[1])
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 19100
os.makedirs(DOSSIER, exist_ok=True)
os.environ['KSTORE_VAR'] = os.path.join(DOSSIER, 'var')
os.environ['KSTORE_AGENT_SOCK'] = os.path.join(DOSSIER, 'agent.sock')
os.makedirs(os.environ['KSTORE_VAR'], exist_ok=True)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))

GiB, TiB = 2**30, 2**40
HOTE = 'kstore-01'
ID = '/dev/disk/by-id/'
HDD = [ID + f'ata-HGST_HUS726T4TALA6L4_V6K0{n:04d}' for n in (2101, 2102, 2103, 2104)]
NVME = [ID + f'nvme-SAMSUNG_MZQL21T9HCJR-00A07_S64GNE0T{n:06d}' for n in (100201, 100202)]
SYS = ID + 'ata-KINGSTON_SEDC600M240G_50026B7686000001'
LIBRE = ID + 'ata-HGST_HUS726T4TALA6L4_V6K02105'


def disque(nom, byid, taille, modele, serie, rot, tran, os_=False, vide=False, fstype=None):
    return {'name': nom, 'path': '/dev/' + nom, 'byid': byid, 'size': taille, 'model': modele, 'serial': serie,
            'wwn': None, 'rotational': rot, 'transport': tran, 'fstype': fstype, 'pttype': None if vide else 'gpt',
            'os': os_, 'children': [], 'empty': vide, 'virtual': False, 'media': 'nvme' if tran == 'nvme' else 'autre'}


DISKS = [disque('sda', SYS, 240 * 10**9, 'KINGSTON SEDC600M240G', '50026B7686000001', False, 'sata', os_=True),
         *[disque('sd' + 'bcde'[i], b, 4 * 10**12, 'HGST HUS726T4TALA6L4', b[-8:], True, 'sata', fstype='linux_raid_member')
           for i, b in enumerate(HDD)],
         disque('sdf', LIBRE, 4 * 10**12, 'HGST HUS726T4TALA6L4', 'V6K02105', True, 'sata', vide=True),
         *[disque(f'nvme{i}n1', b, 1920 * 10**9, 'SAMSUNG MZQL21T9HCJR-00A07', b[-14:], False, 'nvme', fstype='zfs_member')
           for i, b in enumerate(NVME)]]
for d in DISKS:
    d['pttype'] = None if d['empty'] or d['fstype'] else 'gpt'


def smart(path):
    d = next((x for x in DISKS if x['path'] == path), None)
    if not d:
        return {'error': 'disque inconnu'}
    h = 18234 if d['rotational'] else 9120
    s = {'smart_status': {'passed': True}, 'temperature': {'current': 36 if d['rotational'] else 41},
         'power_on_time': {'hours': h}, 'model_name': d['model'], 'serial_number': d['serial'],
         'user_capacity': {'bytes': d['size']}}
    if d['transport'] == 'nvme':
        s['nvme_smart_health_information_log'] = {'percentage_used': 3, 'temperature': 41, 'power_on_hours': h,
                                                  'media_errors': 0, 'available_spare': 100}
    else:
        s['ata_smart_attributes'] = {'table': [
            {'id': 5, 'name': 'Reallocated_Sector_Ct', 'value': 100, 'worst': 100, 'thresh': 5, 'raw': {'value': 0}},
            {'id': 9, 'name': 'Power_On_Hours', 'value': 98, 'worst': 98, 'thresh': 0, 'raw': {'value': h}},
            {'id': 194, 'name': 'Temperature_Celsius', 'value': 166, 'worst': 140, 'thresh': 0, 'raw': {'value': 36}},
            {'id': 197, 'name': 'Current_Pending_Sector', 'value': 100, 'worst': 100, 'thresh': 0, 'raw': {'value': 0}}]}
    return s


def vol(nom, backing, taille, fs, used=None, **kw):
    v = {'name': nom, 'backing': backing, 'size': taille, 'thin': kw.pop('thin', False), 'fs': fs,
         'dev': f"/dev/{backing.get('vg', 'md')}/{nom}"}
    if fs != 'none':
        v.update({'unit': f'srv-kstore-{nom}.mount', 'mountpoint': f'/srv/kstore/{nom}', 'mounted': True,
                  'fs_size': taille, 'used': used, 'avail': taille - used, 'acl_master': kw.pop('acl', 'posix'),
                  'quota': True})
    v.update(kw)
    return v


STOCKAGE = {
    'vgs': {'kstore-vg': {'name': 'kstore-vg', 'size': 220 * GiB, 'free': 0, 'tags': [], 'pvs': [{'id': '/dev/sda3'}],
                          'thin_pool': None},
            'vg-data': {'name': 'vg-data', 'size': 11 * TiB, 'free': int(2.5 * TiB), 'tags': ['kstore'],
                        'pvs': [{'dev': '/dev/md127', 'id': '/dev/md/r5-data', 'size': 11 * TiB, 'dev_size': 11 * TiB,
                                 'cache_for': None, 'pe_start': 1048576}],
                        'thin_pool': {'name': 'tp0', 'size': 7 * TiB, 'data_percent': 46.3, 'metadata_percent': 6.2}}},
    'raids': {'r5-data': {'name': 'r5-data', 'level': '5', 'disks': HDD, 'spares': [LIBRE], 'faulty': [],
                          'devices_count': 4, 'dev': '/dev/md127', 'size': 12 * 10**12, 'component_size': 4 * 10**12,
                          'sync_action': 'idle', 'degraded': '0',
                          'progress': {'action': 'idle', 'last_action': 'check', 'mismatch_cnt': 0, 'percent': None,
                                       'speed_kib': None}}},
    'zpools': {'tank': {'name': 'tank', 'size': 1780 * GiB, 'alloc': 612 * GiB, 'free': 1168 * GiB, 'health': 'ONLINE',
                        'dedupratio': 1.0, 'autoexpand': True, 'expandsize': None,
                        'disks': list(NVME), 'state': 'ONLINE', 'replacing': False, 'errors': 0, 'error_count': 0,
                        'leaves': [{'id': n, 'guid': str(1000 + i), 'state': 'ONLINE', 'class': 'normal', 'parent': 'mirror',
                                    'read': 0, 'write': 0, 'cksum': 0, 'size': 1920 * 10**9} for i, n in enumerate(NVME)],
                        'scan': {'function': 'SCRUB', 'state': 'FINISHED', 'start': int(time.time()) - 3 * 86400,
                                 'end': int(time.time()) - 3 * 86400 + 1500, 'errors': 0, 'percent': 100.0},
                        'spares': [], 'cache': [], 'log': []}},
    'volumes': {
        'projets': vol('projets', {'vg': 'vg-data'}, 4 * TiB, 'ext4', int(2.62 * TiB), thin=True, data_percent=65.5, acl='smb'),
        'archives': vol('archives', {'vg': 'vg-data'}, 3 * TiB, 'xfs', int(1.94 * TiB)),
        'home': vol('home', {'vg': 'vg-data'}, 1 * TiB, 'ext4', int(0.38 * TiB), thin=True, data_percent=38.0, acl='smb'),
        'vm-lun0': {'name': 'vm-lun0', 'backing': {'vg': 'vg-data'}, 'size': 2 * TiB, 'thin': True, 'fs': 'none',
                    'dev': '/dev/vg-data/vm-lun0', 'data_percent': 44.0},
        'backups': {'name': 'backups', 'backing': {'zpool': 'tank'}, 'dataset': 'tank/backups', 'size': 1 * TiB,
                    'thin': False, 'fs': 'zfs', 'dev': None, 'used': 512 * GiB, 'avail': 512 * GiB, 'fs_size': 1 * TiB,
                    'mountpoint': '/srv/kstore/backups', 'mounted': True, 'unit': None, 'acl_master': 'posix',
                    'compressratio': 1.62, 'dedupratio': 1.0,
                    'zfs': {'compression': {'value': 'lz4', 'local': True}, 'recordsize': {'value': '1M', 'local': True}}},
        'nvme-esx': {'name': 'nvme-esx', 'backing': {'zpool': 'tank'}, 'dataset': 'tank/nvme-esx', 'size': 400 * GiB,
                     'thin': False, 'fs': 'none', 'dev': '/dev/zvol/tank/nvme-esx', 'used': 100 * GiB,
                     'avail': 300 * GiB, 'zfs': {}, 'compressratio': 1.31, 'dedupratio': 1.0},
    },
    'snapshots': [],
    'lv_raw': [],
}
_now = time.time()
for vnom, pol, n, pas in (('projets', 'horaire', 6, 3600), ('projets', 'quotidien', 4, 86400),
                          ('home', 'quotidien-home', 4, 86400), ('backups', 'hebdo', 3, 7 * 86400)):
    for i in range(n):
        g = time.strftime('%Y.%m.%d-%H.00.00', time.gmtime(_now - (i + 1) * pas))
        k = 'zfs' if vnom == 'backups' else 'lvm'
        STOCKAGE['snapshots'].append({'id': (f'tank/{vnom}@GMT-{g}' if k == 'zfs' else f'vg-data/{vnom}-{g}'),
                                      'volume': vnom, 'policy': pol, 'gmt': g, 'kind': k,
                                      'size': (3 + i) * GiB, 'mounted': True})

SERVICES = [{'service': 'nfs', 'unit': 'nfs-server.service', 'active': 'active', 'sub': 'exited', 'enabled': 'enabled', 'loaded': 'loaded'},
            {'service': 'smb', 'unit': 'smbd.service', 'active': 'active', 'sub': 'running', 'enabled': 'enabled', 'loaded': 'loaded'},
            {'service': 'smb', 'unit': 'nmbd.service', 'active': 'active', 'sub': 'running', 'enabled': 'enabled', 'loaded': 'loaded'},
            {'service': 'iscsi', 'unit': 'rtslib-fb-targetctl.service', 'active': 'active', 'sub': 'exited', 'enabled': 'enabled', 'loaded': 'loaded'},
            {'service': 'nvmet', 'unit': 'kstore-nvmet.service', 'active': 'active', 'sub': 'exited', 'enabled': 'enabled', 'loaded': 'loaded'},
            {'service': 'ssh', 'unit': 'ssh.service', 'active': 'active', 'sub': 'running', 'enabled': 'enabled', 'loaded': 'loaded'},
            {'service': 'smartd', 'unit': 'smartmontools.service', 'active': 'active', 'sub': 'running', 'enabled': 'enabled', 'loaded': 'loaded'},
            {'service': None, 'unit': 'kstore-agent.service', 'active': 'active', 'sub': 'running', 'enabled': 'enabled', 'loaded': 'loaded'}]
IQN = 'iqn.2026-12.org.example:kstore-01'
NQN = 'nqn.2026-12.org.example:kstore-01-nvme'
ISCSI = {'available': True,
         'targets': {IQN: {'iqn': IQN, 'portals': ['0.0.0.0:3260'], 'luns': {'0': 'kstore_vm-lun0'}, 'auth': '0',
                           'enabled': True, 'sessions': 2,
                           'acls': {i: {'luns': [0], 'chap_user': None, 'mutual_user': None, 'session': True}
                                    for i in ('iqn.1998-01.com.vmware:esx-01', 'iqn.1998-01.com.vmware:esx-02')}}},
         'backstores': {'kstore_vm-lun0': {'name': 'kstore_vm-lun0', 'plugin': 'block', 'dev': '/dev/vg-data/vm-lun0',
                                           'wwn': '00000000-0000-4000-8000-0000000000a1', 'size': 2 * TiB}}}
NVMET = {'available': True, 'subsystems': [{'nqn': NQN, 'namespaces': [{'nsid': 1, 'device': '/dev/zvol/tank/nvme-esx',
                                                                        'enabled': True}],
                                            'hosts': ['nqn.2014-08.org.nvmexpress:uuid:00000000-0000-4000-8000-000000000001']}]}

DESIRED = {
    'format': 1,
    'raids': [{'name': 'r5-data', 'level': '5', 'disks': HDD, 'spares': [LIBRE]}],
    'zpools': [{'name': 'tank', 'layout': 'mirror', 'disks': NVME}],
    'volume_groups': [{'name': 'vg-data', 'pvs': ['/dev/md/r5-data'], 'thin_pool': {'name': 'tp0', 'size_gib': 7168}}],
    'volumes': [{'name': 'projets', 'vg': 'vg-data', 'size_gib': 4096, 'thin': True, 'fs': 'ext4', 'acl_master': 'smb'},
                {'name': 'archives', 'vg': 'vg-data', 'size_gib': 3072, 'fs': 'xfs'},
                {'name': 'home', 'vg': 'vg-data', 'size_gib': 1024, 'thin': True, 'fs': 'ext4', 'acl_master': 'smb'},
                {'name': 'vm-lun0', 'vg': 'vg-data', 'size_gib': 2048, 'thin': True, 'fs': 'none'},
                {'name': 'backups', 'zpool': 'tank', 'size_gib': 1024, 'fs': 'zfs', 'compression': 'lz4'},
                {'name': 'nvme-esx', 'zpool': 'tank', 'size_gib': 400, 'fs': 'none'}],
    'nfs_exports': [{'volume': 'archives', 'subpath': '', 'clients': [{'host': '198.51.100.0/24', 'access': 'ro'}]},
                    {'volume': 'backups', 'subpath': 'veeam', 'clients': [{'host': '198.51.100.40', 'access': 'rw',
                                                                            'squash': 'no_root_squash'}]},
                    {'volume': 'projets', 'subpath': 'build', 'clients': [{'host': '198.51.100.21', 'access': 'rw'},
                                                                          {'host': '198.51.100.22', 'access': 'rw'}]}],
    'smb_globals': {'workgroup': 'EXAMPLE', 'server_string': 'kstore', 'min_protocol': 'SMB3', 'smb_encrypt': 'desired'},
    'smb_shares': [{'name': 'projets', 'volume': 'projets', 'comment': 'Dossiers des projets', 'shadow_copy': True,
                    'recycle': True, 'audit': True,
                    'acl': [{'principal': 'equipe-projets', 'kind': 'group', 'perm': 'change'},
                            {'principal': 'direction', 'kind': 'group', 'perm': 'read'}]},
                   {'name': 'home', 'volume': 'home', 'comment': 'Dossiers personnels', 'shadow_copy': True,
                    'acl': [{'principal': 'utilisateurs', 'kind': 'group', 'perm': 'change'}]},
                   {'name': 'archives', 'volume': 'archives', 'comment': 'Archives (lecture seule)', 'read_only': True,
                    'acl': [{'principal': 'utilisateurs', 'kind': 'group', 'perm': 'read'}]}],
    'iscsi_targets': [{'iqn': IQN, 'luns': [{'lun': 0, 'volume': 'vm-lun0'}],
                       'acls': [{'initiator': 'iqn.1998-01.com.vmware:esx-01', 'luns': [0]},
                                {'initiator': 'iqn.1998-01.com.vmware:esx-02', 'luns': [0]}]}],
    'nvme_subsystems': [{'nqn': NQN, 'namespaces': [{'nsid': 1, 'volume': 'nvme-esx'}],
                         'hosts': ['nqn.2014-08.org.nvmexpress:uuid:00000000-0000-4000-8000-000000000001']}],
    'groups': [{'name': 'equipe-projets', 'gid': 20001}, {'name': 'direction', 'gid': 20002},
               {'name': 'utilisateurs', 'gid': 20003}],
    'users': [{'name': 'alice', 'uid': 20101, 'primary_group': 'utilisateurs', 'groups': ['equipe-projets'], 'comment': 'Alice Martin'},
              {'name': 'bob', 'uid': 20102, 'primary_group': 'utilisateurs', 'groups': ['equipe-projets'], 'comment': 'Bob Durand'},
              {'name': 'carole', 'uid': 20103, 'primary_group': 'utilisateurs', 'groups': ['direction'], 'comment': 'Carole Petit'}],
    'quotas': [{'volume': 'projets', 'subpath': 'build', 'project_id': 1001, 'soft_gib': 400, 'hard_gib': 500}],
    'user_quotas': [{'volume': 'home', 'user': 'alice', 'soft_gib': 40, 'hard_gib': 50},
                    {'volume': 'home', 'user': 'bob', 'soft_gib': 40, 'hard_gib': 50}],
    'storage_jobs': [{'name': 'verif-r5', 'kind': 'md-check', 'target': 'r5-data', 'schedule': 'monthly', 'at': '02:00', 'day': 1},
                     {'name': 'scrub-tank', 'kind': 'zfs-scrub', 'target': 'tank', 'schedule': 'weekly', 'at': '03:00'}],
    'snapshot_policies': [{'name': 'horaire', 'volume': 'projets', 'schedule': 'hourly', 'keep': 24},
                          {'name': 'quotidien', 'volume': 'projets', 'schedule': 'daily', 'at': '21:00', 'keep': 14},
                          {'name': 'quotidien-home', 'volume': 'home', 'schedule': 'daily', 'at': '21:00', 'keep': 14},
                          {'name': 'hebdo', 'volume': 'backups', 'schedule': 'weekly', 'at': '22:00', 'keep': 8}],
    'services': [{'name': n, 'enabled': True} for n in ('nfs', 'smb', 'iscsi', 'nvmet', 'ssh', 'smartd')],
}
RESEAU = {
    'interfaces': [
        {'name': 'eno1', 'kind': 'ethernet', 'state': 'UP', 'carrier': True, 'speed_mbps': 1000, 'mtu': 1500,
         'mac': '02:00:5e:10:00:01', 'master': None, 'driver': 'igb', 'addresses': ['192.0.2.20/24'], 'dhcp': False},
        {'name': 'ens1f0', 'kind': 'ethernet', 'state': 'UP', 'carrier': True, 'speed_mbps': 25000, 'mtu': 9000,
         'mac': '02:00:5e:10:00:02', 'master': 'bond0', 'driver': 'ice', 'addresses': [], 'dhcp': False},
        {'name': 'ens1f1', 'kind': 'ethernet', 'state': 'UP', 'carrier': True, 'speed_mbps': 25000, 'mtu': 9000,
         'mac': '02:00:5e:10:00:03', 'master': 'bond0', 'driver': 'ice', 'addresses': [], 'dhcp': False},
        {'name': 'bond0', 'kind': 'bond', 'state': 'UP', 'carrier': True, 'speed_mbps': 50000, 'mtu': 9000,
         'mac': '02:00:5e:10:00:02', 'master': None, 'driver': 'bonding', 'addresses': ['198.51.100.20/24'], 'dhcp': False}],
    'routes': [{'to': 'default', 'via': '192.0.2.254', 'dev': 'eno1', 'metric': None}],
    'dns': ['192.0.2.1', '192.0.2.2'], 'search': ['example.org'],
    'config': {'ethernets': [{'name': 'eno1', 'role': 'mgmt', 'mode': 'static', 'address': '192.0.2.20/24',
                              'gateway': '192.0.2.254'},
                             {'name': 'ens1f0', 'role': 'member'}, {'name': 'ens1f1', 'role': 'member'}],
               'bonds': [{'name': 'bond0', 'members': ['ens1f0', 'ens1f1'], 'mode': '802.3ad', 'mtu': 9000,
                          'role': 'storage', 'mode_ip': 'static', 'address': '198.51.100.20/24'}],
               'dns': ['192.0.2.1', '192.0.2.2'], 'search': ['example.org'],
               'firewall': {'enabled': True, 'rules': []}},
    'pending': None, 'last_rollback': None, 'hostname': HOTE, 'firewall': '',
}
HOTE_INFO = {'hostname': HOTE, 'timezone': 'Europe/Paris', 'ntp_synchronized': True,
             'ntp_servers': ['0.debian.pool.ntp.org', '1.debian.pool.ntp.org'], 'virt': 'none',
             'uptime': 38 * 86400 + 5 * 3600, 'load': [0.42, 0.51, 0.47],
             'mem': {'total': 64 * GiB, 'available': 41 * GiB},
             'os': {'name': 'Debian GNU/Linux 13 (trixie)', 'kernel': '6.12.57+deb13-amd64'},
             'arch': 'amd64', 'model': None, 'temps': [{'sensor': 'x86_pkg_temp', 'celsius': 47.0}]}
SMB = {'sessions': {str(i): {'username': u, 'remote_machine': ip, 'hostname': ip} for i, (u, ip) in
                    enumerate((('alice', '198.51.100.51'), ('bob', '198.51.100.52'), ('carole', '198.51.100.53'),
                               ('alice', '198.51.100.54')), 1)}}
NFS = ['198.51.100.21', '198.51.100.22', '198.51.100.40']

OPS = {
    'ping': lambda a: {'pong': True},
    'observe': lambda a: {'storage': STOCKAGE, 'disks': DISKS, 'identity': {}, 'iscsi': ISCSI, 'nvme': NVMET,
                          'services': SERVICES, 'directory': {'mode': 'local'},
                          'exports': {'/srv/kstore/archives': ['198.51.100.0/24'],
                                      '/srv/kstore/backups/veeam': ['198.51.100.40'],
                                      '/srv/kstore/projets/build': ['198.51.100.21', '198.51.100.22']}},
    'disks': lambda a: DISKS,
    'smart': lambda a: smart(a.get('path')),
    'applied': lambda a: DESIRED,
    'drift': lambda a: {'drift': [], 'units': []},
    'snapshots': lambda a: STOCKAGE['snapshots'],
    'smb.status': lambda a: SMB,
    'nfs.clients': lambda a: NFS,
    'principals': lambda a: [],
    'ad.status': lambda a: {'mode': 'local', 'workgroup': 'EXAMPLE'},
    'net.observe': lambda a: RESEAU,
    'net.current': lambda a: RESEAU['config'],
    'services': lambda a: SERVICES,
    'host.info': lambda a: HOTE_INFO,
    'iscsi.observe': lambda a: ISCSI,
    'ha.status': lambda a: {'enabled': False},
    'agg.status': lambda a: {},
    'storage.health': lambda a: {'alerts': [], 'ok': True},
    'storage.maintenance': lambda a: {'ops': []},
    'storage.jobs': lambda a: {'jobs': []},
    'storage.user_quotas': lambda a: [{'volume': 'home', 'user': 'alice', 'used': 31 * GiB, 'hard': 50 * GiB},
                                      {'volume': 'home', 'user': 'bob', 'used': 12 * GiB, 'hard': 50 * GiB}],
    'repl.status': lambda a: {'jobs': [], 'sources': [], 'cibles': []},
    'updates.list': lambda a: {'packages': [], 'last_refresh': int(_now) - 3600},
    'selfupdate.status': lambda a: {},
    'tls.info': lambda a: {'subject': 'CN=kstore-01.example.org', 'issuer': 'CN=kstore-01.example.org',
                           'not_after': '2028-12-24T00:00:00Z', 'selfsigned': True, 'sha256': 'AB:CD:' * 15 + 'EF'},
    'ssh.info': lambda a: {'user': 'kstore-ops', 'enabled': True, 'keys': [], 'password': True, 'ssh_active': False, 'sudo': 'kstore-ctl'},
    'syslog.status': lambda a: {},
    'alerts.status': lambda a: {},
    'usb.status': lambda a: {},
    'hw.status': lambda a: {'modele': None},
    'config.files': lambda a: {},
    # compte console kstore-ops (1.7.5) : rien n'est écrit, la démonstration répond comme le moteur
    'console.account': lambda a: {'ok': True, 'console': True, 'detail': 'compte console kstore-ops : même mot de passe (démonstration)'},
}


def agent_simule(chemin):
    if os.path.exists(chemin):
        os.unlink(chemin)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(chemin)
    srv.listen(32)

    def servir(c):
        with c:
            f = c.makefile('rwb')
            req = json.loads(f.readline())
            op = req.get('op')
            if op in OPS:
                try:
                    rep = {'ok': True, 'result': OPS[op](req.get('args') or {})}
                except Exception as e:  # noqa: BLE001
                    rep = {'ok': False, 'error': str(e), 'kind': 'internal'}
            else:
                print('op simulée absente :', op, flush=True)
                rep = {'ok': False, 'error': f'démonstration : opération « {op} » non simulée', 'kind': 'plan'}
            f.write((json.dumps(rep) + '\n').encode())
            f.flush()

    def boucle():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=servir, args=(c,), daemon=True).start()
    threading.Thread(target=boucle, daemon=True).start()


agent_simule(os.environ['KSTORE_AGENT_SOCK'])
socket.gethostname = lambda: HOTE   # nom de la machine de démonstration, jamais celui de la machine qui la lance

import uvicorn  # noqa: E402
from kstore.api import auth, db, main  # noqa: E402

db.conn()
if os.environ.get('KSTORE_DEMO_ENROLEMENT') == '1':
    # premier démarrage (captures de l'écran d'accès admin, 1.7.4) : aucun compte, code d'enrôlement d'exemple
    db.x('DELETE FROM local_admin')
    db.write_secret('enroll-code', 'ABCD-EF01-2345-6789')
else:
    # compte de démonstration (mot de passe « demonstration-12 », sans double authentification : page Mon compte)
    db.x('INSERT OR REPLACE INTO local_admin (username, pw_hash, created, last_login) VALUES (?, ?, ?, ?)',
         ('admin', auth.hash_password('demonstration-12'), int(time.time()) - 86400 * 3, int(time.time()) - 600))
    auth.marquer_sans_totp('admin', True)
    # connexion Active Directory de l'interface (1.7.5) : exemple avec un domaine de documentation
    auth.ad_set({'enabled': True, 'servers': ['ldaps://dc01.exemple.lan:636', 'ldaps://dc02.exemple.lan:636'],
                 'base_dn': 'DC=exemple,DC=lan', 'bind_dn': 'svc-kstore@exemple.lan', 'bind_password': 'demonstration'})
if not db.latest_revision('applied'):
    from kstore.schema import DesiredState
    d = DesiredState.model_validate(DESIRED).model_dump()
    db.add_revision('admin (admin)', 'Configuration initiale', d, {}, {'result': 'applied'}, 'applied')
    for i, (op, obj) in enumerate((('apply', 'révision 1'), ('login.local', 'admin'), ('snapshot.create', 'projets'),
                                   ('smb.share', 'projets'), ('apply', 'révision 1'))):
        db.audit('admin (admin)', '192.0.2.50', op, obj)
db.set_setting('updates_last_check', {'ts': int(time.time()) - 1800, 'apt': {'count': 0, 'security': 0, 'reboot_required': False},
                                      'kstore': {'ok': True, 'latest': {'version': main.__version__}}})
now = int(time.time())
p = {'sub': 'local:admin', 'name': 'admin', 'role': 'admin', 'src': 'local', 'groups': [], 'at': now, 'iat': now,
     'seen': now, 'csrf': 'demo-csrf'}
with open(os.path.join(DOSSIER, 'cookie'), 'w') as f:
    f.write(json.dumps({'name': auth.COOKIE, 'value': auth.sign(p)}))
main._startup = lambda: None
main.app.router.on_startup.clear()
uvicorn.run(main.app, host='127.0.0.1', port=PORT, log_level='warning')
