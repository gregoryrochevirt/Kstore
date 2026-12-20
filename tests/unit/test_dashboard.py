"""Synthèse du tableau de bord (kstore/api/dashboard.py) : capacité, rôles des disques, SMART, services, alertes."""
from kstore.api import dashboard

ID_PV, ID_RAID, ID_LIBRE, ID_SYS = ('/dev/disk/by-id/wwn-pv', '/dev/disk/by-id/wwn-raid', '/dev/disk/by-id/wwn-libre',
                                    '/dev/disk/by-id/wwn-sys')


def _obs(degraded='0', data_pct=10, used=6 * 2**30, mounted=True, smb_active='active'):
    return {
        'storage': {
            'vgs': {'kstore-vg': {'name': 'kstore-vg', 'size': 1, 'free': 0, 'tags': [], 'pvs': [{'id': '/dev/sda3'}], 'thin_pool': None},
                    'vg-data': {'name': 'vg-data', 'size': 100, 'free': 40, 'tags': ['kstore'], 'pvs': [{'id': ID_PV}],
                                'thin_pool': {'name': 'tp0', 'size': 50, 'data_percent': data_pct, 'metadata_percent': 5}}},
            'raids': {'md0': {'name': 'md0', 'level': '1', 'disks': [ID_RAID], 'size': 10, 'degraded': degraded, 'sync_action': 'idle'}},
            'zpools': {},
            'volumes': {
                'partage': {'name': 'partage', 'backing': {'vg': 'vg-data'}, 'fs': 'ext4', 'fs_size': 8 * 2**30, 'used': used,
                            'avail': 8 * 2**30 - used, 'mounted': mounted, 'size': 8 * 2**30},
                'lun': {'name': 'lun', 'backing': {'vg': 'vg-data'}, 'fs': 'none', 'size': 4 * 2**30},
            },
            'snapshots': [{'volume': 'partage', 'gmt': '2026.11.29-21.00.00'}, {'volume': 'partage', 'gmt': '2026.11.29-21.15.00'}],
        },
        'services': [{'service': 'nfs', 'unit': 'nfs-server.service', 'active': 'active', 'enabled': 'enabled'},
                     {'service': 'smb', 'unit': 'smbd.service', 'active': smb_active, 'enabled': 'enabled'},
                     {'service': 'iscsi', 'unit': 'rtslib-fb-targetctl.service', 'active': 'active', 'enabled': 'enabled'},
                     {'service': 'nvmet', 'unit': 'kstore-nvmet.service', 'active': 'inactive', 'enabled': 'disabled'},
                     {'service': None, 'unit': 'kstore-agent.service', 'active': 'active'}],
        'iscsi': {'targets': {'iqn.x:t': {'sessions': 2}}},
    }


DISKS = [{'name': 'sda', 'path': '/dev/sda', 'byid': ID_SYS, 'os': True, 'virtual': False, 'size': 1},
         {'name': 'sdb', 'path': '/dev/sdb', 'byid': ID_PV, 'virtual': False, 'size': 1},
         {'name': 'sdc', 'path': '/dev/sdc', 'byid': ID_RAID, 'virtual': False, 'size': 1},
         {'name': 'sdd', 'path': '/dev/sdd', 'byid': ID_LIBRE, 'virtual': True, 'empty': True, 'size': 1}]

DESIRED = {'volume_groups': [{'name': 'vg-data'}], 'smb_shares': [{'name': 'labs', 'volume': 'partage'}],
           'nfs_exports': [{'volume': 'partage', 'subpath': 'nfs'}],
           'iscsi_targets': [{'iqn': 'iqn.x:t', 'luns': [{'lun': 0, 'volume': 'lun'}]}],
           'snapshot_policies': [{'name': 'p'}], 'users': [{'name': 'u'}], 'groups': []}


def _digest(obs=None, smart=None, updates=None, network=None, directory=None):
    return dashboard.digest(
        obs=obs or _obs(), disks=DISKS,
        smart=smart if smart is not None else {'/dev/sdb': {'smart_status': {'passed': True}, 'temperature': {'current': 34},
                                                            'power_on_time': {'hours': 1200}},
                                               '/dev/sdc': {'smart_status': {'passed': False}}},
        desired=DESIRED, host={'hostname': 'k', 'ntp_synchronized': True, 'os': {'name': 'Debian GNU/Linux 13 (trixie)'}},
        network=network or {'interfaces': [{'name': 'ens33', 'kind': 'ethernet', 'state': 'UP', 'addresses': ['192.0.2.1/24']}],
                            'routes': [{'to': 'default', 'via': '192.0.2.254'}], 'config': {'ethernets': [{'name': 'ens33', 'role': 'mgmt'}],
                                                                                          'firewall': {'enabled': True, 'rules': [1, 2]}}},
        updates=updates or {}, directory=directory or {'mode': 'local'},
        sessions={'smb': {'sessions': {'1': {}}}, 'nfs': ['192.0.2.9']}, activity=[], revision=None, version='1.1.0')


def test_capacite_ignore_volumes_bloc():
    d = _digest()
    assert d['capacity']['total'] == 8 * 2**30 and d['capacity']['used'] == 6 * 2**30 and d['capacity']['pct'] == 75
    lun = next(v for v in d['capacity']['volumes'] if v['name'] == 'lun')
    assert lun['pct'] is None and lun['size'] == 4 * 2**30
    part = next(v for v in d['capacity']['volumes'] if v['name'] == 'partage')
    assert part['snapshots'] == 2 and {e['kind'] for e in part['exported_by']} == {'smb', 'nfs'}


def test_groupe_systeme_exclu_des_agregats():
    noms = [p['name'] for p in _digest()['capacity']['pools']]
    assert 'kstore-vg' not in noms and 'vg-data' in noms and 'md0' in noms


def test_roles_des_disques_et_smart():
    d = {x['name']: x for x in _digest()['disks']['list']}
    assert d['sda']['role'] == 'system' and d['sdb']['role'] == 'pv' and d['sdb']['object'] == 'vg-data'
    assert d['sdc']['role'] == 'raid' and d['sdd']['role'] == 'free'
    assert d['sdb']['smart'] == {'state': 'ok', 'detail': 'contrôle SMART réussi', 'temp_c': 34, 'hours': 1200}
    assert d['sdc']['smart']['state'] == 'fail' and d['sdd']['smart']['state'] == 'na'
    assert d['sda']['smart']['state'] == 'unknown'


def test_alertes_triees_par_gravite():
    dig = _digest(obs=_obs(degraded='1', data_pct=85, used=int(7.5 * 2**30), smb_active='failed'),
                  updates={'apt': {'security': 3, 'reboot_required': True}, 'kstore': {'available': True, 'current': '1.1.0',
                                                                                       'latest': {'version': '1.3.0'}}})
    textes = [a['text'] for a in dig['alerts']]
    niveaux = [a['level'] for a in dig['alerts']]
    assert niveaux == sorted(niveaux, key={'danger': 0, 'warn': 1, 'info': 2}.get)
    assert 'RAID md0 dégradé' in textes and 'SMART en échec sur sdc' in textes
    assert 'Volume partage occupé à 94 %' in textes
    assert any(t.startswith('Service SMB : failed') for t in textes)
    assert any(t.startswith('Pool fin vg-data/tp0') for t in textes)
    assert 'Redémarrage requis après mise à jour' in textes and 'kstore 1.1.0 → 1.3.0 disponible' in textes


def test_aucune_alerte_si_tout_va_bien():
    dig = _digest(smart={'/dev/sdb': {'smart_status': {'passed': True}}, '/dev/sdc': {'smart_status': {'passed': True}}})
    assert [a for a in dig['alerts'] if a['level'] != 'info'] == []
    assert dig['network']['gateway'] == '192.0.2.254' and dig['network']['firewall'] is True
    assert dig['network']['interfaces'][0]['role'] == 'mgmt'


def test_services_compteurs():
    s = {x['key']: x for x in _digest()['services']}
    assert s['smb']['objects'] == 1 and s['smb']['sessions'] == 1 and s['nfs']['sessions'] == 1
    assert s['iscsi']['sessions'] == 2 and s['nvmet']['active'] == 'inactive' and s['nvmet']['objects'] == 0


def test_volume_non_monte_et_ad_en_echec():
    dig = _digest(obs=_obs(mounted=False), directory={'mode': 'ad', 'realm': 'testad.lab', 'trust_ok': False})
    textes = [a['text'] for a in dig['alerts']]
    assert 'Volume partage non monté' in textes and "Relation d'approbation avec testad.lab en échec" in textes


def test_smart_brief_nvme_et_erreur():
    assert dashboard.smart_brief({'error': 'pas de smartctl'}, False) == {'state': 'unknown', 'detail': 'pas de smartctl'}
    b = dashboard.smart_brief({'smart_status': {'passed': True}, 'nvme_smart_health_information_log': {'percentage_used': 7}}, False)
    assert b['state'] == 'ok' and b['wear_pct'] == 7


def test_raspberry_pi_carte_sd_et_temperature():
    assert dashboard.smart_brief(None, False, 'sd') == {'state': 'na', 'detail': 'carte SD / eMMC'}
    dig = dashboard.digest(
        obs=_obs(), disks=DISKS, smart={}, desired=DESIRED,
        host={'hostname': 'pi', 'ntp_synchronized': True, 'arch': 'arm64', 'model': 'Raspberry Pi 4 Model B Rev 1.5',
              'temps': [{'sensor': 'cpu-thermal', 'celsius': 86.2}], 'os': {'name': 'Debian GNU/Linux 13 (trixie)'}},
        network={'interfaces': [], 'routes': [], 'config': {}}, updates={}, directory={'mode': 'local'},
        sessions={}, activity=[], revision=None, version='1.3.0')
    assert dig['host']['model'].startswith('Raspberry Pi 4') and dig['host']['arch'] == 'arm64'
    assert {'level': 'danger', 'section': 'system', 'text': 'Température cpu-thermal : 86 °C'} in dig['alerts']


def test_media_des_disques():
    from kstore.agent import storage
    assert storage._media({'name': 'mmcblk0'}) == 'sd'
    assert storage._media({'name': 'sda', 'tran': 'usb'}) == 'usb'
    assert storage._media({'name': 'nvme0n1', 'tran': 'nvme'}) == 'nvme'
    assert storage._media({'name': 'sdb', 'tran': 'sas'}) == 'autre'
    assert storage.MMC_AUX.match('mmcblk0boot0') and storage.MMC_AUX.match('mmcblk0rpmb') and not storage.MMC_AUX.match('mmcblk0')
