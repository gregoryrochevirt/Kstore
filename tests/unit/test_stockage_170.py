"""Lot A de la 1.7.0 (stockage) : schéma (secours, cache, journal, compression, VDO, JBOD mergerfs, quotas utilisateur,
tâches planifiées), lecture de mdadm / zpool status, propriétés ZFS, minuteries, état SMART, routes API."""
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from kstore.agent import maintenance, storage
from kstore.api import main
from kstore.schema import DesiredState, Volume

D = [f'/dev/disk/by-id/wwn-0x6000c29000000000000000000000000{i}' for i in range(8)]


def etat(**kw):
    return DesiredState.model_validate(kw)


# ------------------------------------------------------------------ schéma
def test_raid_avec_secours():
    s = etat(raids=[{'name': 'md0', 'level': '1', 'disks': D[:2], 'spares': [D[2]]}])
    assert s.raids[0].spares == [D[2]]


def test_md_linear_refuse():
    # personnalité « linear » absente du noyau Debian 13 (CONFIG_MD_LINEAR non activé)
    with pytest.raises(ValidationError):
        etat(raids=[{'name': 'md0', 'level': 'linear', 'disks': D[:2]}])


@pytest.mark.parametrize('raid', [
    {'name': 'md0', 'level': '0', 'disks': D[:2], 'spares': [D[2]]},        # secours sans redondance
    {'name': 'md0', 'level': '1', 'disks': D[:2], 'spares': [D[1]]},        # secours déjà membre
])
def test_raid_secours_invalides(raid):
    with pytest.raises(ValidationError):
        etat(raids=[raid])


def test_pool_zfs_secours_cache_journal():
    s = etat(zpools=[{'name': 'tank', 'layout': 'mirror', 'disks': D[:2], 'spares': [D[2]], 'cache': [D[3]],
                      'log': [D[4], D[5]]}])
    assert storage._zaux_args(s.zpools[0]) == ['spare', D[2], 'cache', D[3], 'log', 'mirror', D[4], D[5]]


def test_disque_dans_deux_roles_refuse():
    with pytest.raises(ValidationError):
        etat(zpools=[{'name': 'tank', 'layout': 'mirror', 'disks': D[:2], 'cache': [D[1]]}])
    with pytest.raises(ValidationError):
        etat(raids=[{'name': 'md0', 'level': '1', 'disks': D[:2]}],
             zpools=[{'name': 'tank', 'layout': 'mirror', 'disks': D[2:4], 'spares': [D[0]]}])


@pytest.mark.parametrize('c', ['inherit', 'off', 'lz4', 'zstd', 'zstd-1', 'zstd-19'])
def test_compression_valide(c):
    etat(zpools=[{'name': 'tank', 'layout': 'mirror', 'disks': D[:2]}],
         volumes=[{'name': 'docs', 'zpool': 'tank', 'fs': 'zfs', 'compression': c}])


@pytest.mark.parametrize('c', ['zstd-20', 'gzip', 'lz4;rm', 'zstd-0'])
def test_compression_invalide(c):
    with pytest.raises(ValidationError):
        etat(zpools=[{'name': 'tank', 'layout': 'mirror', 'disks': D[:2]}],
             volumes=[{'name': 'docs', 'zpool': 'tank', 'fs': 'zfs', 'compression': c}])


def test_dedup_hors_zfs_et_vdo_refusee():
    with pytest.raises(ValidationError):
        etat(volume_groups=[{'name': 'vg', 'pvs': [D[0]]}],
             volumes=[{'name': 'v', 'vg': 'vg', 'size_gib': 10, 'thin': False, 'fs': 'ext4', 'dedup': True}])


def test_vdo():
    s = etat(volume_groups=[{'name': 'vg', 'pvs': [D[0]]}],
             volumes=[{'name': 'v', 'vg': 'vg', 'size_gib': 20, 'thin': False, 'fs': 'ext4', 'vdo': True,
                       'vdo_pool_gib': 8, 'dedup': True}])
    assert s.volumes[0].vdo
    for mauvais in ({'vdo_pool_gib': 4}, {'vdo_pool_gib': None}, {'thin': True}, {'compression': 'zstd'}):
        v = {'name': 'v', 'vg': 'vg', 'size_gib': 20, 'thin': False, 'fs': 'ext4', 'vdo': True, 'vdo_pool_gib': 8}
        v.update(mauvais)
        with pytest.raises(ValidationError):
            etat(volume_groups=[{'name': 'vg', 'pvs': [D[0]]}], volumes=[v])


def test_jbod_mergerfs():
    s = etat(volumes=[{'name': 'm', 'jbod': D[:2], 'fs': 'ext4', 'quota': False}])
    assert s.volumes[0].jbod == D[:2]
    with pytest.raises(ValidationError):                               # un seul disque
        etat(volumes=[{'name': 'm', 'jbod': D[:1], 'fs': 'ext4', 'quota': False}])
    with pytest.raises(ValidationError):                               # quotas sur FUSE
        etat(volumes=[{'name': 'm', 'jbod': D[:2], 'fs': 'ext4', 'quota': True}])


def test_options_mergerfs():
    v = Volume.model_validate({'name': 'm', 'jbod': D[:2], 'fs': 'ext4', 'quota': False})
    txt = storage._mergerfs_unit_text(v, v.jbod)
    assert 'Type=fuse.mergerfs' in txt and 'minfreespace=1G' in txt and 'category.create=pfrd' in txt
    assert 'RequiresMountsFor=' in txt


def test_quotas_utilisateur():
    base = dict(zpools=[{'name': 'tank', 'layout': 'mirror', 'disks': D[:2]}],
                volumes=[{'name': 'docs', 'zpool': 'tank', 'fs': 'zfs'}])
    etat(**base, user_quotas=[{'volume': 'docs', 'user': 'alice', 'hard_gib': 5}])
    with pytest.raises(ValidationError):                               # pas de limite douce en ZFS
        etat(**base, user_quotas=[{'volume': 'docs', 'user': 'alice', 'soft_gib': 1, 'hard_gib': 5}])
    with pytest.raises(ValidationError):
        etat(**base, quotas=[{'volume': 'docs', 'subpath': 'p', 'project_id': 2001, 'soft_gib': 1, 'hard_gib': 5}])
    with pytest.raises(ValidationError):                               # volume inconnu
        etat(**base, user_quotas=[{'volume': 'autre', 'user': 'alice', 'hard_gib': 5}])


def test_taches_planifiees():
    base = dict(raids=[{'name': 'md0', 'level': '1', 'disks': D[:2]}, {'name': 'md1', 'level': '0', 'disks': D[2:4]}])
    s = etat(**base, storage_jobs=[{'name': 'verif', 'kind': 'md-check', 'target': 'md0', 'schedule': 'weekly',
                                    'weekday': 'Sun', 'at': '03:00'}])
    svc, tim = storage.job_timer_files(s.storage_jobs[0])
    assert 'ExecStart=/usr/sbin/kstore-ctl job-run verif' in svc
    assert 'OnCalendar=Sun *-*-* 03:00:00' in tim and 'Persistent=true' in tim
    with pytest.raises(ValidationError):                               # vérification d'un RAID 0
        etat(**base, storage_jobs=[{'name': 'v', 'kind': 'md-check', 'target': 'md1'}])
    with pytest.raises(ValidationError):                               # cible inconnue
        etat(**base, storage_jobs=[{'name': 'v', 'kind': 'zfs-scrub', 'target': 'tank'}])


def test_oncalendar_mensuel():
    s = etat(zpools=[{'name': 'tank', 'layout': 'mirror', 'disks': D[:2]}],
             storage_jobs=[{'name': 's', 'kind': 'zfs-scrub', 'target': 'tank', 'schedule': 'monthly', 'day': 1,
                            'at': '04:00'}])
    assert storage._job_oncalendar(s.storage_jobs[0]) == '*-*-01 04:00:00'


# ------------------------------------------------------------------ lecture mdadm / zpool
def test_parse_md_export():
    txt = ('MD_LEVEL=raid1\nMD_DEVICES=2\nMD_DEVICE_dev_sdb_ROLE=0\nMD_DEVICE_dev_sdb_DEV=/dev/sdb\n'
           'MD_DEVICE_dev_sdc_ROLE=spare\nMD_DEVICE_dev_sdc_DEV=/dev/sdc\nMD_DEVICE_dev_sdd_ROLE=faulty\n'
           'MD_DEVICE_dev_sdd_DEV=/dev/sdd\n')
    r = storage.parse_md_export(txt, {'/dev/sdb': D[0], '/dev/sdc': D[1], '/dev/sdd': D[2]})
    assert r['level'] == '1' and r['disks'] == [D[0]] and r['spares'] == [D[1]] and r['faulty'] == [D[2]]


def test_parse_zpool_status():
    feuille = lambda d, g, **k: dict({'vdev_type': 'disk', 'path': d + '-part1', 'guid': g, 'state': 'ONLINE',
                                      'read_errors': 0, 'write_errors': 0, 'checksum_errors': 0}, **k)
    pool = {'state': 'ONLINE', 'error_count': 0,
            'vdevs': {'tank': {'vdev_type': 'root', 'vdevs': {'mirror-0': {'vdev_type': 'mirror', 'vdevs': {
                'a': feuille(D[0], 1), 'b': feuille(D[1], 2, read_errors=3)}}}}},
            'spares': {'s': feuille(D[2], 3, state='AVAIL')}, 'l2cache': {'c': feuille(D[3], 4)},
            'logs': {'l': feuille(D[4], 5)},
            'scan_stats': {'function': 'RESILVER', 'state': 'SCANNING', 'to_examine': 200, 'examined': 50,
                           'errors': 0}}
    r = storage.parse_zpool_status(pool, {})
    assert r['disks'] == D[:2] and r['spares'] == [D[2]] and r['cache'] == [D[3]] and r['log'] == [D[4]]
    assert r['errors'] == 3 and r['scan']['percent'] == 25.0 and r['scan']['function'] == 'RESILVER'


def test_proprietes_zfs_voulues():
    v = Volume.model_validate({'name': 'docs', 'zpool': 'tank', 'fs': 'zfs', 'size_gib': 2, 'compression': 'zstd-3',
                               'dedup': True, 'zfs_quota': 'quota', 'reserve_gib': 1})
    p = storage.zfs_props_voulues(v)
    assert p == {'compression': 'zstd-3', 'dedup': 'on', 'refquota': None, 'quota': str(2 << 30),
                 'refreservation': str(1 << 30)}
    z = Volume.model_validate({'name': 'lun', 'zpool': 'tank', 'fs': 'none', 'size_gib': 1})
    assert storage.zfs_props_voulues(z) == {'compression': None, 'dedup': None}


def test_vdo_set_seulement_ce_qui_change(monkeypatch):
    appels = []
    monkeypatch.setattr(storage, 'run', lambda argv, **k: appels.append(argv))
    storage._vdo_set('vg/p', (True, True), (False, True))
    storage._vdo_set('vg/p', (True, True), (True, True))
    assert appels == [['lvchange', '--compression', 'n', 'vg/p']]


# ------------------------------------------------------------------ SMART
def test_smart_sans_objet():
    assert maintenance.smart_test_state({'smart_support': {'available': False}})['state'] == 'unsupported'


def test_smart_ata_en_cours_et_resultat():
    assert maintenance.smart_test_state({'ata_smart_data': {'self_test': {'status': {
        'value': 0xF9, 'remaining_percent': 90}}}}) == {'state': 'running', 'remaining': 90}
    r = maintenance.smart_test_state({'ata_smart_data': {'self_test': {'status': {'value': 0, 'passed': True}}},
                                      'ata_smart_self_test_log': {'standard': {'table': [
                                          {'type': {'string': 'Extended offline'},
                                           'status': {'value': 0, 'passed': True, 'string': 'Completed without error'},
                                           'lifetime_hours': 100}]}}})
    assert r['state'] == 'ok' and r['type'] == 'Extended offline'


def test_smart_nvme_erreur():
    r = maintenance.smart_test_state({'nvme_self_test_log': {'current_self_test_operation': {'value': 0}, 'table': [
        {'self_test_code': {'string': 'Extended'}, 'self_test_result': {'value': 7, 'string': 'segment failed'}}]}})
    assert r['state'] == 'error'


# ------------------------------------------------------------------ assistant : brouillon pendant un remplacement
def test_ajuster_desire_garde_les_disques_appliques(monkeypatch):
    app = etat(raids=[{'name': 'md0', 'level': '1', 'disks': [D[0], D[2]]}])
    brouillon = etat(raids=[{'name': 'md0', 'level': '1', 'disks': D[:2]}])

    class E:
        @staticmethod
        def applied():
            return app
    monkeypatch.setattr(maintenance, 'busy_targets', lambda: {('md', 'md0')})
    monkeypatch.setattr(maintenance, '_engine', lambda: E)
    assert maintenance.ajuster_desire(brouillon).raids[0].disks == [D[0], D[2]]
    with pytest.raises(Exception):
        maintenance.ajuster_desire(etat())                             # suppression refusée pendant l'assistant


# ------------------------------------------------------------------ API
def test_routes_stockage_authentifiees():
    c = TestClient(main.app)
    for p in ('/api/storage/health', '/api/storage/maintenance', '/api/storage/jobs', '/api/storage/user-quotas'):
        assert c.get(p).status_code == 401, p
    for p in ('/api/storage/replace', '/api/storage/expand', '/api/storage/jobs/x/run',
              '/api/storage/maintenance/x/cancel', '/api/storage/maintenance/x/ack'):
        assert c.post(p, json={}).status_code in (401, 403), p
