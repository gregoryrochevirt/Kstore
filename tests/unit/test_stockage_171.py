"""Lot K de la 1.7.1 (stockage) : disques rendus vides à la destruction d'un pool ZFS / RAID md / groupe LVM (bug 9),
refus clair du RAID md linear (V8), lecture SMART contre les clés JSON de smartmontools 7.4, quotas utilisateur
sur un volume d'avant la 1.7.0 (V9)."""
import time

import pytest
from pydantic import ValidationError

from kstore.agent import maintenance, storage
from kstore.schema import MD_LINEAR_REFUS, DesiredState

D = [f'/dev/disk/by-id/wwn-0x6000c29000000000000000000000000{i}' for i in range(8)]


def etat(**kw):
    return DesiredState.model_validate(kw)


class _Maint:
    @staticmethod
    def busy_devices():
        return set()


def _obs(**kw):
    o = {'vgs': {}, 'raids': {}, 'zpools': {}, 'volumes': {}, 'snapshots': []}
    o.update(kw)
    return o


@pytest.fixture
def appels(monkeypatch):
    a = []

    def run(argv, **k):
        a.append(list(argv))

        class P:
            returncode, stdout, stderr = 0, '', ''
        return P()
    monkeypatch.setattr(storage, 'run', run)
    monkeypatch.setattr(storage, '_maint', lambda: _Maint)
    monkeypatch.setattr(storage, '_mdadm_conf', lambda: None)
    monkeypatch.setattr(storage.os.path, 'exists', lambda p: p.startswith('/dev/disk/'))
    return a


# ------------------------------------------------------------------ bug 9 : destruction
def test_destruction_pool_efface_tous_les_membres(appels):
    obs = _obs(zpools={'tank': {'disks': D[:2], 'spares': [D[2]], 'cache': [D[3]], 'log': [D[4]]}})
    (u,) = storage.plan(etat(), obs, [])
    assert u.confirm == ['tank']
    u.do()
    assert appels[0] == ['zpool', 'destroy', '-f', 'tank']
    for d in D[:5]:
        assert ['zpool', 'labelclear', '-f', d + '-part1'] in appels
        assert ['wipefs', '-a', d] in appels


def test_destruction_pool_replique_ne_touche_pas_drbd(appels):
    obs = _obs(zpools={'ha': {'disks': ['/dev/drbd/by-res/r0/0'], 'spares': [], 'cache': [], 'log': []}})
    (u,) = storage.plan(etat(), obs, [])
    u.do()
    assert appels == [['zpool', 'destroy', '-f', 'ha']]


def test_arret_raid_efface_membres_secours_et_panne(appels):
    obs = _obs(raids={'md0': {'disks': D[:2], 'spares': [D[2]], 'faulty': [D[3]]}})
    (u,) = storage.plan(etat(), obs, [])
    u.do()
    assert appels[0] == ['mdadm', '--stop', '/dev/md/md0']
    for d in D[:4]:
        assert ['wipefs', '-a', d] in appels


def test_groupe_sur_raid_supprime_avec_le_raid(appels):
    obs = _obs(raids={'md0': {'disks': D[:2], 'spares': [], 'faulty': []}},
               vgs={'vg': {'tags': ['kstore'], 'pvs': [{'id': '/dev/md/md0', 'dev': '/dev/md127'}]}})
    units = storage.plan(etat(), obs, [])
    assert [u.domain for u in units] == ['delete-vg', 'delete-pool']   # groupe d'abord, RAID ensuite


def test_suppression_groupe_efface_les_pv(appels):
    obs = _obs(vgs={'vg': {'tags': ['kstore'], 'pvs': [{'id': D[0], 'dev': '/dev/sdb'}, {'id': D[1], 'dev': '/dev/sdc'}]}})
    (u,) = storage.plan(etat(), obs, [])
    u.do()
    assert ['pvremove', '-y', '/dev/sdb'] in appels and ['wipefs', '-a', D[0]] in appels and ['wipefs', '-a', D[1]] in appels


# ------------------------------------------------------------------ V8 : md linear
@pytest.mark.parametrize('niveau', ['linear', 'LINEAR', 'jbod'])
def test_md_linear_message_clair(niveau):
    with pytest.raises(ValidationError) as e:
        etat(raids=[{'name': 'md0', 'level': niveau, 'disks': D[:2]}])
    assert MD_LINEAR_REFUS in str(e.value) and 'CONFIG_MD_LINEAR' in MD_LINEAR_REFUS


# ------------------------------------------------------------------ V9 : SMART (clés de smartmontools 7.4)
ATA_BASE = {'smart_support': {'available': True, 'enabled': True},
            'ata_smart_data': {'capabilities': {'self_tests_supported': True, 'exec_offline_immediate_supported': True},
                               'self_test': {'status': {'value': 0, 'string': 'completed without error',
                                                        'passed': True},
                                             'polling_minutes': {'short': 2, 'extended': 120}}}}


def _ata(table, status=None):
    j = {k: (dict(v) if isinstance(v, dict) else v) for k, v in ATA_BASE.items()}
    j['ata_smart_data'] = dict(ATA_BASE['ata_smart_data'])
    if status is not None:
        j['ata_smart_data']['self_test'] = {'status': status}
    j['ata_smart_self_test_log'] = {'standard': {'revision': 1, 'count': len(table), 'table': table}}
    return j


def test_smart_ata_echec_avec_lba():
    r = maintenance.smart_test_state(_ata([
        {'type': {'value': 2, 'string': 'Extended offline'},
         'status': {'value': 121, 'string': 'Completed: read failure', 'remaining_percent': 10, 'passed': False},
         'lifetime_hours': 21021, 'lba': 1953520}]))
    assert r == {'state': 'error', 'detail': 'Completed: read failure', 'type': 'Extended offline', 'hours': 21021}


def test_smart_ata_interrompu_par_hote_sans_passed():
    # statuts 0x1 à 0x3 (interrompu / abandonné) : smartctl n'écrit pas « passed »
    r = maintenance.smart_test_state(_ata([
        {'type': {'value': 2, 'string': 'Extended offline'},
         'status': {'value': 16, 'string': 'Aborted by host'}, 'lifetime_hours': 5}]))
    assert r['state'] == 'error' and r['detail'] == 'Aborted by host'


def test_smart_ata_en_cours_par_statut():
    r = maintenance.smart_test_state(_ata([], status={'value': 249, 'string': 'in progress, 90% remaining',
                                                      'remaining_percent': 90}))
    assert r == {'state': 'running', 'remaining': 90}


def test_smart_ata_sans_autotest_ou_desactive():
    j = _ata([])
    j['ata_smart_data']['capabilities'] = {'self_tests_supported': False}
    assert maintenance.smart_test_state(j)['state'] == 'unsupported'
    j = _ata([])
    j['smart_support'] = {'available': True, 'enabled': False}
    assert maintenance.smart_test_state(j)['state'] == 'unsupported'


def test_smart_nvme_en_cours_puis_reussi():
    en_cours = {'nvme_self_test_log': {'current_self_test_operation': {'value': 2, 'string': 'Extended self-test'},
                                       'current_self_test_completion_percent': 30}}
    assert maintenance.smart_test_state(en_cours) == {'state': 'running', 'remaining': 70}
    fini = {'nvme_self_test_log': {'current_self_test_operation': {'value': 0, 'string': 'No self-test in progress'},
                                   'table': [{'self_test_code': {'value': 2, 'string': 'Extended self-test'},
                                              'self_test_result': {'value': 0, 'string': 'Completed without error'},
                                              'power_on_hours': 4321},
                                             {'self_test_code': {'value': 1, 'string': 'Short self-test'},
                                              'self_test_result': {'value': 7, 'string': 'Completed: failed segments'},
                                              'power_on_hours': 4000}]}}
    assert maintenance.smart_test_state(fini) == {'state': 'ok', 'detail': 'Completed without error',
                                                  'type': 'Extended self-test', 'hours': 4321}


def test_smart_nvme_sans_autotest():
    # contrôleur sans « Self_Test » (OACS bit 4) : smartctl n'écrit pas nvme_self_test_log
    j = {'device': {'type': 'nvme'}, 'nvme_smart_health_information_log': {'percentage_used': 0}}
    assert maintenance.smart_test_state(j)['state'] == 'unsupported'


def test_suivi_smart_attend_le_debut_du_test(monkeypatch):
    ancien = _ata([{'type': {'value': 2, 'string': 'Extended offline'},
                    'status': {'value': 0, 'string': 'Completed without error', 'passed': True}, 'lifetime_hours': 1}])
    monkeypatch.setattr(maintenance, '_smart_info', lambda dev: ancien)
    r = {'kind': 'smart-long', 'start': int(time.time()), 'disks': {D[0]: {'state': 'running'}}, 'state': 'running'}
    assert maintenance._suivre_run(r) is False          # journal encore à l'ancien résultat : on attend
    r['start'] -= maintenance.SMART_DEMARRAGE_S + 5
    assert maintenance._suivre_run(r) is True and r['state'] == 'ok'


# ------------------------------------------------------------------ V9 : quota utilisateur, volume d'avant la 1.7.0
ANCIENNE = ('# kstore-volume: {{}}\n[Unit]\nDescription=kstore volume v\n[Mount]\nWhat=/dev/disk/by-uuid/u\n'
            'Where=/srv/kstore/v\nType={fs}\nOptions={opts}\n[Install]\nWantedBy=local-fs.target\n')


@pytest.mark.parametrize('fs,opts,ajout', [('xfs', 'defaults,prjquota', 'uquota'),
                                           ('ext4', 'defaults,prjquota,acl', 'usrquota')])
def test_montage_ancien_volume_recoit_option_quota_utilisateur(monkeypatch, fs, opts, ajout):
    texte = ANCIENNE.format(fs=fs, opts=opts)
    ecrit, remontes = {}, []
    monkeypatch.setattr(storage, 'read', lambda p, d=None: texte)
    monkeypatch.setattr(storage, 'write_atomic', lambda p, t, *a, **k: ecrit.update({p: t}))
    monkeypatch.setattr(storage, 'systemctl', lambda *a, **k: None)
    monkeypatch.setattr(storage, '_remonter', lambda v: remontes.append(v.name) or True)
    monkeypatch.setattr(storage.os.path, 'ismount', lambda p: True)
    s = etat(volume_groups=[{'name': 'vg', 'pvs': [D[0]]}],
             volumes=[{'name': 'v', 'vg': 'vg', 'size_gib': 2, 'thin': False, 'fs': fs}],
             users=[{'name': 'alice', 'uid': 10501, 'smb': False}],
             user_quotas=[{'volume': 'v', 'user': 'alice', 'hard_gib': 1}])
    u = storage._unit_montage_quota_user(s.volumes[0])
    assert u and u.steps[0].after == f'{opts},{ajout}'
    u.do()
    (t,) = ecrit.values()
    assert f'Options={opts},{ajout}\n' in t and t.replace(f',{ajout}', '') == texte
    assert remontes == (['v'] if fs == 'xfs' else [])


def test_montage_recent_inchange(monkeypatch):
    monkeypatch.setattr(storage, 'read', lambda p, d=None: ANCIENNE.format(fs='xfs', opts='defaults,prjquota,uquota'))
    s = etat(volume_groups=[{'name': 'vg', 'pvs': [D[0]]}],
             volumes=[{'name': 'v', 'vg': 'vg', 'size_gib': 2, 'thin': False, 'fs': 'xfs'}])
    assert storage._unit_montage_quota_user(s.volumes[0]) is None


def test_exports_de(monkeypatch):
    class P:
        returncode, stderr = 0, ''
        stdout = ('/srv/kstore/v  192.0.2.0/24(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash)\n'
                  '/srv/kstore/un-tres-long-nom-de-volume\n\t\t10.0.0.1(rw)\n/srv/kstore/w  *(ro)\n')
    monkeypatch.setattr(storage, 'run', lambda argv, **k: P())
    assert storage._exports_de('/srv/kstore/v') == ['192.0.2.0/24']
    assert storage._exports_de('/srv/kstore/un-tres-long-nom-de-volume') == ['10.0.0.1']


# ------------------------------------------------------------------ V9 : sorties réelles de smartctl 7.4 (Debian 13)
DATA = __import__('pathlib').Path(__file__).parent / 'data'


def _reel(nom):
    return __import__('json').loads((DATA / nom).read_text())


def test_smart_reel_ata_qemu():
    # tools/smart-qemu.sh : disque ATA émulé par QEMU 10.0, smartctl 7.4 de Debian 13, avant / après « -t long »
    assert maintenance.smart_test_state(_reel('smartctl-7.4-ata-qemu-avant.json')) == {'state': 'none'}
    assert maintenance.smart_test_state(_reel('smartctl-7.4-ata-qemu-apres-long.json')) == {
        'state': 'ok', 'detail': 'Completed without error', 'type': 'Extended offline', 'hours': 4660}


def test_smart_reel_nvme_vmware_sans_autotest():
    # disque NVMe virtuel VMware (VM de test) : pas de « Self_Test » dans OACS, pas de nvme_self_test_log
    j = _reel('smartctl-7.4-nvme-vmware.json')
    assert j['smart_support']['available'] and 'nvme_self_test_log' not in j
    assert maintenance.smart_test_state(j)['state'] == 'unsupported'
