"""Bug 12 (1.7.1) : un cluster HA ne sert que le disque répliqué ; le stockage local est refusé à la création, à
l'ajout d'un nœud et ensuite (nouvel objet), avec un message traduit."""
import json
import os
import re

import pytest

from kstore.agent import engine, ha
from kstore.agent.plan import PlanError
from kstore.schema import DesiredState

D1 = '/dev/disk/by-id/wwn-0x6000c297b6660001'
D2 = '/dev/disk/by-id/wwn-0x6000c297b6660002'
KHA = '/dev/drbd/by-res/kha/0'


def _etat(**k) -> DesiredState:
    return DesiredState.model_validate(k)


def test_etat_sur_le_disque_replique_accepte():
    d = _etat(volume_groups=[{'name': 'vgha', 'pvs': [KHA]}],
              volumes=[{'name': 'partage', 'vg': 'vgha', 'size_gib': 5, 'fs': 'xfs'}],
              zpools=[{'name': 'zha', 'layout': 'stripe', 'disks': ['/dev/drbd/by-res/khb/0']}])
    assert ha.stockage_local(d) == []
    ha.refuser_stockage_local(d, 'créer')


def test_stockage_local_liste():
    d = _etat(volume_groups=[{'name': 'vg-mesure', 'pvs': [D1]}],
              zpools=[{'name': 'mesure', 'layout': 'stripe', 'disks': [D2]}],
              volumes=[{'name': 'v', 'vg': 'vg-mesure', 'size_gib': 1, 'fs': 'ext4'}])
    assert ha.stockage_local(d) == ['LVM vg-mesure', 'ZFS mesure']


def test_pool_replique_avec_cache_local_refuse():
    d = _etat(zpools=[{'name': 'zha', 'layout': 'stripe', 'disks': [KHA], 'cache': [D1]}])
    assert ha.stockage_local(d) == ['ZFS zha']


@pytest.mark.parametrize('quand', ['créer', 'rejoindre'])
def test_refus_avant_toute_modification(monkeypatch, quand):
    d = _etat(volume_groups=[{'name': 'vg-mesure', 'pvs': [D1]}])
    monkeypatch.setattr(ha, 'enabled', lambda: False)
    monkeypatch.setattr(engine, 'applied', lambda: d)

    def interdit(*a, **k):
        raise AssertionError('rien ne doit être modifié')
    for f in ('_replication', '_valider', 'write_atomic', 'module_drbd', 'run'):
        monkeypatch.setattr(ha, f, interdit)
    params = {'mode': 'creer' if quand == 'créer' else 'rejoindre', 'jeton': 'x'}
    with pytest.raises(PlanError, match=f'stockage local hors du disque répliqué : LVM vg-mesure .* avant de {quand} '
                                        'le cluster'):
        ha.setup(params, [], 'test')


def test_cluster_en_service_refuse_un_nouvel_objet_local():
    avant = _etat(volume_groups=[{'name': 'vgha', 'pvs': [KHA]}])
    ha.verifier_ajout_local(avant, avant)
    apres = _etat(volume_groups=[{'name': 'vgha', 'pvs': [KHA]}, {'name': 'vgloc', 'pvs': [D1]}])
    with pytest.raises(PlanError, match='LVM vgloc'):
        ha.verifier_ajout_local(apres, avant)
    # objet local déjà présent (cluster d'avant la 1.7.1) : sa suppression reste possible
    ha.verifier_ajout_local(avant, apres)


def test_messages_traduits():
    d = _etat(raids=[{'name': 'r1', 'level': '1', 'disks': [D1, D2]}])
    motifs = json.load(open(os.path.join(os.path.dirname(__file__), '..', '..', 'kstore', 'api', 'static', 'i18n',
                                         'en.json')))['patterns']
    for quand in ('créer', 'rejoindre'):
        with pytest.raises(PlanError) as e:
            ha.refuser_stockage_local(d, quand)
        assert any(re.fullmatch(src, str(e.value)) for src, _ in motifs), str(e.value)
    with pytest.raises(PlanError) as e:
        ha.verifier_ajout_local(d, DesiredState())
    assert any(re.fullmatch(src, str(e.value)) for src, _ in motifs)


def test_statut_hors_cluster_annonce_le_stockage_local(monkeypatch):
    d = _etat(volume_groups=[{'name': 'vg-mesure', 'pvs': [D1]}])
    monkeypatch.setattr(ha, 'conf', lambda: None)
    monkeypatch.setattr(ha, 'temoin_status', lambda: None)
    monkeypatch.setattr(engine, 'applied', lambda: d)
    assert ha.status()['stockage_local'] == ['LVM vg-mesure']
