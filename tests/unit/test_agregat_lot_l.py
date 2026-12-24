"""Lot L (2026-12-24) : correctifs trouvés au banc d'agrégation (comptes SMB reçus du nœud actif, LUN formatée par le
client, délai d'attente des volumes HA au démarrage, relance des connexions clientes après une bascule, agrandissement
à chaud d'un agrégat en HA)."""
import os

import pytest

from kstore.agent import ha, identity, storage
from kstore.agent.plan import PlanError
from kstore.schema import DesiredState

# Relance des clients après une bascule (accusés « tickle ») : une seule implémentation, kstore.tickle
# (lot H), testée dans test_lot_h.py.


def _plan_identite(monkeypatch, pdb, secrets):
    monkeypatch.setattr(identity, 'observe', lambda: {'users': {}, 'groups': {}})
    monkeypatch.setattr(identity, '_passdb', lambda: pdb)
    d = DesiredState.model_validate({'users': [{'name': 'testeur', 'uid': 10201, 'smb': True}]})
    return identity.plan(d, secrets)


def test_compte_smb_recu_du_noeud_actif(monkeypatch):
    """Nœud passif promu : base Samba reçue (passdb.tdb) mais compte Unix absent → créé sans mot de passe."""
    u = _plan_identite(monkeypatch, {'testeur': {'disabled': False}}, {})
    assert [s.action for s in u[0].steps] == ['user.add', 'smb.passdb.keep']


def test_compte_smb_neuf_sans_mot_de_passe_refuse(monkeypatch):
    with pytest.raises(PlanError, match='mot de passe SMB requis'):
        _plan_identite(monkeypatch, {}, {})
    u = _plan_identite(monkeypatch, {}, {'user:testeur': 'mot-de-passe-de-test'})
    assert [s.action for s in u[0].steps] == ['user.add', 'smb.passdb.add']


def test_delai_court_des_volumes_ha(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, 'UNIT_DIR', str(tmp_path))
    ha_u = 'What=/dev/disk/by-uuid/5684809c-7e4d-4446-b2c9-9331bf307b2f\n[Install]\nWantedBy=kstore-ha-actif.target\n'
    loc = 'What=/dev/disk/by-uuid/11111111-2222-3333-4444-555555555555\n[Install]\nWantedBy=local-fs.target\n'
    (tmp_path / 'srv-kstore-partage.mount').write_text(ha_u)
    (tmp_path / 'srv-kstore-local.mount').write_text(loc)
    agg = 'What=/dev/disk/by-uuid/e0301947-4496-446f-9dbf-82b0ab18b483\n[Mount]\nOptions=defaults,acl,_netdev,nofail\n'
    (tmp_path / 'srv-kstore-agregat.mount').write_text(agg)
    assert storage.delais_ha() is True
    assert len(list(tmp_path.glob('*.device.d'))) == 2          # volume HA et volume d'agrégat
    os.unlink(tmp_path / 'srv-kstore-agregat.mount')
    assert storage.delais_ha() is True
    d = tmp_path / 'dev-disk-by\\x2duuid-5684809c\\x2d7e4d\\x2d4446\\x2db2c9\\x2d9331bf307b2f.device.d'
    assert 'JobRunningTimeoutSec=10' in (d / storage.DROPIN_HA).read_text()
    assert len(list(tmp_path.glob('*.device.d'))) == 1          # le volume local n'est pas touché
    assert storage.delais_ha() is False                         # rien à refaire
    os.unlink(tmp_path / 'srv-kstore-partage.mount')            # volume retiré : délai retiré
    assert storage.delais_ha() is True and not list(tmp_path.glob('*.device.d'))


def test_agrandissement_ha_commandes():
    """Nouveau membre d'un agrégat en HA : PV sur la LUN, groupe local de kha étendu, LV drbd sur toute la place."""
    assert ha.commandes_agrandissement('kha-cl-agg', '/dev/disk/by-id/wwn-0x1') == [
        ['wipefs', '-a', '/dev/disk/by-id/wwn-0x1'], ['pvcreate', '-y', '/dev/disk/by-id/wwn-0x1'],
        ['vgextend', 'kha-cl-agg', '/dev/disk/by-id/wwn-0x1'], ['lvextend', '-l', '+100%FREE', 'kha-cl-agg/drbd']]


def test_agrandissement_refuse_hors_actif_passif(monkeypatch):
    monkeypatch.setattr(ha, 'conf', lambda: {'mode': 'aa', 'cluster': 'cl', 'disk': '/dev/null'})
    with pytest.raises(PlanError, match='actif / passif'):
        ha.agrandir_agregat('/dev/disk/by-id/wwn-0x1')


def test_lio_sauvegarde_chemin_stable_et_cibles_differees(monkeypatch):
    """Configuration LIO enregistrée : /dev/dm-N remplacé par /dev/<groupe>/<volume> ; cibles d'agrégat retirées."""
    from kstore.agent import block
    from kstore.schema import DesiredState, Volume
    d = DesiredState.model_construct(volumes=[Volume.model_construct(name=n, vg=g, zpool=None, md=None, jbod=None)
                                              for n, g in (('agg-lun', 'agregat'), ('loc', 'vg0'))])
    monkeypatch.setattr(block.os.path, 'realpath', lambda p: {'/dev/agregat/agg-lun': '/dev/dm-3',
                                                              '/dev/vg0/loc': '/dev/dm-1'}.get(p, p))
    cfg = {'storage_objects': [{'name': 'ks-loc', 'dev': '/dev/dm-1'}, {'name': 'autre', 'dev': '/dev/dm-1'},
                               {'name': 'ks-agg-lun', 'dev': '/dev/dm-3'}],
           'targets': [{'wwn': 'iqn.a', 'tpgs': [{'luns': [{'storage_object': '/backstores/block/ks-agg-lun'}]}]},
                       {'wwn': 'iqn.b', 'tpgs': [{'luns': [{'storage_object': '/backstores/block/ks-loc'}]}]}]}
    out = block.sauvegarde_lio(cfg, d, {'ks-agg-lun'})
    assert [(s['name'], s['dev']) for s in out['storage_objects']] == [('ks-loc', '/dev/vg0/loc'), ('autre', '/dev/dm-1')]
    assert [t['wwn'] for t in out['targets']] == ['iqn.b']


def test_estimation_lv_et_refus_copie_trop_petite():
    """LV drbd prévu = somme des étendues de 4 Mio après le début des données. Relevé au banc (tête 01a) : disque local
    21474836480 o (début 1 Mio) → 5119 étendues, LUN de membre 20401094656 o (début 33550336) → 4856 ; LV 41838182400 o."""
    assert ha.estimation_lv([(21474836480, 2**20), (20401094656, 33550336)]) == 41838182400
    assert ha.estimation_lv([(21474836480, 2**20)]) < 41838182400


def _redim(monkeypatch, etats, tailles):
    """ha.redimensionner avec DRBD, tailles et commandes simulés ; rend (résultat, commandes lancées)."""
    cmds = []
    monkeypatch.setattr(ha, 'conf', lambda: {'cluster': 'cl-agg', 'mode': 'ap'})
    monkeypatch.setattr(ha, 'mode', lambda c=None: 'ap')
    monkeypatch.setattr(ha, 'drbd', lambda r=ha.RES: etats.pop(0) if len(etats) > 1 else etats[0])
    monkeypatch.setattr(ha, '_taille', lambda dev: tailles.pop(0))
    monkeypatch.setattr(ha, 'log', lambda *a, **k: None)
    monkeypatch.setattr(ha.os.path, 'realpath', lambda p: '/dev/drbd10' if 'by-res' in p else p)
    monkeypatch.setattr(ha, 'run', lambda a, **k: cmds.append(a))
    monkeypatch.setattr(ha.time, 'sleep', lambda s: None)
    return ha.redimensionner('test'), cmds


def test_redimensionner_sur_l_actif(monkeypatch):
    """Bouton « Agrandir le disque répliqué » sur le nœud actif : drbdadm resize puis pvresize du PV posé sur DRBD."""
    p = {'cs': 'Connected', 'role': 'Primary'}
    r, cmds = _redim(monkeypatch, [p], [20 * 2**30, 39 * 2**30])
    assert cmds == [['drbdadm', 'resize', 'kha'], ['pvresize', '/dev/drbd10']]
    assert r == {'drbd_avant': 20 * 2**30, 'drbd_apres': 39 * 2**30, 'pvresize': True, 'role': 'Primary'}


def test_redimensionner_sur_le_passif_sans_pvresize(monkeypatch):
    s = {'cs': 'Connected', 'role': 'Secondary'}
    r, cmds = _redim(monkeypatch, [s], [1, 2])
    assert cmds == [['drbdadm', 'resize', 'kha']] and r['pvresize'] is False


def test_redimensionner_refuse_sans_replication(monkeypatch):
    with pytest.raises(PlanError, match='Connected'):
        _redim(monkeypatch, [{'cs': 'StandAlone', 'role': 'Primary'}], [])


def test_redimensionner_attend_la_nouvelle_taille(monkeypatch):
    """drbdadm resize rend la main avant que le noyau publie la taille : relevé jusqu'au changement (banc : le message
    affichait « 20,0 Gio → 20,0 Gio »)."""
    p = {'cs': 'Connected', 'role': 'Primary'}
    r, cmds = _redim(monkeypatch, [p], [20, 20, 20, 39])
    assert r['drbd_apres'] == 39 and cmds[-1] == ['pvresize', '/dev/drbd10']
