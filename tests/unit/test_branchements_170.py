"""Branchements entre lots faits à la fusion 1.7.0 : alertes (lot B) sur la santé du stockage (lot A), sur
l'agrégation (lot E), et silence des alertes de réplication pendant une maintenance coupée (lot G)."""
from kstore import usbsys
from kstore.agent import alertes


def test_maintenance_coupee_sans_alerte_de_replication():
    d = {'up': True, 'cs': 'StandAlone', 'disk': 'Outdated'}
    base = {'enabled': True, 'role': 'passive', 'maintenance': True, 'drbd': d}
    p, _ = alertes.problemes_ha(base, None, 'n1')
    assert sorted(x['key'] for x in p) == ['drbd:kha:deconnecte', 'drbd:kha:disque']
    p, _ = alertes.problemes_ha({**base, 'coupe_repl': True}, None, 'n1')
    assert p == []
    p, _ = alertes.problemes_ha({**base, 'role': 'active', 'maintenance': False, 'pairs_coupes': ['n2']}, None, 'n1')
    assert p == []
    # DRBD arrêté reste signalé (pas une coupure voulue)
    p, _ = alertes.problemes_ha({**base, 'coupe_repl': True, 'drbd': {'up': False}}, None, 'n1')
    assert [x['code'] for x in p] == ['drbd_arrete']


def test_sante_du_stockage():
    h = {'ok': False, 'problems': [
        {'severity': 'critical', 'kind': 'raid.degraded', 'object': 'md0', 'message': '…', 'params': {}},
        {'severity': 'critical', 'kind': 'raid.faulty', 'object': 'md0', 'message': '…', 'params': {'disk': 'sdb'}},
        {'severity': 'warning', 'kind': 'vdo.full', 'object': 'vd1', 'message': '…', 'params': {'pct': 83}},
        {'severity': 'critical', 'kind': 'job.error', 'object': 'scrub-tank', 'message': '…',
         'params': {'job_kind': 'scrub', 'target': 'tank', 'detail': 'x' * 500}},
        {'severity': 'critical', 'kind': 'maintenance.failed', 'object': 'md0', 'message': '…',
         'params': {'type': 'replace', 'error': 'disque absent'}},
        {'severity': 'info', 'kind': 'raid.sync', 'object': 'md0', 'message': '…', 'params': {}}]}
    p = alertes.problemes_sante(h)
    assert [x['key'] for x in p] == ['sante:raid.faulty:md0:sdb', 'sante:vdo.full:vd1', 'sante:job.error:scrub-tank',
                                     'sante:maintenance.failed:md0']
    assert [x['level'] for x in p] == ['danger', 'warn', 'danger', 'danger']
    assert alertes.titre(p[1]) == 'Volume vd1 : pool VDO plein à 83 %'
    assert alertes.titre(p[1], 'en') == 'Volume vd1: VDO pool 83% full'
    assert len(p[2]['params']['detail']) == 200
    assert alertes.titre(p[3], 'en') == 'Disk wizard replace on md0 failed: disque absent'
    assert alertes.problemes_sante(None) == [] and alertes.problemes_sante({'problems': []}) == []


def test_agregation():
    assert alertes.problemes_agregat({'head': None}) == []
    s = {'head': {'members': [{'name': 'm1', 'host': 'agg-01b', 'state': 'ok'},
                              {'name': 'm2', 'host': 'agg-01c', 'state': 'perdu'}],
                  'ha': {'cluster': 'cl1', 'peer_agregat_ok': False}}}
    p = alertes.problemes_agregat(s)
    assert [x['key'] for x in p] == ['agregat:m2:perdu', 'agregat:pair:perdu']
    assert alertes.titre(p[0]) == 'Agrégat : membre m2 (agg-01c) perdu'
    assert alertes.titre(p[1], 'en') == 'Aggregate: the other head of cluster cl1 lost a member'


def test_cle_usb_sans_etat_des_alertes():
    assert usbsys.exclu('var/lib/kstore-agent/alertes/etat.json')
    assert usbsys.inclus('etc/kstore/alertes/secrets.json')
    assert usbsys.inclus('var/lib/kstore-agent/alertes/envois.json')
