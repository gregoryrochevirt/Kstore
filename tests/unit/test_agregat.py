"""Agrégation de capacité : jeton membre, lecture des sessions iSCSI, règles du démon HA, alertes du tableau de bord."""
import pytest

from kstore import had
from kstore.agent import agregat
from kstore.agent.plan import PlanError
from kstore.api import dashboard

CIBLE = 'iqn.2026-12.lan.kstore:agg-kstore-agg-01b'
FAUX_CHAP = ''.join(chr(65 + i) for i in range(16))     # valeur de test fabriquée, pas un vrai secret


def jeton(**kw):
    d = dict(host='kstore-agg-01b', address='198.51.100.171', port=3260, target=CIBLE, lun=0,
             chap_user='kagg-kstore-agg-01b', chap_secret=FAUX_CHAP, size=19 * 2**30)
    d.update(kw)
    return agregat.fabriquer_jeton(**d)


def test_jeton_aller_retour():
    j = agregat.lire_jeton(jeton())
    assert j['name'] == 'kstore-agg-01b' and j['address'] == '198.51.100.171' and j['target'] == CIBLE
    assert j['size'] == 19 * 2**30 and j['chap_secret'] == FAUX_CHAP


@pytest.mark.parametrize('kw, msg', [
    ({'address': '300.1.1.1'}, 'incomplet'),
    ({'port': 0}, 'port'),
    ({'target': 'iqn.2026-12.lan.kstore:autre'}, 'cible'),
    ({'target': 'pas-un-iqn'}, 'cible'),
    ({'chap_secret': 'court'}, 'secret'),
    ({'chap_secret': 'avec espace 12345'}, 'secret'),
    ({'chap_user': 'a b'}, 'utilisateur'),
    ({'size': 10}, '1 Gio'),
    ({'host': '---'}, 'nom'),
])
def test_jeton_refuse(kw, msg):
    with pytest.raises(PlanError, match=msg):
        agregat.lire_jeton(jeton(**kw))


def test_jeton_illisible():
    for t in ('', 'abc', 'kagg1.!!!', 'kagg1.' + 'e30'):
        with pytest.raises(PlanError):
            agregat.lire_jeton(t)


SESSIONS = """Target: iqn.2026-12.lan.kstore:agg-kstore-agg-01b (non-flash)
\tCurrent Portal: 198.51.100.171:3260,1
\tPersistent Portal: 198.51.100.171:3260,1
\t\t**********
\t\tInterface:
\t\t**********
\t\tSID: 1
\t\tiSCSI Connection State: LOGGED IN
\t\tiSCSI Session State: LOGGED_IN
\t\tInternal iscsid Session State: NO CHANGE
Target: iqn.2026-12.lan.kstore:agg-kstore-agg-01d (non-flash)
\tCurrent Portal: 198.51.100.173:3260,1
\tPersistent Portal: 198.51.100.173:3260,1
\t\tiSCSI Connection State: TRANSPORT WAIT
\t\tiSCSI Session State: FAILED
\t\tInternal iscsid Session State: REOPEN
"""


def test_analyser_sessions():
    s = agregat.analyser_sessions(SESSIONS)
    assert s[(CIBLE, '198.51.100.171:3260')] == {'state': 'LOGGED_IN', 'internal': 'NO CHANGE'}
    assert s[('iqn.2026-12.lan.kstore:agg-kstore-agg-01d', '198.51.100.173:3260')]['state'] == 'FAILED'
    assert agregat.analyser_sessions('') == {}


def test_etat_membre():
    assert agregat.etat_membre({'state': 'LOGGED_IN'}, True) == 'ok'
    assert agregat.etat_membre({'state': 'LOGGED_IN'}, False) == 'perdu'
    assert agregat.etat_membre({'state': 'FAILED'}, True) == 'perdu'
    assert agregat.etat_membre(None, True) == 'perdu'


def test_disque_local_perdu():
    assert had.disque_local_perdu({'drbd': {'disk': 'Diskless'}}, None, 100)
    assert had.disque_local_perdu({'drbd': {'disk': 'Failed'}}, None, 100)
    assert not had.disque_local_perdu({'drbd': {'disk': 'UpToDate'}}, None, 100)
    l = {'drbd': {'disk': 'UpToDate'}, 'agregat_ok': False}
    assert not had.disque_local_perdu(l, 98, 100)                 # membre perdu depuis 2 s : on attend
    assert had.disque_local_perdu(l, 100 - had.PERTE, 100)
    assert not had.disque_local_perdu({'drbd': {'disk': 'UpToDate'}, 'agregat_ok': None}, 0, 100)   # sans agrégat


def test_pair_pret():
    l = {'state_hash': 'h'}
    p = {'role': 'passive', 'maint': False, 'disk': 'UpToDate', 'hash': 'h', 'agregat_ok': True}
    assert had.pair_pret(l, p, True)
    assert not had.pair_pret(l, p, False)
    assert not had.pair_pret(l, dict(p, agregat_ok=False), True)
    assert had.pair_pret(l, dict(p, agregat_ok=None), True)
    assert not had.pair_pret(l, dict(p, disk='Inconsistent'), True)
    assert not had.pair_pret(l, dict(p, hash='autre'), True)
    assert not had.pair_pret(l, dict(p, maint=True), True)


def test_alertes_agregat():
    assert dashboard.alertes_agregat(None) == []
    assert dashboard.alertes_agregat({'head': None}) == []
    agg = {'head': {'usage': 'simple', 'members': [
        {'name': 'kstore-agg-01b', 'address': '198.51.100.171', 'state': 'perdu', 'lost_since': 1766530000},
        {'name': 'kstore-agg-01x', 'address': '198.51.100.199', 'state': 'ok'}]}}
    a = dashboard.alertes_agregat(agg)
    assert len(a) == 1 and a[0]['level'] == 'danger' and a[0]['section'] == 'agregat'
    assert 'kstore-agg-01b' in a[0]['text'] and 'indisponibles' in a[0]['text']
    agg['head']['usage'] = 'ha'
    assert 'autre tête' in dashboard.alertes_agregat(agg)[0]['text']


def test_pv_lun_lio_pas_agrandie():
    """LUN LIO : pe_start aligné sur optimal_io_size (32 Mio) ; mesures réelles du banc (2026-12-23, 22:56)."""
    from kstore.agent.storage import pv_libre
    lun = {'dev_size': 20401094656, 'size': 20367540224, 'pe_start': 33550336}
    assert pv_libre(lun) < 8 * 2**20
    disque = {'dev_size': 21474836480, 'size': 21470642176, 'pe_start': 1048576}
    assert pv_libre(disque) < 8 * 2**20
    agrandi = dict(disque, dev_size=disque['dev_size'] + 2**30)
    assert pv_libre(agrandi) > 8 * 2**20


def test_a_reparer():
    G = 19 * 2**30
    assert agregat.a_reparer(None, False, None, G, False) == 'login'
    assert agregat.a_reparer({'state': 'FREE'}, True, G, G, True) == 'login'
    assert agregat.a_reparer({'state': 'FAILED'}, True, G, G, True) is None          # reprise en cours (iscsid)
    assert agregat.a_reparer({'state': 'LOGGED_IN'}, True, G, G, True) is None
    # membre redémarré : LUN de remplacement LIO de 32 Kio en lecture seule (banc, 23:10)
    assert agregat.a_reparer({'state': 'LOGGED_IN'}, True, 32768, G, False) == 'rescan'
    assert agregat.a_reparer({'state': 'LOGGED_IN'}, False, None, G, False) == 'rescan'
    assert agregat.a_reparer({'state': 'LOGGED_IN'}, True, G, G, False) == 'rescan'


def test_alerte_pair_sans_copie():
    agg = {'head': {'usage': 'ha', 'members': [{'name': 'm', 'state': 'ok'}], 'lost': [],
                    'ha': {'drbd': {'up': True, 'disk': 'UpToDate', 'peer_disk': 'Diskless'}}}}
    a = dashboard.alertes_agregat(agg)
    assert len(a) == 1 and a[0]['level'] == 'danger' and "l'autre tête" in a[0]['text']
    agg['head']['ha']['drbd'] = {'up': True, 'disk': 'Diskless', 'peer_disk': 'UpToDate'}
    assert 'détachée' in dashboard.alertes_agregat(agg)[0]['text']
    agg['head']['ha']['drbd'] = {'up': True, 'disk': 'UpToDate', 'peer_disk': 'UpToDate'}
    assert dashboard.alertes_agregat(agg) == []
    # membre de l'autre tête perdu, copie pas encore détachée (aucune écriture) : vu par le battement
    agg['head']['ha']['peer_agregat_ok'] = False
    assert "l'autre tête" in dashboard.alertes_agregat(agg)[0]['text']
