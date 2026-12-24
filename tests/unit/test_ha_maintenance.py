"""Maintenance « coupée » (1.7.0, demande du 2026-12-24) : réplication et lien HA coupés proprement à l'entrée,
rétablis dans l'ordre à la sortie (lien HA, synchro, remise en service), arrêt du cluster (bug 6)."""
import pytest

from kstore import had
from kstore.agent import ha
from kstore.agent.plan import PlanError

from test_ha import C, _e, _e3


@pytest.fixture
def agent_ha(monkeypatch):
    """Moteur HA simulé : état en mémoire, commandes système notées, DRBD décrit par ressource."""
    st = {'role': 'passive', 'maintenance': True, 'gen': 3}
    cmds, drbd = [], {'kha': {'up': True, 'cs': 'Connected', 'role': 'Secondary', 'peer_role': 'Primary',
                              'disk': 'UpToDate', 'peer_disk': 'UpToDate'}}

    def faux_run(argv, **kw):
        cmds.append(argv)
        if argv[:2] == ['drbdadm', 'disconnect']:
            drbd[argv[2]]['cs'] = 'StandAlone'
        if argv[:2] in (['drbdadm', 'adjust'], ['drbdadm', 'connect']):
            drbd[argv[2]]['cs'] = 'WFConnection'

        class R:
            returncode, stdout = 0, '10\n' if argv[:2] == ['drbdadm', 'sh-minor'] else ''
        return R()
    monkeypatch.setattr(ha, 'run', faux_run)
    monkeypatch.setattr(ha, 'log', lambda m: None)
    monkeypatch.setattr(ha, 'conf', lambda: dict(C))
    monkeypatch.setattr(ha, 'enabled', lambda: True)
    monkeypatch.setattr(ha, 'state', lambda: dict(st))
    monkeypatch.setattr(ha, '_save_state_brut', lambda **kw: st.update(kw))
    monkeypatch.setattr(ha, '_save_state', lambda **kw: st.update(kw))
    monkeypatch.setattr(ha, 'drbd', lambda r='kha': dict(drbd[r]))
    monkeypatch.setattr(ha, 'status', lambda: dict(st))
    return st, cmds, drbd


def test_coupure_replication_deconnecte_et_retient_la_generation(agent_ha):
    st, cmds, drbd = agent_ha
    ha.coupure(repl=True, actor='test')
    assert ['drbdadm', 'disconnect', 'kha'] in cmds and drbd['kha']['cs'] == 'StandAlone'
    assert st['coupe_repl'] is True and st['gen_entree'] == {'kha': 3}


def test_coupure_refusee_hors_maintenance_ou_si_le_noeud_sert(agent_ha):
    st, cmds, drbd = agent_ha
    st['maintenance'] = False
    with pytest.raises(PlanError, match='maintenance'):
        ha.coupure(repl=True)
    st['maintenance'] = True
    drbd['kha']['role'] = 'Primary'
    with pytest.raises(PlanError, match='sert encore'):
        ha.coupure(repl=True)
    assert not cmds


def test_reconnexion_bloquee_tant_que_la_replication_est_coupee(agent_ha):
    """Bug 7 / demande du 2026-12-24 : aucune règle du démon (« rejoin », « reconnect ») ne reconnecte un nœud en maintenance
    coupée ; seule la sortie de maintenance (coupure repl=False) le fait."""
    st, cmds, drbd = agent_ha
    st['coupe_repl'] = True
    ha.reconnect(discard=True)
    ha.reconnect()
    assert cmds == []
    ha.coupure(repl=False)
    assert ['drbdadm', 'adjust', 'kha'] in cmds and st['coupe_repl'] is False


def test_promotion_refusee_meme_forcee_en_maintenance_coupee(agent_ha):
    st, _, _ = agent_ha
    st.update(coupe_repl=True, coupe_lien=True)
    with pytest.raises(PlanError, match='Sortir de maintenance'):
        ha.promote(force=True)


def test_fin_de_maintenance_refusee_avant_retablissement(agent_ha):
    st, _, _ = agent_ha
    st['coupe_lien'] = True
    with pytest.raises(PlanError, match='rétablit'):
        ha.set_maintenance(False)


def test_demarrage_en_maintenance_coupee_attache_sans_connecter(agent_ha, monkeypatch):
    st, cmds, drbd = agent_ha
    st['coupe_repl'] = True
    drbd['kha'] = {'up': False}
    monkeypatch.setattr(ha, 'module_drbd', lambda check=True: None)
    monkeypatch.setattr(ha, 'read', lambda p, d=None: '')
    ha.startup()
    assert [c[1:] for c in cmds if c[0].endswith('drbdsetup-84') or c[0] == 'drbdsetup'] == [['new-resource', 'kha'], ['new-minor', 'kha', '10', '0']]
    assert cmds.index(['drbdadm', 'attach', 'kha']) > cmds.index(['drbdadm', 'sh-minor', 'kha'])
    assert not any(c[:2] in (['drbdadm', 'up'], ['drbdadm', 'connect'], ['drbdadm', 'adjust']) for c in cmds)


def test_pair_coupe_note_et_efface(agent_ha):
    st, _, _ = agent_ha
    ha.pair_coupe('kstore-ha-01b', True)
    assert st['pairs_coupes'] == ['kstore-ha-01b']
    ha.pair_coupe('kstore-ha-01b', False)
    assert st['pairs_coupes'] == []
    with pytest.raises(PlanError):
        ha.pair_coupe('inconnu', True)


def test_arret_du_cluster_exige_les_autres_en_maintenance(agent_ha, monkeypatch):
    st, _, _ = agent_ha
    st.update(maintenance=False, role='active')
    with pytest.raises(PlanError, match='pas en maintenance'):
        ha.arret_cluster()
    rendus = []
    monkeypatch.setattr(ha, 'detenues', lambda: {'kha'})
    monkeypatch.setattr(ha, 'demote', lambda m, a, r=None: rendus.append((m, r)) or st.update(role='passive'))
    st['pairs_coupes'] = ['kstore-ha-01b']
    ha.arret_cluster()
    assert rendus == [(True, None)] and st['maintenance'] and st['arret']


# ------------------------------------------------------------------ règles du démon
def test_aa_pair_en_maintenance_coupee_ni_isolement_ni_alerte():
    """Pair muet (lien HA coupé volontairement) ET témoin injoignable : sans la note, ce nœud se croirait isolé et
    rendrait tout ; avec, il garde tout, sans alerte."""
    moi = {'kha': {'role': 'active', 'disk': 'UpToDate', 'cs': 'WFConnection'},
           'khb': {'role': 'active', 'disk': 'UpToDate', 'cs': 'WFConnection'}}
    assert had.regles_aa(_e(moi=moi, pair_vivant=False, temoin_ok=False, pair_coupe=True)) == {'actions': [], 'alerte': ''}
    assert had.regles_aa(_e(moi=moi, pair_vivant=False, temoin_ok=False))['actions'] != []    # sans la note : isolé


def test_aa_pair_en_maintenance_coupee_reprise_apres_redemarrage():
    """Ce nœud redémarre seul pendant la maintenance du pair : il reprend tout (copie Consistent : prise forcée)."""
    moi = {'kha': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'WFConnection'},
           'khb': {'role': 'passive', 'disk': 'Consistent', 'cs': 'WFConnection'}}
    d = had.regles_aa(_e(moi=moi, pair_vivant=False, temoin_ok=False, pair_coupe=True))
    assert [a[:2] for a in d['actions']] == [('promote', 'kha'), ('promote_force', 'khb')] and d['alerte'] == ''
    assert had.regles_aa(_e(moi=moi, maint=True, pair_vivant=False, pair_coupe=True))['actions'] == []


def test_n3_troisieme_noeud_en_maintenance_coupee_sans_alerte():
    moi = {'kha': {'role': 'passive', 'disk': 'UpToDate', 'cs': 'Connected', 'peer_role': 'Primary'}}
    d = had.regles_n3(_e3(moi=moi, pair_vivant=True, temoin_ok=False, temoin_pair=None, tiers_coupe=True))
    assert d == {'actions': [], 'alerte': ''}


class FauxDemon(had.Demon):
    """Démon sans réseau ni moteur : battement du pair et réponses de l'agent fournis par le test."""
    def __init__(self, local, pair, gi_pair):
        self.c = dict(C)
        self.local, self.pair, self.vu, self.aa = local, pair, {'repl': 1e18, 'mgmt': 1e18}, False
        self.gi_pair, self.appels = gi_pair, []

    def demander(self, x, req):
        return {'ok': True, 'gi': self.gi_pair}


def _faux_agent(monkeypatch, gi_ici):
    monkeypatch.setattr(had, 'agent', lambda op, a=None, timeout=0: gi_ici if op == 'ha.gi' else {})


def test_coherence_resynchronisation_normale(monkeypatch):
    """Le pair a tourné une nouvelle génération à la coupure : la courante de ce nœud est son « bitmap »."""
    _faux_agent(monkeypatch, {'kha': ['D8D6704E6A07BD02', '0' * 16, '0' * 16, '0' * 16]})
    d = FauxDemon({'gen': 3, 'gen_entree': {'kha': 3}}, {'role': 'active'},
                  {'kha': ['15135606EF575369', 'D8D6704E6A07BD03', '0' * 16, '0' * 16]})
    d.coherence()       # bit 0 (drapeau primaire) ignoré


def test_coherence_split_brain_refuse(monkeypatch):
    _faux_agent(monkeypatch, {'kha': ['AAAA000000000000', '0' * 16, '0' * 16, '0' * 16]})
    d = FauxDemon({'gen': 3, 'gen_entree': {'kha': 3}}, {'role': 'active'},
                  {'kha': ['15135606EF575369', 'D8D6704E6A07BD02', '0' * 16, '0' * 16]})
    with pytest.raises(RuntimeError, match='split-brain'):
        d.coherence()


def test_coherence_noeud_promu_pendant_la_maintenance_refuse(monkeypatch):
    _faux_agent(monkeypatch, {'kha': ['D8D6704E6A07BD02', '0' * 16, '0' * 16, '0' * 16]})
    d = FauxDemon({'gen': 4, 'gen_entree': {'kha': 3}}, {'role': 'active'},
                  {'kha': ['15135606EF575369', 'D8D6704E6A07BD02', '0' * 16, '0' * 16]})
    with pytest.raises(RuntimeError, match='a servi kha'):
        d.coherence()


def test_suivi_des_coupures_note_puis_efface(monkeypatch):
    appels = []
    monkeypatch.setattr(had, 'agent', lambda op, a=None, timeout=0: appels.append((op, a)) or {'pairs_coupes': []})
    monkeypatch.setattr(had, 'journal', lambda *a: None)
    import time
    d = FauxDemon({'pairs_coupes': []}, {'coupe': True}, {})
    d.vu = {'repl': time.time(), 'mgmt': time.time()}
    d.suivre_coupes()
    assert appels == [('ha.pair_coupe', {'node': 'kstore-ha-01b', 'on': True})]
    d.local, d.pair = {'pairs_coupes': ['kstore-ha-01b']}, {'coupe': False}
    d.suivre_coupes()
    assert appels[-1] == ('ha.pair_coupe', {'node': 'kstore-ha-01b', 'on': False})


def test_fence_pair_en_maintenance_coupee(monkeypatch):
    from kstore import fence
    monkeypatch.setenv('DRBD_RESOURCE', 'kha')
    monkeypatch.setattr(ha, 'conf', lambda: dict(C, mode='aa'))
    monkeypatch.setattr(ha, 'state', lambda: {'pairs_coupes': ['kstore-ha-01b']})
    monkeypatch.setattr(fence, 'journal', lambda m: None)
    assert fence.main() == 5


def test_aa_pas_d_alerte_replication_coupee_par_un_pair_en_maintenance():
    """Entre « réplication coupée » et l'accusé du lien HA (2 à 3 s, banc 2026-12-24 00:46:15), le pair en maintenance
    annonce `crepl` : pas d'alerte « réplication coupée » chez celui qui sert."""
    moi = {'kha': {'role': 'active', 'disk': 'UpToDate', 'cs': 'WFConnection'},
           'khb': {'role': 'active', 'disk': 'UpToDate', 'cs': 'WFConnection'}}
    pair = {'maint': True, 'hash': 'h', 'crepl': True, 'res': {'kha': {'role': 'passive', 'disk': 'UpToDate'},
                                                              'khb': {'role': 'passive', 'disk': 'Outdated'}}}
    assert had.regles_aa(_e(moi=moi, pair=pair, maint=False))['alerte'] == ''
    assert 'réplication coupée' in had.regles_aa(_e(moi=moi, pair=dict(pair, crepl=False)))['alerte']
