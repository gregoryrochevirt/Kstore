from kstore.agent.plan import ORDRE, Step, Unit, plan_hash, sort_units


def u(domain, title, undo=True):
    return Unit(domain, title, [Step('a', title)], do=lambda: None, undo=(lambda: None) if undo else None)


def test_ordre_des_domaines():
    units = sort_units([u('smb', 'partages'), u('vg', 'groupe'), u('identity', 'utilisateur'), u('volume', 'volume')])
    assert [x.domain for x in units] == ['identity', 'vg', 'volume', 'smb']


def test_tri_stable_dans_un_domaine():
    units = sort_units([u('volume', 'b'), u('volume', 'a')])
    assert [x.title for x in units] == ['b', 'a']


def test_empreinte_deterministe_et_sensible():
    a = [u('vg', 'x')]
    assert plan_hash(a) == plan_hash([u('vg', 'x')])
    assert plan_hash(a) != plan_hash([u('vg', 'y')])
    assert plan_hash(a) != plan_hash([u('vg', 'x', undo=False)])   # la réversibilité fait partie du plan


def test_tous_les_domaines_ordonnes():
    for d in ('identity', 'vg', 'volume', 'quota', 'snapshot', 'nfs', 'smb'):
        assert d in ORDRE
