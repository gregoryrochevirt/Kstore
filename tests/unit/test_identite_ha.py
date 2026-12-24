"""Identités (1.7.1, lot M) : nœud HA promu avec un utilisateur SMB local dont passdb vient du pair."""
import pytest

from kstore.agent import identity
from kstore.agent.plan import PlanError
from kstore.schema import DesiredState


def _etat():
    return DesiredState.model_validate({'users': [{'name': 'mesure', 'uid': 10050, 'smb': True}]})


def _prep(monkeypatch, pdb):
    monkeypatch.setattr(identity, 'observe', lambda: {'users': {}, 'groups': {}})
    monkeypatch.setattr(identity, '_passdb', lambda: pdb)

    def absent(uid):
        raise KeyError(uid)
    monkeypatch.setattr(identity.pwd, 'getpwuid', absent)


def test_compte_unix_cree_passdb_garde(monkeypatch):
    _prep(monkeypatch, {'mesure': {'disabled': False}})
    units = identity.plan(_etat(), {})
    ops = [s.action for u in units for s in u.steps]
    assert ops == ['user.add', 'smb.passdb.keep']
    appels = []
    monkeypatch.setattr(identity, 'run', lambda argv, **k: appels.append(argv[0]))
    monkeypatch.setattr(identity, 'fault', lambda *a: None)
    units[0].do()
    assert 'useradd' in appels and 'smbpasswd' not in appels


def test_sans_passdb_ni_mot_de_passe_refuse(monkeypatch):
    _prep(monkeypatch, {})
    with pytest.raises(PlanError):
        identity.plan(_etat(), {})
