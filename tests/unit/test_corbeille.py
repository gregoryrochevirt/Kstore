"""Corbeille SMB (1.7.1, lot M) : dossier de l'utilisateur préparé à la connexion, nom selon le mode local / AD."""
import json
import os

import pytest

from kstore import corbeille
from kstore.agent import shares
from kstore.schema import DesiredState

UID, GID = os.getuid(), os.getgid()


def test_nom_local_et_ad():
    assert corbeille.nom_dossier('TESTAD', 'alice', False) == 'alice'
    assert corbeille.nom_dossier('TESTAD', 'alice', True) == 'TESTAD.alice'
    for mauvais in ('', '.', '..', 'a/b', '.ecarte-x'):
        with pytest.raises(ValueError):
            corbeille.nom_dossier('D', mauvais, False)


def test_mode_ad(tmp_path):
    f = tmp_path / 'directory.json'
    assert corbeille.mode_ad(str(f)) is False
    f.write_text(json.dumps({'mode': 'ad', 'realm': 'testad.lab'}))
    assert corbeille.mode_ad(str(f)) is True
    f.write_text('pas du json')
    assert corbeille.mode_ad(str(f)) is False


def _partage(tmp_path):
    (tmp_path / '.corbeille').mkdir(mode=0o1777)
    return str(tmp_path)


def test_cree_dossier_0700(tmp_path):
    p = _partage(tmp_path)
    assert corbeille.preparer(p, 'alice', UID, GID) == 'créé'
    st = os.lstat(f'{p}/.corbeille/alice')
    assert st.st_uid == UID and (st.st_mode & 0o777) == 0o700
    assert corbeille.preparer(p, 'alice', UID, GID) == 'ok'


def test_droits_trop_ouverts_resserres(tmp_path):
    p = _partage(tmp_path)
    os.mkdir(f'{p}/.corbeille/alice', 0o777)
    os.chmod(f'{p}/.corbeille/alice', 0o777)
    assert corbeille.preparer(p, 'alice', UID, GID) == 'ok'
    assert (os.lstat(f'{p}/.corbeille/alice').st_mode & 0o777) == 0o700


def test_dossier_usurpe_ecarte(tmp_path):
    """Dossier créé à l'avance par un autre compte (ici : propriétaire différent de l'uid attendu) : écarté, contenu
    gardé, dossier recréé au bon nom."""
    p = _partage(tmp_path)
    os.mkdir(f'{p}/.corbeille/alice')
    (tmp_path / '.corbeille' / 'alice' / 'piege.txt').write_text('x')
    autre = UID + 1        # l'uid attendu diffère du propriétaire réel
    if os.getuid() != 0:   # sans root, chown vers un autre uid est impossible : le dossier recréé reste à nous
        with pytest.raises(PermissionError):
            corbeille.preparer(p, 'alice', autre, GID, now=0)
        ecartes = [n for n in os.listdir(f'{p}/.corbeille') if n.startswith('.ecarte-alice-')]
        assert len(ecartes) == 1 and os.path.exists(f'{p}/.corbeille/{ecartes[0]}/piege.txt')
        return
    assert corbeille.preparer(p, 'alice', autre, GID, now=0) == 'écarté'
    assert os.lstat(f'{p}/.corbeille/alice').st_uid == autre


def test_lien_symbolique_ecarte(tmp_path):
    p = _partage(tmp_path)
    (tmp_path / 'ailleurs').mkdir()
    os.symlink(str(tmp_path / 'ailleurs'), f'{p}/.corbeille/alice')
    assert corbeille.preparer(p, 'alice', UID, GID) == 'écarté'
    assert not os.path.islink(f'{p}/.corbeille/alice') and os.path.isdir(f'{p}/.corbeille/alice')
    assert os.listdir(tmp_path / 'ailleurs') == []


def test_racine_lien_refusee(tmp_path):
    (tmp_path / 'vrai').mkdir()
    os.symlink(str(tmp_path / 'vrai'), str(tmp_path / '.corbeille'))
    with pytest.raises(ValueError):
        corbeille.preparer(str(tmp_path), 'alice', UID, GID)


def test_main_arguments(monkeypatch):
    assert corbeille.main(['/srv/x']) == 2
    assert corbeille.main(['relatif', 'D', 'u', 'root']) == 1


def test_repository_global_selon_mode():
    s = DesiredState.model_validate({})
    assert '   recycle:repository = .corbeille/%U' in shares.render_smb_conf(s, {'mode': 'local'}).splitlines()
    ad = {'mode': 'ad', 'workgroup': 'TESTAD', 'realm': 'testad.lab'}
    assert '   recycle:repository = .corbeille/%D.%U' in shares.render_smb_conf(s, ad).splitlines()
