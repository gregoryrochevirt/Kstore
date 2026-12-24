"""HA (1.7.1, lot M) : états NFS 4 révoqués avant le démontage des volumes du cluster (bascule volontaire)."""
from kstore.agent import ha


def test_liberer_nfsd_ecrit_chaque_point_monte(tmp_path, monkeypatch):
    f = tmp_path / 'unlock_filesystem'
    f.write_text('')
    ecrits = []

    class Fichier:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def write(self, x):
            ecrits.append(x)

    monkeypatch.setattr(ha, 'NFSD_UNLOCK', str(f))
    monkeypatch.setattr(ha.os.path, 'ismount', lambda p: p != '/srv/kstore/absent')
    monkeypatch.setattr('builtins.open', Fichier)
    cmds = []
    monkeypatch.setattr(ha, 'run', lambda argv, **k: cmds.append(argv))
    ha._liberer_nfsd(['/srv/kstore/a', '/srv/kstore/absent', '/srv/kstore/b'])
    assert ecrits == ['/srv/kstore/a\n', '/srv/kstore/b\n']
    assert cmds == [['exportfs', '-f']]


def test_liberer_nfsd_sans_nfsd(monkeypatch, tmp_path):
    monkeypatch.setattr(ha, 'NFSD_UNLOCK', str(tmp_path / 'absent'))
    ha._liberer_nfsd(['/srv/kstore/a'])        # aucun nfsd chargé : rien, sans erreur
