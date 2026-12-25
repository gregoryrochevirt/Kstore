"""Emplacement de configuration de l'ISO (iso/setup/slot.sh) : lecture d'un emplacement écrit en place."""
import os
import subprocess

SLOT = os.path.join(os.path.dirname(__file__), '..', '..', 'iso', 'setup', 'slot.sh')
MAGIE = b'KSTORE-CONFIG-SLOT-V1\n'


def _lire(tmp_path, contenu: bytes):
    s = tmp_path / 'config-slot.bin'
    s.write_bytes(contenu + b'\0' * (1048576 - len(contenu)))
    r = subprocess.run(['sh', '-c', f'. {SLOT}; lire_emplacement {s} {tmp_path}/c.yaml {tmp_path}/c.pass'])
    return r.returncode, tmp_path / 'c.yaml', tmp_path / 'c.pass'


def test_emplacement_vierge(tmp_path):
    rc, y, p = _lire(tmp_path, MAGIE)
    assert rc == 1 and not y.exists()


def test_emplacement_ecrit(tmp_path):
    yaml = 'format: kstore-config\nversion: 1\nsystem:\n  hostname: k1\n'
    rc, y, p = _lire(tmp_path, MAGIE + ('---8<--- pass\nune phrase de passe longue\n---8<--- yaml\n' + yaml +
                                        '---8<--- fin\n').encode())
    assert rc == 0 and y.read_text() == yaml and p.read_text() == 'une phrase de passe longue\n'


def test_sans_phrase(tmp_path):
    rc, y, p = _lire(tmp_path, MAGIE + b'---8<--- pass\n\n---8<--- yaml\nformat: kstore-config\n---8<--- fin\n')
    assert rc == 0 and y.exists() and not p.exists()


def test_emplacement_tronque(tmp_path):
    rc, y, p = _lire(tmp_path, MAGIE + b'---8<--- pass\n\n---8<--- yaml\nformat: kstore-config\n')
    assert rc == 1
