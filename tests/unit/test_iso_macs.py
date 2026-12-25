"""Installateur de l'ISO : cartes désignées par adresse MAC dans le fichier de configuration (iso/setup/macs.sh)."""
import os
import subprocess

MACS = os.path.join(os.path.dirname(__file__), '..', '..', 'iso', 'setup', 'macs.sh')


def _carte(racine, nom, mac):
    os.makedirs(racine / nom)
    (racine / nom / 'address').write_text(mac + '\n')


def test_mac_remplacee_par_le_nom(tmp_path):
    sysfs = tmp_path / 'net'
    _carte(sysfs, 'eno1', 'aa:bb:cc:00:11:22')
    _carte(sysfs, 'ens1f0', 'aa:bb:cc:00:11:33')
    _carte(sysfs, 'lo', '00:00:00:00:00:00')
    f = tmp_path / 'c.yaml'
    f.write_text("network:\n  management:\n    interface: aa:bb:cc:00:11:22\n"
                 "ha:\n  iface: 'AA:BB:CC:00:11:33'\n  mgmt_iface: eno1\n")
    subprocess.run(['sh', '-c', f'. {MACS}; cartes_par_mac {f} {sysfs}'], check=True)
    assert f.read_text() == ("network:\n  management:\n    interface: eno1\n"
                             "ha:\n  iface: 'ens1f0'\n  mgmt_iface: eno1\n")


def test_sans_fichier_ni_carte(tmp_path):
    subprocess.run(['sh', '-c', f'. {MACS}; cartes_par_mac {tmp_path}/absent {tmp_path}/vide'], check=True)
