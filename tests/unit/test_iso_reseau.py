"""ISO : réseau de management écrit par iso/kstore-postinstall.sh (bug 5, 1.7.1 : une adresse fixe ne va que sur UNE
carte) et options --net / --net-iface de iso/build-iso.sh. Le bloc réseau du script est rejoué dans un dossier
temporaire (/sys/class/net, /etc/network/interfaces et /etc/netplan simulés)."""
import os
import re
import subprocess

import pytest
import yaml

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
POST = os.path.join(RACINE, 'iso', 'kstore-postinstall.sh')


def bloc_reseau(t):
    s = open(POST, encoding='utf-8').read()
    debut = s.index('# --- réseau : l\'installateur')
    fin = s.index('chmod 0600 /etc/netplan/01-installation.yaml')
    b = s[debut:fin]
    return b.replace('/sys/class/net', f'{t}/sys').replace('/etc/', f'{t}/etc/')


def rejoue(tmp_path, net, cartes, iface='', vlan='', installateur=None):
    t = str(tmp_path)
    d = tmp_path / 'cache'
    d.mkdir()
    (d / 'NET_IFACE').write_text(iface + '\n')
    (d / 'NET_VLAN').write_text(vlan + '\n')
    for nom, mac in cartes:
        (tmp_path / 'sys' / nom).mkdir(parents=True)
        (tmp_path / 'sys' / nom / 'address').write_text(mac + '\n')
    (tmp_path / 'etc' / 'network').mkdir(parents=True)
    if installateur:
        (tmp_path / 'etc' / 'network' / 'interfaces').write_text(
            f'auto lo\niface lo inet loopback\n\nallow-hotplug {installateur}\niface {installateur} inet static\n'
            '\taddress 192.0.2.10/24\n')
    script = f'set -euo pipefail\nD={d}\nNET={net!r}\n' + bloc_reseau(t)
    r = subprocess.run(['bash', '-c', script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return yaml.safe_load((tmp_path / 'etc' / 'netplan' / '01-installation.yaml').read_text())['network']


CARTES = [('ens192', '00:50:56:00:00:01'), ('ens224', '00:50:56:00:00:02')]
FIXE = '192.0.2.10/24,192.0.2.254,192.0.2.1'


def test_ip_fixe_sur_la_carte_de_l_installateur(tmp_path):
    n = rejoue(tmp_path, FIXE, CARTES, installateur='ens224')
    assert list(n['ethernets']) == ['ens224']
    assert n['ethernets']['ens224']['addresses'] == ['192.0.2.10/24']


def test_ip_fixe_sans_trace_premiere_carte_ordre_naturel(tmp_path):
    n = rejoue(tmp_path, FIXE, [('ens192', 'aa:aa:aa:aa:aa:01'), ('ens33', 'aa:aa:aa:aa:aa:02')])
    assert list(n['ethernets']) == ['ens33']


def test_ip_fixe_carte_par_adresse_mac(tmp_path):
    n = rejoue(tmp_path, FIXE, CARTES, iface='00:50:56:00:00:02', installateur='ens192')
    assert list(n['ethernets']) == ['ens224']


def test_ip_fixe_carte_nommee(tmp_path):
    n = rejoue(tmp_path, FIXE, CARTES, iface='ens192', installateur='ens224')
    assert list(n['ethernets']) == ['ens192']


def test_dhcp_sans_carte_imposee_garde_toutes_les_en(tmp_path):
    # copie d'OVA : la carte peut changer de nom
    n = rejoue(tmp_path, 'dhcp', CARTES, installateur='ens192')
    assert n['ethernets'] == {'prem': {'match': {'name': 'en*'}, 'dhcp4': True, 'optional': True}}


def test_dhcp_carte_imposee(tmp_path):
    n = rejoue(tmp_path, 'dhcp', CARTES, iface='ens224')
    assert list(n['ethernets']) == ['ens224'] and n['ethernets']['ens224']['dhcp4'] is True


def test_vlan_sur_la_carte_de_l_installateur(tmp_path):
    n = rejoue(tmp_path, FIXE, CARTES, vlan='61', installateur='ens224.61')
    assert n['ethernets'] == {'ens224': {}}
    assert n['vlans']['ens224.61']['link'] == 'ens224' and n['vlans']['ens224.61']['id'] == 61


def construit(tmp_path, *args):
    return subprocess.run(['bash', os.path.join(RACINE, 'iso', 'build-iso.sh'), '--profile', 'kstore', '--out',
                           str(tmp_path / 'x.iso'), *args], capture_output=True, text=True)


@pytest.mark.parametrize('valeur', ['ENS192;rm', '00-50-56-aa-bb-cc', 'x', '00:50:56:aa:bb'])
def test_build_iso_net_iface_refuse(tmp_path, valeur):
    r = construit(tmp_path, '--net-iface', valeur)
    assert r.returncode == 2 and '--net-iface' in r.stderr


def test_preseed_carte_et_pas_de_reseau_installateur():
    t = open(os.path.join(RACINE, 'iso', 'preseed.cfg.in'), encoding='utf-8').read()
    assert 'd-i netcfg/choose_interface select @@IFACE@@' in t
    assert re.search(r'^d-i netcfg/target_network_config select loopback$', t, re.M)
    p1 = open(os.path.join(RACINE, 'iso', 'setup', 'phase1.sh'), encoding='utf-8').read()
    assert 'netcfg/target_network_config select loopback' in p1


def test_ha_interface_de_stockage_montee(monkeypatch):
    # 1.7.1 : HA par fichier (management seul décrit) → la carte de stockage est ajoutée au réseau de kstore
    from kstore.agent import network
    vu = {}
    monkeypatch.setattr(network.os.path, 'isdir', lambda p: p.endswith('/ens33') or p.endswith('/ens34'))
    monkeypatch.setattr(network.os.path, 'exists', lambda p: p.endswith('/device'))
    monkeypatch.setattr(network, 'config_courante', lambda: {
        'ethernets': [{'name': 'ens34', 'role': 'mgmt', 'dhcp4': False, 'addresses': ['192.0.2.5/24']}],
        'bonds': [], 'vlans': [], 'bridges': []})
    monkeypatch.setattr(network, '_appliquer_ha', lambda cfg, quoi, nom, actor, n: vu.update(cfg=cfg, nom=nom) or nom)
    assert network.stockage_ha('ens33', 'test') == 'ens33'
    assert {'name': 'ens33', 'role': 'storage', 'dhcp4': False, 'addresses': []} in vu['cfg']['ethernets']
    vu.clear()
    assert network.stockage_ha('ens34', 'test') is None and not vu      # déjà décrite : rien
    assert network.stockage_ha('ens99', 'test') is None and not vu      # absente
