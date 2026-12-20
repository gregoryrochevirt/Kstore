from kstore.agent import network, shares
from kstore.schema import DesiredState

BYID = '/dev/disk/by-id/wwn-0x6000c29c9bd0f6429900589b2fb37db8'


def state(**kw):
    d = {'volume_groups': [{'name': 'vg-data', 'pvs': [BYID]}],
         'volumes': [{'name': 'veeam', 'vg': 'vg-data', 'size_gib': 5, 'fs': 'xfs'}]}
    d.update(kw)
    return DesiredState.model_validate(d)


def test_exports_nfs():
    s = state(nfs_exports=[{'volume': 'veeam', 'clients': [{'host': '10.0.0.55/32', 'access': 'rw',
                                                           'squash': 'no_root_squash'}]}])
    out = shares.render_exports(s)
    assert '/srv/kstore/veeam' in out and '10.0.0.55/32(' in out and 'rw' in out and 'no_root_squash' in out
    assert 'fsid=' in out


def test_nfs_conf_versions_et_ecoute():
    s = state(nfs_globals={'versions': ['4.2'], 'threads': 8, 'listen': '10.0.61.150'})
    out = shares.render_nfs_conf(s)
    assert 'vers3=n' in out and 'vers4.2=y' in out and 'threads=8' in out and 'host=10.0.61.150' in out


def test_smb_conf_local_et_interfaces():
    s = state(smb_globals={'interfaces': ['10.0.61.150'], 'min_protocol': 'SMB3'})
    out = shares.render_smb_conf(s, {'mode': 'local'})
    assert 'bind interfaces only = yes' in out and '10.0.61.150' in out and 'registry shares = yes' in out


C = {'ethernets': [{'name': 'ens33', 'role': 'mgmt', 'dhcp4': False, 'dhcp6': False, 'addresses': ['10.0.0.150/24'],
                    'gateway4': '10.0.0.254', 'gateway6': None, 'dns': ['10.0.0.151'], 'search': ['testad.lab'],
                    'routes': [], 'mtu': 1500},
                   {'name': 'ens34', 'role': 'member', 'dhcp4': False, 'dhcp6': False, 'addresses': [], 'gateway4': None,
                    'gateway6': None, 'dns': [], 'search': [], 'routes': [], 'mtu': 9000}],
     'bonds': [{'name': 'bond0', 'interfaces': ['ens34'], 'mode': '802.3ad', 'lacp_rate': 'fast',
                'hash_policy': 'layer3+4', 'role': 'storage', 'dhcp4': False, 'dhcp6': False,
                'addresses': ['10.0.61.150/24'], 'gateway4': None, 'gateway6': None, 'dns': [], 'search': [],
                'routes': [], 'mtu': 9000}],
     'bridges': [],
     'vlans': [{'name': 'bond0.99', 'id': 99, 'link': 'bond0', 'role': 'replication', 'dhcp4': False, 'dhcp6': False,
                'addresses': ['10.99.0.1/24'], 'gateway4': None, 'gateway6': None, 'dns': [], 'search': [],
                'routes': [{'to': '10.98.0.0/24', 'via': '10.99.0.254', 'metric': 50}], 'mtu': 9000}]}


def test_netplan_lacp_vlan_routes():
    y = network.netplan_yaml(C)
    assert 'mode: 802.3ad' in y and 'lacp-rate: fast' in y and 'transmit-hash-policy: layer3+4' in y
    assert 'id: 99' in y and 'link: bond0' in y and 'to: 10.98.0.0/24' in y and 'metric: 50' in y
    assert 'to: default' in y and 'via: 10.0.0.254' in y and 'search: [testad.lab]' in y
    assert 'mtu: 9000' in y


def test_nft_desactive_accepte_tout():
    assert 'policy accept' in network.nft_conf(None)


def test_nft_par_service():
    out = network.nft_conf({'enabled': True, 'rules': [
        {'service': 'web', 'sources': ['10.0.0.0/16'], 'interfaces': []},
        {'service': 'iscsi', 'sources': [], 'interfaces': ['bond0']}]})
    assert 'policy drop' in out
    assert 'ip saddr { 10.0.0.0/16 } tcp dport { 443 } accept' in out
    assert 'iifname { "bond0" } tcp dport { 3260 } accept' in out
    assert '445' not in out


def test_getfacl_echappements():
    out = 'user::rwx\ngroup:TESTAD\\\\dl-stockage-rw:rwx\ngroup:nom\\040espace:r-x\t#effective:r-x\n'
    assert shares._acl_norm(out) == {'g:TESTAD\\dl-stockage-rw:rwx', 'g:nom espace:r-x'}
