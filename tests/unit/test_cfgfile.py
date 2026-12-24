"""Fichier de configuration sur une machine (kstore/api/cfgfile.py) : export, aperçu, application — moteur simulé."""
import json

import pytest
from fastapi.testclient import TestClient

from kstore import configfile as cf
from kstore.api import cfgfile, db, main

HASH = 'scrypt$15$8$1$a3N0b3JlLWV4ZW1wbGUtMQ==$tGuFVduF+BMkrmiGYTVWjQmtAYJVh4cd2lRQyknkY3M='


class Moteur:
    def __init__(self):
        self.appels = []
        self.applied = {'format': 1}

    def __call__(self, op, args=None, timeout=120):
        self.appels.append((op, args))
        if op == 'host.info':
            return {'hostname': 'kstore-a', 'timezone': 'Europe/Paris', 'ntp_servers': []}
        if op == 'net.current':
            return {'ethernets': [{'name': 'ens192', 'dhcp4': True, 'dhcp6': False, 'addresses': [], 'gateway4': None,
                                   'gateway6': None, 'dns': [], 'search': [], 'routes': [], 'mtu': 1500, 'role': 'mgmt'}],
                    'bonds': [], 'bridges': [], 'vlans': [], 'firewall': None, 'web_listen': None}
        if op == 'net.observe':
            return {'interfaces': [{'name': 'ens192', 'kind': 'ethernet'}, {'name': 'ens224', 'kind': 'ethernet'}]}
        if op == 'ad.status':
            return {'mode': 'local'}
        if op == 'ha.status':
            return {'enabled': False}
        if op == 'applied':
            return self.applied
        if op == 'secrets.export':
            return {'chap-esx': 'abcdefghijklm\n'}
        if op == 'plan':
            return {'hash': 'h1', 'units': [{'title': 'x'}], 'confirm': []}
        if op == 'apply':
            return {'result': 'applied'}
        if op == 'net.try':
            return {'deadline': 123}
        return {}


@pytest.fixture(autouse=True)
def base_vide(tmp_path, monkeypatch):
    monkeypatch.setattr(db, 'VAR', str(tmp_path))
    monkeypatch.setattr(db, 'DB', str(tmp_path / 'kstore.db'))
    monkeypatch.setattr(db, 'SECRETS', str(tmp_path / 'secrets'))
    monkeypatch.setattr(db, '_conn', None)
    yield
    if db._conn:
        db._conn.close()
    db._conn = None


def test_export_sans_secret_puis_relu():
    m = Moteur()
    db.x('INSERT INTO local_admin(username, pw_hash, created) VALUES(?,?,1)', ('kstore-admin', HASH))
    db.write_secret('totp-kstore-admin', 'JBSWY3DPEHPK3PXP')
    t = cfgfile.export(m, {'format': 1}, None)
    assert 'JBSWY3DPEHPK3PXP' not in t and 'abcdefghijklm' not in t and 'secrets:' not in t
    cfg = cf.load(t)
    assert cfg.system.hostname == 'kstore-a' and cfg.admin.password_hash == HASH
    assert cfg.network.full.ethernets[0].name == 'ens192'


def test_export_secrets_chiffres():
    m = Moteur()
    db.x('INSERT INTO local_admin(username, pw_hash, created) VALUES(?,?,1)', ('kstore-admin', HASH))
    db.write_secret('totp-kstore-admin', 'JBSWY3DPEHPK3PXP')
    t = cfgfile.export(m, {'format': 1}, 'phrase-de-passe-longue')
    assert 'JBSWY3DPEHPK3PXP' not in t and 'abcdefghijklm' not in t
    cfg = cf.load(t)
    s = cf.decrypt_secrets(cfg.secrets, 'phrase-de-passe-longue')
    assert s.admin_totp == 'JBSWY3DPEHPK3PXP' and s.chap == {'chap-esx': 'abcdefghijklm'}


def test_apercu_et_application():
    m = Moteur()
    cfg = cf.load(json.dumps({'format': 'kstore-config', 'version': 1, 'system': {'hostname': 'kstore-b'},
                              'network': {'management': {'mode': 'static', 'address': '10.0.0.2/24', 'gateway': '10.0.0.254'}},
                              'admin': {'username': 'kstore-admin', 'password_hash': HASH}}))
    p = cfgfile.preview(cfg, cf.Secrets(), m, {'format': 1})
    sec = {s['key']: s for s in p['sections']}
    assert sec['system']['changes'] == [{'path': 'system.hostname', 'before': 'kstore-a', 'after': 'kstore-b'}]
    assert sec['network']['changes'] and sec['admin']['applicable']
    r = cfgfile.apply(cfg, cf.Secrets(), ['system', 'network', 'admin'], m, 'test', log=lambda x: None)
    assert all(x['ok'] for x in r), r
    ops = [o for o, _ in m.appels]
    assert ('host.set', {'hostname': 'kstore-b'}) in m.appels and 'net.try' in ops and 'net.direct' not in ops
    # aucun admin local : compte en attente d'enrôlement TOTP
    assert db.get_setting('pending-admin') == {'username': 'kstore-admin', 'pw_hash': HASH}


def test_premier_demarrage_reseau_direct_et_stockage():
    m = Moteur()
    cfg = cf.load(json.dumps({'format': 'kstore-config', 'version': 1, 'network': {'management': {'mode': 'dhcp'}},
                              'storage': {'services': [{'name': 'nfs', 'enabled': True}]}}))
    r = cfgfile.apply(cfg, cf.Secrets(), ['network', 'storage'], m, 'test', firstboot=True, log=lambda x: None)
    assert all(x['ok'] for x in r), r
    ops = [o for o, _ in m.appels]
    assert 'net.direct' in ops and 'net.try' not in ops and 'apply' in ops
    assert db.q('SELECT reason FROM revision')[0]['reason'].startswith('fichier de configuration')


def test_premier_demarrage_effacement_refuse_sans_option():
    m = Moteur()
    m.__class__ = type('M2', (Moteur,), {'__call__': lambda s, op, a=None, timeout=120:
                                         {'hash': 'h', 'units': [], 'confirm': ['/dev/disk/by-id/a']} if op == 'plan'
                                         else Moteur.__call__(s, op, a, timeout)})
    cfg = cf.load(json.dumps({'format': 'kstore-config', 'version': 1, 'storage': {}}))
    r = cfgfile.apply(cfg, cf.Secrets(), ['storage'], m, 'test', firstboot=True, log=lambda x: None)
    assert r[0]['ok'] is False and 'wipe_disks' in r[0]['detail']


def test_admin_avec_totp_cree_le_compte():
    m = Moteur()
    cfg = cf.load(json.dumps({'format': 'kstore-config', 'version': 1, 'admin': {'username': 'kstore-admin', 'password_hash': HASH}}))
    cfgfile.apply(cfg, cf.Secrets(admin_totp='JBSWY3DPEHPK3PXP'), ['admin'], m, 'test', log=lambda x: None)
    assert db.q('SELECT username FROM local_admin') == [{'username': 'kstore-admin'}]
    assert db.read_secret('totp-kstore-admin') == 'JBSWY3DPEHPK3PXP'


def test_enrolement_par_le_fichier():
    """Compte en attente : /api/setup/start avec identifiant + mot de passe du fichier, puis TOTP."""
    from kstore.api import auth
    db.set_setting('pending-admin', {'username': 'kstore-admin', 'pw_hash': HASH})
    c = TestClient(main.app)
    st = c.get('/api/setup/status').json()
    assert st['needs_enrollment'] and st['pending_admin'] == 'kstore-admin'
    assert c.post('/api/setup/start', json={'username': 'kstore-admin', 'password': 'faux'}).status_code == 401
    r = c.post('/api/setup/start', json={'username': 'kstore-admin', 'password': 'motdepasse-exemple'})
    assert r.status_code == 200, r.text
    j = r.json()
    import time
    code = auth.totp_at(j['totp_secret'], int(time.time()))
    r = c.post('/api/setup/finish', json={'setup_token': j['setup_token'], 'totp': code})
    assert r.status_code == 200, r.text
    assert db.q('SELECT pw_hash FROM local_admin WHERE username=?', ('kstore-admin',))[0]['pw_hash'] == HASH
    assert db.get_setting('pending-admin') is None


def test_routes_fichier_authentifiees():
    c = TestClient(main.app)
    for p in ('/api/config/file/export', '/api/config/file/preview', '/api/config/file/apply'):
        assert c.post(p, json={}).status_code == 401, p
    assert c.get('/api/config/file/schema').status_code == 401


class Observe:
    """Moteur réduit à net.observe (choix de la carte de management d'un fichier sans « interface »)."""
    def __init__(self, interfaces, routes=None):
        self.o = {'interfaces': interfaces, 'routes': routes or []}

    def __call__(self, op, args=None, timeout=120):
        assert op == 'net.observe'
        return self.o


def test_carte_management_route_par_defaut():
    # 1.7.1 (bug 5) : la carte posée par l'installation (route par défaut) passe avant l'ordre des noms
    m = Observe([{'name': 'ens192', 'kind': 'ethernet', 'addresses': []},
                 {'name': 'ens224', 'kind': 'ethernet', 'addresses': ['192.0.2.5/24']}],
                [{'to': 'default', 'via': '192.0.2.254', 'dev': 'ens224'}])
    assert cfgfile._mgmt_iface(m) == 'ens224'
    # VLAN de management de l'installation : sa carte
    m = Observe([{'name': 'ens192', 'kind': 'ethernet'}, {'name': 'ens224', 'kind': 'ethernet'},
                 {'name': 'ens224.61', 'kind': 'vlan'}], [{'to': 'default', 'via': '192.0.2.254', 'dev': 'ens224.61'}])
    assert cfgfile._mgmt_iface(m) == 'ens224'


def test_carte_management_ordre_naturel():
    # sans route : la carte adressée, sinon la première dans l'ordre naturel (ens33 avant ens192, comme sort -V)
    m = Observe([{'name': 'ens192', 'kind': 'ethernet'}, {'name': 'ens33', 'kind': 'ethernet'}])
    assert cfgfile._mgmt_iface(m) == 'ens33'
    m = Observe([{'name': 'ens33', 'kind': 'ethernet', 'addresses': ['fe80::1/64']},
                 {'name': 'ens192', 'kind': 'ethernet', 'addresses': ['192.0.2.7/24']}])
    assert cfgfile._mgmt_iface(m) == 'ens192'
    assert cfgfile._mgmt_iface(Observe([])) == 'ens192'
