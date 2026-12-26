"""Accès admin (1.7.4) : propriétés OVF communes des appliances, double authentification facultative, QR code
toujours fourni, bannière de console FR/EN avec la procédure de secours."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from kstore import cli, configfile as cf, firstconfig
from kstore.api import auth, db, main

MDP = 'motdepasse-exemple-12'


@pytest.fixture(autouse=True)
def base_vide(tmp_path, monkeypatch):
    monkeypatch.setattr(db, 'VAR', str(tmp_path))
    monkeypatch.setattr(db, 'DB', str(tmp_path / 'kstore.db'))
    monkeypatch.setattr(db, 'SECRETS', str(tmp_path / 'secrets'))
    monkeypatch.setattr(db, '_conn', None)
    auth._fails.clear()
    yield
    auth._fails.clear()        # échecs de connexion et codes TOTP déjà servis : sans effet sur les fichiers suivants
    auth._used_codes.clear()
    if db._conn:
        db._conn.close()
    db._conn = None


def env_ovf(**p):
    props = ''.join(f'<Property oe:key="kstore.{k}" oe:value="{v}"/>' for k, v in p.items())
    return f'<?xml version="1.0"?><Environment xmlns:oe="http://schemas.dmtf.org/ovf/environment/1"><PropertySection>{props}</PropertySection></Environment>'


# ---------------------------------------------------------------------------------------------- propriétés OVF
def test_proprietes_ovf_decodees():
    o = firstconfig.ovf_props(env_ovf(admin_password='a&amp;b&lt;c&quot;d', hostname='k1', ip=''))
    assert o['kstore.admin_password'] == 'a&b<c"d'
    assert firstconfig.ovf_simples(o) == {'hostname': 'k1', 'admin_password': 'a&b<c"d'}


def test_document_ip_fixe_valide():
    d = firstconfig.doc_ovf({'hostname': 'kstore-01a', 'ip': '198.51.100.20/24', 'gateway': '198.51.100.254',
                             'dns': '198.51.100.1, 198.51.100.2', 'domain': 'exemple.lan', 'ntp': 'ntp1.exemple.lan'})
    cfg = cf.load(json.dumps(d))
    assert cfg.system.hostname == 'kstore-01a' and cfg.system.ntp == ['ntp1.exemple.lan']
    m = cfg.network.management
    assert (m.mode, m.address, m.gateway, m.dns, m.search) == ('static', '198.51.100.20/24', '198.51.100.254',
                                                               ['198.51.100.1', '198.51.100.2'], ['exemple.lan'])
    assert cfg.admin is None                      # sans mot de passe : code d'enrôlement en console


def test_document_dhcp_et_admin_avec_totp():
    d = firstconfig.doc_ovf({'dns': '198.51.100.1', 'admin_user': 'adm-stockage', 'admin_password': MDP,
                             'admin_totp': 'True'})
    cfg = cf.load(json.dumps(d))
    assert cfg.network.management.mode == 'dhcp'
    assert cfg.admin.username == 'adm-stockage' and auth.check_password(MDP, cfg.admin.password_hash)


def test_document_sans_totp_sans_section_admin():
    assert firstconfig.doc_ovf({'admin_password': MDP, 'admin_totp': 'False'}) is None


# ---------------------------------------------------------------------------------------------- compte sans TOTP
def test_compte_sans_totp_connexion_par_mot_de_passe():
    r = firstconfig.admin_ovf({'admin_password': MDP}, console=False)
    assert r['ok'], r
    assert auth.sans_totp('kstore-admin') and db.read_secret('totp-kstore-admin') is None
    c = TestClient(main.app, base_url='https://testserver')    # cookie de session « Secure »
    assert c.post('/api/login/local', json={'username': 'kstore-admin', 'password': 'faux', 'totp': ''}).status_code == 401
    assert c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': ''}).status_code == 200
    me = c.get('/api/me').json()
    assert me['totp'] is False and me['source'] == 'local'


def test_reauthentification_par_mot_de_passe_sans_totp():
    firstconfig.admin_ovf({'admin_password': MDP}, console=False)
    u = auth.User(sub='local:kstore-admin', name='kstore-admin', role='admin', source='local', auth_time=int(time.time()))
    auth.require_reauth(u, MDP)
    with pytest.raises(auth.HTTPException):
        auth.require_reauth(u, '123456')


def test_compte_sans_secret_ni_reglage_toujours_refuse():
    """Non-régression : un compte sans secret TOTP et sans « totp-off » explicite ne se connecte pas."""
    db.x('INSERT INTO local_admin(username, pw_hash, created) VALUES(?,?,1)', ('kstore-admin', auth.hash_password(MDP)))
    c = TestClient(main.app)
    assert c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': ''}).status_code == 401


def test_admin_ovf_refus_mot_de_passe_court_et_identifiant():
    assert not firstconfig.admin_ovf({'admin_password': 'court'}, console=False)['ok']
    assert not firstconfig.admin_ovf({'admin_password': MDP, 'admin_user': 'Admin'}, console=False)['ok']
    assert db.q('SELECT 1 FROM local_admin') == []
    assert firstconfig.admin_ovf({}, console=False) is None


def test_admin_ovf_compte_console(monkeypatch):
    appels = []

    class P:
        returncode = 0
    monkeypatch.setattr(firstconfig.subprocess, 'run', lambda a, **k: appels.append((a, k.get('input'))) or P())
    r = firstconfig.admin_ovf({'admin_password': MDP, 'admin_totp': 'true'})
    assert r['ok'] and 'kstore-ops' in r['detail']
    assert (['chpasswd'], f'kstore-ops:{MDP}\n') in appels
    assert db.q('SELECT 1 FROM local_admin') == []        # avec TOTP : compte préparé par le document (pending-admin)


def test_premier_demarrage_proprietes_ovf(tmp_path, monkeypatch):
    xml = env_ovf(hostname='kstore-01a', ip='198.51.100.20/24', gateway='198.51.100.254', admin_password=MDP,
                  admin_totp='False')
    monkeypatch.setattr(firstconfig, '_rpc', lambda cle: xml if cle == 'guestinfo.ovfEnv' else None)
    monkeypatch.setattr(firstconfig, 'INSTALL', str(tmp_path / 'absent.yaml'))
    monkeypatch.setattr(firstconfig, 'REPORT', str(tmp_path / 'rapport.json'))
    monkeypatch.setattr(firstconfig, 'VAR', str(tmp_path))
    monkeypatch.setattr(firstconfig, '_cmdline', lambda: {})
    monkeypatch.setattr(firstconfig, '_media', lambda: None)
    monkeypatch.setattr(firstconfig.subprocess, 'run', lambda *a, **k: type('P', (), {'returncode': 1})())
    appels = []

    def moteur(op, args=None, timeout=120):
        appels.append(op)
        return {'interfaces': [{'name': 'ens192', 'kind': 'ethernet'}], 'routes': []} if op == 'net.observe' else {}
    r = firstconfig.run(moteur)
    assert r['source'] == firstconfig.SOURCE_OVF_SIMPLE
    assert {'host.set', 'net.direct'} <= set(appels)
    adm = [s for s in r['sections'] if s['section'] == 'admin']
    assert len(adm) == 1 and adm[0]['ok'] and 'sans double authentification' in adm[0]['detail']
    db._conn = None
    assert auth.sans_totp('kstore-admin')


# ---------------------------------------------------------------------------------------------- assistant
def test_assistant_sans_double_authentification():
    db.write_secret('enroll-code', 'AAAA-BBBB-CCCC-DDDD')
    c = TestClient(main.app)
    j = c.post('/api/setup/start', json={'code': 'AAAA-BBBB-CCCC-DDDD'}).json()
    assert j['qr_svg'].startswith('<svg') and j['totp_secret'] in j['otpauth_uri']
    r = c.post('/api/setup/finish', json={'setup_token': j['setup_token'], 'username': 'kstore-admin',
                                          'password': MDP, 'totp_enabled': False})
    assert r.status_code == 200, r.text
    assert auth.sans_totp('kstore-admin') and db.read_secret('totp-kstore-admin') is None


def test_assistant_avec_totp_par_defaut():
    db.write_secret('enroll-code', 'AAAA-BBBB-CCCC-DDDD')
    c = TestClient(main.app)
    j = c.post('/api/setup/start', json={'code': 'AAAA-BBBB-CCCC-DDDD'}).json()
    r = c.post('/api/setup/finish', json={'setup_token': j['setup_token'], 'username': 'kstore-admin',
                                          'password': MDP})
    assert r.status_code == 400                       # code TOTP exigé sans « totp_enabled »: false
    code = auth.totp_at(j['totp_secret'], int(time.time()))
    r = c.post('/api/setup/finish', json={'setup_token': j['setup_token'], 'username': 'kstore-admin',
                                          'password': MDP, 'totp': code})
    assert r.status_code == 200 and not auth.sans_totp('kstore-admin')


def test_qr_svg_toujours_fourni():
    t = auth.qr_svg(auth.otpauth_uri(auth.totp_new(), 'kstore-admin', 'k1'))
    assert t.startswith('<svg') and '<path' in t and '<script' not in t


# ---------------------------------------------------------------------------------------------- console
def test_banniere_console_fr_en():
    t = cli.issue_texte(['198.51.100.20', 'fe80::1'], None, None, ['kstore-admin'])
    assert 'https://198.51.100.20/' in t and 'fe80' not in t
    assert 'Compte administrateur / Administrator account : kstore-admin' in t
    assert 'sudo kstore-ctl reset-admin' in t and 'kstore-ops' in t
    t = cli.issue_texte([], 'AAAA-BBBB-CCCC-DDDD')
    assert 'Code d\'enrôlement / Enrolment code : AAAA-BBBB-CCCC-DDDD' in t and 'no IPv4 address' in t
