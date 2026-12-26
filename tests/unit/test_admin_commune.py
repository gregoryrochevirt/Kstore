"""Administration commune des applis locales (1.7.5, docs/socle-administration-applis.md du workspace) : assistant de
premier démarrage commun (/api/v1/setup/*), Mon compte (mot de passe, TOTP), connexion Active Directory (LDAPS),
messages communs avec leur clé, alias /api/v1/*, page À propos sans session, ordre des menus."""
import os
import re
import time

import pytest
from fastapi.testclient import TestClient

from kstore.api import agent, auth, db, main

MDP = 'motdepasse-exemple-12'
CODE = 'ABCD-1234-EF56-7890'
RACINE = os.path.join(os.path.dirname(__file__), '..', '..')


@pytest.fixture(autouse=True)
def base_vide(tmp_path, monkeypatch):
    monkeypatch.setattr(db, 'VAR', str(tmp_path))
    monkeypatch.setattr(db, 'DB', str(tmp_path / 'kstore.db'))
    monkeypatch.setattr(db, 'SECRETS', str(tmp_path / 'secrets'))
    monkeypatch.setattr(db, '_conn', None)
    auth._fails.clear()
    main._setup.clear()
    main._totp_en_cours.clear()
    yield
    auth._fails.clear()
    auth._used_codes.clear()
    if db._conn:
        db._conn.close()
    db._conn = None


@pytest.fixture
def moteur(monkeypatch):
    """Moteur root simulé : opérations reçues (console.account, host.set…)."""
    appels = []

    def call(op, args=None, actor='api', timeout=120, **_k):
        appels.append((op, dict(args or {})))
        if op == 'console.account':
            return {'ok': True, 'console': True, 'detail': 'compte console kstore-ops : même mot de passe'}
        return {'ok': True}
    monkeypatch.setattr(agent, 'call', call)
    return appels


def client():
    return TestClient(main.app, base_url='https://testserver')     # cookie de session « Secure »


def code_totp(secret: str) -> str:
    return auth.totp_at(secret, int(time.time()))


# ============================================================================================== assistant commun
def test_etapes_selon_le_cas():
    db.write_secret('enroll-code', CODE)
    st = client().get('/api/v1/setup/status').json()
    assert st['steps'] == ['code', 'account', 'totp', 'machine', 'access', 'done']
    assert st['admin_user'] == 'kstore-admin' and st['totp_default'] is True and st['local'] is True
    db.set_setting('pending-admin', {'username': 'adm-stockage', 'pw_hash': auth.hash_password(MDP)})
    st = client().get('/api/v1/setup/status').json()
    assert st['steps'][0] == 'account' and st['admin_user'] == 'adm-stockage' and st['pending_admin'] == 'adm-stockage'


def test_assistant_sans_totp_compte_et_console(moteur):
    db.write_secret('enroll-code', CODE)
    c = client()
    r = c.post('/api/v1/setup/start', json={'code': 'faux'})
    assert r.status_code == 401 and r.json()['key'] == 'enrol.code_faux'
    assert r.json()['detail'] == auth.MESSAGES['enrol.code_faux']
    s = c.post('/api/v1/setup/start', json={'code': CODE.lower()}).json()['session']
    r = c.post('/api/v1/setup/account', json={'session': s, 'username': 'Admin', 'password': MDP, 'totp': False})
    assert r.status_code == 400 and r.json()['key'] == 'compte.identifiant'
    r = c.post('/api/v1/setup/account', json={'session': s, 'username': 'kstore-admin', 'password': 'court', 'totp': False})
    assert r.json()['key'] == 'compte.mdp_court'
    r = c.post('/api/v1/setup/account', json={'session': s, 'username': 'kstore-admin', 'password': MDP,
                                              'password2': MDP + 'x', 'totp': False})
    assert r.json()['key'] == 'compte.mdp_differents'
    r = c.post('/api/v1/setup/account', json={'session': s, 'username': 'kstore-admin', 'password': MDP,
                                              'password2': MDP, 'totp': False})
    assert r.status_code == 200 and r.json()['created'] is True
    assert ('console.account', {'password': MDP}) in moteur          # compte console kstore-ops : même mot de passe
    assert db.read_secret('enroll-code') is None and auth.sans_totp('kstore-admin')
    me = c.get('/api/v1/me').json()                                  # session ouverte à la création du compte
    assert me['name'] == 'kstore-admin' and me['totp'] is False and me['method'] == 'local'
    f = c.post('/api/v1/setup/finish', json={}, headers={'x-csrf-token': me['csrf']}).json()
    assert f['user'] == 'kstore-admin' and f['totp'] is False and 'reset-admin' in f['recovery']
    assert c.post('/api/v1/setup/start', json={'code': CODE}).json()['key'] == 'enrol.deja_fait'


def test_assistant_avec_totp_qr_au_bon_identifiant(moteur):
    db.write_secret('enroll-code', CODE)
    c = client()
    s = c.post('/api/v1/setup/start', json={'code': CODE}).json()['session']
    r = c.post('/api/v1/setup/account', json={'session': s, 'username': 'adm-stockage', 'password': MDP}).json()
    assert r['created'] is False and r['qr_svg'].startswith('<svg')
    assert 'adm-stockage' in r['otpauth'] and r['otpauth'].startswith('otpauth://totp/')
    assert not db.q('SELECT 1 FROM local_admin')                     # compte créé seulement après le code
    r2 = c.post('/api/v1/setup/totp', json={'session': s, 'code': '000000'})
    assert r2.status_code == 400 and r2.json()['key'] == 'auth.totp_faux'
    assert c.post('/api/v1/setup/totp', json={'session': s, 'code': code_totp(r['totp_secret'])}).status_code == 200
    assert db.read_secret('totp-adm-stockage') == r['totp_secret'] and not auth.sans_totp('adm-stockage')
    assert c.get('/api/me').json()['totp'] is True
    assert ('console.account', {'password': MDP}) in moteur


def test_assistant_compte_prepare_par_le_fichier(moteur):
    db.set_setting('pending-admin', {'username': 'adm-stockage', 'pw_hash': auth.hash_password(MDP)})
    c = client()
    assert c.post('/api/v1/setup/account', json={'username': 'adm-stockage', 'password': 'faux'}).json()['key'] == 'auth.refus'
    r = c.post('/api/v1/setup/account', json={'username': 'adm-stockage', 'password': MDP}).json()
    assert r['totp'] is True and r['qr_svg']
    assert c.post('/api/v1/setup/totp', json={'session': r['session'], 'code': code_totp(r['totp_secret'])}).status_code == 200
    assert db.get_setting('pending-admin') is None
    assert db.q('SELECT username FROM local_admin') == [{'username': 'adm-stockage'}]


def test_ancien_contrat_setup_finish_donne_le_mot_de_passe_console(moteur):
    """Contrat 1.7.4 (/api/setup/start + finish, plugin kstore-vcenter) inchangé, compte console en plus."""
    db.write_secret('enroll-code', CODE)
    c = client()
    s = c.post('/api/setup/start', json={'code': CODE}).json()
    assert c.post('/api/setup/finish', json={'setup_token': s['setup_token'], 'username': 'kstore-admin', 'password': MDP,
                                             'totp': code_totp(s['totp_secret'])}).status_code == 200
    assert ('console.account', {'password': MDP}) in moteur


def test_moteur_absent_compte_cree_quand_meme(monkeypatch):
    def call(*_a, **_k):
        raise agent.AgentError('moteur kstore-agent injoignable')
    monkeypatch.setattr(agent, 'call', call)
    db.write_secret('enroll-code', CODE)
    c = client()
    s = c.post('/api/v1/setup/start', json={'code': CODE}).json()['session']
    assert c.post('/api/v1/setup/account', json={'session': s, 'username': 'kstore-admin', 'password': MDP,
                                                 'totp': False}).json()['created']
    a = db.q("SELECT detail FROM audit_event WHERE op='setup.finish'")
    assert a and 'compte console inchangé' in a[0]['detail']


# ============================================================================================== connexion
def compte(totp: bool):
    db.x('INSERT INTO local_admin(username, pw_hash, created) VALUES(?,?,1)', ('kstore-admin', auth.hash_password(MDP)))
    if totp:
        sec = auth.totp_new()
        db.write_secret('totp-kstore-admin', sec)
        return sec
    auth.marquer_sans_totp('kstore-admin', True)
    return None


def test_connexion_messages_communs():
    sec = compte(True)
    c = client()
    r = c.post('/api/login/local', json={'username': 'kstore-admin', 'password': 'faux', 'totp': ''})
    assert r.status_code == 401 and r.json() == {'detail': auth.MESSAGES['auth.refus'], 'key': 'auth.refus'}
    r = c.post('/api/v1/auth/login', json={'username': 'kstore-admin', 'password': MDP, 'totp': ''})
    assert r.status_code == 401 and r.json()['key'] == 'auth.totp_requis'
    r = c.post('/api/v1/auth/login', json={'username': 'kstore-admin', 'password': MDP, 'totp': '000000'})
    assert r.json()['key'] == 'auth.totp_faux'
    assert c.post('/api/v1/auth/login', json={'username': 'kstore-admin', 'password': MDP,
                                              'totp': code_totp(sec)}).status_code == 200
    assert c.get('/api/v1/auth/methods').json() == {'local': True, 'oidc': False, 'ad': False}


def test_trop_d_echecs():
    compte(False)
    c = client()
    for _ in range(5):
        c.post('/api/login/local', json={'username': 'kstore-admin', 'password': 'faux'})
    r = c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP})
    assert r.status_code == 429 and r.json()['key'] == 'auth.trop_essais'


# ============================================================================================== Mon compte
def connecte(sec=None):
    c = client()
    r = c.post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP, 'totp': code_totp(sec) if sec else ''})
    assert r.status_code == 200, r.text
    me = c.get('/api/me').json()
    c.headers['x-csrf-token'] = me['csrf']
    return c


def test_mon_compte_changer_le_mot_de_passe(moteur):
    compte(False)
    c = connecte()
    r = c.post('/api/v1/me/password', json={'current': 'faux', 'password': MDP + '-neuf', 'password2': MDP + '-neuf'})
    assert r.status_code == 401 and r.json()['key'] == 'compte.mdp_actuel'
    assert c.get('/api/me').status_code == 200                       # la session reste ouverte
    r = c.post('/api/v1/me/password', json={'current': MDP, 'password': MDP + '-neuf', 'password2': MDP + '-neuf'})
    assert r.status_code == 200 and r.json()['key'] == 'compte.mdp_change'
    assert ('console.account', {'password': MDP + '-neuf'}) in moteur
    assert auth.check_password(MDP + '-neuf', db.q('SELECT pw_hash FROM local_admin')[0]['pw_hash'])


def test_mon_compte_activer_puis_desactiver_le_totp():
    compte(False)
    c = connecte()
    s = c.post('/api/v1/me/totp/start').json()
    assert s['qr_svg'].startswith('<svg') and 'kstore-admin' in s['otpauth']
    assert c.post('/api/v1/me/totp/enable', json={'code': '000000'}).json()['key'] == 'auth.totp_faux'
    r = c.post('/api/v1/me/totp/enable', json={'code': code_totp(s['totp_secret'])}).json()
    assert r['totp'] is True and r['key'] == 'totp.active'
    assert not auth.sans_totp('kstore-admin') and db.read_secret('totp-kstore-admin') == s['totp_secret']
    assert c.get('/api/me').json()['totp'] is True
    # désactivation : code valide exigé
    assert c.post('/api/v1/me/totp/disable', json={'code': ''}).json()['key'] == 'auth.totp_faux'
    auth._used_codes.clear()
    r = c.post('/api/v1/me/totp/disable', json={'code': code_totp(s['totp_secret'])}).json()
    assert r['totp'] is False and auth.sans_totp('kstore-admin') and db.read_secret('totp-kstore-admin') is None
    a = [x['detail'] for x in db.q("SELECT detail FROM audit_event WHERE op='account.totp'")]
    assert len(a) == 2


def test_mon_compte_refuse_hors_compte_local():
    main.app.dependency_overrides[auth.current] = lambda: auth.User('ad:alice', 'alice', 'admin', 'ad', csrf='x')
    try:
        r = TestClient(main.app).post('/api/v1/me/password', json={'current': 'a', 'password': MDP})
    finally:
        main.app.dependency_overrides.clear()
    assert r.status_code == 400 and 'Active Directory' in r.json()['detail']


# ============================================================================================== Active Directory
AD = {'enabled': True, 'servers': ['ldaps://dc01.exemple.lan:636', 'ldaps://dc02.exemple.lan'], 'base_dn': 'DC=exemple,DC=lan',
      'bind_dn': 'svc-kstore@exemple.lan', 'bind_password': 'liaison-secrete',
      'roles': {'admin': ['dl-stockage-fc'], 'operator': ['dl-stockage-rw'], 'reader': ['dl-stockage-ro']}}


def test_ad_configuration_validee():
    c = auth.ad_set(dict(AD))
    assert c['servers'] == ['ldaps://dc01.exemple.lan:636', 'ldaps://dc02.exemple.lan'] and c['verify_tls'] is True
    assert db.read_secret('ad-bind-password') == 'liaison-secrete' and 'bind_password' not in db.get_setting('ad')
    for mauvais in ({'servers': ['http://dc01']}, {'servers': ['ldaps://dc01; rm -rf /']}, {'user_attr': 'cn'},
                    {'ca_pem': 'pas un certificat'}, {'enabled': 'oui'}, {'roles': {'root': ['x']}}):
        with pytest.raises(auth.HTTPException):
            auth.ad_set(mauvais)
    db.delete_secret('ad-bind-password')
    with pytest.raises(auth.HTTPException):
        auth.ad_set({'enabled': True})                                # mot de passe de liaison manquant


def test_connexion_ad_role_par_les_groupes(monkeypatch):
    auth.ad_set(dict(AD))
    vus = []

    def faux(cfg, user, pw):
        vus.append((user, pw))
        if pw != 'mdp-alice':
            raise auth.Refus(401, 'auth.refus')
        return 'alice', ['Domain Users', 'dl-stockage-rw']
    monkeypatch.setattr(auth, 'ad_authentifier', faux)
    c = client()
    r = c.post('/api/login/local', json={'username': 'EXEMPLE\\alice', 'password': 'faux'})
    assert r.status_code == 401 and r.json()['key'] == 'auth.refus'
    assert c.post('/api/login/local', json={'username': 'EXEMPLE\\alice', 'password': 'mdp-alice'}).status_code == 200
    me = c.get('/api/me').json()
    assert (me['name'], me['role'], me['source'], me['totp'], me['method_label']) == \
        ('alice', 'operator', 'ad', False, 'Active Directory')
    # rôle recalculé à chaque requête depuis le mappage actuel
    auth.ad_set({'roles': {'admin': ['dl-stockage-rw'], 'operator': [], 'reader': []}})
    assert c.get('/api/me').json()['role'] == 'admin'
    # ré-authentification d'une opération destructive : mot de passe de l'annuaire
    u = auth.User('ad:alice', 'alice', 'admin', 'ad', auth_time=int(time.time()))
    auth.require_reauth(u, 'mdp-alice')
    with pytest.raises(auth.Refus) as e:
        auth.require_reauth(u, '123456')
    assert e.value.key == 'auth.reauth'
    # AD désactivé : sessions AD fermées, compte local toujours servi
    auth.ad_set({'enabled': False})
    assert c.get('/api/me').status_code == 401


def test_connexion_ad_sans_groupe_refusee(monkeypatch):
    auth.ad_set(dict(AD))
    monkeypatch.setattr(auth, 'ad_authentifier', lambda cfg, u, p: ('bob', ['Domain Users']))
    r = client().post('/api/login/local', json={'username': 'bob', 'password': 'x'})
    assert r.status_code == 403 and 'dl-stockage-fc' in r.json()['detail']


def test_compte_local_prioritaire_sur_ad(monkeypatch):
    compte(False)
    auth.ad_set(dict(AD))
    monkeypatch.setattr(auth, 'ad_authentifier', lambda *a: pytest.fail('l\'annuaire ne doit pas être interrogé'))
    assert client().post('/api/login/local', json={'username': 'kstore-admin', 'password': MDP}).status_code == 200


def test_routes_ad_reservees_admin_et_secret_jamais_relu():
    compte(False)
    c = connecte()
    r = c.put('/api/v1/access/ad', json=AD)                           # alias /api/v1/access → /api/access
    assert r.status_code == 200 and 'bind_password' not in r.json()
    a = c.get('/api/access').json()
    assert a['ad']['enabled'] is True and a['ad_secret_set'] is True and 'liaison-secrete' not in str(a)
    assert a['local_admins'][0]['totp'] is False
    st = client().get('/api/v1/setup/status').json()
    assert st['ad'] is True


def test_ldap3_construit_le_pool_ldaps():
    pytest.importorskip('ldap3')
    pool = auth._ad_pool({'servers': ['ldaps://dc01.exemple.lan:636', 'ldap://dc02.exemple.lan'], 'verify_tls': True,
                          'ca_pem': ''})
    assert [s.ssl for s in pool.servers] == [True, False] and pool.servers[0].port == 636


def test_ad_absent_de_la_jonction_smb():
    """La connexion AD de l'interface est indépendante de la jonction SMB (réglage « ad » de la base de l'API)."""
    from kstore.api import backup
    assert 'ad' in backup.REGLAGES


# ============================================================================================== /api/v1, À propos
def test_alias_v1():
    assert main.chemin_v1('/api/v1/system') == '/api/host'
    assert main.chemin_v1('/api/v1/system/tls/selfsigned') == '/api/tls/selfsigned'
    assert main.chemin_v1('/api/v1/access/tokens/abc') == '/api/access/tokens/abc'
    assert main.chemin_v1('/api/v1/logs/syslog/test') == '/api/syslog/test'
    assert main.chemin_v1('/api/v1/vsphere/datastores') == '/api/v1/vsphere/datastores'
    assert main.chemin_v1('/api/v1/setup/status') == '/api/v1/setup/status'
    assert main.chemin_v1('/api/v1/systemx') == '/api/v1/systemx'
    assert client().get('/api/v1/audit').status_code == 401            # même protection que la route d'origine


def test_a_propos_par_v1_sans_session():
    r = client().get('/api/v1/about')
    assert r.status_code == 200 and r.json()['session'] is False


def test_sauvegarde_garde_le_compte_sans_totp():
    from kstore.api import backup
    compte(False)
    assert backup._reglages()['totp-off:kstore-admin'] is True


# ============================================================================================== interface
def lire(*p):
    with open(os.path.join(RACINE, *p), encoding='utf-8') as f:
        return f.read()


def test_ordre_des_menus_administration():
    js = lire('kstore', 'api', 'static', 'app.js')
    cles = re.findall(r"\{ key: '(\w+)', label: '[^']*(?:\\'[^']*)*', icon: '[\w-]+', group: 'Administration'", js)
    assert cles == ['access', 'system', 'updates', 'config', 'alerts', 'logs', 'audit', 'ports', 'hardware', 'account', 'about']
    # menu utilisateur : Mon compte, Langue, Thème, À propos, Déconnexion
    m = js[js.index('function userMenu()'):js.index('K.about = ')]
    pos = [m.index(x) for x in ("'Mon compte'", "'Langue'", "'Thème'", "'À propos'", "'Déconnexion'")]
    assert pos == sorted(pos)


def test_assistant_etapes_communes():
    js = lire('kstore', 'api', 'static', 'pages', 'auth.js')
    assert "code: ['Code d\\'enrôlement'" in js and "account: ['Compte administrateur'" in js
    assert "totp: ['Double authentification'" in js and "access: ['Accès centralisé'" in js
    for e in ('code()', 'account()', 'totp()', 'async machine()', 'async access()', 'async done()'):
        assert e in js
    assert 'Garder ces valeurs' in js and 'Ouvrir l\\\'administration' in js
