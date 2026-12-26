"""kstore-api : API REST + SPA (FastAPI), utilisateur « kstore » sans privilège système. HTTPS (uvicorn).

Tout changement passe par le moteur root (socket Unix). Les changements de configuration suivent le cycle
état désiré → plan → apply (journalisé, révisionné, retour arrière automatique en cas d'échec).
"""
from __future__ import annotations

import json
import os
import re
import secrets
import socket
import time


from fastapi import Body, Depends, FastAPI, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from starlette.background import BackgroundTask
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from pydantic import ValidationError

from .. import __version__
from ..schema import DesiredState
from . import agent, alertes, auth, backup, dashboard, db, updates, vsphere
from .auth import User, need

STATIC = os.path.join(os.path.dirname(__file__), 'static')
app = FastAPI(title='kstore', version=__version__, docs_url='/api/docs', openapi_url='/api/openapi.json',
              redoc_url=None)
app.mount('/static', StaticFiles(directory=STATIC), name='static')
app.include_router(alertes.router)      # alertes par e-mail, /metrics (kstore/api/alertes.py)
app.include_router(vsphere.router)      # intégration vCenter, /api/v1/vsphere (kstore/api/vsphere.py)

OPERATOR_SECTIONS = {'nfs_exports', 'smb_shares', 'quotas', 'user_quotas', 'snapshot_policies'}


# Alias /api/v1/… des routes d'administration (convention commune des applis locales, socle-administration-applis
# § 3.4, 1.7.5) : réécriture du chemin avant le routage ; les routes historiques restent servies. Préfixes, du plus
# long au plus court ; /api/v1/vsphere, /api/v1/setup, /api/v1/me et /api/v1/auth/methods sont des routes propres.
ALIAS_V1 = (
    ('/api/v1/auth/login', '/api/login/local'), ('/api/v1/auth/logout', '/api/logout'),
    ('/api/v1/system/tls', '/api/tls'), ('/api/v1/system/host', '/api/host'), ('/api/v1/system/power', '/api/reboot'),
    ('/api/v1/system', '/api/host'),
    ('/api/v1/updates/upload', '/api/updates/kstore/upload'), ('/api/v1/updates', '/api/updates'),
    ('/api/v1/config/schema', '/api/config/file/schema'), ('/api/v1/config/preview', '/api/config/file/preview'),
    ('/api/v1/config/apply', '/api/config/file/apply'), ('/api/v1/config/revisions', '/api/revisions'),
    ('/api/v1/config/export', '/api/config/export'),
    ('/api/v1/logs/syslog', '/api/syslog'), ('/api/v1/logs/bundle', '/api/support/bundle'),
    ('/api/v1/access', '/api/access'), ('/api/v1/alerts', '/api/alerts'), ('/api/v1/audit', '/api/audit'),
    ('/api/v1/about', '/api/about'),
)


def chemin_v1(path: str) -> str:
    for v1, ancien in ALIAS_V1:
        if path == v1 or path.startswith(v1 + '/'):
            return ancien + path[len(v1):]
    return path


class AliasV1:
    def __init__(self, app_):
        self.app = app_

    async def __call__(self, scope, receive, send):
        if scope['type'] == 'http' and scope['path'].startswith('/api/v1/'):
            neuf = chemin_v1(scope['path'])
            if neuf != scope['path']:
                scope = dict(scope, path=neuf, raw_path=neuf.encode())
        await self.app(scope, receive, send)


app.add_middleware(AliasV1)


@app.exception_handler(auth.Refus)
def _refus(request: Request, exc: auth.Refus):
    # messages communs des appliances : texte français + clé de traduction (socle-appliances-acces-admin § 4)
    return JSONResponse({'detail': exc.detail, 'key': exc.key}, status_code=exc.status_code)


def ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def actor(u: User) -> str:
    return f'{u.name} ({u.role})'


CSP = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; {fa}; base-uri 'none'"


@app.middleware('http')
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Referrer-Policy'] = 'same-origin'
    resp.headers['Strict-Transport-Security'] = 'max-age=31536000'
    # intégration vCenter (réglage admin, désactivé par défaut) : seules les pages de l'interface (« / » et
    # /static/) peuvent s'afficher dans un cadre des vCenter enregistrés ; l'API et le reste gardent DENY / 'none'
    origines = vsphere.origines_integration() if vsphere.page_integrable(request.url.path) else []
    if origines:
        resp.headers['Content-Security-Policy'] = CSP.format(fa=vsphere.frame_ancestors(origines))
    else:
        resp.headers['X-Frame-Options'] = 'DENY'
        resp.headers['Content-Security-Policy'] = CSP.format(fa="frame-ancestors 'none'")
    if request.url.path.startswith('/api/'):
        resp.headers['Cache-Control'] = 'no-store'
    return resp


@app.on_event('startup')
def _startup():
    db.conn()
    updates.scheduler()


# ============================================================================================== pages
def _empreinte_static() -> str:
    m = 0
    for racine, _d, fichiers in os.walk(STATIC):
        for f in fichiers:
            try:
                m = max(m, os.stat(os.path.join(racine, f)).st_mtime_ns)
            except OSError:
                pass
    return format(m // 1_000_000_000, 'x')


@app.get('/', include_in_schema=False)
def index():
    # « {{v}} » → version : les fichiers statiques changent d'URL à chaque version (pas de vieux JS en cache après MAJ)
    # + empreinte des dates des fichiers statiques : un fichier modifié sans changer de version (correctif copié en direct)
    # change aussi d'URL, le navigateur ne garde pas l'ancien en cache (2026-12-20 : schéma HA resté sur l'ancien
    # ha.js du cache, « 01a actif » alors que 01b l'était)
    with open(os.path.join(STATIC, 'index.html'), encoding='utf-8') as f:
        html = f.read().replace('{{v}}', __version__ + '-' + _empreinte_static())
    return Response(html, media_type='text/html; charset=utf-8', headers={'Cache-Control': 'no-store'})


@app.get('/api/health')
def health():
    try:
        agent.call('ping', timeout=5)
        a = 'ok'
    except agent.AgentError:
        a = 'injoignable'
    return {'version': __version__, 'agent': a}


# ============================================================================================== premier démarrage
_setup: dict[str, dict] = {}


@app.get('/api/setup/status')
def setup_status():
    besoin = not db.q('SELECT 1 FROM local_admin LIMIT 1')
    pending = db.get_setting('pending-admin') if besoin else None
    return {'needs_enrollment': besoin, 'hostname': socket.gethostname(), 'oidc': auth.oidc_cfg()['enabled'],
            # compte admin défini par le fichier de configuration (1.7.0) : identifiant + mot de passe du fichier au
            # lieu du code d'enrôlement, puis enrôlement du TOTP
            'pending_admin': (pending or {}).get('username')}


@app.post('/api/setup/start')
def setup_start(request: Request, body: dict = Body(...)):
    auth.throttle(ip(request))
    if db.q('SELECT 1 FROM local_admin LIMIT 1'):
        raise auth.Refus(409, 'enrol.deja_fait')
    pending = db.get_setting('pending-admin')
    if pending and body.get('username') is not None:
        # compte défini par le fichier de configuration : ses identifiant et mot de passe remplacent le code
        if str(body.get('username')) != pending['username'] or \
                not auth.check_password(str(body.get('password', '')), pending['pw_hash']):
            auth.fail(ip(request))
            db.audit('?', ip(request), 'setup.start', pending['username'], result='mot de passe refusé')
            raise HTTPException(401, 'identifiant ou mot de passe du fichier de configuration incorrect')
        tok = secrets.token_urlsafe(24)
        sec = auth.totp_new()
        _setup[tok] = {'totp': sec, 'exp': time.time() + 900, 'pending': pending}
        uri = auth.otpauth_uri(sec, pending['username'], socket.gethostname())
        return {'setup_token': tok, 'totp_secret': sec, 'otpauth_uri': uri, 'qr_svg': auth.qr_svg(uri),
                'username': pending['username'], 'pending': True}
    code = db.read_secret('enroll-code')
    given = str(body.get('code', '')).strip().upper()
    if not code or not secrets.compare_digest(code, given):
        auth.fail(ip(request))
        db.audit('?', ip(request), 'setup.start', '', result='code refusé')
        raise auth.Refus(401, 'enrol.code_faux')
    tok = secrets.token_urlsafe(24)
    sec = auth.totp_new()
    _setup[tok] = {'totp': sec, 'exp': time.time() + 900}
    uri = auth.otpauth_uri(sec, 'kstore-admin', socket.gethostname())
    return {'setup_token': tok, 'totp_secret': sec, 'otpauth_uri': uri, 'qr_svg': auth.qr_svg(uri)}


@app.post('/api/setup/finish')
def setup_finish(request: Request, response: Response, body: dict = Body(...)):
    """Contrat d'avant 1.7.5 (assistant 1.7.4, plugin kstore-vcenter) : création du compte en un appel."""
    s = _setup.get(str(body.get('setup_token', '')))
    if not s or s['exp'] < time.time():
        raise auth.Refus(400, 'enrol.expire')
    pending = s.get('pending')
    pw = None
    if pending:
        user, pw_hash = pending['username'], pending['pw_hash']
    else:
        user = str(body.get('username', 'kstore-admin'))
        pw = str(body.get('password', ''))
        _verifier_compte(user, pw)
        pw_hash = auth.hash_password(pw)
    # double authentification facultative (1.7.4) : « totp_enabled » false = compte sans TOTP (défaut true : contrat
    # de l'API d'avant 1.7.4 inchangé)
    avec_totp = body.get('totp_enabled', True) is not False
    if avec_totp and not auth.totp_check(s['totp'], str(body.get('totp', '')), user + ':setup'):
        raise auth.Refus(400, 'auth.totp_faux')
    _creer_admin(request, response, user, pw_hash, s['totp'] if avec_totp else None, pw,
                 'fichier de configuration' if pending else 'assistant')
    return {'ok': True}


def _verifier_compte(user: str, pw: str, pw2: str | None = None):
    if not re.fullmatch(auth.IDENTIFIANT, user):
        raise auth.Refus(400, 'compte.identifiant')
    if len(pw) < 12:
        raise auth.Refus(400, 'compte.mdp_court')
    if len(pw) > 128 or any(c in pw for c in ':\n\r'):
        raise HTTPException(400, 'mot de passe : 128 caractères au plus, sans « : » ni retour à la ligne')
    if pw2 is not None and pw != pw2:
        raise auth.Refus(400, 'compte.mdp_differents')


def console_compte(pw: str | None, qui: str) -> str:
    """Compte console kstore-ops (1.7.5) : même mot de passe que le compte administrateur créé par l'assistant web ou
    changé dans « Mon compte », bannière réécrite (le code d'enrôlement disparaît) ; opération du moteur root."""
    try:
        r = agent.call('console.account', {'password': pw}, actor=qui, timeout=30)
        return str((r or {}).get('detail') or 'compte console mis à jour')
    except agent.AgentError as e:
        return f'compte console inchangé ({e})'


def _creer_admin(request: Request, response: Response, user: str, pw_hash: str, totp_secret: str | None,
                 pw: str | None, origine: str) -> User:
    if db.q('SELECT 1 FROM local_admin LIMIT 1'):
        raise auth.Refus(409, 'enrol.deja_fait')
    if totp_secret:
        db.write_secret(f'totp-{user}', totp_secret)
    auth.marquer_sans_totp(user, not totp_secret)
    db.x('INSERT INTO local_admin(username, pw_hash, created) VALUES(?,?,?)', (user, pw_hash, int(time.time())))
    db.delete_secret('enroll-code')
    db.x("DELETE FROM setting WHERE key='pending-admin'")
    _setup.clear()
    console = console_compte(pw, user) if pw else 'compte console inchangé (mot de passe du fichier ou de l\'OVF)'
    db.audit(user, ip(request), 'setup.finish', user, {'compte': 'admin local de secours', 'origine': origine,
                                                      'double authentification': bool(totp_secret),
                                                      'console': console})
    u = User(sub=f'local:{user}', name=user, role='admin', source='local', auth_time=int(time.time()))
    auth.set_session(response, u)
    return u


# ---------------------------------------------------------------------------------------------- assistant commun (1.7.5)
# API commune du premier démarrage (docs/socle-administration-applis.md § 2.3 du workspace) : étapes Code
# d'enrôlement → Compte administrateur → Double authentification → Machine → Accès centralisé → Terminé.
ETAPES = ('code', 'account', 'totp', 'machine', 'access', 'done')


def _session_setup(body: dict) -> dict:
    s = _setup.get(str(body.get('session') or body.get('setup_token') or ''))
    if not s or s['exp'] < time.time():
        raise auth.Refus(400, 'enrol.expire')
    return s


@app.get('/api/v1/setup/status')
def setup_status_v1():
    besoin = not db.q('SELECT 1 FROM local_admin LIMIT 1')
    pending = (db.get_setting('pending-admin') or {}) if besoin else {}
    etapes = [e for e in ETAPES if not (e == 'code' and (pending or not besoin))]
    return {'needs_enrollment': besoin, 'hostname': socket.gethostname(),
            'admin_user': pending.get('username') or 'kstore-admin', 'totp_default': True, 'local': True,
            'pending_admin': pending.get('username'), 'oidc': auth.oidc_cfg()['enabled'], 'ad': auth.ad_cfg()['enabled'],
            'steps': etapes}


@app.post('/api/v1/setup/start')
def setup_start_v1(request: Request, body: dict = Body(...)):
    auth.throttle(ip(request))
    if db.q('SELECT 1 FROM local_admin LIMIT 1'):
        raise auth.Refus(409, 'enrol.deja_fait')
    code = db.read_secret('enroll-code')
    if not code or not secrets.compare_digest(code, str(body.get('code', '')).strip().upper()):
        auth.fail(ip(request))
        db.audit('?', ip(request), 'setup.start', '', result='code refusé')
        raise auth.Refus(401, 'enrol.code_faux')
    tok = secrets.token_urlsafe(24)
    _setup[tok] = {'exp': time.time() + 900}
    return {'session': tok}


@app.post('/api/v1/setup/account')
def setup_account_v1(request: Request, response: Response, body: dict = Body(...)):
    """Compte administrateur. Sans double authentification : compte créé tout de suite (session ouverte). Avec :
    secret TOTP tiré pour cet identifiant, QR code renvoyé ; compte créé par /setup/totp. Compte préparé par le fichier
    de configuration ou l'OVF (« pending-admin ») : son identifiant et son mot de passe remplacent le code."""
    if db.q('SELECT 1 FROM local_admin LIMIT 1'):
        raise auth.Refus(409, 'enrol.deja_fait')
    pending = db.get_setting('pending-admin')
    user = str(body.get('username', ''))
    pw = str(body.get('password', ''))
    if pending:
        auth.throttle(ip(request))
        if user != pending['username'] or not auth.check_password(pw, pending['pw_hash']):
            auth.fail(ip(request))
            db.audit('?', ip(request), 'setup.start', pending['username'], result='mot de passe refusé')
            raise auth.Refus(401, 'auth.refus')
        tok = secrets.token_urlsafe(24)
        s = _setup[tok] = {'exp': time.time() + 900, 'pending': pending}
        s.update(user=user, pw_hash=pending['pw_hash'], pw=pw)
        avec = True                  # compte préparé = double authentification demandée (admin_totp / fichier)
    else:
        s = _session_setup(body)
        tok = str(body.get('session') or body.get('setup_token'))
        _verifier_compte(user, pw, str(body['password2']) if 'password2' in body else None)
        s.update(user=user, pw_hash=auth.hash_password(pw), pw=pw)
        avec = body.get('totp', True) is not False
    if not avec:
        _creer_admin(request, response, user, s['pw_hash'], None, pw, 'assistant')
        return {'session': tok, 'created': True, 'totp': False}
    s['totp'] = auth.totp_new()
    uri = auth.otpauth_uri(s['totp'], user, socket.gethostname())
    return {'session': tok, 'created': False, 'totp': True, 'username': user, 'totp_secret': s['totp'],
            'otpauth': uri, 'otpauth_uri': uri, 'qr_svg': auth.qr_svg(uri)}


@app.post('/api/v1/setup/totp')
def setup_totp_v1(request: Request, response: Response, body: dict = Body(...)):
    s = _session_setup(body)
    if not s.get('totp') or not s.get('user'):
        raise auth.Refus(400, 'enrol.expire')
    if not auth.totp_check(s['totp'], str(body.get('code', '')), s['user'] + ':setup'):
        raise auth.Refus(400, 'auth.totp_faux')
    _creer_admin(request, response, s['user'], s['pw_hash'], s['totp'], s.get('pw'),
                 'fichier de configuration' if s.get('pending') else 'assistant')
    return {'ok': True}


@app.put('/api/v1/setup/machine')
def setup_machine_v1(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    return host_set(request, body, u)


@app.put('/api/v1/setup/access')
def setup_access_v1(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    r = {}
    if isinstance(body.get('oidc'), dict):
        r['oidc'] = access_oidc(request, body['oidc'], u)
    if isinstance(body.get('ad'), dict):
        r['ad'] = access_ad(request, body['ad'], u)
    return {'ok': True, **r}


@app.post('/api/v1/setup/finish')
def setup_finish_v1(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Fin de l'assistant (session déjà ouverte à la création du compte) : récapitulatif de l'étape « Terminé »."""
    totp = not (u.source == 'local' and auth.sans_totp(u.name))
    db.audit(actor(u), ip(request), 'setup.done', u.name, {'double authentification': totp})
    return {'ok': True, 'hostname': socket.gethostname(), 'user': u.name, 'totp': totp,
            'oidc': auth.oidc_cfg()['enabled'], 'ad': auth.ad_cfg()['enabled'],
            'recovery': 'console : kstore-ops, puis sudo kstore-ctl reset-admin'}


# ============================================================================================== connexion
@app.post('/api/login/local')
def login_local(request: Request, response: Response, body: dict = Body(...)):
    u = auth.local_login(str(body.get('username', '')), str(body.get('password', '')), str(body.get('totp', '')),
                         ip(request))
    auth.set_session(response, u)
    return {'ok': True}


@app.get('/auth/login', include_in_schema=False)
def login_oidc(request: Request, next: str = '/', reauth: int = 0):
    return RedirectResponse(auth.authorize_url(request, next, bool(reauth)), status_code=302)


@app.get('/auth/callback', include_in_schema=False)
def oidc_cb(request: Request, code: str = '', state: str = '', error: str = ''):
    if error:
        return RedirectResponse('/#/login?erreur=' + re.sub(r'[^a-z_]', '', error), status_code=302)
    try:
        u, nxt = auth.oidc_callback(request, code, state)
    except HTTPException as e:
        return RedirectResponse('/#/login?erreur=' + re.sub(r'[^a-z]', '', 'oidc') + '&detail=' +
                                re.sub(r'[^\w àâçéèêëîïôûùüÿ().,:-]', '', str(e.detail))[:200], status_code=302)
    resp = RedirectResponse(nxt if nxt.startswith('/') else '/', status_code=302)
    auth.set_session(resp, u)
    return resp


@app.post('/api/logout')
def logout(request: Request, response: Response, u: User = Depends(auth.current)):
    db.audit(actor(u), ip(request), 'logout', u.name)
    auth.clear_session(response)
    return {'redirect': auth.logout_url(request) if u.source == 'oidc' else '/'}


@app.get('/api/me')
def me(u: User = Depends(auth.current)):
    from .. import qnap
    # menu « Matériel » : seulement sur un QNAP reconnu (DMI, lisible sans privilège)
    # totp : false pour un compte local sans double authentification et pour un compte Active Directory (la
    # ré-authentification demande alors le mot de passe du compte au lieu du code TOTP)
    return {**u.as_dict(), 'materiel': qnap.dmi_qnap(), 'lang': db.get_setting(_cle_langue(u)),
            'totp': u.source not in ('ad',) and not (u.source == 'local' and auth.sans_totp(u.name)),
            'method': u.source, 'method_label': auth.METHODES.get(u.source, u.source)}


# ---------------------------------------------------------------------------------------------- Mon compte (1.7.5)
# Menu utilisateur → Mon compte : identifiant, rôle, méthode de connexion ; pour un compte local, changer le mot de
# passe, activer / désactiver la double authentification (socle-administration-applis § 3.2 et § 3.4).
_totp_en_cours: dict[str, tuple[str, float]] = {}


def _compte_local(u: User) -> dict:
    if u.source != 'local':
        raise HTTPException(400, 'compte géré par ' + auth.METHODES.get(u.source, u.source) + ' : rien à changer ici')
    r = db.q('SELECT username, created, last_login, pw_hash FROM local_admin WHERE username=?', (u.name,))
    if not r:
        raise HTTPException(401, 'compte local supprimé')
    return r[0]


@app.get('/api/v1/me')
def me_v1(u: User = Depends(auth.current)):
    r = me(u)
    if u.source == 'local':
        c = db.q('SELECT created, last_login FROM local_admin WHERE username=?', (u.name,))
        r.update(created=(c[0]['created'] if c else None), last_login=(c[0]['last_login'] if c else None))
    return r


@app.post('/api/v1/me/password')
def me_password(request: Request, body: dict = Body(...), u: User = Depends(auth.current)):
    c = _compte_local(u)
    auth.throttle(ip(request))
    if not auth.check_password(str(body.get('current', '')), c['pw_hash']):
        auth.fail(ip(request))
        db.audit(actor(u), ip(request), 'account.password', u.name, result='refusé')
        raise auth.Refus(401, 'compte.mdp_actuel')
    pw = str(body.get('password', ''))
    _verifier_compte(u.name, pw, str(body['password2']) if 'password2' in body else None)
    db.x('UPDATE local_admin SET pw_hash=? WHERE username=?', (auth.hash_password(pw), u.name))
    console = console_compte(pw, actor(u))
    db.audit(actor(u), ip(request), 'account.password', u.name, {'console': console})
    return {'ok': True, 'key': 'compte.mdp_change', 'detail': auth.MESSAGES['compte.mdp_change'], 'console': console}


@app.post('/api/v1/me/totp/start')
def me_totp_start(u: User = Depends(auth.current)):
    _compte_local(u)
    sec = auth.totp_new()
    _totp_en_cours[u.name] = (sec, time.time() + 900)
    uri = auth.otpauth_uri(sec, u.name, socket.gethostname())
    return {'totp_secret': sec, 'otpauth': uri, 'qr_svg': auth.qr_svg(uri)}


@app.post('/api/v1/me/totp/enable')
def me_totp_enable(request: Request, body: dict = Body(...), u: User = Depends(auth.current)):
    _compte_local(u)
    sec, exp = _totp_en_cours.get(u.name, ('', 0))
    if not sec or exp < time.time():
        raise auth.Refus(400, 'enrol.expire')
    if not auth.totp_check(sec, str(body.get('code', '')), u.name + ':enable'):
        raise auth.Refus(400, 'auth.totp_faux')
    auth.marquer_sans_totp(u.name, False)
    db.write_secret(f'totp-{u.name}', sec)
    _totp_en_cours.pop(u.name, None)
    db.audit(actor(u), ip(request), 'account.totp', u.name, {'double authentification': True})
    return {'ok': True, 'totp': True, 'key': 'totp.active', 'detail': auth.MESSAGES['totp.active']}


@app.post('/api/v1/me/totp/disable')
def me_totp_disable(request: Request, body: dict = Body(...), u: User = Depends(auth.current)):
    """Désactivation : code TOTP valide exigé (socle-appliances § 1.2)."""
    _compte_local(u)
    sec = db.read_secret(f'totp-{u.name}')
    if not sec or auth.sans_totp(u.name):
        raise HTTPException(400, 'double authentification déjà désactivée')
    if not auth.totp_check(sec, str(body.get('code', '')), u.name):
        raise auth.Refus(400, 'auth.totp_faux')
    auth.marquer_sans_totp(u.name, True)
    db.audit(actor(u), ip(request), 'account.totp', u.name, {'double authentification': False})
    return {'ok': True, 'totp': False, 'key': 'totp.desactive', 'detail': auth.MESSAGES['totp.desactive']}


@app.get('/api/v1/auth/methods')
def auth_methods():
    """Méthodes proposées par l'écran de connexion (sans session)."""
    return {'local': True, 'oidc': auth.oidc_cfg()['enabled'], 'ad': auth.ad_cfg()['enabled']}


@app.get('/api/about')
def about(u: User | None = Depends(auth.optional)):
    """À propos (page #/about, accessible sans session, 1.7.5) : version, auteurs, licence, dépôt et archive source
    (AGPL § 13). Avec une session : aussi la source des mises à jour configurée et la dernière vérification (sans
    session, le dépôt public seulement : l'adresse d'une source interne n'est pas divulguée)."""
    c = updates.cfg()
    github = 'https://github.com/' + (c.get('github_repo') or updates.GITHUB_REPO)
    gitlab = (c.get('gitlab_url') or '').rstrip('/') + '/' + (c.get('project') or '')
    base = {'name': 'kstore', 'version': __version__, 'authors': 'Gregory Roche et Claude Code',
            'base': 'Debian 13 « trixie »', 'license': 'AGPL-3.0-or-later', 'session': bool(u),
            'source_archive': f'https://github.com/gregoryrochevirt/kstore/archive/refs/tags/v{__version__}.tar.gz'}
    if not u:
        return {**base, 'repository': 'https://github.com/' + updates.GITHUB_REPO,
                'license_url': 'https://github.com/' + updates.GITHUB_REPO + '/blob/main/LICENSE'}
    url = {'github': github, 'gitlab': gitlab, 'http': c.get('http_url') or ''}.get(c['source'], '')
    return {**base, 'repository': gitlab if c['source'] == 'gitlab' else github,
            'update_source': {'source': c['source'], 'url': url}, 'last_check': updates.last_check(),
            'license_url': licence_url(c)}


LICENCE_GNU = 'https://www.gnu.org/licenses/agpl-3.0.html'


def licence_url(c: dict) -> str:
    """Lien « Licence » de l'À propos (1.7.3) : le fichier LICENSE du dépôt d'où viennent les mises à jour (GitHub ou
    GitLab, branche main) ; texte de la licence sur gnu.org pour une source HTTP ou un fichier déposé."""
    if c.get('source') == 'github':
        return 'https://github.com/' + (c.get('github_repo') or updates.GITHUB_REPO) + '/blob/main/LICENSE'
    if c.get('source') == 'gitlab' and c.get('gitlab_url') and c.get('project'):
        return c['gitlab_url'].rstrip('/') + '/' + c['project'].strip('/') + '/-/blob/main/LICENSE'
    return LICENCE_GNU


def _cle_langue(u: User) -> str:
    # langue de l'interface, par utilisateur (2026-12-20) : réglage « lang:<source>:<sub> » de la base
    return f'lang:{u.source}:{u.sub}'


@app.put('/api/me/lang')
def me_lang(body: dict = Body(...), u: User = Depends(auth.current)):
    lang = body.get('lang')
    if lang not in ('fr', 'en'):
        raise HTTPException(400, 'langue inconnue (fr ou en)')
    db.set_setting(_cle_langue(u), lang)
    return {'lang': lang}


# ============================================================================================== état / plan / apply
def _current_desired() -> dict:
    if os.path.exists('/etc/kstore/ha.json'):
        # haute disponibilité : l'état appliqué du moteur fait foi (recopié du nœud actif, il peut être plus récent
        # que les révisions enregistrées sur ce nœud)
        return agent.http('applied')
    r = db.latest_revision('applied')
    if r:
        return json.loads(r['desired'])
    return agent.http('applied')


def _validate(d) -> DesiredState:
    try:
        return DesiredState.model_validate(d)
    except ValidationError as e:
        raise HTTPException(400, '; '.join(f"{'.'.join(str(x) for x in er['loc'])} : {er['msg']}"
                                           for er in e.errors()[:6]))


def _check_operator(u: User, new: DesiredState):
    if u.can('admin'):
        return
    cur = DesiredState.model_validate(_current_desired()).model_dump()
    nd = new.model_dump()
    for k in nd:
        if k not in OPERATOR_SECTIONS and nd[k] != cur.get(k):
            raise HTTPException(403, f'le rôle Opérateur ne peut pas modifier « {k} »')


def _revisions_maintenance(ops: list | None = None):
    """Assistants de disques (remplacement, agrandissement) : chaque changement de l'état appliqué fait par le moteur
    (nouveau disque dans la liste d'un RAID / pool, volume étendu) devient une révision, une seule fois."""
    try:
        ops = ops if ops is not None else agent.call('storage.maintenance', timeout=10)['ops']
    except agent.AgentError:
        return
    faites = db.get_setting('maintenance-revisions', []) or []
    for op in sorted(ops, key=lambda o: o['created']):
        cle = f"{op['id']}:{op.get('desired_changes', 0)}"
        if not op.get('desired_changes') or cle in faites:
            continue
        d = agent.call('applied', timeout=10)
        quoi = {'replace': 'remplacement de disque', 'expand': 'agrandissement'}.get(op['type'], op['type'])
        rid = db.add_revision(f"assistant ({op['actor']})", f"{quoi} sur {op['target']}", d, {},
                              {'result': 'applied', 'maintenance': op['id']}, 'applied')
        db.audit(op['actor'], '-', 'storage.revision', f'révision {rid}', {'assistant': op['id'], 'cible': op['target']})
        faites = (faites + [cle])[-200:]
        db.set_setting('maintenance-revisions', faites)


@app.get('/api/state')
def get_state(u: User = Depends(need('reader'))):
    _revisions_maintenance()
    return {'desired': _current_desired(), 'revision': (db.latest_revision('applied') or {}).get('id')}


@app.post('/api/plan')
def post_plan(body: dict = Body(...), u: User = Depends(need('operator'))):
    d = _validate(body.get('desired'))
    _check_operator(u, d)
    return agent.http('plan', {'desired': d.model_dump(), 'secrets': body.get('secrets') or {}}, actor(u),
                      timeout=300)


@app.post('/api/apply')
def post_apply(request: Request, body: dict = Body(...), u: User = Depends(need('operator'))):
    d = _validate(body.get('desired'))
    _check_operator(u, d)
    confirm = [str(x) for x in body.get('confirm') or []][:100]
    if confirm:
        auth.require_reauth(u, body.get('totp'))
    reason = str(body.get('reason', ''))[:200]
    sec = body.get('secrets') or {}
    plan_preview = body.get('plan') or {}
    a = actor(u)

    def fn(log):
        return agent.call('apply', {'desired': d.model_dump(), 'hash': str(body.get('hash', '')), 'confirm': confirm,
                                    'secrets': sec}, a, on_log=log, timeout=7200)

    def done(j):
        res = j['result'] or {}
        status = 'applied' if j['state'] == 'done' else j['state']
        rid = db.add_revision(a, reason, d.model_dump(), plan_preview, res, status)
        db.audit(a, ip(request), 'apply', f'révision {rid}', {'reason': reason, 'units': [x.get('title') for x in
                                                                                     plan_preview.get('units', [])],
                                                               'result': res.get('result') or res.get('error')},
                 result=status)
    return {'job': agent.job('apply', a, fn, done)}


@app.get('/api/jobs/{jid}')
def get_job(jid: str, u: User = Depends(need('reader'))):
    j = agent.get_job(jid)
    if not j:
        raise HTTPException(404, 'tâche inconnue')
    return j


@app.get('/api/revisions')
def revisions(u: User = Depends(need('reader')), limit: int = Query(50, le=500)):
    return db.q('SELECT id, ts, actor, reason, status, result FROM revision ORDER BY id DESC LIMIT ?', (limit,))


@app.get('/api/revisions/{rid}')
def revision(rid: int, u: User = Depends(need('reader'))):
    r = db.q('SELECT * FROM revision WHERE id=?', (rid,))
    if not r:
        raise HTTPException(404, 'révision inconnue')
    return {**r[0], 'desired': json.loads(r[0]['desired']), 'plan': json.loads(r[0]['plan']),
            'result': json.loads(r[0]['result'])}


@app.get('/api/drift')
def drift(u: User = Depends(need('reader'))):
    return agent.http('drift', timeout=300)


@app.get('/api/observe')
def observe(u: User = Depends(need('reader'))):
    return agent.http('observe', timeout=120)


@app.get('/api/summary')
def summary(u: User = Depends(need('reader'))):
    obs = agent.http('observe', timeout=120)
    host = agent.http('host.info')
    try:
        smb = agent.call('smb.status')
    except agent.AgentError:
        smb = {}
    return {'observe': obs, 'host': host, 'smb_sessions': len((smb or {}).get('sessions', {}) or {}),
            'nfs_clients': agent.call('nfs.clients'), 'directory': agent.call('ad.status'),
            'updates': updates.last_check(),
            'revision': {k: v for k, v in (db.latest_revision('applied') or {}).items() if k != 'desired' and k != 'plan'},
            'activity': db.q('SELECT ts, actor, op, object, result FROM audit_event ORDER BY id DESC LIMIT 12'),
            'version': __version__}


_smart_cache: dict[str, tuple[float, dict]] = {}
SMART_TTL = 300   # s : smartctl n'est pas relancé à chaque affichage du tableau de bord


def _smart_physiques(disks: list) -> dict:
    out = {}
    for d in disks:
        if d.get('virtual') or d.get('media') == 'sd' or not d.get('path'):
            continue
        t, v = _smart_cache.get(d['path'], (0.0, {}))
        if time.time() - t > SMART_TTL:
            try:
                v = agent.call('smart', {'path': d['path']}, timeout=60)
            except agent.AgentError as e:
                v = {'error': str(e)}
            _smart_cache[d['path']] = (time.time(), v)
        out[d['path']] = v
    return out


@app.get('/api/dashboard')
def dashboard_get(u: User = Depends(need('reader'))):
    """Synthèse du tableau de bord (lecture seule) : voir kstore/api/dashboard.py."""
    obs = agent.http('observe', timeout=120)
    disks = agent.http('disks')
    try:
        smb = agent.call('smb.status')
    except agent.AgentError:
        smb = {}
    try:
        iscsi = agent.call('iscsi.observe')
    except agent.AgentError:
        iscsi = {}
    try:
        ha_st = agent.http('ha.status')
    except agent.AgentError:
        ha_st = {}
    try:
        agg = agent.call('agg.status', timeout=60)
    except agent.AgentError:
        agg = {}
    rev = db.latest_revision('applied') or {}
    return dashboard.digest(
        obs=obs, disks=disks, smart=_smart_physiques(disks), desired=_current_desired(), host=agent.http('host.info'),
        network=agent.http('net.observe'), updates=updates.last_check(), directory=agent.call('ad.status'),
        sessions={'smb': smb or {}, 'nfs': agent.call('nfs.clients'), 'iscsi': iscsi},
        activity=db.q('SELECT ts, actor, op, object, result FROM audit_event ORDER BY id DESC LIMIT 8'),
        revision={k: rev.get(k) for k in ('id', 'ts', 'actor', 'reason', 'status')} if rev else None,
        version=__version__, ha=ha_st, agregat=agg)


# ============================================================================================== disques / snapshots
@app.get('/api/disks')
def disks(u: User = Depends(need('reader'))):
    return agent.http('disks')


@app.get('/api/disks/smart')
def smart(path: str, u: User = Depends(need('reader'))):
    return agent.http('smart', {'path': path})


@app.post('/api/disks/rescan')
def rescan(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('rescan', actor=actor(u))
    db.audit(actor(u), ip(request), 'disks.rescan', ','.join(r))
    return r


@app.post('/api/disks/wipe')
def wipe(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    byid = str(body.get('byid', ''))
    if body.get('confirm') != byid.rsplit('/', 1)[-1]:
        raise HTTPException(400, 'confirmation : saisir le nom by-id du disque')
    auth.require_reauth(u, body.get('totp'))
    agent.http('wipe', {'byid': byid}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'disks.wipe', byid)
    return {'ok': True}


# ---------------------------------------------------------------------------------------------- haute disponibilité
HA_CTL = '/run/kstore-ha/ctl.sock'


def _ha_ctl(op: str, args: dict | None = None, timeout: int = 300):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(HA_CTL)
        s.sendall((json.dumps({'op': op, 'args': args or {}}) + '\n').encode())
        m = json.loads(s.makefile('rb').readline())
    except OSError as e:
        raise HTTPException(503, f'démon kstore-ha injoignable : {e}')
    finally:
        s.close()
    if not m.get('ok'):
        raise HTTPException(400, m.get('error') or 'refusé')
    return m['result']


@app.get('/api/ha')
def ha_get(u: User = Depends(need('reader'))):
    st = agent.http('ha.status')
    if not st.get('enabled'):
        return {'agent': st, 'daemon': None}
    try:
        d = _ha_ctl('status', timeout=10)
    except HTTPException as e:
        d = {'error': e.detail}
    return {'agent': st, 'daemon': d}


@app.get('/api/ha/jeton')
def ha_jeton(request: Request, u: User = Depends(need('admin'))):
    db.audit(actor(u), ip(request), 'ha.jeton', '')
    return {'jeton': agent.http('ha.jeton')}


@app.post('/api/ha/setup')
def ha_setup(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    auth.require_reauth(u, body.get('totp'))
    params = body.get('params') or {}
    if not isinstance(params, dict):
        raise HTTPException(400, 'paramètres attendus')
    confirm = [str(x) for x in body.get('confirm') or []][:5]
    a = actor(u)

    def fn(log):
        return agent.call('ha.setup', {'params': params, 'confirm': confirm}, a, on_log=log, timeout=3600)

    def done(j):
        db.audit(a, ip(request), 'ha.setup', str(params.get('mode')), {k: v for k, v in params.items() if k != 'jeton'},
                 result=j['state'])
    return {'job': agent.job('ha.setup', a, fn, done)}


@app.post('/api/ha/actif-actif')
def ha_actif_actif(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Cluster actif / passif → actif / actif (2e disque effacé, adresse IP B, témoin) ; à faire sur les deux nœuds."""
    auth.require_reauth(u, body.get('totp'))
    params = body.get('params') or {}
    if not isinstance(params, dict):
        raise HTTPException(400, 'paramètres attendus')
    confirm = [str(x) for x in body.get('confirm') or []][:5]
    a = actor(u)

    def fn(log):
        return agent.call('ha.actif_actif', {'params': params, 'confirm': confirm}, a, on_log=log, timeout=3600)

    def done(j):
        db.audit(a, ip(request), 'ha.actif_actif', '', params, result=j['state'])
    return {'job': agent.job('ha.actif_actif', a, fn, done)}


@app.post('/api/ha/temoin')
def ha_temoin(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Ce nœud devient le témoin d'un cluster actif / actif (jeton d'appairage du cluster)."""
    a = actor(u)
    try:
        r = agent.call('ha.temoin_setup', {'params': {'jeton': str(body.get('jeton') or '')[:8000]}}, a, timeout=120)
    except agent.AgentError as e:
        db.audit(a, ip(request), 'ha.temoin', '', result='error')
        raise HTTPException(400, str(e))
    db.audit(a, ip(request), 'ha.temoin', '')
    return r


@app.delete('/api/ha/temoin/{cluster}')
def ha_temoin_retirer(cluster: str, request: Request, u: User = Depends(need('admin'))):
    a = actor(u)
    try:
        r = agent.call('ha.temoin_retirer', {'cluster': cluster[:31]}, a, timeout=120)
    except agent.AgentError as e:
        raise HTTPException(400, str(e))
    db.audit(a, ip(request), 'ha.temoin.retirer', cluster)
    return r


@app.post('/api/ha/reseau')
def ha_reseau(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    params = body.get('params') or {}
    if not isinstance(params, dict):
        raise HTTPException(400, 'paramètres attendus')
    a = actor(u)
    try:
        r = agent.call('ha.reseau', {'params': params}, a, timeout=600)
    except agent.AgentError as e:
        db.audit(a, ip(request), 'ha.reseau', '', params, result='error')
        raise HTTPException(400, str(e))
    db.audit(a, ip(request), 'ha.reseau', '', params)
    return r


@app.post('/api/ha/remplacer')
def ha_remplacer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Retire un nœud du cluster et prépare son remplaçant (jeton rendu). Refusé si le nœud retiré répond encore et
    n'est pas en maintenance : on ne sort pas un nœud qui sert ou garde des données à jour."""
    auth.require_reauth(u, body.get('totp'))
    params = body.get('params') or {}
    if not isinstance(params, dict):
        raise HTTPException(400, 'paramètres attendus')
    d = _ha_ctl('status', timeout=10)
    if d.get('mode') == 'n3':
        old = str(params.get('old', ''))
        vivant, maint = (d.get('peers_alive') or {}).get(old), ((d.get('peers') or {}).get(old) or {}).get('maint')
    else:
        vivant, maint = d.get('peer_alive'), (d.get('peer') or {}).get('maint')
    if vivant and not maint:
        raise HTTPException(400, 'ce nœud répond et n\'est pas en maintenance : le mettre en maintenance (ou l\'éteindre '
                                 's\'il est perdu) avant de le retirer du cluster')
    a = actor(u)
    try:
        r = agent.call('ha.remplacer', {'params': params}, a, timeout=600)
    except agent.AgentError as e:
        db.audit(a, ip(request), 'ha.remplacer', str(params.get('old') or ''), params, result='error')
        raise HTTPException(400, str(e))
    db.audit(a, ip(request), 'ha.remplacer', str(r.get('remplace')), {'par': r.get('par')})
    return r


@app.post('/api/ha/noeud')
def ha_noeud(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Nœud en maintenance : mettre à jour (apt, tous les paquets), redémarrer ou éteindre. Refusé hors maintenance :
    ce nœud sert peut-être des données."""
    action = str(body.get('action', ''))
    if action not in ('update', 'reboot', 'poweroff'):
        raise HTTPException(400, 'action : update, reboot ou poweroff')
    st = agent.http('ha.status')
    if not st.get('enabled') or not st.get('maintenance'):
        raise HTTPException(400, 'réservé à un nœud du cluster en maintenance')
    a = actor(u)
    if action == 'update':
        jid = agent.job('updates.apply', a,
                        lambda log: (agent.call('updates.upgrade', {'packages': None}, a, on_log=log, timeout=7200),
                                     agent.call('updates.list', timeout=300))[1],
                        lambda j: db.audit(a, ip(request), 'ha.noeud.update', socket.gethostname(), result=j['state']))
        return {'job': jid}
    if body.get('confirm') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    auth.require_reauth(u, body.get('totp'))
    db.audit(a, ip(request), 'ha.noeud.' + action, socket.gethostname())
    agent.http(action, actor=a)
    return {'ok': True}


@app.get('/api/ha/drbd')
def ha_drbd(u: User = Depends(need('reader'))):
    return agent.http('ha.drbd')


@app.put('/api/ha/drbd')
def ha_drbd_set(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Réglages de performance de la réplication DRBD (persistants, recopiés sur le pair, appliqués à chaud)."""
    reg = body.get('reglages')
    if not isinstance(reg, dict):
        raise HTTPException(400, 'réglages attendus')
    r = agent.http('ha.drbd_set', {'reglages': reg}, actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'ha.drbd', '', r.get('reglages'))
    return r


@app.post('/api/ha/maintenance')
def ha_maintenance(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Entrée / sortie de maintenance : refus immédiat si impossible, sinon la procédure démarre dans le démon et ses
    étapes (bascule, réplication, lien HA / lien HA, synchro, activation) se suivent dans GET /api/ha (daemon.proc)."""
    on = bool(body.get('on'))
    r = _ha_ctl('maintenance', {'on': on}, timeout=60)
    db.audit(actor(u), ip(request), 'ha.maintenance', 'on' if on else 'off')
    return r


@app.post('/api/ha/arret')
def ha_arret(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Arrêt propre du cluster (dernier nœud en service, les autres en maintenance) : nom du cluster + TOTP."""
    st = agent.http('ha.status')
    if not st.get('enabled'):
        raise HTTPException(400, 'haute disponibilité non configurée')
    if body.get('confirm') != st.get('cluster'):
        raise HTTPException(400, 'confirmation : saisir le nom du cluster')
    auth.require_reauth(u, body.get('totp'))
    r = _ha_ctl('arret', timeout=60)
    db.audit(actor(u), ip(request), 'ha.arret', str(st.get('cluster')))
    return r


@app.post('/api/ha/switchover')
def ha_switchover(request: Request, u: User = Depends(need('admin'))):
    r = _ha_ctl('switchover', timeout=600)
    db.audit(actor(u), ip(request), 'ha.switchover', '')
    return r


@app.post('/api/ha/ack')
def ha_ack(request: Request, u: User = Depends(need('admin'))):
    r = _ha_ctl('ack', timeout=10)
    db.audit(actor(u), ip(request), 'ha.ack', '')
    return r


@app.post('/api/ha/force')
def ha_force(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    auth.require_reauth(u, body.get('totp'))
    r = _ha_ctl('force', timeout=900)
    db.audit(actor(u), ip(request), 'ha.force', '')
    return r


# ---------------------------------------------------------------------------------------------- agrégation de capacité
@app.get('/api/agregat')
def agregat_get(u: User = Depends(need('reader'))):
    """Tête : membres (sessions iSCSI, état, perte depuis) ; membre : cibles d'export vers une tête."""
    return agent.http('agg.status', timeout=60)


@app.post('/api/agregat/preparer')
def agregat_preparer(request: Request, u: User = Depends(need('admin'))):
    """Tête : nom d'initiateur iSCSI propre à ce nœud (à donner aux membres pour leur ACL)."""
    r = agent.http('agg.prepare', {}, actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'agregat.preparer', r.get('initiator', ''))
    return r


@app.post('/api/agregat/membres')
def agregat_membres(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Tête : connexion aux LUN des membres (jetons collés), usage « simple » ou « ha ». TOTP : une seule fois pour
    tous les jetons (un code TOTP ne sert qu'une fois)."""
    auth.require_reauth(u, body.get('totp'))
    jetons = body.get('jetons')
    use = str(body.get('usage', ''))
    if not isinstance(jetons, list) or not 1 <= len(jetons) <= 16 or not all(isinstance(j, str) and len(j) <= 4000
                                                                             for j in jetons):
        raise HTTPException(400, 'jetons : liste de 1 à 16 jetons membre')
    if use not in ('simple', 'ha'):
        raise HTTPException(400, 'usage : simple ou ha')
    a = actor(u)

    def fn(log):
        out, agr = [], None
        for j in jetons:
            r = agent.call('agg.member_add', {'jeton': j.strip(), 'usage': use}, a, on_log=log, timeout=600)
            out.append(r['member'])
            agr = r.get('agrandi') or agr        # agrégat déjà en HA : agrandissement à chaud du disque répliqué
        return {'members': out, 'agrandi': agr}

    def done(j):
        db.audit(a, ip(request), 'agregat.membres', use, {'members': [m.get('name') for m in
                                                                     ((j.get('result') or {}).get('members') or [])]},
                 result=j['state'])
    return {'job': agent.job('agg.member_add', a, fn, done)}


@app.post('/api/agregat/redimensionner')
def agregat_redimensionner(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Agrégat en HA : « drbdadm resize » une fois les deux copies agrandies (réplication reconnectée), pvresize sur
    l'actif. TOTP (ré-authentification) : opération sur le disque répliqué."""
    auth.require_reauth(u, body.get('totp'))
    r = agent.http('agg.resize', {}, actor(u))
    db.audit(actor(u), ip(request), 'agregat.redimensionner', str(r.get('drbd_apres')))
    return r


@app.post('/api/agregat/membres/retirer')
def agregat_retirer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    nom = str(body.get('name', ''))
    if body.get('confirm') != nom:
        raise HTTPException(400, 'confirmation : saisir le nom du membre')
    auth.require_reauth(u, body.get('totp'))
    r = agent.http('agg.member_remove', {'name': nom}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'agregat.retirer', nom)
    return r


@app.post('/api/agregat/jeton-membre')
def agregat_jeton_membre(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Membre : jeton à coller sur la tête. Il contient le secret CHAP de la cible : TOTP exigé, audit."""
    auth.require_reauth(u, body.get('totp'))
    iqn = str(body.get('iqn', ''))
    adr = body.get('address') or None
    r = agent.http('agg.member_token', {'iqn': iqn, 'address': str(adr) if adr else None}, actor(u))
    db.audit(actor(u), ip(request), 'agregat.jeton', iqn)
    return r


@app.get('/api/snapshots')
def snapshots(u: User = Depends(need('reader'))):
    return agent.http('snapshots')


@app.post('/api/snapshots')
def snapshot_create(request: Request, body: dict = Body(...), u: User = Depends(need('operator'))):
    r = agent.http('snapshot.create', {'volume': str(body.get('volume', ''))}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'snapshot.create', r)
    return {'id': r}


@app.post('/api/snapshots/delete')
def snapshot_delete(request: Request, body: dict = Body(...), u: User = Depends(need('operator'))):
    sid = str(body.get('id', ''))
    agent.http('snapshot.delete', {'id': sid}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'snapshot.delete', sid)
    return {'ok': True}


@app.post('/api/snapshots/rollback')
def snapshot_rollback(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    sid = str(body.get('id', ''))
    if body.get('confirm') != sid:
        raise HTTPException(400, 'confirmation : saisir l\'identifiant du snapshot')
    auth.require_reauth(u, body.get('totp'))
    agent.http('snapshot.rollback', {'id': sid}, actor(u), timeout=900)
    db.audit(actor(u), ip(request), 'snapshot.rollback', sid)
    return {'ok': True}


# ---------------------------------------------------------------------------------------------- stockage : assistants,
# tâches planifiées, santé (1.7.0)
@app.get('/api/storage/health')
def storage_health(u: User = Depends(need('reader'))):
    """État de santé du stockage (RAID, pools, tâches planifiées, assistants) : {ok, problems[], maintenance[]}."""
    return agent.http('storage.health', timeout=60)


@app.get('/api/storage/maintenance')
def storage_maintenance(u: User = Depends(need('reader'))):
    r = agent.http('storage.maintenance', timeout=30)
    _revisions_maintenance(r['ops'])
    return r


def _cible_confirmee(body: dict, u: User) -> tuple[str, str]:
    kind, name = str(body.get('kind', '')), str(body.get('name', ''))
    if kind not in ('md', 'zfs') or not re.fullmatch(r'[a-z][a-z0-9-]{0,30}', name):
        raise HTTPException(400, 'type (md ou zfs) et nom du RAID / pool requis')
    if body.get('confirm') != name:
        raise HTTPException(400, 'confirmation : saisir le nom du RAID ou du pool')
    auth.require_reauth(u, body.get('totp'))
    return kind, name


@app.post('/api/storage/replace')
def storage_replace(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    kind, name = _cible_confirmee(body, u)
    old, new = str(body.get('old', '')), str(body.get('new', ''))
    r = agent.http('storage.replace', {'kind': kind, 'name': name, 'old': old, 'new': new}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'storage.replace', name, {'ancien': old, 'nouveau': new, 'assistant': r['id']})
    return r


@app.post('/api/storage/expand')
def storage_expand(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    kind, name = _cible_confirmee(body, u)
    pairs = body.get('pairs') or []
    if not isinstance(pairs, list) or len(pairs) > 32:
        raise HTTPException(400, 'paires [ancien, nouveau] attendues')
    pairs = [[str(x) for x in p][:2] for p in pairs if isinstance(p, list)]
    ext = body.get('extend_volume') or None
    r = agent.http('storage.expand', {'kind': kind, 'name': name, 'pairs': pairs,
                                      'extend_volume': str(ext) if ext else None}, actor(u), timeout=300)
    db.audit(actor(u), ip(request), 'storage.expand', name, {'disques': pairs, 'volume': ext, 'assistant': r['id']})
    return r


@app.post('/api/storage/maintenance/{oid}/cancel')
def storage_cancel(oid: str, request: Request, u: User = Depends(need('admin'))):
    r = agent.http('storage.cancel', {'id': oid}, actor(u))
    db.audit(actor(u), ip(request), 'storage.cancel', r['target'], {'assistant': oid})
    return r


@app.post('/api/storage/maintenance/{oid}/ack')
def storage_ack(oid: str, request: Request, u: User = Depends(need('admin'))):
    r = agent.http('storage.ack', {'id': oid}, actor(u))
    db.audit(actor(u), ip(request), 'storage.ack', r['target'], {'assistant': oid})
    return r


@app.get('/api/storage/jobs')
def storage_jobs(u: User = Depends(need('reader'))):
    return agent.http('storage.jobs', timeout=30)


@app.post('/api/storage/jobs/{name}/run')
def storage_job_run(name: str, request: Request, u: User = Depends(need('admin'))):
    r = agent.http('job.run', {'name': name}, actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'storage.job.run', name, {'résultat': r['state'], 'détail': r['detail']},
             result=r['state'])
    return r


@app.get('/api/storage/user-quotas')
def storage_user_quotas(u: User = Depends(need('reader'))):
    return agent.http('storage.user_quotas', timeout=60)
# ---------------------------------------------------------------------------------------------- stockage objet S3
@app.get('/api/s3')
def s3_get(u: User = Depends(need('reader'))):
    return {'service': agent.http('s3.status'), 'tls': agent.http('tls.info')}


@app.post('/api/s3/keys')
def s3_key_new(request: Request, u: User = Depends(need('admin'))):
    """Nouvelle clé d'accès : le secret n'est renvoyé qu'une fois (stocké chiffré sur la machine)."""
    r = agent.http('s3.key_new', {}, actor(u))
    db.audit(actor(u), ip(request), 's3.key', r['access_key'])
    return r


# ---------------------------------------------------------------------------------------------- réplication
@app.get('/api/repl')
def repl_get(u: User = Depends(need('reader'))):
    return agent.http('repl.status', timeout=60)


@app.post('/api/repl/jeton')
def repl_jeton(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Cible : jeton d'appairage à usage unique (1 h) à coller sur le kstore source."""
    auth.require_reauth(u, body.get('totp'))
    r = agent.http('repl.jeton', {}, actor(u))
    db.audit(actor(u), ip(request), 'repl.jeton', '')
    return r


_APPAIRAGES: dict[str, list[float]] = {}


@app.post('/api/repl/appairer')
def repl_appairer(request: Request, body: dict = Body(...)):
    """Cible, sans session : une source présente le secret d'un jeton et sa clé publique (10 essais / min / adresse)."""
    a = ip(request)
    now = time.time()
    t = [x for x in _APPAIRAGES.get(a, []) if now - x < 60]
    if len(t) >= 10:
        raise HTTPException(429, 'trop de tentatives')
    _APPAIRAGES[a] = t + [now]
    autres = body.get('autres') or []
    if not isinstance(autres, list):
        raise HTTPException(400, 'adresses de la source : liste attendue')
    r = agent.http('repl.accepter', {'secret': str(body.get('secret', ''))[:64], 'source': str(body.get('source', ''))[:63],
                                     'key': str(body.get('key', ''))[:200], 'ip': a,
                                     'autres': [str(x)[:64] for x in autres[:8]]})
    db.audit(f'source {str(body.get("source", ""))[:63]}', a, 'repl.appairage', 'accepté')
    return r


def _https_epingle(adresse: str, empreinte: str, chemin: str, corps: dict, timeout: int = 20) -> dict:
    """POST JSON vers l'API d'un autre kstore ; le certificat présenté doit avoir l'empreinte SHA-256 du jeton
    (certificat autosigné : pas d'autorité, l'empreinte épinglée fait foi). Rien n'est envoyé avant ce contrôle."""
    import hashlib
    import http.client
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    c = http.client.HTTPSConnection(adresse, 443, timeout=timeout, context=ctx)
    try:
        c.connect()
        der = c.sock.getpeercert(binary_form=True)
        if not der or not secrets.compare_digest(hashlib.sha256(der).hexdigest(), empreinte):
            raise HTTPException(502, f'{adresse} : certificat différent de celui du jeton (empreinte)')
        c.request('POST', chemin, json.dumps(corps), {'Content-Type': 'application/json'})
        r = c.getresponse()
        data = r.read(65536)
        try:
            d = json.loads(data or b'null')
        except ValueError:
            d = None
        if r.status != 200:
            raise HTTPException(502, f'{adresse} : {(d or {}).get("detail") if isinstance(d, dict) else r.status}')
        return d
    except OSError as e:
        raise HTTPException(502, f'{adresse} injoignable : {e}')
    finally:
        c.close()


@app.post('/api/repl/cibles')
def repl_cible_ajout(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Source : appairage avec une cible à partir de son jeton (adresse du jeton ou adresse saisie)."""
    auth.require_reauth(u, body.get('totp'))
    nom = str(body.get('nom', ''))
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,30}', nom):
        raise HTTPException(400, 'nom de la cible : minuscules, chiffres, tirets')
    from ..agent.repl import lire_jeton
    from ..agent.plan import PlanError
    try:
        j = lire_jeton(str(body.get('jeton', '')))
    except PlanError as e:
        raise HTTPException(400, str(e))
    adresses = [str(body['adresse']).strip()] if body.get('adresse') else j['a']
    if not adresses:
        raise HTTPException(400, 'adresse de la cible : à saisir (le jeton n\'en contient pas)')
    cle = agent.http('repl.pubkey', {}, actor(u))
    # haute disponibilité (V1, 1.7.1) : la cible autorise aussi les autres nœuds du cluster (celui qui sert le volume
    # réplique, il change à une bascule)
    autres = agent.http('repl.adresses_source')
    erreurs = []
    for adr in adresses[:8]:
        try:
            r = _https_epingle(adr, j['f'], '/api/repl/appairer',
                               {'secret': j['s'], 'source': socket.gethostname(), 'key': cle, 'autres': autres})
        except HTTPException as e:
            erreurs.append(str(e.detail))
            continue
        c = agent.http('repl.cible_ajout', {'nom': nom, 'host': adr, 'port': j['p'], 'host_key': r['host_key'],
                                            'remote': r['name']}, actor(u))
        db.audit(actor(u), ip(request), 'repl.cible', nom, {'host': adr, 'remote': r['name']})
        return c
    raise HTTPException(502, 'appairage impossible : ' + ' ; '.join(erreurs))


@app.delete('/api/repl/cibles/{nom}')
def repl_cible_retirer(nom: str, request: Request, u: User = Depends(need('admin'))):
    r = agent.http('repl.cible_retirer', {'nom': nom}, actor(u))
    db.audit(actor(u), ip(request), 'repl.cible.retrait', nom)
    return r


@app.post('/api/repl/cibles/{nom}/test')
def repl_cible_test(nom: str, u: User = Depends(need('admin'))):
    return agent.http('repl.cible_test', {'nom': nom}, actor(u), timeout=60)


@app.post('/api/repl/sources/{nom}/retirer')
def repl_source_retirer(nom: str, request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    auth.require_reauth(u, body.get('totp'))
    r = agent.http('repl.source_retirer', {'nom': nom}, actor(u))
    db.audit(actor(u), ip(request), 'repl.source.retrait', nom)
    return r


@app.post('/api/repl/jobs/{job}/lancer')
def repl_lancer(job: str, request: Request, u: User = Depends(need('operator'))):
    r = agent.http('repl.lancer', {'job': job}, actor(u))
    db.audit(actor(u), ip(request), 'repl.lancer', job)
    return r


@app.get('/api/repl/jobs/{job}/versions')
def repl_versions(job: str, u: User = Depends(need('reader'))):
    return agent.http('repl.versions', {'job': job}, timeout=60)


@app.post('/api/repl/jobs/{job}/restaurer')
def repl_restaurer(job: str, request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Restauration depuis la cible : dans un nouveau dossier du volume, ou à la place de son contenu (« ecraser » :
    destructif, saisir le nom du volume)."""
    mode = str(body.get('mode', 'dossier'))
    version = str(body.get('version', ''))
    if mode == 'ecraser':
        vol = next((r['volume'] for r in DesiredState.model_validate(_current_desired()).model_dump()['replications']
                    if r['name'] == job), None)
        if not vol or body.get('confirm') != vol:
            raise HTTPException(400, 'confirmation : saisir le nom du volume')
    auth.require_reauth(u, body.get('totp'))
    r = agent.http('repl.restaurer', {'job': job, 'version': version, 'mode': mode}, actor(u))
    db.audit(actor(u), ip(request), 'repl.restaurer', job, {'version': version, 'mode': mode})
    return r


@app.post('/api/secrets/chap')
def chap(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    ref, val = str(body.get('ref', '')), str(body.get('value', ''))
    if not 12 <= len(val) <= 16 or not re.fullmatch(r'[\x21-\x7e]+', val):
        raise HTTPException(400, 'secret CHAP : 12 à 16 caractères imprimables (exigence iSCSI)')
    agent.http('secret.set', {'ref': ref, 'value': val}, actor(u))
    db.audit(actor(u), ip(request), 'secret.chap', ref)
    return {'ok': True}


@app.post('/api/users/{name}/password')
def user_password(name: str, request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    pw = str(body.get('password', ''))
    if len(pw) < 8:
        raise HTTPException(400, 'mot de passe : 8 caractères minimum')
    agent.http('user.password', {'name': name, 'password': pw}, actor(u))
    db.audit(actor(u), ip(request), 'user.password', name)
    return {'ok': True}


# ============================================================================================== annuaire
@app.get('/api/directory')
def directory(u: User = Depends(need('reader'))):
    return agent.http('ad.status')


@app.post('/api/directory/checks')
def directory_checks(body: dict = Body(...), u: User = Depends(need('admin'))):
    return agent.http('ad.checks', {'realm': str(body.get('realm', ''))}, actor(u), timeout=120)


@app.post('/api/directory/join')
def directory_join(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    args = {'realm': str(body.get('realm', '')), 'user': str(body.get('user', '')),
            'password': str(body.get('password', '')), 'ou': body.get('ou') or None}
    a = actor(u)
    jid = agent.job('ad.join', a, lambda log: agent.call('ad.join', args, a, on_log=log, timeout=600),
                    lambda j: db.audit(a, ip(request), 'ad.join', args['realm'], {'user': args['user']},
                                       result=j['state']))
    return {'job': jid}


@app.post('/api/directory/leave')
def directory_leave(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    auth.require_reauth(u, body.get('totp'))
    args = {'user': body.get('user') or None, 'password': body.get('password') or None}
    a = actor(u)
    jid = agent.job('ad.leave', a, lambda log: agent.call('ad.leave', args, a, on_log=log, timeout=600),
                    lambda j: db.audit(a, ip(request), 'ad.leave', '', result=j['state']))
    return {'job': jid}


@app.get('/api/principals')
def principals(q: str = '', u: User = Depends(need('reader'))):
    return agent.http('principals', {'prefix': q[:64]})


@app.get('/api/sessions')
def sessions(u: User = Depends(need('reader'))):
    return {'smb': agent.call('smb.status'), 'nfs': agent.call('nfs.clients'),
            'iscsi': agent.http('iscsi.observe')}


# ============================================================================================== réseau
@app.get('/api/network')
def network(u: User = Depends(need('reader'))):
    return agent.http('net.observe')


@app.post('/api/network/try')
def network_try(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    r = agent.http('net.try', {'config': body.get('config'), 'timeout': int(body.get('timeout', 120))}, actor(u),
                   timeout=180)
    db.audit(actor(u), ip(request), 'network.try', '', body.get('config'))
    return r


@app.post('/api/network/confirm')
def network_confirm(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('net.confirm', actor=actor(u))
    db.audit(actor(u), ip(request), 'network.confirm', '', r)
    return r


@app.post('/api/network/rollback')
def network_rollback(request: Request, u: User = Depends(need('admin'))):
    agent.http('net.rollback', actor=actor(u), timeout=180)
    db.audit(actor(u), ip(request), 'network.rollback', '')
    return {'ok': True}


# ============================================================================================== services / système
@app.get('/api/services')
def services(u: User = Depends(need('reader'))):
    return agent.http('services')


@app.post('/api/services/action')
def service_action(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    unit, act = str(body.get('unit', '')), str(body.get('action', ''))
    agent.http('service.action', {'unit': unit, 'action': act}, actor(u), timeout=180)
    db.audit(actor(u), ip(request), 'service.' + act, unit)
    return {'ok': True}


@app.get('/api/host')
def host(u: User = Depends(need('reader'))):
    return agent.http('host.info')


@app.put('/api/host')
def host_set(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    args = {k: body.get(k) for k in ('hostname', 'timezone', 'ntp') if k in body}
    agent.http('host.set', args, actor(u))
    db.audit(actor(u), ip(request), 'host.set', '', args)
    return {'ok': True}


@app.post('/api/reboot')
def reboot(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    if body.get('confirm') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    auth.require_reauth(u, body.get('totp'))
    db.audit(actor(u), ip(request), 'reboot', socket.gethostname())
    agent.http('reboot', actor=actor(u))
    return {'ok': True}


@app.get('/api/tls')
def tls(u: User = Depends(need('reader'))):
    return agent.http('tls.info')


@app.post('/api/tls')
async def tls_install(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Pose le certificat (moteur root) puis le recharge à chaud dans le contexte TLS d'uvicorn : pas de redémarrage,
    les connexions ouvertes (onglets) gardent l'ancien certificat, les nouvelles reçoivent le nouveau (bug 2, 1.7.1)."""
    await run_in_threadpool(agent.http, 'tls.install', {'cert': str(body.get('cert', '')), 'key': str(body.get('key', ''))},
                            actor(u))
    await run_in_threadpool(db.audit, actor(u), ip(request), 'tls.install', '')
    return _tls_appliquer()


@app.post('/api/tls/selfsigned')
async def tls_self(request: Request, u: User = Depends(need('admin'))):
    """Régénère l'autosigné et le recharge à chaud ; la réponse part toujours (bug 3, 1.7.1 : l'ancien code
    redémarrait kstore-api depuis la requête elle-même, connexion coupée sans réponse)."""
    await run_in_threadpool(agent.http, 'tls.selfsigned', {'force': True}, actor(u))
    await run_in_threadpool(db.audit, actor(u), ip(request), 'tls.selfsigned', '')
    return _tls_appliquer()


TLS_CERT, TLS_KEY = '/etc/kstore/tls/cert.pem', '/etc/kstore/tls/key.pem'
_tls_ctx: dict = {}            # contexte TLS du serveur uvicorn (rempli par run())


def tls_recharger(certfile: str = TLS_CERT, keyfile: str = TLS_KEY) -> bool:
    """Recharge le certificat dans le contexte TLS vivant (SSLContext.load_cert_chain, doc Python ssl) : chaque
    nouvelle poignée de main l'utilise, sans redémarrer. La paire est d'abord chargée dans un contexte neuf : un
    fichier illisible ou incohérent ne touche pas le contexte en service. Appelé dans la boucle d'événements
    (fonctions async) : aucune poignée de main en cours de création pendant le changement. Faux si uvicorn n'a pas
    été lancé par run() (tests)."""
    import ssl
    ctx = _tls_ctx.get('ssl')
    if ctx is None:
        return False
    essai = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    essai.load_cert_chain(certfile, keyfile)
    ctx.load_cert_chain(certfile, keyfile)
    return True


def _tls_appliquer() -> JSONResponse:
    try:
        if tls_recharger():
            return JSONResponse({'ok': True, 'reloaded': True,
                                 'message': 'certificat en service ; les nouvelles connexions le reçoivent'})
    except (OSError, ValueError) as e:            # ssl.SSLError est un OSError
        print(f'kstore-api : rechargement TLS impossible ({e}) : redémarrage après la réponse', flush=True)
    # repli : redémarrage différé par le moteur (systemd-run, hors de ce processus), après l'envoi de la réponse
    return JSONResponse({'ok': True, 'reloaded': False, 'message': 'l\'API redémarre dans 2 s avec le nouveau certificat'},
                        background=BackgroundTask(agent.http, 'service.action',
                                                  {'unit': 'kstore-api.service', 'action': 'restart'}, 'tls'))


# ============================================================================================== mises à jour
@app.get('/api/updates')
def updates_get(u: User = Depends(need('reader'))):
    lst = agent.http('updates.list', timeout=300)
    return {'apt': lst, 'last_check': updates.last_check(),
            'kstore': agent.http('selfupdate.status'), 'source': updates.cfg()}


@app.get('/api/updates/last')
def updates_last(u: User = Depends(need('reader'))):
    """Dernière vérification seulement (léger : indicateur de la barre du haut, sans relire apt)."""
    return updates.last_check()


@app.post('/api/updates/check')
def updates_check(request: Request, u: User = Depends(need('admin'))):
    a = actor(u)
    return {'job': agent.job('updates.check', a, lambda log: updates.check_all(log))}


@app.post('/api/updates/apply')
def updates_apply(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    pk = [str(p) for p in body.get('packages') or []][:500]
    a = actor(u)
    jid = agent.job('updates.apply', a,
                    lambda log: (agent.call('updates.upgrade', {'packages': pk or None}, a, on_log=log, timeout=7200),
                                 agent.call('updates.list', timeout=300))[1],
                    lambda j: db.audit(a, ip(request), 'updates.apply', ','.join(pk) or 'tout', result=j['state']))
    return {'job': jid}


@app.post('/api/updates/hold')
def updates_hold(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    agent.http('updates.hold', {'package': str(body.get('package', '')), 'hold': bool(body.get('hold'))}, actor(u))
    db.audit(actor(u), ip(request), 'updates.hold', str(body.get('package')), {'hold': bool(body.get('hold'))})
    return {'ok': True}


@app.get('/api/updates/changelog')
def updates_changelog(package: str, u: User = Depends(need('reader'))):
    return {'text': agent.http('updates.changelog', {'package': package}, timeout=150)}


@app.post('/api/updates/kstore')
def kstore_update(request: Request, u: User = Depends(need('admin'))):
    a = actor(u)

    def fn(log):
        cur = agent.call('selfupdate.status').get('installed')
        chk = updates.kstore_check(cur)
        if not chk.get('ok'):
            raise RuntimeError(chk.get('error'))
        if not chk.get('available'):
            raise RuntimeError(f'aucune version plus récente que {cur}')
        path, sha = updates.kstore_download(chk['latest'], log)
        r = agent.call('selfupdate.start', {'path': path, 'sha256': sha}, a, on_log=log)
        log(f"mise à jour lancée ({r['unit']}) : {r['from']} → {r['to']} ; l'interface va redémarrer")
        return r
    jid = agent.job('kstore.update', a, fn, lambda j: db.audit(a, ip(request), 'kstore.update', '',
                                                                j['result'], result=j['state']))
    return {'job': jid}


@app.post('/api/updates/kstore/upload')
async def kstore_upload(request: Request, file: UploadFile = File(...), u: User = Depends(need('admin'))):
    """Envoi d'un .deb kstore depuis la page (sans source réseau) : contrôle puis installation avec retour arrière."""
    a = actor(u)

    def morceaux():
        while True:
            b = file.file.read(1 << 20)
            if not b:
                return
            yield b
    try:
        info = await run_in_threadpool(updates.store_upload, file.filename, morceaux())
    except ValueError as e:
        raise HTTPException(400, str(e))

    def fn(log):
        log(f"paquet reçu : kstore {info['version']} ({info['size']} octets, SHA-256 {info['sha256'][:16]}…)")
        r = agent.call('selfupdate.start', {'path': info['path'], 'sha256': info['sha256']}, a, on_log=log)
        log(f"mise à jour lancée ({r['unit']}) : {r['from']} → {r['to']} ; l'interface va redémarrer")
        return r
    jid = agent.job('kstore.update', a, fn, lambda j: db.audit(a, ip(request), 'kstore.update.upload', info['version'],
                                                                j['result'], result=j['state']))
    return {'job': jid, 'version': info['version']}


@app.get('/api/updates/kstore')
def kstore_update_status(u: User = Depends(need('reader'))):
    return agent.http('selfupdate.status')


# ============================================================================================== clé USB (images A/B)
@app.get('/api/usb')
def usb_status(u: User = Depends(need('reader'))):
    return agent.http('usb.status')


@app.post('/api/usb/save')
def usb_save(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('usb.save', actor=actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'usb.save', '', r)
    return r


@app.post('/api/usb/basculer')
def usb_basculer(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Retour manuel à l'image de l'autre emplacement : essai au redémarrage (immédiat), retour automatique si elle
    ne démarre pas. Confirmation par le nom de la machine (+ TOTP pour un compte local), comme un redémarrage."""
    if body.get('confirm') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    auth.require_reauth(u, body.get('totp'))
    vers = str(body.get('slot', ''))
    if vers not in ('a', 'b'):
        raise HTTPException(400, 'emplacement a ou b')
    r = agent.http('usb.basculer', {'slot': vers}, actor(u), timeout=120)
    db.audit(actor(u), ip(request), 'usb.basculer', vers, r)
    agent.http('reboot', actor=actor(u))
    return r


@app.put('/api/updates/source')
def updates_source(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    c = updates.cfg()
    url = str(body.get('gitlab_url', c['gitlab_url']))
    proj = str(body.get('project', c['project']))
    src = str(body.get('source', c['source']))
    hurl = str(body.get('http_url', c['http_url'])).rstrip('/')
    repo = str(body.get('github_repo', c.get('github_repo') or updates.GITHUB_REPO)).strip() or updates.GITHUB_REPO
    URL = r'https?://[A-Za-z0-9.:\[\]-]+(/[A-Za-z0-9._~/-]*)?'
    if src not in updates.SOURCES or (url and not re.fullmatch(URL, url)) \
            or (proj and not re.fullmatch(r'[A-Za-z0-9._/-]{1,200}', proj)) \
            or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}', repo) \
            or (hurl and not re.fullmatch(URL, hurl)) or (src == 'http' and not hurl) \
            or (src == 'gitlab' and not (url and proj)):
        raise HTTPException(400, 'source, URL ou projet invalide')
    c.update(source=src, http_url=hurl, gitlab_url=url, project=proj, github_repo=repo, interval_h=max(1, min(168, int(body.get('interval_h', c['interval_h'])))),
             auto_check=bool(body.get('auto_check', c['auto_check'])))
    db.set_setting('updates', c)
    if body.get('token'):
        db.write_secret('update-token', str(body['token'])[:200])
    elif body.get('token_clear'):
        db.delete_secret('update-token')
    db.audit(actor(u), ip(request), 'updates.source', src, {k: v for k, v in c.items()})
    return c


# ============================================================================================== accès (OIDC, jetons)
@app.get('/api/access')
def access_get(request: Request, u: User = Depends(need('admin'))):
    c = auth.oidc_cfg()
    return {'oidc': c, 'secret_set': bool(db.read_secret('oidc-client-secret')),
            'redirect_uri': auth.redirect_uri(c, request),
            'ad': auth.ad_cfg(), 'ad_secret_set': bool(db.read_secret('ad-bind-password')),
            'local_admins': [dict(r, totp=not auth.sans_totp(r['username']) and bool(db.read_secret(f"totp-{r['username']}")))
                             for r in db.q('SELECT username, created, last_login FROM local_admin')],
            'tokens': [dict(r, last_used=auth.derniere_utilisation(r['id'], r['last_used'])) for r in
                       db.q('SELECT id, name, role, created, expires, last_used, actor FROM api_token ORDER BY created DESC')]}


@app.get('/api/access/ssh')
def access_ssh_get(u: User = Depends(need('admin'))):
    return agent.http('ssh.info')


@app.put('/api/access/ssh')
def access_ssh_set(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Accès SSH de maintenance (compte console kstore-ops) : clés publiques + mot de passe sudo facultatif ; TOTP."""
    if body.get('confirm') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    auth.require_reauth(u, body.get('totp'))
    keys = body.get('keys') or []
    pw = body.get('password') or None
    if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys) or (pw is not None and not isinstance(pw, str)):
        raise HTTPException(400, 'clés : liste de chaînes ; mot de passe : chaîne')
    en = bool(body.get('enabled'))
    r = agent.http('ssh.set', {'keys': keys, 'password': pw, 'enabled': en}, actor(u))
    db.audit(actor(u), ip(request), 'access.ssh', 'ouvert' if en else 'fermé',
             f"{len(r.get('keys', []))} clé(s), mot de passe sudo {'défini' if r.get('password') else 'verrouillé'}")
    return r


@app.put('/api/access/oidc')
def access_oidc(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    c = auth.oidc_cfg()
    iss = str(body.get('issuer', c['issuer'])).rstrip('/')
    if iss and not re.fullmatch(r'https://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~%/-]*)?', iss):
        raise HTTPException(400, 'issuer : URL https attendue')
    roles = body.get('roles', c['roles'])
    if not isinstance(roles, dict) or set(roles) - {'admin', 'operator', 'reader'}:
        raise HTTPException(400, 'mappage : admin / operator / reader')
    for k, v in roles.items():
        if not isinstance(v, list) or not all(isinstance(g, str) and re.fullmatch(r'[A-Za-z0-9 _./-]{1,128}', g) for g in v):
            raise HTTPException(400, f'groupes du rôle {k} invalides')
    pub = str(body.get('public_url', c.get('public_url', ''))).rstrip('/')
    if pub and not re.fullmatch(r'https://[A-Za-z0-9.:\[\]-]+', pub):
        raise HTTPException(400, 'URL publique : https://hôte[:port]')
    c.update(enabled=bool(body.get('enabled', c['enabled'])), issuer=iss,
             client_id=re.sub(r'[^A-Za-z0-9._-]', '', str(body.get('client_id', c['client_id'])))[:64],
             groups_claim=re.sub(r'[^A-Za-z0-9._-]', '', str(body.get('groups_claim', c['groups_claim'])))[:64],
             roles=roles, public_url=pub)
    db.set_setting('oidc', c)
    if body.get('client_secret'):
        db.write_secret('oidc-client-secret', str(body['client_secret'])[:500])
    auth._meta.clear()
    db.audit(actor(u), ip(request), 'access.oidc', c['issuer'], {k: v for k, v in c.items()})
    return c


@app.post('/api/access/oidc/test')
def access_oidc_test(u: User = Depends(need('admin'))):
    m = auth.discovery(auth.oidc_cfg())
    return {'ok': True, 'issuer': m.get('issuer'), 'authorization_endpoint': m.get('authorization_endpoint')}


@app.put('/api/access/ad')
def access_ad(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Connexion Active Directory (LDAPS) de l'interface (1.7.5) ; mot de passe de liaison jamais relu."""
    c = auth.ad_set(body)
    db.audit(actor(u), ip(request), 'access.ad', ', '.join(c['servers']),
             {k: v for k, v in c.items() if k != 'ca_pem'} | {'ca_pem': bool(c['ca_pem'])})
    return c


@app.post('/api/access/ad/test')
def access_ad_test(body: dict = Body(default={}), u: User = Depends(need('admin'))):
    return auth.ad_test(str(body.get('username') or '') or None, str(body.get('password') or ''))


@app.post('/api/access/tokens')
def token_new(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    name = str(body.get('name', ''))
    role = str(body.get('role', 'reader'))
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{1,40}', name) or role not in auth.ROLES_JETON:
        raise HTTPException(400, 'nom (minuscules) ou rôle invalide')
    tok = auth.token_create(name, role, max(1, min(730, int(body.get('days', 90)))), actor(u))
    db.audit(actor(u), ip(request), 'token.create', name, {'role': role})
    return {'token': tok}


@app.delete('/api/access/tokens/{tid}')
def token_del(tid: str, request: Request, u: User = Depends(need('admin'))):
    db.x('DELETE FROM api_token WHERE id=?', (tid,))
    db.audit(actor(u), ip(request), 'token.delete', tid)
    return {'ok': True}


# ============================================================================================== configuration
@app.post('/api/config/export')
def config_export(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    try:
        doc = backup.export(str(body.get('passphrase', '')), _current_desired())
    except ValueError as e:
        raise HTTPException(400, str(e))
    db.audit(actor(u), ip(request), 'config.export', '')
    name = f"kstore-config-{socket.gethostname()}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    return JSONResponse(doc, headers={'Content-Disposition': f'attachment; filename="{name}"'})


@app.post('/api/config/import')
def config_import(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    try:
        loaded = backup.load(body.get('document') or {}, str(body.get('passphrase', '')))
    except (ValueError, KeyError, ValidationError) as e:
        raise HTTPException(400, f'import refusé : {e}')
    backup.restore(loaded)
    db.audit(actor(u), ip(request), 'config.import', '', {'volumes': len(loaded['desired'].volumes)})
    return {'desired': loaded['desired'].model_dump(),
            'plan': agent.http('plan', {'desired': loaded['desired'].model_dump()}, actor(u), timeout=300)}


# ============================================================================================== fichier de configuration (1.7.0)
def _cfg_lire(body: dict):
    """Texte YAML/JSON + phrase de passe facultative → (config, secrets déchiffrés) ; 400 avec le détail sinon."""
    from .. import configfile as cf
    text = body.get('text')
    if not isinstance(text, str) or not text.strip():
        raise HTTPException(400, 'fichier de configuration vide')
    try:
        cfg = cf.load(text)
        sec = cf.decrypt_secrets(cfg.secrets, str(body.get('passphrase') or '') or None)
    except cf.ConfigError as e:
        raise HTTPException(400, str(e))
    return cfg, sec


def _cfg_call(u: User):
    a = actor(u)
    return lambda op, args=None, timeout=120: agent.call(op, args, a, timeout=timeout)


@app.get('/api/config/file/schema')
def config_file_schema(u: User = Depends(need('reader'))):
    from .. import configfile as cf
    return cf.json_schema()


@app.post('/api/config/file/export')
def config_file_export(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Export de la configuration courante (YAML). Phrase de passe : secrets chiffrés inclus ; sans : secrets exclus."""
    from .. import configfile as cf
    from . import cfgfile
    pp = str(body.get('passphrase') or '')
    try:
        text = cfgfile.export(_cfg_call(u), _current_desired(), pp or None)
    except cf.ConfigError as e:
        raise HTTPException(400, str(e))
    db.audit(actor(u), ip(request), 'config.file.export', '', {'secrets': 'chiffrés' if pp else 'exclus'})
    name = f"kstore-config-{socket.gethostname()}-{time.strftime('%Y%m%d-%H%M%S')}.yaml"
    return Response(text, media_type='application/yaml; charset=utf-8',
                    headers={'Content-Disposition': f'attachment; filename="{name}"'})


@app.post('/api/config/file/preview')
def config_file_preview(body: dict = Body(...), u: User = Depends(need('admin'))):
    """Validation + différences par section avec la machine (rien n'est modifié)."""
    from . import cfgfile
    cfg, sec = _cfg_lire(body)
    r = cfgfile.preview(cfg, sec, _cfg_call(u), _current_desired())
    if cfg.storage:
        r['storage_desired'] = cfg.storage.model_dump()
    return r


@app.post('/api/config/file/apply')
def config_file_apply(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    """Applique les sections choisies (confirmation : nom de la machine + TOTP). Le stockage n'est pas appliqué ici :
    l'interface enchaîne sur le plan habituel (POST /api/plan puis /api/apply) avec l'état désiré du fichier."""
    from . import cfgfile
    if body.get('confirm') != socket.gethostname():
        raise HTTPException(400, 'confirmation : saisir le nom de la machine')
    auth.require_reauth(u, body.get('totp'))
    cfg, sec = _cfg_lire(body)
    sections = [s for s in body.get('sections') or [] if s in cfgfile.TITRES and s != 'storage']
    if not sections:
        raise HTTPException(400, 'aucune section choisie')
    a = actor(u)
    call = _cfg_call(u)

    def fn(log):
        return {'sections': cfgfile.apply(cfg, sec, sections, call, a, log=log)}

    def done(j):
        res = (j['result'] or {}).get('sections') or []
        ok = j['state'] == 'done' and all(x['ok'] for x in res)
        db.audit(a, ip(request), 'config.file.apply', ', '.join(sections),
                 {'source': (cfg.meta.source_host if cfg.meta else None), 'resultats': res},
                 result='ok' if ok else 'partiel')
    return {'job': agent.job('config.file', a, fn, done)}


@app.get('/api/config/firstboot')
def config_firstboot(u: User = Depends(need('reader'))):
    """Compte rendu de la lecture du fichier de configuration au premier démarrage (kstore-ctl firstboot)."""
    from .. import firstconfig
    try:
        with open(firstconfig.REPORT, encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {'found': False}


# ============================================================================================== journaux
SUPPORT_DIR = '/var/lib/kstore/support'


@app.post('/api/support/bundle')
def support_bundle(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    """Paquet de logs de support (.tar.gz, secrets masqués), construit par le moteur root, effacé après envoi."""
    pair = body.get('pair') is True
    r = agent.http('support.bundle', {'pair': pair}, actor(u), timeout=1200)
    nom = os.path.basename(str(r.get('name', '')))
    chemin = os.path.join(SUPPORT_DIR, nom)
    if not re.fullmatch(r'kstore-support-[a-z0-9-]{1,63}-\d{8}-\d{6}\.tar\.gz', nom) or not os.path.isfile(chemin):
        raise HTTPException(500, 'paquet de support introuvable')
    db.audit(actor(u), ip(request), 'support.bundle', nom, {'pair': pair, 'taille': r.get('size')})
    return FileResponse(chemin, media_type='application/gzip', filename=nom,
                        background=BackgroundTask(lambda: os.path.exists(chemin) and os.unlink(chemin)))


@app.get('/api/syslog')
def syslog_status(u: User = Depends(need('reader'))):
    return agent.http('syslog.status')


@app.post('/api/syslog/test')
def syslog_test(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('syslog.test', actor=actor(u))
    db.audit(actor(u), ip(request), 'syslog.test', r.get('cible', ''))
    return r


# ============================================================================================== matériel (QNAP)
@app.get('/api/materiel')
def materiel_status(u: User = Depends(need('reader'))):
    """Façade QNAP TS-x59 Pro : écran, voyants, ventilateur, températures, réglages (service kstore-hw)."""
    return agent.http('hw.status')


@app.put('/api/materiel')
def materiel_set(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    r = agent.http('hw.set', {'reglages': body.get('reglages') or {}}, actor(u))
    db.audit(actor(u), ip(request), 'materiel.set', 'reglages', r)
    return r


# ============================================================================================== audit
@app.get('/api/audit')
def audit(u: User = Depends(need('reader')), limit: int = Query(200, le=2000), before: int | None = None):
    if before:
        return db.q('SELECT * FROM audit_event WHERE id<? ORDER BY id DESC LIMIT ?', (before, limit))
    return db.q('SELECT * FROM audit_event ORDER BY id DESC LIMIT ?', (limit,))


@app.get('/api/audit/verify')
def audit_verify(u: User = Depends(need('reader'))):
    return db.audit_verify()


@app.exception_handler(agent.AgentError)
def _agent_err(request: Request, exc: agent.AgentError):
    return JSONResponse({'detail': str(exc)}, status_code=503 if exc.kind == 'unavailable' else 500)


def run():
    """uvicorn avec un contexte TLS gardé (rechargement à chaud du certificat, tls_recharger) et un arrêt borné :
    au redémarrage (mise à jour, adresse d'écoute), les connexions gardées ouvertes par les navigateurs ne retiennent
    plus l'arrêt jusqu'au SIGKILL de systemd (90 s, bug 2) : 5 s au plus (timeout_graceful_shutdown, uvicorn ≥ 0.20)."""
    import uvicorn
    config = uvicorn.Config(app, host=os.environ.get('KSTORE_BIND', '0.0.0.0'), port=int(os.environ.get('KSTORE_PORT', '443')),
                            ssl_keyfile=TLS_KEY, ssl_certfile=TLS_CERT, proxy_headers=False, server_header=False,
                            log_level='info', timeout_graceful_shutdown=5)
    config.load()
    _tls_ctx['ssl'] = config.ssl
    uvicorn.Server(config).run()
