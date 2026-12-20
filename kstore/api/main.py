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
from . import agent, auth, backup, dashboard, db, updates
from .auth import User, need

STATIC = os.path.join(os.path.dirname(__file__), 'static')
app = FastAPI(title='kstore', version=__version__, docs_url='/api/docs', openapi_url='/api/openapi.json',
              redoc_url=None)
app.mount('/static', StaticFiles(directory=STATIC), name='static')

OPERATOR_SECTIONS = {'nfs_exports', 'smb_shares', 'quotas', 'snapshot_policies'}


def ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def actor(u: User) -> str:
    return f'{u.name} ({u.role})'


@app.middleware('http')
async def headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'same-origin'
    resp.headers['Strict-Transport-Security'] = 'max-age=31536000'
    resp.headers['Content-Security-Policy'] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                               "script-src 'self'; frame-ancestors 'none'; base-uri 'none'")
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
    return {'needs_enrollment': not db.q('SELECT 1 FROM local_admin LIMIT 1'), 'hostname': socket.gethostname(),
            'oidc': auth.oidc_cfg()['enabled']}


@app.post('/api/setup/start')
def setup_start(request: Request, body: dict = Body(...)):
    auth.throttle(ip(request))
    if db.q('SELECT 1 FROM local_admin LIMIT 1'):
        raise HTTPException(409, 'un compte admin local existe déjà')
    code = db.read_secret('enroll-code')
    given = str(body.get('code', '')).strip().upper()
    if not code or not secrets.compare_digest(code, given):
        auth.fail(ip(request))
        db.audit('?', ip(request), 'setup.start', '', result='code refusé')
        raise HTTPException(401, 'code d\'enrôlement invalide (affiché sur la console : kstore-ctl enroll-code)')
    tok = secrets.token_urlsafe(24)
    sec = auth.totp_new()
    _setup[tok] = {'totp': sec, 'exp': time.time() + 900}
    uri = auth.otpauth_uri(sec, 'kstore-admin', socket.gethostname())
    return {'setup_token': tok, 'totp_secret': sec, 'otpauth_uri': uri, 'qr_svg': auth.qr_svg(uri)}


@app.post('/api/setup/finish')
def setup_finish(request: Request, response: Response, body: dict = Body(...)):
    s = _setup.get(str(body.get('setup_token', '')))
    if not s or s['exp'] < time.time():
        raise HTTPException(400, 'session d\'enrôlement expirée')
    user = str(body.get('username', 'kstore-admin'))
    pw = str(body.get('password', ''))
    if not re.fullmatch(r'[a-z][a-z0-9_-]{2,31}', user):
        raise HTTPException(400, 'identifiant : minuscules, 3 à 32 caractères')
    if len(pw) < 12:
        raise HTTPException(400, 'mot de passe : 12 caractères minimum')
    if not auth.totp_check(s['totp'], str(body.get('totp', '')), user + ':setup'):
        raise HTTPException(400, 'code TOTP incorrect : vérifier l\'heure du téléphone')
    db.write_secret(f'totp-{user}', s['totp'])
    db.x('INSERT INTO local_admin(username, pw_hash, created) VALUES(?,?,?)', (user, auth.hash_password(pw),
                                                                                int(time.time())))
    db.delete_secret('enroll-code')
    _setup.clear()
    db.audit(user, ip(request), 'setup.finish', user, {'compte': 'admin local de secours'})
    u = User(sub=f'local:{user}', name=user, role='admin', source='local', auth_time=int(time.time()))
    auth.set_session(response, u)
    return {'ok': True}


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
    return {**u.as_dict(), 'materiel': qnap.dmi_qnap(), 'lang': db.get_setting(_cle_langue(u))}


@app.get('/api/about')
def about(u: User = Depends(auth.current)):
    # fenêtre « À propos de kstore » (2026-12-20, sur le modèle de kcom) : version, auteurs, dépôt, source des mises
    # à jour configurée et dernière vérification (la vérification elle-même : POST /api/updates/check, admin)
    c = updates.cfg()
    github = 'https://github.com/' + (c.get('github_repo') or updates.GITHUB_REPO)
    gitlab = (c.get('gitlab_url') or '').rstrip('/') + '/' + (c.get('project') or '')
    url = {'github': github, 'gitlab': gitlab, 'http': c.get('http_url') or ''}.get(c['source'], '')
    source = {'source': c['source'], 'url': url}
    return {'name': 'kstore', 'version': __version__, 'authors': 'Gregory Roche et Claude Code',
            'repository': gitlab if c['source'] == 'gitlab' else github,
            'update_source': source, 'last_check': updates.last_check(), 'base': 'Debian 13 « trixie »',
            'license': 'AGPL-3.0-or-later', 'license_url': 'https://www.gnu.org/licenses/agpl-3.0.html'}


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


@app.get('/api/state')
def get_state(u: User = Depends(need('reader'))):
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
    rev = db.latest_revision('applied') or {}
    return dashboard.digest(
        obs=obs, disks=disks, smart=_smart_physiques(disks), desired=_current_desired(), host=agent.http('host.info'),
        network=agent.http('net.observe'), updates=updates.last_check(), directory=agent.call('ad.status'),
        sessions={'smb': smb or {}, 'nfs': agent.call('nfs.clients'), 'iscsi': iscsi},
        activity=db.q('SELECT ts, actor, op, object, result FROM audit_event ORDER BY id DESC LIMIT 8'),
        revision={k: rev.get(k) for k in ('id', 'ts', 'actor', 'reason', 'status')} if rev else None,
        version=__version__, ha=ha_st)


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


@app.post('/api/ha/maintenance')
def ha_maintenance(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    on = bool(body.get('on'))
    r = _ha_ctl('maintenance', {'on': on}, timeout=600)
    db.audit(actor(u), ip(request), 'ha.maintenance', 'on' if on else 'off')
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
def tls_install(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    agent.http('tls.install', {'cert': str(body.get('cert', '')), 'key': str(body.get('key', ''))}, actor(u))
    db.audit(actor(u), ip(request), 'tls.install', '')
    return {'ok': True, 'restart': 'l\'API redémarre dans 2 s avec le nouveau certificat'}


@app.post('/api/tls/selfsigned')
def tls_self(request: Request, u: User = Depends(need('admin'))):
    agent.http('tls.selfsigned', {'force': True}, actor(u))
    agent.http('service.action', {'unit': 'kstore-api.service', 'action': 'restart'}, actor(u))
    db.audit(actor(u), ip(request), 'tls.selfsigned', '')
    return {'ok': True}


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
            'local_admins': db.q('SELECT username, created, last_login FROM local_admin'),
            'tokens': db.q('SELECT id, name, role, created, expires, last_used, actor FROM api_token ORDER BY created DESC')}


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


@app.post('/api/access/tokens')
def token_new(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    name = str(body.get('name', ''))
    role = str(body.get('role', 'reader'))
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{1,40}', name) or role not in auth.ROLES:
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
    import uvicorn
    uvicorn.run(app, host=os.environ.get('KSTORE_BIND', '0.0.0.0'), port=int(os.environ.get('KSTORE_PORT', '443')),
                ssl_keyfile='/etc/kstore/tls/key.pem', ssl_certfile='/etc/kstore/tls/cert.pem',
                proxy_headers=False, server_header=False, log_level='info')


