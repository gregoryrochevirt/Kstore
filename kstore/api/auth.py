"""Authentification : Keycloak OIDC (configurable dans l'interface) + compte admin local de secours (scrypt + TOTP),
jetons d'API nominatifs. Rôles : admin > operator > reader.

- admin    : tout ;
- operator : partages NFS/SMB, ACL, quotas, snapshots (pas de disques, volumes, AD, réseau, système) ;
- reader   : lecture seule ;
- vsphere  : jetons d'API seulement (intégration vCenter) : routes /api/v1/vsphere/* (datastores « vs-… », leurs
             accès et snapshots) et rien d'autre (kstore/api/vsphere.py).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import secrets
import struct
import threading
import time
import urllib.parse
from dataclasses import dataclass, field

import httpx
import jwt
from fastapi import HTTPException, Request, Response

from . import db

ROLES = {'reader': 1, 'operator': 2, 'admin': 3}
# rôle hors hiérarchie, réservé aux jetons d'API : aucun droit sur les routes « need(...) », portée limitée par
# portee_vsphere() aux routes de l'intégration vCenter
ROLE_VSPHERE = 'vsphere'
ROLES_JETON = (*ROLES, ROLE_VSPHERE)
PREFIXE_VSPHERE = '/api/v1/vsphere/'
LIBELLES = {'reader': 'Lecture', 'operator': 'Opérateur', 'admin': 'Administrateur', 'vsphere': 'vSphere (stockage)'}
COOKIE = 'kstore_session'
IDLE = 30 * 60
MAX_AGE = 12 * 3600
REAUTH = 10 * 60


@dataclass
class User:
    sub: str
    name: str
    role: str
    source: str            # local | oidc | token
    groups: list[str] = field(default_factory=list)
    auth_time: int = 0
    csrf: str = ''

    def can(self, role: str) -> bool:
        return ROLES.get(self.role, 0) >= ROLES[role]

    def as_dict(self):
        return {'sub': self.sub, 'name': self.name, 'role': self.role, 'role_label': LIBELLES.get(self.role),
                'source': self.source, 'groups': self.groups, 'csrf': self.csrf}


# ---------------------------------------------------------------------------------------------- session signée
def _key() -> bytes:
    k = db.read_secret('session.key')
    if not k:
        k = secrets.token_urlsafe(48)
        db.write_secret('session.key', k)
    return hashlib.sha256(k.encode()).digest()


def sign(payload: dict) -> str:
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(',', ':')).encode()).decode().rstrip('=')
    return raw + '.' + hmac.new(_key(), raw.encode(), hashlib.sha256).hexdigest()


def unsign(tok: str | None) -> dict | None:
    if not tok or '.' not in tok:
        return None
    raw, sig = tok.rsplit('.', 1)
    if not hmac.compare_digest(sig, hmac.new(_key(), raw.encode(), hashlib.sha256).hexdigest()):
        return None
    try:
        return json.loads(base64.urlsafe_b64decode(raw + '=' * (-len(raw) % 4)))
    except ValueError:
        return None


def set_session(resp: Response, user: User):
    now = int(time.time())
    p = {'sub': user.sub, 'name': user.name, 'role': user.role, 'src': user.source, 'groups': user.groups[:50],
         'iat': now, 'seen': now, 'at': user.auth_time or now, 'csrf': user.csrf or secrets.token_urlsafe(18)}
    resp.set_cookie(COOKIE, sign(p), httponly=True, secure=True, samesite='strict', max_age=MAX_AGE, path='/')


def clear_session(resp: Response):
    resp.delete_cookie(COOKIE, path='/')


# ---------------------------------------------------------------------------------------------- mots de passe / TOTP
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 << 20, dklen=32)
    return f'scrypt$15$8$1${base64.b64encode(salt).decode()}${base64.b64encode(h).decode()}'


def check_password(pw: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, h = stored.split('$')
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt), n=2 ** int(n), r=int(r), p=int(p),
                              maxmem=64 << 20, dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except (ValueError, TypeError):
        return False


def totp_new() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')


def totp_at(secret: str, t: int) -> str:
    key = base64.b32decode(secret + '=' * (-len(secret) % 8))
    h = hmac.new(key, struct.pack('>Q', t // 30), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f'{(struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}'


_used_codes: dict[str, int] = {}


def totp_check(secret: str, code: str, user: str) -> bool:
    code = (code or '').strip().replace(' ', '')
    if not code.isdigit() or len(code) != 6:
        return False
    now = int(time.time())
    for d in (-30, 0, 30):
        if hmac.compare_digest(totp_at(secret, now + d), code):
            k = f'{user}:{(now + d) // 30}'
            if _used_codes.get(k):
                return False              # code déjà utilisé (rejeu)
            _used_codes[k] = now
            for kk, v in list(_used_codes.items()):
                if now - v > 120:
                    _used_codes.pop(kk, None)
            return True
    return False


def otpauth_uri(secret: str, user: str, host: str) -> str:
    label = urllib.parse.quote(f'kstore ({host}):{user}')
    return f'otpauth://totp/{label}?secret={secret}&issuer=kstore&algorithm=SHA1&digits=6&period=30'


def qr_svg(data: str) -> str:
    """QR code SVG (python3-qrcode, dépendance du paquet) : toujours fourni avec un secret TOTP ; bibliothèque absente =
    erreur explicite plutôt qu'un écran sans QR code."""
    import qrcode
    import qrcode.image.svg
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    t = buf.getvalue().decode()
    return t[t.index('<svg'):]


# ---------------------------------------------------------------------------------------------- anti-force brute
_fails: dict[str, list[float]] = {}
_flock = threading.Lock()


def throttle(ip: str):
    with _flock:
        now = time.time()
        l = [t for t in _fails.get(ip, []) if now - t < 300]
        _fails[ip] = l
        if len(l) >= 5:
            raise HTTPException(429, 'trop d\'échecs : réessayer dans 5 minutes')


def fail(ip: str):
    with _flock:
        _fails.setdefault(ip, []).append(time.time())


# Double authentification facultative (1.7.4) : un compte admin local créé sans TOTP (case « Activer la double
# authentification » décochée à l'assistant, propriété OVF kstore.admin_totp = false) porte le réglage explicite
# « totp-off:<compte> ». Sans ce réglage, un compte sans secret TOTP reste refusé (comme avant 1.7.4).
def sans_totp(username: str) -> bool:
    return bool(db.get_setting(f'totp-off:{username}'))


def marquer_sans_totp(username: str, off: bool):
    if off:
        db.set_setting(f'totp-off:{username}', True)
        db.delete_secret(f'totp-{username}')
    else:
        db.x('DELETE FROM setting WHERE key=?', (f'totp-off:{username}',))


def local_login(username: str, password: str, code: str, ip: str) -> User:
    throttle(ip)
    rows = db.q('SELECT * FROM local_admin WHERE username=?', (username,))
    off = bool(rows) and sans_totp(username)
    sec = db.read_secret(f'totp-{username}') if rows and not off else None
    if not rows or not check_password(password, rows[0]['pw_hash']) or \
            (not off and (not sec or not totp_check(sec, code, username))):
        fail(ip)
        db.audit(username or '?', ip, 'login.local', username, result='refusé')
        raise HTTPException(401, 'identifiants ou code TOTP invalides')
    db.x('UPDATE local_admin SET last_login=? WHERE username=?', (int(time.time()), username))
    db.audit(username, ip, 'login.local', username, {'secours': True})
    return User(sub=f'local:{username}', name=username, role='admin', source='local', auth_time=int(time.time()))


# ---------------------------------------------------------------------------------------------- OIDC
DEFAULT_OIDC = {'enabled': False, 'issuer': '', 'client_id': 'kstore', 'groups_claim': 'groups',
                'username_claim': 'preferred_username', 'scopes': 'openid profile email',
                'roles': {'admin': ['dl-stockage-fc'], 'operator': ['dl-stockage-rw'], 'reader': ['dl-stockage-ro']},
                'public_url': ''}
_meta: dict = {}
_states: dict[str, tuple[float, str, str]] = {}


def oidc_cfg() -> dict:
    c = dict(DEFAULT_OIDC)
    c.update(db.get_setting('oidc', {}) or {})
    return c


def discovery(cfg: dict) -> dict:
    iss = cfg['issuer'].rstrip('/')
    m = _meta.get(iss)
    if m and time.time() - m['_ts'] < 3600:
        return m
    try:
        with httpx.Client(timeout=10) as c:
            r = c.get(iss + '/.well-known/openid-configuration')
            r.raise_for_status()
            m = r.json()
    except httpx.HTTPError as e:
        raise HTTPException(503, f'Keycloak injoignable : {e} (le compte local de secours reste disponible)')
    m['_ts'] = time.time()
    m['_jwks'] = jwt.PyJWKClient(m['jwks_uri'])
    _meta[iss] = m
    return m


def redirect_uri(cfg: dict, request: Request) -> str:
    base = cfg.get('public_url') or str(request.base_url)
    return base.rstrip('/') + '/auth/callback'


def authorize_url(request: Request, nxt: str = '/', prompt_login: bool = False) -> str:
    cfg = oidc_cfg()
    if not cfg['enabled'] or not cfg['issuer']:
        raise HTTPException(400, 'OIDC non configuré')
    m = discovery(cfg)
    state = secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    now = time.time()
    for s, v in list(_states.items()):
        if v[0] < now:
            _states.pop(s, None)
    _states[state] = (now + 600, nxt if nxt.startswith('/') and not nxt.startswith('//') else '/', verifier)
    p = {'response_type': 'code', 'client_id': cfg['client_id'], 'redirect_uri': redirect_uri(cfg, request),
         'scope': cfg['scopes'], 'state': state, 'code_challenge': challenge, 'code_challenge_method': 'S256'}
    if prompt_login:
        p['prompt'] = 'login'
        p['max_age'] = '0'
    return f"{m['authorization_endpoint']}?{urllib.parse.urlencode(p)}"


def role_from_groups(groups: list[str], cfg: dict) -> str | None:
    g = {x.lower().lstrip('/') for x in groups}
    for role in ('admin', 'operator', 'reader'):
        if any(x.lower() in g for x in cfg['roles'].get(role, [])):
            return role
    return None


def oidc_callback(request: Request, code: str, state: str) -> tuple[User, str]:
    cfg = oidc_cfg()
    entry = _states.pop(state, None)
    if not entry or entry[0] < time.time():
        raise HTTPException(400, 'state OIDC invalide ou expiré')
    sec = db.read_secret('oidc-client-secret')
    if not sec:
        raise HTTPException(503, 'secret du client OIDC absent (Système › Accès)')
    m = discovery(cfg)
    with httpx.Client(timeout=15) as c:
        r = c.post(m['token_endpoint'], data={'grant_type': 'authorization_code', 'code': code,
                                              'redirect_uri': redirect_uri(cfg, request), 'client_id': cfg['client_id'],
                                              'client_secret': sec, 'code_verifier': entry[2]})
    if r.status_code != 200:
        raise HTTPException(401, f'échange de code refusé par Keycloak (HTTP {r.status_code})')
    idt = r.json().get('id_token')
    try:
        key = m['_jwks'].get_signing_key_from_jwt(idt)
        claims = jwt.decode(idt, key.key, algorithms=['RS256', 'ES256'], audience=cfg['client_id'],
                            issuer=cfg['issuer'].rstrip('/'))
    except jwt.PyJWTError as e:
        raise HTTPException(401, f'id_token refusé : {e}')
    groups = claims.get(cfg['groups_claim']) or []
    groups = [groups] if isinstance(groups, str) else [str(g) for g in groups]
    role = role_from_groups(groups, cfg)
    who = str(claims.get(cfg['username_claim']) or claims.get('email') or claims['sub'])
    ip = request.client.host if request.client else '?'
    if not role:
        db.audit(who, ip, 'login.oidc', who, {'groups': groups}, result='refusé')
        raise HTTPException(403, 'aucun groupe donnant accès à kstore (' +
                            ', '.join(sum(cfg['roles'].values(), [])) + ')')
    db.audit(who, ip, 'login.oidc', who, {'role': role})
    return User(sub=f'oidc:{claims["sub"]}', name=who, role=role, source='oidc', groups=groups,
                auth_time=int(claims.get('auth_time') or time.time())), entry[1]


def logout_url(request: Request) -> str:
    cfg = oidc_cfg()
    base = (cfg.get('public_url') or str(request.base_url)).rstrip('/') + '/'
    if not cfg['enabled'] or not cfg['issuer']:
        return base
    try:
        end = discovery(cfg).get('end_session_endpoint')
    except HTTPException:
        return base
    return f"{end}?{urllib.parse.urlencode({'client_id': cfg['client_id'], 'post_logout_redirect_uri': base})}" \
        if end else base


# ---------------------------------------------------------------------------------------------- jetons d'API
def token_create(name: str, role: str, days: int, actor: str) -> str:
    tid = secrets.token_hex(6)
    sec = secrets.token_urlsafe(32)
    db.x('INSERT INTO api_token(id, name, role, hash, created, expires, actor) VALUES(?,?,?,?,?,?,?)',
         (tid, name, role, hashlib.sha256(sec.encode()).hexdigest(), int(time.time()),
          int(time.time()) + days * 86400, actor))
    return f'ks_{tid}_{sec}'


# Dernière utilisation des jetons : gardée en mémoire, écrite en base au plus une fois par heure et par jeton
# (une écriture SQLite à chaque appel par jeton empêchait le système sur clé USB de rester sans écriture).
DERNIERE_UTILISATION_PAS = 3600
_derniere_utilisation: dict[str, int] = {}


def marquer_utilisation(tid: str, en_base: int | None, maintenant: int | None = None):
    now = int(maintenant if maintenant is not None else time.time())
    _derniere_utilisation[tid] = now
    if not en_base or now - en_base >= DERNIERE_UTILISATION_PAS:
        db.x('UPDATE api_token SET last_used=? WHERE id=?', (now, tid))


def derniere_utilisation(tid: str, en_base: int | None) -> int | None:
    """Valeur à afficher : la plus récente entre la mémoire et la base."""
    m = _derniere_utilisation.get(tid)
    return max(m, en_base or 0) if m else en_base


def token_user(tok: str) -> User | None:
    try:
        _, tid, sec = tok.split('_', 2)
    except ValueError:
        return None
    r = db.q('SELECT * FROM api_token WHERE id=?', (tid,))
    if not r or r[0]['expires'] < time.time():
        return None
    if not hmac.compare_digest(r[0]['hash'], hashlib.sha256(sec.encode()).hexdigest()):
        return None
    marquer_utilisation(tid, r[0].get('last_used'))
    return User(sub=f'token:{tid}', name=f'jeton {r[0]["name"]}', role=r[0]['role'], source='token',
                auth_time=int(time.time()))


# ---------------------------------------------------------------------------------------------- dépendances
def portee_vsphere(path: str) -> bool:
    """Routes ouvertes à un jeton vsphere : /api/v1/vsphere/* sauf le réglage d'intégration (admin)."""
    return path.startswith(PREFIXE_VSPHERE) and not path.startswith(PREFIXE_VSPHERE + 'integration')


def current(request: Request, response: Response) -> User:
    authz = request.headers.get('authorization', '')
    if authz.lower().startswith('bearer '):
        u = token_user(authz[7:].strip())
        if not u:
            raise HTTPException(401, 'jeton invalide ou expiré')
        if u.role == ROLE_VSPHERE and not portee_vsphere(request.url.path):
            raise HTTPException(403, 'jeton vSphere : limité aux routes /api/v1/vsphere/')
        return u
    p = unsign(request.cookies.get(COOKIE))
    now = int(time.time())
    if not p or now - p.get('seen', 0) > IDLE or now - p.get('iat', 0) > MAX_AGE:
        raise HTTPException(401, 'non authentifié')
    role = p['role']
    if p['src'] == 'oidc':
        role = role_from_groups(p.get('groups', []), oidc_cfg()) or ''
        if not role:
            raise HTTPException(403, 'plus de groupe d\'accès')
    elif p['src'] == 'local':
        if not db.q('SELECT 1 FROM local_admin WHERE username=?', (p['name'],)):
            raise HTTPException(401, 'compte local supprimé')
    u = User(sub=p['sub'], name=p['name'], role=role, source=p['src'], groups=p.get('groups', []),
             auth_time=p.get('at', 0), csrf=p['csrf'])
    if request.method not in ('GET', 'HEAD') and not hmac.compare_digest(request.headers.get('x-csrf-token', ''), u.csrf):
        raise HTTPException(403, 'jeton CSRF absent ou invalide')
    if now - p.get('seen', 0) > 60:
        p['seen'] = now
        response.set_cookie(COOKIE, sign(p), httponly=True, secure=True, samesite='strict', max_age=MAX_AGE, path='/')
    return u


def need(role: str):
    def dep(request: Request, response: Response) -> User:
        u = current(request, response)
        if not u.can(role):
            raise HTTPException(403, f'droit insuffisant (requis : {LIBELLES[role]})')
        return u
    return dep


def require_reauth(u: User, totp: str | None):
    """Opérations destructives : TOTP frais (compte local) ou authentification Keycloak de moins de 10 min."""
    if u.source == 'token':
        return
    if u.source == 'local':
        if sans_totp(u.name):
            # compte sans double authentification : le mot de passe du compte (même champ « totp » de l'API)
            rows = db.q('SELECT pw_hash FROM local_admin WHERE username=?', (u.name,))
            if not rows or not check_password(totp or '', rows[0]['pw_hash']):
                raise HTTPException(401, 'mot de passe du compte requis pour une opération destructive')
            return
        sec = db.read_secret(f'totp-{u.name}')
        if not sec or not totp_check(sec, totp or '', u.name):
            raise HTTPException(401, 'code TOTP requis pour une opération destructive')
        return
    if time.time() - u.auth_time > REAUTH:
        raise HTTPException(401, 'ré-authentification Keycloak requise (opération destructive)')
