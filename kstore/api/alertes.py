"""Routes des alertes par e-mail (page Alertes) et point d'accès Prometheus /metrics.

Les réglages (serveur SMTP, destinataires, seuils, rapport) font partie de l'état désiré (section « alerts », cycle
plan → apply, révisions, audit). Les secrets (mot de passe SMTP, secret client, jeton OAuth) ne passent jamais par
l'état désiré : ils sont envoyés au moteur, qui les chiffre dans /etc/kstore/alertes/ (kstore/agent/alertes.py).
"""
from __future__ import annotations

import re
import urllib.parse

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse, RedirectResponse

from . import agent, auth, db
from .auth import User, need

router = APIRouter()
NOMS = ('smtp-password', 'oauth-client-secret')     # le jeton de rafraîchissement vient du flux OAuth, jamais saisi
HOTE = re.compile(r'^[A-Za-z0-9.:\[\]-]{1,260}$')


def _ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def _acteur(u: User) -> str:
    return f'{u.name} ({u.role})'


@router.get('/api/alerts')
def alerts_status(u: User = Depends(need('reader'))):
    return agent.http('alerts.status', timeout=30)


@router.post('/api/alerts/check')
def alerts_check(request: Request, u: User = Depends(need('admin'))):
    """Relevé immédiat (sans attendre la minute) : problèmes, décisions anti-spam, envois."""
    return agent.http('alerts.cycle', actor=_acteur(u), timeout=300)


@router.post('/api/alerts/test')
def alerts_test(request: Request, body: dict = Body(default={}), u: User = Depends(need('admin'))):
    to = body.get('to') or None
    if to is not None and (not isinstance(to, str) or len(to) > 254):
        raise HTTPException(400, 'adresse de test invalide')
    args = {'to': to}
    if body.get('config') is not None:
        args['config'] = body['config']          # réglages du formulaire, revalidés par le moteur (essai avant apply)
    try:
        r = agent.call('alerts.test', args, _acteur(u), timeout=120)
    except agent.AgentError as e:
        db.audit(_acteur(u), _ip(request), 'alerts.test', to or 'destinataires', {'error': str(e)}, result='failed')
        raise HTTPException(400 if e.kind == 'plan' else 500, str(e))
    db.audit(_acteur(u), _ip(request), 'alerts.test', ', '.join(r.get('to') or []),
             {k: r.get(k) for k in ('server', 'tls', 'auth', 'message_id')})
    return r


@router.post('/api/alerts/report')
def alerts_report(request: Request, u: User = Depends(need('admin'))):
    try:
        r = agent.call('alerts.report', {}, _acteur(u), timeout=300)
    except agent.AgentError as e:
        db.audit(_acteur(u), _ip(request), 'alerts.report', '', {'error': str(e)}, result='failed')
        raise HTTPException(400 if e.kind == 'plan' else 500, str(e))
    db.audit(_acteur(u), _ip(request), 'alerts.report', ', '.join(r.get('to') or []), {'subject': r.get('subject')})
    return r


@router.put('/api/alerts/secret')
def alerts_secret(request: Request, body: dict = Body(...), u: User = Depends(need('admin'))):
    nom = body.get('name')
    if nom not in NOMS:
        raise HTTPException(400, 'nom de secret inconnu')
    if body.get('clear'):
        r = agent.http('alerts.secret', {'name': nom, 'clear': True}, _acteur(u))
        db.audit(_acteur(u), _ip(request), 'alerts.secret', nom, {'action': 'effacé'})
        return r
    v = body.get('value')
    if not isinstance(v, str) or not v or len(v) > 4096:
        raise HTTPException(400, 'valeur du secret requise (4096 caractères au plus)')
    r = agent.http('alerts.secret', {'name': nom, 'value': v}, _acteur(u))
    db.audit(_acteur(u), _ip(request), 'alerts.secret', nom, {'action': 'enregistré (chiffré)'})
    return r


@router.delete('/api/alerts/oauth')
def alerts_oauth_forget(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('alerts.secret', {'name': 'oauth-refresh-token', 'clear': True}, _acteur(u))
    db.audit(_acteur(u), _ip(request), 'alerts.oauth', 'autorisation retirée')
    return r


@router.post('/api/alerts/oauth/device')
def alerts_oauth_device(request: Request, u: User = Depends(need('admin'))):
    """OAuth 2.0 Microsoft, flux « code d'appareil » : l'administrateur saisit le code sur microsoft.com/devicelogin."""
    r = agent.http('alerts.oauth_device_start', actor=_acteur(u), timeout=60)
    db.audit(_acteur(u), _ip(request), 'alerts.oauth', 'code d\'appareil demandé')
    return r


@router.post('/api/alerts/oauth/device/poll')
def alerts_oauth_poll(request: Request, u: User = Depends(need('admin'))):
    r = agent.http('alerts.oauth_device_poll', actor=_acteur(u), timeout=60)
    if r.get('state') in ('done', 'error'):
        db.audit(_acteur(u), _ip(request), 'alerts.oauth', 'code d\'appareil', {'state': r.get('state'),
                 'error': r.get('error')}, result='ok' if r.get('state') == 'done' else 'failed')
    return r


@router.post('/api/alerts/oauth/start')
def alerts_oauth_start(request: Request, u: User = Depends(need('admin'))):
    """OAuth 2.0 Microsoft, flux « code d'autorisation + PKCE » : URL d'autorisation ; Microsoft renvoie le navigateur
    sur /api/alerts/oauth/callback de cette même adresse (à déclarer comme URI de redirection de l'application)."""
    hote = request.headers.get('host', '')
    if not HOTE.match(hote):
        raise HTTPException(400, 'en-tête Host invalide')
    r = agent.http('alerts.oauth_code_start', {'redirect_uri': f'https://{hote}/api/alerts/oauth/callback'},
                   _acteur(u), timeout=30)
    db.audit(_acteur(u), _ip(request), 'alerts.oauth', 'code d\'autorisation demandé', {'redirect_uri': r['redirect_uri']})
    return r


@router.get('/api/alerts/oauth/callback', include_in_schema=False)
def alerts_oauth_callback(request: Request, code: str = '', state: str = '', error: str = '',
                          error_description: str = ''):
    """Retour de Microsoft. Pas de session exigée (cookie SameSite=Strict absent sur une redirection venue d'un autre
    site) : le paramètre state (aléatoire, 15 min, usage unique, lié à l'administrateur qui a lancé l'autorisation)
    fait foi, avec le vérificateur PKCE gardé par le moteur."""
    if error:
        msg = f'{error} : {error_description}'[:300]
        db.audit('microsoft', _ip(request), 'alerts.oauth', 'retour d\'autorisation', {'error': msg}, result='failed')
        return RedirectResponse('/#/alerts?oauth=' + urllib.parse.quote(msg), status_code=303)
    try:
        r = agent.call('alerts.oauth_code_finish', {'state': state[:100], 'code': code[:4096]}, 'oauth', timeout=60)
    except agent.AgentError as e:
        db.audit('microsoft', _ip(request), 'alerts.oauth', 'retour d\'autorisation', {'error': str(e)}, result='failed')
        return RedirectResponse('/#/alerts?oauth=' + urllib.parse.quote(str(e)[:300]), status_code=303)
    db.audit(r.get('actor') or 'oauth', _ip(request), 'alerts.oauth', 'compte Microsoft autorisé', {'flow': 'code'})
    return RedirectResponse('/#/alerts?oauth=ok', status_code=303)


@router.get('/metrics', include_in_schema=False)
def metrics(request: Request, response: Response):
    """Prometheus : jeton d'API en « Authorization: Bearer » (ou session), sauf option « sans authentification »."""
    try:
        pub = bool(((agent.call('applied', timeout=30) or {}).get('metrics') or {}).get('public'))
    except agent.AgentError:
        pub = False
    if not pub:
        u = auth.current(request, response)
        if not u.can('reader'):
            raise HTTPException(403, 'droit insuffisant')
    return PlainTextResponse(agent.http('metrics', timeout=120),
                             media_type='text/plain; version=0.0.4; charset=utf-8')
