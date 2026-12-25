"""API de l'intégration vCenter : /api/v1/vsphere (version 1.0 du contrat, noms français).

Client prévu : le « kstore vCenter Plugin » (appliance séparée, remote plugin du vSphere Client) qui pilote plusieurs
kstore avec un jeton d'API de rôle `vsphere`. Ce rôle n'ouvre que ces routes (kstore/api/auth.py, portee_vsphere) ;
elles acceptent aussi le rôle admin (jeton ou session), et la lecture pour operator / reader.

Les écritures composent elles-mêmes le nouvel état désiré (kstore/vsphere.py) puis suivent le cycle habituel
plan → apply transactionnel du moteur (retour arrière automatique), dans une tâche (202 + identifiant) ; le plan est
refusé s'il touche autre chose que le datastore visé. Contrôle de révision : chaque lecture porte `revision`, les
écritures acceptent `If-Match: <revision>` (412 si l'état a changé).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import socket
import threading

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from .. import __version__
from .. import vsphere as vs
from ..schema import DesiredState
from . import agent, auth, db
from .auth import User

router = APIRouter(prefix='/api/v1/vsphere', tags=['vsphere'])
GIB = 1 << 30
INTEGRATION = os.environ.get('KSTORE_VSPHERE_INTEGRATION', '/etc/kstore/vsphere.json')
_verrou = threading.Lock()          # une écriture vSphere à la fois (composition + plan + apply)


# ============================================================================================== droits, acteur
def _droit(ecriture: bool):
    def dep(request: Request, response: Response) -> User:
        u = auth.current(request, response)
        if u.role in (auth.ROLE_VSPHERE, 'admin') or (not ecriture and u.role in ('operator', 'reader')):
            return u
        raise HTTPException(403, 'droit insuffisant (requis : jeton vSphere ou Administrateur)')
    return dep


lecture, ecriture = _droit(False), _droit(True)


def _acteur(u: User, request: Request) -> str:
    """Acteur de l'audit : nom du jeton (et son identifiant, qui fixe la propriété des tâches) + utilisateur vCenter
    facultatif (en-tête X-Kstore-Acteur, assaini)."""
    a = f'{u.name} ({u.role})'
    if u.source == 'token':
        a += f' [{u.sub}]'
    vc = vs.acteur_vcenter(request.headers.get('x-kstore-acteur'))
    return a + (f' · vCenter {vc}' if vc else '')


def _ip(request: Request) -> str:
    return request.client.host if request.client else '?'


def _erreur(e: vs.VsErreur):
    return HTTPException(e.code, e.message)


# ============================================================================================== état
def _desire() -> dict:
    from .main import _current_desired
    return DesiredState.model_validate(_current_desired()).model_dump()


def _valider(n: dict) -> dict:
    try:
        return DesiredState.model_validate(n).model_dump()
    except ValidationError as e:
        raise vs.VsErreur(409, 'état refusé par kstore : ' + '; '.join(
            f"{'.'.join(str(x) for x in er['loc'])} : {er['msg']}" for er in e.errors()[:4]))


def _appel(op: str, args: dict | None = None, timeout: int = 60, defaut=None):
    try:
        return agent.call(op, args, timeout=timeout)
    except agent.AgentError:
        if defaut is not None:
            return defaut
        raise


def _ha() -> dict:
    return _appel('ha.status', timeout=20, defaut={}) or {}


def _sel(ha: dict) -> tuple[str, str]:
    """(sel de l'IQN, sel du WWN) : nom du cluster en haute disponibilité (mêmes identifiants sur les nœuds)."""
    if ha.get('enabled') and ha.get('cluster'):
        return ha['cluster'], f"ha:{ha['cluster']}"
    h = socket.gethostname()
    return h, h


def _empreinte() -> str | None:
    t = _appel('tls.info', timeout=20, defaut={}) or {}
    return t['sha256'].upper() if t.get('sha256') else None


def _ip_seule(a: str) -> str:
    return a.split('/', 1)[0]


def _vips(ha: dict) -> list[str]:
    if not ha.get('enabled'):
        return []
    out = []
    for x in [ha.get('vip'), ha.get('vip_b'), *((ha.get('vips') or {}).values())]:
        if x and _ip_seule(x) not in out:
            out.append(_ip_seule(x))
    return out


def adresses(net: dict, ha: dict) -> list[dict]:
    """Adresses IPv4/IPv6 des interfaces avec leur rôle (mgmt, storage, replication, member) ; IP flottantes (rôle
    « ha »). « mtu » : MTU de l'interface quand elle est connue (contrôle MTU de bout en bout du plugin vCenter)."""
    roles = {}
    for sect in ('ethernets', 'bonds', 'bridges', 'vlans'):
        for c in (net.get('config') or {}).get(sect) or []:
            roles[c.get('name')] = c.get('role')
    vips = _vips(ha)
    out = []
    mtu = {i.get('name'): i.get('mtu') for i in net.get('interfaces') or [] if i.get('mtu')}
    for i in net.get('interfaces') or []:
        for a in i.get('addresses') or []:
            ip = _ip_seule(a)
            try:
                if ipaddress.ip_address(ip).is_link_local or ipaddress.ip_address(ip).is_loopback:
                    continue
            except ValueError:
                continue
            if ip in vips:
                continue
            out.append({'interface': i['name'], 'adresse': ip, 'role': roles.get(i['name']) or 'mgmt',
                        **({'mtu': int(mtu[i['name']])} if i['name'] in mtu else {})})
    for v in vips:
        out.append({'interface': ha.get('iface'), 'adresse': v, 'role': 'ha',
                    **({'mtu': int(mtu[ha.get('iface')])} if ha.get('iface') in mtu else {})})
    return out


def adresses_service(adr: list[dict]) -> list[str]:
    """Adresses à donner aux hôtes ESXi : IP flottante en HA, sinon adresses de stockage, sinon de management."""
    for role in ('ha', 'storage', 'mgmt'):
        l = [a['adresse'] for a in adr if a['role'] == role]
        if l:
            return l
    return []


# ============================================================================================== intégration (cadres)
_integ_cache: dict = {}


def origines_integration() -> list[str]:
    """Origines autorisées à afficher l'interface dans un cadre (fichier écrit par le moteur, recopié en HA)."""
    try:
        m = os.stat(INTEGRATION).st_mtime_ns
    except OSError:
        return []
    if _integ_cache.get('m') != m:
        try:
            with open(INTEGRATION, encoding='utf-8') as f:
                o = vs.valider_origines((json.load(f) or {}).get('origines') or [])
        except (OSError, ValueError, AttributeError, vs.VsErreur):
            o = []
        _integ_cache.update(m=m, o=o)
    return _integ_cache['o']


def page_integrable(path: str) -> bool:
    """Pages de l'interface qui peuvent s'afficher dans un cadre d'un vCenter enregistré (jamais l'API)."""
    return path == '/' or path.startswith('/static/') or path in ('/auth/login', '/auth/callback')


frame_ancestors = vs.frame_ancestors


@router.get('/integration')
def integration_get(u: User = Depends(auth.need('admin'))):
    o = origines_integration()
    return {'origines': o, 'actif': bool(o)}


@router.put('/integration')
def integration_put(request: Request, body: dict = Body(...), u: User = Depends(auth.need('admin'))):
    try:
        o = vs.valider_origines(body.get('origines'))
    except vs.VsErreur as e:
        raise _erreur(e)
    r = agent.http('vsphere.integration', {'origines': o}, f'{u.name} ({u.role})')
    _integ_cache.clear()
    db.audit(f'{u.name} ({u.role})', _ip(request), 'vsphere.integration', ', '.join(o) or 'désactivée', {'origines': o})
    return {'origines': r['origines'], 'actif': bool(r['origines'])}


# ============================================================================================== lecture
@router.get('/capacites')
def capacites(u: User = Depends(lecture)):
    ha = _ha()
    return {'api': vs.VERSION_API, 'kstore': __version__, 'hostname': socket.gethostname(), 'fonctions': vs.FONCTIONS,
            'ha': bool(ha.get('enabled')), 'tls_sha256': _empreinte()}


NIVEAUX = {'danger': 'critical', 'warn': 'warning', 'info': 'info'}


def _iso(ts) -> str | None:
    try:
        return dt.datetime.fromtimestamp(float(ts), dt.timezone.utc).isoformat().replace('+00:00', 'Z')
    except (TypeError, ValueError):
        return None


def alertes_de(statut: dict) -> list[dict]:
    return [{'niveau': NIVEAUX.get(p.get('level'), 'warning'), 'message': p.get('title') or p.get('key'),
             'message_en': p.get('title_en'), 'depuis': _iso(p.get('first'))} for p in (statut or {}).get('problems') or []]


def sante_de(alertes: list[dict]) -> str:
    niv = {a['niveau'] for a in alertes}
    return 'erreur' if 'critical' in niv else 'avertissement' if 'warning' in niv else 'ok'


def supports_de(d: dict, storage: dict) -> list[dict]:
    out = []
    ss = vs.supports(d)
    for g in d.get('volume_groups') or []:
        o = (storage.get('vgs') or {}).get(g['name']) or {}
        e = {'nom': g['name'], 'type': 'vg', 'total_octets': o.get('size'), 'libre_octets': o.get('free'),
             'fin': ss[g['name']]['fin']}
        tp = o.get('thin_pool') or {}
        if tp.get('size') is not None:
            # pool fin : place des volumes fins (et des snapshots), à côté de l'espace libre du groupe (volumes épais)
            e['fin_total_octets'] = int(tp['size'])
            e['fin_libre_octets'] = int(tp['size'] * (1 - (tp.get('data_percent') or 0) / 100))
        out.append(e)
    for z in d.get('zpools') or []:
        o = (storage.get('zpools') or {}).get(z['name']) or {}
        out.append({'nom': z['name'], 'type': 'zpool', 'total_octets': o.get('size'), 'libre_octets': o.get('free'),
                    'fin': False})
    return out


def _ha_vue(ha: dict) -> dict | None:
    if not ha.get('enabled'):
        return None
    from .main import _ha_ctl
    try:
        dmn = _ha_ctl('status', timeout=10) or {}
    except HTTPException:
        dmn = {}
    ress = ha.get('ressources') or {}
    actif = ha.get('role') == 'active' or any(x.get('role') == 'active' for x in ress.values())
    if dmn.get('peers_alive'):
        vivant = all(dmn['peers_alive'].values())
        pair = ', '.join(sorted(dmn['peers_alive']))
    else:
        vivant, pair = bool(dmn.get('peer_alive')), ha.get('peer')
    dr = ha.get('drbd') or {}
    repl = f"{dr.get('cs')} {dr.get('disk')}/{dr.get('peer_disk')}" if dr.get('up') else 'arrêtée'
    return {'cluster': ha.get('cluster'), 'vip': ha.get('vip'), 'role': 'actif' if actif else 'passif',
            'noeud': ha.get('node'), 'pair': pair, 'pair_vivant': vivant, 'replication': repl,
            'mode': ha.get('mode') or 'ap', 'maintenance': bool(ha.get('maintenance'))}


@router.get('/systeme')
def systeme(u: User = Depends(lecture)):
    d = _desire()
    ha = _ha()
    obs = agent.http('observe', timeout=120)
    storage = obs.get('storage') or {}
    al = alertes_de(_appel('alerts.status', timeout=30, defaut={}))
    sup = supports_de(d, storage)
    tot = sum(s['total_octets'] or 0 for s in sup)
    libre = sum(max(s['libre_octets'] or 0, s.get('fin_libre_octets') or 0) for s in sup)
    net = _appel('net.observe', timeout=60, defaut={})
    return {'revision': vs.revision(d), 'hostname': socket.gethostname(), 'version': __version__,
            'sante': sante_de(al), 'alertes': al,
            'capacite': {'total_octets': tot, 'utilise_octets': max(0, tot - libre), 'libre_octets': libre},
            'supports': sup, 'adresses': adresses(net, ha), 'ha': _ha_vue(ha), 'tls_sha256': _empreinte()}


def datastore_vue(d: dict, nom: str, storage: dict, iscsi: dict, service: list[str], sel_wwn: str) -> dict:
    o = vs.objets(d, nom)
    v = o['volume']
    volume = v['name']
    ob = (storage.get('volumes') or {}).get(volume) or {}
    proto = vs.protocole(v)
    taille = ob.get('fs_size') or ob.get('size') or (v.get('size_gib') or 0) * GIB
    utilise = None
    if proto == 'nfs':
        utilise = ob.get('used')
    elif ob.get('thin') and ob.get('data_percent') is not None and ob.get('size'):
        utilise = int(ob['size'] * float(ob['data_percent']) / 100)
    snaps = sum(1 for s in storage.get('snapshots') or [] if s.get('volume') == volume)
    out = {'nom': nom, 'protocole': proto, 'volume': volume, 'support': v.get('vg') or v.get('zpool'),
           'taille_octets': taille, 'utilise_octets': utilise, 'fin': bool(v.get('thin')), 'nfs': None, 'iscsi': None,
           'snapshots': snaps, 'snapshots_possibles': bool(v.get('zpool') or v.get('thin'))}
    if proto == 'nfs':
        e = o['export']
        out['nfs'] = {'chemin': f'/srv/kstore/{volume}', 'serveurs': service,
                      'clients': [vs.client_affiche(c['host']) for c in (e or {}).get('clients') or []]}
    else:
        t = o['cible'] or {}
        bs = (iscsi.get('backstores') or {}).get(f'ks-{volume}') or {}
        out['iscsi'] = {'iqn': t.get('iqn'), 'lun': 0,
                        'naa': vs.naa_de_wwn(bs.get('wwn') or vs.wwn_de(sel_wwn, volume)),
                        'portails': [f'{a}:{t.get("port", 3260)}' for a in service],
                        'initiateurs': [a['initiator'] for a in t.get('acls') or []]}
    return out


@router.get('/datastores')
def datastores(u: User = Depends(lecture)):
    d = _desire()
    ha = _ha()
    obs = agent.http('observe', timeout=120)
    service = adresses_service(adresses(_appel('net.observe', timeout=60, defaut={}), ha))
    sel_wwn = _sel(ha)[1]
    out = []
    for nom in vs.noms(d):
        try:
            out.append(datastore_vue(d, nom, obs.get('storage') or {}, obs.get('iscsi') or {}, service, sel_wwn))
        except vs.VsErreur as e:
            # volume « vs-… » modifié hors de cette API : listé, mais aucune écriture ne le touchera
            out.append({'nom': nom, 'volume': vs.volume_de(nom), 'erreur': e.message})
    return {'revision': vs.revision(d), 'datastores': out}


@router.get('/datastores/{nom}')
def datastore(nom: str, u: User = Depends(lecture)):
    d = _desire()
    ha = _ha()
    obs = agent.http('observe', timeout=120)
    service = adresses_service(adresses(_appel('net.observe', timeout=60, defaut={}), ha))
    try:
        vs.valider_nom(nom)
        r = datastore_vue(d, nom, obs.get('storage') or {}, obs.get('iscsi') or {}, service, _sel(ha)[1])
    except vs.VsErreur as e:
        raise _erreur(e)
    return {'revision': vs.revision(d), **r}


# ============================================================================================== écritures (tâches)
def _initiateurs(d: dict, nom: str) -> set[str]:
    volume = vs.volume_de(nom)
    return {a['initiator'] for t in d.get('iscsi_targets') or [] if any(l['volume'] == volume for l in t['luns'])
            for a in t.get('acls') or []}


def appliquer(nouveau: dict, avant: dict, nom: str, acteur: str, raison: str, log,
              confirmer: set[str] | None = None) -> dict:
    """Plan du moteur sur le nouvel état, contrôle (rien hors du datastore), apply avec l'empreinte du plan contrôlé
    (le moteur refuse si le plan a changé entre-temps), révision kstore enregistrée."""
    plan = agent.call('plan', {'desired': nouveau, 'secrets': {}}, acteur, timeout=300)
    try:
        conf = vs.controler_plan(plan, nom, confirmer, _initiateurs(avant, nom) | _initiateurs(nouveau, nom))
    except vs.VsErreur as e:
        raise agent.AgentError(e.message, 'plan')
    for u in plan.get('units') or []:
        log(f"plan : {u['title']}")
    res = agent.call('apply', {'desired': nouveau, 'hash': plan['hash'], 'confirm': conf, 'secrets': {}}, acteur,
                     on_log=log, timeout=7200)
    statut = 'applied' if res.get('result') == 'applied' else res.get('result') or 'failed'
    rid = db.add_revision(acteur, raison, nouveau, plan, res, statut)
    if statut != 'applied':
        raise agent.AgentError(f"échec, retour arrière : {res.get('error')}", 'plan')
    return {'revision_kstore': rid, 'unites': len(plan.get('units') or [])}


def lancer(request: Request, u: User, op: str, nom: str, composer, if_match: str | None,
           confirmer: set[str] | None = None, raison: str = '', apres=None) -> JSONResponse:
    """Contrôles synchrones (révision, composition, schéma), puis tâche : recomposition sur l'état du moment (sous
    verrou), plan, contrôle, apply. `apres(log, acteur)` : étape supplémentaire dans la tâche (restauration)."""
    d = _desire()
    rev = vs.revision(d)
    attendue = vs.if_match(if_match)
    if attendue and attendue != rev:
        raise HTTPException(412, f'état modifié depuis la révision {attendue} (révision courante {rev}) : relire')
    try:
        _valider(composer(d))
    except vs.VsErreur as e:
        raise _erreur(e)
    acteur = _acteur(u, request)
    raison = raison or f'vSphere : {op} {nom}'

    def fn(log):
        with _verrou:
            d2 = _desire()
            if attendue and vs.revision(d2) != attendue:
                raise agent.AgentError('état modifié depuis la révision demandée (If-Match) : relire', 'plan')
            try:
                n = _valider(composer(d2))
            except vs.VsErreur as e:
                raise agent.AgentError(e.message, 'plan')
            r = (apres or (lambda log, a, d0, n0: appliquer(n0, d0, nom, a, raison, log, confirmer)))(log, acteur, d2, n)
            try:
                r['revision'] = vs.revision(_desire())
            except Exception:
                pass
            log(f'terminé : datastore {nom}')
            return r

    def done(j):
        db.audit(acteur, _ip(request), f'vsphere.{op}', nom,
                 {'tache': j['id'], 'resultat': (j.get('result') or {}).get('error') or 'ok'},
                 result='ok' if j['state'] == 'done' else j['state'])
    jid = agent.job(f'vsphere.{op}', acteur, fn, done)
    return JSONResponse({'job': jid, 'revision': rev}, status_code=202)


@router.post('/datastores')
def creer(request: Request, body: dict = Body(...), if_match: str | None = Header(None),
          u: User = Depends(ecriture)):
    sel = _sel(_ha())[0]
    nom = body.get('nom') if isinstance(body, dict) else None
    try:
        vs.valider_nom(nom)
    except vs.VsErreur as e:
        raise _erreur(e)
    return lancer(request, u, 'creer', nom, lambda d: vs.creer(d, body, sel), if_match,
                  raison=f"vSphere : nouveau datastore {body.get('protocole')} {nom}")


def _nom(nom: str) -> str:
    try:
        return vs.valider_nom(nom)
    except vs.VsErreur:
        raise HTTPException(404, f'datastore {nom[:40]} inconnu')


@router.post('/datastores/{nom}/agrandir')
def agrandir(nom: str, request: Request, body: dict = Body(...), if_match: str | None = Header(None),
             u: User = Depends(ecriture)):
    _nom(nom)
    return lancer(request, u, 'agrandir', nom, lambda d: vs.agrandir(d, nom, body), if_match,
                  raison=f"vSphere : agrandissement de {nom} à {body.get('taille_gio')} Gio")


@router.put('/datastores/{nom}/acces')
def acces(nom: str, request: Request, body: dict = Body(...), if_match: str | None = Header(None),
          u: User = Depends(ecriture)):
    _nom(nom)
    return lancer(request, u, 'acces', nom, lambda d: vs.acces(d, nom, body), if_match,
                  raison=f'vSphere : accès de {nom}')


def _confirmation(body, nom: str):
    if not isinstance(body, dict) or body.get('confirmer') != nom:
        raise HTTPException(400, f'confirmation : corps {{"confirmer": "{nom}"}} requis')


@router.delete('/datastores/{nom}')
def supprimer(nom: str, request: Request, body: dict | None = Body(None), if_match: str | None = Header(None),
              u: User = Depends(ecriture)):
    _nom(nom)
    _confirmation(body, nom)
    return lancer(request, u, 'supprimer', nom, lambda d: vs.supprimer(d, nom), if_match,
                  confirmer={vs.volume_de(nom)}, raison=f'vSphere : suppression du datastore {nom}')


# ============================================================================================== snapshots
def _snaps(nom: str) -> list[dict]:
    volume = vs.volume_de(nom)
    return [s for s in agent.http('snapshots', timeout=60) if s.get('volume') == volume]


def snapshot_vue(s: dict) -> dict:
    date = None
    try:
        date = dt.datetime.strptime(s['gmt'], '%Y.%m.%d-%H.%M.%S').replace(tzinfo=dt.timezone.utc).isoformat() \
            .replace('+00:00', 'Z')
    except (KeyError, TypeError, ValueError):
        pass
    return {'nom': f"GMT-{s.get('gmt')}", 'date': date, 'taille_octets': s.get('size'), 'id': s.get('id'),
            'politique': s.get('policy')}


def _datastore_existant(nom: str) -> dict:
    _nom(nom)
    d = _desire()
    try:
        vs.objets(d, nom)
    except vs.VsErreur as e:
        raise _erreur(e)
    return d


@router.get('/datastores/{nom}/snapshots')
def snapshots(nom: str, u: User = Depends(lecture)):
    d = _datastore_existant(nom)
    return {'revision': vs.revision(d), 'snapshots': [snapshot_vue(s) for s in _snaps(nom)]}


@router.post('/datastores/{nom}/snapshots')
def snapshot_creer(nom: str, request: Request, body: dict | None = Body(None), u: User = Depends(ecriture)):
    """Snapshot immédiat (synchrone, 201). Le nom est l'horodatage GMT donné par kstore : un « nom » demandé est
    rendu dans « nom_demande » mais n'est pas appliqué (snapshots kstore nommés par leur date)."""
    d = _datastore_existant(nom)
    v = vs.objets(d, nom)['volume']
    if not (v.get('zpool') or v.get('thin')):
        raise HTTPException(422, 'snapshots : datastore sur un pool ZFS ou un volume LVM fin seulement')
    acteur = _acteur(u, request)
    sid = agent.http('snapshot.create', {'volume': vs.volume_de(nom)}, acteur, timeout=300)
    db.audit(acteur, _ip(request), 'vsphere.snapshot.creer', nom, {'id': sid})
    s = next((x for x in _snaps(nom) if x.get('id') == sid), {'id': sid, 'gmt': None})
    r = snapshot_vue(s)
    if isinstance(body, dict) and body.get('nom'):
        r['nom_demande'] = str(body['nom'])[:64]
    return JSONResponse(r, status_code=201)


def _snap(nom: str, snap: str) -> dict:
    s = next((x for x in _snaps(nom) if f"GMT-{x.get('gmt')}" == snap), None)
    if not s:
        raise HTTPException(404, f'snapshot {snap[:40]} inconnu pour le datastore {nom}')
    return s


@router.delete('/datastores/{nom}/snapshots/{snap}')
def snapshot_supprimer(nom: str, snap: str, request: Request, u: User = Depends(ecriture)):
    _datastore_existant(nom)
    s = _snap(nom, snap)
    acteur = _acteur(u, request)
    agent.http('snapshot.delete', {'id': s['id']}, acteur, timeout=300)
    db.audit(acteur, _ip(request), 'vsphere.snapshot.supprimer', nom, {'id': s['id']})
    return {'supprime': snap}


@router.post('/datastores/{nom}/snapshots/{snap}/restaurer')
def snapshot_restaurer(nom: str, snap: str, request: Request, body: dict | None = Body(None),
                       if_match: str | None = Header(None), u: User = Depends(ecriture)):
    """Remet le datastore dans l'état du snapshot (destructif). Le volume est d'abord libéré (export / cible retirés
    par un apply), puis restauré, puis ses accès sont rendus (même IQN, même NAA, mêmes clients)."""
    _datastore_existant(nom)
    _confirmation(body, nom)
    sid = _snap(nom, snap)['id']

    def restaurer(log, acteur, d0, n0):
        libre = _valider(vs.sans_acces(d0, nom))
        log('accès du datastore retirés le temps de la restauration')
        appliquer(libre, d0, nom, acteur, f'vSphere : restauration de {nom} (accès retirés)', log)
        erreur = None
        try:
            agent.call('snapshot.rollback', {'id': sid}, acteur, timeout=900)
            log(f'volume restauré depuis {snap}')
        except agent.AgentError as e:
            erreur = e
        log('accès du datastore rendus')
        r = appliquer(n0, libre, nom, acteur, f'vSphere : restauration de {nom} (accès rendus)', log)
        if erreur:
            raise agent.AgentError(f'restauration impossible ({erreur}) ; accès rendus, données inchangées', 'plan')
        db.audit(acteur, _ip(request), 'vsphere.snapshot.restaurer', nom, {'id': sid})
        return r
    return lancer(request, u, 'restaurer', nom, lambda d: d, if_match, apres=restaurer,
                  raison=f'vSphere : restauration de {nom} depuis {snap}')


# ============================================================================================== tâches
ETATS = {'running': 'en_cours', 'done': 'termine'}


def tache_vue(j: dict) -> dict:
    res = j.get('result') if isinstance(j.get('result'), dict) else {}
    etat = ETATS.get(j.get('state'), 'echec')
    out = {'id': j['id'], 'etat': etat, 'journal': list(j.get('log') or []),
           'erreur': (res.get('error') or 'échec') if etat == 'echec' else None, 'type': j.get('kind'),
           'debut': _iso(j.get('started')), 'fin': _iso(j.get('ended'))}
    if etat == 'termine':
        out['revision'] = res.get('revision')
    return out


def visible(j: dict, u: User) -> bool:
    if not str(j.get('kind') or '').startswith('vsphere.'):
        return False
    if u.role == auth.ROLE_VSPHERE:
        return f'[{u.sub}]' in str(j.get('actor') or '')
    return True


@router.get('/jobs/{jid}')
def tache(jid: str, u: User = Depends(lecture)):
    j = agent.get_job(jid[:32])
    if not j or not visible(j, u):
        raise HTTPException(404, 'tâche inconnue')
    return tache_vue(j)
