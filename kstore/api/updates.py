"""Mises à jour : paquets Debian (via le moteur, apt ; aucune mise à jour automatique, unattended-upgrades est en
conflit avec le paquet kstore) et kstore lui-même. Quatre sources pour kstore :
  - « github » : releases publiques vX.Y.Z de gregoryrochevirt/kstore (API GitHub sans jeton, assets
                 kstore_X.Y.Z_all.deb et .deb.sha256) ; source par défaut d'une installation neuve (1.6.1) ;
  - « gitlab » : releases vX.Y.Z du projet (liens kstore_X.Y.Z_all.deb et .deb.sha256, publiés par la CI) ;
  - « http »   : n'importe quel serveur web servant <url>/kstore-latest.json
                 {"version": "X.Y.Z", "deb": "kstore_X.Y.Z_all.deb", "sha256": "<64 hex>", "notes": "..."}
                 (le .deb est relatif à <url> ; fichier produit par packaging/build-deb.sh) ;
  - envoi manuel d'un .deb depuis la page Système > Mises à jour (aucune source réseau nécessaire).

Vérification automatique planifiée (aucune installation sans clic) ; résultat affiché comme indicateur dans
l'interface. La mise à jour de kstore est lancée par le moteur dans une unité systemd détachée qui revient à la
version précédente si le contrôle de santé échoue.
"""
from __future__ import annotations

import hashlib
import os
import re
import threading
import time
import urllib.parse

import httpx

from . import agent, db

GITHUB_API = 'https://api.github.com'
GITHUB_REPO = 'gregoryrochevirt/kstore'
DEFAULT = {'source': 'github', 'github_repo': GITHUB_REPO, 'gitlab_url': '', 'project': '', 'http_url': '',
           'interval_h': 24, 'auto_check': True}
SOURCES = ('github', 'gitlab', 'http')
DL_DIR = f'{db.VAR}/updates'
VER = re.compile(r'^v?(\d+\.\d+\.\d+)$')


def cfg() -> dict:
    c = dict(DEFAULT)
    c.update(db.get_setting('updates', {}) or {})
    return c


def _vt(v: str):
    return tuple(int(x) for x in re.findall(r'\d+', v)[:3])


def _headers(c: dict | None = None):
    """Jeton GitLab seulement pour la source « gitlab » : jamais envoyé à GitHub ni à un serveur HTTP."""
    if (c or cfg())['source'] != 'gitlab':
        return {}
    tok = db.read_secret('update-token')
    return {'PRIVATE-TOKEN': tok} if tok else {}


def _local(url: str, base: str) -> str:
    """Les liens de release portent l'URL externe de GitLab (external_url) ; un lien vers l'API du même GitLab est
    réécrit sur l'URL configurée dans kstore (joignable depuis le réseau du NAS)."""
    u = urllib.parse.urlsplit(url)
    if u.path.startswith('/api/v4/projects/'):
        b = urllib.parse.urlsplit(base.rstrip('/'))
        return urllib.parse.urlunsplit((b.scheme, b.netloc, b.path + u.path, u.query, ''))
    return url


def kstore_check(current: str | None) -> dict:
    c = cfg()
    if c['source'] == 'http':
        return _http_check(current, c)
    if c['source'] == 'github':
        return _github_check(current, c)
    if not c.get('gitlab_url') or not c.get('project'):
        return {'ok': False, 'error': 'source GitLab non configurée', 'current': current}
    url = c['gitlab_url'].rstrip('/') + f"/api/v4/projects/{urllib.parse.quote(c['project'], safe='')}/releases"
    try:
        with httpx.Client(timeout=20) as cl:
            r = cl.get(url, headers=_headers(c), params={'per_page': 20, 'order_by': 'released_at'})
            r.raise_for_status()
            rels = r.json()
    except (httpx.HTTPError, ValueError) as e:
        return {'ok': False, 'error': f'source des mises à jour injoignable : {e}', 'current': current}
    best = None
    for rel in rels:
        m = VER.match(rel.get('tag_name', ''))
        if not m:
            continue
        v = m.group(1)
        links = {l['name']: _local(l['url'], c['gitlab_url']) for l in rel.get('assets', {}).get('links', [])}
        deb = links.get(f'kstore_{v}_all.deb')
        sha = links.get(f'kstore_{v}_all.deb.sha256')
        if not deb or not sha:
            continue
        if best is None or _vt(v) > _vt(best['version']):
            best = {'version': v, 'deb_url': deb, 'sha_url': sha, 'notes': rel.get('description') or '',
                    'released_at': rel.get('released_at'), 'name': rel.get('name')}
    out = {'ok': True, 'current': current, 'latest': best, 'checked': int(time.time()),
           'available': bool(best and current and _vt(best['version']) > _vt(current))}
    return out


def _github_check(current: str | None, c: dict) -> dict:
    """Releases publiques GitHub (sans jeton : 60 requêtes/h par adresse, largement assez pour une vérification
    toutes les heures au plus). Brouillons et préversions ignorés ; assets kstore_X.Y.Z_all.deb + .deb.sha256."""
    repo = c.get('github_repo') or GITHUB_REPO
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}', repo):
        return {'ok': False, 'error': 'dépôt GitHub invalide', 'current': current}
    try:
        with httpx.Client(timeout=20, follow_redirects=True) as cl:
            r = cl.get(f'{GITHUB_API}/repos/{repo}/releases', params={'per_page': 20},
                       headers={'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'})
            r.raise_for_status()
            rels = r.json()
    except (httpx.HTTPError, ValueError) as e:
        return {'ok': False, 'error': f'source des mises à jour injoignable : {e}', 'current': current}
    best = None
    for rel in rels if isinstance(rels, list) else []:
        m = VER.match(str(rel.get('tag_name', '')))
        if not m or rel.get('draft') or rel.get('prerelease'):
            continue
        v = m.group(1)
        links = {a.get('name'): a.get('browser_download_url') for a in rel.get('assets') or []}
        deb, sha = links.get(f'kstore_{v}_all.deb'), links.get(f'kstore_{v}_all.deb.sha256')
        if not deb or not sha or not str(deb).startswith('https://') or not str(sha).startswith('https://'):
            continue
        if best is None or _vt(v) > _vt(best['version']):
            best = {'version': v, 'deb_url': deb, 'sha_url': sha, 'notes': str(rel.get('body') or '')[:20000],
                    'released_at': rel.get('published_at'), 'name': rel.get('name')}
    return {'ok': True, 'current': current, 'latest': best, 'checked': int(time.time()),
            'available': bool(best and current and _vt(best['version']) > _vt(current))}


def _http_check(current: str | None, c: dict) -> dict:
    base = c['http_url'].rstrip('/')
    if not base:
        return {'ok': False, 'error': 'source HTTP non configurée', 'current': current}
    try:
        with httpx.Client(timeout=20, follow_redirects=True) as cl:
            r = cl.get(base + '/kstore-latest.json')
            r.raise_for_status()
            m = r.json()
    except (httpx.HTTPError, ValueError) as e:
        return {'ok': False, 'error': f'source des mises à jour injoignable : {e}', 'current': current}
    v = str(m.get('version', ''))
    deb = str(m.get('deb', ''))
    sha = str(m.get('sha256', '')).lower()
    if not VER.match(v) or deb != f'kstore_{v}_all.deb' or not re.fullmatch(r'[0-9a-f]{64}', sha):
        return {'ok': False, 'error': 'manifeste kstore-latest.json invalide', 'current': current}
    best = {'version': v, 'deb_url': f'{base}/{deb}', 'sha256': sha, 'notes': str(m.get('notes', ''))[:20000],
            'released_at': m.get('released_at'), 'name': f'kstore {v}'}
    return {'ok': True, 'current': current, 'latest': best, 'checked': int(time.time()),
            'available': bool(current and _vt(v) > _vt(current))}


def kstore_download(latest: dict, log) -> tuple[str, str]:
    os.makedirs(DL_DIR, mode=0o750, exist_ok=True)
    name = f"kstore_{latest['version']}_all.deb"
    if not re.fullmatch(r'kstore_\d+\.\d+\.\d+_all\.deb', name):
        raise ValueError('nom de paquet inattendu')
    path = f'{DL_DIR}/{name}'
    with httpx.Client(timeout=120, follow_redirects=True) as cl:
        log(f'téléchargement de {latest["deb_url"]}')
        if latest.get('sha256'):
            want = latest['sha256']
        else:
            sha = cl.get(latest['sha_url'], headers=_headers())
            sha.raise_for_status()
            want = sha.text.split()[0].strip().lower()
        if not re.fullmatch(r'[0-9a-f]{64}', want):
            raise ValueError('fichier d\'empreinte invalide')
        h = hashlib.sha256()
        with cl.stream('GET', latest['deb_url'], headers=_headers()) as r, open(path + '.part', 'wb') as f:
            r.raise_for_status()
            for chunk in r.iter_bytes(1 << 20):
                f.write(chunk)
                h.update(chunk)
    if h.hexdigest() != want:
        os.unlink(path + '.part')
        raise ValueError('empreinte SHA-256 différente : paquet rejeté')
    os.replace(path + '.part', path)
    os.chmod(path, 0o644)
    log(f'empreinte vérifiée {want[:16]}…')
    return path, want


def store_upload(name: str, data_iter) -> dict:
    """Paquet envoyé depuis la page : contrôle du nom et des métadonnées Debian (dpkg-deb, sans privilège)."""
    import subprocess
    if not re.fullmatch(r'kstore_\d+\.\d+\.\d+_all\.deb', name or ''):
        raise ValueError('nom attendu : kstore_X.Y.Z_all.deb')
    os.makedirs(DL_DIR, mode=0o750, exist_ok=True)
    path = f'{DL_DIR}/{name}'
    h = hashlib.sha256()
    n = 0
    with open(path + '.part', 'wb') as f:
        for chunk in data_iter:
            n += len(chunk)
            if n > 200 << 20:
                raise ValueError('paquet trop gros (200 Mio max)')
            f.write(chunk)
            h.update(chunk)
    p = subprocess.run(['dpkg-deb', '-f', path + '.part', 'Package', 'Version', 'Architecture'],
                       capture_output=True, text=True, timeout=60)
    f = dict(l.split(': ', 1) for l in p.stdout.splitlines() if ': ' in l)
    ver = name.split('_')[1]
    if p.returncode != 0 or f.get('Package') != 'kstore' or f.get('Version') != ver or f.get('Architecture') != 'all':
        os.unlink(path + '.part')
        raise ValueError('ce fichier n\'est pas un paquet kstore valide (nom et métadonnées doivent concorder)')
    os.replace(path + '.part', path)
    os.chmod(path, 0o644)
    return {'path': path, 'version': ver, 'sha256': h.hexdigest(), 'size': n}


def check_all(log=lambda m: None) -> dict:
    """apt update + liste des paquets, et dernière version de kstore. Résultat mémorisé pour l'indicateur."""
    res = {'ts': int(time.time())}
    try:
        agent.call('updates.refresh', {}, 'vérification planifiée', on_log=log, timeout=1200)
        lst = agent.call('updates.list', {}, timeout=300)
        res['apt'] = {'count': len(lst['packages']), 'security': sum(1 for p in lst['packages'] if p['security']),
                      'reboot_required': lst['reboot_required']}
    except agent.AgentError as e:
        res['apt'] = {'error': str(e)}
    try:
        cur = agent.call('selfupdate.status', {}, timeout=60).get('installed')
    except agent.AgentError:
        cur = None
    res['kstore'] = kstore_check(cur)
    db.set_setting('updates_last_check', res)
    return res


def last_check() -> dict:
    """Dernière vérification, « disponible » recalculé sur la version réellement installée (après une mise à jour,
    l'indicateur ne doit plus annoncer la version qu'on vient d'installer)."""
    from .. import __version__
    r = db.get_setting('updates_last_check', {}) or {}
    k = r.get('kstore') or {}
    if k.get('latest'):
        k = dict(k, current=__version__, available=_vt(k['latest']['version']) > _vt(__version__))
        r = dict(r, kstore=k)
    return r


def scheduler():
    def boucle():
        time.sleep(120)
        while True:
            c = cfg()
            last = (db.get_setting('updates_last_check', {}) or {}).get('ts', 0)
            if c['auto_check'] and time.time() - last > c['interval_h'] * 3600:
                try:
                    check_all()
                except Exception as e:
                    db.set_setting('updates_last_check', {'ts': int(time.time()), 'error': str(e)})
            time.sleep(300)
    threading.Thread(target=boucle, daemon=True, name='updates-check').start()
