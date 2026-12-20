"""Source « github » des mises à jour (1.6.1) : releases publiques sans jeton, source par défaut d'une installation
neuve ; le jeton GitLab n'est jamais envoyé à GitHub."""
import httpx
import pytest

from kstore.api import updates

SHA = 'a' * 64


def _rel(tag, draft=False, pre=False, assets=True):
    v = tag.lstrip('v')
    a = [{'name': f'kstore_{v}_all.deb', 'browser_download_url': f'https://github.com/o/r/releases/download/{tag}/kstore_{v}_all.deb'},
         {'name': f'kstore_{v}_all.deb.sha256', 'browser_download_url': f'https://github.com/o/r/releases/download/{tag}/kstore_{v}_all.deb.sha256'}]
    return {'tag_name': tag, 'name': f'kstore {v}', 'draft': draft, 'prerelease': pre, 'body': f'notes {v}',
            'published_at': '2026-12-20T00:00:00Z', 'assets': a if assets else []}


@pytest.fixture
def faux_reseau(monkeypatch):
    vus = []
    reponses = {}

    def handler(req):
        vus.append(req)
        if req.url.path in reponses:
            code, corps = reponses[req.url.path]
            return httpx.Response(code, json=corps) if not isinstance(corps, (bytes, str)) else httpx.Response(code, content=corps)
        return httpx.Response(404, json={'message': 'Not Found'})

    vrai = httpx.Client
    monkeypatch.setattr(updates.httpx, 'Client', lambda **kw: vrai(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setattr(updates.db, 'read_secret', lambda n: 'jeton-gitlab-secret' if n == 'update-token' else None)
    return vus, reponses


def _cfg(monkeypatch, **c):
    monkeypatch.setattr(updates.db, 'get_setting', lambda k, d=None: c if k == 'updates' else d)


def test_defaut_github_public():
    assert updates.DEFAULT['source'] == 'github' and updates.DEFAULT['github_repo'] == 'gregoryrochevirt/kstore'
    assert updates.DEFAULT['gitlab_url'] == '' and 'github' in updates.SOURCES
    assert updates.DEFAULT['interval_h'] == 24   # vérification une fois par jour (2026-12-20), réglable 1-168 h


def test_github_derniere_version_sans_jeton(monkeypatch, faux_reseau):
    vus, rep = faux_reseau
    _cfg(monkeypatch)
    rep['/repos/gregoryrochevirt/kstore/releases'] = (200, [_rel('v1.6.1'), _rel('v1.7.0', pre=True), _rel('v1.8.0', draft=True),
                                                            _rel('v1.6.2', assets=False), _rel('v1.5.1'), {'tag_name': 'essai'}])
    r = updates.kstore_check('1.6.0')
    assert r['ok'] and r['available'] and r['latest']['version'] == '1.6.1' and r['latest']['notes'] == 'notes 1.6.1'
    assert r['latest']['deb_url'].endswith('/v1.6.1/kstore_1.6.1_all.deb')
    assert vus[0].url.host == 'api.github.com'
    assert 'private-token' not in vus[0].headers and 'authorization' not in vus[0].headers
    assert updates.kstore_check('1.6.1')['available'] is False


def test_github_injoignable(monkeypatch, faux_reseau):
    _, rep = faux_reseau
    _cfg(monkeypatch)
    rep['/repos/gregoryrochevirt/kstore/releases'] = (403, {'message': 'API rate limit exceeded'})
    r = updates.kstore_check('1.6.0')
    assert not r['ok'] and 'injoignable' in r['error']


def test_github_depot_invalide(monkeypatch, faux_reseau):
    _cfg(monkeypatch, source='github', github_repo='../etc')
    assert updates.kstore_check('1.6.0') == {'ok': False, 'error': 'dépôt GitHub invalide', 'current': '1.6.0'}


def test_telechargement_github_sans_jeton(monkeypatch, faux_reseau, tmp_path):
    vus, rep = faux_reseau
    _cfg(monkeypatch)
    monkeypatch.setattr(updates, 'DL_DIR', str(tmp_path))
    import hashlib
    deb = b'paquet'
    rep['/d/kstore_1.6.1_all.deb'] = (200, deb)
    rep['/d/kstore_1.6.1_all.deb.sha256'] = (200, hashlib.sha256(deb).hexdigest() + '  kstore_1.6.1_all.deb\n')
    path, want = updates.kstore_download({'version': '1.6.1', 'deb_url': 'https://objets.example/d/kstore_1.6.1_all.deb',
                                          'sha_url': 'https://objets.example/d/kstore_1.6.1_all.deb.sha256'}, lambda m: None)
    assert open(path, 'rb').read() == deb and want == hashlib.sha256(deb).hexdigest()
    assert all('private-token' not in r.headers for r in vus)


def test_jeton_gitlab_seulement_pour_gitlab(monkeypatch, faux_reseau):
    _cfg(monkeypatch, source='gitlab', gitlab_url='http://gitlab.exemple.lan', project='groupe/kstore')
    assert updates._headers() == {'PRIVATE-TOKEN': 'jeton-gitlab-secret'}
    _cfg(monkeypatch, source='http', http_url='http://depot.exemple.lan')
    assert updates._headers() == {}


def test_gitlab_non_configure(monkeypatch, faux_reseau):
    _cfg(monkeypatch, source='gitlab')
    r = updates.kstore_check('1.6.0')
    assert not r['ok'] and r['error'] == 'source GitLab non configurée'
