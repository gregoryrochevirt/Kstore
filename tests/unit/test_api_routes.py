"""Routes de l'API ajoutées en 1.1 : page d'accueil versionnée, points de lecture du tableau de bord (authentifiés)."""
import os
import re

from fastapi.testclient import TestClient

from kstore import __version__
from kstore.api import main

c = TestClient(main.app)


def test_index_versionne_les_fichiers_statiques():
    r = c.get('/')
    assert r.status_code == 200 and r.headers['cache-control'] == 'no-store'
    assert '{{v}}' not in r.text
    assert f'/static/app.js?v={__version__}' in r.text and f'/static/styles.css?v={__version__}' in r.text


def test_fichiers_statiques_embarques_sans_cdn():
    static = os.path.join(os.path.dirname(main.__file__), 'static')
    for f in ('icons.svg', 'logo.svg', 'favicon.svg', 'vendor/lucide/LICENSE'):
        assert os.path.isfile(os.path.join(static, f)), f
    for racine, _, fichiers in os.walk(static):
        for f in fichiers:
            if f.endswith(('.js', '.css', '.html')):
                txt = open(os.path.join(racine, f), encoding='utf-8').read()
                assert not re.search(r'(src|href)\s*=\s*["\']https?://|url\(\s*["\']?https?://|@import', txt), f


def test_points_de_lecture_authentifies():
    for p in ('/api/dashboard', '/api/updates/last'):
        assert c.get(p).status_code == 401, p
