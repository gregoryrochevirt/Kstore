#!/usr/bin/env python3
"""Captures d'écran publiques (README GitHub) depuis l'instance de démonstration tools/demo/demo.py.

Usage : ~/.local/kstore-tools/venv/bin/python tools/demo/captures.py <dossier de demo.py> [port=19100] [sortie=docs/screenshots]
Chaque capture : 1440 px de large, langue (localStorage kstore.lang) et thème (prefers-color-scheme) imposés ;
les erreurs de console sont affichées. Données inventées, adresses RFC 5737. Chaque image est relue à l'œil avant
d'être ajoutée à .local/captures-verifiees.sha256.
"""
import json
import os
import sys

from playwright.sync_api import sync_playwright

DOSSIER = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 19100
RACINE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = sys.argv[3] if len(sys.argv) > 3 else os.path.join(RACINE, 'docs', 'screenshots')
URL = f'http://127.0.0.1:{PORT}'
SEULES = [x for x in os.environ.get('KSTORE_CAPTURES', '').split(',') if x]

# (fichier, route, langue, thème, hauteur, action)
CAPTURES = [
    ('dashboard-en-dark', 'dashboard', 'en', 'dark', 1100, None),
    ('dashboard-fr-light', 'dashboard', 'fr', 'light', 1100, None),
    ('disks-en-light', 'disks', 'en', 'light', 1000, None),
    ('volumes-en-dark', 'volumes', 'en', 'dark', 1000, None),
    ('shares-en-light', 'shares', 'en', 'light', 900, None),
    ('block-fr-dark', 'block', 'fr', 'dark', 720, None),
    ('snapshots-en-dark', 'snapshots', 'en', 'dark', 1000, None),
    ('network-en-light', 'network', 'en', 'light', 1000, None),
    ('ports-en-dark', 'ports', 'en', 'dark', 1100, None),
    ('ports-fr-light', 'ports?d=ha', 'fr', 'light', 1100, None),
    ('about-en-light', 'dashboard', 'en', 'light', 900, 'about'),
    ('about-fr-dark', 'dashboard', 'fr', 'dark', 900, 'about'),
]
PRET = "document.querySelector('#main > .page') && !document.querySelector('#main .loading')"

cookie = json.load(open(os.path.join(DOSSIER, 'cookie')))
os.makedirs(OUT, exist_ok=True)
with sync_playwright() as p:
    nav = p.chromium.launch()
    for nom, route, lang, theme, haut, action in CAPTURES:
        if SEULES and nom not in SEULES:
            continue
        ctx = nav.new_context(viewport={'width': 1440, 'height': haut}, color_scheme=theme, bypass_csp=True,
                              locale='en-US' if lang == 'en' else 'fr-FR')
        ctx.add_cookies([{'name': cookie['name'], 'value': cookie['value'], 'url': URL}])
        ctx.add_init_script(f"try {{ localStorage.setItem('kstore.lang', '{lang}'); localStorage.removeItem('kstore.theme'); }} catch (e) {{}}")
        ctx.request.put(URL + '/api/me/lang', data={'lang': lang}, headers={'x-csrf-token': 'demo-csrf'})   # langue du profil
        pg = ctx.new_page()
        errs = []
        pg.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None)
        pg.on('pageerror', lambda e: errs.append(str(e)))
        pg.goto(f'{URL}/#/{route}')
        pg.wait_for_function(PRET, timeout=15000)
        pg.wait_for_timeout(1200)
        if action == 'about':
            pg.evaluate('K.about()')
            pg.wait_for_selector('.about', timeout=10000)
            pg.wait_for_timeout(600)
        f = os.path.join(OUT, nom + '.png')
        pg.screenshot(path=f)
        print(nom, 'erreurs console :', errs)
        ctx.close()
    nav.close()
