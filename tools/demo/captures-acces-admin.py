#!/usr/bin/env python3
"""Captures de l'écran d'accès admin (1.7.4) : assistant de premier démarrage, étape « Compte local de secours » avec la
case « Activer la double authentification », le QR code (SVG du serveur) et le secret dessous, en clair / sombre et
français / anglais ; puis la même étape case décochée. QR code relu par le décodeur jsQR si KSTORE_JSQR=<dossier
node_modules> est donné.

Usage : KSTORE_DEMO_ENROLEMENT=1 ~/.local/kstore-tools/venv/bin/python tools/demo/demo.py <dossier> 19101 &
        ~/.local/kstore-tools/venv/bin/python tools/demo/captures-acces-admin.py [port=19101] [sortie=~/captures/kstore]
"""
import os
import sys

from playwright.sync_api import sync_playwright

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 19101
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.expanduser('~/captures/kstore')
URL = f'http://127.0.0.1:{PORT}/#/setup'
os.makedirs(OUT, exist_ok=True)
faits = []
with sync_playwright() as p:
    nav = p.chromium.launch()
    for theme in ('light', 'dark'):
        for lang in ('fr', 'en'):
            ctx = nav.new_context(viewport={'width': 1280, 'height': 1000}, color_scheme=theme)
            ctx.add_init_script(f"try {{ localStorage.setItem('kstore.lang', '{lang}'); localStorage.removeItem('kstore.theme'); }} catch (e) {{}}")
            pg = ctx.new_page()
            erreurs = []
            pg.on('console', lambda m: m.type == 'error' and erreurs.append(m.text))
            pg.goto(URL)
            pg.wait_for_selector('input.code-input', timeout=20000)
            pg.fill('input.code-input', 'ABCD-EF01-2345-6789')
            pg.locator('form button[type=submit]').click()
            pg.wait_for_selector('.qr svg', timeout=20000)
            nom = f'{OUT}/kstore-acces-admin-qr-{"clair" if theme == "light" else "sombre"}-{lang}.png'
            pg.screenshot(path=nom, full_page=True)
            faits.append(nom)
            if theme == 'light' and lang == 'fr':
                pg.locator('label.check input[type=checkbox]').first.uncheck()
                nom = f'{OUT}/kstore-acces-admin-sans-totp-clair-fr.png'
                pg.screenshot(path=nom, full_page=True)
                faits.append(nom)
            if erreurs:
                print('erreurs de console :', erreurs)
            ctx.close()
    nav.close()
print('\n'.join(faits))
