#!/usr/bin/env python3
"""Captures de l'administration commune (1.7.5) : assistant de premier démarrage aux étapes communes (Code d'enrôlement,
Compte administrateur, Double authentification, Machine, Accès centralisé, Terminé), écran de connexion, menu
Administration dans l'ordre commun, menu utilisateur (Mon compte, Langue, Thème, À propos, Déconnexion), page Mon
compte (mot de passe, activation du TOTP avec QR code), page Accès & sécurité (méthodes d'accès, Keycloak, Active
Directory, comptes locaux), page À propos avec et sans session. Français / anglais, clair / sombre.

Usage (deux instances de démonstration, tools/demo/demo.py) :
  ~/.local/kstore-tools/venv/bin/python tools/demo/demo.py <dossier-admin> 19175 &
  KSTORE_DEMO_ENROLEMENT=1 ~/.local/kstore-tools/venv/bin/python tools/demo/demo.py <dossier-enrolement> 19176 &
  ~/.local/kstore-tools/venv/bin/python tools/demo/captures-admin-commune.py <dossier-admin> <dossier-enrolement> [sortie]
L'assistant crée le compte : entre deux passages, le script remet l'instance d'enrôlement à zéro (base SQLite et
code d'enrôlement de son dossier).
"""
import json
import os
import sqlite3
import sys
import time

from playwright.sync_api import sync_playwright

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
from kstore.api.auth import totp_at  # noqa: E402

ADMIN, ENROL = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
OUT = sys.argv[3] if len(sys.argv) > 3 else os.path.expanduser('~/captures/kstore/admin-commune')
PA, PE = 19175, 19176
CODE = 'ABCD-EF01-2345-6789'
MDP = 'Exemple-de-mot-de-passe-12'
os.makedirs(OUT, exist_ok=True)
faits, erreurs = [], []
FENETRES = []


def remise_a_zero():
    var = os.path.join(ENROL, 'var')
    c = sqlite3.connect(os.path.join(var, 'kstore.db'))
    c.execute('DELETE FROM local_admin')
    c.execute("DELETE FROM setting WHERE key LIKE 'totp-off:%' OR key IN ('oidc', 'ad')")
    c.commit()
    c.close()
    for f in os.listdir(os.path.join(var, 'secrets')):
        if f.startswith('totp-'):
            os.unlink(os.path.join(var, 'secrets', f))
    with open(os.path.join(var, 'secrets', 'enroll-code'), 'w') as f:
        f.write(CODE)


def contexte(nav, theme, lang, cookie=None, w=1440, h=900):
    ctx = nav.new_context(viewport={'width': w, 'height': h}, color_scheme=theme)
    ctx.add_init_script(f"try {{ localStorage.setItem('kstore.lang', '{lang}'); sessionStorage.setItem('kstore.lang.choisie', '{lang}'); localStorage.removeItem('kstore.theme'); }} catch (e) {{}}")
    if cookie:
        ctx.add_cookies([{'name': cookie['name'], 'value': cookie['value'], 'domain': '127.0.0.1', 'path': '/',
                          'secure': True, 'httpOnly': True, 'sameSite': 'Strict'}])
    pg = ctx.new_page()
    # sans session, la lecture de /api/me répond 401 (attendu : page de connexion, À propos sans session)
    pg.on('console', lambda m: m.type == 'error' and not (cookie is None and '401' in m.text)
          and erreurs.append(f'{theme}/{lang} : {m.text}'))
    pg.on('pageerror', lambda e: erreurs.append(f'{theme}/{lang} : {e}'))
    return ctx, pg


def cap(pg, nom, full=False):
    pg.wait_for_timeout(350)
    f = os.path.join(OUT, nom + '.png')
    pg.screenshot(path=f, full_page=full)
    faits.append(f)


with open(os.path.join(ADMIN, 'cookie')) as f:
    COOKIE = json.load(f)

with sync_playwright() as p:
    nav = p.chromium.launch()
    for theme in ('light', 'dark'):
        for lang in ('fr', 'en'):
            s = f'{lang}-{"clair" if theme == "light" else "sombre"}'
            # ------------------------------------------------------------------ assistant de premier démarrage
            remise_a_zero()
            ctx, pg = contexte(nav, theme, lang, h=1000)
            pg.goto(f'http://127.0.0.1:{PE}/#/setup')
            pg.wait_for_selector('input.code-input', timeout=20000)
            cap(pg, f'01-assistant-code-{s}')
            pg.fill('input.code-input', CODE)
            pg.click('.wiz-main button[type=submit]')
            pg.wait_for_selector('.wiz-main input[autocomplete=new-password]')
            mdp = pg.locator('.wiz-main input[autocomplete=new-password]')
            mdp.nth(0).fill(MDP)
            mdp.nth(1).fill(MDP)
            cap(pg, f'02-assistant-compte-{s}')
            if (lang, theme) in (('fr', 'light'), ('en', 'dark')):
                pg.locator('.wiz-main input[type=checkbox]').uncheck()
                cap(pg, f'02b-assistant-compte-sans-totp-{s}')
                pg.locator('.wiz-main input[type=checkbox]').check()
            pg.click('.wiz-main button[type=submit]')
            pg.wait_for_selector('.qr svg')
            cap(pg, f'03-assistant-totp-{s}')
            secret = pg.locator('.qr-secret').inner_text().replace(' ', '')
            # même identifiant d'un passage à l'autre : un code d'une fenêtre déjà servie serait refusé (anti-rejeu) ;
            # fenêtre de 30 s non encore servie ; le serveur accepte la fenêtre précédente, courante et suivante
            fen = max(int(time.time()) // 30, FENETRES[-1] + 1 if FENETRES else 0)
            if fen > int(time.time()) // 30 + 1:
                time.sleep((fen - 1) * 30 - time.time() + 1)
            t = fen * 30 + 15
            FENETRES.append(t // 30)
            pg.fill('.wiz-main input[autocomplete=one-time-code]', totp_at(secret, t))
            pg.click('.wiz-main button[type=submit]')
            try:
                pg.wait_for_selector('text=' + ('Garder ces valeurs' if lang == 'fr' else 'Keep these values'), timeout=8000)
            except Exception:
                pg.screenshot(path=os.path.join(OUT, f'ERREUR-totp-{s}.png'))
                raise
            cap(pg, f'04-assistant-machine-{s}')
            pg.click('text=' + ('Garder ces valeurs' if lang == 'fr' else 'Keep these values'))
            pg.wait_for_selector('.wiz-main input[type=checkbox]')
            boites = pg.locator('.wiz-main > .form > label.check input[type=checkbox]')
            for i in range(boites.count()):
                boites.nth(i).check()
            cap(pg, f'05-assistant-acces-centralise-{s}', full=True)
            pg.click('text=' + ('Passer' if lang == 'fr' else 'Skip'))
            pg.wait_for_selector('.wiz-main dl.kv')
            cap(pg, f'06-assistant-termine-{s}')
            ctx.close()

            # ------------------------------------------------------------------ connexion et À propos sans session
            ctx, pg = contexte(nav, theme, lang)
            pg.goto(f'http://127.0.0.1:{PA}/#/login')
            pg.wait_for_selector('.login-card form')
            cap(pg, f'07-connexion-{s}')
            pg.goto(f'http://127.0.0.1:{PA}/#/about')
            pg.wait_for_selector('.about-bare .about-nom')
            cap(pg, f'08-a-propos-sans-session-{s}')
            ctx.close()

            # ------------------------------------------------------------------ administration (session)
            ctx, pg = contexte(nav, theme, lang, COOKIE, h=1050)
            pg.goto(f'http://127.0.0.1:{PA}/#/access')
            pg.wait_for_selector('.rel.methode')
            cap(pg, f'10-acces-securite-{s}', full=True)
            pg.click('button.tb-user')
            pg.wait_for_selector('.tb-menu:not([hidden])')
            cap(pg, f'11-menu-utilisateur-{s}')
            pg.keyboard.press('Escape')
            pg.goto(f'http://127.0.0.1:{PA}/#/account')
            pg.wait_for_selector('text=' + ('Changer le mot de passe' if lang == 'fr' else 'Change password'))
            cap(pg, f'12-mon-compte-{s}')
            pg.click('button.btn-primary:has-text("' + ('Activer la double authentification' if lang == 'fr' else 'Enable two-factor authentication') + '")')
            pg.wait_for_selector('.qr svg')
            cap(pg, f'13-mon-compte-activer-totp-{s}')
            pg.goto(f'http://127.0.0.1:{PA}/#/about')
            pg.wait_for_selector('.about-page .about-nom')
            cap(pg, f'14-a-propos-{s}')
            ctx.close()
    nav.close()

print('\n'.join(faits))
print(f'{len(faits)} captures dans {OUT}')
if erreurs:
    print('ERREURS de la console :', *erreurs, sep='\n  ')
    sys.exit(1)
