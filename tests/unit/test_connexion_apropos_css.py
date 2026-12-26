"""1.7.6 : sur l'écran de connexion, l'icône du lien « À propos de kstore » touchait le texte (aucune règle pour
.login-foot, l'icône et le texte se suivaient sans espace). Règle : lien en inline-flex avec un écart, icône centrée.
Mesure réelle dans Chromium (FR / EN, clair / sombre) : tools/captures-connexion-apropos.py."""
import os
import re

RACINE = os.path.join(os.path.dirname(__file__), '..', '..', 'kstore', 'api', 'static')


def _regle(css: str, selecteur: str) -> str:
    m = re.search(r'(?m)^' + re.escape(selecteur) + r'\s*\{([^}]*)\}', css)
    assert m, f'règle {selecteur} absente de styles.css'
    return m.group(1)


def test_lien_apropos_icone_espacee():
    css = open(os.path.join(RACINE, 'styles.css'), encoding='utf-8').read()
    r = _regle(css, '.login-foot a')
    assert re.search(r'display:\s*inline-flex', r) and re.search(r'align-items:\s*center', r)
    g = re.search(r'gap:\s*(\d+)px', r)
    assert g and int(g.group(1)) >= 4


def test_lien_apropos_toujours_icone_puis_texte():
    js = open(os.path.join(RACINE, 'pages', 'auth.js'), encoding='utf-8').read()
    assert "h('div', { class: 'login-foot' }, h('a', { href: '#/about' }, K.icon('info', 'ico-sm'), 'À propos de kstore'))" in js
