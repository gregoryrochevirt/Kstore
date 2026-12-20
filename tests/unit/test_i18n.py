"""Interface en anglais (2026-12-20) : dictionnaire static/i18n/en.json complet pour les textes français des pages,
motifs valides, préférence de langue par utilisateur."""
import importlib.util
import json
import os
import re
import subprocess
import sys

from fastapi.testclient import TestClient

from kstore.api import main

RACINE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EN = os.path.join(RACINE, 'kstore', 'api', 'static', 'i18n', 'en.json')


def test_dictionnaire_valide():
    d = json.load(open(EN, encoding='utf-8'))
    assert len(d['exact']) > 1000
    for src, out in d['patterns']:
        assert not src.startswith('^') and not src.endswith('$'), src
        assert '(?P<' not in src and '(?<' not in src, src   # syntaxe commune JS / Python
        n = re.compile(src).groups
        for g in re.findall(r'\{(\d+)\}', out):
            assert 1 <= int(g) <= n, (src, out)
    for k, v in d['exact'].items():
        assert k == k.strip() and v, k


def test_aucun_texte_francais_non_traduit():
    r = subprocess.run([sys.executable, os.path.join(RACINE, 'tools', 'i18n-check.py')], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[:3000]


def test_motifs_sur_phrases_construites():
    spec = importlib.util.spec_from_file_location('i18n_check', os.path.join(RACINE, 'tools', 'i18n-check.py'))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    d = json.load(open(EN, encoding='utf-8'))
    motifs = [(re.compile(s), o) for s, o in d['patterns']]

    def t(s, prof=0):
        if s in d['exact']:
            return d['exact'][s]
        for rx, o in motifs:
            x = rx.fullmatch(s)
            if x and prof < 4:
                return re.sub(r'\{(\d+)\}', lambda g: t(x.group(int(g.group(1))).strip(), prof + 1) if x.group(int(g.group(1))) else '', o)
        return s
    assert t('Erreur : Le nom saisi ne correspond pas.') == 'Error: The name entered does not match.'
    assert t('Ajouté aux changements en attente : vol1.') == 'Added to pending changes: vol1.'


def test_langue_par_utilisateur_authentifiee():
    c = TestClient(main.app)
    assert c.put('/api/me/lang', json={'lang': 'en'}).status_code == 401


def test_a_propos_authentifie():
    c = TestClient(main.app)
    assert c.get('/api/about').status_code == 401
