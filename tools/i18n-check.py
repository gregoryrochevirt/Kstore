#!/usr/bin/env python3
"""Contrôle de la traduction anglaise de l'interface (2026-12-20).

Recense les textes français des fichiers JS de l'interface (littéraux de chaîne, textes du schéma HA généré) et
vérifie que chacun a une traduction dans kstore/api/static/i18n/en.json (entrée exacte, ou fragment d'un motif).

Usage : python3 tools/i18n-check.py            liste les textes non traduits (code retour 1 s'il en reste)
        python3 tools/i18n-check.py --json     idem, en JSON (pour compléter le dictionnaire)
        python3 tools/i18n-check.py --all      tous les textes français relevés, traduits ou non
        options : --fichiers a.js,b.js (limiter le relevé), --avec lot.json (dictionnaire en plus de en.json)
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
STATIC = RACINE / 'kstore' / 'api' / 'static'
DICO = STATIC / 'i18n' / 'en.json'

# mots qui trahissent une phrase française (en plus des lettres accentuées)
MOTS_FR = set('''le la les un une des du de et ou à au aux pour avec sans sur sous dans est sont pas ne plus
ce cet cette ces son sa ses leur leurs qui que quoi dont par en été être avoir aucun aucune tout toute tous toutes
nouveau nouvelle ajouter supprimer modifier annuler fermer enregistrer appliquer créer choisir nom adresse
disque disques réseau partage partages utilisateur groupe groupes compte comptes mot passe jour mise oui non
lecture écriture taille état actif passif témoin nœud nœuds secours panne rien encore déjà ici selon puis'''.split())
# littéraux sans espace ni accent pris pour du code, sauf mots capitalisés (libellés d'un mot : « Fermer »)
CODE = re.compile(r'^[\w.\-:/#?=&%+*@!$\[\]{}()<>,;|^~\\]*$')
IGNORE = set(json.loads((RACINE / 'tools' / 'i18n-ignore.json').read_text(encoding='utf-8'))) \
    if (RACINE / 'tools' / 'i18n-ignore.json').exists() else set()


def litteraux(src: str):
    """Littéraux de chaîne d'un source JS (commentaires et expressions régulières sautés). Gabarits `…${x}…` :
    parties fixes seulement."""
    i, n, out = 0, len(src), []
    dernier = ''   # dernier caractère significatif (pour distinguer division et expression régulière)
    while i < n:
        c = src[i]
        if c in ' \t\r\n':
            i += 1
            continue
        if src.startswith('//', i):
            i = src.find('\n', i)
            i = n if i < 0 else i
            continue
        if src.startswith('/*', i):
            j = src.find('*/', i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in '\'"`':
            j, buf, parts = i + 1, [], []
            while j < n and src[j] != c:
                if src[j] == '\\' and j + 1 < n:
                    e = src[j + 1]
                    buf.append({'n': '\n', 't': '\t', 'u': None}.get(e, e))
                    if e == 'u':
                        hx = src[j + 2:j + 6]
                        buf[-1] = chr(int(hx, 16)) if re.fullmatch(r'[0-9a-fA-F]{4}', hx) else ''
                        j += 4
                    j += 2
                    continue
                if c == '`' and src.startswith('${', j):
                    parts.append(''.join(buf)); buf = []
                    prof, j = 1, j + 2
                    while j < n and prof:
                        prof += {'{': 1, '}': -1}.get(src[j], 0)
                        j += 1
                    continue
                buf.append(src[j])
                j += 1
            parts.append(''.join(buf))
            out.extend(p for p in parts if p)
            i = j + 1
            dernier = 'x'
            continue
        if c == '/' and (dernier in '' '(,=:[!&|?{};+-*%<>~^' or re.search(r'(return|typeof|case)\s*$', src[max(0, i - 8):i])):
            j, cls = i + 1, False
            while j < n and src[j] != '\n':
                if src[j] == '\\':
                    j += 2
                    continue
                if src[j] == '[':
                    cls = True
                elif src[j] == ']':
                    cls = False
                elif src[j] == '/' and not cls:
                    break
                j += 1
            i = j + 1
            while i < n and src[i].isalpha():
                i += 1
            dernier = 'x'
            continue
        dernier = c if not (c.isalnum() or c in '_$') else 'x'
        i += 1
    return out


def textes_schema(src: str):
    """Textes de ha-schema.js : contenu des balises et aria-label du HTML embarqué, textes des situations."""
    out = []
    for m in re.finditer(r'const HTML = ("(?:[^"\\]|\\.)*");', src):
        html = json.loads(m.group(1))
        out += [t for t in re.findall(r'>([^<>]+)<', html)]
        out += re.findall(r'aria-label="([^"]+)"', html)
        out += re.findall(r'title="([^"]+)"', html)
    for m in re.finditer(r'var (?:S|SIM) = (\{.*?\})[,;]', src):
        try:
            d = json.loads(m.group(1))
        except ValueError:
            continue

        def walk(x):
            if isinstance(x, str):
                out.append(x)
            elif isinstance(x, dict):
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(d)
    import html as _h
    return [_h.unescape(t) for t in out]


def textes_ports(src: str):
    """Textes de ports-data.js (généré par tools/docs/schema-ports.py) : chaînes des données, textes et aria-label
    des schémas SVG. Les références au code (« ref ») et les règles de pare-feu ne sont pas des textes à traduire."""
    import html as _h
    d = json.loads(src[src.index('/*DONNEES*/') + 11:src.index('/*FIN*/')])
    out = []

    def walk(x, cle=None):
        if isinstance(x, str):
            if x.startswith('<svg'):
                out.extend(_h.unescape(t) for t in re.findall(r'>([^<>]+)<', x))
                out.extend(_h.unescape(t) for t in re.findall(r'aria-label="([^"]+)"', x))
            elif cle != 'ref':
                out.append(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                walk(v, k)
        elif isinstance(x, list):
            if cle in ('nft', 'client'):
                out.extend(t for t, com in x if com)
                return
            for v in x:
                walk(v, cle)
    walk(d)
    return out


def francais(s: str) -> bool:
    t = s.strip()
    if len(t) < 2 or not re.search(r'[A-Za-zÀ-ÿœŒ]', t):
        return False
    if t in IGNORE:
        return False
    if re.search(r'[àâçéèêëîïôûùüÿœÀÂÇÉÈÊËÎÏÔÛÙÜŒ«»]', t):
        return True
    if re.match(r'^(https?:|/api/|/static/|#/|\.|--|[a-z-]+:)', t):
        return False
    if CODE.match(t):
        # un seul mot : libellé seulement s'il commence par une majuscule suivie de minuscules
        return bool(re.fullmatch(r"[A-Z][a-z]{2,}", t)) and t not in IGNORE
    mots = set(re.findall(r"[a-zà-ÿœ]+", t.lower()))
    return bool(mots & MOTS_FR)


def arg(nom):
    return sys.argv[sys.argv.index(nom) + 1] if nom in sys.argv else None


def charger():
    exact, pats, fragments = {}, [], []
    for f in [DICO] + ([Path(arg('--avec'))] if arg('--avec') else []):
        if not f.exists():
            continue
        d = json.loads(f.read_text(encoding='utf-8'))
        exact.update(d.get('exact', {}))
        pats += d.get('patterns', [])
        fragments += d.get('fragments', [])
    motifs = [re.compile(p) for p, _ in pats]
    return exact, motifs, [p for p, _ in pats], fragments


def couvert(t: str, exact, motifs, sources, fragments) -> bool:
    s = t.strip()
    if s in exact:
        return True
    if any(m.fullmatch(s) for m in motifs):
        return True
    # fragment d'une phrase construite par concaténation : présent dans la source d'un motif
    nu = re.sub(r'\\(.)', r'\1', '\n'.join(sources))
    return s in nu or s in fragments


def releve():
    vus = {}
    fichiers = [STATIC / 'app.js'] + sorted((STATIC / 'pages').glob('*.js'))
    if arg('--fichiers'):
        garde = set(arg('--fichiers').split(','))
        fichiers = [f for f in fichiers if f.name in garde]
    for f in fichiers:
        src = f.read_text(encoding='utf-8')
        lits = textes_schema(src) if f.name == 'ha-schema.js' else textes_ports(src) if f.name == 'ports-data.js' \
            else litteraux(src)
        for s in lits:
            if francais(s):
                vus.setdefault(s.strip(), set()).add(f.name)
    return vus


def main():
    vus = releve()
    exact, motifs, sources, fragments = charger()
    manque = {s: sorted(f) for s, f in vus.items() if '--all' in sys.argv or not couvert(s, exact, motifs, sources, fragments)}
    if '--json' in sys.argv:
        print(json.dumps(manque, ensure_ascii=False, indent=1))
    else:
        for s, f in sorted(manque.items(), key=lambda x: (x[1], x[0])):
            print(f'{",".join(f)}\t{s}')
        print(f'{len(manque)} texte(s) non traduit(s) sur {len(vus)} relevé(s)', file=sys.stderr)
    return 1 if manque and '--all' not in sys.argv else 0


if __name__ == '__main__':
    sys.exit(main())
