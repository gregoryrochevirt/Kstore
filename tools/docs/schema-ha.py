#!/usr/bin/env python3
"""Génère docs/ha-actif-passif.html : la haute disponibilité actif / passif de kstore.

Deux schémas SVG inline, page autonome (aucune ressource externe) :
  1. le cluster de stockage expliqué simplement, avec 3 situations (tout va bien / maintenance / panne) ;
  2. un exemple de setup (réseau, réplication, disques).

Charte : captures de NSX telles que reprises par automation (styles.css, reseau.css).
Le SVG est dessiné à l'échelle 1:1 (largeur = viewBox) : les tailles de police écrites ici sont les tailles réelles.

Page autonome (2026-12-25) : thème clair et sombre (préférence Auto / Clair / Sombre, Auto suit le système en
direct, mémorisée dans localStorage « kstore-doc.theme »), textes en français et en anglais (sélecteur FR / EN,
défaut : langue du navigateur, mémorisé dans « kstore-doc.lang »). Les deux langues sont embarquées : la
traduction anglaise vient de kstore/api/static/i18n/en.json (comme l'interface) complétée par DOC_EN ; la
génération échoue si un texte visible n'a pas de traduction. Le thème et les langues ne concernent que la page
autonome : pages/ha-schema.css et pages/ha-schema.js (intégrés à l'interface) restent produits comme avant.

Usage : python3 tools/docs/schema-ha.py   (écrit docs/ha-actif-passif.html, pages/ha-schema.css et pages/ha-schema.js)
"""
from html import escape
from pathlib import Path

RACINE = Path(__file__).resolve().parents[2]
OUT = RACINE / 'docs' / 'ha-actif-passif.html'
LOGO = (RACINE / 'kstore' / 'api' / 'static' / 'logo.svg').read_text(encoding='utf-8')
LOGO = LOGO[LOGO.index('<svg'):]

W = 1160  # largeur des deux schémas (px réels)

# --------------------------------------------------------------------------------------------- icônes (trait 1,5)
ICO = {
    'hyperviseur': '<rect x="3" y="4" width="18" height="16" rx="2"/><rect x="6.5" y="7.5" width="4.5" height="4" rx=".8"/>'
                   '<rect x="13" y="7.5" width="4.5" height="4" rx=".8"/><rect x="6.5" y="13" width="4.5" height="4" rx=".8"/>'
                   '<rect x="13" y="13" width="4.5" height="4" rx=".8"/>',
    'linux': '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 10l3 2.5L7 15M12 15h5"/>',
    'windows': '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M12 4v16M3 12h18"/>',
    'admin': '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 8.5h18"/><rect x="9" y="12" width="6" height="5" rx="1"/>'
             '<path d="M10.2 12v-1.2a1.8 1.8 0 0 1 3.6 0V12"/>',
    'adresse': '<path d="M12 21s-6.5-6-6.5-11a6.5 6.5 0 0 1 13 0c0 5-6.5 11-6.5 11z"/><circle cx="12" cy="10" r="2.4"/>',
    'serveur': '<rect x="4" y="3.5" width="16" height="5" rx="1.2"/><rect x="4" y="9.5" width="16" height="5" rx="1.2"/>'
               '<rect x="4" y="15.5" width="16" height="5" rx="1.2"/><path d="M7 6h.01M7 12h.01M7 18h.01M11 6h6M11 12h6M11 18h6"/>',
    'disque': '<ellipse cx="12" cy="6" rx="7.5" ry="2.8"/><path d="M4.5 6v12c0 1.55 3.36 2.8 7.5 2.8s7.5-1.25 7.5-2.8V6"/>'
              '<path d="M4.5 12c0 1.55 3.36 2.8 7.5 2.8s7.5-1.25 7.5-2.8"/>',
    'switch': '<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 10.5h10M14.5 8.5l2.5 2-2.5 2M17 14h-10M9.5 12l-2.5 2 2.5 2"/>',
    'reseau': '<rect x="9" y="3.5" width="6" height="5" rx="1"/><rect x="3" y="15.5" width="6" height="5" rx="1"/>'
              '<rect x="15" y="15.5" width="6" height="5" rx="1"/><path d="M12 8.5v3.5M6 15.5V12h12v3.5"/>',
    'liaison': '<path d="M3 9h18M3 15h18"/><circle cx="3" cy="9" r=".6"/><path d="M7 6v6M17 12v6"/>',
    'pouls': '<path d="M3 12h4l2-5 4 10 2-5h6"/>',
    'cluster': '<rect x="3" y="5" width="7" height="14" rx="1.5"/><rect x="14" y="5" width="7" height="14" rx="1.5"/>'
               '<path d="M10 10h4M10 14h4"/>',
    'temoin': '<path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6z"/><circle cx="12" cy="12" r="2.8"/>',
    'plan': '<rect x="3" y="3" width="7" height="7" rx="1.2"/><rect x="14" y="14" width="7" height="7" rx="1.2"/>'
            '<path d="M6.5 10v4.5a2 2 0 0 0 2 2H14"/>',
}


def ico(nom, x, y, t=24, cls='ico'):
    return (f'<svg class="{cls}" x="{x}" y="{y}" width="{t}" height="{t}" viewBox="0 0 24 24" fill="none" '
            f'stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">{ICO[nom]}</svg>')


def ico_html(nom, cls='ico'):
    return (f'<svg class="{cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICO[nom]}</svg>')


def txt(x, y, t, cls, ancre='start', extra=''):
    return f'<text class="{cls}" x="{x}" y="{y}" text-anchor="{ancre}"{extra}>{escape(t)}</text>'


def K(cle):
    # crochet data-k : la page HA de l'interface y écrit les valeurs réelles du cluster (2026-12-20)
    return f' data-k="{cle}"'


def boite_utilisateur(cx, y, nom, sous, icone, w=190, h=56, kc=''):
    x = cx - w / 2
    s = ['<g class="n">', f'<rect class="boite" x="{x}" y="{y}" width="{w}" height="{h}" rx="3"/>',
         ico(icone, x + 16, y + (h - 24) / 2)]
    if sous:
        s += [txt(x + 52, y + 24, nom, 'nom'), txt(x + 52, y + 42, sous, 'sous', extra=K(kc) if kc else '')]
    else:
        s += [txt(x + 52, y + h / 2 + 4.5, nom, 'nom')]
    s.append('</g>')
    return ''.join(s)


# ------------------------------------------------------------------------------- schéma 1 : le cluster, en clair
def schema_cluster():
    H = 520
    ax, ay, ar = 580, 196, 28            # adresse du stockage
    sw, sh, sy = 250, 150, 320           # serveurs
    ca, cb = 270, 890                    # centres des serveurs
    xa, xb = ca - sw / 2, cb - sw / 2
    yv = 268                             # palier des liens adresse -> serveurs
    yh, yc = 362, 432                    # liens entre serveurs : surveillance, copie
    s = [f'<svg class="schema ap-only" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
         f'aria-label="Cluster de stockage kstore : deux serveurs, une adresse unique">']

    # utilisateurs
    users = [(340, 'Hyperviseurs', 'hyperviseur'), (580, 'Serveurs Linux', 'linux'), (820, 'Serveurs Windows', 'windows')]
    yu, hu = 24, 52
    for cx, nom, i in users:
        s.append(boite_utilisateur(cx, yu, nom, '', i, w=196, h=hu))
    yb, ym = yu + hu, 116
    chemins_u = [f'M340,{yb} V{ym - 8} Q340,{ym} 348,{ym} H{ax}',
                 f'M820,{yb} V{ym - 8} Q820,{ym} 812,{ym} H{ax}',
                 f'M{ax},{yb} V{ay - ar}']
    for d in chemins_u:
        s.append(f'<path class="l" d="{d}"/>')
    s.append(f'<path class="flux" d="M340,{yb} V{ym - 8} Q340,{ym} 348,{ym} H{ax} V{ay - ar}"/>')
    s.append(f'<path class="flux" d="M820,{yb} V{ym - 8} Q820,{ym} 812,{ym} H{ax}"/>')
    s.append(txt(ax - 14, ym + 30, 'tous utilisent la même adresse', 'sous', 'end'))

    # liens adresse -> serveurs (palier commun)
    def vers(cx):
        sgn = -1 if cx < ax else 1
        return (f'M{ax},{ay + ar} V{yv - 8} Q{ax},{yv} {ax + 8 * sgn},{yv} H{cx - 8 * sgn} '
                f'Q{cx},{yv} {cx},{yv + 8} V{sy}')
    for cote, cx in (('a', ca), ('b', cb)):
        s.append(f'<path class="l attente vers-{cote}" d="{vers(cx)}"/>')
        s.append(f'<path class="l actif vers-{cote}" d="{vers(cx)}"/>')
        s.append(f'<path class="flux clair vers-{cote}" d="{vers(cx)}"/>')

    # adresse du stockage
    s.append(f'<g class="n"><circle class="disque" cx="{ax}" cy="{ay}" r="{ar}"/>{ico("adresse", ax - 12, ay - 12)}</g>')
    s.append(txt(ax + ar + 16, ay - 8, 'Adresse du stockage', 'nom'))
    s.append(txt(ax + ar + 16, ay + 11, '10.0.30.30', 'ip', extra=K('vip')))
    s.append(txt(ax + ar + 16, ay + 30, 'pointe vers kstore-01a', 'cible v-ok', extra=K('vers-a')))
    s.append(txt(ax + ar + 16, ay + 30, 'pointe vers kstore-01b', 'cible v-maint v-panne', extra=K('vers-b')))
    s.append(txt(ax - ar - 16, ay + 4, 'une seule adresse, toujours', 'sous', 'end'))
    s.append(txt(ax - ar - 16, ay + 22, 'celle du serveur actif', 'sous', 'end'))

    # serveurs
    def serveur(cote, x, nom, etats, donnees):
        g = [f'<g class="n srv srv-{cote}">', f'<rect class="boite" x="{x}" y="{sy}" width="{sw}" height="{sh}" rx="3"/>',
             f'<g class="corps">{ico("serveur", x + 18, sy + 18, 28, "ico att")}', txt(x + 58, sy + 32, nom, 'nom grand', extra=K('c-nom-' + cote)), ouvrir('c-nom-' + cote)]
        for v, lib, cls in etats:
            g.append(f'<g class="{v}"><circle class="pt {cls}" cx="{x + 63}" cy="{sy + 50}" r="4"{K("c-pt-" + cote)}/>'
                     f'{txt(x + 74, sy + 54.5, lib, "etat " + cls, extra=K("c-etat-" + cote))}</g>')
        g.append(txt(x + sw - 14, sy + 54.5, '', 'sous', 'end', K('c-depuis-' + cote)))
        g.append(f'<line class="filet" x1="{x + 1}" y1="{sy + 78}" x2="{x + sw - 1}" y2="{sy + 78}"/>')
        g.append(ico('disque', x + 20, sy + 96, 24, 'ico att'))
        g.append(txt(x + 58, sy + 104, 'Ses données', 'sous'))
        for v, lib, cls in donnees:
            g.append(txt(x + 58, sy + 124, lib, f'donnee {cls} {v}', extra=K('c-don-' + cote)))
        g.append('</g></g>')
        return ''.join(g)

    s.append(serveur('a', xa, 'kstore-01a',
                     [('v-ok', 'Actif', 'ok'), ('v-maint', 'Maintenance', 'warn'), ('v-panne', 'En panne', 'ko')],
                     [('v-ok', 'À jour, identiques', ''), ('v-maint', 'Mise à jour à son retour', ''),
                      ('v-panne', 'Hors service', '')]))
    s.append(serveur('b', xb, 'kstore-01b',
                     [('v-ok', 'Secours', 'on'), ('v-maint v-panne', 'Actif', 'ok')],
                     [('v-ok', 'À jour, identiques', ''), ('v-maint', 'Note les changements', ''),
                      ('v-panne', 'Complètes, rien de perdu', '')]))

    # entre les serveurs
    x1, x2, xm = xa + sw, xb, (xa + sw + xb) / 2
    s.append(f'<path class="l hb hb-ok" d="M{x1},{yh} H{x2}"/>')
    s.append(f'<path class="l hb hb-off" d="M{x1},{yh} H{x2}"/>')
    s.append(f'<path class="l hb hb-ko" d="M{x1},{yh} H{x2}"/>')
    s.append(txt(xm, yh - 12, 'Ils se surveillent en permanence', 'et v-ok', 'middle', K('hb')))
    s.append(txt(xm, yh - 12, 'Surveillance en pause : arrêt prévu', 'et v-maint', 'middle', K('hb')))
    s.append(txt(xm, yh - 12, 'Plus de nouvelles de 01a depuis ~10 s', 'et ko v-panne', 'middle', K('hb')))
    s.append(f'<path class="l cp cp-ok" d="M{x1},{yc} H{x2}"/>')
    s.append(f'<path class="flux cp-ok" d="M{x1},{yc} H{x2}"/>')
    s.append(f'<path class="l cp cp-off" d="M{x1},{yc} H{x2}"/>')
    s.append(txt(xm, yc - 12, 'Chaque donnée est copiée en temps réel', 'et v-ok', 'middle', K('cp1')))
    s.append(txt(xm, yc + 22, 'sur les deux serveurs', 'et v-ok', 'middle', K('cp2')))
    s.append(txt(xm, yc - 12, 'Copie en pause', 'et v-maint', 'middle', K('cp1')))
    s.append(txt(xm, yc + 22, '01b retient ce qui change', 'et v-maint', 'middle', K('cp2')))
    s.append(txt(xm, yc - 12, 'Copie arrêtée', 'et v-panne', 'middle', K('cp1')))
    s.append(txt(xm, yc + 22, 'tout était déjà sur les deux', 'et v-panne', 'middle', K('cp2')))
    s.append('</svg>')
    return ''.join(s)


# ------------------------------------------------------------------------------- schéma 1 bis : actif / actif
# Deux adresses (A et B), chacune servie par un seul serveur, et un témoin sous les serveurs (2026-12-20).
def schema_cluster_aa():
    H = 600
    axa, axb, ay, ar = 430, 730, 196, 28
    sw, sh, sy = 250, 150, 320
    ca, cb = 270, 890
    xa, xb = ca - sw / 2, cb - sw / 2
    ya, yb_ = 260, 288                   # paliers des liens adresse A / adresse B -> serveurs
    yh, yc = 362, 432
    s = [f'<svg class="schema aa-only" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
         f'aria-label="Cluster de stockage kstore actif / actif : deux serveurs, deux adresses, un témoin">']
    users = [(340, 'Hyperviseurs', 'hyperviseur'), (580, 'Serveurs Linux', 'linux'), (820, 'Serveurs Windows', 'windows')]
    yu, hu = 24, 52
    for cx, nom, i in users:
        s.append(boite_utilisateur(cx, yu, nom, '', i, w=196, h=hu))
    yb, ym = yu + hu, 116
    s.append(f'<path class="l" d="M340,{yb} V{ym - 8} Q340,{ym} 348,{ym} H812 Q820,{ym} 820,{ym - 8} V{yb}"/>')
    s.append(f'<path class="l" d="M580,{yb} V{ym}"/>')
    for x in (axa, axb):
        s.append(f'<path class="l" d="M{x},{ym} V{ay - ar}"/><path class="flux" d="M{x},{ym} V{ay - ar}"/>')
    s.append(txt(580, ym + 30, 'chacun utilise l\'adresse de ses données', 'sous', 'middle'))

    def vers(ax, y, cx):
        sgn = -1 if cx < ax else 1
        return (f'M{ax},{ay + ar} V{y - 8} Q{ax},{y} {ax + 8 * sgn},{y} H{cx - 8 * sgn} Q{cx},{y} {cx},{y + 8} V{sy}')
    for k, ax, y, cibles in (('pa', axa, ya, (('a', ca, 'v-ok'), ('b', cb, 'v-maint v-panne'))),
                             ('pb', axb, yb_, (('a', ca, ''), ('b', cb, 'v-ok v-maint v-panne')))):
        for cote, cx, v in cibles:
            s.append(f'<path class="l actif {k} {k}-{cote} {v}" d="{vers(ax, y, cx)}"/>')
            s.append(f'<path class="flux {k} {k}-{cote} {v}" d="{vers(ax, y, cx)}"/>')
    for k, ax, ancre, dx, nom, ip, vers_ in (('pa', axa, 'end', -1, 'Adresse du stockage A', '10.0.30.30', 'kstore-01a'),
                                             ('pb', axb, 'start', 1, 'Adresse du stockage B', '10.0.30.31', 'kstore-01b')):
        s.append(f'<g class="n"><circle class="disque" cx="{ax}" cy="{ay}" r="{ar}"/>{ico("adresse", ax - 12, ay - 12)}</g>')
        tx = ax + dx * (ar + 16)
        s.append(txt(tx, ay - 8, nom, 'nom', ancre, K('nom-' + k)))
        s.append(txt(tx, ay + 11, ip, 'ip', ancre, K('vip' if k == 'pa' else 'vip-b')))
        s.append(txt(tx, ay + 30, 'pointe vers ' + vers_, 'cible v-ok', ancre, K('vers-' + k)))
        s.append(txt(tx, ay + 30, 'pointe vers kstore-01b', 'cible v-maint v-panne', ancre, K('vers-' + k)))

    def serveur(cote, x, nom, etats, donnees):
        g = [f'<g class="n srv srv-{cote}">', f'<rect class="boite" x="{x}" y="{sy}" width="{sw}" height="{sh}" rx="3"/>',
             f'<g class="corps">{ico("serveur", x + 18, sy + 18, 28, "ico att")}', txt(x + 58, sy + 32, nom, 'nom grand', extra=K('c-nom-' + cote)), ouvrir('c-nom-' + cote)]
        for v, lib, cls in etats:
            g.append(f'<g class="{v}"><circle class="pt {cls}" cx="{x + 63}" cy="{sy + 50}" r="4"{K("c-pt-" + cote)}/>'
                     f'{txt(x + 74, sy + 54.5, lib, "etat " + cls, extra=K("c-sert-" + cote))}</g>')
        g.append(txt(x + sw - 14, sy + 54.5, '', 'sous', 'end', K('c-depuis-' + cote)))
        g.append(f'<line class="filet" x1="{x + 1}" y1="{sy + 78}" x2="{x + sw - 1}" y2="{sy + 78}"/>')
        g.append(ico('disque', x + 20, sy + 96, 24, 'ico att'))
        g.append(txt(x + 58, sy + 104, 'Ses données', 'sous'))
        for v, lib, cls in donnees:
            g.append(txt(x + 58, sy + 124, lib, f'donnee {cls} {v}', extra=K('c-don-' + cote)))
        g.append('</g></g>')
        return ''.join(g)
    s.append(serveur('a', xa, 'kstore-01a',
                     [('v-ok', 'Actif', 'ok'), ('v-maint', 'Maintenance', 'warn'), ('v-panne', 'En panne', 'ko')],
                     [('v-ok', 'A et B à jour', ''), ('v-maint', 'Mise à jour à son retour', ''), ('v-panne', 'Hors service', '')]))
    s.append(serveur('b', xb, 'kstore-01b',
                     [('v-ok', 'Actif', 'ok'), ('v-maint v-panne', 'Actif pour A et B', 'ok')],
                     [('v-ok', 'A et B à jour', ''), ('v-maint', 'Note les changements', ''), ('v-panne', 'Complètes, rien de perdu', '')]))
    x1, x2, xm = xa + sw, xb, (xa + sw + xb) / 2
    s.append(f'<path class="l hb hb-ok" d="M{x1},{yh} H{x2}"/>')
    s.append(f'<path class="l hb hb-off" d="M{x1},{yh} H{x2}"/>')
    s.append(f'<path class="l hb hb-ko" d="M{x1},{yh} H{x2}"/>')
    s.append(txt(xm, yh - 12, 'Ils se surveillent en permanence', 'et v-ok', 'middle', K('hb')))
    s.append(txt(xm, yh - 12, 'Surveillance en pause : arrêt prévu', 'et v-maint', 'middle', K('hb')))
    s.append(txt(xm, yh - 12, 'Plus de nouvelles de 01a', 'et ko v-panne', 'middle', K('hb')))
    s.append(f'<path class="l cp cp-ok" d="M{x1},{yc} H{x2}"/>')
    s.append(f'<path class="flux cp-ok" d="M{x1},{yc} H{x2}"/>')
    s.append(f'<path class="l cp cp-off" d="M{x1},{yc} H{x2}"/>')
    s.append(txt(xm, yc - 12, 'A et B copiées en temps réel', 'et v-ok', 'middle', K('cp1')))
    s.append(txt(xm, yc + 22, 'sur les deux serveurs', 'et v-ok', 'middle', K('cp2')))
    s.append(txt(xm, yc - 12, 'Copie en pause', 'et v-maint', 'middle', K('cp1')))
    s.append(txt(xm, yc + 22, '01b retient ce qui change', 'et v-maint', 'middle', K('cp2')))
    s.append(txt(xm, yc - 12, 'Copie arrêtée', 'et v-panne', 'middle', K('cp1')))
    s.append(txt(xm, yc + 22, 'tout était déjà sur les deux', 'et v-panne', 'middle', K('cp2')))
    # témoin : 3e machine, sous les serveurs, reliée aux deux (il départage, ne stocke rien)
    tw, th, ty = 250, 56, sy + sh + 34
    tx0 = 580 - tw / 2
    for cote, cx, xd in (('a', ca, tx0), ('b', cb, tx0 + tw)):
        sgn = -1 if cx < 580 else 1
        d = f'M{xd},{ty + th / 2} H{cx - 8 * sgn} Q{cx},{ty + th / 2} {cx},{ty + th / 2 - 8} V{sy + sh}'
        s.append(f'<path class="l tm tm-ok tm-{cote}" d="{d}"/><path class="l tm tm-ko tm-{cote}" d="{d}"/>')
    s.append(f'<g class="v-ok v-maint">{boite_utilisateur(580, ty, "Témoin", "voit les deux serveurs", "temoin", w=tw, h=th, kc="tm")}</g>')
    s.append(f'<g class="v-panne">{boite_utilisateur(580, ty, "Témoin", "ne voit plus kstore-01a", "temoin", w=tw, h=th, kc="tm")}</g>')
    s.append(txt(580, ty + th + 22, 'il départage les deux serveurs si l\'un ne répond plus', 'sous', 'middle', K('tm2')))
    s.append('</svg>')
    return ''.join(s)


# ------------------------------------------------------------------------------- schéma 2 : exemple de setup
# Trois réseaux, une couleur NSX chacun : stockage = --rz-prod, management = --rz-lab, réplication = --ico-magenta.
def schema_setup():
    # Disposition (2026-12-20) : management en haut, les deux nœuds, puis le réseau de stockage et ses
    # utilisateurs SOUS les nœuds.
    H = 900
    hb = 44                              # hauteur des barres réseau
    yad, had = 24, 60                    # « Administration », au-dessus du réseau de management (2026-12-20)
    ymg = yad + had + 36                 # barre « réseau de management »
    xmg1, xmg2 = 150, 1010               # assez large pour les ports de management centrés sur les nœuds
    yn, nw, nh = ymg + 100, 370, 380     # nœuds
    yb = yn + nh                         # bas des nœuds
    yst = yb + 70                        # barre « réseau de stockage »
    ca, cb = 270, 890
    xa, xb = ca - nw / 2, cb - nw / 2
    yrep = yn + 212                      # ligne des câbles bond1 (eth1), eth2 = +22 (réplication au-dessus du stockage, 2026-12-20)
    yv = yn - 28                         # palier des variantes « une carte » (au-dessus des nœuds)
    s = [f'<svg class="schema" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
         f'aria-label="Exemple de setup kstore en haute disponibilité : management, stockage, réplication">']

    def barre(x1, x2, y, icone, cls, nom, droite):
        return (f'<g class="n"><rect class="boite" x="{x1}" y="{y}" width="{x2 - x1}" height="{hb}" rx="3"/>'
                f'{ico(icone, x1 + 16, y + 10, 24, "ico " + cls)}</g>'
                + txt(x1 + 52, y + 27, nom, 'nom') + txt(x2 - 16, y + 27, droite, 'ip', 'end', K(cls) if droite else ''))

    # utilisateurs du stockage, sous le réseau de stockage
    yu, hu = yst + hb + 50, 60
    for cx, nom, i in ((300, 'Hyperviseurs', 'hyperviseur'), (580, 'Serveurs Linux', 'linux'),
                       (860, 'Serveurs Windows', 'windows')):
        s.append(f'<path class="l n-st" d="M{cx},{yst + hb} V{yu}"/>')
        s.append('<g class="ap-only">' + boite_utilisateur(cx, yu, nom, 'accès via 10.0.30.30', i, w=200, h=hu, kc='acces') + '</g>')
        s.append('<g class="aa-only">' + boite_utilisateur(cx, yu, nom, 'accès via A ou B', i, w=200, h=hu, kc='acces') + '</g>')
    s.append(barre(60, 1100, yst, 'switch', 'c-st', 'Réseau de stockage', '10.0.30.0/24'))
    s.append(barre(xmg1, xmg2, ymg, 'switch', 'c-mg', 'Réseau de management', ''))
    s.append(f'<g class="var-port var-vst">{txt(xmg2 - 16, ymg + 27, "10.0.0.0/24", "ip", "end", K("c-mg"))}</g>')
    s.append(f'<g class="var-vmg">{txt(xmg2 - 16, ymg + 27, "10.0.10.0/24", "ip", "end", K("c-mg"))}</g>')

    # administration -> réseau de management (au-dessus)
    s.append(f'<path class="l n-mg" d="M580,{yad + had} V{ymg}"/>')
    s.append(boite_utilisateur(580, yad, 'Administration', 'interface web HTTPS', 'admin', w=210, h=had))
    # actif / actif : le témoin, joint par le réseau de management (2026-12-20)
    s.append(f'<g class="aa-only"><path class="l n-mg tm-l" d="M890,{yad + had} V{ymg}"/>'
             + boite_utilisateur(890, yad, 'Témoin', '10.0.0.33', 'temoin', w=230, h=had, kc='tm-ip') + '</g>')

    def geo(cote, x):
        d = -1 if cote == 'a' else 1                           # sens vers l'extérieur
        # ports centrés sur le nœud (2026-12-20) : management en haut, stockage dédié en bas
        ext = x + nw / 2                                       # port dédié au stockage (en bas)
        intr = x + nw / 2                                      # eth0 (management, en haut)
        xo = x - 14 if cote == 'a' else x + nw + 14            # descente le long du nœud (variantes « une carte »)
        xs = intr - 3 * d                                      # départ du VLAN de stockage, à côté du management
        return d, ext, intr, xo, xs

    # flux clients -> nœud actif (01a ; 01b dans la page HA quand il est l'actif)
    for cote, x, cls in (('a', xa, 'fa'), ('b', xb, 'fb')):
        d, ext, intr, xo, xs = geo(cote, x)
        s.append(f'<path class="flux f-st var-port {cls}" d="M{ext},{yst} V{yb + 6}"/>')
        s.append(f'<path class="flux f-st var-vst var-vmg {cls}" d="M{xo},{yst} V{yv + 8} Q{xo},{yv} {xo - 8 * d},{yv} '
                 f'H{xs + 8 * d} Q{xs},{yv} {xs},{yv + 8} V{yn - 6}"/>')

    # raccordements des nœuds
    for cote, x in (('a', xa), ('b', xb)):
        d, ext, intr, xo, xs = geo(cote, x)
        # management : eth0 (haut du nœud) -> barre de management
        s.append(f'<path class="l n-mg lk-mg-{cote}" d="M{intr},{yn} V{ymg + hb}"/>')
        s.append(f'<rect class="port lk-mg-{cote}" x="{intr - 6}" y="{yn - 6}" width="12" height="12" rx="2"/>')
        s.append(txt(intr + 12 if cote == 'a' else intr - 12, yn - 12, 'eth0', 'et', 'start' if cote == 'a' else 'end', K('l-mi-' + cote)))
        # variante port dédié : eth3 (bas du nœud) -> barre de stockage, en dessous
        s.append(f'<g class="var-port"><path class="l n-st lk-st-{cote}" d="M{ext},{yb} V{yst}"/>'
                 f'<rect class="port lk-st-{cote}" x="{ext - 6}" y="{yb - 6}" width="12" height="12" rx="2"/>'
                 f'{txt(ext - 12 if cote == "a" else ext + 12, yb + 22, "eth3", "et", "end" if cote == "a" else "start", K("l-si-" + cote))}</g>')
        # variantes « une carte » : le stockage part du même port eth0, contourne le nœud et descend au stockage
        s.append(f'<g class="var-vmg">{txt(intr + 12 if cote == "a" else intr - 12, ymg + hb + 20, "VLAN 10 · eth0.10", "et mg", "start" if cote == "a" else "end", K("l-mv-" + cote))}</g>')
        s.append(f'<g class="var-vst var-vmg"><path class="l n-st lk-st-{cote}" d="M{xs},{yn - 6} V{yv + 8} '
                 f'Q{xs},{yv} {xs + 8 * d},{yv} H{xo - 8 * d} Q{xo},{yv} {xo},{yv + 8} V{yst}"/>'
                 f'</g><g class="var-vst">{txt((xs + xo) / 2, yv - 6, "VLAN 30 · eth0.30", "et st", "middle", K("l-sv-" + cote))}</g>'
                 f'<g class="var-vmg">{txt((xs + xo) / 2, yv - 6, "eth0, sans VLAN", "et st", "middle", K("l-sv-" + cote))}</g>')
    def noeud(cote, x, nom, role, role_cls, mg, st_ip, rep, flottante):
        y = yn
        tx = x + 58
        inner = x + nw if cote == 'a' else x
        g = ['<g class="n">', f'<rect class="boite nd-{cote}" x="{x}" y="{y}" width="{nw}" height="{nh}" rx="3"/>',
             ico('serveur', x + 20, y + 20, 26), txt(tx, y + 38, nom, 'nom grand', extra=K('s-nom-' + cote)), ouvrir('s-nom-' + cote),
             # place pour « Maintenance » / « Injoignable » dans le cadre du nœud
             f'<g class="ap-only"><circle class="pt {role_cls}" cx="{x + nw - 110}" cy="{y + 33}" r="4"{K("s-pt-" + cote)}/>',
             txt(x + nw - 100, y + 37.5, role, f'etat {role_cls}', extra=K('s-role-' + cote)), '</g>',
             f'<g class="aa-only"><circle class="pt ok" cx="{x + nw - 140}" cy="{y + 33}" r="4"{K("s-pt-" + cote)}/>',
             txt(x + nw - 130, y + 37.5, 'Actif', 'etat ok', extra=K('s-role-' + cote)), '</g>',
             f'<line class="filet" x1="{x + 1}" y1="{y + 60}" x2="{x + nw - 1}" y2="{y + 60}"/>',
             # management
             ico('reseau', x + 22, y + 76, 22, 'ico c-mg'), txt(tx, y + 92, 'Management', 'nom'),
             f'<g class="var-port var-vst">{txt(tx + 92, y + 92, "eth0", "ip", extra=K("s-mi-" + cote))}{txt(tx + 132, y + 92, "sans VLAN", "sous", extra=K("s-mv-" + cote))}'
             f'{txt(tx, y + 114, mg[0], "ip", extra=K("s-mip-" + cote))}</g>',
             f'<g class="var-vmg">{txt(tx + 92, y + 92, "eth0.10", "ip", extra=K("s-mi-" + cote))}{txt(tx + 150, y + 92, "VLAN 10 sur eth0", "sous", extra=K("s-mv-" + cote))}'
             f'{txt(tx, y + 114, mg[1], "ip", extra=K("s-mip-" + cote))}</g>',
             txt(tx, y + 134, 'interface web, administration, surveillance', 'sous'),
             f'<line class="filet" x1="{x + 1}" y1="{y + 152}" x2="{x + nw - 1}" y2="{y + 152}"/>',
             # stockage
             ico('disque', x + 22, y + 288, 22, 'ico c-st'), txt(tx, y + 304, 'Stockage', 'nom'),
             f'<g class="var-vst">{txt(tx + 70, y + 304, "eth0.30", "ip", extra=K("s-si-" + cote))}{txt(tx + 128, y + 304, "VLAN 30 sur eth0", "sous", extra=K("s-sv-" + cote))}</g>',
             f'<g class="var-port">{txt(tx + 70, y + 304, "eth3", "ip", extra=K("s-si-" + cote))}{txt(tx + 108, y + 304, "port séparé", "sous", extra=K("s-sv-" + cote))}</g>',
             f'<g class="var-vmg">{txt(tx + 70, y + 304, "eth0", "ip", extra=K("s-si-" + cote))}{txt(tx + 108, y + 304, "sans VLAN", "sous", extra=K("s-sv-" + cote))}</g>',
             txt(tx, y + 326, st_ip, 'ip', extra=K('s-sip-' + cote)), txt(tx + 100, y + 326, 'adresse du nœud', 'sous', extra=K('s-sipt-' + cote))]
        # actif / actif : la pastille dit quelle(s) adresse(s) ce nœud porte (A, B ou les deux)
        g.append(f'<g class="aa-only"><rect class="pill st" x="{tx}" y="{y + 338}" width="248" height="24" rx="3"{K("s-pill-" + cote)}/>'
                 f'{txt(tx + 12, y + 354.5, "10.0.30.30" if cote == "a" else "10.0.30.31", "pill-ip", extra=K("s-pillv-" + cote) + " data-c=\"s-pillip-" + cote + "\"")}'
                 f'{txt(tx + 112, y + 354.5, "adresse A" if cote == "a" else "adresse B", "pill-t", extra=K("s-pillab-" + cote) + " data-c=\"s-pillt-" + cote + "\"")}</g>')
        g.append('<g class="ap-only">')
        if flottante:
            g.append(f'<rect class="pill st" x="{tx}" y="{y + 338}" width="248" height="24" rx="3"{K("s-pill-" + cote)}/>'
                     f'{txt(tx + 12, y + 354.5, "10.0.30.30", "pill-ip", extra=K("vip") + " data-c=\"s-pillip-" + cote + "\"")}'
                     f'{txt(tx + 112, y + 354.5, "adresse flottante", "pill-t", extra=K("s-pillt-" + cote))}')
        else:
            g.append(f'<rect class="pill attente" x="{tx}" y="{y + 338}" width="248" height="24" rx="3"{K("s-pill-" + cote)}/>'
                     f'{txt(tx + 12, y + 354.5, "10.0.30.30", "pill-ip off", extra=K("vip") + " data-c=\"s-pillip-" + cote + "\"")}'
                     f'{txt(tx + 112, y + 354.5, "reprise si bascule", "pill-t off", extra=K("s-pillt-" + cote))}')
        g.append('</g>')
        g += [f'<line class="filet" x1="{x + 1}" y1="{y + 272}" x2="{x + nw - 1}" y2="{y + 272}"/>',
              ico('liaison', x + 22, y + 166, 22, 'ico c-rp'), txt(tx, y + 182, 'Réplication', 'nom'),
              txt(tx + 86, y + 182, 'bond1', 'ip', extra=K('s-ri-' + cote)), txt(tx + 132, y + 182, '= eth1 + eth2', 'sous', extra=K('s-rs-' + cote)),
              txt(tx, y + 204 + 8, rep, 'ip', extra=K('s-rip-' + cote)),
              txt(tx, y + 234, 'non routé, 2 câbles directs', 'sous', extra=K('s-rn-' + cote)),
              # disque de données HA dans la section Réplication, disque système retiré (2026-12-20)
              ico('disque', x + 22, y + 241, 20), txt(tx, y + 256, 'Disque de données HA', 'sous', extra=K('s-dk-' + cote))]
        for i, eth in enumerate(('eth1', 'eth2')):
            py = yrep + i * 22
            g.append(f'<rect class="port {"rep2 lk-rp2-" if i else "lk-rp-"}{cote}" x="{inner - 6}" y="{py - 6}" width="12" height="12" rx="2"/>')
            g.append(txt(inner - 14, py + 4.5, eth, 'et', 'end', K(f'l-r{i}-' + cote)) if cote == 'a' else txt(inner + 14, py + 4.5, eth, 'et', extra=K(f'l-r{i}-' + cote)))
        g.append('</g>')
        return ''.join(g)

    # câbles directs bond1
    x1, x2, xm = xa + nw + 6, xb - 6, (xa + nw + xb) / 2
    for i in range(2):
        py = yrep + i * 22
        r2 = ' rep2' if i else ''   # second câble : masqué quand la réplication tient sur une seule carte (page HA)
        s.append(f'<path class="l n-rp {"lk-rp2 rep2" if i else "lk-rp"}" d="M{x1},{py} H{x2}"/>')
        s.append(f'<path class="flux f-rp{r2}" d="M{x1},{py} H{x2}"/>')
    s.append(txt(xm, yrep - 16, 'bond1 : 2 câbles directs', 'et rp', 'middle', K('l-rep')))
    # même texte que le schéma du cluster (état réel de la copie), 2026-12-20
    s.append(txt(xm, yrep + 46, 'Copie en temps réel', 'et', 'middle', K('cp1')))
    s.append(txt(xm, yrep + 64, 'configuration identique', 'et', 'middle', K('cp2')))
    # derniers échanges, sur deux lignes faute de place entre les nœuds (2026-12-20)
    s.append(txt(xm, yrep + 86, 'Surveillance par', 'et', 'middle', K('hb-r')))
    s.append(txt(xm, yrep + 104, 'deux chemins', 'et', 'middle', K('hb-m')))
    # adresse du stockage et nœud qui la porte, comme sur le schéma du cluster (2026-12-20)
    s.append(f'<g class="ap-only">{txt(xm, yrep + 134, "Adresse du stockage 10.0.30.30", "et", "middle", K("st-adr"))}</g>')
    s.append(f'<g class="aa-only">{txt(xm, yrep + 134, "Adresse du stockage A 10.0.30.30", "et", "middle", K("st-adr"))}</g>')
    s.append(txt(xm, yrep + 152, 'pointe vers kstore-01a', 'cible', 'middle', K('st-vers')))
    s.append(f'<g class="aa-only">{txt(xm, yrep + 178, "Adresse du stockage B 10.0.30.31", "et", "middle", K("st-adr-b"))}'
             f'{txt(xm, yrep + 196, "pointe vers kstore-01b", "cible", "middle", K("st-vers-b"))}</g>')

    s.append(noeud('a', xa, 'kstore-01a', 'Actif', 'ok', ('10.0.0.31', '10.0.10.31'), '10.0.30.31', '10.0.20.31', True))
    s.append(noeud('b', xb, 'kstore-01b', 'Secours', 'on', ('10.0.0.32', '10.0.10.32'), '10.0.30.32', '10.0.20.32', False))

    yl = yu + hu + 34
    s.append(ico('pouls', xa, yl - 15, 20))
    s.append(txt(xa + 30, yl, 'Surveillance par deux chemins : la réplication (bond1) et le management (eth0).', 'sous', extra=K('surv')))
    s.append('</svg>')
    return ''.join(s)


# ------------------------------------------------------------------------------- 3 nœuds sans témoin (2026-12-20)
# Trois serveurs, trois adresses (A, B, C) ; chaque serveur sert ses données et garde la copie de celles du voisin
# (anneau A : 01a → 01b, B : 01b → 01c, C : 01c → 01a). Pas de témoin : la majorité (2 sur 3) décide.
W3 = 1100  # plus étroit que les schémas à 2 nœuds : tient dans le panneau de la page HA sans défilement
C3 = (('a', 190, 'kstore-01a'), ('b', 550, 'kstore-01b'), ('c', 910, 'kstore-01c'))
R3 = (('A', 'a', 'b', '10.0.30.41'), ('B', 'b', 'c', '10.0.30.42'), ('C', 'c', 'a', '10.0.30.43'))
CX3 = {x: cx for x, cx, _ in C3}


def schema_cluster_n3():
    H = 600
    ay, ar = 196, 26
    sw, sh, sy = 240, 150, 330
    yc = sy + sh / 2                     # copies entre voisins (01a-01b, 01b-01c)
    yr = sy + sh + 46                    # copie C (01c -> 01a), sous les serveurs
    s = [f'<svg class="schema n3-only" width="{W3}" height="{H}" viewBox="0 0 {W3} {H}" role="img" '
         f'aria-label="Cluster de stockage kstore à 3 serveurs : trois adresses, chacune servie par un serveur">']
    yu, hu = 24, 52
    for cx, nom, i in ((330, 'Hyperviseurs', 'hyperviseur'), (550, 'Serveurs Linux', 'linux'), (770, 'Serveurs Windows', 'windows')):
        s.append(boite_utilisateur(cx, yu, nom, '', i, w=196, h=hu))
    yb, ym = yu + hu, 116
    s.append(f'<path class="l" d="M330,{yb} V{ym}"/><path class="l" d="M770,{yb} V{ym}"/><path class="l" d="M550,{yb} V{ym}"/>')
    # repère de chaque adresse à gauche du centre de son serveur : les libellés (à droite) ne se chevauchent pas
    s.append(f'<path class="l" d="M{CX3["a"] - 60},{ym} H{CX3["c"] - 60}"/>')
    for r, x0, _, _ in R3:
        cx = CX3[x0] - 60
        s.append(f'<path class="l" d="M{cx},{ym} V{ay - ar}"/><path class="flux" d="M{cx},{ym} V{ay - ar}"/>')
    s.append(txt(476, ym + 22, 'chacun utilise l\'adresse de ses données', 'sous', 'end'))
    # adresse r -> serveur qui la sert (un chemin par serveur possible ; la page HA montre le serveur réel)
    paliers = {'A': 262, 'B': 278, 'C': 294}
    for r, x0, x1, _ in R3:
        ax, y, k = CX3[x0] - 60, paliers[r], 'ABC'.index(r)
        for x, cx, _ in C3:
            if x == x0:
                d = f'M{ax},{ay + ar} V{sy}'
            else:
                sgn = -1 if cx < ax else 1
                tx = cx - 30 + 15 * k if sgn > 0 else cx + 30 + 15 * k   # arrivées distinctes, hors du lien propre
                d = f'M{ax},{ay + ar} V{y - 8} Q{ax},{y} {ax + 8 * sgn},{y} H{tx - 8 * sgn} Q{tx},{y} {tx},{y + 8} V{sy}'
            v = ('v-ok' if (r, x) == ('A', 'a') else 'v-ok v-maint v-panne' if x == x0
                 else 'v-maint v-panne' if (r, x) == ('A', 'b') else 'n3x')
            s.append(f'<path class="l actif n3v n3v-{r}-{x} {v}" d="{d}"/><path class="flux n3v n3v-{r}-{x} {v}" d="{d}"/>')
    for r, x0, _, ip in R3:
        ax = CX3[x0] - 60
        s.append(f'<g class="n"><circle class="disque" cx="{ax}" cy="{ay}" r="{ar}"/>{ico("adresse", ax - 12, ay - 12)}</g>')
        an, tx = 'start', ax + ar + 12
        s.append(txt(tx, ay - 8, 'Adresse du stockage ' + r, 'nom', an, K('n3-nom-' + r)))
        s.append(txt(tx, ay + 11, ip, 'ip', an, K('n3-vip-' + r)))
        s.append(txt(tx, ay + 30, 'pointe vers kstore-01' + x0, 'cible' + (' v-ok' if r == 'A' else ''), an, K('n3-vers-' + r)))
        if r == 'A':
            s.append(txt(tx, ay + 30, 'pointe vers kstore-01b', 'cible v-maint v-panne', an, K('n3-vers-' + r)))
    for x, cx, nom in C3:
        x0 = cx - sw / 2
        etats = {'a': [('v-ok', 'Actif', 'ok'), ('v-maint', 'Maintenance', 'warn'), ('v-panne', 'En panne', 'ko')],
                 'b': [('v-ok', 'Actif', 'ok'), ('v-maint v-panne', 'Actif pour A et B', 'ok')],
                 'c': [('v-ok v-maint v-panne', 'Actif', 'ok')]}[x]
        don = {'a': [('v-ok', 'A à jour · copie de C', ''), ('v-maint', 'Mise à jour à son retour', ''), ('v-panne', 'Hors service', '')],
               'b': [('v-ok', 'B à jour · copie de A', ''), ('v-maint v-panne', 'A et B, rien de perdu', '')],
               'c': [('v-ok', 'C à jour · copie de B', ''), ('v-maint v-panne', 'C à jour · copie de B', '')]}[x]
        g = [f'<g class="n srv3 srv3-{x}">', f'<rect class="boite" x="{x0}" y="{sy}" width="{sw}" height="{sh}" rx="3"/>',
             f'<g class="corps">{ico("serveur", x0 + 18, sy + 18, 28, "ico att")}', txt(x0 + 58, sy + 32, nom, 'nom grand', extra=K('c3-nom-' + x)), ouvrir('c3-nom-' + x)]
        for v, lib, cls in etats:
            g.append(f'<g class="{v}"><circle class="pt {cls}" cx="{x0 + 63}" cy="{sy + 50}" r="4"{K("c3-pt-" + x)}/>'
                     f'{txt(x0 + 74, sy + 54.5, lib, "etat " + cls, extra=K("c3-etat-" + x))}</g>')
        g.append(f'<line class="filet" x1="{x0 + 1}" y1="{sy + 78}" x2="{x0 + sw - 1}" y2="{sy + 78}"/>')
        g.append(ico('disque', x0 + 20, sy + 96, 24, 'ico att'))
        g.append(txt(x0 + 58, sy + 104, 'Ses données', 'sous'))
        for v, lib, cls in don:
            g.append(txt(x0 + 58, sy + 124, lib, f'donnee {cls} {v}', extra=K('c3-don-' + x)))
        g.append('</g></g>')
        s.append(''.join(g))
    # copies : A entre 01a et 01b, B entre 01b et 01c, C de 01c à 01a (sous les serveurs)
    chemins = {'A': f'M{190 + sw / 2},{yc} H{550 - sw / 2}', 'B': f'M{550 + sw / 2},{yc} H{910 - sw / 2}',
               'C': f'M910,{sy + sh} V{yr - 8} Q910,{yr} 902,{yr} H198 Q190,{yr} 190,{yr - 8} V{sy + sh}'}
    for r, d in chemins.items():
        coupe = ' cut-a' if r in ('A', 'C') else ''
        s.append(f'<path class="l cp3 cp3-{r}{coupe}" d="{d}"/><path class="flux cp3f cp3f-{r}{coupe}" d="{d}"/>')
    for r, xm, y in (('A', 370, yc - 10), ('B', 730, yc - 10)):
        s.append(txt(xm, y, 'copie ' + r, 'et', 'middle', K('n3-cp-' + r)))
    s.append(txt(550, yr - 10, 'copie C', 'et', 'middle', K('n3-cp-C')))
    s.append(txt(550, yr + 26, 'Chaque donnée est copiée sur le serveur voisin avant d\'être confirmée ; les trois se surveillent.', 'sous', 'middle', K('n3-surv')))
    s.append(txt(550, yr + 46, 'Pas de témoin : un serveur ne reprend des données que s\'il voit au moins un des deux autres.', 'sous', 'middle', K('n3-quorum')))
    s.append('</svg>')
    return ''.join(s)


def schema_setup_n3():
    hb = 44
    yad, had = 24, 60
    ymg = yad + had + 36
    yn, nw, nh = ymg + 100, 320, 330
    yb = yn + nh
    yrp = yb + 60                        # barre « réseau de réplication »
    yst = yrp + hb + 50                  # barre « réseau de stockage »
    yu, hu = yst + hb + 46, 60           # utilisateurs du stockage
    H = yu + hu + 60
    s = [f'<svg class="schema n3-only" width="{W3}" height="{H}" viewBox="0 0 {W3} {H}" role="img" '
         f'aria-label="Exemple de setup kstore à 3 nœuds : management, réplication, stockage">']

    def barre(x1, x2, y, icone, cls, nom, droite, kc):
        return (f'<g class="n"><rect class="boite" x="{x1}" y="{y}" width="{x2 - x1}" height="{hb}" rx="3"/>'
                f'{ico(icone, x1 + 16, y + 10, 24, "ico " + cls)}</g>'
                + txt(x1 + 52, y + 27, nom, 'nom') + txt(x2 - 16, y + 27, droite, 'ip', 'end', K(kc)))
    s.append(f'<path class="l n-mg" d="M550,{yad + had} V{ymg}"/>')
    s.append(boite_utilisateur(550, yad, 'Administration', 'interface web HTTPS', 'admin', w=210, h=had))
    for cx, nom, i in ((300, 'Hyperviseurs', 'hyperviseur'), (550, 'Serveurs Linux', 'linux'), (800, 'Serveurs Windows', 'windows')):
        s.append(f'<path class="l n-st" d="M{cx},{yst + hb} V{yu}"/>')
        s.append(boite_utilisateur(cx, yu, nom, 'accès via A, B ou C', i, w=200, h=hu, kc='acces3'))
    for x, cx, nom in C3:
        x0 = cx - nw / 2
        pr, ps = cx - 70, cx + 70        # ports bas : réplication à gauche, stockage à droite
        s.append(f'<path class="l n-mg lk3-mg-{x}" d="M{cx},{yn} V{ymg + hb}"/>')
        s.append(f'<rect class="port lk3-mg-{x}" x="{cx - 6}" y="{yn - 6}" width="12" height="12" rx="2"/>')
        s.append(f'<g class="var-port var-vst">{txt(cx + 12, yn - 12, "eth0", "et", extra=K("l3-mi-" + x))}</g>')
        s.append(f'<g class="var-vmg">{txt(cx + 12, yn - 12, "eth0.10 · VLAN 10", "et mg", extra=K("l3-mi-" + x))}</g>')
        s.append(f'<path class="l n-rp lk3-rp-{x}" d="M{pr},{yb} V{yrp + hb / 2}"/><path class="flux f-rp lk3f-rp-{x}" d="M{pr},{yb} V{yrp + hb / 2}"/>')
        s.append(f'<rect class="port lk3-rp-{x}" x="{pr - 6}" y="{yb - 6}" width="12" height="12" rx="2"/>')
        s.append(txt(pr - 12, yb + 22, 'eth1', 'et', 'end', K('l3-ri-' + x)))
        s.append(f'<g class="var-port"><path class="l n-st lk3-st-{x}" d="M{ps},{yb} V{yst}"/>'
                 f'<rect class="port lk3-st-{x}" x="{ps - 6}" y="{yb - 6}" width="12" height="12" rx="2"/>'
                 f'{txt(ps + 12, yb + 22, "eth2", "et", extra=K("l3-si-" + x))}</g>')
        # VLAN : le stockage part du même port eth0, longe le nœud par la droite jusqu'au réseau de stockage
        xo = x0 + nw + 14
        s.append(f'<g class="var-vst var-vmg"><path class="l n-st lk3-st-{x}" d="M{cx + 6},{yn - 6} V{yn - 22} H{xo - 8} '
                 f'Q{xo},{yn - 22} {xo},{yn - 14} V{yst}"/></g>')
        s.append(f'<g class="var-vst">{txt(xo - 6, yst - 10, "eth0.30 · VLAN 30", "et st", "end", K("l3-si-" + x))}</g>')
        s.append(f'<g class="var-vmg">{txt(xo - 6, yst - 10, "eth0, sans VLAN", "et st", "end", K("l3-si-" + x))}</g>')
    s.append(f'<g class="var-port var-vst">{barre(12, 1092, ymg, "switch", "c-mg", "Réseau de management", "10.0.0.0/24", "c3-mg")}</g>')
    s.append(f'<g class="var-vmg">{barre(12, 1092, ymg, "switch", "c-mg", "Réseau de management", "VLAN 10 · 10.0.10.0/24", "c3-mg")}</g>')
    # réseau de réplication en bus fin (2026-12-20 : « Corrige ») : point de jonction là où chaque eth1 s'y
    # branche ; le bus saute les câbles de stockage par un pont (fil qui passe sans contact)
    ybus = yrp + hb / 2
    prs = [cx - 70 for _, cx, _ in C3]
    def bus(croisements, cls):
        d, xs = f'M{prs[0]},{ybus}', sorted(c for c in croisements if prs[0] < c < prs[-1])
        for c in xs:
            d += f' H{c - 7} A7,7 0 0 1 {c + 7},{ybus}'
        d += f' H{prs[-1]}'
        return f'<g class="{cls}"><path class="l n-rp bus3" d="{d}"/></g>'
    s.append(bus([cx + 70 for _, cx, _ in C3], 'var-port'))
    s.append(bus([cx + nw / 2 + 14 for _, cx, _ in C3], 'var-vst var-vmg'))
    for (x, cx, _), pr in zip(C3, prs):
        s.append(f'<circle class="jonction lk3-rp-{x}" cx="{pr}" cy="{ybus}" r="4.5"/>')
    s.append(f'<g class="et-bus">{txt(prs[0] - 12, ybus - 34, "Réseau de", "et rp", "end")}'
             f'{txt(prs[0] - 12, ybus - 19, "réplication", "et rp", "end")}'
             f'{txt(prs[0] - 12, ybus - 4, "10.0.20.0/24", "et", "end", K("c3-rp-net"))}'
             f'{txt(prs[0] - 12, ybus + 16, "non routé", "et", "end", K("c3-rp"))}</g>')
    s.append(barre(12, 1092, yst, 'switch', 'c-st', 'Réseau de stockage', '10.0.30.0/24', 'c3-st'))
    ips = {'a': 31, 'b': 32, 'c': 33}
    roles = {'a': ('A', 'C'), 'b': ('B', 'A'), 'c': ('C', 'B')}
    vips = {'a': '10.0.30.41', 'b': '10.0.30.42', 'c': '10.0.30.43'}
    for x, cx, nom in C3:
        x0, tx, n = cx - nw / 2, cx - nw / 2 + 54, ips[x]
        own, cp = roles[x]
        g = ['<g class="n">', f'<rect class="boite nd3-{x}" x="{x0}" y="{yn}" width="{nw}" height="{nh}" rx="3"/>',
             ico('serveur', x0 + 18, yn + 18, 26), txt(tx, yn + 36, nom, 'nom grand', extra=K('s3-nom-' + x)), ouvrir('s3-nom-' + x),
             f'<circle class="pt ok" cx="{x0 + nw - 140}" cy="{yn + 32}" r="4"{K("s3-pt-" + x)}/>',
             txt(x0 + nw - 130, yn + 36.5, 'Actif', 'etat ok', extra=K('s3-role-' + x)),
             f'<line class="filet" x1="{x0 + 1}" y1="{yn + 56}" x2="{x0 + nw - 1}" y2="{yn + 56}"/>',
             ico('reseau', x0 + 18, yn + 70, 22, 'ico c-mg'), txt(tx, yn + 86, 'Management', 'nom'),
             f'<g class="var-port var-vst">{txt(tx + 92, yn + 86, "eth0", "ip", extra=K("s3-mi-" + x))}'
             f'{txt(tx, yn + 106, f"10.0.0.{n}", "ip", extra=K("s3-mip-" + x))}</g>',
             f'<g class="var-vmg">{txt(tx + 92, yn + 86, "eth0.10", "ip", extra=K("s3-mi-" + x))}'
             f'{txt(tx + 150, yn + 86, "VLAN 10", "sous", extra=K("s3-mv-" + x))}{txt(tx, yn + 106, f"10.0.10.{n}", "ip", extra=K("s3-mip-" + x))}</g>',
             f'<line class="filet" x1="{x0 + 1}" y1="{yn + 122}" x2="{x0 + nw - 1}" y2="{yn + 122}"/>',
             ico('liaison', x0 + 18, yn + 136, 22, 'ico c-rp'), txt(tx, yn + 152, 'Réplication', 'nom'),
             txt(tx + 86, yn + 152, 'eth1', 'ip', extra=K('s3-ri-' + x)),
             txt(tx, yn + 172, f'10.0.20.{n}', 'ip', extra=K('s3-rip-' + x)),
             ico('disque', x0 + 18, yn + 182, 20), txt(tx, yn + 196, f'Disques HA : {own} et copie de {cp} à jour', 'sous', extra=K('s3-dk-' + x)),
             f'<line class="filet" x1="{x0 + 1}" y1="{yn + 214}" x2="{x0 + nw - 1}" y2="{yn + 214}"/>',
             ico('disque', x0 + 18, yn + 228, 22, 'ico c-st'), txt(tx, yn + 244, 'Stockage', 'nom'),
             f'<g class="var-port">{txt(tx + 70, yn + 244, "eth2", "ip", extra=K("s3-si-" + x))}{txt(tx + 108, yn + 244, "port séparé", "sous", extra=K("s3-sv-" + x))}</g>',
             f'<g class="var-vst">{txt(tx + 70, yn + 244, "eth0.30", "ip", extra=K("s3-si-" + x))}{txt(tx + 128, yn + 244, "VLAN 30 sur eth0", "sous", extra=K("s3-sv-" + x))}</g>',
             f'<g class="var-vmg">{txt(tx + 70, yn + 244, "eth0", "ip", extra=K("s3-si-" + x))}{txt(tx + 108, yn + 244, "sans VLAN", "sous", extra=K("s3-sv-" + x))}</g>',
             txt(tx, yn + 264, f'10.0.30.{n}', 'ip', extra=K('s3-sip-' + x)),
             f'<rect class="pill st" x="{tx}" y="{yn + 280}" width="{nw - 72}" height="24" rx="3"{K("s3-pill-" + x)}/>',
             txt(tx + 12, yn + 296.5, vips[x], 'pill-ip', extra=K('s3-pillv-' + x) + f' data-c="s3-pillip-{x}"'),
             txt(tx + 120, yn + 296.5, 'adresse ' + own, 'pill-t', extra=K('s3-pillt-' + x) + f' data-c="s3-pillt-{x}"'),
             '</g>']
        s.append(''.join(g))
    yl = yu + hu + 34
    s.append(ico('pouls', 30, yl - 15, 20))
    s.append(txt(60, yl, 'Surveillance par deux chemins entre les trois nœuds : la réplication (eth1) et le management (eth0).', 'sous', extra=K('surv3')))
    s.append('</svg>')
    return ''.join(s)


SITUATIONS_N3 = {
    'deux': ('ko', 'Panne de deux nœuds (01a et 01b)',
             "kstore-01c est seul : sans majorité, il ne sert plus rien. Il gèle ses écritures puis lâche son adresse : "
             "personne ne sert A, B ni C, mais rien n'est jamais servi en double ni sur une copie douteuse. Dès qu'un "
             "deuxième nœud revient, les deux ont de nouveau la majorité et reprennent les trois adresses tout seuls."),
    'ok': ('ok', 'Tout va bien',
           "Chaque serveur sert ses propres données : kstore-01a l'adresse A, kstore-01b l'adresse B, kstore-01c "
           "l'adresse C. Chaque donnée écrite est copiée sur le serveur voisin avant d'être confirmée (A sur 01b, "
           "B sur 01c, C sur 01a). Pas de témoin : les trois serveurs se surveillent."),
    'maint': ('warn', 'Maintenance de kstore-01a',
              "kstore-01b sert les adresses A et B, kstore-01c garde C. Au retour de kstore-01a, seules les données "
              "modifiées lui sont recopiées, puis l'adresse A lui revient toute seule."),
    'panne': ('ko', 'Panne de kstore-01a',
              "kstore-01b et kstore-01c ne reçoivent plus de nouvelles de kstore-01a. À deux contre un, kstore-01b "
              "prend l'adresse A après une dizaine de secondes, avec sa copie à jour. Un serveur seul (coupé des deux "
              "autres) gèle ses écritures puis lâche son adresse : rien n'est jamais servi en double."),
}


# ------------------------------------------------------------------------------------------- page
CSS = r"""
:root {
  --page: #17242b; --carte: #21333b; --trait-carte: #0e161b; --fond-schema: #1c2a33; --bord-schema: #26353f;
  --lien: #75858f; --boite: #2b3a45; --boite-bord: #6f808b; --disque: #2e3e4a; --disque-bord: #8a9aa5; --ico: #cfd8de;
  --titre: #e9ecef; --corps: #adbbc4; --sous: #aab7c0; --label: #8b979f;
  --on: #49afd9; --ok: #6cbf3b; --ko: #f35e44; --warn: #e8922f; --off: #8a979f; --bouton: #4aaed9;
  --font: 'Inter', 'Metropolis', 'Segoe UI', Roboto, system-ui, sans-serif;
}
* { box-sizing: border-box; }
html, body { margin: 0; }
body { background: var(--page); color: var(--corps); font: 14px/1.5 var(--font);
  -webkit-font-smoothing: antialiased; text-rendering: optimizeLegibility; }
.topbar { height: 48px; background: #000; display: flex; align-items: center; gap: 12px; padding: 0 22px; }
.topbar .logo { width: 28px; height: 28px; display: block; }
.topbar .logo svg { width: 28px; height: 28px; display: block; }
.topbar .produit { color: var(--titre); font-size: 16px; font-weight: 400; letter-spacing: .2px; }
.topbar .sep { width: 1px; height: 28px; background: #2a343b; margin: 0 8px; }
.topbar .doc { color: #c5ccd1; font-size: 14px; }
main { max-width: 1256px; margin: 0 auto; padding: 26px 24px 48px; }
h1 { color: var(--titre); font-weight: 300; font-size: 24px; margin: 0 0 6px; letter-spacing: .1px; }
.chapo { margin: 0 0 24px; color: var(--corps); max-width: 860px; }
.carte { background: var(--carte); border-radius: 3px; box-shadow: 0 1px 0 #2f3c46, 0 2px 3px rgba(0,0,0,.35); margin-bottom: 24px; }
.carte > header { display: flex; align-items: center; gap: 10px; padding: 0 24px; height: 50px; border-bottom: 1px solid var(--trait-carte); }
.carte > header h2 { margin: 0; color: var(--titre); font-size: 14px; font-weight: 500; text-transform: uppercase; letter-spacing: .3px; }
.carte > header .ico { width: 20px; height: 20px; }
.carte > header .ico.c1 { color: var(--on); }
.carte > header .ico.c2 { color: #62a420; }
.carte > header .public { color: var(--sous); font-size: 13px; margin-left: 4px; }
.legende { margin-left: auto; display: flex; gap: 18px; font-size: 13px; color: var(--sous); }
.legende span { display: inline-flex; align-items: center; gap: 7px; }
.legende i { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
.legende i.ok { background: var(--ok); } .legende i.on { background: var(--on); }
.legende i.warn { background: var(--warn); } .legende i.ko { background: var(--ko); }
.corps-carte { padding: 20px 24px 24px; }
.situations { display: flex; align-items: center; gap: 12px; margin-bottom: 18px; flex-wrap: wrap; }
.situations .lib { font-size: 12px; text-transform: uppercase; letter-spacing: .8px; color: var(--sous); margin-right: 6px; }
.btn { font: 500 12px/1 var(--font); text-transform: uppercase; letter-spacing: 1.2px; height: 36px; padding: 0 20px;
  border-radius: 3px; border: 1px solid var(--bouton); background: transparent; color: var(--bouton); cursor: pointer;
  transition: background .12s, color .12s; }
.btn:hover { background: rgba(74,174,217,.12); }
.btn:focus-visible { outline: 1px solid #fff; outline-offset: 2px; }
.btn[aria-pressed="true"] { background: var(--bouton); color: #0e1a20; }
.panneau { background: var(--fond-schema); border: 1px solid var(--bord-schema); border-radius: 3px; overflow-x: auto; }
.schema { display: block; margin: 0 auto; font-family: var(--font); overflow: visible; }
.explication { display: flex; gap: 14px; align-items: flex-start; margin-top: 16px; padding: 12px 16px;
  background: #1b2730; border: 1px solid #33434f; border-left: 3px solid var(--ok); border-radius: 2px; min-height: 76px; }
.explication.warn { border-left-color: var(--warn); } .explication.ko { border-left-color: var(--ko); }
.explication b { display: block; color: var(--titre); font-weight: 600; font-size: 14px; margin-bottom: 2px; }
.explication p { margin: 0; color: var(--corps); font-size: 14px; }
.note { font-size: 13px; color: var(--sous); margin: 14px 0 0; }
table { width: 100%; border-collapse: collapse; margin-top: 18px; font-size: 13px; }
th { text-align: left; font-weight: 500; font-size: 12px; color: var(--sous); text-transform: uppercase; letter-spacing: .6px;
  padding: 9px 12px; border-bottom: 1px solid var(--trait-carte); }
td { padding: 10px 12px; border-bottom: 1px solid #2c3d46; color: var(--titre); }
td .s { color: var(--sous); }
td.ip { font-variant-numeric: tabular-nums; color: #d9e9f2; }
footer { text-align: center; color: var(--sous); font-size: 12px; margin-top: 8px; }

/* --- SVG : charte topologie NSX (reseau.css) --- */
.schema text { font-family: var(--font); }
.l { fill: none; stroke: var(--lien); stroke-width: 1.25; stroke-linecap: round; }
.l.actif { stroke: var(--on); stroke-width: 1.5; }
.l.attente { stroke-dasharray: 3 5; }
.flux { fill: none; stroke: var(--on); stroke-width: 2.5; stroke-linecap: round; stroke-dasharray: 0 16;
  animation: flux 1.4s linear infinite; }
.flux.clair { stroke: #dff3fb; stroke-width: 2.25; }
@keyframes flux { to { stroke-dashoffset: -16; } }
.boite { fill: var(--boite); stroke: var(--boite-bord); stroke-width: 1; }
.disque { fill: var(--disque); stroke: var(--disque-bord); stroke-width: 1.25; }
.port { fill: var(--disque); stroke: var(--disque-bord); stroke-width: 1.25; }
.filet { stroke: #3a4b58; stroke-width: 1; }
.ico { color: var(--ico); }
.nom { fill: var(--titre); font-size: 13px; font-weight: 500; }
.nom.grand { font-size: 15px; }
.sous { fill: var(--sous); font-size: 12px; }
.ip { fill: #d9e9f2; font-size: 12.5px; font-variant-numeric: tabular-nums; }
.cible { fill: var(--on); font-size: 12.5px; }
.ko-t, .cible.ko-t { fill: #ff8f7c; }
.warn-t { fill: #f2b066; }
.jonction { fill: #f476c4; stroke: none; }
.ouvrir { display: none; cursor: pointer; }
.ouvrir .ouv { fill: none; stroke: #49afd9; stroke-width: 1.5; stroke-linecap: round; stroke-linejoin: round; }
.ouvrir .ouv-fond { fill: transparent; stroke: none; }
.ouvrir:hover .ouv-fond { fill: rgba(73, 175, 217, .18); }
.et { fill: var(--sous); font-size: 12px; paint-order: stroke; stroke: var(--fond-schema); stroke-width: 6px; stroke-linejoin: round; }
.et.ko { fill: #ff8f7c; }
.etat { font-size: 13px; }
.etat.ok { fill: #9fd57a; } .etat.on { fill: #8fd0ec; } .etat.warn { fill: #f2b066; } .etat.ko { fill: #ff8f7c; }
.pt.ok { fill: var(--ok); } .pt.on { fill: var(--on); } .pt.warn { fill: var(--warn); } .pt.ko { fill: var(--ko); }
.donnee { fill: var(--titre); font-size: 13px; }
.pill.on { fill: rgba(73,175,217,.14); stroke: var(--on); stroke-width: 1; }
.pill.attente { fill: none; stroke: var(--lien); stroke-width: 1; stroke-dasharray: 3 3; }
.pill-ip { fill: #dff3fb; font-size: 12.5px; font-variant-numeric: tabular-nums; }
.pill-t { fill: #8fd0ec; font-size: 12px; }
.pill-ip.off, .pill-t.off { fill: var(--sous); }

/* --- situations du schéma 1 --- */
.v-ok, .v-maint, .v-panne, .hb, .cp, .cp-ok, .vers-a, .vers-b { display: none; }
[data-etat="ok"] .v-ok, [data-etat="maint"] .v-maint, [data-etat="panne"] .v-panne { display: inline; }
[data-etat="ok"] .hb-ok, [data-etat="maint"] .hb-off, [data-etat="panne"] .hb-ko { display: inline; }
.hb-off, .cp-off { stroke-dasharray: 3 5; }
.hb-ko { stroke: var(--ko); stroke-dasharray: 5 4; stroke-width: 1.5; }
[data-etat="ok"] .cp-ok, [data-etat="maint"] .cp-off, [data-etat="panne"] .cp-off { display: inline; }
[data-etat="ok"] .vers-a.actif, [data-etat="ok"] .vers-a.flux, [data-etat="ok"] .vers-b.attente { display: inline; }
[data-etat="maint"] .vers-b.actif, [data-etat="maint"] .vers-b.flux, [data-etat="maint"] .vers-a.attente,
[data-etat="panne"] .vers-b.actif, [data-etat="panne"] .vers-b.flux, [data-etat="panne"] .vers-a.attente { display: inline; }
[data-etat="maint"] .srv-a .boite { stroke: var(--warn); stroke-dasharray: 4 3; }
[data-etat="panne"] .srv-a .boite { stroke: var(--ko); stroke-dasharray: 4 3; }
[data-etat="panne"] .srv-a .att { opacity: .45; }
.v-ok, .v-maint, .v-panne, .vers-a, .vers-b, .hb, .cp { animation: apparait .35s ease-out; }
/* actif / actif avec témoin (2026-12-20) : un schéma par mode, liens adresse A / B vers le serveur qui la sert */
[data-mode="aa"] .ap-only, [data-mode="ap"] .aa-only { display: none; }
.pb-a { display: none; }
.flux.pa, .flux.pb { animation: flux 1.4s linear infinite; }
.l.tm { stroke-dasharray: 2 4; }
.tm-ko { display: none; }
[data-tm~="a"] .tm-a.tm-ok, [data-tm~="b"] .tm-b.tm-ok, [data-etat="panne"] .tm-a.tm-ok { display: none; }
[data-tm~="a"] .tm-a.tm-ko, [data-tm~="b"] .tm-b.tm-ko, [data-etat="panne"] .tm-a.tm-ko,
[data-tm~="ko"] .tm-l { display: inline; stroke: var(--ko); stroke-dasharray: 5 4; stroke-width: 1.5; }
.flux.vers-a, .flux.vers-b, .flux.cp-ok { animation: flux 1.4s linear infinite; }
@keyframes apparait { from { opacity: 0; } to { opacity: 1; } }
/* --- les trois réseaux du setup --- */
.n-st { stroke: #6fbfe2; } .n-mg { stroke: #b39cf0; } .n-rp { stroke: #f476c4; }
.ico.c-st { color: #6fbfe2; } .ico.c-mg { color: #b39cf0; } .ico.c-rp { color: #f476c4; }
.carte > header .ico.c-st { color: #6fbfe2; }
.flux.f-st { stroke: #dff3fb; stroke-width: 2.25; } .flux.f-rp { stroke: #fbd3ec; stroke-width: 2.25; }
.et.st { fill: #a9dcf2; } .et.rp { fill: #f9b3dd; }
.pill.st { fill: rgba(111,191,226,.14); stroke: #6fbfe2; stroke-width: 1; }
.legende .ln { display: inline-block; width: 22px; height: 0; border-top: 1.5px solid; }
.legende .ln.st { border-color: #6fbfe2; } .legende .ln.mg { border-color: #b39cf0; } .legende .ln.rp { border-color: #f476c4; }
.var-port, .var-vst, .var-vmg { display: none; animation: apparait .35s ease-out; }
[data-var="port"] .var-port, [data-var="vst"] .var-vst, [data-var="vmg"] .var-vmg { display: inline; }
.flux.var-port, .flux.var-vst, .flux.var-vmg { animation: flux 1.4s linear infinite; }
#setup .flux.fb { display: none; }
.et.mg { fill: #d3c6f7; }
/* 3 nœuds sans témoin (2026-12-20) : schémas propres au mode, masqués dans les deux autres */
[data-mode="n3"] .ap-only, [data-mode="n3"] .aa-only, [data-mode="n3"] .n2-only,
[data-mode="ap"] .n3-only, [data-mode="aa"] .n3-only, .n3x { display: none; }
[data-etat="maint"] .l.cut-a { stroke: var(--warn); stroke-dasharray: 5 4; }
[data-etat="panne"] .l.cut-a { stroke: var(--ko); stroke-dasharray: 5 4; }
[data-etat="maint"] .flux.cut-a, [data-etat="panne"] .flux.cut-a { display: none; }
[data-etat="maint"] .srv3-a .boite { stroke: var(--warn); stroke-dasharray: 4 3; }
[data-etat="panne"] .srv3-a .boite { stroke: var(--ko); stroke-dasharray: 4 3; }
[data-etat="panne"] .srv3-a .att { opacity: .45; }
@media (prefers-reduced-motion: reduce) { .flux { animation: none !important; stroke-dasharray: none; stroke-width: 1.5; } }
"""

SITUATIONS = {
    'ok': ('ok', 'Tout va bien',
           "kstore-01a est actif : il répond à l'adresse 10.0.30.30. Chaque donnée écrite est copiée sur "
           "kstore-01b avant d'être confirmée, les deux serveurs ont donc toujours les mêmes données. "
           "Ils se surveillent en permanence ; kstore-01b est prêt à prendre le relais."),
    'maint': ('warn', 'Maintenance de kstore-01a',
              "kstore-01b prend le relais : l'adresse 10.0.30.30 pointe maintenant vers lui, les utilisateurs "
              "continuent sans rien changer. Pendant ce temps il retient ce qui change. Au retour de kstore-01a, "
              "seules les données modifiées lui sont recopiées, puis il redevient le secours."),
    'panne': ('ko', 'Panne de kstore-01a',
              "Après environ 10 secondes sans nouvelles, kstore-01b prend le relais automatiquement et reprend "
              "l'adresse 10.0.30.30. Aucune donnée confirmée n'est perdue : elle était déjà écrite sur les deux "
              "serveurs. Il n'y a pas d'arbitre extérieur : les deux serveurs décident seuls."),
}

SITUATIONS_AA = {
    'ok': ('ok', 'Tout va bien',
           "Chaque serveur sert ses propres données : kstore-01a répond à l'adresse A, kstore-01b à l'adresse B. "
           "Chaque donnée écrite est copiée sur l'autre serveur avant d'être confirmée. Le témoin, une 3e machine, "
           "voit les deux serveurs."),
    'maint': ('warn', 'Maintenance de kstore-01a',
              "kstore-01b sert les adresses A et B : les utilisateurs continuent sans rien changer. Au retour de "
              "kstore-01a, seules les données modifiées lui sont recopiées, puis l'adresse A lui revient toute seule."),
    'panne': ('ko', 'Panne de kstore-01a',
              "kstore-01b ne reçoit plus de nouvelles de kstore-01a ; le témoin non plus. À deux contre un, kstore-01b "
              "prend l'adresse A après environ 20 secondes. Si seul le lien entre les deux serveurs était coupé, le "
              "témoin les verrait encore tous les deux et rien ne bougerait."),
}

JS = """
(function () {
  var S = __SITUATIONS__, SP = S, SA = __SITUATIONS_AA__, S3 = __SITUATIONS_N3__;
  var zone = document.getElementById('cluster'), boite = document.getElementById('explication');
  var boite2 = document.getElementById('explication2');   // même encadré sous le raccordement (2026-12-20)
  var btns = document.querySelectorAll('#cluster .situations .btn[data-etat]');
  // page de doc : les deux schémas suivent la situation choisie (clés comme la page HA en direct), 2026-12-20
  var SIM = __SIM__, hdoc = document.getElementById('ha-doc'), orig = [];
  if (hdoc) hdoc.querySelectorAll('[data-k], [data-c]').forEach(function (n) {
    orig.push([n, n.hasAttribute('data-k') ? n.textContent : null, n.getAttribute('class')]);
  });
  function simule(e) {
    if (!hdoc) return;
    var mode = zone.getAttribute('data-mode') || 'ap', x = (SIM[mode] || {})[e] || {}, setup = document.getElementById('setup');
    orig.forEach(function (o) { if (o[1] !== null) o[0].textContent = o[1]; if (o[2] !== null) o[0].setAttribute('class', o[2]); });
    ['p3', 'cp3', 'sync3', 's3'].forEach(function (k) { zone.setAttribute('data-' + k, (x[k] || []).join(' ')); });
    setup.setAttribute('data-s3', (x.s3 || []).join(' ')); setup.setAttribute('data-down3', (x.down3 || []).join(' '));
    setup.setAttribute('data-down', (x.down || []).join(' '));
    setup.setAttribute('data-etat', mode === 'n3' ? 'ok' : e); setup.setAttribute('data-souci', x.souci || '');
    zone.setAttribute('data-actif', x.actif || 'a'); setup.setAttribute('data-actif', x.actif || 'a');
    if (mode === 'n3') zone.setAttribute('data-etat', 'ok');   // 3 nœuds : tout vient des attributs ci-dessus
    Object.keys(x.t || {}).forEach(function (k) {
      hdoc.querySelectorAll('[data-k="' + k + '"]').forEach(function (n) { n.textContent = x.t[k]; });
    });
    Object.keys(x.c || {}).forEach(function (k) {
      hdoc.querySelectorAll('[data-k="' + k + '"], [data-c="' + k + '"]').forEach(function (n) {
        var garde = (n.getAttribute('class') || '').split(' ').filter(function (y) { return /^v-|^var-/.test(y); });
        n.setAttribute('class', [x.c[k]].concat(garde).join(' '));
      });
    });
  }
  function montre(e) {
    if (!S[e]) e = 'ok';
    zone.setAttribute('data-etat', e);
    var s = S[e];
    [boite, boite2].forEach(function (x) {
      if (!x) return;
      x.className = 'explication ' + s[0];
      x.querySelector('b').textContent = s[1];
      x.querySelector('p').textContent = s[2];
    });
    btns.forEach(function (b) { b.setAttribute('aria-pressed', b.dataset.etat === e ? 'true' : 'false'); });
    zone.setAttribute('data-sit', e);
    simule(e);
  }
  btns.forEach(function (b) { b.addEventListener('click', function () { montre(b.dataset.etat); }); });
  montre('ok');
  var setup = document.getElementById('setup'), vb = setup.querySelectorAll('.situations .btn');
  vb.forEach(function (b) { b.addEventListener('click', function () {
    setup.setAttribute('data-var', b.dataset.var);
    vb.forEach(function (o) { o.setAttribute('aria-pressed', o === b ? 'true' : 'false'); });
  }); });
  // mode du cluster : actif / passif ou actif / actif avec témoin (2026-12-20)
  var mb = document.querySelectorAll('#cluster .situations .btn[data-mode]');
  mb.forEach(function (b) { b.addEventListener('click', function () {
    zone.setAttribute('data-mode', b.dataset.mode); setup.setAttribute('data-mode', b.dataset.mode);
    var hd = document.getElementById('ha-doc'); if (hd) hd.setAttribute('data-mode', b.dataset.mode);
    S = b.dataset.mode === 'aa' ? SA : b.dataset.mode === 'n3' ? S3 : SP;
    mb.forEach(function (o) { o.setAttribute('aria-pressed', o === b ? 'true' : 'false'); });
    montre(zone.getAttribute('data-sit') || 'ok');
  }); });
})();
"""


def page(inline=True):
    sit = SITUATIONS['ok']
    boutons = ''.join(
        f'<button class="btn" type="button" data-etat="{k}" aria-pressed="{"true" if k == "ok" else "false"}">{escape(v[1] if k == "ok" else ("Maintenance de 01a" if k == "maint" else "Panne de 01a"))}</button>'
        for k, v in SITUATIONS.items()) + \
        '<button class="btn n3-only" type="button" data-etat="deux" aria-pressed="false">Panne de deux nœuds (01a et 01b)</button>'
    legende = ('<div class="legende"><span><i class="ok"></i>Actif</span><span><i class="on"></i>Secours</span>'
               '<span><i class="warn"></i>Maintenance</span><span><i class="ko"></i>En panne</span></div>')
    legende_reseaux = ('<div class="legende"><span><i class="ln st"></i>Stockage</span>'
                       '<span><i class="ln mg"></i>Management</span><span><i class="ln rp"></i>Réplication</span></div>')
    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>kstore — haute disponibilité actif / passif</title>
{'<style>' + CSS + css_doc() + '</style>' if inline else '<link rel="stylesheet" href="schema.css">'}
</head>
<body>
<div class="topbar"><span class="logo">{LOGO}</span><span class="produit">kstore</span><span class="sep"></span>
<span class="doc">Documentation</span></div>
<main id="ha-doc" data-mode="ap">
<h1>Haute disponibilité <span class="ap-only">actif / passif</span><span class="aa-only">actif / actif avec témoin</span><span class="n3-only">à 3 nœuds</span></h1>
<p class="chapo ap-only">Deux serveurs kstore travaillent en équipe : l'un sert les données, l'autre en garde une copie exacte
et prend le relais si besoin. Les utilisateurs ne voient qu'une seule adresse.</p>
<p class="chapo aa-only">Deux serveurs kstore travaillent en même temps : chacun sert ses propres données (A ou B) et garde
une copie exacte de celles de l'autre. Un témoin, 3e machine, les départage si l'un ne répond plus.</p>
<p class="chapo n3-only">Trois serveurs kstore travaillent en même temps : chacun sert ses propres données (A, B ou C) et
garde une copie exacte de celles de son voisin. Sans témoin : la majorité (deux serveurs sur trois) décide.</p>

<section class="carte">
<header>{ico_html('cluster', 'ico c1')}<h2>Le cluster de stockage</h2><span class="public">en clair</span>{legende}</header>
<div class="corps-carte" id="cluster" data-etat="ok" data-mode="ap">
<div class="situations"><span class="lib">Situation</span>{boutons}</div>
<div class="situations" data-groupe="mode"><span class="lib">Mode</span><button class="btn" type="button" data-mode="ap" aria-pressed="true">Actif / passif</button><button class="btn" type="button" data-mode="aa" aria-pressed="false">Actif / actif avec témoin</button><button class="btn" type="button" data-mode="n3" aria-pressed="false">3 nœuds</button></div>
<div class="panneau">{schema_cluster()}{schema_cluster_aa()}{schema_cluster_n3()}</div>
<div class="explication {sit[0]}" id="explication" aria-live="polite"><div><b>{escape(sit[1])}</b><p>{escape(sit[2])}</p></div></div>
</div>
</section>

<section class="carte">
<header>{ico_html('plan', 'ico c2')}<h2 data-k="t-setup">Exemple de setup</h2><span class="public" data-k="t-setup2">technique</span>{legende_reseaux}</header>
<div class="corps-carte" id="setup" data-var="port" data-mode="ap">
<div class="situations" data-groupe="setup"><span class="lib">Raccordement</span><button class="btn" type="button" data-var="port" aria-pressed="true">Ports séparés</button><button class="btn" type="button" data-var="vst" aria-pressed="false">Une carte, stockage en VLAN</button><button class="btn" type="button" data-var="vmg" aria-pressed="false">Une carte, management en VLAN</button></div>
<div class="panneau"><div class="n2-only">{schema_setup()}</div>{schema_setup_n3()}</div>
<div class="explication {sit[0]}" id="explication2" aria-live="polite"><div><b>{escape(sit[1])}</b><p>{escape(sit[2])}</p></div></div>
<table class="n2-only">
<thead><tr><th>Nœud</th><th>Management</th><th>Stockage</th><th>Réplication · bond1</th><th><span class="ap-only">Adresse flottante</span><span class="aa-only">Adresse du stockage</span></th></tr></thead>
<tbody>
<tr><td>kstore-01a</td><td class="ip"><span class="var-port var-vst">eth0 · 10.0.0.31</span><span class="var-vmg">eth0.10 · 10.0.10.31 <span class="s">VLAN 10</span></span></td><td class="ip"><span class="var-port">eth3</span><span class="var-vst">eth0.30</span><span class="var-vmg">eth0</span> · 10.0.30.31<span class="var-vst"> <span class="s">VLAN 30</span></span></td><td class="ip">bond1 · 10.0.20.31</td><td class="ip"><span class="ap-only">10.0.30.30 <span class="s">sur le nœud actif</span></span><span class="aa-only">10.0.30.30 <span class="s">adresse A</span></span></td></tr>
<tr><td>kstore-01b</td><td class="ip"><span class="var-port var-vst">eth0 · 10.0.0.32</span><span class="var-vmg">eth0.10 · 10.0.10.32 <span class="s">VLAN 10</span></span></td><td class="ip"><span class="var-port">eth3</span><span class="var-vst">eth0.30</span><span class="var-vmg">eth0</span> · 10.0.30.32<span class="var-vst"> <span class="s">VLAN 30</span></span></td><td class="ip">bond1 · 10.0.20.32</td><td class="ip"><span class="ap-only">10.0.30.30 <span class="s">sur le nœud actif</span></span><span class="aa-only">10.0.30.31 <span class="s">adresse B</span></span></td></tr>
</tbody>
</table>
<table class="n3-only">
<thead><tr><th>Nœud</th><th>Management</th><th>Réplication</th><th>Stockage</th><th>Sert</th><th>Garde la copie de</th></tr></thead>
<tbody>
<tr><td>kstore-01a</td><td class="ip"><span class="var-port var-vst">eth0 · 10.0.0.31</span><span class="var-vmg">eth0.10 · 10.0.10.31 <span class="s">VLAN 10</span></span></td><td class="ip">eth1 · 10.0.20.31</td><td class="ip"><span class="var-port">eth2 · 10.0.30.31</span><span class="var-vst">eth0.30 · 10.0.30.31 <span class="s">VLAN 30</span></span><span class="var-vmg">eth0 · 10.0.30.31</span></td><td class="ip">A · 10.0.30.41</td><td>C (kstore-01c)</td></tr>
<tr><td>kstore-01b</td><td class="ip"><span class="var-port var-vst">eth0 · 10.0.0.32</span><span class="var-vmg">eth0.10 · 10.0.10.32 <span class="s">VLAN 10</span></span></td><td class="ip">eth1 · 10.0.20.32</td><td class="ip"><span class="var-port">eth2 · 10.0.30.32</span><span class="var-vst">eth0.30 · 10.0.30.32 <span class="s">VLAN 30</span></span><span class="var-vmg">eth0 · 10.0.30.32</span></td><td class="ip">B · 10.0.30.42</td><td>A (kstore-01a)</td></tr>
<tr><td>kstore-01c</td><td class="ip"><span class="var-port var-vst">eth0 · 10.0.0.33</span><span class="var-vmg">eth0.10 · 10.0.10.33 <span class="s">VLAN 10</span></span></td><td class="ip">eth1 · 10.0.20.33</td><td class="ip"><span class="var-port">eth2 · 10.0.30.33</span><span class="var-vst">eth0.30 · 10.0.30.33 <span class="s">VLAN 30</span></span><span class="var-vmg">eth0 · 10.0.30.33</span></td><td class="ip">C · 10.0.30.43</td><td>B (kstore-01b)</td></tr>
</tbody>
</table>
<p class="note n3-only">3 nœuds : la réplication passe par un switch (trois nœuds sur le même réseau non routé), avec un ou
plusieurs ports par nœud (agrégat). Chaque nœud garde la copie des données du précédent : une panne d'un nœud est reprise
par son voisin, une panne de deux nœuds gèle le dernier (il ne sert rien plutôt que de servir des données douteuses).</p>
<p class="note">Management et stockage sont toujours deux interfaces différentes ; chacun peut être un port ou un VLAN
créé par kstore (numéro et carte au choix dans l'assistant). L'adresse flottante est toujours dans le réseau de stockage,
jamais dans celui du management : kstore refuse sinon.</p>
<p class="note n2-only">La réplication (bond1) n'est pas routée : deux câbles directs entre les nœuds, sans switch. Le setup vaut
en physique comme en VM sur n'importe quel hyperviseur : chaque VM kstore sur un hôte différent, sur le disque local de son hôte.</p>
</div>
</section>
<footer>Page générée par tools/docs/schema-ha.py</footer>
</main>
{'<script>' + js_final() + '</script>' if inline else '<script src="schema.js"></script>'}
</body>
</html>
"""


def sim_doc():
    """Page de doc : état de chaque situation pour les clés des schémas (comme la page HA en direct), pour que le
    raccordement suive la situation choisie (2026-12-20) et que le mode 3 nœuds montre la panne de deux nœuds."""
    def deux_noeuds(aa):
        out = {'ok': {}}
        for e, lib, cls in (('maint', 'Maintenance', 'warn'), ('panne', 'En panne', 'ko')):
            t = {'s-role-a': lib, 's-role-b': 'Actif pour A et B' if aa else 'Actif',
                 'st-vers': 'pointe vers kstore-01b', 'cp1': 'Copie en pause (maintenance)' if e == 'maint' else 'Copie coupée',
                 'cp2': 'resynchronisation au retour de kstore-01a',
                 'hb-r': 'kstore-01a en maintenance' if e == 'maint' else 'kstore-01a muet', 'hb-m': '' if e == 'maint' else 'sur les deux chemins'}
            c = {'s-role-a': 'etat ' + cls, 's-pt-a': 'pt ' + cls, 's-role-b': 'etat ok', 's-pt-b': 'pt ok',
                 's-pill-a': 'pill attente', 's-pillip-a': 'pill-ip off', 's-pillt-a': 'pill-t off',
                 's-pill-b': 'pill st', 's-pillip-b': 'pill-ip', 's-pillt-b': 'pill-t', 'st-vers': 'cible'}
            if aa:
                t.update({'s-pillv-a': 'aucune adresse', 's-pillab-a': 'reprise si besoin',
                          's-pillv-b': '10.0.30.30 · 10.0.30.31', 's-pillab-b': ''})
            else:
                t.update({'s-pillt-a': 'reprise si bascule', 's-pillt-b': 'adresse flottante'})
            out[e] = {'t': t, 'c': c, 'souci': 'a', 'actif': 'b',
                      'down': ['mg-a', 'st-a', 'rp', 'rp2'] if e == 'panne' else []}
        return out

    noms = {'a': 'kstore-01a', 'b': 'kstore-01b', 'c': 'kstore-01c'}
    vips = {'A': '10.0.30.41', 'B': '10.0.30.42', 'C': '10.0.30.43'}
    propre = {'a': 'A', 'b': 'B', 'c': 'C'}
    copie = {'a': 'C', 'b': 'A', 'c': 'B'}

    def trois(vivant, maint, sert, coupe, surv):
        t, c, s3, down3 = {}, {}, [], []
        for x in 'abc':
            mes = [r for r in 'ABC' if sert.get(r) == x]
            if x not in vivant:
                rl, rc = 'En panne', 'ko'
                s3.append(x + '-panne'); down3 += [k + '-' + x for k in ('mg', 'rp', 'st')]
            elif x in maint:
                rl, rc = 'Maintenance', 'warn'
                s3.append(x + '-maint')
            elif mes:
                rl, rc = ('Actif pour ' + ' et '.join(mes) if len(mes) > 1 else 'Actif'), 'ok'
            else:
                rl, rc = 'En attente', 'on'
            seul = len(vivant) == 1
            def etat(r):
                return 'non confirmée' if seul else ('à jour' if r in mes or r not in coupe else 'en retard')
            don = ((propre[x] + ', copie de ' + copie[x] + ' à confirmer') if seul else
                   (propre[x] + ' ' + etat(propre[x]) + ' · copie de ' + copie[x] + ' ' + etat(copie[x]))) if x in vivant else 'Hors service'
            okd = x in vivant and 'à jour' in etat(propre[x]) and 'à jour' in etat(copie[x])
            t.update({'c3-etat-' + x: rl, 's3-role-' + x: rl, 'c3-don-' + x: don,
                      's3-dk-' + x: 'Disques HA : ' + (don if x in vivant else 'hors service'),
                      's3-pillv-' + x: ' · '.join(vips[r] for r in mes) if mes else 'aucune adresse',
                      's3-pillt-' + x: ('adresse ' + mes[0]) if len(mes) == 1 else ('' if mes else 'reprise si besoin')})
            c.update({'c3-etat-' + x: 'etat ' + rc, 'c3-pt-' + x: 'pt ' + rc, 's3-role-' + x: 'etat ' + rc, 's3-pt-' + x: 'pt ' + rc,
                      'c3-don-' + x: 'donnee ' + ('' if okd else 'warn-t' if x in vivant else 'ko-t'),
                      's3-dk-' + x: 'sous ' + ('' if okd else 'warn-t' if x in vivant else 'ko-t'),
                      's3-pill-' + x: 'pill st' if mes else 'pill attente',
                      's3-pillip-' + x: 'pill-ip' if mes else 'pill-ip off', 's3-pillt-' + x: 'pill-t' if mes else 'pill-t off'})
        for r in 'ABC':
            x = sert.get(r)
            t['n3-vers-' + r] = 'pointe vers ' + noms[x] if x else 'personne ne la sert'
            c['n3-vers-' + r] = 'cible' if x else 'cible ko-t'
            t['n3-cp-' + r] = 'copie ' + r + (' coupée' if r in coupe else '')
        t['n3-surv'] = surv
        t['n3-quorum'] = f'Majorité : {len(vivant)} nœud(s) sur 3 se voient ; un nœud seul gèle ses écritures et lâche ses adresses.'
        return {'t': t, 'c': c, 'p3': [f'{r}-{x}' for r, x in sert.items() if x], 'cp3': sorted(coupe), 's3': s3, 'down3': down3}

    n3 = {'ok': trois('abc', '', {'A': 'a', 'B': 'b', 'C': 'c'}, set(),
                      'Chaque donnée est copiée sur le serveur voisin avant d\'être confirmée ; les trois se surveillent.'),
          'maint': trois('abc', 'a', {'A': 'b', 'B': 'b', 'C': 'c'}, set(),
                         'kstore-01a est en maintenance : kstore-01b sert A en plus de B.'),
          'panne': trois('bc', '', {'A': 'b', 'B': 'b', 'C': 'c'}, {'A', 'C'},
                         'kstore-01a ne répond plus ni par la réplication ni par le management.'),
          'deux': trois('c', '', {}, {'A', 'B', 'C'},
                        'kstore-01c ne voit plus aucun des deux autres nœuds : il gèle ses écritures et lâche son adresse.')}
    return {'ap': deux_noeuds(False), 'aa': deux_noeuds(True), 'n3': n3}


def css_doc():
    """Règles du direct (CSS_LIVE) utiles aux situations de la page de doc, reprises sous #ha-doc."""
    cles = ('#setup', 'n3v', 'cp3', 'sync3', 'srv3', 'cut-a', 'data-s3', 'data-p3')
    out = []
    for regle in CSS_LIVE.split('}'):
        sel = regle.split('{')[0]
        if '{' in regle and any(k in sel for k in cles) and '.situations' not in sel:
            out.append(regle.replace('.ha-schema.live', '#ha-doc').strip() + ' }')
    return '\n'.join(out)


def ouvrir(cle):
    """Petite icône « ouvrir l'interface » placée juste après le nom du nœud (clé de son texte) ; lien posé par la
    page HA en direct (adresse de management), masquée dans la page de doc (2026-12-20)."""
    return (f'<a class="ouvrir" data-n="{cle}" target="_blank" rel="noopener"><title>Ouvrir l\'interface d\'administration</title>'
            '<rect class="ouv-fond" x="-3" y="-3" width="20" height="20" rx="3"/>'
            '<path class="ouv" d="M9 1h5v5M14 1 7.5 7.5M12 9v4.5a.5.5 0 0 1-.5.5h-9a.5.5 0 0 1-.5-.5v-9a.5.5 0 0 1 .5-.5H7"/></a>')


def js_final():
    import json
    return JS.replace('__SITUATIONS__', json.dumps(SITUATIONS, ensure_ascii=False)) \
        .replace('__SITUATIONS_AA__', json.dumps(SITUATIONS_AA, ensure_ascii=False)) \
        .replace('__SITUATIONS_N3__', json.dumps(SITUATIONS_N3, ensure_ascii=False)) \
        .replace('__SIM__', json.dumps(sim_doc(), ensure_ascii=False))


# Schéma intégré à la page Haute disponibilité de l'interface (2026-12-20 : « on s'est fait chier à créer un
# schéma pour la page ha et il n'apparaît pas sur cette page ») : pages/ha-schema.css (CSS de la page, confiné sous
# .ha-schema) et pages/ha-schema.js (K.haSchema() rend les deux cartes, mêmes interactions). Fichiers séparés : la CSP
# de l'interface interdit styles et scripts en ligne.
PAGES = RACINE / 'kstore' / 'api' / 'static' / 'pages'
HORS_PAGE = ('html', 'body', '*', 'main', 'h1', 'footer', '.chapo') # propres à la page autonome
HORS_PAGE_PFX = ('.topbar',)


def css_confine(css):
    """Préfixe chaque sélecteur par .ha-schema (:root → .ha-schema) ; boutons .btn → .hs-btn (pas de conflit avec le
    .btn de l'interface) ; règles de la page autonome (body, barre du haut…) retirées."""
    import re
    css = re.sub(r'\.btn\b', '.hs-btn', css)
    out, i = [], 0

    def regle(sel, corps):
        garde = []
        for x in sel.split(','):
            x = x.strip()
            if x in HORS_PAGE or x.startswith(HORS_PAGE_PFX):
                continue
            garde.append('.ha-schema' if x == ':root' else '.ha-schema ' + x)
        return (', '.join(garde) + ' {' + corps + '}') if garde else ''

    while i < len(css):
        j = css.find('{', i)
        if j < 0:
            break
        sel = css[i:j].strip()
        if sel.startswith('/*'):
            k = css.find('*/', i) + 2
            out.append(css[i:k]); i = k; continue
        if sel.startswith('@keyframes') or sel.startswith('@media'):
            prof, k = 1, j + 1
            while prof:
                prof += {'{': 1, '}': -1}.get(css[k], 0); k += 1
            bloc = css[j + 1:k - 1]
            out.append(sel + ' {' + (bloc if sel.startswith('@keyframes') else css_confine(bloc)) + '}')
            i = k; continue
        k = css.find('}', j)
        r = regle(sel, css[j + 1:k])
        if r:
            out.append(r)
        i = k + 1
    return '\n'.join(out) + '\n'


# Page HA de l'interface : schéma rempli avec l'état réel du cluster (« live ») — pas de boutons de situation ni
# d'exemple, tableau d'exemple masqué ; seconde liaison de réplication masquée si une seule carte (2026-12-20).
CSS_LIVE = """.ha-schema.live .situations, .ha-schema.live table, .ha-schema.live .note { display: none; }
/* actif / actif : adresse A et adresse B vers le serveur qui sert chacune (data-pa / data-pb, vide : personne) */
.ha-schema.live #cluster .pa, .ha-schema.live #cluster .pb { display: none; }
.ha-schema.live #cluster[data-pa="a"] .pa-a, .ha-schema.live #cluster[data-pa="b"] .pa-b,
.ha-schema.live #cluster[data-pb="a"] .pb-a, .ha-schema.live #cluster[data-pb="b"] .pb-b { display: inline; }
.ha-schema.rep1 .rep2 { display: none; }
.ha-schema.live #setup[data-etat="maint"][data-souci="a"] .nd-a,
.ha-schema.live #setup[data-etat="maint"][data-souci="b"] .nd-b { stroke: var(--warn); stroke-dasharray: 4 3; }
.ha-schema.live #setup[data-etat="panne"][data-souci="a"] .nd-a,
.ha-schema.live #setup[data-etat="panne"][data-souci="b"] .nd-b { stroke: var(--ko); stroke-dasharray: 4 3; }
/* page HA : un seul encadré d'état, sous le raccordement (2026-12-20 : « et delete le premier ») */
.ha-schema.live #explication { display: none; }
/* nœuds fixes (01a à gauche, 01b à droite) : liens et flux vers l'actif réel, cadre du nœud en maintenance / en panne */
.ha-schema.live #cluster .vers-a, .ha-schema.live #cluster .vers-b { display: none; }
.ha-schema.live #cluster[data-actif="a"] .vers-a.actif, .ha-schema.live #cluster[data-actif="a"] .vers-a.flux,
.ha-schema.live #cluster[data-actif="a"] .vers-b.attente, .ha-schema.live #cluster[data-actif="b"] .vers-b.actif,
.ha-schema.live #cluster[data-actif="b"] .vers-b.flux, .ha-schema.live #cluster[data-actif="b"] .vers-a.attente { display: inline; }
.ha-schema.live #cluster .srv .boite { stroke: var(--boite-bord); stroke-dasharray: none; }
.ha-schema.live #cluster .srv .att { opacity: 1; }
.ha-schema.live #cluster[data-etat="maint"][data-souci="a"] .srv-a .boite,
.ha-schema.live #cluster[data-etat="maint"][data-souci="b"] .srv-b .boite { stroke: var(--warn); stroke-dasharray: 4 3; }
.ha-schema.live #cluster[data-etat="panne"][data-souci="a"] .srv-a .boite,
.ha-schema.live #cluster[data-etat="panne"][data-souci="b"] .srv-b .boite { stroke: var(--ko); stroke-dasharray: 4 3; }
.ha-schema.live #cluster[data-etat="panne"][data-souci="a"] .srv-a .att,
.ha-schema.live #cluster[data-etat="panne"][data-souci="b"] .srv-b .att { opacity: .45; }
.ha-schema.live #setup[data-actif="b"] .flux.fa { display: none; }
.ha-schema.live #setup[data-actif="b"][data-var="port"] .flux.fb.var-port,
.ha-schema.live #setup[data-actif="b"][data-var="vst"] .flux.fb.var-vst,
.ha-schema.live #setup[data-actif="b"][data-var="vmg"] .flux.fb.var-vmg { display: inline; }
/* liens coupés (câble débranché, interface arrêtée) : en rouge pointillé, plus de flux dessus */
.ha-schema.live #setup[data-down~="mg-a"] .lk-mg-a, .ha-schema.live #setup[data-down~="mg-b"] .lk-mg-b,
.ha-schema.live #setup[data-down~="st-a"] .lk-st-a, .ha-schema.live #setup[data-down~="st-b"] .lk-st-b,
.ha-schema.live #setup[data-down~="rp"] .lk-rp, .ha-schema.live #setup[data-down~="rp-a"] .lk-rp-a,
.ha-schema.live #setup[data-down~="rp-b"] .lk-rp-b, .ha-schema.live #setup[data-down~="rp2"] .lk-rp2,
.ha-schema.live #setup[data-down~="rp2-a"] .lk-rp2-a, .ha-schema.live #setup[data-down~="rp2-b"] .lk-rp2-b { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down~="rp"] .flux.f-rp, .ha-schema.live #setup[data-down~="st-a"] .flux.fa,
.ha-schema.live #setup[data-down~="st-b"] .flux.fb { display: none; }
.ha-schema.live .ko-t { fill: #ff8f7c; }
.ha-schema.live .warn-t { fill: #f2b066; }
.ha-schema.live #cluster[data-hb="partiel"] .hb-ok { stroke: var(--warn); stroke-dasharray: 5 4; }
.ha-schema.live #cluster[data-hb="ko"] .hb { display: none; }
.ha-schema.live #cluster[data-hb="ko"] .hb-ko { display: inline; }
.ha-schema.live #cluster[data-cp="ko"] .cp, .ha-schema.live #cluster[data-cp="ko"] .cp-ok { display: none; }
.ha-schema.live #cluster[data-cp="ko"] .cp-off { display: inline; stroke: var(--ko); stroke-dasharray: 5 4; }
/* 3 nœuds : adresse r vers le serveur réel (data-p3 = « A-a B-b C-c »), copies coupées (data-cp3), cadres des
   nœuds en maintenance / injoignables (data-s3 = « a-maint b-panne »), liens réseau coupés (data-down3) */
.ha-schema.live #cluster .n3v { display: none; }
.ha-schema.live #cluster[data-p3~="A-a"] .n3v-A-a { display: inline; }
.ha-schema.live #cluster[data-p3~="A-b"] .n3v-A-b { display: inline; }
.ha-schema.live #cluster[data-p3~="A-c"] .n3v-A-c { display: inline; }
.ha-schema.live #cluster[data-p3~="B-a"] .n3v-B-a { display: inline; }
.ha-schema.live #cluster[data-p3~="B-b"] .n3v-B-b { display: inline; }
.ha-schema.live #cluster[data-p3~="B-c"] .n3v-B-c { display: inline; }
.ha-schema.live #cluster[data-p3~="C-a"] .n3v-C-a { display: inline; }
.ha-schema.live #cluster[data-p3~="C-b"] .n3v-C-b { display: inline; }
.ha-schema.live #cluster[data-p3~="C-c"] .n3v-C-c { display: inline; }
.ha-schema.live #cluster .l.cut-a { stroke: var(--lien); stroke-dasharray: none; }
.ha-schema.live #cluster .flux.cut-a { display: inline; }
.ha-schema.live #cluster[data-cp3~="A"] .cp3-A { stroke: var(--ko); stroke-dasharray: 5 4; stroke-width: 1.5; }
.ha-schema.live #cluster[data-cp3~="A"] .cp3f-A { display: none; }
.ha-schema.live #cluster[data-sync3~="A"] .cp3-A { stroke: var(--warn); stroke-dasharray: 5 4; }
.ha-schema.live #cluster[data-cp3~="B"] .cp3-B { stroke: var(--ko); stroke-dasharray: 5 4; stroke-width: 1.5; }
.ha-schema.live #cluster[data-cp3~="B"] .cp3f-B { display: none; }
.ha-schema.live #cluster[data-sync3~="B"] .cp3-B { stroke: var(--warn); stroke-dasharray: 5 4; }
.ha-schema.live #cluster[data-cp3~="C"] .cp3-C { stroke: var(--ko); stroke-dasharray: 5 4; stroke-width: 1.5; }
.ha-schema.live #cluster[data-cp3~="C"] .cp3f-C { display: none; }
.ha-schema.live #cluster[data-sync3~="C"] .cp3-C { stroke: var(--warn); stroke-dasharray: 5 4; }
.ha-schema.live #cluster .srv3 .boite { stroke: var(--boite-bord); stroke-dasharray: none; }
.ha-schema.live #cluster .srv3 .att { opacity: 1; }
.ha-schema.live #cluster[data-s3~="a-maint"] .srv3-a .boite, .ha-schema.live #setup[data-s3~="a-maint"] .nd3-a { stroke: var(--warn); stroke-dasharray: 4 3; }
.ha-schema.live #cluster[data-s3~="a-panne"] .srv3-a .boite, .ha-schema.live #setup[data-s3~="a-panne"] .nd3-a { stroke: var(--ko); stroke-dasharray: 4 3; }
.ha-schema.live #cluster[data-s3~="a-panne"] .srv3-a .att { opacity: .45; }
.ha-schema.live #cluster[data-s3~="b-maint"] .srv3-b .boite, .ha-schema.live #setup[data-s3~="b-maint"] .nd3-b { stroke: var(--warn); stroke-dasharray: 4 3; }
.ha-schema.live #cluster[data-s3~="b-panne"] .srv3-b .boite, .ha-schema.live #setup[data-s3~="b-panne"] .nd3-b { stroke: var(--ko); stroke-dasharray: 4 3; }
.ha-schema.live #cluster[data-s3~="b-panne"] .srv3-b .att { opacity: .45; }
.ha-schema.live #cluster[data-s3~="c-maint"] .srv3-c .boite, .ha-schema.live #setup[data-s3~="c-maint"] .nd3-c { stroke: var(--warn); stroke-dasharray: 4 3; }
.ha-schema.live #cluster[data-s3~="c-panne"] .srv3-c .boite, .ha-schema.live #setup[data-s3~="c-panne"] .nd3-c { stroke: var(--ko); stroke-dasharray: 4 3; }
.ha-schema.live #cluster[data-s3~="c-panne"] .srv3-c .att { opacity: .45; }
.ha-schema.live #setup[data-down3~="mg-a"] .lk3-mg-a { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down3~="mg-b"] .lk3-mg-b { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down3~="mg-c"] .lk3-mg-c { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down3~="rp-a"] .lk3-rp-a { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down3~="rp-b"] .lk3-rp-b { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down3~="rp-c"] .lk3-rp-c { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down3~="st-a"] .lk3-st-a { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down3~="st-b"] .lk3-st-b { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down3~="st-c"] .lk3-st-c { stroke: var(--ko); stroke-width: 1.75; stroke-dasharray: 5 4; }
.ha-schema.live #setup[data-down3~="rp-a"] .lk3f-rp-a { display: none; }
.ha-schema.live #setup[data-down3~="rp-a"] .jonction.lk3-rp-a { fill: var(--ko); stroke: none; }
.ha-schema.live #setup[data-down3~="rp-b"] .jonction.lk3-rp-b { fill: var(--ko); stroke: none; }
.ha-schema.live #setup[data-down3~="rp-c"] .jonction.lk3-rp-c { fill: var(--ko); stroke: none; }
.ha-schema.live #setup[data-down3~="rp-b"] .lk3f-rp-b { display: none; }
.ha-schema.live #setup[data-down3~="rp-c"] .lk3f-rp-c { display: none; }
"""


JS_LIVE = """
  // live = { etat, var, rep1, expl: [classe, titre, texte], t: {clé: texte}, c: {clé: classe} } : valeurs réelles
  if (live) {
    racine.classList.add('live');
    if (live.rep1) racine.classList.add('rep1');
    montre(live.etat || 'ok');
    setup.setAttribute('data-var', live.var || 'port');
    zone.setAttribute('data-actif', live.actif || 'a'); setup.setAttribute('data-actif', live.actif || 'a');
    zone.setAttribute('data-souci', live.souci || '');
    // cadre du nœud en maintenance / en panne aussi sur le raccordement (2026-12-20)
    setup.setAttribute('data-etat', live.etat || 'ok'); setup.setAttribute('data-souci', live.souci || '');
    zone.setAttribute('data-hb', live.hb || 'ok'); zone.setAttribute('data-cp', live.cp || 'ok');
    zone.setAttribute('data-mode', live.mode || 'ap'); setup.setAttribute('data-mode', live.mode || 'ap');
    zone.setAttribute('data-pa', live.pa || ''); zone.setAttribute('data-pb', live.pb || '');
    zone.setAttribute('data-tm', (live.tm || []).join(' ')); setup.setAttribute('data-tm', (live.tm || []).join(' '));
    setup.setAttribute('data-down', (live.down || []).join(' '));
    // 3 nœuds (2026-12-20)
    zone.setAttribute('data-p3', (live.p3 || []).join(' ')); zone.setAttribute('data-cp3', (live.cp3 || []).join(' '));
    zone.setAttribute('data-sync3', (live.sync3 || []).join(' '));
    zone.setAttribute('data-s3', (live.s3 || []).join(' ')); setup.setAttribute('data-s3', (live.s3 || []).join(' '));
    setup.setAttribute('data-down3', (live.down3 || []).join(' '));
    Object.keys(live.t || {}).forEach(function (k) {
      racine.querySelectorAll('[data-k="' + k + '"]').forEach(function (n) { n.textContent = live.t[k]; });
    });
    Object.keys(live.c || {}).forEach(function (k) {
      racine.querySelectorAll('[data-k="' + k + '"], [data-c="' + k + '"]').forEach(function (n) {
        // classes de situation / variante (v-ok, v-maint, var-port…) gardées : sinon toutes les variantes s'affichent
        var garde = (n.getAttribute('class') || '').split(' ').filter(function (x) { return /^v-|^var-/.test(x); });
        n.setAttribute('class', [live.c[k]].concat(garde).join(' '));
      });
    });
    // valeurs réelles plus longues ou plus courtes que celles de l'exemple : le libellé qui suit sur la même ligne
    // (« sans VLAN », « adresse du nœud », « adresse flottante »…) est recalé juste après la valeur, une fois affiché
    requestAnimationFrame(function () {
      racine.querySelectorAll('text[data-k]').forEach(function (n) {
        var s = n.nextElementSibling;
        if (!s || s.tagName.toLowerCase() !== 'text' || s.getAttribute('y') !== n.getAttribute('y') || !n.textContent) return;
        if (s.getAttribute('data-k') === n.getAttribute('data-k')) return;   // variantes d'un même texte, superposées
        if ((n.getAttribute('text-anchor') || 'start') !== 'start') return;
        s.setAttribute('x', parseFloat(n.getAttribute('x')) + n.getComputedTextLength() + 8);
      });
    });
    // icône « ouvrir l'interface » de chaque nœud : lien vers son adresse de management, juste après son nom
    requestAnimationFrame(function () {
      racine.querySelectorAll('a.ouvrir').forEach(function (a) {
        var url = (live.h || {})[a.getAttribute('data-n')], n = a.previousElementSibling;
        if (!url || !n || !n.textContent) return;
        a.setAttribute('href', url);
        a.setAttribute('transform', 'translate(' + (parseFloat(n.getAttribute('x')) + n.getComputedTextLength() + 10) + ','
          + (parseFloat(n.getAttribute('y')) - 13) + ')');
        a.style.display = 'inline';
        // pastille d'état (« Actif », « Maintenance »…) sur la ligne du nom : poussée après l'icône si un nom long
        // l'amène dessous (3 nœuds, 2026-12-20) ; position d'origine gardée pour les rafraîchissements suivants
        var fin = parseFloat(n.getAttribute('x')) + n.getComputedTextLength() + 10 + 16 + 8, yn = parseFloat(n.getAttribute('y'));
        (a.closest('g.n') || racine).querySelectorAll('circle.pt').forEach(function (c) {
          if (Math.abs(parseFloat(c.getAttribute('cy')) - (yn - 4.5)) > 3) return;
          if (!c.hasAttribute('data-x0')) c.setAttribute('data-x0', c.getAttribute('cx'));
          var x0 = parseFloat(c.getAttribute('data-x0')), dx = Math.max(0, fin - (x0 - 4)), t = c.nextElementSibling;
          c.setAttribute('cx', x0 + dx);
          if (t && t.tagName.toLowerCase() === 'text') {
            if (!t.hasAttribute('data-x0')) t.setAttribute('data-x0', t.getAttribute('x'));
            t.setAttribute('x', parseFloat(t.getAttribute('data-x0')) + dx);
          }
        });
      });
    });
    if (live.expl) {
      [boite, boite2].forEach(function (x) {
        if (!x) return;
        x.className = 'explication ' + live.expl[0];
        x.querySelector('b').textContent = live.expl[1];
        x.querySelector('p').textContent = live.expl[2];
      });
    }
  }
"""


def js_integre(cartes):
    import json
    js = js_final().replace("document.getElementById('cluster')", "racine.querySelector('#cluster')") \
        .replace("document.getElementById('explication')", "racine.querySelector('#explication')") \
        .replace("document.getElementById('explication2')", "racine.querySelector('#explication2')") \
        .replace("document.querySelectorAll('#cluster .situations .btn[data-etat]')", "racine.querySelectorAll('#cluster .situations .hs-btn[data-etat]')") \
        .replace("document.querySelectorAll('#cluster .situations .btn[data-mode]')", "racine.querySelectorAll('#cluster .situations .hs-btn[data-mode]')") \
        .replace("document.getElementById('setup')", "racine.querySelector('#setup')") \
        .replace("setup.querySelectorAll('.situations .btn')", "setup.querySelectorAll('.situations .hs-btn')")
    corps = js.strip()[len('(function () {'):-len('})();')]
    # langue de l'interface (2026-12-20) : textes du schéma traduits à l'affichage par K.t (dictionnaire
    # static/i18n/en.json) ; la page de doc autonome a son propre sélecteur FR / EN (page_doc, 2026-12-25)
    import re
    corps = re.sub(r'\.textContent = ([^;]+);', r'.textContent = T(\1);', corps)
    live = re.sub(r'\.textContent = ([^;]+);', r'.textContent = T(\1);', JS_LIVE)
    trad = ('\n    var T = function (x) { return (window.K && K.t) ? K.t(x) : x; };\n'
            '    if (K.lang && K.lang !== \'fr\') {\n'
            '      var tw = document.createTreeWalker(racine, NodeFilter.SHOW_TEXT), tn;\n'
            '      while ((tn = tw.nextNode())) { if (tn.nodeValue.trim()) tn.nodeValue = T(tn.nodeValue); }\n'
            '      racine.querySelectorAll(\'[aria-label], [title]\').forEach(function (e) {\n'
            '        [\'aria-label\', \'title\'].forEach(function (a) { if (e.hasAttribute(a)) e.setAttribute(a, T(e.getAttribute(a))); });\n'
            '      });\n    }')
    return ('/* Généré par tools/docs/schema-ha.py — ne pas modifier à la main. Schéma illustré du cluster HA, intégré à\n'
            '   la page Haute disponibilité (K.haSchema() rend un élément .ha-schema). */\n'
            '(function () {\n  const HTML = ' + json.dumps(cartes, ensure_ascii=False) + ';\n'
            '  K.haSchema = function (live) {\n    const racine = document.createElement(\'div\');\n'
            '    racine.className = \'ha-schema\';\n    racine.innerHTML = HTML;' + trad + corps + live + '    return racine;\n  };\n})();\n')

# ------------------------------------------------------------------- thèmes clair / sombre (2026-12-25)
# Sombre = valeurs historiques (inchangées). Clair = charte Clarity / NSX claire : fond #fafafa / #ffffff, texte
# #21333b, traits #8c9ba5, accent #0072a3 ; textes en contraste AA sur blanc.
# Variables déjà dans :root : seule la valeur claire est donnée ici.
THEME_CLAIR = {
    '--page': '#fafafa', '--carte': '#ffffff', '--trait-carte': '#d7dee3', '--fond-schema': '#ffffff',
    '--bord-schema': '#c9d2d8', '--lien': '#8c9ba5', '--boite': '#ffffff', '--boite-bord': '#8c9ba5',
    '--disque': '#eef2f5', '--disque-bord': '#6b7c87', '--ico': '#314351', '--titre': '#21333b', '--corps': '#314351',
    '--sous': '#4f616d', '--label': '#4f616d', '--on': '#0072a3', '--ok': '#3c8500', '--ko': '#c92100',
    '--warn': '#c25400', '--off': '#5f6f79', '--bouton': '#0072a3',
}
# Couleurs écrites en dur dans CSS / CSS_LIVE : remplacées par une variable (valeur sombre = la couleur d'origine).
LITTERAUX = {
    '#000': ('--topbar', '#25333d'), '#2a343b': ('--topbar-sep', '#4b5b66'), '#c5ccd1': ('--topbar-doc', '#dce3e8'),
    '#2f3c46': ('--ombre1', '#e1e6ea'), 'rgba(0,0,0,.35)': ('--ombre2', 'rgba(0,0,0,.08)'),
    '#62a420': ('--ico-c2', '#3c8500'), 'rgba(74,174,217,.12)': ('--btn-survol', 'rgba(0,114,163,.08)'),
    '#fff': ('--focus', '#0072a3'), '#0e1a20': ('--btn-actif-t', '#ffffff'),
    '#1b2730': ('--expl', '#f4f7f9'), '#33434f': ('--expl-bord', '#c9d2d8'), '#2c3d46': ('--td-bord', '#dde3e7'),
    '#3a4b58': ('--filet', '#c9d2d8'), '#d9e9f2': ('--ip', '#12425c'), '#dff3fb': ('--clair', '#004f73'),
    '#ff8f7c': ('--ko-t', '#c21d00'), '#f2b066': ('--warn-t', '#9a4800'), '#49afd9': ('--ouvrir', '#0072a3'),
    'rgba(73, 175, 217, .18)': ('--ouvrir-survol', 'rgba(0,114,163,.12)'), '#9fd57a': ('--ok-t', '#2f6f00'),
    '#8fd0ec': ('--on-t', '#00669a'), 'rgba(73,175,217,.14)': ('--pill-on', 'rgba(0,114,163,.10)'),
    '#6fbfe2': ('--net-st', '#0072a3'), '#b39cf0': ('--net-mg', '#6a3fc8'), '#f476c4': ('--net-rp', '#b8187a'),
    '#fbd3ec': ('--flux-rp', '#6e0c49'), '#a9dcf2': ('--st-t', '#005a82'), '#f9b3dd': ('--rp-t', '#9c1468'),
    'rgba(111,191,226,.14)': ('--pill-st', 'rgba(0,114,163,.08)'), '#d3c6f7': ('--mg-t', '#5a32b0'),
}


def theme_css(css):
    """Couleurs en dur → variables (hors bloc :root) ; :root reçoit leurs valeurs sombres d'origine."""
    import re
    i = css.index(':root {')
    j = css.index('}', i)
    tete, racine, reste = css[:i], css[i:j], css[j:]
    for lit, (var, _) in LITTERAUX.items():
        motif = re.escape(lit) + (r'(?![0-9a-fA-F])' if lit.startswith('#') else '')
        reste = re.sub(motif, f'var({var})', reste)
    if ':root {' in css:
        ajout = ''.join(f'\n  {v}: {lit};' for lit, (v, _) in LITTERAUX.items())
        racine = racine.rstrip() + ajout + '\n'
    return tete + racine + reste


def theme_css_live(css):
    import re
    for lit, (var, _) in LITTERAUX.items():
        css = re.sub(re.escape(lit) + (r'(?![0-9a-fA-F])' if lit.startswith('#') else ''), f'var({var})', css)
    return css


def bloc_clair(sel):
    vals = dict(THEME_CLAIR)
    vals.update({v: c for v, c in LITTERAUX.values()})
    return sel + ' {\n  color-scheme: light;' + ''.join(f'\n  {k}: {v};' for k, v in vals.items()) + '\n}\n'


# Page autonome seulement : sélecteurs thème / langue dans la barre du haut (toujours sombre, comme Clarity).
CSS_DOC = """
html { color-scheme: dark; }
html[data-theme="light"] { color-scheme: light; }
html.i18n-attente body { visibility: hidden; }
.topbar .produit { color: #e9ecef; }
.reglages { margin-left: auto; display: flex; gap: 18px; align-items: center; }
.choix { display: inline-flex; align-items: center; gap: 0; }
.choix-lib { color: #dce3e8; font-size: 12px; margin-right: 8px; }
.chx { font: 500 12px/1 var(--font); height: 28px; padding: 0 12px; border: 1px solid #8c9ba5; margin-left: -1px;
  background: transparent; color: #e9ecef; cursor: pointer; }
.chx:first-of-type { border-radius: 3px 0 0 3px; margin-left: 0; } .chx:last-of-type { border-radius: 0 3px 3px 0; }
.chx:hover { background: rgba(255,255,255,.1); }
.chx:focus-visible { outline: 2px solid #49afd9; outline-offset: 1px; position: relative; }
.chx[aria-pressed="true"] { background: #49afd9; border-color: #49afd9; color: #0e1a20; }
"""

# En tête du <head>, juste après le charset : thème et langue posés sur <html> avant le premier rendu (pas de flash).
JS_TETE = """(function () {
  var R = document.documentElement, t = null, l = null;
  try { t = localStorage.getItem('kstore-doc.theme'); l = localStorage.getItem('kstore-doc.lang'); } catch (e) {}
  if (t !== 'light' && t !== 'dark') t = 'auto';
  var sombre = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  R.setAttribute('data-theme', t === 'auto' ? (sombre ? 'dark' : 'light') : t);
  R.setAttribute('data-theme-pref', t);
  if (l !== 'fr' && l !== 'en') l = String(navigator.language || '').toLowerCase().indexOf('fr') === 0 ? 'fr' : 'en';
  R.setAttribute('lang', l);
  if (l === 'en') R.classList.add('i18n-attente');
})();"""

# Après le script des schémas : ses écouteurs de clic passent avant ceux-ci, la traduction suit donc chaque situation.
JS_DOC = """
(function () {
  var EN = __I18N__, R = document.documentElement;
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  function lit(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }
  function ecrit(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  var pref = lit('kstore-doc.theme'); if (pref !== 'light' && pref !== 'dark') pref = 'auto';
  var lang = R.getAttribute('lang') === 'en' ? 'en' : 'fr';
  function theme() {
    R.setAttribute('data-theme', pref === 'auto' ? (mq && mq.matches ? 'dark' : 'light') : pref);
    R.setAttribute('data-theme-pref', pref);
    document.querySelectorAll('[data-theme-choix]').forEach(function (b) {
      b.setAttribute('aria-pressed', b.getAttribute('data-theme-choix') === pref ? 'true' : 'false');
    });
  }
  if (mq) {
    var suit = function () { if (pref === 'auto') theme(); };
    if (mq.addEventListener) mq.addEventListener('change', suit); else if (mq.addListener) mq.addListener(suit);
  }
  function tr(s) {
    if (lang !== 'en') return s;
    var k = s.replace(/\\s+/g, ' ').trim();
    if (!Object.prototype.hasOwnProperty.call(EN, k)) return s;
    var m = /^(\\s*)[\\s\\S]*?(\\s*)$/.exec(s);
    return m[1] + EN[k] + m[2];
  }
  // texte d'origine (français) gardé sur chaque nœud : rebasculer en FR le rend tel quel
  function source(o, cle, val) {
    var g = o[cle];
    return g && val === g[1] ? g[0] : val;
  }
  function langue() {
    var tw = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null), n;
    while ((n = tw.nextNode())) {
      var p = n.parentNode && n.parentNode.nodeName.toLowerCase();
      if (p === 'script' || p === 'style' || !n.nodeValue.trim()) continue;
      var src = source(n, '__ksFr', n.nodeValue), out = tr(src);
      n.__ksFr = [src, out];
      if (n.nodeValue !== out) n.nodeValue = out;
    }
    document.querySelectorAll('[aria-label], [title]').forEach(function (e) {
      ['aria-label', 'title'].forEach(function (a) {
        if (!e.hasAttribute(a)) return;
        var cle = '__ksFr_' + a, src = source(e, cle, e.getAttribute(a)), out = tr(src);
        e[cle] = [src, out];
        if (e.getAttribute(a) !== out) e.setAttribute(a, out);
      });
    });
    var ts = source(document, '__ksFrTitre', document.title), to = tr(ts);
    document.__ksFrTitre = [ts, to]; document.title = to;
    R.setAttribute('lang', lang);
    document.querySelectorAll('[data-lang-choix]').forEach(function (b) {
      b.setAttribute('aria-pressed', b.getAttribute('data-lang-choix') === lang ? 'true' : 'false');
    });
    R.classList.remove('i18n-attente');
  }
  document.querySelectorAll('[data-theme-choix]').forEach(function (b) {
    b.addEventListener('click', function () { pref = b.getAttribute('data-theme-choix'); ecrit('kstore-doc.theme', pref); theme(); });
  });
  document.querySelectorAll('[data-lang-choix]').forEach(function (b) {
    b.addEventListener('click', function () { lang = b.getAttribute('data-lang-choix'); ecrit('kstore-doc.lang', lang); langue(); });
  });
  document.querySelectorAll('#ha-doc .btn').forEach(function (b) { b.addEventListener('click', langue); });
  theme();
  langue();
})();
"""

REGLAGES = ('<div class="reglages">'
            '<div class="choix" role="group" aria-label="Thème"><span class="choix-lib">Thème</span>'
            '<button class="chx" type="button" data-theme-choix="auto" aria-pressed="true">Auto</button>'
            '<button class="chx" type="button" data-theme-choix="light" aria-pressed="false">Clair</button>'
            '<button class="chx" type="button" data-theme-choix="dark" aria-pressed="false">Sombre</button></div>'
            '<div class="choix" role="group" aria-label="Langue"><span class="choix-lib">Langue</span>'
            '<button class="chx" type="button" data-lang-choix="fr" aria-pressed="true">FR</button>'
            '<button class="chx" type="button" data-lang-choix="en" aria-pressed="false">EN</button></div></div>')

# Textes absents de en.json (ou à formuler autrement pour la page de doc).
DOC_EN = {
    'kstore — haute disponibilité actif / passif': 'kstore — active / passive high availability',
    'Documentation': 'Documentation',
    'actif / actif avec témoin': 'active / active with witness',
    'à 3 nœuds': 'with 3 nodes',
    'Page générée par tools/docs/schema-ha.py': 'Page generated by tools/docs/schema-ha.py',
    'Thème': 'Theme', 'Clair': 'Light', 'Sombre': 'Dark', 'Langue': 'Language',
    "Deux serveurs kstore travaillent en équipe : l'un sert les données, l'autre en garde une copie exacte et prend le relais si besoin. Les utilisateurs ne voient qu'une seule adresse.":
        'Two kstore servers work as a team: one serves the data, the other keeps an exact copy and takes over when '
        'needed. Users only ever see one address.',
    "Deux serveurs kstore travaillent en même temps : chacun sert ses propres données (A ou B) et garde une copie exacte de celles de l'autre. Un témoin, 3e machine, les départage si l'un ne répond plus.":
        "Two kstore servers work at the same time: each serves its own data (A or B) and keeps an exact copy of the "
        "other's. A witness, a third machine, breaks the tie if one of them stops responding.",
    'Trois serveurs kstore travaillent en même temps : chacun sert ses propres données (A, B ou C) et garde une copie exacte de celles de son voisin. Sans témoin : la majorité (deux serveurs sur trois) décide.':
        "Three kstore servers work at the same time: each serves its own data (A, B or C) and keeps an exact copy of "
        "its neighbor's. No witness: the majority (two servers out of three) decides.",
    "3 nœuds : la réplication passe par un switch (trois nœuds sur le même réseau non routé), avec un ou plusieurs ports par nœud (agrégat). Chaque nœud garde la copie des données du précédent : une panne d'un nœud est reprise par son voisin, une panne de deux nœuds gèle le dernier (il ne sert rien plutôt que de servir des données douteuses).":
        "3 nodes: replication goes through a switch (three nodes on the same non-routed network), with one or more "
        "ports per node (aggregate). Each node keeps the copy of the previous node's data: a single node failure is "
        "taken over by its neighbor, a two-node failure freezes the last one (it serves nothing rather than serve "
        "doubtful data).",
    "Management et stockage sont toujours deux interfaces différentes ; chacun peut être un port ou un VLAN créé par kstore (numéro et carte au choix dans l'assistant). L'adresse flottante est toujours dans le réseau de stockage, jamais dans celui du management : kstore refuse sinon.":
        'Management and storage are always two different interfaces; each can be a port or a VLAN created by kstore '
        '(number and NIC chosen in the wizard). The floating address is always in the storage network, never in the '
        'management network: kstore refuses otherwise.',
    "La réplication (bond1) n'est pas routée : deux câbles directs entre les nœuds, sans switch. Le setup vaut en physique comme en VM sur n'importe quel hyperviseur : chaque VM kstore sur un hôte différent, sur le disque local de son hôte.":
        "Replication (bond1) is not routed: two direct cables between the nodes, no switch. The setup works on "
        "physical hardware as well as in VMs on any hypervisor: each kstore VM on a different host, on its host's "
        "local disk.",
}

# Textes techniques, identiques dans les deux langues (adresses, interfaces, noms de nœuds…).
TECHNIQUE = r'^[\d\s./·:+=,()\-]*$|^(?:kstore|kstore-01[abc]|eth\d(?:\.\d+)?|bond1|FR|EN|Auto|Management|VLAN \d+|A|B|C|' \
            r'[ABC] · [\d.]+|eth\d(?:\.\d+)? · [\d.]+|bond1 · [\d.]+|VLAN \d+ · [\d./]+|[\d.]+ · [\d.]+|' \
            r'VLAN \d+ · eth\d\.\d+|eth\d\.\d+ · VLAN \d+|= eth1 \+ eth2|[ABC] \(kstore-01[abc]\))$'


def textes_page(html):
    """Textes visibles (nœuds texte, aria-label, title) de la page, espaces normalisés."""
    from html.parser import HTMLParser
    import re
    vus = []

    class P(HTMLParser):
        saute = 0

        def handle_starttag(self, tag, attrs):
            if tag in ('script', 'style'):
                self.saute += 1
            for k, v in attrs:
                if k in ('aria-label', 'title') and v:
                    vus.append(v)

        def handle_endtag(self, tag):
            if tag in ('script', 'style'):
                self.saute -= 1

        def handle_data(self, d):
            if not self.saute:
                vus.append(d)
    P(convert_charrefs=True).feed(html)
    return [re.sub(r'\s+', ' ', x).strip() for x in vus if x.strip()]


def textes_dynamiques():
    out = []
    for sit in (SITUATIONS, SITUATIONS_AA, SITUATIONS_N3):
        for v in sit.values():
            out += [v[1], v[2]]
    for mode in sim_doc().values():
        for e in mode.values():
            out += [v for v in (e.get('t') or {}).values() if v]
    import re
    return [re.sub(r'\s+', ' ', x).strip() for x in out if x.strip()]


def traductions(textes):
    import json
    import re
    d = json.loads((RACINE / 'kstore' / 'api' / 'static' / 'i18n' / 'en.json').read_text(encoding='utf-8'))
    exact, motifs = d.get('exact', {}), []
    for src, out in d.get('patterns', []):
        try:
            motifs.append((re.compile(src), out))
        except re.error:
            pass

    def en(fr, prof=0):
        if fr in DOC_EN:
            return DOC_EN[fr]
        if fr in exact:
            return exact[fr]
        if prof < 3:
            for rx, out in motifs:
                m = rx.fullmatch(fr)
                if m:
                    return re.sub(r'\{(\d+)\}', lambda g: en(m.group(int(g.group(1))), prof + 1) or m.group(int(g.group(1))), out)
        return None
    carte, manque = {}, []
    for t in dict.fromkeys(textes):
        e = en(t)
        if e is not None and re.search(r'[àâçéèêëîïôûùœ]', e, re.I):
            e = None                     # motif de en.json qui n'a traduit qu'une partie : texte à mettre dans DOC_EN
        if e is not None:
            if e != t:
                carte[t] = e
        elif not re.fullmatch(TECHNIQUE, t):
            manque.append(t)
    if manque:
        raise SystemExit('Textes sans traduction anglaise (à ajouter dans DOC_EN) :\n' + '\n'.join(repr(x) for x in manque))
    return carte


def page_doc():
    """Page autonome docs/ha-actif-passif.html : page() + thèmes + FR / EN."""
    import json
    p = page()
    p = p.replace('<style>' + CSS, '<style>' + theme_css(CSS) + bloc_clair('html[data-theme="light"]') + CSS_DOC, 1)
    p = p.replace('<meta charset="utf-8">\n', '<meta charset="utf-8">\n<script>' + JS_TETE + '</script>\n', 1)
    p = p.replace('<span class="doc">Documentation</span></div>', '<span class="doc">Documentation</span>' + REGLAGES + '</div>', 1)
    carte = traductions(textes_page(p) + textes_dynamiques())
    js = JS_DOC.replace('__I18N__', json.dumps(carte, ensure_ascii=False, sort_keys=True).replace('</', '<\\/'))
    return p.replace('</script>\n</body>', '</script>\n<script>' + js + '</script>\n</body>', 1)


if __name__ == '__main__':
    OUT.write_text(page_doc(), encoding='utf-8')
    p = page(inline=False)
    cartes = p[p.index('<section class="carte">'):p.rindex('</section>') + len('</section>')].replace('class="btn"', 'class="hs-btn"')
    (PAGES / 'ha-schema.css').write_text('/* Généré par tools/docs/schema-ha.py — ne pas modifier à la main. */\n' + css_confine(theme_css(CSS)) + theme_css_live(CSS_LIVE)
                                     + '/* thème clair : html[data-theme="light"] posé par static/theme.js */\n'
                                     + bloc_clair('html[data-theme="light"] .ha-schema'), encoding='utf-8')
    (PAGES / 'ha-schema.js').write_text(js_integre(cartes), encoding='utf-8')
    print(OUT, PAGES / 'ha-schema.css', PAGES / 'ha-schema.js')
