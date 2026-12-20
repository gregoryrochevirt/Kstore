#!/usr/bin/env python3
"""Construit le jeu d'icônes embarqué kstore/api/static/icons.svg (sprite <symbol id="i-…">) à partir de
lucide-static (licence ISC, recopiée dans kstore/api/static/vendor/lucide/LICENSE). Aucun CDN : l'OS fonctionne sans
Internet. Usage : tools/build-icons.py <dossier lucide-static/package>   (paquet npm « lucide-static », v0.460.0)"""
import os
import re
import shutil
import sys

NOMS = """layout-dashboard hard-drive database layers folder-tree share-2 folder-open folder server box cpu users user
users-round user-plus user-cog shield-check building-2 camera history network ethernet-port link tag settings
refresh-cw download upload plus trash-2 pencil x check circle-check triangle-alert circle-x circle-dot info
chevron-right chevron-down chevron-left log-out log-in search key-round key lock lock-keyhole shield shield-half clock
calendar-clock rotate-ccw play eye file-text scroll-text terminal power thermometer activity gauge package package-check
server-cog globe route brick-wall list-checks undo-2 save file-down file-up badge-check fingerprint id-card boxes
cylinder disc split merge copy external-link ellipsis sliders-horizontal monitor router cable zap circle-pause
wand-sparkles git-compare-arrows arrow-right sparkles circle-help archive container combine list unplug circle-slash
target puzzle hash at-sign folder-plus database-zap shield-alert inbox chart-pie timer git-merge waypoints
cloud-download circle-arrow-up workflow refresh-ccw user-check clipboard-list clipboard-check circle-minus minus
memory-stick microchip file-json file-key earth unlink calendar hourglass circle-gauge bell menu panel-left
hard-drive-download git-branch rocket diff square-stack folder-lock arrow-up-right ship clock-3""".split()


def main(src: str):
    ici = os.path.dirname(os.path.abspath(__file__))
    static = os.path.join(ici, '..', 'kstore', 'api', 'static')
    out = ['<svg xmlns="http://www.w3.org/2000/svg">',
           '<!-- Icônes Lucide (https://lucide.dev), licence ISC : vendor/lucide/LICENSE -->']
    for n in sorted(set(NOMS)):
        s = open(os.path.join(src, 'icons', n + '.svg'), encoding='utf-8').read()
        corps = re.search(r'<svg[^>]*>(.*)</svg>', s, re.S).group(1)
        corps = re.sub(r'\s+', ' ', corps).strip()
        out.append(f'<symbol id="i-{n}" viewBox="0 0 24 24">{corps}</symbol>')
    out.append('</svg>')
    open(os.path.join(static, 'icons.svg'), 'w', encoding='utf-8').write('\n'.join(out) + '\n')
    os.makedirs(os.path.join(static, 'vendor', 'lucide'), exist_ok=True)
    shutil.copy(os.path.join(src, 'LICENSE'), os.path.join(static, 'vendor', 'lucide', 'LICENSE'))
    print(len(set(NOMS)), 'icônes →', os.path.join(static, 'icons.svg'))


if __name__ == '__main__':
    main(sys.argv[1])
