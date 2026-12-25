"""Installateur de l'ISO : chargeur de démarrage installé sur le disque système choisi (iso/setup/phase2.sh).

« grub-installer/bootdev default » désigne le premier disque vu par le noyau ; quand le disque système n'est pas le
premier (ordre d'énumération variable, disque le plus petit choisi en installation automatique), grub-installer
échouait sur le disque de données vierge. phase2.sh remplace la valeur par le ou les disques choisis."""
import os
import re

PHASE2 = os.path.join(os.path.dirname(__file__), '..', '..', 'iso', 'setup', 'phase2.sh')


def test_bootdev_disque_choisi_apres_le_choix():
    s = open(PHASE2, encoding='utf-8').read()
    m = re.search(r'^debconf-set grub-installer/bootdev "\$D1\$\{D2:\+ \$D2\}"$', s, re.M)
    assert m, 'grub-installer/bootdev non fixé sur $D1 (et $D2 en miroir)'
    # après le choix définitif des disques (récapitulatif accepté, DISQUE1/DISQUE2 écrits) et avant la fin
    assert s.index("echo \"DISQUE1='$D1'\"") < m.start() < s.index('phase2 : terminée')
