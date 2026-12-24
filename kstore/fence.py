"""Gestionnaire DRBD « fence-peer » des ressources actif / actif (lancé par DRBD, en root, variable DRBD_RESOURCE).

DRBD (fencing resource-and-stonith) gèle les écritures de la ressource dès que son actif perd le pair, puis lance ce
programme ; les écritures reprennent quand il rend 4 (pair à jour de nouveau joignable) ou 5 (pair injoignable, ce
nœud continue).

- Le pair répond encore par un autre chemin (management) APRÈS le début du gel et ne sert pas la ressource : seule la
  réplication est coupée ; ce nœud continue (la copie du pair prend du retard). Témoin inutile dans ce cas.
- Le témoin répond à un message envoyé APRÈS le début du gel : ce nœud n'est pas isolé (pair en panne ou lien coupé entre les
  nœuds). Il continue de servir : rend 5. Le pair, lui, ne prendra pas la ressource tant que le témoin voit ce nœud.
- Le témoin ne répond plus depuis DEAD s : ce nœud est isolé, le pair va prendre la ressource. L'adresse IP de la
  ressource est retirée et tout paquet émis depuis cette adresse est rejeté (table nftables « kstore-fence-<r> »)
  AVANT de dégeler : les écritures en attente s'achèvent sur la copie locale (qui sera écrasée par celle du pair) mais
  leur acquittement ne parvient plus aux clients, qui les renvoient au pair. Retirer l'adresse ne suffit pas : les
  connexions établies continuent d'émettre (banc 2026-12-20 : 3 écritures acquittées 1 s après le retrait). Aucune
  écriture acquittée n'est perdue. Le démon kstore-ha rend ensuite la ressource (démontage, DRBD Secondary).

- Le pair est noté en maintenance coupée (ha-state « pairs_coupes ») : rend 5 tout de suite (maintenance voulue).

Réponse du témoin : fichier TEMOIN_VU écrit par le démon kstore-ha à chaque réponse reçue.

3 nœuds (mode « n3 », 2026-12-20) : pas de témoin, les deux autres nœuds en tiennent lieu (fichier NOEUDS_VU du démon).
Les écritures reprennent dès qu'un des deux autres nœuds annonce, dans un battement reçu APRÈS le début du gel, une
mémoire de la ressource relevée après ce gel et qui ne compte plus le pair parmi les copies à jour : ce nœud a la
majorité ET la perte de la copie est notée hors de lui (si ce nœud tombe ensuite, le pair ne prendra pas une copie en
retard). Rien de tel en DEAD s : nœud isolé, même blocage qu'en actif / actif.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import syslog
import time

TEMOIN_VU = '/run/kstore-ha/temoin-vu'
PAIR_VU = '/run/kstore-ha/pair.json'
NOEUDS_VU = '/run/kstore-ha/noeuds.json'
DEAD = 10


def journal(msg: str):
    syslog.openlog('kstore-fence')
    syslog.syslog(syslog.LOG_NOTICE, msg)


def vu() -> float:
    try:
        with open(TEMOIN_VU) as fh:
            return float(fh.read().strip() or 0)
    except (OSError, ValueError):
        return 0.0


def pair(r: str) -> tuple[float, str | None]:
    """Dernier battement du pair (tout chemin, management compris) et son rôle pour r."""
    try:
        with open(PAIR_VU) as fh:
            d = json.load(fh)
        return float(d.get('t') or 0), (d.get('res') or {}).get(r)
    except (OSError, ValueError, AttributeError):
        return 0.0, None


def connecte(r: str) -> bool:
    p = subprocess.run(['drbdadm', 'cstate', r], capture_output=True, text=True)
    return p.stdout.strip() == 'Connected'


def noeuds() -> dict:
    try:
        with open(NOEUDS_VU) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def isoler(r: str, motif: str) -> int:
    from kstore.agent import ha
    ha.bloquer_reponses(r)      # avant de dégeler : aucun acquittement ne doit plus sortir par l'adresse de r
    ha._vip(False, r)
    journal(f'{r} : {motif} : nœud isolé, adresse IP de {r} retirée, écritures reprises sur la copie locale (elle sera '
            'remplacée par celle du pair)')
    return 5


def main_n3(r: str, c: dict, t0: float) -> int:
    from kstore.agent import ha
    p, t = ha.partenaire(c, r), ha.tiers(c, r)
    journal(f'{r} : {p} perdu, écritures gelées le temps que {t} ou {p} note la copie de {p} en retard')
    while True:
        if connecte(r):
            journal(f'{r} : {p} de nouveau joignable, écritures reprises')
            return 4
        nv = noeuds()
        for x in (t, p):
            d = nv.get(x) or {}
            m = (d.get('mem') or {}).get(r) or {}
            if float(d.get('t') or 0) > t0 and float(m.get('t') or 0) > t0 and p not in (m.get('a_jour') or []) \
                    and (x != p or (d.get('res') or {}).get(r) != 'active'):
                journal(f'{r} : {x} a noté la copie de {p} en retard, ce nœud a la majorité : écritures reprises '
                        f'({time.time() - t0:.1f} s de gel)')
                return 5
        if time.time() - t0 >= DEAD:
            return isoler(r, f'ni {t} ni {p} n\'ont noté la perte de la copie en {DEAD} s')
        time.sleep(0.2)


def main() -> int:
    r = os.environ.get('DRBD_RESOURCE', '')
    if not r:
        return 1
    t0 = time.time()
    from kstore.agent import ha
    c = ha.conf()
    # pair en maintenance, réplication et lien HA coupés volontairement (noté sur disque, 2026-12-24) : sa copie est
    # forcément plus ancienne et il refuse toute promotion ; ce nœud continue sans attendre (après son propre
    # redémarrage, le fichier du démon n'existe plus et le témoin peut manquer : sans cette règle, il s'isolerait)
    p = (ha.partenaire(c, r) if c.get('mode') == 'n3' else c.get('peer')) if c else None
    if p and p in (ha.state().get('pairs_coupes') or []):
        journal(f'{r} : {p} en maintenance (réplication et lien HA coupés volontairement) : écritures reprises')
        return 5
    if c and c.get('mode') == 'n3':
        return main_n3(r, c, t0)
    journal(f'{r} : pair perdu, écritures gelées le temps de consulter le témoin')
    while True:
        if connecte(r):
            journal(f'{r} : pair de nouveau joignable, écritures reprises')
            return 4
        tp, role = pair(r)
        if tp > t0 and role != 'active':
            journal(f'{r} : réplication perdue mais le pair répond (management) et ne sert pas {r} : écritures reprises, '
                    f'sa copie prend du retard ({time.time() - t0:.1f} s de gel)')
            return 5
        v = vu()
        if v > t0:
            journal(f'{r} : le témoin répond, ce nœud n\'est pas isolé : écritures reprises '
                    f'({time.time() - t0:.1f} s de gel)')
            return 5
        if time.time() - (v or t0) >= DEAD:     # même délai que le démon (dernière réponse du témoin)
            from kstore.agent import ha
            ha.bloquer_reponses(r)      # avant de dégeler : aucun acquittement ne doit plus sortir par l'adresse de r
            ha._vip(False, r)
            journal(f'{r} : ni le pair ni le témoin depuis {DEAD} s : nœud isolé, adresse IP de {r} retirée, '
                    f'écritures reprises sur la copie locale (elle sera remplacée par celle du pair)')
            return 5
        time.sleep(0.2)


if __name__ == '__main__':
    sys.exit(main())
