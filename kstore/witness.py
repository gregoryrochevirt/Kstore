"""kstore-witness : témoin (3e voix) des clusters haute disponibilité actif / actif (utilisateur kstore, sans privilège).

Inspiré du serveur de quorum corosync-qnetd (algorithme « ffsplit ») et du nœud « tiebreaker » sans disque de DRBD 9 :
une 3e machine, hors des deux nœuds, qui ne stocke rien et ne décide rien. Elle dit seulement à chaque nœud depuis
quand elle a reçu des nouvelles de l'autre. Le démon kstore-ha de chaque nœud en tire la majorité :
  - nœud qui ne voit ni son pair ni le témoin : isolé, il rend ses ressources (il est minoritaire) ;
  - nœud qui ne voit plus son pair mais voit le témoin, et à qui le témoin confirme que le pair est muet depuis
    PRISE secondes : il prend les ressources du pair (lui + témoin = majorité) ;
  - pair muet pour ce nœud mais vu par le témoin (lien coupé entre les deux nœuds seulement) : rien ne bouge.

Protocole : UDP, un datagramme par seconde de chaque nœud {"k": "w", "c": <cluster>} signé HMAC-SHA256 avec la clé
du cluster (la même que celle des battements kstore-ha, apportée par le jeton d'appairage), horodaté (± 30 s) et
numéroté (anti-rejeu) ; réponse signée {"k": "wa", "c": <cluster>, "vus": {<nœud>: secondes}, "depuis": secondes}.
Configuration : /etc/kstore/witness.json (port, clusters → clé et noms des deux nœuds), écrite par le moteur
(opération ha.temoin_setup, page Haute disponibilité → Témoin).
"""
from __future__ import annotations

import json
import os
import socket
import sys
import syslog
import time

from .had import Signe

CONF = '/etc/kstore/witness.json'
ETAT = '/run/kstore-witness/etat.json'
MEMOIRE = '/var/lib/kstore-witness/ressources.json'   # dernier serveur de chaque ressource (survit au redémarrage)
NOM_TEMOIN = 'temoin'


class Temoin:
    def __init__(self, conf: dict):
        self.port = int(conf['port'])
        self.clusters = conf['clusters']
        self.sig = {n: Signe(d['key'].encode(), NOM_TEMOIN) for n, d in self.clusters.items()}
        self.vus: dict[str, dict[str, dict]] = {n: {} for n in self.clusters}
        self.depart = time.time()
        self.ecrit = 0.0
        # cluster → ressource → {serveur, gen (compteur de changements de serveur), a_jour [nœuds], t}
        try:
            self.ress = {n: v for n, v in json.load(open(MEMOIRE)).items() if n in self.clusters}
        except (OSError, ValueError):
            self.ress = {}
        for n in self.clusters:
            self.ress.setdefault(n, {})
        self.memo = json.dumps(self.ress, sort_keys=True)

    def traiter(self, data: bytes, ip: str) -> bytes | None:
        """Un datagramme reçu → réponse signée, ou None (inconnu, mal signé, rejoué, nœud étranger au cluster)."""
        try:
            corps = json.loads(data.strip().split(b' ', 1)[1])
            cluster, node = corps['c'], corps['_n']
        except (ValueError, IndexError, KeyError, TypeError):
            return None
        sig = self.sig.get(cluster)
        if not sig or node not in self.clusters[cluster]['nodes']:
            return None
        m = sig.deballer(data, f'n:{node}')
        if not m or m.get('k') != 'w':
            return None
        maintenant = time.time()
        self.vus[cluster][node] = {'t': maintenant, 'ip': ip}
        self.noter(cluster, node, m.get('res') or {})
        vus = {x: round(maintenant - v['t'], 1) for x, v in self.vus[cluster].items()}
        return sig.emballer({'k': 'wa', 'c': cluster, 'vus': vus, 'depuis': round(maintenant - self.depart, 1),
                             't': m.get('t'), 'ress': self.ress[cluster]})

    def noter(self, cluster: str, node: str, res: dict):
        """Le nœud sert les ressources de res ; pour chacune, copie du pair à jour ou non (pdsk DRBD). Retenu : dernier
        serveur, compteur de changements, nœuds dont la copie était à jour au dernier compte rendu."""
        pair = next((x for x in self.clusters[cluster]['nodes'] if x != node), None)
        for r, x in res.items():
            if r not in ('kha', 'khb') or not isinstance(x, dict):
                continue
            prec = self.ress[cluster].get(r) or {}
            gen = int(prec.get('gen') or 0) + (prec.get('serveur') != node)
            self.ress[cluster][r] = {'serveur': node, 'gen': gen, 't': round(time.time()),
                                     'a_jour': [node] + ([pair] if pair and x.get('pdsk') == 'UpToDate' else [])}
            if prec.get('serveur') != node:
                syslog.syslog(syslog.LOG_NOTICE, f'{cluster} : {r} servie par {node} (changement n° {gen})')
        m = json.dumps({n: {r: {k: v for k, v in d.items() if k != 't'} for r, d in rs.items()}
                        for n, rs in self.ress.items()}, sort_keys=True)
        if m != self.memo:      # écrit seulement quand serveur ou copies à jour changent
            self.memo = m
            try:
                os.makedirs(os.path.dirname(MEMOIRE), exist_ok=True)
                with open(MEMOIRE + '.tmp', 'w') as f:
                    json.dump(self.ress, f)
                os.replace(MEMOIRE + '.tmp', MEMOIRE)
            except OSError as e:
                syslog.syslog(syslog.LOG_WARNING, f'mémoire des ressources : {e}')

    def etat(self):
        os.makedirs(os.path.dirname(ETAT), exist_ok=True)
        tmp = ETAT + '.tmp'
        with open(tmp, 'w') as f:
            json.dump({'depuis': round(time.time() - self.depart, 1), 'vus': self.vus, 'ress': self.ress}, f)
        os.replace(tmp, ETAT)

    def servir(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.bind(('0.0.0.0', self.port))
        u.settimeout(1)
        while True:
            try:
                data, (ip, port) = u.recvfrom(65536)
                rep = self.traiter(data, ip)
                if rep:
                    u.sendto(rep, (ip, port))
            except socket.timeout:
                pass
            except OSError as e:
                syslog.syslog(syslog.LOG_WARNING, f'réception : {e}')
            if time.time() - self.ecrit >= 2:
                self.ecrit = time.time()
                try:
                    self.etat()
                except OSError as e:
                    syslog.syslog(syslog.LOG_WARNING, f'état : {e}')


def main():
    syslog.openlog('kstore-witness', syslog.LOG_PID, syslog.LOG_DAEMON)
    if not os.path.exists(CONF):
        print('témoin non configuré', flush=True)
        return 0
    t = Temoin(json.load(open(CONF)))
    syslog.syslog(syslog.LOG_NOTICE, f'kstore-witness démarré : port UDP {t.port}, clusters '
                                     f'{", ".join(f"{n} ({", ".join(d["nodes"])})" for n, d in t.clusters.items())}')
    t.servir()


if __name__ == '__main__':
    sys.exit(main())
