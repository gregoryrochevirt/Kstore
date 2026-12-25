"""kstore-ha : démon de haute disponibilité actif / passif (utilisateur kstore, réseau, sans privilège).

Surveille le pair par deux chemins indépendants (lien de réplication et réseau de management), décide des bascules
et recopie l'état désiré du nœud actif vers le passif. Les actions système passent par le moteur root
(socket /run/kstore/agent.sock : opérations ha.*). Pas d'arbitre : voir README, « Haute disponibilité ».

Réseau (port_ha, 7795 par défaut) :
  UDP : battement de cœur chaque seconde vers les deux adresses du pair (rôle, maintenance, génération, état DRBD,
        empreinte de l'état désiré) ;
  TCP : requêtes ponctuelles (état désiré complet pour le passif).
Chaque message est signé HMAC-SHA256 avec la clé partagée (/etc/kstore/ha.key) et horodaté (fenêtre ± 30 s,
anti-rejeu par numéro croissant). Le lien de réplication doit être un réseau dédié : comme DRBD, les données
circulent en clair, authentifiées.

Règles (boucle toutes les secondes) :
  - pair muet sur les DEUX chemins pendant DEAD_AP (5 s), pair vu actif auparavant (ou ce nœud était actif avant son
    redémarrage), copie locale UpToDate, ce nœud pas en maintenance → bascule automatique (promotion) ;
  - pair passif en maintenance ou cédant la main, ce nœud passif et à jour → promotion (bascule volontaire) ;
  - les deux nœuds passifs, aucun en maintenance : celui qui était actif avant redémarrage reprend ;
  - les deux nœuds actifs (après une coupure totale) : celui promu automatiquement rend la main et sa copie est
    écartée (le nœud qui n'a pas basculé garde ses données) ; alerte.
Contrôle local (API) : socket /run/kstore-ha/ctl.sock (utilisateur kstore).

Maintenance « coupée » (demande du 2026-12-24 : « pour le mode maintenance il faut que la syn soit coupé
proprement et aussi le lien ha, puis a la sortie en premier remettre le lien ha, faire la synchro, puis quand tout et
fini activer le node ») : classe Maintenance. Entrée : bascule propre de ce que sert le nœud, réplication DRBD coupée
(« drbdadm disconnect »), puis lien HA coupé après accusé de réception du pair (il note ce nœud en maintenance coupée,
sur disque, et ne décide plus rien à son sujet). Sortie, chaque étape vérifiée : lien HA (battements sur les deux
chemins, contrôle des générations DRBD), resynchronisation jusqu'à UpToDate/UpToDate, puis seulement fin de la
maintenance (passif éligible, ou retour des ressources préférées). Étapes gardées dans MAINT_PROC (page HA).

Actif / actif avec témoin (mode « aa », 2026-12-20) : deux ressources, chacune servie par un seul nœud ; décisions
par ressource dans regles_aa() (fonction pure, couverte par tests/unit/test_ha.py). Le témoin (kstore-witness, 3e
machine) donne la 3e voix, comme le qdevice de corosync (corosync-qnetd, algorithme ffsplit) ou le nœud
« tiebreaker » sans disque de DRBD 9 : un nœud ne prend la ressource de son pair que s'il a la majorité (lui + le
témoin) ET que le témoin confirme que le pair est muet depuis PRISE secondes ; un nœud qui ne voit ni son pair ni le
témoin rend ses ressources au bout de DEAD secondes (PRISE > DEAD : il a rendu la main avant que l'autre la prenne).
Le mode actif / passif n'utilise pas le témoin (comportement inchangé).

3 nœuds sans témoin (mode « n3 », 2026-12-20) : trois ressources en anneau (A : nœud 1 → copie sur 2, B : 2 → 3,
C : 3 → 1). Chaque ressource est l'affaire de ses deux nœuds, le troisième y tient le rôle du témoin (DemonN3 : les
battements portent, pour chaque autre nœud, depuis quand on l'a entendu, et la mémoire des ressources). Mêmes règles
que l'actif / actif (regles_aa, par ressource) plus une : une ressource n'est prise sans réplication en état que si la
mémoire commune la dit à jour sur ce nœud (regles_n3). Mémoire : dernier serveur de chaque ressource et copies à jour,
relevée dans /proc/drbd par le serveur au moment de l'envoi, horodatée, fusionnée entre les 3 nœuds (la plus récente
gagne), gardée sur disque (/var/lib/kstore-ha/memoire.json).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import socket
import socketserver
import sys
import syslog
import threading
import time

CONF = '/etc/kstore/ha.json'
KEY = '/etc/kstore/ha.key'
AGENT = os.environ.get('KSTORE_AGENT_SOCK', '/run/kstore/agent.sock')
CTL = '/run/kstore-ha/ctl.sock'
TEMOIN_VU = '/run/kstore-ha/temoin-vu'    # heure d'envoi du dernier message auquel le témoin a répondu
PAIR_VU = '/run/kstore-ha/pair.json'      # dernier battement du pair (tout chemin) et ressources qu'il sert
MINEURS = {'10': 'kha', '11': 'khb', '12': 'khc'}      # /proc/drbd → ressource (kstore.agent.ha.MINORS)
RES_N3 = ['kha', 'khb', 'khc']
MEMOIRE = '/var/lib/kstore-ha/memoire.json'     # 3 nœuds : mémoire des ressources (StateDirectory du service)
NOEUDS_VU = '/run/kstore-ha/noeuds.json'        # 3 nœuds : dernier battement de chaque autre nœud, lu par kstore.fence
MAINT_PROC = '/var/lib/kstore-ha/maintenance.json'   # étapes de la dernière entrée / sortie de maintenance (page HA)
VOLONTAIRE = '/run/kstore-ha/volontaire'    # dernière opération demandée vue (lu par les alertes : kstore.agent.ha)
FIN_VOLONTAIRE = 30     # s après la fin d'une procédure : retours de ressources encore attendus
# étapes affichées (libellés traduits par la page, d'après l'identifiant)
ETAPES = {'entree': ['bascule', 'replication', 'lien'], 'sortie': ['lien', 'synchro', 'activation'],
          'arret': ['services'], 'reprise': ['reprise']}
ATTENTE_ACCUSE = 20     # s : accusé du pair (lien HA coupé / rétabli), chemins revus


def drbd_brut() -> dict:
    """Rôle et disque du pair de chaque ressource, lus directement dans /proc/drbd (sans passer par l'agent : le
    message au témoin doit porter l'état DRBD du moment, pas celui du dernier tour de boucle)."""
    out = {}
    try:
        txt = open('/proc/drbd').read()
    except OSError:
        return out
    for m in re.finditer(r'^\s*(\d+): cs:(\S+) ro:(\w+)/\w+ ds:(\w+)/(\w+)', txt, re.M):
        r = MINEURS.get(m[1])
        if r:
            out[r] = {'cs': m[2], 'role': m[3], 'disk': m[4], 'pdsk': m[5]}
    return out


def _ecrire(chemin: str, texte: str):
    try:
        with open(chemin + '.tmp', 'w') as fh:
            fh.write(texte)
        os.replace(chemin + '.tmp', chemin)
    except OSError:
        pass
DEAD = 10           # secondes sans battement sur les deux chemins → pair considéré perdu (actif / actif, 3 nœuds)
# actif / passif : 5 s (lot L, 2026-12-24 ; 10 s avant). Pas de faux positif possible du seul fait du démon : la
# promotion attend aussi que DRBD ait perdu le pair (peer_role ≠ Primary, ping DRBD 2 s + 1 s) ; un démon muet (mise
# à jour, redémarrage de kstore-ha) sur un pair dont la réplication répond ne déclenche rien. Mesuré au banc
# d'agrégation (README, journal du 2026-12-24, lot L).
DEAD_AP = 5
PRISE = 20          # actif / actif : pair muet pour le témoin depuis PRISE s → ses ressources peuvent être prises
RETOUR = 30         # actif / actif : ressource rendue à son nœud préféré après RETOUR s de conditions réunies
ANNONCE = 10        # ARP gratuit de l'IP flottante par le nœud actif, toutes les 10 s
REESSAI = 30        # reprise incomplète (bug 11) : nouvel essai toutes les REESSAI s
ESSAIS = 3          # … et après ESSAIS échecs, ressource rendue au pair s'il peut la servir
ECHEC_MEMOIRE = 600  # ressource rendue après échec : le pair ne la renvoie pas ici pendant ECHEC_MEMOIRE s
FENETRE = 30


def journal(msg: str, niveau=syslog.LOG_NOTICE):
    syslog.syslog(niveau, msg)
    EVENEMENTS.append({'t': int(time.time()), 'msg': msg})
    del EVENEMENTS[:-100]


EVENEMENTS: list[dict] = []


def agent(op: str, args: dict | None = None, timeout: int = 600):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect(AGENT)
    try:
        s.sendall((json.dumps({'op': op, 'args': args or {}, 'actor': 'kstore-ha'}) + '\n').encode())
        for line in s.makefile('rb'):
            m = json.loads(line)
            if 'log' in m:
                continue
            if not m['ok']:
                raise RuntimeError(m['error'])
            return m['result']
        raise RuntimeError('réponse du moteur interrompue')
    finally:
        s.close()


class Signe:
    def __init__(self, key: bytes, node: str):
        self.key, self.node, self.seq = key, node, int(time.time() * 1000)
        self.vus: dict[str, int] = {}

    def emballer(self, obj: dict) -> bytes:
        self.seq += 1
        corps = json.dumps(dict(obj, _n=self.node, _t=int(time.time()), _s=self.seq), separators=(',', ':')).encode()
        mac = hmac.new(self.key, corps, hashlib.sha256).hexdigest().encode()
        return mac + b' ' + corps

    def deballer(self, data: bytes, canal: str) -> dict | None:
        try:
            mac, corps = data.strip().split(b' ', 1)
            if not hmac.compare_digest(mac, hmac.new(self.key, corps, hashlib.sha256).hexdigest().encode()):
                return None
            m = json.loads(corps)
            if abs(time.time() - m['_t']) > FENETRE or m['_n'] == self.node:
                return None
            if m['_s'] <= self.vus.get(canal, 0):
                return None
            self.vus[canal] = m['_s']
            return m
        except (ValueError, KeyError):
            return None


def _res_pair(p: dict) -> dict:
    """Ressources vues dans le battement du pair (un pair encore en actif / passif n'annonce que son rôle global)."""
    if p.get('res'):
        return p['res']
    return {'kha': {'role': p.get('role'), 'disk': p.get('disk'), 'auto': p.get('auto'), 'gen': p.get('gen')}} if p else {}


def retour_possible(e: dict, r: str) -> bool:
    """Ressource r tenue ici alors que son nœud préféré (le pair) est vivant, hors maintenance, à jour et connecté :
    elle peut lui revenir (la configuration aussi pour kha : empreintes identiques exigées)."""
    m, p = e['moi'][r], _res_pair(e['pair']).get(r, {})
    return (e['pair_vivant'] and m.get('role') == 'active' and p.get('role') != 'active' and e['pref'][r] == e['peer']
            and not e['pair'].get('maint') and p.get('disk') == 'UpToDate' and m.get('cs') == 'Connected'
            and (r != 'kha' or e['pair'].get('hash') == e.get('hash'))
            # bug 11 : pas de retour vers un nœud qui vient d'échouer à servir r (il l'a rendue)
            and r not in (e['pair'].get('echecs') or []))


def regles_aa(e: dict) -> dict:
    """regles_aa_base, puis le traitement des reprises incomplètes (bug 11, 1.7.1)."""
    return regles_incompletes(e, regles_aa_base(e))


def regles_incompletes(e: dict, d: dict) -> dict:
    """Ressource tenue ici dont la reprise a échoué (configuration non appliquée, adresse non posée : jamais d'adresse
    sans service). Nouvel essai toutes les REESSAI s ; après ESSAIS échecs, rendue au pair s'il est vivant, hors
    maintenance, avec une copie à jour, la réplication connectée, et sans échec récent de sa part sur cette ressource
    (pas de va-et-vient). Sinon les essais continuent. Ajoutée après les autres décisions (isolement, double détenteur,
    retour au nœud préféré passent avant)."""
    moi, acts = e['moi'], list(d['actions'])
    deja = {r for _, r, _ in acts}
    essais, depuis = e.get('essais') or {}, e.get('essai_depuis') or {}
    for r in e['ressources']:
        m = moi[r]
        if m.get('role') != 'active' or not m.get('incomplete') or r in deja or e['maint']:
            continue
        p = _res_pair(e['pair']).get(r, {}) if e['pair_vivant'] else {}
        n = essais.get(r, 0)
        if (n >= ESSAIS and e['pair_vivant'] and not e['pair'].get('maint') and not e.get('pair_coupe')
                and p.get('role') != 'active' and p.get('disk') == 'UpToDate' and m.get('cs') == 'Connected'
                and not p.get('inc') and r not in (e['pair'].get('echecs') or [])):
            acts.append(('rendre', r, f'reprise de {r} incomplète ici après {n} essais : {r} rendue à {e["peer"]}, '
                                      'qui a une copie à jour'))
        elif depuis.get(r) is None or depuis[r] >= REESSAI:
            acts.append(('reessai', r, f'reprise de {r} incomplète (configuration non appliquée, adresse non posée) : '
                                       f'essai {n + 1}'))
    return dict(d, actions=acts)


def regles_aa_base(e: dict) -> dict:
    """Décisions actif / actif pour un tour de boucle. e : node, peer, ressources, pref {r: nœud}, moi {r: role, disk,
    cs, peer_role, auto}, maint, pair_vivant, pair (battement : maint, hash, res {r: role, disk, auto}), hash,
    temoin_ok, temoin_pair (secondes depuis le dernier message du pair reçu par le témoin, None si jamais),
    temoin_depuis, demarre (le démon tourne depuis plus de DEAD s), pret {r: secondes depuis que retour_possible}.
    Rend {'actions': [(op, r, motif)], 'alerte': texte} ; op : promote, promote_auto, demote, resolve, reconnect."""
    acts, alerte = [], ''
    moi, R_ = e['moi'], e['ressources']
    held = [r for r in R_ if moi[r].get('role') == 'active']
    if e.get('pair_coupe'):
        # pair en maintenance, réplication et lien HA coupés volontairement : il ne prend rien (refus du moteur tant
        # qu'il n'est pas sorti de maintenance) ; ce nœud sert tout, sans règle d'isolement ni alerte. Copie
        # « Consistent » (ce nœud a redémarré seul) : prise forcée, la copie du pair est forcément plus ancienne.
        if e['maint']:
            return {'actions': acts, 'alerte': ''}
        for r in R_:
            m = moi[r]
            if m.get('role') == 'active':
                continue
            if m.get('disk') == 'UpToDate':
                acts.append(('promote', r, f'{e["peer"]} en maintenance (réplication et lien HA coupés) : ce nœud prend {r}'))
            elif m.get('disk') == 'Consistent':
                acts.append(('promote_force', r, f'{e["peer"]} en maintenance (réplication et lien HA coupés), copie de {r} '
                                                 'la plus récente : ce nœud prend ' + r))
        return {'actions': acts, 'alerte': ''}
    if not e['pair_vivant'] and not e['temoin_ok']:
        # minoritaire : ni pair ni témoin. Il rend ce qu'il sert (l'autre nœud, s'il voit le témoin, va le prendre)
        if e['demarre']:
            for r in held:
                acts.append(('demote', r, f'isolé (ni {e["peer"]} ni le témoin depuis {DEAD} s) : {r} rendue'))
        return {'actions': acts, 'alerte': 'nœud isolé : ni le partenaire ni le témoin ne répondent' if e['demarre'] else ''}
    if not e['temoin_ok']:
        alerte = 'témoin injoignable : plus aucune bascule automatique possible (les ressources restent en place)'
    if e['pair_vivant']:
        if not e['pair'].get('res') and e['pair'].get('role') is None:
            return {'actions': acts, 'alerte': alerte}      # battement sans état (pair qui démarre) : ne rien décider
        pres = _res_pair(e['pair'])
        coupees = [r for r in R_ if moi[r].get('cs') not in (None, 'Connected', 'StandAlone', 'SyncSource', 'SyncTarget')]
        if coupees and not e['pair'].get('crepl'):
            # (pair en maintenance qui a coupé la réplication volontairement : pas d'alerte, 2026-12-24)
            # réplication coupée mais le pair répond (management) : personne ne bouge, la copie de l'autre prend du retard
            alerte = (alerte + ' ; ' if alerte else '') + (f'réplication coupée ({", ".join(coupees)}) : {e["peer"]} répond par le management, chaque nœud '
                      'continue de servir ses données ; la copie de l\'autre nœud est en retard')
        for r in R_:
            m, p = moi[r], pres.get(r, {})
            if m.get('role') == 'active' and p.get('role') == 'active':
                # double détenteur (coupure totale passée) : celui promu automatiquement rend la main ; à égalité,
                # le nœud non préféré
                mk = (not m.get('auto'), e['pref'][r] == e['node'])
                pk = (not p.get('auto'), e['pref'][r] == e['peer'])
                alerte = f'{r} servie par les deux nœuds après une coupure : résolution'
                if mk < pk:
                    acts.append(('resolve', r, f'double détenteur de {r} : ce nœud rend la main, sa copie est écartée'))
                continue
            if m.get('cs') == 'StandAlone' and m.get('role') != 'active' and p.get('role') == 'active':
                # le pair sert r, pas ce nœud : sa copie fait foi (split-brain après une reprise seule : 07:58 au banc)
                acts.append(('rejoin', r, f'réplication de {r} reprise depuis {e["peer"]}, qui la sert (copie locale '
                                          'écartée si elle a divergé)'))
            elif m.get('cs') == 'StandAlone' and not e['maint']:
                acts.append(('reconnect', r, f'réplication de {r} reprise'))
            if m.get('role') == 'active':
                if retour_possible(e, r) and e['pret'].get(r, 0) >= RETOUR:
                    acts.append(('demote', r, f'{r} rendue à son nœud préféré {e["peer"]} (à jour depuis {RETOUR} s)'))
                continue
            if p.get('role') == 'passive':
                # personne ne sert r (le pair l'annonce explicitement passive) : le nœud préféré la prend ; l'autre
                # seulement si le préféré est en maintenance ou pas à jour
                if e['maint'] or m.get('disk') != 'UpToDate':
                    continue
                if m.get('peer_role') == 'Primary':
                    continue        # DRBD voit le pair Primary : battement pas encore à jour (pair qui redémarre)
                if r in (e.get('echecs_ici') or []):
                    continue        # bug 11 : ce nœud vient de rendre r après des reprises en échec, il ne la reprend pas
                if r in (e['pair'].get('echecs') or []):
                    acts.append(('promote', r, f'{r} libre, rendue par {e["peer"]} après des reprises en échec : '
                                               'ce nœud la prend'))
                elif e['pref'][r] == e['node'] or e['pair'].get('maint') or p.get('disk') != 'UpToDate':
                    acts.append(('promote', r, f'{r} libre : ce nœud la prend'))
        return {'actions': acts, 'alerte': alerte}
    # pair muet sur les deux chemins, témoin joignable
    if not e['demarre']:
        return {'actions': acts, 'alerte': alerte}
    tp, depuis = e.get('temoin_pair'), e.get('temoin_depuis') or 0
    if not ((tp is not None and tp >= PRISE) or (tp is None and depuis >= PRISE)):
        if tp is not None and tp >= DEAD:
            return {'actions': acts, 'alerte': f'{e["peer"]} muet ici et pour le témoin : prise de '
                                              f'ses ressources à {PRISE} s'}
        return {'actions': acts, 'alerte': f'{e["peer"]} injoignable d\'ici mais vu par le témoin : lien coupé entre les '
                                          'nœuds, aucune ressource ne change de nœud'}
    for r in R_:
        m = moi[r]
        if m.get('role') == 'active' or e['maint']:
            continue
        if m.get('peer_role') == 'Primary':
            continue        # DRBD n'a pas encore constaté la perte du pair
        if m.get('disk') != 'UpToDate':
            # copie « Consistent » (nœud qui démarre seul : DRBD ne sait pas si elle est la dernière). Le témoin a retenu
            # le dernier serveur de r et les copies à jour lors de son dernier compte rendu : prise forcée si ce nœud en
            # fait partie, sinon attente (sa copie peut être en retard : seul le pair a les dernières écritures).
            w = (e.get('temoin_res') or {}).get(r) or {}
            if m.get('disk') == 'Consistent' and (w.get('serveur') == e['node'] or e['node'] in (w.get('a_jour') or [])):
                acts.append(('promote_force', r, f'{e["peer"]} muet (pair et témoin), copie de {r} à jour selon le témoin '
                                                 f'(dernier serveur {w.get("serveur")}, changement n° {w.get("gen")}) : '
                                                 f'ce nœud prend {r}'))
                continue
            alerte = (f'{e["peer"]} muet mais copie locale de {r} {m.get("disk")}'
                      + (f', non confirmée à jour par le témoin (dernier serveur {w["serveur"]})' if w.get('serveur')
                         else ', témoin sans information sur cette ressource')
                      + f' : {r} attend le retour de {e["peer"]} (ou « Forcer » en connaissance de cause)')
            continue
        acts.append(('promote_auto', r, f'{e["peer"]} muet (pair et témoin) : ce nœud prend {r}'))
    return {'actions': acts, 'alerte': alerte}


def anneau(c: dict, r: str) -> tuple[str, str, str]:
    """3 nœuds : (nœud qui sert r, nœud qui en porte la copie, troisième nœud)."""
    noms = [n['name'] for n in c['nodes']]
    i = RES_N3.index(r)
    return noms[i], noms[(i + 1) % 3], noms[(i + 2) % 3]


def regles_n3(e: dict) -> dict:
    """3 nœuds : décisions pour UNE ressource (e comme regles_aa : pair = l'autre nœud de la ressource, « témoin » = le
    troisième nœud, temoin_res = mémoire commune). En plus de regles_aa : une prise sans réplication en état
    (promote_auto, ou promote d'une ressource libre alors que la copie n'est pas connectée) exige que la mémoire dise
    la copie de ce nœud à jour ; sinon la ressource attend le retour de son autre nœud (ou « Forcer »)."""
    d = regles_aa(e)
    w = e.get('temoin_res') or {}
    t = e.get('temoin_nom') or 'le troisième nœud'
    acts = []
    for op, r, motif in d['actions']:
        m = e['moi'][r]
        if op == 'promote_auto' or (op == 'promote' and m.get('cs') != 'Connected'):
            x = w.get(r) or {}
            if e['node'] not in (x.get('a_jour') or []):
                d['alerte'] = (f'{e["peer"]} muet, mais la copie de {r} ici n\'est pas confirmée à jour (dernier serveur '
                               f'{x.get("serveur") or "inconnu"}) : {r} attend le retour de {e["peer"]} '
                               '(ou « Forcer » en connaissance de cause)')
                continue
        acts.append((op, r, motif.replace('le témoin', t).replace('témoin', t)))
    d['actions'] = acts
    d['alerte'] = (d.get('alerte') or '').replace('le témoin', t).replace('témoin', t)
    # à 3 nœuds, le « témoin » d'une ressource est un nœud du cluster : sa perte laisse une majorité de deux nœuds,
    # le message des 2 nœuds + témoin (« plus aucune bascule automatique ») serait faux
    if 'plus aucune bascule automatique possible' in d['alerte']:
        d['alerte'] = (f'{t} injoignable : les deux autres nœuds gardent la majorité ; si l\'un d\'eux tombe aussi, '
                       'le dernier gèle ses écritures plutôt que de servir seul')
        if e.get('tiers_coupe'):
            d['alerte'] = ''        # troisième nœud en maintenance coupée : volontaire, pas d'alerte
    return d


MSG_PERTE = ('copie locale perdue (membre de l\'agrégat injoignable ou disque en échec) : '
             'les données sont lues et écrites sur le pair ; rattachement automatique au retour du membre')
PERTE = 5           # agrégat : membre perdu depuis PERTE s sur le nœud actif → bascule vers l'autre tête
ESSAI = 30          # agrégat : délai entre deux tentatives (bascule pour disque perdu, rattachement)


def disque_local_perdu(l: dict, perte_depuis: float | None, maintenant: float) -> bool:
    """Actif / passif : la copie locale de « kha » ne sert plus (DRBD l'a détachée après des I/O en échec) ou un
    membre de l'agrégat de cette tête est perdu depuis PERTE s."""
    d = (l.get('drbd') or {}).get('disk')
    if d in ('Diskless', 'Failed'):
        return True
    return l.get('agregat_ok') is False and perte_depuis is not None and maintenant - perte_depuis >= PERTE


def volontaire(l: dict, proc: dict, en_cours: bool, cede: bool, coupe: bool, pairs: list[dict],
               maintenant: float) -> bool:
    """Opération HA demandée en cours (V13 : pas d'e-mail « Bascule HA » pour une bascule voulue) : procédure de
    maintenance / arrêt / reprise ici (et FIN_VOLONTAIRE s après), bascule « Basculer vers » (cede), lien en cours de
    coupure, ce nœud en maintenance ou noté coupé, ou un nœud vivant qui annonce la même chose dans ses battements
    (« vol », maintenance, cède, coupe). Une panne (pair muet, aucune annonce) n'est jamais volontaire (pur)."""
    en_proc = bool(proc.get('etapes')) and (not proc.get('fin') or maintenant - float(proc['fin']) < FIN_VOLONTAIRE)
    if en_cours or en_proc or cede or coupe or l.get('maintenance') or l.get('coupe_lien') or l.get('pairs_coupes'):
        return True
    return any(p.get('vol') or p.get('maint') or p.get('cede') or p.get('coupe') for p in pairs)


TLS_REESSAI = 60      # s entre deux copies demandées pour le seul certificat (copie refusée : pas de boucle serrée)
_tls_essai = [0.0]


def tls_a_recopier(tls_pair: str | None, l: dict, maintenant: float | None = None) -> bool:
    """Certificat de l'interface différent de celui du nœud qui porte la configuration (intégration vCenter : même
    empreinte sur l'IP flottante après une bascule). Un pair d'une version précédente n'annonce pas « tls » : rien."""
    if not tls_pair or not l.get('tls_sha256') or tls_pair == l.get('tls_sha256'):
        return False
    t = time.time() if maintenant is None else maintenant
    if t - _tls_essai[0] < TLS_REESSAI:
        return False
    _tls_essai[0] = t
    return True


def pair_pret(l: dict, p: dict, vivant: bool) -> bool:
    """Le pair peut reprendre le service (mêmes conditions que la bascule volontaire, plus son agrégat complet)."""
    return (vivant and p.get('role') == 'passive' and not p.get('maint') and p.get('disk') == 'UpToDate'
            and p.get('agregat_ok') is not False and p.get('hash') == l.get('state_hash'))


class Demon:
    def __init__(self):
        self.c = json.load(open(CONF))
        self.sig = Signe(open(KEY).read().strip().encode(), self.c['node'])
        self.vu = {'repl': 0.0, 'mgmt': 0.0}
        self.pair: dict = {}
        self.pair_vu_actif = False
        self.local: dict = {}
        self.cede = False
        self.alerte = ''
        self.dernier_rejoin = None
        self.verrou = threading.Lock()      # une action de rôle à la fois
        self.depart = time.time()
        self.annonce = 0.0
        self.aa = (self.c.get('mode') or 'ap') == 'aa'
        self.t_vu = 0.0             # dernière réponse du témoin
        self.t_info: dict = {}      # dernière réponse : vus {nœud: s}, depuis
        self.pret: dict[str, float] = {}    # ressource → instant où son retour au nœud préféré est devenu possible
        self.perte_depuis: float | None = None  # agrégat : membre perdu constaté depuis (nœud local)
        self.essai_agregat = 0.0                # agrégat : dernière tentative de bascule ou de rattachement
        self.coupe_demandee = False         # entrée en maintenance : battements « je coupe le lien HA » (accusé attendu)
        self.en_cours = False               # procédure de maintenance en cours : aucune décision automatique
        self.vol_ici = False                # opération demandée en cours ici (annoncée au pair, V13)
        self.essais: dict[str, tuple[int, float]] = {}   # reprise incomplète : r → (essais, heure du dernier)
        self.echecs: dict[str, float] = {}  # r rendue au pair après échec de sa reprise ici → heure (bug 11)
        try:
            with open(MAINT_PROC) as fh:
                self.proc = json.load(fh)
        except (OSError, ValueError):
            self.proc = {}
        if self.proc.get('etapes') and not self.proc.get('fin'):
            # démon arrêté pendant une procédure (redémarrage, mise à jour) : elle ne reprend pas toute seule
            for e in self.proc['etapes']:
                if e.get('etat') == 'encours':
                    e.update({'etat': 'echec', 'detail': 'interrompue (démon kstore-ha redémarré) : relancer'})
            self.proc.update({'fin': time.time(), 'erreur': 'procédure interrompue par un redémarrage du démon'})

    # ------------------------------------------------------------------ réseau
    def ecouter_udp(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.bind(('0.0.0.0', self.c['port_ha']))
        while True:
            data, (ip, _) = u.recvfrom(65536)
            if not self.local or self.local.get('coupe_lien'):
                continue        # maintenance, lien HA coupé volontairement : ce nœud n'écoute plus le pair
                # (état local pas encore lu au démarrage du démon : rien n'est écouté avant de savoir si le lien est coupé)
            canal = 'repl' if ip == self.c['peer_ip'] else 'mgmt' if ip == self.c['peer_mgmt'] else None
            if not canal:
                continue
            m = self.sig.deballer(data, 'udp-' + canal)
            if m and m.get('k') == 'hb':
                self.pair = m           # avant l'horodatage : « vivant » n'est jamais vu avec un état vide
                self.vu[canal] = time.time()
                # lu par kstore.fence : le pair vit (n'importe quel chemin, management compris) et ce qu'il sert
                _ecrire(PAIR_VU, json.dumps({'t': self.vu[canal], 'maint': bool(m.get('maint')),
                                             'res': {r: x.get('role') for r, x in (m.get('res') or {}).items()},
                                             # lu par l'agrégation (tableau de bord) : membres de l'autre tête
                                             'agregat_ok': m.get('agregat_ok')}))
                if m.get('role') == 'active':
                    self.pair_vu_actif = True

    def battre(self):
        # un socket par chemin, lié à l'adresse locale de ce chemin : le pair reconnaît le chemin à l'adresse source
        chemins = []
        for src, dst in ((self.c['local_ip'], self.c['peer_ip']), (self.c['mgmt_ip'], self.c['peer_mgmt'])):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                u.bind((src, 0))
            except OSError as e:
                journal(f'chemin {src} → {dst} : {e}', syslog.LOG_WARNING)
            chemins.append((u, dst))
        while True:
            l = self.local
            if l.get('coupe_lien'):
                time.sleep(0.3)     # maintenance, lien HA coupé volontairement : plus aucun battement
                continue
            if not l or (self.aa and not l.get('ressources')):
                # démon qui vient de démarrer : rien à annoncer tant que l'état local n'est pas lu (un battement vide
                # faisait croire au pair que les ressources de ce nœud étaient libres : banc 2026-12-20, 07:24)
                time.sleep(0.2)
                continue
            d = l.get('drbd', {})
            m = {'k': 'hb', 'role': l.get('role'), 'maint': l.get('maintenance'), 'gen': l.get('gen'),
                 'auto': l.get('auto'), 'was_active': l.get('was_active'), 'cede': self.cede,
                 'disk': d.get('disk'), 'hash': l.get('state_hash'), 'tls': l.get('tls_sha256'),
                 'vip': f"{self.c['vip']}/{self.c['prefix']}",
                 # raccordement du pair, affiché sur le schéma de la page HA (2026-12-20)
                 'iface': l.get('iface'), 'mgmt_iface': l.get('mgmt_iface'), 'rep_iface': l.get('rep_iface'),
                 'st_ip': l.get('st_ip'), 'since': l.get('since'), 'liens': l.get('liens'),
                 'roles': l.get('roles'), 'agregat_ok': l.get('agregat_ok'), 'cs': d.get('cs'),
                 # maintenance coupée : « je coupe le lien HA » / nœuds notés en maintenance coupée ici (accusé)
                 'coupe': self.coupe_demandee, 'ack': l.get('pairs_coupes') or [], 'crepl': bool(l.get('coupe_repl')),
                 # opération demandée en cours ici (V13) : le pair ne signale pas comme une panne la bascule qui suit
                 'vol': self.vol_ici,
                 # clients connectés à l'adresse du cluster (actif / passif) : accusés « tickle » à la reprise
                 'conns': l.get('conns') or []}
            if self.aa:
                m.update({'res': {r: {k: x.get(k) for k in ('role', 'auto', 'gen', 'since')} |
                                  {'disk': x.get('drbd', {}).get('disk'), 'cs': x.get('drbd', {}).get('cs'),
                                   'inc': bool(x.get('incomplete')), 'conns': x.get('conns') or []}
                                  for r, x in (l.get('ressources') or {}).items()},
                          'echecs': self.echecs_recents(),
                          'vip_b': l.get('vip_b'), 'temoin_ok': self.temoin_ok(), 'mode': 'aa'})
            for u, ip in chemins:
                try:
                    u.sendto(self.sig.emballer(m), (ip, self.c['port_ha']))
                except OSError:
                    pass
            time.sleep(1)

    def serveur_tcp(self):
        d = self

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                m = d.sig.deballer(self.rfile.readline(1 << 16), f'tcp-{self.client_address[0]}')
                if not m:
                    return
                if m.get('k') == 'etat':
                    try:
                        rep = {'ok': True, 'bundle': agent('ha.export')}
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif m.get('k') == 'gi':           # générations DRBD (contrôle de cohérence, sortie de maintenance)
                    try:
                        rep = {'ok': True, 'gi': agent('ha.gi'), 'gen': {r: x.get('gen') for r, x in
                                                                        (agent('ha.status').get('ressources') or {}).items()}}
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')
                elif m.get('k') == 'support':      # paquet de logs de support demandé par le partenaire
                    try:
                        rep = {'ok': True, 'paquet': agent('support.bundle', {'inline': True}, timeout=900)}
                    except Exception as e:
                        rep = {'ok': False, 'error': str(e)}
                    self.wfile.write(d.sig.emballer(rep) + b'\n')

        class S(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True
        S(('0.0.0.0', self.c['port_ha']), H).serve_forever()

    def temoin(self):
        """Actif / actif : un message signé par seconde au témoin (par le réseau de management), sa réponse dit depuis
        quand il a reçu des nouvelles du pair."""
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u.bind((self.c['mgmt_ip'], 0))
        except OSError as e:
            journal(f'témoin : liaison à {self.c["mgmt_ip"]} : {e}', syslog.LOG_WARNING)
        u.settimeout(1)
        dest = (self.c['temoin'], int(self.c.get('port_temoin') or 7796))
        while True:
            t0 = time.time()
            try:
                # 't' : renvoyé par le témoin ; 'res' : ressources servies ici et état de la copie du pair (le témoin
                # retient, par ressource, le dernier serveur et les copies à jour : reprise d'un nœud qui démarre seul)
                u.sendto(self.sig.emballer({'k': 'w', 'c': self.c['cluster'], 't': t0,
                                            'res': {r: {'pdsk': d['pdsk']} for r, d in drbd_brut().items()
                                                    if d['role'] == 'Primary'}}), dest)
            except OSError:
                pass
            while time.time() - t0 < 1:
                try:
                    data, _ = u.recvfrom(65536)
                except (socket.timeout, OSError):
                    break
                m = self.sig.deballer(data, 'udp-temoin')
                if m and m.get('k') == 'wa' and m.get('c') == self.c['cluster']:
                    self.t_info, self.t_vu = m, time.time()
                    # lu par kstore.fence (gel DRBD) : heure d'envoi du message auquel le témoin a répondu (un message
                    # envoyé après le gel prouve que ce nœud joint encore le témoin)
                    _ecrire(TEMOIN_VU, str(m.get('t') or self.t_vu))
            reste = 1 - (time.time() - t0)
            if reste > 0:
                time.sleep(reste)

    def temoin_ok(self) -> bool:
        return time.time() - self.t_vu < DEAD

    def demander_etat(self) -> dict | None:
        for ip in (self.c['peer_ip'], self.c['peer_mgmt']):
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=10) as s:
                    s.sendall(self.sig.emballer({'k': 'etat'}) + b'\n')
                    f = s.makefile('rb')
                    m = self.sig.deballer(f.readline(64 << 20), f'tcp-rep-{ip}')
                    if m and m.get('ok'):
                        return m['bundle']
            except OSError:
                continue
        return None

    def paquet_support_pair(self) -> dict:
        """Paquet de logs de support du partenaire (canal TCP signé, réplication puis management)."""
        erreurs = []
        for ip in (self.c['peer_ip'], self.c['peer_mgmt']):
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=900) as s:
                    s.sendall(self.sig.emballer({'k': 'support'}) + b'\n')
                    m = self.sig.deballer(s.makefile('rb').readline(256 << 20), f'tcp-sup-{ip}')
                    if m and m.get('ok'):
                        return m['paquet']
                    erreurs.append(f'{ip} : {(m or {}).get("error") or "réponse refusée"}')
            except OSError as e:
                erreurs.append(f'{ip} : {e}')
        raise RuntimeError(f'{self.c["peer"]} injoignable : ' + ' ; '.join(erreurs))

    # ------------------------------------------------------------------ décisions
    def noter_volontaire(self, pairs: list[dict]):
        """V13 : heure de la dernière opération demandée vue (ici ou chez un nœud vivant), lue par les alertes."""
        maintenant = time.time()
        self.vol_ici = volontaire(self.local or {}, self.proc or {}, self.en_cours, bool(self.cede),
                                  bool(self.coupe_demandee), [], maintenant)
        if self.vol_ici or volontaire({}, {}, False, False, False, pairs, maintenant):
            _ecrire(VOLONTAIRE, json.dumps({'t': maintenant}))

    def muet(self) -> int:
        """Silence (s) au-delà duquel le pair est perdu : DEAD_AP en actif / passif, DEAD en actif / actif."""
        return DEAD if self.aa else DEAD_AP

    def pair_vivant(self) -> bool:
        return time.time() - max(self.vu.values()) < self.muet()

    def boucle(self):
        while True:
            try:
                self.local = agent('ha.status', timeout=60)
                self.suivre_incompletes()
                self.suivre_coupes()
                self.noter_volontaire([self.pair] if self.pair_vivant() else [])
                # procédure de maintenance en cours, ou lien HA coupé : aucune décision automatique
                if not (self.en_cours or self.local.get('coupe_lien')):
                    self.decider_aa() if self.aa else self.decider()
            except Exception as e:
                journal(f'boucle : {e}', syslog.LOG_WARNING)
            time.sleep(1)

    def action(self, op: str, args: dict | None = None, quoi: str = ''):
        with self.verrou:
            journal(quoi or op)
            try:
                self.local = agent(op, args or {}, timeout=1800)
                return self.local
            except Exception as e:
                journal(f'{quoi or op} : échec : {e}', syslog.LOG_ERR)
                raise

    def decider(self):
        l, p = self.local, self.pair
        vivant = self.pair_vivant()
        # annonce périodique sur les deux nœuds : l'actif rafraîchit l'ARP (et remet l'IP si elle a disparu), un nœud
        # non actif rend l'IP du cluster s'il la porte encore (double IP constatée le 2026-12-20)
        if time.time() - self.annonce >= ANNONCE:
            self.annonce = time.time()
            agent('ha.announce', timeout=30)
        maintenant = time.time()
        if l.get('agregat_ok') is False:
            self.perte_depuis = self.perte_depuis or maintenant
        else:
            self.perte_depuis = None
        perdu = disque_local_perdu(l, self.perte_depuis, maintenant)
        if perdu and not self.alerte:
            self.alerte = MSG_PERTE
        elif not perdu and self.alerte == MSG_PERTE:
            self.alerte = ''
        if self.c['peer'] in (l.get('pairs_coupes') or []):
            # pair en maintenance, réplication et lien HA coupés volontairement : ce nœud sert seul, aucune décision
            # sur le pair (pas de bascule, pas de double actif à résoudre, pas d'alerte). Redémarré passif : il
            # reprend le service (copie « Consistent » après un démarrage seul : la copie du pair est plus ancienne).
            # La perte d'un membre d'agrégat reste signalée (pas de pair vers qui basculer).
            if self.alerte != MSG_PERTE:
                self.alerte = ''
            dk = l.get('drbd', {}).get('disk')
            if l.get('role') != 'active' and not l.get('maintenance') and dk in ('UpToDate', 'Consistent'):
                self.action('ha.promote', {'force': dk != 'UpToDate'},
                            f'{self.c["peer"]} en maintenance (réplication et lien HA coupés) : ce nœud reprend le service')
            return
        if l.get('role') == 'active':
            # (le drapeau « cède » n'est remis à zéro que par ceder() : pendant la rétrogradation, le rôle lu ici est
            # encore « actif » et l'effacer ferait attendre le pair pour rien)
            if perdu:
                if pair_pret(l, p, vivant) and maintenant - self.essai_agregat >= ESSAI:
                    self.essai_agregat = maintenant
                    journal('copie locale perdue (membre de l\'agrégat) : bascule vers ' + self.c['peer'],
                            syslog.LOG_ERR)
                    try:
                        self.ceder(maintenance=False)
                    except Exception as e:
                        journal(f'bascule pour copie locale perdue : {e}', syslog.LOG_ERR)
                return
            if vivant and p.get('role') == 'active':
                # double actif : celui promu automatiquement rend la main ; à égalité, génération puis nom
                moi = (not l.get('auto'), l.get('gen', 0), self.c['node'] < self.c['peer'])
                lui = (not p.get('auto'), p.get('gen', 0), self.c['peer'] < self.c['node'])
                self.alerte = 'double actif détecté après une coupure totale'
                if moi < lui:
                    journal('double actif : ce nœud rend la main, sa copie est écartée et resynchronisée', syslog.LOG_ERR)
                    self.action('ha.resolve', quoi='résolution du double actif')
            elif vivant and p.get('role') == 'passive' and l.get('drbd', {}).get('cs') == 'StandAlone':
                # après un double actif, la réplication reste coupée de ce côté : on la reprend (le pair a écarté
                # sa copie et attend la nôtre)
                journal('réplication reprise vers le pair')
                agent('ha.reconnect')
            return
        # agrégat : copie locale détachée (membre perdu) → rattachée quand tous les membres sont revenus
        if l.get('drbd', {}).get('disk') == 'Diskless' and l.get('agregat_ok') and maintenant - self.essai_agregat >= ESSAI:
            self.essai_agregat = maintenant
            try:
                self.local = agent('ha.attach', timeout=300)
                journal('copie locale rattachée (membres de l\'agrégat revenus) : resynchronisation depuis le pair')
            except Exception as e:
                journal(f'rattachement de la copie locale : {e}', syslog.LOG_WARNING)
        # nœud passif : copie de l'état désiré dès que le pair actif en annonce un autre (même en maintenance ou
        # pendant la resynchronisation)
        if vivant and p.get('role') == 'active':
            if l.get('was_active'):     # l'ancien actif redémarré voit le pair actif : il reste passif pour de bon
                self.local = agent('ha.seen_active')
            if (p.get('hash') and p.get('hash') != l.get('state_hash')) or tls_a_recopier(p.get('tls'), l):
                b = self.demander_etat()
                if b:
                    self.local = agent('ha.store', {'bundle': b}) and agent('ha.status')
                    journal('état désiré recopié depuis le nœud actif')
            if l.get('drbd', {}).get('cs') == 'StandAlone' and not l.get('maintenance'):
                agent('ha.reconnect')
            return
        if l.get('maintenance'):
            return
        if l.get('drbd', {}).get('disk') != 'UpToDate':
            return
        if vivant:
            if p.get('maint') or p.get('cede'):
                self.action('ha.promote', {}, 'bascule volontaire : ce nœud devient actif')
                return
            if p.get('role') == 'passive' and l.get('was_active') and not p.get('was_active'):
                self.action('ha.promote', {}, 'reprise après redémarrage : ce nœud était actif')
            return
        # pair muet sur les deux chemins
        if l.get('drbd', {}).get('peer_role') == 'Primary':
            return      # DRBD n'a pas encore constaté la perte du pair (ping DRBD) : la promotion serait refusée
        if (self.pair_vu_actif or l.get('was_active')) and time.time() - self.depart > self.muet():
            self.action('ha.promote', {'auto': True, 'tickle': self.conns_pair('kha')},
                        f'pair {self.c["peer"]} muet depuis {self.muet()} s sur les deux chemins : '
                                                      'bascule automatique')
            self.pair_vu_actif = False

    def entree_aa(self) -> dict:
        l, maintenant = self.local, time.time()
        rs = l.get('ressources') or {}
        moi = {r: {'role': x.get('role'), 'auto': x.get('auto'), 'disk': x.get('drbd', {}).get('disk'),
                   'cs': x.get('drbd', {}).get('cs'), 'peer_role': x.get('drbd', {}).get('peer_role'),
                   'incomplete': x.get('incomplete')} for r, x in rs.items()}
        ti = self.t_info
        return {'node': self.c['node'], 'peer': self.c['peer'], 'ressources': sorted(rs),
                'pref': {r: x.get('pref') for r, x in rs.items()}, 'moi': moi, 'maint': bool(l.get('maintenance')),
                'pair_vivant': self.pair_vivant(), 'pair': self.pair, 'hash': l.get('state_hash'),
                'temoin_ok': self.temoin_ok(), 'temoin_pair': (ti.get('vus') or {}).get(self.c['peer']),
                'temoin_depuis': ti.get('depuis'), 'temoin_res': ti.get('ress') or {}, 'demarre': maintenant - self.depart > DEAD,
                'pret': {r: maintenant - t for r, t in self.pret.items()},
                'essais': {r: n for r, (n, _) in self.essais.items()}, 'echecs_ici': self.echecs_recents(),
                'essai_depuis': {r: maintenant - t for r, (_, t) in self.essais.items()},
                'pair_coupe': self.c['peer'] in (l.get('pairs_coupes') or [])}

    def conns_pair(self, r: str) -> list:
        """Derniers clients TCP annoncés par le pair qui servait r (accusés « tickle » envoyés à la prise)."""
        p = self.pair or {}
        if not self.aa:
            return p.get('conns') or []
        return (_res_pair(p).get(r) or {}).get('conns') or []

    def echecs_recents(self) -> list[str]:
        return sorted(r for r, t in self.echecs.items() if time.time() - t < ECHEC_MEMOIRE)

    def suivre_incompletes(self):
        """Compteur d'essais remis à zéro dès qu'une ressource n'est plus incomplète (reprise réussie ou rendue)."""
        rs = (self.local or {}).get('ressources') or {}
        for r in list(self.essais):
            x = rs.get(r) or {}
            if not (x.get('role') == 'active' and x.get('incomplete')):
                if x.get('role') == 'active':
                    journal(f'reprise de {r} menée à bout après {self.essais[r][0]} essai(s) : adresse posée')
                self.essais.pop(r)

    def incomplete(self, op: str, r: str, motif: str):
        """Bug 11 : reprise incomplète. reessai : la prise est rejouée (DRBD déjà Primary : seule la configuration
        est appliquée, puis l'adresse posée si tout passe) ; rendre : la ressource part au pair."""
        n = self.essais.get(r, (0, 0.0))[0]
        if op == 'rendre':
            self.echecs[r] = time.time()
            self.essais.pop(r, None)
            self.action('ha.demote', {'res': r}, motif)
            return
        self.essais[r] = (n + 1, time.time())
        try:
            self.action('ha.promote', {'res': r}, motif)
        except Exception:
            pass

    def decider_aa(self):
        l, p = self.local, self.pair
        if time.time() - self.annonce >= ANNONCE:
            self.annonce = time.time()
            agent('ha.announce', timeout=30)
        if self.verrou.locked():
            return      # maintenance en cours (ceder_aa) : pas de décision concurrente
        e = self.entree_aa()
        for r in e['ressources']:      # chronomètre du retour au nœud préféré
            if retour_possible(e, r):
                self.pret.setdefault(r, time.time())
            else:
                self.pret.pop(r, None)
        e['pret'] = {r: time.time() - t for r, t in self.pret.items()}
        # copie de l'état désiré depuis le nœud qui porte la configuration (détenteur de kha)
        pres = _res_pair(p)
        if e['pair_vivant'] and pres.get('kha', {}).get('role') == 'active' and e['moi'].get('kha', {}).get('role') != 'active':
            if l.get('was_active'):
                self.local = agent('ha.seen_active')
            if (p.get('hash') and p.get('hash') != l.get('state_hash')) or tls_a_recopier(p.get('tls'), l):
                b = self.demander_etat()
                if b:
                    agent('ha.store', {'bundle': b}, timeout=1800)
                    self.local = agent('ha.status')
                    journal('état désiré recopié depuis ' + self.c['peer'] + ' (porteur de la configuration)')
                    return
        d = regles_aa(e)
        # une alerte de double détenteur reste affichée jusqu'à l'acquittement ; les autres suivent l'état
        if 'deux nœuds' not in self.alerte:
            if d['alerte'] and d['alerte'] != self.alerte:
                journal(d['alerte'], syslog.LOG_WARNING)
            elif self.alerte and not d['alerte']:
                journal('fin de l\'alerte : ' + self.alerte)
            self.alerte = d['alerte']
        for op, r, motif in d['actions']:
            if op in ('reconnect', 'rejoin'):
                if (op, r) != self.dernier_rejoin:
                    journal(motif)
                self.dernier_rejoin = (op, r)
                agent('ha.reconnect', {'res': r, 'discard': op == 'rejoin'})
                continue
            if op == 'resolve':
                self.alerte = f'{r} servie par les deux nœuds après une coupure : copie de ce nœud écartée'
            if op in ('reessai', 'rendre'):
                self.incomplete(op, r, motif)
                return
            try:
                self.action({'promote': 'ha.promote', 'promote_auto': 'ha.promote', 'promote_force': 'ha.promote',
                             'demote': 'ha.demote', 'resolve': 'ha.resolve'}[op],
                            {'res': r, 'auto': op in ('promote_auto', 'promote_force'), 'force': op == 'promote_force'}
                            | ({'tickle': self.conns_pair(r)} if op.startswith('promote') else {}),
                            motif)
            except Exception:
                pass
            if op == 'demote':
                self.pret.pop(r, None)
            return          # une action par tour : le tour suivant relit l'état réel

    # ------------------------------------------------------------------ contrôle local (API)
    def controle(self):
        d = self
        os.makedirs(os.path.dirname(CTL), exist_ok=True)
        if os.path.exists(CTL):
            os.unlink(CTL)

        class H(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    req = json.loads(self.rfile.readline(1 << 16))
                    rep = {'ok': True, 'result': d.commande(req.get('op'), req.get('args') or {})}
                except Exception as e:
                    rep = {'ok': False, 'error': str(e)}
                self.wfile.write((json.dumps(rep, default=str) + '\n').encode())

        class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True
        old = os.umask(0o117)
        srv = S(CTL, H)
        os.umask(old)
        srv.serve_forever()

    def ecart(self) -> str:
        """IP du cluster différente sur le partenaire (réseau modifié d'un seul côté) : une bascule changerait l'adresse."""
        ici, la = f"{self.c['vip']}/{self.c['prefix']}", self.pair.get('vip')
        if la and la != ici and self.pair_vivant():
            return (f'Adresse IP du cluster différente sur {self.c["peer"]} ({la}) et ici ({ici}) : faites la même '
                    'modification sur les deux nœuds (« Modifier le réseau »).')
        if self.aa and self.pair_vivant():
            ici_b, la_b = f"{self.c['vip_b']}/{self.c['prefix']}", self.pair.get('vip_b')
            if la_b and la_b != ici_b:
                return (f'Adresse IP B du cluster différente sur {self.c["peer"]} ({la_b}) et ici ({ici_b}) : faites la '
                        'même modification sur les deux nœuds (« Modifier le réseau »).')
        return ''

    def commande(self, op: str, a: dict):
        if op == 'status':
            maintenant = time.time()
            out = {'local': self.local, 'peer': {k: v for k, v in self.pair.items() if not k.startswith('_')},
                   'peer_alive': self.pair_vivant(),
                   'seen': {k: (round(maintenant - v, 1) if v else None) for k, v in self.vu.items()},
                   'alert': self.alerte, 'events': EVENEMENTS[-30:], 'ecart': self.ecart(), 'proc': self.proc,
                   'en_cours': self.en_cours}
            if self.aa:
                out['temoin'] = {'ok': self.temoin_ok(), 'adresse': f"{self.c['temoin']}:{self.c.get('port_temoin', 7796)}",
                                 'vu': round(maintenant - self.t_vu, 1) if self.t_vu else None,
                                 'pair': (self.t_info.get('vus') or {}).get(self.c['peer']),
                                 'depuis': self.t_info.get('depuis')}
                out['retour'] = {r: round(maintenant - t, 1) for r, t in self.pret.items()}
            return out
        if op == 'maintenance':
            return self.maintenance(bool(a.get('on')))
        if op == 'arret':
            return self.arreter()
        if op == 'switchover' and self.aa:
            raise ValueError('actif / actif : chaque ressource revient seule à son nœud préféré ; pour libérer ce nœud, '
                             'le mettre en maintenance')
        if op == 'force' and self.aa:
            res = None
            for r, x in (self.local.get('ressources') or {}).items():
                if x.get('role') != 'active':
                    res = self.action('ha.promote', {'res': r, 'force': True}, f'prise forcée de {r} par l\'administrateur')
            return res or self.local
        if op == 'ack':
            self.alerte = ''
            return {'ok': True}
        if op == 'support_pair':
            return self.paquet_support_pair()
        if op == 'switchover':
            return self.ceder(maintenance=False)
        if op == 'force':
            return self.action('ha.promote', {'force': True}, 'promotion forcée par l\'administrateur')
        raise ValueError(f'commande inconnue : {op}')

    def ceder_aa(self):
        """Actif / actif : ce nœud rend toutes ses ressources au pair puis reste en maintenance (le pair, voyant
        « maintenance », prend chaque ressource libre). Échec du pair en 2 min : ce nœud reprend ce qu'il servait."""
        p, l = self.pair, self.local
        tenues = [r for r, x in (l.get('ressources') or {}).items() if x.get('role') == 'active']
        if tenues:
            if not self.pair_vivant():
                raise ValueError('pair injoignable : maintenance impossible (le service s\'arrêterait)')
            pres = _res_pair(p)
            if p.get('maint'):
                raise ValueError('le pair est déjà en maintenance')
            for r in tenues:
                if pres.get(r, {}).get('disk') != 'UpToDate':
                    raise ValueError(f'copie de {r} sur le pair pas à jour ({pres.get(r, {}).get("disk")})')
            if 'kha' in tenues and p.get('hash') != l.get('state_hash'):
                raise ValueError('l\'état désiré n\'est pas encore recopié sur le pair : réessayer dans quelques secondes')
        with self.verrou:
            journal('mise en maintenance : ressources ' + (', '.join(tenues) or 'aucune') + ' rendues au pair')
            self.local = agent('ha.maintenance', {'on': True})
            try:
                for r in tenues:
                    self.local = agent('ha.demote', {'res': r, 'maintenance': True}, timeout=1800)
            except Exception as e:
                journal(f'maintenance : rétrogradation en échec ({e}) : ce nœud reprend', syslog.LOG_ERR)
                agent('ha.maintenance', {'on': False})
                for r in tenues:
                    try:
                        agent('ha.promote', {'res': r, 'force': True}, timeout=1800)
                    except Exception:
                        pass
                raise
        for _ in range(120):
            pres = _res_pair(self.pair)
            if all(pres.get(r, {}).get('role') == 'active' for r in tenues):
                journal(f'{self.c["peer"]} sert ' + (', '.join(tenues) or 'tout'))
                return agent('ha.status')
            time.sleep(1)
        journal('le pair n\'a pas repris les ressources en 2 min : ce nœud reprend', syslog.LOG_ERR)
        agent('ha.maintenance', {'on': False})
        for r in tenues:
            if _res_pair(self.pair).get(r, {}).get('role') != 'active':
                self.action('ha.promote', {'res': r, 'force': True}, f'reprise de {r} après échec de la maintenance')
        return agent('ha.status')

    def ceder(self, maintenance: bool):
        """Nœud actif : rend la main au pair (qui se promeut en voyant « maintenance » ou « cède ») ; nœud passif :
        simple marque de maintenance."""
        l = self.local
        if l.get('role') != 'active':
            if not maintenance:
                raise ValueError('ce nœud n\'est pas actif')
            return self.action('ha.maintenance', {'on': True}, 'maintenance du nœud passif')
        p = self.pair
        if not self.pair_vivant():
            raise ValueError('pair injoignable : bascule impossible (le service s\'arrêterait)')
        if p.get('role') != 'passive' or p.get('maint') or p.get('disk') != 'UpToDate':
            raise ValueError(f'pair pas prêt : rôle {p.get("role")}, maintenance {p.get("maint")}, copie {p.get("disk")}')
        if p.get('agregat_ok') is False:
            raise ValueError('pair pas prêt : un membre de son agrégat est injoignable')
        if p.get('hash') != l.get('state_hash'):
            raise ValueError('l\'état désiré n\'est pas encore recopié sur le pair : réessayer dans quelques secondes')
        self.cede = not maintenance
        try:
            res = self.action('ha.demote', {'maintenance': maintenance},
                              'mise en maintenance : bascule vers le pair' if maintenance else 'bascule volontaire vers le pair')
        except Exception:
            # rétrogradation interrompue : ce nœud reprend le service tel quel (le pair n'a pas été sollicité)
            self.cede = False
            self.action('ha.promote', {'force': True}, 'rétrogradation en échec : ce nœud reprend le service')
            raise
        for _ in range(120):
            if self.pair.get('role') == 'active':
                self.cede = False
                journal(f'{self.c["peer"]} est actif')
                return res
            time.sleep(1)
        # le pair n'a pas repris : ce nœud reprend le service
        journal('le pair n\'a pas repris le service en 2 min : ce nœud reprend', syslog.LOG_ERR)
        self.cede = False
        self.action('ha.maintenance', {'on': False})
        return self.action('ha.promote', {}, 'reprise du service après échec de la bascule')


    # ------------------------------------------------------------------ maintenance coupée (2026-12-24)
    # Interface commune aux modes 2 nœuds (Demon) et 3 nœuds (DemonN3, qui redéfinit les quatre accès ci-dessous).
    def autres_noms(self) -> list[str]:
        return [self.c['peer']]

    def vivant_de(self, x: str) -> bool:
        return self.pair_vivant()

    def hb_de(self, x: str) -> dict:
        return self.pair

    def chemins_de(self, x: str) -> dict:
        return self.vu

    def ressources_locales(self) -> list[str]:
        return sorted(self.local.get('ressources') or {}) or ['kha']

    def serveur_de(self, r: str) -> str | None:
        """Nœud (autre que celui-ci) qui sert r d'après son battement ; None si personne d'autre."""
        for x in self.autres_noms():
            if not self.vivant_de(x):
                continue
            p = self.hb_de(x)
            if (_res_pair(p).get(r) or {}).get('role') == 'active':
                return x
        return None

    def cs_vu_par(self, x: str, r: str):
        p = self.hb_de(x)
        return (p.get('res') or {}).get(r, {}).get('cs') if p.get('res') else p.get('cs')

    def suivre_coupes(self):
        """Un autre nœud annonce qu'il coupe son lien HA pour maintenance : noté sur disque (accusé dans nos
        battements : « ack ») ; il annonce le lien rétabli : la note est effacée. Rien sur un battement périmé."""
        coupes = self.local.get('pairs_coupes') or []
        for x in self.autres_noms():
            if not self.vivant_de(x):
                continue
            veut = bool(self.hb_de(x).get('coupe'))
            if veut and x not in coupes:
                self.local = agent('ha.pair_coupe', {'node': x, 'on': True})
                journal(f'{x} en maintenance : réplication et lien HA coupés volontairement, ce nœud sert seul et ne '
                        'décide plus rien à son sujet')
            elif not veut and x in coupes and time.time() - max(self.chemins_de(x).values()) < 3:
                self.local = agent('ha.pair_coupe', {'node': x, 'on': False})
                journal(f'{x} rétablit le lien HA (sortie de maintenance)')

    def _proc_sauver(self):
        try:
            with open(MAINT_PROC + '.tmp', 'w') as fh:
                json.dump(self.proc, fh)
            os.replace(MAINT_PROC + '.tmp', MAINT_PROC)
        except OSError as e:
            journal(f'étapes de maintenance : {e}', syslog.LOG_WARNING)

    def _proc_debut(self, sens: str):
        self.proc = {'sens': sens, 'debut': time.time(), 'fin': None, 'erreur': '',
                     'etapes': [{'id': i, 'etat': 'attente', 't': None, 'detail': ''} for i in ETAPES[sens]]}
        self._proc_sauver()

    def _etape(self, i: str, etat: str, detail: str = ''):
        for e in self.proc.get('etapes') or []:
            if e['id'] == i:
                if e['etat'] != etat:
                    journal(f'maintenance ({self.proc["sens"]}) : étape {i} {etat}' + (f' : {detail}' if detail else ''),
                            syslog.LOG_ERR if etat == 'echec' else syslog.LOG_NOTICE)
                e.update({'etat': etat, 't': time.time(), 'detail': detail})
        if etat == 'echec':
            self.proc['erreur'], self.proc['fin'] = detail, time.time()
        self._proc_sauver()

    def _proc_fin(self):
        self.proc['fin'] = time.time()
        self._proc_sauver()

    def _lancer(self, sens: str, fn):
        self._proc_debut(sens)
        self.en_cours = True

        def corps():
            try:
                fn()
            except Exception as e:      # étape en cours marquée en échec, le nœud reste en maintenance
                en = next((x['id'] for x in self.proc.get('etapes') or [] if x['etat'] == 'encours'), None)
                if en:
                    self._etape(en, 'echec', str(e))
                else:
                    self.proc['erreur'] = str(e)
                    self._proc_fin()
            finally:
                self.coupe_demandee = False
                self.en_cours = False
        threading.Thread(target=corps, daemon=True, name='maintenance-' + sens).start()
        return {'started': sens, 'proc': self.proc}

    def maintenance(self, on: bool):
        if self.en_cours:
            raise ValueError('une procédure de maintenance est déjà en cours : attendre sa fin')
        l = self.local
        if on:
            if l.get('maintenance'):
                raise ValueError('ce nœud est déjà en maintenance')
            self.verifier_entree()
            return self._lancer('entree', self._entree)
        if not l.get('maintenance'):
            raise ValueError('ce nœud n\'est pas en maintenance')
        if l.get('arret'):
            return self._lancer('reprise', self._reprise)
        self.alerte = ''
        return self._lancer('sortie', self._sortie)

    def verifier_entree(self):
        """Refus immédiat (réponse de l'API) si un autre nœud ne peut pas tout servir seul."""
        l = self.local
        for x in self.autres_noms():
            if self.mode_n3() and x not in self.voisins():
                continue
            if not self.vivant_de(x):
                raise ValueError(f'{x} injoignable : maintenance impossible (personne ne servirait les données)')
            if self.hb_de(x).get('maint') or x in (l.get('pairs_coupes') or []):
                raise ValueError(f'{x} est déjà en maintenance : pour arrêter tout le cluster, « Arrêter le cluster » '
                                 'sur le dernier nœud en service')
        if self.aa:
            p, pres = self.pair, _res_pair(self.pair)
            for r, x in (l.get('ressources') or {}).items():
                if x.get('role') == 'active' and pres.get(r, {}).get('disk') != 'UpToDate':
                    raise ValueError(f'copie de {r} sur {self.c["peer"]} pas à jour ({pres.get(r, {}).get("disk")})')
            if ((l.get('ressources') or {}).get('kha') or {}).get('role') == 'active' and p.get('hash') != l.get('state_hash'):
                raise ValueError('l\'état désiré n\'est pas encore recopié sur le pair : réessayer dans quelques secondes')
        if not self.mode_n3() and not self.aa:
            p = self.pair
            if l.get('role') == 'active':
                if p.get('role') != 'passive' or p.get('disk') != 'UpToDate':
                    raise ValueError(f'pair pas prêt : rôle {p.get("role")}, copie {p.get("disk")}')
                if p.get('hash') != l.get('state_hash'):
                    raise ValueError('l\'état désiré n\'est pas encore recopié sur le pair : réessayer dans quelques secondes')
            elif p.get('role') != 'active':
                raise ValueError(f'{self.c["peer"]} ne sert pas les données (rôle {p.get("role")}) : maintenance impossible')

    def mode_n3(self) -> bool:
        return False

    def voisins(self) -> list[str]:
        return self.autres_noms()

    def ceder_tout(self):
        if self.aa:
            return self.ceder_aa()
        if self.local.get('role') == 'active':
            return self.ceder(maintenance=True)
        return self.action('ha.maintenance', {'on': True}, 'maintenance du nœud passif')

    def _entree(self):
        moi = self.c['node']
        # 1. bascule propre de ce que sert ce nœud ; vérifiée : tout est servi par un autre nœud
        self._etape('bascule', 'encours')
        self.ceder_tout()
        self.local = agent('ha.status')
        if not self.local.get('maintenance'):
            raise RuntimeError('bascule refusée ou reprise par ce nœud : voir les événements')
        manque = [r for r in self.ressources_locales() if not self.serveur_de(r)]
        if manque:
            raise RuntimeError('aucun autre nœud ne sert ' + ', '.join(manque))
        self._etape('bascule', 'fait', ', '.join(f'{r} → {self.serveur_de(r)}' for r in self.ressources_locales()))
        # 2. réplication coupée proprement : ce nœud StandAlone, l'autre nœud continue seul (attente de connexion)
        self._etape('replication', 'encours')
        self.local = agent('ha.coupure', {'repl': True}, timeout=120)
        for _ in range(ATTENTE_ACCUSE):
            vus = {r: (self.serveur_de(r), self.cs_vu_par(self.serveur_de(r), r) if self.serveur_de(r) else None)
                   for r in self.ressources_locales()}
            if all(x and cs not in (None, 'Connected') for x, cs in vus.values()):
                break
            time.sleep(1)
        else:
            raise RuntimeError('le partenaire voit encore la réplication connectée : ' + ', '.join(
                f'{r} {cs}' for r, (_, cs) in vus.items()))
        loc = {r: (x.get('drbd') or {}).get('cs') for r, x in (self.local.get('ressources') or {}).items()} or \
            {'kha': (self.local.get('drbd') or {}).get('cs')}
        self._etape('replication', 'fait', ', '.join(f'{r} : {loc.get(r)} ici, {cs} sur {x}' for r, (x, cs) in vus.items()))
        # 3. lien HA coupé proprement : annonce dans les battements, accusé de chaque autre nœud, puis silence
        self._etape('lien', 'encours')
        self.coupe_demandee = True
        for _ in range(ATTENTE_ACCUSE * 2):
            sans = [x for x in self.voisins() if moi not in (self.hb_de(x).get('ack') or [])]
            if not sans:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError('pas d\'accusé de ' + ', '.join(sans) + ' : lien HA laissé ouvert (réplication coupée)')
        self.local = agent('ha.coupure', {'lien': True})
        self.coupe_demandee = False
        self._etape('lien', 'fait', 'accusé de ' + ', '.join(self.voisins()) + ' ; plus aucun battement émis ni écouté')
        self._proc_fin()
        journal('maintenance : réplication et lien HA coupés ; ce nœud peut être mis à jour, redémarré ou éteint')

    def _sortie(self):
        moi = self.c['node']
        l = self.local
        # sortie demandée : nouvelle tentative pour les ressources rendues après des reprises en échec (bug 11)
        self.echecs.clear()
        self.essais.clear()
        # 1. lien HA : battements sur les deux chemins, l'autre nœud efface sa note, contrôle de cohérence
        self._etape('lien', 'encours')
        etait_coupe = bool(l.get('coupe_lien'))
        if etait_coupe:
            for x in self.autres_noms():
                self.chemins_de(x).update({k: 0.0 for k in self.chemins_de(x)})
            self.local = agent('ha.coupure', {'lien': False})
        ok = False
        for _ in range(ATTENTE_ACCUSE * 3):
            time.sleep(1)
            prets = []
            for x in self.voisins():
                ch, p = self.chemins_de(x), self.hb_de(x)
                deux = all(time.time() - t < 3 for t in ch.values())
                prets.append(deux and moi not in (p.get('ack') or []) and not p.get('coupe') and not p.get('maint'))
            if prets and all(prets):
                ok = True
                break
        if not ok:
            etat = '; '.join(f'{x} : ' + ', '.join(f'{k} {"vu" if time.time() - t < 3 else "muet"}' for k, t in
                                                    self.chemins_de(x).items()) for x in self.voisins())
            if etait_coupe:
                self.local = agent('ha.coupure', {'lien': True})
            raise RuntimeError(f'lien HA non rétabli en {ATTENTE_ACCUSE * 3} s ({etat}) : ' +
                               ('lien de nouveau coupé, ' if etait_coupe else '') + 'nœud toujours en maintenance')
        manque = [r for r in self.ressources_locales() if not self.serveur_de(r)]
        if manque:
            raise RuntimeError('personne ne sert ' + ', '.join(manque) + ' : reprise de la réplication refusée')
        self.coherence()
        self._etape('lien', 'fait', 'battements reçus par la réplication et le management ; générations DRBD cohérentes')
        # 2. réplication reprise, resynchronisation (ce nœud SyncTarget) jusqu'à UpToDate des deux côtés
        self._etape('synchro', 'encours')
        self.local = agent('ha.coupure', {'repl': False}, timeout=120)
        seul, muet = {}, 0.0
        while True:
            time.sleep(1)
            st = agent('ha.status')
            self.local = st
            ds = {r: (x.get('drbd') or {}) for r, x in (st.get('ressources') or {}).items()} or {'kha': st.get('drbd') or {}}
            if all(d.get('cs') == 'Connected' and d.get('disk') == 'UpToDate' and d.get('peer_disk') == 'UpToDate'
                   for d in ds.values()):
                break
            self._etape('synchro', 'encours', ', '.join(
                f'{r} {d.get("cs")}' + (f' {d["sync"]} %' if d.get('sync') is not None else '') +
                (f' (fin {d["finish"]})' if d.get('finish') else '') for r, d in ds.items()))
            for r, d in ds.items():
                seul[r] = (seul.get(r) or time.time()) if d.get('cs') == 'StandAlone' else None
                if seul[r] and time.time() - seul[r] > 20:
                    raise RuntimeError(f'DRBD refuse de reconnecter {r} (StandAlone : split-brain ?) ; réplication arrêtée, '
                                       'nœud toujours en maintenance')
            if not all(self.vivant_de(x) for x in self.voisins()):
                muet = muet or time.time()
                if time.time() - muet > DEAD * 3:
                    raise RuntimeError('partenaire perdu pendant la resynchronisation : nœud toujours en maintenance')
            else:
                muet = 0.0
        self._etape('synchro', 'fait', ', '.join(f'{r} UpToDate/UpToDate' for r in ds))
        # 3. seulement maintenant : fin de la maintenance (passif éligible ; ressources préférées reprises)
        self._etape('activation', 'encours')
        self.en_cours = False       # le démon décide de nouveau (copie de l'état, retour des ressources préférées)
        self.local = agent('ha.maintenance', {'on': False})
        pref = self.preferees()
        t0 = time.time()
        while pref and time.time() - t0 < RETOUR + 180:
            rs = self.local.get('ressources') or {}
            # bug 10 (1.7.1) : une ressource reprise dont la configuration n'a pas pu être appliquée (« incomplète »,
            # adresse non posée) n'est pas servie : l'activation n'est pas « faite ». Le démon rejoue la reprise
            # (REESSAI s) puis la rend au pair après ESSAIS échecs ; l'étape échoue dès que la reprise est abandonnée.
            tenues = [r for r, x in rs.items() if x.get('role') == 'active' and not x.get('incomplete')]
            if all(r in tenues for r in pref):
                break
            inc = [r for r in pref if (rs.get(r) or {}).get('role') == 'active' and (rs.get(r) or {}).get('incomplete')]
            rendues = [r for r in pref if r in self.echecs_recents() and (rs.get(r) or {}).get('role') != 'active']
            if rendues:
                raise RuntimeError(f'reprise de {", ".join(rendues)} incomplète sur ce nœud (configuration non '
                                   f'appliquée, voir le journal d\'audit) : rendue au partenaire après {ESSAIS} essais ; '
                                   'maintenance levée, ce nœud ne sert pas ' + ', '.join(rendues))
            if inc:
                self._etape('activation', 'encours', f'reprise de {", ".join(inc)} incomplète (configuration non appliquée, '
                            f'adresse non posée) : essai {max(self.essais.get(r, (0, 0))[0] for r in inc)} / {ESSAIS}')
            else:
                self._etape('activation', 'encours', 'retour de ' + ', '.join(pref) + f' après {RETOUR} s de copie à jour')
            time.sleep(1)
        else:
            if pref:
                rs = self.local.get('ressources') or {}
                inc = [r for r in pref if (rs.get(r) or {}).get('incomplete')]
                if inc:
                    raise RuntimeError(f'reprise de {", ".join(inc)} incomplète sur ce nœud (configuration non appliquée, '
                                       'adresse non posée, voir le journal d\'audit) ; maintenance levée')
                raise RuntimeError(', '.join(pref) + ' pas revenues sur ce nœud (voir les événements) ; maintenance levée')
        self._etape('activation', 'fait', ('sert ' + ', '.join(pref)) if pref else 'passif, prêt à prendre le relais')
        self._proc_fin()

    def preferees(self) -> list[str]:
        return [r for r, x in (self.local.get('ressources') or {}).items() if x.get('pref') == self.c['node']]

    def demander(self, x: str, req: dict) -> dict | None:
        ips = (self.c['peer_ip'], self.c['peer_mgmt'])
        for ip in ips:
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=20) as s:
                    s.sendall(self.sig.emballer(req) + b'\n')
                    m = self.sig.deballer(s.makefile('rb').readline(1 << 20), f'tcp-{req.get("k")}-{ip}')
                    if m and m.get('ok'):
                        return m
            except OSError:
                continue
        return None

    def coherence(self):
        """Avant de reprendre la réplication : ce nœud n'a rien servi pendant la maintenance (génération inchangée)
        et sa génération DRBD courante est connue du serveur de chaque ressource (égale à sa courante, à son bitmap
        ou à un historique : resynchronisation normale, ce nœud cible). Sinon les deux copies ont divergé
        (split-brain) : refus, rien n'est écrasé."""
        ici = agent('ha.gi')
        avant = self.local.get('gen_entree') or {}
        gen_ici = ({r: x.get('gen') for r, x in (self.local.get('ressources') or {}).items()}
                   or {'kha': self.local.get('gen')})
        for r, g in avant.items():
            if r in gen_ici and g is not None and int(gen_ici[r] or 0) != int(g):
                raise RuntimeError(f'split-brain : ce nœud a servi {r} pendant sa maintenance (génération {g} → '
                                   f'{gen_ici[r]}) ; réplication laissée coupée, rien n\'est écrasé')
        for r in self.ressources_locales():
            x = self.serveur_de(r)
            m = self.demander(x, {'k': 'gi'}) if x else None
            if not m:
                raise RuntimeError(f'générations DRBD de {x or "?"} illisibles : réplication laissée coupée')
            la = (m.get('gi') or {}).get(r)
            moi = ici.get(r)
            if not la or not moi:
                raise RuntimeError(f'générations DRBD de {r} illisibles : réplication laissée coupée')
            nu = lambda u: int(u, 16) & ~1      # bit 0 : drapeau « primaire », hors identité
            c = nu(moi[0])
            if c == 0 or c not in {nu(u) for u in la if int(u, 16)}:
                raise RuntimeError(f'split-brain sur {r} : copie de ce nœud ({moi[0][:8]}…) inconnue de {x} '
                                   f'(courante {la[0][:8]}…, bitmap {la[1][:8]}…) ; les deux copies ont divergé, '
                                   'réplication laissée coupée, rien n\'est écrasé (choisir à la main la copie à garder)')

    def _reprise(self):
        self._etape('reprise', 'encours')
        self.local = agent('ha.reprise_arret', timeout=1800)
        self._etape('reprise', 'fait', 'ce nœud sert ' + ', '.join(
            [r for r, x in (self.local.get('ressources') or {}).items() if x.get('role') == 'active']
            or (['kha'] if self.local.get('role') == 'active' else [])) + ' ; sortir ensuite les autres nœuds de maintenance')
        self._proc_fin()

    def arreter(self):
        """Arrêt propre du cluster (bug 6) : refusé tant qu'un autre nœud n'est pas en maintenance coupée."""
        if self.en_cours:
            raise ValueError('une procédure de maintenance est déjà en cours : attendre sa fin')
        manquent = [x for x in self.autres_noms() if x not in (self.local.get('pairs_coupes') or [])]
        if manquent:
            raise ValueError(', '.join(manquent) + ' pas en maintenance : y mettre d\'abord les autres nœuds')

        def corps():
            self._etape('services', 'encours')
            self.local = agent('ha.arret_cluster', timeout=1800)
            self._etape('services', 'fait', 'plus rien n\'est servi : ce nœud peut être éteint ; au redémarrage, '
                                            '« Remettre le cluster en service » ici d\'abord')
            self._proc_fin()
        return self._lancer('arret', corps)


class DemonN3(Demon):
    """3 nœuds : chaque nœud bat vers les deux autres (deux chemins chacun) ; décisions par ressource (regles_n3)."""

    def conns_pair(self, r: str) -> list:
        """Clients de r annoncés par le dernier nœud vu la servir."""
        for x in self.autres:
            y = ((self.hb.get(x) or {}).get('res') or {}).get(r) or {}
            if y.get('role') == 'active' and y.get('conns'):
                return y['conns']
        return []

    def __init__(self):
        super().__init__()
        me = self.c['node']
        self.autres = {n['name']: n for n in self.c['nodes'] if n['name'] != me}
        self.vus = {x: {'repl': 0.0, 'mgmt': 0.0} for x in self.autres}
        self.hb: dict[str, dict] = {x: {} for x in self.autres}
        self.ip_noeud = {}
        for x, n in self.autres.items():
            self.ip_noeud[n['rep_ip']] = (x, 'repl')
            self.ip_noeud[n['mgmt_ip']] = (x, 'mgmt')
        try:
            with open(MEMOIRE) as fh:
                self.memoire = json.load(fh)
        except (OSError, ValueError):
            self.memoire = {}
        self.memo = json.dumps(self.memoire, sort_keys=True)
        self.mverrou = threading.Lock()     # mémoire modifiée par la réception et par l'envoi des battements

    # ------------------------------------------------------------------ maintenance coupée : accès aux autres nœuds
    def autres_noms(self) -> list[str]:
        return list(self.autres)

    def vivant_de(self, x: str) -> bool:
        return self.vivant(x)

    def hb_de(self, x: str) -> dict:
        return self.hb[x]

    def chemins_de(self, x: str) -> dict:
        return self.vus[x]

    def mode_n3(self) -> bool:
        return True

    def ceder_tout(self):
        return self.ceder_n3()

    def demander(self, x: str, req: dict) -> dict | None:
        n = self.autres[x]
        for ip in (n['rep_ip'], n['mgmt_ip']):
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=20) as s:
                    s.sendall(self.sig.emballer(req) + b'\n')
                    m = self.sig.deballer(s.makefile('rb').readline(1 << 20), f'tcp-{req.get("k")}-{ip}')
                    if m and m.get('ok'):
                        return m
            except OSError:
                continue
        return None

    # ------------------------------------------------------------------ réseau
    def vivant(self, x: str) -> bool:
        return time.time() - max(self.vus[x].values()) < DEAD

    def vu_il_y_a(self, x: str) -> float | None:
        t = max(self.vus[x].values())
        return round(time.time() - t, 1) if t else None

    def ecouter_udp(self):
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        u.bind(('0.0.0.0', self.c['port_ha']))
        while True:
            data, (ip, _) = u.recvfrom(65536)
            qui = self.ip_noeud.get(ip)
            if not qui:
                continue
            if not self.local or self.local.get('coupe_lien'):
                continue        # maintenance, lien HA coupé volontairement : ce nœud n'écoute plus les autres
                # (état local pas encore lu au démarrage du démon : rien n'est écouté avant de savoir si le lien est coupé)
            x, canal = qui
            m = self.sig.deballer(data, f'udp-{x}-{canal}')
            if m and m.get('k') == 'hb' and m.get('_n') == x:
                self.hb[x] = m
                self.vus[x][canal] = time.time()
                self.fusionner(m.get('mem') or {})
                # lu par kstore.fence : nœuds entendus, ressources qu'ils servent, mémoire qu'ils annoncent
                _ecrire(NOEUDS_VU, json.dumps({y: {'t': max(self.vus[y].values()),
                                                   'res': {r: d.get('role') for r, d in (self.hb[y].get('res') or {}).items()},
                                                   'mem': self.hb[y].get('mem') or {}} for y in self.autres}))

    def battre(self):
        chemins = []
        for cle in ('rep_ip', 'mgmt_ip'):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            src = self.c['local_ip'] if cle == 'rep_ip' else self.c['mgmt_ip']
            try:
                u.bind((src, 0))
            except OSError as e:
                journal(f'chemin {src} : {e}', syslog.LOG_WARNING)
            chemins.append((u, cle))
        while True:
            l = self.local
            if l.get('coupe_lien'):
                time.sleep(0.3)     # maintenance, lien HA coupé volontairement : plus aucun battement
                continue
            if not l or not l.get('ressources'):
                time.sleep(0.2)
                continue
            brut = drbd_brut()      # état DRBD du moment (comme le message au témoin en actif / actif)
            self.noter(brut)
            maintenant = time.time()
            m = {'k': 'hb', 'mode': 'n3', 'tt': maintenant, 'role': l.get('role'), 'maint': l.get('maintenance'),
                 'gen': l.get('gen'), 'auto': l.get('auto'), 'was_active': l.get('was_active'), 'hash': l.get('state_hash'),
                 'tls': l.get('tls_sha256'), 'vips': l.get('vips'), 'iface': l.get('iface'), 'mgmt_iface': l.get('mgmt_iface'),
                 'rep_iface': l.get('rep_iface'), 'st_ip': l.get('st_ip'), 'mgmt_ip': self.c['mgmt_ip'],
                 'since': l.get('since'), 'liens': l.get('liens'), 'roles': l.get('roles'), 'rep_membres': l.get('rep_membres'),
                 'res': {r: {k: x.get(k) for k in ('role', 'auto', 'gen', 'since')} |
                         {'disk': (brut.get(r) or {}).get('disk') or x.get('drbd', {}).get('disk'),
                          'cs': (brut.get(r) or {}).get('cs') or x.get('drbd', {}).get('cs'),
                          'pdsk': (brut.get(r) or {}).get('pdsk'), 'inc': bool(x.get('incomplete')),
                          'conns': x.get('conns') or []}
                         for r, x in (l.get('ressources') or {}).items()},
                 'echecs': self.echecs_recents(),
                 'vus': {x: self.vu_il_y_a(x) for x in self.autres}, 'depuis': round(maintenant - self.depart, 1),
                 'coupe': self.coupe_demandee, 'ack': l.get('pairs_coupes') or [], 'crepl': bool(l.get('coupe_repl')),
                 'vol': self.vol_ici, 'mem': {r: dict(v) for r, v in list(self.memoire.items()) if r in RES_N3}}
            for u, cle in chemins:
                for n in self.autres.values():
                    try:
                        u.sendto(self.sig.emballer(m), (n[cle], self.c['port_ha']))
                    except OSError:
                        pass
            time.sleep(1)

    # ------------------------------------------------------------------ mémoire des ressources
    def fusionner(self, mem: dict):
        """Mémoire annoncée par un autre nœud : pour chaque ressource, le relevé le plus récent gagne."""
        with self.mverrou:
            self._fusionner(mem)

    def _fusionner(self, mem: dict):
        for r, v in mem.items():
            if r in RES_N3 and isinstance(v, dict) and float(v.get('t') or 0) > float((self.memoire.get(r) or {}).get('t') or 0):
                self.memoire[r] = v
        self.sauver()

    def noter(self, brut: dict):
        """Ressources servies ICI : serveur, copie de l'autre nœud à jour ou non (relevé /proc/drbd du moment)."""
        with self.mverrou:
            self._noter(brut)

    def _noter(self, brut: dict):
        maintenant = time.time()
        for r, d in brut.items():
            if d.get('role') != 'Primary' or r not in RES_N3:
                continue
            a, b, _ = anneau(self.c, r)
            autre = b if self.c['node'] == a else a
            v = {'serveur': self.c['node'], 'a_jour': [self.c['node']] + ([autre] if d.get('pdsk') == 'UpToDate' else []),
                 't': maintenant}
            prec = self.memoire.get(r) or {}
            v['gen'] = int(prec.get('gen') or 0) + (prec.get('serveur') != self.c['node'])
            self.memoire[r] = v
        if not self.memoire.get('_complet') and all(self.hb[x] for x in self.autres):
            self.memoire['_complet'] = True
        self.sauver()

    def sauver(self):
        m = json.dumps({r: ({k: v for k, v in x.items() if k != 't'} if isinstance(x, dict) else x)
                        for r, x in self.memoire.items()}, sort_keys=True)
        if m == self.memo:      # écrit seulement quand serveur ou copies à jour changent
            return
        self.memo = m
        try:
            os.makedirs(os.path.dirname(MEMOIRE), exist_ok=True)
            with open(MEMOIRE + '.tmp', 'w') as fh:
                json.dump(self.memoire, fh)
            os.replace(MEMOIRE + '.tmp', MEMOIRE)
        except OSError as e:
            journal(f'mémoire des ressources : {e}', syslog.LOG_WARNING)

    # ------------------------------------------------------------------ état désiré, support
    def etat_de(self, x: str) -> dict | None:
        n = self.autres[x]
        for ip in (n['rep_ip'], n['mgmt_ip']):
            try:
                with socket.create_connection((ip, self.c['port_ha']), timeout=10) as s:
                    s.sendall(self.sig.emballer({'k': 'etat'}) + b'\n')
                    m = self.sig.deballer(s.makefile('rb').readline(64 << 20), f'tcp-rep-{ip}')
                    if m and m.get('ok'):
                        return m['bundle']
            except OSError:
                continue
        return None

    def paquet_support_pair(self) -> list:
        out, erreurs = [], []
        for x, n in self.autres.items():
            for ip in (n['rep_ip'], n['mgmt_ip']):
                try:
                    with socket.create_connection((ip, self.c['port_ha']), timeout=900) as s:
                        s.sendall(self.sig.emballer({'k': 'support'}) + b'\n')
                        m = self.sig.deballer(s.makefile('rb').readline(256 << 20), f'tcp-sup-{ip}')
                        if m and m.get('ok'):
                            out.append(m['paquet'])
                            break
                        erreurs.append(f'{x} {ip} : {(m or {}).get("error") or "réponse refusée"}')
                except OSError as e:
                    erreurs.append(f'{x} {ip} : {e}')
        if not out:
            raise RuntimeError('autres nœuds injoignables : ' + ' ; '.join(erreurs))
        return out

    # ------------------------------------------------------------------ décisions
    def entree(self, r: str) -> dict:
        a, b, t = anneau(self.c, r)
        me = self.c['node']
        p = b if me == a else a
        l, maintenant = self.local, time.time()
        x = (l.get('ressources') or {}).get(r) or {}
        dr = x.get('drbd') or {}
        ht = self.hb[t]
        return {'node': me, 'peer': p, 'ressources': [r], 'pref': {r: a},
                'moi': {r: {'role': x.get('role'), 'auto': x.get('auto'), 'disk': dr.get('disk'), 'cs': dr.get('cs'),
                            'peer_role': dr.get('peer_role'), 'incomplete': x.get('incomplete')}},
                'maint': bool(l.get('maintenance')), 'pair_vivant': self.vivant(p), 'pair': self.hb[p],
                'hash': l.get('state_hash'), 'temoin_ok': self.vivant(t), 'temoin_nom': t,
                'temoin_pair': (ht.get('vus') or {}).get(p) if self.vivant(t) else None,
                'temoin_depuis': ht.get('depuis') or 0, 'temoin_res': {k: v for k, v in self.memoire.items() if k in RES_N3},
                'demarre': maintenant - self.depart > DEAD,
                'pret': {r: maintenant - self.pret[r]} if r in self.pret else {},
                'essais': {r: self.essais[r][0]} if r in self.essais else {}, 'echecs_ici': self.echecs_recents(),
                'essai_depuis': {r: maintenant - self.essais[r][1]} if r in self.essais else {},
                'pair_coupe': p in (l.get('pairs_coupes') or []), 'tiers_coupe': t in (l.get('pairs_coupes') or [])}

    def decider_n3(self):
        l = self.local
        if time.time() - self.annonce >= ANNONCE:
            self.annonce = time.time()
            agent('ha.announce', timeout=30)
        if self.verrou.locked():
            return
        manque = [x for x in self.autres if not self.hb[x]]
        if not self.memoire.get('_complet') and manque:
            # création du cluster : tant que les 3 nœuds ne se sont jamais vus, pas de règle d'isolement
            self.alerte = 'cluster en cours de constitution : en attente de ' + ', '.join(manque)
            return
        # copie de l'état désiré depuis le nœud qui sert A (porteur de la configuration)
        porteur = next((x for x in self.autres if self.vivant(x)
                        and ((self.hb[x].get('res') or {}).get('kha') or {}).get('role') == 'active'), None)
        if porteur and ((l.get('ressources') or {}).get('kha') or {}).get('role') != 'active':
            if l.get('was_active'):
                self.local = agent('ha.seen_active')
            h = self.hb[porteur].get('hash')
            if (h and h != l.get('state_hash')) or tls_a_recopier(self.hb[porteur].get('tls'), l):
                b = self.etat_de(porteur)
                if b:
                    agent('ha.store', {'bundle': b}, timeout=1800)
                    self.local = agent('ha.status')
                    journal(f'état désiré recopié depuis {porteur} (porteur de la configuration)')
                    return
        alertes, actions = [], []
        for r in sorted(l.get('ressources') or {}):
            e = self.entree(r)
            if retour_possible(e, r):
                self.pret.setdefault(r, time.time())
            else:
                self.pret.pop(r, None)
            e['pret'] = {r: time.time() - self.pret[r]} if r in self.pret else {}
            d = regles_n3(e)
            if d['alerte']:
                alertes.append(d['alerte'])
            actions += d['actions']
        alerte = ' ; '.join(dict.fromkeys(alertes))
        if 'deux nœuds' not in self.alerte:
            if alerte and alerte != self.alerte:
                journal(alerte, syslog.LOG_WARNING)
            elif self.alerte and not alerte:
                journal('fin de l\'alerte : ' + self.alerte)
            self.alerte = alerte
        for op, r, motif in actions:
            if op in ('reconnect', 'rejoin'):
                if (op, r) != self.dernier_rejoin:
                    journal(motif)
                self.dernier_rejoin = (op, r)
                agent('ha.reconnect', {'res': r, 'discard': op == 'rejoin'})
                continue
            if op == 'resolve':
                self.alerte = f'{r} servie par les deux nœuds après une coupure : copie de ce nœud écartée'
            if op in ('reessai', 'rendre'):
                self.incomplete(op, r, motif)
                return
            try:
                self.action({'promote': 'ha.promote', 'promote_auto': 'ha.promote', 'promote_force': 'ha.promote',
                             'demote': 'ha.demote', 'resolve': 'ha.resolve'}[op],
                            {'res': r, 'auto': op in ('promote_auto', 'promote_force'), 'force': op == 'promote_force'}
                            | ({'tickle': self.conns_pair(r)} if op.startswith('promote') else {}),
                            motif)
            except Exception:
                pass
            if op == 'demote':
                self.pret.pop(r, None)
            return          # une action par tour : le tour suivant relit l'état réel

    def boucle(self):
        while True:
            try:
                self.local = agent('ha.status', timeout=60)
                self.suivre_incompletes()
                self.suivre_coupes()
                self.noter_volontaire([self.hb[x] for x in self.autres if self.vivant(x)])
                if not (self.en_cours or self.local.get('coupe_lien')):
                    self.decider_n3()
            except Exception as e:
                journal(f'boucle : {e}', syslog.LOG_WARNING)
            time.sleep(1)

    def ecart(self) -> str:
        ici = self.local.get('vips') or {}
        for x in self.autres:
            la = self.hb[x].get('vips')
            if self.vivant(x) and la and ici and la != ici:
                return (f'Adresses du stockage différentes sur {x} et ici : faites la même modification sur les trois '
                        'nœuds (« Modifier le réseau »).')
        return ''

    def commande(self, op: str, a: dict):
        if op == 'status':
            maintenant = time.time()
            return {'local': self.local, 'peer': None, 'peer_alive': None, 'mode': 'n3',
                    'peers': {x: {k: v for k, v in self.hb[x].items() if not k.startswith('_') and k != 'mem'}
                              for x in self.autres},
                    'peers_alive': {x: self.vivant(x) for x in self.autres},
                    'seen': {x: {k: (round(maintenant - v, 1) if v else None) for k, v in self.vus[x].items()}
                             for x in self.autres},
                    'memoire': {r: v for r, v in self.memoire.items() if r in RES_N3},
                    'complet': bool(self.memoire.get('_complet')),
                    'alert': self.alerte, 'events': EVENEMENTS[-30:], 'ecart': self.ecart(),
                    'retour': {r: round(maintenant - t, 1) for r, t in self.pret.items()}, 'proc': self.proc,
                    'en_cours': self.en_cours}
        if op == 'maintenance':
            return self.maintenance(bool(a.get('on')))
        if op == 'arret':
            return self.arreter()
        if op == 'switchover':
            raise ValueError('3 nœuds : chaque ressource revient seule à son nœud ; pour libérer ce nœud, le mettre en '
                             'maintenance')
        if op == 'force':
            res = None
            for r, x in (self.local.get('ressources') or {}).items():
                if x.get('role') != 'active':
                    res = self.action('ha.promote', {'res': r, 'force': True}, f'prise forcée de {r} par l\'administrateur')
            return res or self.local
        if op == 'ack':
            self.alerte = ''
            return {'ok': True}
        if op == 'support_pair':
            return self.paquet_support_pair()
        raise ValueError(f'commande inconnue : {op}')

    def ceder_n3(self):
        """Maintenance : chaque ressource servie ici est rendue à l'autre nœud qui la porte (il la prend en voyant
        « maintenance ») ; échec en 2 min : ce nœud reprend ce qu'il servait."""
        l = self.local
        tenues = [r for r, x in (l.get('ressources') or {}).items() if x.get('role') == 'active']
        autre = {}
        for r in tenues:
            a, b, _ = anneau(self.c, r)
            p = autre[r] = b if self.c['node'] == a else a
            if not self.vivant(p):
                raise ValueError(f'{p} injoignable : {r} ne peut pas lui être rendue (le service s\'arrêterait)')
            hp = self.hb[p]
            if hp.get('maint'):
                raise ValueError(f'{p} est déjà en maintenance : {r} n\'aurait plus de nœud')
            if ((hp.get('res') or {}).get(r) or {}).get('disk') != 'UpToDate':
                raise ValueError(f'copie de {r} sur {p} pas à jour')
            if r == 'kha' and hp.get('hash') != l.get('state_hash'):
                raise ValueError(f'l\'état désiré n\'est pas encore recopié sur {p} : réessayer dans quelques secondes')
        with self.verrou:
            journal('mise en maintenance : ' + (', '.join(f'{r} rendue à {autre[r]}' for r in tenues) or 'aucune ressource servie'))
            self.local = agent('ha.maintenance', {'on': True})
            try:
                for r in tenues:
                    self.local = agent('ha.demote', {'res': r, 'maintenance': True}, timeout=1800)
            except Exception as e:
                journal(f'maintenance : rétrogradation en échec ({e}) : ce nœud reprend', syslog.LOG_ERR)
                agent('ha.maintenance', {'on': False})
                for r in tenues:
                    try:
                        agent('ha.promote', {'res': r, 'force': True}, timeout=1800)
                    except Exception:
                        pass
                raise
        for _ in range(120):
            if all(((self.hb[autre[r]].get('res') or {}).get(r) or {}).get('role') == 'active' for r in tenues):
                journal(', '.join(f'{autre[r]} sert {r}' for r in tenues) or 'maintenance')
                return agent('ha.status')
            time.sleep(1)
        journal('les ressources n\'ont pas été reprises en 2 min : ce nœud reprend', syslog.LOG_ERR)
        agent('ha.maintenance', {'on': False})
        for r in tenues:
            if ((self.hb[autre[r]].get('res') or {}).get(r) or {}).get('role') != 'active':
                self.action('ha.promote', {'res': r, 'force': True}, f'reprise de {r} après échec de la maintenance')
        return agent('ha.status')


def main():
    syslog.openlog('kstore-ha', syslog.LOG_PID, syslog.LOG_DAEMON)
    if not os.path.exists(CONF):
        print('haute disponibilité non configurée', flush=True)
        return 0
    with open(CONF) as fh:
        n3 = json.load(fh).get('mode') == 'n3'
    if n3:
        d = DemonN3()
        for f in (d.ecouter_udp, d.battre, d.serveur_tcp, d.controle):
            threading.Thread(target=f, daemon=True, name=f.__name__).start()
        journal(f'kstore-ha démarré : nœud {d.c["node"]} du cluster à 3 nœuds {d.c["cluster"]} ('
                + ', '.join(f'{x} {n["rep_ip"]} / {n["mgmt_ip"]}' for x, n in d.autres.items()) + ')')
        d.boucle()
        return 0
    d = Demon()
    for f in (d.ecouter_udp, d.battre, d.serveur_tcp, d.controle) + ((d.temoin,) if d.aa else ()):
        threading.Thread(target=f, daemon=True, name=f.__name__).start()
    journal(f'kstore-ha démarré : nœud {d.c["node"]}, pair {d.c["peer"]} ({d.c["peer_ip"]} / {d.c["peer_mgmt"]})')
    d.boucle()


if __name__ == '__main__':
    sys.exit(main())
