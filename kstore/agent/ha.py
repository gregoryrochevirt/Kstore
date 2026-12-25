"""Haute disponibilité actif / passif à deux nœuds (côté moteur root).

Principe (voir README, « Haute disponibilité ») :
  disque de données → groupe LVM local « kha-<cluster> » (LV « drbd », tout le disque) → DRBD « kha » (protocole C,
  réplication synchrone) → /dev/drbd/by-res/kha/0, PV des groupes kstore du cluster (ex. « vg-ha ») → volumes, partages.
  Seul le nœud actif est DRBD Primary, active les groupes, monte les volumes, sert les partages et porte l'IP flottante.
  Le nœud passif garde une copie de l'état désiré (poussée par le démon kstore-ha) sans l'appliquer.

Le DRBD est posé sur un LV et non sur le disque brut : LVM ne lit pas l'intérieur des LV (scan_lvs=0, défaut Debian
13), donc le PV logé dans la ressource DRBD n'est vu qu'à travers /dev/drbdN, jamais à travers le disque du passif.

Ce module ne fait pas de réseau : la surveillance du pair et les décisions de bascule sont dans le démon kstore-ha
(utilisateur kstore), qui appelle les opérations ci-dessous par le socket du moteur.

Actif / actif (2026-12-20, mode « aa ») : deux ressources DRBD croisées, « kha » (nœud préféré : celui qui a créé
le cluster) et « khb » (nœud préféré : l'autre), chacune sur son disque de données, avec sa propre adresse IP du
cluster (vip / vip_b). Chaque nœud est actif pour SES groupes et sert seulement la part de l'état désiré qui vit
sur les ressources qu'il détient (part_locale). Jamais deux nœuds sur la même ressource : la protection contre le
double actif vient d'un témoin (kstore-witness, 3e voix) consulté par le démon. L'état désiré se modifie sur le
nœud qui détient « kha » (rôle « active » au sens de role()) ; l'autre le reçoit et applique sa part.

3 nœuds sans témoin (2026-12-20, mode « n3») : trois ressources en anneau, A (kha) servie par le nœud 1 et copiée sur
le nœud 2, B (khb) servie par le nœud 2 et copiée sur le nœud 3, C (khc) servie par le nœud 3 et copiée sur le nœud 1.
Chaque nœud porte deux ressources (la sienne et la copie de celle du nœud précédent), chacune avec sa propre adresse
du stockage (vips). Le troisième nœud d'une ressource sert de témoin pour elle : la majorité vient des 3 nœuds
(2 sur 3), sans machine supplémentaire. DRBD 8.4 du noyau Debian (deux nœuds par ressource) : le quorum à 3 de DRBD 9
n'existe pas dans Debian 13 (module 8.4.11 seulement, pas de drbd-dkms 9 ; DRBD 9 seulement par le dépôt externe
de LINBIT).
"""
from __future__ import annotations

import base64
import glob
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time

from ..schema import DesiredState
from .plan import PlanError
from .sysrun import log, read, run, write_atomic

CONF = '/etc/kstore/ha.json'
KEY = '/etc/kstore/ha.key'                  # clé partagée HMAC (démons kstore-ha et DRBD cram-hmac), 0640 root:kstore
STATE = '/var/lib/kstore-agent/ha-state.json'
RES = 'kha'
RES_FILE = f'/etc/drbd.d/{RES}.res'
DEV = f'/dev/drbd/by-res/{RES}/0'
MINOR = 10
RES_B = 'khb'                               # 2e ressource, actif / actif et 3 nœuds
RES_C = 'khc'                               # 3e ressource, cluster à 3 nœuds seulement
MINORS = {RES: MINOR, RES_B: 11, RES_C: 12}
RES_N3 = [RES, RES_B, RES_C]                # 3 nœuds : ressource i servie par le nœud i, copiée sur le nœud i+1
WITNESS_CONF = '/etc/kstore/witness.json'   # ce nœud est le témoin d'un ou plusieurs clusters actif / actif
WITNESS_ETAT = '/run/kstore-witness/etat.json'
PORT_TEMOIN = 7796
PASSDB = '/var/lib/samba/private/passdb.tdb'
NOM = r'^[a-z][a-z0-9-]{0,30}$'
BYID = r'^/dev/disk/by-id/[A-Za-z0-9:._-]{1,200}$'
IFACE = r'^[a-z][a-z0-9.]{1,14}$'


# --------------------------------------------------------------------------------------------- configuration
def conf() -> dict | None:
    raw = read(CONF)
    if not raw:
        return None
    c = json.loads(raw)
    c.setdefault('mgmt_iface', c['iface'])     # clusters 1.4.0 : management et stockage sur la même interface
    return c


def porteur() -> bool:
    """Ce nœud porte la configuration : actif (actif / passif) ou détenteur de A (actif / actif)."""
    if not enabled():
        return False
    if multi():
        return RES in detenues()
    return state().get('role') == 'active'


def enabled() -> bool:
    return conf() is not None


def mode(c: dict | None = None) -> str | None:
    """« ap » (actif / passif, défaut), « aa » (actif / actif avec témoin) ou « n3 » (3 nœuds) ; None sans HA."""
    c = c if c is not None else conf()
    return (c.get('mode') or 'ap') if c else None


def multi(c: dict | None = None) -> bool:
    """Plusieurs ressources, chacune servie par un seul nœud : actif / actif (aa) ou 3 nœuds (n3)."""
    return mode(c) in ('aa', 'n3')


def ressources(c: dict | None = None) -> list[str]:
    """Ressources DRBD présentes sur CE nœud (3 nœuds : la sienne et la copie de celle du nœud précédent)."""
    c = c if c is not None else conf()
    if not c:
        return []
    if mode(c) == 'n3':
        return [r for r in RES_N3 if c['node'] in (proprio(c, r), replique(c, r))]
    return [RES, RES_B] if mode(c) == 'aa' else [RES]


# --------------------------------------------------------------------------------------------- 3 nœuds (n3)
def proprio(c: dict, r: str) -> str:
    """3 nœuds : nœud qui sert r en temps normal (nœud préféré)."""
    return c['nodes'][RES_N3.index(r)]['name']


def replique(c: dict, r: str) -> str:
    """3 nœuds : nœud qui porte la copie de r (le suivant dans l'anneau)."""
    return c['nodes'][(RES_N3.index(r) + 1) % 3]['name']


def partenaire(c: dict, r: str) -> str:
    """Autre nœud qui porte r (copie DRBD) : le pair de la ressource."""
    a, b = proprio(c, r), replique(c, r)
    return b if a == c['node'] else a


def tiers(c: dict, r: str) -> str:
    """3 nœuds : le nœud qui ne porte pas r ; sa voix départage les deux autres (témoin de r)."""
    return next(n['name'] for n in c['nodes'] if n['name'] not in (proprio(c, r), replique(c, r)))


def noeud(c: dict, nom: str) -> dict:
    return next(n for n in c['nodes'] if n['name'] == nom)


def propre(c: dict) -> str:
    """3 nœuds : la ressource servie par ce nœud en temps normal."""
    return RES_N3[[n['name'] for n in c['nodes']].index(c['node'])]


def dev(r: str) -> str:
    return f'/dev/drbd/by-res/{r}/0'


def res_file(r: str) -> str:
    return f'/etc/drbd.d/{r}.res'


def pref(c: dict, r: str) -> str:
    """Nœud préféré d'une ressource (actif / actif) : kha → le nœud qui a créé le cluster (pref_a), khb → l'autre."""
    if mode(c) == 'n3':
        return proprio(c, r)
    a = c.get('pref_a') or c['node']
    if r == RES:
        return a
    return c['peer'] if a == c['node'] else c['node']


def _rc(c: dict, r: str) -> dict:
    """Paramètres d'une ressource : disque, port DRBD, adresse IP du cluster, étiquette de l'adresse."""
    if mode(c) == 'n3':
        i = RES_N3.index(r)
        return {'disk': c['disk'] if proprio(c, r) == c['node'] else c['disk_b'], 'port': c['port_drbd'] + i,
                'vip': c['vips'][r], 'lab': 'h' + 'abc'[i]}
    if r == RES:
        return {'disk': c['disk'], 'port': c['port_drbd'], 'vip': c['vip'], 'lab': 'ha'}
    return {'disk': c['disk_b'], 'port': c['port_drbd_b'], 'vip': c['vip_b'], 'lab': 'hb'}


def state() -> dict:
    raw = read(STATE)
    st = {'role': 'passive', 'maintenance': False, 'gen': 0, 'auto': False, 'since': 0}
    if raw:
        st.update(json.loads(raw))
    return st


def _save_state(**kw):
    st = state()
    st.update(kw)
    if 'role' in kw:
        st['since'] = int(time.time())
        st['boot'] = _boot_id()
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    write_atomic(STATE, json.dumps(st, indent=1), 0o600)
    return st


def role() -> str | None:
    """None sans HA ; sinon active / passive. Actif / actif : « active » = ce nœud détient « kha », il porte la
    configuration (l'état désiré se modifie ici) ; l'autre est « passive » même s'il sert « khb »."""
    return state()['role'] if enabled() else None


def res_state(r: str) -> dict:
    """État d'une ressource (actif / actif) : rôle, promotion automatique, génération, depuis."""
    st = state()
    d = (st.get('res') or {}).get(r)
    if d is None:   # passage d'un cluster actif / passif en actif / actif : kha reprend l'état global
        d = ({k: st.get(k) for k in ('role', 'auto', 'gen', 'since', 'boot')} if r == RES
             else {'role': 'passive', 'auto': False, 'gen': 0, 'since': 0})
    return d


def _save_res(r: str, **kw):
    st = state()
    res = dict(st.get('res') or {})
    d = dict(res_state(r))
    d.update(kw)
    if 'role' in kw:
        d['since'] = int(time.time())
        d['boot'] = _boot_id()
    res[r] = d
    extra = {'res': res}
    if r == RES:      # rôle global = détenteur de kha (porteur de la configuration)
        extra.update({k: d[k] for k in ('role', 'auto', 'gen', 'since', 'boot') if k in d})
    return _save_state_brut(**extra)


def _save_state_brut(**kw):
    """Comme _save_state, sans recalculer since / boot (déjà fixés par _save_res)."""
    st = state()
    st.update(kw)
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    write_atomic(STATE, json.dumps(st, indent=1), 0o600)
    return st


def detenues() -> set[str]:
    """Ressources DRBD Primary sur ce nœud (relevé direct de /proc/drbd)."""
    return {r for r in ressources() if drbd(r).get('role') == 'Primary'}


def sel() -> str:
    """Sel des identifiants SCSI / NVMe : le nom du cluster en HA (mêmes WWN et NGUID sur les deux nœuds, sinon
    l'ESXi verrait un autre disque après bascule), le nom d'hôte sinon."""
    c = conf()
    return f'ha:{c["cluster"]}' if c else socket.gethostname()


def ha_vgs(r: str | None = None) -> set[str]:
    """Groupes LVM logés dans la ressource DRBD r (toutes les ressources si None) : vus seulement là où elle est
    Primary."""
    if not enabled():
        return set()
    p = run(['pvs', '--noheadings', '-o', 'pv_name,vg_name'], check=False, quiet=True)
    devs = set()
    for x in ([r] if r else ressources()):
        devs.add(os.path.realpath(dev(x)) if os.path.exists(dev(x)) else f'/dev/drbd{MINORS[x]}')
    out = set()
    for line in p.stdout.splitlines():
        f = line.split()
        if len(f) == 2 and os.path.realpath(f[0]) in devs:
            out.add(f[1])
    return out


# --------------------------------------------------------------------------------------------- part locale (aa)
def _res_pv(p: str) -> str | None:
    m = re.fullmatch(r'/dev/drbd/by-res/(kh[abc])/0', p)
    return m[1] if m else None


def pools_ha(desired: DesiredState, r: str | None = None) -> list[str]:
    """Pools ZFS posés sur une ressource DRBD (r, ou toutes) : importés par le nœud qui la détient, exportés par celui
    qui la rend (méthode standard ZFS sur DRBD : pool sur le périphérique DRBD, import / export à la bascule —
    LINBIT, « Using ZFS over DRBD with Pacemaker » ; agent ocf:heartbeat:ZFS)."""
    return [z.name for z in desired.zpools if len(z.disks) == 1 and _res_pv(z.disks[0])
            and (r is None or _res_pv(z.disks[0]) == r)]


def _pools_importes() -> set[str]:
    p = run(['zpool', 'list', '-H', '-o', 'name'], check=False, quiet=True)
    return set((getattr(p, 'stdout', '') or '').split())


def importer_pools(r: str):
    """Ressource r devenue Primary ici : import de ses pools (cachefile=none : jamais dans le cache du démarrage)."""
    from . import engine
    d = engine.applied()
    pools = pools_ha(d, r) if isinstance(d, DesiredState) else []
    if not pools:
        return
    deja = _pools_importes()
    for z in pools:
        if z not in deja:
            run(['zpool', 'import', '-f', '-o', 'cachefile=none', '-d', dev(r), z])


def exporter_pools(r: str | None, desired: DesiredState):
    """Avant de rendre r (DRBD Secondary) : export de ses pools, sinon le périphérique reste ouvert."""
    pools = pools_ha(desired, r)
    if not pools:
        return
    deja = _pools_importes()
    for z in pools:
        if z in deja:
            run(['zpool', 'export', '-f', z])


def _vols_par_res(desired: DesiredState) -> dict[str, str | None]:
    """Volume → ressource DRBD qui le porte (None : disque, RAID ou pool local)."""
    vgs = {vg.name: {_res_pv(p) for p in vg.pvs} for vg in desired.volume_groups}
    zps = {z.name: {_res_pv(d) for d in z.disks} for z in desired.zpools}
    out = {}
    for v in desired.volumes:
        rs = vgs.get(v.vg) if v.vg else zps.get(v.zpool) if v.zpool else {None}
        out[v.name] = next(iter(rs)) if rs and len(rs) == 1 else None
    return out


def verifier_aa(desired: DesiredState):
    """Actif / actif : un groupe LVM sur une seule ressource ; une cible iSCSI / un sous-système NVMe sur les volumes
    d'une seule ressource (chaque nœud sert les siens : une cible à cheval ne peut être servie par personne)."""
    for vg in desired.volume_groups:
        rs = {_res_pv(p) for p in vg.pvs}
        if len(rs) > 1:
            raise PlanError(f'groupe {vg.name} : disques de plusieurs ressources (A, B ou locaux) — un groupe répliqué '
                            'vit sur une seule ressource')
    if desired.s3 and desired.s3.address not in ('0.0.0.0', '::'):
        raise PlanError('actif / actif : passerelle S3 sur toutes les adresses (0.0.0.0) — chaque bucket est servi par '
                        'l\'adresse de la ressource qui porte son volume')
    vr = _vols_par_res(desired)
    for nom, objs in ([(t.iqn, [l.volume for l in t.luns]) for t in desired.iscsi_targets] +
                      [(s.nqn, [n.volume for n in s.namespaces]) for s in desired.nvme_subsystems]):
        rs = {vr.get(v) for v in objs}
        if len(rs) > 1:
            raise PlanError(f'{nom} : volumes de plusieurs ressources (A et B) — une cible par ressource')


def stockage_local(desired: DesiredState) -> list[str]:
    """Bug 12 (1.7.1) : stockage de l'état désiré qui ne vit pas sur une ressource répliquée (DRBD) — RAID mdadm,
    groupe LVM ou pool ZFS sur un disque local, volume sur un disque entier, un RAID ou un JBOD mergerfs. L'état est
    commun aux nœuds d'un cluster : l'autre nœud n'a pas ces disques et ne peut pas reprendre (« disque … absent »),
    et retirer ces objets de l'état fait refuser la reprise par le nœud qui les porte (« opérations destructives »).
    Comme Synology High Availability (stockage identique exigé, pool non pris en charge à retirer avant la création)
    ou un cluster de basculement Windows (un disque vu d'un seul nœud n'est pas un disque du cluster), un cluster
    kstore ne sert que le disque répliqué : ce stockage est refusé à la création, à l'ajout d'un nœud et ensuite."""
    out = [f'RAID {r.name}' for r in desired.raids]
    out += [f'LVM {vg.name}' for vg in desired.volume_groups if any(not _res_pv(p) for p in vg.pvs)]
    out += [f'ZFS {z.name}' for z in desired.zpools
            if any(not _res_pv(d) for d in z.disks + z.spares + z.cache + z.log)]
    out += [f'volume {v.name}' for v in desired.volumes if v.disk or v.md or v.jbod or v.cache]
    return out


def refuser_stockage_local(desired: DesiredState, quand: str):
    """Création ou ajout d'un nœud : refus clair, rien n'est modifié (quand : « créer » / « rejoindre »)."""
    loc = stockage_local(desired)
    if loc:
        raise PlanError(f'stockage local hors du disque répliqué : {", ".join(loc)} — un cluster ne sert que le disque '
                        f'répliqué, l\'autre nœud ne pourrait pas reprendre ; supprimer ces objets (page Stockage) avant '
                        f'de {quand} le cluster. Rien n\'a été modifié.')


def verifier_ajout_local(desired: DesiredState, avant: DesiredState):
    """Cluster en service : pas de nouveau stockage local dans l'état commun (un objet déjà présent avant la 1.7.1
    reste accepté pour pouvoir être supprimé)."""
    nouveaux = sorted(set(stockage_local(desired)) - set(stockage_local(avant)))
    if nouveaux:
        raise PlanError(f'stockage local hors du disque répliqué : {", ".join(nouveaux)} — un cluster ne sert que le '
                        'disque répliqué, l\'autre nœud ne pourrait pas reprendre')


def filtre(desired: DesiredState, held: set[str], maitre: bool) -> DesiredState:
    """Part de l'état désiré servie par un nœud qui détient les ressources held. Ce qui ne vit pas sur une ressource
    répliquée (disque, RAID, pool locaux, cible vide) reste au porteur de la configuration (maitre)."""
    vr = _vols_par_res(desired)

    def ok(vol: str) -> bool:
        r = vr.get(vol)
        return maitre if r is None else r in held
    vgs_ok = {vg.name for vg in desired.volume_groups
              if ({_res_pv(p) for p in vg.pvs} <= held) or ({_res_pv(p) for p in vg.pvs} == {None} and maitre)}
    zps_ok = {z.name for z in desired.zpools
              if ({_res_pv(d) for d in z.disks} <= held) or ({_res_pv(d) for d in z.disks} == {None} and maitre)}
    noms = {v.name for v in desired.volumes
            if (v.vg in vgs_ok if v.vg else v.zpool in zps_ok if v.zpool else maitre)}
    return desired.model_copy(update={
        'raids': desired.raids if maitre else [], 'zpools': [z for z in desired.zpools if z.name in zps_ok],
        'volume_groups': [vg for vg in desired.volume_groups if vg.name in vgs_ok],
        'volumes': [v for v in desired.volumes if v.name in noms],
        'nfs_exports': [e for e in desired.nfs_exports if e.volume in noms],
        'smb_shares': [x for x in desired.smb_shares if x.volume in noms],
        'iscsi_targets': [t for t in desired.iscsi_targets
                          if (t.luns and all(ok(l.volume) for l in t.luns)) or (not t.luns and maitre)],
        'nvme_subsystems': [x for x in desired.nvme_subsystems
                            if (x.namespaces and all(ok(n.volume) for n in x.namespaces)) or (not x.namespaces and maitre)],
        'quotas': [q for q in desired.quotas if q.volume in noms],
        'user_quotas': [q for q in desired.user_quotas if q.volume in noms],
        'storage_jobs': [j for j in desired.storage_jobs
                         if (j.target in zps_ok) or (maitre and j.target in {r.name for r in desired.raids})],
        'snapshot_policies': [p for p in desired.snapshot_policies if p.volume in noms],
        # passerelle S3 (V1, 1.7.1) : sur chaque nœud qui sert le volume d'au moins un bucket (et sur le porteur de la
        # configuration), avec les seuls buckets de ses volumes ; un bucket se joint par l'adresse de la ressource qui
        # porte son volume et la suit à la bascule. Avant : porteur seulement, un bucket d'un volume de B servi par
        # l'autre nœud n'était servi nulle part (NoSuchBucket sur A, rien sur B, banc 2026-12-24 21:18).
        's3': desired.s3.model_copy(update={'buckets': [b for b in desired.s3.buckets if b.volume in noms]})
        if desired.s3 and (maitre or any(b.volume in noms for b in desired.s3.buckets)) else None,
        # réplications sortantes : avec leur volume ; réception : sur le nœud qui sert son volume ou son pool (porteur
        # de la configuration si ni l'un ni l'autre)
        'replications': [r for r in desired.replications if r.volume in noms],
        'repl_recv': desired.repl_recv if desired.repl_recv and (
            (desired.repl_recv.volume in noms) if desired.repl_recv.volume else
            (desired.repl_recv.zpool in zps_ok) if desired.repl_recv.zpool else maitre) else None})


def part_locale(desired: DesiredState, held: set[str] | None = None) -> DesiredState:
    """Actif / actif : part de l'état désiré à servir ici (ressources détenues). Actif / passif : tout."""
    c = conf()
    if not c or not multi(c):
        return desired
    held = detenues() if held is None else held
    return filtre(desired, held, RES in held)


def masquer_non_detenues(obs: dict, held: set[str] | None, desired: DesiredState | None = None) -> dict:
    """Actif / actif : retire de l'observation les groupes logés dans une ressource DRBD que ce nœud ne détient pas
    (ni leurs volumes ni leurs instantanés). Sans ce filtre, un groupe encore visible pendant une prise (démarrage
    seul, banc 2026-12-20 07:35) était proposé à la suppression parce qu'absent de la part locale. Les groupes de
    l'état désiré logés dans ces ressources comptent aussi : leur volume reste visible par son unité de montage même
    quand le groupe ne l'est pas (DRBD Secondary), « Suppression du volume partage-b » au banc, 07:43."""
    if held is None:
        return obs
    etrangers = {vg.name for vg in (desired.volume_groups if desired else [])
                 if any(_res_pv(p) and _res_pv(p) not in held for p in vg.pvs)}
    pools = {z for r in set(MINORS) - set(held) for z in (pools_ha(desired, r) if desired else [])}
    for r in set(MINORS) - set(held):
        devs = {f'/dev/drbd{MINORS[r]}', os.path.realpath(dev(r)) if os.path.exists(dev(r)) else ''}
        for name, vg in obs.get('vgs', {}).items():
            if any(p.get('dev') in devs or p.get('id') == dev(r) for p in vg.get('pvs') or []):
                etrangers.add(name)
    if not etrangers and not pools:
        return obs
    vols = {n for n, v in obs.get('volumes', {}).items()
            if v.get('backing', {}).get('vg') in etrangers or v.get('backing', {}).get('zpool') in pools}
    return dict(obs, vgs={n: v for n, v in obs['vgs'].items() if n not in etrangers},
                zpools={n: v for n, v in obs.get('zpools', {}).items() if n not in pools},
                volumes={n: v for n, v in obs['volumes'].items() if n not in vols},
                snapshots=[x for x in obs.get('snapshots') or [] if x.get('volume') not in vols],
                lv_raw=[l for l in obs.get('lv_raw') or [] if l.get('vg_name') not in etrangers])


def is_ha_vg(name: str | None) -> bool:
    return bool(name) and name in ha_vgs()


_LIB = {'cluster': 'nom du cluster', 'node': 'nom de ce nœud', 'peer': 'nom du nœud partenaire',
        'local_ip': 'adresse de réplication de ce nœud', 'peer_ip': 'adresse de réplication du partenaire',
        'peer_mgmt': 'adresse de management du partenaire', 'vip': 'adresse IP du cluster'}


def _valider(c: dict) -> dict:
    out = {}
    for k in ('cluster', 'node', 'peer'):
        v = str(c.get(k, ''))
        if not re.fullmatch(NOM, v):
            raise PlanError(f'{_LIB[k]} : minuscules, chiffres, tirets (31 car. max)')
        out[k] = v
    if out['node'] == out['peer']:
        raise PlanError('les deux nœuds doivent avoir des noms différents')
    for k in ('local_ip', 'peer_ip', 'peer_mgmt', 'vip'):
        try:
            out[k] = str(ipaddress.ip_address(str(c.get(k, ''))))
        except ValueError:
            raise PlanError(f'{_LIB[k]} : adresse IP invalide')
    if len({out['local_ip'], out['peer_ip'], out['vip']}) != 3:
        raise PlanError('les adresses de réplication des deux nœuds et l\'adresse IP du cluster doivent être différentes')
    try:
        out['prefix'] = int(c.get('prefix', 24))
        assert 8 <= out['prefix'] <= 32
    except (ValueError, AssertionError):
        raise PlanError('préfixe de l\'adresse IP du cluster : 8 à 32')
    for k, nom in (('iface', 'stockage'), ('mgmt_iface', 'management')):
        v = str(c.get(k, ''))
        if not re.fullmatch(IFACE, v) or not os.path.isdir(f'/sys/class/net/{v}'):
            raise PlanError(f'interface de {nom} {v or "?"} absente')
        out[k] = v
    if out['iface'] == out['mgmt_iface']:
        raise PlanError('le réseau de stockage doit être sur une autre interface que le management : '
                        'un port dédié ou un VLAN')
    vip = ipaddress.ip_address(out['vip'])
    for a in _adresses(out['mgmt_iface']):
        if vip in ipaddress.ip_interface(a).network:
            raise PlanError(f'adresse IP du cluster {vip} dans le réseau de management ({a}) : '
                            'elle doit appartenir au réseau de stockage')
    verif_replication(out)
    disk = str(c.get('disk', ''))
    if not re.fullmatch(BYID, disk) or not os.path.exists(disk):
        raise PlanError('disque de données : chemin /dev/disk/by-id/ existant attendu')
    out['disk'] = disk
    # agrégation (usage ha) : les LUN iSCSI des membres de cette tête complètent le disque local de « kha »
    # (kstore/agent/agregat.py) ; actif / passif seulement
    from . import agregat
    extra = agregat.disques_ha()
    if extra:
        if (c.get('mode') or 'ap') != 'ap':
            raise PlanError('agrégat : haute disponibilité actif / passif seulement (2 têtes, chacune avec ses membres)')
        for d in extra:
            if not os.path.exists(d):
                raise PlanError(f'LUN de membre {d} absente : membre injoignable ?')
            if os.path.realpath(d) == os.path.realpath(disk):
                raise PlanError('le disque local est déjà une LUN de membre')
        out['disk_extra'] = extra
    out['port_drbd'] = int(c.get('port_drbd', 7789))
    out['port_ha'] = int(c.get('port_ha', 7795))
    for k in ('port_drbd', 'port_ha'):
        if not 1024 <= out[k] <= 65535:
            raise PlanError(f'{k} : 1024 à 65535')
    if (c.get('mode') or 'ap') == 'aa':
        out.update(_valider_aa(c, out))
    return out


def verif_replication(c: dict, mgmt: list[str] | None = None, stockage: list[str] | None = None):
    """La réplication a son propre réseau : ni l'adresse de ce nœud ni celle du partenaire dans le réseau de management
    ou de stockage. Sinon le trafic DRBD passe par l'interface de management (route du même réseau) : couper la carte de
    réplication ne coupe rien, couper le management coupe tout (banc 2026-12-20 : « ip route get 10.0.0.163 → dev
    ens33 »). mgmt / stockage : adresses (avec préfixe) des deux réseaux, relevées sur les interfaces par défaut."""
    nets = [('management', ipaddress.ip_interface(a).network) for a in (mgmt if mgmt is not None
                                                                          else _adresses(c['mgmt_iface']))]
    nets += [('stockage', ipaddress.ip_interface(a).network) for a in (stockage if stockage is not None
                                                                        else _adresses(c['iface']))]
    for k, qui in (('local_ip', 'de ce nœud'), ('peer_ip', 'du partenaire')):
        ip = ipaddress.ip_address(c[k])
        for nom, n in nets:
            if ip in n:
                raise PlanError(f'adresse de réplication {qui} {ip} dans le réseau de {nom} ({n}) : la réplication '
                                'doit avoir son propre réseau (ports dédiés, idéalement en câbles directs)')


def _replication(params: dict, base: dict, actor: str):
    """params['replication'] = {ifaces: [ports], address: 'ip/préfixe'} : ports dédiés à la réplication (plusieurs →
    bond active-backup créé par kstore), adresse de ce nœud. Renseigne base['local_ip']."""
    rp = params.get('replication')
    if not rp:
        return
    if not isinstance(rp, dict):
        raise PlanError('replication : {ifaces, address} attendu')
    try:
        ip = str(ipaddress.ip_interface(str(rp.get('address', ''))).ip)
    except ValueError:
        raise PlanError('réseau de réplication : adresse de la forme 10.0.20.31/24') from None
    if base.get('_jeton') and ip != base['local_ip']:
        raise PlanError(f'réseau de réplication : le premier nœud attend ce nœud à l\'adresse {base["local_ip"]}')
    for k in ('mgmt_iface', 'iface'):
        if base.get(k) in (rp.get('ifaces') or []):
            raise PlanError(f'réseau de réplication : {base[k]} est déjà l\'interface de '
                            f'{"management" if k == "mgmt_iface" else "stockage"}')
    from . import network
    network.replication_ha(list(rp.get('ifaces') or []), str(rp['address']), actor)
    base['local_ip'] = ip


def _valider_aa(c: dict, out: dict) -> dict:
    """Actif / actif : 2e disque, 2e adresse IP du cluster, témoin, nœud préféré de « kha »."""
    aa = {'mode': 'aa'}
    disk = str(c.get('disk_b', ''))
    if not re.fullmatch(BYID, disk) or not os.path.exists(disk):
        raise PlanError('2e disque de données : chemin /dev/disk/by-id/ existant attendu')
    if os.path.realpath(disk) == os.path.realpath(out['disk']):
        raise PlanError('les deux disques de données doivent être différents')
    aa['disk_b'] = disk
    for k, lib in (('vip_b', 'adresse IP B du cluster'), ('temoin', 'adresse du témoin')):
        try:
            aa[k] = str(ipaddress.ip_address(str(c.get(k, ''))))
        except ValueError:
            raise PlanError(f'{lib} : adresse IP invalide')
    if len({out['local_ip'], out['peer_ip'], out['vip'], aa['vip_b'], aa['temoin']}) != 5:
        raise PlanError('adresses de réplication, adresses IP A et B du cluster et adresse du témoin : toutes différentes')
    vb = ipaddress.ip_address(aa['vip_b'])
    for a in _adresses(out['mgmt_iface']):
        if vb in ipaddress.ip_interface(a).network:
            raise PlanError(f'adresse IP B du cluster {vb} dans le réseau de management ({a}) : '
                            'elle doit appartenir au réseau de stockage')
    aa['port_drbd_b'] = int(c.get('port_drbd_b', out['port_drbd'] + 1))
    aa['port_temoin'] = int(c.get('port_temoin', PORT_TEMOIN))
    for k in ('port_drbd_b', 'port_temoin'):
        if not 1024 <= aa[k] <= 65535:
            raise PlanError(f'{k} : 1024 à 65535')
    if aa['port_drbd_b'] in (out['port_drbd'], out['port_ha']):
        raise PlanError('port DRBD de la ressource B : différent des ports de la ressource A et du démon')
    aa['pref_a'] = str(c.get('pref_a') or out['node'])
    if aa['pref_a'] not in (out['node'], out['peer']):
        raise PlanError('nœud préféré de la ressource A : un des deux nœuds du cluster')
    return aa


# --------------------------------------------------------------------------------------------- réglages DRBD
# Réglages de performance de la réplication (drbd.conf(5), DRBD 8.4), persistants et communs au cluster : fichier
# /etc/kstore/drbd-reglages.json écrit sur le nœud qui porte la configuration, recopié sur le pair avec l'état désiré
# (_bundle) et repris dans chaque fichier de ressource (_res_text) puis appliqués à chaud (drbdadm adjust).
# Valeurs par défaut (2026-12-23) : celles qui ont fait passer une resynchronisation réelle de 41 à 95-107 Mo/s
# (max-buffers / max-epoch-size 8000, c-fill-target 40M) ; le reste reprend l'ancien gabarit (c-plan-ahead 20,
# c-min-rate 50M, c-max-rate 2000M).
DRBD_REGLAGES = '/etc/kstore/drbd-reglages.json'
# clé : (minimum, maximum, défaut, unité dans le fichier DRBD, section) — bornes de drbd.conf(5) 8.4
DRBD_CHAMPS = {
    'resync_rate_mib': (1, 4096, 100, 'M', 'disk', 'resync-rate'),          # débit de départ (régulateur actif)
    'c_plan_ahead': (0, 300, 20, '', 'disk', 'c-plan-ahead'),               # 1/10 s ; 0 = débit fixe resync-rate
    'c_fill_target_mib': (0, 488, 40, 'M', 'disk', 'c-fill-target'),       # données en vol visées
    'c_min_rate_mib': (0, 4096, 50, 'M', 'disk', 'c-min-rate'),            # plancher sous charge applicative
    'c_max_rate_mib': (1, 4096, 2000, 'M', 'disk', 'c-max-rate'),          # plafond de la resynchronisation
    'max_buffers': (32, 131072, 8000, '', 'net', 'max-buffers'),          # tampons de réception (pages de 4 Kio)
    'max_epoch_size': (1, 20000, 8000, '', 'net', 'max-epoch-size'),      # écritures entre deux barrières
    'sndbuf_kib': (0, 10240, 0, 'k', 'net', 'sndbuf-size'),               # 0 = réglage automatique du noyau
    'rcvbuf_kib': (0, 10240, 0, 'k', 'net', 'rcvbuf-size'),
}


def drbd_defauts() -> dict:
    return {k: v[2] for k, v in DRBD_CHAMPS.items()}


def drbd_valider(d: dict) -> dict:
    if not isinstance(d, dict):
        raise PlanError('réglages DRBD : objet attendu')
    inconnus = set(d) - set(DRBD_CHAMPS)
    if inconnus:
        raise PlanError(f'réglages DRBD inconnus : {", ".join(sorted(inconnus))}')
    out = drbd_defauts()
    for k, v in d.items():
        mini, maxi = DRBD_CHAMPS[k][:2]
        if isinstance(v, bool) or not isinstance(v, int) or not mini <= v <= maxi:
            raise PlanError(f'{DRBD_CHAMPS[k][5]} : entier de {mini} à {maxi} attendu')
        out[k] = v
    if out['c_min_rate_mib'] > out['c_max_rate_mib']:
        raise PlanError('c-min-rate supérieur à c-max-rate')
    if out['resync_rate_mib'] > out['c_max_rate_mib']:
        raise PlanError('resync-rate supérieur à c-max-rate')
    return out


def drbd_reglages() -> dict:
    raw = read(DRBD_REGLAGES)
    if not raw:
        return drbd_defauts()
    try:
        return drbd_valider(json.loads(raw))
    except (ValueError, PlanError) as e:
        log(f'réglages DRBD illisibles ({e}) : valeurs par défaut')
        return drbd_defauts()


def _drbd_opts(section: str, g: dict | None = None) -> str:
    g = g or drbd_reglages()
    # tampons TCP à 0 : réglage automatique du noyau, option omise (défaut DRBD)
    return ''.join(f' {nom} {g[k]}{u};' for k, (_, _, _, u, sec, nom) in DRBD_CHAMPS.items()
                   if sec == section and not (u == 'k' and g[k] == 0))


def drbd_set(reglages: dict, actor: str) -> dict:
    """Enregistre les réglages (nœud qui porte la configuration), régénère les ressources et les applique à chaud ;
    le pair les reçoit avec l'état désiré et les applique à son tour."""
    c = conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    if not porteur():
        raise PlanError('régler la réplication sur le nœud qui porte la configuration (actif, ou détenteur de la '
                        'ressource A) : elle est recopiée sur le pair')
    g = drbd_valider(reglages)
    avant = drbd_reglages()
    write_atomic(DRBD_REGLAGES, json.dumps(g, indent=1, sort_keys=True), 0o644)
    _drbd_reappliquer(c)
    diff = ', '.join(f'{DRBD_CHAMPS[k][5]} {avant[k]} → {g[k]}' for k in g if g[k] != avant[k])
    log(f'haute disponibilité : réglages DRBD modifiés par {actor} : {diff or "inchangés"}')
    return {'reglages': g, 'actuels': drbd_actuels()}


def _drbd_reappliquer(c: dict):
    key = (read(KEY, '') or '').strip()
    if not key:
        return
    for r in ressources(c):
        write_atomic(res_file(r), _res_text(c, key, r), 0o600)
        if drbd(r).get('up'):
            p = run(['drbdadm', 'adjust', r], check=False)
            if p.returncode != 0:
                log(f'drbdadm adjust {r} : {(p.stderr or p.stdout).strip()[:300]}')


def drbd_actuels() -> dict:
    """Valeurs en service relevées par drbdsetup show (ce que DRBD applique vraiment), par ressource."""
    out = {}
    c = conf()
    for r in ressources(c) if c else []:
        p = run(['drbdsetup', 'show', r], check=False, quiet=True)
        vals = {}
        for k, (_, _, _, _, _, nom) in DRBD_CHAMPS.items():
            m = re.search(rf'^\s*{re.escape(nom)}\s+([^;\s]+)', p.stdout or '', re.M)
            vals[k] = m.group(1) if m else None
        out[r] = vals
    return out


def drbd_info() -> dict:
    return {'reglages': drbd_reglages(), 'defauts': drbd_defauts(), 'actuels': drbd_actuels(),
            'bornes': {k: [v[0], v[1]] for k, v in DRBD_CHAMPS.items()}, 'enregistre': os.path.exists(DRBD_REGLAGES)}


def _res_text(c: dict, key: str, r: str = RES) -> str:
    # nœuds DRBD 8.4 : nom = nom d'hôte réel (uname -n) ; le pair est déclaré par son nom kstore et son IP
    if mode(c) == 'n3':     # 3 nœuds : nom d'hôte = nom du nœud (vérifié à la création)
        a, b = noeud(c, proprio(c, r)), noeud(c, replique(c, r))
        hotes = [(a['name'], a['rep_ip']), (b['name'], b['rep_ip'])]
    else:
        hotes = [(socket.gethostname(), c['local_ip']), (c['peer_host'], c['peer_ip'])]
    m, port = MINORS[r], _rc(c, r)['port']
    return (f'# Généré par kstore (haute disponibilité) — ne pas modifier à la main.\n'
            f'resource {r} {{\n'
            # ping-int 2 s / ping-timeout 1 s : DRBD constate la perte du pair en 3 s au plus, avant le délai de 5 s du
            # démon en actif / passif (kstore/had.py, DEAD_AP ; 3 s / 10 s avant le lot L du 2026-12-24)
            f'  net {{ protocol C; cram-hmac-alg sha256; shared-secret "{key}"; ping-int 2; ping-timeout 10;\n'
            f'        after-sb-0pri discard-zero-changes; after-sb-1pri discard-secondary; after-sb-2pri disconnect;\n'
            f'       {_drbd_opts("net")} }}\n'
            # resynchronisation : régulateur dynamique de DRBD (c-plan-ahead) avec des plafonds adaptés aux liens
            # 1-25 GbE (défaut 8.4 : quelques Mo/s, 3 h pour 30 Go mesurées sur le banc le 2026-12-19) ; valeurs
            # réglables dans la page Haute disponibilité (drbd_set)
            f'  disk {{ on-io-error detach;{_drbd_opts("disk")}'
            # actif / actif : à la perte du pair, l'actif gèle les écritures de la ressource et demande au témoin s'il
            # est isolé (kstore.fence). Sans ce gel, un nœud isolé acquittait ~10 s d'écritures perdues ensuite
            # (banc 2026-12-20, essai 4 : « Split-Brain detected, 1 primaries, automatically solved »).
            + (' fencing resource-and-stonith; }\n  handlers { fence-peer "/usr/bin/python3 -m kstore.fence"; }\n'
               if multi(c) else ' }\n') +
            ''.join(f'  on {h} {{ device /dev/drbd{m} minor {m}; disk {_backing(c, r)}; address {ip}:{port}; '
                    f'meta-disk internal; }}\n' for h, ip in hotes) +
            '}\n')


def _local_vg(c: dict, r: str = RES) -> str:
    return f'{r}-{c["cluster"]}'


def _backing(c: dict, r: str = RES) -> str:
    return f'/dev/{_local_vg(c, r)}/drbd'


def lien_drbd(exiger: bool = False, r: str = RES) -> bool:
    """Le lien {DEV} est créé par la règle udev de drbd-utils (`drbdadm sh-udev`), lancée par systemd-udevd. Or
    systemd-udevd tourne avec ProtectHostname=yes : il garde le nom d'hôte qu'avait la machine à son démarrage. Après
    un changement de nom (OVA : « kstore » renommé par la page Système), drbdadm n'y trouve pas ce nœud dans kha.res
    et aucun lien n'est créé (constaté le 2026-12-20 sur le banc reconstruit depuis l'OVA 1.5.0 : « pvcreate … No
    device found for /dev/drbd/by-res/kha/0 »). Réparation : udevd redémarré (nouveau nom), événement rejoué."""
    run(['udevadm', 'settle'], check=False)
    d = dev(r)
    if os.path.exists(d):
        return True
    log(f'haute disponibilité : {d} absent, udev relancé (nom d\'hôte vu par udev périmé ?)')
    run(['systemctl', 'restart', 'systemd-udevd.service'], check=False)
    run(['udevadm', 'trigger', '--action=change', f'/sys/block/drbd{MINORS[r]}'], check=False)
    run(['udevadm', 'settle'], check=False)
    if os.path.exists(d) or not exiger:
        return os.path.exists(d)
    raise PlanError(f'{d} absent après la création de la ressource DRBD : redémarrer le nœud puis réessayer')


# --------------------------------------------------------------------------------------------- création
def jeton(c: dict) -> str:
    """Jeton d'appairage à coller sur l'autre nœud : réglages vus depuis le pair + clé partagée."""
    key = read(KEY, '').strip()
    if mode(c) == 'n3':     # 3 nœuds : la configuration commune du cluster (chaque nœud choisit son nom en rejoignant)
        d = {k: c[k] for k in ('cluster', 'mode', 'nodes', 'vips', 'prefix', 'port_drbd', 'port_ha')}
        if c.get('remplace'):
            d['remplace'] = c['remplace']
        return base64.urlsafe_b64encode(json.dumps(dict(d, key=key)).encode()).decode()
    vu_du_pair = {'cluster': c['cluster'], 'node': c['peer'], 'peer': c['node'], 'local_ip': c['peer_ip'],
                  'peer_ip': c['local_ip'], 'peer_mgmt': c['mgmt_ip'], 'vip': c['vip'], 'prefix': c['prefix'],
                  'port_drbd': c['port_drbd'], 'port_ha': c['port_ha'], 'peer_host': socket.gethostname(), 'key': key}
    if mode(c) == 'aa':
        vu_du_pair.update({k: c[k] for k in ('mode', 'vip_b', 'port_drbd_b', 'temoin', 'port_temoin', 'pref_a')})
    else:   # taille de la copie de ce nœud (LV drbd) : le nœud qui rejoint refuse avant d'effacer si la sienne est plus petite
        t = _taille(_backing(c))
        if t:
            vu_du_pair['copie'] = t
    if c.get('remplace'):
        vu_du_pair['remplace'] = c['remplace']
    return base64.urlsafe_b64encode(json.dumps(vu_du_pair).encode()).decode()


def lire_jeton(t: str) -> dict:
    try:
        d = json.loads(base64.urlsafe_b64decode(t.strip().encode()))
        assert isinstance(d, dict) and re.fullmatch(r'[A-Za-z0-9_-]{43,}', d.get('key', ''))
        return d
    except Exception:
        raise PlanError('jeton d\'appairage illisible')


def setup(params: dict, confirm: list[str], actor: str) -> dict:
    """Crée la ressource DRBD sur ce nœud. params['mode'] : « creer » (premier nœud, devient actif, sa copie fait foi)
    ou « rejoindre » (deuxième nœud, params['jeton'] du premier, devient passif et reçoit tout le contenu).
    Le disque désigné est effacé (confirmation par son chemin)."""
    if enabled():
        raise PlanError('haute disponibilité déjà configurée sur ce nœud')
    if params.get('mode') in ('creer', 'rejoindre'):
        from . import engine
        refuser_stockage_local(engine.applied(), 'créer' if params.get('mode') == 'creer' else 'rejoindre')
    if (params.get('mode') == 'creer' and params.get('cluster_mode') == 'n3') or \
            (params.get('mode') == 'rejoindre' and lire_jeton(str(params.get('jeton', ''))).get('mode') == 'n3'):
        return _setup_n3(params, confirm, actor)
    mode = params.get('mode')
    if mode == 'rejoindre':
        j = lire_jeton(str(params.get('jeton', '')))
        base = dict(j, iface=params.get('iface'), mgmt_iface=params.get('mgmt_iface'), disk=params.get('disk'),
                    disk_b=params.get('disk_b'), _jeton=True)
        key, peer_host = j['key'], str(j.get('peer_host', ''))
    elif mode == 'creer':
        # « mode » des paramètres = creer / rejoindre ; celui du cluster (ap / aa) arrive dans cluster_mode
        base = dict(params, mode=params.get('cluster_mode') or 'ap')
        key, peer_host = secrets.token_urlsafe(32), str(params.get('peer_host') or params.get('peer') or '')
    else:
        raise PlanError('mode : creer ou rejoindre')
    # management et/ou stockage en VLAN : créés ici (visibles dans la page Réseau, rôles management / stockage).
    # Management d'abord : son adresse sert d'IP de management du nœud (interface web, surveillance du pair).
    from . import network
    mgmt_ip = str(params.get('mgmt_ip') or '')
    for cle, role, champ in (('vlan_mgmt', 'mgmt', 'mgmt_iface'), ('vlan', 'storage', 'iface')):
        v = params.get(cle)
        if not v:
            continue
        if not isinstance(v, dict):
            raise PlanError(f'{cle} : {{link, id, address}} attendu')
        base[champ] = network.vlan_ha(str(v.get('link', '')), v.get('id'), v.get('address') or None, role, actor)
        if role == 'mgmt':
            mgmt_ip = str(ipaddress.ip_interface(str(v['address'])).ip)
    _replication(params, base, actor)
    network.stockage_ha(str(base.get('iface') or ''), actor)
    base.pop('_jeton', None)
    c = _valider(base)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}', peer_host):
        raise PlanError('nom système du partenaire (uname -n) invalide')
    c['peer_host'] = peer_host
    c['mgmt_ip'] = mgmt_ip or _ip_de(c['mgmt_iface'])
    if c['mgmt_ip'] not in [str(ipaddress.ip_interface(a).ip) for a in _adresses(c['mgmt_iface'])]:
        raise PlanError(f'{c["mgmt_ip"]} n\'est pas une adresse de {c["mgmt_iface"]}')
    rs = ressources(c)
    if mode == 'rejoindre' and isinstance(j.get('copie'), int) and len(rs) == 1:
        est = estimation_lv([(_taille(x) or 0, _debut_donnees(x)) for x in _disques_res(c, RES)])
        if est < j['copie']:
            g = lambda x: f'{x / 2**30:.2f}'.replace('.', ',')    # noqa: E731
            raise PlanError(f'copie de ce nœud trop petite : {g(est)} Gio pour {g(j["copie"])} Gio sur '
                            f'{c["peer"]} (DRBD refuserait la connexion) ; ajouter un membre à cette tête (page '
                            'Agrégation) ou choisir un disque plus grand. Rien n\'a été effacé.')
    for r in rs:
        d = _rc(c, r)['disk']
        if d not in confirm:
            raise PlanError(f'confirmation requise (saisir le chemin du disque, il sera effacé) : {d}')
        for x in _disques_res(c, r):
            _disque_libre(x)
    log(f'haute disponibilité : création ({mode}, {"actif / actif" if len(rs) == 2 else "actif / passif"}) du nœud '
        f'{c["node"]} du cluster {c["cluster"]} par {actor}')
    os.makedirs('/etc/kstore', exist_ok=True)
    write_atomic(KEY, key + '\n', 0o640)
    _chgrp_kstore(KEY)
    write_atomic(CONF, json.dumps(c, indent=1), 0o644)
    module_drbd()
    for r in rs:
        _creer_ressource(c, key, r)
    if mode == 'creer':
        # premier nœud : sa copie fait foi pour les deux ressources (khb rejoint ensuite son nœud préféré, le second,
        # dès qu'il est à jour : retour automatique du démon)
        for r in rs:
            run(['drbdadm', 'primary', '--force', r])
        _save_state(role='active', maintenance=False, gen=1, auto=False)
        for r in rs:
            if len(rs) == 2:
                _save_res(r, role='active', gen=1, auto=False)
            _vip(True, r)
    else:
        _save_state(role='passive', maintenance=False, gen=0, auto=False)
        for r in rs if len(rs) == 2 else []:
            _save_res(r, role='passive', gen=0, auto=False)
    from . import network
    network.fw_refresh()
    run(['systemctl', 'enable', '--now', 'kstore-ha.service', 'kstore-drbd-arret.service'], check=False)
    res = {'node': c['node'], 'role': state()['role'], 'device': DEV}
    if mode == 'creer':
        res['jeton'] = jeton(c)
    return res


def _valider_n3(c: dict) -> dict:
    """Cluster à 3 nœuds : noms, adresses de réplication et de management des 3 nœuds, 3 adresses du stockage,
    interfaces et disques de CE nœud."""
    out = {'mode': 'n3'}
    for k, lib in (('cluster', 'nom du cluster'), ('node', 'nom de ce nœud')):
        v = str(c.get(k, ''))
        if not re.fullmatch(NOM, v):
            raise PlanError(f'{lib} : minuscules, chiffres, tirets (31 car. max)')
        out[k] = v
    nodes = c.get('nodes')
    if not isinstance(nodes, list) or len(nodes) != 3:
        raise PlanError('cluster à 3 nœuds : trois nœuds attendus')
    out['nodes'] = []
    for i, n in enumerate(nodes):
        n = n if isinstance(n, dict) else {}
        nom = str(n.get('name', ''))
        if not re.fullmatch(NOM, nom):
            raise PlanError(f'nœud {i + 1} : nom en minuscules, chiffres, tirets (31 car. max)')
        x = {'name': nom}
        for k, lib in (('rep_ip', 'adresse de réplication'), ('mgmt_ip', 'adresse de management')):
            try:
                x[k] = str(ipaddress.ip_address(str(n.get(k, ''))))
            except ValueError:
                raise PlanError(f'{nom} : {lib} invalide') from None
        out['nodes'].append(x)
    noms = [n['name'] for n in out['nodes']]
    if len(set(noms)) != 3:
        raise PlanError('les trois nœuds doivent avoir des noms différents')
    if out['node'] not in noms:
        raise PlanError(f'ce nœud ({out["node"]}) ne fait pas partie des trois nœuds du cluster')
    vips = c.get('vips') if isinstance(c.get('vips'), dict) else {}
    out['vips'] = {}
    for r, lib in zip(RES_N3, 'ABC'):
        try:
            out['vips'][r] = str(ipaddress.ip_address(str(vips.get(r, ''))))
        except ValueError:
            raise PlanError(f'adresse du stockage {lib} : adresse IP invalide') from None
    toutes = [n[k] for n in out['nodes'] for k in ('rep_ip', 'mgmt_ip')] + list(out['vips'].values())
    if len(set(toutes)) != len(toutes):
        raise PlanError('adresses de réplication, de management et du stockage : toutes différentes')
    try:
        out['prefix'] = int(c.get('prefix', 24))
        assert 8 <= out['prefix'] <= 32
    except (ValueError, AssertionError):
        raise PlanError('préfixe des adresses du stockage : 8 à 32') from None
    for k, nom in (('iface', 'stockage'), ('mgmt_iface', 'management')):
        v = str(c.get(k, ''))
        if not re.fullmatch(IFACE, v) or not os.path.isdir(f'/sys/class/net/{v}'):
            raise PlanError(f'interface de {nom} {v or "?"} absente')
        out[k] = v
    if out['iface'] == out['mgmt_iface']:
        raise PlanError('le réseau de stockage doit être sur une autre interface que le management : '
                        'un port dédié ou un VLAN')
    mgmt = _adresses(out['mgmt_iface'])
    stock = _adresses(out['iface'])
    for r, v in out['vips'].items():
        for a in mgmt:
            if ipaddress.ip_address(v) in ipaddress.ip_interface(a).network:
                raise PlanError(f'adresse du stockage {v} dans le réseau de management ({a}) : '
                                'elle doit appartenir au réseau de stockage')
    nets = [('management', ipaddress.ip_interface(a).network) for a in mgmt] + \
           [('stockage', ipaddress.ip_interface(a).network) for a in stock]
    for n in out['nodes']:
        ip = ipaddress.ip_address(n['rep_ip'])
        for lib, net in nets:
            if ip in net:
                raise PlanError(f'adresse de réplication de {n["name"]} {ip} dans le réseau de {lib} ({net}) : la '
                                'réplication doit avoir son propre réseau')
    moi = noeud(out, out['node'])
    out['local_ip'], out['mgmt_ip'] = moi['rep_ip'], moi['mgmt_ip']
    for k, lib in (('disk', 'disque de la ressource de ce nœud'), ('disk_b', 'disque de la copie du nœud précédent')):
        d = str(c.get(k, ''))
        if not re.fullmatch(BYID, d) or not os.path.exists(d):
            raise PlanError(f'{lib} : chemin /dev/disk/by-id/ existant attendu')
        out[k] = d
    if os.path.realpath(out['disk']) == os.path.realpath(out['disk_b']):
        raise PlanError('les deux disques de données doivent être différents')
    out['port_drbd'] = int(c.get('port_drbd', 7789))
    out['port_ha'] = int(c.get('port_ha', 7795))
    if not 1024 <= out['port_drbd'] <= 65533 or not 1024 <= out['port_ha'] <= 65535:
        raise PlanError('ports : 1024 à 65535')
    if out['port_drbd'] <= out['port_ha'] <= out['port_drbd'] + 2:
        raise PlanError('port du démon : différent des 3 ports DRBD')
    out['vip'] = out['vips'][RES]       # nom DNS du cluster (jonction AD) → adresse A
    return out


def _setup_n3(params: dict, confirm: list[str], actor: str) -> dict:
    """Cluster à 3 nœuds : « creer » sur le premier nœud (nœud 1 de la liste, sa copie de A fait foi), « rejoindre »
    avec le jeton sur les deux autres (params['node'] : son nom, par défaut le nom d'hôte). Chaque nœud crée sa
    ressource (vide, il la sert tout de suite) et la copie de celle du nœud précédent (reçue de lui)."""
    m = params.get('mode')
    if m == 'rejoindre':
        j = lire_jeton(str(params.get('jeton', '')))
        base = dict(j, node=str(params.get('node') or socket.gethostname()), iface=params.get('iface'),
                    mgmt_iface=params.get('mgmt_iface'), disk=params.get('disk'), disk_b=params.get('disk_b'),
                    _jeton=True)
        key = j['key']
    else:
        base = dict(params, mode='n3', node=str(params.get('node') or socket.gethostname()))
        key = secrets.token_urlsafe(32)
    if base['node'] != socket.gethostname():
        raise PlanError(f'nom système de ce nœud ({socket.gethostname()}) différent de son nom dans le cluster '
                        f'({base["node"]}) : le renommer d\'abord (page Système)')
    moi = next((n for n in base.get('nodes') or [] if isinstance(n, dict) and n.get('name') == base['node']), None)
    if not moi:
        raise PlanError(f'{base["node"]} ne fait pas partie des trois nœuds du cluster')
    if m == 'creer' and (base.get('nodes') or [{}])[0].get('name') != base['node']:
        raise PlanError('le nœud qui crée le cluster est le nœud 1 de la liste')
    from . import network
    for cle, role, champ in (('vlan_mgmt', 'mgmt', 'mgmt_iface'), ('vlan', 'storage', 'iface')):
        v = params.get(cle)
        if not v:
            continue
        if not isinstance(v, dict):
            raise PlanError(f'{cle} : {{link, id, address}} attendu')
        base[champ] = network.vlan_ha(str(v.get('link', '')), v.get('id'), v.get('address') or None, role, actor)
    base['local_ip'] = str(moi.get('rep_ip', ''))
    base['_jeton'] = True       # l'adresse de réplication de ce nœud est fixée par la liste des nœuds
    _replication(params, base, actor)
    network.stockage_ha(str(base.get('iface') or ''), actor)
    base.pop('_jeton', None)
    c = _valider_n3(base)
    if c['mgmt_ip'] not in [str(ipaddress.ip_interface(a).ip) for a in _adresses(c['mgmt_iface'])]:
        raise PlanError(f'adresse de management {c["mgmt_ip"]} : absente de {c["mgmt_iface"]}')
    rs = ressources(c)
    if mode == 'rejoindre' and isinstance(j.get('copie'), int) and len(rs) == 1:
        est = estimation_lv([(_taille(x) or 0, _debut_donnees(x)) for x in _disques_res(c, RES)])
        if est < j['copie']:
            g = lambda x: f'{x / 2**30:.2f}'.replace('.', ',')    # noqa: E731
            raise PlanError(f'copie de ce nœud trop petite : {g(est)} Gio pour {g(j["copie"])} Gio sur '
                            f'{c["peer"]} (DRBD refuserait la connexion) ; ajouter un membre à cette tête (page '
                            'Agrégation) ou choisir un disque plus grand. Rien n\'a été effacé.')
    for r in rs:
        d = _rc(c, r)['disk']
        if d not in confirm:
            raise PlanError(f'confirmation requise (saisir le chemin du disque, il sera effacé) : {d}')
        _disque_libre(d)
    own = propre(c)
    log(f'haute disponibilité : création ({m}, 3 nœuds) du nœud {c["node"]} du cluster {c["cluster"]} par {actor} '
        f'— ressources {", ".join(rs)}, sert {own}')
    os.makedirs('/etc/kstore', exist_ok=True)
    write_atomic(KEY, key + '\n', 0o640)
    _chgrp_kstore(KEY)
    write_atomic(CONF, json.dumps(c, indent=1), 0o644)
    module_drbd()
    for r in rs:
        _creer_ressource(c, key, r)
    # sa propre ressource est neuve : ce nœud en fait la copie de référence et la sert ; la copie de celle du nœud
    # précédent arrive de lui (synchronisation initiale)
    remplacant = m == 'rejoindre' and j.get('remplace') == c['node']
    if remplacant:
        # remplaçant d'un nœud retiré : ses données sont servies par son voisin, qui les lui recopie entièrement
        # (métadonnées neuves → synchronisation complète) ; elles lui reviennent ensuite (retour au nœud préféré)
        _save_state(role='passive', maintenance=False, gen=0, auto=False)
        for r in rs:
            _save_res(r, role='passive', gen=0, auto=False)
    else:
        run(['drbdadm', 'primary', '--force', own])
        _save_state(role='active' if own == RES else 'passive', maintenance=False, gen=1, auto=False)
        for r in rs:
            _save_res(r, role='active' if r == own else 'passive', gen=1 if r == own else 0, auto=False)
        _vip(True, own)
    network.fw_refresh()
    run(['systemctl', 'enable', '--now', 'kstore-ha.service', 'kstore-drbd-arret.service'], check=False)
    res = {'node': c['node'], 'role': state()['role'], 'ressources': rs}
    if m == 'creer':
        res['jeton'] = jeton(c)
    return res


def _disques_res(c: dict, r: str) -> list[str]:
    """Disques du groupe local d'une ressource : le disque choisi, plus les LUN des membres d'un agrégat (kha)."""
    return [_rc(c, r)['disk']] + (list(c.get('disk_extra') or []) if r == RES else [])


def _creer_ressource(c: dict, key: str, r: str):
    """Disque(s) effacé(s) → groupe local « <r>-<cluster> » (LV drbd, tout le groupe) → ressource DRBD r montée.
    Agrégat : le LV est linéaire sur le disque local puis les LUN des membres (capacité = somme)."""
    ds, vg = _disques_res(c, r), _local_vg(c, r)
    for d in ds:
        run(['wipefs', '-a', d])
        run(['pvcreate', '-y', d])
    run(['vgcreate', '--addtag', 'kstore-ha', vg, *ds])
    run(['lvcreate', '-y', '-W', 'y', '-l', '100%FREE', '-n', 'drbd', vg])
    write_atomic(res_file(r), _res_text(c, key, r), 0o600)
    run(['drbdadm', 'create-md', '--force', r], input='yes\n')
    run(['drbdadm', 'up', r])
    lien_drbd(exiger=True, r=r)


def actif_actif(params: dict, confirm: list[str], actor: str) -> dict:
    """Cluster actif / passif existant → actif / actif, sans toucher à « kha » ni à ses données : 2e disque effacé,
    ressource « khb », adresse IP B, témoin. À faire sur les deux nœuds avec la même adresse IP B et le même témoin.
    Le nœud qui détient kha aujourd'hui devient son nœud préféré ; il initialise khb (copie de référence), que le
    second nœud reprend dès qu'il est à jour (retour automatique)."""
    c = conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    if multi(c):
        raise PlanError('cluster déjà en actif / actif' if mode(c) == 'aa' else 'cluster à 3 nœuds : chaque nœud est '
                        'déjà actif pour sa ressource')
    actif = state()['role'] == 'active'
    base = dict(c, mode='aa', disk_b=params.get('disk_b'), vip_b=params.get('vip_b'), temoin=params.get('temoin'),
                port_temoin=params.get('port_temoin', PORT_TEMOIN), pref_a=c['node'] if actif else c['peer'])
    n = _valider(base)
    for k in ('peer_host', 'mgmt_ip'):
        n[k] = c[k]
    if n['disk_b'] not in confirm:
        raise PlanError(f'confirmation requise (saisir le chemin du disque, il sera effacé) : {n["disk_b"]}')
    _disque_libre(n['disk_b'])
    key = (read(KEY, '') or '').strip()
    log(f'haute disponibilité : passage en actif / actif de {n["node"]} par {actor} — ressource B sur {n["disk_b"]}, '
        f'adresse IP B {n["vip_b"]}, témoin {n["temoin"]}:{n["port_temoin"]}')
    st = state()
    write_atomic(CONF, json.dumps(n, indent=1), 0o644)
    _save_res(RES, role=st['role'], gen=st['gen'], auto=st.get('auto', False))
    _creer_ressource(n, key, RES_B)
    if actif:
        run(['drbdadm', 'primary', '--force', RES_B])
        _save_res(RES_B, role='active', gen=1, auto=False)
        _vip(True, RES_B)
    else:
        _save_res(RES_B, role='passive', gen=0, auto=False)
    from . import network
    network.fw_refresh()
    run(['systemctl', 'restart', 'kstore-ha.service'], check=False)
    return status()


def reseau(params: dict, actor: str) -> dict:
    """Cluster déjà configuré : change, sur CE nœud, l'interface de management, l'interface de stockage (port ou VLAN
    créé par kstore), l'adresse IP du cluster et l'adresse de management du partenaire. La réplication et les données
    ne changent pas. Nœud qui porte l'IP du cluster : elle passe tout de suite sur la nouvelle interface. À refaire
    sur le partenaire (l'IP du cluster doit être la même des deux côtés : un écart est signalé par le démon)."""
    c = conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    if mode(c) == 'n3':
        return _reseau_n3(c, params, actor)
    base = dict(c)
    for k in ('mgmt_iface', 'iface', 'vip', 'prefix', 'peer_mgmt', 'peer_ip', 'local_ip') + (('vip_b', 'temoin', 'port_temoin')
                                                                                 if mode(c) == 'aa' else ()):
        if params.get(k) not in (None, ''):
            base[k] = params[k]
    from . import network
    # même interface de management : on garde son adresse si elle y est toujours ; sinon (adresse changée dans la
    # page Réseau, ex. passage sur un autre VLAN de management) on prend l'adresse actuelle de l'interface
    mgmt_ip = str(params.get('mgmt_ip') or '')
    if not mgmt_ip and base['mgmt_iface'] == c['mgmt_iface'] and c['mgmt_ip'] in [
            str(ipaddress.ip_interface(a).ip) for a in _adresses(c['mgmt_iface'])]:
        mgmt_ip = c['mgmt_ip']
    for cle, role, champ in (('vlan_mgmt', 'mgmt', 'mgmt_iface'), ('vlan', 'storage', 'iface')):
        v = params.get(cle)
        if not v:
            continue
        if not isinstance(v, dict):
            raise PlanError(f'{cle} : {{link, id, address}} attendu')
        base[champ] = network.vlan_ha(str(v.get('link', '')), v.get('id'), v.get('address') or None, role, actor)
        if role == 'mgmt':
            mgmt_ip = str(ipaddress.ip_interface(str(v['address'])).ip)
    _replication(params, base, actor)
    network.stockage_ha(str(base.get('iface') or ''), actor)
    if base['local_ip'] != c['local_ip'] and not _iface_de_ip(base['local_ip']):
        raise PlanError(f'adresse de réplication {base["local_ip"]} configurée sur aucune interface')
    n = _valider(base)
    n['peer_host'] = c['peer_host']
    n['mgmt_ip'] = mgmt_ip or _ip_de(n['mgmt_iface'])
    if n['mgmt_ip'] not in [str(ipaddress.ip_interface(a).ip) for a in _adresses(n['mgmt_iface'])]:
        raise PlanError(f'{n["mgmt_ip"]} n\'est pas une adresse de {n["mgmt_iface"]}')
    st = state()
    if mode(c) == 'aa':
        portait = {r for r in detenues() if not st['maintenance']}
    else:
        portait = {RES} if st['role'] == 'active' and not st['maintenance'] else set()
    for r in ressources(c):
        if _a_vip(c, r):
            run(['ip', 'addr', 'del', f'{_rc(c, r)["vip"]}/{c["prefix"]}', 'dev', c['iface']], check=False)
    write_atomic(CONF, json.dumps(n, indent=1), 0o644)
    for r in sorted(portait):
        _vip(True, r)
    if (n['local_ip'], n['peer_ip']) != (c['local_ip'], c['peer_ip']):
        # réplication déplacée : DRBD se reconnecte sur les nouvelles adresses (quand le partenaire a fait de même ;
        # entre-temps, chaque nœud continue de servir ce qu'il sert, la copie de l'autre prend du retard)
        key = (read(KEY, '') or '').strip()
        for r in ressources(n):
            write_atomic(res_file(r), _res_text(n, key, r), 0o600)
            run(['drbdadm', 'adjust', r], check=False)
    network.fw_refresh()
    # le démon lit la configuration au démarrage (adresses des deux chemins de surveillance)
    run(['systemctl', 'restart', 'kstore-ha.service'], check=False)
    log(f'haute disponibilité : réseau de {n["node"]} modifié par {actor} — réplication {c["local_ip"]} ↔ '
        f'{c["peer_ip"]} → {n["local_ip"]} ↔ {n["peer_ip"]}, management {c["mgmt_iface"]} → '
        f'{n["mgmt_iface"]}, stockage {c["iface"]} → {n["iface"]}, IP du cluster {c["vip"]}/{c["prefix"]} → '
        f'{n["vip"]}/{n["prefix"]}' + (f', IP B {c["vip_b"]} → {n["vip_b"]}, témoin {c["temoin"]} → {n["temoin"]}'
                                       if mode(c) == 'aa' else ''))
    return status()


def _reseau_n3(c: dict, params: dict, actor: str) -> dict:
    """3 nœuds : change sur CE nœud l'interface de management, l'interface de stockage (port ou VLAN), le préfixe et
    les adresses du stockage A / B / C. Les adresses de réplication et de management des nœuds sont celles de la
    création (liste commune aux 3 nœuds). À refaire sur les deux autres nœuds (écart signalé par le démon)."""
    if params.get('replication'):
        raise PlanError('3 nœuds : le réseau de réplication est fixé à la création du cluster')
    base = dict(c)
    for k in ('mgmt_iface', 'iface', 'prefix'):
        if params.get(k) not in (None, ''):
            base[k] = params[k]
    if isinstance(params.get('vips'), dict):
        base['vips'] = dict(c['vips'], **{r: v for r, v in params['vips'].items() if r in RES_N3 and v})
    from . import network
    for cle, role, champ in (('vlan_mgmt', 'mgmt', 'mgmt_iface'), ('vlan', 'storage', 'iface')):
        v = params.get(cle)
        if not v:
            continue
        if not isinstance(v, dict):
            raise PlanError(f'{cle} : {{link, id, address}} attendu')
        base[champ] = network.vlan_ha(str(v.get('link', '')), v.get('id'), v.get('address') or None, role, actor)
    n = _valider_n3(base)
    if n['mgmt_ip'] not in [str(ipaddress.ip_interface(a).ip) for a in _adresses(n['mgmt_iface'])]:
        raise PlanError(f'adresse de management {n["mgmt_ip"]} : absente de {n["mgmt_iface"]}')
    portait = detenues() if not state()['maintenance'] else set()
    for r in ressources(c):
        if _a_vip(c, r):
            run(['ip', 'addr', 'del', f'{_rc(c, r)["vip"]}/{c["prefix"]}', 'dev', c['iface']], check=False)
    write_atomic(CONF, json.dumps(n, indent=1), 0o644)
    for r in sorted(portait):
        _vip(True, r)
    network.fw_refresh()
    run(['systemctl', 'restart', 'kstore-ha.service'], check=False)
    log(f'haute disponibilité : réseau de {n["node"]} modifié par {actor} — management {c["mgmt_iface"]} → '
        f'{n["mgmt_iface"]}, stockage {c["iface"]} → {n["iface"]}, adresses du stockage '
        + ', '.join(f'{r} {c["vips"][r]} → {n["vips"][r]}' for r in RES_N3) + f' /{n["prefix"]}')
    return status()


def remplacer(params: dict, actor: str) -> dict:
    """Retire du cluster un nœud perdu (panne définitive) ou en maintenance et le remplace par une machine neuve
    (2026-12-20 : « une solution pour sortir un node du cluster et le replacer par un nouveau »).
    Méthode DRBD 8.4 (guide utilisateur, « Replacing a failed node ») : la ressource du survivant reçoit le nom et
    l'adresse du remplaçant (drbdadm adjust) ; le remplaçant crée des métadonnées neuves (create-md) et reçoit une
    synchronisation complète depuis le survivant, qui reste la copie de référence. À faire sur CHAQUE nœud restant
    (3 nœuds : les deux), puis rejoindre avec le jeton rendu ici sur la machine neuve.
    params : name (nom du remplaçant), host (nom système, 2 nœuds), rep_ip, mgmt_ip ; 3 nœuds : old (nœud remplacé)."""
    c = conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    nom = str(params.get('name', ''))
    if not re.fullmatch(NOM, nom):
        raise PlanError('nom du remplaçant : minuscules, chiffres, tirets (31 car. max)')
    ips = {}
    for k, lib in (('rep_ip', 'adresse de réplication'), ('mgmt_ip', 'adresse de management')):
        try:
            ips[k] = str(ipaddress.ip_address(str(params.get(k, ''))))
        except ValueError:
            raise PlanError(f'{lib} du remplaçant : adresse IP invalide') from None
    n = json.loads(json.dumps(c))
    if mode(c) == 'n3':
        old = str(params.get('old', ''))
        idx = next((i for i, x in enumerate(c['nodes']) if x['name'] == old), None)
        if idx is None or old == c['node']:
            raise PlanError('nœud à remplacer : un des deux autres nœuds du cluster')
        autres = [x for x in c['nodes'] if x['name'] != old]
        if nom in [x['name'] for x in autres]:
            raise PlanError(f'{nom} : déjà le nom d\'un nœud du cluster')
        if ips['rep_ip'] in [x['rep_ip'] for x in autres] + [x['mgmt_ip'] for x in autres] + list(c['vips'].values()) \
                or ips['mgmt_ip'] in [x['mgmt_ip'] for x in autres] + [x['rep_ip'] for x in autres] + list(c['vips'].values()):
            raise PlanError('adresses du remplaçant : déjà utilisées dans le cluster')
        n['nodes'][idx] = {'name': nom, 'rep_ip': ips['rep_ip'], 'mgmt_ip': ips['mgmt_ip']}
        touchees = [r for r in ressources(c) if old in (proprio(c, r), replique(c, r))]
        n['remplace'] = nom
    else:
        old = c['peer']
        host = str(params.get('host') or nom)
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}', host):
            raise PlanError('nom système (uname -n) du remplaçant invalide')
        if nom == c['node'] or ips['rep_ip'] in (c['local_ip'], c['vip']) or ips['mgmt_ip'] == c['mgmt_ip']:
            raise PlanError('nom ou adresses du remplaçant : déjà ceux de ce nœud')
        verif_replication(dict(c, peer_ip=ips['rep_ip']))
        n.update(peer=nom, peer_host=host, peer_ip=ips['rep_ip'], peer_mgmt=ips['mgmt_ip'], remplace=nom)
        touchees = ressources(c)
    # ce nœud doit servir lui-même les données qu'il partage avec le nœud remplacé : sa copie fait foi
    st = state()
    if st.get('maintenance'):
        raise PlanError('ce nœud est en maintenance : le sortir de maintenance avant de remplacer l\'autre')
    if mode(c) == 'ap':
        if st['role'] != 'active':
            raise PlanError(f'ce nœud ne sert pas les données : le rendre actif (bouton Forcer si {old} est perdu)')
    else:
        for r in touchees:
            d = drbd(r)
            if (d.get('disk') or '').split('/')[0] != 'UpToDate':
                raise PlanError(f'copie {r} de ce nœud pas à jour ({d.get("disk") or "?"}) : elle ne peut pas servir '
                                'de référence au remplaçant')
    key = (read(KEY, '') or '').strip()
    write_atomic(CONF, json.dumps(n, indent=1), 0o644)
    for r in touchees:
        run(['drbdadm', 'disconnect', r], check=False)
        write_atomic(res_file(r), _res_text(n, key, r), 0o600)
        run(['drbdadm', 'adjust', r], check=False)
    from . import network
    network.fw_refresh()
    run(['systemctl', 'restart', 'kstore-ha.service'], check=False)
    log(f'haute disponibilité : {old} retiré du cluster {c["cluster"]} par {actor}, remplacé par {nom} '
        f'(réplication {ips["rep_ip"]}, management {ips["mgmt_ip"]}) — ressources {", ".join(touchees)}')
    return {'jeton': jeton(n), 'remplace': old, 'par': nom, 'ressources': touchees}


def _adresses(iface: str) -> list[str]:
    """Adresses IPv4 (avec préfixe) d'une interface, hors IP flottante."""
    p = run(['ip', '-j', '-4', 'addr', 'show', 'dev', iface], check=False, quiet=True)
    try:
        return [f"{a['local']}/{a['prefixlen']}" for i in json.loads(p.stdout or '[]') for a in i.get('addr_info', [])
                if not str(a.get('label', '')).endswith((':ha', ':hb', ':hc'))]
    except (ValueError, KeyError):
        return []


def _reseau_mgmt(c: dict) -> str:
    """Réseau (CIDR) de l'adresse de management, pour le schéma (« 10.0.0.0/24 »)."""
    for a in _adresses(c.get('mgmt_iface') or '') or _conf_adresses(c.get('mgmt_iface') or ''):
        n = ipaddress.ip_interface(a)
        if str(n.ip) == c.get('mgmt_ip'):
            return str(n.network)
    return ''


def _reseau_rep(c: dict, rep: str) -> str:
    """Réseau (CIDR) de l'adresse de réplication de ce nœud, pour le schéma."""
    for a in _adresses(rep) or _conf_adresses(rep):
        n = ipaddress.ip_interface(a)
        if str(n.ip) == c.get('local_ip'):
            return str(n.network)
    return ''


ATTENTE_DHCP = 30      # s : bail DHCP repris après un « netplan apply » (bug 1)


def _ip_de(iface: str, attente: float = ATTENTE_DHCP) -> str:
    """Première adresse IPv4 de l'interface (hors adresses du cluster). Management en DHCP (bug 1, 2026-12-23) :
    un « netplan apply » (VLAN, réseau de réplication créés juste avant) fait redemander le bail à systemd-networkd ;
    l'adresse disparaît quelques secondes. On l'attend (attente s) au lieu de refuser tout de suite."""
    fin = time.monotonic() + attente
    while True:
        a = _adresses(iface)
        if a:
            return str(ipaddress.ip_interface(a[0]).ip)
        if time.monotonic() >= fin:
            raise PlanError(f'aucune adresse IPv4 sur {iface}')
        time.sleep(0.5)


def _chgrp_kstore(path: str):
    import grp
    try:
        os.chown(path, 0, grp.getgrnam('kstore').gr_gid)
    except KeyError:
        pass


def _disque_libre(byid: str):
    dev = os.path.realpath(byid)
    for p in glob.glob('/sys/block/*/holders/*') + glob.glob('/sys/block/*/*/holders/*'):
        if f'/{os.path.basename(dev)}/' in p:
            raise PlanError(f'{byid} est utilisé ({os.path.basename(p)})')
    if run(['findmnt', '-S', dev], check=False, quiet=True).returncode == 0:
        raise PlanError(f'{byid} est monté')
    root = run(['findmnt', '-n', '-o', 'SOURCE', '/'], check=False, quiet=True).stdout.strip()
    if root and os.path.basename(dev) in os.path.realpath(root):
        raise PlanError(f'{byid} porte le système')


# --------------------------------------------------------------------------------------------- témoin (aa)
def temoin_conf() -> dict | None:
    raw = read(WITNESS_CONF)
    return json.loads(raw) if raw else None


def temoin_setup(params: dict, actor: str) -> dict:
    """Ce nœud kstore devient (aussi) le témoin d'un cluster actif / actif : clé et noms des nœuds lus dans le jeton
    d'appairage du cluster. Le service kstore-witness répond aux deux nœuds (UDP signé, port_temoin). Un témoin peut
    servir plusieurs clusters ; il ne peut pas être un nœud du cluster qu'il départage."""
    j = lire_jeton(str(params.get('jeton', '')))
    if (j.get('mode') or 'ap') != 'aa':
        raise PlanError('jeton d\'un cluster ' + ('à 3 nœuds (sans témoin : les 3 nœuds font la majorité)'
                                                  if j.get('mode') == 'n3' else 'actif / passif')
                        + ' : le témoin ne sert qu\'aux clusters actif / actif')
    c = conf()
    if c and c['cluster'] == j['cluster']:
        raise PlanError('ce nœud fait partie du cluster : le témoin doit être une 3e machine')
    for k in ('cluster', 'node', 'peer'):
        if not re.fullmatch(NOM, str(j.get(k, ''))):
            raise PlanError(f'jeton : {k} invalide')
    port = int(j.get('port_temoin') or PORT_TEMOIN)
    w = temoin_conf() or {'port': port, 'clusters': {}}
    if w['port'] != port:
        raise PlanError(f'ce témoin écoute déjà sur le port {w["port"]} (jeton : {port})')
    w['clusters'][j['cluster']] = {'key': j['key'], 'nodes': sorted([j['node'], j['peer']])}
    os.makedirs('/etc/kstore', exist_ok=True)
    write_atomic(WITNESS_CONF, json.dumps(w, indent=1), 0o640)
    _chgrp_kstore(WITNESS_CONF)
    log(f'haute disponibilité : témoin du cluster {j["cluster"]} ({j["node"]}, {j["peer"]}) configuré par {actor}, '
        f'port UDP {port}')
    from . import network
    network.fw_refresh()
    run(['systemctl', 'enable', 'kstore-witness.service'], check=False)
    run(['systemctl', 'restart', 'kstore-witness.service'], check=False)
    return {'temoin': temoin_status()}


def temoin_retirer(cluster: str, actor: str) -> dict:
    w = temoin_conf()
    if not w or cluster not in w['clusters']:
        raise PlanError(f'ce nœud n\'est pas le témoin du cluster {cluster}')
    del w['clusters'][cluster]
    log(f'haute disponibilité : témoin du cluster {cluster} retiré par {actor}')
    if w['clusters']:
        write_atomic(WITNESS_CONF, json.dumps(w, indent=1), 0o640)
        _chgrp_kstore(WITNESS_CONF)
        run(['systemctl', 'restart', 'kstore-witness.service'], check=False)
    else:
        os.unlink(WITNESS_CONF)
        run(['systemctl', 'disable', '--now', 'kstore-witness.service'], check=False)
    from . import network
    network.fw_refresh()
    return {'temoin': temoin_status()}


def temoin_status() -> dict | None:
    """Témoin configuré ici : clusters, nœuds et dernier contact de chacun (fichier tenu par kstore-witness)."""
    w = temoin_conf()
    if not w:
        return None
    try:
        vu = json.loads(read(WITNESS_ETAT, 'null') or 'null') or {}
    except ValueError:
        vu = {}
    actif = run(['systemctl', 'is-active', 'kstore-witness.service'], check=False, quiet=True).stdout.strip()
    maintenant = time.time()
    return {'port': w['port'], 'service': actif, 'depuis': vu.get('depuis'),
            'clusters': {n: {'nodes': {x: (round(maintenant - vu['vus'][n][x]['t'], 1) if x in (vu.get('vus') or {}).get(n, {}) else None)
                                       for x in d['nodes']},
                             'adresses': {x: (vu.get('vus') or {}).get(n, {}).get(x, {}).get('ip') for x in d['nodes']}}
                         for n, d in w['clusters'].items()}}


def jeton_actuel() -> str:
    c = conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    return jeton(c)


# --------------------------------------------------------------------------------------------- relevé
def drbd(r: str = RES) -> dict:
    """État d'une ressource : connexion, rôles, disques, resynchronisation (/proc/drbd, DRBD 8.4)."""
    txt = read('/proc/drbd', '') or ''
    mn = MINORS[r]
    m = re.search(rf'^\s*{mn}: cs:(\S+) ro:(\S+)/(\S+) ds:(\S+)/(\S+)', txt, re.M)
    if not m:
        return {'up': False}
    out = {'up': True, 'cs': m[1], 'role': m[2], 'peer_role': m[3], 'disk': m[4], 'peer_disk': m[5]}
    bloc = re.split(r'\n\s*\d+: cs:', txt[m.end():])[0]
    s = re.search(r'sync\'ed:\s*([\d.]+)%', bloc)
    if s:
        out['sync'] = float(s[1])
    s = re.search(r'finish: (\S+)', bloc)
    if s:
        out['finish'] = s[1]
    s = re.search(r'oos:(\d+)', bloc)
    if s:
        out['oos_kib'] = int(s[1])
    return out


def status() -> dict:
    c = conf()
    if not c:
        from . import engine
        try:
            loc = stockage_local(engine.applied())
        except Exception:
            loc = []
        # bug 12 : stockage local affiché par la page avant l'assistant (création et ajout refusés tant qu'il existe)
        return {'enabled': False, 'temoin': temoin_status(), 'stockage_local': loc}
    st = state()
    if mode(c) == 'n3':
        return _status_n3(c, st)
    vip = _a_vip(c)
    rep = _iface_de_ip(c['local_ip']) or _conf_iface(c['local_ip'])
    return {'enabled': True, 'cluster': c['cluster'], 'node': c['node'], 'peer': c['peer'], 'role': st['role'],
            'maintenance': st['maintenance'], 'gen': st['gen'], 'auto': st.get('auto', False), 'since': st.get('since'),
            'was_active': st.get('was_active', False),
            'drbd': drbd(), 'vip': f'{c["vip"]}/{c["prefix"]}', 'vip_here': vip, 'iface': c['iface'], 'mgmt_iface': c['mgmt_iface'],
            'local_ip': c['local_ip'], 'peer_ip': c['peer_ip'], 'peer_mgmt': c['peer_mgmt'], 'mgmt_ip': c['mgmt_ip'],
            'disk': c['disk'], 'port_drbd': c['port_drbd'], 'port_ha': c['port_ha'], 'vgs': sorted(ha_vgs()),
            # agrégation : LUN des membres dans le groupe local de « kha », et tous connectés (None sans agrégat)
            'disk_extra': list(c.get('disk_extra') or []), 'agregat_ok': _agregat_ok(c),
            'state_hash': state_hash(), 'tls_sha256': _tls_empreinte(),
            # pour le schéma de la page HA (adresse de stockage du nœud, carte de réplication) — 2026-12-20
            'st_ip': (_adresses(c['iface']) or _conf_adresses(c['iface']) or [''])[0], 'rep_iface': rep,
            'rep_membres': next((list(e.get('interfaces') or []) for e in _conf_reseau() if e.get('name') == rep), []),
            'mgmt_net': _reseau_mgmt(c),
            # état des liens (câble branché, interface montée) : liens coupés en rouge sur le schéma (2026-12-20)
            'liens': {'mgmt': _lien(c['mgmt_iface']), 'st': _lien(c['iface']), 'rep': _lien(rep)},
            # toutes les interfaces par rôle (page Réseau) : une 2e carte de réplication, de stockage ou de management
            # apparaît sur le schéma (2026-12-20)
            'roles': _roles(), 'mode': mode(c), **_maint_status(st), **(_status_aa(c, st) if mode(c) == 'aa' else {}),
            # clients connectés à l'adresse du cluster (actif / passif) : accusés « tickle » du pair qui la reprendrait
            **({'conns': connexions(c, RES)} if mode(c) != 'aa' and vip else {})}


_CONNS: dict[str, tuple[float, list]] = {}


def connexions(c: dict, r: str) -> list[list]:
    """Clients TCP connectés à l'adresse de r (NFS, SMB, iSCSI, NVMe/TCP) : [[ip, port client, port serveur]],
    relevés au plus toutes les 5 s. Envoyés au pair dans les battements : s'il reprend l'adresse après une panne, il
    leur envoie un accusé « tickle » (kstore.tickle) pour qu'ils se reconnectent sans attendre leur retransmission TCP.
    Instance NFS de la ressource (actif / actif) : ses connexions sont dans son espace de noms réseau."""
    from .. import nfsinst, tickle
    t, v = _CONNS.get(r, (0.0, []))
    if time.time() - t < 5:
        return v
    vip = _rc(c, r)['vip']
    p = run(['ss', '-Htn', 'state', 'established'], check=False, quiet=True)
    v = tickle.lire_ss(p.stdout or '', vip)
    if multi(c) and nfsinst.pid(r):
        try:
            q = nfsinst.dans(r, ['ss', '-Htn', 'state', 'established'], check=False)
            v += [x for x in tickle.lire_ss(q.stdout or '') if x not in v]
        except (OSError, RuntimeError):
            pass
    v = v[:tickle.MAX]
    _CONNS[r] = (time.time(), v)
    return v


def _chatouiller(r: str, conns) -> None:
    """Adresse de r posée ici : accusés « tickle » aux clients que le pair servait (bascule sur panne)."""
    from .. import tickle
    if not conns:
        return
    vip = _rc(conf(), r)['vip']
    try:
        n = tickle.envoyer(vip, conns)
        m = (f'haute disponibilité : {len(tickle.valides(conns))} client(s) de {r} relancé(s) (accusés tickle, '
             f'{n} segments)')
    except OSError as e:
        m = f'haute disponibilité : accusés tickle de {r} non envoyés : {e}'
    log(m)
    import syslog
    syslog.syslog(syslog.LOG_NOTICE, m)      # trace dans le journal (les messages log() vont à l'appelant)


VOLONTAIRE = '/run/kstore-ha/volontaire'   # écrit par le démon kstore-ha : dernière opération HA demandée vue


def volontaire_t() -> float:
    """Heure (epoch) à laquelle le démon kstore-ha a vu pour la dernière fois une opération demandée en cours
    (maintenance, bascule « Basculer vers », arrêt / reprise du cluster, ici ou sur un autre nœud) ; 0 sinon. Lu par
    les alertes : une bascule voulue n'envoie pas d'e-mail « Bascule HA » (V13)."""
    try:
        return float(json.loads(read(VOLONTAIRE, '{}') or '{}').get('t') or 0)
    except (ValueError, TypeError, AttributeError):
        return 0.0


def _maint_status(st: dict) -> dict:
    """Maintenance « coupée » (demande du 2026-12-24) : réplication DRBD et lien HA de CE nœud coupés
    volontairement ; nœuds du cluster vus en maintenance coupée par ce nœud (aucune décision sur eux, aucune alerte).
    Point d'accroche des alertes (lot B) : ne pas signaler « réplication déconnectée » quand coupe_repl est vrai ici
    ou quand pairs_coupes n'est pas vide."""
    return {'coupe_repl': bool(st.get('coupe_repl')), 'coupe_lien': bool(st.get('coupe_lien')),
            'pairs_coupes': list(st.get('pairs_coupes') or []), 'arret': bool(st.get('arret')),
            'gen_entree': st.get('gen_entree') or {}, 'volontaire_t': volontaire_t()}


def _agregat_ok(c: dict) -> bool | None:
    if not c.get('disk_extra'):
        return None
    from . import agregat
    return agregat.membres_ok()


def commandes_agrandissement(vg: str, byid: str) -> list[list[str]]:
    """LUN d'un nouveau membre ajoutée au groupe local de « kha » : PV, groupe étendu, LV « drbd » sur toute la place."""
    return [['wipefs', '-a', byid], ['pvcreate', '-y', byid], ['vgextend', vg, byid],
            ['lvextend', '-l', '+100%FREE', f'{vg}/drbd']]


def estimation_lv(disques: list[tuple[int, int]], etendue: int = 4 * 2**20) -> int:
    """Taille du LV drbd que pvcreate + vgcreate + lvcreate -l 100%FREE donneront sur ces disques, chacun donné par
    (taille, début des données) : étendues de 4 Mio (réglage LVM par défaut). Banc lot L (2026-12-24) : un second
    nœud plus petit que le premier effaçait son disque puis DRBD refusait la connexion en boucle (« The peer's disk
    size is too small »)."""
    return sum(max(0, (t - debut) // etendue) * etendue for t, debut in disques)


def _debut_donnees(dev: str) -> int:
    """Début des données d'un PV créé par pvcreate : aligné sur optimal_io_size du périphérique s'il est donné, 1 Mio
    sinon (data_alignment_detection de lvm.conf ; LUN LIO : 32 Mio, relevé au banc : pe_start 33550336)."""
    nom = os.path.basename(os.path.realpath(dev))
    try:
        opt = int((read(f'/sys/class/block/{nom}/queue/optimal_io_size', '0') or '0').strip())
    except ValueError:
        opt = 0
    return max(2**20, opt)


def _taille_apres(dev: str, avant: int | None, delai: float = 10.0) -> int | None:
    """Taille du périphérique DRBD après « drbdadm resize » : la commande rend la main avant que le noyau publie la
    nouvelle taille (banc lot L, 2026-12-24 : bouton « Agrandir le disque répliqué » affichant « 20,0 Gio → 20,0 Gio »
    alors que DRBD passait à 39 Gio). Attend au plus `delai` secondes un changement ; sinon la taille du moment
    (la copie du pair, plus petite, peut borner l'agrandissement)."""
    fin = time.time() + delai
    t = _taille(dev)
    while t == avant and time.time() < fin:
        time.sleep(0.25)
        t = _taille(dev)
    return t


def _taille(dev: str) -> int | None:
    """Taille d'un périphérique bloc, lue dans /sys (un périphérique DRBD Secondary ne s'ouvre pas : blockdev échoue)."""
    try:
        with open(f'/sys/class/block/{os.path.basename(os.path.realpath(dev))}/size') as fh:
            return int(fh.read().strip()) * 512
    except (OSError, ValueError):
        return None


def agrandir_agregat(byid: str, actor: str = '?') -> dict:
    """Agrégat déjà en HA (actif / passif) : la LUN d'un nouveau membre agrandit la copie locale de « kha » à chaud,
    suivant le guide DRBD 8.4 / 9, « Growing on-line » : disques de support gérés par LVM, ressource « Connected »,
    disques agrandis sur les deux nœuds, un seul Primary, puis « drbdadm resize » sur un nœud (synchronisation de la
    nouvelle zone du Primary vers le Secondary). DRBD prend la plus petite des deux copies : tant que l'autre tête n'a
    pas grandi, la taille ne change pas ; le « resize » fait par la seconde tête agrandit le disque répliqué. Sur le
    nœud actif, le PV posé sur la ressource est ensuite agrandi (pvresize) : la place apparaît dans son groupe."""
    c = conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    if mode(c) != 'ap':
        raise PlanError('agrégat : haute disponibilité actif / passif seulement')
    if byid in (c.get('disk_extra') or []) or os.path.realpath(byid) == os.path.realpath(c['disk']):
        raise PlanError('LUN déjà dans le disque répliqué')
    d = drbd()
    if d.get('disk') != 'UpToDate':
        raise PlanError(f'copie locale {d.get("disk")} : agrandissement refusé tant qu\'elle n\'est pas à jour')
    vg = _local_vg(c)
    lv = f'/dev/{vg}/drbd'
    avant_lv = _taille(lv)
    log(f'haute disponibilité : agrandissement de la copie locale de {RES} par {byid} ({actor})')
    faits = []
    try:
        for argv in commandes_agrandissement(vg, byid):
            run(argv)
            faits.append(argv[0])
    except Exception:
        if 'vgextend' in faits and 'lvextend' not in faits:
            run(['vgreduce', vg, byid], check=False)
        if 'pvcreate' in faits and 'lvextend' not in faits:
            run(['pvremove', '-y', byid], check=False)
        raise
    c['disk_extra'] = list(c.get('disk_extra') or []) + [byid]
    write_atomic(CONF, json.dumps(c, indent=1), 0o644)
    dev = f'/dev/drbd/by-res/{RES}/0'
    out = {'lv_avant': avant_lv, 'lv_apres': _taille(lv), 'drbd_avant': _taille(dev), 'resize': False,
           'pvresize': False}
    # la LUN porte désormais une partie du LV « drbd » : une erreur après ce point ne doit plus faire retirer le membre
    # (agregat.membre_ajouter ferme la session en cas d'exception) ; elle est rendue dans le résultat
    try:
        d = drbd()
        out['cs'] = d.get('cs')
        if d.get('cs') == 'Connected':
            run(['drbdadm', 'resize', RES])
            out['resize'] = True
        else:
            log(f'haute disponibilité : réplication {d.get("cs")} : « drbdadm resize » à refaire une fois reconnectée '
                '(bouton « Agrandir le disque répliqué » de la page Agrégation)')
        out['drbd_apres'] = _taille_apres(dev, out['drbd_avant']) if out['resize'] else _taille(dev)
        if drbd().get('role') == 'Primary' and (out['drbd_apres'] or 0) > (out['drbd_avant'] or 0):
            run(['pvresize', os.path.realpath(dev)])
            out['pvresize'] = True
    except Exception as e:
        out['erreur'] = str(e)
        log(f'haute disponibilité : agrandissement : {e}')
    out['role'] = drbd().get('role')
    return out


def redimensionner(actor: str = '?') -> dict:
    """« drbdadm resize kha » seul (les deux copies déjà agrandies, réplication reconnectée), puis pvresize sur l'actif."""
    c = conf()
    if not c or mode(c) != 'ap':
        raise PlanError('haute disponibilité actif / passif non configurée')
    d = drbd()
    if d.get('cs') != 'Connected':
        raise PlanError(f'réplication {d.get("cs")} : « Connected » exigé pour agrandir à chaud')
    dev = f'/dev/drbd/by-res/{RES}/0'
    avant = _taille(dev)
    log(f'haute disponibilité : redimensionnement de {RES} par {actor}')
    run(['drbdadm', 'resize', RES])
    apres = _taille_apres(dev, avant)
    pv = False
    if drbd().get('role') == 'Primary':
        run(['pvresize', os.path.realpath(dev)])
        pv = True
    return {'drbd_avant': avant, 'drbd_apres': apres, 'pvresize': pv, 'role': drbd().get('role')}


def attacher(actor: str = '?') -> dict:
    """Agrégat : la copie locale de « kha » a été détachée (I/O en échec d'un membre perdu, on-io-error detach) ;
    une fois tous les membres revenus, le disque est rattaché et DRBD resynchronise les blocs modifiés depuis le pair.
    Sans effet si la copie n'est pas « Diskless » ; refusé tant qu'un membre manque."""
    c = conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    d = drbd()
    if d.get('disk') != 'Diskless':
        return {'attached': False, 'disk': d.get('disk')}
    if c.get('disk_extra') and not _agregat_ok(c):
        raise PlanError('membre d\'agrégat encore injoignable : rattachement impossible')
    log(f'haute disponibilité : copie locale rattachée par {actor}')
    run(['vgchange', '-ay', _local_vg(c)], check=False)
    run(['drbdadm', 'attach', RES])
    return {'attached': True, 'disk': drbd().get('disk')}


def _status_n3(c: dict, st: dict) -> dict:
    """3 nœuds : ce nœud (raccordement, rôles) et ses deux ressources ; les deux autres nœuds sont vus par le démon."""
    rep = _iface_de_ip(c['local_ip']) or _conf_iface(c['local_ip'])
    own = propre(c)
    out = {'enabled': True, 'mode': 'n3', 'cluster': c['cluster'], 'node': c['node'], 'nodes': c['nodes'],
           'peer': None, 'role': st['role'], 'maintenance': st['maintenance'], 'gen': st['gen'],
           'auto': st.get('auto', False), 'since': st.get('since'), 'was_active': st.get('was_active', False),
           'drbd': drbd(own), 'vip': f'{c["vips"][own]}/{c["prefix"]}', 'vip_here': _a_vip(c, own),
           'vips': {r: f'{v}/{c["prefix"]}' for r, v in c['vips'].items()}, 'propre': own,
           'iface': c['iface'], 'mgmt_iface': c['mgmt_iface'], 'local_ip': c['local_ip'], 'mgmt_ip': c['mgmt_ip'],
           'disk': c['disk'], 'disk_b': c['disk_b'], 'port_drbd': c['port_drbd'], 'port_ha': c['port_ha'],
           'vgs': sorted(ha_vgs()), 'state_hash': state_hash(), 'tls_sha256': _tls_empreinte(),
           'st_ip': (_adresses(c['iface']) or _conf_adresses(c['iface']) or [''])[0], 'rep_iface': rep,
           'rep_membres': next((list(e.get('interfaces') or []) for e in _conf_reseau() if e.get('name') == rep), []),
           'mgmt_net': _reseau_mgmt(c), 'rep_net': _reseau_rep(c, rep),
           'liens': {'mgmt': _lien(c['mgmt_iface']), 'st': _lien(c['iface']), 'rep': _lien(rep)}, 'roles': _roles(),
           **_maint_status(st)}
    rs = {}
    for r in ressources(c):
        x = res_state(r)
        d = drbd(r)
        rs[r] = {'role': 'active' if d.get('role') == 'Primary' else 'passive', 'auto': x.get('auto', False),
                 'gen': x.get('gen', 0), 'since': x.get('since'), 'pref': proprio(c, r), 'drbd': d,
                 'partenaire': partenaire(c, r), 'tiers': tiers(c, r),
                 'vip': f'{_rc(c, r)["vip"]}/{c["prefix"]}', 'vip_here': _a_vip(c, r), 'port_drbd': _rc(c, r)['port'],
                 'disk': _rc(c, r)['disk'], 'vgs': sorted(ha_vgs(r)) if d.get('role') == 'Primary' else [],
                 'incomplete': r in INCOMPLETES,
                 'conns': connexions(c, r) if d.get('role') == 'Primary' and _a_vip(c, r) else []}
    out['ressources'] = rs
    return out


def _status_aa(c: dict, st: dict) -> dict:
    """Actif / actif : chaque ressource (rôle ici, nœud préféré, DRBD, adresse IP, groupes) et le témoin."""
    out = {}
    for r in ressources(c):
        rs = res_state(r)
        d = drbd(r)
        out[r] = {'role': 'active' if d.get('role') == 'Primary' else 'passive', 'auto': rs.get('auto', False),
                  'gen': rs.get('gen', 0), 'since': rs.get('since'), 'pref': pref(c, r), 'drbd': d,
                  'vip': f'{_rc(c, r)["vip"]}/{c["prefix"]}', 'vip_here': _a_vip(c, r), 'port_drbd': _rc(c, r)['port'],
                  'disk': _rc(c, r)['disk'], 'vgs': sorted(ha_vgs(r)) if d.get('role') == 'Primary' else [],
                  'incomplete': r in INCOMPLETES,
                 'conns': connexions(c, r) if d.get('role') == 'Primary' and _a_vip(c, r) else []}
    return {'ressources': out, 'temoin': c['temoin'], 'port_temoin': c['port_temoin'], 'vip_b': f'{c["vip_b"]}/{c["prefix"]}'}


def _lien(iface: str) -> bool:
    """Interface montée avec porteuse (câble branché, port actif côté switch ou hyperviseur)."""
    if not iface:
        return False
    try:
        with open(f'/sys/class/net/{iface}/operstate') as f:
            etat = f.read().strip()
        with open(f'/sys/class/net/{iface}/carrier') as f:
            porteuse = f.read().strip() == '1'
    except OSError:
        return False
    return porteuse and etat in ('up', 'unknown')


def _conf_reseau() -> list[dict]:
    """Interfaces de la configuration réseau enregistrée par kstore (adresses connues même lien coupé)."""
    from . import network
    try:
        cfg = json.loads(read(network.NET_CONFIG, 'null') or 'null') or {}
    except ValueError:
        return []
    return [e for k in ('ethernets', 'bonds', 'bridges', 'vlans') for e in cfg.get(k) or []]


def _roles() -> dict:
    """Interfaces par rôle (mgmt, storage, replication) de la configuration réseau : nom, adresse, lien."""
    out = {}
    for e in _conf_reseau():
        r, nom = e.get('role'), e.get('name')
        if r in ('mgmt', 'storage', 'replication') and nom:
            adr = (_adresses(nom) or list(e.get('addresses') or []) or [''])[0]
            x = {'iface': nom, 'ip': adr.split('/')[0], 'up': _lien(nom)}
            if e.get('interfaces'):       # bond : ses ports et leur lien (un câble coupé sur deux reste en service)
                x['membres'] = [{'iface': m, 'up': _lien(m)} for m in e['interfaces']]
            out.setdefault(r, []).append(x)
    return out


def _conf_adresses(iface: str) -> list[str]:
    return next((list(e.get('addresses') or []) for e in _conf_reseau() if e.get('name') == iface), [])


def _conf_iface(ip: str) -> str:
    return next((e.get('name', '') for e in _conf_reseau() for a in e.get('addresses') or [] if a.split('/')[0] == ip), '')


def _iface_de_ip(ip: str) -> str:
    """Interface qui porte l'adresse ip (carte de réplication), '' si aucune."""
    p = run(['ip', '-j', '-4', 'addr', 'show'], check=False, quiet=True)
    try:
        return next((i['ifname'] for i in json.loads(p.stdout or '[]') for a in i.get('addr_info', [])
                     if a.get('local') == ip), '')
    except (ValueError, KeyError):
        return ''


def _a_vip(c: dict, r: str = RES) -> bool:
    p = run(['ip', '-j', 'addr', 'show', 'dev', c['iface']], check=False, quiet=True)
    vip = _rc(c, r)['vip']
    try:
        return any(a.get('local') == vip for i in json.loads(p.stdout) for a in i.get('addr_info', []))
    except ValueError:
        return False


def bloquer_reponses(r: str):
    """Nœud isolé (kstore.fence) : rejette tout paquet émis depuis l'adresse IP de r, connexions établies comprises."""
    vip, t = _rc(conf(), r)['vip'], f'kstore-fence-{r}'
    run(['nft', '-f', '-'], input=f'table inet {t} {{\n chain out {{ type filter hook output priority -10; '
                                  f'ip saddr {vip} drop; }}\n}}\n', check=False)


def isole_bloque(r: str) -> bool:
    return run(['nft', 'list', 'table', 'inet', f'kstore-fence-{r}'], check=False, quiet=True).returncode == 0


def debloquer(r: str):
    run(['nft', 'delete', 'table', 'inet', f'kstore-fence-{r}'], check=False, quiet=True)


def _vip(on: bool, r: str = RES):
    c = conf()
    here = _a_vip(c, r)
    rc = _rc(c, r)
    if on and not here:
        # étiquette « <iface>:ha » (« :hb » pour l'adresse B ; 15 caractères au plus, limite du noyau) : distingue
        # l'IP flottante des adresses du nœud
        lab = ['label', f'{c["iface"]}:{rc["lab"]}'] if len(c['iface']) <= 12 else []
        run(['ip', 'addr', 'add', f'{rc["vip"]}/{c["prefix"]}', 'dev', c['iface']] + lab)
        # ARP gratuit : les clients et commutateurs apprennent la nouvelle adresse MAC tout de suite. Un seul ici (trois
        # coûtaient 2 s à la promotion, mesuré au banc lot L le 2026-12-24) ; deux autres suivent la relance des
        # connexions clientes (promote), puis l'annonce périodique du démon (toutes les 10 s)
        run(['arping', '-U', '-c', '1', '-I', c['iface'], rc['vip']], check=False, timeout=15)
    elif not on and here:
        run(['ip', 'addr', 'del', f'{rc["vip"]}/{c["prefix"]}', 'dev', c['iface']], check=False)


# --------------------------------------------------------------------------------------------- copie de l'état
def _bundle() -> dict:
    from . import block, engine
    sec = {}
    if os.path.isdir(block.SECRETS):
        for f in sorted(os.listdir(block.SECRETS)):
            sec[f] = read(os.path.join(block.SECRETS, f)) or ''
    passdb = None
    if os.path.exists(PASSDB):
        with open(PASSDB, 'rb') as fh:
            passdb = base64.b64encode(fh.read()).decode()
    from . import identity, shares
    ad = None
    d = shares.directory()
    if d.get('mode') == 'ad' and d.get('ha') and os.path.exists(identity.ODJ):
        # jonction AD du cluster : même compte machine sur le pair (blob de jonction hors ligne, secret machine)
        ad = {'directory': d, 'odj': read(identity.ODJ) or ''}
    from . import alertes
    # alertes par e-mail : clé machine et secrets chiffrés (mot de passe SMTP, jeton OAuth) identiques sur le pair
    b = {'applied': read(engine.APPLIED) or '', 'secrets': sec, 'passdb': passdb, 'ad': ad,
         'alertes': alertes.bundle()}
    from . import repl
    r = repl.bundle()
    if r:
        # réplication (V1, 1.7.1) : clé SSH de la source, cibles appairées, clé d'hôte et sources de la réception ;
        # le nœud qui reprend un volume (ou la réception) continue les réplications sans nouvel appairage
        b['repl'] = r
    from . import system
    if os.path.exists(system.INTEGRATION):
        # intégration vCenter (origines autorisées en cadre) : clé absente tant qu'elle n'a jamais été réglée (même
        # empreinte que les versions précédentes, comme les réglages DRBD)
        b['vsphere'] = system.integration_lire() or {'origines': []}
    if os.path.exists(DRBD_REGLAGES):
        # réglages DRBD communs au cluster ; clé absente tant qu'ils n'ont jamais été modifiés (même empreinte que les
        # versions précédentes : pas de recopie en boucle pendant une mise à jour nœud par nœud)
        b['drbd'] = drbd_reglages()
    return b


def state_hash() -> str:
    return hashlib.sha256(json.dumps(_bundle(), sort_keys=True).encode()).hexdigest()


def export_state() -> dict:
    if state()['role'] != 'active':
        raise PlanError('seul le nœud actif exporte l\'état')
    b = dict(_bundle(), hash=state_hash())
    # certificat de l'interface (hors empreinte de l'état : son changement est annoncé à part, champ « tls » du
    # battement de kstore-ha, pour qu'un pair d'une version précédente ne recopie pas l'état en boucle)
    try:
        from . import system
        t = system.tls_paquet(_cle_cluster())
        if t:
            b['tls'] = t
    except Exception as e:
        log(f'haute disponibilité : certificat non joint à la copie de l\'état : {e}')
    return b


def _tls_empreinte() -> str | None:
    from . import system
    try:
        return system.tls_empreinte()
    except Exception:
        return None


def _cle_cluster() -> bytes:
    return (read(KEY) or '').strip().encode()


def store_state(b: dict) -> dict:
    """Nœud passif : enregistre l'état désiré, les secrets CHAP et la base SMB du nœud actif, sans rien appliquer."""
    from . import block, engine
    if state()['role'] == 'active':
        raise PlanError('nœud actif : il ne reçoit pas l\'état de son pair')
    applied = b.get('applied') or ''
    avant = engine.applied()
    if applied:
        recu = DesiredState.model_validate_json(applied)
        os.makedirs(os.path.dirname(engine.APPLIED), exist_ok=True)
        write_atomic(engine.APPLIED, applied, 0o600)
        try:                    # envoi syslog : réglage de chaque machine, appliqué aussi sur le nœud passif
            from . import system
            system.syslog_sync(recu)
        except Exception as e:
            log(f'syslog distant : {e}')
        try:                    # rapport programmé par e-mail : chaque nœud envoie le sien
            from . import alertes
            alertes.sync(recu)
        except Exception as e:
            log(f'rapport par e-mail : {e}')
    if 'alertes' in b:          # pair d'une version sans alertes : rien n'est touché
        from . import alertes
        alertes.recevoir(b.get('alertes'))
    recus = b.get('secrets') or {}
    for k, v in recus.items():
        if not re.fullmatch(r'[A-Za-z0-9._-]{1,128}', k):
            raise PlanError(f'secret {k} : nom invalide')
        block.secret_set(k, str(v))
    if os.path.isdir(block.SECRETS):   # copie conforme : un secret supprimé sur l'actif l'est ici aussi
        for f in os.listdir(block.SECRETS):
            if f not in recus:
                os.unlink(os.path.join(block.SECRETS, f))
    if not b.get('passdb') and os.path.exists(PASSDB):
        os.unlink(PASSDB)
    if b.get('passdb'):
        os.makedirs(os.path.dirname(PASSDB), exist_ok=True)
        neuf = base64.b64decode(b['passdb'])
        try:
            with open(PASSDB, 'rb') as fh:
                change = fh.read() != neuf
        except OSError:
            change = True
        if change:
            tmp = PASSDB + '.kstore-ha'
            with open(tmp, 'wb') as fh:
                fh.write(neuf)
            os.chmod(tmp, 0o600)
            os.replace(tmp, PASSDB)
            # smbd garde ouverte l'ancienne base (fichier remplacé, même nom) : sans redémarrage, après une bascule, les
            # comptes ou mots de passe reçus depuis son démarrage étaient refusés (banc lot L 2026-12-24 21:04 :
            # NT_STATUS_LOGON_FAILURE sur le nœud promu, accepté après son redémarrage). Seulement si ce nœud ne sert
            # rien (actif / passif : nœud passif) ; en actif / actif, le nœud qui sert B garde ses sessions SMB et relit
            # la base à son prochain redémarrage de smbd.
            if not (multi() and detenues()):
                run(['systemctl', 'try-restart', 'smbd.service'], check=False, quiet=True)
    _recevoir_ad(b)
    if isinstance(b.get('repl'), dict):
        from . import repl
        repl.recevoir(b['repl'])
    if isinstance(b.get('vsphere'), dict):
        from . import system
        try:
            recu = b['vsphere'].get('origines') or []
            if system.integration_lire() != {'origines': recu}:
                system.integration_ecrire(recu)
                log('haute disponibilité : origines de l\'intégration vCenter reçues du pair')
        except PlanError as e:
            log(f'haute disponibilité : intégration vCenter reçue refusée : {e}')
    if isinstance(b.get('tls'), dict):
        from . import system
        try:
            if system.tls_recevoir(b['tls'], _cle_cluster()):
                log('haute disponibilité : certificat de l\'interface reçu du pair (même empreinte sur les nœuds)')
        except PlanError as e:
            log(f'haute disponibilité : certificat reçu du pair refusé : {e}')
    if isinstance(b.get('drbd'), dict):
        g = drbd_valider(b['drbd'])
        if not os.path.exists(DRBD_REGLAGES) or g != drbd_reglages():
            write_atomic(DRBD_REGLAGES, json.dumps(g, indent=1, sort_keys=True), 0o644)
            try:
                _drbd_reappliquer(conf())
                log('haute disponibilité : réglages DRBD reçus du pair et appliqués')
            except Exception as e:
                log(f'haute disponibilité : réglages DRBD reçus, application : {e}')
    out = {'hash': state_hash()}
    if multi() and applied and detenues():
        # actif / actif : ce nœud sert la ressource B ; il applique tout de suite sa part du nouvel état
        out['apply'] = appliquer_part(avant, 'copie de l\'état depuis le nœud qui porte la configuration')
    return out


def _recevoir_ad(b: dict):
    """Jonction AD du cluster reçue du porteur : appliquée ici si elle diffère (même compte machine), ou retirée.
    Un bundle sans la clé « ad » (ancien pair) ne change rien."""
    from . import engine, identity, shares
    if 'ad' not in b:
        return
    ad, ici = b.get('ad'), shares.directory()
    if ad:
        if ici.get('mode') == 'ad' and ici.get('joined_at') == ad['directory'].get('joined_at') and \
                read(identity.ODJ) == ad['odj']:
            return
        log(f'haute disponibilité : jonction AD du cluster ({ad["directory"].get("netbios")}) reçue du pair')
        identity.appliquer_odj(ad['odj'], ad['directory'], engine.applied())
    elif ici.get('mode') == 'ad' and ici.get('ha'):
        log('haute disponibilité : le cluster a quitté le domaine (pair) ; retour en mode local')
        identity.quitter_local(engine.applied())


def _noms(d: DesiredState) -> set[str]:
    return ({x.name for x in d.raids} | {x.name for x in d.zpools} | {x.name for x in d.volume_groups} |
            {x.name for x in d.volumes} | {x.iqn for x in d.iscsi_targets} | {x.nqn for x in d.nvme_subsystems} |
            {x.name for x in d.smb_shares} | {x.name for x in d.users} | {x.name for x in d.groups} |
            {x.name for x in d.snapshot_policies})


def appliquer_part(avant: DesiredState, actor: str) -> dict:
    """Actif / actif, nœud qui ne porte pas la configuration : applique la part locale de l'état reçu. Une opération
    destructive n'est acceptée que pour un objet présent dans l'état précédent et retiré du nouveau (suppression
    confirmée sur l'autre nœud) ; tout autre écart destructif bloque l'application (journal)."""
    from . import engine
    from .plan import plan_hash
    desired = engine.applied()
    with engine.LOCK:
        units = engine.build_plan(desired, {})
    retires = _noms(avant) - _noms(desired)
    conf_ = sorted({x for u in units for x in u.confirm})
    hors = [x for x in conf_ if x not in retires]
    if hors:
        log(f'haute disponibilité : part locale NON appliquée, opération destructive inattendue : {", ".join(hors)}')
        return {'result': 'refused', 'error': f'destructif inattendu : {", ".join(hors)}'}
    if not units:
        return {'result': 'applied', 'done': []}
    res = engine.apply(desired, plan_hash(units), conf_, {}, actor, interne=True)
    log(f'haute disponibilité : part locale appliquée ({res.get("result")})')
    return {k: res.get(k) for k in ('result', 'error', 'duration')}


# --------------------------------------------------------------------------------------------- rôles
NFSD_UNLOCK = '/proc/fs/nfsd/unlock_filesystem'


def _liberer_nfsd(points: list[str]):
    """États NFS 4 (délégations, ouvertures, verrous) tenus par nfsd sur les volumes à démonter : révoqués par
    /proc/fs/nfsd/unlock_filesystem (nfsd(7) ; NFS 4 révoqué aussi depuis Linux 6.9). Sans cela, une simple
    délégation de lecture accordée à un client (fichier lu) laisse le système de fichiers occupé : démontage refusé
    (« target is busy »), vgchange -an en échec, bascule volontaire impossible — constaté le 2026-12-24 (1.7.1,
    lot M, HA sur clé USB, client NFS 4.2). Les clients récupèrent leurs états auprès du nouveau nœud (période de
    grâce), comme après une panne. Puis exportfs -f."""
    if not os.path.exists(NFSD_UNLOCK):
        return
    vus = False
    for p in points:
        if os.path.ismount(p):
            try:
                with open(NFSD_UNLOCK, 'w') as f:
                    f.write(p + '\n')      # saut de ligne exigé par nfsd (sinon EINVAL, vérifié)
                vus = True
            except OSError as e:
                log(f'nfsd : états de {p} non libérés : {e}')
    if vus:
        # cache d'exports du noyau vidé (exportfs(8) -f) : sans lui, nfsd garde une référence au système de fichiers
        # et le démontage reste refusé même après la révocation (vérifié sur kstore-usb-01a le 2026-12-24)
        run(['exportfs', '-f'], check=False)


def _arret_service(desired: DesiredState, reste: DesiredState | None = None, r: str | None = None):
    """Retire partages NFS / SMB, cibles iSCSI / NVMe et minuteries de snapshots du nœud (sans toucher aux données),
    puis démonte les volumes du cluster et désactive ses groupes. Actif / actif : seulement ceux de la ressource r ;
    reste = part locale qui continue d'être servie (ressources gardées)."""
    from . import block, shares, storage
    vide = reste if reste is not None else desired.model_copy(update={
        'nfs_exports': [], 'smb_shares': [], 'iscsi_targets': [], 'nvme_subsystems': [], 'snapshot_policies': []})
    units = (shares.plan_nfs(vide) + shares.plan_smb(vide) + block.plan_iscsi(vide) + block.plan_nvme(vide) +
             storage.plan_snapshot_timers(vide))
    for u in units:
        if u.confirm:
            raise PlanError(f'arrêt du service : opération destructive inattendue ({u.title})')
        log(f'▶ {u.title}')
        u.do()
    vgs = ha_vgs(r)
    pools = pools_ha(desired, r)
    _liberer_nfsd([v.mountpoint for v in desired.volumes if v.mountpoint and (v.vg in vgs or v.zpool in pools)])
    for v in desired.volumes:
        if v.vg in vgs and v.mountpoint:      # volume bloc (fs « none », iSCSI / NVMe) : rien de monté
            storage._disable_mount(v)
    for v in desired.volumes:
        if v.zpool in pools and v.mountpoint:
            storage._disable_mount(v)
    exporter_pools(r, desired)
    for vg in sorted(vgs):
        run(['vgchange', '-an', vg])


def demote(maintenance: bool = False, actor: str = '?', res: str | None = None) -> dict:
    """Le nœud actif cesse de servir : partages retirés, volumes démontés, DRBD Secondary, IP flottante rendue.
    Actif / actif : une ressource (res) ; les autres continuent d'être servies."""
    from . import engine
    if not enabled():
        raise PlanError('haute disponibilité non configurée')
    if multi():
        return _demote_aa(res, maintenance, actor)
    log(f'haute disponibilité : passage en passif par {actor}' + (' (maintenance)' if maintenance else ''))
    with engine.LOCK:
        # IP flottante rendue d'abord : les clients voient une coupure réseau (reprise sur le pair), jamais une cible
        # ou un export qui disparaît sous une session ouverte (l'ESXi en ferait une perte définitive, PDL)
        _vip(False)
        _arret_service(engine.applied())
        d = drbd()
        if d.get('role') == 'Primary':
            run(['drbdadm', 'secondary', RES])
        _save_state(role='passive', maintenance=maintenance, auto=False, was_active=False)
    return status()


def _demote_aa(r: str | None, maintenance: bool, actor: str) -> dict:
    from . import engine
    if r not in ressources():
        raise PlanError('ressource : ' + ' ou '.join(ressources()))
    log(f'haute disponibilité : ressource {r} rendue par {actor}' + (' (maintenance)' if maintenance else ''))
    with engine.LOCK:
        _vip(False, r)
        garde = detenues() - {r}
        _arret_service(engine.applied(), part_locale(engine.applied(), garde), r)
        if drbd(r).get('role') == 'Primary':
            run(['drbdadm', 'secondary', r])
        _save_res(r, role='passive', auto=False)
        INCOMPLETES.discard(r)      # ressource rendue : plus rien à reprendre ici
        if maintenance:
            _save_state_brut(maintenance=True, was_active=False)
    return status()


# pas dans /run/kstore-ha : RuntimeDirectory de kstore-ha.service, effacé quand kstore-agent redémarre (kstore-ha
# redémarre avec lui ; constaté au banc le 2026-12-24 21:55, l'adresse de khb était revenue sans service)
INCOMPLETES_F = '/var/lib/kstore/ha-incompletes.json'


class _Incompletes(set):
    """Actif / actif : ressources détenues dont la reprise a échoué (adresse non posée). Bug 11 (1.7.1) : gardées
    aussi sur disque avec l'identifiant de démarrage (relues après un redémarrage de kstore-agent, ignorées après
    celui de la machine, où DRBD repart Secondary).
    Avant, la liste n'était qu'en mémoire : après un redémarrage de l'agent, l'annonce reposait l'adresse d'une
    ressource sans service (export absent, client bloqué 71,5 s au banc du 2026-12-24)."""

    @staticmethod
    def _demarrage() -> str:
        # _boot_id est défini plus bas dans le module : la liste est chargée à l'import
        return (read('/proc/sys/kernel/random/boot_id', '') or '').strip()

    def charger(self):
        try:
            v = json.load(open(INCOMPLETES_F))
            if v.get('boot') == self._demarrage():
                super().update(x for x in v.get('res') or [] if isinstance(x, str) and re.fullmatch(r'kh[abc]', x))
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        return self

    def _ecrire(self):
        try:
            os.makedirs(os.path.dirname(INCOMPLETES_F), mode=0o755, exist_ok=True)
            write_atomic(INCOMPLETES_F, json.dumps({'boot': self._demarrage(), 'res': sorted(self)}), 0o644)
        except OSError as e:
            log(f'haute disponibilité : {INCOMPLETES_F} non écrit : {e}')

    def add(self, x):
        if x not in self:
            super().add(x)
            self._ecrire()

    def discard(self, x):
        if x in self:
            super().discard(x)
            self._ecrire()

    def clear(self):
        if self:
            super().clear()
            self._ecrire()


INCOMPLETES: set[str] = _Incompletes().charger()
_PROMOTION = threading.Event()   # promotion en cours : announce() ne pose pas l'IP avant que les cibles soient prêtes


def _liaison_ip_absente():
    # cibles iSCSI / NVMe et nfsd liés explicitement à l'IP du cluster : créés avant qu'elle soit posée (voir promote)
    run(['sysctl', '-q', '-w', 'net.ipv4.ip_nonlocal_bind=1', 'net.ipv6.ip_nonlocal_bind=1'], check=False, quiet=True)


def promote(auto: bool = False, force: bool = False, actor: str = '?', res: str | None = None, tickle=None) -> dict:
    """Voir _promote. tickle : clients TCP que le pair servait (dernier battement), relancés par des accusés « tickle »
    une fois l'adresse posée ici (kstore.tickle). Chaque étape est aussi écrite dans le journal de kstore-agent avec son
    temps depuis le début (« promotion +2.31 s : ▶ Montage partage ») : mesure du délai de bascule (banc lot L)."""
    from . import sysrun
    avant = getattr(sysrun._log, 'fn', None)
    t0 = time.time()

    def trace(m):
        print(f'promotion +{time.time() - t0:.2f} s : {m}', flush=True)
        if avant:
            avant(m)
    sysrun.set_logger(trace)
    try:
        return _promote(auto, force, actor, res, tickle)
    finally:
        print(f'promotion : fin après {time.time() - t0:.2f} s', flush=True)
        sysrun.set_logger(avant)


def _promote(auto: bool = False, force: bool = False, actor: str = '?', res: str | None = None, tickle=None) -> dict:
    """Le nœud devient actif : DRBD Primary, groupes activés, application de l'état désiré reçu (montages, partages,
    cibles), puis seulement IP flottante (posée et annoncée par ARP gratuit). Refusé si le pair est Primary ou si la
    copie locale n'est pas à jour.

    IP en dernier : tant qu'elle n'existe nulle part, les paquets des clients vers l'IP du cluster se perdent au lieu
    de recevoir de ce nœud un refus de connexion (cible pas encore créée). Un ESXi qui reçoit ce refus déclare le
    chemin iSCSI mort et ne le reteste qu'environ une seconde par commande en attente : une cible prête plus tard
    n'est revue qu'à son contrôle périodique (APD de 78 s mesurée le 2026-12-20 à la première promotion d'un nœud).
    Avec l'IP en dernier, le premier refus arrive quand la cible est prête : reconnexion immédiate."""
    from . import engine
    from .plan import plan_hash
    if not enabled():
        raise PlanError('haute disponibilité non configurée')
    if multi():
        return _promote_aa(res, auto, force, actor, tickle)
    st = state()
    _refus_coupe(st)
    if st['maintenance'] and not force:
        raise PlanError('nœud en maintenance : en sortir d\'abord')
    d = drbd()
    if not d.get('up'):
        run(['drbdadm', 'up', RES], check=False)
        d = drbd()
    if d.get('peer_role') == 'Primary':
        raise PlanError('le pair est actif (DRBD Primary) : bascule refusée')
    if d.get('disk') != 'UpToDate' and not force:
        raise PlanError(f'copie locale {d.get("disk")} : pas à jour, bascule refusée (forcer seulement en connaissance de cause)')
    log(f'haute disponibilité : passage en actif par {actor}' + (' (bascule automatique)' if auto else ''))
    if d.get('role') != 'Primary':
        run(['drbdadm', 'primary', RES] + (['--force'] if force else []))
    lien_drbd()
    run(['vgscan', '--cache'], check=False, quiet=True)
    for vg in sorted(ha_vgs()):
        run(['vgchange', '-ay', vg])
    importer_pools(RES)
    _save_state(role='active', maintenance=False, gen=st['gen'] + 1, auto=auto, was_active=False)
    _liaison_ip_absente()
    _PROMOTION.set()
    try:
        desired = engine.applied()
        units = engine.build_plan(desired, {})
        if any(u.confirm for u in units):
            raise PlanError('l\'état reçu demande des opérations destructives : application manuelle requise')
        res = engine.apply(desired, plan_hash(units), [], {}, f'{actor} (haute disponibilité)')
        if res.get('result') != 'applied':
            raise PlanError(f'reprise du service incomplète : {res.get("error")}')
    finally:
        # même après un échec : le nœud est actif (DRBD Primary), ce qui a pu être servi doit l'être ici
        _vip(True)
        _chatouiller(RES, tickle)
        _PROMOTION.clear()
        c = conf()
        if _a_vip(c):
            run(['arping', '-U', '-c', '2', '-I', c['iface'], c['vip']], check=False, timeout=15, quiet=True)
    return status()


def _promote_aa(r: str | None, auto: bool, force: bool, actor: str, tickle=None) -> dict:
    """Actif / actif : ce nœud prend la ressource r (DRBD Primary, groupes, part locale de l'état, adresse IP de r en
    dernier, comme promote)."""
    from . import engine
    from .plan import plan_hash
    if r not in ressources():
        raise PlanError('ressource : ' + ' ou '.join(ressources()))
    st = state()
    _refus_coupe(st)
    if st['maintenance'] and not force:
        raise PlanError('nœud en maintenance : en sortir d\'abord')
    d = drbd(r)
    if not d.get('up'):
        run(['drbdadm', 'up', r], check=False)
        d = drbd(r)
    if d.get('peer_role') == 'Primary':
        raise PlanError(f'le pair détient {r} (DRBD Primary) : prise refusée')
    if d.get('disk') != 'UpToDate' and not force:
        raise PlanError(f'copie locale de {r} {d.get("disk")} : pas à jour, prise refusée')
    deja = d.get('role') == 'Primary'      # nouvel essai d'une reprise incomplète (bug 11) : même changement
    log(f'haute disponibilité : ressource {r} ' + ('reprise de nouveau' if deja else 'prise') + f' par {actor}'
        + (' (bascule automatique)' if auto else ''))
    if not deja:
        run(['drbdadm', 'primary', r] + (['--force'] if force else []))
    lien_drbd(r=r)
    run(['vgscan', '--cache'], check=False, quiet=True)
    for vg in sorted(ha_vgs(r)):
        run(['vgchange', '-ay', vg])
    importer_pools(r)
    if not deja or res_state(r).get('role') != 'active':
        _save_res(r, role='active', gen=int(res_state(r).get('gen') or 0) + 1, auto=auto)
    if force:
        _save_state_brut(maintenance=False)
    _liaison_ip_absente()
    _PROMOTION.set()
    ok = False
    try:
        desired = engine.applied()
        units = engine.build_plan(desired, {})
        if any(u.confirm for u in units):
            raise PlanError('l\'état reçu demande des opérations destructives ('
                            + ', '.join(u.title for u in units if u.confirm) + ') : application manuelle requise')
        res = engine.apply(desired, plan_hash(units), [], {}, f'{actor} (haute disponibilité)', interne=True)
        if res.get('result') != 'applied':
            raise PlanError(f'reprise du service incomplète : {res.get("error")}')
        ok = True
    finally:
        debloquer(r)       # reprise explicite : fin du blocage posé par kstore.fence quand ce nœud était isolé
        # adresse posée seulement si la reprise est complète : une cible iSCSI sans son LUN derrière l'adresse fait
        # déclarer à ESXi une perte permanente (PDL) du datastore, qu'il ne reprend qu'après extinction des VM et
        # démontage (banc 2026-12-20 07:36 → 08:03) ; sans adresse, ESXi reste en APD et reprend seul au retour
        if ok:
            INCOMPLETES.discard(r)
            _vip(True, r)
            _chatouiller(r, tickle)
        else:
            INCOMPLETES.add(r)
            log(f'haute disponibilité : {r} détenue mais adresse non posée (reprise incomplète)')
        _PROMOTION.clear()
    return status()


def resolve_split(actor: str = '?', res: str | None = None) -> dict:
    """Après une coupure totale où les deux nœuds sont devenus actifs : ce nœud (promu automatiquement) rend la main,
    sa copie est écartée et resynchronisée depuis le pair (règle : le nœud qui n'a pas basculé garde ses données)."""
    r = res if multi() else RES
    log(f'haute disponibilité : double actif résolu par {actor}, copie locale de {r} écartée')
    demote(False, actor, r)
    run(['drbdadm', 'disconnect', r], check=False)
    run(['drbdadm', 'connect', '--discard-my-data', r], check=False)
    return status()


def announce() -> dict:
    """Nœud actif : ARP gratuit pour l'IP flottante (rafraîchi périodiquement par le démon : après un double actif,
    les clients gardaient l'adresse MAC du nœud qui a rendu la main — mesuré sur le banc le 2026-12-19)."""
    from . import engine
    c = conf()
    if not c:
        return {'ok': True}
    # Opération HA en cours (rétrogradation, promotion, application) : ne rien toucher. Sans ce verrou, l'annonce
    # périodique lancée pendant une bascule voyait encore « actif » (l'état passe à passif en fin de demote) mais plus
    # l'IP, et la remettait : les DEUX nœuds portaient l'IP du cluster (constaté sur le banc le 2026-12-20 à 04:20,
    # 10.0.30.164 sur 01a passif et 01b actif).
    if not engine.LOCK.acquire(blocking=False):
        return {'ok': True, 'skipped': 'opération en cours'}
    try:
        return _announce(c)
    finally:
        engine.LOCK.release()


def _announce(c) -> dict:
    if multi(c):
        # actif / actif : l'adresse IP de chaque ressource suit son rôle DRBD (Primary ici ↔ adresse ici)
        for r in ressources(c):
            prim = drbd(r).get('role') == 'Primary'
            if not prim and _a_vip(c, r):
                log(f'haute disponibilité : adresse IP de {r} présente sans la ressource, retirée')
                _vip(False, r)
            elif prim and r in INCOMPLETES and not _PROMOTION.is_set() and _a_vip(c, r):
                # bug 11 : jamais d'adresse sans service (le serveur NFS de la machine y répondait « accès refusé »)
                log(f'haute disponibilité : adresse IP de {r} présente alors que sa reprise est incomplète, retirée')
                _vip(False, r)
            elif prim and not _PROMOTION.is_set() and not isole_bloque(r) and r not in INCOMPLETES:
                # isole_bloque : nœud isolé, kstore.fence a retiré l'adresse ; le démon va rendre la ressource.
                # La remettre ici rouvrait les acquittements perdus ensuite (banc 2026-12-20, essai 4).
                if not _a_vip(c, r):
                    log(f'haute disponibilité : adresse IP de {r} absente sur son détenteur, remise en place')
                    _vip(True, r)
                else:
                    run(['arping', '-U', '-c', '1', '-I', c['iface'], _rc(c, r)['vip']], check=False, timeout=10,
                        quiet=True)
        return {'ok': True}
    st = state()
    if st['role'] != 'active' or st['maintenance']:
        if _a_vip(c):
            # nœud passif ou en maintenance qui porte encore l'IP du cluster : il la rend
            log('haute disponibilité : IP flottante présente sur un nœud non actif, retirée')
            _vip(False)
        return {'ok': True}
    if not _PROMOTION.is_set():
        if not _a_vip(c):
            # un « netplan apply » (page Réseau) retire les adresses qu'il ne connaît pas, dont l'IP flottante
            log('haute disponibilité : IP flottante absente sur le nœud actif, remise en place')
            _vip(True)
        else:
            run(['arping', '-U', '-c', '1', '-I', c['iface'], c['vip']], check=False, timeout=10, quiet=True)
    return {'ok': True}


def seen_active() -> dict:
    """Nœud redémarré qui était actif : le pair est actif, la reprise au démarrage n'a plus lieu d'être."""
    _save_state(was_active=False)
    return status()


def reconnect(res: str | None = None, discard: bool = False, actor: str = '?') -> dict:
    """Reprise de la réplication. discard : ce nœud ne sert pas la ressource et le pair la sert ; en cas de split-brain
    à la reconnexion, la copie locale est écartée (« --discard-my-data » n'agit que si DRBD détecte un split-brain).
    Cas du banc 2026-12-20 07:58 : arrêt brutal des deux nœuds, 01a redémarre seul et reprend A et B (copies à jour
    selon le témoin) ; 01b revenu, ses anciennes A (Primary au moment de l'arrêt) divergent → StandAlone sans fin.
    Nœud en maintenance, réplication coupée volontairement (coupe_repl) : rien, la sortie de maintenance la reprend."""
    if state().get('coupe_repl'):
        return drbd(res or RES)
    for r in [res] if res else ressources():
        if discard and drbd(r).get('role') != 'Primary':
            log(f'haute disponibilité : réplication de {r} reprise par {actor}, copie locale écartée en cas de divergence')
            run(['drbdadm', 'disconnect', r], check=False)
            run(['drbdadm', 'connect', '--discard-my-data', r], check=False)
            continue
        run(['drbdadm', 'adjust', r], check=False)
        run(['drbdadm', 'connect', r], check=False)
    return drbd(res or RES)


def set_maintenance(on: bool, actor: str = '?') -> dict:
    """Marque (ou démarque) ce nœud passif en maintenance : il ne sera pas promu automatiquement."""
    st = state()
    if on and st['role'] == 'active' and not multi():
        raise PlanError('nœud actif : basculer d\'abord (« mettre en maintenance » depuis l\'interface le fait)')
    if not on and (st.get('coupe_repl') or st.get('coupe_lien')):
        raise PlanError('réplication ou lien HA encore coupés : la sortie de maintenance les rétablit d\'abord '
                        '(« Sortir de maintenance »)')
    log(f'haute disponibilité : maintenance {"activée" if on else "levée"} par {actor}')
    _save_state(maintenance=on, **({} if on else {'arret': False, 'gen_entree': {}}))
    if not on:
        reconnect()
    return status()


# --------------------------------------------------------------------------------------------- maintenance coupée
# Demande du 2026-12-24 : « pour le mode maintenance il faut que la syn soit coupé proprement et aussi le lien
# ha, puis a la sortie en premier remettre le lien ha, faire la synchro, puis quand tout et fini activer le node ».
# Le démon kstore-ha enchaîne les étapes ; ici, les gestes root et l'état persistant (survit au redémarrage).
def _refus_coupe(st: dict):
    if st.get('coupe_repl') or st.get('coupe_lien'):
        raise PlanError('nœud en maintenance, réplication et lien HA coupés : « Sortir de maintenance » d\'abord '
                        '(sa copie n\'est pas à jour)')


def coupure(repl: bool | None = None, lien: bool | None = None, actor: str = '?') -> dict:
    """repl=True : coupe proprement la réplication de ce nœud en maintenance (DRBD Secondary partout, « drbdadm
    disconnect » : le pair voit une fermeture propre et continue seul). repl=False : la reprend (« adjust » +
    « connect » : resynchronisation, ce nœud SyncTarget). lien : marque le lien HA coupé / rétabli (le démon cesse
    d'émettre et ignore les battements tant qu'il est coupé). L'état est gardé sur disque : après un redémarrage,
    startup() attache les disques sans connecter la réplication."""
    from . import engine
    if not enabled():
        raise PlanError('haute disponibilité non configurée')
    st = state()
    if repl is True:
        if not st['maintenance']:
            raise PlanError('réservé à un nœud en maintenance')
        tenues = detenues()
        if tenues:
            raise PlanError(f'ce nœud sert encore {", ".join(sorted(tenues))} : la bascule doit se terminer d\'abord')
        gen = ({r: int(res_state(r).get('gen') or 0) for r in ressources()} if multi()
               else {RES: int(st.get('gen') or 0)})
        log(f'haute disponibilité : réplication coupée pour maintenance par {actor}')
        _save_state_brut(coupe_repl=True, gen_entree=gen)      # avant le geste : aucune reconnexion entre-temps
        with engine.LOCK:
            for r in ressources():
                if drbd(r).get('up') and drbd(r).get('cs') != 'StandAlone':
                    run(['drbdadm', 'disconnect', r], check=False)
        restes = {r: drbd(r).get('cs') for r in ressources() if drbd(r).get('up') and drbd(r).get('cs') != 'StandAlone'}
        if restes:
            raise PlanError('réplication encore connectée : ' + ', '.join(f'{r} {cs}' for r, cs in restes.items()))
    elif repl is False:
        log(f'haute disponibilité : réplication reprise après maintenance par {actor}')
        _save_state_brut(coupe_repl=False)
        with engine.LOCK:
            for r in ressources():
                if not drbd(r).get('up'):
                    run(['drbdadm', 'up', r], check=False)
                else:
                    run(['drbdadm', 'adjust', r], check=False)
                    if drbd(r).get('cs') == 'StandAlone':
                        run(['drbdadm', 'connect', r], check=False)
    if lien is not None:
        log(f'haute disponibilité : lien HA {"coupé" if lien else "rétabli"} (maintenance) par {actor}')
        _save_state_brut(coupe_lien=bool(lien))
    return status()


def pair_coupe(node: str, on: bool, actor: str = '?') -> dict:
    """Note (ou efface) un autre nœud du cluster en maintenance coupée : ce nœud ne décide plus rien à son sujet
    (pas de bascule, pas d'alerte « injoignable ») et le sert seul. Gardé sur disque (redémarrage de ce nœud)."""
    c = conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    noms = [n['name'] for n in c['nodes'] if n['name'] != c['node']] if mode(c) == 'n3' else [c['peer']]
    if node not in noms:
        raise PlanError('nœud inconnu : ' + node)
    avant = list(state().get('pairs_coupes') or [])
    l = sorted(set(avant) - {node} | ({node} if on else set()))
    if l != sorted(avant):
        log(f'haute disponibilité : {node} ' + ('en maintenance, réplication et lien HA coupés volontairement' if on
                                                 else 'de retour (lien HA rétabli)'))
        _save_state_brut(pairs_coupes=l)
    return status()


def arret_cluster(actor: str = '?') -> dict:
    """Arrêt propre du cluster (bug 6) : dernier nœud qui sert, tous les autres en maintenance coupée. Il cesse de
    servir (adresses rendues, partages retirés, volumes démontés, DRBD Secondary) et se met en maintenance
    « arrêt » : il peut être éteint ; ses copies sont les plus récentes du cluster. Au redémarrage, « Sortir de
    maintenance » sur CE nœud le remet en service seul (reprise_arret) ; les autres sortent ensuite de maintenance."""
    c = conf()
    if not c:
        raise PlanError('haute disponibilité non configurée')
    st = state()
    autres = [n['name'] for n in c['nodes'] if n['name'] != c['node']] if mode(c) == 'n3' else [c['peer']]
    manquent = [x for x in autres if x not in (st.get('pairs_coupes') or [])]
    if manquent:
        raise PlanError(f'{", ".join(manquent)} pas en maintenance : mettre d\'abord les autres nœuds en maintenance '
                        '(leurs données passent ici), puis arrêter le cluster depuis le dernier nœud')
    if st.get('coupe_repl') or st.get('coupe_lien'):
        raise PlanError('ce nœud est lui-même en maintenance coupée')
    log(f'haute disponibilité : arrêt du cluster par {actor} (dernier nœud en service)')
    for r in sorted(detenues()):
        demote(True, actor, r if multi() else None)
    _save_state(maintenance=True, arret=True, was_active=False)
    return status()


def reprise_arret(actor: str = '?') -> dict:
    """Redémarrage du cluster arrêté par arret_cluster : ce nœud (le dernier en service, copies les plus récentes)
    reprend toutes ses ressources seul, même si sa copie n'est que « Consistent » après le redémarrage (aucun autre
    nœud n'a pu écrire : ils sont en maintenance coupée et refusent toute promotion)."""
    st = state()
    if not st.get('arret'):
        raise PlanError('ce nœud n\'a pas été arrêté par « Arrêter le cluster »')
    log(f'haute disponibilité : remise en service du cluster par {actor}')
    _save_state(maintenance=False, arret=False)
    for r in ressources():
        d = drbd(r)
        if d.get('role') == 'Primary':
            continue
        if multi():
            promote(False, d.get('disk') != 'UpToDate', actor, r)
        else:
            promote(False, d.get('disk') != 'UpToDate', actor)
    return status()


def gi() -> dict:
    """Identifiants de génération DRBD de chaque ressource (« drbdadm get-gi » : courant, bitmap, historiques),
    pour le contrôle de cohérence avant de reprendre la réplication après une maintenance."""
    out = {}
    for r in ressources():
        p = run(['drbdadm', 'get-gi', r], check=False, quiet=True)
        champs = (p.stdout or '').strip().split(':')
        if p.returncode == 0 and len(champs) >= 4:
            out[r] = [x.upper() for x in champs[:4]]
    return out


DRBD_SENDPAGE = '/sys/module/drbd/parameters/disable_sendpage'


def module_drbd(check: bool = True):
    """Charge drbd sans envoi « zéro copie » (disable_sendpage=Y, aussi dans /usr/lib/modprobe.d/kstore-drbd.conf).
    En zéro copie, une page envoyée reste référencée par TCP ; après une coupure brutale du pair, l'ancienne socket
    garde ses pages jusqu'à l'abandon des retransmissions (~15 min) et DRBD les recycle : la première demande qui en
    réutilise une bloque la liste net_ee, que max-buffers ne borne pas, et la resynchronisation suivante consomme
    toute la mémoire du nœud source (OOM du 2026-12-20 sur le banc HA)."""
    run(['modprobe', 'drbd', 'disable_sendpage=1'], check=check, quiet=not check)
    try:
        if (read(DRBD_SENDPAGE, '') or '').strip() != 'Y':
            with open(DRBD_SENDPAGE, 'w') as f:
                f.write('Y\n')
            log('haute disponibilité : drbd disable_sendpage=Y (envoi par copie)')
    except OSError as e:
        if check:
            raise PlanError(f'drbd : disable_sendpage non réglable : {e}')


def _boot_id() -> str:
    return (read('/proc/sys/kernel/random/boot_id', '') or '').strip()


DRBDSETUP_84 = '/usr/lib/drbd/drbdsetup-84'


def _attacher_sans_connecter(r: str):
    """Ressource absente (démarrage) : la créer et attacher son disque SANS la connecter. `drbdadm attach` seul ne crée
    ni la ressource ni le mineur (« Device minor not allocated », vérifié le 2026-12-24 sur DRBD 8.4.11 / drbd-utils
    9) ; `drbdadm up` les crée mais connecte aussi. Séquence = celle de `drbdadm -d up` moins la connexion."""
    minor = (run(['drbdadm', 'sh-minor', r], check=False).stdout or '').strip()
    if not minor.isdigit():
        raise PlanError(f'mineur DRBD de {r} introuvable')
    setup = DRBDSETUP_84 if os.path.exists(DRBDSETUP_84) else 'drbdsetup'
    run([setup, 'new-resource', r], check=False)
    run([setup, 'new-minor', r, minor, '0'], check=False)
    run(['drbdadm', 'attach', r], check=False)


def startup():
    """Au démarrage du moteur : ressource DRBD relevée. Après un redémarrage de la machine, un nœud qui était actif
    repart passif (rien n'est monté ni servi) ; le démon kstore-ha décide de le repromouvoir. Un simple redémarrage
    du moteur (mise à jour de kstore) ne change rien : même identifiant de démarrage."""
    if not enabled():
        return
    module_drbd(check=False)
    c = conf()
    key = (read(KEY, '') or '').strip()
    coupe = bool(state().get('coupe_repl'))
    for r in ressources(c):
        if key:   # fichier DRBD régénéré à chaque démarrage : une mise à jour de kstore y porte ses nouveaux réglages
            write_atomic(res_file(r), _res_text(c, key, r), 0o600)
        if coupe:
            # maintenance coupée : disque attaché (le nœud reste lisible et prêt), réplication NON connectée — le pair
            # ne doit pas voir ce nœud revenir avant la sortie de maintenance (ordre : lien HA, puis synchro)
            if not drbd(r).get('up'):
                _attacher_sans_connecter(r)
            elif drbd(r).get('cs') != 'StandAlone':
                run(['drbdadm', 'disconnect', r], check=False)
            continue
        if not drbd(r).get('up'):
            run(['drbdadm', 'up', r], check=False)
        else:
            run(['drbdadm', 'adjust', r], check=False)
    st = state()
    reboot_aa = multi(c) and any(res_state(r).get('role') == 'active' and res_state(r).get('boot') != _boot_id()
                                        for r in ressources(c))
    if reboot_aa:
        # actif / actif : après un redémarrage, ce nœud ne détient plus rien ; le démon reprend ses ressources
        # (nœud préféré) une fois le pair ou le témoin vus
        for r in ressources(c):
            _save_res(r, role='passive', auto=False)
    if (st['role'] == 'active' and st.get('boot') != _boot_id()) or reboot_aa:
        _save_state(role='passive', maintenance=st['maintenance'], auto=False, was_active=True)
        # arrêt brutal de l'ancien actif : exports NFS, partages SMB et cibles encore déclarés pointeraient sur des
        # volumes non montés ; on les retire (le pair, s'il a pris la main, sert seul l'IP flottante)
        from . import engine
        try:
            _arret_service(engine.applied())
        except Exception as e:
            log(f'haute disponibilité : nettoyage au démarrage : {e}')
