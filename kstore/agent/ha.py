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
    vr = _vols_par_res(desired)
    for nom, objs in ([(t.iqn, [l.volume for l in t.luns]) for t in desired.iscsi_targets] +
                      [(s.nqn, [n.volume for n in s.namespaces]) for s in desired.nvme_subsystems]):
        rs = {vr.get(v) for v in objs}
        if len(rs) > 1:
            raise PlanError(f'{nom} : volumes de plusieurs ressources (A et B) — une cible par ressource')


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
        'snapshot_policies': [p for p in desired.snapshot_policies if p.volume in noms]})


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
            # ping-int 3 s / ping-timeout 1 s : DRBD constate la perte du pair en ~4 s, avant le délai de 10 s du démon
            f'  net {{ protocol C; cram-hmac-alg sha256; shared-secret "{key}"; ping-int 3; ping-timeout 10;\n'
            f'        after-sb-0pri discard-zero-changes; after-sb-1pri discard-secondary; after-sb-2pri disconnect; }}\n'
            # resynchronisation : régulateur dynamique de DRBD (c-plan-ahead) avec des plafonds adaptés aux liens
            # 1-25 GbE (défaut 8.4 : quelques Mo/s, 3 h pour 30 Go mesurées sur le banc le 2026-12-19)
            f'  disk {{ on-io-error detach; c-plan-ahead 20; c-fill-target 10M; c-min-rate 50M; c-max-rate 2000M;'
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
    base.pop('_jeton', None)
    c = _valider(base)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,62}', peer_host):
        raise PlanError('nom système du partenaire (uname -n) invalide')
    c['peer_host'] = peer_host
    c['mgmt_ip'] = mgmt_ip or _ip_de(c['mgmt_iface'])
    if c['mgmt_ip'] not in [str(ipaddress.ip_interface(a).ip) for a in _adresses(c['mgmt_iface'])]:
        raise PlanError(f'{c["mgmt_ip"]} n\'est pas une adresse de {c["mgmt_iface"]}')
    rs = ressources(c)
    for r in rs:
        d = _rc(c, r)['disk']
        if d not in confirm:
            raise PlanError(f'confirmation requise (saisir le chemin du disque, il sera effacé) : {d}')
        _disque_libre(d)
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
    base.pop('_jeton', None)
    c = _valider_n3(base)
    if c['mgmt_ip'] not in [str(ipaddress.ip_interface(a).ip) for a in _adresses(c['mgmt_iface'])]:
        raise PlanError(f'adresse de management {c["mgmt_ip"]} : absente de {c["mgmt_iface"]}')
    rs = ressources(c)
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


def _creer_ressource(c: dict, key: str, r: str):
    """Disque effacé → groupe local « <r>-<cluster> » (LV drbd, tout le disque) → ressource DRBD r montée."""
    d, vg = _rc(c, r)['disk'], _local_vg(c, r)
    run(['wipefs', '-a', d])
    run(['pvcreate', '-y', d])
    run(['vgcreate', '--addtag', 'kstore-ha', vg, d])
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
    mgmt_ip = c['mgmt_ip'] if base['mgmt_iface'] == c['mgmt_iface'] else ''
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


def _ip_de(iface: str) -> str:
    p = run(['ip', '-j', '-4', 'addr', 'show', 'dev', iface], check=False, quiet=True)
    try:
        for a in json.loads(p.stdout)[0]['addr_info']:
            return a['local']
    except (ValueError, IndexError, KeyError):
        pass
    raise PlanError(f'aucune adresse IPv4 sur {iface}')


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
        return {'enabled': False, 'temoin': temoin_status()}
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
            'state_hash': state_hash(),
            # pour le schéma de la page HA (adresse de stockage du nœud, carte de réplication) — 2026-12-20
            'st_ip': (_adresses(c['iface']) or _conf_adresses(c['iface']) or [''])[0], 'rep_iface': rep,
            'rep_membres': next((list(e.get('interfaces') or []) for e in _conf_reseau() if e.get('name') == rep), []),
            'mgmt_net': _reseau_mgmt(c),
            # état des liens (câble branché, interface montée) : liens coupés en rouge sur le schéma (2026-12-20)
            'liens': {'mgmt': _lien(c['mgmt_iface']), 'st': _lien(c['iface']), 'rep': _lien(rep)},
            # toutes les interfaces par rôle (page Réseau) : une 2e carte de réplication, de stockage ou de management
            # apparaît sur le schéma (2026-12-20)
            'roles': _roles(), 'mode': mode(c), **(_status_aa(c, st) if mode(c) == 'aa' else {})}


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
           'vgs': sorted(ha_vgs()), 'state_hash': state_hash(),
           'st_ip': (_adresses(c['iface']) or _conf_adresses(c['iface']) or [''])[0], 'rep_iface': rep,
           'rep_membres': next((list(e.get('interfaces') or []) for e in _conf_reseau() if e.get('name') == rep), []),
           'mgmt_net': _reseau_mgmt(c), 'rep_net': _reseau_rep(c, rep),
           'liens': {'mgmt': _lien(c['mgmt_iface']), 'st': _lien(c['iface']), 'rep': _lien(rep)}, 'roles': _roles()}
    rs = {}
    for r in ressources(c):
        x = res_state(r)
        d = drbd(r)
        rs[r] = {'role': 'active' if d.get('role') == 'Primary' else 'passive', 'auto': x.get('auto', False),
                 'gen': x.get('gen', 0), 'since': x.get('since'), 'pref': proprio(c, r), 'drbd': d,
                 'partenaire': partenaire(c, r), 'tiers': tiers(c, r),
                 'vip': f'{_rc(c, r)["vip"]}/{c["prefix"]}', 'vip_here': _a_vip(c, r), 'port_drbd': _rc(c, r)['port'],
                 'disk': _rc(c, r)['disk'], 'vgs': sorted(ha_vgs(r)) if d.get('role') == 'Primary' else [],
                 'incomplete': r in INCOMPLETES}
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
                  'incomplete': r in INCOMPLETES}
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
        # ARP gratuit : les clients et commutateurs apprennent la nouvelle adresse MAC tout de suite
        run(['arping', '-U', '-c', '3', '-I', c['iface'], rc['vip']], check=False, timeout=15)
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
    return {'applied': read(engine.APPLIED) or '', 'secrets': sec, 'passdb': passdb, 'ad': ad}


def state_hash() -> str:
    return hashlib.sha256(json.dumps(_bundle(), sort_keys=True).encode()).hexdigest()


def export_state() -> dict:
    if state()['role'] != 'active':
        raise PlanError('seul le nœud actif exporte l\'état')
    return dict(_bundle(), hash=state_hash())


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
        tmp = PASSDB + '.kstore-ha'
        with open(tmp, 'wb') as fh:
            fh.write(base64.b64decode(b['passdb']))
        os.chmod(tmp, 0o600)
        os.replace(tmp, PASSDB)
    _recevoir_ad(b)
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
    for v in desired.volumes:
        if v.vg in vgs and v.mountpoint:      # volume bloc (fs « none », iSCSI / NVMe) : rien de monté
            storage._disable_mount(v)
    pools = pools_ha(desired, r)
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
        if maintenance:
            _save_state_brut(maintenance=True, was_active=False)
    return status()


INCOMPLETES: set[str] = set()    # actif / actif : ressources détenues dont la reprise a échoué (adresse non posée)
_PROMOTION = threading.Event()   # promotion en cours : announce() ne pose pas l'IP avant que les cibles soient prêtes


def _liaison_ip_absente():
    # cibles iSCSI / NVMe et nfsd liés explicitement à l'IP du cluster : créés avant qu'elle soit posée (voir promote)
    run(['sysctl', '-q', '-w', 'net.ipv4.ip_nonlocal_bind=1', 'net.ipv6.ip_nonlocal_bind=1'], check=False, quiet=True)


def promote(auto: bool = False, force: bool = False, actor: str = '?', res: str | None = None) -> dict:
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
        return _promote_aa(res, auto, force, actor)
    st = state()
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
        _PROMOTION.clear()
    return status()


def _promote_aa(r: str | None, auto: bool, force: bool, actor: str) -> dict:
    """Actif / actif : ce nœud prend la ressource r (DRBD Primary, groupes, part locale de l'état, adresse IP de r en
    dernier, comme promote)."""
    from . import engine
    from .plan import plan_hash
    if r not in ressources():
        raise PlanError('ressource : ' + ' ou '.join(ressources()))
    st = state()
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
    log(f'haute disponibilité : ressource {r} prise par {actor}' + (' (bascule automatique)' if auto else ''))
    if d.get('role') != 'Primary':
        run(['drbdadm', 'primary', r] + (['--force'] if force else []))
    lien_drbd(r=r)
    run(['vgscan', '--cache'], check=False, quiet=True)
    for vg in sorted(ha_vgs(r)):
        run(['vgchange', '-ay', vg])
    importer_pools(r)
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
    selon le témoin) ; 01b revenu, ses anciennes A (Primary au moment de l'arrêt) divergent → StandAlone sans fin."""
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
    log(f'haute disponibilité : maintenance {"activée" if on else "levée"} par {actor}')
    _save_state(maintenance=on)
    if not on:
        reconnect()
    return status()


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


def startup():
    """Au démarrage du moteur : ressource DRBD relevée. Après un redémarrage de la machine, un nœud qui était actif
    repart passif (rien n'est monté ni servi) ; le démon kstore-ha décide de le repromouvoir. Un simple redémarrage
    du moteur (mise à jour de kstore) ne change rien : même identifiant de démarrage."""
    if not enabled():
        return
    module_drbd(check=False)
    c = conf()
    key = (read(KEY, '') or '').strip()
    for r in ressources(c):
        if key:   # fichier DRBD régénéré à chaque démarrage : une mise à jour de kstore y porte ses nouveaux réglages
            write_atomic(res_file(r), _res_text(c, key, r), 0o600)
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
