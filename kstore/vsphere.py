"""Intégration vCenter : fonctions pures partagées par l'API (`kstore/api/vsphere.py`) et le moteur root.

Un « datastore » vSphere est, côté kstore, un volume nommé `vs-<nom>` et son seul accès :
- NFS : volume avec système de fichiers (XFS sur LVM, dataset sur ZFS) + un export `rw,sync,no_root_squash` (exigences
  ESXi NFS 3) vers les adresses des hôtes ;
- iSCSI : volume bloc (LV ou zvol) + une cible par datastore (`iqn.2026-11.lan.kstore:<hôte>-vs-<nom>`), LUN 0, ACL
  par IQN d'initiateur.

Le préfixe `vs-` est réservé à ces objets : les routes `/api/v1/vsphere` refusent de toucher à tout autre volume,
export ou cible, et ne touchent un objet `vs-` que s'il a la forme qu'elles lui donnent.

Toutes les fonctions de composition prennent l'état désiré (dict, `DesiredState.model_dump()`) et rendent un nouvel
état désiré complet, validé ensuite par le schéma puis par le plan du moteur (même cycle plan → apply que l'interface).
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re

PREFIXE = 'vs-'
# volume = « vs- » + nom, et le motif NOM des volumes kstore (^[a-z][a-z0-9-]{0,30}$) limite le total à 31 caractères
NOM_DATASTORE = r'^[a-z0-9][a-z0-9-]{0,27}$'
IQN_BASE = 'iqn.2026-11.lan.kstore'
TAILLE_MAX_GIO = 1_000_000
MAX_CLIENTS = 64
MAX_INITIATEURS = 256
VERSION_API = '1.0'
FONCTIONS = ['nfs', 'iscsi', 'agrandir', 'acces', 'snapshots', 'restaurer']
# identifiant NAA que LIO présente (page VPD 0x83, désignateur NAA 6 « IEEE Registered Extended ») : société OpenFabrics
# 00-14-05 puis les 25 premiers chiffres hexadécimaux du numéro de série (le WWN kstore, tirets ignorés) — noyau Linux,
# spc_gen_naa_6h_vendor_specific() ; relevé réel : naa.6001405a6f44f45a9d15b52b235bbe0c sur le banc vESXi
NAA_SOCIETE = '6001405'
# origine HTTPS d'un vCenter autorisé à afficher l'interface dans un cadre : schéma + hôte [+ port], sans chemin
ORIGINE = re.compile(r'^https://(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}'
                     r'[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::(\d{1,5}))?$')
MAX_ORIGINES = 16


class VsErreur(Exception):
    """Refus d'une opération vSphere : code HTTP + message lisible."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# --------------------------------------------------------------------------------------------- identifiants
def volume_de(nom: str) -> str:
    return PREFIXE + nom


def nom_de(volume: str) -> str | None:
    return volume[len(PREFIXE):] if volume.startswith(PREFIXE) else None


def valider_nom(nom) -> str:
    if not isinstance(nom, str) or not re.fullmatch(NOM_DATASTORE, nom):
        raise VsErreur(422, 'nom : minuscules, chiffres et tirets, 1 à 28 caractères, commençant par une lettre ou un '
                            'chiffre (le volume kstore s\'appelle « vs-<nom> », 31 caractères au plus)')
    return nom


def iqn_de(sel: str, nom: str) -> str:
    """IQN de la cible d'un datastore. sel : nom d'hôte, ou nom du cluster en haute disponibilité (même IQN sur les
    deux nœuds)."""
    s = re.sub(r'[^a-z0-9.-]', '-', sel.lower()).strip('-.') or 'kstore'
    return f'{IQN_BASE}:{s}-{PREFIXE}{nom}'


def wwn_de(sel_wwn: str, volume: str) -> str:
    """WWN (numéro de série) donné par le moteur au backstore LIO d'un volume : même formule que
    kstore.agent.storage.new_wwn (sel = nom d'hôte, ou « ha:<cluster> » en haute disponibilité)."""
    import uuid
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f'kstore:{sel_wwn}:{volume}'))


def naa_de_wwn(wwn: str | None) -> str | None:
    """NAA vu par ESXi pour un backstore LIO de numéro de série `wwn` (UUID kstore)."""
    if not wwn:
        return None
    hx = re.sub(r'[^0-9a-fA-F]', '', wwn).lower()
    if len(hx) < 25:
        return None
    return f'naa.{NAA_SOCIETE}{hx[:25]}'


def revision(desired: dict) -> str:
    """Révision opaque de l'état désiré courant : empreinte du document canonique."""
    raw = json.dumps(desired, sort_keys=True, separators=(',', ':'), ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def if_match(valeur: str | None) -> str | None:
    """Valeur d'un en-tête If-Match (guillemets et W/ retirés) ; None ou « * » : pas de contrôle."""
    if valeur is None:
        return None
    v = valeur.strip()
    if v.startswith('W/'):
        v = v[2:]
    v = v.strip().strip('"')
    return None if v in ('', '*') else v


def acteur_vcenter(valeur: str | None) -> str | None:
    """En-tête X-Kstore-Acteur (utilisateur vCenter) assaini : lettres, chiffres, espace et . _ @ \\ -, 128 car."""
    if not valeur:
        return None
    v = re.sub(r'[\x00-\x1f\x7f]', ' ', valeur)
    v = re.sub(r'[^\w .@\\-]', '', v, flags=re.UNICODE)
    v = re.sub(r'\s+', ' ', v).strip()[:128]
    return v or None


# --------------------------------------------------------------------------------------------- validations
def valider_taille(t) -> int:
    if isinstance(t, bool) or not isinstance(t, int) or not 1 <= t <= TAILLE_MAX_GIO:
        raise VsErreur(422, f'taille_gio : entier de 1 à {TAILLE_MAX_GIO}')
    return t


def valider_clients(v) -> list[str]:
    """Clients NFS : adresses IP ou réseaux CIDR (pas de nom DNS ni de « * » : export rw sans root_squash)."""
    if not isinstance(v, list) or len(v) > MAX_CLIENTS:
        raise VsErreur(422, f'clients : liste de {MAX_CLIENTS} adresses IP ou réseaux CIDR au plus')
    out = []
    for x in v:
        if not isinstance(x, str):
            raise VsErreur(422, 'clients : adresses IP ou réseaux CIDR attendus')
        try:
            n = ipaddress.ip_network(x.strip(), strict=False)
        except ValueError:
            raise VsErreur(422, f'client {x!r} : adresse IP ou réseau CIDR attendu')
        if n.prefixlen == 0:
            raise VsErreur(422, f'client {x!r} : réseau trop large (toutes les adresses)')
        s = str(n)          # forme canonique du schéma (NfsClient) : « 10.0.0.1/32 » pour une adresse seule
        if s not in out:
            out.append(s)
    return out


def client_affiche(c: str) -> str:
    """Client NFS tel que rendu par l'API : adresse seule sans /32 (/128)."""
    try:
        n = ipaddress.ip_network(c, strict=False)
    except ValueError:
        return c
    return str(n.network_address) if n.num_addresses == 1 else str(n)


def valider_initiateurs(v) -> list[str]:
    from .schema import IQN
    if not isinstance(v, list) or len(v) > MAX_INITIATEURS:
        raise VsErreur(422, f'initiateurs : liste de {MAX_INITIATEURS} IQN au plus')
    out = []
    for x in v:
        if not isinstance(x, str) or not re.fullmatch(IQN, x.strip().lower()):
            raise VsErreur(422, f'initiateur {x!r} : IQN attendu (iqn.AAAA-MM.domaine:nom)')
        x = x.strip().lower()
        if x not in out:
            out.append(x)
    return out


def valider_origines(v) -> list[str]:
    """Origines HTTPS autorisées à intégrer l'interface (vCenter) : https://hôte[:port], sans chemin ni joker."""
    if not isinstance(v, list) or len(v) > MAX_ORIGINES:
        raise VsErreur(422, f'origines : liste de {MAX_ORIGINES} origines au plus')
    out = []
    for x in v:
        if not isinstance(x, str):
            raise VsErreur(422, 'origines : chaînes « https://hôte[:port] » attendues')
        s = x.strip().rstrip('/')
        m = ORIGINE.fullmatch(s)
        if not m:
            raise VsErreur(422, f'origine {x!r} : « https://hôte[:port] » attendu, sans chemin, joker ni espace')
        if m.group(1) is not None and not 1 <= int(m.group(1)) <= 65535:
            raise VsErreur(422, f'origine {x!r} : port invalide')
        s = s.lower()
        if s.endswith(':443'):
            s = s[:-4]
        if s not in out:
            out.append(s)
    return out


def frame_ancestors(origines: list[str]) -> str:
    return "frame-ancestors 'self' " + ' '.join(origines) if origines else "frame-ancestors 'none'"


# --------------------------------------------------------------------------------------------- lecture
def _vol(d: dict, volume: str) -> dict | None:
    return next((v for v in d.get('volumes') or [] if v['name'] == volume), None)


def _support(v: dict) -> str | None:
    return v.get('vg') or v.get('zpool')


def _export(d: dict, volume: str) -> list[dict]:
    return [e for e in d.get('nfs_exports') or [] if e['volume'] == volume]


def _cibles(d: dict, volume: str) -> list[dict]:
    return [t for t in d.get('iscsi_targets') or [] if any(l['volume'] == volume for l in t.get('luns') or [])]


def protocole(v: dict) -> str:
    return 'iscsi' if v.get('fs') == 'none' else 'nfs'


def objets(d: dict, nom: str) -> dict:
    """Objets kstore d'un datastore, après contrôle qu'ils ont bien la forme donnée par cette API (sinon 409)."""
    volume = volume_de(nom)
    v = _vol(d, volume)
    if not v:
        raise VsErreur(404, f'datastore {nom} inconnu')
    if not _support(v) or v.get('jbod') or v.get('disk') or v.get('md'):
        raise VsErreur(409, f'volume {volume} : support non géré par l\'intégration vSphere')
    exp, cib = _export(d, volume), _cibles(d, volume)
    if any(n['volume'] == volume for n in [ns for s in d.get('nvme_subsystems') or [] for ns in s.get('namespaces') or []]):
        raise VsErreur(409, f'volume {volume} : exporté en NVMe/TCP hors de l\'intégration vSphere')
    if any(s['volume'] == volume for s in d.get('smb_shares') or []):
        raise VsErreur(409, f'volume {volume} : partagé en SMB hors de l\'intégration vSphere')
    if protocole(v) == 'nfs':
        if cib or len(exp) > 1 or (exp and exp[0].get('subpath')):
            raise VsErreur(409, f'volume {volume} : accès modifiés hors de l\'intégration vSphere')
        return {'volume': v, 'export': exp[0] if exp else None, 'cible': None}
    if exp or len(cib) > 1:
        raise VsErreur(409, f'volume {volume} : accès modifiés hors de l\'intégration vSphere')
    t = cib[0] if cib else None
    if t and (len(t['luns']) != 1 or t['luns'][0]['lun'] != 0 or not t['iqn'].startswith(IQN_BASE + ':')
              or not t['iqn'].endswith(f'-{volume}')):
        raise VsErreur(409, f'cible {t["iqn"]} : modifiée hors de l\'intégration vSphere')
    return {'volume': v, 'export': None, 'cible': t}


def noms(d: dict) -> list[str]:
    return sorted(nom_de(v['name']) for v in d.get('volumes') or [] if v['name'].startswith(PREFIXE))


def supports(d: dict) -> dict[str, dict]:
    """Supports possibles d'un datastore : groupes LVM et pools ZFS de l'état désiré."""
    out = {}
    for g in d.get('volume_groups') or []:
        out[g['name']] = {'type': 'vg', 'fin': bool(g.get('thin_pool'))}
    for z in d.get('zpools') or []:
        out[z['name']] = {'type': 'zpool', 'fin': False}
    return out


# --------------------------------------------------------------------------------------------- composition
def creer(d: dict, corps: dict, sel: str) -> dict:
    """Nouveau datastore : volume vs-<nom> + export NFS ou cible iSCSI (LUN 0, ACL par initiateur)."""
    if not isinstance(corps, dict):
        raise VsErreur(422, 'corps JSON attendu')
    nom = valider_nom(corps.get('nom'))
    proto = corps.get('protocole')
    if proto not in ('nfs', 'iscsi'):
        raise VsErreur(422, 'protocole : nfs ou iscsi')
    taille = valider_taille(corps.get('taille_gio'))
    fin = corps.get('fin', False)
    if not isinstance(fin, bool):
        raise VsErreur(422, 'fin : booléen')
    sup = corps.get('support')
    ss = supports(d)
    if not isinstance(sup, str) or sup not in ss:
        raise VsErreur(422, 'support : nom d\'un groupe LVM ou d\'un pool ZFS de kstore (' +
                       (', '.join(sorted(ss)) or 'aucun') + ')')
    volume = volume_de(nom)
    n = copy.deepcopy(d)
    if _vol(n, volume) or _export(n, volume) or _cibles(n, volume) or \
            any(t['iqn'] == iqn_de(sel, nom) for t in n.get('iscsi_targets') or []):
        raise VsErreur(409, f'datastore {nom} : existe déjà (volume {volume})')
    v: dict = {'name': volume, 'size_gib': taille, 'quota': False}
    if ss[sup]['type'] == 'vg':
        if fin and not ss[sup]['fin']:
            raise VsErreur(422, f'support {sup} : pas de pool fin (provisionnement fin impossible)')
        v.update(vg=sup, thin=fin, fs='xfs' if proto == 'nfs' else 'none')
    else:
        # ZFS : dataset (NFS, taille = limite refquota, sans réservation) ou zvol (iSCSI, réservé) ; « fin » sans effet
        v.update(zpool=sup, fs='zfs' if proto == 'nfs' else 'none')
    n.setdefault('volumes', []).append(v)
    if proto == 'nfs':
        clients = valider_clients(corps.get('clients') or [])
        if 'initiateurs' in corps and corps['initiateurs']:
            raise VsErreur(422, 'initiateurs : pour un datastore iSCSI seulement')
        if clients:
            n.setdefault('nfs_exports', []).append(_export_nfs(volume, clients))
    else:
        inits = valider_initiateurs(corps.get('initiateurs') or [])
        if 'clients' in corps and corps['clients']:
            raise VsErreur(422, 'clients : pour un datastore NFS seulement')
        n.setdefault('iscsi_targets', []).append(_cible(iqn_de(sel, nom), volume, inits))
    return n


def _export_nfs(volume: str, clients: list[str]) -> dict:
    # exigences ESXi NFS 3 : lecture / écriture, root non réduit (no_root_squash) ; « sync » est toujours posé par kstore
    return {'volume': volume, 'subpath': '', 'clients': [{'host': c, 'access': 'rw', 'squash': 'no_root_squash',
                                                           'sec': 'sys'} for c in clients]}


def _cible(iqn: str, volume: str, inits: list[str]) -> dict:
    # portail 0.0.0.0 : la cible écoute sur toutes les adresses (en HA, l'IP flottante suit le nœud actif) ; les
    # adresses à donner aux hôtes ESXi sont rendues dans « portails »
    return {'iqn': iqn, 'portals': ['0.0.0.0'], 'port': 3260, 'auth': 'none', 'luns': [{'lun': 0, 'volume': volume}],
            'acls': [{'initiator': i, 'luns': [0]} for i in inits]}


def agrandir(d: dict, nom: str, corps: dict) -> dict:
    taille = valider_taille((corps or {}).get('taille_gio'))
    n = copy.deepcopy(d)
    o = objets(n, nom)
    actuel = o['volume'].get('size_gib') or 0
    if taille <= actuel:
        raise VsErreur(422, f'agrandissement seulement : taille actuelle {actuel} Gio')
    o['volume']['size_gib'] = taille
    return n


def acces(d: dict, nom: str, corps: dict) -> dict:
    """Remplace la liste des clients NFS ou des initiateurs iSCSI (liste vide : plus aucun accès)."""
    if not isinstance(corps, dict):
        raise VsErreur(422, 'corps JSON attendu')
    n = copy.deepcopy(d)
    o = objets(n, nom)
    volume = volume_de(nom)
    if protocole(o['volume']) == 'nfs':
        if 'clients' not in corps or 'initiateurs' in corps:
            raise VsErreur(422, 'datastore NFS : liste « clients » attendue')
        clients = valider_clients(corps['clients'])
        n['nfs_exports'] = [e for e in n.get('nfs_exports') or [] if e['volume'] != volume]
        if clients:
            n['nfs_exports'].append(_export_nfs(volume, clients))
        return n
    if 'initiateurs' not in corps or 'clients' in corps:
        raise VsErreur(422, 'datastore iSCSI : liste « initiateurs » attendue')
    inits = valider_initiateurs(corps['initiateurs'])
    t = o['cible']
    if t is None:
        raise VsErreur(409, f'datastore {nom} : cible iSCSI absente')
    t['acls'] = [{'initiator': i, 'luns': [0]} for i in inits]
    return n


def sans_acces(d: dict, nom: str) -> dict:
    """État désiré sans l'export / la cible du datastore (restauration d'un snapshot : volume libéré)."""
    n = copy.deepcopy(d)
    objets(n, nom)
    volume = volume_de(nom)
    n['nfs_exports'] = [e for e in n.get('nfs_exports') or [] if e['volume'] != volume]
    n['iscsi_targets'] = [t for t in n.get('iscsi_targets') or []
                          if not any(l['volume'] == volume for l in t.get('luns') or [])]
    return n


def supprimer(d: dict, nom: str) -> dict:
    n = sans_acces(d, nom)
    n['volumes'] = [v for v in n['volumes'] if v['name'] != volume_de(nom)]
    return n


# --------------------------------------------------------------------------------------------- garde du plan
def controler_plan(plan: dict, nom: str, confirmer: set[str] | None = None,
                   initiateurs: set[str] | None = None) -> list[str]:
    """Le plan du moteur ne doit toucher que les objets du datastore `nom` : sinon 409 (écart de l'état réel avec
    l'état appliqué ailleurs, à rétablir depuis l'interface kstore). Rend la liste de confirmations à passer à
    l'apply (noms des volumes supprimés, seulement si `confirmer` les autorise). `initiateurs` : IQN des
    initiateurs de la cible du datastore, avant et après (une étape d'ACL ne nomme que l'initiateur)."""
    volume = volume_de(nom)
    chemin = f'/srv/kstore/{volume}'
    hors = []
    for u in plan.get('units') or []:
        dom, titre = u.get('domain'), u.get('title') or ''
        if dom in ('volume', 'grow', 'delete-volume'):
            if not re.search(rf'(?<![a-z0-9-]){re.escape(volume)}(?![a-z0-9-])', titre):
                hors.append(titre)
            continue
        if dom == 'nfs':
            for s in u.get('steps') or []:
                if s['action'] == 'nfs.server.start':
                    continue
                if not s['action'].startswith('nfs.export.') or s['object'] != chemin:
                    hors.append(f"{titre} : {s['object']}")
            continue
        if dom == 'iscsi':
            for s in u.get('steps') or []:
                obj = s['object']
                if s['action'].startswith('iscsi.backstore.'):
                    ok = obj == f'ks-{volume}'
                elif s['action'].startswith('iscsi.acl.'):
                    ok = obj in (initiateurs or set())
                else:
                    ok = obj.split(' ', 1)[0].endswith(f'-{volume}')
                if not ok:
                    hors.append(f"{titre} : {obj}")
            continue
        hors.append(titre)
    if hors:
        raise VsErreur(409, 'l\'état réel de kstore diffère de l\'état appliqué hors de ce datastore (' +
                       '; '.join(hors[:6]) + ') : rétablir depuis l\'interface kstore (page Configuration) avant')
    demandees = set(plan.get('confirm') or [])
    autorisees = confirmer or set()
    if demandees - autorisees:
        raise VsErreur(409, 'le plan demande la confirmation d\'objets hors de ce datastore : ' +
                       ', '.join(sorted(demandees - autorisees)))
    return sorted(demandees)

