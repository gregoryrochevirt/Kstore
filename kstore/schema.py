"""Schéma de l'état désiré de kstore (pydantic v2), partagé par l'API et le moteur root.

Toutes les entrées externes passent par ces modèles : noms par expression régulière, chemins résolus sous
/srv/kstore, tailles bornées, options dans des listes fermées. Le moteur revalide systématiquement ce qu'il reçoit.
"""
from __future__ import annotations

import ipaddress
import posixpath
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

NOM = r'^[a-z][a-z0-9-]{0,30}$'                 # volume, VG, pool, politique
NOM_PARTAGE = r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$'
NOM_COMPTE = r'^[a-z_][a-z0-9_-]{0,31}$'
# principal : groupe/utilisateur local, ou DOMAINE\nom (AD, via winbind)
PRINCIPAL = r'^(?:[A-Za-z0-9][A-Za-z0-9.-]{0,14}\\)?[A-Za-z0-9_][A-Za-z0-9 _.-]{0,63}$'
IQN = r'^iqn\.\d{4}-\d{2}\.[a-z0-9.-]+(?::[A-Za-z0-9.:_-]{1,200})?$'
NQN = r'^nqn\.\d{4}-\d{2}\.[a-z0-9.-]+(?::[A-Za-z0-9.:_-]{1,200})?$'
BYID = r'^/dev/disk/by-id/[A-Za-z0-9:._-]{1,200}$'
DEV_MD = r'^/dev/md/[a-z][a-z0-9-]{0,30}$'
DEV_DRBD = r'^/dev/drbd/by-res/kh[abc]/0$'     # ressources DRBD de la haute disponibilité (kstore/agent/ha.py ; khb : actif / actif et 3 nœuds ; khc : 3 nœuds)
SECRET_REF = r'^[a-z][a-z0-9-]{0,62}$'
IFACE = r'^[a-z][a-z0-9]{1,14}$'

SRV = '/srv/kstore'
MOTIF_FICHIER = r'^[A-Za-z0-9*?._~$#@+-]{1,64}$'
# fichiers temporaires (Office, éditeurs) qui n'ont rien à faire dans la corbeille
RECYCLE_EXCLUDE = ('*.tmp', '~$*', '.~lock.*', '*.swp')


class M(BaseModel):
    model_config = ConfigDict(extra='forbid')


def sous_chemin(v: str) -> str:
    """Sous-chemin relatif propre dans un volume : pas de « .. », pas de chemin absolu, caractères sûrs."""
    if v in ('', '.', '/'):
        return ''
    if v.startswith('/') or '\\' in v or '\x00' in v:
        raise ValueError('sous-chemin relatif attendu')
    n = posixpath.normpath(v)
    if n.startswith('..') or '/../' in f'/{n}/':
        raise ValueError('sous-chemin hors du volume')
    if not re.fullmatch(r'[A-Za-z0-9_.@ /-]{1,200}', n):
        raise ValueError('caractères non autorisés dans le sous-chemin')
    return n


# --------------------------------------------------------------------------------------------- stockage
def _byids(v: list[str]) -> list[str]:
    for d in v:
        if not re.fullmatch(BYID, d):
            raise ValueError(f'disque {d} : chemin /dev/disk/by-id/ attendu')
    if len(set(v)) != len(v):
        raise ValueError('disque en double')
    return v


MD_LINEAR_REFUS = ('RAID md « linear » (JBOD) impossible : le noyau Debian 13 n\'a pas cette personnalité '
                   '(CONFIG_MD_LINEAR désactivé) ; pour un JBOD, choisir « JBOD » : groupe LVM étalé, pool ZFS sans '
                   'redondance ou mergerfs')


class RaidArray(M):
    name: str = Field(pattern=NOM)
    # pas de « linear » (JBOD md) : retiré du noyau Linux 6.8 (commit 849d18e27be9), réintroduit en 6.14 et rétroporté
    # en 6.12.14 (127186cfb184), mais laissé désactivé par Debian 13 (« # CONFIG_MD_LINEAR is not set » dans
    # /boot/config-6.12.122+deb13-amd64, pas de linear.ko ; bogue Debian #1110878 fermé « wontfix ») ; un JBOD se fait
    # en LVM étalé, ZFS sans redondance ou mergerfs
    level: Literal['0', '1', '5', '6', '10']
    disks: list[str] = Field(min_length=2, max_length=32)
    spares: list[str] = Field(default_factory=list, max_length=8)    # disques de secours (reconstruction automatique)

    @field_validator('level', mode='before')
    @classmethod
    def _pas_linear(cls, v):
        if str(v).lower() in ('linear', 'jbod', '-1'):
            raise ValueError(MD_LINEAR_REFUS)
        return v

    @field_validator('disks', 'spares')
    @classmethod
    def _d(cls, v):
        return _byids(v)

    @model_validator(mode='after')
    def _n(self):
        mini = {'0': 2, '1': 2, '5': 3, '6': 4, '10': 4}[self.level]
        if len(self.disks) < mini:
            raise ValueError(f'RAID {self.level} : {mini} disques minimum')
        if self.spares and self.level == '0':
            raise ValueError(f'RAID {self.level} : pas de disque de secours (aucune redondance)')
        if set(self.spares) & set(self.disks):
            raise ValueError('un disque de secours est déjà membre du RAID')
        return self


class ZPool(M):
    name: str = Field(pattern=NOM)
    layout: Literal['stripe', 'mirror', 'raidz1', 'raidz2']
    disks: list[str] = Field(min_length=1, max_length=32)
    spares: list[str] = Field(default_factory=list, max_length=8)    # disques de secours (zpool spare)
    cache: list[str] = Field(default_factory=list, max_length=4)     # SSD de cache en lecture (L2ARC)
    log: list[str] = Field(default_factory=list, max_length=2)       # SSD de journal d'écriture synchrone (SLOG) ; 2 = miroir

    @field_validator('spares', 'cache', 'log')
    @classmethod
    def _aux(cls, v):
        return _byids(v)

    @field_validator('disks')
    @classmethod
    def _d(cls, v):
        drbd = [d for d in v if re.fullmatch(DEV_DRBD, d)]
        if drbd and len(v) != 1:
            # haute disponibilité : un pool sur un disque répliqué (DRBD), seul — la redondance est la réplication
            raise ValueError('pool sur disque répliqué : un seul périphérique /dev/drbd/by-res/…/0 (mode stripe)')
        for d in v:
            if not (re.fullmatch(BYID, d) or re.fullmatch(DEV_DRBD, d)):
                raise ValueError(f'disque {d} : chemin /dev/disk/by-id/ (ou disque répliqué /dev/drbd/by-res/kha/0) attendu')
        return v

    @model_validator(mode='after')
    def _n(self):
        mini = {'stripe': 1, 'mirror': 2, 'raidz1': 3, 'raidz2': 4}[self.layout]
        if len(self.disks) < mini:
            raise ValueError(f'{self.layout} : {mini} disques minimum')
        aux = self.spares + self.cache + self.log
        if len(set(aux)) != len(aux) or set(aux) & set(self.disks):
            raise ValueError('un disque ne peut avoir qu\'un rôle dans le pool (données, secours, cache ou journal)')
        if self.spares and self.layout == 'stripe':
            raise ValueError('pool sans redondance : un disque de secours ne servirait à rien')
        return self


class ThinPool(M):
    name: str = Field(default='tp0', pattern=NOM)
    size_gib: int = Field(ge=1, le=1_000_000)


class VolumeGroup(M):
    name: str = Field(pattern=NOM)
    pvs: list[str] = Field(min_length=1, max_length=64)   # by-id ou /dev/md/<nom>
    thin_pool: ThinPool | None = None

    @field_validator('pvs')
    @classmethod
    def _p(cls, v):
        for d in v:
            if not (re.fullmatch(BYID, d) or re.fullmatch(DEV_MD, d) or re.fullmatch(DEV_DRBD, d)):
                raise ValueError(f'PV {d} : /dev/disk/by-id/…, /dev/md/<nom> ou /dev/drbd/by-res/kha/0 (khb) attendu')
        return v


COMPRESSION = r'^(inherit|off|lz4|zstd|zstd-(?:[1-9]|1[0-9]))$'
VDO_MIN_GIB = 6      # index UDS + métadonnées VDO : ~4 Gio pris d'office (mesuré le 2026-12-23 sur Debian 13)


class Volume(M):
    name: str = Field(pattern=NOM)
    # support : exactement un de vg (LVM), disk (disque entier, sans LVM), md (RAID sans LVM), zpool (ZFS),
    # jbod (plusieurs disques entiers réunis par mergerfs, un système de fichiers par disque)
    vg: str | None = Field(default=None, pattern=NOM)
    disk: str | None = Field(default=None, pattern=BYID)
    md: str | None = Field(default=None, pattern=NOM)
    zpool: str | None = Field(default=None, pattern=NOM)
    jbod: list[str] = Field(default_factory=list, max_length=32)
    size_gib: int | None = Field(default=None, ge=1, le=1_000_000)   # LVM / zvol ; sinon taille du support
    thin: bool = False
    fs: Literal['ext4', 'xfs', 'zfs', 'none'] = 'ext4'
    acl_master: Literal['smb', 'posix'] = 'posix'
    quota: bool = True        # quotas projet actifs (ext4 / xfs ; ZFS : toujours disponibles)
    # compression / déduplication par volume : ZFS = propriétés du dataset ou du zvol ; LVM = VDO (vdo: true)
    compression: str = Field(default='inherit', pattern=COMPRESSION)
    dedup: bool = False
    vdo: bool = False                      # LVM : volume VDO (compression LZ4 + déduplication en ligne)
    vdo_pool_gib: int | None = Field(default=None, ge=VDO_MIN_GIB, le=1_000_000)   # place réelle réservée dans le groupe
    # ZFS dataset : size_gib = limite ; zfs_quota choisit refquota (données du partage) ou quota (snapshots compris)
    zfs_quota: Literal['refquota', 'quota'] = 'refquota'
    reserve_gib: int | None = Field(default=None, ge=1, le=1_000_000)   # ZFS dataset : place garantie (refreservation)
    # cache SSD lvmcache (LVM épais) : disque rapide ajouté au groupe et attaché au volume
    cache: str | None = Field(default=None, pattern=BYID)
    cache_mode: Literal['writethrough', 'writeback'] = 'writethrough'

    @field_validator('jbod')
    @classmethod
    def _j(cls, v):
        return _byids(v)

    @model_validator(mode='after')
    def _support(self):
        supports = [x for x in (self.vg, self.disk, self.md, self.zpool, self.jbod) if x]
        if len(supports) != 1:
            raise ValueError('un seul support : vg, disk, md, zpool ou jbod')
        if self.vg and not self.size_gib:
            raise ValueError('taille requise pour un volume LVM')
        if self.thin and not self.vg:
            raise ValueError('provisionnement fin : LVM uniquement')
        if self.zpool:
            if self.fs not in ('zfs', 'none'):
                raise ValueError('pool ZFS : fs « zfs » (dataset) ou « none » (zvol)')
            if self.fs == 'none' and not self.size_gib:
                raise ValueError('zvol : taille requise')
        elif self.fs == 'zfs':
            raise ValueError('fs zfs : support zpool requis')
        if self.jbod:
            if len(self.jbod) < 2:
                raise ValueError('JBOD mergerfs : 2 disques minimum')
            if self.fs not in ('ext4', 'xfs'):
                raise ValueError('JBOD mergerfs : partage de fichiers ext4 ou XFS seulement (pas de LUN bloc)')
            if self.quota:
                raise ValueError('JBOD mergerfs : pas de quotas projet (système de fichiers FUSE)')
        # compression / déduplication
        if self.vdo:
            if not self.vg or self.thin:
                raise ValueError('VDO : volume LVM épais seulement (pas de provisionnement fin)')
            if not self.vdo_pool_gib:
                raise ValueError(f'VDO : place réelle (vdo_pool_gib) requise, {VDO_MIN_GIB} Gio minimum')
            if self.compression not in ('inherit', 'off', 'lz4'):
                raise ValueError('VDO : compression LZ4 seulement (lz4, off ou inherit)')
            if self.cache:
                raise ValueError('VDO : cache SSD non pris en charge')
        elif self.vdo_pool_gib:
            raise ValueError('vdo_pool_gib : seulement avec vdo')
        if not self.zpool and not self.vdo and (self.compression != 'inherit' or self.dedup):
            raise ValueError('compression / déduplication : volume ZFS, ou LVM avec VDO')
        if (self.zfs_quota != 'refquota' or self.reserve_gib) and not (self.zpool and self.fs == 'zfs'):
            raise ValueError('quota / réservation ZFS : dataset ZFS seulement')
        if self.reserve_gib and self.size_gib and self.reserve_gib > self.size_gib:
            raise ValueError('réservation supérieure à la limite')
        if self.cache and (not self.vg or self.thin):
            raise ValueError('cache SSD : volume LVM épais seulement')
        return self

    @property
    def mountpoint(self) -> str | None:
        return None if self.fs == 'none' else f'{SRV}/{self.name}'


# --------------------------------------------------------------------------------------------- partages
class NfsClient(M):
    host: str
    access: Literal['rw', 'ro'] = 'rw'
    squash: Literal['root_squash', 'no_root_squash', 'all_squash'] = 'root_squash'
    sec: Literal['sys'] = 'sys'

    @field_validator('host')
    @classmethod
    def _h(cls, v):
        if v == '*':
            return v
        try:
            return str(ipaddress.ip_network(v, strict=False))
        except ValueError:
            pass
        if re.fullmatch(r'[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}', v):
            return v
        raise ValueError('client : adresse, réseau CIDR, nom DNS ou *')


class NfsExport(M):
    volume: str = Field(pattern=NOM)
    subpath: str = ''
    clients: list[NfsClient] = Field(min_length=1, max_length=64)

    @field_validator('subpath')
    @classmethod
    def _sp(cls, v):
        return sous_chemin(v)

    @property
    def key(self) -> str:
        return f'{self.volume}/{self.subpath}'.rstrip('/')


class AclEntry(M):
    principal: str = Field(pattern=PRINCIPAL)
    kind: Literal['group', 'user'] = 'group'
    perm: Literal['full', 'change', 'read']


class SmbShare(M):
    name: str = Field(pattern=NOM_PARTAGE)
    volume: str = Field(pattern=NOM)
    subpath: str = ''
    comment: str = Field(default='', max_length=200, pattern=r'^[^\n\r\x00=\[\]]*$')
    browseable: bool = True
    read_only: bool = False
    abe: bool = True               # access based share enum
    shadow_copy: bool = False      # « Versions précédentes » (snapshots du volume) — désactivé par défaut
    recycle: bool = False          # corbeille (vfs_recycle) : .corbeille/<utilisateur>/… à la racine du partage
    recycle_days: int = Field(default=30, ge=0, le=3650)            # rétention (purge quotidienne) ; 0 = jamais purgée
    recycle_exclude: list[str] = Field(default_factory=lambda: list(RECYCLE_EXCLUDE), max_length=32)
    recycle_exclude_dir: list[str] = Field(default_factory=list, max_length=32)
    recycle_maxsize_mib: int = Field(default=0, ge=0, le=1_048_576)  # fichiers plus gros supprimés directement ; 0 = sans limite
    audit: bool = False
    guest_ok: bool = False
    acl: list[AclEntry] = Field(default_factory=list, max_length=64)

    @field_validator('subpath')
    @classmethod
    def _sp(cls, v):
        return sous_chemin(v)

    @field_validator('recycle_exclude', 'recycle_exclude_dir')
    @classmethod
    def _rx(cls, v):
        # listes Samba : séparées par espaces / virgules / points-virgules → interdits dans un motif
        for m in v:
            if not re.fullmatch(MOTIF_FICHIER, m):
                raise ValueError(f'motif {m!r} : lettres, chiffres, * ? . _ ~ $ # @ + - (sans espace ni virgule)')
        return v

    @field_validator('name')
    @classmethod
    def _n(cls, v):
        if v.lower() in ('global', 'homes', 'printers', 'print$', 'ipc$'):
            raise ValueError('nom de partage réservé')
        return v


class IscsiLun(M):
    lun: int = Field(ge=0, le=255)
    volume: str = Field(pattern=NOM)     # volume fs « none » (bloc)


class IscsiAcl(M):
    initiator: str = Field(pattern=IQN)
    luns: list[int] = Field(default_factory=list, max_length=256)


class IscsiTarget(M):
    iqn: str = Field(pattern=IQN)
    portals: list[str] = Field(default_factory=lambda: ['0.0.0.0'], max_length=8)
    port: int = Field(default=3260, ge=1, le=65535)
    auth: Literal['none', 'chap', 'mutual'] = 'none'
    chap_user: str | None = Field(default=None, pattern=r'^[A-Za-z0-9._:-]{1,64}$')
    chap_secret: str | None = Field(default=None, pattern=SECRET_REF)          # référence /etc/kstore/secrets
    mutual_user: str | None = Field(default=None, pattern=r'^[A-Za-z0-9._:-]{1,64}$')
    mutual_secret: str | None = Field(default=None, pattern=SECRET_REF)
    luns: list[IscsiLun] = Field(default_factory=list, max_length=256)
    acls: list[IscsiAcl] = Field(default_factory=list, max_length=256)

    @field_validator('portals')
    @classmethod
    def _p(cls, v):
        return [str(ipaddress.ip_address(x)) for x in v]

    @model_validator(mode='after')
    def _a(self):
        if self.auth in ('chap', 'mutual') and not (self.chap_user and self.chap_secret):
            raise ValueError('CHAP : utilisateur et secret requis')
        if self.auth == 'mutual' and not (self.mutual_user and self.mutual_secret):
            raise ValueError('CHAP mutuel : utilisateur et secret de la cible requis')
        nums = [x.lun for x in self.luns]
        if len(set(nums)) != len(nums):
            raise ValueError('numéro de LUN en double')
        for a in self.acls:
            for n in a.luns:
                if n not in nums:
                    raise ValueError(f'ACL {a.initiator} : LUN {n} inexistante')
        return self


class NvmeNamespace(M):
    nsid: int = Field(ge=1, le=1024)
    volume: str = Field(pattern=NOM)


class NvmeSubsystem(M):
    nqn: str = Field(pattern=NQN)
    address: str = '0.0.0.0'
    port: int = Field(default=4420, ge=1, le=65535)
    namespaces: list[NvmeNamespace] = Field(default_factory=list, max_length=64)
    hosts: list[str] = Field(default_factory=list, max_length=64)

    @field_validator('address')
    @classmethod
    def _a(cls, v):
        return str(ipaddress.ip_address(v))

    @field_validator('hosts')
    @classmethod
    def _h(cls, v):
        for h in v:
            if not re.fullmatch(NQN, h):
                raise ValueError(f'hôte {h} : NQN attendu')
        return v


# --------------------------------------------------------------------------------------------- identités
class LocalGroup(M):
    name: str = Field(pattern=NOM_COMPTE)
    gid: int = Field(ge=10000, le=59999)


class LocalUser(M):
    name: str = Field(pattern=NOM_COMPTE)
    uid: int = Field(ge=10000, le=59999)
    primary_group: str | None = Field(default=None, pattern=NOM_COMPTE)
    groups: list[str] = Field(default_factory=list, max_length=64)
    comment: str = Field(default='', max_length=100, pattern=r'^[A-Za-z0-9 _.@-]*$')
    smb: bool = True
    disabled: bool = False

    @field_validator('groups')
    @classmethod
    def _g(cls, v):
        for g in v:
            if not re.fullmatch(NOM_COMPTE, g):
                raise ValueError(f'groupe {g} invalide')
        return v


# --------------------------------------------------------------------------------------------- système
class Quota(M):
    volume: str = Field(pattern=NOM)
    subpath: str = Field(min_length=1)
    project_id: int = Field(ge=1000, le=999999)
    soft_gib: int = Field(ge=0, le=1_000_000)
    hard_gib: int = Field(ge=1, le=1_000_000)

    @field_validator('subpath')
    @classmethod
    def _sp(cls, v):
        return sous_chemin(v)

    @model_validator(mode='after')
    def _s(self):
        if not self.subpath:
            raise ValueError('quota : sous-dossier requis')
        if self.soft_gib > self.hard_gib:
            raise ValueError('limite douce > limite dure')
        return self


class UserQuota(M):
    """Quota par utilisateur sur un volume : ZFS userquota@ (limite dure seulement), ext4/XFS quotas utilisateur."""
    volume: str = Field(pattern=NOM)
    user: str = Field(pattern=PRINCIPAL)          # compte local ou DOMAINE\\nom (AD, résolu par winbind)
    soft_gib: int = Field(default=0, ge=0, le=1_000_000)
    hard_gib: int = Field(ge=1, le=1_000_000)

    @model_validator(mode='after')
    def _s(self):
        if self.soft_gib > self.hard_gib:
            raise ValueError('limite douce > limite dure')
        return self


JOB_KINDS = ('md-check', 'zfs-scrub', 'smart-long')


class StorageJob(M):
    """Tâche planifiée de vérification : RAID md (check), scrub ZFS, test SMART long des disques d'un agrégat."""
    name: str = Field(pattern=NOM)
    kind: Literal['md-check', 'zfs-scrub', 'smart-long']
    target: str = Field(pattern=NOM)              # nom du RAID ou du pool (smart-long : ses disques membres)
    schedule: Literal['daily', 'weekly', 'monthly']
    at: str = Field(default='02:00', pattern=r'^([01]\d|2[0-3]):[0-5]\d$')
    weekday: Literal['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] = 'Sun'
    day: int = Field(default=1, ge=1, le=28)      # monthly : jour du mois
    enabled: bool = True


class SnapshotPolicy(M):
    name: str = Field(pattern=NOM)
    volume: str = Field(pattern=NOM)
    schedule: Literal['15min', 'hourly', 'daily', 'weekly'] = 'daily'
    at: str = Field(default='00:00', pattern=r'^([01]\d|2[0-3]):[0-5]\d$')   # heure (daily/weekly)
    weekday: Literal['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] = 'Sun'
    keep: int = Field(ge=1, le=1000)

    @field_validator('name')
    @classmethod
    def _n(cls, v):
        if v.startswith('krepl-'):
            raise ValueError('préfixe « krepl- » réservé aux snapshots de réplication')
        return v


class Service(M):
    name: Literal['nfs', 'smb', 'iscsi', 'nvmet', 'ssh', 'smartd']
    enabled: bool


class SmbGlobals(M):
    workgroup: str = Field(default='WORKGROUP', pattern=r'^[A-Za-z0-9-]{1,15}$')
    server_string: str = Field(default='kstore', pattern=r'^[A-Za-z0-9 _.-]{0,64}$')
    min_protocol: Literal['SMB2', 'SMB3'] = 'SMB2'
    smb_encrypt: Literal['off', 'if_required', 'desired', 'required'] = 'if_required'
    interfaces: list[str] = Field(default_factory=list, max_length=8)   # IP ou noms d'interface ; vide = toutes

    @field_validator('interfaces')
    @classmethod
    def _i(cls, v):
        for x in v:
            if not (re.fullmatch(IFACE, x) or _is_ip(x)):
                raise ValueError(f'interface {x} invalide')
        return v


def _is_ip(x: str) -> bool:
    try:
        ipaddress.ip_interface(x)
        return True
    except ValueError:
        return False


class NfsGlobals(M):
    versions: list[Literal['3', '4.1', '4.2']] = Field(default_factory=lambda: ['3', '4.1', '4.2'], min_length=1)
    threads: int = Field(default=16, ge=1, le=256)
    listen: str | None = None          # adresse IP d'écoute de nfsd ; None = toutes

    @field_validator('listen')
    @classmethod
    def _l(cls, v):
        if v is not None and not _is_ip(v):
            raise ValueError('adresse IP attendue')
        return v


SEVERITES = ('emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug')
HOTE = r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'


class Syslog(M):
    """Envoi des journaux vers un serveur syslog distant (rsyslog, omfwd ; file d'attente disque si absent)."""
    host: str = Field(max_length=253)
    port: int = Field(default=514, ge=1, le=65535)
    protocol: Literal['udp', 'tcp', 'tls'] = 'udp'
    severity: Literal['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'] = 'info'
    ca: str | None = Field(default=None, max_length=50_000)   # PEM de l'autorité du serveur (TLS) ; absent : TLS anonyme

    @field_validator('host')
    @classmethod
    def _h(cls, v):
        v = v.strip()
        try:
            ipaddress.ip_address(v)
            return v
        except ValueError:
            pass
        if not re.fullmatch(HOTE, v):
            raise ValueError('adresse IP ou nom d\'hôte attendu')
        return v

    @field_validator('ca')
    @classmethod
    def _ca(cls, v):
        if v is None or not v.strip():
            return None
        v = v.strip().replace('\r\n', '\n') + '\n'
        if not re.fullmatch(r'(?:-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?)+', v):
            raise ValueError('certificat PEM (BEGIN CERTIFICATE) attendu')
        return v

    @model_validator(mode='after')
    def _tls(self):
        if self.ca and self.protocol != 'tls':
            raise ValueError('certificat d\'autorité : seulement avec le protocole TLS')
        return self


# --------------------------------------------------------------------------------------------- alertes par e-mail
# Adresse e-mail : forme courante (RFC 5321, partie locale sans guillemets), jamais de retour à la ligne (pas
# d'injection d'en-tête). Les mots de passe et jetons ne sont jamais ici : ils sont chiffrés par le moteur dans
# /etc/kstore/alertes/ (kstore/agent/alertes.py).
EMAIL = (r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
         r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
GUID = r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
TENANT = r'^(?:common|organizations|consumers|[0-9a-fA-F-]{36}|[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+)$'


def _hote(v: str) -> str:
    v = v.strip()
    try:
        ipaddress.ip_address(v)
        return v
    except ValueError:
        pass
    if not re.fullmatch(HOTE, v):
        raise ValueError('adresse IP ou nom d\'hôte attendu')
    return v


class Smtp(M):
    """Serveur d'envoi. provider : générique (relais), Gmail (mot de passe d'application) ou Microsoft (OAuth 2.0)."""
    provider: Literal['generic', 'gmail', 'microsoft'] = 'generic'
    host: str = Field(max_length=253)
    port: int = Field(default=587, ge=1, le=65535)
    security: Literal['starttls', 'tls', 'none'] = 'starttls'      # tls = TLS implicite (465)
    verify_tls: bool = True        # faux : relais interne à certificat non vérifiable (chiffré sans vérifier)
    auth: Literal['none', 'password', 'xoauth2'] = 'password'
    username: str | None = Field(default=None, max_length=254, pattern=r'^[^\x00-\x1f\x7f]+$')
    sender: str = Field(max_length=254, pattern=EMAIL)
    sender_name: str = Field(default='kstore', max_length=64, pattern=r'^[^\x00-\x1f\x7f"<>]*$')
    oauth_tenant: str | None = Field(default=None, pattern=TENANT)      # Microsoft : locataire Entra ID
    oauth_client_id: str | None = Field(default=None, pattern=GUID)     # Microsoft : ID d'application (client)

    @field_validator('host')
    @classmethod
    def _h(cls, v):
        return _hote(v)

    @model_validator(mode='after')
    def _coherence(self):
        if self.auth != 'none' and not self.username:
            raise ValueError('SMTP : compte requis pour l\'authentification')
        if self.auth != 'none' and self.security == 'none':
            raise ValueError('SMTP : authentification sans chiffrement refusée (choisir STARTTLS ou TLS)')
        if self.auth == 'xoauth2':
            if self.provider != 'microsoft':
                raise ValueError('OAuth 2.0 (XOAUTH2) : fournisseur Microsoft seulement')
            if not (self.oauth_tenant and self.oauth_client_id):
                raise ValueError('OAuth 2.0 : locataire et ID d\'application (client) requis')
        if self.provider == 'gmail' and self.auth != 'password':
            raise ValueError('Gmail : compte et mot de passe d\'application requis')
        return self


class Destinataire(M):
    address: str = Field(max_length=254, pattern=EMAIL)
    kind: Literal['alerts', 'report', 'both'] = 'both'


class Alertes(M):
    """Alertes immédiates (un e-mail par problème, rappel, « résolu ») et rapport programmé."""
    enabled: bool = True
    smtp: Smtp
    recipients: list[Destinataire] = Field(default_factory=list, max_length=32)
    lang: Literal['fr', 'en'] = 'fr'
    volume_pct: int = Field(default=85, ge=50, le=99)          # volume presque plein (% occupé)
    cert_days: int = Field(default=21, ge=1, le=365)           # certificat qui expire dans moins de N jours
    reminder_hours: int = Field(default=24, ge=0, le=720)      # 0 = pas de rappel
    resolved: bool = True                                      # e-mail « résolu » au retour à la normale
    report: Literal['off', 'daily', 'weekly'] = 'daily'
    report_at: str = Field(default='08:00', pattern=r'^([01]\d|2[0-3]):[0-5]\d$')
    report_weekday: Literal['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] = 'Mon'

    @field_validator('recipients')
    @classmethod
    def _r(cls, v):
        vus = [d.address.lower() for d in v]
        if len(set(vus)) != len(vus):
            raise ValueError('destinataire en double')
        return v


class Metriques(M):
    """Point d'accès Prometheus /metrics : jeton d'API (rôle Lecteur) par défaut, ou ouvert sans authentification."""
    public: bool = False


# --------------------------------------------------------------------------------------------- stockage objet S3
BUCKET = r'^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$'
CLE_S3 = r'^KS[A-Z0-9]{18}$'
PORTS_RESERVES = {22, 53, 80, 111, 443, 445, 2049, 3260, 4420, 7788, 7789, 7790, 7791, 7796, 20048}


class S3Bucket(M):
    name: str = Field(pattern=BUCKET)
    volume: str = Field(pattern=NOM)
    subpath: str = ''              # vide : <volume>/s3/<bucket>

    @field_validator('name')
    @classmethod
    def _n(cls, v):
        if '..' in v or '.-' in v or '-.' in v or re.fullmatch(r'\d+\.\d+\.\d+\.\d+', v):
            raise ValueError('nom de bucket S3 invalide')
        return v

    @field_validator('subpath')
    @classmethod
    def _sp(cls, v):
        return sous_chemin(v)

    @property
    def dossier(self) -> str:
        return self.subpath or f's3/{self.name}'


class S3Key(M):
    access_key: str = Field(pattern=CLE_S3)          # secret chiffré : /etc/kstore/secrets/s3-<clé en minuscules>
    name: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9 _.@-]{0,63}$')
    buckets: list[str] = Field(min_length=1, max_length=100)    # noms, ou ["*"]
    access: Literal['rw', 'ro'] = 'rw'

    @field_validator('buckets')
    @classmethod
    def _b(cls, v):
        for b in v:
            if b != '*' and not re.fullmatch(BUCKET, b):
                raise ValueError(f'bucket {b} invalide')
        if '*' in v and len(v) > 1:
            raise ValueError('« * » (tous les buckets) seul')
        return v


class S3Config(M):
    """Passerelle S3 kstore-s3gw (kstore/s3gw.py) : buckets = dossiers des volumes, HTTPS avec le certificat kstore."""
    enabled: bool = True
    address: str = '0.0.0.0'
    port: int = Field(default=9000, ge=1024, le=65535)
    region: str = Field(default='us-east-1', pattern=r'^[a-z0-9-]{1,32}$')
    buckets: list[S3Bucket] = Field(default_factory=list, max_length=100)
    keys: list[S3Key] = Field(default_factory=list, max_length=100)

    @field_validator('address')
    @classmethod
    def _a(cls, v):
        return str(ipaddress.ip_address(v))

    @field_validator('port')
    @classmethod
    def _p(cls, v):
        if v in PORTS_RESERVES:
            raise ValueError(f'port {v} déjà utilisé par un autre service de kstore')
        return v


# --------------------------------------------------------------------------------------------- réplication
class Replication(M):
    """Réplication asynchrone d'un volume vers un kstore distant appairé (sauvegarde hors site)."""
    name: str = Field(pattern=NOM)
    volume: str = Field(pattern=NOM)
    target: str = Field(pattern=NOM)                 # cible appairée (/etc/kstore/repl/cibles.json)
    schedule: Literal['15min', 'hourly', 'daily', 'weekly'] = 'daily'
    at: str = Field(default='01:00', pattern=r'^([01]\d|2[0-3]):[0-5]\d$')
    weekday: Literal['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] = 'Sun'
    keep: int = Field(default=14, ge=1, le=1000)      # versions gardées sur la cible
    bwlimit_mib: int = Field(default=0, ge=0, le=100_000)   # Mo/s ; 0 = sans limite
    enabled: bool = True


class ReplRecv(M):
    """Ce kstore reçoit des réplications : service SSH dédié (kstore-repl-sshd), compte kstore-repl à commande
    forcée. Volumes ZFS reçus dans <zpool>/kstore-repl/<source>/<volume> ; volumes LVM dans des versions de dossiers
    sous <volume>/kstore-repl/<source>/<volume>/."""
    port: int = Field(default=2222, ge=1024, le=65535)
    zpool: str | None = Field(default=None, pattern=NOM)
    volume: str | None = Field(default=None, pattern=NOM)

    @field_validator('port')
    @classmethod
    def _p(cls, v):
        if v in PORTS_RESERVES:
            raise ValueError(f'port {v} déjà utilisé par un autre service de kstore')
        return v

    @model_validator(mode='after')
    def _d(self):
        if not self.zpool and not self.volume:
            raise ValueError('réception : un pool ZFS et/ou un volume de destination')
        return self


class DesiredState(M):
    """Document complet de l'état désiré (une révision)."""
    format: Literal[1] = 1
    raids: list[RaidArray] = Field(default_factory=list)
    zpools: list[ZPool] = Field(default_factory=list)
    volume_groups: list[VolumeGroup] = Field(default_factory=list)
    volumes: list[Volume] = Field(default_factory=list)
    nfs_globals: NfsGlobals = Field(default_factory=NfsGlobals)
    nfs_exports: list[NfsExport] = Field(default_factory=list)
    smb_globals: SmbGlobals = Field(default_factory=SmbGlobals)
    smb_shares: list[SmbShare] = Field(default_factory=list)
    iscsi_targets: list[IscsiTarget] = Field(default_factory=list)
    nvme_subsystems: list[NvmeSubsystem] = Field(default_factory=list)
    groups: list[LocalGroup] = Field(default_factory=list)
    users: list[LocalUser] = Field(default_factory=list)
    quotas: list[Quota] = Field(default_factory=list)
    user_quotas: list[UserQuota] = Field(default_factory=list)
    storage_jobs: list[StorageJob] = Field(default_factory=list)
    snapshot_policies: list[SnapshotPolicy] = Field(default_factory=list)
    services: list[Service] = Field(default_factory=list)
    syslog: Syslog | None = None
    alerts: Alertes | None = None
    metrics: Metriques | None = None
    s3: S3Config | None = None
    replications: list[Replication] = Field(default_factory=list)
    repl_recv: ReplRecv | None = None

    @model_validator(mode='after')
    def _coherence(self):
        def uniques(items, key, quoi):
            vus = set()
            for i in items:
                k = key(i)
                if k in vus:
                    raise ValueError(f'{quoi} en double : {k}')
                vus.add(k)
        uniques(self.raids, lambda x: x.name, 'RAID')
        uniques(self.zpools, lambda x: x.name, 'pool ZFS')
        uniques(self.volume_groups, lambda x: x.name, 'groupe de volumes')
        uniques(self.volumes, lambda x: x.name, 'volume')
        uniques(self.nfs_exports, lambda x: x.key, 'export NFS')
        uniques(self.smb_shares, lambda x: x.name.lower(), 'partage SMB')
        uniques(self.iscsi_targets, lambda x: x.iqn, 'cible iSCSI')
        uniques(self.nvme_subsystems, lambda x: x.nqn, 'sous-système NVMe')
        uniques(self.groups, lambda x: x.name, 'groupe')
        uniques(self.groups, lambda x: x.gid, 'GID')
        uniques(self.users, lambda x: x.name, 'utilisateur')
        uniques(self.users, lambda x: x.uid, 'UID')
        uniques(self.quotas, lambda x: (x.volume, x.subpath), 'quota')
        uniques(self.quotas, lambda x: (x.volume, x.project_id), 'projet de quota')
        uniques(self.user_quotas, lambda x: (x.volume, x.user.lower()), 'quota utilisateur')
        uniques(self.storage_jobs, lambda x: x.name, 'tâche planifiée')
        uniques(self.snapshot_policies, lambda x: x.name, 'politique de snapshots')
        uniques(self.services, lambda x: x.name, 'service')
        # disques utilisés une seule fois
        utilises: list[str] = []
        for r in self.raids:
            utilises += r.disks + r.spares
        for z in self.zpools:
            utilises += z.disks + z.spares + z.cache + z.log
        for vg in self.volume_groups:
            utilises += [p for p in vg.pvs if p.startswith('/dev/disk/')]
        utilises += [v.disk for v in self.volumes if v.disk]
        utilises += [d for v in self.volumes for d in v.jbod]
        utilises += [v.cache for v in self.volumes if v.cache]
        doublons = {d for d in utilises if utilises.count(d) > 1}
        if doublons:
            raise ValueError(f'disque utilisé deux fois : {", ".join(sorted(doublons))}')
        raids = {r.name for r in self.raids}
        mds_pv = [p for vg in self.volume_groups for p in vg.pvs if p.startswith('/dev/md/')]
        mds_vol = [v.md for v in self.volumes if v.md]
        for m in [p.rsplit('/', 1)[1] for p in mds_pv] + mds_vol:
            if m not in raids:
                raise ValueError(f'RAID {m} inexistant')
        if len(set(mds_pv + [f'/dev/md/{m}' for m in mds_vol])) != len(mds_pv) + len(mds_vol):
            raise ValueError('RAID utilisé deux fois')
        vgs = {v.name: v for v in self.volume_groups}
        pools = {z.name for z in self.zpools}
        vols = {v.name: v for v in self.volumes}
        for v in self.volumes:
            if v.vg and v.vg not in vgs:
                raise ValueError(f'volume {v.name} : groupe {v.vg} inexistant')
            if v.thin and v.vg and not vgs[v.vg].thin_pool:
                raise ValueError(f'volume {v.name} : le groupe {v.vg} n\'a pas de pool fin')
            if v.zpool and v.zpool not in pools:
                raise ValueError(f'volume {v.name} : pool {v.zpool} inexistant')
        for e in self.nfs_exports:
            if e.volume not in vols or vols[e.volume].fs == 'none':
                raise ValueError(f'export NFS : volume {e.volume} absent ou sans système de fichiers')
        for s in self.smb_shares:
            if s.volume not in vols or vols[s.volume].fs == 'none':
                raise ValueError(f'partage {s.name} : volume {s.volume} absent ou sans système de fichiers')
            if s.shadow_copy and not any(p.volume == s.volume for p in self.snapshot_policies):
                raise ValueError(f'partage {s.name} : « Versions précédentes » sans politique de snapshots')
        bloc_utilise: list[str] = []
        for t in self.iscsi_targets:
            for lun in t.luns:
                if lun.volume not in vols or vols[lun.volume].fs != 'none':
                    raise ValueError(f'LUN {lun.lun} : volume bloc (fs none) {lun.volume} requis')
                bloc_utilise.append(lun.volume)
        for ns in self.nvme_subsystems:
            for n in ns.namespaces:
                if n.volume not in vols or vols[n.volume].fs != 'none':
                    raise ValueError(f'namespace {n.nsid} : volume bloc (fs none) {n.volume} requis')
                bloc_utilise.append(n.volume)
        if len(set(bloc_utilise)) != len(bloc_utilise):
            raise ValueError('un volume bloc ne peut être exporté qu\'une fois (iSCSI ou NVMe/TCP)')
        groupes = {g.name for g in self.groups}
        for u in self.users:
            for g in u.groups + ([u.primary_group] if u.primary_group else []):
                if g not in groupes:
                    raise ValueError(f'utilisateur {u.name} : groupe {g} non géré par kstore')
        for q in self.quotas:
            v = vols.get(q.volume)
            if not v or not (v.fs == 'zfs' or (v.fs in ('ext4', 'xfs') and v.quota)):
                raise ValueError(f'quota : volume {q.volume} ext4/xfs avec quotas, ou dataset ZFS, requis')
            if v.fs == 'zfs' and q.soft_gib:
                raise ValueError(f'quota {q.volume}/{q.subpath} : ZFS n\'a pas de limite douce (seuil d\'alerte à 0)')
        for q in self.user_quotas:
            v = vols.get(q.volume)
            if not v or not (v.fs == 'zfs' or (v.fs in ('ext4', 'xfs') and v.quota)):
                raise ValueError(f'quota utilisateur : volume {q.volume} ext4/xfs avec quotas, ou dataset ZFS, requis')
            if v.fs == 'zfs' and q.soft_gib:
                raise ValueError(f'quota utilisateur {q.user} : ZFS n\'a pas de limite douce (seuil d\'alerte à 0)')
        raids_par_nom = {r.name: r for r in self.raids}
        for j in self.storage_jobs:
            if j.kind == 'md-check' and j.target not in raids_par_nom:
                raise ValueError(f'tâche {j.name} : RAID {j.target} inexistant')
            if j.kind == 'md-check' and raids_par_nom[j.target].level == '0':
                raise ValueError(f'tâche {j.name} : vérification sans objet sur un RAID {raids_par_nom[j.target].level} '
                                 '(aucune redondance à comparer)')
            if j.kind == 'zfs-scrub' and j.target not in pools:
                raise ValueError(f'tâche {j.name} : pool {j.target} inexistant')
            if j.kind == 'smart-long' and j.target not in raids_par_nom and j.target not in pools:
                raise ValueError(f'tâche {j.name} : RAID ou pool {j.target} inexistant')
        for v in self.volumes:
            if v.cache and v.vg and v.vg in vgs and v.cache in vgs[v.vg].pvs:
                raise ValueError(f'volume {v.name} : le disque de cache ne doit pas être un PV déclaré du groupe')
        for p in self.snapshot_policies:
            v = vols.get(p.volume)
            if not v or not ((v.vg and v.thin) or v.zpool):
                raise ValueError(f'politique {p.name} : volume LVM fin ou ZFS requis')
        if self.s3:
            uniques(self.s3.buckets, lambda x: x.name, 'bucket S3')
            uniques(self.s3.keys, lambda x: x.access_key, 'clé S3')
            noms = {b.name for b in self.s3.buckets}
            for b in self.s3.buckets:
                if b.volume not in vols or vols[b.volume].fs == 'none':
                    raise ValueError(f'bucket {b.name} : volume {b.volume} absent ou sans système de fichiers')
            dossiers = [(b.volume, b.dossier) for b in self.s3.buckets]
            for i, (vo, d) in enumerate(dossiers):
                for vo2, d2 in dossiers[i + 1:]:
                    if vo == vo2 and (d == d2 or d.startswith(d2 + '/') or d2.startswith(d + '/')):
                        raise ValueError(f'buckets S3 : dossiers {d} et {d2} imbriqués')
            for k in self.s3.keys:
                for b in k.buckets:
                    if b != '*' and b not in noms:
                        raise ValueError(f'clé {k.name} : bucket {b} inexistant')
        uniques(self.replications, lambda x: x.name, 'réplication')
        uniques(self.replications, lambda x: (x.volume, x.target), 'réplication du volume vers la cible')
        for r in self.replications:
            v = vols.get(r.volume)
            if not v or not ((v.zpool and v.fs == 'zfs') or (v.vg and v.thin and v.fs in ('ext4', 'xfs'))):
                raise ValueError(f'réplication {r.name} : volume ZFS (dataset) ou LVM fin avec système de fichiers requis')
        if self.repl_recv:
            if self.repl_recv.zpool and self.repl_recv.zpool not in pools:
                raise ValueError(f'réception : pool {self.repl_recv.zpool} inexistant')
            rv = vols.get(self.repl_recv.volume) if self.repl_recv.volume else None
            if self.repl_recv.volume and (not rv or rv.fs not in ('ext4', 'xfs', 'zfs')):
                raise ValueError(f'réception : volume {self.repl_recv.volume} absent ou sans système de fichiers')
        return self


def empty_state() -> DesiredState:
    return DesiredState()
