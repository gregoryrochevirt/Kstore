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
class RaidArray(M):
    name: str = Field(pattern=NOM)
    level: Literal['0', '1', '5', '6', '10']
    disks: list[str] = Field(min_length=2, max_length=32)

    @field_validator('disks')
    @classmethod
    def _d(cls, v):
        for d in v:
            if not re.fullmatch(BYID, d):
                raise ValueError(f'disque {d} : chemin /dev/disk/by-id/ attendu')
        if len(set(v)) != len(v):
            raise ValueError('disque en double')
        return v

    @model_validator(mode='after')
    def _n(self):
        mini = {'0': 2, '1': 2, '5': 3, '6': 4, '10': 4}[self.level]
        if len(self.disks) < mini:
            raise ValueError(f'RAID {self.level} : {mini} disques minimum')
        return self


class ZPool(M):
    name: str = Field(pattern=NOM)
    layout: Literal['stripe', 'mirror', 'raidz1', 'raidz2']
    disks: list[str] = Field(min_length=1, max_length=32)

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


class Volume(M):
    name: str = Field(pattern=NOM)
    # support : exactement un de vg (LVM), disk (disque entier, sans LVM), md (RAID sans LVM), zpool (ZFS)
    vg: str | None = Field(default=None, pattern=NOM)
    disk: str | None = Field(default=None, pattern=BYID)
    md: str | None = Field(default=None, pattern=NOM)
    zpool: str | None = Field(default=None, pattern=NOM)
    size_gib: int | None = Field(default=None, ge=1, le=1_000_000)   # LVM / zvol ; sinon taille du support
    thin: bool = False
    fs: Literal['ext4', 'xfs', 'zfs', 'none'] = 'ext4'
    acl_master: Literal['smb', 'posix'] = 'posix'
    quota: bool = True        # quotas projet actifs (ext4 / xfs)

    @model_validator(mode='after')
    def _support(self):
        supports = [x for x in (self.vg, self.disk, self.md, self.zpool) if x]
        if len(supports) != 1:
            raise ValueError('un seul support : vg, disk, md ou zpool')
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
    recycle: bool = False
    audit: bool = False
    guest_ok: bool = False
    acl: list[AclEntry] = Field(default_factory=list, max_length=64)

    @field_validator('subpath')
    @classmethod
    def _sp(cls, v):
        return sous_chemin(v)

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


class SnapshotPolicy(M):
    name: str = Field(pattern=NOM)
    volume: str = Field(pattern=NOM)
    schedule: Literal['15min', 'hourly', 'daily', 'weekly']
    at: str = Field(default='00:00', pattern=r'^([01]\d|2[0-3]):[0-5]\d$')   # heure (daily/weekly)
    weekday: Literal['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] = 'Sun'
    keep: int = Field(ge=1, le=1000)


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
    snapshot_policies: list[SnapshotPolicy] = Field(default_factory=list)
    services: list[Service] = Field(default_factory=list)
    syslog: Syslog | None = None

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
        uniques(self.snapshot_policies, lambda x: x.name, 'politique de snapshots')
        uniques(self.services, lambda x: x.name, 'service')
        # disques utilisés une seule fois
        utilises: list[str] = []
        for r in self.raids:
            utilises += r.disks
        for z in self.zpools:
            utilises += z.disks
        for vg in self.volume_groups:
            utilises += [p for p in vg.pvs if p.startswith('/dev/disk/')]
        utilises += [v.disk for v in self.volumes if v.disk]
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
            if q.volume not in vols or vols[q.volume].fs not in ('ext4', 'xfs') or not vols[q.volume].quota:
                raise ValueError(f'quota : volume {q.volume} ext4/xfs avec quotas requis')
        for p in self.snapshot_policies:
            v = vols.get(p.volume)
            if not v or not ((v.vg and v.thin) or v.zpool):
                raise ValueError(f'politique {p.name} : volume LVM fin ou ZFS requis')
        return self


def empty_state() -> DesiredState:
    return DesiredState()
