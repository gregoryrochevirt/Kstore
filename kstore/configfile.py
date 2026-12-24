"""Fichier de configuration de kstore (format « kstore-config », version 1) — 1.7.0.

Un seul document (YAML, ou JSON qui en est un sous-ensemble) décrit une machine kstore entière : installation
(langue, clavier, disque système, miroir), système (nom, fuseau, NTP), réseau de management (DHCP / IP fixe / VLAN)
ou document réseau complet de la page Réseau, compte admin local (hash scrypt), annuaire (Keycloak OIDC, jonction AD),
haute disponibilité, état désiré du stockage (DesiredState de kstore/schema.py) et options.

Secrets (TOTP du compte admin, mot de passe de jonction AD, secret du client OIDC, jeton d'appairage HA, secrets CHAP,
mots de passe SMB des utilisateurs, jeton de mise à jour) : JAMAIS en clair dans le fichier. Ils sont soit absents,
soit chiffrés ensemble dans la section « secrets » (AES-256-GCM, clé dérivée de la phrase de passe par scrypt
N=2^15 r=8 p=1, sel 16 octets, nonce 12 octets, données associées « kstore-config-file-1 »). L'appli autonome
kstore-config (Rust, tools/kstore-config) produit exactement le même chiffrement.

Ce module est la référence des règles de validation : le schéma JSON publié (docs/kstore-config.schema.json) en est
généré par tools/config-schema.py et l'appli kstore-config valide avec lui (règles de champ) et avec ses propres
contrôles de cohérence, vérifiés identiques à ceux d'ici par tests/unit/test_configfile.py (corpus commun).
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .schema import DesiredState, BYID, NOM, NOM_COMPTE, SECRET_REF

FORMAT = 'kstore-config'
VERSION = 1
AAD = b'kstore-config-file-1'
KDF = 'scrypt-n15-r8-p1'
CIPHER = 'AES-256-GCM'

HOSTNAME = r'^[a-z][a-z0-9-]{0,14}$'                 # limite NetBIOS (15) ; même règle que agent/system.py
TZ = r'^[A-Za-z]+(?:/[A-Za-z0-9_+-]+){0,2}$'
NTP = r'^[a-z0-9]([a-z0-9.-]{0,250})$'
IFNAME = r'^[a-z][a-z0-9.]{1,14}$'
ADMIN = r'^[a-z][a-z0-9_-]{2,31}$'
SCRYPT_HASH = r'^scrypt\$15\$8\$1\$[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=$'
CRYPT_HASH = r'^\$(?:6|y|5)\$[./A-Za-z0-9$=,]{8,200}$'   # mot de passe console (sha512-crypt / yescrypt)
KEYMAP = r'^[a-z]{2,3}(?:\([a-z0-9_]{1,20}\))?$'
REALM = r'^[a-z0-9]([a-z0-9-]{0,62}\.)+[a-z]{2,63}$'      # mêmes règles que agent/identity.py
AD_USER = r'^[A-Za-z0-9._-]{1,64}(@[A-Za-z0-9.-]{1,200})?$'
OU = r'^[A-Za-z0-9 =,_.-]{1,250}$'
B64 = r'^[A-Za-z0-9+/]+={0,2}$'
SSH_KEY = r'^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/]+={0,3}( [ -~]{0,200})?$'
HTTPS_URL = r'^https://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~%/-]*)?$'
PUBLIC_URL = r'^https://[A-Za-z0-9.:\[\]-]+$'
GROUPE_OIDC = r'^[A-Za-z0-9 _./-]{1,128}$'
CLAIM = r'^[A-Za-z0-9._-]{1,64}$'

SECTIONS = ('install', 'system', 'network', 'admin', 'console', 'directory', 'ha', 'storage', 'options')


class M(BaseModel):
    model_config = ConfigDict(extra='forbid')


def _ipv4_iface(v: str) -> str:
    try:
        i = ipaddress.ip_interface(v)
    except ValueError:
        raise ValueError('adresse IPv4 avec préfixe attendue (ex. 192.0.2.20/24)') from None
    if i.version != 4 or '/' not in v:
        raise ValueError('adresse IPv4 avec préfixe attendue (ex. 192.0.2.20/24)')
    return str(i)


def _ip(v: str) -> str:
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise ValueError('adresse IP attendue') from None


# --------------------------------------------------------------------------------------------- installation (ISO)
class Install(M):
    """Lu uniquement par l'assistant d'installation de l'ISO (iso/setup/), ignoré par une machine installée."""
    language: Literal['fr', 'en'] | None = None
    keyboard: str | None = Field(default=None, pattern=KEYMAP)          # disposition xkb : fr, us, be, ch, de, gb…
    disks: list[str] = Field(default_factory=list, max_length=2)        # vide : le plus petit disque
    mirror: bool = False                                                # miroir RAID 1 sur les 2 disques
    unattended: bool = False                                            # aucune question, même si le fichier est incomplet

    @field_validator('disks')
    @classmethod
    def _d(cls, v):
        for d in v:
            if not (re.fullmatch(BYID, d) or re.fullmatch(r'^/dev/(?:sd[a-z]{1,2}|vd[a-z]{1,2}|nvme\d{1,2}n\d{1,2}|xvd[a-z])$', d)):
                raise ValueError(f'disque {d} : /dev/disk/by-id/…, /dev/sdX, /dev/vdX ou /dev/nvmeXnY attendu')
        if len(set(v)) != len(v):
            raise ValueError('disque en double')
        return v

    @model_validator(mode='after')
    def _m(self):
        if self.mirror and len(self.disks) != 2:
            raise ValueError('miroir : exactement 2 disques')
        if not self.mirror and len(self.disks) > 1:
            raise ValueError('un seul disque système sans miroir')
        return self


# --------------------------------------------------------------------------------------------- système
class System(M):
    hostname: str | None = Field(default=None, pattern=HOSTNAME)
    timezone: str | None = Field(default=None, pattern=TZ)
    ntp: list[str] | None = Field(default=None, max_length=8)

    @field_validator('ntp')
    @classmethod
    def _n(cls, v):
        for s in v or []:
            if not re.fullmatch(NTP, s):
                raise ValueError(f'serveur NTP {s} invalide')
        return v


# --------------------------------------------------------------------------------------------- réseau
class Management(M):
    """Réseau de management simple (installation, premier démarrage) : une carte, DHCP ou IP fixe, VLAN facultatif."""
    interface: str | None = Field(default=None, pattern=IFNAME)    # vide : première carte Ethernet
    mode: Literal['dhcp', 'static'] = 'dhcp'
    address: str | None = None                                     # IPv4/préfixe (static)
    gateway: str | None = None
    dns: list[str] = Field(default_factory=list, max_length=6)
    search: list[str] = Field(default_factory=list, max_length=6)
    vlan: int | None = Field(default=None, ge=1, le=4094)

    @field_validator('address')
    @classmethod
    def _a(cls, v):
        return None if v is None else _ipv4_iface(v)

    @field_validator('gateway')
    @classmethod
    def _g(cls, v):
        if v is None:
            return None
        v = _ip(v)
        if ipaddress.ip_address(v).version != 4:
            raise ValueError('passerelle IPv4 attendue')
        return v

    @field_validator('dns')
    @classmethod
    def _dns(cls, v):
        return [_ip(x) for x in v]

    @field_validator('search')
    @classmethod
    def _s(cls, v):
        for d in v:
            if not re.fullmatch(r'^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$', d):
                raise ValueError(f'domaine de recherche {d} invalide')
        return v

    @model_validator(mode='after')
    def _m(self):
        if self.mode == 'static':
            if not self.address:
                raise ValueError('IP fixe : adresse requise')
            if self.gateway and ipaddress.ip_address(self.gateway) not in ipaddress.ip_interface(self.address).network:
                raise ValueError(f'passerelle {self.gateway} hors du réseau {ipaddress.ip_interface(self.address).network}')
        elif self.address or self.gateway:
            raise ValueError('DHCP : ni adresse ni passerelle')
        return self


class NetRoute(M):
    to: str
    via: str
    metric: int | None = Field(default=None, ge=0, le=65535)

    @field_validator('to')
    @classmethod
    def _t(cls, v):
        if v == 'default':
            return v
        try:
            return str(ipaddress.ip_network(v, strict=False))
        except ValueError:
            raise ValueError('destination : réseau CIDR ou default') from None

    @field_validator('via')
    @classmethod
    def _v(cls, v):
        return _ip(v)


class NetAddr(M):
    name: str = Field(pattern=IFNAME)
    role: Literal['mgmt', 'storage', 'replication', 'member'] | None = None
    dhcp4: bool = False
    dhcp6: bool = False
    addresses: list[str] = Field(default_factory=list, max_length=16)
    gateway4: str | None = None
    gateway6: str | None = None
    dns: list[str] = Field(default_factory=list, max_length=6)
    search: list[str] = Field(default_factory=list, max_length=6)
    routes: list[NetRoute] = Field(default_factory=list, max_length=64)
    mtu: int = Field(default=1500, ge=576, le=9216)

    @field_validator('addresses')
    @classmethod
    def _a(cls, v):
        out = []
        for a in v:
            try:
                out.append(str(ipaddress.ip_interface(a)))
            except ValueError:
                raise ValueError(f'adresse {a} invalide') from None
        return out

    @field_validator('gateway4', 'gateway6')
    @classmethod
    def _g(cls, v):
        return None if v is None else _ip(v)

    @field_validator('dns')
    @classmethod
    def _d(cls, v):
        return [_ip(x) for x in v]


class NetEthernet(NetAddr):
    pass


class NetBond(NetAddr):
    interfaces: list[str] = Field(min_length=1, max_length=8)
    mode: Literal['active-backup', '802.3ad'] = 'active-backup'
    lacp_rate: Literal['slow', 'fast'] = 'slow'
    hash_policy: Literal['layer2', 'layer3+4', 'layer2+3'] = 'layer3+4'


class NetBridge(NetAddr):
    interfaces: list[str] = Field(default_factory=list, max_length=8)
    stp: bool = False


class NetVlan(NetAddr):
    id: int = Field(ge=1, le=4094)
    link: str = Field(pattern=IFNAME)


class FirewallRule(M):
    service: Literal['web', 'ssh', 'nfs', 'smb', 'iscsi', 'nvme']
    sources: list[str] = Field(default_factory=list, max_length=64)
    interfaces: list[str] = Field(default_factory=list, max_length=16)

    @field_validator('sources')
    @classmethod
    def _s(cls, v):
        out = []
        for s in v:
            try:
                out.append(str(ipaddress.ip_network(s, strict=False)))
            except ValueError:
                raise ValueError(f'source {s} : réseau CIDR attendu') from None
        return out


class Firewall(M):
    enabled: bool = False
    rules: list[FirewallRule] = Field(default_factory=list, max_length=64)

    @model_validator(mode='after')
    def _w(self):
        if self.enabled and not any(r.service == 'web' for r in self.rules):
            raise ValueError('pare-feu : une règle « web » est obligatoire (sinon l\'interface serait coupée)')
        return self


class NetworkFull(M):
    """Document réseau complet de la page Réseau (netplan : cartes, bonds, bridges, VLAN, pare-feu)."""
    ethernets: list[NetEthernet] = Field(default_factory=list, max_length=32)
    bonds: list[NetBond] = Field(default_factory=list, max_length=16)
    bridges: list[NetBridge] = Field(default_factory=list, max_length=16)
    vlans: list[NetVlan] = Field(default_factory=list, max_length=64)
    firewall: Firewall | None = None
    web_listen: str | None = None

    @field_validator('web_listen')
    @classmethod
    def _w(cls, v):
        return None if v is None else _ip(v)

    @model_validator(mode='after')
    def _c(self):
        noms = [e.name for e in self.ethernets + self.bonds + self.bridges + self.vlans]
        if len(set(noms)) != len(noms):
            raise ValueError('nom d\'interface en double')
        tous = self.ethernets + self.bonds + self.bridges + self.vlans
        if not any(e.addresses or e.dhcp4 or e.dhcp6 for e in tous):
            raise ValueError('aucune interface adressée : la machine serait injoignable')
        if sum(1 for e in tous if e.gateway4) > 1 or sum(1 for e in tous if e.gateway6) > 1:
            raise ValueError('une seule passerelle par défaut par famille')
        for v in self.vlans:
            if v.link not in noms:
                raise ValueError(f'VLAN {v.name} : interface parente {v.link} non déclarée')
        return self


class Network(M):
    management: Management | None = None
    full: NetworkFull | None = None

    @model_validator(mode='after')
    def _un(self):
        if self.management and self.full:
            raise ValueError('réseau : management OU full, pas les deux')
        return self


# --------------------------------------------------------------------------------------------- comptes
class Admin(M):
    """Compte admin local de secours. Le TOTP est enrôlé à la première connexion (ou repris des secrets chiffrés)."""
    username: str = Field(default='kstore-admin', pattern=ADMIN)
    password_hash: str = Field(pattern=SCRYPT_HASH)


class Console(M):
    """Compte console kstore-ops : appliqué à l'installation seulement (ISO)."""
    password_hash: str | None = Field(default=None, pattern=CRYPT_HASH)
    ssh_keys: list[str] = Field(default_factory=list, max_length=16)

    @field_validator('ssh_keys')
    @classmethod
    def _k(cls, v):
        for k in v:
            if not re.fullmatch(SSH_KEY, k.strip()):
                raise ValueError('clé SSH publique invalide (ssh-ed25519 / ssh-rsa / ecdsa-…)')
        return [k.strip() for k in v]


# --------------------------------------------------------------------------------------------- annuaire
class OidcRoles(M):
    admin: list[str] = Field(default_factory=list, max_length=32)
    operator: list[str] = Field(default_factory=list, max_length=32)
    reader: list[str] = Field(default_factory=list, max_length=32)

    @field_validator('admin', 'operator', 'reader')
    @classmethod
    def _g(cls, v):
        for g in v:
            if not re.fullmatch(GROUPE_OIDC, g):
                raise ValueError(f'groupe {g} invalide')
        return v


class Oidc(M):
    enabled: bool = False
    issuer: str = Field(default='', pattern=r'^(?:' + HTTPS_URL[1:-1] + r')?$')
    client_id: str = Field(default='kstore', pattern=r'^[A-Za-z0-9._-]{1,64}$')
    groups_claim: str = Field(default='groups', pattern=CLAIM)
    roles: OidcRoles = Field(default_factory=OidcRoles)
    public_url: str = Field(default='', pattern=r'^(?:' + PUBLIC_URL[1:-1] + r')?$')

    @field_validator('issuer')
    @classmethod
    def _i(cls, v):
        return v.rstrip('/')

    @model_validator(mode='after')
    def _e(self):
        if self.enabled and not self.issuer:
            raise ValueError('Keycloak activé : issuer requis')
        return self


class ActiveDirectory(M):
    realm: str = Field(pattern=REALM, max_length=200)              # domaine DNS (ex. exemple.lan)
    user: str | None = Field(default=None, pattern=AD_USER)   # compte de jonction ; mot de passe : secrets.ad_password
    ou: str | None = Field(default=None, pattern=OU)


class Directory(M):
    oidc: Oidc | None = None
    ad: ActiveDirectory | None = None


# --------------------------------------------------------------------------------------------- haute disponibilité
class HaReplication(M):
    ifaces: list[str] = Field(min_length=1, max_length=4)
    address: str

    @field_validator('ifaces')
    @classmethod
    def _i(cls, v):
        for x in v:
            if not re.fullmatch(IFNAME, x):
                raise ValueError(f'port {x} invalide')
        if len(set(v)) != len(v):
            raise ValueError('port en double')
        return v

    @field_validator('address')
    @classmethod
    def _a(cls, v):
        return _ipv4_iface(v)


class HaVlan(M):
    link: str = Field(pattern=IFNAME)
    id: int = Field(ge=1, le=4094)
    address: str | None = None

    @field_validator('address')
    @classmethod
    def _a(cls, v):
        return None if v is None else _ipv4_iface(v)


class Ha(M):
    """Création (« creer », 1er nœud) ou jonction (« rejoindre », jeton dans secrets.ha_jeton) d'un cluster actif /
    passif ou actif / actif. Paramètres de l'assistant HA (POST /api/ha/setup), revalidés par le moteur sur la machine
    (interfaces et disques présents). Le cluster à 3 nœuds se crée par l'assistant de la page HA."""
    mode: Literal['creer', 'rejoindre']
    cluster_mode: Literal['ap', 'aa'] = 'ap'
    cluster: str | None = Field(default=None, pattern=NOM)
    node: str | None = Field(default=None, pattern=NOM)
    peer: str | None = Field(default=None, pattern=NOM)
    peer_host: str | None = Field(default=None, pattern=r'^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$')
    local_ip: str | None = None
    peer_ip: str | None = None
    peer_mgmt: str | None = None
    vip: str | None = None
    vip_b: str | None = None
    prefix: int = Field(default=24, ge=8, le=32)
    iface: str | None = Field(default=None, pattern=IFNAME)
    mgmt_iface: str | None = Field(default=None, pattern=IFNAME)
    disk: str | None = Field(default=None, pattern=BYID)
    disk_b: str | None = Field(default=None, pattern=BYID)
    port_drbd: int = Field(default=7789, ge=1024, le=65535)
    port_ha: int = Field(default=7795, ge=1024, le=65535)
    replication: HaReplication | None = None
    vlan: HaVlan | None = None
    vlan_mgmt: HaVlan | None = None

    @field_validator('local_ip', 'peer_ip', 'peer_mgmt', 'vip', 'vip_b')
    @classmethod
    def _ips(cls, v):
        return None if v is None else _ip(v)

    @model_validator(mode='after')
    def _c(self):
        if self.mode == 'creer':
            manque = [k for k in ('cluster', 'node', 'peer', 'peer_ip', 'peer_mgmt', 'vip') if not getattr(self, k)]
            if not (self.local_ip or self.replication):
                manque.append('local_ip (ou replication)')
            if manque:
                raise ValueError('HA (creer) : champs requis : ' + ', '.join(manque))
            if self.node == self.peer:
                raise ValueError('HA : les deux nœuds doivent avoir des noms différents')
            if self.cluster_mode == 'aa' and not (self.vip_b and self.disk_b):
                raise ValueError('HA actif / actif : vip_b et disk_b requis')
        if not (self.iface or self.vlan):
            raise ValueError('HA : interface de stockage (iface) ou VLAN de stockage requis')
        if not (self.mgmt_iface or self.vlan_mgmt):
            raise ValueError('HA : interface de management (mgmt_iface) ou VLAN de management requis')
        if not self.disk:
            raise ValueError('HA : disque répliqué (disk) requis')
        return self


# --------------------------------------------------------------------------------------------- secrets
class EncryptedSecrets(M):
    kdf: Literal['scrypt-n15-r8-p1'] = KDF
    cipher: Literal['AES-256-GCM'] = CIPHER
    salt: str = Field(pattern=B64, min_length=24, max_length=24)
    nonce: str = Field(pattern=B64, min_length=16, max_length=16)
    ct: str = Field(pattern=B64, min_length=24, max_length=2_000_000)


class Secrets(M):
    """Contenu déchiffré de la section « secrets » (jamais écrit en clair dans un fichier)."""
    admin_totp: str | None = Field(default=None, pattern=r'^[A-Z2-7]{16,64}$')
    ad_password: str | None = Field(default=None, min_length=1, max_length=256)
    oidc_client_secret: str | None = Field(default=None, min_length=1, max_length=500)
    ha_jeton: str | None = Field(default=None, pattern=r'^[A-Za-z0-9_=-]{20,8000}$')
    update_token: str | None = Field(default=None, min_length=1, max_length=200)
    chap: dict[str, str] = Field(default_factory=dict)
    user_passwords: dict[str, str] = Field(default_factory=dict)

    @field_validator('chap')
    @classmethod
    def _chap(cls, v):
        for k, s in v.items():
            if not re.fullmatch(SECRET_REF, k):
                raise ValueError(f'référence CHAP {k} invalide')
            if not (12 <= len(s) <= 16 and re.fullmatch(r'[\x21-\x7e]+', s)):
                raise ValueError(f'secret CHAP {k} : 12 à 16 caractères imprimables')
        return v

    @field_validator('user_passwords')
    @classmethod
    def _up(cls, v):
        for k, s in v.items():
            if not re.fullmatch(NOM_COMPTE, k):
                raise ValueError(f'utilisateur {k} invalide')
            if not 8 <= len(s) <= 256:
                raise ValueError(f'mot de passe de {k} : 8 caractères minimum')
        return v


class Options(M):
    wipe_disks: bool = False      # premier démarrage : autorise les opérations destructives du plan de stockage


class Meta(M):
    created: str | None = Field(default=None, max_length=40)
    source_host: str | None = Field(default=None, max_length=64)
    kstore_version: str | None = Field(default=None, max_length=40)
    generator: str | None = Field(default=None, max_length=80)
    comment: str | None = Field(default=None, max_length=500)


class KstoreConfig(M):
    """Document complet du fichier de configuration."""
    format: Literal['kstore-config']
    version: Literal[1]
    meta: Meta | None = None
    install: Install | None = None
    system: System | None = None
    network: Network | None = None
    admin: Admin | None = None
    console: Console | None = None
    directory: Directory | None = None
    ha: Ha | None = None
    storage: DesiredState | None = None
    options: Options = Field(default_factory=Options)
    secrets: EncryptedSecrets | None = None

    @model_validator(mode='after')
    def _c(self):
        if self.ha and self.network and self.network.management and self.network.management.mode == 'dhcp':
            raise ValueError('HA : management en IP fixe requis (pas de DHCP)')
        return self

    def complete(self) -> list[str]:
        """Questions de l'assistant d'installation encore sans réponse (vide : installation sans aucune question)."""
        manque = []
        if not (self.system and self.system.hostname):
            manque.append('hostname')
        if not (self.network and (self.network.management or self.network.full)):
            manque.append('network')
        if not self.admin:
            manque.append('admin')
        return manque


# --------------------------------------------------------------------------------------------- lecture / écriture
class ConfigError(ValueError):
    pass


def _sans_double(paires):
    """object_pairs_hook JSON : clé en double refusée (comme serde dans l'appli kstore-config)."""
    d = {}
    for k, v in paires:
        if k in d:
            raise ConfigError(f'clé en double : {k}')
        d[k] = v
    return d


def _yaml_loader():
    """SafeLoader qui refuse les clés en double : PyYAML garde sinon la dernière valeur sans rien dire, et un fichier
    écrit à la main (« ntp: [] » puis « ntp: [...] ») serait appliqué autrement que ce qu'on lit."""
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        loader.flatten_mapping(node)
        vus = set()
        for k, _v in node.value:
            cle = loader.construct_object(k, deep=deep)
            if cle in vus:
                raise ConfigError(f'clé en double : {cle} (ligne {k.start_mark.line + 1})')
            vus.add(cle)
        return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)
    Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    return Loader


def parse_text(text: str) -> dict:
    """YAML (ou JSON) → dictionnaire. Refuse les étiquettes YAML (SafeLoader), les clés en double, les fichiers de plus
    de 4 Mio."""
    if len(text) > 4 << 20:
        raise ConfigError('fichier trop gros (4 Mio au plus)')
    t = text.lstrip('\ufeff')
    try:
        if t.lstrip().startswith('{'):
            d = json.loads(t, object_pairs_hook=_sans_double)
        else:
            import yaml
            d = yaml.load(t, Loader=_yaml_loader())   # noqa: S506 — SafeLoader dérivé
    except ConfigError as e:
        raise ConfigError(f'fichier illisible : {e}') from None
    except Exception as e:
        raise ConfigError(f'fichier illisible : {e}') from None
    if not isinstance(d, dict):
        raise ConfigError('document YAML/JSON (dictionnaire) attendu')
    return d


def load(text: str) -> KstoreConfig:
    from pydantic import ValidationError
    d = parse_text(text)
    if d.get('format') != FORMAT:
        raise ConfigError('fichier de configuration kstore non reconnu (format: kstore-config attendu)')
    if d.get('version') != VERSION:
        raise ConfigError(f'version {d.get("version")} du format non prise en charge (1 attendu)')
    try:
        return KstoreConfig.model_validate(d)
    except ValidationError as e:
        raise ConfigError(errors_text(e)) from None


def errors_text(e) -> str:
    return '; '.join(f"{'.'.join(str(x) for x in er['loc'])} : {er['msg'].removeprefix('Value error, ')}"
                     for er in e.errors()[:12])


def to_dict(cfg: KstoreConfig) -> dict:
    return cfg.model_dump(mode='json', exclude_none=True)


def dump_yaml(cfg: KstoreConfig | dict) -> str:
    import yaml
    d = to_dict(cfg) if isinstance(cfg, KstoreConfig) else cfg
    entete = ('# Fichier de configuration kstore (format kstore-config, version 1).\n'
              '# Schéma : https://github.com/gregoryrochevirt/kstore/blob/main/docs/kstore-config.schema.json\n'
              '# Aucun secret en clair : section « secrets » chiffrée par phrase de passe (ou absente).\n')
    return entete + yaml.safe_dump(d, sort_keys=False, allow_unicode=True, default_flow_style=False, width=120)


# --------------------------------------------------------------------------------------------- chiffrement
def _key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 << 20, dklen=32)


def encrypt_secrets(sec: Secrets, passphrase: str, salt: bytes | None = None, nonce: bytes | None = None) -> EncryptedSecrets:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(passphrase) < 12:
        raise ConfigError('phrase de passe : 12 caractères minimum')
    salt = salt or os.urandom(16)
    nonce = nonce or os.urandom(12)
    raw = json.dumps(sec.model_dump(mode='json', exclude_none=True), separators=(',', ':')).encode()
    ct = AESGCM(_key(passphrase, salt)).encrypt(nonce, raw, AAD)
    return EncryptedSecrets(salt=base64.b64encode(salt).decode(), nonce=base64.b64encode(nonce).decode(),
                            ct=base64.b64encode(ct).decode())


def decrypt_secrets(enc: EncryptedSecrets | None, passphrase: str | None) -> Secrets:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from pydantic import ValidationError
    if enc is None:
        return Secrets()
    if not passphrase:
        raise ConfigError('ce fichier contient des secrets chiffrés : phrase de passe requise')
    try:
        raw = AESGCM(_key(passphrase, base64.b64decode(enc.salt))).decrypt(base64.b64decode(enc.nonce),
                                                                          base64.b64decode(enc.ct), AAD)
    except Exception:
        raise ConfigError('phrase de passe incorrecte ou secrets altérés') from None
    try:
        return Secrets.model_validate(json.loads(raw))
    except (ValidationError, ValueError) as e:
        raise ConfigError(f'secrets : {e}') from None


# --------------------------------------------------------------------------------------------- réseau → document netplan
def management_to_full(m: Management, iface: str) -> dict:
    """Réseau de management simple → document de la page Réseau (format attendu par agent/network.validate)."""
    nom = m.interface or iface
    adr = {'dhcp4': m.mode == 'dhcp', 'addresses': [m.address] if m.address else [], 'gateway4': m.gateway,
           'dns': list(m.dns), 'search': list(m.search), 'role': 'mgmt'}
    if m.vlan:
        return {'ethernets': [{'name': nom, 'role': 'mgmt', 'dhcp4': False, 'addresses': []}], 'bonds': [], 'bridges': [],
                'vlans': [dict(adr, name=f'{nom}.{m.vlan}', id=m.vlan, link=nom)], 'firewall': None, 'web_listen': None}
    return {'ethernets': [dict(adr, name=nom)], 'bonds': [], 'bridges': [], 'vlans': [], 'firewall': None,
            'web_listen': None}


# --------------------------------------------------------------------------------------------- différences
def diff(avant, apres, chemin: str = '') -> list[dict]:
    """Différences entre deux documents JSON (dictionnaires parcourus, listes comparées entières)."""
    out = []
    if isinstance(avant, dict) and isinstance(apres, dict):
        for k in list(avant) + [k for k in apres if k not in avant]:
            p = f'{chemin}.{k}' if chemin else str(k)
            if k not in apres:
                out.append({'path': p, 'before': avant[k], 'after': None})
            elif k not in avant:
                out.append({'path': p, 'before': None, 'after': apres[k]})
            else:
                out += diff(avant[k], apres[k], p)
    elif avant != apres:
        out.append({'path': chemin, 'before': avant, 'after': apres})
    return out


# Règles de champ que pydantic exprime en code (validateurs) : publiées dans le schéma JSON sous forme de « format »
# nommés, que l'appli kstore-config implémente (tools/kstore-config/src/regles.rs) ; motifs des listes ajoutés aux items.
FORMATS = {
    'Management': {'address': 'kstore-ipv4-iface', 'gateway': 'kstore-ipv4', 'dns': 'kstore-ip'},
    'NetRoute': {'to': 'kstore-route-to', 'via': 'kstore-ip'},
    'FirewallRule': {'sources': 'kstore-cidr'},
    'NetworkFull': {'web_listen': 'kstore-ip'},
    'HaReplication': {'address': 'kstore-ipv4-iface'},
    'HaVlan': {'address': 'kstore-ipv4-iface'},
    'Ha': {k: 'kstore-ip' for k in ('local_ip', 'peer_ip', 'peer_mgmt', 'vip', 'vip_b')},
    'NfsClient': {'host': 'kstore-nfs-host'},
    'NfsExport': {'subpath': 'kstore-subpath'},
    'SmbShare': {'subpath': 'kstore-subpath', 'name': 'kstore-smb-share-name'},
    'Quota': {'subpath': 'kstore-subpath'},
    'IscsiTarget': {'portals': 'kstore-ip'},
    'NvmeSubsystem': {'address': 'kstore-ip'},
    'NfsGlobals': {'listen': 'kstore-ip-iface'},
    'SmbGlobals': {'interfaces': 'kstore-iface-or-ip'},
    'Syslog': {'host': 'kstore-syslog-host', 'ca': 'kstore-pem'},
}
for _n in ('NetEthernet', 'NetBond', 'NetBridge', 'NetVlan'):
    FORMATS[_n] = {'addresses': 'kstore-ip-iface', 'gateway4': 'kstore-ip', 'gateway6': 'kstore-ip', 'dns': 'kstore-ip'}


def _sans_ancres(p: str) -> str:
    return p[1:-1] if p.startswith('^') and p.endswith('$') else p


ITEMS = {
    'RaidArray': {'disks': BYID},
    'ZPool': {'disks': '^(?:' + _sans_ancres(BYID) + '|' + _sans_ancres(r'^/dev/drbd/by-res/kh[abc]/0$') + ')$'},
    'VolumeGroup': {'pvs': '^(?:' + '|'.join(_sans_ancres(x) for x in (BYID, r'^/dev/md/[a-z][a-z0-9-]{0,30}$',
                                                                         r'^/dev/drbd/by-res/kh[abc]/0$')) + ')$'},
    'LocalUser': {'groups': NOM_COMPTE},
    'NvmeSubsystem': {'hosts': r'^nqn\.\d{4}-\d{2}\.[a-z0-9.-]+(?::[A-Za-z0-9.:_-]{1,200})?$'},
    'NetBond': {'interfaces': IFNAME},
    'NetBridge': {'interfaces': IFNAME},
    'FirewallRule': {'interfaces': IFNAME},
    'System': {'ntp': NTP},
    'Management': {'search': r'^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$'},
    'Install': {'disks': '^(?:' + _sans_ancres(BYID) + '|' +
                _sans_ancres(r'^/dev/(?:sd[a-z]{1,2}|vd[a-z]{1,2}|nvme\d{1,2}n\d{1,2}|xvd[a-z])$') + ')$'},
    'Console': {'ssh_keys': SSH_KEY},
    'OidcRoles': {k: GROUPE_OIDC for k in ('admin', 'operator', 'reader')},
    'HaReplication': {'ifaces': IFNAME},
}


def _branche(s: dict) -> list[dict]:
    """Sous-schémas « chaîne » d'une propriété (Optional → anyOf [str, null] ; liste → items)."""
    if 'anyOf' in s:
        return [b for x in s['anyOf'] if x.get('type') != 'null' for b in _branche(x)]
    if s.get('type') == 'array':
        return _branche(s['items']) if 'items' in s else []
    return [s] if s.get('type') == 'string' else []


def json_schema() -> dict:
    s = KstoreConfig.model_json_schema()
    defs = s.get('$defs', {})
    for nom, champs in FORMATS.items():
        for champ, fmt in champs.items():
            prop = defs.get(nom, {}).get('properties', {}).get(champ)
            assert prop is not None, f'{nom}.{champ} absent du schéma'
            for b in _branche(prop):
                b['format'] = fmt
    for nom, champs in ITEMS.items():
        for champ, motif in champs.items():
            prop = defs.get(nom, {}).get('properties', {}).get(champ)
            assert prop is not None, f'{nom}.{champ} absent du schéma'
            for b in _branche(prop):
                b['pattern'] = motif
    s['$schema'] = 'https://json-schema.org/draft/2020-12/schema'
    s['$id'] = 'https://github.com/gregoryrochevirt/kstore/blob/main/docs/kstore-config.schema.json'
    s['title'] = 'kstore-config'
    s['description'] = ('Fichier de configuration kstore (version 1). Règles de champ : motifs et « format » kstore-* '
                        '(voir kstore/configfile.py) ; règles de cohérence : kstore/configfile.py, kstore/schema.py.')
    return s
