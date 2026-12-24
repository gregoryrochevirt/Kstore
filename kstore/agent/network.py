"""Réseau : netplan (ethernets, IPv4/IPv6 statique ou DHCP, plusieurs adresses, VLAN 802.1Q, bonds active-backup /
802.3ad, bridges, MTU, passerelles, routes statiques, DNS et domaines de recherche) + pare-feu nftables par service.

Application par essai : copie de /etc/netplan et du pare-feu, écriture, validation (netplan generate dans une racine
de test, nft -c), application différée de 2 s (la réponse HTTP part avant le changement d'adresse), puis retour
arrière automatique si l'essai n'est pas confirmé avant l'échéance (120 s par défaut). L'échéance est persistée :
un redémarrage du moteur pendant l'essai n'empêche pas le retour arrière.

Pourquoi pas « netplan try » / Try() D-Bus : son retour arrière ne couvre pas les bonds ni les bridges (limite
documentée par netplan), et l'API D-Bus Set() travaille par clés unitaires, pas sur un document complet. Le mécanisme
ci-dessous restaure les fichiers entiers et le pare-feu, pour tous les types de périphériques.
"""
from __future__ import annotations

import glob
import ipaddress
import json
import os
import re
import shutil
import threading
import time

from .plan import PlanError
from .sysrun import log, read, run, run_json, write_atomic

AGENT_VAR = '/var/lib/kstore-agent'
NETPLAN_DIR = '/etc/netplan'
NETPLAN_FILE = f'{NETPLAN_DIR}/90-kstore.yaml'
NET_PENDING = f'{AGENT_VAR}/net-pending.json'
NET_BACKUP = f'{AGENT_VAR}/netplan-avant'
NET_CONFIG = f'{AGENT_VAR}/network.json'
NFT_FILE = '/etc/kstore/nftables.conf'
API_ENV = '/etc/kstore/api.env'
IFNAME = re.compile(r'^[a-z][a-z0-9.]{1,14}$')
SEARCH = re.compile(r'^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$')

PORTS = {   # service → (tcp, udp)
    'web': ([443], []),
    'ssh': ([22], []),
    'nfs': ([111, 2049, 20048, 32765, 32766, 32803], [111, 2049, 20048, 32765, 32766, 32769]),
    'smb': ([445], []),
    'iscsi': ([3260], []),
    'nvme': ([4420], []),
    's3': ([9000], []),          # port réel lu dans la configuration de la passerelle (_ports)
    'repl': ([2222], []),        # réception des réplications (SSH dédié), port réel lu dans sa configuration
}


def _ports(service: str) -> tuple[list[int], list[int]]:
    """Ports d'un service du pare-feu ; S3 et réception des réplications : ports réglés dans leur configuration."""
    tcp, udp = PORTS[service]
    try:
        if service == 's3':
            port = json.loads(read('/etc/kstore/s3/config.json', 'null') or 'null')
            return ([int(port['port'])] if port else tcp), udp
        if service == 'repl':
            m = re.search(r'^Port (\d+)$', read('/etc/kstore/repl/sshd_config', '') or '', re.M)
            return ([int(m.group(1))] if m else tcp), udp
    except (ValueError, KeyError, TypeError):
        pass
    return tcp, udp


# --------------------------------------------------------------------------------------------- relevé
def _sysfs(n: str, f: str) -> str:
    """Attribut sysfs d'une interface ; vide si illisible (speed et carrier d'une interface DOWN renvoient EINVAL :
    constaté le 2026-12-19 sur une carte ajoutée à chaud, la page Réseau répondait 500)."""
    try:
        return (read(f'/sys/class/net/{n}/{f}', '') or '').strip()
    except OSError:
        return ''


def observe() -> dict:
    links = {l['ifname']: l for l in run_json(['ip', '-j', '-d', 'link', 'show'])}
    addrs = run_json(['ip', '-j', 'addr', 'show'])
    routes = run_json(['ip', '-j', 'route', 'show', 'table', 'main']) + run_json(['ip', '-j', '-6', 'route', 'show'])
    ifaces = []
    for a in addrs:
        n = a['ifname']
        if n == 'lo':
            continue
        l = links.get(n, {})
        kind = (l.get('linkinfo') or {}).get('info_kind') or (
            'wifi' if os.path.exists(f'/sys/class/net/{n}/wireless') or os.path.exists(f'/sys/class/net/{n}/phy80211')
            else 'ethernet' if os.path.exists(f'/sys/class/net/{n}/device') else 'virtuel')
        speed = _sysfs(n, 'speed')
        ifaces.append({
            'name': n, 'kind': kind, 'state': a.get('operstate'), 'carrier': _sysfs(n, 'carrier') == '1',
            'speed_mbps': int(speed) if speed.lstrip('-').isdigit() and int(speed) > 0 else None,
            'mtu': a.get('mtu'), 'mac': a.get('address'), 'master': l.get('master'),
            'driver': os.path.basename(os.path.realpath(f'/sys/class/net/{n}/device/driver'))
            if os.path.exists(f'/sys/class/net/{n}/device/driver') else None,
            'addresses': [f"{x['local']}/{x['prefixlen']}" for x in a.get('addr_info', []) if x.get('scope') == 'global'],
            'dhcp': any(x.get('dynamic') for x in a.get('addr_info', []))})
    dns, search = [], []
    p = run(['resolvectl', 'status', '--no-pager'], check=False, quiet=True)
    for l in p.stdout.splitlines():
        l = l.strip()
        if l.startswith(('DNS Servers:', 'Current DNS Server:')):
            dns += l.split(':', 1)[1].split()
        elif l.startswith('DNS Domain:'):
            search += l.split(':', 1)[1].split()
    return {'interfaces': ifaces,
            'routes': [{'to': r.get('dst'), 'via': r.get('gateway'), 'dev': r.get('dev'), 'metric': r.get('metric')}
                       for r in routes if r.get('gateway') or r.get('dst') == 'default'],
            'dns': sorted(set(dns)), 'search': sorted(set(search)),
            'config': json.loads(read(NET_CONFIG, 'null') or 'null'),
            'pending': _pending_public(), 'last_rollback': json.loads(read(f'{AGENT_VAR}/net-last-rollback.json', 'null')
                                                                       or 'null'),
            'hostname': os.uname().nodename, 'firewall': read(NFT_FILE)}


def _pending_public():
    p = json.loads(read(NET_PENDING, 'null') or 'null')
    return p


# --------------------------------------------------------------------------------------------- validation
def _vip_ha() -> set[str]:
    """Adresses IP du cluster (A, et B en actif / actif) si ce nœud fait partie d'un cluster HA (sinon vide)."""
    try:
        c = json.loads(read('/etc/kstore/ha.json', 'null') or 'null') or {}
    except ValueError:
        return set()
    return {c[k] for k in ('vip', 'vip_b') if c.get(k)}


def _addr_block(e: dict, src: dict, nom: str, membres: set[str]):
    e['dhcp4'] = bool(src.get('dhcp4'))
    e['dhcp6'] = bool(src.get('dhcp6'))
    vips = _vip_ha()
    # l'adresse IP du cluster (HA) n'est jamais une adresse fixe : relevée sur le nœud actif, elle partirait dans
    # netplan et resterait sur ce nœud après une bascule (constaté le 2026-12-19 en enregistrant la page Réseau)
    e['addresses'] = [str(ipaddress.ip_interface(a)) for a in src.get('addresses') or []
                      if str(ipaddress.ip_interface(a).ip) not in vips][:16]
    e['gateway4'] = str(ipaddress.IPv4Address(src['gateway4'])) if src.get('gateway4') else None
    e['gateway6'] = str(ipaddress.IPv6Address(src['gateway6'])) if src.get('gateway6') else None
    e['dns'] = [str(ipaddress.ip_address(x)) for x in src.get('dns') or []][:6]
    e['search'] = []
    for d in src.get('search') or []:
        if not SEARCH.match(d):
            raise PlanError(f'domaine de recherche {d} invalide')
        e['search'].append(d)
    e['routes'] = []
    for r in src.get('routes') or []:
        to = r.get('to')
        to = 'default' if to == 'default' else str(ipaddress.ip_network(to, strict=False))
        e['routes'].append({'to': to, 'via': str(ipaddress.ip_address(r['via'])),
                            'metric': int(r['metric']) if r.get('metric') not in (None, '') else None})
    e['mtu'] = int(src.get('mtu') or 1500)
    if not 576 <= e['mtu'] <= 9216:
        raise PlanError(f'{nom} : MTU 576-9216')
    e['role'] = src.get('role') or ('member' if nom in membres else 'mgmt')
    if e['role'] not in ('mgmt', 'storage', 'replication', 'member'):
        raise PlanError('rôle mgmt|storage|replication')
    if nom in membres and (e['addresses'] or e['dhcp4'] or e['dhcp6']):
        raise PlanError(f'{nom} est membre d\'un bond/bridge : pas d\'adresse')
    for gw, fam in ((e['gateway4'], 4), (e['gateway6'], 6)):
        if gw and not e['dhcp4' if fam == 4 else 'dhcp6'] and not any(
                ipaddress.ip_address(gw) in ipaddress.ip_interface(a).network for a in e['addresses']
                if ipaddress.ip_interface(a).version == fam):
            raise PlanError(f'{nom} : passerelle {gw} hors des réseaux de l\'interface')


def validate(cfg: dict) -> dict:
    try:
        return _validate(cfg)
    except (ValueError, TypeError, KeyError) as e:
        raise PlanError(f'configuration réseau invalide : {e}') from None


def _validate(cfg: dict) -> dict:
    if not isinstance(cfg, dict):
        raise PlanError('configuration réseau attendue')
    present = {i['name'] for i in observe()['interfaces'] if i['kind'] == 'ethernet'}
    out = {'ethernets': [], 'bonds': [], 'bridges': [], 'vlans': [], 'firewall': None}
    membres: set[str] = set()
    for b in (cfg.get('bonds') or []) + (cfg.get('bridges') or []):
        for m in b.get('interfaces') or []:
            if m in membres:
                raise PlanError(f'{m} membre de deux agrégats')
            membres.add(m)
    noms: set[str] = set()

    def nom_ok(n):
        if not IFNAME.match(n or '') or n in noms:
            raise PlanError(f'nom d\'interface {n} invalide ou en double')
        noms.add(n)
    for i in cfg.get('ethernets') or []:
        nom_ok(i.get('name'))
        if i['name'] not in present:
            raise PlanError(f'interface physique {i["name"]} absente')
        e = {'name': i['name']}
        _addr_block(e, i, i['name'], membres)
        out['ethernets'].append(e)
    for m in membres:
        if m not in {e['name'] for e in out['ethernets']}:
            out['ethernets'].append({'name': m, 'dhcp4': False, 'dhcp6': False, 'addresses': [], 'gateway4': None,
                                     'gateway6': None, 'dns': [], 'search': [], 'routes': [], 'mtu': 1500,
                                     'role': 'member'})
            if m not in present:
                raise PlanError(f'membre {m} absent')
    for b in cfg.get('bonds') or []:
        nom_ok(b.get('name'))
        if b.get('mode') not in ('active-backup', '802.3ad'):
            raise PlanError('bond : mode active-backup ou 802.3ad')
        if len(b.get('interfaces') or []) < 1:
            raise PlanError('bond : au moins une interface')
        e = {'name': b['name'], 'interfaces': list(b['interfaces']), 'mode': b['mode'],
             'lacp_rate': 'fast' if b.get('lacp_rate') == 'fast' else 'slow',
             'hash_policy': b.get('hash_policy') if b.get('hash_policy') in ('layer2', 'layer3+4', 'layer2+3') else 'layer3+4'}
        _addr_block(e, b, b['name'], membres)
        out['bonds'].append(e)
    for b in cfg.get('bridges') or []:
        nom_ok(b.get('name'))
        e = {'name': b['name'], 'interfaces': list(b.get('interfaces') or []), 'stp': bool(b.get('stp'))}
        _addr_block(e, b, b['name'], membres)
        out['bridges'].append(e)
    for b in out['bonds'] + out['bridges']:          # les membres suivent la MTU de l'agrégat
        for e in out['ethernets']:
            if e['name'] in b['interfaces']:
                e['mtu'] = b['mtu']
    liens = noms
    for v in cfg.get('vlans') or []:
        vid = int(v.get('id', 0))
        if not 1 <= vid <= 4094 or v.get('link') not in liens:
            raise PlanError('VLAN : id 1-4094 sur une interface, un bond ou un bridge déclaré')
        n = v.get('name') or f"{v['link']}.{vid}"
        nom_ok(n)
        e = {'name': n, 'id': vid, 'link': v['link']}
        _addr_block(e, v, n, membres)
        out['vlans'].append(e)
    tous = out['ethernets'] + out['bonds'] + out['bridges'] + out['vlans']
    if not any(e['addresses'] or e['dhcp4'] or e['dhcp6'] for e in tous):
        raise PlanError('aucune interface adressée : la machine serait injoignable')
    if sum(1 for e in tous if e['gateway4']) > 1 or sum(1 for e in tous if e['gateway6']) > 1:
        raise PlanError('une seule passerelle par défaut par famille')
    web = cfg.get('web_listen') or None
    if web:
        web = str(ipaddress.ip_address(web))
        if not any(ipaddress.ip_interface(a).ip == ipaddress.ip_address(web) for e in tous for a in e['addresses']):
            raise PlanError(f'interface web : {web} n\'est pas une adresse statique configurée')
    out['web_listen'] = web
    fw = cfg.get('firewall')
    if fw:
        rules = []
        for r in fw.get('rules') or []:
            if r.get('service') not in PORTS:
                raise PlanError(f'service {r.get("service")} inconnu')
            rules.append({'service': r['service'],
                          'sources': [str(ipaddress.ip_network(s, strict=False)) for s in r.get('sources') or []],
                          'interfaces': [x for x in r.get('interfaces') or [] if x in noms]})
        if fw.get('enabled') and not any(r['service'] == 'web' for r in rules):
            raise PlanError('pare-feu : une règle « web » est obligatoire (sinon l\'interface serait coupée)')
        out['firewall'] = {'enabled': bool(fw.get('enabled')), 'rules': rules}
    return out


# --------------------------------------------------------------------------------------------- rendu
def _yaml_block(e: dict, ind: str) -> list[str]:
    L = [f"{ind}dhcp4: {'true' if e['dhcp4'] else 'false'}", f"{ind}dhcp6: {'true' if e['dhcp6'] else 'false'}"]
    if not e['dhcp6']:
        L.append(f'{ind}accept-ra: false')
    if e['addresses']:
        L.append(f"{ind}addresses: [{', '.join(repr(a).strip(chr(39)) for a in e['addresses'])}]")
    routes = list(e['routes'])
    if e['gateway4']:
        routes.insert(0, {'to': 'default', 'via': e['gateway4'], 'metric': None})
    if e['gateway6']:
        routes.insert(0, {'to': '::/0', 'via': e['gateway6'], 'metric': None})
    if routes:
        L.append(f'{ind}routes:')
        for r in routes:
            L.append(f"{ind}  - to: {r['to']}")
            L.append(f"{ind}    via: {r['via']}")
            if r.get('metric') is not None:
                L.append(f"{ind}    metric: {r['metric']}")
    if e['dns'] or e['search']:
        L.append(f'{ind}nameservers:')
        if e['dns']:
            L.append(f"{ind}  addresses: [{', '.join(e['dns'])}]")
        if e['search']:
            L.append(f"{ind}  search: [{', '.join(e['search'])}]")
    L.append(f"{ind}mtu: {e['mtu']}")
    if e['role'] in ('storage', 'replication') and not e['gateway4']:
        L.append(f'{ind}optional: true')
    return L


def netplan_yaml(c: dict) -> str:
    L = ['# Généré par kstore (réseau) — appliqué par essai avec retour arrière automatique', 'network:', '  version: 2',
         '  renderer: networkd']
    if c['ethernets']:
        L.append('  ethernets:')
        for e in c['ethernets']:
            L.append(f"    {e['name']}:")
            L += _yaml_block(e, '      ')
    if c['bonds']:
        L.append('  bonds:')
        for b in c['bonds']:
            L.append(f"    {b['name']}:")
            L.append(f"      interfaces: [{', '.join(b['interfaces'])}]")
            L.append('      parameters:')
            L.append(f"        mode: {b['mode']}")
            L.append('        mii-monitor-interval: 100')
            if b['mode'] == '802.3ad':
                L.append(f"        lacp-rate: {b['lacp_rate']}")
                L.append(f"        transmit-hash-policy: {b['hash_policy']}")
            L += _yaml_block(b, '      ')
    if c['bridges']:
        L.append('  bridges:')
        for b in c['bridges']:
            L.append(f"    {b['name']}:")
            L.append(f"      interfaces: [{', '.join(b['interfaces'])}]")
            L.append(f"      parameters: {{stp: {'true' if b['stp'] else 'false'}, forward-delay: 4}}")
            L += _yaml_block(b, '      ')
    if c['vlans']:
        L.append('  vlans:')
        for v in c['vlans']:
            L.append(f"    {v['name']}:")
            L.append(f"      id: {v['id']}")
            L.append(f"      link: {v['link']}")
            L += _yaml_block(v, '      ')
    return '\n'.join(L) + '\n'


def nft_conf(fw: dict | None) -> str:
    L = ['#!/usr/sbin/nft -f', '# Généré par kstore — pare-feu par service', 'table inet kstore', 'delete table inet kstore',
         'table inet kstore {', '  chain input {']
    if not fw or not fw['enabled']:
        L += ['    type filter hook input priority 0; policy accept;', '  }', '}']
        return '\n'.join(L) + '\n'
    L += ['    type filter hook input priority 0; policy drop;', '    iif lo accept',
          '    ct state established,related accept', '    ct state invalid drop',
          '    meta l4proto { icmp, ipv6-icmp } accept', '    udp dport { 67, 68, 546, 547 } accept']
    for r in fw['rules']:
        tcp, udp = _ports(r['service'])
        conds = []
        if r['interfaces']:
            conds.append('iifname { ' + ', '.join(f'"{i}"' for i in r['interfaces']) + ' }')
        v4 = [s for s in r['sources'] if ':' not in s]
        v6 = [s for s in r['sources'] if ':' in s]
        srcs = []
        if v4:
            srcs.append('ip saddr { ' + ', '.join(v4) + ' }')
        if v6:
            srcs.append('ip6 saddr { ' + ', '.join(v6) + ' }')
        for src in srcs or ['']:
            base = ' '.join(x for x in conds + [src] if x)
            if tcp:
                L.append(f"    {base} tcp dport {{ {', '.join(map(str, tcp))} }} accept  # {r['service']}".replace('    ', '    ', 1))
            if udp:
                L.append(f"    {base} udp dport {{ {', '.join(map(str, udp))} }} accept  # {r['service']}")
    from . import ha
    c = ha.conf()
    if c:   # haute disponibilité : réplication DRBD et démon kstore-ha, depuis le pair seulement (ses deux adresses)
        if c.get('mode') == 'n3':     # 3 nœuds : les deux autres nœuds, 3 ports DRBD consécutifs
            pair = ', '.join(sorted({n[k] for n in c['nodes'] if n['name'] != c['node'] for k in ('rep_ip', 'mgmt_ip')}))
            ports = ', '.join(str(x) for x in (c['port_drbd'], c['port_drbd'] + 1, c['port_drbd'] + 2, c['port_ha']))
        else:
            pair = ', '.join(sorted({c['peer_ip'], c['peer_mgmt']}))
            ports = ', '.join(str(c[k]) for k in ('port_drbd', 'port_drbd_b', 'port_ha') if c.get(k))
        L.append(f"    ip saddr {{ {pair} }} tcp dport {{ {ports} }} accept  # haute disponibilité")
        L.append(f"    ip saddr {{ {pair} }} udp dport {c['port_ha']} accept  # haute disponibilité")
    w = ha.temoin_conf()
    if w:   # témoin d'un cluster actif / actif : messages signés (HMAC) des nœuds, d'où qu'ils viennent
        L.append(f"    udp dport {w['port']} accept  # témoin haute disponibilité")
    L += ['  }', '}']
    return '\n'.join(l.replace('     tcp', '    tcp').replace('     udp', '    udp') for l in L) + '\n'


def fw_courant() -> dict | None:
    """Pare-feu kstore enregistré et appliqué (None : inactif ou jamais enregistré)."""
    cfg = json.loads(read(NET_CONFIG, 'null') or 'null')
    if not cfg or not os.path.exists(NFT_FILE):
        return None
    fw = validate(cfg)['firewall']
    return fw if fw and fw['enabled'] else None


def fw_refresh():
    """Régénère le pare-feu depuis la configuration réseau enregistrée (après l'activation de la haute disponibilité)."""
    cfg = json.loads(read(NET_CONFIG, 'null') or 'null')
    if not cfg or not os.path.exists(NFT_FILE):
        return
    fw = validate(cfg)['firewall']
    if fw and fw['enabled']:
        write_atomic(NFT_FILE, nft_conf(fw), 0o600)
        run(['nft', '-f', NFT_FILE])


# --------------------------------------------------------------------------------------------- essai / confirmation
_lock = threading.Lock()


def config_courante() -> dict:
    """Configuration réseau enregistrée ; à défaut (réseau jamais modifié par kstore), celle relevée sur la machine,
    au même format que la page Réseau (interfaces physiques adressées, passerelle et DNS)."""
    cfg = json.loads(read(NET_CONFIG, 'null') or 'null')
    if cfg:
        return cfg
    o = observe()
    autres = [i['name'] for i in o['interfaces'] if i['kind'] in ('bond', 'bridge', 'vlan')]
    if autres:
        raise PlanError(f'agrégats ou VLAN non gérés par kstore ({", ".join(autres)}) : '
                        'enregistrez d\'abord le réseau depuis la page Réseau')
    gw = {r['dev']: r['via'] for r in o['routes'] if r['to'] == 'default' and r['via'] and ':' not in r['via']}
    eth = []
    for i in o['interfaces']:
        if i['kind'] != 'ethernet' or not (i['addresses'] or i['dhcp']):
            continue
        v4 = [a for a in i['addresses'] if ':' not in a]
        eth.append({'name': i['name'], 'role': 'mgmt', 'dhcp4': i['dhcp'], 'addresses': [] if i['dhcp'] else v4,
                    'gateway4': None if i['dhcp'] else gw.get(i['name']),
                    'dns': [] if i['dhcp'] or i['name'] not in gw else [d for d in o['dns'] if ':' not in d],
                    'mtu': i['mtu'] or 1500})
    return {'ethernets': eth, 'bonds': [], 'bridges': [], 'vlans': [], 'firewall': None, 'web_listen': None}


def vlan_ha(link: str, vid, address: str | None, role: str, actor: str) -> str:
    """Haute disponibilité : crée (ou retrouve) le VLAN <link>.<id> du réseau de management (role « mgmt », adresse
    obligatoire) ou de stockage (role « storage », adresse facultative). Ajout seul (les interfaces existantes ne
    changent pas) : appliqué directement, sans essai à confirmer, avec retour à la configuration précédente en cas
    d'échec. Renvoie le nom de l'interface."""
    quoi = {'mgmt': 'VLAN de management', 'storage': 'VLAN de stockage'}[role]
    try:
        vid = int(vid)
    except (TypeError, ValueError):
        raise PlanError(f'{quoi} : numéro 1 à 4094') from None
    if not 1 <= vid <= 4094:
        raise PlanError(f'{quoi} : numéro 1 à 4094')
    if not IFNAME.match(link or '') or not os.path.isdir(f'/sys/class/net/{link}'):
        raise PlanError(f'{quoi} : interface {link or "?"} absente')
    if role == 'mgmt' and not address:
        raise PlanError(f'{quoi} : adresse du nœud obligatoire (forme 10.0.10.31/24)')
    cfg = config_courante()
    for v in cfg.get('vlans') or []:
        if v.get('link') == link and int(v.get('id', 0)) == vid:
            return v.get('name') or f'{link}.{vid}'
    nom = f'{link}.{vid}'
    if len(nom) > 15:
        raise PlanError(f'nom d\'interface {nom} trop long (15 caractères au plus)')
    if link not in {e['name'] for k in ('ethernets', 'bonds', 'bridges') for e in cfg.get(k) or []}:
        # port sans adresse : déclaré pour porter le VLAN
        cfg.setdefault('ethernets', []).append({'name': link, 'role': role, 'dhcp4': False, 'addresses': []})
    cfg.setdefault('vlans', []).append({'link': link, 'id': vid, 'role': role,
                                        'addresses': [str(ipaddress.ip_interface(address))] if address else []})
    return _appliquer_ha(cfg, quoi, nom, actor, [nom])


def _appliquer_ha(cfg: dict, quoi: str, nom: str, actor: str, nouvelles: list[str]) -> str:
    """Applique directement (sans essai à confirmer) une configuration réseau qui ne touche que des interfaces dédiées à
    la haute disponibilité, avec retour à la configuration précédente en cas d'échec. Attend que l'interface nom existe."""
    c = validate(cfg)
    yaml, nft = netplan_yaml(c), nft_conf(c['firewall'])
    with _lock:
        if read(NET_PENDING):
            raise PlanError('un essai réseau est en cours : confirmez-le ou annulez-le d\'abord')
        tmpdir = '/run/kstore/netplan-test'
        shutil.rmtree(tmpdir, ignore_errors=True)
        os.makedirs(f'{tmpdir}/etc/netplan')
        write_atomic(f'{tmpdir}/etc/netplan/90-kstore.yaml', yaml, 0o600)
        try:
            run(['netplan', 'generate', '--root-dir', tmpdir])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        avant = {f: read(f) for f in glob.glob(f'{NETPLAN_DIR}/*.yaml')}
        nft_avant = read(NFT_FILE)
        log(f'réseau : {quoi} {nom} appliqué par {actor} (haute disponibilité)')
        try:
            for f in avant:
                if f != NETPLAN_FILE:
                    os.unlink(f)
            write_atomic(NETPLAN_FILE, yaml, 0o600)
            if c['firewall']:
                write_atomic(NFT_FILE, nft, 0o600)
            dhcp = _dhcp_adresses()
            run(['netplan', 'apply'], timeout=120)
            _fw_apply()
            for _ in range(20):
                if os.path.isdir(f'/sys/class/net/{nom}'):
                    break
                time.sleep(0.5)
            else:
                raise PlanError(f'{quoi} {nom} non créé par netplan')
            _attendre_dhcp(dhcp)
        except Exception:
            for f in glob.glob(f'{NETPLAN_DIR}/*.yaml'):
                os.unlink(f)
            for f, t in avant.items():
                write_atomic(f, t, 0o600)
            if nft_avant is not None:
                write_atomic(NFT_FILE, nft_avant, 0o600)
            for x in nouvelles:
                run(['ip', 'link', 'delete', x], check=False)
            run(['netplan', 'apply'], check=False, timeout=120)
            _fw_apply()
            raise
        write_atomic(NET_CONFIG, json.dumps(c, indent=1))
        if os.path.isdir('/etc/cloud/cloud.cfg.d'):
            write_atomic('/etc/cloud/cloud.cfg.d/99-kstore-network.cfg', 'network: {config: disabled}\n')
    return nom


ATTENTE_DHCP = 30      # s


def _dhcp_adresses() -> dict[str, str]:
    """Interfaces qui ont une adresse IPv4 obtenue par DHCP (dynamique), et cette adresse."""
    p = run(['ip', '-j', '-4', 'addr', 'show'], check=False, quiet=True)
    out = {}
    try:
        for i in json.loads(p.stdout or '[]'):
            for a in i.get('addr_info', []):
                if a.get('dynamic') and i.get('ifname') not in out:
                    out[i['ifname']] = a['local']
    except (ValueError, KeyError):
        pass
    return out


def _attendre_dhcp(avant: dict[str, str], attente: float = ATTENTE_DHCP):
    """Bug 1 (2026-12-23) : après « netplan apply », systemd-networkd redemande le bail des interfaces en DHCP ; leur
    adresse manque quelques secondes (création du cluster refusée : « aucune adresse IPv4 sur ens33 »). On attend
    qu'elles aient de nouveau une adresse IPv4 (attente s au plus ; journal si une adresse a changé ou manque)."""
    fin = time.monotonic() + attente
    while avant:
        apres = _dhcp_adresses()
        manque = [i for i in avant if i not in apres]
        if not manque:
            for i, a in avant.items():
                if apres[i] != a:
                    log(f'réseau : {i} a reçu une autre adresse DHCP ({a} → {apres[i]})')
            return
        if time.monotonic() >= fin:
            log(f'réseau : pas de bail DHCP repris sur {", ".join(manque)} après {attente:.0f} s')
            return
        time.sleep(0.5)


BOND_REP = 'bondrep'


def replication_ha(ifaces: list, address: str, actor: str) -> str:
    """Haute disponibilité : réseau de réplication sur des ports dédiés. Un port : il reçoit l'adresse (rôle
    replication). Plusieurs ports : bond « bondrep » active-backup (câbles directs : aucun réglage côté switch ; un
    câble ou un port qui tombe, l'autre prend le relais) qui porte l'adresse — DRBD 8.4 n'a qu'un chemin par
    ressource (plusieurs chemins : DRBD 9), la redondance se fait donc sous lui. Les ports choisis perdent leurs adresses précédentes. Renvoie le nom de l'interface de réplication."""
    quoi = 'réseau de réplication'
    if not isinstance(ifaces, list) or not 1 <= len(ifaces) <= 4 or len(set(ifaces)) != len(ifaces):
        raise PlanError(f'{quoi} : 1 à 4 ports différents')
    for x in ifaces:
        if not IFNAME.match(str(x)) or not os.path.isdir(f'/sys/class/net/{x}') or os.path.isdir(f'/sys/class/net/{x}/bonding'):
            raise PlanError(f'{quoi} : port {x} absent')
    try:
        adr = str(ipaddress.ip_interface(str(address)))
        assert ipaddress.ip_interface(adr).version == 4 and '/' in str(address)
    except (ValueError, AssertionError):
        raise PlanError(f'{quoi} : adresse de la forme 10.0.20.31/24') from None
    cfg = config_courante()
    vlans_sur = {v.get('link') for v in cfg.get('vlans') or []}
    for x in ifaces:
        if x in vlans_sur:
            raise PlanError(f'{quoi} : {x} porte un VLAN, il ne peut pas être dédié à la réplication')
        for e in cfg.get('ethernets') or []:
            if e.get('name') == x and e.get('role') in ('mgmt', 'storage'):
                raise PlanError(f'{quoi} : {x} est une interface de {"management" if e["role"] == "mgmt" else "stockage"}')
    # ancien bond de réplication démonté, ports choisis réécrits
    anciens = [b for b in cfg.get('bonds') or [] if b.get('name') == BOND_REP]
    libres = [m for b in anciens for m in b.get('interfaces') or [] if m not in ifaces]
    cfg['bonds'] = [b for b in cfg.get('bonds') or [] if b.get('name') != BOND_REP]
    cfg['ethernets'] = [e for e in cfg.get('ethernets') or [] if e.get('name') not in set(ifaces) | set(libres)]
    if len(ifaces) == 1:
        nom = ifaces[0]
        cfg['ethernets'].append({'name': nom, 'role': 'replication', 'dhcp4': False, 'addresses': [adr]})
    else:
        nom = BOND_REP
        cfg['ethernets'] += [{'name': x, 'role': 'member', 'dhcp4': False, 'addresses': []} for x in ifaces]
        cfg['bonds'].append({'name': nom, 'interfaces': list(ifaces), 'mode': 'active-backup', 'role': 'replication',
                             'dhcp4': False, 'addresses': [adr]})
    # adresse retirée des ports qui la portaient à la main (netplan apply n'enlève pas les adresses en trop)
    for x in ifaces + libres:
        run(['ip', '-4', 'addr', 'flush', 'dev', x], check=False, quiet=True)
    if anciens and len(ifaces) == 1:
        run(['ip', 'link', 'delete', BOND_REP], check=False, quiet=True)
    return _appliquer_ha(cfg, quoi, nom, actor, [BOND_REP] if nom == BOND_REP and not anciens else [])


def stockage_ha(iface: str, actor: str) -> str | None:
    """Haute disponibilité : interface de stockage (porte l'IP du cluster) absente du réseau de kstore → ajoutée sans
    adresse (rôle storage) pour que sa liaison soit montée, maintenant et après chaque redémarrage. Sans cela (fichier
    de configuration ne décrivant que le management), l'IP du cluster était posée sur une carte éteinte (1.7.1, lot J,
    constaté sur une VM de test). Interface déjà décrite (adresse, bond, VLAN) : rien n'est changé."""
    if not IFNAME.match(str(iface)) or not os.path.isdir(f'/sys/class/net/{iface}') \
            or os.path.isdir(f'/sys/class/net/{iface}/bonding') or not os.path.exists(f'/sys/class/net/{iface}/device'):
        return None
    cfg = config_courante()
    noms = {x.get('name') for k in ('ethernets', 'bonds', 'vlans', 'bridges') for x in cfg.get(k) or []}
    membres = {m for k in ('bonds', 'bridges') for x in cfg.get(k) or [] for m in x.get('interfaces') or []}
    if iface in noms or iface in membres:
        return None
    cfg['ethernets'] = list(cfg.get('ethernets') or []) + [{'name': iface, 'role': 'storage', 'dhcp4': False,
                                                              'addresses': []}]
    return _appliquer_ha(cfg, 'interface de stockage', iface, actor, [])


def _web_bind() -> str:
    for l in (read(API_ENV, '') or '').splitlines():
        if l.startswith('KSTORE_BIND='):
            return l.split('=', 1)[1].strip()
    return '0.0.0.0'


def _fw_apply():
    if os.path.exists(NFT_FILE):
        run(['nft', '-f', NFT_FILE])
    else:
        run(['nft', 'delete', 'table', 'inet', 'kstore'], check=False)
    try:        # instances NFS des ressources haute disponibilité : mêmes règles NFS (kstore/nfsinst.py)
        from . import shares
        shares.nfs_fw_refresh()
    except Exception as e:
        log(f'pare-feu des instances NFS : {e}')


def try_(cfg: dict, timeout: int, actor: str) -> dict:
    if not 30 <= timeout <= 600:
        raise PlanError('délai 30-600 s')
    c = validate(cfg)
    yaml = netplan_yaml(c)
    nft = nft_conf(c['firewall'])
    with _lock:
        if read(NET_PENDING):
            raise PlanError('un essai réseau est déjà en cours')
        tmpdir = '/run/kstore/netplan-test'
        shutil.rmtree(tmpdir, ignore_errors=True)
        os.makedirs(f'{tmpdir}/etc/netplan')
        write_atomic(f'{tmpdir}/etc/netplan/90-kstore.yaml', yaml, 0o600)
        try:
            run(['netplan', 'generate', '--root-dir', tmpdir])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        write_atomic('/run/kstore/nft-test.conf', nft, 0o600)
        run(['nft', '-c', '-f', '/run/kstore/nft-test.conf'])
        os.makedirs(NET_BACKUP, exist_ok=True)
        for f in glob.glob(f'{NET_BACKUP}/*'):
            os.unlink(f)
        for f in glob.glob(f'{NETPLAN_DIR}/*.yaml'):
            shutil.copy2(f, NET_BACKUP)
        if os.path.exists(NFT_FILE):
            shutil.copy2(NFT_FILE, f'{NET_BACKUP}/nftables.conf.avant')
        for f in glob.glob(f'{NETPLAN_DIR}/*.yaml'):
            if f != NETPLAN_FILE:
                os.unlink(f)
        write_atomic(NETPLAN_FILE, yaml, 0o600)
        os.makedirs(os.path.dirname(NFT_FILE), exist_ok=True)
        write_atomic(NFT_FILE, nft, 0o600)
        if os.path.exists(API_ENV):
            shutil.copy2(API_ENV, f'{NET_BACKUP}/api.env.avant')
        web_avant = _web_bind()
        write_atomic(API_ENV, f"KSTORE_BIND={c['web_listen'] or '0.0.0.0'}\n", 0o644)
        deadline = int(time.time()) + timeout
        write_atomic(NET_PENDING, json.dumps({'deadline': deadline, 'actor': actor, 'config': c}), 0o600)

    def appliquer():
        time.sleep(2)                     # la réponse HTTP part avant le changement d'adresse
        try:
            run(['netplan', 'apply'], timeout=120)
            _fw_apply()
            if _web_bind() != web_avant:
                run(['systemctl', 'restart', 'kstore-api.service'])
        except Exception as e:
            rollback(f'échec de l\'application : {e}')
    threading.Thread(target=appliquer, daemon=True, name='net-apply').start()
    _arm(deadline)
    return {'deadline': deadline, 'config': c}


def _arm(deadline: int):
    def guet():
        while time.time() < deadline:
            time.sleep(1)
            if not read(NET_PENDING):
                return
        p = json.loads(read(NET_PENDING, 'null') or 'null')
        if p and p['deadline'] == deadline:
            rollback('délai de confirmation dépassé')
    threading.Thread(target=guet, daemon=True, name='net-try').start()


def rollback(raison: str):
    with _lock:
        if not read(NET_PENDING):
            return
        log(f'réseau : retour arrière ({raison})')
        for f in glob.glob(f'{NETPLAN_DIR}/*.yaml'):
            os.unlink(f)
        for f in glob.glob(f'{NET_BACKUP}/*.yaml'):
            shutil.copy2(f, NETPLAN_DIR)
        if os.path.exists(f'{NET_BACKUP}/nftables.conf.avant'):
            shutil.copy2(f'{NET_BACKUP}/nftables.conf.avant', NFT_FILE)
        elif os.path.exists(NFT_FILE):
            os.unlink(NFT_FILE)
        web_essai = _web_bind()
        if os.path.exists(f'{NET_BACKUP}/api.env.avant'):
            shutil.copy2(f'{NET_BACKUP}/api.env.avant', API_ENV)
        elif os.path.exists(API_ENV):
            os.unlink(API_ENV)
        # interfaces virtuelles créées par l'essai : netplan apply ne les supprime pas toujours
        avant = read(f'{NET_BACKUP}/90-kstore.yaml', '') or ''
        p = json.loads(read(NET_PENDING, 'null') or 'null') or {}
        for k in ('bonds', 'bridges', 'vlans'):
            for e in (p.get('config') or {}).get(k, []):
                if f"    {e['name']}:" not in avant:
                    run(['ip', 'link', 'delete', e['name']], check=False)
        run(['netplan', 'apply'], check=False, timeout=120)
        _fw_apply()
        if _web_bind() != web_essai:
            run(['systemctl', 'restart', 'kstore-api.service'], check=False)
        os.unlink(NET_PENDING)
        write_atomic(f'{AGENT_VAR}/net-last-rollback.json', json.dumps({'ts': int(time.time()), 'reason': raison}))


def confirm() -> dict:
    with _lock:
        p = json.loads(read(NET_PENDING, 'null') or 'null')
        if not p:
            raise PlanError('aucun essai réseau en cours')
        write_atomic(NET_CONFIG, json.dumps(p['config'], indent=1))
        os.unlink(NET_PENDING)
        if os.path.isdir('/etc/cloud/cloud.cfg.d'):
            write_atomic('/etc/cloud/cloud.cfg.d/99-kstore-network.cfg', 'network: {config: disabled}\n')
        return p['config']


def direct(cfg: dict, actor: str) -> dict:
    """Premier démarrage (fichier de configuration, kstore-ctl firstboot) : applique un document réseau complet sans
    essai à confirmer (personne n'est connecté pour confirmer). Mêmes contrôles que l'essai (validation, netplan
    generate dans une racine de test, nft -c) ; en cas d'échec de netplan apply, retour aux fichiers précédents."""
    c = validate(cfg)
    yaml, nft = netplan_yaml(c), nft_conf(c['firewall'])
    with _lock:
        if read(NET_PENDING):
            raise PlanError('un essai réseau est en cours : confirmez-le ou annulez-le d\'abord')
        tmpdir = '/run/kstore/netplan-test'
        shutil.rmtree(tmpdir, ignore_errors=True)
        os.makedirs(f'{tmpdir}/etc/netplan')
        write_atomic(f'{tmpdir}/etc/netplan/90-kstore.yaml', yaml, 0o600)
        try:
            run(['netplan', 'generate', '--root-dir', tmpdir])
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        write_atomic('/run/kstore/nft-test.conf', nft, 0o600)
        run(['nft', '-c', '-f', '/run/kstore/nft-test.conf'])
        avant = {f: read(f) for f in glob.glob(f'{NETPLAN_DIR}/*.yaml')}
        nft_avant, env_avant = read(NFT_FILE), read(API_ENV)
        log(f'réseau : configuration du fichier appliquée directement par {actor}')
        try:
            for f in avant:
                if f != NETPLAN_FILE:
                    os.unlink(f)
            write_atomic(NETPLAN_FILE, yaml, 0o600)
            os.makedirs(os.path.dirname(NFT_FILE), exist_ok=True)
            write_atomic(NFT_FILE, nft, 0o600)
            write_atomic(API_ENV, f"KSTORE_BIND={c['web_listen'] or '0.0.0.0'}\n", 0o644)
            run(['netplan', 'apply'], timeout=120)
            _fw_apply()
        except Exception:
            for f in glob.glob(f'{NETPLAN_DIR}/*.yaml'):
                os.unlink(f)
            for f, t in avant.items():
                write_atomic(f, t, 0o600)
            for f, t in ((NFT_FILE, nft_avant), (API_ENV, env_avant)):
                if t is None:
                    if os.path.exists(f):
                        os.unlink(f)
                else:
                    write_atomic(f, t, 0o600 if f == NFT_FILE else 0o644)
            run(['netplan', 'apply'], check=False, timeout=120)
            _fw_apply()
            raise
        write_atomic(NET_CONFIG, json.dumps(c, indent=1))
        if os.path.isdir('/etc/cloud/cloud.cfg.d'):
            write_atomic('/etc/cloud/cloud.cfg.d/99-kstore-network.cfg', 'network: {config: disabled}\n')
    return c


def resume():
    p = json.loads(read(NET_PENDING, 'null') or 'null')
    if not p:
        return
    if time.time() >= p['deadline']:
        rollback('essai non confirmé avant redémarrage du moteur')
    else:
        _arm(p['deadline'])




def vlan_stockage(link: str, vid, address: str | None, actor: str) -> str:
    return vlan_ha(link, vid, address, 'storage', actor)
