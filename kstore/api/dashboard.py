"""Tableau de bord : synthèse en lecture seule (capacité, disques et SMART, services, réseau, snapshots, alertes).

`digest()` est une fonction pure (testée dans tests/unit/test_dashboard.py) : elle ne fait que mettre en forme ce que
le moteur a relevé. `smart_brief()` réduit la sortie JSON de `smartctl -j -a` à l'état utile à l'écran.
"""
from __future__ import annotations

import time

SEUIL_ALERTE = 80     # % d'occupation : avertissement
SEUIL_CRITIQUE = 90   # % d'occupation : critique

SERVICES = [('nfs', 'NFS'), ('smb', 'SMB'), ('iscsi', 'iSCSI'), ('nvmet', 'NVMe/TCP')]


def _pct(a, b) -> int:
    return round(a * 100 / b) if b else 0


def _court(byid: str | None) -> str:
    return (byid or '').replace('/dev/disk/by-id/', '')


def smart_brief(s: dict | None, virtual: bool, media: str | None = None) -> dict:
    """État SMART réduit : state = ok | fail | na (sans objet : disque virtuel, carte SD) | unknown (pas de données)."""
    if virtual:
        return {'state': 'na', 'detail': 'disque virtuel'}
    if media == 'sd':
        return {'state': 'na', 'detail': 'carte SD / eMMC'}
    if not s or s.get('error'):
        return {'state': 'unknown', 'detail': (s or {}).get('error') or 'aucune donnée SMART'}
    st = s.get('smart_status') or {}
    out = {'state': 'unknown', 'detail': ''}
    if 'passed' in st:
        out['state'] = 'ok' if st['passed'] else 'fail'
        out['detail'] = 'contrôle SMART réussi' if st['passed'] else 'contrôle SMART en échec'
    temp = (s.get('temperature') or {}).get('current')
    if isinstance(temp, (int, float)):
        out['temp_c'] = temp
    heures = (s.get('power_on_time') or {}).get('hours')
    if isinstance(heures, (int, float)):
        out['hours'] = heures
    realloc = None
    for a in ((s.get('ata_smart_attributes') or {}).get('table') or []):
        if a.get('id') == 5:
            realloc = (a.get('raw') or {}).get('value')
    if realloc:
        out['reallocated'] = realloc
    nv = s.get('nvme_smart_health_information_log') or {}
    if 'percentage_used' in nv:
        out['wear_pct'] = nv['percentage_used']
    return out


def disk_role(d: dict, storage: dict) -> dict:
    """Rôle d'un disque : system | pv | raid | zfs | volume | free | signature, avec l'objet qui l'utilise."""
    if d.get('os'):
        return {'role': 'system', 'object': None}
    i = d.get('byid')
    for vg in (storage.get('vgs') or {}).values():
        if any(p.get('id') == i for p in vg.get('pvs') or []):
            return {'role': 'pv', 'object': vg['name']}
    for r in (storage.get('raids') or {}).values():
        if i in (r.get('disks') or []):
            return {'role': 'raid', 'object': r['name']}
    for z in (storage.get('zpools') or {}).values():
        if i in (z.get('disks') or []):
            return {'role': 'zfs', 'object': z['name']}
    for v in (storage.get('volumes') or {}).values():
        if (v.get('backing') or {}).get('disk') == i:
            return {'role': 'volume', 'object': v['name']}
    if d.get('empty'):
        return {'role': 'free', 'object': None}
    return {'role': 'signature', 'object': d.get('fstype') or d.get('pttype') or 'partitions'}


def _exported_by(name: str, desired: dict) -> list[dict]:
    out = []
    for e in desired.get('nfs_exports') or []:
        if e.get('volume') == name:
            out.append({'kind': 'nfs', 'label': '/srv/kstore/' + name + ('/' + e['subpath'] if e.get('subpath') else '')})
    for s in desired.get('smb_shares') or []:
        if s.get('volume') == name:
            out.append({'kind': 'smb', 'label': s['name']})
    for t in desired.get('iscsi_targets') or []:
        for lun in t.get('luns') or []:
            if lun.get('volume') == name:
                out.append({'kind': 'iscsi', 'label': f"{t['iqn']} · LUN {lun['lun']}"})
    for n in desired.get('nvme_subsystems') or []:
        for ns in n.get('namespaces') or []:
            if ns.get('volume') == name:
                out.append({'kind': 'nvme', 'label': f"{n['nqn']} · ns {ns['nsid']}"})
    return out


def usages(i: dict, roles: dict, ha: dict) -> list[str]:
    """Ce à quoi sert une interface, pour l'utilisateur (tableau de bord) : management, stockage, réplication.
    La configuration haute disponibilité prime (interface de management, interface de l'IP du cluster, adresse de
    réplication) ; sinon le rôle déclaré dans la page Réseau. Ordre fixe, sans doublon."""
    u = set()
    if ha.get('enabled'):
        if i['name'] == ha.get('mgmt_iface'):
            u.add('mgmt')
        if i['name'] == ha.get('iface'):
            u.add('storage')
        if ha.get('local_ip') and any(a.split('/')[0] == ha['local_ip'] for a in i.get('addresses') or []):
            u.add('replication')
    if not u and roles.get(i['name']) in ('mgmt', 'storage', 'replication'):
        u.add(roles[i['name']])
    return [r for r in ('mgmt', 'storage', 'replication') if r in u]


def digest(obs: dict, disks: list, smart: dict, desired: dict, host: dict, network: dict, updates: dict,
           directory: dict, sessions: dict, activity: list, revision: dict | None, version: str, ha: dict | None = None,
           agregat: dict | None = None) -> dict:
    """Synthèse du tableau de bord. `smart` : {chemin du disque: sortie smartctl -j} (disques physiques seulement)."""
    storage = obs.get('storage') or {}
    alerts: list[dict] = []

    # ------------------------------------------------------------------ volumes et capacité
    snaps = storage.get('snapshots') or []
    vols, tot, used = [], 0, 0
    for v in (storage.get('volumes') or {}).values():
        size = v.get('fs_size') or ((v.get('used') or 0) + (v.get('avail') or 0) if v.get('avail') is not None else None)
        u = v.get('used')
        item = {'name': v['name'], 'fs': v.get('fs'), 'backing': v.get('backing') or {}, 'mounted': v.get('mounted'),
                'size': size if v.get('fs') != 'none' else v.get('size'), 'used': u if v.get('fs') != 'none' else None,
                'pct': _pct(u, size) if (u is not None and size and v.get('fs') != 'none') else None,
                'snapshots': sum(1 for s in snaps if s.get('volume') == v['name']),
                'exported_by': _exported_by(v['name'], desired)}
        vols.append(item)
        if v.get('fs') != 'none' and size:
            tot += size
            used += u or 0
        if item['pct'] is not None and item['pct'] >= SEUIL_ALERTE:
            alerts.append({'level': 'danger' if item['pct'] >= SEUIL_CRITIQUE else 'warn', 'section': 'volumes',
                           'text': f"Volume {v['name']} occupé à {item['pct']} %"})
        if v.get('fs') not in (None, 'none') and v.get('mounted') is False:
            alerts.append({'level': 'danger', 'section': 'volumes', 'text': f"Volume {v['name']} non monté"})

    # ------------------------------------------------------------------ agrégats (LVM, RAID, ZFS)
    pools = []
    for vg in (storage.get('vgs') or {}).values():
        if 'kstore' not in (vg.get('tags') or []) and not any(x.get('name') == vg['name'] for x in desired.get('volume_groups') or []):
            continue   # groupe du système (<hôte>-vg posé par l'installateur) : hors périmètre
        tp = vg.get('thin_pool')
        pools.append({'kind': 'lvm', 'name': vg['name'], 'size': vg.get('size'), 'free': vg.get('free'),
                      'health': 'ok', 'thin': ({'name': tp['name'], 'size': tp.get('size'), 'data_pct': tp.get('data_percent') or 0,
                                                'meta_pct': tp.get('metadata_percent') or 0} if tp else None)})
        if tp and max(tp.get('data_percent') or 0, tp.get('metadata_percent') or 0) >= SEUIL_ALERTE:
            alerts.append({'level': 'warn', 'section': 'disks',
                           'text': f"Pool fin {vg['name']}/{tp['name']} : données {round(tp.get('data_percent') or 0)} %, "
                                   f"méta {round(tp.get('metadata_percent') or 0)} %"})
    for r in (storage.get('raids') or {}).values():
        ok = str(r.get('degraded', '0')) == '0'
        pools.append({'kind': 'raid', 'name': r['name'], 'level': r.get('level'), 'size': r.get('size'), 'free': None,
                      'health': 'ok' if ok else 'degraded', 'sync': r.get('sync_action'), 'disks': len(r.get('disks') or [])})
        if not ok:
            alerts.append({'level': 'danger', 'section': 'disks', 'text': f"RAID {r['name']} dégradé"})
    for z in (storage.get('zpools') or {}).values():
        ok = z.get('health') == 'ONLINE'
        pools.append({'kind': 'zfs', 'name': z['name'], 'size': z.get('size'), 'free': z.get('free'),
                      'health': 'ok' if ok else (z.get('health') or '?').lower(), 'disks': len(z.get('disks') or [])})
        if not ok:
            alerts.append({'level': 'danger', 'section': 'disks', 'text': f"Pool ZFS {z['name']} : {z.get('health')}"})

    # ------------------------------------------------------------------ disques et SMART
    dlist, counts = [], {'total': 0, 'used': 0, 'free': 0, 'system': 0, 'smart_fail': 0}
    for d in disks:
        role = disk_role(d, storage)
        sm = smart_brief(smart.get(d.get('path')), bool(d.get('virtual')), d.get('media'))
        dlist.append({'name': d['name'], 'id': _court(d.get('byid')) or d.get('path'), 'size': d.get('size'),
                      'model': d.get('model'), 'virtual': bool(d.get('virtual')), 'rotational': d.get('rotational'),
                      'media': d.get('media'),
                      'role': role['role'], 'object': role['object'], 'smart': sm})
        counts['total'] += 1
        counts['system' if role['role'] == 'system' else 'free' if role['role'] == 'free' else 'used'] += 1
        if sm['state'] == 'fail':
            counts['smart_fail'] += 1
            alerts.append({'level': 'danger', 'section': 'disks', 'text': f"SMART en échec sur {d['name']}"})

    # ------------------------------------------------------------------ services de partage
    real = {s.get('service'): s for s in obs.get('services') or [] if s.get('service')}
    iscsi_t = ((obs.get('iscsi') or {}).get('targets') or {})
    smb_sess = len(((sessions.get('smb') or {}).get('sessions') or {}))
    objets = {'nfs': len(desired.get('nfs_exports') or []), 'smb': len(desired.get('smb_shares') or []),
              'iscsi': len(desired.get('iscsi_targets') or []), 'nvmet': len(desired.get('nvme_subsystems') or [])}
    sess = {'nfs': len(sessions.get('nfs') or []), 'smb': smb_sess,
            'iscsi': sum(t.get('sessions') or 0 for t in iscsi_t.values()), 'nvmet': None}
    services = []
    for key, label in SERVICES:
        s = real.get(key) or {}
        services.append({'key': key, 'label': label, 'unit': s.get('unit'), 'active': s.get('active') or 'inconnu',
                         'enabled': s.get('enabled'), 'objects': objets[key], 'sessions': sess[key]})
        if s.get('active') == 'failed' or (objets[key] and s.get('active') not in (None, 'active')):
            alerts.append({'level': 'danger', 'section': 'shares' if key in ('nfs', 'smb') else 'block',
                           'text': f"Service {label} : {s.get('active') or 'inconnu'} alors que {objets[key]} objet(s) le demandent"})

    # ------------------------------------------------------------------ réseau
    ifs = []
    cfg = network.get('config') or {}
    roles = {}
    for sect in ('ethernets', 'bonds', 'bridges', 'vlans'):
        for c in cfg.get(sect) or []:
            roles[c.get('name')] = c.get('role')
    for i in network.get('interfaces') or []:
        ifs.append({'name': i['name'], 'kind': i.get('kind'), 'state': i.get('state'), 'carrier': i.get('carrier'),
                    'speed_mbps': i.get('speed_mbps'), 'mtu': i.get('mtu'), 'addresses': i.get('addresses') or [],
                    'master': i.get('master'), 'role': roles.get(i['name']), 'roles': usages(i, roles, ha or {})})
        if i.get('kind') == 'ethernet' and roles.get(i['name']) not in (None,) and i.get('state') not in ('UP', 'UNKNOWN'):
            alerts.append({'level': 'warn', 'section': 'network', 'text': f"Interface {i['name']} : {i.get('state')}"})
    gw = next((r.get('via') for r in network.get('routes') or [] if r.get('to') == 'default'), None)
    fw = (cfg.get('firewall') or {})
    if network.get('pending'):
        alerts.append({'level': 'warn', 'section': 'network', 'text': 'Essai réseau en cours : à confirmer avant l\'échéance'})

    # ------------------------------------------------------------------ snapshots
    pol = desired.get('snapshot_policies') or []
    last = max((s.get('gmt') or '' for s in snaps), default=None) or None

    # ------------------------------------------------------------------ système et mises à jour
    up = updates or {}
    apt = up.get('apt') or {}
    ks = up.get('kstore') or {}
    if apt.get('reboot_required'):
        alerts.append({'level': 'warn', 'section': 'updates', 'text': 'Redémarrage requis après mise à jour'})
    if ks.get('available'):
        alerts.append({'level': 'info', 'section': 'updates',
                       'text': f"kstore {ks.get('current')} → {(ks.get('latest') or {}).get('version')} disponible"})
    if apt.get('security'):
        alerts.append({'level': 'warn', 'section': 'updates', 'text': f"{apt['security']} mise(s) à jour de sécurité Debian"})
    if host.get('ntp_synchronized') is False:
        alerts.append({'level': 'warn', 'section': 'system', 'text': 'Heure non synchronisée (NTP)'})
    if directory.get('mode') == 'ad' and directory.get('trust_ok') is False:
        alerts.append({'level': 'danger', 'section': 'directory', 'text': f"Relation d'approbation avec {directory.get('realm')} en échec"})

    # ------------------------------------------------------------------ température (Raspberry Pi : cpu-thermal)
    for t in host.get('temps') or []:
        c = t.get('celsius')
        if isinstance(c, (int, float)) and c >= 80:
            alerts.append({'level': 'danger' if c >= 85 else 'warn', 'section': 'system',
                           'text': f"Température {t.get('sensor')} : {c:.0f} °C"})

    ordre = {'danger': 0, 'warn': 1, 'info': 2}
    alerts += alertes_agregat(agregat)
    alerts.sort(key=lambda a: ordre.get(a['level'], 3))
    return {
        'version': version,
        'host': {'hostname': host.get('hostname'), 'os': (host.get('os') or {}).get('name'), 'kernel': (host.get('os') or {}).get('kernel'),
                 'virt': host.get('virt'), 'uptime': host.get('uptime'), 'load': host.get('load'), 'mem': host.get('mem'),
                 'ntp_synchronized': host.get('ntp_synchronized'), 'timezone': host.get('timezone'),
                 'arch': host.get('arch'), 'model': host.get('model'), 'temps': host.get('temps') or []},
        'capacity': {'total': tot, 'used': used, 'pct': _pct(used, tot), 'volumes': vols, 'pools': pools},
        'disks': {'counts': counts, 'list': dlist},
        'services': services,
        'network': {'hostname': network.get('hostname'), 'gateway': gw, 'dns': network.get('dns') or [],
                    'firewall': bool(fw.get('enabled')), 'firewall_rules': len(fw.get('rules') or []),
                    'pending': bool(network.get('pending')), 'interfaces': ifs},
        'snapshots': {'count': len(snaps), 'policies': len(pol), 'last': last},
        'directory': {'mode': directory.get('mode'), 'realm': directory.get('realm'), 'workgroup': directory.get('workgroup'),
                      'ok': directory.get('trust_ok')},
        'updates': {'checked': up.get('ts'), 'apt_count': apt.get('count') or 0, 'apt_security': apt.get('security') or 0,
                    'reboot_required': bool(apt.get('reboot_required')), 'kstore_current': ks.get('current') or version,
                    'kstore_latest': (ks.get('latest') or {}).get('version'), 'kstore_available': bool(ks.get('available'))},
        'identity': {'users': len(desired.get('users') or []), 'groups': len(desired.get('groups') or [])},
        'revision': revision,
        'activity': activity,
        'alerts': alerts,
    }


def alertes_agregat(agg: dict | None) -> list[dict]:
    """Agrégation de capacité : un membre perdu est une alerte grave (usage simple : données de l'agrégat
    indisponibles ; usage ha : copie locale perdue, le service passe par l'autre tête)."""
    head = (agg or {}).get('head') or {}
    out = []
    for m in head.get('members') or []:
        if m.get('state') != 'perdu':
            continue
        depuis = time.strftime('%H:%M:%S', time.localtime(m['lost_since'])) if m.get('lost_since') else '?'
        suite = ('copie locale perdue, le service passe par l\'autre tête' if head.get('usage') == 'ha'
                 else 'données de l\'agrégat indisponibles')
        out.append({'level': 'danger', 'section': 'agregat',
                    'text': f"Agrégat : membre {m['name']} ({m.get('address')}) injoignable depuis {depuis} — {suite}"})
    # usage ha : l'état DRBD dit aussi ce qui se passe chez l'autre tête (perte d'un de SES membres, banc 23:29 :
    # l'actif servait seul sans aucune alerte)
    h = head.get('ha') or {}
    d = h.get('drbd') or {}
    if d.get('up') and d.get('disk') == 'UpToDate' and (d.get('peer_disk') in ('Diskless', 'Failed')
                                                        or h.get('peer_agregat_ok') is False):
        out.append({'level': 'danger', 'section': 'agregat',
                    'text': 'Agrégat : l\'autre tête a perdu sa copie (membre de son agrégat injoignable) — '
                            'plus de redondance, données servies par ce nœud seul'})
    elif d.get('up') and d.get('disk') in ('Diskless', 'Failed') and not head.get('lost'):
        out.append({'level': 'danger', 'section': 'agregat',
                    'text': 'Agrégat : copie locale détachée, rattachement automatique dès que les membres répondent'})
    return out
