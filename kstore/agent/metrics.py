"""Métriques Prometheus (format texte d'exposition 0.0.4, doc officielle prometheus.io « Exposition formats »).

Servies par l'API sur GET /metrics (jeton d'API, ou ouvert si l'option est cochée). Les compteurs des disques viennent
de /proc/diskstats (doc du noyau « I/O statistics fields ») : Prometheus en tire les débits, IOPS et latences, ex.
  débit en lecture      rate(kstore_disk_read_bytes_total[5m])
  IOPS en écriture      rate(kstore_disk_writes_completed_total[5m])
  latence d'écriture    rate(kstore_disk_write_time_seconds_total[5m]) / rate(kstore_disk_writes_completed_total[5m])
  occupation            rate(kstore_disk_io_time_seconds_total[5m])
"""
from __future__ import annotations

import json
import os
import re
import socket
import time

from .. import __version__
from .sysrun import read, run

# disques entiers et périphériques logiques ; les partitions sont exclues (doublons des disques)
DEV = re.compile(r'^(?:sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme\d+n\d+|mmcblk\d+|md\d+|dm-\d+|drbd\d+|zd\d+|nbd\d+)$')
SECTEUR = 512                 # /proc/diskstats compte en secteurs de 512 octets quel que soit le disque


def echapper(v) -> str:
    return str(v).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


class Expo:
    def __init__(self):
        self.lignes: list[str] = []
        self.vus: set[str] = set()

    def m(self, nom: str, typ: str, aide: str, echantillons):
        echantillons = list(echantillons)
        if nom not in self.vus:
            self.vus.add(nom)
            self.lignes.append(f'# HELP {nom} {aide}')
            self.lignes.append(f'# TYPE {nom} {typ}')
        for labels, val in echantillons:
            if val is None:
                continue
            lab = ','.join(f'{k}="{echapper(v)}"' for k, v in labels.items())
            v = float(val)
            txt = repr(int(v)) if v.is_integer() and abs(v) < 1e15 else repr(v)
            self.lignes.append(f'{nom}{{{lab}}} {txt}' if lab else f'{nom} {txt}')

    def texte(self) -> str:
        return '\n'.join(self.lignes) + '\n'


def diskstats(txt: str, noms_dm: dict | None = None) -> list[dict]:
    """Analyse de /proc/diskstats (pur : testé)."""
    out = []
    for l in txt.splitlines():
        f = l.split()
        if len(f) < 14 or not DEV.match(f[2]):
            continue
        n = [int(x) for x in f[3:14]]
        out.append({'dev': f[2], 'name': (noms_dm or {}).get(f[2], f[2]), 'reads': n[0], 'read_sectors': n[2],
                    'read_ms': n[3], 'writes': n[4], 'write_sectors': n[6], 'write_ms': n[7], 'inflight': n[8],
                    'io_ms': n[9], 'weighted_ms': n[10]})
    return out


def _noms_dm() -> dict:
    """Nom lisible des périphériques logiques : dm-N → nom LVM (vg-lv), mdN → nom du RAID (/dev/md/<nom>)."""
    out = {}
    if os.path.isdir('/sys/block'):
        for d in os.listdir('/sys/block'):
            if d.startswith('dm-'):
                n = (read(f'/sys/block/{d}/dm/name', '') or '').strip()
                if n:
                    out[d] = n
    if os.path.isdir('/dev/md'):
        for link in os.listdir('/dev/md'):
            out[os.path.basename(os.path.realpath(f'/dev/md/{link}'))] = link
    return out


def disques(e: Expo, stats: list[dict]):
    def s(cle, facteur=1):
        return [({'device': x['dev'], 'name': x['name']}, x[cle] * facteur) for x in stats]
    e.m('kstore_disk_reads_completed_total', 'counter', 'Lectures terminées (IOPS = rate()).', s('reads'))
    e.m('kstore_disk_writes_completed_total', 'counter', 'Écritures terminées (IOPS = rate()).', s('writes'))
    e.m('kstore_disk_read_bytes_total', 'counter', 'Octets lus.', s('read_sectors', SECTEUR))
    e.m('kstore_disk_written_bytes_total', 'counter', 'Octets écrits.', s('write_sectors', SECTEUR))
    e.m('kstore_disk_read_time_seconds_total', 'counter', 'Temps passé en lecture (latence = rate(temps) / rate(lectures)).',
        s('read_ms', 0.001))
    e.m('kstore_disk_write_time_seconds_total', 'counter', 'Temps passé en écriture (latence = rate(temps) / rate(écritures)).',
        s('write_ms', 0.001))
    e.m('kstore_disk_io_time_seconds_total', 'counter', 'Temps où le disque était occupé (taux d\'occupation = rate()).',
        s('io_ms', 0.001))
    e.m('kstore_disk_io_weighted_seconds_total', 'counter', 'Temps pondéré par la file d\'attente (profondeur moyenne = rate()).',
        s('weighted_ms', 0.001))
    e.m('kstore_disk_io_now', 'gauge', 'Entrées/sorties en cours.', s('inflight'))


def stockage(e: Expo, obs: dict):
    vols = list((obs.get('volumes') or {}).values())
    lab = [({'volume': v['name'], 'fs': v.get('fs') or '?'}, v) for v in vols]

    def taille(v):
        if v.get('fs') in (None, 'none'):
            return v.get('size')
        return v.get('fs_size') or ((v.get('used') or 0) + (v.get('avail') or 0) if v.get('avail') is not None else None)
    e.m('kstore_volume_size_bytes', 'gauge', 'Taille du volume (système de fichiers ou bloc).', [(l, taille(v)) for l, v in lab])
    e.m('kstore_volume_used_bytes', 'gauge', 'Espace occupé du volume.', [(l, v.get('used')) for l, v in lab
                                                                          if v.get('fs') not in (None, 'none')])
    e.m('kstore_volume_avail_bytes', 'gauge', 'Espace libre du volume.', [(l, v.get('avail')) for l, v in lab
                                                                          if v.get('fs') not in (None, 'none')])
    e.m('kstore_volume_mounted', 'gauge', 'Volume monté (1) ou non (0).',
        [(l, 1 if v.get('mounted') else 0) for l, v in lab if v.get('fs') not in (None, 'none')])
    raids = list((obs.get('raids') or {}).values())
    e.m('kstore_raid_size_bytes', 'gauge', 'Taille du RAID md.', [({'raid': r['name'], 'level': r.get('level') or '?'},
                                                                   r.get('size')) for r in raids])
    e.m('kstore_raid_degraded_disks', 'gauge', 'Disques manquants du RAID md (0 = sain).',
        [({'raid': r['name']}, int(r.get('degraded') or 0)) for r in raids])
    e.m('kstore_raid_sync_action', 'gauge', 'Action en cours sur le RAID md (1 pour l\'action relevée).',
        [({'raid': r['name'], 'action': r.get('sync_action') or 'idle'}, 1) for r in raids])
    pools = list((obs.get('zpools') or {}).values())
    e.m('kstore_zpool_size_bytes', 'gauge', 'Taille du pool ZFS.', [({'pool': z['name']}, z.get('size')) for z in pools])
    e.m('kstore_zpool_allocated_bytes', 'gauge', 'Espace alloué du pool ZFS.', [({'pool': z['name']}, z.get('alloc'))
                                                                               for z in pools])
    e.m('kstore_zpool_free_bytes', 'gauge', 'Espace libre du pool ZFS.', [({'pool': z['name']}, z.get('free')) for z in pools])
    e.m('kstore_zpool_healthy', 'gauge', 'Pool ZFS en état ONLINE (1) ou non (0).',
        [({'pool': z['name'], 'health': z.get('health') or '?'}, 1 if z.get('health') == 'ONLINE' else 0) for z in pools])
    vgs = list((obs.get('vgs') or {}).values())
    e.m('kstore_vg_size_bytes', 'gauge', 'Taille du groupe de volumes LVM.', [({'vg': v['name']}, v.get('size')) for v in vgs])
    e.m('kstore_vg_free_bytes', 'gauge', 'Espace non alloué du groupe LVM.', [({'vg': v['name']}, v.get('free')) for v in vgs])
    tps = [(v['name'], v['thin_pool']) for v in vgs if v.get('thin_pool')]
    e.m('kstore_thinpool_data_ratio', 'gauge', 'Remplissage des données du pool fin LVM (0 à 1).',
        [({'vg': n, 'pool': t['name']}, (t.get('data_percent') or 0) / 100) for n, t in tps])
    e.m('kstore_thinpool_metadata_ratio', 'gauge', 'Remplissage des métadonnées du pool fin LVM (0 à 1).',
        [({'vg': n, 'pool': t['name']}, (t.get('metadata_percent') or 0) / 100) for n, t in tps])


def zfs_ratios(txt_ds: str, txt_pools: str) -> tuple[list, list]:
    """`zfs get -Hp -o name,property,value compressratio,logicalused,used` et `zpool list -Hp -o name,dedupratio`."""
    ds: dict[str, dict] = {}
    for l in txt_ds.splitlines():
        f = l.split('\t')
        if len(f) == 3:
            ds.setdefault(f[0], {})[f[1]] = f[2]
    comp = []
    for n, p in ds.items():
        try:
            comp.append((n, float(p.get('compressratio', '1').rstrip('x')), int(p.get('logicalused', 0)), int(p.get('used', 0))))
        except ValueError:
            continue
    dedup = []
    for l in txt_pools.splitlines():
        f = l.split('\t')
        if len(f) == 2:
            try:
                dedup.append((f[0], float(f[1].rstrip('x'))))
            except ValueError:
                pass
    return comp, dedup


def compression(e: Expo):
    if not (os.path.exists('/sbin/zfs') or os.path.exists('/usr/sbin/zfs')):
        comp, dedup = [], []
    else:
        a = run(['zfs', 'get', '-Hp', '-t', 'filesystem,volume', '-o', 'name,property,value',
                 'compressratio,logicalused,used'], check=False, quiet=True, timeout=30).stdout
        b = run(['zpool', 'list', '-Hp', '-o', 'name,dedupratio'], check=False, quiet=True, timeout=30).stdout
        comp, dedup = zfs_ratios(a, b)
    e.m('kstore_zfs_compress_ratio', 'gauge', 'Ratio de compression du jeu de données ZFS (compressratio).',
        [({'dataset': n}, r) for n, r, _, _ in comp])
    e.m('kstore_zfs_logical_used_bytes', 'gauge', 'Espace logique (avant compression) du jeu de données ZFS.',
        [({'dataset': n}, lu) for n, _, lu, _ in comp])
    e.m('kstore_zfs_used_bytes', 'gauge', 'Espace physique occupé du jeu de données ZFS.',
        [({'dataset': n}, u) for n, _, _, u in comp])
    e.m('kstore_zpool_dedup_ratio', 'gauge', 'Ratio de déduplication du pool ZFS.', [({'pool': n}, r) for n, r in dedup])
    # LVM VDO (compression / déduplication d'un pool LVM) : pourcentage d'espace économisé
    p = run(['lvs', '--reportformat', 'json', '--units', 'b', '--nosuffix', '-o', 'vg_name,lv_name,segtype,vdo_saving_percent'],
            check=False, quiet=True, timeout=30)
    vdo = []
    try:
        for r in json.loads(p.stdout or '{}').get('report', [{}])[0].get('lv', []):
            if r.get('segtype') == 'vdo-pool' and r.get('vdo_saving_percent') not in (None, ''):
                vdo.append(({'vg': r['vg_name'], 'pool': r['lv_name']}, float(r['vdo_saving_percent']) / 100))
    except (ValueError, IndexError, AttributeError):
        pass
    e.m('kstore_vdo_saving_ratio', 'gauge', 'Espace économisé par compression et déduplication VDO (0 à 1).', vdo)


def ha_metriques(e: Expo, st: dict):
    from .alertes import _ressources_ha
    e.m('kstore_ha_enabled', 'gauge', 'Haute disponibilité configurée sur ce nœud.', [({}, 1 if st.get('enabled') else 0)])
    rs = _ressources_ha(st)
    e.m('kstore_ha_resource_active', 'gauge', 'Ressource servie par ce nœud (1) ou par le pair (0).',
        [({'resource': r, 'cluster': st.get('cluster') or ''}, 1 if x.get('role') == 'active' else 0) for r, x in rs.items()])
    e.m('kstore_ha_maintenance', 'gauge', 'Nœud en maintenance.', [({}, 1 if st.get('maintenance') else 0)] if st.get('enabled') else [])
    dd = [(r, x.get('drbd') or {}) for r, x in rs.items()]
    e.m('kstore_drbd_up', 'gauge', 'Ressource DRBD démarrée.', [({'resource': r}, 1 if d.get('up') else 0) for r, d in dd])
    e.m('kstore_drbd_connected', 'gauge', 'Réplication DRBD connectée (Connected ou en synchronisation).',
        [({'resource': r, 'cs': d.get('cs') or 'down'}, 1 if (d.get('cs') or '').startswith(('Connected', 'Sync', 'PausedSync'))
          else 0) for r, d in dd])
    e.m('kstore_drbd_uptodate', 'gauge', 'Disque local DRBD à jour (UpToDate).',
        [({'resource': r, 'ds': d.get('disk') or 'down'}, 1 if d.get('disk') == 'UpToDate' else 0) for r, d in dd])
    e.m('kstore_drbd_out_of_sync_bytes', 'gauge', 'Données à resynchroniser.',
        [({'resource': r}, (d.get('oos_kib') or 0) * 1024) for r, d in dd if d.get('up')])
    e.m('kstore_drbd_sync_ratio', 'gauge', 'Avancement de la resynchronisation (0 à 1).',
        [({'resource': r}, d['sync'] / 100) for r, d in dd if d.get('sync') is not None])


def texte() -> str:
    from . import alertes, ha, storage, system
    t0 = time.time()
    e = Expo()
    e.m('kstore_info', 'gauge', 'Version de kstore et nom de la machine.', [({'version': __version__,
                                                                               'hostname': socket.gethostname()}, 1)])
    erreurs = []

    def essai(nom, fn):
        try:
            fn()
        except Exception as x:
            erreurs.append(nom)
            e.lignes.append(f'# erreur {nom} : {echapper(x)[:200]}')
    essai('disques', lambda: disques(e, diskstats(read('/proc/diskstats', '') or '', _noms_dm())))
    essai('stockage', lambda: stockage(e, storage.observe()))
    essai('compression', lambda: compression(e))
    essai('ha', lambda: ha_metriques(e, ha.status()))

    def smart():
        dks = storage.disks()
        cache = {p: v for p, (t, v) in alertes._smart.items()}
        vals = []
        for d in dks:
            s = cache.get(d.get('path')) or {}
            ok = (s.get('smart_status') or {}).get('passed')
            if ok is not None:
                vals.append(({'disk': d['name'], 'model': d.get('model') or ''}, 1 if ok else 0))
        e.m('kstore_disk_smart_passed', 'gauge', 'Contrôle SMART réussi (relevé des alertes, toutes les 30 min).', vals)
    essai('smart', smart)

    def alrt():
        st = alertes.statut()
        n = {'danger': 0, 'warn': 0, 'info': 0}
        for p in st['problems']:
            n[p.get('level') or 'info'] = n.get(p.get('level') or 'info', 0) + 1
        e.m('kstore_alerts_active', 'gauge', 'Problèmes actifs relevés par les alertes, par gravité.',
            [({'level': k}, v) for k, v in n.items()])
        e.m('kstore_alerts_last_check_timestamp_seconds', 'gauge', 'Heure du dernier relevé des alertes.',
            [({}, st.get('last_cycle'))])
    essai('alertes', alrt)

    def cert():
        import datetime as dt
        info = system.tls_info()
        if info.get('not_after'):
            e.m('kstore_tls_cert_expiry_timestamp_seconds', 'gauge', 'Expiration du certificat de l\'interface web.',
                [({}, dt.datetime.fromisoformat(info['not_after']).timestamp())])
    essai('certificat', cert)
    e.m('kstore_scrape_errors', 'gauge', 'Familles de métriques en erreur pendant ce relevé.', [({}, len(erreurs))])
    e.m('kstore_scrape_duration_seconds', 'gauge', 'Durée du relevé.', [({}, round(time.time() - t0, 3))])
    return e.texte()
