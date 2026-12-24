"""Assistants de disques et tâches planifiées des agrégats (1.7.0).

- Remplacement d'un disque : RAID md (mdadm --replace … --with si le RAID est sain : la redondance est gardée pendant
  la copie ; sinon --fail / --remove / --add) ou ZFS (zpool replace), suivi de la reconstruction / du resilver.
- Agrandissement : tous les disques remplacés un par un par des plus gros (enchaîné : disque N → reconstruction
  terminée → disque N+1), puis extension finale : ZFS autoexpand + zpool online -e ; md --grow --size=max → pvresize
  (et, au choix, un volume du groupe étendu) ou système de fichiers d'un volume posé directement sur le RAID.
- Tâches planifiées : vérification md (sync_action = check, puis mismatch_cnt), scrub ZFS, test SMART long des disques
  membres ; lancées par les minuteries kstore-job-<nom>.timer (kstore-ctl job-run) ou à la demande. Le lancement est
  immédiat ; la fin est relevée par le fil de suivi (historique, état d'erreur, syslog).
- État de santé du stockage lisible par l'API (`health()`) : RAID dégradés, pools en défaut, erreurs de disques,
  dernières tâches en erreur, assistants en échec — sans envoi d'e-mail (lot alertes).

Les opérations sont gardées dans /var/lib/kstore-agent/maintenance.json et reprises au redémarrage du moteur.
L'état désiré appliqué est tenu à jour (disque remplacé → nouveau disque dans la liste du RAID / du pool) ; l'API en
fait une révision (compteur `desired_changes`).
"""
from __future__ import annotations

import json
import os
import secrets
import syslog
import threading
import time

from ..schema import DesiredState
from .plan import PlanError
from .sysrun import CmdError, log, read, run, write_atomic

ETAT = '/var/lib/kstore-agent/maintenance.json'
HISTORIQUE_MAX = 300
_VERROU = threading.RLock()
_FIL: threading.Thread | None = None
PERIODE = 5


# ============================================================================================== persistance
def _charger() -> dict:
    raw = read(ETAT)
    try:
        d = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        d = {}
    d.setdefault('ops', [])
    d.setdefault('runs', [])
    return d


def _sauver(d: dict):
    d['ops'] = d['ops'][-50:]
    d['runs'] = d['runs'][-HISTORIQUE_MAX:]
    os.makedirs(os.path.dirname(ETAT), exist_ok=True)
    write_atomic(ETAT, json.dumps(d, ensure_ascii=False, indent=1), 0o600)


def _storage():
    from . import storage
    return storage


def _engine():
    from . import engine
    return engine


def _syslog(prio, msg: str):
    try:
        syslog.syslog(prio, f'kstore stockage : {msg}')
    except Exception:
        pass


def _journal(op: dict, msg: str):
    op.setdefault('log', []).append({'t': int(time.time()), 'm': msg})
    op['log'] = op['log'][-200:]
    op['updated'] = int(time.time())
    log(msg)


def ops_actives(d: dict | None = None) -> list[dict]:
    d = d or _charger()
    return [o for o in d['ops'] if o['state'] in ('running', 'pending')]


def busy_devices() -> set[str]:
    """Disques engagés dans un assistant en cours (le plan ne les touche pas : secours temporaire, etc.)."""
    out = set()
    for o in ops_actives():
        for s in o['steps']:
            out |= {x for x in (s.get('old'), s.get('new')) if x}
    return out


def busy_targets() -> set[tuple[str, str]]:
    return {(o['kind'], o['target']) for o in ops_actives()}


def ajuster_desire(desired: DesiredState) -> DesiredState:
    """Pendant un assistant, la liste des disques du RAID / pool concerné est celle de l'état appliqué (tenue à jour
    par l'assistant), pas celle d'un brouillon de l'interface ouvert avant."""
    cibles = busy_targets()
    if not cibles:
        return desired
    app = _engine().applied()
    raids = {r.name: r for r in app.raids}
    pools = {z.name: z for z in app.zpools}
    for kind, name in cibles:
        if kind == 'md' and name not in {r.name for r in desired.raids}:
            raise PlanError(f'RAID {name} : assistant de disques en cours, suppression refusée')
        if kind == 'zfs' and name not in {z.name for z in desired.zpools}:
            raise PlanError(f'pool {name} : assistant de disques en cours, suppression refusée')
    return desired.model_copy(update={
        'raids': [r.model_copy(update={'disks': raids[r.name].disks}) if ('md', r.name) in cibles and r.name in raids
                  else r for r in desired.raids],
        'zpools': [z.model_copy(update={'disks': pools[z.name].disks}) if ('zfs', z.name) in cibles and z.name in pools
                   else z for z in desired.zpools]})


# ============================================================================================== lectures
def _md(name: str) -> dict | None:
    st = _storage()
    return st.observe_md(st._byid_map()).get(name)


def _zpool(name: str) -> dict | None:
    return _storage().zpool_status(name)


def _taille_disque(byid: str) -> int | None:
    p = run(['blockdev', '--getsize64', byid], check=False, quiet=True)
    return int(p.stdout.strip()) if p.returncode == 0 and p.stdout.strip().isdigit() else None


def _disque_libre(byid: str):
    st = _storage()
    d = next((x for x in st.disks() if x['byid'] == byid), None)
    if not d:
        raise PlanError(f'disque {byid} absent')
    if d['os']:
        raise PlanError(f'{byid} est le disque système')
    if byid in st._disks_in_use(st.observe()) or byid in busy_devices():
        raise PlanError(f'{byid} est déjà utilisé')
    if not d['empty']:
        raise PlanError(f'{byid} n\'est pas vide (signature présente) : l\'effacer d\'abord dans « Disques »')
    return d


def _verifier_cible(kind: str, name: str) -> dict:
    app = _engine().applied()
    if kind == 'md':
        if name not in {r.name for r in app.raids}:
            raise PlanError(f'RAID {name} inconnu (absent de l\'état appliqué)')
        o = _md(name)
        if not o:
            raise PlanError(f'RAID {name} inactif')
        if o['level'] == '0':
            raise PlanError(f'RAID {o["level"]} : aucune redondance, un disque ne se remplace pas sans perdre les '
                            'données (copier les données ailleurs)')
        return o
    if kind == 'zfs':
        if name not in {z.name for z in app.zpools}:
            raise PlanError(f'pool {name} inconnu (absent de l\'état appliqué)')
        o = _zpool(name)
        if not o:
            raise PlanError(f'pool {name} absent (non importé)')
        return o
    raise PlanError('type : md ou zfs')


def _membres(kind: str, name: str, o: dict) -> list[str]:
    """Disques de données (état appliqué pour md : un disque retiré ou débranché reste remplaçable)."""
    app = _engine().applied()
    if kind == 'md':
        r = next(r for r in app.raids if r.name == name)
        return sorted(set(r.disks) | set(o['disks']) | set(o.get('faulty') or []))
    z = next(z for z in app.zpools if z.name == name)
    return sorted(set(z.disks) | set(o['disks']))


# ============================================================================================== assistants
def _nouvelle_op(kind: str, name: str, typ: str, pairs: list[tuple[str, str]], actor: str,
                 extend_volume: str | None = None) -> dict:
    return {'id': secrets.token_hex(6), 'type': typ, 'kind': kind, 'target': name, 'actor': actor,
            'created': int(time.time()), 'updated': int(time.time()), 'state': 'running', 'phase': 'steps',
            'current': 0, 'extend_volume': extend_volume, 'desired_changes': 0, 'error': None,
            'steps': [{'old': a, 'new': b, 'state': 'pending', 'started': None, 'ended': None, 'progress': None}
                      for a, b in pairs], 'log': []}


def _valider_paires(kind: str, name: str, o: dict, pairs, plus_gros: bool):
    membres = _membres(kind, name, o)
    vus = set()
    for old, new in pairs:
        if not isinstance(old, str) or not isinstance(new, str):
            raise PlanError('disques : chaînes attendues')
        if old not in membres:
            raise PlanError(f'{old} n\'est pas un disque de données de {name}')
        if old in vus or new in vus:
            raise PlanError('disque en double dans l\'assistant')
        vus |= {old, new}
        _disque_libre(new)
        t_new, t_old = _taille_disque(new), _taille_disque(old)
        if kind == 'md' and o.get('component_size') and t_new and t_new < o['component_size']:
            raise PlanError(f'{new} trop petit ({t_new >> 20} Mio < {o["component_size"] >> 20} Mio utilisés par membre)')
        if kind == 'zfs' and t_old and t_new and t_new < t_old:
            raise PlanError(f'{new} plus petit que {old}')
        if plus_gros and t_old and t_new and t_new <= t_old:
            raise PlanError(f'agrandissement : {new} ({t_new >> 30} Gio) n\'est pas plus gros que {old}')
    return membres


def replace(kind: str, name: str, old: str, new: str, actor: str) -> dict:
    with _VERROU:
        if (kind, name) in busy_targets():
            raise PlanError(f'un assistant est déjà en cours sur {name}')
        o = _verifier_cible(kind, name)
        _valider_paires(kind, name, o, [(old, new)], False)
        if kind == 'md' and o['progress']['action'] not in ('idle', ''):
            raise PlanError(f'RAID {name} : {o["progress"]["action"]} en cours, attendre la fin')
        op = _nouvelle_op(kind, name, 'replace', [(old, new)], actor)
        _journal(op, f'remplacement de {os.path.basename(old)} par {os.path.basename(new)} sur {name}')
        d = _charger()
        d['ops'].append(op)
        _sauver(d)
        _avancer(op['id'])
        _demarrer_fil()
        return _trouver(op['id'])


def expand(kind: str, name: str, pairs: list, actor: str, extend_volume: str | None = None) -> dict:
    with _VERROU:
        if (kind, name) in busy_targets():
            raise PlanError(f'un assistant est déjà en cours sur {name}')
        o = _verifier_cible(kind, name)
        if not isinstance(pairs, list) or not pairs or not all(isinstance(p, (list, tuple)) and len(p) == 2
                                                                for p in pairs):
            raise PlanError('paires [ancien, nouveau] attendues')
        paires = [(str(a), str(b)) for a, b in pairs]
        membres = _valider_paires(kind, name, o, paires, True)
        manquants = sorted(set(o['disks'] if kind == 'zfs' else membres) - {a for a, _ in paires})
        if manquants:
            raise PlanError('agrandissement : tous les disques de données doivent être remplacés (la place n\'apparaît '
                            f'qu\'après le dernier) ; manquants : {", ".join(os.path.basename(x) for x in manquants)}')
        if extend_volume:
            app = _engine().applied()
            v = next((x for x in app.volumes if x.name == extend_volume), None)
            vg = next((g for g in app.volume_groups if f'/dev/md/{name}' in g.pvs), None) if kind == 'md' else None
            if not v or not vg or v.vg != vg.name or v.thin or v.vdo:
                raise PlanError(f'volume {extend_volume} : volume LVM épais du groupe posé sur {name} attendu')
        op = _nouvelle_op(kind, name, 'expand', paires, actor, extend_volume)
        _journal(op, f'agrandissement de {name} : {len(paires)} disque(s) à remplacer un par un')
        if kind == 'zfs':
            run(['zpool', 'set', 'autoexpand=on', name])
            _journal(op, f'{name} : autoexpand=on')
        d = _charger()
        d['ops'].append(op)
        _sauver(d)
        _avancer(op['id'])
        _demarrer_fil()
        return _trouver(op['id'])


def cancel(op_id: str, actor: str) -> dict:
    """Arrête l'enchaînement après l'étape en cours (une reconstruction lancée va à son terme)."""
    with _VERROU:
        d = _charger()
        op = next((x for x in d['ops'] if x['id'] == op_id), None)
        if not op or op['state'] not in ('running', 'pending'):
            raise PlanError('assistant inconnu ou terminé')
        for s in op['steps']:
            if s['state'] == 'pending':
                s['state'] = 'cancelled'
        op['cancel'] = True
        _journal(op, f'enchaînement arrêté par {actor} (l\'étape en cours va à son terme)')
        _sauver(d)
        return op


def _trouver(op_id: str) -> dict | None:
    return next((x for x in _charger()['ops'] if x['id'] == op_id), None)


def _maj(op: dict):
    d = _charger()
    d['ops'] = [op if x['id'] == op['id'] else x for x in d['ops']]
    _sauver(d)


def _md_dev(name: str) -> str:
    return f'/dev/md/{name}'


def _demarrer_etape(op: dict, s: dict):
    kind, name = op['kind'], op['target']
    old, new = s['old'], s['new']
    if kind == 'md':
        o = _md(name)
        md = _md_dev(name)
        actif = old in o['disks']
        if actif and str(o['degraded']) == '0':
            # RAID sain : copie vers le nouveau disque en gardant la redondance (mdadm --replace … --with)
            run(['mdadm', md, '--add-spare', new])
            run(['mdadm', md, '--replace', old, '--with', new])
            _journal(op, f'{name} : copie de {os.path.basename(old)} vers {os.path.basename(new)} (--replace)')
        else:
            if actif:
                run(['mdadm', md, '--fail', old])
            if actif or old in (o.get('faulty') or []):
                run(['mdadm', md, '--remove', old])
            run(['mdadm', md, '--add', new])
            _journal(op, f'{name} : {os.path.basename(old)} retiré, reconstruction sur {os.path.basename(new)}')
    else:
        z = _zpool(name)
        feuille = next((f for f in z['leaves'] if f['id'] == old), None)
        ref = feuille['guid'] if feuille and feuille.get('guid') else old
        run(['zpool', 'replace', '-f', name, ref, new])
        _journal(op, f'{name} : zpool replace {os.path.basename(old)} → {os.path.basename(new)} (resilver)')
    s['state'], s['started'] = 'running', int(time.time())


def _etape_finie(op: dict, s: dict) -> bool:
    kind, name = op['kind'], op['target']
    old, new = s['old'], s['new']
    if kind == 'md':
        o = _md(name)
        if not o:
            raise RuntimeError(f'RAID {name} disparu')
        pr = o['progress']
        s['progress'] = {'action': pr['action'], 'percent': pr['percent'], 'speed_kib': pr['speed_kib']}
        if pr['action'] not in ('idle', '') or str(o['degraded']) != '0':
            if pr['action'] in ('idle', '') and new not in o['disks'] and new not in o.get('spares', []):
                raise RuntimeError(f'{os.path.basename(new)} n\'est plus dans le RAID')
            return False
        if new not in o['disks'] or old in o['disks']:
            return False
        if old in (o.get('faulty') or []) or old in (o.get('spares') or []):
            run(['mdadm', _md_dev(name), '--remove', old])
            _journal(op, f'{name} : {os.path.basename(old)} sorti du RAID (mdadm --remove)')
        if os.path.exists(old):
            # ancien disque rendu vierge côté md : pas de réassemblage fantôme au démarrage
            run(['mdadm', '--zero-superblock', old], check=False)
        return True
    z = _zpool(name)
    if not z:
        raise RuntimeError(f'pool {name} absent')
    sc = z.get('scan') or {}
    s['progress'] = {'action': (sc.get('function') or '').lower(), 'percent': sc.get('percent'),
                     'state': sc.get('state')}
    if z['replacing'] or sc.get('state') == 'SCANNING':
        return False
    if not (new in z['disks'] and old not in z['disks']):
        return False
    _effacer_zfs(old)
    return True


def _effacer_zfs(disque: str):
    """Ancien disque sorti d'un pool : étiquettes ZFS puis table de partitions effacées (zpool crée une partition 1
    sur un disque entier ; labelclear sur le disque seul échoue, vérifié 2026-12-23), pour qu'il redevienne libre."""
    if not os.path.exists(disque):
        return
    for part in (disque + '-part1', disque):
        if os.path.exists(part):
            run(['zpool', 'labelclear', '-f', part], check=False)
    run(['wipefs', '-a', disque], check=False)


def _maj_desire(op: dict, s: dict):
    """Nouveau disque dans l'état appliqué (liste du RAID / du pool) ; l'API en fait une révision."""
    eng = _engine()
    with eng.LOCK:
        app = eng.applied()
        if op['kind'] == 'md':
            app = app.model_copy(update={'raids': [r.model_copy(update={'disks': [s['new'] if d == s['old'] else d
                                                                                  for d in r.disks]})
                                                   if r.name == op['target'] else r for r in app.raids]})
        else:
            app = app.model_copy(update={'zpools': [z.model_copy(update={'disks': [s['new'] if d == s['old'] else d
                                                                                    for d in z.disks]})
                                                    if z.name == op['target'] else z for z in app.zpools]})
        DesiredState.model_validate(app.model_dump())
        write_atomic(eng.APPLIED, app.model_dump_json(indent=1), 0o600)
    op['desired_changes'] = op.get('desired_changes', 0) + 1
    if op['kind'] == 'md':
        _storage()._mdadm_conf()


def _extension_finale(op: dict) -> bool:
    """True quand l'extension est terminée."""
    kind, name = op['kind'], op['target']
    st = _storage()
    if kind == 'zfs':
        # chemin by-id du disque entier : « zpool online -e » refuse le guid (« no such device in pool », vérifié
        # zfs 2.3 le 2026-12-23) ; avec autoexpand=on la place est souvent déjà prise, la commande ne fait alors rien
        for s in op['steps']:
            run(['zpool', 'online', '-e', name, s['new']])
        z = st.observe_zfs(st._byid_map())[0].get(name) or {}
        _journal(op, f'{name} : disques étendus (zpool online -e), taille {(z.get("size") or 0) >> 30} Gio')
        return True
    md = _md_dev(name)
    if op['phase'] == 'grow':
        run(['mdadm', '--grow', md, '--size=max'])
        _journal(op, f'{name} : mdadm --grow --size=max')
        op['phase'] = 'grow-sync'
        return False
    o = _md(name)
    pr = o['progress']
    op['progress'] = {'action': pr['action'], 'percent': pr['percent'], 'speed_kib': pr['speed_kib']}
    if pr['action'] not in ('idle', ''):
        return False
    quoi = st._md_consumer_grow(name)
    _journal(op, f'{name} : {"PV agrandi (pvresize)" if quoi == "pv" else "système de fichiers étendu" if quoi == "fs" else "taille du RAID étendue"}')
    if op.get('extend_volume') and quoi == 'pv':
        _etendre_volume(op)
    return True


def _etendre_volume(op: dict):
    """Volume LVM épais du groupe étendu à toute la place libre (arrondi au Gio, pour l'état désiré)."""
    st = _storage()
    eng = _engine()
    with eng.LOCK:
        app = eng.applied()
        v = next(x for x in app.volumes if x.name == op['extend_volume'])
        vgs, lvs = st.observe_lvm(st._byid_map())
        lv = next(x for x in lvs if x['vg_name'] == v.vg and x['lv_name'] == v.name)
        cible = (lv['lv_size'] + vgs[v.vg]['free']) // st.GIB
        if cible <= v.size_gib:
            _journal(op, f'{v.name} : pas de place supplémentaire à donner')
            return
        run(['lvextend', '-L', f'{cible}G', f'{v.vg}/{v.name}'])
        if v.fs == 'ext4':
            run(['resize2fs', f'/dev/{v.vg}/{v.name}'], timeout=3600)
        elif v.fs == 'xfs':
            run(['xfs_growfs', v.mountpoint], timeout=3600)
        app = app.model_copy(update={'volumes': [x.model_copy(update={'size_gib': cible}) if x.name == v.name else x
                                                 for x in app.volumes]})
        write_atomic(eng.APPLIED, app.model_dump_json(indent=1), 0o600)
    op['desired_changes'] = op.get('desired_changes', 0) + 1
    _journal(op, f'volume {v.name} : {v.size_gib} → {cible} Gio')


def _avancer(op_id: str):
    """Fait avancer un assistant d'un cran (appelé par le fil de suivi toutes les 5 s)."""
    with _VERROU:
        op = _trouver(op_id)
        if not op or op['state'] != 'running':
            return
        try:
            if op['phase'] == 'steps':
                s = next((x for x in op['steps'] if x['state'] in ('pending', 'running')), None)
                if s is None:
                    if op.get('cancel') or op['type'] == 'replace':
                        op['state'] = 'done'
                        _journal(op, 'terminé' if not op.get('cancel') else 'arrêté')
                    else:
                        op['phase'] = 'grow'
                        _journal(op, 'tous les disques remplacés : extension finale')
                elif s['state'] == 'pending':
                    _demarrer_etape(op, s)
                elif _etape_finie(op, s):
                    s['state'], s['ended'] = 'done', int(time.time())
                    _maj_desire(op, s)
                    _journal(op, f'{os.path.basename(s["new"])} en service, {os.path.basename(s["old"])} retiré du '
                                 f'{"RAID" if op["kind"] == "md" else "pool"}')
            elif op['phase'] in ('grow', 'grow-sync'):
                if _extension_finale(op):
                    op['phase'], op['state'] = 'done', 'done'
                    _journal(op, 'agrandissement terminé')
        except (CmdError, RuntimeError, PlanError, OSError) as e:
            op['state'], op['error'] = 'failed', str(e)
            for s in op['steps']:
                if s['state'] == 'running':
                    s['state'] = 'failed'
            _journal(op, f'échec : {e}')
            _syslog(syslog.LOG_ERR, f'assistant {op["type"]} {op["target"]} en échec : {e}')
        _maj(op)


# ============================================================================================== tâches planifiées
def _job(name: str):
    app = _engine().applied()
    j = next((x for x in app.storage_jobs if x.name == name), None)
    if not j:
        raise PlanError(f'tâche {name} absente de l\'état appliqué')
    return j, app


def _disques_cible(app: DesiredState, target: str) -> list[str]:
    r = next((x for x in app.raids if x.name == target), None)
    if r:
        return list(r.disks) + list(r.spares)
    z = next((x for x in app.zpools if x.name == target), None)
    return list(z.disks) + list(z.spares) + list(z.cache) + list(z.log) if z else []


def _smart_info(dev: str) -> dict:
    p = run(['smartctl', '-j', '-i', '-c', '-l', 'selftest', dev], check=False, quiet=True)
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return {}


SMART_DEMARRAGE_S = 120     # délai pendant lequel un test SMART lancé mais pas encore vu « en cours » est attendu


def smart_test_state(j: dict) -> dict:
    """Test SMART : en cours / dernier résultat (ATA : ata_smart_data.self_test + ata_smart_self_test_log ;
    NVMe : nvme_self_test_log)."""
    # clés JSON vérifiées dans les sources de smartmontools 7.4 (Debian 13) le 2026-12-24 : ataprint.cpp
    # (ata_smart_data.capabilities.self_tests_supported, ata_smart_data.self_test.status{value,string,passed,
    # remaining_percent}, ata_smart_self_test_log.standard.table[]{type,status{value,string,passed},lifetime_hours}) et
    # nvmeprint.cpp (nvme_self_test_log écrit seulement si le contrôleur annonce l'autotest, OACS bit 4 ;
    # current_self_test_operation{value}, current_self_test_completion_percent, table[]{self_test_code,
    # self_test_result{value,string},power_on_hours}, entrée 0 = la plus récente)
    sup = j.get('smart_support') or {}
    if sup.get('available') is False or sup.get('enabled') is False or (
            'ata_smart_data' not in j and 'nvme_self_test_log' not in j):
        return {'state': 'unsupported'}
    if ((j.get('ata_smart_data') or {}).get('capabilities') or {}).get('self_tests_supported') is False:
        return {'state': 'unsupported'}
    ata = (j.get('ata_smart_data') or {}).get('self_test', {}).get('status') or {}
    if ata:
        val = ata.get('value', 0)
        if (val >> 4) == 0x0F or 'remaining_percent' in ata:
            return {'state': 'running', 'remaining': ata.get('remaining_percent')}
        table = ((j.get('ata_smart_self_test_log') or {}).get('standard') or {}).get('table') or []
        if table:
            st = table[0].get('status') or {}
            return {'state': 'ok' if st.get('passed', st.get('value', 0) == 0) else 'error',
                    'detail': st.get('string'), 'type': (table[0].get('type') or {}).get('string'),
                    'hours': table[0].get('lifetime_hours')}
        return {'state': 'none'}
    nv = j.get('nvme_self_test_log') or {}
    if (nv.get('current_self_test_operation') or {}).get('value', 0):
        return {'state': 'running', 'remaining': 100 - (nv.get('current_self_test_completion_percent') or 0)}
    table = nv.get('table') or []
    if table:
        res = table[0].get('self_test_result') or {}
        return {'state': 'ok' if res.get('value', 0) == 0 else 'error', 'detail': res.get('string'),
                'type': (table[0].get('self_test_code') or {}).get('string'), 'hours': table[0].get('power_on_hours')}
    return {'state': 'none'}


def job_run(name: str, actor: str) -> dict:
    """Lance une tâche (minuterie ou bouton « Lancer maintenant »). Retour immédiat ; fin relevée par le fil."""
    with _VERROU:
        j, app = _job(name)
        d = _charger()
        if any(r['job'] == name and r['state'] == 'running' for r in d['runs']):
            raise PlanError(f'tâche {name} déjà en cours')
        run_ = {'id': secrets.token_hex(6), 'job': j.name, 'kind': j.kind, 'target': j.target, 'actor': actor,
                'start': int(time.time()), 'end': None, 'state': 'running', 'detail': '', 'disks': {}}
        try:
            if j.kind == 'md-check':
                o = _md(j.target)
                if not o:
                    raise PlanError(f'RAID {j.target} inactif')
                if str(o['degraded']) != '0':
                    raise PlanError(f'RAID {j.target} dégradé : vérification impossible (remplacer le disque d\'abord)')
                if o['progress']['action'] not in ('idle', ''):
                    raise PlanError(f'RAID {j.target} : {o["progress"]["action"]} déjà en cours')
                dev = os.path.basename(os.path.realpath(_md_dev(j.target)))
                with open(f'/sys/block/{dev}/md/sync_action', 'w') as f:     # sysfs : écriture directe
                    f.write('check')
                run_['detail'] = 'vérification lancée'
            elif j.kind == 'zfs-scrub':
                run(['zpool', 'scrub', j.target])
                run_['detail'] = 'scrub lancé'
            else:
                disques = _disques_cible(app, j.target)
                lances = 0
                for dsk in disques:
                    info = _smart_info(dsk)
                    if smart_test_state(info)['state'] == 'unsupported':
                        run_['disks'][dsk] = {'state': 'unsupported'}
                        continue
                    p = run(['smartctl', '-t', 'long', dsk], check=False)
                    if p.returncode & 0b11:
                        run_['disks'][dsk] = {'state': 'error', 'detail': (p.stdout or p.stderr).strip()[-300:]}
                    else:
                        run_['disks'][dsk] = {'state': 'running'}
                        lances += 1
                if not lances:
                    erreurs = [k for k, x in run_['disks'].items() if x['state'] == 'error']
                    run_['state'] = 'error' if erreurs else 'unsupported'
                    run_['end'] = int(time.time())
                    run_['detail'] = ('test SMART refusé par ' + ', '.join(os.path.basename(x) for x in erreurs)
                                      if erreurs else 'aucun disque avec autotest SMART '
                                      '(disque virtuel, carte SD ou NVMe sans autotest)')
                else:
                    run_['detail'] = f'test long lancé sur {lances} disque(s)'
        except (CmdError, OSError) as e:
            run_['state'], run_['end'], run_['detail'] = 'error', int(time.time()), str(e)
        d['runs'].append(run_)
        _sauver(d)
        if run_['state'] == 'error':
            _syslog(syslog.LOG_ERR, f'tâche {name} ({j.kind} {j.target}) en erreur : {run_["detail"]}')
        else:
            _syslog(syslog.LOG_NOTICE, f'tâche {name} ({j.kind} {j.target}) lancée par {actor}')
        _demarrer_fil()
        return run_


def _suivre_run(r: dict) -> bool:
    """Met à jour une exécution en cours ; True si elle vient de se terminer."""
    if r['kind'] == 'md-check':
        o = _md(r['target'])
        if not o:
            r.update(state='error', detail='RAID disparu', end=int(time.time()))
            return True
        pr = o['progress']
        r['percent'] = pr['percent']
        if pr['action'] == 'check':
            return False
        mm = pr['mismatch_cnt'] or 0
        if pr['last_action'] not in ('check', '') and pr['action'] in ('idle', ''):
            r.update(state='error', detail=f'vérification interrompue ({pr["last_action"]})', end=int(time.time()))
        elif mm:
            r.update(state='warning', detail=f'{mm} secteur(s) différent(s) entre les copies (mismatch_cnt)',
                     mismatch_cnt=mm, end=int(time.time()))
        else:
            r.update(state='ok', detail='aucune différence entre les copies', mismatch_cnt=0, end=int(time.time()))
        return True
    if r['kind'] == 'zfs-scrub':
        z = _zpool(r['target'])
        if not z:
            r.update(state='error', detail='pool absent', end=int(time.time()))
            return True
        sc = z.get('scan') or {}
        r['percent'] = sc.get('percent')
        if sc.get('function') == 'SCRUB' and sc.get('state') == 'SCANNING':
            return False
        if sc.get('function') == 'SCRUB' and sc.get('state') == 'FINISHED' and (sc.get('end') or 0) >= r['start'] - 5:
            err = (sc.get('errors') or 0) + z.get('error_count', 0)
            r.update(state='ok' if not err and z.get('state') == 'ONLINE' else 'error', end=int(time.time()),
                     detail=f'scrub terminé : {err} erreur(s), pool {z.get("state")}', errors=err)
        else:
            r.update(state='error', detail=f'scrub {(sc.get("state") or "absent").lower()}', end=int(time.time()))
        return True
    # SMART long
    encours = False
    for dsk, x in r['disks'].items():
        if x['state'] != 'running':
            continue
        t = smart_test_state(_smart_info(dsk))
        if t['state'] == 'running':
            encours = True
            x['seen'] = True
            x['remaining'] = t.get('remaining')
        elif not x.get('seen') and time.time() - r['start'] < SMART_DEMARRAGE_S:
            # test tout juste lancé, pas encore vu « en cours » : le journal montre encore le résultat précédent
            encours = True
        else:
            x.update(state='ok' if t['state'] == 'ok' else 'error', detail=t.get('detail'))
    if encours:
        return False
    erreurs = [k for k, x in r['disks'].items() if x['state'] == 'error']
    r.update(state='error' if erreurs else 'ok', end=int(time.time()),
             detail=('test SMART en échec : ' + ', '.join(os.path.basename(x) for x in erreurs)) if erreurs
             else 'tests SMART longs réussis')
    return True


def _suivre_runs():
    with _VERROU:
        d = _charger()
        change = False
        for r in d['runs']:
            if r['state'] != 'running':
                continue
            try:
                fini = _suivre_run(r)
            except (CmdError, OSError, RuntimeError) as e:
                r.update(state='error', detail=str(e), end=int(time.time()))
                fini = True
            change = True
            if fini:
                prio = syslog.LOG_ERR if r['state'] == 'error' else syslog.LOG_WARNING if r['state'] == 'warning' \
                    else syslog.LOG_NOTICE
                _syslog(prio, f'tâche {r["job"]} ({r["kind"]} {r["target"]}) : {r["state"]} — {r["detail"]}')
        if change:
            _sauver(d)


def _prochaine(timer: str) -> int | None:
    """Prochain déclenchement d'une minuterie (secondes Unix), lu par systemctl list-timers --output=json."""
    p = run(['systemctl', 'list-timers', '--all', '--output=json', timer], check=False, quiet=True)
    try:
        t = json.loads(p.stdout or '[]')
    except json.JSONDecodeError:
        return None
    n = t[0].get('next') if t else None
    return int(n // 1_000_000) if n else None


def jobs_status() -> dict:
    """Tâches de l'état appliqué, prochaine exécution (minuterie) et historique."""
    d = _charger()
    app = _engine().applied()
    out = []
    for j in app.storage_jobs:
        runs = [r for r in d['runs'] if r['job'] == j.name]
        nxt = None
        if j.enabled:
            nxt = _prochaine(f'kstore-job-{j.name}.timer')
        out.append({**j.model_dump(), 'next': nxt, 'last': runs[-1] if runs else None})
    return {'jobs': out, 'runs': list(reversed(d['runs'][-100:]))}


# ============================================================================================== santé
def health() -> dict:
    """État de santé du stockage pour l'API (et les alertes du lot B) : problèmes actuels, sévérité, objet."""
    st = _storage()
    byid = st._byid_map()
    problemes = []

    def pb(sev, kind, obj, msg, **params):
        # params : valeurs brutes reprises par les alertes par e-mail (titres FR / EN, kstore/agent/alertes.py)
        problemes.append({'severity': sev, 'kind': kind, 'object': obj, 'message': msg, 'params': params})
    for name, r in st.observe_md(byid).items():
        if str(r.get('degraded', '0')) != '0':
            pb('critical', 'raid.degraded', name, f'RAID {name} dégradé ({r["degraded"]} disque(s) manquant(s))')
        for f in r.get('faulty') or []:
            pb('critical', 'raid.faulty', name, f'RAID {name} : disque en panne {os.path.basename(f)}',
               disk=os.path.basename(f))
        act = r['progress']['action']
        if act in ('recover', 'resync', 'reshape'):
            pb('info', 'raid.sync', name, f'RAID {name} : {act} en cours ({r["progress"]["percent"]} %)')
    pools, _ds, _sn = st.observe_zfs(byid)
    for name, z in pools.items():
        if z.get('health') not in ('ONLINE', None):
            pb('critical', 'zpool.health', name, f'pool {name} : {z["health"]}')
        if z.get('errors') or z.get('error_count'):
            pb('warning', 'zpool.errors', name, f'pool {name} : {z.get("errors", 0)} erreur(s) de lecture / écriture / '
                                                 f'somme de contrôle, {z.get("error_count", 0)} erreur(s) de données',
               errors=z.get('errors', 0), data_errors=z.get('error_count', 0))
        for f in z.get('leaves') or []:
            if f['class'] == 'normal' and f['state'] not in ('ONLINE',):
                pb('critical', 'zpool.disk', name, f'pool {name} : disque {os.path.basename(f["id"])} {f["state"]}',
                   disk=os.path.basename(f['id']), state=f['state'])
    # pool VDO : plein, il renvoie des erreurs d'écriture et le système de fichiers au-dessus s'arrête (vérifié
    # 2026-12-23 : journal ext4 interrompu, e2fsck nécessaire)
    _vgs, lvs = st.observe_lvm(byid)
    for lv in lvs:
        vd = lv.get('vdo') or {}
        if vd.get('pool_size') and vd.get('used') is not None:
            pct = round(100 * vd['used'] / vd['pool_size'])
            if pct >= 80:
                pb('critical' if pct >= 95 else 'warning', 'vdo.full', lv['lv_name'],
                   f'volume {lv["lv_name"]} : pool VDO plein à {pct} % (agrandir le pool VDO)', pct=pct)
    d = _charger()
    app = _engine().applied()
    for j in app.storage_jobs:
        runs = [r for r in d['runs'] if r['job'] == j.name and r['state'] != 'running']
        if runs and runs[-1]['state'] in ('error', 'warning'):
            r = runs[-1]
            pb('critical' if r['state'] == 'error' else 'warning', 'job.' + r['state'], j.name,
               f'tâche {j.name} ({j.kind} {j.target}) : {r["detail"]}', job_kind=j.kind, target=j.target,
               detail=r['detail'])
    for op in d['ops']:
        if op['state'] == 'failed':
            pb('critical', 'maintenance.failed', op['target'], f'assistant {op["type"]} {op["target"]} en échec : '
                                                               f'{op["error"]}', type=op['type'], error=op['error'])
    rang = {'critical': 0, 'warning': 1, 'info': 2}
    problemes.sort(key=lambda x: rang[x['severity']])
    return {'ok': not any(p['severity'] in ('critical', 'warning') for p in problemes), 'problems': problemes,
            'checked': int(time.time()), 'maintenance': [o for o in d['ops'] if o['state'] in ('running', 'pending')]}


def maintenance_status() -> dict:
    d = _charger()
    return {'ops': list(reversed(d['ops'][-20:]))}


def acquitter(op_id: str, actor: str) -> dict:
    """Assistant en échec, cause traitée : il ne compte plus dans l'état de santé."""
    with _VERROU:
        d = _charger()
        op = next((x for x in d['ops'] if x['id'] == op_id), None)
        if not op or op['state'] != 'failed':
            raise PlanError('assistant inconnu ou pas en échec')
        op['state'] = 'acknowledged'
        _journal(op, f'échec pris en compte par {actor}')
        _sauver(d)
        return op


# ============================================================================================== fil de suivi
def _boucle():
    while True:
        try:
            for op in ops_actives():
                _avancer(op['id'])
            _suivre_runs()
        except Exception as e:      # le fil ne doit jamais mourir
            print(f'suivi stockage : {type(e).__name__}: {e}', flush=True)
        if not ops_actives() and not any(r['state'] == 'running' for r in _charger()['runs']):
            time.sleep(PERIODE * 6)
        else:
            time.sleep(PERIODE)


def _demarrer_fil():
    global _FIL
    if _FIL is None or not _FIL.is_alive():
        _FIL = threading.Thread(target=_boucle, daemon=True, name='suivi-stockage')
        _FIL.start()


def startup():
    _demarrer_fil()
