"""Moteur plan / apply : relevé de l'état réel, calcul du plan, application transactionnelle avec retour arrière.

Déroulé d'un apply :
  1. le plan est recalculé et comparé à l'empreinte que l'utilisateur a validée (sinon refus : l'état a changé) ;
  2. les opérations destructives exigent la saisie de leurs noms ;
  3. les unités s'exécutent dans l'ordre ; chacune est vérifiée ;
  4. au premier échec, les unités réversibles déjà faites sont défaites en ordre inverse ;
  5. un plan recalculé à la fin doit être vide pour les domaines touchés, sinon retour arrière aussi.
"""
from __future__ import annotations

import json
import os
import threading
import time
import traceback

from ..schema import DesiredState
from . import alertes, block, ha, identity, maintenance, network, repl, s3, shares, storage, system
from .plan import PlanError, Unit, plan_hash, sort_units
from .sysrun import log, read, run, write_atomic

APPLIED = '/var/lib/kstore-agent/applied.json'
LOCK = threading.Lock()


def applied() -> DesiredState:
    raw = read(APPLIED)
    return DesiredState.model_validate_json(raw) if raw else DesiredState()


def observe_all() -> dict:
    st = storage.observe()
    return {'storage': st, 'disks': storage.disks(), 'identity': identity.observe(),
            'iscsi': block.iscsi_observe(), 'nvme': block.nvme_observe(), 'services': system.services_observe(),
            'directory': shares.directory(), 'exports': {k: sorted(v) for k, v in shares.exportfs_state().items()}}


def build_plan(desired: DesiredState, secrets: dict | None = None) -> list[Unit]:
    secrets = secrets or {}
    # haute disponibilité actif / actif : seulement la part servie ici (ressources DRBD détenues) ; actif / passif et
    # sans HA : tout l'état
    held = ha.detenues() if ha.multi() else None
    obs = ha.masquer_non_detenues(storage.observe(), held, desired)
    desired = maintenance.ajuster_desire(ha.part_locale(desired, held))
    dks = storage.disks()
    units: list[Unit] = []
    units += identity.plan(desired, secrets)
    units += storage.plan(desired, obs, dks)
    units += storage.plan_quotas(desired, ha.part_locale(applied(), held))
    units += storage.plan_user_quotas(desired, ha.part_locale(applied(), held))
    units += storage.plan_snapshot_timers(desired)
    units += storage.plan_storage_jobs(desired)
    units += shares.plan_nfs(desired)
    units += shares.plan_smb(desired)
    units += block.plan_iscsi(desired)
    units += block.plan_nvme(desired)
    units += s3.plan(desired)
    units += repl.plan(desired)
    units += system.plan_services(desired)
    units += system.plan_syslog(desired)
    units += alertes.plan(desired)
    return sort_units(units)


def _prerequis(desired: DesiredState):
    """Contrôles qui dépendent de l'ordre : un partage sur un volume supprimé, etc. (le schéma couvre le reste)."""
    vols = {v.name for v in desired.volumes}
    for s in desired.smb_shares:
        if s.volume not in vols:
            raise PlanError(f'partage {s.name} : volume absent')


def plan(desired: DesiredState, secrets: dict | None = None) -> dict:
    _prerequis(desired)
    if ha.multi():
        ha.verifier_aa(desired)
    if ha.enabled():
        ha.verifier_ajout_local(desired, applied())
    units = build_plan(desired, secrets)
    return {'hash': plan_hash(units), 'units': [u.as_dict() for u in units],
            'irreversible': [u.title for u in units if not u.reversible],
            'confirm': sorted({c for u in units for c in u.confirm})}


def apply(desired: DesiredState, expected_hash: str, confirm: list[str], secrets: dict | None = None,
          actor: str = '?', interne: bool = False) -> dict:
    """interne : application décidée par la haute disponibilité (promotion, part locale d'un nœud actif / actif)."""
    if ha.role() == 'passive' and not interne:
        if ha.mode() == 'aa':
            raise PlanError(f'actif / actif : la configuration se modifie sur {ha.conf()["peer"]}, qui détient la '
                            'ressource A ; elle est recopiée ici et ce nœud applique la part de la ressource B')
        if ha.mode() == 'n3':
            raise PlanError('cluster à 3 nœuds : la configuration se modifie sur le nœud qui sert la ressource A ; '
                            'elle est recopiée ici et ce nœud applique la part de ses ressources')
        raise PlanError('nœud passif du cluster haute disponibilité : modifier la configuration sur le nœud actif '
                        '(elle est recopiée ici automatiquement)')
    if ha.multi() and not interne:
        ha.verifier_aa(desired)
    if ha.enabled() and not interne:
        ha.verifier_ajout_local(desired, applied())
    with LOCK:
        units = build_plan(desired, secrets)
        h = plan_hash(units)
        if h != expected_hash:
            raise PlanError('le plan a changé depuis sa prévisualisation : le relire')
        manque = sorted({c for u in units for c in u.confirm} - set(confirm or []))
        if manque:
            raise PlanError(f'confirmation requise (saisir les noms) : {", ".join(manque)}')
        faites: list[Unit] = []
        en_cours: Unit | None = None
        journal = []
        t0 = time.time()
        try:
            for u in units:
                en_cours = u
                log(f'▶ {u.title}')
                u.do()
                faites.append(u)
                if u.verify:
                    u.verify()
                journal.append({'unit': u.title, 'result': 'ok'})
                log(f'✔ {u.title}')
            reste = [x for x in build_plan(desired, {}) if x.domain in {u.domain for u in units}
                     and x.domain != 'identity']
            if reste:
                raise RuntimeError('contrôle final : écarts restants après application : ' +
                                   ', '.join(x.title for x in reste))
        except Exception as e:
            log(f'✖ échec : {e}')
            tb = traceback.format_exc(limit=3)
            defaites, echecs = [], []
            # l'unité en échec peut avoir changé une partie de l'état : son undo (restauration de l'avant) est rejoué
            a_defaire = list(reversed(faites))
            if en_cours is not None and en_cours not in faites:
                a_defaire.insert(0, en_cours)
            for u in a_defaire:
                if u.undo is None:
                    log(f'  ⚠ {u.title} : irréversible, laissé en l\'état')
                    continue
                try:
                    log(f'↩ retour arrière : {u.title}')
                    u.undo()
                    defaites.append(u.title)
                except Exception as e2:
                    echecs.append(f'{u.title} : {e2}')
                    log(f'  ✖ retour arrière impossible : {e2}')
            return {'result': 'rolled_back', 'error': str(e), 'trace': tb, 'done': journal,
                    'undone': defaites, 'undo_failed': echecs, 'duration': round(time.time() - t0, 1)}
        os.makedirs(os.path.dirname(APPLIED), exist_ok=True)
        write_atomic(APPLIED, maintenance.ajuster_desire(desired).model_dump_json(indent=1), 0o600)
        log(f'appliqué par {actor} : {len(units)} unité(s)')
        ha.INCOMPLETES.clear()      # actif / actif : reprise menée à bout, l'annonce peut reposer les adresses
        return {'result': 'applied', 'done': journal, 'duration': round(time.time() - t0, 1), 'hash': h}


def drift() -> dict:
    """Écart entre l'état réel et le dernier état appliqué (ce qu'un « rétablir » referait)."""
    if ha.role() == 'passive':
        return {'drift': False, 'units': [], 'passive': True}
    try:
        units = build_plan(applied(), {})
    except PlanError as e:
        return {'drift': True, 'error': str(e), 'units': []}
    units = [u for u in units if u.domain not in ('identity',) or u.confirm == []]
    return {'drift': bool(units), 'units': [u.as_dict() for u in units]}


def snapshot_run(policy: str) -> dict:
    st = applied()
    p = next((x for x in st.snapshot_policies if x.name == policy), None)
    if not p:
        raise PlanError(f'politique {policy} absente de l\'état appliqué')
    sid = storage.snapshot_create(st, p.volume, p.name)
    storage.snapshot_prune(p.name, p.keep)
    return {'snapshot': sid}


def recycle_purge() -> dict:
    """Purge des corbeilles SMB (minuterie quotidienne kstore-recycle.timer) ; nœud passif HA : rien (volumes non
    montés ici)."""
    if ha.role() == 'passive' and not ha.multi():
        return {'passif': True}
    return shares.recycle_purge(ha.part_locale(applied(), ha.detenues() if ha.multi() else None))


def startup():
    st = applied()
    try:
        storage.snapshots_remount(st)
    except Exception as e:
        log(f'remontage des snapshots : {e}')
    try:
        network.resume()
    except Exception as e:
        log(f'reprise réseau : {e}')
    try:        # délai court d'attente des volumes HA et d'agrégat au prochain démarrage (installations d'avant le 2026-12-24)
        if storage.delais_ha():
            run(['systemctl', 'daemon-reload'], check=False)
    except Exception as e:
        log(f'délai des volumes HA / agrégat : {e}')
    try:
        # agrégation : sessions iSCSI des membres et groupes activés avant la ressource DRBD (usage ha) ou les montages
        from . import agregat
        agregat.startup()
    except Exception as e:
        log(f'agrégation : {e}')
    try:
        ha.startup()
    except Exception as e:
        log(f'haute disponibilité : {e}')
    try:
        maintenance.startup()       # suivi des assistants de disques et des tâches planifiées (reprise au démarrage)
    except Exception as e:
        log(f'suivi du stockage : {e}')
    try:
        alertes.demarrer()       # relevé des problèmes toutes les 60 s, e-mails d'alerte (kstore/agent/alertes.py)
    except Exception as e:
        log(f'alertes : {e}')
    if ha.role() != 'passive':
        threading.Thread(target=_heal_block, daemon=True, name='heal-block').start()
    from . import agregat
    threading.Thread(target=agregat.surveiller, daemon=True, name='agregat').start()


def _heal_block():
    """Au démarrage, la restauration LIO/nvmet peut sauter un LUN dont le volume est encore en cours d'activation
    (« device already in use »), et les cibles d'un agrégat ne sont pas dans la configuration enregistrée (voir
    block.sauvegarde_lio) : une fois la restauration terminée, les unités iSCSI/NVMe de l'état appliqué sont rejouées
    si elles ne correspondent pas à la réalité."""
    from .sysrun import run as _run
    for _ in range(120):
        etat = _run(['systemctl', 'is-active', 'rtslib-fb-targetctl.service', 'kstore-nvmet.service'], check=False,
                    quiet=True).stdout.split()
        if 'activating' not in etat:
            break
        time.sleep(1)
    _run(['udevadm', 'settle', '--timeout=60'], check=False, quiet=True)
    retablir_blocs('démarrage')
    try:        # configuration LIO enregistrée avant le 2026-12-24 : chemins stables, cibles d'agrégat différées
        from .block import RTS_SAVE, differes, sauvegarde_lio
        brut = read(RTS_SAVE)
        if brut:
            d = applied()
            neuf = json.dumps(sauvegarde_lio(json.loads(brut), d, differes(d)), indent=2)
            if json.loads(neuf) != json.loads(brut):
                write_atomic(RTS_SAVE, neuf, 0o600)
                print('démarrage : configuration LIO enregistrée corrigée (chemins stables, cibles d\'agrégat '
                      'différées)', flush=True)
    except Exception as e:
        print(f'démarrage : configuration LIO enregistrée : {e}', flush=True)


def retablir_blocs(quand: str):
    """Unités iSCSI/NVMe de l'état appliqué rejouées si elles ne correspondent pas à la réalité (démarrage, retour
    d'un membre d'agrégat)."""
    if ha.role() == 'passive':
        return
    with LOCK:
        try:
            for u in build_plan(applied(), {}):
                if u.domain in ('iscsi', 'nvme'):
                    print(f'{quand} : écart {u.domain} rétabli ({u.title})', flush=True)
                    u.do()
        except Exception as e:
            print(f'{quand} : rétablissement iSCSI/NVMe impossible : {e}', flush=True)


def dump_json(o) -> str:
    return json.dumps(o, ensure_ascii=False, default=str)
