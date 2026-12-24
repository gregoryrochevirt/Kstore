"""Stockage bloc : iSCSI par LIO (rtslib-fb) et NVMe/TCP (option, configfs nvmet).

iSCSI : rapprochement objet par objet (backstores « ks-<volume> », cibles, TPG, portails, LUN, ACL, CHAP) ;
transaction = copie de la configuration LIO (RTSRoot.dump) avant, restauration complète en cas d'échec.
NVMe/TCP : configuration entière reconstruite depuis l'état désiré, persistée dans /etc/kstore/nvmet.json et
rejouée au démarrage par kstore-nvmet.service. Clients Linux uniquement (ESXi incompatible avec la cible noyau).
"""
from __future__ import annotations

import json
import os
import shutil

from ..schema import DesiredState
from .plan import PlanError, Step, Unit
from . import ha
from .storage import new_wwn, volume_device
from .sysrun import fault, read, run, write_atomic

SECRETS = '/etc/kstore/secrets'
RTS_SAVE = '/etc/rtslib-fb-target/saveconfig.json'
NVMET = '/sys/kernel/config/nvmet'
NVMET_JSON = '/etc/kstore/nvmet.json'
BS_PREFIX = 'ks-'


def secret(ref: str) -> str:
    v = read(f'{SECRETS}/{ref}')
    if v is None:
        raise PlanError(f'secret {ref} absent')
    return v.strip()


def secret_set(ref: str, value: str):
    os.makedirs(SECRETS, mode=0o700, exist_ok=True)
    write_atomic(f'{SECRETS}/{ref}', value, 0o600)


# --------------------------------------------------------------------------------------------- iSCSI
def _rts():
    import rtslib_fb  # python3-rtslib-fb (archive Debian)
    return rtslib_fb


def iscsi_observe() -> dict:
    try:
        r = _rts()
    except ImportError:
        return {'available': False, 'targets': {}, 'backstores': {}}
    root = r.RTSRoot()
    bs = {}
    for so in root.storage_objects:
        bs[so.name] = {'name': so.name, 'plugin': so.plugin, 'dev': getattr(so, 'udev_path', None),
                       'wwn': so.wwn, 'size': getattr(so, 'size', None)}
    tg = {}
    for t in root.targets:
        if t.fabric_module.name != 'iscsi':
            continue
        e = {'iqn': t.wwn, 'portals': [], 'luns': {}, 'acls': {}, 'auth': '0', 'enabled': False, 'sessions': 0}
        for tpg in t.tpgs:
            e['enabled'] = tpg.enable
            e['auth'] = tpg.get_attribute('authentication')
            e['portals'] = sorted(f'{p.ip_address}:{p.port}' for p in tpg.network_portals)
            for lun in tpg.luns:
                e['luns'][lun.lun] = lun.storage_object.name
            for acl in tpg.node_acls:
                e['acls'][acl.node_wwn] = {'luns': sorted(m.tpg_lun.lun for m in acl.mapped_luns),
                                           'chap_user': acl.chap_userid or None,
                                           'mutual_user': acl.chap_mutual_userid or None,
                                           'session': bool(acl.session and acl.session.get('state'))}
                if acl.session:
                    e['sessions'] += 1
        tg[t.wwn] = e
    return {'available': True, 'targets': tg, 'backstores': bs}


def _desired_view(desired: DesiredState) -> dict:
    vols = {v.name: v for v in desired.volumes}
    out = {}
    for t in desired.iscsi_targets:
        out[t.iqn] = {'portals': sorted(f'{p}:{t.port}' for p in t.portals),
                      'luns': {l.lun: BS_PREFIX + l.volume for l in t.luns},
                      'acls': {a.initiator: {'luns': sorted(a.luns),
                                             'chap_user': t.chap_user if t.auth != 'none' else None,
                                             'mutual_user': t.mutual_user if t.auth == 'mutual' else None}
                               for a in t.acls},
                      'auth': '1' if t.auth != 'none' else '0'}
    del vols
    return out


def _view_of_obs(obs: dict) -> dict:
    out = {}
    for iqn, e in obs['targets'].items():
        out[iqn] = {'portals': e['portals'], 'luns': e['luns'],
                    'acls': {k: {kk: vv for kk, vv in a.items() if kk in ('luns', 'chap_user', 'mutual_user')}
                             for k, a in e['acls'].items()},
                    'auth': e['auth']}
    return out


def _secrets_hash(desired):
    """Les mots de passe CHAP ne sont pas relisibles proprement : on compare leur empreinte enregistrée."""
    import hashlib
    h = {}
    for t in desired.iscsi_targets:
        if t.auth != 'none':
            h[t.iqn] = hashlib.sha256((secret(t.chap_secret) + '|' + (secret(t.mutual_secret) if t.auth == 'mutual'
                                                                       else '')).encode()).hexdigest()
    return h


CHAP_STAMP = '/var/lib/kstore-agent/iscsi-chap.json'


def plan_iscsi(desired: DesiredState) -> list[Unit]:
    obs = iscsi_observe()
    if not obs['available']:
        if desired.iscsi_targets:
            raise PlanError('rtslib-fb indisponible (paquet python3-rtslib-fb)')
        return []
    want, have = _desired_view(desired), _view_of_obs(obs)
    wanted_bs = {BS_PREFIX + l.volume for t in desired.iscsi_targets for l in t.luns}
    have_bs = {n for n in obs['backstores'] if n.startswith(BS_PREFIX)}
    chap_now = _secrets_hash(desired)
    chap_old = json.loads(read(CHAP_STAMP, '{}'))
    if want == have and wanted_bs == have_bs and chap_now == {k: v for k, v in chap_old.items() if k in chap_now}:
        return []
    steps = []
    for iqn, w in want.items():
        h = have.get(iqn)
        if not h:
            steps.append(Step('iscsi.target.add', iqn, '—', f'{len(w["luns"])} LUN, {len(w["acls"])} initiateur(s)'))
            continue
        if w['portals'] != h['portals']:
            steps.append(Step('iscsi.portal.set', iqn, ', '.join(h['portals']), ', '.join(w['portals'])))
        for n, b in w['luns'].items():
            if h['luns'].get(n) != b:
                steps.append(Step('iscsi.lun.set', f'{iqn} LUN {n}', h['luns'].get(n, '—'), b))
        for n in h['luns']:
            if n not in w['luns']:
                steps.append(Step('iscsi.lun.remove', f'{iqn} LUN {n}', h['luns'][n], '—'))
        for i, a in w['acls'].items():
            if h['acls'].get(i) != a:
                steps.append(Step('iscsi.acl.set', i, 'modifiée' if i in h['acls'] else '—',
                                  f'LUN {a["luns"]}' + (' CHAP' if a['chap_user'] else '')))
        for i in h['acls']:
            if i not in w['acls']:
                steps.append(Step('iscsi.acl.remove', i, 'autorisé', '—'))
        if w['auth'] != h['auth']:
            steps.append(Step('iscsi.auth.set', iqn, 'CHAP' if h['auth'] == '1' else 'aucune',
                              'CHAP' if w['auth'] == '1' else 'aucune'))
        if chap_now.get(iqn) != chap_old.get(iqn) and chap_now.get(iqn):
            steps.append(Step('iscsi.chap.set', iqn, '••••', 'nouveau secret'))
    for iqn in have:
        if iqn not in want:
            steps.append(Step('iscsi.target.remove', iqn, f'{len(have[iqn]["luns"])} LUN', '—'))
    for b in sorted(wanted_bs - have_bs):
        steps.append(Step('iscsi.backstore.add', b, '—', 'block'))
    for b in sorted(have_bs - wanted_bs):
        steps.append(Step('iscsi.backstore.remove', b, 'block', '—'))
    sessions = sum(e['sessions'] for e in obs['targets'].values())
    avant = {'dump': None}

    def do():
        r = _rts()
        root = r.RTSRoot()
        avant['dump'] = root.dump()
        _iscsi_reconcile(r, root, desired)
        fault('iscsi')
        _sauver(root, desired)
        os.makedirs(os.path.dirname(CHAP_STAMP), exist_ok=True)
        write_atomic(CHAP_STAMP, json.dumps(chap_now), 0o600)

    def verify():
        h2 = _view_of_obs(iscsi_observe())
        if h2 != want:
            raise RuntimeError('configuration LIO relue différente de l\'état désiré')

    def undo():
        r = _rts()
        root = r.RTSRoot()
        if avant['dump'] is not None:
            root.restore(avant['dump'], clear_existing=True, abort_on_error=False)
            _sauver(root, desired)
        write_atomic(CHAP_STAMP, json.dumps(chap_old), 0o600)
    return [Unit('iscsi', 'Cibles iSCSI', steps, do, undo, verify,
                 impact=f'{sessions} session(s) active(s) : les LUN modifiées sont relues par les clients'
                 if sessions else '')]


def sauvegarde_lio(cfg: dict, desired: DesiredState, differes=frozenset()) -> dict:
    """Configuration LIO enregistrée (rejouée au démarrage par rtslib-fb-targetctl), corrigée sur deux points vus au
    banc lot L (2026-12-24, redémarrage simultané d'une tête d'agrégat et de ses membres) :
    - périphérique de chaque backstore « ks-<volume> » noté par son chemin stable (/dev/<groupe>/<volume>) au lieu de
      /dev/dm-N : les numéros dm suivent l'ordre d'activation, dm-3 aurait pu désigner un autre volume ;
    - backstores « différés » (volumes d'un agrégat, sur des LUN de membres) retirés avec les cibles qui les
      utilisent : au démarrage leur groupe n'est pas encore actif, rtslib publiait la cible et son ACL sans LUN et le
      client voyait son disque réduit à 64 secteurs (système de fichiers passé en lecture seule). Ces cibles sont
      recréées par le moteur une fois l'agrégat monté (engine.retablir_blocs) ; jusque-là le client réessaie sa
      connexion sans erreur d'E/S."""
    vols = {BS_PREFIX + v.name: v for v in desired.volumes}
    garder = []
    for so in cfg.get('storage_objects', []):
        nom = so.get('name', '')
        if nom in differes:
            continue
        v = vols.get(nom)
        dev = volume_device(v) if v is not None else None
        if dev and so.get('dev') and os.path.realpath(so['dev']) == os.path.realpath(dev):
            so['dev'] = dev
        garder.append(so)
    if 'storage_objects' in cfg:
        cfg['storage_objects'] = garder
    if differes and 'targets' in cfg:
        refs = {f'/backstores/block/{n}' for n in differes}
        cfg['targets'] = [t for t in cfg['targets']
                          if not any(lu.get('storage_object') in refs for tpg in t.get('tpgs', [])
                                     for lu in tpg.get('luns', []))]
    return cfg


def differes(desired: DesiredState) -> set[str]:
    """Backstores des volumes posés sur un agrégat (groupe LVM dont un PV est une LUN iSCSI d'un membre), hors HA."""
    from . import agregat
    vgs = {v.vg for v in desired.volumes if v.vg and not ha.is_ha_vg(v.vg)}
    loin = {g for g in vgs if agregat.vg_distante(g)}
    return {BS_PREFIX + v.name for v in desired.volumes if v.vg in loin}


def _sauver(root, desired: DesiredState):
    root.save_to_file(RTS_SAVE)
    try:
        cfg = json.loads(read(RTS_SAVE, '{}') or '{}')
        write_atomic(RTS_SAVE, json.dumps(sauvegarde_lio(cfg, desired, differes(desired)), indent=2), 0o600)
    except (ValueError, OSError) as e:
        print(f'iSCSI : configuration enregistrée non corrigée ({e})', flush=True)


def _iscsi_reconcile(r, root, desired: DesiredState):
    vols = {v.name: v for v in desired.volumes}
    host = ha.sel()     # nom d'hôte, ou nom du cluster en haute disponibilité (mêmes WWN sur les deux nœuds)
    fabric = r.FabricModule('iscsi')
    sos = {so.name: so for so in root.storage_objects}
    # backstores voulus
    for t in desired.iscsi_targets:
        for l in t.luns:
            name = BS_PREFIX + l.volume
            # chemin stable (/dev/<groupe>/<volume>), jamais /dev/dm-N : la configuration enregistrée est rejouée au
            # démarrage, où les numéros dm suivent l'ordre d'activation (agrégat : groupe activé après les membres)
            dev = volume_device(vols[l.volume])
            so = sos.get(name)
            if so is not None and os.path.realpath(so.udev_path or '') != os.path.realpath(dev):
                so.delete()
                so = None
            if so is None:
                sos[name] = r.BlockStorageObject(name, dev=dev, wwn=new_wwn(l.volume, host))
                sos[name].set_attribute('emulate_tpu', '1')   # UNMAP (récupération d'espace sur LV fin)
    wanted = {t.iqn: t for t in desired.iscsi_targets}
    for tg in list(root.targets):
        if tg.fabric_module.name == 'iscsi' and tg.wwn not in wanted:
            tg.delete()
    for t in desired.iscsi_targets:
        target = r.Target(fabric, t.iqn, mode='any')
        tpg = r.TPG(target, 1, mode='any')
        tpg.set_attribute('generate_node_acls', '0')
        tpg.set_attribute('demo_mode_write_protect', '1')
        tpg.set_attribute('authentication', '1' if t.auth != 'none' else '0')
        want_p = {(p, t.port) for p in t.portals}
        for np_ in list(tpg.network_portals):
            if (np_.ip_address, np_.port) not in want_p:
                np_.delete()
        have_p = {(np_.ip_address, np_.port) for np_ in tpg.network_portals}
        for ip, port in want_p - have_p:
            r.NetworkPortal(tpg, ip, port, mode='create')
        luns = {}
        want_l = {l.lun: BS_PREFIX + l.volume for l in t.luns}
        for lun in list(tpg.luns):
            if want_l.get(lun.lun) != lun.storage_object.name:
                for acl in tpg.node_acls:
                    for m in list(acl.mapped_luns):
                        if m.tpg_lun.lun == lun.lun:
                            m.delete()
                lun.delete()
        for lun in tpg.luns:
            luns[lun.lun] = lun
        for n, b in want_l.items():
            if n not in luns:
                luns[n] = r.LUN(tpg, lun=n, storage_object=sos[b])
        want_a = {a.initiator: a for a in t.acls}
        for acl in list(tpg.node_acls):
            if acl.node_wwn not in want_a:
                acl.delete()
        for iqn, a in want_a.items():
            acl = r.NodeACL(tpg, iqn, mode='any')
            if t.auth != 'none':
                acl.chap_userid = t.chap_user
                acl.chap_password = secret(t.chap_secret)
                if t.auth == 'mutual':
                    acl.chap_mutual_userid = t.mutual_user
                    acl.chap_mutual_password = secret(t.mutual_secret)
                else:
                    acl.chap_mutual_userid = ''
                    acl.chap_mutual_password = ''
            else:
                acl.chap_userid = ''
                acl.chap_password = ''
            have_m = {m.mapped_lun: m for m in acl.mapped_luns}
            for mnum, m in list(have_m.items()):
                if mnum not in a.luns or m.tpg_lun.lun != mnum:
                    m.delete()
            have_m = {m.mapped_lun for m in acl.mapped_luns}
            for n in a.luns:
                if n not in have_m:
                    r.MappedLUN(acl, n, luns[n], write_protect=False)
        tpg.enable = True
    wanted_bs = {BS_PREFIX + l.volume for t in desired.iscsi_targets for l in t.luns}
    for so in list(root.storage_objects):
        if so.name.startswith(BS_PREFIX) and so.name not in wanted_bs:
            so.delete()


# --------------------------------------------------------------------------------------------- NVMe/TCP
def nvme_render(desired: DesiredState) -> dict:
    vols = {v.name: v for v in desired.volumes}
    return {'subsystems': [{'nqn': s.nqn, 'address': s.address, 'port': s.port, 'hosts': sorted(s.hosts),
                            'namespaces': [dict({'nsid': n.nsid, 'device': volume_device(vols[n.volume])},
                                                **({'uuid': new_wwn(n.volume, ha.sel())} if ha.enabled() else {}))
                                           for n in s.namespaces]} for s in desired.nvme_subsystems]}


def _w(path, value):
    with open(path, 'w') as f:
        f.write(str(value))


def nvme_clear():
    if not os.path.isdir(NVMET):
        return
    for p in os.listdir(f'{NVMET}/ports'):
        base = f'{NVMET}/ports/{p}/subsystems'
        for s in os.listdir(base):
            os.unlink(f'{base}/{s}')
        os.rmdir(f'{NVMET}/ports/{p}')
    for s in os.listdir(f'{NVMET}/subsystems'):
        base = f'{NVMET}/subsystems/{s}'
        for h in os.listdir(f'{base}/allowed_hosts'):
            os.unlink(f'{base}/allowed_hosts/{h}')
        for n in os.listdir(f'{base}/namespaces'):
            _w(f'{base}/namespaces/{n}/enable', 0)
            os.rmdir(f'{base}/namespaces/{n}')
        os.rmdir(base)
    for h in os.listdir(f'{NVMET}/hosts'):
        os.rmdir(f'{NVMET}/hosts/{h}')


def nvme_build(cfg: dict):
    if not cfg['subsystems']:
        return
    run(['modprobe', 'nvmet'])
    run(['modprobe', 'nvmet-tcp'])
    ports = {}
    for i, s in enumerate(cfg['subsystems']):
        base = f'{NVMET}/subsystems/{s["nqn"]}'
        os.makedirs(base, exist_ok=True)
        _w(f'{base}/attr_allow_any_host', 0)
        for n in s['namespaces']:
            nb = f'{base}/namespaces/{n["nsid"]}'
            os.makedirs(nb, exist_ok=True)
            _w(f'{nb}/device_path', os.path.realpath(n['device']))
            if n.get('uuid'):   # haute disponibilité : même UUID / NGUID sur les deux nœuds
                _w(f'{nb}/device_uuid', n['uuid'])
                _w(f'{nb}/device_nguid', n['uuid'])
            _w(f'{nb}/enable', 1)
        for h in s['hosts']:
            os.makedirs(f'{NVMET}/hosts/{h}', exist_ok=True)
            os.symlink(f'{NVMET}/hosts/{h}', f'{base}/allowed_hosts/{h}')
        key = (s['address'], s['port'])
        if key not in ports:
            pid = str(len(ports) + 1)
            pb = f'{NVMET}/ports/{pid}'
            os.makedirs(pb, exist_ok=True)
            _w(f'{pb}/addr_trtype', 'tcp')
            _w(f'{pb}/addr_adrfam', 'ipv6' if ':' in s['address'] else 'ipv4')
            _w(f'{pb}/addr_traddr', s['address'])
            _w(f'{pb}/addr_trsvcid', s['port'])
            ports[key] = pb
        os.symlink(base, f'{ports[key]}/subsystems/{s["nqn"]}')


def nvme_observe() -> dict:
    out = {'available': os.path.isdir('/sys/module/nvmet') or shutil.which('modprobe') is not None, 'subsystems': []}
    if not os.path.isdir(NVMET):
        return out
    for s in sorted(os.listdir(f'{NVMET}/subsystems')):
        base = f'{NVMET}/subsystems/{s}'
        ns = [{'nsid': int(n), 'device': (read(f'{base}/namespaces/{n}/device_path', '') or '').strip(),
               'enabled': (read(f'{base}/namespaces/{n}/enable', '0') or '0').strip() == '1'}
              for n in sorted(os.listdir(f'{base}/namespaces'), key=int)]
        out['subsystems'].append({'nqn': s, 'namespaces': ns, 'hosts': sorted(os.listdir(f'{base}/allowed_hosts'))})
    return out


def nvme_restore():
    cfg = json.loads(read(NVMET_JSON, '{"subsystems": []}'))
    if cfg['subsystems']:
        run(['modprobe', 'nvmet'])
        nvme_clear()
        nvme_build(cfg)


def plan_nvme(desired: DesiredState) -> list[Unit]:
    cfg = nvme_render(desired)
    old = json.loads(read(NVMET_JSON, '{"subsystems": []}'))
    if cfg == old:
        return []
    steps = []
    on = {s['nqn']: s for s in old['subsystems']}
    nn = {s['nqn']: s for s in cfg['subsystems']}
    for k, s in nn.items():
        steps.append(Step('nvme.subsystem.' + ('add' if k not in on else 'set'), k, '—' if k not in on else 'modifié',
                          f'{len(s["namespaces"])} namespace(s), {len(s["hosts"])} hôte(s), {s["address"]}:{s["port"]}'))
    for k in on:
        if k not in nn:
            steps.append(Step('nvme.subsystem.remove', k, 'présent', '—'))

    def do():
        nvme_clear()
        nvme_build(cfg)
        fault('nvme')
        write_atomic(NVMET_JSON, json.dumps(cfg, indent=1))
        run(['systemctl', 'enable' if cfg['subsystems'] else 'disable', 'kstore-nvmet.service'], check=False)

    def undo():
        nvme_clear()
        nvme_build(old)
        write_atomic(NVMET_JSON, json.dumps(old, indent=1))
    return [Unit('nvme', 'NVMe/TCP', steps, do, undo, impact='connexions NVMe/TCP rétablies par les clients')]
