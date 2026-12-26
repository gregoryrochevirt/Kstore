"""kstore-agent : démon root sans réseau. Socket Unix /run/kstore/agent.sock (0660 root:kstore).

Protocole : une requête JSON par connexion {"op", "args", "actor"} ; réponses en lignes JSON :
{"log": "..."}* puis {"ok": true, "result": ...} ou {"ok": false, "error": "...", "kind": "plan|cmd|internal"}.
Seuls root et l'utilisateur « kstore » (SO_PEERCRED) sont acceptés. Liste fermée d'opérations typées.
"""
from __future__ import annotations

import grp
import json
import os
import pwd
import socket
import socketserver
import struct
import sys
import syslog
import threading
import traceback

from pydantic import ValidationError

from ..schema import DesiredState
from . import (agregat, alertes, block, engine, ha, identity, maintenance, metrics, network, repl, s3, shares,
               storage, support, system)
from .plan import PlanError
from .sysrun import CmdError, set_logger
from .. import usbsys

SOCK = '/run/kstore/agent.sock'
MAX_REQ = 8 << 20
MUT = threading.Lock()


def _desired(a):
    return DesiredState.model_validate(a['desired'])


def _secrets(a) -> dict[str, str]:
    s = a.get('secrets') or {}
    if not isinstance(s, dict) or not all(isinstance(k, str) and isinstance(v, str) and len(v) <= 256 for k, v in s.items()):
        raise PlanError('secrets : dictionnaire de chaînes')
    return s


def _str(a, k, maxlen=256, required=True):
    v = a.get(k)
    if v is None and not required:
        return None
    if not isinstance(v, str) or not v or len(v) > maxlen:
        raise PlanError(f'paramètre {k} invalide')
    return v


def _secret_ref(a):
    import re
    r = _str(a, 'ref', 63)
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,62}', r):
        raise PlanError('référence de secret invalide')
    return r


def _secrets_export(_):
    out = {}
    if os.path.isdir(block.SECRETS):
        for f in sorted(os.listdir(block.SECRETS)):
            out[f] = open(os.path.join(block.SECRETS, f)).read()
    return out


def _secrets_import(a):
    s = a.get('secrets') or {}
    for k, v in s.items():
        block.secret_set(_secret_ref({'ref': k}), str(v))
    return len(s)


def _config_files(_):
    from .sysrun import read
    files = {}
    for p in (shares.SMB_CONF, shares.EXPORTS, shares.NFS_CONF, block.RTS_SAVE, block.NVMET_JSON, network.NETPLAN_FILE,
              shares.DIRECTORY, engine.APPLIED, '/etc/krb5.conf'):
        t = read(p)
        if t is not None:
            files[p] = t
    files['net conf list'] = shares.registry_dump()
    for f in sorted(os.listdir(storage.UNIT_DIR)):
        if f.endswith(('.mount', '.timer')) and ('srv-kstore' in f or f.startswith((storage.TIMER_PREFIX,
                                                                                     storage.JOB_PREFIX))):
            files[f'{storage.UNIT_DIR}/{f}'] = read(f'{storage.UNIT_DIR}/{f}') or ''
    return files


def _alertes_cfg(a: dict):
    """Réglages enregistrés, ou réglages du formulaire (essai avant d'appliquer), revalidés ici."""
    from ..schema import Alertes
    if a.get('config') is not None:
        return Alertes.model_validate(a['config'])
    return engine.applied().alerts


def _alerte_signal(a: dict):
    cle = _str(a, 'key', 101)
    if a.get('active', True):
        return alertes.signaler(cle, a.get('title') or cle, str(a.get('detail') or ''), str(a.get('level') or 'danger'),
                                bool(a.get('event')))
    return {'removed': alertes.lever(cle)}


OPS = {
    # lecture
    'ping': (False, lambda a: {'pong': True, 'pid': os.getpid()}),
    'observe': (False, lambda a: engine.observe_all()),
    'disks': (False, lambda a: storage.disks()),
    'smart': (False, lambda a: storage.smart(_str(a, 'path'))),
    'applied': (False, lambda a: engine.applied().model_dump()),
    'drift': (False, lambda a: engine.drift()),
    'plan': (False, lambda a: engine.plan(_desired(a), _secrets(a))),
    'snapshots': (False, lambda a: storage.observe()['snapshots']),
    'smb.status': (False, lambda a: shares.smb_status()),
    'nfs.clients': (False, lambda a: shares.nfs_clients()),
    'principals': (False, lambda a: shares.directory_principals(a.get('prefix', '')[:64])),
    'ad.status': (False, lambda a: identity.ad_status()),
    'ad.checks': (False, lambda a: identity.ad_checks(_str(a, 'realm', 200).lower())),
    'net.observe': (False, lambda a: network.observe()),
    'net.current': (False, lambda a: network.config_courante()),
    'services': (False, lambda a: system.services_observe()),
    'updates.list': (False, lambda a: system.updates_list()),
    'updates.changelog': (False, lambda a: system.updates_changelog(_str(a, 'package', 100))),
    'tls.info': (False, lambda a: system.tls_info()),
    'host.info': (False, lambda a: system.host_info()),
    'ssh.info': (False, lambda a: system.ssh_access_info()),
    'config.files': (False, _config_files),
    'secrets.export': (False, _secrets_export),
    'iscsi.observe': (False, lambda a: block.iscsi_observe()),
    'selfupdate.status': (False, lambda a: system.selfupdate_status()),
    'ha.status': (False, lambda a: ha.status()),
    'ha.export': (False, lambda a: ha.export_state()),
    'ha.jeton': (False, lambda a: ha.jeton_actuel()),
    'ha.drbd': (False, lambda a: ha.drbd_info()),
    's3.status': (False, lambda a: s3.observe()),
    'repl.status': (False, lambda a: repl.status(engine.applied())),
    'repl.versions': (False, lambda a: repl.versions(engine.applied(), _str(a, 'job', 31))),
    'repl.cible_test': (False, lambda a: repl.cible_test(_str(a, 'nom', 31))),
    'ha.gi': (False, lambda a: ha.gi()),
    'hw.status': (False, lambda a: system.materiel_status()),
    'storage.health': (False, lambda a: maintenance.health()),
    'storage.maintenance': (False, lambda a: maintenance.maintenance_status()),
    'storage.jobs': (False, lambda a: maintenance.jobs_status()),
    'storage.user_quotas': (False, lambda a: storage.user_quota_usage(engine.applied())),
    'usb.status': (False, lambda a: usbsys.etat()),
    # écriture
    'apply': (True, lambda a: engine.apply(_desired(a), _str(a, 'hash', 64), a.get('confirm') or [], _secrets(a),
                                           a.get('_actor', '?'))),
    'rescan': (True, lambda a: storage.rescan()),
    'wipe': (True, lambda a: storage.wipe(_str(a, 'byid', 220))),
    'snapshot.create': (True, lambda a: storage.snapshot_create(engine.applied(), _str(a, 'volume', 31), None)),
    'snapshot.delete': (True, lambda a: storage.snapshot_delete(_str(a, 'id', 200))),
    'snapshot.rollback': (True, lambda a: storage.snapshot_rollback(engine.applied(), _str(a, 'id', 200))),
    'snapshot.run': (True, lambda a: engine.snapshot_run(_str(a, 'policy', 31))),
    'storage.replace': (True, lambda a: maintenance.replace(_kind(a), _str(a, 'name', 31), _str(a, 'old', 220),
                                                           _str(a, 'new', 220), a['_actor'])),
    'storage.expand': (True, lambda a: maintenance.expand(_kind(a), _str(a, 'name', 31), a.get('pairs') or [],
                                                         a['_actor'], _str(a, 'extend_volume', 31, False))),
    'storage.cancel': (True, lambda a: maintenance.cancel(_str(a, 'id', 32), a['_actor'])),
    'storage.ack': (True, lambda a: maintenance.acquitter(_str(a, 'id', 32), a['_actor'])),
    'job.run': (True, lambda a: maintenance.job_run(_str(a, 'name', 31), a['_actor'])),
    'recycle.purge': (True, lambda a: engine.recycle_purge()),
    'secret.set': (True, lambda a: block.secret_set(_secret_ref(a), _str(a, 'value', 256))),
    'secrets.import': (True, _secrets_import),
    'user.password': (True, lambda a: identity.set_smb_password(_str(a, 'name', 32), _str(a, 'password', 256))),
    'ad.join': (True, lambda a: identity.ad_join(engine.applied(), _str(a, 'realm', 200), _str(a, 'user', 200),
                                                 _str(a, 'password', 256), _str(a, 'ou', 250, False))),
    'ad.leave': (True, lambda a: identity.ad_leave(engine.applied(), _str(a, 'user', 200, False),
                                                   _str(a, 'password', 256, False))),
    'net.try': (True, lambda a: network.try_(a.get('config'), int(a.get('timeout', 120)), a.get('_actor', '?'))),
    'net.confirm': (True, lambda a: network.confirm()),
    'net.rollback': (True, lambda a: network.rollback('annulé par l\'utilisateur')),
    'net.direct': (True, lambda a: network.direct(a.get('config'), a.get('_actor', '?'))),
    'service.action': (True, lambda a: system.service_action(_str(a, 'unit', 80), _str(a, 'action', 10))),
    'updates.refresh': (True, lambda a: system.updates_refresh()),
    'updates.upgrade': (True, lambda a: system.updates_upgrade(a.get('packages') or None)),
    'updates.hold': (True, lambda a: system.updates_hold(_str(a, 'package', 100), bool(a.get('hold')))),
    'hw.set': (True, lambda a: system.materiel_set(a.get('reglages') or {})),
    'reboot': (True, lambda a: system.reboot()),
    'usb.save': (True, lambda a: {'enregistrement': usbsys.demander_enregistrement()} if usbsys.actif() else {}),
    'usb.basculer': (True, lambda a: usbsys.basculer(_str(a, 'slot', 1))),
    'poweroff': (True, lambda a: system.poweroff()),
    'ssh.set': (True, lambda a: system.ssh_access_set(a.get('keys') or [], _str(a, 'password', 128, False),
                                                      bool(a.get('enabled')))),
    # compte console kstore-ops : même mot de passe que le compte admin créé ou changé dans l'interface (1.7.5)
    'console.account': (True, lambda a: system.console_account(_str(a, 'password', 128, False))),
    'selfupdate.start': (True, lambda a: system.selfupdate_start(_str(a, 'path', 300), _str(a, 'sha256', 64))),
    'tls.install': (True, lambda a: system.tls_install(_str(a, 'cert', 200_000), _str(a, 'key', 50_000))),
    'tls.selfsigned': (True, lambda a: system.tls_selfsigned(force=bool(a.get('force')))),
    # intégration vCenter : origines autorisées à afficher l'interface dans un cadre (kstore/vsphere.py)
    'vsphere.integration': (True, lambda a: system.integration_ecrire(a.get('origines'))),
    'host.set': (True, lambda a: system.host_set(a.get('hostname'), a.get('timezone'), a.get('ntp'))),
    'ha.reseau': (True, lambda a: ha.reseau(a.get('params') or {}, a['_actor'])),
    'ha.remplacer': (True, lambda a: ha.remplacer(a.get('params') or {}, a['_actor'])),
    'ha.setup': (True, lambda a: ha.setup(a.get('params') or {}, [str(x) for x in a.get('confirm') or []], a['_actor'])),
    'ha.promote': (True, lambda a: ha.promote(bool(a.get('auto')), bool(a.get('force')), a['_actor'], _res(a),
                                              a.get('tickle') if isinstance(a.get('tickle'), list) else None)),
    'ha.demote': (True, lambda a: ha.demote(bool(a.get('maintenance')), a['_actor'], _res(a))),
    'ha.actif_actif': (True, lambda a: ha.actif_actif(a.get('params') or {}, [str(x) for x in a.get('confirm') or []],
                                                      a['_actor'])),
    'ha.temoin_setup': (True, lambda a: ha.temoin_setup(a.get('params') or {}, a['_actor'])),
    'ha.temoin_retirer': (True, lambda a: ha.temoin_retirer(_str(a, 'cluster', 31), a['_actor'])),
    'ha.maintenance': (True, lambda a: ha.set_maintenance(bool(a.get('on')), a['_actor'])),
    'ha.store': (True, lambda a: ha.store_state(a.get('bundle') or {})),
    'ha.resolve': (True, lambda a: ha.resolve_split(a['_actor'], _res(a))),
    'ha.reconnect': (True, lambda a: ha.reconnect(_res(a), bool(a.get('discard')), a['_actor'])),
    'ha.seen_active': (True, lambda a: ha.seen_active()),
    'ha.drbd_set': (True, lambda a: ha.drbd_set(a.get('reglages') or {}, a['_actor'])),
    's3.key_new': (True, lambda a: s3.key_new()),
    'repl.pubkey': (True, lambda a: repl.pubkey()),
    'repl.jeton': (True, lambda a: repl.jeton(engine.applied())),
    'repl.accepter': (True, lambda a: repl.accepter(_str(a, 'secret', 64), _str(a, 'source', 63), _str(a, 'key', 200),
                                                    _str(a, 'ip', 64), a.get('autres') or [])),
    'repl.adresses_source': (False, lambda a: repl.adresses_source()),
    'repl.source_retirer': (True, lambda a: repl.source_retirer(_str(a, 'nom', 63))),
    'repl.cible_ajout': (True, lambda a: repl.cible_ajout(_str(a, 'nom', 31), _str(a, 'host', 253), a.get('port'),
                                                          _str(a, 'host_key', 200), _str(a, 'remote', 63))),
    'repl.cible_retirer': (True, lambda a: repl.cible_retirer(_str(a, 'nom', 31), engine.applied())),
    'repl.lancer': (True, lambda a: repl.lancer(engine.applied(), _str(a, 'job', 31))),
    'repl.restaurer': (True, lambda a: repl.restaurer_demarrer(engine.applied(), _str(a, 'job', 31),
                                                               _str(a, 'version', 80), _str(a, 'mode', 10))),
    'repl.snap': (True, lambda a: storage.snapshot_create(engine.applied(), _str(a, 'volume', 31),
                                                          'krepl-' + _str(a, 'job', 31))),
    'repl.snap_del': (True, lambda a: _repl_snap_del(_str(a, 'id', 200))),
    # maintenance coupée (2026-12-24) : réplication et lien HA coupés proprement, arrêt du cluster
    'ha.coupure': (True, lambda a: ha.coupure(None if a.get('repl') is None else bool(a['repl']),
                                              None if a.get('lien') is None else bool(a['lien']), a['_actor'])),
    'ha.pair_coupe': (True, lambda a: ha.pair_coupe(_str(a, 'node', 31), bool(a.get('on')), a['_actor'])),
    'ha.arret_cluster': (True, lambda a: ha.arret_cluster(a['_actor'])),
    'ha.reprise_arret': (True, lambda a: ha.reprise_arret(a['_actor'])),
    'ha.announce': (False, lambda a: ha.announce()),
    'ha.attach': (True, lambda a: ha.attacher(a['_actor'])),
    # agrégation de capacité (kstore/agent/agregat.py)
    'agg.status': (False, lambda a: agregat.status()),
    'agg.prepare': (True, lambda a: agregat.preparer(a['_actor'])),
    'agg.member_add': (True, lambda a: agregat.membre_ajouter(_str(a, 'jeton', 4000), _str(a, 'usage', 10),
                                                              a['_actor'])),
    'agg.resize': (True, lambda a: ha.redimensionner(a['_actor'])),
    'agg.member_remove': (True, lambda a: agregat.membre_retirer(_str(a, 'name', 31), a['_actor'])),
    'agg.member_token': (False, lambda a: agregat.jeton_membre(_str(a, 'iqn', 223), _str(a, 'address', 45, False))),
    'support.bundle': (False, lambda a: support.bundle(bool(a.get('pair')), bool(a.get('inline')))),
    'syslog.status': (False, lambda a: system.syslog_observe()),
    'syslog.test': (False, lambda a: system.syslog_test(a['_actor'])),
    # alertes par e-mail (kstore/agent/alertes.py) et métriques Prometheus (kstore/agent/metrics.py)
    'alerts.status': (False, lambda a: alertes.statut()),
    'alerts.cycle': (False, lambda a: alertes.cycle()),
    'alerts.test': (False, lambda a: alertes.test(_alertes_cfg(a), _str(a, 'to', 254, False))),
    'alerts.report': (False, lambda a: alertes.rapport(engine.applied())),
    'alerts.report_timer': (False, lambda a: alertes.rapport_programme()),
    'alerts.secret': (True, lambda a: alertes.secret_clear(_str(a, 'name', 40)) if a.get('clear')
                      else alertes.secret_set(_str(a, 'name', 40), _str(a, 'value', 16384))),
    'alerts.signal': (True, _alerte_signal),
    'alerts.oauth_device_start': (False, lambda a: alertes.oauth_device_start(engine.applied().alerts)),
    'alerts.oauth_device_poll': (True, lambda a: alertes.oauth_device_poll(engine.applied().alerts)),
    'alerts.oauth_code_start': (False, lambda a: alertes.oauth_code_start(engine.applied().alerts,
                                                                          _str(a, 'redirect_uri', 300), a['_actor'])),
    'alerts.oauth_code_finish': (True, lambda a: alertes.oauth_code_finish(engine.applied().alerts, _str(a, 'state', 100),
                                                                           _str(a, 'code', 4096))),
    'metrics': (False, lambda a: metrics.texte()),
}

def _kind(a: dict) -> str:
    k = a.get('kind')
    if k not in ('md', 'zfs'):
        raise PlanError('type : md ou zfs')
    return k
def _repl_snap_del(sid: str):
    """Suppression d'un snapshot de réplication seulement (étiquette kstore-policy:krepl-…)."""
    s = next((x for x in storage.observe()['snapshots'] if x['id'] == sid), None)
    if not s or not (s.get('policy') or '').startswith('krepl-'):
        raise PlanError('snapshot de réplication inconnu')
    storage.snapshot_delete(sid)
    return {'ok': True}


def _res(a: dict) -> str | None:
    r = a.get('res')
    if r is None:
        return None
    if r not in ('kha', 'khb', 'khc'):
        raise ValueError('ressource : kha, khb ou khc')
    return r


# opérations non bloquées par le verrou de mutation (lecture rapide ou confirmation réseau)
SANS_VERROU = {'net.confirm', 'net.rollback'}


def allowed_uids() -> set[int]:
    uids = {0}
    try:
        uids.add(pwd.getpwnam('kstore').pw_uid)
    except KeyError:
        pass
    return uids


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        cred = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
        pid, uid, gid = struct.unpack('3i', cred)
        if uid not in allowed_uids():
            self._send({'ok': False, 'error': 'accès refusé', 'kind': 'auth'})
            return
        line = self.rfile.readline(MAX_REQ)
        try:
            req = json.loads(line)
            op, args = req['op'], req.get('args') or {}
            if op not in OPS or not isinstance(args, dict):
                raise PlanError(f'opération inconnue : {op}')
            args['_actor'] = str(req.get('actor', f'uid {uid}'))[:200]
        except (ValueError, KeyError, PlanError) as e:
            self._send({'ok': False, 'error': str(e), 'kind': 'plan'})
            return
        mut, fn = OPS[op]
        set_logger(lambda m: self._send({'log': m}))
        if mut:
            syslog.syslog(syslog.LOG_NOTICE, f'op={op} actor={args["_actor"]}')
        try:
            if mut and op not in SANS_VERROU:
                with MUT:
                    res = fn(args)
            else:
                res = fn(args)
            self._send({'ok': True, 'result': res})
        except ValidationError as e:
            self._send({'ok': False, 'error': _verr(e), 'kind': 'plan'})
        except PlanError as e:
            self._send({'ok': False, 'error': str(e), 'kind': 'plan'})
        except CmdError as e:
            self._send({'ok': False, 'error': str(e), 'kind': 'cmd'})
        except Exception as e:
            traceback.print_exc()
            self._send({'ok': False, 'error': f'{type(e).__name__}: {e}', 'kind': 'internal'})
        finally:
            set_logger(None)

    def _send(self, obj):
        try:
            self.wfile.write((engine.dump_json(obj) + '\n').encode())
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass


def _verr(e: ValidationError) -> str:
    return '; '.join(f"{'.'.join(str(x) for x in err['loc'])} : {err['msg']}" for err in e.errors()[:8])


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def _notify_ready():
    addr = os.environ.get('NOTIFY_SOCKET')
    if not addr:
        return
    if addr.startswith('@'):
        addr = '\0' + addr[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as n:
        n.connect(addr)
        n.sendall(b'READY=1')


def main():
    syslog.openlog('kstore-agent', syslog.LOG_PID, syslog.LOG_DAEMON)
    os.makedirs('/run/kstore', exist_ok=True)
    os.makedirs('/var/lib/kstore-agent', mode=0o700, exist_ok=True)
    try:
        gid = grp.getgrnam('kstore').gr_gid
        os.chown('/run/kstore', 0, gid)
        os.chmod('/run/kstore', 0o750)
    except KeyError:
        gid = None
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    old = os.umask(0o117)
    srv = Server(SOCK, Handler)
    os.umask(old)
    if gid is not None:
        os.chown(SOCK, 0, gid)
    os.chmod(SOCK, 0o660)
    engine.startup()
    _notify_ready()
    print('kstore-agent prêt sur', SOCK, flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()


if __name__ == '__main__':
    sys.exit(main())
