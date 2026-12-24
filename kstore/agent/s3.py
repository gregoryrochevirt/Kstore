"""Stockage objet S3 : configuration de la passerelle kstore-s3gw (kstore/s3gw.py, utilisateur kstore-s3).

Buckets = dossiers des volumes kstore (<volume>/s3/<bucket> par défaut), objets = fichiers ordinaires. Clés d'accès
générées ici ; le secret n'est montré qu'une fois et n'est conservé que chiffré (Fernet, AES-128-CBC + HMAC-SHA256)
dans /etc/kstore/secrets/s3-<clé> ; la clé maîtresse (/etc/kstore/secrets/s3-master, root 0600) n'est remise qu'au
service, par systemd (LoadCredential). Le fichier de configuration lu par la passerelle (/etc/kstore/s3/config.json,
root:kstore-s3 0640) ne contient que des secrets chiffrés.
"""
from __future__ import annotations

import grp
import json
import os
import pwd

from ..schema import DesiredState
from . import block
from .plan import PlanError, Step, Unit
from .sysrun import fault, read, run, systemctl, unit_props, write_atomic

CONF_DIR = '/etc/kstore/s3'
CONF = f'{CONF_DIR}/config.json'
MASTER_REF = 's3-master'
SERVICE = 'kstore-s3.service'
USER = 'kstore-s3'


def secret_ref(access_key: str) -> str:
    return f's3-{access_key.lower()}'


def _master() -> bytes:
    v = read(f'{block.SECRETS}/{MASTER_REF}')
    if v:
        return v.strip().encode()
    from cryptography.fernet import Fernet
    k = Fernet.generate_key()
    block.secret_set(MASTER_REF, k.decode())
    return k


def key_new() -> dict:
    """Nouvelle clé d'accès : le secret en clair n'est renvoyé qu'ici (affiché une fois dans l'interface)."""
    from ..s3gw import chiffrer_secret, nouvelle_cle
    ak, sk = nouvelle_cle()
    block.secret_set(secret_ref(ak), chiffrer_secret(_master(), sk))
    return {'access_key': ak, 'secret_key': sk}


def _ids() -> tuple[int, int]:
    try:
        return pwd.getpwnam(USER).pw_uid, grp.getgrnam(USER).gr_gid
    except KeyError:
        raise PlanError(f'utilisateur système {USER} absent (paquet kstore incomplet)')


def bucket_path(desired: DesiredState, b) -> str:
    v = next(x for x in desired.volumes if x.name == b.volume)
    return f'{v.mountpoint}/{b.dossier}'


def render(desired: DesiredState) -> str:
    s = desired.s3
    keys = {}
    for k in s.keys:
        enc = read(f'{block.SECRETS}/{secret_ref(k.access_key)}')
        if not enc:
            raise PlanError(f'clé S3 {k.name} ({k.access_key}) : secret absent de ce kstore — recréer la clé')
        keys[k.access_key] = {'name': k.name, 'secret_enc': enc.strip(), 'buckets': list(k.buckets), 'access': k.access}
    return json.dumps({'address': s.address, 'port': s.port, 'region': s.region,
                       'buckets': {b.name: {'path': bucket_path(desired, b)} for b in s.buckets},
                       'keys': keys}, indent=1, sort_keys=True) + '\n'


def observe() -> dict:
    p = unit_props(SERVICE)
    cur = json.loads(read(CONF, 'null') or 'null')
    return {'active': p.get('ActiveState') == 'active', 'enabled': p.get('UnitFileState') == 'enabled',
            'state': p.get('ActiveState'), 'port': (cur or {}).get('port'), 'address': (cur or {}).get('address'),
            'buckets': sorted((cur or {}).get('buckets', {})), 'keys': sorted((cur or {}).get('keys', {}))}


def plan(desired: DesiredState) -> list[Unit]:
    s = desired.s3
    want_on = bool(s and s.enabled)
    p = unit_props(SERVICE)
    if p.get('LoadState') != 'loaded':
        if want_on:
            raise PlanError(f'unité {SERVICE} absente (paquet kstore incomplet)')
        return []
    actif = p.get('ActiveState') == 'active'
    en = p.get('UnitFileState') == 'enabled'
    have = read(CONF)
    want = render(desired) if s else None
    orphelins = sorted(f for f in (os.listdir(block.SECRETS) if os.path.isdir(block.SECRETS) else [])
                       if f.startswith('s3-') and f != MASTER_REF
                       and f not in {secret_ref(k.access_key) for k in (s.keys if s else [])})
    a_creer = [bucket_path(desired, b) for b in s.buckets] if s else []
    a_creer = [d for d in a_creer if not os.path.isdir(d)]
    if not s:
        if not (actif or en or have):
            return []
    elif want == have and actif == want_on and en == want_on and not a_creer:
        return []
    steps = []
    old = json.loads(have or 'null') or {}
    if s:
        new = json.loads(want)
        for b in new['buckets']:
            if b not in old.get('buckets', {}):
                steps.append(Step('s3.bucket.add', b, '—', new['buckets'][b]['path']))
            elif old['buckets'][b] != new['buckets'][b]:
                steps.append(Step('s3.bucket.set', b, old['buckets'][b]['path'], new['buckets'][b]['path']))
        for k, x in new['keys'].items():
            if k not in old.get('keys', {}):
                steps.append(Step('s3.key.add', k, '—', f'{x["name"]} · {x["access"]} · {", ".join(x["buckets"])}'))
            elif old['keys'][k] != x:
                steps.append(Step('s3.key.set', k, 'modifiée', f'{x["access"]} · {", ".join(x["buckets"])}'))
        if (old.get('port'), old.get('address')) != (s.port, s.address):
            steps.append(Step('s3.listen', SERVICE, f'{old.get("address")}:{old.get("port")}' if old else '—',
                              f'{s.address}:{s.port} (HTTPS)'))
    for b in old.get('buckets', {}):
        if not s or b not in json.loads(want)['buckets']:
            steps.append(Step('s3.bucket.remove', b, old['buckets'][b]['path'], '— (données conservées)'))
    for k in old.get('keys', {}):
        if not s or k not in json.loads(want)['keys']:
            steps.append(Step('s3.key.remove', k, old['keys'][k]['name'], 'révoquée'))
    if actif != want_on or en != want_on:
        steps.append(Step('service.' + ('enable' if want_on else 'disable'), SERVICE, 'actif' if actif else 'arrêté',
                          'actif' if want_on else 'arrêté'))
    redemarrer = bool(s) and actif and want_on and (old.get('port'), old.get('address')) != (s.port, s.address)
    sauves = {f: read(f'{block.SECRETS}/{f}') for f in orphelins}

    def do():
        fault('s3')
        if s:
            uid, gid = _ids()
            _master()
            os.makedirs(CONF_DIR, mode=0o750, exist_ok=True)
            os.chown(CONF_DIR, 0, gid)
            for b in s.buckets:
                d = bucket_path(desired, b)
                if not os.path.isdir(d):
                    os.makedirs(d, exist_ok=True)
                    os.chown(d, uid, gid)
                    os.chmod(d, 0o750)
            write_atomic(CONF, want, 0o640, owner=(0, gid))
        elif os.path.exists(CONF):
            os.unlink(CONF)
        for f in orphelins:
            os.unlink(f'{block.SECRETS}/{f}')
        if want_on:
            systemctl('enable', SERVICE)
            systemctl('restart' if (redemarrer or not actif) else 'start', SERVICE)
        else:
            systemctl('disable', '--now', SERVICE)
        _pare_feu()

    def verify():
        if want_on:
            import time
            for _ in range(20):
                if unit_props(SERVICE).get('ActiveState') == 'active':
                    return
                time.sleep(0.5)
            j = run(['journalctl', '-u', SERVICE, '-n', '5', '--no-pager', '-o', 'cat'], check=False, quiet=True)
            raise RuntimeError(f'{SERVICE} ne démarre pas : {j.stdout.strip()[-400:]}')

    def undo():
        for f, v in sauves.items():
            if v is not None:
                block.secret_set(f, v)
        if have is not None:
            write_atomic(CONF, have, 0o640, owner=(0, _gid_ou_0()))
        elif os.path.exists(CONF):
            os.unlink(CONF)
        systemctl('enable' if en else 'disable', SERVICE, check=False)
        systemctl('restart' if actif else 'stop', SERVICE, check=False)
        _pare_feu()
    imp = 'redémarrage de la passerelle S3 (transferts en cours coupés)' if redemarrer else \
        ('passerelle S3 arrêtée' if not want_on and actif else 'configuration relue à chaud')
    return [Unit('s3', 'Stockage objet S3', steps, do, undo, verify, impact=imp)]


def _gid_ou_0() -> int:
    try:
        return grp.getgrnam(USER).gr_gid
    except KeyError:
        return 0


def _pare_feu():
    from . import network
    try:
        network.fw_refresh()
    except Exception:
        pass
