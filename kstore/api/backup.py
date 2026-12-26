"""Sauvegarde / restauration de la configuration (bouton de la page Système).

Fichier JSON : état désiré + réglages (en clair, sans secret) ; secrets (client OIDC, TOTP et mot de passe du compte
de secours, CHAP iSCSI, jeton de mise à jour) chiffrés en AES-256-GCM par une phrase de passe (clé scrypt).
L'import restaure réglages et secrets, puis propose le plan de réconciliation de l'état désiré importé.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import __version__
from ..schema import DesiredState
from . import agent, db

EXCLUS = {'enroll-code', 'session.key'}
REGLAGES = ('oidc', 'ad', 'updates')
# comptes locaux sans double authentification (1.7.4) : réglage « totp-off:<compte> » exporté avec eux (1.7.5)
PREFIXES = ('totp-off:',)


def _reglages() -> dict:
    out = {k: db.get_setting(k) for k in REGLAGES if db.get_setting(k) is not None}
    for r in db.q('SELECT key FROM setting'):
        if r['key'].startswith(PREFIXES):
            out[r['key']] = db.get_setting(r['key'])
    return out


def _key(passphrase: str, salt: bytes) -> bytes:
    import hashlib
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 << 20, dklen=32)


def export(passphrase: str, desired: dict) -> dict:
    if len(passphrase) < 12:
        raise ValueError('phrase de passe : 12 caractères minimum')
    api_secrets = {}
    if os.path.isdir(db.SECRETS):
        for f in sorted(os.listdir(db.SECRETS)):
            if f not in EXCLUS and not f.endswith('.tmp'):
                api_secrets[f] = db.read_secret(f)
    payload = {'api_secrets': api_secrets, 'agent_secrets': agent.call('secrets.export'),
               'local_admin': db.q('SELECT username, pw_hash, created FROM local_admin')}
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_key(passphrase, salt)).encrypt(nonce, json.dumps(payload).encode(), b'kstore-config-1')
    return {'kstore_config': 1, 'created': int(time.time()), 'host': socket.gethostname(), 'version': __version__,
            'desired': desired, 'settings': _reglages(),
            'files': agent.call('config.files'),
            'secrets': {'kdf': 'scrypt-n15-r8-p1', 'cipher': 'AES-256-GCM', 'salt': base64.b64encode(salt).decode(),
                        'nonce': base64.b64encode(nonce).decode(), 'ct': base64.b64encode(ct).decode()}}


def load(doc: dict, passphrase: str) -> dict:
    if doc.get('kstore_config') != 1:
        raise ValueError('fichier de configuration kstore non reconnu')
    desired = DesiredState.model_validate(doc['desired'])
    s = doc['secrets']
    try:
        raw = AESGCM(_key(passphrase, base64.b64decode(s['salt']))).decrypt(
            base64.b64decode(s['nonce']), base64.b64decode(s['ct']), b'kstore-config-1')
    except Exception:
        raise ValueError('phrase de passe incorrecte ou fichier altéré')
    payload = json.loads(raw)
    return {'desired': desired, 'payload': payload, 'settings': doc.get('settings') or {}}


def restore(loaded: dict):
    for k, v in loaded['settings'].items():
        if k in REGLAGES or k.startswith(PREFIXES):
            db.set_setting(k, v)
    for name, val in loaded['payload']['api_secrets'].items():
        if name not in EXCLUS and val is not None:
            db.write_secret(name, val)
    if loaded['payload']['agent_secrets']:
        agent.call('secrets.import', {'secrets': loaded['payload']['agent_secrets']})
    for a in loaded['payload']['local_admin']:
        db.x('INSERT OR REPLACE INTO local_admin(username, pw_hash, created) VALUES(?,?,?)',
             (a['username'], a['pw_hash'], a['created']))
