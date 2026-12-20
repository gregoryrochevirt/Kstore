"""Base SQLite de l'API (utilisateur « kstore ») : révisions de l'état désiré, journal d'audit chaîné, réglages,
compte admin local, jetons d'API, tâches. Aucun secret en clair : mots de passe en scrypt, jetons en SHA-256,
secrets applicatifs dans /var/lib/kstore/secrets/ (0600).
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import syslog
import threading
import time

VAR = os.environ.get('KSTORE_VAR', '/var/lib/kstore')
DB = f'{VAR}/kstore.db'
SECRETS = f'{VAR}/secrets'
_lock = threading.RLock()
_conn: sqlite3.Connection | None = None

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS revision (id INTEGER PRIMARY KEY, ts INTEGER, actor TEXT, reason TEXT,
       desired TEXT, plan TEXT, result TEXT, status TEXT)""",
    """CREATE TABLE IF NOT EXISTS audit_event (id INTEGER PRIMARY KEY, ts INTEGER, actor TEXT, source_ip TEXT,
       op TEXT, object TEXT, detail TEXT, result TEXT, prev_hash TEXT, hash TEXT)""",
    """CREATE TABLE IF NOT EXISTS setting (key TEXT PRIMARY KEY, value TEXT)""",
    """CREATE TABLE IF NOT EXISTS local_admin (username TEXT PRIMARY KEY, pw_hash TEXT, created INTEGER,
       last_login INTEGER)""",
    """CREATE TABLE IF NOT EXISTS api_token (id TEXT PRIMARY KEY, name TEXT, role TEXT, hash TEXT, created INTEGER,
       expires INTEGER, last_used INTEGER, actor TEXT)""",
    """CREATE TABLE IF NOT EXISTS job (id TEXT PRIMARY KEY, kind TEXT, actor TEXT, state TEXT, started INTEGER,
       ended INTEGER, log TEXT, result TEXT)""",
    """CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_event
       BEGIN SELECT RAISE(ABORT, 'journal d''audit en ajout seul'); END""",
    """CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_event
       BEGIN SELECT RAISE(ABORT, 'journal d''audit en ajout seul'); END""",
]


def conn() -> sqlite3.Connection:
    global _conn
    with _lock:
        if _conn is None:
            os.makedirs(VAR, exist_ok=True)
            _conn = sqlite3.connect(DB, check_same_thread=False, isolation_level=None)
            _conn.row_factory = sqlite3.Row
            _conn.execute('PRAGMA journal_mode=WAL')
            _conn.execute('PRAGMA foreign_keys=ON')
            for s in SCHEMA:
                _conn.execute(s)
            os.chmod(DB, 0o600)
        return _conn


def q(sql: str, args=()) -> list[dict]:
    with _lock:
        return [dict(r) for r in conn().execute(sql, args).fetchall()]


def x(sql: str, args=()) -> int:
    with _lock:
        cur = conn().execute(sql, args)
        return cur.lastrowid


# ---------------------------------------------------------------------------------------------- réglages
def get_setting(key: str, default=None):
    r = q('SELECT value FROM setting WHERE key=?', (key,))
    return json.loads(r[0]['value']) if r else default


def set_setting(key: str, value):
    x('INSERT INTO setting(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
      (key, json.dumps(value)))


def all_settings() -> dict:
    return {r['key']: json.loads(r['value']) for r in q('SELECT key, value FROM setting')}


# ---------------------------------------------------------------------------------------------- secrets fichiers
def secret_path(name: str) -> str:
    import re
    if not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}', name) or '..' in name:
        raise ValueError('nom de secret invalide')
    return f'{SECRETS}/{name}'


def read_secret(name: str) -> str | None:
    try:
        with open(secret_path(name)) as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


def write_secret(name: str, value: str):
    os.makedirs(SECRETS, mode=0o700, exist_ok=True)
    p = secret_path(name)
    fd = os.open(p + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.write(fd, value.encode())
    os.close(fd)
    os.replace(p + '.tmp', p)


def delete_secret(name: str):
    try:
        os.unlink(secret_path(name))
    except FileNotFoundError:
        pass


# ---------------------------------------------------------------------------------------------- audit chaîné
def _h(prev: str, row: dict) -> str:
    raw = json.dumps([prev, row['ts'], row['actor'], row['source_ip'], row['op'], row['object'], row['detail'],
                      row['result']], ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def audit(actor: str, source_ip: str, op: str, obj: str = '', detail=None, result: str = 'ok'):
    with _lock:
        last = q('SELECT hash FROM audit_event ORDER BY id DESC LIMIT 1')
        prev = last[0]['hash'] if last else '0' * 64
        row = {'ts': int(time.time()), 'actor': actor, 'source_ip': source_ip, 'op': op, 'object': obj,
               'detail': json.dumps(detail, ensure_ascii=False, default=str)[:20000] if detail is not None else '',
               'result': result}
        h = _h(prev, row)
        x('INSERT INTO audit_event(ts, actor, source_ip, op, object, detail, result, prev_hash, hash) '
          'VALUES(?,?,?,?,?,?,?,?,?)', (row['ts'], actor, source_ip, op, obj, row['detail'], result, prev, h))
    try:
        syslog.openlog('kstore-audit', 0, syslog.LOG_AUTH)
        syslog.syslog(syslog.LOG_NOTICE, f'actor={actor} ip={source_ip} op={op} object={obj} result={result} hash={h[:16]}')
    except OSError:
        pass


def audit_verify() -> dict:
    prev = '0' * 64
    n = 0
    for r in q('SELECT * FROM audit_event ORDER BY id'):
        if r['prev_hash'] != prev or _h(prev, r) != r['hash']:
            return {'ok': False, 'broken_at': r['id'], 'checked': n}
        prev = r['hash']
        n += 1
    return {'ok': True, 'checked': n}


# ---------------------------------------------------------------------------------------------- révisions
def latest_revision(status: str | None = 'applied') -> dict | None:
    if status:
        r = q('SELECT * FROM revision WHERE status=? ORDER BY id DESC LIMIT 1', (status,))
    else:
        r = q('SELECT * FROM revision ORDER BY id DESC LIMIT 1')
    return r[0] if r else None


def add_revision(actor, reason, desired: dict, plan: dict, result: dict, status: str) -> int:
    return x('INSERT INTO revision(ts, actor, reason, desired, plan, result, status) VALUES(?,?,?,?,?,?,?)',
             (int(time.time()), actor, reason, json.dumps(desired), json.dumps(plan), json.dumps(result), status))
