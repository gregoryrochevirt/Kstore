"""Client du moteur root (socket Unix) et exécution des tâches longues en arrière-plan avec journal en direct."""
from __future__ import annotations

import json
import os
import secrets
import socket
import threading
import time
from typing import Callable

from fastapi import HTTPException

from . import db

SOCK = os.environ.get('KSTORE_AGENT_SOCK', '/run/kstore/agent.sock')


class AgentError(Exception):
    def __init__(self, msg, kind='internal'):
        super().__init__(msg)
        self.kind = kind


def call(op: str, args: dict | None = None, actor: str = 'api', on_log: Callable[[str], None] | None = None,
         timeout: int = 120):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(SOCK)
    except OSError as e:
        raise AgentError(f'moteur kstore-agent injoignable : {e}', 'unavailable')
    try:
        s.sendall((json.dumps({'op': op, 'args': args or {}, 'actor': actor}) + '\n').encode())
        f = s.makefile('rb')
        for line in f:
            m = json.loads(line)
            if 'log' in m:
                if on_log:
                    on_log(m['log'])
                continue
            if not m['ok']:
                raise AgentError(m['error'], m.get('kind', 'internal'))
            return m['result']
        raise AgentError('réponse du moteur interrompue')
    finally:
        s.close()


def http(op: str, args: dict | None = None, actor: str = 'api', timeout: int = 120):
    """Appel synchrone depuis une route : erreurs de plan → 400, moteur absent → 503, autres → 500."""
    try:
        return call(op, args, actor, timeout=timeout)
    except AgentError as e:
        code = {'plan': 400, 'cmd': 500, 'unavailable': 503, 'auth': 500}.get(e.kind, 500)
        raise HTTPException(code, str(e))


# ---------------------------------------------------------------------------------------------- tâches
_jobs: dict[str, dict] = {}
_jlock = threading.Lock()


def job(kind: str, actor: str, fn: Callable[[Callable[[str], None]], object],
        on_done: Callable[[dict], None] | None = None) -> str:
    jid = secrets.token_hex(8)
    j = {'id': jid, 'kind': kind, 'actor': actor, 'state': 'running', 'started': int(time.time()), 'ended': None,
         'log': [], 'result': None}
    with _jlock:
        _jobs[jid] = j
        for k in sorted(_jobs, key=lambda k: _jobs[k]['started'])[:-200]:
            _jobs.pop(k, None)

    def logf(m):
        j['log'].append(f'{time.strftime("%H:%M:%S")} {m}')

    def run():
        try:
            j['result'] = fn(logf)
            j['state'] = 'done'
            if isinstance(j['result'], dict) and j['result'].get('result') == 'rolled_back':
                j['state'] = 'rolled_back'
        except AgentError as e:
            j['state'] = 'failed'
            j['result'] = {'error': str(e), 'kind': e.kind}
            logf(f'✖ {e}')
        except Exception as e:
            j['state'] = 'failed'
            j['result'] = {'error': f'{type(e).__name__}: {e}'}
            logf(f'✖ {e}')
        j['ended'] = int(time.time())
        db.x('INSERT OR REPLACE INTO job(id, kind, actor, state, started, ended, log, result) VALUES(?,?,?,?,?,?,?,?)',
             (jid, kind, actor, j['state'], j['started'], j['ended'], '\n'.join(j['log'])[-200000:],
              json.dumps(j['result'], default=str)))
        if on_done:
            try:
                on_done(j)
            except Exception as e:
                logf(f'post-traitement : {e}')
    threading.Thread(target=run, daemon=True, name=f'job-{kind}').start()
    return jid


def get_job(jid: str) -> dict | None:
    j = _jobs.get(jid)
    if j:
        return j
    r = db.q('SELECT * FROM job WHERE id=?', (jid,))
    if not r:
        return None
    r = r[0]
    return {**r, 'log': (r['log'] or '').splitlines(), 'result': json.loads(r['result'] or 'null')}
