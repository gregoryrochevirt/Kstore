"""Exécution de commandes système par liste d'arguments (jamais de shell) et écritures atomiques."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
from typing import Callable

_log = threading.local()
FAULT_FILE = '/etc/kstore/fault-inject'   # tests d'intégration uniquement (fichier root 0600)


class CmdError(RuntimeError):
    def __init__(self, argv, code, out, err):
        self.argv, self.code, self.out, self.err = argv, code, out, err
        super().__init__(f'{argv[0]} {" ".join(argv[1:4])}… : code {code} : {(err or out).strip()[:600]}')


def set_logger(fn: Callable[[str], None] | None):
    _log.fn = fn


def log(msg: str):
    fn = getattr(_log, 'fn', None)
    if fn:
        fn(msg)


def _masque(argv, secrets):
    return ['***' if any(s and s in a for s in secrets) else a for a in argv]


def run(argv: list[str], *, input: str | None = None, check: bool = True, timeout: int = 600,
        env: dict | None = None, secrets: tuple = (), quiet: bool = False,
        stream: bool = False) -> subprocess.CompletedProcess:
    """stream=True : chaque ligne de sortie est envoyée au journal en direct (apt, mises à jour longues)."""
    if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
        raise TypeError('argv doit être une liste de chaînes')
    if not quiet:
        log('$ ' + ' '.join(_masque(argv, secrets)))
    e = dict(os.environ, LC_ALL='C.UTF-8', LANG='C.UTF-8')
    if env:
        e.update(env)
    if stream:
        p = _run_stream(argv, timeout, e)
    else:
        p = subprocess.run(argv, input=input, capture_output=True, text=True, timeout=timeout, env=e, shell=False)
    if check and p.returncode != 0:
        raise CmdError(_masque(argv, secrets), p.returncode, p.stdout, p.stderr)
    return p


def _run_stream(argv, timeout, env) -> subprocess.CompletedProcess:
    import time as _t
    t0 = _t.time()
    out = []
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True,
                          env=env, shell=False, bufsize=1) as pr:
        for line in pr.stdout:
            out.append(line)
            log('  ' + line.rstrip())
            if _t.time() - t0 > timeout:
                pr.kill()
                raise subprocess.TimeoutExpired(argv, timeout)
        rc = pr.wait()
    return subprocess.CompletedProcess(argv, rc, ''.join(out), '')


def run_json(argv: list[str], **kw):
    return json.loads(run(argv, quiet=True, **kw).stdout or 'null')


def write_atomic(path: str, data: str | bytes, mode: int = 0o644, owner: tuple[int, int] | None = None):
    d = os.path.dirname(path) or '.'
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.kstore-', dir=d)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data.encode() if isinstance(data, str) else data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if owner:
            os.chown(tmp, *owner)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def read(path: str, default: str | None = None) -> str | None:
    try:
        with open(path, encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return default


def fault(domain: str):
    """Panne simulée pour prouver le retour arrière (fichier /etc/kstore/fault-inject = nom de domaine)."""
    v = read(FAULT_FILE)
    if v and v.strip() == domain:
        raise RuntimeError(f'panne simulée sur « {domain} » ({FAULT_FILE})')


def systemctl(*args: str, check: bool = True):
    return run(['systemctl', *args], check=check)


def unit_props(unit: str, props=('ActiveState', 'SubState', 'UnitFileState', 'LoadState')) -> dict:
    p = run(['systemctl', 'show', unit, '--property=' + ','.join(props)], check=False, quiet=True)
    out = {}
    for line in p.stdout.splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            out[k] = v
    return out


def escape_path(path: str) -> str:
    return run(['systemd-escape', '--path', path], quiet=True).stdout.strip()
