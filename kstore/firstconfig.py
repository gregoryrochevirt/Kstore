"""Premier démarrage : lecture automatique du fichier de configuration kstore (kstore-ctl firstboot, root).

Sources, dans cet ordre (la première trouvée gagne) :
  1. /etc/kstore/install-config.yaml — déposé par l'assistant d'installation de l'ISO (fichier chargé ou réponses) ;
  2. paramètre noyau kstore.config=<URL https/http> (+ kstore.config_sha256=<empreinte> facultative) ;
  3. propriétés VMware : guestinfo.kstore.config (YAML, ou base64:<…>), guestinfo.kstore.config_url, et l'environnement
     OVF (guestinfo.ovfEnv, propriétés kstore.config / kstore.config_url) — vmware-rpctool (open-vm-tools) ;
  4. volume d'étiquette KSTORE-CFG (clé USB FAT/ext4, CD ISO 9660) ou CIDATA : fichier kstore-config.yaml / .yml /
     .json à la racine.
Phrase de passe des secrets chiffrés : fichier kstore-config.pass à côté du fichier (clé USB / CD), propriété
guestinfo.kstore.passphrase ou kstore.passphrase (OVF), /etc/kstore/install-config.pass (ISO).

Appliqué une seule fois : compte rendu dans /var/lib/kstore/config-firstboot.json (lu par GET /api/config/firstboot),
journal d'audit « config.firstboot ». Le fichier d'installation est ensuite effacé (il peut contenir le hash admin).
"""
from __future__ import annotations

import base64
import glob
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import time
import urllib.request

from . import configfile as cf

VAR = '/var/lib/kstore'
REPORT = f'{VAR}/config-firstboot.json'
INSTALL = '/etc/kstore/install-config.yaml'
INSTALL_PASS = '/etc/kstore/install-config.pass'
LABELS = ('KSTORE-CFG', 'CIDATA', 'cidata')
NOMS = ('kstore-config.yaml', 'kstore-config.yml', 'kstore-config.json')
MNT = '/run/kstore/config-media'


def _cmdline() -> dict:
    try:
        mots = open('/proc/cmdline').read().split()
    except OSError:
        return {}
    return dict(m.split('=', 1) for m in mots if m.startswith('kstore.') and '=' in m)


def _rpc(cle: str) -> str | None:
    outil = shutil.which('vmware-rpctool')
    if not outil:
        return None
    p = subprocess.run([outil, f'info-get {cle}'], capture_output=True, text=True, timeout=10)
    v = p.stdout.strip()
    return v if p.returncode == 0 and v else None


def _ovf() -> dict:
    xml = _rpc('guestinfo.ovfEnv')
    if not xml:
        return {}
    return dict(re.findall(r'<Property[^>]*oe:key="(kstore\.[a-z_]+)"[^>]*oe:value="([^"]*)"', xml))


def _decode(v: str) -> str:
    """Valeur de propriété : YAML direct, ou « base64:… » (les propriétés vSphere tiennent sur une ligne)."""
    if v.startswith('base64:'):
        return base64.b64decode(v[7:]).decode('utf-8')
    return v.replace('\\n', '\n') if '\n' not in v and '\\n' in v else v


def _url(url: str, sha256: str | None = None) -> str:
    if not re.fullmatch(r'https?://[A-Za-z0-9.:\[\]_-]+(/[A-Za-z0-9._~%/+=&?-]*)?', url):
        raise ValueError(f'URL refusée : {url}')
    ctx = ssl.create_default_context()
    if os.environ.get('KSTORE_CONFIG_INSECURE') == '1':
        ctx = ssl._create_unverified_context()   # documenté : certificat autosigné du serveur de configuration
    req = urllib.request.Request(url, headers={'User-Agent': 'kstore-firstboot'})
    data = b''
    for essai in range(10):          # le réseau DHCP peut arriver quelques secondes après network-online
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
                data = r.read(4 << 20)
            break
        except OSError:
            if essai == 9:
                raise
            time.sleep(3)
    if sha256 and hashlib.sha256(data).hexdigest() != sha256.lower():
        raise ValueError('empreinte SHA-256 du fichier téléchargé différente')
    return data.decode('utf-8')


def _media() -> tuple[str, str, str | None] | None:
    for lab in LABELS:
        p = subprocess.run(['blkid', '-o', 'device', '-t', f'LABEL={lab}'], capture_output=True, text=True)
        for dev in p.stdout.split():
            os.makedirs(MNT, exist_ok=True)
            if subprocess.run(['mount', '-o', 'ro', dev, MNT], capture_output=True).returncode != 0:
                continue
            try:
                for n in NOMS:
                    f = os.path.join(MNT, n)
                    if os.path.isfile(f):
                        pp = os.path.join(MNT, 'kstore-config.pass')
                        pas = open(pp).read().strip() if os.path.isfile(pp) else None
                        return open(f, encoding='utf-8').read(), f'volume {lab} ({dev}) : {n}', pas
            finally:
                subprocess.run(['umount', MNT], capture_output=True)
    return None


def find() -> tuple[str, str, str | None] | None:
    """(texte, source, phrase de passe) de la première source trouvée, ou None."""
    if os.path.isfile(INSTALL):
        pas = open(INSTALL_PASS).read().strip() if os.path.isfile(INSTALL_PASS) else None
        return open(INSTALL, encoding='utf-8').read(), 'installation (ISO)', pas
    k = _cmdline()
    if k.get('kstore.config'):
        return _url(k['kstore.config'], k.get('kstore.config_sha256')), f'URL {k["kstore.config"]}', \
            k.get('kstore.passphrase')
    g = _rpc('guestinfo.kstore.config')
    gp = _rpc('guestinfo.kstore.passphrase')
    if g:
        return _decode(g), 'propriété guestinfo.kstore.config', gp
    gu = _rpc('guestinfo.kstore.config_url')
    if gu:
        return _url(gu), f'URL {gu} (guestinfo)', gp
    o = _ovf()
    if o.get('kstore.config'):
        return _decode(o['kstore.config']), 'propriété OVF kstore.config', o.get('kstore.passphrase') or gp
    if o.get('kstore.config_url'):
        return _url(o['kstore.config_url']), f'URL {o["kstore.config_url"]} (OVF)', o.get('kstore.passphrase') or gp
    return _media()


def _chown_kstore():
    """La base et les secrets écrits ici (root) appartiennent à l'utilisateur de l'API."""
    import pwd
    try:
        p = pwd.getpwnam('kstore')
    except KeyError:
        return
    for f in glob.glob(f'{VAR}/kstore.db*') + [f'{VAR}/secrets'] + glob.glob(f'{VAR}/secrets/*') + [REPORT]:
        if os.path.exists(f):
            os.chown(f, p.pw_uid, p.pw_gid)


def run(call) -> dict | None:
    """Lit et applique le fichier (une seule fois). call : client du moteur root (kstore-ctl)."""
    if os.path.exists(REPORT):
        return None
    try:
        trouve = find()
    except Exception as e:
        trouve = None
        rapport = {'found': False, 'error': f'source illisible : {e}', 'ts': int(time.time())}
        _ecrire(rapport)
        return rapport
    if not trouve:
        return None
    texte, source, pas = trouve
    rapport = {'found': True, 'source': source, 'ts': int(time.time()), 'sections': []}
    os.environ.setdefault('KSTORE_VAR', VAR)
    from .api import cfgfile, db
    try:
        cfg = cf.load(texte)
        sec = cf.decrypt_secrets(cfg.secrets, pas)
    except cf.ConfigError as e:
        rapport['error'] = str(e)
        print(f'kstore : fichier de configuration refusé ({source}) : {e}', flush=True)
        _ecrire(rapport)
        return rapport
    print(f'kstore : fichier de configuration trouvé ({source})', flush=True)
    sections = [k for k in cfgfile.TITRES if k == 'secrets' or getattr(cfg, k, None) is not None]
    rapport['sections'] = cfgfile.apply(cfg, sec, sections, call, 'premier démarrage (fichier de configuration)',
                                        firstboot=True, log=lambda m: print(m, flush=True))
    rapport['ok'] = all(x['ok'] for x in rapport['sections'])
    db.audit('premier démarrage', 'console', 'config.firstboot', source,
             {'resultats': rapport['sections']}, result='ok' if rapport['ok'] else 'partiel')
    if db._conn is not None:
        db._conn.close()
        db._conn = None
    _ecrire(rapport)
    for f in (INSTALL, INSTALL_PASS):
        if os.path.exists(f):
            os.unlink(f)
    return rapport


def _ecrire(r: dict):
    os.makedirs(VAR, exist_ok=True)
    with open(REPORT + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(r, f, ensure_ascii=False, indent=1)
    os.chmod(REPORT + '.tmp', 0o640)
    os.replace(REPORT + '.tmp', REPORT)
    _chown_kstore()
