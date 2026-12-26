"""Premier démarrage : lecture automatique du fichier de configuration kstore (kstore-ctl firstboot, root).

Sources, dans cet ordre (la première trouvée gagne) :
  1. /etc/kstore/install-config.yaml — déposé par l'assistant d'installation de l'ISO (fichier chargé ou réponses) ;
  2. paramètre noyau kstore.config=<URL https/http> (+ kstore.config_sha256=<empreinte> facultative) ;
  3. propriétés VMware : guestinfo.kstore.config (YAML, ou base64:<…>), guestinfo.kstore.config_url, et l'environnement
     OVF (guestinfo.ovfEnv, propriétés kstore.config / kstore.config_url) — vmware-rpctool (open-vm-tools) ;
     à défaut, propriétés OVF communes des appliances (1.7.4, docs/socle-appliances-acces-admin.md du workspace) :
     kstore.hostname, kstore.ip (IPv4/préfixe, vide = DHCP), kstore.gateway, kstore.dns, kstore.domain, kstore.ntp,
     kstore.admin_user, kstore.admin_password, kstore.admin_totp (double authentification, défaut false) ;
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
    return ovf_props(xml)


def ovf_props(xml: str) -> dict:
    """Propriétés kstore.* de l'environnement OVF (valeurs XML décodées : &amp; &lt; &quot;… d'un mot de passe)."""
    import html
    return {k: html.unescape(v) for k, v in
            re.findall(r'<Property[^>]*oe:key="(kstore\.[a-z_]+)"[^>]*oe:value="([^"]*)"', xml)}


# ------------------------------------------------------------------ propriétés OVF communes des appliances (1.7.4)
SOURCE_OVF_SIMPLE = 'propriétés OVF (nom, réseau, compte admin)'
OVF_SIMPLES = ('hostname', 'ip', 'gateway', 'dns', 'domain', 'ntp', 'admin_user', 'admin_password', 'admin_totp')


def ovf_simples(o: dict) -> dict:
    """Valeurs non vides des propriétés communes (kstore.hostname…), sans le préfixe."""
    return {k: o[f'kstore.{k}'].strip() for k in OVF_SIMPLES if (o.get(f'kstore.{k}') or '').strip()}


def vrai(v: str | None) -> bool:
    return (v or '').strip().lower() in ('true', '1', 'yes', 'oui', 'on')


def _liste(v: str | None) -> list[str]:
    return [x for x in re.split(r'[\s,;]+', v or '') if x]


def doc_ovf(v: dict) -> dict | None:
    """Document de configuration (système, réseau de management, compte admin avec TOTP) tiré des propriétés communes.
    Le compte sans double authentification (admin_totp false) n'est pas dans le document : il est créé par
    admin_ovf(), le format du fichier n'ayant pas ce cas."""
    d: dict = {'format': cf.FORMAT, 'version': cf.VERSION, 'meta': {'generator': 'kstore (propriétés OVF)'}}
    sy = {}
    if v.get('hostname'):
        sy['hostname'] = v['hostname']
    if v.get('ntp'):
        sy['ntp'] = _liste(v['ntp'])
    if sy:
        d['system'] = sy
    if any(v.get(k) for k in ('ip', 'gateway', 'dns', 'domain')):
        m: dict = {'mode': 'static' if v.get('ip') else 'dhcp'}
        if v.get('ip'):
            m['address'] = v['ip']
        if v.get('gateway'):
            m['gateway'] = v['gateway']
        if v.get('dns'):
            m['dns'] = _liste(v['dns'])
        if v.get('domain'):
            m['search'] = _liste(v['domain'])
        d['network'] = {'management': m}
    if v.get('admin_password') and vrai(v.get('admin_totp')) and len(v['admin_password']) >= 12:
        from .api.auth import hash_password
        d['admin'] = {'username': v.get('admin_user') or 'kstore-admin',
                      'password_hash': hash_password(v['admin_password'])}
    return d if len(d) > 3 else None


def admin_ovf(v: dict, console: bool = True) -> dict | None:
    """Compte admin des propriétés OVF. Sans TOTP : créé directement (connexion par mot de passe). Avec TOTP : préparé
    par le document (doc_ovf), enrôlé à la première connexion avec QR code. Dans les deux cas le compte console
    kstore-ops prend le même mot de passe (secours : console puis sudo kstore-ctl reset-admin). Résultat au format
    des sections du compte rendu, ou None sans mot de passe."""
    pw = v.get('admin_password')
    if not pw:
        return None
    user = v.get('admin_user') or 'kstore-admin'
    if not re.fullmatch(cf.ADMIN, user):
        return {'section': 'admin', 'ok': False,
                'detail': f'identifiant {user} refusé (minuscules, 3 à 32 caractères) : code d\'enrôlement en console'}
    if len(pw) < 12:
        return {'section': 'admin', 'ok': False,
                'detail': 'mot de passe de moins de 12 caractères : compte non créé, code d\'enrôlement en console'}
    out = []
    if not vrai(v.get('admin_totp')):
        from .api import auth, db
        if db.q('SELECT 1 FROM local_admin LIMIT 1'):
            out.append('un compte admin existe déjà : inchangé')
        else:
            db.x('INSERT INTO local_admin(username, pw_hash, created) VALUES(?,?,?)',
                 (user, auth.hash_password(pw), int(time.time())))
            auth.marquer_sans_totp(user, True)
            db.x("DELETE FROM setting WHERE key='pending-admin'")
            db.delete_secret('enroll-code')
            out.append(f'compte {user} créé, sans double authentification (connexion par mot de passe)')
    else:
        out.append(f'compte {user} : double authentification à enrôler à la première connexion (QR code)')
    if console:
        try:
            subprocess.run(['id', 'kstore-ops'], check=True, capture_output=True)
            subprocess.run(['chpasswd'], input=f'kstore-ops:{pw}\n', text=True, check=True, capture_output=True)
            subprocess.run(['usermod', '-U', 'kstore-ops'], check=False, capture_output=True)
            out.append('compte console kstore-ops : même mot de passe')
        except (OSError, subprocess.CalledProcessError):
            out.append('compte console kstore-ops absent : mot de passe console inchangé')
    return {'section': 'admin', 'ok': True, 'detail': ' ; '.join(out)}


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
    v = ovf_simples(o)
    if v:
        # compte sans TOTP seul : document sans section, le compte est créé par admin_ovf()
        return json.dumps(doc_ovf(v) or {'format': cf.FORMAT, 'version': cf.VERSION}), SOURCE_OVF_SIMPLE, None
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
    if source == SOURCE_OVF_SIMPLE:
        try:
            r = admin_ovf(ovf_simples(_ovf()))
        except Exception as e:
            r = {'section': 'admin', 'ok': False, 'detail': f'compte admin des propriétés OVF : {e}'}
        if r:
            rapport['sections'] = [x for x in rapport['sections'] if x['section'] != 'admin'] + [r]
            print(f'{"✔" if r["ok"] else "✖"} Compte admin local : {r["detail"]}', flush=True)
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
