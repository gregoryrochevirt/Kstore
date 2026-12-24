"""Identités : utilisateurs et groupes locaux (Unix + passdb Samba) ; jonction / sortie d'un domaine AD (winbind).

Comptes locaux kstore dans la plage 10000-99999, shell nologin, sans répertoire personnel. Le mot de passe SMB
est transmis au moment de l'application (jamais stocké par kstore) ; le mot de passe Unix reste verrouillé.
"""
from __future__ import annotations

import base64
import grp
import json
import os
import pwd
import re
import socket
import time

from ..schema import DesiredState
from .plan import PlanError, Step, Unit
from .shares import DIRECTORY, SMB_CONF, render_smb_conf
from .sysrun import CmdError, fault, log, read, run, systemctl, unit_props, write_atomic

UID_MIN, UID_MAX = 10000, 59999   # 65534 = nobody/nogroup, hors plage
KRB5 = '/etc/krb5.conf'
NSS = '/etc/nsswitch.conf'
# Haute disponibilité : un seul compte machine pour le cluster (nom NetBIOS = nom du cluster). Créé une fois par
# « net offlinejoin provision » (jonction hors ligne, Samba ≥ 4.15) ; le même blob est appliqué sur chaque nœud
# (« requestodj »), qui a donc le même secret machine — équivalent du secrets.tdb partagé de CTDB.
ODJ = '/etc/kstore/ad-odj.b64'


def _shadow_locked() -> dict[str, bool]:
    out = {}
    for l in (read('/etc/shadow', '') or '').splitlines():
        f = l.split(':')
        if len(f) > 1:
            out[f[0]] = f[1].startswith('!')
    return out


def _passdb() -> dict[str, dict]:
    """pdbedit -L -w : format smbpasswd « nom:uid:LM:NT:[drapeaux]:LCT » (structuré, champs fixes)."""
    p = run(['pdbedit', '-L', '-w'], check=False, quiet=True)
    out = {}
    for l in p.stdout.splitlines():
        f = l.split(':')
        if len(f) >= 5:
            out[f[0]] = {'disabled': 'D' in f[4]}
    return out


def observe() -> dict:
    users, groups = {}, {}
    lock = _shadow_locked()
    pdb = _passdb()
    for g in grp.getgrall():
        if UID_MIN <= g.gr_gid <= UID_MAX:
            groups[g.gr_name] = {'name': g.gr_name, 'gid': g.gr_gid, 'members': sorted(g.gr_mem)}
    gid_name = {g.gr_gid: g.gr_name for g in grp.getgrall()}
    for u in pwd.getpwall():
        if UID_MIN <= u.pw_uid <= UID_MAX:
            sup = sorted(n for n, g in groups.items() if u.pw_name in g['members'])
            users[u.pw_name] = {'name': u.pw_name, 'uid': u.pw_uid, 'primary_group': gid_name.get(u.pw_gid),
                                'groups': sup, 'comment': u.pw_gecos, 'shell': u.pw_shell,
                                'smb': u.pw_name in pdb, 'disabled': pdb.get(u.pw_name, {}).get('disabled', False)
                                if u.pw_name in pdb else lock.get(u.pw_name, True)}
    return {'users': users, 'groups': groups}


def plan(desired: DesiredState, secrets: dict[str, str]) -> list[Unit]:
    obs = observe()
    pdb = None
    units: list[Unit] = []
    for g in desired.groups:
        o = obs['groups'].get(g.name)
        if o is None:
            try:
                grp.getgrgid(g.gid)
                raise PlanError(f'GID {g.gid} déjà utilisé')
            except KeyError:
                pass
            units.append(Unit('identity', f'Groupe {g.name}', [Step('group.add', g.name, '—', f'gid {g.gid}')],
                              lambda g=g: (fault('identity'), run(['groupadd', '-g', str(g.gid), g.name])),
                              lambda g=g: run(['groupdel', g.name], check=False)))
        elif o['gid'] != g.gid:
            raise PlanError(f'groupe {g.name} : changement de GID non pris en charge')
    for u in desired.users:
        o = obs['users'].get(u.name)
        prim = u.primary_group or None
        pw = secrets.get(f'user:{u.name}')
        if o is None:
            try:
                pwd.getpwuid(u.uid)
                raise PlanError(f'UID {u.uid} déjà utilisé')
            except KeyError:
                pass
            # haute disponibilité : le nœud passif reçoit passdb.tdb de l'actif (ha.recevoir / ha.store_state) mais
            # pas /etc/passwd ; à sa promotion, le compte Unix d'un utilisateur SMB manque alors que son mot de passe
            # SMB est déjà là. Avant (constaté le 2026-12-24 aux lots L et M de la 1.7.1) : « mot de passe SMB requis à
            # la création », bascule en échec dès qu'un utilisateur SMB local existait. Le compte Unix est créé,
            # l'entrée passdb gardée (base Samba lue une seule fois, au premier compte à créer).
            if pdb is None:
                pdb = _passdb()
            garde_pdb = u.smb and not pw and u.name in pdb
            if u.smb and not pw and not garde_pdb:
                raise PlanError(f'utilisateur {u.name} : mot de passe SMB requis à la création')
            steps = [Step('user.add', u.name, '—', f'uid {u.uid}' + (f', groupes {", ".join(u.groups)}' if u.groups else ''))]
            if garde_pdb:
                steps.append(Step('smb.passdb.keep', u.name, 'passdb (reçu du pair)', 'gardé'))
            elif u.smb:
                steps.append(Step('smb.passdb.add', u.name, '—', 'mot de passe SMB'))

            def do(u=u, prim=prim, pw=pw, garde_pdb=garde_pdb):
                fault('identity')
                argv = ['useradd', '-u', str(u.uid), '-M', '-d', '/nonexistent', '-s', '/usr/sbin/nologin',
                        '-c', u.comment or u.name]
                if prim:
                    argv += ['-g', prim]
                else:
                    argv += ['-U']
                if u.groups:
                    argv += ['-G', ','.join(u.groups)]
                run(argv + [u.name])
                run(['usermod', '-L', u.name])
                if u.smb:
                    if not garde_pdb:
                        run(['smbpasswd', '-a', '-s', u.name], input=f'{pw}\n{pw}\n', secrets=(pw,))
                    if u.disabled:
                        run(['smbpasswd', '-d', u.name])

            def undo(u=u, garde_pdb=garde_pdb):
                if not garde_pdb:       # entrée reçue du nœud actif : gardée
                    run(['smbpasswd', '-x', u.name], check=False)
                run(['userdel', u.name], check=False)
                try:
                    g = grp.getgrnam(u.name)
                    if UID_MIN <= g.gr_gid <= UID_MAX and not desired_has_group(desired, u.name):
                        run(['groupdel', u.name], check=False)
                except KeyError:
                    pass
            units.append(Unit('identity', f'Utilisateur {u.name}', steps, do, undo))
            continue
        if o['uid'] != u.uid:
            raise PlanError(f'utilisateur {u.name} : changement d\'UID non pris en charge')
        changes, undo_ops = [], []
        if sorted(u.groups) != o['groups']:
            changes.append((Step('user.groups', u.name, ', '.join(o['groups']) or '—', ', '.join(u.groups) or '—'),
                            ['usermod', '-G', ','.join(u.groups), u.name]))
            undo_ops.append(['usermod', '-G', ','.join(o['groups']), u.name])
        if (u.comment or u.name) != (o['comment'] or u.name) and u.comment:
            changes.append((Step('user.comment', u.name, o['comment'], u.comment), ['usermod', '-c', u.comment, u.name]))
            undo_ops.append(['usermod', '-c', o['comment'] or u.name, u.name])
        if prim and prim != o['primary_group']:
            changes.append((Step('user.primary', u.name, o['primary_group'] or '—', prim), ['usermod', '-g', prim, u.name]))
            undo_ops.append(['usermod', '-g', o['primary_group'], u.name])
        if u.smb and not o['smb']:
            if not pw:
                raise PlanError(f'utilisateur {u.name} : mot de passe SMB requis pour activer SMB')
            changes.append((Step('smb.passdb.add', u.name, '—', 'mot de passe SMB'), ['smbpasswd', '-a', '-s', u.name]))
            undo_ops.append(['smbpasswd', '-x', u.name])
        elif not u.smb and o['smb']:
            changes.append((Step('smb.passdb.remove', u.name, 'SMB', '—'), ['smbpasswd', '-x', u.name]))
        elif u.smb and pw:
            changes.append((Step('smb.password', u.name, '••••', 'nouveau mot de passe'), ['smbpasswd', '-s', u.name]))
        if u.smb and u.disabled != o['disabled']:
            changes.append((Step('user.' + ('disable' if u.disabled else 'enable'), u.name,
                                 'désactivé' if o['disabled'] else 'actif', 'désactivé' if u.disabled else 'actif'),
                            ['smbpasswd', '-d' if u.disabled else '-e', u.name]))
            undo_ops.append(['smbpasswd', '-e' if u.disabled else '-d', u.name])
        if changes:
            def do(changes=changes, pw=pw):
                fault('identity')
                for _, argv in changes:
                    inp = f'{pw}\n{pw}\n' if argv[0] == 'smbpasswd' and '-s' in argv else None
                    run(argv, input=inp, secrets=(pw,) if pw else ())

            def undo(undo_ops=undo_ops):
                for argv in reversed(undo_ops):
                    run(argv, check=False)
            irrev = any(c[0].action in ('smb.passdb.remove', 'smb.password') for c in changes)
            units.append(Unit('identity', f'Utilisateur {u.name} modifié', [c[0] for c in changes], do,
                              None if irrev else undo))
    # suppressions
    voulus_u = {u.name for u in desired.users}
    for name in obs['users']:
        if name not in voulus_u:
            units.append(Unit('delete-identity', f'Suppression de l\'utilisateur {name}',
                              [Step('user.remove', name, f'uid {obs["users"][name]["uid"]}', '—')],
                              lambda name=name: (run(['smbpasswd', '-x', name], check=False),
                                                 run(['userdel', name])), None, confirm=[name]))
    voulus_g = {g.name for g in desired.groups}
    prim_auto = {n for n in obs['groups'] if n in obs['users'] and n not in voulus_g}
    for name in obs['groups']:
        if name not in voulus_g and name not in prim_auto:
            units.append(Unit('delete-identity', f'Suppression du groupe {name}',
                              [Step('group.remove', name, f'gid {obs["groups"][name]["gid"]}', '—')],
                              lambda name=name: run(['groupdel', name]), None, confirm=[name]))
    return units


def desired_has_group(desired, name):
    return any(g.name == name for g in desired.groups)


# --------------------------------------------------------------------------------------------- annuaire AD
HOST_RE = re.compile(r'^[a-z][a-z0-9-]{0,14}$')
REALM_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,62}\.)+[a-z]{2,63}$')
WG_RE = re.compile(r'^[A-Z0-9][A-Z0-9-]{0,14}$')
USER_RE = re.compile(r'^[A-Za-z0-9._-]{1,64}(@[A-Za-z0-9.-]{1,200})?$')
OU_RE = re.compile(r'^[A-Za-z0-9 =,_.-]{1,250}$')


def ad_checks(realm: str) -> list[dict]:
    """Contrôles préalables : nom d'hôte, résolution DNS du domaine et des SRV LDAP, CLDAP (net ads lookup), heure."""
    out = []
    host = socket.gethostname().split('.')[0]
    out.append({'check': 'nom d\'hôte', 'ok': bool(HOST_RE.match(host)),
                'detail': f'{host} ({len(host)} car., minuscules, 15 max)'})
    try:
        ips = sorted({a[4][0] for a in socket.getaddrinfo(realm, 389, proto=socket.IPPROTO_TCP)})
        out.append({'check': 'DNS du domaine', 'ok': True, 'detail': ', '.join(ips)})
    except OSError as e:
        out.append({'check': 'DNS du domaine', 'ok': False, 'detail': str(e)})
        return out
    p = run(['net', 'ads', 'lookup', '-S', realm], check=False, quiet=True)
    kv = dict((l.split(':', 1)[0].strip(), l.split(':', 1)[1].strip()) for l in p.stdout.splitlines() if ':' in l)
    out.append({'check': 'CLDAP (net ads lookup)', 'ok': p.returncode == 0,
                'detail': f"DC {kv.get('Domain Controller', '?')} · NetBIOS {kv.get('Pre-Win2k Domain', '?')}"
                if p.returncode == 0 else (p.stderr or p.stdout).strip()[:200],
                'workgroup': kv.get('Pre-Win2k Domain'), 'dc': kv.get('Domain Controller')})
    if p.returncode == 0 and kv.get('Domain Controller'):
        t = run(['net', 'time', 'system', '-S', kv['Domain Controller']], check=False, quiet=True)
        if t.returncode == 0 and t.stdout.strip():
            dc_t = t.stdout.strip()
            loc = time.strftime('%m%d%H%M%Y.%S')
            ecart = _ecart(dc_t, loc)
            out.append({'check': 'heure (écart avec le DC)', 'ok': ecart is not None and ecart < 240,
                        'detail': f'{ecart:.0f} s' if ecart is not None else dc_t})
    return out


def _ecart(a: str, b: str):
    try:
        f = '%m%d%H%M%Y.%S'
        import datetime as dt
        return abs((dt.datetime.strptime(a, f) - dt.datetime.strptime(b, f)).total_seconds())
    except ValueError:
        return None


def _krb5(realm: str) -> str:
    R = realm.upper()
    return ('# Généré par kstore (jonction AD)\n[libdefaults]\n'
            f'    default_realm = {R}\n    dns_lookup_realm = false\n    dns_lookup_kdc = true\n'
            '    rdns = false\n    forwardable = true\n')


def _nss(enable: bool):
    t = read(NSS, '') or ''
    lines = []
    for l in t.splitlines():
        m = re.match(r'^(passwd|group):(\s*)(.*)$', l)
        if m:
            srcs = [s for s in m.group(3).split() if s != 'winbind']
            if enable:
                srcs.append('winbind')
            l = f'{m.group(1)}:{m.group(2) or " "}{" ".join(srcs)}'
        lines.append(l)
    write_atomic(NSS, '\n'.join(lines) + '\n')


def nom_cluster(cluster: str) -> str:
    """Nom NetBIOS (et DNS) du compte machine commun d'un cluster : le nom du cluster, 15 caractères au plus."""
    n = re.sub(r'[^A-Z0-9-]', '-', cluster.upper())[:15].strip('-')
    if not WG_RE.match(n):
        raise PlanError(f'nom de cluster {cluster} : nom NetBIOS impossible')
    return n


def _ha_noms(c: dict, nb: str, realm: str) -> list[tuple[str, str]]:
    """(nom DNS, adresse) publiés pour le cluster : le nom du cluster → adresse A ; en actif / actif, nom-b → B."""
    out = [(f'{nb.lower()}.{realm}', c['vip'])]
    if c.get('mode') == 'aa' and c.get('vip_b'):
        out.append((f'{nb.lower()}-b.{realm}', c['vip_b']))
    if c.get('mode') == 'n3':        # 3 nœuds : nom-b → B, nom-c → C
        out += [(f'{nb.lower()}-{x}.{realm}', c['vips'][r]) for x, r in (('b', 'khb'), ('c', 'khc'))]
    return out


def appliquer_odj(blob_b64: str, d: dict, state: DesiredState):
    """Nœud d'un cluster : applique la jonction hors ligne commune (même compte machine), puis winbind / smbd."""
    write_atomic(KRB5, _krb5(d['realm']))
    write_atomic(SMB_CONF, render_smb_conf(state, d))
    os.makedirs(os.path.dirname(ODJ), exist_ok=True)
    write_atomic(ODJ, blob_b64, 0o600)
    tmp = '/run/kstore/ad-odj.bin'
    os.makedirs(os.path.dirname(tmp), exist_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as fh:
        fh.write(base64.b64decode(blob_b64))
    try:
        systemctl('stop', 'winbind.service', check=False)
        run(['net', 'offlinejoin', 'requestodj', f'loadfile={tmp}'], timeout=60)
    finally:
        os.unlink(tmp)
    _nss(True)
    systemctl('enable', 'winbind.service')
    systemctl('restart', 'winbind.service')
    systemctl('restart', 'smbd.service', check=False)
    write_atomic(DIRECTORY, json.dumps(d, indent=1))


def quitter_local(state: DesiredState):
    """Nœud d'un cluster : le porteur a quitté le domaine ; ici, retour en mode local sans toucher à l'AD."""
    local = {'mode': 'local'}
    write_atomic(SMB_CONF, render_smb_conf(state, local))
    write_atomic(DIRECTORY, json.dumps(local))
    if os.path.exists(ODJ):
        os.unlink(ODJ)
    _nss(False)
    systemctl('disable', '--now', 'winbind.service', check=False)
    run(['net', 'cache', 'flush'], check=False)
    systemctl('restart', 'smbd.service', check=False)


def _ad_join_ha(state: DesiredState, realm: str, user: str, password: str, ou: str | None, checks: list,
                wg: str) -> dict:
    """Jonction d'un cluster : compte machine unique au nom du cluster (net offlinejoin provision), appliqué ici
    puis recopié sur le pair avec l'état (kstore/agent/ha.py) ; noms DNS du cluster vers ses adresses flottantes ;
    rotation du mot de passe machine coupée (les deux nœuds partagent le secret)."""
    from . import ha
    c = ha.conf()
    if not ha.porteur():
        raise PlanError('haute disponibilité : joindre le domaine depuis le nœud qui porte la configuration '
                        '(nœud actif ; en actif / actif, celui qui sert A)')
    nb = nom_cluster(c['cluster'])
    d = {'mode': 'ad', 'realm': realm, 'workgroup': wg, 'ou': ou, 'joined_at': int(time.time()), 'netbios': nb,
         'ha': c['cluster'], 'dc': next((x.get('dc') for x in checks if x.get('dc')), None)}
    old = {'smb': read(SMB_CONF), 'krb5': read(KRB5), 'nss': read(NSS), 'dir': read(DIRECTORY)}
    tmp = '/run/kstore/ad-odj.bin'
    os.makedirs(os.path.dirname(tmp), exist_ok=True)
    cree = False
    noms = _ha_noms(c, nb, realm)
    try:
        write_atomic(KRB5, _krb5(realm))
        conf = render_smb_conf(state, d)
        t = '/etc/samba/.smb.conf.kstore-join'
        write_atomic(t, conf)
        run(['testparm', '-s', '--suppress-prompt', t], quiet=True)
        os.replace(t, SMB_CONF)
        argv = ['net', 'offlinejoin', 'provision', f'domain={realm}', f'machine_name={nb}', f'savefile={tmp}',
                '-U', user]
        if ou:
            argv.append(f'machine_account_ou={ou}')
        run(argv, env={'PASSWD': password}, secrets=(password,), timeout=120)
        cree = True
        with open(tmp, 'rb') as fh:
            blob = base64.b64encode(fh.read()).decode()
        os.unlink(tmp)
        fault('ad')
        appliquer_odj(blob, d, state)
        for fqdn, adr in noms:
            court = fqdn.split('.')[0]
            if court != nb.lower():       # nom secondaire (adresse B) : principaux du même compte machine
                for spn in (f'HOST/{fqdn}', f'HOST/{court}', f'cifs/{fqdn}'):
                    run(['net', 'ads', 'setspn', 'add', nb, spn, '-U', user], env={'PASSWD': password},
                        secrets=(password,), timeout=60)
            run(['net', 'ads', 'dns', 'register', fqdn, adr, '--force', '-U', user], env={'PASSWD': password},
                secrets=(password,), timeout=60)
        for _ in range(30):
            if run(['wbinfo', '-t'], check=False, quiet=True).returncode == 0:
                break
            time.sleep(1)
        run(['wbinfo', '-t'])
        log(f'cluster {c["cluster"]} joint à {realm} ({wg}) sous le nom {nb} : '
            + ', '.join(f'{f} → {a}' for f, a in noms))
        return d
    except BaseException:
        log('échec de la jonction du cluster : retour arrière')
        if cree:
            run(['net', 'ads', 'leave', '-U', user], env={'PASSWD': password}, secrets=(password,), check=False)
        if os.path.exists(tmp):
            os.unlink(tmp)
        if os.path.exists(ODJ):
            os.unlink(ODJ)
        for path, k in ((SMB_CONF, 'smb'), (KRB5, 'krb5'), (NSS, 'nss'), (DIRECTORY, 'dir')):
            if old[k] is not None:
                write_atomic(path, old[k])
            elif os.path.exists(path) and k in ('dir', 'krb5'):
                os.unlink(path)
        systemctl('stop', 'winbind.service', check=False)
        systemctl('restart', 'smbd.service', check=False)
        raise


def ad_join(state: DesiredState, realm: str, user: str, password: str, ou: str | None):
    from . import ha
    realm = realm.lower()
    if not REALM_RE.match(realm):
        raise PlanError('domaine invalide')
    if not USER_RE.match(user):
        raise PlanError('compte de jonction invalide')
    if ou and not OU_RE.match(ou):
        raise PlanError('OU invalide')
    checks = ad_checks(realm)
    bad = [c for c in checks if not c['ok']]
    if bad:
        raise PlanError('prérequis non remplis : ' + '; '.join(f"{c['check']} ({c['detail']})" for c in bad))
    wg = next((c.get('workgroup') for c in checks if c.get('workgroup')), None)
    if not wg or not WG_RE.match(wg):
        raise PlanError('nom NetBIOS du domaine introuvable')
    if ha.enabled():
        return _ad_join_ha(state, realm, user, password, ou, checks, wg)
    old = {'smb': read(SMB_CONF), 'krb5': read(KRB5), 'nss': read(NSS), 'dir': read(DIRECTORY)}
    d = {'mode': 'ad', 'realm': realm, 'workgroup': wg, 'ou': ou, 'joined_at': int(time.time()),
         'dc': next((c.get('dc') for c in checks if c.get('dc')), None)}
    joined = False
    try:
        write_atomic(KRB5, _krb5(realm))
        conf = render_smb_conf(state, d)
        tmp = '/etc/samba/.smb.conf.kstore-join'
        write_atomic(tmp, conf)
        run(['testparm', '-s', '--suppress-prompt', tmp], quiet=True)
        os.replace(tmp, SMB_CONF)
        argv = ['net', 'ads', 'join', '-U', user]
        if ou:
            argv.append(f'createcomputer={ou}')
        run(argv, env={'PASSWD': password}, secrets=(password,), timeout=120)
        joined = True
        fault('ad')
        _nss(True)
        systemctl('enable', 'winbind.service')
        systemctl('restart', 'winbind.service')
        systemctl('restart', 'smbd.service', check=False)
        for _ in range(30):
            if run(['wbinfo', '-t'], check=False, quiet=True).returncode == 0:
                break
            time.sleep(1)
        run(['wbinfo', '-t'])
        run(['net', 'ads', 'testjoin'])
        os.makedirs(os.path.dirname(DIRECTORY), exist_ok=True)
        write_atomic(DIRECTORY, json.dumps(d, indent=1))
        log(f'joint à {realm} ({wg})')
        return d
    except BaseException:
        log('échec de la jonction : retour arrière')
        if joined:
            run(['net', 'ads', 'leave', '-U', user], env={'PASSWD': password}, secrets=(password,), check=False)
        for path, k in ((SMB_CONF, 'smb'), (KRB5, 'krb5'), (NSS, 'nss'), (DIRECTORY, 'dir')):
            if old[k] is not None:
                write_atomic(path, old[k])
            elif os.path.exists(path) and k in ('dir', 'krb5'):
                os.unlink(path)
        systemctl('stop', 'winbind.service', check=False)
        systemctl('restart', 'smbd.service', check=False)
        raise


def ad_leave(state: DesiredState, user: str | None, password: str | None):
    from . import ha
    d = json.loads(read(DIRECTORY, '{"mode":"local"}'))
    if d.get('mode') != 'ad':
        raise PlanError('non joint à un domaine')
    if d.get('ha') and ha.enabled() and not ha.porteur():
        raise PlanError('haute disponibilité : quitter le domaine depuis le nœud qui porte la configuration')
    if user:
        if not USER_RE.match(user):
            raise PlanError('compte invalide')
        if d.get('ha') and ha.enabled():
            for fqdn, _ in _ha_noms(ha.conf(), d['netbios'], d['realm']):
                run(['net', 'ads', 'dns', 'unregister', fqdn, '-U', user], env={'PASSWD': password or ''},
                    secrets=(password,) if password else (), check=False, timeout=60)
        run(['net', 'ads', 'leave', '-U', user], env={'PASSWD': password or ''}, secrets=(password,) if password else (),
            timeout=120)
    else:
        log('sortie locale seulement : le compte ordinateur reste dans l\'AD')
    quitter_local(state)


def ad_status() -> dict:
    d = json.loads(read(DIRECTORY, '{"mode":"local"}'))
    if d.get('mode') != 'ad':
        return d
    t = run(['wbinfo', '-t'], check=False, quiet=True)
    j = run(['net', 'ads', 'testjoin'], check=False, quiet=True)
    info = run(['net', 'ads', 'info'], check=False, quiet=True)
    kv = dict((l.split(':', 1)[0].strip(), l.split(':', 1)[1].strip()) for l in info.stdout.splitlines() if ':' in l)
    d.update({'trust_ok': t.returncode == 0, 'trust': (t.stdout or t.stderr).strip()[:200],
              'testjoin_ok': j.returncode == 0, 'ldap_server': kv.get('LDAP server name'),
              'time_offset': kv.get('Server time offset'), 'winbind': unit_props('winbind.service').get('ActiveState')})
    return d


def set_smb_password(name: str, password: str):
    if name not in observe()['users']:
        raise PlanError('utilisateur kstore inconnu')
    run(['smbpasswd', '-a', '-s', name], input=f'{password}\n{password}\n', secrets=(password,))


__all__ = ['observe', 'plan', 'ad_join', 'ad_leave', 'ad_status', 'ad_checks', 'set_smb_password', 'CmdError']
