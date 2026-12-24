"""Agrégation de capacité : un nœud « tête » réunit ses disques et les LUN iSCSI exportées par d'autres kstore
(« membres ») ; voir README, « Agrégation de capacité ».

Membre : rien de propre à ce module. Ses disques forment un groupe LVM, un volume bloc (fs « none ») occupe tout le
groupe, une cible iSCSI le présente à la seule tête (ACL sur l'IQN de la tête, CHAP). Tout passe par l'état désiré
habituel ; seul le jeton membre (adresse, cible, CHAP, taille) est fabriqué ici (jeton_membre). Le volume exporté
est un LV et non le disque brut : LVM ne lit pas l'intérieur des LV (scan_lvs=0, défaut Debian 13), donc le membre ne
voit jamais les PV que la tête pose sur la LUN.

Tête : ce module ouvre les sessions iSCSI (open-iscsi, node.startup=automatic, CHAP) vers les membres et les garde
dans /etc/kstore/agregat.json. Usage « simple » : les LUN deviennent des PV d'un groupe kstore ordinaire (page
Disques) ; capacité = somme ; aucune redondance (un membre perdu rend indisponibles les données qui y sont
logées). Usage « ha » : les LUN complètent le disque local de la ressource DRBD « kha » (kstore/agent/ha.py) ; deux
têtes (chacune avec son ou ses membres) forment un cluster actif / passif : la capacité répliquée = somme d'un
agrégat, l'IP flottante du cluster sert NFS / SMB / iSCSI, la perte d'un membre fait détacher DRBD (on-io-error
detach : le nœud continue par la copie du pair) et le démon kstore-ha bascule vers l'autre tête.
"""
from __future__ import annotations

import base64
import glob
import ipaddress
import json
import os
import re
import secrets
import socket
import time

from .plan import PlanError
from .sysrun import CmdError, log, read, run, write_atomic

CONF = '/etc/kstore/agregat.json'
INITIATEUR = '/etc/iscsi/initiatorname.iscsi'
MARQUE_INITIATEUR = '/etc/kstore/iscsi-initiateur'     # nom posé par kstore (une copie d'OVA en refait un)
PERTES = '/run/kstore/agregat-pertes.json'              # membre → heure de la première perte constatée
IQN = r'^iqn\.\d{4}-\d{2}\.[a-z0-9.-]+(?::[A-Za-z0-9.:_-]{1,200})?$'
NOM = r'^[a-z][a-z0-9-]{0,30}$'
CHAP_USER = r'^[A-Za-z0-9._:-]{1,64}$'
PREFIXE_JETON = 'kagg1.'
PREFIXE_CIBLE = ':agg-'                                  # cibles d'export d'un membre : iqn…:agg-<nom d'hôte>
# usage ha : I/O en échec ~14 s après la perte (2 + 2 s de NOP-Out, puis 10 s) → DRBD détache, le pair sert ;
# usage simple : délai par défaut d'open-iscsi (120 s), un membre qui redémarre vite ne fait qu'une pause
DELAIS = {'ha': {'replacement': 10, 'noop_int': 2, 'noop_to': 2},
          'simple': {'replacement': 120, 'noop_int': 5, 'noop_to': 5}}


# --------------------------------------------------------------------------------------------- configuration
def conf() -> dict | None:
    raw = read(CONF)
    return json.loads(raw) if raw else None


def _save(c: dict | None):
    if c is None or not c.get('members'):
        if os.path.exists(CONF):
            os.unlink(CONF)
        return
    write_atomic(CONF, json.dumps(c, indent=1), 0o600)


def usage() -> str | None:
    c = conf()
    return c['usage'] if c else None


def disques_ha() -> list[str]:
    """LUN des membres à ajouter au disque local de la ressource DRBD « kha » (usage ha)."""
    c = conf()
    if not c or c['usage'] != 'ha':
        return []
    return [m['byid'] for m in c['members']]


# --------------------------------------------------------------------------------------------- jeton membre
def lire_jeton(t: str) -> dict:
    """Jeton fabriqué par un membre : adresse, port, cible, LUN, CHAP, taille. Tout est revalidé ici."""
    t = (t or '').strip()
    if not t.startswith(PREFIXE_JETON):
        raise PlanError('jeton membre illisible (il commence par « kagg1. »)')
    try:
        brut = t[len(PREFIXE_JETON):]
        d = json.loads(base64.urlsafe_b64decode(brut + '=' * (-len(brut) % 4)))
        assert isinstance(d, dict)
    except Exception:
        raise PlanError('jeton membre illisible')
    try:
        out = {'host': str(d['h']), 'address': str(ipaddress.ip_address(str(d['a']))), 'port': int(d['p']),
               'target': str(d['t']), 'lun': int(d['l']), 'chap_user': str(d['u']), 'chap_secret': str(d['s']),
               'size': int(d['z'])}
    except (KeyError, ValueError, TypeError):
        raise PlanError('jeton membre incomplet')
    nom = re.sub(r'[^a-z0-9-]', '-', out['host'].lower())[:31].strip('-')
    if not re.fullmatch(NOM, nom or ''):
        raise PlanError('jeton membre : nom d\'hôte invalide')
    out['name'] = nom
    if not 1 <= out['port'] <= 65535 or not 0 <= out['lun'] <= 255:
        raise PlanError('jeton membre : port ou LUN invalide')
    if not re.fullmatch(IQN, out['target']) or PREFIXE_CIBLE not in out['target']:
        raise PlanError('jeton membre : cible iSCSI invalide')
    if not re.fullmatch(CHAP_USER, out['chap_user']):
        raise PlanError('jeton membre : utilisateur CHAP invalide')
    if not 12 <= len(out['chap_secret']) <= 16 or not re.fullmatch(r'[\x21-\x7e]+', out['chap_secret']):
        raise PlanError('jeton membre : secret CHAP invalide')
    if out['size'] < 2**30:
        raise PlanError('jeton membre : LUN de moins de 1 Gio')
    return out


def fabriquer_jeton(host: str, address: str, port: int, target: str, lun: int, chap_user: str, chap_secret: str,
                    size: int) -> str:
    d = {'h': host, 'a': address, 'p': port, 't': target, 'l': lun, 'u': chap_user, 's': chap_secret, 'z': size}
    return PREFIXE_JETON + base64.urlsafe_b64encode(json.dumps(d, separators=(',', ':')).encode()).decode().rstrip('=')


def jeton_membre(iqn: str, address: str | None = None) -> dict:
    """Membre : jeton de la cible d'export iqn (état appliqué + secret CHAP + taille réelle du volume)."""
    from . import engine
    from .block import secret
    from .storage import volume_device
    st = engine.applied()
    t = next((x for x in st.iscsi_targets if x.iqn == iqn), None)
    if t is None or PREFIXE_CIBLE not in iqn:
        raise PlanError(f'cible d\'export {iqn} absente de l\'état appliqué')
    if t.auth != 'chap' or not t.luns or not t.acls:
        raise PlanError('cible d\'export : CHAP, une LUN et l\'IQN de la tête attendus')
    lun = t.luns[0]
    vol = next(v for v in st.volumes if v.name == lun.volume)
    dev = volume_device(vol)
    if not os.path.exists(dev):
        raise PlanError(f'volume {vol.name} absent ({dev})')
    size = int(run(['blockdev', '--getsize64', dev], quiet=True).stdout.strip())
    portail = address or next((p for p in t.portals if p != '0.0.0.0'), None)
    if not portail:
        raise PlanError('adresse joignable par la tête requise (la cible écoute sur toutes les adresses)')
    portail = str(ipaddress.ip_address(portail))
    return {'jeton': fabriquer_jeton(socket.gethostname(), portail, t.port, t.iqn, lun.lun, t.chap_user,
                                     secret(t.chap_secret), size),
            'size': size, 'address': portail, 'head': t.acls[0].initiator}


# --------------------------------------------------------------------------------------------- initiateur (tête)
def initiateur() -> str | None:
    t = read(INITIATEUR, '') or ''
    m = re.search(r'^InitiatorName=(\S+)', t, re.M)
    return m.group(1) if m else None


def preparer(actor: str = '?') -> dict:
    """Tête : nom d'initiateur iSCSI propre à ce nœud. Un nom non posé par kstore est remplacé (deux copies d'une même
    OVA auraient le même nom et la cible du membre ne saurait pas les distinguer) ; iscsid relancé."""
    if not os.path.exists('/usr/sbin/iscsiadm'):
        raise PlanError('open-iscsi absent (paquet Debian « open-iscsi », dépendance de kstore)')
    actuel, marque = initiateur(), (read(MARQUE_INITIATEUR, '') or '').strip()
    if not actuel or actuel != marque:
        if (conf() or {}).get('members'):
            raise PlanError('nom d\'initiateur changé alors que des membres sont connectés : refusé')
        hote = re.sub(r'[^a-z0-9-]', '-', socket.gethostname().lower())[:40]
        nom = f'iqn.2026-12.lan.kstore:{hote}-{secrets.token_hex(3)}'
        os.makedirs('/etc/iscsi', exist_ok=True)
        write_atomic(INITIATEUR, f'## Généré par kstore (agrégation)\nInitiatorName={nom}\n', 0o600)
        write_atomic(MARQUE_INITIATEUR, nom + '\n', 0o644)
        log(f'agrégation : nom d\'initiateur iSCSI {nom} (par {actor})')
        run(['systemctl', 'restart', 'iscsid.service'], check=False)
        actuel = nom
    run(['systemctl', 'enable', '--now', 'iscsid.socket', 'open-iscsi.service'], check=False, quiet=True)
    return {'initiator': actuel}


def _adm(*args: str, secrets_: tuple = (), check: bool = True, quiet: bool = False):
    return run(['iscsiadm', *args], secrets=secrets_, check=check, quiet=quiet, timeout=120)


def _noeud(m: dict) -> list[str]:
    return ['-m', 'node', '-T', m['target'], '-p', f'{m["address"]}:{m["port"]}']


def _by_path(m: dict) -> str:
    return f'/dev/disk/by-path/ip-{m["address"]}:{m["port"]}-iscsi-{m["target"]}-lun-{m["lun"]}'


def _byid(dev: str) -> str | None:
    from .storage import _byid_map
    return _byid_map().get(os.path.realpath(dev))


def _regler(m: dict, use: str, secret_val: str):
    d = DELAIS[use]
    reglages = [('node.startup', 'automatic'), ('node.session.auth.authmethod', 'CHAP'),
                ('node.session.auth.username', m['chap_user']), ('node.session.auth.password', secret_val),
                ('node.session.timeo.replacement_timeout', str(d['replacement'])),
                ('node.conn[0].timeo.noop_out_interval', str(d['noop_int'])),
                ('node.conn[0].timeo.noop_out_timeout', str(d['noop_to']))]
    for k, v in reglages:
        _adm(*_noeud(m), '-o', 'update', '-n', k, '-v', v, secrets_=(secret_val,))


def membre_ajouter(jeton: str, use: str, actor: str) -> dict:
    """Tête : connexion à la LUN d'un membre (enregistrement open-iscsi, CHAP, ouverture de session, attente du disque,
    contrôle de la taille annoncée). Rien n'est écrit sur la LUN ici : elle devient un PV par l'état désiré (usage
    simple) ou par la création du cluster HA (usage ha). Échec : session fermée, enregistrement retiré."""
    if use not in DELAIS:
        raise PlanError('usage : simple ou ha')
    j = lire_jeton(jeton)
    c = conf() or {'usage': use, 'members': []}
    if c['usage'] != use:
        raise PlanError(f'agrégat existant en usage « {c["usage"]} » : un seul usage par tête')
    from . import ha
    agrandir = use == 'ha' and ha.enabled()     # agrégat déjà en HA : agrandissement à chaud (ha.agrandir_agregat)
    if agrandir and ha.mode() != 'ap':
        raise PlanError('agrégat : haute disponibilité actif / passif seulement')
    if any(m['target'] == j['target'] or m['name'] == j['name'] for m in c['members']):
        raise PlanError(f'membre {j["name"]} déjà dans l\'agrégat')
    init = preparer(actor)['initiator']
    log(f'agrégation : ajout du membre {j["name"]} ({j["address"]}:{j["port"]}, {j["target"]}) par {actor}')
    m = {k: j[k] for k in ('name', 'host', 'address', 'port', 'target', 'lun', 'chap_user', 'size')}
    try:
        _adm(*_noeud(m), '-o', 'new')
        _regler(m, use, j['chap_secret'])
        _adm(*_noeud(m), '--login')
        dev = None
        for _ in range(60):
            if os.path.exists(_by_path(m)):
                run(['udevadm', 'settle', '--timeout=10'], check=False, quiet=True)
                dev = _by_path(m)
                break
            time.sleep(0.5)
        if not dev:
            raise PlanError(f'LUN du membre {j["name"]} non apparue (ACL de la cible : {init} ?)')
        taille = int(run(['blockdev', '--getsize64', dev], quiet=True).stdout.strip())
        if abs(taille - j['size']) > 2**20:
            raise PlanError(f'taille de la LUN {taille} o ≠ {j["size"]} o annoncés par le jeton')
        byid = _byid(dev)
        if not byid:
            raise PlanError('identifiant /dev/disk/by-id de la LUN introuvable')
        sig = run(['blkid', '-p', '-o', 'value', '-s', 'TYPE', dev], check=False, quiet=True).stdout.strip()
        if sig and not (use == 'ha' and sig == 'LVM2_member' and not agrandir):
            raise PlanError(f'la LUN du membre {j["name"]} n\'est pas vide (signature {sig})')
        agr = ha.agrandir_agregat(byid, actor) if agrandir else None
    except Exception:
        _adm(*_noeud(m), '--logout', check=False, quiet=True)
        _adm(*_noeud(m), '-o', 'delete', check=False, quiet=True)
        raise
    m.update(byid=byid, added=int(time.time()))
    c['members'].append(m)
    _save(c)
    return {'member': m, 'status': status(), 'agrandi': agr}


def _pv_de(byid: str) -> str | None:
    """Groupe LVM qui utilise ce disque (None : libre)."""
    dev = os.path.realpath(byid)
    p = run(['pvs', '--noheadings', '-o', 'pv_name,vg_name'], check=False, quiet=True)
    for ligne in p.stdout.splitlines():
        champs = ligne.split()
        if champs and os.path.realpath(champs[0]) == dev:
            return champs[1] if len(champs) > 1 else ''
    return None


def membre_retirer(nom: str, actor: str) -> dict:
    """Tête : retire un membre dont la LUN n'est plus un PV (groupe supprimé ou jamais créé). Pas de pvmove : retirer
    un membre qui porte des données exige de supprimer d'abord le groupe (données perdues), comme un disque local."""
    c = conf()
    m = next((x for x in (c or {}).get('members', []) if x['name'] == nom), None)
    if not m:
        raise PlanError(f'membre {nom} inconnu')
    vg = _pv_de(m['byid']) if os.path.exists(m['byid']) else None
    if vg is not None:
        raise PlanError(f'la LUN du membre {nom} est un PV' + (f' du groupe {vg}' if vg else '') +
                        ' : supprimer d\'abord le groupe (ou le cluster HA)')
    from . import ha
    if ha.enabled() and m['byid'] in (ha.conf() or {}).get('disk_extra', []):
        raise PlanError(f'la LUN du membre {nom} porte le cluster HA : retirer d\'abord la haute disponibilité')
    log(f'agrégation : retrait du membre {nom} par {actor}')
    # configuration d'abord : la surveillance (fil du moteur) ne rouvre plus la session une fois fermée
    c['members'] = [x for x in c['members'] if x['name'] != nom]
    _save(c)
    _adm(*_noeud(m), '--logout', check=False)
    _adm(*_noeud(m), '-o', 'delete', check=False)
    return status()


# --------------------------------------------------------------------------------------------- état
def sessions() -> dict[tuple[str, str], dict]:
    """(cible, adresse:port) → état de la session (iscsiadm -m session -P 1)."""
    p = run(['iscsiadm', '-m', 'session', '-P', '1'], check=False, quiet=True, timeout=20)
    return analyser_sessions(p.stdout if p.returncode == 0 else '')


def analyser_sessions(txt: str) -> dict[tuple[str, str], dict]:
    out: dict[tuple[str, str], dict] = {}
    cible = portail = None
    for ligne in txt.splitlines():
        s = ligne.strip()
        if s.startswith('Target:'):
            cible, portail = s.split()[1], None
        elif s.startswith('Current Portal:') and cible:
            portail = s.split()[2].split(',')[0]
            out[(cible, portail)] = {'state': None, 'internal': None}
        elif s.startswith('iSCSI Session State:') and cible and portail:
            out[(cible, portail)]['state'] = s.split(':', 1)[1].strip()
        elif s.startswith('Internal iscsid Session State:') and cible and portail:
            out[(cible, portail)]['internal'] = s.split(':', 1)[1].strip()
    return out


def etat_membre(sess: dict | None, dev_ok: bool) -> str:
    """ok : session ouverte et disque présent ; perdu : session en échec, absente ou disque disparu."""
    if sess and sess.get('state') == 'LOGGED_IN' and dev_ok:
        return 'ok'
    return 'perdu'


def _pertes(etats: dict[str, str]) -> dict[str, int]:
    """Heure de la première perte constatée de chaque membre perdu (relue à chaque état, oubliée au retour)."""
    try:
        vu = json.loads(read(PERTES, '{}') or '{}')
    except ValueError:
        vu = {}
    maintenant = int(time.time())
    nouveau = {n: vu.get(n, maintenant) for n, e in etats.items() if e == 'perdu'}
    if nouveau != vu:
        os.makedirs(os.path.dirname(PERTES), exist_ok=True)
        write_atomic(PERTES, json.dumps(nouveau), 0o644)
    return nouveau


def membres_ok() -> bool | None:
    """Lecture rapide pour le démon HA : None sans agrégat, sinon tous les membres connectés."""
    c = conf()
    if not c or not c.get('members'):
        return None
    sess = sessions()
    return all(etat_membre(sess.get((m['target'], f'{m["address"]}:{m["port"]}')),
                           os.path.exists(m['byid']) and os.path.realpath(m['byid']) == os.path.realpath(_by_path(m)))
               == 'ok' for m in c['members'])


def _exports_membre() -> list[dict]:
    """Ce nœud comme membre : cibles d'export (…:agg-…) de l'état appliqué et sessions de la tête."""
    from . import block, engine
    st = engine.applied()
    obs = block.iscsi_observe().get('targets', {})
    vols = {v.name: v for v in st.volumes}
    out = []
    for t in st.iscsi_targets:
        if PREFIXE_CIBLE not in t.iqn:
            continue
        o = obs.get(t.iqn, {})
        out.append({'iqn': t.iqn, 'portals': t.portals, 'port': t.port, 'head': [a.initiator for a in t.acls],
                    'volume': t.luns[0].volume if t.luns else None,
                    'vg': vols[t.luns[0].volume].vg if t.luns and t.luns[0].volume in vols else None,
                    'connected': any(a.get('session') for a in (o.get('acls') or {}).values())})
    return out


def status() -> dict:
    c = conf()
    out = {'initiator': initiateur(), 'iscsiadm': os.path.exists('/usr/sbin/iscsiadm'), 'head': None,
           'exports': _exports_membre()}
    if not c:
        return out
    sess = sessions()
    membres, etats = [], {}
    for m in c['members']:
        s = sess.get((m['target'], f'{m["address"]}:{m["port"]}'))
        present = os.path.exists(m['byid']) and os.path.realpath(m['byid']) == os.path.realpath(_by_path(m))
        e = etat_membre(s, present)
        etats[m['name']] = e
        membres.append({k: m[k] for k in ('name', 'host', 'address', 'port', 'target', 'lun', 'size', 'byid', 'added')}
                       | {'state': e, 'session': (s or {}).get('state'), 'session_internal': (s or {}).get('internal'),
                          'device': present, 'vg': _pv_de(m['byid']) if present and e == 'ok' else None})
    pertes = _pertes(etats)
    for m in membres:
        m['lost_since'] = pertes.get(m['name'])
    head = {'usage': c['usage'], 'members': membres, 'remote_size': sum(m['size'] for m in c['members']),
            'lost': sorted(pertes)}
    from . import ha
    hc = ha.conf()
    if c['usage'] == 'ha' and hc:
        local = os.path.realpath(hc['disk'])
        try:
            loc = int(run(['blockdev', '--getsize64', local], quiet=True).stdout.strip())
        except CmdError:
            loc = None
        taille, lv = ha._taille('/dev/drbd/by-res/kha/0'), ha._taille(f'/dev/kha-{hc["cluster"]}/drbd')
        head.update(ha={'cluster': hc['cluster'], 'vip': hc['vip'], 'disk': hc['disk'], 'local_size': loc,
                        'drbd_size': taille, 'copie_size': lv,
                        'drbd': ha.drbd(), 'role': ha.state().get('role'), 'peer_agregat_ok': pair_agregat_ok()})
    out['head'] = head
    return out


def pair_agregat_ok(maintenant: float | None = None) -> bool | None:
    """Membres de l'autre tête, d'après son dernier battement (/run/kstore-ha/pair.json, moins de 15 s) : None si
    inconnu. L'actif le voit avant que DRBD ne détache la copie du pair (il faut une écriture pour ça)."""
    try:
        with open('/run/kstore-ha/pair.json') as f:
            p = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(p, dict) or (maintenant or time.time()) - float(p.get('t') or 0) > 15:
        return None
    v = p.get('agregat_ok')
    return v if isinstance(v, bool) else None


# --------------------------------------------------------------------------------------------- surveillance
SURVEILLANCE = 5     # secondes entre deux contrôles des membres (fil du moteur)


def a_reparer(sess: dict | None, chemin_ok: bool, taille: int | None, attendue: int, byid_ok: bool) -> str | None:
    """Décision pure : « login » (plus de session), « rescan » (session ouverte mais LUN absente, d'une autre taille ou
    sans son identifiant : membre redémarré dont la cible a d'abord présenté une LUN de remplacement de 32 Kio en
    lecture seule, mesuré le 2026-12-23 à 23:10), None (rien à faire, ou session en reprise : iscsid s'en charge)."""
    if not sess or sess.get('state') in (None, 'FREE'):
        return 'login'
    if sess.get('state') != 'LOGGED_IN':
        return None
    if not chemin_ok or taille is None or abs(taille - attendue) > 2**20 or not byid_ok:
        return 'rescan'
    return None


def reparer() -> list[str]:
    """Tête : rouvre une session fermée, relit une LUN revenue mal identifiée ; note l'heure des pertes. Usage
    simple : remonte ensuite les volumes de l'agrégat restés démontés et relance nfs-server."""
    c = conf()
    if not c or not c.get('members'):
        return []
    sess = sessions()
    faits, etats = [], {}
    for m in c['members']:
        s = sess.get((m['target'], f'{m["address"]}:{m["port"]}'))
        chemin = _by_path(m)
        taille = None
        if os.path.exists(chemin):
            p = run(['blockdev', '--getsize64', chemin], check=False, quiet=True)
            taille = int(p.stdout.strip()) if p.returncode == 0 and p.stdout.strip().isdigit() else None
        byid_ok = os.path.exists(m['byid']) and os.path.realpath(m['byid']) == os.path.realpath(chemin)
        quoi = a_reparer(s, os.path.exists(chemin), taille, m['size'], byid_ok)
        if quoi == 'login':
            _adm(*_noeud(m), '--login', check=False, quiet=True)
        elif quoi == 'rescan':
            _adm(*_noeud(m), '--rescan', check=False, quiet=True)
            run(['udevadm', 'settle', '--timeout=10'], check=False, quiet=True)
        if quoi:
            faits.append(f'{m["name"]} : {quoi}')
            print(f'agrégation : membre {m["name"]} : {quoi}', flush=True)
        etats[m['name']] = etat_membre(s, byid_ok and taille is not None and abs(taille - m['size']) <= 2**20)
    _pertes(etats)
    if c['usage'] == 'simple' and faits:
        startup_volumes(c)
        from . import engine        # cibles iSCSI/NVMe des volumes de l'agrégat (absentes si le membre manquait)
        engine.retablir_blocs('agrégation')
    return faits


def surveiller():
    while True:
        time.sleep(SURVEILLANCE)
        try:
            reparer()
        except Exception as e:
            print(f'agrégation : surveillance : {e}', flush=True)


# --------------------------------------------------------------------------------------------- démarrage
def vg_distante(vg: str) -> bool:
    """Groupe LVM dont un PV est une LUN iSCSI (unités de montage en _netdev + nofail, voir storage)."""
    p = run(['pvs', '--noheadings', '-o', 'pv_name', '--select', f'vg_name={vg}'], check=False, quiet=True)
    return any(_iscsi(x.strip()) for x in p.stdout.splitlines() if x.strip())


def _iscsi(dev: str) -> bool:
    nom = os.path.basename(os.path.realpath(dev))
    return '/session' in os.path.realpath(f'/sys/class/block/{nom}/device') if nom.startswith('sd') else False


def startup():
    """Au démarrage du moteur (avant la haute disponibilité) : sessions des membres ouvertes si open-iscsi ne l'a pas
    déjà fait, attente des LUN (45 s au plus, sessions réanalysées), puis groupes activés et volumes montés (usage simple : leurs unités de
    montage sont en nofail, le démarrage ne les attend pas). Usage ha : le groupe local de « kha » est activé ici,
    ha.startup() monte ensuite la ressource DRBD."""
    c = conf()
    if not c or not c.get('members'):
        return
    # Toutes les 5 s, pour chaque LUN absente : nouvelle analyse de la session (--rescan) puis connexion si elle manque.
    # Redémarrage simultané de la tête et des membres (banc lot L, 2026-12-24) : la session vers un membre encore en
    # démarrage s'ouvre avant que sa cible ne publie la LUN ; la session reste ouverte sans disque et rien ne la
    # réanalyse (le groupe restait partiel, le volume jamais monté).
    fin, prochain = time.time() + 45, 0.0
    while time.time() < fin and not all(os.path.exists(_by_path(m)) for m in c['members']):
        if time.time() >= prochain:
            for m in c['members']:
                if not os.path.exists(_by_path(m)):
                    _adm(*_noeud(m), '--rescan', check=False, quiet=True)
                    _adm(*_noeud(m), '--login', check=False, quiet=True)
            prochain = time.time() + 5
        time.sleep(1)
    run(['udevadm', 'settle', '--timeout=15'], check=False, quiet=True)
    manquants = [m['name'] for m in c['members'] if not os.path.exists(_by_path(m))]
    if manquants:
        log(f'agrégation : membre(s) injoignable(s) au démarrage : {", ".join(manquants)}')
    startup_volumes(c)


def startup_volumes(c: dict):
    """Groupes des LUN activés ; usage simple : unités de montage de leurs volumes démarrées, nfs-server relancé."""
    run(['pvscan', '--cache'], check=False, quiet=True)
    vgs = {_pv_de(m['byid']) for m in c['members'] if os.path.exists(m['byid'])} - {None, ''}
    for vg in sorted(vgs):
        run(['vgchange', '-ay', vg], check=False, quiet=True)
    if c['usage'] == 'simple' and vgs:
        for u in glob.glob('/etc/systemd/system/srv-kstore-*.mount'):
            t = read(u, '') or ''
            if any(f'"vg": "{vg}"' in t for vg in vgs):
                # --no-block : un membre absent laisse le périphérique manquant ; attendre son délai bloquerait le
                # démarrage du moteur (arrêté par systemd au bout de 90 s, interface indisponible)
                run(['systemctl', 'start', '--no-block', os.path.basename(u)], check=False)
        if os.path.exists('/etc/exports.d/kstore.exports'):
            run(['systemctl', 'start', 'nfs-server.service'], check=False, quiet=True)
            run(['exportfs', '-ra'], check=False, quiet=True)
