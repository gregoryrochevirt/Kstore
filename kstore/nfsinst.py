"""Serveur NFS propre à une ressource haute disponibilité (actif / actif, 3 nœuds) : une instance du nfsd du noyau
dans son propre espace de noms réseau, avec sa propre identité NFSv4.1 (server owner / server scope).

Pourquoi (bug 8, 2026-12-24) : le nfsd du noyau annonce UNE identité par espace de noms réseau (nom d'hôte, ou
« rpc.nfsd --scope »). Quand les adresses A et B sont sur le même nœud, un client NFS 4.1 / 4.2 qui monte les deux
reçoit le même server_owner et le même server_scope : il en conclut que c'est le même serveur (RFC 8881 § 2.10.5,
« trunking ») et fait passer B par la connexion de A ; quand B repart sur l'autre nœud, il continue d'envoyer B à
l'adresse A. Une identité par ressource exige un nfsd par ressource, donc un espace de noms réseau par ressource
(le nfsd du noyau est « conteneurisé » par espace de noms réseau : threads, exports, état NFSv4, grâce, lockd).

Mise en œuvre (une instance = unité kstore-nfs@<ressource>.service, lancée par le moteur quand ce nœud prend la
ressource et qu'elle porte des exports, arrêtée quand il la rend) :
  - espace de noms réseau « kns-<r> » relié à l'hôte par une paire veth (kn-<r> côté hôte, 169.254.<100+mineur>.1/30 ;
    nfs0 dans l'instance, .2) ;
  - l'adresse de la ressource reste sur l'hôte (iSCSI, NVMe/TCP, SMB inchangés) : les seuls ports NFS (rpcbind 111,
    nfsd 2049, mountd 20048, statd 32765/32766, lockd 32803/32769) de cette adresse sont redirigés (DNAT) vers
    l'instance ; l'adresse source des clients est gardée (les règles d'accès des exports s'appliquent) ; ce que
    l'instance émet elle-même (rappels NLM, sm-notify) sort avec l'adresse de la ressource (SNAT) ;
  - transfert IPv4 activé seulement sur l'interface de stockage et la veth, et filtré : seuls les flux redirigés
    passent ;
  - dans l'instance (espace de noms de montage privé, propagation esclave : les volumes montés ensuite sur l'hôte y
    apparaissent) : /run et /var/lib/nfs propres, /etc/exports, /etc/exports.d, /etc/nfs.conf de la ressource,
    rpcbind, rpc.statd, nfsdcld, rpc.mountd, puis rpc.nfsd avec scope = « kstore-<cluster>-<r> » (la même sur les
    deux nœuds : après une bascule, le client reconnaît le même serveur redémarré) ;
  - pare-feu kstore actif : ses règles du service NFS sont reprises dans l'instance.
État NFSv4 (base nfsdcld) local à l'instance, vidé au démarrage : pas de période de grâce après une bascule
(comme avant, quand l'hôte reprenait les exports) ; les verrous NFS tenus pendant la bascule ne sont pas repris.

Ce module sert aussi au moteur (chemins, rendu des fichiers, commande dans l'instance) : aucune dépendance au
moteur ici (il tourne seul sous systemd).
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time

ETC = '/etc/kstore/nfs'                 # /etc/kstore/nfs/<r>/{instance.json,exports,nfs.conf,fw.nft}
LIB = '/var/lib/kstore-nfs'             # /var/lib/kstore-nfs/<r> : /var/lib/nfs de l'instance
UNITE = 'kstore-nfs@{}.service'
MINEURS = {'kha': 10, 'khb': 11, 'khc': 12}     # kstore.agent.ha.MINORS
PORTS_TCP = (111, 2049, 20048, 32765, 32766, 32803)     # kstore.agent.network.PORTS['nfs']
PORTS_UDP = (111, 2049, 20048, 32765, 32766, 32769)
ARRET = False


def ns(r: str) -> str:
    return f'kns-{r}'


def veth(r: str) -> str:
    return f'kn-{r}'


def adresses(r: str) -> tuple[str, str]:
    """(côté hôte, côté instance) de la veth de la ressource r."""
    b = f'169.254.{100 + MINEURS[r]}'
    return f'{b}.1', f'{b}.2'


def scope(cluster: str, r: str) -> str:
    return f'kstore-{cluster}-{r}'


def render_conf(threads: int, versions: list[str], cluster: str, r: str) -> str:
    """nfs.conf de l'instance : mêmes versions et threads que l'hôte, identité propre (scope), ports fixes."""
    v = set(versions)
    return ('# Généré par kstore — instance NFS de la ressource ' + r + '\n[nfsd]\n'
            f'threads={threads}\nscope={scope(cluster, r)}\n'
            f'vers3={"y" if "3" in v else "n"}\nvers4={"y" if v & {"4.1", "4.2"} else "n"}\nvers4.0=n\n'
            f'vers4.1={"y" if "4.1" in v else "n"}\nvers4.2={"y" if "4.2" in v else "n"}\n'
            '[mountd]\nport=20048\n[statd]\nport=32765\noutgoing-port=32766\n[lockd]\nport=32803\nudp-port=32769\n')


def render_nat(r: str, vip: str, iface: str) -> str:
    """Table nftables de l'hôte pour la ressource r : redirection des ports NFS de son adresse vers l'instance."""
    hote, inst = adresses(r)
    tcp = ', '.join(map(str, PORTS_TCP))
    udp = ', '.join(map(str, PORTS_UDP))
    t = f'kstore-nfs-{r}'
    return '\n'.join([
        f'table ip {t}', f'delete table ip {t}', f'table ip {t} {{',
        '  chain kpre {', '    type nat hook prerouting priority dstnat; policy accept;',
        f'    ip daddr {vip} tcp dport {{ {tcp} }} dnat to {inst}',
        f'    ip daddr {vip} udp dport {{ {udp} }} dnat to {inst}', '  }',
        '  chain kpost {', '    type nat hook postrouting priority srcnat; policy accept;',
        f'    ip saddr {inst} oifname != "{veth(r)}" snat to {vip}', '  }',
        # transfert ouvert sur ces deux interfaces pour l'instance seulement : rien d'autre n'est routé
        '  chain kfwd {', '    type filter hook forward priority filter; policy accept;',
        '    ct status dnat accept', '    ct status snat accept',
        f'    iifname {{ "{iface}", "{veth(r)}" }} drop', '  }', '}']) + '\n'


def render_fw(fw: dict | None, iface: str) -> str:
    """Pare-feu dans l'instance : règles du service NFS du pare-feu kstore (celles qui valent pour l'interface de
    stockage, ou pour toutes les interfaces), sources gardées ; vide si le pare-feu est inactif."""
    if not fw or not fw.get('enabled'):
        return ''
    L = ['table inet kstore', 'delete table inet kstore', 'table inet kstore {', '  chain input {',
         '    type filter hook input priority 0; policy drop;', '    iif lo accept',
         '    ct state established,related accept', '    ct state invalid drop',
         '    meta l4proto { icmp, ipv6-icmp } accept']
    tcp = ', '.join(map(str, PORTS_TCP))
    udp = ', '.join(map(str, PORTS_UDP))
    for regle in fw.get('rules') or []:
        if regle.get('service') != 'nfs' or (regle.get('interfaces') and iface not in regle['interfaces']):
            continue
        v4 = [s for s in regle.get('sources') or [] if ':' not in s]
        v6 = [s for s in regle.get('sources') or [] if ':' in s]
        srcs = ([f'ip saddr {{ {", ".join(v4)} }} '] if v4 else []) + \
            ([f'ip6 saddr {{ {", ".join(v6)} }} '] if v6 else [])
        for s in srcs or ['']:
            L.append(f'    {s}tcp dport {{ {tcp} }} accept')
            L.append(f'    {s}udp dport {{ {udp} }} accept')
    L += ['  }', '}']
    return '\n'.join(L) + '\n'


def _run(argv: list[str], check: bool = True, **kw) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, capture_output=True, text=True, **kw)
    if check and p.returncode:
        raise RuntimeError(f'{" ".join(argv)} : {(p.stderr or p.stdout).strip()}')
    return p


def pid(r: str) -> int:
    """PID du superviseur de l'instance (0 si arrêtée) : ses espaces de noms (montage, réseau) sont ceux de
    l'instance."""
    p = _run(['systemctl', 'show', '-p', 'MainPID', '--value', UNITE.format(r)], check=False)
    try:
        return int((p.stdout or '0').strip() or 0)
    except ValueError:
        return 0


def dans(r: str, argv: list[str], check: bool = True) -> subprocess.CompletedProcess:
    """Commande exécutée dans l'instance (espaces de noms de montage et réseau du superviseur)."""
    n = pid(r)
    if not n:
        raise RuntimeError(f'instance NFS {r} arrêtée')
    return _run(['nsenter', '-t', str(n), '-m', '-n', '--'] + argv, check=check)


def clients(r: str) -> list[str]:
    """Adresses des clients NFSv4 de l'instance (/proc/fs/nfsd/clients vu depuis l'instance)."""
    n = pid(r)
    base = f'/proc/{n}/root/proc/fs/nfsd/clients'
    out = []
    if not n or not os.path.isdir(base):
        return out
    for d in os.listdir(base):
        try:
            with open(f'{base}/{d}/info') as fh:
                for l in fh:
                    if l.startswith('address:'):
                        out.append(l.split(':', 1)[1].strip().strip('"'))
        except OSError:
            pass
    return out


# --------------------------------------------------------------------------------------------- superviseur
def reseau_monter(r: str, c: dict):
    """Espace de noms, veth, adresses, transfert filtré et redirection (idempotent)."""
    n, v = ns(r), veth(r)
    hote, inst = adresses(r)
    if not os.path.exists(f'/run/netns/{n}'):
        _run(['ip', 'netns', 'add', n])
    if not os.path.isdir(f'/sys/class/net/{v}'):
        _run(['ip', 'link', 'add', v, 'type', 'veth', 'peer', 'name', 'nfs0', 'netns', n])
    _run(['ip', 'addr', 'replace', f'{hote}/30', 'dev', v])
    _run(['ip', 'link', 'set', v, 'up'])
    for argv in (['ip', 'link', 'set', 'lo', 'up'], ['ip', 'addr', 'replace', f'{inst}/30', 'dev', 'nfs0'],
                 ['ip', 'link', 'set', 'nfs0', 'up'], ['ip', 'route', 'replace', 'default', 'via', hote]):
        _run(['ip', 'netns', 'exec', n] + argv)
    _run(['sysctl', '-q', '-w', f'net.ipv4.conf.{v}.forwarding=1', f'net.ipv4.conf.{c["iface"]}.forwarding=1'])
    _run(['nft', '-f', '-'], input=render_nat(r, c['vip'], c['iface']))


def reseau_demonter(r: str):
    """Retire redirection, veth et espace de noms ; transfert de l'interface de stockage rendu s'il ne sert plus."""
    c = _conf(r) or {}
    _run(['nft', 'delete', 'table', 'ip', f'kstore-nfs-{r}'], check=False)
    _run(['ip', 'link', 'delete', veth(r)], check=False)
    _run(['ip', 'netns', 'delete', ns(r)], check=False)
    iface = c.get('iface')
    autres = [x for x in MINEURS if x != r and os.path.isdir(f'/sys/class/net/{veth(x)}')]
    if iface and not autres and os.path.isdir(f'/sys/class/net/{iface}'):
        _run(['sysctl', '-q', '-w', f'net.ipv4.conf.{iface}.forwarding=0'], check=False)


def _conf(r: str) -> dict | None:
    try:
        with open(f'{ETC}/{r}/instance.json') as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _mount(*a: str):
    _run(['mount'] + list(a))


def _notifier(msg: str, s: socket.socket | None):
    if s:
        try:
            s.send(msg.encode())
        except OSError:
            pass


def _socket_notify() -> socket.socket | None:
    """Socket de notification systemd ouverte AVANT de remplacer /run (son chemin y vit)."""
    adr = os.environ.get('NOTIFY_SOCKET')
    if not adr:
        return None
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.connect('\0' + adr[1:] if adr.startswith('@') else adr)
    return s


def _attendre(cond, quoi: str, delai: float = 15):
    fin = time.time() + delai
    while not cond():
        if time.time() > fin:
            raise RuntimeError(f'{quoi} : pas prêt après {delai:.0f} s')
        time.sleep(0.1)


def lancer(r: str):
    """Point d'entrée de kstore-nfs@<r>.service (root)."""
    if r not in MINEURS:
        raise SystemExit(f'ressource inconnue : {r}')
    c = _conf(r)
    if not c:
        raise SystemExit(f'{ETC}/{r}/instance.json absent')
    signal.signal(signal.SIGTERM, lambda *_: globals().__setitem__('ARRET', True))
    signal.signal(signal.SIGINT, lambda *_: globals().__setitem__('ARRET', True))
    reseau_monter(r, c)
    notif = _socket_notify()
    lib = f'{LIB}/{r}'
    # état NFS de l'instance vidé : aucune période de grâce à attendre après une prise (voir en-tête)
    shutil.rmtree(lib, ignore_errors=True)
    for d in ('rpc_pipefs', 'nfsdcld', 'sm', 'sm.bak', 'v4recovery', '.journal', '.vide'):
        os.makedirs(f'{lib}/{d}', exist_ok=True)
    try:
        import pwd
        u = pwd.getpwnam('statd')
        for d in ('sm', 'sm.bak'):
            os.chown(f'{lib}/{d}', u.pw_uid, u.pw_gid)
    except KeyError:
        pass
    os.unshare(os.CLONE_NEWNS)
    _mount('--make-rslave', '/')
    fd = os.open(f'/run/netns/{ns(r)}', os.O_RDONLY)
    os.setns(fd, os.CLONE_NEWNET)
    os.close(fd)
    # /run propre (rpcbind.sock, pid de statd…), journal de l'hôte gardé pour les messages des démons (/dev/log)
    if os.path.isdir('/run/systemd/journal'):
        _mount('--bind', '/run/systemd/journal', f'{lib}/.journal')
    _mount('-t', 'tmpfs', '-o', 'mode=0755,nosuid,nodev', 'tmpfs', '/run')
    if os.path.ismount(f'{lib}/.journal'):
        os.makedirs('/run/systemd/journal', exist_ok=True)
        _mount('--move', f'{lib}/.journal', '/run/systemd/journal')
    _mount('--bind', lib, '/var/lib/nfs')
    _mount('-t', 'rpc_pipefs', 'sunrpc', '/var/lib/nfs/rpc_pipefs')
    _mount('-t', 'nfsd', 'nfsd', '/proc/fs/nfsd')
    _mount('--bind', f'{ETC}/{r}/exports', '/etc/exports')
    _mount('--bind', f'{lib}/.vide', '/etc/exports.d')
    _mount('--bind', f'{ETC}/{r}/nfs.conf', '/etc/nfs.conf')
    if os.path.isdir('/etc/nfs.conf.d'):
        _mount('-t', 'tmpfs', '-o', 'mode=0755', 'tmpfs', '/etc/nfs.conf.d')
    fw = f'{ETC}/{r}/fw.nft'
    if os.path.getsize(fw) if os.path.exists(fw) else 0:
        _run(['nft', '-f', fw])
    enfants: dict[str, subprocess.Popen] = {}

    def demarrer(nom, argv):
        enfants[nom] = subprocess.Popen(argv)

    try:
        demarrer('rpcbind', ['rpcbind', '-f', '-w'])
        _attendre(lambda: os.path.exists('/run/rpcbind.sock'), 'rpcbind')
        demarrer('statd', ['rpc.statd', '-F'])
        demarrer('nfsdcld', ['nfsdcld', '-F'])
        _run(['exportfs', '-ra'])
        demarrer('mountd', ['rpc.mountd', '-F'])
        _attendre(lambda: _run(['rpcinfo', '-T', 'tcp', '127.0.0.1', 'mountd'], check=False).returncode == 0,
                  'rpc.mountd')
        _run(['rpc.nfsd'])
        print(f'instance NFS {r} prête : scope {scope(c["cluster"], r)}, adresse {c["vip"]}, '
              f'threads {open("/proc/fs/nfsd/threads").read().strip()}', flush=True)
        _notifier(f'READY=1\nMAINPID={os.getpid()}', notif)
        while not globals()['ARRET']:
            for nom, p in enfants.items():
                if p.poll() is not None:
                    raise RuntimeError(f'{nom} arrêté (code {p.returncode})')
            time.sleep(0.5)
        _notifier('STOPPING=1', notif)
        code = 0
    except Exception as e:
        print(f'instance NFS {r} : {e}', file=sys.stderr, flush=True)
        code = 1
    # arrêt : threads nfsd arrêtés et exports retirés AVANT le démontage des volumes par le moteur
    _run(['rpc.nfsd', '0'], check=False)
    _run(['exportfs', '-au'], check=False)
    _run(['exportfs', '-f'], check=False)
    for nom in ('mountd', 'nfsdcld', 'statd', 'rpcbind'):
        p = enfants.get(nom)
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
    print(f'instance NFS {r} arrêtée', flush=True)
    sys.exit(code)


def main(argv: list[str]):
    if len(argv) != 2 or argv[0] not in ('lancer', 'reseau-demonter') or argv[1] not in MINEURS:
        raise SystemExit('usage : python3 -m kstore.nfsinst lancer|reseau-demonter kha|khb|khc')
    if argv[0] == 'lancer':
        lancer(argv[1])
    else:
        reseau_demonter(argv[1])


if __name__ == '__main__':
    main(sys.argv[1:])
