"""kstore sur clé USB : image système A/B en lecture seule, racine en RAM, configuration enregistrée sur la clé
seulement quand elle change (README, section « kstore sur clé USB »).

Clé (table MBR, écrite par packaging/build-usb.sh) :
  1  ESP FAT32 « KSTORE-ESP »   GRUB BIOS + EFI, grubenv, noyau et initramfs de chaque emplacement (kstore/a, kstore/b)
  2  emplacement A              squashfs brut (système complet, lecture seule)
  3  emplacement B              squashfs brut
  4  ext4 « kstore-conf »       configuration : couches gen/<n> + fichier « courant » ; montée en lecture seule,
                                remontée en écriture le temps d'un enregistrement

Au démarrage (script initramfs « boot=kstore », packaging/usb/initramfs-kstore), la racine est un overlay :
lowerdir = conf/gen/<courant> : squashfs de l'emplacement démarré, upperdir = tmpfs. Toute écriture va en RAM.

Enregistrement (démon kstore-usb-persist) : la partie « configuration » de la couche haute (etc, var/lib sauf
caches et états volatils, root, home) est comparée à la couche enregistrée. Si elle diffère, une nouvelle couche
gen/<n+1> = couche démarrée + couche haute est construite (fichiers inchangés en liens physiques, fichiers modifiés
écrits puis renommés), « courant » est basculé, puis la partition repasse en lecture seule. La couche démarrée,
montée dans l'overlay, n'est jamais modifiée (les lowerdir d'un overlay monté ne doivent pas changer).

Mise à jour A/B : la nouvelle image est construite sur la machine (overlay temporaire au-dessus de l'image démarrée,
installation dans un chroot, mksquashfs) et écrite dans l'emplacement libre ; GRUB l'essaie une fois (kstore_try).
Si le démarrage d'essai n'atteint pas l'état sain, retour automatique à l'image validée.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import signal
import sqlite3
import stat
import time

from .agent.plan import PlanError
from .agent.sysrun import log, read, run, write_atomic

RUN = '/run/kstore-usb'
LOWER = f'{RUN}/lower'          # squashfs de l'emplacement démarré
CONF = f'{RUN}/conf'            # partition de configuration (lecture seule hors enregistrement)
RW = f'{RUN}/rw'                # tmpfs de l'overlay racine
UPPER = f'{RW}/upper'
ESP = f'{RUN}/esp'              # ESP montée le temps d'une lecture / écriture
BUILD = f'{RUN}/construction'   # construction d'une nouvelle image
VERROU = f'{RUN}/verrou'
CONFIRME = f'{RUN}/confirme'    # démarrage validé (l'enregistrement de la configuration est permis)
DEMANDE = f'{RUN}/enregistrer'  # demande d'enregistrement immédiat (kstore-ctl usb-save)
ETAT = f'{RUN}/etat.json'       # état publié (RAM)
EMPLACEMENTS = f'{RUN}/emplacements.json'
ESSAI = '/var/lib/kstore-agent/usb-essai.json'      # essai d'une nouvelle image en cours / dernier résultat
SELFUPDATE = '/var/lib/kstore-agent/selfupdate.json'
DB_REL = 'var/lib/kstore/kstore.db'
NUM = {'a': 2, 'b': 3}
# compression des images (même réglage à la construction de la clé, packaging/build-usb.sh)
MKSQ = ['-noappend', '-comp', 'zstd', '-Xcompression-level', '15', '-b', '1M', '-no-progress']
SAIN_ATTENTE = 600              # s : délai pour atteindre l'état sain au démarrage d'essai

# Partie de la couche haute qui est enregistrée sur la clé : la configuration, pas les caches, journaux, états
# volatils ni la base des paquets (qui appartient à l'image système, remplacée à chaque mise à jour).
INCLUS = ('etc', 'var/lib', 'root', 'home')
EXCLUS = (
    'etc/issue.d/kstore.issue',          # réécrit à chaque démarrage (adresse IP, code d'enrôlement)
    'etc/.pwd.lock', 'etc/ld.so.cache',
    'var/lib/apt', 'var/lib/dpkg', 'var/lib/dkms', 'var/lib/ucf', 'var/lib/initramfs-tools',
    'var/lib/systemd',                   # random-seed, horodatages des minuteries, catalogue
    'var/lib/chrony',                    # dérive de l'horloge, écrite toutes les heures
    'var/lib/logrotate', 'var/lib/smartmontools', 'var/lib/nfs', 'var/lib/rsyslog', 'var/lib/sudo',
    'var/lib/private', 'var/lib/man-db', 'var/lib/vim', 'var/lib/os-prober', 'var/lib/usbutils',
    'var/lib/kstore/updates',            # paquets téléchargés pour une mise à jour
    'var/lib/kstore/kstore.db-wal', 'var/lib/kstore/kstore.db-shm',   # la base est recopiée par l'API sqlite
    'var/lib/kstore-agent/debs',
    # alertes par e-mail (1.7.0) : état anti-spam réécrit à chaque relevé (60 s) ; perdu au redémarrage (un problème
    # toujours présent est signalé de nouveau), sinon la clé serait réécrite chaque minute
    'var/lib/kstore-agent/alertes/etat.json',
    'var/lib/samba/winbindd_cache.tdb',  # cache de winbind (reconstruit), change souvent une fois joint à AD
    'root/.cache', 'root/.lesshst',
)


class UsbError(PlanError):
    pass


# --------------------------------------------------------------------------------------------- détection
def cmdline(texte: str | None = None) -> dict:
    t = texte if texte is not None else (read('/proc/cmdline', '') or '')
    out = {}
    for x in t.split():
        if '=' in x:
            k, v = x.split('=', 1)
            out[k] = v
    return out


def actif() -> bool:
    c = cmdline()
    return c.get('boot') == 'kstore' and c.get('kstore.slot') in NUM


def slot() -> str:
    return cmdline().get('kstore.slot', '')


def autre(s: str) -> str:
    return 'b' if s == 'a' else 'a'


def essai() -> bool:
    return cmdline().get('kstore.essai') == '1'


def disque() -> str:
    d = (read(f'{RW}/disque', '') or '').strip()
    if not re.fullmatch(r'[a-z0-9]{2,32}', d):
        raise UsbError('disque de la clé inconnu (démarrage hors clé kstore ?)')
    return d


def partition(num: int) -> str:
    d = disque()
    for p in sorted(os.listdir(f'/sys/class/block/{d}')):
        f = f'/sys/class/block/{d}/{p}/partition'
        if os.path.exists(f) and (read(f, '') or '').strip() == str(num):
            return f'/dev/{p}'
    raise UsbError(f'partition {num} absente de /dev/{d}')


def gen_demarree() -> int | None:
    v = (read(f'{RW}/gen-demarree', '') or '').strip()
    return int(v) if v.isdigit() else None


def _monte(point: str) -> bool:
    return os.path.ismount(point)


# --------------------------------------------------------------------------------------------- relevé de la couche
def exclu(rel: str) -> bool:
    for e in EXCLUS:
        if rel == e or rel.startswith(e + '/'):
            return True
    return False


def inclus(rel: str) -> bool:
    return any(rel == i or rel.startswith(i + '/') for i in INCLUS) and not exclu(rel)


def _ancetre(rel: str) -> bool:
    """Répertoire parent d'une zone incluse (var pour var/lib) : recréé, jamais traité comme contenu."""
    return any(i.startswith(rel + '/') for i in INCLUS)


OPAQUE = 'trusted.overlay.opaque'


def _xattrs(chemin: str) -> tuple:
    try:
        noms = os.listxattr(chemin, follow_symlinks=False)
    except OSError:
        return ()
    out = []
    for n in sorted(noms):
        # attributs internes d'overlayfs : seul « opaque » a un sens dans une couche inférieure
        if n.startswith('trusted.overlay.') and n != 'trusted.overlay.opaque':
            continue
        try:
            out.append((n, os.getxattr(chemin, n, follow_symlinks=False)))
        except OSError:
            pass
    return tuple(out)


def _type(st) -> str | None:
    m = st.st_mode
    if stat.S_ISDIR(m):
        return 'd'
    if stat.S_ISREG(m):
        return 'f'
    if stat.S_ISLNK(m):
        return 'l'
    if stat.S_ISCHR(m) and st.st_rdev == 0:
        return 'w'                       # « whiteout » d'overlayfs : fichier supprimé
    return None                          # sockets, tubes, périphériques : jamais enregistrés


def releve(racine: str) -> dict:
    """{chemin relatif: signature} de la partie enregistrable d'une couche (couche haute ou gen/<n>)."""
    out = {}

    def visite(rel_dir: str):
        try:
            it = list(os.scandir(os.path.join(racine, rel_dir) if rel_dir else racine))
        except FileNotFoundError:
            return
        for e in it:
            rel = f'{rel_dir}/{e.name}' if rel_dir else e.name
            if not (inclus(rel) or _ancetre(rel)):
                continue
            st = e.stat(follow_symlinks=False)
            t = _type(st)
            if t is None:
                continue
            if _ancetre(rel) and not inclus(rel):
                if t == 'd':
                    visite(rel)
                continue
            sig = (t, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid,
                   st.st_size if t == 'f' else 0, st.st_mtime_ns if t == 'f' else 0,
                   os.readlink(e.path) if t == 'l' else '', _xattrs(e.path))
            if rel == DB_REL:
                # base SQLite en WAL : la signature suit aussi le journal
                try:
                    w = os.stat(e.path + '-wal')
                    sig = sig + (w.st_size, w.st_mtime_ns)
                except FileNotFoundError:
                    pass
            out[rel] = sig
            if t == 'd':
                visite(rel)
    visite('')
    return out


def _contenu_identique(a: str, b: str) -> bool:
    try:
        if os.path.getsize(a) != os.path.getsize(b):
            return False
        with open(a, 'rb') as fa, open(b, 'rb') as fb:
            while True:
                x, y = fa.read(1 << 20), fb.read(1 << 20)
                if x != y:
                    return False
                if not x:
                    return True
    except OSError:
        return False


def identique(rel: str, haute: str, gen: str | None) -> bool:
    """Entrée de la couche haute déjà enregistrée à l'identique dans la couche gen (contenu et métadonnées)."""
    if gen is None:
        return False
    a, b = os.path.join(haute, rel), os.path.join(gen, rel)
    try:
        sa, sb = os.lstat(a), os.lstat(b)
    except FileNotFoundError:
        return False
    ta, tb = _type(sa), _type(sb)
    if ta != tb or ta is None:
        return False
    if (stat.S_IMODE(sa.st_mode), sa.st_uid, sa.st_gid) != (stat.S_IMODE(sb.st_mode), sb.st_uid, sb.st_gid):
        return False
    xa, xb = _xattrs(a), _xattrs(b)
    if ta == 'd' and OPAQUE not in dict(xa):
        # répertoire de la couche haute recopié depuis la couche enregistrée (copy-up, il fusionne avec elle) : il
        # n'est pas opaque lui-même, l'attribut « opaque » de la couche enregistrée vaut toujours (fusionner le
        # garde). Sans cela, etc/issue.d et var/lib/kstore-agent/alertes étaient réenregistrés à chaque démarrage
        # (constaté le 2026-12-24, 1.7.1, lot M).
        xb = tuple(x for x in xb if x[0] != OPAQUE)
    if xa != xb:
        return False
    if ta == 'l':
        return os.readlink(a) == os.readlink(b)
    if ta == 'f':
        if rel == DB_REL:
            # base ouverte en écriture par l'API (copiée dans la couche haute dès l'ouverture) : comparée par une
            # copie cohérente, deux copies d'un même contenu étant identiques octet pour octet
            tmp = f'{os.path.dirname(haute.rstrip("/"))}/.kstore-db-comparaison'
            try:
                _copie_db(_db_source(haute), tmp)
                return _contenu_identique(tmp, b)
            except sqlite3.Error:
                return False
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
        return _contenu_identique(a, b)
    return True


def a_enregistrer(haute: str, gen: str | None, rel_haute: dict, deja: dict | None) -> list[str]:
    """Chemins qui diffèrent de la couche enregistrée. deja = relevé de la couche haute au dernier enregistrement
    de cette session (None au démarrage : la couche enregistrée est alors exactement celle qui a été démarrée)."""
    if deja is not None and set(deja) - set(rel_haute):
        # fichier créé puis enregistré pendant cette session, supprimé depuis : la couche est à refaire
        return sorted(set(deja) - set(rel_haute))
    out = []
    for rel, sig in rel_haute.items():
        if deja is not None and deja.get(rel) == sig:
            continue
        if not identique(rel, haute, gen):
            out.append(rel)
    return out


# --------------------------------------------------------------------------------------------- construction d'une couche
def _copier_meta(src: str, dst: str, st=None):
    st = st or os.lstat(src)
    if not stat.S_ISLNK(st.st_mode):
        os.chmod(dst, stat.S_IMODE(st.st_mode))
    os.chown(dst, st.st_uid, st.st_gid, follow_symlinks=False)
    for n, v in _xattrs(src):
        try:
            os.setxattr(dst, n, v, follow_symlinks=False)
        except OSError as e:
            log(f'attribut {n} non recopié sur {dst} : {e}')
    if not stat.S_ISLNK(st.st_mode):
        os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))


def _retirer(p: str):
    if os.path.lexists(p):
        if os.path.isdir(p) and not os.path.islink(p):
            shutil.rmtree(p)
        else:
            os.unlink(p)


def cloner(src: str, dst: str):
    """Copie d'une couche : répertoires recréés (métadonnées, attribut opaque), le reste en liens physiques."""
    os.mkdir(dst)
    _copier_meta(src, dst)
    for racine, dossiers, fichiers in os.walk(src):
        rel = os.path.relpath(racine, src)
        cible = dst if rel == '.' else os.path.join(dst, rel)
        for d in dossiers:
            s, c = os.path.join(racine, d), os.path.join(cible, d)
            if os.path.islink(s):
                os.link(s, c, follow_symlinks=False)
                continue
            os.mkdir(c)
            _copier_meta(s, c)
        for f in fichiers:
            os.link(os.path.join(racine, f), os.path.join(cible, f), follow_symlinks=False)
    # horodatages des répertoires après remplissage
    for racine, dossiers, _ in os.walk(src):
        rel = os.path.relpath(racine, src)
        for d in dossiers:
            s = os.path.join(racine, d)
            if not os.path.islink(s):
                st = os.lstat(s)
                os.utime(os.path.join(dst, rel, d) if rel != '.' else os.path.join(dst, d),
                         ns=(st.st_atime_ns, st.st_mtime_ns))


def _db_source(haute: str) -> str:
    """La base est lue par le chemin du système (verrous SQLite posés par l'API sur l'overlay), pas dans la couche
    haute directement."""
    return '/' + DB_REL if os.path.realpath(haute) == os.path.realpath(UPPER) else os.path.join(haute, DB_REL)


def _copie_db(src: str, dst: str):
    """Copie cohérente de la base SQLite (API de sauvegarde) : jamais un fichier pris en cours d'écriture."""
    s = sqlite3.connect(f'file:{src}?mode=ro', uri=True, timeout=30)
    d = sqlite3.connect(dst)
    try:
        s.backup(d)
    finally:
        d.close()
        s.close()
    st = os.lstat(src)
    os.chmod(dst, stat.S_IMODE(st.st_mode))
    os.chown(dst, st.st_uid, st.st_gid)


def fusionner(haute: str, nouvelle: str, rel_haute: dict, precedente: str | None = None) -> int:
    """Applique la partie enregistrable de la couche haute sur la couche « nouvelle » (clone de la couche démarrée).
    precedente : couche du dernier enregistrement de la session (non montée) ; un fichier qui n'a pas changé depuis
    y est repris par lien physique au lieu d'être réécrit. Renvoie le nombre d'octets de fichiers écrits."""
    ecrits = 0
    copie_db = os.path.join(os.path.dirname(os.path.abspath(haute)), '.kstore-db-copie')
    for rel in sorted(rel_haute, key=lambda r: (r.count('/'), r)):
        src, dst = os.path.join(haute, rel), os.path.join(nouvelle, rel)
        parent = os.path.dirname(dst)
        if not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        st = os.lstat(src)
        t = _type(st)
        if t == 'd':
            opaque = any(n == 'trusted.overlay.opaque' for n, _ in _xattrs(src))
            avant = os.lstat(dst) if os.path.lexists(dst) else None
            if avant is not None and (opaque or not stat.S_ISDIR(avant.st_mode)):
                _retirer(dst)
                avant_type = _type(avant)
                avant = None
            else:
                avant_type = None
            if avant is None:
                os.mkdir(dst)
            _copier_meta(src, dst, st)
            # répertoire recréé à la place d'un « whiteout » : opaque, sinon le contenu de l'image réapparaîtrait
            if avant_type == 'w' and not opaque:
                os.setxattr(dst, 'trusted.overlay.opaque', b'y')
            continue
        tmp = os.path.join(parent, f'.kstore-nouveau.{os.path.basename(dst)}')
        _retirer(tmp)
        if t == 'w':
            os.mknod(tmp, stat.S_IFCHR | 0o000, os.makedev(0, 0))
            os.chown(tmp, st.st_uid, st.st_gid)
        elif t == 'l':
            os.symlink(os.readlink(src), tmp)
            os.chown(tmp, st.st_uid, st.st_gid, follow_symlinks=False)
        elif rel == DB_REL:
            # copie cohérente en RAM d'abord : écrite sur la clé seulement si elle diffère de la couche démarrée
            # (déjà présente par lien physique) et du dernier enregistrement
            _copie_db(_db_source(haute), copie_db)
            prec = os.path.join(precedente, rel) if precedente else None
            if os.path.isfile(dst) and not os.path.islink(dst) and _contenu_identique(copie_db, dst):
                os.unlink(copie_db)
                continue
            if prec and os.path.isfile(prec) and _contenu_identique(copie_db, prec):
                os.link(prec, tmp)
            else:
                with open(copie_db, 'rb') as fs, open(tmp, 'wb') as fd:
                    shutil.copyfileobj(fs, fd, 1 << 20)
                    fd.flush()
                    os.fsync(fd.fileno())
                ecrits += os.path.getsize(tmp)
            os.unlink(copie_db)
        elif t == 'f' and identique(rel, haute, nouvelle):
            continue                     # identique à la couche démarrée : son lien physique est déjà là
        elif precedente and t == 'f' and identique(rel, haute, precedente):
            os.link(os.path.join(precedente, rel), tmp)
        else:
            with open(src, 'rb') as fs, open(tmp, 'wb') as fd:
                shutil.copyfileobj(fs, fd, 1 << 20)
                fd.flush()
                os.fsync(fd.fileno())
            ecrits += st.st_size
        if os.stat(tmp, follow_symlinks=False).st_nlink > 1:
            pass                         # lien vers la couche précédente : métadonnées déjà identiques
        elif t in ('f', 'w'):
            _copier_meta(src, tmp, st)
        else:
            for n, v in _xattrs(src):
                try:
                    os.setxattr(tmp, n, v, follow_symlinks=False)
                except OSError:
                    pass
        if os.path.isdir(dst) and not os.path.islink(dst):
            shutil.rmtree(dst)
        os.replace(tmp, dst)
    # mtime des répertoires modifiés par les ajouts
    for rel in sorted((r for r in rel_haute if rel_haute[r][0] == 'd'), key=lambda r: -r.count('/')):
        st = os.lstat(os.path.join(haute, rel))
        os.utime(os.path.join(nouvelle, rel), ns=(st.st_atime_ns, st.st_mtime_ns))
    return ecrits


def _fsync_arbre(racine: str):
    for r, dossiers, _ in os.walk(racine):
        fd = os.open(r, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


# --------------------------------------------------------------------------------------------- enregistrement
class _Verrou:
    def __enter__(self):
        os.makedirs(RUN, exist_ok=True)
        self.f = open(VERROU, 'w')
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def _remonter(mode: str):
    run(['mount', '-o', f'remount,{mode},noatime', CONF], quiet=True)


def _gens(conf: str = CONF) -> list[int]:
    d = f'{conf}/gen'
    if not os.path.isdir(d):
        return []
    return sorted(int(x) for x in os.listdir(d) if x.isdigit())


def gen_courante(conf: str = CONF) -> int | None:
    v = (read(f'{conf}/courant', '') or '').strip()
    return int(v) if v.isdigit() and os.path.isdir(f'{conf}/gen/{v}') else None


def _publier(**kw):
    try:
        e = json.loads(read(ETAT, '{}') or '{}')
    except ValueError:
        e = {}
    e.update(kw)
    write_atomic(ETAT, json.dumps(e, indent=1))


def construire_couche(conf: str, haute: str, demarree: int | None, rel_haute: dict) -> tuple[int, int]:
    """Nouvelle couche gen/<n> = couche démarrée + couche haute, puis « courant » = n. Couches ni démarrée ni
    courante supprimées. Partition supposée montée en écriture. Renvoie (n, octets de fichiers écrits)."""
    os.makedirs(f'{conf}/gen', exist_ok=True)
    n = max(_gens(conf) + [demarree or 0]) + 1
    tmp = f'{conf}/gen/.{n}.en-cours'
    _retirer(tmp)
    if demarree is not None and os.path.isdir(f'{conf}/gen/{demarree}'):
        cloner(f'{conf}/gen/{demarree}', tmp)
    else:
        os.mkdir(tmp, 0o755)
    prec = gen_courante(conf)
    ecrits = fusionner(haute, tmp, rel_haute,
                       f'{conf}/gen/{prec}' if prec is not None and prec != demarree else None)
    _fsync_arbre(tmp)
    os.rename(tmp, f'{conf}/gen/{n}')
    write_atomic(f'{conf}/courant', f'{n}\n')
    fd = os.open(conf, os.O_RDONLY | os.O_DIRECTORY)
    os.fsync(fd)
    os.close(fd)
    for g in _gens(conf):
        if g not in (n, demarree):
            shutil.rmtree(f'{conf}/gen/{g}')
    for x in os.listdir(f'{conf}/gen'):
        if x.startswith('.'):
            _retirer(f'{conf}/gen/{x}')
    return n, ecrits


def _octets_ecrits_cle() -> int | None:
    """Secteurs écrits sur la clé depuis le démarrage (/sys/block/<disque>/stat, champ 7, en secteurs de 512 o)."""
    try:
        return int((read(f'/sys/block/{disque()}/stat', '') or '').split()[6]) * 512
    except (UsbError, IndexError, ValueError):
        return None


def enregistrer(raison: str, rel_haute: dict | None = None, changes: list[str] | None = None) -> dict:
    """Écrit la configuration sur la clé (couche gen/<n+1>). Appelé par le démon et par kstore-ctl usb-save."""
    with _Verrou():
        if rel_haute is None:
            rel_haute = releve(UPPER)
        t0 = time.time()
        _remonter('rw')
        try:
            n, ecrits = construire_couche(CONF, UPPER, gen_demarree(), rel_haute)
            hist = f'{CONF}/enregistrements.json'
            try:
                h = json.loads(read(hist, '[]') or '[]')
            except ValueError:
                h = []
            h = (h + [{'ts': int(t0), 'gen': n, 'raison': raison, 'octets': ecrits,
                       'chemins': (changes or [])[:20]}])[-50:]
            write_atomic(hist, json.dumps(h, ensure_ascii=False))
            os.sync()
        finally:
            _remonter('ro')
        r = {'ts': int(t0), 'gen': n, 'octets': ecrits, 'duree_ms': int((time.time() - t0) * 1000), 'raison': raison,
             'chemins': (changes or [])[:20]}
        _publier(dernier=r, erreur=None)
        print(f'configuration enregistrée sur la clé : couche {n}, {ecrits} o, {r["duree_ms"]} ms, {raison} : '
              f'{", ".join((changes or [])[:10])}', flush=True)
        return r


def persist_daemon(intervalle: float = 10.0):
    """Démon kstore-usb-persist : enregistre la configuration quand elle change (stable depuis un intervalle), sur
    demande (kstore-ctl usb-save) et à l'arrêt. Rien n'est écrit pendant un démarrage d'essai non validé."""
    if not actif():
        print('kstore-usb-persist : pas de démarrage sur clé kstore, rien à faire', flush=True)
        return
    arret = {'v': False}
    signal.signal(signal.SIGTERM, lambda *a: arret.__setitem__('v', True))
    signal.signal(signal.SIGINT, lambda *a: arret.__setitem__('v', True))
    demarree = gen_demarree()
    gen = f'{CONF}/gen/{demarree}' if demarree is not None else None
    deja: dict | None = None             # relevé de la couche haute au dernier enregistrement de cette session
    precedent = None
    _publier(actif=True, demarrage=int(time.time()), gen_demarree=demarree, ecrit_depuis_demarrage=0)
    nb = 0

    def tour(force: bool, raison: str):
        nonlocal deja, precedent, nb
        if not os.path.exists(CONFIRME):
            return                       # démarrage d'essai pas encore validé
        rel = releve(UPPER)
        stable = rel == precedent
        precedent = rel
        if not (stable or force):
            return
        if deja is not None and rel == deja:
            return
        changes = a_enregistrer(UPPER, gen if deja is None else f'{CONF}/gen/{gen_courante()}', rel, deja)
        if not changes:
            deja = rel
            return
        try:
            enregistrer(raison, rel, changes)
            nb += 1
            deja = rel
            _publier(enregistrements_session=nb, ecrit_cle=_octets_ecrits_cle())
        except Exception as e:           # partition pleine, clé retirée… : signalé, nouvel essai au tour suivant
            print(f'échec de l\'enregistrement de la configuration : {e}', flush=True)
            _publier(erreur={'ts': int(time.time()), 'message': str(e)})

    while not arret['v']:
        demande = os.path.exists(DEMANDE)
        tour(demande, 'demande' if demande else 'modification')
        if demande:                      # retirée après le tour : celui qui attend sait que c'est fini
            try:
                os.unlink(DEMANDE)
            except FileNotFoundError:
                pass
        for _ in range(int(intervalle * 4)):
            if arret['v'] or os.path.exists(DEMANDE):
                break
            time.sleep(0.25)
    precedent = None
    tour(True, 'arrêt')


def demander_enregistrement(attendre: float = 30.0) -> dict | None:
    """kstore-ctl usb-save : enregistrement immédiat (par le démon s'il tourne, sinon directement)."""
    avant = (json.loads(read(ETAT, '{}') or '{}').get('dernier') or {}).get('ts', 0)
    if run(['systemctl', 'is-active', '--quiet', 'kstore-usb-persist.service'], check=False, quiet=True).returncode == 0:
        open(DEMANDE, 'w').close()
        t0 = time.time()
        while time.time() - t0 < attendre and os.path.exists(DEMANDE):
            time.sleep(0.25)
        d = json.loads(read(ETAT, '{}') or '{}').get('dernier') or {}
        return d if d.get('ts', 0) >= avant else None
    rel = releve(UPPER)
    demarree = gen_demarree()
    changes = a_enregistrer(UPPER, f'{CONF}/gen/{gen_courante()}' if gen_courante() is not None else None, rel, None)
    if not changes and gen_courante() == demarree:
        return None
    return enregistrer('demande', rel, changes)


# --------------------------------------------------------------------------------------------- ESP / GRUB
class _Esp:
    """ESP montée le temps d'une opération (lecture seule par défaut). Jamais montée en fonctionnement normal."""
    def __init__(self, ecriture: bool = False):
        self.rw = ecriture

    def __enter__(self):
        os.makedirs(ESP, exist_ok=True)
        if _monte(ESP):
            run(['umount', ESP], check=False, quiet=True)
        run(['mount', '-t', 'vfat', '-o', ('rw' if self.rw else 'ro') + ',noatime,umask=0077', partition(1), ESP],
            quiet=True)
        return ESP

    def __exit__(self, *a):
        if self.rw:
            os.sync()
        run(['umount', ESP], check=False, quiet=True)


GRUBENV = 'boot/grub/grubenv'


def grubenv_lire(esp: str) -> dict:
    p = run(['grub-editenv', f'{esp}/{GRUBENV}', 'list'], check=False, quiet=True)
    return dict(l.split('=', 1) for l in p.stdout.splitlines() if '=' in l)


def grubenv_poser(esp: str, **kv):
    run(['grub-editenv', f'{esp}/{GRUBENV}', 'set', *[f'{k}={v}' for k, v in kv.items()]], quiet=True)


def lire_emplacements() -> dict:
    """Versions des deux emplacements et variables GRUB (lues sur l'ESP, publiées en RAM)."""
    with _Esp() as esp:
        env = grubenv_lire(esp)
        out = {'grub': {k: env.get(k, '') for k in ('kstore_slot', 'kstore_try')}, 'emplacements': {}}
        for s in NUM:
            try:
                v = json.loads(read(f'{esp}/kstore/{s}/version.json', '{}') or '{}')
            except ValueError:
                v = {}
            out['emplacements'][s] = v
    write_atomic(EMPLACEMENTS, json.dumps(out, indent=1))
    return out


def etat() -> dict:
    if not actif():
        return {'actif': False}
    try:
        e = json.loads(read(ETAT, '{}') or '{}')
    except ValueError:
        e = {}
    try:
        emp = json.loads(read(EMPLACEMENTS, '') or 'null') or lire_emplacements()
    except (ValueError, UsbError, Exception) as ex:   # ESP illisible : affiché sans bloquer la page
        emp = {'erreur': str(ex)}
    sv = os.statvfs(CONF) if _monte(CONF) else None
    rw = os.statvfs(RW) if _monte(RW) else None
    try:
        essai_f = json.loads(read(ESSAI, '{}') or '{}')
    except ValueError:
        essai_f = {}
    return {'actif': True, 'slot': slot(), 'essai': essai(), 'confirme': os.path.exists(CONFIRME),
            'disque': (read(f'{RW}/disque', '') or '').strip(), **emp,
            'conf': {'taille': sv.f_blocks * sv.f_frsize if sv else None,
                     'libre': sv.f_bavail * sv.f_frsize if sv else None,
                     'gen_demarree': gen_demarree(), 'gen_courante': gen_courante() if sv else None},
            'ram': {'taille': rw.f_blocks * rw.f_frsize if rw else None,
                    'utilise': (rw.f_blocks - rw.f_bfree) * rw.f_frsize if rw else None},
            'ecrit_cle': _octets_ecrits_cle(), 'persist': e, 'dernier_essai': essai_f}


# --------------------------------------------------------------------------------------------- validation du démarrage
def _sain(version: str | None, attente: int) -> bool:
    import ssl
    import urllib.request
    ctx = ssl._create_unverified_context()   # contrôle local de l'API (certificat autosigné)
    t0 = time.time()
    while time.time() - t0 < attente:
        try:
            with urllib.request.urlopen('https://127.0.0.1/api/health', context=ctx, timeout=5) as r:
                h = json.load(r)
            if h.get('agent') == 'ok' and (version is None or h.get('version') == version):
                return True
        except Exception:
            pass
        time.sleep(3)
    return False


def _lire_json(p: str) -> dict:
    try:
        return json.loads(read(p, '{}') or '{}')
    except ValueError:
        return {}


def _maj_selfupdate(**kw):
    st = _lire_json(SELFUPDATE)
    if st.get('mode') == 'usb':
        st.update(kw)
        write_atomic(SELFUPDATE, json.dumps(st))


def bootok():
    """kstore-usb-bootok : valide le démarrage d'essai (kstore_slot = emplacement essayé) ou redémarre (GRUB reprend
    l'image validée). Au démarrage normal, constate un retour arrière et publie l'état des emplacements."""
    if not actif():
        return
    s = slot()
    es = _lire_json(ESSAI)
    if essai():
        attendu = es.get('version') if es.get('slot') == s else None
        print(f'démarrage d\'essai de l\'emplacement {s.upper()} : attente de l\'état sain '
              f'(API {attendu or "?"} + moteur, {SAIN_ATTENTE} s au plus)', flush=True)
        if not _sain(attendu, SAIN_ATTENTE):
            print(f'emplacement {s.upper()} : état sain non atteint, redémarrage sur l\'image validée', flush=True)
            run(['systemctl', 'reboot', '--force'], check=False)
            time.sleep(60)
            return
        with _Esp(ecriture=True) as esp:
            grubenv_poser(esp, kstore_slot=s)
        es.update(etat='reussi', fin=int(time.time()),
                  resultat=f'image {es.get("version") or ""} validée sur l\'emplacement {s.upper()}'.replace('  ', ' '))
        write_atomic(ESSAI, json.dumps(es))
        _maj_selfupdate(state='done', ended=int(time.time()),
                        result=f'kstore {es.get("version")} installé (emplacement {s.upper()}) et contrôlé')
        open(CONFIRME, 'w').close()
        print(f'emplacement {s.upper()} validé (kstore_slot={s})', flush=True)
    else:
        open(CONFIRME, 'w').close()
        if es.get('etat') == 'en_essai' and es.get('slot') and es.get('slot') != s:
            es.update(etat='retour_arriere', fin=int(time.time()),
                      resultat=f'l\'image {es.get("version") or ""} (emplacement {es["slot"].upper()}) n\'a pas '
                               f'démarré correctement : retour automatique sur l\'emplacement {s.upper()}')
            write_atomic(ESSAI, json.dumps(es))
            _maj_selfupdate(state='rolled_back', ended=int(time.time()), result=es['resultat'])
            print(es['resultat'], flush=True)
            # image en échec signalée sur l'ESP : plus proposée pour un retour manuel
            try:
                with _Esp(ecriture=True) as esp:
                    f = f'{esp}/kstore/{es["slot"]}/version.json'
                    v = _lire_json(f)
                    if v:
                        v['echec'] = int(time.time())
                        with open(f, 'w') as h:
                            json.dump(v, h)
            except Exception as e:
                print(f'ESP : échec non signalé ({e})', flush=True)
    try:
        lire_emplacements()
    except Exception as e:
        print(f'ESP illisible : {e}', flush=True)


def echec_essai():
    """Mode d'urgence / de secours pendant un démarrage d'essai : redémarrage immédiat (retour à l'image validée)."""
    if actif() and essai() and not os.path.exists(CONFIRME):
        print('kstore : échec du démarrage d\'essai (mode d\'urgence), redémarrage sur l\'image validée', flush=True)
        run(['systemctl', 'reboot', '--force', '--force'], check=False)


# --------------------------------------------------------------------------------------------- intégration dans l'image
def integrer(racine: str = '/'):
    """Installe dans un système (chroot de construction) les fichiers de la clé USB livrés par le paquet kstore :
    script et hook initramfs, journald en RAM, mode d'urgence pendant un essai, unités activées, fstab vide."""
    src = os.path.join(racine, 'usr/lib/kstore/usb')
    if not os.path.isdir(src):
        raise UsbError(f'{src} absent : paquet kstore sans les fichiers de la clé USB')

    def pose(nom, dst, mode=0o644):
        p = os.path.join(racine, dst.lstrip('/'))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        shutil.copyfile(os.path.join(src, nom), p)
        os.chmod(p, mode)
    pose('initramfs-kstore', '/etc/initramfs-tools/scripts/kstore')
    pose('initramfs-hook', '/etc/initramfs-tools/hooks/kstore-usb', 0o755)
    pose('journald-kstore-usb.conf', '/etc/systemd/journald.conf.d/kstore-usb.conf')
    for u in ('emergency', 'rescue'):
        pose('emergency-kstore-usb.conf', f'/etc/systemd/system/{u}.service.d/kstore-usb.conf')
    with open(os.path.join(racine, 'etc/fstab'), 'w') as f:
        f.write('# kstore sur clé USB : racine en RAM (overlay sur image squashfs), montée par l\'initramfs ; aucun swap.\n')
    run(['systemctl', '--root', racine, 'enable', 'kstore-usb-persist.service', 'kstore-usb-bootok.service',
         'kstore-usb-garde.service'], quiet=True)


# --------------------------------------------------------------------------------------------- nouvelle image (A/B)
def _demonter_construction():
    for m in ('root/dev/pts', 'root/dev', 'root/proc', 'root/sys', 'root', 'verif', 'rw'):
        p = f'{BUILD}/{m}'
        if _monte(p):
            run(['umount', '-l', p], check=False, quiet=True)


def construire_image(cible: str, debs: list[str], apt_paquets: list[str] | None = None, apt_tout: bool = False) -> dict:
    """Construit la nouvelle image dans l'emplacement libre : overlay temporaire au-dessus de l'image démarrée,
    installation (paquet kstore et/ou mises à jour Debian) dans un chroot, initramfs, mksquashfs écrit directement
    sur la partition, contrôle, noyau + initramfs + version sur l'ESP. Ne bascule pas le démarrage."""
    if cible not in NUM or cible == slot():
        raise UsbError('emplacement cible invalide (l\'emplacement démarré ne peut pas être réécrit)')
    dev = partition(NUM[cible])
    monts = (read('/proc/mounts', '') or '').split('\n')
    if any(l.split(' ')[0] == dev for l in monts if l):
        raise UsbError(f'{dev} est monté : refus')
    _demonter_construction()
    shutil.rmtree(BUILD, ignore_errors=True)
    for d in ('rw', 'root', 'verif'):
        os.makedirs(f'{BUILD}/{d}', exist_ok=True)
    R = f'{BUILD}/root'
    t0 = time.time()
    try:
        run(['mount', '-t', 'tmpfs', '-o', 'size=60%,mode=0755', 'tmpfs', f'{BUILD}/rw'], quiet=True)
        os.makedirs(f'{BUILD}/rw/upper')
        os.makedirs(f'{BUILD}/rw/work')
        run(['mount', '-t', 'overlay', '-o', f'lowerdir={LOWER},upperdir={BUILD}/rw/upper,workdir={BUILD}/rw/work,'
             'redirect_dir=off,metacopy=off,index=off,xino=off', 'overlay', R])
        # pas de /sys : rien de l'installation n'en a besoin (initramfs MODULES=most) et son démontage échouait
        # (« target is busy », constaté le 2026-12-23)
        for m in ('dev', 'dev/pts', 'proc'):
            run(['mount', '--bind', f'/{m}', f'{R}/{m}'], quiet=True)
        # résolveur du chroot (l'image pointe vers le stub systemd-resolved, inactif dans le chroot)
        rc = f'{R}/etc/resolv.conf'
        lien = os.readlink(rc) if os.path.islink(rc) else None
        contenu = open(rc, 'rb').read() if lien is None and os.path.isfile(rc) else None
        _retirer(rc)
        shutil.copyfile('/etc/resolv.conf', rc) if os.path.exists('/etc/resolv.conf') else open(rc, 'w').close()
        with open(f'{R}/usr/sbin/policy-rc.d', 'w') as f:
            f.write('#!/bin/sh\nexit 101\n')
        os.chmod(f'{R}/usr/sbin/policy-rc.d', 0o755)
        env = {'DEBIAN_FRONTEND': 'noninteractive'}
        opts = ['-y', '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold']
        ch = ['chroot', R]
        if apt_paquets or apt_tout:
            run(ch + ['apt-get', 'update'], timeout=900, env=env, stream=True)
            if apt_paquets:
                run(ch + ['apt-get', 'install', '--only-upgrade', *opts, *apt_paquets], timeout=3600, env=env, stream=True)
            else:
                run(ch + ['apt-get', 'upgrade', *opts], timeout=3600, env=env, stream=True)
        if debs:
            os.makedirs(f'{R}/var/cache/kstore-maj', exist_ok=True)
            noms = []
            for d in debs:
                shutil.copyfile(d, f'{R}/var/cache/kstore-maj/{os.path.basename(d)}')
                noms.append(f'/var/cache/kstore-maj/{os.path.basename(d)}')
            p = run(ch + ['apt-get', 'install', '--no-install-recommends', *opts, *noms], timeout=3600, env=env,
                    stream=True, check=False)
            if p.returncode != 0:
                # dépendance nouvelle absente de l'image : index apt puis nouvel essai (réseau nécessaire)
                run(ch + ['apt-get', 'update'], timeout=900, env=env, stream=True)
                run(ch + ['apt-get', 'install', '--no-install-recommends', *opts, *noms], timeout=3600, env=env,
                    stream=True)
        run(ch + ['kstore-ctl', 'usb-integrer'], stream=True)
        kver = sorted(os.listdir(f'{R}/lib/modules'), key=lambda v: [int(x) if x.isdigit() else x
                                                                     for x in re.split(r'[.+-]', v)])[-1]
        run(ch + ['update-initramfs', '-u' if os.path.exists(f'{R}/boot/initrd.img-{kver}') else '-c', '-k', kver],
            timeout=1800, stream=True)
        run(ch + ['apt-get', 'clean'], quiet=True)
        for x in ('usr/sbin/policy-rc.d', 'var/cache/kstore-maj'):
            _retirer(f'{R}/{x}')
        _retirer(rc)
        if lien:
            os.symlink(lien, rc)
        elif contenu is not None:
            with open(rc, 'wb') as f:
                f.write(contenu)
        for d in ('var/lib/apt/lists', 'tmp', 'var/tmp'):
            for x in os.listdir(f'{R}/{d}') if os.path.isdir(f'{R}/{d}') else []:
                if x not in ('lock', 'partial', 'auxfiles'):
                    _retirer(f'{R}/{d}/{x}')
        for m in ('dev/pts', 'dev', 'proc'):
            if run(['umount', f'{R}/{m}'], check=False, quiet=True).returncode != 0:
                run(['umount', '-l', f'{R}/{m}'], quiet=True)
        version = re.search(r'__version__ = "([^"]+)"', read(f'{R}/usr/lib/python3/dist-packages/kstore/__init__.py',
                                                             '') or '')
        version = version.group(1) if version else '?'
        log(f'écriture de l\'image {version} dans l\'emplacement {cible.upper()} ({dev})')
        run(['mksquashfs', R, dev, *MKSQ, '-wildcards', '-e', 'proc/*', 'sys/*', 'dev/*', 'run/*', 'tmp/*'],
            timeout=7200, stream=True)
        # contrôle : l'image écrite se monte et porte la version attendue
        run(['mount', '-t', 'squashfs', '-o', 'ro', dev, f'{BUILD}/verif'], quiet=True)
        try:
            lu = re.search(r'__version__ = "([^"]+)"', read(f'{BUILD}/verif/usr/lib/python3/dist-packages/kstore/'
                                                            '__init__.py', '') or '')
            if not lu or lu.group(1) != version:
                raise UsbError('image écrite illisible ou version différente')
            if not os.path.exists(f'{BUILD}/verif/sbin/init') and not os.path.lexists(f'{BUILD}/verif/sbin/init'):
                raise UsbError('image écrite sans /sbin/init')
        finally:
            run(['umount', f'{BUILD}/verif'], check=False, quiet=True)
        taille = int((read(f'/sys/class/block/{os.path.basename(dev)}/size', '0') or '0').strip()) * 512
        info = {'version': version, 'noyau': kver, 'construite': int(time.time()), 'debs': [os.path.basename(d) for d in debs],
                'apt': apt_paquets or ('tout' if apt_tout else None), 'depuis': slot(), 'partition_octets': taille}
        with _Esp(ecriture=True) as esp:
            dd = f'{esp}/kstore/{cible}'
            os.makedirs(dd, exist_ok=True)
            # version retirée d'abord : un emplacement à moitié écrit n'est jamais présenté comme valide
            _retirer(f'{dd}/version.json')
            for src, nom in ((f'{R}/boot/vmlinuz-{kver}', 'vmlinuz'), (f'{R}/boot/initrd.img-{kver}', 'initrd.img')):
                shutil.copyfile(src, f'{dd}/{nom}.tmp')
                os.replace(f'{dd}/{nom}.tmp', f'{dd}/{nom}')
            os.sync()
            with open(f'{dd}/version.json', 'w') as f:
                json.dump(info, f)
        info['duree_s'] = int(time.time() - t0)
        log(f'image {version} prête dans l\'emplacement {cible.upper()} ({info["duree_s"]} s)')
        return info
    finally:
        _demonter_construction()
        shutil.rmtree(BUILD, ignore_errors=True)


def armer_essai(cible: str, version: str, motif: str):
    """Démarrage suivant sur l'emplacement cible, une seule fois (kstore_try). kstore_slot reste l'image démarrée,
    validée : c'est elle que GRUB reprend si l'essai échoue."""
    with _Esp(ecriture=True) as esp:
        grubenv_poser(esp, kstore_slot=slot(), kstore_try=cible)
    write_atomic(ESSAI, json.dumps({'etat': 'en_essai', 'slot': cible, 'depuis': slot(), 'version': version,
                                    'motif': motif, 'debut': int(time.time())}))
    try:
        lire_emplacements()
    except Exception:
        pass


def mise_a_jour_kstore(deb: str):
    """kstore-ctl usb-update : nouvelle image avec le paquet kstore, essai au redémarrage (lancé par systemd-run)."""
    from .agent import sysrun
    sysrun.set_logger(lambda m: print(m, flush=True))
    st = _lire_json(SELFUPDATE)
    cible = autre(slot())
    try:
        # l'image démarrée (saine) redevient la référence avant toute écriture dans l'autre emplacement
        with _Esp(ecriture=True) as esp:
            grubenv_poser(esp, kstore_slot=slot())
        info = construire_image(cible, [deb])
        armer_essai(cible, info['version'], 'kstore')
        st.update(state='essai', slot=cible, result=f'image {info["version"]} écrite dans l\'emplacement {cible.upper()} '
                  f'en {info["duree_s"]} s : redémarrage pour l\'essayer (retour automatique en cas d\'échec)')
        write_atomic(SELFUPDATE, json.dumps(st))
        print(st['result'], flush=True)
        demander_enregistrement()
        run(['systemctl', 'reboot'], check=False)
    except Exception as e:
        st.update(state='failed', ended=int(time.time()), result=f'échec de la construction de l\'image : {e}')
        write_atomic(SELFUPDATE, json.dumps(st))
        print(st['result'], flush=True)
        try:
            demander_enregistrement()
        except Exception:
            pass
        raise SystemExit(1)


def mise_a_jour_debian(paquets: list[str] | None) -> dict:
    """Page Mises à jour (paquets Debian) sur clé USB : nouvelle image dans l'emplacement libre, essai au prochain
    redémarrage (indicateur « redémarrage requis »). Les paquets ne s'installent jamais dans la RAM du système."""
    cible = autre(slot())
    with _Esp(ecriture=True) as esp:
        grubenv_poser(esp, kstore_slot=slot())
    info = construire_image(cible, [], apt_paquets=paquets, apt_tout=not paquets)
    armer_essai(cible, info['version'], 'debian')
    write_atomic('/run/reboot-required', f'*** nouvelle image système dans l\'emplacement {cible.upper()} ***\n')
    write_atomic('/run/reboot-required.pkgs', f'image-kstore-{cible}\n')
    demander_enregistrement()
    return {'slot': cible, **info}


def basculer(vers: str) -> dict:
    """Démarrage suivant (et suivants) sur l'autre emplacement, s'il contient une image : retour manuel à l'image
    précédente. Le redémarrage est demandé à part."""
    if vers not in NUM or vers == slot():
        raise UsbError('emplacement invalide')
    with _Esp(ecriture=True) as esp:
        v = _lire_json(f'{esp}/kstore/{vers}/version.json')
        if not v.get('version') or not os.path.exists(f'{esp}/kstore/{vers}/vmlinuz'):
            raise UsbError(f'aucune image valide dans l\'emplacement {vers.upper()}')
        if v.get('echec'):
            raise UsbError(f'l\'image de l\'emplacement {vers.upper()} n\'a pas démarré correctement : refus')
        grubenv_poser(esp, kstore_slot=slot(), kstore_try=vers)
    write_atomic(ESSAI, json.dumps({'etat': 'en_essai', 'slot': vers, 'depuis': slot(), 'version': v['version'],
                                    'motif': 'manuel', 'debut': int(time.time())}))
    demander_enregistrement()
    lire_emplacements()
    return {'slot': vers, 'version': v['version']}
