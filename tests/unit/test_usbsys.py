"""kstore sur clé USB (lot F, 1.7.0) : relevé de la couche haute, décision d'enregistrement, construction des
couches gen/<n> (liens physiques, couche démarrée jamais modifiée), base SQLite comparée par copie cohérente,
paramètres noyau, disque système, dernière utilisation des jetons gardée en RAM."""
import os
import sqlite3
import stat

import pytest

from kstore import usbsys


def ecrire(p, texte, mode=0o644):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w') as f:
        f.write(texte)
    os.chmod(p, mode)


@pytest.fixture
def couches(tmp_path):
    conf = tmp_path / 'conf'
    haute = tmp_path / 'upper'
    (conf / 'gen').mkdir(parents=True)
    haute.mkdir()
    return str(conf), str(haute)


def test_cmdline_et_actif(monkeypatch):
    c = usbsys.cmdline('BOOT_IMAGE=/x boot=kstore kstore.slot=b kstore.essai=1 panic=10 quiet')
    assert c['boot'] == 'kstore' and c['kstore.slot'] == 'b' and c['kstore.essai'] == '1'
    monkeypatch.setattr(usbsys, 'read', lambda p, d=None: 'boot=kstore kstore.slot=a quiet' if p == '/proc/cmdline' else d)
    assert usbsys.actif() and usbsys.slot() == 'a' and not usbsys.essai()
    monkeypatch.setattr(usbsys, 'read', lambda p, d=None: 'root=/dev/sda1 ro' if p == '/proc/cmdline' else d)
    assert not usbsys.actif()
    assert usbsys.autre('a') == 'b' and usbsys.autre('b') == 'a'


def test_inclus_exclus():
    assert usbsys.inclus('etc/kstore/ha.json')
    assert usbsys.inclus('var/lib/kstore/kstore.db')
    assert usbsys.inclus('var/lib/samba/private/passdb.tdb')
    assert usbsys.inclus('etc/netplan/90-kstore.yaml') and usbsys.inclus('etc/machine-id')
    assert usbsys.inclus('etc/ssh/ssh_host_ed25519_key')
    for rel in ('var/log/syslog', 'var/cache/apt/pkgcache.bin', 'var/lib/dpkg/status', 'var/lib/systemd/random-seed',
                'var/lib/chrony/chrony.drift', 'var/lib/kstore/kstore.db-wal', 'var/lib/kstore/updates/kstore_1.7.0_all.deb',
                'tmp/x', 'usr/bin/x', 'srv/kstore/vol/fichier', 'etc/issue.d/kstore.issue', 'var/lib/apt/lists/x'):
        assert not usbsys.inclus(rel), rel


def test_releve_ignore_hors_configuration(couches):
    _, haute = couches
    ecrire(f'{haute}/etc/kstore/a.json', '{}')
    ecrire(f'{haute}/var/log/syslog', 'bruit')
    ecrire(f'{haute}/var/lib/dpkg/status', 'x')
    ecrire(f'{haute}/var/lib/kstore-agent/applied.json', '{}')
    ecrire(f'{haute}/usr/lib/x', 'x')
    r = usbsys.releve(haute)
    assert 'etc/kstore/a.json' in r and 'var/lib/kstore-agent/applied.json' in r and 'etc' in r and 'var/lib' in r
    assert 'var' not in r            # ancêtre : parcouru, pas enregistré pour lui-même
    assert not any(k.startswith(('var/log', 'var/lib/dpkg', 'usr')) for k in r)


def test_premier_enregistrement_puis_rien_si_inchange(couches):
    conf, haute = couches
    ecrire(f'{haute}/etc/kstore/a.json', '{"v": 1}', 0o600)
    rel = usbsys.releve(haute)
    ch = usbsys.a_enregistrer(haute, None, rel, None)
    assert 'etc/kstore/a.json' in ch
    n, octets = usbsys.construire_couche(conf, haute, None, rel)
    assert n == 1 and octets == len('{"v": 1}')
    assert open(f'{conf}/courant').read().strip() == '1'
    g = f'{conf}/gen/1/etc/kstore/a.json'
    assert open(g).read() == '{"v": 1}' and stat.S_IMODE(os.stat(g).st_mode) == 0o600
    # même contenu réécrit (mtime différent) : rien à enregistrer par rapport à la couche démarrée
    os.utime(f'{haute}/etc/kstore/a.json', (1, 1))
    assert usbsys.a_enregistrer(haute, f'{conf}/gen/1', usbsys.releve(haute), None) == []


def test_couche_demarree_jamais_modifiee(couches):
    conf, haute = couches
    # couche démarrée 1 : deux fichiers
    ecrire(f'{conf}/gen/1/etc/kstore/a.json', 'ancien')
    ecrire(f'{conf}/gen/1/etc/kstore/b.json', 'inchangé')
    ecrire(f'{conf}/courant', '1\n')
    ino_a = os.stat(f'{conf}/gen/1/etc/kstore/a.json').st_ino
    ino_b = os.stat(f'{conf}/gen/1/etc/kstore/b.json').st_ino
    # session : a.json modifié dans la couche haute
    ecrire(f'{haute}/etc/kstore/a.json', 'nouveau')
    rel = usbsys.releve(haute)
    assert usbsys.a_enregistrer(haute, f'{conf}/gen/1', rel, None) == ['etc/kstore/a.json']
    n, _ = usbsys.construire_couche(conf, haute, 1, rel)
    assert n == 2
    assert open(f'{conf}/gen/1/etc/kstore/a.json').read() == 'ancien'          # couche montée intacte
    assert os.stat(f'{conf}/gen/1/etc/kstore/a.json').st_ino == ino_a
    assert open(f'{conf}/gen/2/etc/kstore/a.json').read() == 'nouveau'
    assert os.stat(f'{conf}/gen/2/etc/kstore/b.json').st_ino == ino_b          # lien physique : rien réécrit
    assert open(f'{conf}/courant').read().strip() == '2'
    # deuxième enregistrement de la session : reconstruit depuis la couche démarrée, la couche 2 est supprimée
    ecrire(f'{haute}/etc/kstore/c.json', 'c')
    rel = usbsys.releve(haute)
    n, _ = usbsys.construire_couche(conf, haute, 1, rel)
    assert n == 3 and sorted(os.listdir(f'{conf}/gen')) == ['1', '3']
    assert open(f'{conf}/gen/3/etc/kstore/a.json').read() == 'nouveau'
    assert open(f'{conf}/gen/3/etc/kstore/c.json').read() == 'c'


def test_fichier_cree_enregistre_puis_supprime(couches):
    conf, haute = couches
    ecrire(f'{haute}/etc/kstore/tmp.json', 'x')
    rel = usbsys.releve(haute)
    usbsys.construire_couche(conf, haute, None, rel)
    deja = rel
    os.unlink(f'{haute}/etc/kstore/tmp.json')     # créé après le démarrage : aucun « whiteout » dans la couche haute
    rel2 = usbsys.releve(haute)
    assert usbsys.a_enregistrer(haute, f'{conf}/gen/1', rel2, deja) == ['etc/kstore/tmp.json']
    n, _ = usbsys.construire_couche(conf, haute, None, rel2)
    assert not os.path.exists(f'{conf}/gen/{n}/etc/kstore/tmp.json')


def test_lien_symbolique(couches):
    conf, haute = couches
    os.makedirs(f'{haute}/etc/systemd/system/multi-user.target.wants')
    os.symlink('/lib/systemd/system/kstore-ha.service', f'{haute}/etc/systemd/system/multi-user.target.wants/kstore-ha.service')
    rel = usbsys.releve(haute)
    n, _ = usbsys.construire_couche(conf, haute, None, rel)
    assert os.readlink(f'{conf}/gen/{n}/etc/systemd/system/multi-user.target.wants/kstore-ha.service') == \
        '/lib/systemd/system/kstore-ha.service'


@pytest.mark.skipif(os.geteuid() != 0, reason='« whiteout » (périphérique 0:0) : root requis')
def test_whiteout_remplace_le_fichier_enregistre(couches):
    conf, haute = couches
    ecrire(f'{conf}/gen/1/etc/kstore/ha.json', '{}')
    os.makedirs(f'{haute}/etc/kstore')
    os.mknod(f'{haute}/etc/kstore/ha.json', stat.S_IFCHR, os.makedev(0, 0))
    rel = usbsys.releve(haute)
    assert rel['etc/kstore/ha.json'][0] == 'w'
    n, _ = usbsys.construire_couche(conf, haute, 1, rel)
    st = os.lstat(f'{conf}/gen/{n}/etc/kstore/ha.json')
    assert stat.S_ISCHR(st.st_mode) and st.st_rdev == 0
    assert open(f'{conf}/gen/1/etc/kstore/ha.json').read() == '{}'


def test_base_sqlite_comparee_par_copie(couches):
    conf, haute = couches
    db = f'{haute}/{usbsys.DB_REL}'
    os.makedirs(os.path.dirname(db))
    c = sqlite3.connect(db, isolation_level=None)
    c.execute('PRAGMA journal_mode=WAL')
    c.execute('CREATE TABLE t(x)')
    c.execute("INSERT INTO t VALUES('a')")
    rel = usbsys.releve(haute)
    assert usbsys.DB_REL in rel and 'var/lib/kstore/kstore.db-wal' not in rel
    n, _ = usbsys.construire_couche(conf, haute, None, rel)
    g = f'{conf}/gen/{n}'
    # copie cohérente : la ligne écrite (encore dans le WAL) est dans la couche
    assert sqlite3.connect(f'{g}/{usbsys.DB_REL}').execute('SELECT x FROM t').fetchall() == [('a',)]
    # base ouverte, lue, non modifiée : identique à la couche
    c.execute('SELECT * FROM t').fetchall()
    assert usbsys.a_enregistrer(haute, g, usbsys.releve(haute), None) == []
    c.execute("INSERT INTO t VALUES('b')")
    assert usbsys.a_enregistrer(haute, g, usbsys.releve(haute), None) == [usbsys.DB_REL]
    c.close()


def test_disque_systeme_cle_usb():
    from kstore.agent import storage
    arbre = [
        {'name': 'sda', 'path': '/dev/sda', 'children': [
            {'name': 'sda1', 'label': 'KSTORE-ESP', 'mountpoints': [None]},
            {'name': 'sda2', 'mountpoints': ['/run/kstore-usb/lower']},
            {'name': 'sda3', 'mountpoints': [None]},
            {'name': 'sda4', 'label': 'kstore-conf', 'mountpoints': ['/run/kstore-usb/conf']}]},
        {'name': 'sdb', 'path': '/dev/sdb', 'children': []},
        {'name': 'sdc', 'path': '/dev/sdc', 'children': [{'name': 'sdc1', 'label': 'KSTORE-ESP', 'mountpoints': [None]}]},
        {'name': 'sdd', 'path': '/dev/sdd', 'model': 'USB DISK MODULE ', 'children': []},   # DOM interne d'un QNAP
    ]
    assert storage._os_disks(arbre) == {'/dev/sda', '/dev/sdc', '/dev/sdd'}


def test_jeton_derniere_utilisation_une_fois_par_heure(monkeypatch):
    from kstore.api import auth
    ecrit = []
    monkeypatch.setattr(auth.db, 'x', lambda sql, args=(): ecrit.append(args))
    auth._derniere_utilisation.clear()
    auth.marquer_utilisation('t1', None, maintenant=1000)          # jamais écrit : écrit
    auth.marquer_utilisation('t1', 1000, maintenant=1500)          # moins d'une heure : RAM seulement
    auth.marquer_utilisation('t1', 1000, maintenant=1000 + 3600)   # une heure : écrit
    assert ecrit == [(1000, 't1'), (4600, 't1')]
    assert auth.derniere_utilisation('t1', 1000) == 4600
    assert auth.derniere_utilisation('t2', 77) == 77


def test_enregistrement_suivant_ne_reecrit_que_le_change(couches):
    conf, haute = couches
    ecrire(f'{haute}/etc/kstore/gros.json', 'x' * 100000)
    ecrire(f'{haute}/etc/kstore/petit.json', 'a')
    n1, o1 = usbsys.construire_couche(conf, haute, None, usbsys.releve(haute))
    assert o1 == 100001
    ino = os.stat(f'{conf}/gen/{n1}/etc/kstore/gros.json').st_ino
    ecrire(f'{haute}/etc/kstore/petit.json', 'b')
    n2, o2 = usbsys.construire_couche(conf, haute, None, usbsys.releve(haute))
    assert o2 == 1                                                        # seul petit.json réécrit
    assert os.stat(f'{conf}/gen/{n2}/etc/kstore/gros.json').st_ino == ino  # repris par lien physique
    assert open(f'{conf}/gen/{n2}/etc/kstore/petit.json').read() == 'b'
    assert sorted(os.listdir(f'{conf}/gen')) == [str(n2)]


def test_fichier_recopie_identique_a_la_couche_demarree_non_reecrit(couches):
    conf, haute = couches
    ecrire(f'{conf}/gen/1/etc/kstore/a.json', 'même')
    ecrire(f'{haute}/etc/kstore/a.json', 'même')       # recopié dans la couche haute (ouvert en écriture), inchangé
    ecrire(f'{haute}/etc/kstore/b.json', 'nouveau')
    ino = os.stat(f'{conf}/gen/1/etc/kstore/a.json').st_ino
    n, octets = usbsys.construire_couche(conf, haute, 1, usbsys.releve(haute))
    assert octets == len('nouveau')
    assert os.stat(f'{conf}/gen/{n}/etc/kstore/a.json').st_ino == ino


def test_repertoire_recopie_depuis_couche_opaque_non_reenregistre(couches, monkeypatch):
    """1.7.1 (lot M) : répertoire opaque dans la couche enregistrée, recopié dans la couche haute (copy-up, sans
    « opaque », avec « origin ») au démarrage : identique ; un répertoire opaque dans la couche haute ne l'est pas."""
    conf, haute = couches
    gen = f'{conf}/gen/3'
    for r in (f'{haute}/etc/issue.d', f'{gen}/etc/issue.d'):
        os.makedirs(r)
        os.chmod(r, 0o755)
    # (« origin » et les autres attributs internes d'overlayfs sont déjà écartés par _xattrs)
    attrs = {f'{haute}/etc/issue.d': (),
             f'{gen}/etc/issue.d': ((usbsys.OPAQUE, b'y'),)}
    vrai = usbsys._xattrs
    monkeypatch.setattr(usbsys, '_xattrs', lambda p: attrs.get(p.rstrip('/'), vrai(p)))
    assert usbsys.identique('etc/issue.d', haute, gen)
    attrs[f'{haute}/etc/issue.d'] = ((usbsys.OPAQUE, b'y'),)
    attrs[f'{gen}/etc/issue.d'] = ()
    assert not usbsys.identique('etc/issue.d', haute, gen)
