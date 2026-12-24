"""Lot D (1.7.0) : corbeille SMB, versions précédentes, S3, réplication, réglages DRBD."""
import base64
import json
import os
import time

import pytest
from pydantic import ValidationError

from kstore.agent import ha, repl, s3, shares
from kstore.agent.plan import PlanError
from kstore.schema import DesiredState

DISK = '/dev/disk/by-id/wwn-0x6000c29c9bd0f6429900589b2fb37db8'
DISK2 = '/dev/disk/by-id/wwn-0x6000c29c9bd0f6429900589b2fb37db9'


def etat(**kw):
    d = {'volume_groups': [{'name': 'vg-data', 'pvs': [DISK], 'thin_pool': {'size_gib': 50}}],
         'zpools': [{'name': 'tank', 'layout': 'stripe', 'disks': [DISK2]}],
         'volumes': [{'name': 'lv', 'vg': 'vg-data', 'thin': True, 'size_gib': 5, 'fs': 'xfs'},
                     {'name': 'zv', 'zpool': 'tank', 'fs': 'zfs'}]}
    d.update(kw)
    return DesiredState.model_validate(d)


# ------------------------------------------------------------------------------------------- corbeille / versions
def test_corbeille_parametres_par_defaut():
    s = etat(smb_shares=[{'name': 'docs', 'volume': 'lv', 'recycle': True}])
    p = dict(shares.share_params(s, s.smb_shares[0]))
    assert 'recycle' in p['vfs objects']
    assert 'recycle:repository' not in p and p['recycle:touch'] == 'yes'      # globales (mode local / AD)
    assert p['root preexec'] == "/usr/libexec/kstore/corbeille-prep '/srv/kstore/lv' '%D' '%U' '%u'"
    assert p['recycle:exclude'] == '*.tmp,~$*,.~lock.*,*.swp'
    assert 'recycle:maxsize' not in p and 'recycle:exclude_dir' not in p


def test_corbeille_exclusions_taille():
    s = etat(smb_shares=[{'name': 'docs', 'volume': 'lv', 'recycle': True, 'recycle_exclude': ['*.iso'],
                          'recycle_exclude_dir': ['tmp'], 'recycle_maxsize_mib': 100, 'recycle_days': 7}])
    p = dict(shares.share_params(s, s.smb_shares[0]))
    assert p['recycle:exclude'] == '*.iso' and p['recycle:exclude_dir'] == 'tmp'
    assert p['recycle:maxsize'] == str(100 << 20)


@pytest.mark.parametrize('motif', ['a b', 'x/y', 'a,b', '"x"', ''])
def test_corbeille_motif_refuse(motif):
    with pytest.raises(ValidationError):
        etat(smb_shares=[{'name': 'docs', 'volume': 'lv', 'recycle': True, 'recycle_exclude': [motif]}])


def test_versions_precedentes_lvm_et_zfs():
    s = etat(smb_shares=[{'name': 'a', 'volume': 'lv', 'shadow_copy': True, 'subpath': 'sous'},
                         {'name': 'b', 'volume': 'zv', 'shadow_copy': True}],
             snapshot_policies=[{'name': 'lv-h', 'volume': 'lv', 'schedule': 'hourly', 'keep': 24},
                                {'name': 'zv-h', 'volume': 'zv', 'schedule': 'hourly', 'keep': 24}])
    pa = dict(shares.share_params(s, s.smb_shares[0]))
    pb = dict(shares.share_params(s, s.smb_shares[1]))
    assert pa['shadow:snapdir'] == '/srv/kstore/.snap/lv' and pa['shadow:format'] == '@GMT-%Y.%m.%d-%H.%M.%S'
    assert pa['shadow:snapsharepath'] == 'sous' and 'shadow:basedir' not in pa
    assert pb['shadow:snapdir'] == '.zfs/snapshot' and pb['shadow:format'] == 'GMT-%Y.%m.%d-%H.%M.%S'
    assert pa['shadow:localtime'] == 'no'


def test_purge_corbeille(tmp_path, monkeypatch):
    racine = tmp_path / 'lv'
    c = racine / '.corbeille' / 'alice' / 'dossier'
    c.mkdir(parents=True)
    vieux, recent = c / 'vieux.txt', c / 'recent.txt'
    vieux.write_bytes(b'x' * 10)
    recent.write_bytes(b'y')
    now = time.time()
    os.utime(vieux, (now - 40 * 86400, now - 40 * 86400))
    s = etat(smb_shares=[{'name': 'docs', 'volume': 'lv', 'recycle': True, 'recycle_days': 30}])
    monkeypatch.setattr(shares, 'share_path', lambda st, sh: str(racine))
    r = shares.recycle_purge(s, now=now)
    assert r['docs']['fichiers'] == 1 and r['docs']['octets'] == 10
    assert not vieux.exists() and recent.exists()


def test_purge_corbeille_jours_zero_garde_tout(tmp_path):
    s = etat(smb_shares=[{'name': 'docs', 'volume': 'lv', 'recycle': True, 'recycle_days': 0}])
    assert shares.recycle_purge(s) == {}


# ------------------------------------------------------------------------------------------- S3
def test_s3_schema_et_coherence():
    s = etat(s3={'buckets': [{'name': 'sauvegardes', 'volume': 'zv'}],
                 'keys': [{'access_key': 'KS' + 'A' * 18, 'name': 'veeam', 'buckets': ['sauvegardes']}]})
    assert s.s3.buckets[0].dossier == 's3/sauvegardes'
    with pytest.raises(ValidationError):
        etat(s3={'buckets': [{'name': 'B', 'volume': 'zv'}]})               # majuscule
    with pytest.raises(ValidationError):
        etat(s3={'buckets': [{'name': 'ab', 'volume': 'zv'}]})              # trop court
    with pytest.raises(ValidationError):
        etat(s3={'buckets': [{'name': 'abc', 'volume': 'inconnu'}]})
    with pytest.raises(ValidationError):
        etat(s3={'buckets': [], 'keys': [{'access_key': 'KS' + 'A' * 18, 'name': 'x', 'buckets': ['absent']}]})
    with pytest.raises(ValidationError):
        etat(s3={'port': 443, 'buckets': []})                                # port réservé
    with pytest.raises(ValidationError):                                    # dossiers imbriqués
        etat(s3={'buckets': [{'name': 'abc', 'volume': 'zv', 'subpath': 'd'},
                             {'name': 'abd', 'volume': 'zv', 'subpath': 'd/e'}]})


def test_s3_rendu_secret_chiffre(monkeypatch, tmp_path):
    from cryptography.fernet import Fernet
    from kstore.s3gw import chiffrer_secret
    m = Fernet.generate_key()
    ak = 'KS' + 'B' * 18
    enc = chiffrer_secret(m, 'secret-de-test-0123456789')
    monkeypatch.setattr(s3, 'read', lambda f, *a: enc if f.endswith(s3.secret_ref(ak)) else None)
    st = etat(s3={'buckets': [{'name': 'abc', 'volume': 'zv'}],
                  'keys': [{'access_key': ak, 'name': 'x', 'buckets': ['*'], 'access': 'ro'}]})
    conf = json.loads(s3.render(st))
    assert conf['port'] == 9000 and conf['buckets']['abc']['path'] == '/srv/kstore/zv/s3/abc'
    k = conf['keys'][ak]
    assert 'secret-de-test' not in json.dumps(conf) and k['access'] == 'ro' and k['buckets'] == ['*']


# ------------------------------------------------------------------------------------------- réplication
def test_replication_schema():
    st = etat(replications=[{'name': 'zv-dist', 'volume': 'zv', 'target': 'hors-site'},
                            {'name': 'lv-dist', 'volume': 'lv', 'target': 'hors-site', 'schedule': 'hourly'}])
    assert st.replications[0].keep == 14
    with pytest.raises(ValidationError):           # même volume, même cible
        etat(replications=[{'name': 'a', 'volume': 'zv', 'target': 't'}, {'name': 'b', 'volume': 'zv', 'target': 't'}])
    with pytest.raises(ValidationError):
        etat(replications=[{'name': 'a', 'volume': 'absent', 'target': 't'}])
    with pytest.raises(ValidationError):           # préfixe réservé aux snapshots de réplication
        etat(snapshot_policies=[{'name': 'krepl-x', 'volume': 'zv', 'schedule': 'daily', 'keep': 3}])
    with pytest.raises(ValidationError):
        etat(repl_recv={'port': 2222})             # ni pool ni volume
    assert etat(repl_recv={'zpool': 'tank'}).repl_recv.port == 2222


def test_replication_volume_lvm_epais_refuse():
    d = {'volume_groups': [{'name': 'vg', 'pvs': [DISK]}],
         'volumes': [{'name': 'ep', 'vg': 'vg', 'size_gib': 5, 'fs': 'xfs'}],
         'replications': [{'name': 'a', 'volume': 'ep', 'target': 't'}]}
    with pytest.raises(ValidationError):
        DesiredState.model_validate(d)


def test_jeton_aller_retour():
    corps = {'v': 1, 'n': 'kstore-repl-01a', 'a': ['198.51.100.49'], 'p': 2222, 'f': 'ab' * 32, 's': 'S' * 32}
    j = 'ksr1.' + base64.urlsafe_b64encode(json.dumps(corps).encode()).decode().rstrip('=')
    d = repl.lire_jeton(j)
    assert d['n'] == 'kstore-repl-01a' and d['a'] == ['198.51.100.49'] and d['p'] == 2222
    for faux in ('', 'ksr2.xx', 'ksr1.' + base64.urlsafe_b64encode(b'{"v":1}').decode()):
        with pytest.raises(PlanError):
            repl.lire_jeton(faux)
    corps['a'] = ['pas-une-ip']
    with pytest.raises(ValueError):
        repl.lire_jeton('ksr1.' + base64.urlsafe_b64encode(json.dumps(corps).encode()).decode())


def test_authorized_keys_commande_forcee(monkeypatch, tmp_path):
    monkeypatch.setattr(repl, 'DIR', str(tmp_path))
    monkeypatch.setattr(repl, 'AUTH', str(tmp_path / 'ak'))
    cle = 'ssh-ed25519 ' + 'A' * 68
    repl._ecrire_auth({'kstore-a': {'key': cle, 'ip': '198.51.100.165', 'since': 0}})
    l = (tmp_path / 'ak').read_text().strip()
    assert l.startswith('restrict,from="198.51.100.165",command="/usr/bin/sudo -n /usr/libexec/kstore/repl-serve kstore-a" ')
    assert cle in l


def test_accepter_jeton_usage_unique(monkeypatch, tmp_path):
    for k, v in {'DIR': tmp_path, 'JETONS': tmp_path / 'j', 'SOURCES': tmp_path / 's', 'AUTH': tmp_path / 'ak',
                 'HOSTKEY': tmp_path / 'hk'}.items():
        monkeypatch.setattr(repl, k, str(v))
    (tmp_path / 'hk.pub').write_text('ssh-ed25519 ' + 'H' * 68 + ' x\n')
    import hashlib
    secret = 'z' * 32
    (tmp_path / 'j').write_text(json.dumps([{'h': hashlib.sha256(secret.encode()).hexdigest(), 'exp': time.time() + 60}]))
    r = repl.accepter(secret, 'kstore-a', 'ssh-ed25519 ' + 'A' * 68, '198.51.100.165')
    assert r['host_key'].startswith('ssh-ed25519 H')
    assert 'kstore-a' in json.loads((tmp_path / 's').read_text())
    with pytest.raises(PlanError):
        repl.accepter(secret, 'kstore-b', 'ssh-ed25519 ' + 'A' * 68, '198.51.100.165')


def test_sshd_dedie():
    c = repl.render_sshd(2222)
    for x in ('Port 2222', 'AllowUsers kstore-repl', 'PasswordAuthentication no', 'PermitTTY no',
              'AllowTcpForwarding no', 'PermitRootLogin no'):
        assert x in c


def test_minuterie_replication():
    st = etat(replications=[{'name': 'zv-dist', 'volume': 'zv', 'target': 't', 'schedule': 'weekly', 'at': '02:30',
                             'weekday': 'Sat'}])
    svc, tim = repl._timer_files(st.replications[0])
    assert 'ExecStart=/usr/sbin/kstore-ctl repl-run zv-dist' in svc
    assert 'OnCalendar=Sat *-*-* 02:30:00' in tim and 'Persistent=true' in tim


def test_replserve_refuse_commandes(monkeypatch):
    from kstore import replserve
    monkeypatch.setattr(repl, 'sources', lambda: {'src': {}})
    monkeypatch.setattr(replserve.engine, 'applied', lambda: etat(repl_recv={'zpool': 'tank'}))
    for cmd in ('rm -rf /', 'zfs-recv ../x full', 'list a;b', 'rsync --server . /etc/', 'rsync --server . zfs/zv/x'):
        monkeypatch.setenv('SSH_ORIGINAL_COMMAND', cmd)
        with pytest.raises(SystemExit):
            replserve.main(['src'])
    monkeypatch.setenv('SSH_ORIGINAL_COMMAND', 'info')
    with pytest.raises(SystemExit):
        replserve.main(['autre'])                  # source non appairée


# ------------------------------------------------------------------------------------------- DRBD
def test_drbd_reglages_valides_et_res():
    d = ha.drbd_defauts()
    assert d['max_buffers'] == 8000 and d['c_fill_target_mib'] == 40
    with pytest.raises(PlanError):
        ha.drbd_valider(dict(d, c_min_rate_mib=3000, c_max_rate_mib=100))
    with pytest.raises(PlanError):
        ha.drbd_valider(dict(d, inconnu=1))
    with pytest.raises(PlanError):
        ha.drbd_valider(dict(d, max_buffers=10))
    net, disk = ha._drbd_opts('net'), ha._drbd_opts('disk')
    assert 'max-buffers 8000;' in net and 'sndbuf-size' not in net
    assert 'c-fill-target 40M;' in disk and 'resync-rate 100M;' in disk
