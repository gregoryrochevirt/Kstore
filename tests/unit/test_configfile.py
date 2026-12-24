"""Fichier de configuration kstore (1.7.0) : format, schéma publié, secrets chiffrés, corpus commun avec kstore-config."""
import base64
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from kstore import configfile as cf

RACINE = Path(__file__).resolve().parents[2]
CORPUS = yaml.safe_load((RACINE / 'tests' / 'config-corpus' / 'corpus.yaml').read_text(encoding='utf-8'))


def _doc(c):
    return dict({'format': 'kstore-config', 'version': 1}, **c['doc'])


@pytest.mark.parametrize('cas', CORPUS, ids=[c['name'] for c in CORPUS])
def test_corpus(cas):
    try:
        cf.load(json.dumps(_doc(cas)))
        ok = True
    except cf.ConfigError:
        ok = False
    assert ok == cas['valid'], cas['name']


def test_exemple_complet():
    cfg = cf.load((RACINE / 'docs' / 'exemples' / 'kstore-config-exemple.yaml').read_text(encoding='utf-8'))
    assert cfg.complete() == []
    assert cfg.network.management.vlan == 10
    # aller-retour YAML sans perte
    assert cf.load(cf.dump_yaml(cfg)) == cfg


def test_incomplet():
    cfg = cf.load('format: kstore-config\nversion: 1\nsystem: {hostname: nas}\n')
    assert cfg.complete() == ['network', 'admin']


def test_yaml_etiquette_refusee():
    with pytest.raises(cf.ConfigError):
        cf.load('format: kstore-config\nversion: 1\nx: !!python/object/apply:os.system ["true"]\n')


def test_secrets_aller_retour():
    s = cf.Secrets(ad_password='Motdepasse1!', chap={'chap-esx': 'abcdefghijkl'}, admin_totp='JBSWY3DPEHPK3PXP')
    enc = cf.encrypt_secrets(s, 'phrase-de-passe-longue')
    assert 'Motdepasse1' not in enc.model_dump_json()
    assert cf.decrypt_secrets(enc, 'phrase-de-passe-longue') == s
    with pytest.raises(cf.ConfigError):
        cf.decrypt_secrets(enc, 'mauvaise-phrase-xx')
    with pytest.raises(cf.ConfigError):
        cf.decrypt_secrets(enc, None)
    with pytest.raises(cf.ConfigError):
        cf.encrypt_secrets(s, 'court')


def test_vecteur_chiffrement():
    """Vecteur fixe partagé avec l'appli Rust (tools/kstore-config/tests/corpus.rs) : même chiffrement des deux côtés."""
    s = cf.Secrets(ad_password='Motdepasse1!')
    enc = cf.encrypt_secrets(s, 'phrase-de-passe-longue', salt=b'\x01' * 16, nonce=b'\x02' * 12)
    v = json.loads((RACINE / 'tests' / 'config-corpus' / 'vecteur-secrets.json').read_text())
    assert enc.model_dump() == v['secrets']
    assert cf.decrypt_secrets(cf.EncryptedSecrets(**v['secrets']), v['passphrase']) == s


def test_management_vers_full():
    m = cf.Management(mode='static', address='10.0.0.2/24', gateway='10.0.0.254', dns=['10.0.0.1'], vlan=12)
    d = cf.management_to_full(m, 'ens192')
    assert d['ethernets'] == [{'name': 'ens192', 'role': 'mgmt', 'dhcp4': False, 'addresses': []}]
    assert d['vlans'][0]['name'] == 'ens192.12' and d['vlans'][0]['addresses'] == ['10.0.0.2/24']
    cf.NetworkFull.model_validate(d)
    d = cf.management_to_full(cf.Management(), 'ens192')
    assert d['ethernets'][0]['dhcp4'] is True


def test_diff():
    assert cf.diff({'a': 1, 'b': {'c': 2}}, {'a': 1, 'b': {'c': 3}, 'd': 4}) == [
        {'path': 'b.c', 'before': 2, 'after': 3}, {'path': 'd', 'before': None, 'after': 4}]


def test_schema_publie_a_jour():
    """docs/kstore-config.schema.json et la copie de l'appli = schéma généré (mêmes définitions et propriétés)."""
    gen = cf.json_schema()
    for p in (RACINE / 'docs' / 'kstore-config.schema.json',
              RACINE / 'tools' / 'kstore-config' / 'schema' / 'kstore-config.schema.json'):
        pub = json.loads(p.read_text(encoding='utf-8'))
        assert set(pub['$defs']) == set(gen['$defs']), p
        for k, d in gen['$defs'].items():
            assert set(pub['$defs'][k].get('properties', {})) == set(d.get('properties', {})), (p, k)
        assert pub['properties'].keys() == gen['properties'].keys()


def test_formats_publies():
    s = cf.json_schema()
    assert s['$defs']['NfsClient']['properties']['host']['format'] == 'kstore-nfs-host'
    assert s['$defs']['RaidArray']['properties']['disks']['items']['pattern'].startswith('^/dev/disk/by-id/')


@pytest.mark.skipif(not shutil.which('kstore-config') and not os.environ.get('KSTORE_CONFIG_BIN'),
                    reason='binaire kstore-config absent (tools/kstore-config/build.sh)')
def test_appli_rust_meme_verdict(tmp_path):
    """L'appli autonome rend le même verdict que kstore sur tout le corpus (et l'exemple)."""
    exe = os.environ.get('KSTORE_CONFIG_BIN') or shutil.which('kstore-config')
    for cas in CORPUS:
        f = tmp_path / f'{cas["name"]}.json'
        f.write_text(json.dumps(_doc(cas)))
        r = subprocess.run([exe, 'validate', str(f)], capture_output=True, text=True)
        assert (r.returncode == 0) == cas['valid'], (cas['name'], r.stdout, r.stderr)


DOUBLES = {'yaml': 'format: kstore-config\nversion: 1\nsystem:\n  ntp: []\n  timezone: UTC\n  ntp: [pool.ntp.org]\n',
           'json': '{"format": "kstore-config", "version": 1, "system": {"timezone": "UTC", "timezone": "Europe/Paris"}}'}


@pytest.mark.parametrize('nature', sorted(DOUBLES))
def test_cle_en_double_refusee(nature, tmp_path):
    """Une clé en double est refusée (PyYAML / json gardaient la dernière sans rien dire) ; l'appli Rust aussi."""
    with pytest.raises(cf.ConfigError, match='double'):
        cf.load(DOUBLES[nature])
    exe = os.environ.get('KSTORE_CONFIG_BIN') or shutil.which('kstore-config')
    if exe:
        f = tmp_path / f'double.{nature}'
        f.write_text(DOUBLES[nature])
        assert subprocess.run([exe, 'validate', str(f)], capture_output=True).returncode == 1


def test_hash_scrypt_compatible():
    from kstore.api import auth
    h = auth.hash_password('motdepasse-exemple')
    cf.Admin(password_hash=h)       # le format des hash de kstore passe la règle du fichier
    salt = base64.b64decode(h.split('$')[4])
    assert len(salt) == 16
