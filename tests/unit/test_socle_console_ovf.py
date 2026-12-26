"""Socle commun des appliances (1.7.5) : libellés OVF français + traduction anglaise (ovf:msgid, <Strings>), compte
console kstore-ops (opération console.account), sudo de kstore-ops limité à kstore-ctl, bannière de la console avec
l'empreinte du certificat."""
import datetime as dt
import hashlib
import inspect
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

from kstore import cli, firstconfig
from kstore.agent import server, system
from kstore.agent.plan import PlanError

RACINE = os.path.join(os.path.dirname(__file__), '..', '..')
DATA = os.path.join(os.path.dirname(__file__), 'data')
OVF_NS = 'http://schemas.dmtf.org/ovf/envelope/1'
N = {'ovf': OVF_NS}
MSGID = f'{{{OVF_NS}}}msgid'
XML_LANG = '{http://www.w3.org/XML/1998/namespace}lang'


def _lire(*chemin) -> str:
    with open(os.path.join(RACINE, *chemin), encoding='utf-8') as f:
        return f.read()


# =================================================================================== propriétés OVF FR/EN (§ 1.2-1.3)
@pytest.fixture(scope='module')
def vsphere():
    pytest.importorskip('pyVmomi')
    sys.path.insert(0, os.path.join(RACINE, 'tools'))
    try:
        import vsphere as v
    finally:
        sys.path.pop(0)
    return v


@pytest.fixture(scope='module')
def ovf_175(vsphere):
    """Descripteur exporté par le vCenter pour la 1.7.4 (propriétés triées par catégorie, libellés « FR / EN »),
    retouché par l'ovf_neutre de la 1.7.5."""
    with open(os.path.join(DATA, 'ovf-exporte-1.7.4.ovf'), encoding='utf-8') as f:
        brut = f.read()
    return brut, vsphere.ovf_neutre(brut, 'test_kstore-ova-174', 'kstore-1.7.4')


def test_ordre_et_categories_de_la_norme(vsphere):
    cles = [p[0] for p in vsphere.PROPS_OVF]
    assert cles == ['kstore.hostname', 'kstore.ntp', 'kstore.ip', 'kstore.gateway', 'kstore.dns', 'kstore.domain',
                    'kstore.admin_user', 'kstore.admin_password', 'kstore.admin_totp',
                    'kstore.config', 'kstore.config_url', 'kstore.passphrase']
    cats = [(p[6], p[9]) for p in vsphere.PROPS_OVF]
    assert cats == [('Système', 'System')] * 2 + [('Réseau', 'Network')] * 4 + \
        [('Compte administrateur', 'Administrator account')] * 3 + [('Fichier de configuration', 'Configuration file')] * 3
    for p in vsphere.PROPS_OVF:      # textes d'une seule langue : plus de « FR / EN » dans une chaîne
        assert ' / ' not in p[4].replace('IPv4 / préfixe', '') and ' / ' not in p[7].replace('IPv4 address / prefix', '')
        assert ' / ' not in p[5] and ' / ' not in p[8]


def test_firstconfig_lit_les_memes_cles(vsphere):
    cles = {p[0] for p in vsphere.PROPS_OVF}
    assert {f'kstore.{k}' for k in firstconfig.OVF_SIMPLES} | {'kstore.config', 'kstore.config_url',
                                                                'kstore.passphrase'} == cles


def test_ovf_neutre_xml_bien_forme_et_traduit(ovf_175):
    _, t = ovf_175
    racine = ET.fromstring(t.encode('utf-8'))
    assert racine.get(XML_LANG) == 'fr-FR'
    ps = racine.find('ovf:VirtualSystem/ovf:ProductSection', N)
    elements = [e for e in ps if e.tag.split('}')[1] in ('Category', 'Property')]
    ids, textes = [], []
    for e in elements:
        for x in ([e] if e.tag.endswith('Category') else [e.find('ovf:Label', N), e.find('ovf:Description', N)]):
            assert x is not None and x.get(MSGID), ET.tostring(e)
            ids.append(x.get(MSGID))
            textes.append(x.text)
    assert len(ids) == len(set(ids)) == 4 + 12 * 2
    chaines = racine.findall('ovf:Strings', N)
    assert len(chaines) == 1 and chaines[0].get(XML_LANG) == 'en-US'
    assert racine[-1] is chaines[0]                                      # en fin d'enveloppe
    en = {m.get(MSGID): m.text for m in chaines[0].findall('ovf:Msg', N)}
    assert set(en) == set(ids) and all(en.values())
    assert en['cat.0'] == 'System' and en['kstore.admin_totp.label'] == 'Enable two-factor authentication (TOTP)'
    for x in textes + list(en.values()):                                 # aucun libellé bilingue restant
        assert not re.search(r'[a-zé)] / [A-Z]', x), x
    ordre = [e.get(f'{{{OVF_NS}}}key') for e in elements if e.tag.endswith('Property')]
    assert ordre[:2] == ['kstore.hostname', 'kstore.ntp'] and ordre[-1] == 'kstore.passphrase'
    cats = [e.text for e in elements if e.tag.endswith('Category')]
    assert cats == ['Système', 'Réseau', 'Compte administrateur', 'Fichier de configuration']


def test_ovf_neutre_types_et_qualificatifs(ovf_175):
    racine = ET.fromstring(ovf_175[1].encode('utf-8'))
    p = {e.get(f'{{{OVF_NS}}}key'): e for e in racine.iter(f'{{{OVF_NS}}}Property')}
    a = lambda k, n: p[k].get(f'{{{OVF_NS}}}{n}')   # noqa: E731
    assert a('kstore.admin_totp', 'type') == 'boolean' and a('kstore.admin_totp', 'value') == 'false'
    assert a('kstore.admin_password', 'password') == 'true' and a('kstore.admin_password', 'type') == 'string'
    assert a('kstore.admin_password', 'qualifiers') == 'MaxLen(200)'      # vide admis : code d'enrôlement
    assert a('kstore.passphrase', 'password') == 'true'
    assert a('kstore.admin_user', 'value') == 'kstore-admin'
    assert a('kstore.hostname', 'qualifiers') == 'MaxLen(15)'             # écart gardé : nom NetBIOS
    assert '15' in p['kstore.hostname'].find('ovf:Description', N).text


def test_ovf_neutre_garde_le_reste_et_idempotent(vsphere, ovf_175):
    brut, t = ovf_175
    hors_ps = lambda s: re.sub(r'<ProductSection.*?</ProductSection>|\s*<Strings.*?</Strings>|xml:lang="fr-FR" ', '', s,  # noqa: E731
                               flags=re.S)
    assert hors_ps(t) == hors_ps(brut)
    assert vsphere.ovf_neutre(t, 'test_kstore-ova-174', 'kstore-1.7.4') == t
    assert '<Info>Information about the installed software</Info>' in t and '<Product>kstore</Product>' in t


def test_ovf_neutre_garde_une_propriete_inconnue(vsphere, ovf_175):
    brut = ovf_175[0].replace('      <Category>Système / System</Category>',
                              '      <Property ovf:key="autre.cle" ovf:type="string" ovf:userConfigurable="true">\n'
                              '        <Label>Autre</Label>\n      </Property>\n'
                              '      <Category>Système / System</Category>')
    t = vsphere.ovf_neutre(brut, 'test_kstore-ova-174', 'kstore-1.7.4')
    ET.fromstring(t.encode('utf-8'))
    assert t.count('ovf:key="autre.cle"') == 1 and t.index('autre.cle') < t.index('<Category ovf:msgid="cat.0">')


def test_ovf_neutre_sans_product_section(vsphere):
    with pytest.raises(ValueError):
        vsphere.product_section_traduite('<Envelope><VirtualSystem/></Envelope>')


def test_mf_calcule_sur_le_descripteur_final(vsphere):
    src = inspect.getsource(vsphere.cmd_export_ova)
    ecrit, mf = src.index('f.write(ovf_neutre('), src.index("mf = os.path.join(a.out, f'{base}.mf')")
    assert ecrit < mf and "for nom in [f'{base}.ovf'] + " in src[mf:]


def test_vapp_libelles_francais_seuls(vsphere, monkeypatch):
    """Options vApp déclarées avant l'export : texte français (traduit ensuite par ovf_neutre)."""
    infos = []

    class VM:
        class config:
            vAppConfig = None

        def ReconfigVM_Task(self, spec):
            infos.extend(s.info for s in spec.vAppConfig.property)
    monkeypatch.setattr(vsphere, 'wait', lambda t, q: None)
    assert vsphere.vapp_kstore(None, VM()) == 12
    i = {x.id: x for x in infos}
    assert i['kstore.hostname'].label == 'Nom d\'hôte' and i['kstore.hostname'].category == 'Système'
    assert i['kstore.admin_password'].type == 'password' and i['kstore.admin_totp'].defaultValue == 'False'
    assert all(' / ' not in x.category for x in infos)


# ================================================================================= compte console (console.account)
@pytest.fixture
def moteur(monkeypatch):
    import pwd as _pwd
    appels, bannieres = [], []

    def run(argv, input=None, check=True, quiet=False, secrets=(), **k):
        appels.append((argv, input, secrets))
        return subprocess.CompletedProcess(argv, 0, '', '')
    monkeypatch.setattr(system, 'run', run)
    monkeypatch.setattr(cli, 'banniere', lambda: bannieres.append(1))
    p = _pwd.struct_passwd(('kstore-ops', 'x', 1001, 1001, '', '/home/kstore-ops', '/bin/bash'))
    monkeypatch.setattr(_pwd, 'getpwnam', lambda n: p)
    return appels, bannieres


def test_console_account_mot_de_passe(moteur):
    appels, bannieres = moteur
    r = system.console_account('mot-de-passe-console-12')
    assert r['ok'] is True and r['console'] is True and 'kstore-ops' in r['detail']
    assert (['chpasswd'], 'kstore-ops:mot-de-passe-console-12\n', ('mot-de-passe-console-12',)) in appels
    assert ['usermod', '-U', 'kstore-ops'] in [a[0] for a in appels]
    assert bannieres == [1]


def test_console_account_sans_mot_de_passe_reecrit_la_banniere(moteur):
    appels, bannieres = moteur
    r = system.console_account(None)
    assert r == {'ok': True, 'console': False, 'detail': r['detail']} and appels == [] and bannieres == [1]


def test_console_account_compte_absent(moteur, monkeypatch):
    import pwd as _pwd
    appels, bannieres = moteur

    def absent(n):
        raise KeyError(n)
    monkeypatch.setattr(_pwd, 'getpwnam', absent)
    r = system.console_account('mot-de-passe-console-12')
    assert r['ok'] is True and r['console'] is False and 'absent' in r['detail']
    assert appels == [] and bannieres == [1]


@pytest.mark.parametrize('pw', ['court', 'a' * 129, 'mot-de-passe:avec-deux-points', 'mot-de-passe\nsur-deux-lignes'])
def test_console_account_refuse(moteur, pw):
    appels, bannieres = moteur
    with pytest.raises(PlanError):
        system.console_account(pw)
    assert appels == [] and bannieres == []


def test_operation_console_account_declaree(moteur):
    mut, fn = server.OPS['console.account']
    assert mut is True
    assert fn({'password': 'mot-de-passe-console-12', '_actor': 't'})['console'] is True
    assert fn({'_actor': 't'})['console'] is False
    with pytest.raises(PlanError):
        fn({'password': '', '_actor': 't'})
    with pytest.raises(PlanError):
        fn({'password': 'x' * 129, '_actor': 't'})


# ======================================================================================= sudo de kstore-ops (§ 3.2)
def test_sudoers_kstore_ops_livre():
    t = _lire('packaging', 'debian', 'files', 'sudoers-kstore-ops')
    regles = [l for l in t.splitlines() if l.strip() and not l.startswith('#')]
    # avec mot de passe (pas de NOPASSWD), sous-commandes de secours seulement (call, self-update = root de fait)
    assert regles == ['kstore-ops ALL=(root) /usr/sbin/kstore-ctl reset-admin, /usr/sbin/kstore-ctl enroll-code, '
                      '/usr/sbin/kstore-ctl enroll-code --new']
    if shutil.which('visudo') or os.path.exists('/usr/sbin/visudo'):
        v = shutil.which('visudo') or '/usr/sbin/visudo'
        p = subprocess.run([v, '-cf', os.path.join(RACINE, 'packaging', 'debian', 'files', 'sudoers-kstore-ops')],
                           capture_output=True, text=True)
        assert p.returncode == 0, p.stdout + p.stderr
    deb = _lire('packaging', 'build-deb.sh')
    assert 'install -m 0440 "$ICI/debian/files/sudoers-kstore-ops" "$P/etc/sudoers.d/kstore-ops"' in deb
    assert re.search(r'conffiles.*', deb) and '/etc/sudoers.d/kstore-ops > "$P/DEBIAN/conffiles"' in deb


def test_postinst_ne_retire_jamais_le_groupe_sudo():
    t = _lire('packaging', 'debian', 'postinst')
    assert 'chmod 0440 /etc/sudoers.d/kstore-ops' in t
    code = '\n'.join(l for l in t.splitlines() if not l.strip().startswith('#'))
    assert not re.search(r'gpasswd|deluser|usermod[^\n]*-G|kstore-ops sudo', code)


def test_installations_neuves_sans_cle_hors_du_groupe_sudo():
    post = _lire('iso', 'kstore-postinstall.sh')
    assert 'if [ ! -s "$D/authorized_keys" ]; then gpasswd -d kstore-ops sudo || true; fi' in post
    # dans la branche du profil kstore (le contrôleur AD de test garde son sudo), après l'installation du paquet
    assert post.index('apt-get install -y linux-headers-amd64 zfs-dkms zfsutils-linux "$D"/kstore_*.deb') \
        < post.index('gpasswd -d kstore-ops sudo') < post.index('\nelse\n')
    for f in ('build-usb.sh', 'build-raspi.sh'):
        t = _lire('packaging', f)
        assert 'useradd -m -s /bin/bash -G sudo' not in t
        assert 'useradd -m -s /bin/bash kstore-ops' in t
        assert 'if [ -s "$D/authorized_keys" ]; then usermod -aG sudo kstore-ops; else gpasswd -d kstore-ops sudo' in t


def test_seal_retire_kstore_ops_du_groupe_sudo():
    src = inspect.getsource(cli.seal)
    assert "['gpasswd', '-d', 'kstore-ops', 'sudo']" in src


# ================================================================================= bannière : empreinte du certificat
def _certificat(tmp_path) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'kstore-test')])
    maintenant = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
         .serial_number(1).not_valid_before(maintenant).not_valid_after(maintenant + dt.timedelta(days=1))
         .sign(k, hashes.SHA256()))
    pem = c.public_bytes(serialization.Encoding.PEM).decode()
    f = tmp_path / 'cert.pem'
    f.write_text(pem + pem)          # chaîne : seul le premier certificat compte
    attendu = ':'.join(f'{b:02X}' for b in hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).digest())
    return str(f), attendu


def test_empreinte_du_certificat(tmp_path):
    f, attendu = _certificat(tmp_path)
    e = cli.empreinte_cert(f)
    assert e == attendu and re.fullmatch(r'([0-9A-F]{2}:){31}[0-9A-F]{2}', e)
    assert e == system.empreinte_pem(open(f).read())                     # même format que l'interface et la HA
    assert cli.empreinte_cert(str(tmp_path / 'absent.pem')) is None
    (tmp_path / 'vide.pem').write_text('pas un certificat')
    assert cli.empreinte_cert(str(tmp_path / 'vide.pem')) is None


def test_banniere_avec_empreinte():
    t = cli.issue_texte(['198.51.100.20'], None, None, ['kstore-admin'], 'AA:BB:CC')
    lignes = t.splitlines()
    i = lignes.index('    https://198.51.100.20/')
    assert lignes[i + 1] == 'Empreinte du certificat / certificate fingerprint : AA:BB:CC'
    assert 'Empreinte' not in cli.issue_texte(['198.51.100.20'], 'AAAA-BBBB-CCCC-DDDD')


def test_issue_ecrit_et_recharge_agetty(tmp_path, monkeypatch):
    f, attendu = _certificat(tmp_path)
    monkeypatch.setattr(cli, 'ISSUE', str(tmp_path / 'issue.d' / 'kstore.issue'))
    monkeypatch.setattr(cli, 'TLS_CERT', f)
    monkeypatch.setattr(cli, '_comptes', lambda: ['kstore-admin'])
    appels = []

    def run(argv, **k):
        appels.append(argv)
        return subprocess.CompletedProcess(argv, 0, '198.51.100.20 fe80::1\n' if argv[0] == 'hostname' else '', '')
    monkeypatch.setattr(cli.subprocess, 'run', run)
    cli._issue(None)
    t = (tmp_path / 'issue.d' / 'kstore.issue').read_text(encoding='utf-8')
    assert f'Empreinte du certificat / certificate fingerprint : {attendu}' in t
    assert 'Compte administrateur / Administrator account : kstore-admin' in t and 'Enrolment code' not in t
    assert ['agetty', '--reload'] in appels


def test_banniere_sans_code_une_fois_le_compte_cree(monkeypatch):
    vu = []
    monkeypatch.setattr(cli, 'enroll_code', lambda force=False: None)     # compte admin existant
    monkeypatch.setattr(cli, '_pending_admin', lambda: None)
    monkeypatch.setattr(cli, '_issue', lambda code, pending=None: vu.append((code, pending)))
    assert cli.banniere() is None and vu == [(None, None)]


# ============================================================================ accès SSH de maintenance : champ sudo
def test_ssh_info_sudo(monkeypatch, tmp_path):
    import grp as _grp
    import pwd as _pwd
    p = _pwd.struct_passwd(('kstore-ops', 'x', 1001, 1001, '', str(tmp_path), '/bin/bash'))
    monkeypatch.setattr(_pwd, 'getpwnam', lambda n: p)
    monkeypatch.setattr(system, 'run', lambda argv, **k: subprocess.CompletedProcess(argv, 0, 'kstore-ops L\n', ''))
    monkeypatch.setattr(system, 'unit_props', lambda u: {'ActiveState': 'inactive'})
    membres = []
    monkeypatch.setattr(_grp, 'getgrnam', lambda n: _grp.struct_group(('sudo', 'x', 27, membres)))
    assert system.ssh_access_info()['sudo'] == 'kstore-ctl'
    membres.append('kstore-ops')
    assert system.ssh_access_info()['sudo'] == 'complet'

    def sans_groupe(n):
        raise KeyError(n)
    monkeypatch.setattr(_grp, 'getgrnam', sans_groupe)
    assert system.ssh_access_info()['sudo'] == 'kstore-ctl'
