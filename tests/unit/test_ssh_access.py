"""Accès SSH de maintenance (1.5.1) : clé publique validée, compte kstore-ops ouvert puis refermé ; groupe sudo le
temps de l'accès (1.7.5 : hors maintenance, sudo limité à kstore-ctl)."""
import pwd as _pwd
import subprocess

import pytest

from kstore.agent import system
from kstore.agent.plan import PlanError

CLE = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@poste'


@pytest.fixture
def faux(monkeypatch, tmp_path):
    home = tmp_path / 'kstore-ops'
    home.mkdir()
    p = _pwd.struct_passwd(('kstore-ops', 'x', 1001, 1001, '', str(home), '/bin/bash'))
    monkeypatch.setattr(_pwd, 'getpwnam', lambda n: p)
    monkeypatch.setattr(system.os, 'chown', lambda *a: None)
    appels = []

    def run(argv, input=None, check=True, quiet=False, secrets=()):
        appels.append((argv, input))
        if argv[:2] == ['ssh-keygen', '-lf']:
            return subprocess.run(argv, input=input, capture_output=True, text=True)
        out = 'kstore-ops P 2026-12-20\n' if argv[0] == 'passwd' else ''
        return subprocess.CompletedProcess(argv, 0, out, '')
    monkeypatch.setattr(system, 'run', run)
    monkeypatch.setattr(system, 'systemctl', lambda *a, **k: None)
    monkeypatch.setattr(system, 'unit_props', lambda u: {'ActiveState': 'active'})
    monkeypatch.setattr(system, 'write_atomic', lambda path, data, mode=0o644, owner=None: open(path, 'w').write(data))
    monkeypatch.setattr(system, '_sudo_complet', lambda: any(a[0] == ['usermod', '-aG', 'sudo', 'kstore-ops']
                                                             for a in appels))
    return home, appels


def test_ouvrir_puis_fermer(faux):
    home, appels = faux
    r = system.ssh_access_set([CLE], 'un-mot-de-passe-long', True)
    assert (home / '.ssh' / 'authorized_keys').read_text() == CLE + '\n'
    assert r['keys'][0]['fingerprint'].startswith('SHA256:') and r['password'] and r['ssh_active']
    assert (['chpasswd'], 'kstore-ops:un-mot-de-passe-long\n') in appels
    assert (['usermod', '-aG', 'sudo', 'kstore-ops'], None) in appels and r['sudo'] == 'complet'
    system.ssh_access_set([], None, False)
    assert not (home / '.ssh' / 'authorized_keys').exists()
    assert (['usermod', '-L', 'kstore-ops'], None) not in appels      # mot de passe console de secours gardé (1.7.5)
    assert (['gpasswd', '-d', 'kstore-ops', 'sudo'], None) in appels


def test_fermer_sans_ouverture_retire_le_groupe_sudo(faux):
    home, appels = faux
    r = system.ssh_access_set([], None, False)
    assert [a[0] for a in appels if a[0][0] in ('usermod', 'gpasswd')] == [['gpasswd', '-d', 'kstore-ops', 'sudo']]
    assert r['sudo'] == 'kstore-ctl'


@pytest.mark.parametrize('cle', ['ssh-ed25519 AAAA', 'ssh-dss ' + 'A' * 80, CLE + '\ncommand="x"', ''])
def test_cle_refusee(faux, cle):
    with pytest.raises(PlanError):
        system.ssh_access_set([cle], None, True)
    assert not any(a[0][:2] == ['usermod', '-aG'] for a in faux[1])     # clé refusée : pas de sudo complet


def test_mot_de_passe_court(faux):
    with pytest.raises(PlanError):
        system.ssh_access_set([CLE], 'court', True)
