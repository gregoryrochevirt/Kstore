"""Journaux (2026-12-20) : envoi syslog distant (schéma, fichier rsyslog, plan) et masquage du paquet de support."""
import io
import tarfile

import pytest
from pydantic import ValidationError

from kstore.agent import support, system
from kstore.schema import DesiredState, Syslog

CA = '-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ0FfVGVzdA==\n-----END CERTIFICATE-----'


@pytest.mark.parametrize('host', ['10.0.0.10', 'fe80::1', 'syslog', 'syslog.exemple.lan', 'a-b.c-d.eu'])
def test_hote_accepte(host):
    assert Syslog(host=host).host == host


@pytest.mark.parametrize('host', ['', 'a b', 'x;rm -rf /', 'h"x', '-debut', 'a..b', 'x' * 254, '10.0.0.1/24',
                                  'h\ninjection'])
def test_hote_refuse(host):
    with pytest.raises(ValidationError):
        Syslog(host=host)


@pytest.mark.parametrize('kw', [{'port': 0}, {'port': 65536}, {'protocol': 'http'}, {'severity': 'fatal'},
                                {'protocol': 'tcp', 'ca': CA}, {'protocol': 'tls', 'ca': 'pas un certificat'},
                                {'protocol': 'tls', 'ca': CA + '\n} action(type="omprog")'}])
def test_reglages_refuses(kw):
    with pytest.raises(ValidationError):
        Syslog(host='h', **kw)


def test_etat_desire_sans_syslog_reste_valide():
    assert DesiredState().syslog is None
    assert DesiredState.model_validate({'syslog': {'host': 'h'}}).syslog.port == 514


def test_conf_udp():
    c = system.syslog_conf(Syslog(host='10.0.0.5', port=5514, protocol='udp', severity='warning'))
    assert 'if $syslogseverity <= 4 then' in c
    assert 'target="10.0.0.5"' in c and 'port="5514"' in c and 'protocol="udp"' in c
    assert 'queue.type="LinkedList"' in c and 'queue.filename="kstore-distant"' in c
    assert 'queue.saveOnShutdown="on"' in c and 'action.resumeRetryCount="-1"' in c
    assert 'StreamDriver' not in c and c.rstrip().endswith('stop')


def test_conf_tls_anonyme_et_verifie():
    c = system.syslog_conf(Syslog(host='log.lan', port=6514, protocol='tls'))
    assert 'protocol="tcp"' in c and 'StreamDriver="gtls"' in c and 'StreamDriverAuthMode="anon"' in c
    assert 'TCP_Framing="octet-counted"' in c
    c = system.syslog_conf(Syslog(host='log.lan', port=6514, protocol='tls', ca=CA))
    assert 'StreamDriverAuthMode="x509/name"' in c and 'StreamDriverPermittedPeers="log.lan"' in c
    assert f'StreamDriver.CAFile="{system.SYSLOG_CA}"' in c


def _obs(monkeypatch, conf=None, active=False, enabled=False):
    monkeypatch.setattr(system, 'syslog_observe', lambda: {'conf': conf, 'ca': None, 'active': active,
                                                           'enabled': enabled, 'loaded': True})


def test_plan_syslog(monkeypatch):
    sl = Syslog(host='10.0.0.5')
    _obs(monkeypatch)
    assert system.plan_syslog(DesiredState()) == []                     # jamais réglé : rien
    u = system.plan_syslog(DesiredState(syslog=sl))
    assert len(u) == 1 and u[0].reversible and u[0].domain == 'syslog'
    _obs(monkeypatch, system.syslog_conf(sl), True, True)
    assert system.plan_syslog(DesiredState(syslog=sl)) == []            # déjà en place
    u = system.plan_syslog(DesiredState())                               # retrait
    assert len(u) == 1 and 'plus d\'envoi' in u[0].impact


def test_masquage():
    t = ('net { shared-secret "abcDEF123456"; }\n{"key": "zzzzzzzzzz", "vip": "1.2.3.4"}\n'
         'client_secret=hunter22 x\npassword: s3cret\n-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\n'
         'passdb backend = tdbsam\nvaleur MonSecretLitteral ici')
    m = support.masquer(t, ['MonSecretLitteral'])
    for s in ('abcDEF123456', 'zzzzzzzzzz', 'hunter22', 's3cret', 'AAA', 'MonSecretLitteral'):
        assert s not in m
    assert '1.2.3.4' in m and 'passdb backend = tdbsam' in m


def test_paquet_sans_secret(monkeypatch, tmp_path):
    sensible = 'ValeurSensibleDeTest'
    monkeypatch.setattr(support, '_valeurs_secretes', lambda: [sensible])
    monkeypatch.setattr(support, 'UNITES', [])
    monkeypatch.setattr(support, 'COMMANDES', {'a.txt': ['echo', 'avant ' + sensible + ' après']})
    monkeypatch.setattr(support, 'FICHIERS', {})
    monkeypatch.setattr(support, '_audit', lambda: '[]')

    class R:
        def __init__(self, out):
            self.stdout, self.stderr, self.returncode = out, '', 0
    monkeypatch.setattr(support, 'run', lambda argv, **k: R(' '.join(argv[1:]) + '\n' if argv[0] == 'echo' else ''))
    nom, donnees = support._construire(False)
    assert nom.startswith('kstore-support-') and nom.endswith('.tar.gz')
    with tarfile.open(fileobj=io.BytesIO(donnees)) as tar:
        tout = b''.join(tar.extractfile(m).read() for m in tar.getmembers() if m.isfile())
    assert sensible.encode() not in tout and support.MASQUE.encode() in tout
