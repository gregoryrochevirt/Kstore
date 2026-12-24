"""Certificat de l'interface rechargé à chaud (bugs 2 et 3, chantier 1.7.1) : plus de redémarrage de kstore-api.

Serveur TLS réel en boucle locale sur le contexte qui sert à uvicorn : après tls_recharger(), une connexion neuve reçoit
le nouveau certificat, une connexion déjà ouverte continue ; une paire illisible laisse le contexte en service intact ;
sans rechargement possible, la réponse part et le redémarrage est demandé après coup (tâche de fond)."""
import datetime as dt
import hashlib
import json
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from kstore.api import main


def paire(d, nom):
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nom)])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
         .not_valid_after(now + dt.timedelta(days=1)).sign(k, hashes.SHA256()))
    cert, cle = d / f'{nom}.pem', d / f'{nom}.key'
    cert.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    cle.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return str(cert), str(cle), hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()


@pytest.fixture
def serveur(tmp_path, monkeypatch):
    a = paire(tmp_path, 'ancien')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a[0], a[1])
    monkeypatch.setitem(main._tls_ctx, 'ssl', ctx)
    ls = socket.socket()
    ls.bind(('127.0.0.1', 0))
    ls.listen(8)
    arret = threading.Event()

    def echo(t):
        try:
            for x in iter(lambda: t.recv(100), b''):
                t.sendall(x)
        except OSError:                                   # client parti sans close_notify
            pass

    def boucle():
        while not arret.is_set():
            try:
                s, _ = ls.accept()
            except OSError:
                return
            try:
                t = ctx.wrap_socket(s, server_side=True)      # un objet SSL par connexion, comme asyncio/uvicorn
                threading.Thread(target=echo, args=(t,), daemon=True).start()
            except (ssl.SSLError, OSError):
                s.close()
    threading.Thread(target=boucle, daemon=True).start()
    yield tmp_path, ls.getsockname()[1], a
    arret.set()
    ls.close()


def empreinte(port, garder=False):
    c = ssl.create_default_context()
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    s = c.wrap_socket(socket.create_connection(('127.0.0.1', port), timeout=5))
    e = hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()
    if garder:
        return e, s
    s.close()
    return e


def test_rechargement_a_chaud(serveur):
    d, port, ancien = serveur
    e, ouverte = empreinte(port, garder=True)
    assert e == ancien[2]
    nouveau = paire(d, 'nouveau')
    assert main.tls_recharger(nouveau[0], nouveau[1]) is True
    assert empreinte(port) == nouveau[2]                 # connexion neuve : nouveau certificat
    ouverte.sendall(b'ping')                              # connexion de l'« onglet » : toujours servie
    assert ouverte.recv(4) == b'ping'
    ouverte.close()


def test_paire_invalide_sans_effet(serveur):
    d, port, ancien = serveur
    autre = paire(d, 'autre')
    with pytest.raises(ssl.SSLError):
        main.tls_recharger(autre[0], ancien[1])           # clé d'une autre paire : refusée avant le contexte vivant
    with pytest.raises(OSError):
        main.tls_recharger(str(d / 'absent.pem'), ancien[1])
    assert empreinte(port) == ancien[2]


def test_reponse_toujours_envoyee(monkeypatch):
    monkeypatch.setattr(main, 'tls_recharger', lambda *a: True)
    r = main._tls_appliquer()
    assert r.status_code == 200 and json.loads(r.body)['reloaded'] is True and r.background is None

    def casse(*a):
        raise ssl.SSLError('PEM lib')
    monkeypatch.setattr(main, 'tls_recharger', casse)
    r = main._tls_appliquer()
    assert r.status_code == 200 and json.loads(r.body)['reloaded'] is False
    # repli : redémarrage demandé au moteur APRÈS l'envoi de la réponse (tâche de fond Starlette)
    assert r.background.func is main.agent.http
    assert r.background.args[:2] == ('service.action', {'unit': 'kstore-api.service', 'action': 'restart'})


def test_redemarrage_api_differe(monkeypatch):
    """service.action sur kstore-api : différé par systemd-run (l'API ne s'attend plus elle-même, bug 3)."""
    from kstore.agent import system
    appels = []
    monkeypatch.setattr(system, 'run', lambda cmd, **kw: appels.append(cmd))
    monkeypatch.setattr(system, 'systemctl', lambda *a: appels.append(['systemctl', *a]))
    system.service_action('kstore-api.service', 'restart')
    assert appels == [['systemd-run', '--on-active=2', '--timer-property=AccuracySec=100ms', 'systemctl', 'restart',
                       'kstore-api.service']]
    appels.clear()
    system.service_action('kstore-agent.service', 'restart')
    assert appels == [['systemctl', 'restart', 'kstore-agent.service']]
