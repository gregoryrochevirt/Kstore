"""Page Ports et documentation des flux réseau (1.7.3) : fichiers présents, contrôles du générateur de schémas,
cohérence entre le tableau de la doc, la page de l'interface, le code de kstore et l'annexe pare-feu ; lien de licence
de l'À propos."""
import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys

import pytest

from kstore.agent import network
from kstore.api import main

RACINE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STATIC = os.path.join(RACINE, 'kstore', 'api', 'static')
GEN = os.path.join(RACINE, 'tools', 'docs', 'schema-ports.py')


def _gen():
    spec = importlib.util.spec_from_file_location('schema_ports', GEN)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _lire(*p):
    with open(os.path.join(RACINE, *p), encoding='utf-8') as f:
        return f.read()


def _donnees_ui():
    src = _lire('kstore', 'api', 'static', 'pages', 'ports-data.js')
    return json.loads(src[src.index('/*DONNEES*/') + 11:src.index('/*FIN*/')])


def _paires(flux):
    out = set()
    for f in flux:
        for p in (['TCP', 'UDP'] if f['proto'] == 'TCP et UDP' else [f['proto']]):
            out.add((f['port'], p))
    return out


def test_fichiers_presents_et_branches():
    for p in (('docs', 'ports.html'), ('docs', 'ports.md'), ('kstore', 'api', 'static', 'pages', 'ports.js'),
              ('kstore', 'api', 'static', 'pages', 'ports-data.js'), ('kstore', 'api', 'static', 'pages', 'ports.css')):
        assert os.path.getsize(os.path.join(RACINE, *p)) > 1000, p
    for s in ('seul', 'ha', 'repl', 'vcenter'):
        assert _lire('docs', 'ports', s + '.svg').startswith('<svg')
    idx = _lire('kstore', 'api', 'static', 'index.html')
    for f in ('pages/ports.css', 'pages/ports-data.js', 'pages/ports.js'):
        assert f'/static/{f}?v={{{{v}}}}' in idx, f
    assert idx.index('ports-data.js') < idx.index('pages/ports.js')
    assert "key: 'ports'" in _lire('kstore', 'api', 'static', 'app.js')
    assert 'K.pages.ports' in _lire('kstore', 'api', 'static', 'pages', 'ports.js')


def test_generateur_controles_ok_et_fichiers_a_jour():
    r = subprocess.run([sys.executable, GEN, '--verifier'], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert 'contrôles OK' in r.stdout


def test_controles_detectent_les_defauts():
    m = _gen()
    en = m.charger_en()
    # lien qui ne touche pas le bord de sa boîte d'arrivée
    s = m.Schema('t', 'kstore seul', '', 300)
    s.boite('a', 20, 60, 200, 70, 'kstore')
    s.boite('b', 600, 60, 200, 70, 'kstore')
    s.lien('a', 'b', 'tcp', 443, '', pts=[(220, 90), (590, 90)])
    with pytest.raises(m.Defaut, match='hors du bord'):
        m.verifier(s, en)
    # texte qui déborde de sa boîte
    s = m.Schema('t', 'kstore seul', '', 300)
    s.boite('a', 20, 60, 90, 70, 'Contrôleurs de domaine')
    with pytest.raises(m.Defaut, match='déborde'):
        m.verifier(s, en)
    # lien qui traverse une boîte
    s = m.Schema('t', 'kstore seul', '', 300)
    s.boite('a', 20, 60, 200, 70, 'kstore')
    s.boite('m', 300, 60, 100, 70, 'kstore')
    s.boite('b', 600, 60, 200, 70, 'kstore')
    s.lien('a', 'b', 'tcp', 443, '', y=90)
    with pytest.raises(m.Defaut, match='traverse'):
        m.verifier(s, en)
    # port dessiné absent du tableau
    s = m.Schema('t', 'kstore seul', '', 300)
    s.boite('a', 20, 60, 200, 70, 'kstore')
    s.boite('b', 700, 60, 200, 70, 'kstore')
    s.lien('a', 'b', 'udp', 443, '', y=90)
    with pytest.raises(m.Defaut, match='absent du tableau'):
        m.verifier(s, en)


def test_chaque_port_de_la_doc_dans_la_page_de_l_interface():
    md = _lire('docs', 'ports.md')
    lignes = [l for l in md.splitlines() if l.startswith('| ') and '`' in l]
    doc = set()
    for l in lignes:
        c = [x.strip() for x in l.strip('|').split(' | ')]
        port, proto = c[3].strip('`'), c[4]
        for p in (['TCP', 'UDP'] if proto == 'TCP et UDP' else [proto]):
            doc.add((port, p))
    assert len(doc) > 30
    ui = _donnees_ui()
    assert doc == _paires(ui['flux'])
    # et chaque port du tableau est aussi dans la page autonome
    html = _lire('docs', 'ports.html')
    for port, _ in doc:
        assert f'<td class="ports-port">{port}</td>' in html, port


def test_ports_du_code_dans_le_tableau():
    flux = _paires(_gen().FLUX)
    for service, (tcp, udp) in network.PORTS.items():
        for p in tcp:
            if service == 'nfs' and p == 32766:
                continue     # outgoing-port de statd : port source des avis SM_NOTIFY, aucune écoute (relevé ss)
            assert (str(p), 'TCP') in flux, (service, p)
        for p in udp:
            if service == 'nfs' and p == 2049:
                continue     # NFS sur UDP désactivé (relevé : rpcinfo sans nfs udp) — noté dans « ports absents »
            if service == 'nfs' and p == 32766:
                assert ('32766', 'UDP') in flux
                continue
            assert (str(p), 'UDP') in flux, (service, p)
    # ports NFS 3 fixés par kstore, tels qu'écrits dans /etc/nfs.conf.d
    conf = _lire('kstore', 'agent', 'shares.py')
    for k in ('port=20048', 'port=32765', 'outgoing-port=32766', 'port=32803', 'udp-port=32769'):
        assert k in conf
    from kstore import nfsinst
    assert set(nfsinst.PORTS_TCP) == set(network.PORTS['nfs'][0])
    from kstore.agent import ha
    assert ('7796', 'UDP') in flux and ha.PORT_TEMOIN == 7796
    for p in (7789, 7790, 7791, 7795):
        assert (str(p), 'TCP') in flux
    assert ('7795', 'UDP') in flux


def test_annexe_pare_feu_coherente():
    m = _gen()
    flux = _paires(m.FLUX)
    for t, com in m.NFT:
        if com or 'dport' not in t:
            continue
        proto = 'TCP' if ' tcp dport' in t else 'UDP'
        ports = re.search(r'dport (\{ ([\d, ]+) \}|\d+)', t).group(0).split('dport ')[1].strip('{} ')
        for p in ports.split(', '):
            if p in ('67', '68', '546', '547'):
                continue     # DHCP : ports du client, comme le pare-feu intégré (nft_conf)
            assert (p, proto) in flux or (p == '32766'), (t, p)


# plages privées RFC 1918 (10/8, 172.16/12, 192.168/16) données en entiers : la doc publique n'emploie que les
# plages de documentation RFC 5737 ; les noms du lab sont contrôlés par le garde-fou de publication
_RFC1918 = [ipaddress.ip_network((n, l)) for n, l in ((0x0A000000, 8), (0xAC100000, 12), (0xC0A80000, 16))]


def test_doc_publique_sans_trace_du_lab():
    for p in (('docs', 'ports.html'), ('docs', 'ports.md'), ('kstore', 'api', 'static', 'pages', 'ports-data.js')):
        t = _lire(*p)
        for a in re.findall(r'(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])', t):
            try:
                ip = ipaddress.ip_address(a)
            except ValueError:
                continue
            assert not any(ip in r for r in _RFC1918), (p, a)


def test_licence_de_l_a_propos():
    assert main.licence_url({'source': 'github', 'github_repo': 'gregoryrochevirt/kstore'}) == \
        'https://github.com/gregoryrochevirt/kstore/blob/main/LICENSE'
    assert main.licence_url({'source': 'gitlab', 'gitlab_url': 'https://gitlab.example.org/', 'project': 'grp/kstore'}) == \
        'https://gitlab.example.org/grp/kstore/-/blob/main/LICENSE'
    assert main.licence_url({'source': 'gitlab', 'gitlab_url': '', 'project': ''}) == main.LICENCE_GNU
    assert main.licence_url({'source': 'http', 'http_url': 'https://depot.example.org/'}) == main.LICENCE_GNU
    assert os.path.exists(os.path.join(RACINE, 'LICENSE'))


def test_a_propos_renvoie_le_lien_de_licence(monkeypatch):
    from fastapi.testclient import TestClient
    from kstore.api import auth, updates
    main.app.dependency_overrides[auth.optional] = lambda: auth.User('t', 't', 'reader', 'local')
    monkeypatch.setattr(updates, 'cfg', lambda: {'source': 'github', 'github_repo': 'exemple/kstore', 'gitlab_url': '',
                                                 'project': '', 'http_url': ''})
    monkeypatch.setattr(updates, 'last_check', lambda: {})
    try:
        r = TestClient(main.app).get('/api/about')
    finally:
        main.app.dependency_overrides.clear()
    assert r.status_code == 200
    a = r.json()
    assert a['license'] == 'AGPL-3.0-or-later'
    assert a['license_url'] == 'https://github.com/exemple/kstore/blob/main/LICENSE'
    assert a['repository'] == 'https://github.com/exemple/kstore'
    assert a['authors'] == 'Gregory Roche et Claude Code'
