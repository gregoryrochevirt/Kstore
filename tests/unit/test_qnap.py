"""Façade QNAP TS-x59 Pro (2026-12-20) : écran A125 sur un port série simulé (pty), voyants sur une puce IT8718
simulée, capteurs simulés (arborescence hwmon), régulation du ventilateur, réglages, alertes, pages de l'écran."""
import json
import os
import pty
import select

import pytest

from kstore import hwd, qnap


# ------------------------------------------------------------------------------------------------ écran (pty)
@pytest.fixture
def lcd():
    maitre, esclave = pty.openpty()
    l = qnap.Lcd(os.ttyname(esclave))
    yield l, maitre
    l.close()
    os.close(maitre)
    os.close(esclave)


def lire_maitre(fd, n):
    out = b''
    while len(out) < n and select.select([fd], [], [], 1)[0]:
        out += os.read(fd, n - len(out))
    return out


def test_lcd_port_1200_bauds_8n1(lcd):
    import termios
    l, _ = lcd
    a = termios.tcgetattr(l.fd)
    assert a[4] == a[5] == termios.B1200
    assert a[2] & termios.CSIZE == termios.CS8 and not a[2] & termios.PARENB and not a[2] & termios.CSTOPB
    assert not a[3] & (termios.ICANON | termios.ECHO)


def test_lcd_trames_envoyees(lcd):
    l, m = lcd
    l.retroeclairage(True)
    assert lire_maitre(m, 3) == b'M^\x01'
    l.retroeclairage(False)
    assert lire_maitre(m, 3) == b'M^\x00'
    l.ligne(0, 'Écran été')
    assert lire_maitre(m, 20) == b'M\x0c\x00\x10' + b'Ecran ete'.ljust(16)
    l.ligne(1, 'x' * 40)
    assert lire_maitre(m, 20) == b'M\x0c\x01\x10' + b'x' * 16
    l.demander_etat()
    assert lire_maitre(m, 2) == b'M\x06'


def test_lcd_boutons(lcd):
    l, m = lcd
    os.write(m, b'S\x01\x00}')                      # identifiant de l'écran : ignoré
    os.write(m, b'S\x05\x00\x00')                   # état initial : rien d'enfoncé
    select.select([l.fd], [], [], 1)
    assert l.lire() == [] and l.vu
    os.write(m, b'S\x05\x00\x02')                   # Select enfoncé
    select.select([l.fd], [], [], 1)
    assert l.lire() == [qnap.BOUTON_SELECT]
    os.write(m, b'S\x05\x00\x00S\x05')              # relâché, puis trame coupée en deux
    select.select([l.fd], [], [], 1)
    assert l.lire() == []
    os.write(m, b'\x00\x01')                        # Enter
    select.select([l.fd], [], [], 1)
    assert l.lire() == [qnap.BOUTON_ENTER]
    os.write(m, b'\xff\x13S\x05\x00\x03S\xfb\x4d')   # parasites, les deux boutons, refus d'une commande
    select.select([l.fd], [], [], 1)
    assert l.lire() == [qnap.BOUTON_SELECT]         # Enter était déjà enfoncé


def test_texte_lcd():
    assert qnap.texte_lcd('Capacité 56 % • ok') == b'Capacite 56 % ? '
    assert len(qnap.texte_lcd('')) == 16


# ------------------------------------------------------------------------------------------------ IT8718 simulée
class FauxIT8718:
    """Super I/O IT8718 : séquence d'entrée 87 01 55 55, registres globaux, unité logique 7, GPIO au port 0xA20."""

    def __init__(self):
        self.seq = []
        self.config = False
        self.idx = 0
        self.ldn = 0
        self.glob = {0x20: 0x87, 0x21: 0x18, 0x25: 0, 0x26: 0, 0x27: 0}
        self.ldn7 = {0x62: 0x0a, 0x63: 0x20, 0xc0: 0, 0xc1: 0, 0xc2: 0, 0xc8: 0, 0xc9: 0, 0xca: 0}
        self.gpio = {0xa20 + i: 0 for i in range(5)}
        self.trace = []

    def outb(self, port, val):
        self.trace.append(('out', port, val))
        if port == 0x2e:
            if not self.config:
                self.seq = (self.seq + [val])[-4:]
                if self.seq == [0x87, 0x01, 0x55, 0x55]:
                    self.config = True
                return
            self.idx = val
        elif port == 0x2f:
            assert self.config, 'registre écrit hors mode configuration'
            if self.idx == 0x02 and val & 0x02:
                self.config = False
                self.seq = []
            elif self.idx == 0x07:
                self.ldn = val
            elif self.idx < 0x30:
                self.glob[self.idx] = val
            else:
                assert self.ldn == 7
                self.ldn7[self.idx] = val
        else:
            assert port in self.gpio, hex(port)
            self.gpio[port] = val

    def inb(self, port):
        if port == 0x2f:
            assert self.config, 'registre lu hors mode configuration'
            return self.glob.get(self.idx, 0) if self.idx < 0x30 else self.ldn7.get(self.idx, 0)
        assert port in self.gpio, hex(port)
        return self.gpio[port]


def test_it8718_identification_et_sortie_du_mode_configuration():
    f = FauxIT8718()
    assert qnap.It8718(f).identifier() == 0x8718
    assert not f.config


def test_it8718_initialisation_comme_le_pilote_qnap():
    f = FauxIT8718()
    c = qnap.It8718(f)
    c.initialiser()
    assert c.base == 0xa20 and not f.config
    # état GP34/GP35 + baies 5-8 GP30-33 (ensemble 3), baies 1-4 GP20-23 (ensemble 2)
    assert f.glob[0x27] == 0x3f and f.ldn7[0xc2] == 0x3f and f.ldn7[0xca] == 0x3f
    assert f.glob[0x26] == 0x0f and f.ldn7[0xc1] == 0x0f and f.ldn7[0xc9] == 0x0f
    assert f.glob[0x25] == 0 and f.ldn7[0xc0] == 0 and f.ldn7[0xc8] == 0     # boutons (ensemble 1) non touchés
    assert f.gpio[0xa21] == 0x0f and f.gpio[0xa22] == 0x3f                   # actif bas : tout éteint


def test_it8718_voyants_actifs_bas():
    f = FauxIT8718()
    c = qnap.It8718(f)
    c.initialiser()
    c.etat(rouge=False, vert=True)
    assert f.gpio[0xa22] & 0x30 == 0x10               # vert (GP35) allumé = bit à 0, rouge (GP34) éteint
    c.etat(rouge=True, vert=True)                     # orange
    assert f.gpio[0xa22] & 0x30 == 0
    c.baie(1, True)
    assert f.gpio[0xa21] == 0x0e
    c.baie(6, True)
    assert f.gpio[0xa22] & 0x0f == 0x0d
    c.baie(1, False)
    assert f.gpio[0xa21] == 0x0f
    c.baie(9, True)                                   # hors limites : ignoré


def test_it8718_base_absente():
    f = FauxIT8718()
    f.ldn7[0x62] = f.ldn7[0x63] = 0
    with pytest.raises(OSError):
        qnap.It8718(f).initialiser()
    assert not f.config


# ------------------------------------------------------------------------------------------------ détection
def ecrire(chemin, texte):
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    with open(chemin, 'w') as f:
        f.write(texte + '\n')


@pytest.mark.parametrize('vendeur,produit,carte,attendu', [
    ('ICP / iEi', 'TS-859 PRO', 'TS-859 PRO(Q904)', 'TS-859 PRO'),       # relevé sur deux TS-459 Pro+
    ('ICP / iEi', 'To Be Filled', 'TS-459 PRO+(Q904)', 'To Be Filled'),
    ('VMware, Inc.', 'VMware7,1', '440BX Desktop Reference Platform', None),
    ('ICP / iEi', 'TS-453 Pro', 'TS-453', None),
    ('Dell Inc.', 'TS-859 PRO', 'TS-859 PRO', None),
])
def test_detection_dmi(tmp_path, monkeypatch, vendeur, produit, carte, attendu):
    for n, v in (('sys_vendor', vendeur), ('product_name', produit), ('board_name', carte)):
        ecrire(str(tmp_path / n), v)
    monkeypatch.setattr(qnap, 'DMI', str(tmp_path))
    assert qnap.dmi_qnap() == attendu


def test_detection_sans_acces_materiel_hors_qnap(monkeypatch):
    monkeypatch.setattr(qnap, 'dmi_qnap', lambda: None)

    def interdit(*a):
        raise AssertionError('port I/O ouvert sur une machine qui n\'est pas un QNAP')
    monkeypatch.setattr(qnap, 'PortIO', interdit)
    assert hwd.detecter_complet() is None
    assert hwd.main(['--detecter']) == 1


def test_detection_puce(monkeypatch):
    f = FauxIT8718()
    f.close = lambda: None
    monkeypatch.setattr(qnap, 'dmi_qnap', lambda: 'TS-859 PRO')
    monkeypatch.setattr(qnap, 'PortIO', lambda: f)
    assert hwd.detecter_complet() == 'TS-859 PRO'
    f.glob[0x21] = 0x28                               # IT8728 : refusée
    assert hwd.detecter_complet() is None


# ------------------------------------------------------------------------------------------------ capteurs simulés
@pytest.fixture
def hw(tmp_path, monkeypatch):
    r = tmp_path / 'hwmon'
    ecrire(str(r / 'hwmon0/name'), 'it8718')
    for i, v in ((1, 35000), (2, 35000), (3, 44000)):
        ecrire(str(r / f'hwmon0/temp{i}_input'), str(v))
    ecrire(str(r / 'hwmon0/fan1_input'), '1061')
    ecrire(str(r / 'hwmon0/pwm1'), '70')
    ecrire(str(r / 'hwmon0/pwm1_enable'), '2')
    ecrire(str(r / 'hwmon1/name'), 'coretemp')
    ecrire(str(r / 'hwmon1/temp2_input'), '51000')
    ecrire(str(r / 'hwmon1/temp3_input'), '49000')
    ecrire(str(r / 'hwmon2/name'), 'drivetemp')
    ecrire(str(r / 'hwmon2/temp1_input'), '38000')
    os.makedirs(r / 'hwmon2/device/block/sda')
    monkeypatch.setattr(qnap, 'HWMON', str(r))
    return r


def test_temperatures(hw):
    assert qnap.temperatures() == {'cpu': 51.0, 'systeme': 44.0, 'disques': {'sda': 38.0}}


def test_ventilateur(hw):
    v = qnap.Ventilateur()
    assert v.tours() == 1061 and v.pwm() == 70
    v.regler(300)
    assert (hw / 'hwmon0/pwm1_enable').read_text() == '1' and (hw / 'hwmon0/pwm1').read_text() == '255'


def test_ventilateur_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(qnap, 'HWMON', str(tmp_path))
    with pytest.raises(OSError):
        qnap.Ventilateur()


# ------------------------------------------------------------------------------------------------ régulation
R = qnap.DEFAUTS


def test_consigne():
    assert qnap.consigne({'cpu': 40, 'systeme': 30, 'disques': {}}, R)[0] == R['pwm_min']
    assert qnap.consigne({'cpu': 95, 'systeme': 30, 'disques': {}}, R) == (255, 'processeur')
    p, raison = qnap.consigne({'cpu': 40, 'systeme': 30, 'disques': {'sdb': 41.5}}, R)
    assert R['pwm_min'] < p < 255 and raison == 'disque sdb'
    assert qnap.consigne({'cpu': None, 'systeme': None, 'disques': {}}, R)[0] == 255
    assert qnap.consigne({'cpu': None, 'systeme': 30, 'disques': {}}, R)[0] == 255
    assert qnap.consigne({'cpu': 40, 'systeme': None, 'disques': {}}, R)[0] == 255


def test_lisser():
    assert qnap.lisser(100, 200) == 200
    assert qnap.lisser(200, 100) == 192
    assert qnap.lisser(None, 90) == 90


def test_reglages():
    assert qnap.valider({}) == R
    assert qnap.valider({'cpu_haut': 85, 'bip': False})['cpu_haut'] == 85
    for mauvais in ({'cpu_crit': 120}, {'dis_haut': 70}, {'pwm_min': 0}, {'inconnu': 1}, {'bip': 1},
                    {'cpu_bas': True}, {'cpu_bas': 85, 'cpu_haut': 80}, {'lcd_delai': '60'}, []):
        with pytest.raises(qnap.ReglageInvalide):
            qnap.valider(mauvais)


def test_lire_reglages_illisibles(tmp_path):
    p = tmp_path / 'm.json'
    p.write_text('{"cpu_crit": 500}')
    assert qnap.lire_reglages(str(p)) == R
    assert qnap.lire_reglages(str(tmp_path / 'absent.json')) == R


def test_alertes():
    t = {'cpu': 92, 'systeme': 61, 'disques': {'sda': 51}}
    al = qnap.alertes(t, R, 1000, 200, [('crit', 'RAID md0 degrade')])
    assert ('crit', 'Processeur 92 °C') in al and ('warn', 'Système 61 °C') in al and ('warn', 'Disque sda 51 °C') in al
    assert qnap.niveau(al) == 'crit'
    assert qnap.alertes({'cpu': 40, 'systeme': 30, 'disques': {}}, R, 0, 120, []) == [('crit', 'Ventilateur arrêté')]
    assert qnap.niveau(qnap.alertes({'cpu': 40, 'systeme': 30, 'disques': {}}, R, 900, 70, [])) == 'ok'


# ------------------------------------------------------------------------------------------------ pages, HA
def test_pages():
    ps = qnap.pages({'nom': 'kstore-nas01', 'version': '1.6.0', 'ip': '10.0.0.20', 'alertes': [],
                     'ha': {'cluster': 'kha', 'texte': 'Actif'}, 'capacite': {'total': 8 * 1024 ** 4, 'utilise': 2 * 1024 ** 4},
                     'temps': {'cpu': 45.2, 'systeme': 40, 'disques': {'sda': 37}}, 'tours': 1061})
    assert ps[0] == ('kstore-nas01', 'kstore 1.6.0')
    assert ('IP management', '10.0.0.20') in ps and ('Etat', 'Tout va bien') in ps
    assert ('HA kha', 'Actif') in ps and ('Capacite 25%', '6.0T libres') in ps
    assert ('CPU 45C Sys 40C', 'Disq 37C Vent 1061') in ps
    al = qnap.pages({'alertes': [('crit', 'Ventilateur arrêté')]})
    assert ('ALERTE', '1 point(s)') in al and ('ALERTE', 'Ventilateur arrêté') in al


@pytest.mark.parametrize('st,attendu', [
    ({'enabled': False}, None),
    ({'enabled': True, 'role': 'active', 'maintenance': False}, 'Actif'),
    ({'enabled': True, 'role': 'passive', 'maintenance': False}, 'Secours'),
    ({'enabled': True, 'role': 'passive', 'maintenance': True}, 'Maintenance'),
    ({'enabled': True, 'mode': 'aa', 'ressources': {'kha': {'role': 'active'}, 'khb': {'role': 'passive'}}}, 'Actif A'),
    ({'enabled': True, 'mode': 'n3', 'ressources': {'kha': {'role': 'passive'}, 'khc': {'role': 'passive'}}}, 'Secours'),
])
def test_texte_ha(st, attendu):
    assert qnap.texte_ha(st) == attendu


# ------------------------------------------------------------------------------------------------ démon
class FauxVoyants:
    def __init__(self):
        self.couleur = None
        self.baies = {}

    def etat(self, rouge, vert):
        self.couleur = (rouge, vert)

    def baie(self, n, err):
        self.baies[n] = err


def test_facade_alerte_grave(hw, lcd, monkeypatch, tmp_path):
    l, m = lcd
    monkeypatch.setattr(qnap, 'ETAT', str(tmp_path / 'etat.json'))
    f = hwd.Facade('TS-859 PRO')
    f.lcd, f.leds, f.vent = l, FauxVoyants(), qnap.Ventilateur()
    f.info = {'nom': 'nas01', 'version': '1.6.0', 'ip': '10.0.0.20'}
    f.capteurs()
    assert f.pwm == R['pwm_min'] == 70 and f.leds.couleur == (False, True)     # conditions relevées sous QTS : 70
    ecrire(str(hw / 'hwmon1/temp2_input'), '93000')               # processeur au-delà du seuil critique
    f.allume = False
    f.capteurs()
    assert f.pwm == 255 and (hw / 'hwmon0/pwm1').read_text() == '255'
    assert f.allume and f.page == 2                               # écran rallumé sur la page d'état
    f.clignote = True
    f.voyant_etat()
    assert f.leds.couleur == (True, False)
    f.ecran([])
    assert lire_maitre(m, 43) == b'M^\x01' + b'M\x0c\x00\x10' + b'ALERTE'.ljust(16) + b'M\x0c\x01\x10' + b'1 point(s)'.ljust(16)
    f.publier()
    st = json.load(open(qnap.ETAT))
    assert st['voyant']['couleur'] == 'rouge clignotant' and st['ventilateur']['pwm'] == 255
    assert st['ecran']['lignes'] == ['ALERTE', '1 point(s)']


def test_facade_capteur_illisible_ventilateur_a_fond(hw, monkeypatch, tmp_path):
    os.remove(hw / 'hwmon1/temp2_input')
    os.remove(hw / 'hwmon1/temp3_input')
    f = hwd.Facade('TS-859 PRO')
    f.vent = qnap.Ventilateur()
    f.capteurs()
    assert f.pwm == 255 and 'illisible' in f.raison


def test_facade_boutons_et_extinction(hw, lcd):
    l, m = lcd
    f = hwd.Facade('TS-859 PRO')
    f.lcd = l
    f.reglages = dict(R, lcd_delai=30)
    f.info = {'nom': 'nas01'}
    f.ecran([])
    lire_maitre(m, 40)
    f.ecran([qnap.BOUTON_SELECT])
    assert f.page == 1
    f.ecran([qnap.BOUTON_ENTER, qnap.BOUTON_ENTER])
    assert f.page == len(qnap.pages({'nom': 'nas01'})) - 1
    lire_maitre(m, 80)
    f.derniere_action -= 31
    f.ecran([])
    assert not f.allume and lire_maitre(m, 3) == b'M^\x00'
    lire_maitre(m, 40)
    f.ecran([qnap.BOUTON_SELECT])                     # premier appui : rallume seulement
    assert f.allume and f.page == 0 and lire_maitre(m, 3) == b'M^\x01'


def test_reglages_par_le_moteur(tmp_path, monkeypatch):
    from kstore.agent import system
    from kstore.agent.plan import PlanError
    monkeypatch.setattr(qnap, 'REGLAGES', str(tmp_path / 'materiel.json'))
    monkeypatch.setattr(qnap, 'dmi_qnap', lambda: None)
    with pytest.raises(PlanError):
        system.materiel_set({'cpu_haut': 85})
    monkeypatch.setattr(qnap, 'dmi_qnap', lambda: 'TS-859 PRO')
    with pytest.raises(PlanError):
        system.materiel_set({'cpu_haut': 99})
    assert system.materiel_set({'cpu_haut': 85})['cpu_haut'] == 85
    assert qnap.lire_reglages()['cpu_haut'] == 85
