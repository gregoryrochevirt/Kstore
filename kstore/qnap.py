"""Façade des QNAP TS-x59 Pro / Pro+ (testée sur un TS-459 Pro+) : écran LCD, boutons, voyants, ventilateur, bip.

Activé uniquement si la machine est reconnue (DMI « ICP / iEi » + « TS-x59 PRO », puis puce Super I/O ITE IT8718
lue sur le port 0x2e) ; sinon rien n'est touché. Relevé du matériel (lecture seule, QTS 4.2.6 sur deux TS-459 Pro+,
2026-12-20) et sources : README, section « Matériel QNAP ».

- Écran : contrôleur A125 sur /dev/ttyS1, 1200 bauds 8N1 (qcontrol a125.c, bkram/qnapdisplay développé sur
  TS-459, jorgbosman.nl ; sous QTS, /dev/ttyS1 est tenu par lcdmond). Envoi « M » + commande, réception « S » + type.
- Voyants : broches GPIO de l'IT8718, actives à l'état bas (code du pilote QNAP lu dans /proc/kcore :
  qnap_sio_init, set_led_status, set_hd_error_led_on, chemin « TS-x59 Pro » = indicateur de carte à 0) :
  état rouge GP34, état vert GP35 (orange = les deux), erreur des baies 1-4 GP20-GP23, 5-8 GP30-GP33.
- Ventilateur et températures : pilote it87 (it8718 : pwm1 → fan1), coretemp (processeur), drivetemp (disques).
- Bip : haut-parleur du PC (pilote pcspkr, évènement SND_TONE). Non relevé sous QTS (voir README).
"""
from __future__ import annotations

import glob
import json
import os
import re
import struct
import termios
import unicodedata

DMI = os.environ.get('KSTORE_DMI', '/sys/class/dmi/id')
HWMON = os.environ.get('KSTORE_HWMON', '/sys/class/hwmon')
REGLAGES = '/etc/kstore/materiel.json'
ETAT = '/run/kstore/materiel.json'
LCD_DEV = '/dev/ttyS1'
PORT_DEV = '/dev/port'

# ------------------------------------------------------------------------------------------------ détection
MODELE_RE = re.compile(r'TS-[2-8]59 PRO\+?', re.I)


def _lire(p: str) -> str:
    try:
        with open(p, encoding='utf-8', errors='replace') as f:
            return f.read().strip()
    except OSError:
        return ''


def dmi_qnap() -> str | None:
    """Carte QNAP TS-x59 Pro reconnue par le DMI (lisible sans privilège) : nom du produit, sinon None.

    Sur un TS-459 Pro+ le BIOS annonce « ICP / iEi » / « TS-859 PRO » / carte « TS-859 PRO(Q904) » (même carte
    pour toute la série) : le nombre de baies ne se déduit pas du DMI."""
    vendeur, produit, carte = (_lire(f'{DMI}/{n}') for n in ('sys_vendor', 'product_name', 'board_name'))
    if 'iei' not in vendeur.lower().replace(' ', ''):
        return None
    if not (MODELE_RE.fullmatch(produit) or MODELE_RE.match(carte)):
        return None
    return produit


# ------------------------------------------------------------------------------------------------ Super I/O IT8718
class PortIO:
    """Accès aux ports d'entrée-sortie par /dev/port (root, CAP_SYS_RAWIO)."""

    def __init__(self, dev: str = PORT_DEV):
        self.fd = os.open(dev, os.O_RDWR)

    def inb(self, port: int) -> int:
        return os.pread(self.fd, 1, port)[0]

    def outb(self, port: int, val: int):
        os.pwrite(self.fd, bytes([val & 0xff]), port)

    def close(self):
        os.close(self.fd)


SIO_IDX, SIO_DAT = 0x2e, 0x2f
CHIP_ID = 0x8718
# broches (ensemble GPIO, bit) ; ensemble n = registres 0x24+n (fonction), 0xBF+n (simple I/O), 0xC7+n (sortie),
# données au port base + n - 1. Valeurs du chemin « indicateur 0 » du pilote QNAP (TS-x59 Pro).
LED_ROUGE = (3, 0x10)     # GP34
LED_VERTE = (3, 0x20)     # GP35
LED_BAIES = [(2, 0x01), (2, 0x02), (2, 0x04), (2, 0x08), (3, 0x01), (3, 0x02), (3, 0x04), (3, 0x08)]  # GP20-23, GP30-33


class It8718:
    def __init__(self, pio):
        self.pio = pio
        self.base = 0

    # mode configuration (séquence ITE « MB PnP » : 87 01 55 55 sur 0x2e), sortie par le registre 0x02
    def _entrer(self):
        for v in (0x87, 0x01, 0x55, 0x55):
            self.pio.outb(SIO_IDX, v)

    def _sortir(self):
        self._w(0x02, 0x02)

    def _r(self, reg: int) -> int:
        self.pio.outb(SIO_IDX, reg)
        return self.pio.inb(SIO_DAT)

    def _w(self, reg: int, val: int):
        self.pio.outb(SIO_IDX, reg)
        self.pio.outb(SIO_DAT, val)

    def _ou(self, reg: int, bits: int):
        self._w(reg, self._r(reg) | bits)

    def identifier(self) -> int:
        self._entrer()
        try:
            return (self._r(0x20) << 8) | self._r(0x21)
        finally:
            self._sortir()

    def initialiser(self, baies: int = 8):
        """Broches des voyants en sortie GPIO simple (comme qnap_sio_init) ; voyants des baies éteints, état éteint."""
        par_ens: dict[int, int] = {}
        for ens, bit in [LED_ROUGE, LED_VERTE] + LED_BAIES[:baies]:
            par_ens[ens] = par_ens.get(ens, 0) | bit
        self._entrer()
        try:
            self._w(0x07, 0x07)                       # unité logique 7 : GPIO
            self.base = (self._r(0x62) << 8) | self._r(0x63)
            if not self.base:
                raise OSError('IT8718 : adresse des GPIO simples non programmée par le BIOS')
            for ens, bits in sorted(par_ens.items()):
                self._ou(0x24 + ens, bits)             # fonction GPIO (registres globaux 0x25-0x29)
                self._ou(0xbf + ens, bits)             # GPIO simple (0xC0-0xC4)
                self._ou(0xc7 + ens, bits)             # sortie (0xC8-0xCC)
        finally:
            self._sortir()
        for ens, bits in par_ens.items():              # actif bas : bit à 1 = éteint
            self._donnee(ens, bits, True)

    def _donnee(self, ens: int, bits: int, haut: bool):
        p = self.base + ens - 1
        v = self.pio.inb(p)
        self.pio.outb(p, (v | bits) if haut else (v & ~bits))

    def voyant(self, broche: tuple[int, int], allume: bool):
        self._donnee(broche[0], broche[1], not allume)

    def etat(self, rouge: bool, vert: bool):
        self.voyant(LED_ROUGE, rouge)
        self.voyant(LED_VERTE, vert)

    def baie(self, n: int, erreur: bool):
        if 1 <= n <= len(LED_BAIES):
            self.voyant(LED_BAIES[n - 1], erreur)


# ------------------------------------------------------------------------------------------------ écran A125
BOUTON_ENTER, BOUTON_SELECT = 0x01, 0x02


class Lcd:
    """Écran 2 × 16 + boutons Enter / Select (A125). Lecture non bloquante : lire() rend les boutons enfoncés."""

    def __init__(self, dev: str = LCD_DEV):
        self.fd = os.open(dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        a = termios.tcgetattr(self.fd)
        a[0] = 0                                                       # iflag : brut
        a[1] = 0                                                       # oflag
        a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL           # 8N1
        a[3] = 0                                                       # lflag : non canonique, sans écho
        a[4] = a[5] = termios.B1200
        a[6][termios.VMIN] = 0
        a[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, a)
        termios.tcflush(self.fd, termios.TCIOFLUSH)
        self.tampon = b''
        self.boutons = 0
        self.vu = False          # une trame « S » valide a été reçue (écran présent)

    def fileno(self) -> int:
        return self.fd

    def _ecrire(self, b: bytes):
        os.write(self.fd, b)

    def demander_etat(self):
        self._ecrire(b'M\x06')               # l'A125 répond par l'état des boutons (S 05 xx xx)

    def retroeclairage(self, allume: bool):
        self._ecrire(b'M^' + (b'\x01' if allume else b'\x00'))

    def ligne(self, n: int, texte: str):
        self._ecrire(b'M\x0c' + bytes([n & 1, 16]) + texte_lcd(texte))

    def effacer(self):
        self._ecrire(b'M\x0d')

    def lire(self) -> list[int]:
        """Boutons nouvellement enfoncés depuis le dernier appel (BOUTON_ENTER / BOUTON_SELECT)."""
        try:
            while True:
                d = os.read(self.fd, 64)
                if not d:
                    break
                self.tampon += d
        except BlockingIOError:
            pass
        presses = []
        while self.tampon:
            i = self.tampon.find(b'S')
            if i < 0:
                self.tampon = b''
                break
            t = self.tampon[i:]
            if len(t) < 2:
                self.tampon = t
                break
            longueur = {0x01: 4, 0x05: 4, 0x08: 4, 0xaa: 2, 0xfb: 3}.get(t[1])
            if longueur is None:                    # octet parasite : on se recale sur le « S » suivant
                self.tampon = t[1:]
                continue
            if len(t) < longueur:
                self.tampon = t
                break
            trame, self.tampon = t[:longueur], t[longueur:]
            self.vu = True
            if trame[1] == 0x05:
                etat = trame[3]
                nouveaux = etat & ~self.boutons
                self.boutons = etat
                presses += [b for b in (BOUTON_ENTER, BOUTON_SELECT) if nouveaux & b]
        return presses

    def close(self):
        os.close(self.fd)


def texte_lcd(texte: str) -> bytes:
    """16 caractères ASCII (accents retirés, caractères hors ASCII remplacés par « ? »)."""
    t = unicodedata.normalize('NFKD', texte or '')
    t = ''.join(c for c in t if not unicodedata.combining(c))
    t = ''.join(c if 32 <= ord(c) < 127 else '?' for c in t)
    return t[:16].ljust(16).encode('ascii')


# ------------------------------------------------------------------------------------------------ capteurs
def hwmon(nom: str) -> list[str]:
    out = []
    for d in sorted(glob.glob(f'{HWMON}/hwmon*')):
        if _lire(f'{d}/name') == nom:
            out.append(d)
    return out


def _milli(p: str) -> float | None:
    v = _lire(p)
    try:
        return int(v) / 1000.0
    except ValueError:
        return None


def temperatures() -> dict:
    """{'cpu': max des cœurs, 'systeme': it8718 temp1-3 (max), 'disques': {nom: °C}} ; None si illisible."""
    cpu = [t for d in hwmon('coretemp') for p in sorted(glob.glob(f'{d}/temp*_input')) if (t := _milli(p)) is not None]
    it = [t for d in hwmon('it8718') for p in sorted(glob.glob(f'{d}/temp[123]_input'))
          if (t := _milli(p)) is not None and -20 < t < 125]
    disques = {}
    for d in hwmon('drivetemp'):
        t = _milli(f'{d}/temp1_input')
        bloc = glob.glob(f'{d}/device/block/*')
        if t is not None and bloc:
            disques[os.path.basename(bloc[0])] = t
    return {'cpu': max(cpu) if cpu else None, 'systeme': max(it) if it else None, 'disques': disques}


class Ventilateur:
    """pwm1 / fan1 de l'IT8718 (un seul ventilateur sur le TS-459)."""

    def __init__(self):
        d = hwmon('it8718')
        if not d:
            raise OSError('capteur it8718 absent (module it87 non chargé)')
        self.d = d[0]

    def tours(self) -> int | None:
        v = _lire(f'{self.d}/fan1_input')
        return int(v) if v.isdigit() else None

    def regler(self, pwm: int):
        with open(f'{self.d}/pwm1_enable', 'w') as f:
            f.write('1')                         # commande manuelle
        with open(f'{self.d}/pwm1', 'w') as f:
            f.write(str(max(0, min(255, int(pwm)))))

    def pwm(self) -> int | None:
        v = _lire(f'{self.d}/pwm1')
        return int(v) if v.isdigit() else None


# ------------------------------------------------------------------------------------------------ bip
EV_SND, SND_TONE, EV_FMT = 0x12, 0x02, 'llHHi'


def haut_parleur() -> str | None:
    for p in sorted(glob.glob('/sys/class/input/input*/name')):
        if _lire(p) == 'PC Speaker':
            ev = glob.glob(os.path.join(os.path.dirname(p), 'event*'))
            if ev:
                return '/dev/input/' + os.path.basename(ev[0])
    return None


def tonalite(dev: str, hz: int):
    """Démarre (hz > 0) ou arrête (hz = 0) le son du haut-parleur."""
    fd = os.open(dev, os.O_WRONLY)
    try:
        os.write(fd, struct.pack(EV_FMT, 0, 0, EV_SND, SND_TONE, hz))
    finally:
        os.close(fd)


# ------------------------------------------------------------------------------------------------ réglages
DEFAUTS = {'lcd_delai': 60, 'bip': True,
           'cpu_bas': 55, 'cpu_haut': 85, 'cpu_crit': 92,
           'sys_bas': 45, 'sys_haut': 60, 'sys_crit': 68,
           'dis_bas': 38, 'dis_haut': 50, 'dis_crit': 55,
           'pwm_min': 70}
# bornes : les seuils « haut » et « critique » ne peuvent pas être réglés au-delà de limites sûres
BORNES = {'lcd_delai': (0, 3600), 'cpu_bas': (30, 85), 'cpu_haut': (40, 90), 'cpu_crit': (50, 95),
          'sys_bas': (20, 55), 'sys_haut': (25, 60), 'sys_crit': (30, 70),
          'dis_bas': (20, 50), 'dis_haut': (25, 55), 'dis_crit': (30, 60), 'pwm_min': (60, 255)}


class ReglageInvalide(ValueError):
    pass


def valider(r: dict) -> dict:
    if not isinstance(r, dict):
        raise ReglageInvalide('réglages : objet attendu')
    inconnus = set(r) - set(DEFAUTS)
    if inconnus:
        raise ReglageInvalide('réglage inconnu : ' + ', '.join(sorted(inconnus)))
    out = dict(DEFAUTS)
    for k, v in r.items():
        if k == 'bip':
            if not isinstance(v, bool):
                raise ReglageInvalide('bip : oui ou non')
            out[k] = v
            continue
        if isinstance(v, bool) or not isinstance(v, int):
            raise ReglageInvalide(f'{k} : nombre entier attendu')
        lo, hi = BORNES[k]
        if not lo <= v <= hi:
            raise ReglageInvalide(f'{k} : entre {lo} et {hi}')
        out[k] = v
    for p, nom in (('cpu', 'processeur'), ('sys', 'système'), ('dis', 'disques')):
        if not out[f'{p}_bas'] < out[f'{p}_haut'] < out[f'{p}_crit']:
            raise ReglageInvalide(f'{nom} : il faut seuil bas < seuil haut < seuil critique')
    return out


def lire_reglages(chemin: str | None = None) -> dict:
    try:
        with open(chemin or REGLAGES) as f:
            return valider(json.load(f))
    except (OSError, ValueError):
        return dict(DEFAUTS)


# ------------------------------------------------------------------------------------------------ régulation
def _rampe(t: float | None, bas: int, haut: int, pmin: int) -> int:
    if t is None:
        return 255
    if t <= bas:
        return pmin
    if t >= haut:
        return 255
    return round(pmin + (255 - pmin) * (t - bas) / (haut - bas))


def consigne(temps: dict, r: dict) -> tuple[int, str]:
    """Vitesse du ventilateur (pwm 0-255) et raison. Sans mesure processeur ou système : à fond."""
    pmin = r['pwm_min']
    if temps.get('cpu') is None and temps.get('systeme') is None:
        return 255, 'aucune température lisible : ventilateur à fond'
    vals = [(_rampe(temps.get('cpu'), r['cpu_bas'], r['cpu_haut'], pmin), 'processeur'),
            (_rampe(temps.get('systeme'), r['sys_bas'], r['sys_haut'], pmin), 'système')]
    for nom, t in sorted((temps.get('disques') or {}).items()):
        vals.append((_rampe(t, r['dis_bas'], r['dis_haut'], pmin), f'disque {nom}'))
    pwm, raison = max(vals)
    if temps.get('cpu') is None or temps.get('systeme') is None:
        return 255, 'une température est illisible : ventilateur à fond'
    return pwm, raison


def lisser(actuel: int | None, cible: int, pas: int = 8) -> int:
    """Montée immédiate, descente par paliers (évite le pompage)."""
    if actuel is None or cible >= actuel:
        return cible
    return max(cible, actuel - pas)


# ------------------------------------------------------------------------------------------------ alertes
def alertes(temps: dict, r: dict, tours: int | None, pwm: int | None, autres: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """[(niveau 'crit' | 'warn', message)] : températures, ventilateur, plus les alertes du système (autres)."""
    out: list[tuple[str, str]] = []
    for cle, p, nom in (('cpu', 'cpu', 'Processeur'), ('systeme', 'sys', 'Système')):
        t = temps.get(cle)
        if t is None:
            out.append(('warn', f'{nom} : température illisible'))
        elif t >= r[f'{p}_crit']:
            out.append(('crit', f'{nom} {t:.0f} °C'))
        elif t >= r[f'{p}_haut']:
            out.append(('warn', f'{nom} {t:.0f} °C'))
    for nom, t in sorted((temps.get('disques') or {}).items()):
        if t >= r['dis_crit']:
            out.append(('crit', f'Disque {nom} {t:.0f} °C'))
        elif t >= r['dis_haut']:
            out.append(('warn', f'Disque {nom} {t:.0f} °C'))
    if tours is None:
        out.append(('warn', 'Ventilateur : vitesse illisible'))
    elif tours == 0 and (pwm or 0) > 0:
        out.append(('crit', 'Ventilateur arrêté'))
    return out + list(autres)


def niveau(al: list[tuple[str, str]]) -> str:
    if any(n == 'crit' for n, _ in al):
        return 'crit'
    return 'warn' if al else 'ok'


# ------------------------------------------------------------------------------------------------ pages de l'écran
def _taille(octets: float) -> str:
    for u in ('o', 'K', 'M', 'G', 'T', 'P'):
        if octets < 1000 or u == 'P':
            return f'{octets:.0f}{u}' if u == 'o' or octets >= 10 else f'{octets:.1f}{u}'
        octets /= 1024
    return '?'


def pages(info: dict) -> list[tuple[str, str]]:
    """Pages 2 × 16 à faire défiler : nom, adresse, état, HA, capacité, températures."""
    p = [(info.get('nom') or 'kstore', 'kstore ' + (info.get('version') or ''))]
    p.append(('IP management', info.get('ip') or 'aucune adresse'))
    al = info.get('alertes') or []
    if not al:
        p.append(('Etat', 'Tout va bien'))
    else:
        n = niveau(al)
        p.append(('ALERTE' if n == 'crit' else 'Attention', f'{len(al)} point(s)'))
        for _, msg in al[:6]:
            p.append(('ALERTE' if n == 'crit' else 'Attention', msg))
    ha = info.get('ha')
    if ha:
        p.append(('HA ' + (ha.get('cluster') or ''), ha.get('texte') or ''))
    cap = info.get('capacite')
    if cap and cap.get('total'):
        pct = round(100 * cap['utilise'] / cap['total'])
        p.append((f'Capacite {pct}%', f'{_taille(cap["total"] - cap["utilise"])} libres'))
    t = info.get('temps') or {}
    l1 = 'CPU ' + (f'{t["cpu"]:.0f}C' if t.get('cpu') is not None else '?') + \
         ' Sys ' + (f'{t["systeme"]:.0f}C' if t.get('systeme') is not None else '?')
    dis = t.get('disques') or {}
    l2 = ('Disq ' + f'{max(dis.values()):.0f}C ' if dis else '') + 'Vent ' + \
         (str(info['tours']) if info.get('tours') is not None else '?')
    p.append((l1, l2))
    return p


def texte_ha(st: dict) -> str | None:
    """Rôle de ce nœud pour l'écran (actif / secours / maintenance), d'après ha.status du moteur."""
    if not st or not st.get('enabled'):
        return None
    if st.get('maintenance'):
        return 'Maintenance'
    if st.get('mode') in ('aa', 'n3') and st.get('ressources'):
        a = sorted(r[-1].upper() for r, x in st['ressources'].items() if x.get('role') == 'active')
        return ('Actif ' + ' '.join(a)) if a else 'Secours'
    return 'Actif' if st.get('role') == 'active' else 'Secours'
