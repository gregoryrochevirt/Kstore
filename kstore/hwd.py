"""kstore-hw : façade des QNAP TS-x59 Pro / Pro+ (écran, boutons, voyants, ventilateur, bip). Service root.

`python3 -m kstore.hwd --detecter` (ExecCondition de l'unité) : code 0 seulement sur un QNAP reconnu (DMI puis puce
IT8718) ; sur toute autre machine le service ne démarre pas et ne touche à rien.
Réglages : /etc/kstore/materiel.json (écrits par le moteur, opération hw.set), relus à chaque modification.
État publié pour l'interface : /run/kstore/materiel.json.
"""
from __future__ import annotations

import json
import os
import re
import select
import signal
import socket
import subprocess
import sys
import syslog
import time

from . import __version__, qnap

AGENT = os.environ.get('KSTORE_AGENT_SOCK', '/run/kstore/agent.sock')
PERIODE_CAPTEURS = 5
PERIODE_SYSTEME = 60
PERIODE_SMART = 1800
PERIODE_PAGE = 5          # défilement automatique pendant que l'écran est allumé


def log(msg: str, prio=syslog.LOG_INFO):
    syslog.syslog(prio, msg)


def detecter_complet() -> str | None:
    """DMI d'abord (sans aucun accès matériel), puis identifiant de la puce Super I/O."""
    modele = qnap.dmi_qnap()
    if not modele:
        return None
    try:
        pio = qnap.PortIO()
    except OSError:
        return None
    try:
        if qnap.It8718(pio).identifier() != qnap.CHIP_ID:
            return None
    finally:
        pio.close()
    return modele


def _cmd(argv: list[str], timeout: int = 20) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None


def agent(op: str, timeout: int = 20):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(AGENT)
        s.sendall((json.dumps({'op': op, 'args': {}, 'actor': 'kstore-hw'}) + '\n').encode())
        for line in s.makefile('rb'):
            m = json.loads(line)
            if 'log' in m:
                continue
            return m.get('result') if m.get('ok') else None
    except (OSError, ValueError):
        return None
    finally:
        s.close()


# ------------------------------------------------------------------------------------------------ état du système
def ip_management(ha: dict | None) -> str | None:
    if ha and ha.get('enabled') and ha.get('mgmt_ip'):
        return str(ha['mgmt_ip']).split('/')[0]
    r = _cmd(['ip', '-j', '-4', 'route', 'show', 'default'])
    dev = None
    try:
        routes = json.loads(r.stdout) if r and r.returncode == 0 else []
        dev = routes[0].get('dev') if routes else None
    except (ValueError, IndexError):
        pass
    r = _cmd(['ip', '-j', '-4', 'addr', 'show'] + (['dev', dev] if dev else []))
    try:
        for i in json.loads(r.stdout) if r and r.returncode == 0 else []:
            for a in i.get('addr_info', []):
                if a.get('scope') == 'global':
                    return a.get('local')
    except ValueError:
        pass
    return None


def capacite() -> dict | None:
    """Volumes montés sous /srv/kstore (LVM, ZFS) : total et utilisé, chaque système de fichiers compté une fois."""
    vus, total, utilise = set(), 0, 0
    try:
        with open('/proc/mounts') as f:
            lignes = f.read().splitlines()
    except OSError:
        return None
    for ln in lignes:
        p = ln.split()
        if len(p) < 3 or not p[1].startswith('/srv/kstore/') or '/.snap' in p[1]:
            continue
        try:
            st = os.statvfs(p[1].replace('\\040', ' '))
            dev = os.stat(p[1].replace('\\040', ' ')).st_dev
        except OSError:
            continue
        if dev in vus:
            continue
        vus.add(dev)
        total += st.f_blocks * st.f_frsize
        utilise += (st.f_blocks - st.f_bfree) * st.f_frsize
    return {'total': total, 'utilise': utilise} if total else None


def alertes_systeme(ha: dict | None) -> list[tuple[str, str]]:
    out = []
    try:
        md = open('/proc/mdstat').read()
        for m in re.finditer(r'^(md\S+) : .*?\n.*?\[([U_]+)\]', md, re.M):
            if '_' in m[2]:
                out.append(('crit', f'RAID {m[1]} degrade'))
    except OSError:
        pass
    r = _cmd(['zpool', 'list', '-H', '-o', 'name,health'])
    if r and r.returncode == 0:
        for ln in r.stdout.splitlines():
            n, _, h = ln.partition('\t')
            if h and h != 'ONLINE':
                out.append(('crit', f'Pool {n} {h}'))
    if ha and ha.get('enabled'):
        if ha.get('maintenance'):
            out.append(('warn', 'HA : maintenance'))
        d = ha.get('drbd') or {}
        if d.get('up') and d.get('cs') != 'Connected':
            out.append(('warn', f'Replication {d.get("cs")}'))
        elif d.get('up') and (d.get('disk'), d.get('peer_disk')) != ('UpToDate', 'UpToDate'):
            out.append(('warn', f'Copie {d.get("disk")}'))
    return out


def baie_du_disque(nom: str) -> int | None:
    """Baie d'un disque : numéro du port SATA du contrôleur de la carte (ICH9R, 0000:00:1f.2). Non vérifié sur un
    TS-459 (voir README) : baie n = port ataN."""
    try:
        chemin = os.path.realpath(f'/sys/block/{nom}/device')
    except OSError:
        return None
    m = re.search(r'/0000:00:1f\.2/ata(\d+)/', chemin)
    return int(m[1]) if m else None


def smart_en_defaut() -> dict[str, int | None]:
    """Disques SATA dont SMART annonce une défaillance : {nom: baie}. Ne réveille pas un disque en veille."""
    out = {}
    for nom in sorted(os.listdir('/sys/block')):
        if not re.fullmatch(r'sd[a-z]+', nom):
            continue
        r = _cmd(['smartctl', '-H', '-n', 'standby', '-j', f'/dev/{nom}'], timeout=30)
        try:
            j = json.loads(r.stdout) if r else {}
        except ValueError:
            continue
        if (j.get('smart_status') or {}).get('passed') is False:
            out[nom] = baie_du_disque(nom)
    return out


# ------------------------------------------------------------------------------------------------ démon
class Facade:
    def __init__(self, modele: str):
        self.modele = modele
        self.reglages = qnap.lire_reglages()
        self.mtime_reglages = self._mtime()
        self.lcd = self.leds = self.vent = self.hp = None
        self.erreurs: dict[str, str] = {}
        self.page = 0
        self.allume = True
        self.derniere_action = time.monotonic()
        self.dernier_defilement = time.monotonic()
        self.affiche: tuple[str, str] | None = None
        self.temps = {'cpu': None, 'systeme': None, 'disques': {}}
        self.tours = None
        self.pwm = None
        self.raison = ''
        self.al: list[tuple[str, str]] = []
        self.al_sys: list[tuple[str, str]] = []
        self.smart: dict[str, int | None] = {}
        self.info: dict = {}
        self.clignote = False
        self.crit_vus: set[str] = set()
        self.bip_fin = 0.0
        self.t_capteurs = self.t_systeme = self.t_smart = 0.0

    def _mtime(self):
        try:
            return os.stat(qnap.REGLAGES).st_mtime
        except OSError:
            return None

    # -------------------------------------------------------------------------------------------- démarrage
    def demarrer(self):
        for m in ('coretemp', 'drivetemp', 'pcspkr'):
            _cmd(['modprobe', '-q', m])
        if not qnap.hwmon('it8718'):
            _cmd(['modprobe', '-q', 'it87'])
        if not qnap.hwmon('it8718'):
            # noyaux récents : zone de l'IT8718 réservée par l'ACPI du BIOS ; même méthode que le pilote QNAP
            r = _cmd(['modprobe', 'it87', 'ignore_resource_conflict=1'])
            log('it87 chargé avec ignore_resource_conflict=1' if r and r.returncode == 0 else
                f'it87 : chargement impossible ({(r.stderr.strip() if r else "")})', syslog.LOG_WARNING)
        try:
            self.vent = qnap.Ventilateur()
            self.vent.regler(255)
        except OSError as e:
            self.erreurs['ventilateur'] = str(e)
            log(f'ventilateur : {e}', syslog.LOG_ERR)
        try:
            self.leds = qnap.It8718(qnap.PortIO())
            self.leds.initialiser()
            self.leds.etat(False, True)
        except OSError as e:
            self.leds = None
            self.erreurs['voyants'] = str(e)
            log(f'voyants : {e}', syslog.LOG_ERR)
        try:
            self.lcd = qnap.Lcd()
            self.lcd.demander_etat()
            self.lcd.retroeclairage(True)
            self.lcd.ligne(0, 'kstore ' + __version__)
            self.lcd.ligne(1, 'Demarrage...')
        except OSError as e:
            self.lcd = None
            self.erreurs['ecran'] = str(e)
            log(f'écran : {e}', syslog.LOG_ERR)
        self.hp = qnap.haut_parleur()
        log(f'{self.modele} : écran {"oui" if self.lcd else "non"}, voyants {"oui" if self.leds else "non"}, '
            f'ventilateur {"oui" if self.vent else "non"}, bip {"oui" if self.hp else "non"}')

    def arreter(self):
        """Service arrêté : ventilateur à fond, voyant orange fixe, écran allumé avec un message."""
        if self.vent:
            try:
                self.vent.regler(255)
            except OSError:
                pass
        if self.leds:
            try:
                self.leds.etat(True, True)
            except OSError:
                pass
        if self.lcd:
            try:
                self.lcd.retroeclairage(True)
                self.lcd.ligne(0, (self.info.get('nom') or 'kstore'))
                self.lcd.ligne(1, 'Service arrete')
            except OSError:
                pass
        if self.hp:
            try:
                qnap.tonalite(self.hp, 0)
            except OSError:
                pass

    # -------------------------------------------------------------------------------------------- mesures
    def capteurs(self):
        self.temps = qnap.temperatures()
        cible, self.raison = qnap.consigne(self.temps, self.reglages)
        if self.vent:
            try:
                self.tours = self.vent.tours()
                self.pwm = qnap.lisser(self.vent.pwm(), cible)
                self.vent.regler(self.pwm)
                self.erreurs.pop('ventilateur', None)
            except OSError as e:
                self.erreurs['ventilateur'] = str(e)
                try:
                    self.vent.regler(255)
                except OSError:
                    pass
        else:
            self.tours = None
        al = qnap.alertes(self.temps, self.reglages, self.tours, self.pwm, self.al_sys)
        if not self.vent:
            al.append(('warn', 'Ventilateur non pilote'))
        al += [('crit', f'Disque {n} : SMART') for n in self.smart]
        nouveaux_crit = {m for n, m in al if n == 'crit'} - self.crit_vus
        self.crit_vus = {m for n, m in al if n == 'crit'}
        if nouveaux_crit:
            log('alerte grave : ' + ', '.join(sorted(nouveaux_crit)), syslog.LOG_CRIT)
            self.reveiller(page_etat=True)
            if self.reglages['bip'] and self.hp:
                try:
                    qnap.tonalite(self.hp, 2000)
                    self.bip_fin = time.monotonic() + 1.5
                except OSError as e:
                    self.erreurs['bip'] = str(e)
        self.al = al
        if self.leds:
            for n in range(1, 9):
                try:
                    self.leds.baie(n, n in self.smart.values())
                except OSError:
                    pass
        self.voyant_etat()

    def systeme(self):
        ha = agent('ha.status')
        self.al_sys = alertes_systeme(ha)
        self.info = {'nom': socket.gethostname(), 'version': __version__, 'ip': ip_management(ha),
                     'capacite': capacite(),
                     'ha': {'cluster': ha.get('cluster'), 'texte': qnap.texte_ha(ha)} if ha and ha.get('enabled') else None}

    def voyant_etat(self):
        if not self.leds:
            return
        n = qnap.niveau(self.al)
        try:
            if n == 'ok':
                self.leds.etat(False, True)
            elif n == 'warn':
                self.leds.etat(True, True)
            else:
                self.leds.etat(self.clignote, False)
            self.erreurs.pop('voyants', None)
        except OSError as e:
            self.erreurs['voyants'] = str(e)

    # -------------------------------------------------------------------------------------------- écran
    def reveiller(self, page_etat=False):
        self.derniere_action = time.monotonic()
        if page_etat:
            self.page = 2
            self.affiche = None
        if self.lcd and not self.allume:
            try:
                self.lcd.retroeclairage(True)
            except OSError:
                pass
        self.allume = True

    def ecran(self, boutons: list[int]):
        if not self.lcd:
            return
        ps = qnap.pages({**self.info, 'alertes': self.al, 'temps': self.temps, 'tours': self.tours})
        if boutons:
            if not self.allume:
                self.reveiller()              # premier appui : rallume seulement
            else:
                self.derniere_action = time.monotonic()
                for b in boutons:
                    self.page = (self.page + (1 if b == qnap.BOUTON_SELECT else -1)) % len(ps)
                self.dernier_defilement = time.monotonic()
        now = time.monotonic()
        d = self.reglages['lcd_delai']
        if self.allume and d and now - self.derniere_action > d and qnap.niveau(self.al) != 'crit':
            try:
                self.lcd.retroeclairage(False)
            except OSError:
                pass
            self.allume = False
            self.page = 0
        if self.allume and now - self.dernier_defilement > PERIODE_PAGE and now - self.derniere_action > PERIODE_PAGE:
            self.page = (self.page + 1) % len(ps)
            self.dernier_defilement = now
        self.page %= len(ps)
        if ps[self.page] != self.affiche:
            try:
                self.lcd.ligne(0, ps[self.page][0])
                self.lcd.ligne(1, ps[self.page][1])
                self.affiche = ps[self.page]
                self.erreurs.pop('ecran', None)
            except OSError as e:
                self.erreurs['ecran'] = str(e)

    # -------------------------------------------------------------------------------------------- état publié
    def publier(self):
        n = qnap.niveau(self.al)
        st = {'modele': self.modele, 'version': __version__, 'ts': int(time.time()),
              'ecran': {'present': bool(self.lcd), 'repond': bool(self.lcd and self.lcd.vu), 'allume': self.allume,
                        'lignes': list(self.affiche) if self.affiche else None},
              'voyant': {'present': bool(self.leds),
                         'couleur': {'ok': 'vert', 'warn': 'orange', 'crit': 'rouge clignotant'}[n],
                         'baies_en_erreur': sorted(b for b in self.smart.values() if b)},
              'ventilateur': {'present': bool(self.vent), 'tours': self.tours, 'pwm': self.pwm, 'raison': self.raison},
              'temperatures': self.temps, 'alertes': [{'niveau': a, 'message': m} for a, m in self.al],
              'bip': {'present': bool(self.hp)}, 'erreurs': self.erreurs, 'reglages': self.reglages}
        tmp = qnap.ETAT + '.tmp'
        try:
            with open(tmp, 'w') as f:
                json.dump(st, f, ensure_ascii=False)
            os.chmod(tmp, 0o644)
            os.replace(tmp, qnap.ETAT)
        except OSError:
            pass

    # -------------------------------------------------------------------------------------------- boucle
    def tourner(self, arret):
        while not arret():
            now = time.monotonic()
            m = self._mtime()
            if m != self.mtime_reglages:
                self.mtime_reglages = m
                self.reglages = qnap.lire_reglages()
                log('réglages relus')
                self.t_capteurs = 0
            if now - self.t_smart >= PERIODE_SMART:
                self.t_smart = now
                self.smart = smart_en_defaut()
            if now - self.t_systeme >= PERIODE_SYSTEME:
                self.t_systeme = now
                self.systeme()
            if now - self.t_capteurs >= PERIODE_CAPTEURS:
                self.t_capteurs = now
                self.capteurs()
                self.publier()
            self.clignote = not self.clignote
            if qnap.niveau(self.al) == 'crit':
                self.voyant_etat()
            if self.bip_fin and now >= self.bip_fin:
                self.bip_fin = 0.0
                try:
                    qnap.tonalite(self.hp, 0)
                except OSError:
                    pass
            boutons = []
            if self.lcd:
                try:
                    r, _, _ = select.select([self.lcd.fileno()], [], [], 0.5)
                    if r:
                        boutons = self.lcd.lire()
                except OSError as e:
                    self.erreurs['ecran'] = str(e)
            else:
                select.select([], [], [], 0.5)
            self.ecran(boutons)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if '--detecter' in argv:
        return 0 if detecter_complet() else 1
    syslog.openlog('kstore-hw', syslog.LOG_PID, syslog.LOG_DAEMON)
    modele = detecter_complet()
    if not modele:
        log('machine non reconnue comme QNAP TS-x59 Pro : rien à faire')
        return 0
    f = Facade(modele)
    stop = {'v': False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(v=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(v=True))
    f.demarrer()
    try:
        f.tourner(lambda: stop['v'])
    finally:
        f.arreter()
    return 0


if __name__ == '__main__':
    sys.exit(main())
