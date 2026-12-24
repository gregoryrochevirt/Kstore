"""Accusés « tickle » après une prise d'adresse en haute disponibilité (méthode de CTDB, Samba).

Quand un nœud tombe brutalement, les clients gardent leur connexion TCP vers l'adresse du cluster et ne la
retentent qu'au rythme de la retransmission TCP, qui double à chaque essai (0,2 s, 0,4 s … 25,6 s, 51,2 s) : au
banc du 2026-12-24, l'adresse était reprise 31 s après la panne mais le client NFS n'a réessayé que 22 s plus tard
(53 s au total). Le nœud qui reprend l'adresse envoie à chaque client connu un segment ACK hors fenêtre (numéros 0) :
le client répond par un ACK portant ses vrais numéros, auquel le nouveau nœud, qui n'a pas cette connexion, répond
par un RST ; le client rouvre aussitôt sa connexion. Origine : CTDB (« tickle ACK », samba-cvs 2007, rev 357 ;
ctdb_sys_send_tcp). Bibliothèque standard seulement, root (socket brute).
"""
from __future__ import annotations

import ipaddress
import socket
import struct

PORTS = (2049, 445, 3260, 4420)     # NFS, SMB, iSCSI, NVMe/TCP : services servis sur l'adresse du cluster
MAX = 64                            # connexions annoncées par ressource (battement UDP du démon)
FENETRE = 1234


def _somme(data: bytes) -> int:
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def segment(src: str, dst: str, sport: int, dport: int) -> bytes:
    """En-tête TCP (20 octets) d'un ACK seq 0 / ack 0 de src:sport vers dst:dport, somme de contrôle comprise."""
    sans = struct.pack('!HHIIBBHHH', sport, dport, 0, 0, 5 << 4, 0x10, FENETRE, 0, 0)
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack('!BBH', 0, socket.IPPROTO_TCP, len(sans))
    return sans[:16] + struct.pack('!H', _somme(pseudo + sans)) + sans[18:]


def valides(conns) -> list[tuple[str, int, int]]:
    """[[ip client, port client, port serveur], …] reçu du pair : IPv4, ports bornés, services connus, MAX au plus."""
    out = []
    for x in conns or []:
        try:
            ip, cport, sport = str(ipaddress.IPv4Address(str(x[0]))), int(x[1]), int(x[2])
        except (ValueError, TypeError, IndexError):
            continue
        if 0 < cport < 65536 and sport in PORTS and (ip, cport, sport) not in out:
            out.append((ip, cport, sport))
    return out[:MAX]


def envoyer(vip: str, conns, fois: int = 3) -> int:
    """Envoie les accusés depuis vip (adresse déjà posée ici) ; rend le nombre de segments envoyés."""
    n = 0
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    try:
        s.bind((vip, 0))
        for _ in range(fois):
            for ip, cport, sport in valides(conns):
                try:
                    s.sendto(segment(vip, ip, sport, cport), (ip, 0))
                    n += 1
                except OSError:
                    pass
    finally:
        s.close()
    return n


def lire_ss(texte: str, local: str | None = None) -> list[list]:
    """Sortie de « ss -Htn state established » → [[ip client, port client, port serveur]] (IPv4, ports PORTS ;
    local : seulement les connexions vers cette adresse)."""
    out = []
    for l in texte.splitlines():
        f = l.split()
        if len(f) < 4:
            continue
        loc, pair = f[-2], f[-1]
        try:
            lip, lport = loc.rsplit(':', 1)
            pip, pport = pair.rsplit(':', 1)
            lport, pport = int(lport), int(pport)
            lip = lip.strip('[]').removeprefix('::ffff:')
            pip = str(ipaddress.IPv4Address(pip.strip('[]').removeprefix('::ffff:')))
        except ValueError:
            continue
        if lport in PORTS and (local is None or lip == local) and [pip, pport, lport] not in out:
            out.append([pip, pport, lport])
    return out[:MAX]
