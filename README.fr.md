# kstore

> ***« L'intelligence artificielle est formidable, ne lui faites pas confiance. »***
> kstore a été écrit avec l'aide d'une IA : malgré tous ses talents, elle se trompe parfois, exactement comme les
> humains. Vérifiez vos sauvegardes 😊

**kstore est un OS de stockage basé sur Debian 13 « trixie », entièrement administré par sa propre interface web
HTTPS.** Disques, volumes, partages NFS / SMB / iSCSI / NVMe-over-TCP, Active Directory, snapshots, réseau, haute
disponibilité et mises à jour : tout se fait dans le navigateur, avec un aperçu de chaque changement et un retour
arrière automatique en cas d'échec.

[English version](README.md) · [Releases (ISO, OVA, .deb)](https://github.com/gregoryrochevirt/kstore/releases/latest) · Licence : AGPL-3.0-or-later

---

## Captures d'écran

| | |
|---|---|
| **Connexion** (choix de la langue en haut à droite)<br>![Connexion](docs/captures/apercu/00-connexion.png) | **Tableau de bord**<br>![Tableau de bord](docs/captures/apercu/01-tableau-de-bord.png) |
| **Disques**<br>![Disques](docs/captures/apercu/02-disques.png) | **Volumes**<br>![Volumes](docs/captures/apercu/03-volumes.png) |
| **Partages NFS / SMB**<br>![Partages](docs/captures/apercu/04-partages.png) | **Journaux** (paquet de support, syslog distant)<br>![Journaux](docs/captures/apercu/07-journaux.png) |
| **Haute disponibilité, actif / actif avec témoin**<br>![HA actif / actif](docs/captures/apercu/05-haute-disponibilite-actif-actif.png) | **Haute disponibilité, 3 nœuds**<br>![HA 3 nœuds](docs/captures/apercu/06-haute-disponibilite-3-noeuds.png) |
| **Mises à jour**<br>![Mises à jour](docs/captures/apercu/08-mises-a-jour.png) | **À propos de kstore** (après « Vérifier les mises à jour »)<br>![À propos](docs/captures/apercu/09-a-propos.png) |
| **Façade QNAP** (maquette, données simulées)<br>![Matériel QNAP](docs/captures/apercu/10-materiel-qnap-maquette.png) | **En anglais** : tableau de bord<br>![Dashboard](docs/captures/apercu/20-en-dashboard.png) |

## Fonctionnalités

**Stockage**
- Disques avec santé SMART, LVM (pools fins), ext4 / XFS, RAID mdadm, ZFS (DKMS, dépôt contrib de Debian).
- Snapshots planifiés avec rétention (LVM fin ou ZFS), exposables en « Versions précédentes » Windows.
- Quotas projet ext4 / XFS.

**Partages**
- Exports NFS v3 / v4.2, partages SMB avec ACL POSIX (comptes locaux ou groupes AD), cibles iSCSI (LIO, CHAP et
  CHAP mutuel), sous-systèmes NVMe-over-TCP.

**Identités et accès**
- Utilisateurs et groupes locaux, jonction Active Directory (winbind), connexion Keycloak / OpenID Connect facultative
  avec correspondance groupes → rôles (admin / operator / reader).
- Compte admin local de secours avec TOTP toujours disponible ; jetons d'API ; journal d'audit infalsifiable (chaîné
  en SHA-256, aussi envoyé à syslog).

**Changements sûrs**
- Chaque changement suit *état désiré → plan → apply* : le plan s'affiche avant d'être appliqué, les opérations
  destructives demandent le nom de l'objet (et un code TOTP), une étape en échec défait tout ce qui a été fait.
- Les changements réseau (bonds, VLAN, MTU, IPv6, routes statiques, DNS, pare-feu nftables) sont d'abord essayés,
  puis défaits automatiquement après 120 s sans confirmation.
- Sauvegarde / restauration chiffrée de toute la configuration.

**Haute disponibilité**
- **Actif / passif** : deux nœuds, réplication bloc synchrone (DRBD, protocole C), adresse de stockage flottante,
  bascule automatique après 10 s, mode maintenance avec bascule propre, remplacement d'un nœud perdu.
- **Actif / actif avec témoin** : chaque nœud sert sa moitié des données (adresses A et B) et reprend l'autre si son
  pair tombe ; un petit nœud témoin départage.
- **3 nœuds sans témoin** : trois ressources répliquées en anneau, quorum 2 sur 3.
- Réseaux de management, de stockage et de réplication séparables ; schémas clairs du cluster et de son raccordement,
  qui suivent l'état réel.

**Exploitation**
- Mises à jour des paquets Debian (liste, sécurité, blocage, journal apt en direct) et de kstore lui-même, avec
  contrôle SHA-256 et retour automatique à la version précédente si le contrôle de santé échoue. **Rien ne s'installe
  jamais automatiquement.** kstore vérifie une fois par jour (réglable de 1 à 168 h) s'il existe une nouvelle version.
  Une installation neuve interroge les releases GitHub publiques de ce dépôt (sans jeton) ; un projet GitLab,
  n'importe quel serveur HTTP ou un `.deb` envoyé à la main peuvent la remplacer.
- Page Journaux : paquet de logs de support téléchargeable et envoi vers un serveur syslog distant (UDP, TCP ou TLS).
- **QNAP TS-x59 Pro / Pro+** : écran LCD et boutons de façade, voyants d'état et des baies, ventilateur piloté par
  les températures du processeur, de la carte et des disques, bip sur alerte grave. Sur toute autre machine ce service
  reste inactif.
- Interface en **français et en anglais** (choix par utilisateur, langue du navigateur par défaut).

## Installation

Télécharger les fichiers de la [dernière release](https://github.com/gregoryrochevirt/kstore/releases/latest) et les
contrôler avec `SHA256SUMS` (`sha256sum -c SHA256SUMS --ignore-missing`).

| Fichier | Usage |
|---|---|
| `kstore-X.Y.Z-amd64.iso` | Installation entièrement automatique sur machine physique ou VM (Debian 13 netinst + preseed). |
| `kstore-X.Y.Z.ova` | Machine virtuelle prête à l'emploi (construite et testée sur VMware vSphere). |
| `kstore_X.Y.Z_all.deb` | Paquet pour un Debian 13 existant ; sert aussi aux mises à jour. |

### ISO

> ⚠️ L'installateur ne pose **aucune question** : il efface le **plus petit disque** de la machine et y installe
> Debian 13 + kstore (LVM, GPT, UEFI ou BIOS). Les disques de données s'ajoutent ensuite (ou restent intacts : seul
> le plus petit disque est utilisé).

1. Démarrer la machine sur l'ISO (réseau DHCP avec accès Internet à `deb.debian.org`, qui fournit les paquets, ZFS
   compris). Le Secure Boot doit être désactivé (module ZFS non signé).
2. À la fin, la machine redémarre ; la console affiche `https://<ip>/` et un **code d'enrôlement**.
3. Ouvrir cette adresse, saisir le code, scanner le QR TOTP et créer le compte admin local.

SSH est fermé par défaut (clé seulement, compte console verrouillé) ; un accès SSH de maintenance s'ouvre
temporairement depuis *Accès & sécurité*.

### OVA

Importer l'OVA (construite en 4 vCPU / 8 Go de RAM / un disque système de 40 Go, à ajuster), ajouter les disques de données, démarrer :
chaque copie régénère ses clés SSH d'hôte, son certificat et son identifiant machine, puis affiche un code
d'enrôlement en console. Sous VMware, poser `disk.EnableUUID = TRUE` (VM éteinte) pour que les disques de données
aient des noms `/dev/disk/by-id` stables.

### Paquet Debian

Sur un Debian 13 neuf (main + contrib) :

```sh
sudo apt install ./kstore_X.Y.Z_all.deb          # toutes les dépendances viennent de l'archive Debian
sudo apt install zfs-dkms zfsutils-linux linux-headers-amd64   # facultatif, pour ZFS
```

kstore prend en charge le réseau (netplan + systemd-networkd), Samba, NFS et LIO : à installer sur une machine dédiée.

## Architecture en bref

- `kstore-agent` : moteur root, joignable seulement par une socket Unix, qui expose une liste fermée d'opérations
  (relevé, plan, application, retour arrière).
- `kstore-api` : application FastAPI et interface SPA en JavaScript sans framework, sous un utilisateur sans
  privilège, HTTPS sur le port 443.
- `kstore-ctl` : outil console (`enroll-code`, `reset-admin`, `seal`…).
- Tout vient de l'archive Debian 13 : aucun conteneur, aucun dépôt externe.

Construction depuis les sources : `packaging/build-deb.sh` (`.deb` reproductible), `iso/build-iso.sh --profile
kstore --deb <deb> --out <iso>` (ISO d'installation). Tests unitaires : `python3 -m pytest -q tests/unit`.

## Licence et auteurs

kstore est un logiciel libre sous **GNU Affero General Public License v3.0 ou ultérieure** (voir [LICENSE](LICENSE)).
Les icônes Lucide sont sous licence ISC.

Auteurs : **Gregory Roche et Claude Code**.
