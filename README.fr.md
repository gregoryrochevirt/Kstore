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

Instance de démonstration avec des données d'exemple (noms génériques, adresses de documentation), thèmes clair et
sombre, français et anglais.

| | |
|---|---|
| **Tableau de bord** (thème clair)<br>![Tableau de bord](docs/screenshots/dashboard-fr-light.png) | **Tableau de bord** en anglais, thème sombre<br>![Dashboard](docs/screenshots/dashboard-en-dark.png) |
| **Disques** : SMART, membres RAID et disque de secours, pool ZFS, groupes LVM<br>![Disques](docs/screenshots/disks-en-light.png) | **Volumes** : LVM fin, XFS, datasets et zvols ZFS, quotas de dossier et par utilisateur<br>![Volumes](docs/screenshots/volumes-en-dark.png) |
| **Partages NFS / SMB**<br>![Partages](docs/screenshots/shares-en-light.png) | **iSCSI / NVMe-over-TCP**<br>![iSCSI / NVMe](docs/screenshots/block-fr-dark.png) |
| **Snapshots** : politiques planifiées et rétention<br>![Snapshots](docs/screenshots/snapshots-en-dark.png) | **Réseau** : agrégats, VLAN, ponts, essai avec retour arrière automatique<br>![Réseau](docs/screenshots/network-en-light.png) |
| **Ports et flux réseau**, cluster HA à 2 nœuds et témoin<br>![Ports](docs/screenshots/ports-fr-light.png) | **Ports**, kstore seul (anglais)<br>![Ports](docs/screenshots/ports-en-dark.png) |
| **Page À propos** (thème sombre)<br>![À propos](docs/screenshots/about-fr-dark.png) | **About** en anglais, thème clair<br>![About](docs/screenshots/about-en-light.png) |
| **Mon compte** (anglais, sombre) : mot de passe, double authentification avec QR code<br>![Mon compte](docs/screenshots/account-en-dark.png) | **Assistant de premier démarrage** : code d'enrôlement, compte administrateur, double authentification, machine, accès centralisé<br>![Assistant](docs/screenshots/setup-fr-light.png) |

Haute disponibilité, captures d'un cluster de test (adresses masquées) :

| | |
|---|---|
| **Haute disponibilité, actif / actif avec témoin**<br>![HA actif / actif](docs/captures/apercu/05-haute-disponibilite-actif-actif.png) | **Haute disponibilité, 3 nœuds**<br>![HA 3 nœuds](docs/captures/apercu/06-haute-disponibilite-3-noeuds.png) |

## Fonctionnalités

**Stockage**
- Disques avec santé SMART, LVM (pools fins), ext4 / XFS, RAID mdadm, ZFS (DKMS, dépôt contrib de Debian).
- Snapshots planifiés avec rétention (LVM fin ou ZFS), exposables en « Versions précédentes » Windows.
- Quotas : limite et réservation des datasets ZFS, quotas de dossiers, quotas par utilisateur (ZFS, ext4, XFS).
- Compression et déduplication par volume : ZFS (lz4, zstd) ou LVM avec VDO.
- JBOD (LVM étalé, ZFS sans redondance ou mergerfs), disques de secours (RAID et ZFS), cache SSD (cache et journal
  ZFS, lvmcache).
- Assistants pour **remplacer un disque** et **agrandir avec des disques plus gros** un par un ; vérifications RAID,
  scrubs ZFS et tests SMART longs planifiés, avec historique.
- **Agrégation de capacité** : un nœud tête réunit ses disques et ceux exportés en iSCSI par des nœuds membres et les
  sert sur une seule adresse ; deux agrégats peuvent former un cluster actif / passif.

**Partages**
- Exports NFS v3 / v4.2, partages SMB avec ACL POSIX (comptes locaux ou groupes AD), cibles iSCSI (LIO, CHAP et
  CHAP mutuel), sous-systèmes NVMe-over-TCP.
- Corbeille SMB par partage (rétention, exclusions, taille maximale) et « Versions précédentes » Windows à partir des
  snapshots.
- Passerelle de **stockage objet compatible S3** en HTTPS (bucket = dossier d'un volume, clés limitées à certains
  buckets ou en lecture seule).
- **Réplication hors site** vers un autre kstore : planifiée, incrémentale (envoi ZFS ou snapshot + rsync), reprise
  après coupure, par un SSH dédié et restreint, avec rétention et limite de débit.

**Identités et accès**
- Utilisateurs et groupes locaux, jonction Active Directory (winbind) pour les partages.
- Connexion à l'interface web : compte local, Keycloak / OpenID Connect facultatif et Active Directory en LDAPS
  facultatif (compte de liaison, groupes imbriqués), chacun avec correspondance groupes → rôles (admin / operator /
  reader). Les méthodes d'accès s'activent dans *Accès & sécurité*.
- Compte admin local de secours toujours disponible, double authentification TOTP facultative (QR code) ; page
  *Mon compte* (mot de passe, activer / désactiver la double authentification) ; jetons d'API ; journal d'audit
  infalsifiable (chaîné en SHA-256, aussi envoyé à syslog).

**Changements sûrs**
- Chaque changement suit *état désiré → plan → apply* : le plan s'affiche avant d'être appliqué, les opérations
  destructives demandent le nom de l'objet (et un code TOTP), une étape en échec défait tout ce qui a été fait.
- Les changements réseau (bonds, VLAN, MTU, IPv6, routes statiques, DNS, pare-feu nftables) sont d'abord essayés,
  puis défaits automatiquement après 120 s sans confirmation.
- Sauvegarde / restauration chiffrée de toute la configuration.
- **Fichier de configuration** (YAML ou JSON, schéma JSON publié) : exporter toute la configuration, l'importer avec
  les différences section par section, ou laisser une machine neuve se configurer seule au premier démarrage (clé USB
  / CD, URL, propriétés de la VM). Les secrets ne sont jamais en clair. L'appli autonome **kstore-config** (Windows
  x64 et Linux, hors ligne) crée et vérifie ces fichiers avec exactement les mêmes règles.

**Haute disponibilité**
- **Actif / passif** : deux nœuds, réplication bloc synchrone (DRBD, protocole C), adresse de stockage flottante,
  bascule automatique après 5 s de silence, remplacement d'un nœud perdu. Un cluster ne sert que son disque
  répliqué : le stockage local (RAID, groupe LVM ou pool ZFS sur un disque non répliqué) est refusé à la création ou à
  l'ajout d'un nœud.
- **Mode maintenance par étapes** : bascule, puis coupure propre de la réplication, puis du lien HA (l'autre nœud
  continue sans alerte) ; à la sortie, lien HA d'abord, puis resynchronisation, et seulement ensuite remise en service
  du nœud. Un cluster entier peut aussi être arrêté et remis en service proprement. Réglages DRBD ajustables et gardés
  au redémarrage.
- **Actif / actif avec témoin** : chaque nœud sert sa moitié des données (adresses A et B) et reprend l'autre si son
  pair tombe ; un petit nœud témoin départage.
- **3 nœuds sans témoin** : trois ressources répliquées en anneau, quorum 2 sur 3.
- Réseaux de management, de stockage et de réplication séparables ; schémas clairs du cluster et de son raccordement,
  qui suivent l'état réel.

**Intégration VMware vCenter**
- Le [plugin kstore pour vCenter](https://github.com/gregoryrochevirt/kstore-vcenter) (appliance séparée) gère kstore
  depuis le vSphere Client : datastores NFS et VMFS (iSCSI), snapshots, capacité, bonnes pratiques ESXi, et
  déploiement de kstore (nœud seul ou cluster HA) en VM ou sur des serveurs physiques par leur BMC.
- Il utilise un **jeton d'API vSphere** dédié (*Accès & sécurité*) qui n'atteint que les datastores qu'il a créés ; le
  reste de kstore lui est inaccessible. Les deux nœuds d'un cluster HA présentent le même certificat HTTPS.
- L'ISO comporte un **emplacement de configuration** qu'un outil de déploiement remplit en place (sans reconstruire
  l'ISO), et les cartes réseau peuvent être désignées par leur adresse MAC dans le fichier de configuration.

**Exploitation**
- Mises à jour des paquets Debian (liste, sécurité, blocage, journal apt en direct) et de kstore lui-même, avec
  contrôle SHA-256 et retour automatique à la version précédente si le contrôle de santé échoue. **Rien ne s'installe
  jamais automatiquement.** kstore vérifie une fois par jour (réglable de 1 à 168 h) s'il existe une nouvelle version.
  Une installation neuve interroge les releases GitHub publiques de ce dépôt (sans jeton) ; un projet GitLab,
  n'importe quel serveur HTTP ou un `.deb` envoyé à la main peuvent la remplacer.
- Page Journaux : paquet de logs de support téléchargeable et envoi vers un serveur syslog distant (UDP, TCP ou TLS).
- **Alertes par e-mail** (relais SMTP, Gmail avec mot de passe d'application, Microsoft 365 / Outlook.com en
  OAuth 2.0) : un e-mail par problème, rappels, e-mail « résolu », et rapport programmé quotidien ou hebdomadaire.
  **Métriques Prometheus** sur `/metrics` (protégées par jeton).
- **Édition clé USB** : système en lecture seule qui tourne en RAM, configuration écrite seulement quand elle change
  (environ 2 Mo par heure mesurés), images système A/B avec retour automatique à l'ancienne si une mise à jour ne
  démarre pas. Les mises à jour kstore et Debian (`apt upgrade`) se font depuis la page Mises à jour, qui construit la
  nouvelle image ; un `apt` lancé à la main ne vit qu'en RAM et disparaît au redémarrage.
- **QNAP TS-x59 Pro / Pro+** : écran LCD et boutons de façade, voyants d'état et des baies, ventilateur piloté par
  les températures du processeur, de la carte et des disques, bip sur alerte grave. Sur toute autre machine ce service
  reste inactif.
- Interface en **français et en anglais** (choix par utilisateur, langue du navigateur par défaut).
- **Thèmes clair et sombre** : thème du système par défaut, suivi en direct ; sélecteur Automatique / Clair / Sombre
  dans la barre du haut et sur la page de connexion, gardé par le navigateur ; thème posé avant le premier affichage
  (aucun flash). L'assistant de configuration `kstore-config` et les documents HTML suivent les mêmes règles.

## Installation

Télécharger les fichiers de la [dernière release](https://github.com/gregoryrochevirt/kstore/releases/latest) et les
contrôler avec `SHA256SUMS` (`sha256sum -c SHA256SUMS --ignore-missing`).

| Fichier | Usage |
|---|---|
| `kstore-X.Y.Z-amd64.iso` | Installation sur machine physique ou VM (Debian 13 netinst) : assistant, fichier de configuration ou entièrement automatique. |
| `kstore-X.Y.Z.ova` | Machine virtuelle prête à l'emploi (construite et testée sur VMware vSphere). |
| `kstore_X.Y.Z_all.deb` | Paquet pour un Debian 13 existant ; sert aussi aux mises à jour. |
| `kstore-X.Y.Z-usb-amd64.img.xz` | Image pour clé USB (8 Go ou plus), BIOS et UEFI. |
| `kstore-config-X.Y.Z-linux-amd64`, `kstore-config-X.Y.Z-windows-x64.exe` | Éditeur autonome du fichier de configuration. |

### ISO

L'entrée de démarrage par défaut est un **assistant d'installation** (langue, clavier, fuseau, disque système avec
miroir RAID 1 en option, réseau de management en DHCP / IP fixe / VLAN, nom, mot de passe admin, fichier de
configuration facultatif) ; avec un fichier de configuration complet, il ne pose aucune question.

> ⚠️ L'entrée **automatique** ne pose **aucune question** : elle efface le **plus petit disque** de la machine et y
> installe Debian 13 + kstore (LVM, GPT, UEFI ou BIOS).

1. Démarrer la machine sur l'ISO (réseau DHCP avec accès Internet à `deb.debian.org`, qui fournit les paquets, ZFS
   compris). Le Secure Boot doit être désactivé (module ZFS non signé).
2. À la fin, la machine redémarre ; la console affiche `https://<ip>/` et un **code d'enrôlement**.
3. Ouvrir cette adresse : l'assistant de premier démarrage demande le code, puis crée le compte administrateur, la
   double authentification (TOTP, QR code avec le secret écrit dessous, facultative), règle la machine (nom, fuseau
   horaire, NTP) et, en option, la connexion Keycloak ou Active Directory. Le compte console `kstore-ops` prend le
   même mot de passe.

SSH est fermé par défaut (clé seulement) ; un accès SSH de maintenance s'ouvre temporairement depuis *Accès &
sécurité*. En console, `kstore-ops` ne peut lancer que `sudo kstore-ctl reset-admin` et `sudo kstore-ctl enroll-code`
(sudo complet seulement pendant l'ouverture de l'accès SSH de maintenance).

### OVA

Importer l'OVA (construite en 4 vCPU / 8 Go de RAM / un disque système de 40 Go, à ajuster), ajouter les disques de données, démarrer :
chaque copie régénère ses clés SSH d'hôte, son certificat et son identifiant machine. Les propriétés de déploiement
fixent le nom d'hôte, l'adresse IPv4 / préfixe (vide = DHCP), la passerelle, les DNS, le domaine de recherche, le NTP,
l'identifiant et le mot de passe administrateur, et « Activer la double authentification (TOTP) » (décochée par
défaut ; cochée, le QR code s'affiche à la première connexion). Le mot de passe administrateur est aussi celui du
compte console `kstore-ops`, qui sert au secours (`sudo kstore-ctl reset-admin`). Sans mot de passe, la console
affiche un code d'enrôlement. Sous VMware, poser `disk.EnableUUID = TRUE` (VM éteinte) pour que les disques de données
aient des noms `/dev/disk/by-id` stables.

### Paquet Debian

Sur un Debian 13 neuf (main + contrib) :

```sh
sudo apt install ./kstore_X.Y.Z_all.deb          # toutes les dépendances viennent de l'archive Debian
sudo apt install zfs-dkms zfsutils-linux linux-headers-amd64   # facultatif, pour ZFS
```

kstore prend en charge le réseau (netplan + systemd-networkd), Samba, NFS et LIO : à installer sur une machine dédiée.

## Ports réseau

Tous les ports TCP et UDP utilisés par kstore (source → destination, sens, service, besoin, chiffrement, valeur par
défaut et où la changer), avec un schéma par façon de déployer (kstore seul, cluster HA à 2 nœuds et témoin,
réplication vers un 3e site, vCenter et plugin kstore-vcenter) et des règles de pare-feu prêtes à copier :
[docs/ports.md](docs/ports.md), version illustrée en français et en anglais, thèmes clair et sombre :
[docs/ports.html](docs/ports.html). La même page est dans l'interface : **Administration → Ports**.

En résumé : interface et API en HTTPS sur 443/TCP ; NFS 4.1 / 4.2 sur 2049/TCP (NFS 3 : 111, 20048, 32765, 32803/TCP
et 111, 20048, 32765, 32769/UDP, ports fixés par kstore) ; SMB 445/TCP ; iSCSI 3260/TCP ; NVMe/TCP 4420/TCP ;
S3 9000/TCP ; haute disponibilité : DRBD 7789-7791/TCP, kstore-ha 7795/UDP et TCP, témoin 7796/UDP.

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
