# Journal des versions de kstore

Les notes de chaque section sont reprises telles quelles dans les releases et affichées par le bouton
« Mettre à jour kstore » (page Mises à jour).

## 1.7.6 — 2026-12-26 — Écran de connexion
- **Lien « À propos de kstore » de l'écran de connexion** : l'icône touchait le texte ; elle en est séparée et centrée sur la ligne, en français et en anglais, en clair et en sombre.
- **Appli kstore-config** : version alignée sur celle de kstore (1.7.6).

## 1.7.5 — 2026-12-26 — Administration commune des applis
- **Connexion Active Directory (LDAPS) à l'interface** : page Accès & sécurité, carte « Active Directory (LDAPS) » : serveurs (essayés dans l'ordre), base de recherche, attribut de l'identifiant (`sAMAccountName` ou `userPrincipalName`), compte de liaison en lecture (mot de passe jamais relu), certificat de l'autorité facultatif, StartTLS sur le port 389 en option, et groupes qui donnent les rôles Administrateur, Opérateur et Lecture (`dl-stockage-fc`, `dl-stockage-rw`, `dl-stockage-ro` par défaut, groupes imbriqués compris). Bouton « Tester » (liaison et, en option, un compte et ses groupes). Le rôle est recalculé à chaque requête ; un compte retiré des groupes perd l'accès. Les opérations destructives redemandent le mot de passe AD.
- **Méthodes d'accès** : un tableau en tête de la page Accès & sécurité active ou désactive Keycloak (OIDC) et Active Directory ; le compte local de secours reste toujours actif. Les comptes locaux sont listés avec leur rôle, leur double authentification et leur dernière connexion.
- **Page « Mon compte »** (menu utilisateur) : identifiant, rôle, méthode de connexion ; changement du mot de passe (le compte console `kstore-ops` prend le même) ; activation de la double authentification avec QR code, secret et lien otpauth, ou désactivation avec un code.
- **Menus communs aux applis** : Administration dans l'ordre Accès & sécurité, Système, Mises à jour, Configuration, Alertes, Journaux, Audit, Ports, avec « À propos » en pied de menu ; menu utilisateur Mon compte, Langue, Thème, À propos, Déconnexion.
- **À propos en page** (et non plus en fenêtre) : version, auteurs, licence, dépôt, archive des sources de la version et vérification des mises à jour. Elle s'ouvre aussi sans session depuis l'écran de connexion (sans les informations de mise à jour).
- **Assistant de premier démarrage en 6 étapes communes** : Code d'enrôlement, Compte administrateur, Double authentification, Machine (nom, fuseau, NTP), Accès centralisé (Keycloak, Active Directory, facultatif), Terminé. Le compte console `kstore-ops` prend le mot de passe choisi dans l'assistant.
- **API commune** `/api/v1/…` : `setup/status|start|account|totp|machine|access|finish`, `auth/login|logout|methods`, `me`, `me/password`, `me/totp/*`, `access`, `about`, et les noms communs de système, mises à jour, configuration, journaux et audit (les anciens chemins restent). Les refus portent une clé commune (`auth.totp_requis`, `auth.reauth`, `compte.mdp_court`…).
- **OVA : libellés des propriétés en français et en anglais** (`ovf:msgid` et `<Strings xml:lang="en-US">`) au lieu d'un libellé « FR / EN » ; vCenter affiche la langue du client.
- **Compte console kstore-ops : sudo limité** à `kstore-ctl reset-admin` et `kstore-ctl enroll-code` (secours en console). Le sudo complet n'existe que pendant l'ouverture de l'accès SSH de maintenance, ou si une clé SSH a été donnée à la construction. Fermer l'accès SSH ne verrouille plus le mot de passe console de secours.
- **Dépendance** : `python3-ldap3` (archive Debian 13) pour la connexion Active Directory.
- **Sauvegarde de la configuration** : réglages Active Directory de l'interface et comptes sans double authentification inclus.

## 1.7.4 — 2026-12-26 — Accès administrateur commun aux appliances
- **QR code toujours affiché avec le secret dessous** : l'écran de création du compte administrateur (assistant de premier démarrage) et l'enrôlement d'un compte défini par l'OVA ou par le fichier de configuration montrent le QR code (SVG généré par le serveur), puis le secret TOTP en texte par groupes de 4 caractères, puis l'URI otpauth. En français et en anglais, en clair et en sombre (QR code sur fond blanc). Le QR code n'est plus jamais omis en silence : la bibliothèque manquante est une erreur.
- **Double authentification facultative** : case « Activer la double authentification (TOTP) » à la création du compte (cochée par défaut dans l'assistant). Décochée, le compte se connecte par identifiant et mot de passe, et les opérations destructives demandent le mot de passe du compte au lieu du code TOTP. Un compte sans secret TOTP et sans ce choix explicite reste refusé, comme avant.
- **Propriétés de déploiement de l'OVA** (communes aux appliances) : nom d'hôte, adresse IPv4 / préfixe (vide = DHCP), passerelle, DNS, domaine de recherche, NTP, identifiant administrateur (défaut `kstore-admin`), mot de passe administrateur (12 caractères au moins) et « Activer la double authentification (TOTP) » (décochée par défaut). Libellés en français et en anglais, rangés par catégorie (Système, Réseau, Compte administrateur, Fichier de configuration). Le fichier de configuration (`kstore.config`, `kstore.config_url`) reste prioritaire. Sans mot de passe : code d'enrôlement sur la console, comme avant.
- **Compte console kstore-ops** : il prend le mot de passe administrateur donné à l'OVA. La procédure de secours (connexion en console puis `sudo kstore-ctl reset-admin`) est donc utilisable sur une OVA.
- **Bannière de la console** en français et en anglais : adresse de l'interface, compte administrateur, code d'enrôlement s'il y en a un, et procédure de secours. Avant, une fois le compte créé, la console n'indiquait plus que l'adresse.

## 1.7.3 — 2026-12-25 — Ports et flux réseau
- **Page Ports** (Administration → Ports) : tous les ports TCP et UDP utilisés par kstore, avec la source, la destination, le sens d'ouverture de la connexion, le service, le besoin (obligatoire ou optionnel), le chiffrement, la valeur par défaut et l'endroit où la changer. Un schéma par façon de déployer : kstore seul, cluster HA à 2 nœuds et témoin, réplication vers un 3e site, vCenter et plugin kstore-vcenter. TCP et UDP se distinguent par la couleur et le trait. Tableau filtrable, écoutes locales et ports absents de kstore, règles de pare-feu prêtes à copier (nftables sur kstore, exemple côté client). En français et en anglais, en clair et en sombre.
- **Documentation des ports** : `docs/ports.md`, page autonome `docs/ports.html` (français / anglais, clair / sombre, sans flash) et un SVG par schéma dans `docs/ports/`. Tout est généré par `tools/docs/schema-ports.py`, qui refuse un lien non relié à ses boîtes, un texte qui déborde (en français comme en anglais) ou un port dessiné absent du tableau.
- **À propos** : le lien de la licence ouvre le fichier `LICENSE` du dépôt d'où viennent les mises à jour (GitHub ou GitLab, branche `main`) ; texte de la licence sur gnu.org pour une source HTTP ou un fichier déposé. Le libellé « Serveur HTTP » de la source des mises à jour est traduit en anglais.

## 1.7.2 — 2026-12-25
- **Intégration vCenter** : nouvelle API `/api/v1/vsphere` pour le plugin kstore de vCenter. Elle crée, agrandit et supprime des datastores NFS (export `rw`, `sync`, `no_root_squash`) ou iSCSI (une cible par datastore, LUN 0, accès par IQN d'initiateur), remplace la liste des hôtes autorisés, prend, supprime et restaure des snapshots. Chaque opération passe par le plan habituel, avec retour arrière automatique, révision et journal d'audit.
- **Jeton d'API « vSphere (stockage) »** (page Accès & sécurité) : il ne sert qu'à cette API et ne touche qu'aux datastores qu'elle a créés (volumes `vs-…`). Tout le reste de kstore lui est refusé. La suppression demande le nom du datastore.
- **Place libre d'un groupe avec pool fin** : l'API vSphere donne la place libre du pool fin (volumes fins et snapshots) à côté de l'espace libre du groupe (volumes épais). La capacité libre du système en tient compte ; avant, seul l'espace hors du pool était compté.
- **MTU des adresses** : l'API vSphere donne le MTU de chaque adresse de kstore (`adresses[].mtu`). Le plugin vCenter s'en sert pour contrôler le MTU de bout en bout entre les hôtes ESXi et kstore.
- **Contrôle de révision** : chaque lecture donne la révision de la configuration ; une écriture envoyée avec `If-Match` est refusée (412) si la configuration a changé entre-temps.
- **Intégration vCenter** (page Accès & sécurité, désactivée par défaut) : les vCenter listés peuvent afficher les pages de l'interface dans un cadre. L'API n'est jamais concernée.
- **Empreinte du certificat** : un certificat remplacé juste après le précédent n'est plus confondu avec lui (cache de l'empreinte fondé sur le fichier et non sur sa seule date). Le test de recopie du certificat au pair échouait de temps en temps pour cette raison.
- **ISO : emplacement de configuration** (`/kstore/config-slot.bin`) : un outil de déploiement écrit le fichier de configuration directement dans une copie de l'ISO, sans la reconstruire ni toucher à l'amorçage. L'installation est alors automatique, comme avec `--config`.
- **ISO : cartes réseau désignées par adresse MAC** dans le fichier de configuration : l'installateur remplace chaque MAC par le nom de la carte avant de valider le fichier. Le plugin vCenter s'en sert pour installer kstore sur un serveur physique par sa BMC, qui ne connaît que les MAC.
- **Occupation des volumes fins** : les pourcentages de LVM (`data_percent` d'un volume fin ou du pool fin) ne sont plus tronqués à l'entier : un LUN occupé à 0,43 % était annoncé vide, et l'espace occupé d'un volume iSCSI fin (API vSphere, tableau de bord) était faux.
- **Haute disponibilité** : les nœuds d'un cluster présentent maintenant le même certificat HTTPS, celui du nœud actif. Un certificat importé ou régénéré sur l'actif est recopié sur le pair.
- **ISO : chargeur de démarrage sur le disque système choisi** : l'installateur posait GRUB sur le premier disque vu par le noyau (`grub-installer/bootdev default`). Quand le disque système n'était pas le premier (ordre d'énumération variable d'un démarrage à l'autre, disque le plus petit choisi en installation automatique), l'installation s'arrêtait sur « Installer le programme de démarrage GRUB » (disque de données vierge : « Can't read partition table ») ; en BIOS, GRUB aurait été écrit sur le mauvais disque. Le disque choisi (et son miroir RAID 1) est maintenant désigné explicitement. Constaté lors d'une installation par BMC sur un serveur à deux disques.
- **Thème clair** : l'interface web existe maintenant en clair et en sombre. Par défaut elle suit le thème du système, y compris quand il change pendant la session ; un sélecteur Automatique / Clair / Sombre (barre du haut, page de connexion, assistant de premier démarrage) garde le choix dans le navigateur (`kstore.theme`). Le thème est posé avant le premier affichage par `static/theme.js` (aucun flash). La barre du haut et le panneau de marque de la page de connexion restent sombres, comme dans Clarity.
- **kstore-config** : l'assistant de configuration (`kstore-config ui`) suit lui aussi le thème du système, avec un sélecteur Automatique / Clair / Sombre ; il est entièrement traduit en anglais, messages de validation compris.
- **Document de haute disponibilité** (`docs/ha-actif-passif.html`) : thèmes clair et sombre et versions française et anglaise dans le même fichier, avec sélecteurs ; le schéma de la page Haute disponibilité suit le thème de l'interface.

## 1.7.1 — 2026-12-25
- **Haute disponibilité actif / actif : un serveur NFS par ressource.** Un client NFS 4.1 ou 4.2 qui monte A et B ne les mélange plus quand les deux adresses sont sur le même nœud. Après une bascule, chaque montage suit son adresse.
- **Reprise incomplète d'une ressource HA** : son adresse n'est jamais posée sans service, même après un redémarrage de kstore. La reprise est rejouée toutes les 30 s. Après 3 échecs, la ressource est rendue à l'autre nœud. La sortie de maintenance l'indique en échec, au lieu de « fait ».
- **Panne brutale d'un nœud** : les clients NFS, SMB, iSCSI et NVMe/TCP se reconnectent dès que l'adresse est reprise, sans attendre leur nouvel essai TCP. Mesuré : 33 s au lieu de 53 s.
- **Cluster avec un management en DHCP** : la création ne s'arrête plus sur « aucune adresse IPv4 ». kstore attend le retour du bail DHCP.
- **Pas d'e-mail « Bascule HA » pour une bascule demandée** (maintenance, arrêt ou reprise du cluster). Une bascule sur panne envoie toujours l'alerte.
- **S3 en haute disponibilité** : chaque bucket est servi par le nœud qui sert son volume, sur l'adresse de sa ressource, et suit la bascule.
- **Réplication hors site en haute disponibilité** : la clé et les cibles sont recopiées sur l'autre nœud. Le nœud qui sert le volume réplique, même après une bascule. Une cible appairée avant cette version doit être appairée de nouveau, pour autoriser les deux nœuds.
- **Certificat HTTPS sans redémarrage** : installer un certificat ou régénérer l'autosigné le met en service tout de suite, sans redémarrer l'interface. Avant, l'interface restait injoignable jusqu'à 90 s quand un onglet était ouvert, et le bouton « Régénérer un autosigné » affichait une erreur alors que le certificat était posé. L'interface affiche maintenant le succès puis recharge la page.
- **Redémarrage de l'interface plus rapide** : il n'attend plus que les onglets ouverts se ferment (5 s au plus).
- **E-mail « résolu »** : son titre donne la valeur au retour à la normale (« Volume docs occupé à 40 % (sous le seuil de 85 %) », « RAID md0 : reconstruction terminée ») et non plus celle du problème. Le texte rappelle le problème signalé.
- **ISO avec une adresse fixe** : seule la carte de management reçoit l'adresse. Avant, toutes les cartes réseau avaient la même adresse. La carte se choisit avec `build-iso.sh --net-iface` (nom ou adresse MAC) ; sinon c'est la carte de l'installateur.
- **Assistant d'installation** : un fichier de configuration peut être téléchargé par une URL en https (certificat vérifié) ou en http, après les questions du réseau.
- **Miroir RAID 1 de l'installation** : la machine démarre normalement quand le premier disque est retiré. Avant, elle s'arrêtait en mode d'urgence. La partition EFI du second disque est recopiée après chaque mise à jour.
- **Haute disponibilité par fichier de configuration** : la carte qui porte l'adresse du cluster est allumée même quand le fichier ne la décrit pas.
- **OVA** : le déploiement dans vCenter propose les champs `kstore.config`, `kstore.config_url` et `kstore.passphrase`.
- **Disques rendus après une destruction** : supprimer un pool ZFS, arrêter un RAID ou supprimer un groupe LVM efface les étiquettes de chaque disque (données, secours, cache, journal). Les disques sont de nouveau proposés, sans effacement à la main.
- Un groupe LVM posé sur un RAID peut être supprimé en même temps que ce RAID.
- **Quotas par utilisateur sur un volume créé avant la 1.7.0** : le montage du volume reçoit l'option qui manquait. Un volume XFS est remonté en quelques secondes ; ses exports NFS sont rétablis. Avant, ces quotas restaient impossibles (XFS) ou disparaissaient au redémarrage (ext4).
- **Test SMART long** : un disque sans autotest (disque virtuel, NVMe sans autotest) est « sans objet » au lieu d'une erreur. Un test qui démarre n'est plus confondu avec le résultat du test précédent.
- RAID mdadm « linear » : refusé avec un message clair. Le noyau de Debian 13 n'a pas ce mode ; pour un JBOD, choisir LVM étalé, ZFS sans redondance ou mergerfs.
- **Agrégation en haute disponibilité : ajout d'un membre à chaud.** Une tête déjà en HA accepte un nouveau membre (page Agrégation) : sa copie grandit, puis le disque répliqué prend la nouvelle taille dès que l'autre tête a grandi aussi (`drbdadm resize`, seule la partie neuve est recopiée). Bouton « Agrandir le disque répliqué » quand les deux copies ont grandi pendant une coupure de la réplication ; il affiche la bonne taille d'après (et l'actif agrandit bien son PV).
- **Bascule plus rapide en actif / passif** : environ 13 s au lieu de 27 s mesurées. Le pair est déclaré perdu après 5 s de silence sur les deux chemins (10 s gardées en actif / actif et à 3 nœuds), et le nœud promu relance tout de suite les connexions des clients NFS, SMB, iSCSI et NVMe/TCP.
- Rejoindre un cluster avec une copie plus petite que celle du premier nœud est refusé **avant** d'effacer le disque (avant : disque effacé puis réplication refusée en boucle).
- **Haute disponibilité et stockage local** : créer ou rejoindre un cluster est refusé, avec la liste des objets en cause, tant que la configuration contient du stockage hors du disque répliqué (RAID, groupe LVM ou pool ZFS sur un disque local, volume sur un disque entier ou un JBOD, cache SSD local). Avant, la création était acceptée et aucun nœud ne pouvait ensuite reprendre. La page Haute disponibilité le signale avant l'assistant ; sur un cluster en service, un nouvel objet de ce type est refusé.
- Bascule : SMB accepte les mots de passe changés après une bascule ; une LUN formatée par le client ne bloque plus le plan.
- Démarrage : un volume HA ou d'agrégat absent ne retarde plus le démarrage de 90 s (10 s au plus) ; une tête d'agrégat redémarrée en même temps que ses membres revient seule, ses LUN iSCSI ne sont publiées qu'une fois l'agrégat monté (le client ne voit plus un disque vide), et la configuration LIO enregistrée désigne les volumes par leur chemin stable.
- Menu en anglais : « S3 object storage ».
- **Corbeille SMB, sécurité** : chaque utilisateur reçoit son dossier de corbeille à son nom dès sa connexion. Avant, un autre utilisateur pouvait créer ce dossier à l'avance et recevoir les fichiers supprimés, ou les faire effacer pour de bon. Un dossier qui n'appartient pas à son utilisateur est mis de côté puis recréé.
- **Corbeille SMB avec Active Directory** : le dossier s'appelle maintenant `DOMAINE.nom` (ex. `TESTAD.alice`). Un compte local et un compte du domaine de même nom n'ont plus le même dossier (les fichiers du second étaient effacés au lieu d'aller dans la corbeille). Appliquez une fois la configuration après la mise à jour.
- **Haute disponibilité, bascule avec des clients NFS 4** : la bascule volontaire échouait dès qu'un client avait lu un fichier (délégation NFS 4 qui tenait le volume) ; le nœud qui rend la main libère maintenant les états NFS avant de démonter.
- **Haute disponibilité, utilisateurs SMB locaux** : la reprise par le second nœud échouait (« mot de passe SMB requis à la création ») dès qu'un utilisateur SMB local existait ; son compte est créé à la reprise avec le mot de passe reçu de l'autre nœud.
- **Clé USB** : deux enregistrements inutiles de la configuration à chaque démarrage supprimés (`etc/issue.d`, alertes).

## 1.7.0 — 2026-12-24
- **Compression et déduplication par volume** : ZFS (lz4, zstd, zstd-1 à zstd-19, déduplication avec avertissement sur la mémoire) et LVM avec VDO (compression LZ4 et déduplication sous le système de fichiers). Les gains s'affichent dans le détail du volume.
- **Remplacer un disque** : assistant sur un RAID mdadm ou un pool ZFS, avec suivi de la reconstruction. Un RAID sain garde sa redondance pendant la copie. Confirmation par le nom et le code TOTP.
- **Agrandir avec des disques plus gros** : les disques sont remplacés un par un, puis le RAID, le groupe LVM, le volume et le système de fichiers (ou le pool ZFS) prennent la nouvelle place.
- **Tâches planifiées** : vérification d'un RAID, scrub d'un pool ZFS, test SMART long des disques ; chaque jour, semaine ou mois, avec historique et bouton « Lancer maintenant ».
- **État de santé du stockage** (`GET /api/storage/health`) : RAID dégradé, disque en panne, erreurs ZFS, pool VDO presque plein, tâche en erreur.
- **JBOD** : groupe LVM étalé, pool ZFS sans redondance ou mergerfs (un système de fichiers par disque, ajout d'un disque à chaud), avec l'avertissement « aucune redondance ».
- **Quotas** : limite et place garantie d'un dataset ZFS, quotas de dossiers sur ZFS, quotas par utilisateur (ZFS, ext4, XFS).
- **Disques de secours** (RAID et ZFS) et **cache SSD** (ZFS : cache et journal ; LVM : lvmcache).
- Nouvelles dépendances : `vdo`, `mergerfs`.
- **Alertes par e-mail** (page Administration → Alertes) : un e-mail par problème, un rappel tant qu'il dure (intervalle réglable), un e-mail « résolu » au retour à la normale. Problèmes surveillés toutes les 60 s : disque en panne, SMART dégradé ou disque absent, RAID ou pool ZFS dégradé ou en reconstruction, erreurs ZFS, job en échec (source d'alerte générique pour les jobs planifiés), réplication DRBD déconnectée ou disque non à jour, bascule HA, volume ou pool presque plein (seuil réglable), certificat de l'interface qui expire, échec de mise à jour de kstore ou des paquets Debian, service de partage en échec.
- **Serveur d'envoi** : relais SMTP, Gmail (mot de passe d'application) ou Microsoft 365 / Outlook.com (OAuth 2.0 XOAUTH2, autorisation par code d'appareil ou par redirection, jeton renouvelé automatiquement) ; STARTTLS, TLS implicite ou aucun chiffrement (relais sans mot de passe seulement) ; bouton « Envoyer un e-mail de test ». Mot de passe, secret client et jeton chiffrés (AES-256-GCM) dans `/etc/kstore/alertes`, recopiés sur le pair en HA.
- **Destinataires** multiples, chacun : alertes, rapport ou les deux. Langue des e-mails : français ou anglais.
- **Rapport programmé** quotidien ou hebdomadaire à l'heure choisie (minuterie `kstore-rapport.timer`) : « tout est OK » ou la liste des problèmes, avec l'état des disques, des pools, des volumes, des partages et du cluster HA.
- **Métriques Prometheus** sur `https://<machine>/metrics` : débit, IOPS et latence des disques, capacité des volumes et des pools, ratios de compression ZFS / VDO, état des RAID et du cluster HA, alertes actives, expiration du certificat. Accès par jeton d'API (rôle Lecteur), ou ouvert sur option.
- **Corbeille SMB par partage** : les fichiers supprimés par le réseau vont dans `.corbeille/<utilisateur>` à la racine du partage. Vous réglez la rétention en jours, les motifs exclus et une taille maximale. Une purge passe chaque nuit (`kstore-recycle.timer`).
- **Versions précédentes Windows** : elles lisent maintenant les snapshots kstore, en ZFS comme en LVM fin, même pour un partage sur un sous-dossier.
- **Stockage objet S3** (page Partages → Stockage objet S3) : une passerelle compatible S3, en HTTPS avec le certificat de kstore. Chaque bucket est un dossier d'un volume. Les clés d'accès sont générées par kstore ; leur secret est montré une seule fois puis conservé chiffré. Une clé peut être limitée à certains buckets ou à la lecture seule.
- **Réplication hors site** (page Stockage → Réplication) : copie planifiée d'un volume vers un autre kstore. Les deux machines s'appairent par un jeton à usage unique. Le transport passe par un SSH dédié et restreint. ZFS est envoyé en incrémental, LVM fin par snapshot et rsync. Un transfert coupé reprend où il s'était arrêté. Vous choisissez le nombre de versions gardées et le débit maximal. La restauration se fait dans un nouveau dossier ou à la place du contenu.
- **Réglages de la réplication DRBD** (page Haute disponibilité) : débit de resynchronisation, régulateur et tampons sont réglables dans l'interface. Ils sont appliqués à chaud, recopiés au partenaire et gardés au redémarrage. Les valeurs par défaut sont celles qui ont accéléré une resynchronisation réelle de 41 à 107 Mo/s.
- Paquet : dépendances `rsync`, `openssh-server`, `openssh-client`, `sudo` ; comptes système `kstore-s3` et `kstore-repl`.
- **Fichier de configuration** (format `kstore-config`, version 1, YAML ou JSON) : toute la configuration d'une machine dans un seul fichier — nom, fuseau, NTP, réseau (management simple ou document réseau complet), compte admin (hash du mot de passe), Keycloak, Active Directory, haute disponibilité et tout le stockage. Schéma publié : `docs/kstore-config.schema.json`. Les secrets ne sont jamais en clair : absents, ou chiffrés par une phrase de passe (AES-256-GCM, scrypt).
- Page Administration → Configuration : **exporter** la configuration courante (phrase de passe facultative pour y mettre les secrets) et **importer** un fichier : vérification, différences section par section, choix des sections, confirmation par le nom de la machine et le code TOTP, journal d'audit. L'ancienne sauvegarde complète (format 1.6) reste disponible sous « Avancé ».
- **Premier démarrage** : kstore lit et applique tout seul un fichier de configuration trouvé sur une clé USB ou un CD (volume `KSTORE-CFG` ou `CIDATA`), à une URL (`kstore.config=` au démarrage), dans les propriétés de la VM (`guestinfo.kstore.config`, `guestinfo.kstore.config_url`, propriétés OVF) ou laissé par l'installateur. Compte rendu dans la page Configuration. Avec un compte admin dans le fichier, la première connexion demande seulement ce compte puis l'enrôlement du code TOTP.
- **Appli kstore-config** (Windows x64 et Linux, hors ligne, sans installation) : créer, ouvrir, vérifier et enregistrer un fichier de configuration par formulaires, avec exactement les mêmes règles que kstore ; calcul du hash du mot de passe admin, chiffrement des secrets.
- **ISO : assistant d'installation** (entrée par défaut) : langue, clavier, fuseau, disque système avec miroir RAID 1 en option, réseau de management (DHCP, IP fixe, VLAN), nom, mot de passe admin, fichier de configuration facultatif (seules les questions manquantes sont posées), récapitulatif, adresse `https://…` affichée à la fin. Avec un fichier complet, l'installation se fait sans aucune question. L'entrée automatique d'origine reste disponible.
- Un fichier de configuration avec une clé en double (par exemple deux lignes `ntp:`) est refusé, au lieu de garder la dernière valeur sans rien dire.
- Nouvelle dépendance du paquet : `python3-yaml` (lecture des fichiers de configuration YAML).
- **Agrégation de capacité** (page Infrastructure → Agrégation) : un kstore « tête » réunit ses disques et ceux d'autres kstore « membres » (exportés en iSCSI avec CHAP, réservés à la tête) dans un seul groupe ; la capacité est la somme, les partages et LUN sont servis sur l'adresse de la tête. Aucune redondance dans ce mode : un membre éteint rend ses données indisponibles jusqu'à son retour.
- **Haute disponibilité de 2 agrégats** : deux têtes, chacune avec ses membres, forment un cluster actif / passif ; la perte de n'importe quel nœud (tête ou membre) fait basculer le service sur l'autre tête, la copie est rattachée seule au retour du membre.
- Membre perdu signalé en rouge sur la page Agrégation et le tableau de bord (heure de la perte) ; reconnexion automatique d'un membre revenu.
- Correctif : un disque iSCSI ajouté à un groupe était vu « agrandi » à chaque plan (en-tête LVM de 32 Mio) et l'application était annulée.
- Nouvelle dépendance : `open-iscsi`.
- **kstore sur clé USB, quasi sans écriture** (image `kstore-<v>-usb-amd64.img.xz`, `packaging/build-usb.sh`) : démarrage BIOS et EFI, système complet en lecture seule (squashfs) et fonctionnement en RAM ; la configuration (réglages kstore, base, comptes Samba, réseau, clés SSH…) est écrite sur la clé seulement quand elle change, quelques centaines de millisecondes, puis la partition repasse en lecture seule ; journaux en RAM, aucun swap.
- Clé USB : **mises à jour A/B** avec le bouton « Mettre à jour kstore » (et les paquets Debian) : la nouvelle image est écrite dans l'emplacement libre puis essayée au redémarrage ; si elle ne démarre pas correctement, retour automatique à l'ancienne. Carte « Clé USB · images système A/B » dans Mises à jour (versions, écritures, enregistrer maintenant, retour manuel à l'autre image).
- QNAP TS-459 Pro+ : démarrage sur la clé USB (F11), procédure dans le README ; la mémoire flash interne de QTS n'est jamais proposée comme disque de données.
- Jetons d'API : la date de dernière utilisation est gardée en mémoire et écrite en base au plus une fois par heure (au lieu d'une écriture à chaque appel).
- **HA, mode maintenance par étapes** (actif / passif, actif / actif, 3 nœuds). Entrée : les données passent à l'autre nœud, puis la réplication est coupée proprement, puis le lien HA. L'autre nœud continue seul, sans alerte, sans bascule et sans clôture ; il affiche « en maintenance — réplication et lien HA coupés volontairement ». Le nœud en maintenance peut être mis à jour, redémarré ou éteint : il reste en maintenance, sans reconnexion ni promotion. Sortie, dans cet ordre : lien HA rétabli et cohérence des copies vérifiée (refus clair en cas de split-brain), resynchronisation jusqu'à UpToDate/UpToDate, puis seulement remise en service du nœud. Les étapes et leur état s'affichent sous les schémas de la page Haute disponibilité (français et anglais).
- **HA, « Arrêter le cluster »** : sur le dernier nœud en service, quand les autres sont en maintenance (nom du cluster + code TOTP). Il cesse de servir les données et peut être éteint ; au redémarrage, « Remettre le cluster en service » sur ce nœud, puis sortir les autres de maintenance.
- HA : un nœud en maintenance dont la réplication est arrêtée sans coupure voulue est signalé sur la page (avant : rien).
- Outils : `tools/vc.sh` et `tools/kroot.sh` marchent depuis un worktree git.
- Liens entre les nouveautés (fusion 1.7.0) : les alertes par e-mail signalent aussi un disque en panne dans un RAID ou un pool, les compteurs d'erreurs ZFS, un pool VDO presque plein, une tâche planifiée en échec ou en avertissement, un assistant de disques en échec, un membre d'agrégat perdu (et l'autre tête qui a perdu un membre). Pendant une maintenance HA coupée (réplication et lien HA coupés volontairement), aucune alerte « réplication déconnectée » ni « disque non à jour » n'est envoyée. Le fichier de configuration couvre les nouvelles sections de l'état désiré (alertes, métriques, S3, réplications, quotas utilisateur, tâches planifiées) ; leurs secrets (mot de passe SMTP, clés S3, appairage de réplication) n'y sont pas. Sur clé USB, l'état anti-spam des alertes n'est pas réécrit sur la clé à chaque relevé.

## 1.6.2 — 2026-12-21
- HA, modifier le réseau d'un nœud (`POST /api/ha/reseau`) : l'adresse de management du nœud est relue sur son interface quand elle a changé (passage du management sur un autre réseau depuis la page Réseau). Avant, l'ancienne adresse gardée dans la configuration HA bloquait l'opération (« … n'est pas une adresse de ens33 »). Paramètre `mgmt_ip` accepté pour la choisir quand l'interface en porte plusieurs.

## 1.6.1 — 2026-12-20
- **Mises à jour depuis GitHub** : nouvelle source « github » (releases publiques de `gregoryrochevirt/kstore`, API GitHub sans jeton, assets `kstore_X.Y.Z_all.deb` + `.deb.sha256`, brouillons et préversions ignorés). C'est la source par défaut d'une installation neuve : « Vérifier les mises à jour » (À propos) et le bouton « Mettre à jour kstore » marchent sans aucun réglage. Le jeton GitLab n'est envoyé qu'à la source « gitlab ». Une machine dont la source n'a jamais été enregistrée passe sur GitHub ; une source enregistrée (GitLab, HTTP) est conservée.
- Vérification automatique des mises à jour **toutes les 24 h** par défaut (6 h avant), toujours réglable de 1 à 168 h dans Mises à jour > Source.
- Valeurs par défaut neutres : plus d'adresse de dépôt interne comme source par défaut, exemples d'adresses et de domaines génériques dans l'interface, préfixe IQN/NQN proposé `iqn.2026-11.lan.kstore:` / `nqn.2026-11.lan.kstore:`, mainteneur et source du paquet = dépôt GitHub public.
- Profil ISO « testad » : redirecteur DNS du DC de test = passerelle par défaut de la machine (plus d'adresse en dur).
- `kstore-ctl seal` (modèle d'OVA) vide aussi les journaux de `/var/log` (dont ceux de l'installateur), les historiques shell, `known_hosts` et les baux DHCP de la machine modèle.
- Le paquet embarque le README public (`/usr/share/doc/kstore/README.md`).

## 1.6.0 — 2026-12-20
- **Interface en anglais** : choix Français / English dans la barre du haut et sur la page de connexion, gardé par utilisateur (`PUT /api/me/lang`), langue du navigateur par défaut ; toute l'interface traduite, y compris les assistants HA, les schémas et les messages courants du serveur (dictionnaire `static/i18n/en.json`, `K.t`) ; dates, tailles et pluriels selon la langue. La page de doc `docs/ha-actif-passif.html` reste en français.
- **À propos de kstore** (menu utilisateur) : version, auteurs, dépôt, licence, source des mises à jour et bouton « Vérifier les mises à jour » (`GET /api/about`).
- Licence AGPL-3.0-or-later : fichier `LICENSE`, `/usr/share/doc/kstore/copyright` dans le paquet (format DEP-5).
- **QNAP TS-459 Pro+ (et TS-x59 Pro)** : nouveau service `kstore-hw`, actif seulement sur ces machines. L'écran affiche le nom, l'adresse de management, l'état, le rôle HA, la capacité et les températures (boutons Enter / Select pour changer de page, extinction après une minute sans appui) ; le voyant d'état passe au vert, à l'orange ou au rouge clignotant selon les alertes, les voyants des baies signalent un disque défaillant ; le ventilateur suit les températures du processeur, de la carte et des disques (pleine vitesse au moindre doute) ; bip seulement en cas d'alerte grave (réglable). Page Administration → Matériel. Pas encore éprouvé sur un QNAP.
- HA : icônes des autres nœuds du cluster dans la barre du haut, à côté du nom de la machine (lien vers leur interface, point vert / orange / rouge selon l'état ; remplace la carte « Cluster » du tableau de bord, retirée), icône « ouvrir » à côté du nom des nœuds dans les schémas, boutons Mettre à jour / Redémarrer / Éteindre pour un nœud en maintenance (`POST /api/ha/noeud`), remplacement d'un nœud perdu ou en maintenance par une machine neuve (`POST /api/ha/remplacer`, resynchro complète). Opérations d'agent `poweroff` et `ha.remplacer`.
- HA, schémas : réplication découpée au passage des câbles de stockage (3 nœuds) ; situation « Panne de deux nœuds » (doc) ; raccordement de la doc qui suit la situation (3 modes).
- HA à 3 nœuds sans témoin (quorum 2/3) : anneau DRBD 8.4 de trois ressources, trois adresses de stockage, gel puis
  retrait d'un nœud isolé, mémoire commune des copies à jour ; assistant, page HA et schémas à 3 nœuds. Unité
  `kstore-ha.service` : `StateDirectory=kstore-ha`.
- HA à 3 nœuds : « Modifier le réseau » (management, stockage, adresses A / B / C, nœud par nœud) et variantes VLAN
  du schéma de raccordement (page HA et page de doc).
- Page Administration → Journaux : téléchargement d'un paquet de logs de support (secrets masqués, option paquet du
  partenaire HA) et envoi vers un serveur syslog distant (UDP / TCP / TLS, sévérité minimale, file disque, message
  de test). Dépendances `rsyslog`, `rsyslog-gnutls`.
- HA : pools ZFS sur disque répliqué (import / export à la bascule, `cachefile=none`).
- HA : SMB joint à Active Directory — compte machine commun au cluster (`net offlinejoin`, blob recopié au pair),
  nom NetBIOS = nom du cluster, noms DNS vers les adresses du cluster ; le refus AD + HA est retiré.
- Profil testad : mappage S-1-1-0 ajouté à la provision du DC (Samba 4.22).
- Témoin : bouton « Ajouter un cluster » ; assistant HA : agrégats et port de réplication exclus du management / stockage,
  stockage par défaut sur une interface existante.

- Actif / actif : un nœud qui démarre seul reprend sans « Forcer » quand le témoin confirme qu'il était le dernier serveur ou que sa copie était à jour (mémoire par ressource du témoin) ; sinon il attend avec un message clair. Actif / passif : reste manuel.
- Actif / actif : témoin arrêté et réplication coupée en même temps → chaque nœud continue de servir ses données tant que le pair répond par le management.
- Actif / actif : le nœud revenu reprend la réplication en écartant sa copie divergente quand le pair sert la ressource ; une reprise incomplète ne pose plus l'adresse (évite la perte permanente PDL côté ESXi) ; un groupe d'une ressource non détenue n'est plus proposé à la suppression.
- Réplication : réseau dédié obligatoire (refus dans le même réseau que le management ou le stockage) ; ports dédiés choisis dans l'assistant et dans « Modifier le réseau », plusieurs ports → agrégat `bondrep` active-backup ; schéma « bondrep = ens35 + ens37 ».
- Haute disponibilité **actif / actif avec témoin** : deux ressources répliquées (A et B), chacune servie par un nœud sur sa propre adresse ; témoin `kstore-witness` (3e kstore, UDP 7796) qui départage en cas de coupure ; maintenance et retour automatique ; conversion d'un cluster actif / passif (« Passer en actif / actif ») ; rôle « Témoin » dans l'assistant. L'actif / passif est inchangé.
- Actif / actif : gel des écritures d'une ressource à la perte du pair, le temps de consulter le témoin (`kstore.fence`, DRBD `fencing resource-and-stonith`) ; un nœud isolé n'acquitte plus d'écritures perdues ensuite.
- NFS : `nfs-server` relancé à l'application quand des exports existent et qu'il n'est pas actif (échec au démarrage sur un volume haute disponibilité pas encore monté).
- Haute disponibilité : une deuxième carte de management, de stockage ou de réplication apparaît sur les schémas (une carte coupée s'écrit en rouge). Une deuxième carte de réplication est signalée « hors DRBD » : la copie n'utilise qu'un chemin.
- Haute disponibilité, schéma du raccordement : Administration en tête, puis réseau de management (affiché en réseau, ex. 10.0.0.0/24), les deux nœuds, le réseau de stockage et ses utilisateurs en dessous ; dans chaque nœud Management, Réplication (avec le disque de données HA), Stockage ; ports centrés ; « Disque système » retiré.
- Haute disponibilité : nœuds à place fixe sur les schémas (seul l'actif change à la bascule) ; « Ses données » suit la réplication réelle (copie en retard, seule copie à jour) ; encadrés « Réplication coupée » et « Surveillance par un seul chemin ».
- Interface : les fichiers de l'interface sont rechargés après une mise à jour (clé de cache liée à leur date).
- Haute disponibilité : un câble ou une interface coupé apparaît en rouge sur les schémas (management, stockage, réplication), la surveillance par un seul chemin en orange.
- Haute disponibilité : l'état réel du cluster (nœud actif, adresses, cartes, réplication, derniers échanges) est affiché directement sur les schémas ; les anciennes cartes d'informations sont retirées.
- Interface : le rafraîchissement automatique d'une page ne ramène plus en haut.
- Haute disponibilité : après une bascule, l'ancien nœud actif pouvait garder l'IP du cluster (deux nœuds avec la même adresse) ; corrigé, et un nœud passif rend désormais l'IP s'il la porte encore.
- Haute disponibilité : schéma illustré du cluster (fonctionnement actif / passif, maintenance, panne) et du raccordement, affiché dans la page.
- Toutes les pages : la création se fait par le bouton du haut (Nouveau groupe de disques, Nouveau volume, Nouveau quota, Nouveau partage, Nouvelle cible, Nouvel utilisateur, Nouveau groupe, Nouveau jeton) ; les petits boutons « + » des sections sont retirés.
- Tableau de bord : barres de la carte Capacité raccourcies d'un quart ; pourcentage et taille sur une seule ligne.
- Tableau de bord : la carte Santé n'affiche plus le bandeau « Aucune alerte » quand tout va bien ; la liste de contrôles suffit.

## 1.5.1 — 2026-12-20

**Haute disponibilité : plus de nœud à court de mémoire pendant une resynchronisation.** Quand le nœud passif
redémarrait ou tombait pendant que le disque répliqué se synchronisait, le nœud actif pouvait remplir toute sa mémoire
en quelques minutes et tout arrêter (le noyau tuait les services). Cause : l'envoi « zéro copie » de DRBD garde des
pages tant que l'ancienne connexion réseau vers le pair disparu n'est pas abandonnée (jusqu'à 15 min) et la
resynchronisation suivante empile ses pages derrière. kstore fait désormais envoyer DRBD par copie, et un nœud qui
s'arrête coupe proprement la réplication avant le réseau. Aucun réglage à faire : effet dès la mise à jour.

**Haute disponibilité depuis l'OVA : renommer le nœud ne bloque plus le disque répliqué.** Une OVA démarre sous le
nom `kstore` ; après l'avoir renommée (page Système), « Nouveau groupe » sur le disque répliqué échouait
(« No device found for /dev/drbd/by-res/kha/0 ») tant que le nœud n'avait pas redémarré. Le changement de nom
relance désormais udev, et la création du cluster vérifie que le disque répliqué est bien présent.

**Haute disponibilité : l'IP du cluster n'arrive sur le nouveau nœud actif qu'une fois ses partages et cibles
prêts.** Avant, elle était posée dès le début de la bascule : les clients iSCSI qui se reconnectaient pendant la
préparation étaient refusés, et un ESXi déclarait alors le chemin mort jusqu'à son contrôle périodique (jusqu'à
5 minutes). Côté ESXi, régler `Disk.PathEvalTime` à 30 s (section Haute disponibilité du README) borne ce cas.

**Accès SSH de maintenance** (page Accès & sécurité) : une OVA, l'ISO générique et l'image Raspberry Pi livrent le
compte console `kstore-ops` verrouillé et sans clé. L'administrateur peut maintenant y déposer une ou plusieurs clés
publiques SSH (et un mot de passe sudo s'il le souhaite) pour un diagnostic, puis refermer l'accès. Confirmation par
le nom de la machine et le code TOTP, opération inscrite au journal d'audit.

## 1.5.0 — 2026-12-19

**Haute disponibilité : management séparé du stockage.** Le management et le stockage (qui porte l'IP flottante du
cluster) sont chacun, au choix, une interface existante ou un VLAN créé par kstore (interface, numéro et adresse au
choix) : deux ports, une seule carte avec le stockage ou le management en VLAN, ou deux VLAN. Le stockage sur l'interface de management, ou une IP flottante dans le réseau de management, sont refusés.
L'IP flottante est remise en place automatiquement si une modification réseau l'a retirée du nœud actif.

**Interface au style VMware NSX.** Toute l'interface d'administration reprend l'esthétique de NSX : barre noire,
barre d'onglets par rubrique, cartes à coins de 3 px et filets de 1 px, titres fins, boutons cyan en capitales,
couleurs de section limitées aux icônes. Aucune fonction ne change.

**Modifier le réseau d'un cluster en service.** Bouton « Modifier le réseau » (page Haute disponibilité) :
management, stockage (port ou VLAN) et IP du cluster se changent sans recréer le cluster ; un écart d'IP du cluster
entre les deux nœuds est signalé. Corrigé : la page Réseau ne plante plus sur une carte éteinte, et l'IP du cluster
n'est plus jamais enregistrée comme adresse fixe d'un nœud.

**Tableau de bord : réseau par usage.** La carte Réseau affiche Management, Stockage et Réplication au lieu des noms
d'interfaces (visibles au survol).

## 1.4.0 — 2026-12-19

**Haute disponibilité actif / passif** (page Infrastructure → Haute disponibilité) : deux nœuds, disque de données
répliqué en synchrone par DRBD (protocole C), IP flottante, bascule automatique sans arbitre (pair muet 10 s sur
deux chemins : réplication et management), **mode maintenance** (bascule propre vers le pair, aucune promotion
automatique du nœud en maintenance), copie automatique de l'état désiré et des secrets vers le nœud passif, même
identité des LUN iSCSI / NVMe sur les deux nœuds. Démon `kstore-ha`, dépendances `drbd-utils`, `iputils-arping`.
Détail : README, « Haute disponibilité actif / passif ».

## 1.3.0 — 2026-12-05

**Raspberry Pi 3 / 4 (arm64)** : image `kstore-1.3.0-raspi-arm64.img.xz` à flasher sur carte SD ou SSD USB
(Raspberry Pi Imager, image personnalisée, ou `dd`). Même kstore que sur PC / VM : moteur, API, interface, assistant
de premier démarrage, code d'enrôlement en console, aucune mise à jour automatique.
- Base : image officielle de l'équipe Cloud de Debian `debian-13-raspi-arm64` (version 20261130-2678, vérifiée par
  SHA512), noyau Debian `linux-image-arm64`, `raspi-firmware` ; personnalisée dans un chroot arm64
  (`packaging/build-raspi.sh`, qemu-user-static) : paquet kstore, ZFS compilé par DKMS pour le noyau de l'image,
  SSH par clé seulement, `unattended-upgrades` retiré, partition racine agrandie à toute la carte au premier démarrage
  (`kstore-growroot`).
- Disques : la carte SD système (racine et `/boot/firmware`) est exclue des disques de données, les zones eMMC
  (`mmcblkNbootN`, `rpmb`) ignorées ; type « carte SD », « SSD (USB) » ; SMART sans objet sur carte SD, lu sur les
  disques USB / NVMe qui le transmettent.
- Tableau de bord et Système : modèle de la carte (device tree), architecture, température (`cpu-thermal`), alerte à
  80 °C (critique à 85 °C).
- Image Pi : `smartd` lancé avec `-q never` (reste actif sans disque SMART, au lieu d'un service en échec sur un Pi
  qui n'a que sa carte SD).
- Code d'enrôlement affiché aussi sur la console série (`kstore-firstboot` passe avant toutes les consoles, plus
  seulement avant `tty1`).
- Réseau : interfaces Wi-Fi (`wlan0`) affichées mais non gérées (Ethernet seulement dans netplan).
- Retenues de paquets : noyau et en-têtes de l'architecture de la machine (`linux-image-arm64` sur Pi),
  `raspi-firmware`.
- Outils : `tools/qemu-arm64.sh` (validation sous QEMU aarch64 : machine `virt` avec le même noyau et la même racine,
  disques de données en USB ; machine `raspi4b` pour le démarrage), `tools/test-installation.py` détecte l'adresse
  de ce poste vue par la machine testée, `packaging/ci-release.py --ajout` (image ajoutée à une release).

## 1.2.1 — 2026-12-05

Aucun changement de fonction : livrables reconstruits pour que le README embarqué dans le paquet ne décrive plus que
la base Debian 13.
- Documentation : anciennes captures de l'interface qui affichaient l'ancienne base retirées, captures de l'interface et
  de l'assistant Active Directory refaites sur une installation 1.2.1 ; étude `docs/nas-proposition.md` réécrite
  sur Debian 13.
- Outils : `tools/test-installation.py --captures` (captures de l'interface et de l'assistant AD sur la VM de test,
  identifiants gardés en mémoire) ; `tests/integration/client.py` : les variables d'environnement `KSTORE_*` /
  `TESTAD_*` priment sur `secrets.env`.
- Releases GitLab antérieures (1.0.2, 1.1.0, 1.2.0) retirées : la 1.2.1 est la seule version publiée.

## 1.2.0 — 2026-12-05

Base **Debian 13 « trixie »** (13.8) installée par debian-installer, sans aucune mise à jour automatique. Mêmes
fonctions, même interface, même API.
- Pourquoi : à la validation de la 1.1.0, `unattended-upgrades` a installé 60 paquets au démarrage (Samba compris)
  sans passer par la page Mises à jour de kstore.
- Aucune mise à jour automatique : l'installateur n'installe pas `unattended-upgrades` (`pkgsel/update-policy none`),
  le paquet kstore le déclare en conflit et livre `/etc/apt/apt.conf.d/20kstore-pas-de-maj-auto`. Les paquets Debian
  se mettent à jour uniquement depuis la page Mises à jour.
- ISO : debian-installer + preseed (`iso/preseed.cfg.in`) sur l'ISO netinst Debian 13.8.0 ; mêmes options de `iso/build-iso.sh` (DHCP ou `--net`, clé SSH, hash du mot de passe console).
- Réseau géré par netplan (renderer networkd) et systemd-resolved, dépendances du paquet ;
  ifupdown est retiré à l'installation.
- ZFS : `zfs-dkms` + `zfsutils-linux` (dépôt contrib), module compilé pour le noyau installé.
- Paquet : dépendances Debian (`python3-python-multipart`, `netplan.io`, `systemd-resolved`), conflit avec
  `samba-ad-dc` (recommandé par `samba` : il activait un service de contrôleur de domaine), redémarrage requis
  signalé après l'installation d'un noyau (`/etc/kernel/postinst.d/zz-kstore-reboot-required`), libellés « paquets
  Debian » dans l'interface.
- NFS : `rpc-svcgssd.service` masqué (NFS en sec=sys ; il échouait dès qu'un keytab existait après une jonction AD).
- Outils : `tools/test-installation.py` (validation réelle d'une installation neuve), `tools/vsphere.py key`,
  `create --guest` (défaut `debian12_64Guest`, les ESXi refusant `debian13_64Guest`).
- CI : tests unitaires et construction du paquet sous `debian:13`, avec les bibliothèques Python de l'archive Debian.

## Outillage hors paquet — 2026-12-05

Rien ne change dans le paquet (le .deb 1.1.0 reste celui du 2026-11-29).
- CI GitLab, job `release` : l'API est appelée sur une adresse interne configurable (`KSTORE_GITLAB_API`) et toute
  réponse non JSON fait échouer le job. Avant, l'URL publique passait par un proxy d'authentification qui répondait
  une page de connexion HTML : le job était « réussi » sans rien publier.
- `tools/vsphere.py` : `stats` (quickStats vCenter), `ds-ls` / `ds-rm` (dossier de travail `kstore/` du datastore
  seulement), `info` affiche le port group et l'ISO de chaque carte / lecteur.
- `tools/captures-ad.py` (captures de la sortie et de l'assistant de jonction AD, domaine de test seulement),
  `tools/mesures-ressources.sh` (CPU / RAM par processus kstore, smbd, winbindd, nfsd).

## 1.1.0 — 2026-11-29

Refonte complète de l'interface web (même API, mêmes fonctions).
- Thème sombre façon NSX / Clarity : coins arrondis, textes de 12 px minimum, contrastes AA, plus de rouge vif (rouge
  désaturé réservé aux erreurs et aux actions destructrices).
- Navigation latérale à un seul niveau, une entrée par section (Tableau de bord, Disques, Volumes, Snapshots, Partages
  NFS / SMB, iSCSI / NVMe, Utilisateurs & groupes, Active Directory, Réseau, Système, Mises à jour, Accès & sécurité,
  Configuration, Journal d'audit). Chaque section a son icône, sa couleur d'accent et un en-tête marqué avec fil
  d'Ariane. Les anciennes adresses (#/storage, #/system?tab=…) sont redirigées.
- Icônes partout (jeu Lucide embarqué dans le paquet, licence ISC, aucun CDN) ; logo kstore en SVG.
- Pages en liste d'objets avec panneau de détail latéral ; assistants pas à pas (volume, groupe de disques, partage,
  cible iSCSI/NVMe, utilisateur, politique de snapshots, jonction AD, bond/VLAN/bridge) ; options avancées repliées.
- Changements en attente : les modifications de l'état désiré s'accumulent dans un brouillon (barre en bas de page),
  puis aperçu du plan, application et retour arrière automatique comme avant.
- Tableau de bord : jauge de capacité, disques et état SMART, services NFS/SMB/iSCSI/NVMe, réseau, alertes et points
  de contrôle, dernières opérations, mises à jour, écart de configuration.
- Nouvelle page de connexion et nouvel assistant de premier démarrage.
- API : ajout des points de lecture `GET /api/dashboard` (synthèse, SMART mis en cache 5 min) et `GET /api/updates/last`
  (indicateur de mise à jour léger) ; fichiers statiques versionnés (`?v=<version>`) pour ne jamais garder l'ancienne
  interface en cache après une mise à jour.

## 1.0.2 — 2026-11-29

- Paquet : les .pyc compilés à l'exécution sont supprimés avant chaque mise à jour ou retrait (prerm) et après chaque
  installation (postinst) — une construction reproductible garde des dates de fichiers identiques d'une version à
  l'autre, Python aurait sinon pu exécuter le code compilé de la version précédente.
- Mise à jour de kstore : un paquet dont l'installation a échoué est retiré des versions conservées après le retour
  arrière ; l'indicateur « mise à jour disponible » est recalculé sur la version réellement installée.
- Installation neuve : certificat autosigné de nouveau généré au premier démarrage (appel orphelin corrigé) ; pyflakes
  ajouté à la CI.
- Démarrage : clés d'hôte SSH régénérées si absentes (modèle scellé) sans cycle d'ordonnancement systemd ; cibles
  iSCSI/NVMe sautées par la restauration LIO rétablies automatiquement par le moteur.
- Mises à jour apt : sortie d'apt diffusée ligne à ligne dans le journal en direct.
- Modèle OVA : `kstore-ctl seal [--poweroff]` (secrets, certificat, base, clés SSH, identifiant machine retirés ;
  comptes console verrouillés).

## 1.0.1 — 2026-11-29

- Mises à jour de kstore sans GitLab : source « serveur HTTP » (kstore-latest.json) ou envoi du .deb depuis la page.
- Réseau : les membres d'un bond/bridge suivent la MTU de l'agrégat ; erreurs de saisie renvoyées en 400.
- Moteur : l'unité en échec est elle aussi défaite ; agrandissement des volumes disque/RAID détecté sur la taille réelle
  du système de fichiers ; ACL de groupes AD (échappements getfacl).
- Interface : un état désiré sans changement réel est tout de même enregistré comme révision.

## 1.0.0 — 2026-11-29

Première version : moteur root (plan/apply avec retour arrière automatique), interface web HTTPS, stockage
(LVM, ext4/XFS, RAID mdadm, ZFS, snapshots planifiés, quotas), partages NFS/SMB/iSCSI/NVMe-TCP, identités locales
et Active Directory, réseau (bonds, VLAN, MTU, IPv6, routes, pare-feu nftables), mises à jour apt et kstore,
sauvegarde/restauration chiffrée de la configuration, audit chaîné, Keycloak OIDC et compte local de secours TOTP.
