# Ports et flux réseau

<!-- Généré par tools/docs/schema-ports.py — ne pas modifier à la main. -->

Ports TCP et UDP utilisés par kstore, par façon de déployer. Le sens indiqué est celui de l'ouverture de la connexion : avec un pare-feu à états, les réponses repassent sans règle.

Version illustrée, en français et en anglais, thèmes clair et sombre : [ports.html](ports.html). Même contenu dans l'interface web : **Administration → Ports**.

## Façons de déployer

### 1. kstore seul

Un kstore, ses clients et les services qu'il appelle. Les ports de NFS 3 ne servent qu'aux clients NFS 3 ; NFS 4.1 et 4.2 n'utilisent que 2049/TCP.

![kstore seul](ports/seul.svg)

- Contrôleurs de domaine : DNS 53 en plus, vers les serveurs DNS du domaine.
- Syslog : un seul protocole à la fois (UDP 514, TCP 514 ou TLS 6514).

### 2. Cluster HA à 2 nœuds et témoin

Les clients joignent l'adresse du cluster, portée par le nœud actif (en actif / actif : A et B). Les nœuds se surveillent par deux chemins (réplication et management). Le témoin ne sert qu'en actif / actif.

![Cluster HA à 2 nœuds et témoin](ports/ha.svg)

- Clients NFS 3 : ajouter les ports du schéma 1 (111, 20048, 32765, 32803/TCP ; 111, 20048, 32765, 32769/UDP).
- kstore-ha répond aussi en TCP sur le management (7795/TCP).
- 3 nœuds sans témoin : DRBD 7789, 7790 et 7791/TCP entre chaque paire de nœuds.

### 3. Réplication vers un 3e site

Réplication asynchrone d'un volume vers un kstore distant (sauvegarde hors site). Le nœud qui sert le volume l'envoie ; la cible n'ouvre aucune connexion.

![Réplication vers un 3e site](ports/repl.svg)

- Pare-feu entre les sites : 2222/TCP (ou le port de réception choisi) et 443/TCP vers la cible, depuis les adresses des deux nœuds.

### 4. Avec vCenter et le plugin kstore-vcenter

Le plugin crée les datastores et installe kstore sur un serveur physique par sa BMC. Les hôtes ESXi montent ensuite les datastores directement sur kstore.

![Avec vCenter et le plugin kstore-vcenter](ports/vcenter.svg)

- L'appliance n'écoute que sur 443/TCP. Les adresses de l'appliance, de vCenter et des BMC sont vérifiées par une empreinte de certificat épinglée.
- Option « Intégration vCenter » de kstore (désactivée par défaut) : le navigateur affiche aussi des pages de kstore (443/TCP).

## Tableau des ports

| Catégorie | Source | Destination | Port | Protocole | Sens | Service | Besoin | Chiffré | Par défaut, où le changer | Référence |
|---|---|---|---|---|---|---|---|---|---|---|
| Administration | Poste d'administration | kstore | `443` | TCP | entrant | Interface web et API REST (HTTPS) | obligatoire | oui (TLS) | 443 ; adresse d'écoute : page Réseau ; port : KSTORE_PORT dans /etc/kstore/api.env | `kstore/api/main.py (uvicorn), kstore/agent/network.py (PORTS web), relevé` |
| Administration | Poste d'administration | kstore | `22` | TCP | entrant | SSH (console d'administration) | optionnel | oui (SSH) | 22 (OpenSSH de Debian) | `kstore/agent/network.py (PORTS ssh), relevé` |
| Administration | Serveur Prometheus | kstore | `443` | TCP | entrant | Métriques /metrics | optionnel | oui (TLS) | port de l'interface ; accès : jeton Lecteur ou ouvert (page Alertes) | `kstore/api/alertes.py` |
| Administration | Navigateur | Keycloak (OIDC) | `443` | TCP | sortant | Connexion par Keycloak (redirection du navigateur) | optionnel | oui (TLS) | port de l'URL de l'émetteur (page Accès & sécurité) | `kstore/api/auth.py` |
| Partages et stockage | Clients NFS | kstore | `2049` | TCP | entrant | NFS 3, 4.1 et 4.2 (nfsd) | pour NFS | non (sec=sys) | fixe | `kstore/agent/shares.py, relevé (rpcinfo : nfs tcp 2049)` |
| Partages et stockage | Clients NFS 3 | kstore | `111` | TCP et UDP | entrant | rpcbind (portmapper) | pour NFS 3 | non | fixe | `kstore/agent/network.py (PORTS nfs), relevé` |
| Partages et stockage | Clients NFS 3 | kstore | `20048` | TCP et UDP | entrant | rpc.mountd (montage) | pour NFS 3 | non | fixé par kstore | `kstore/agent/shares.py et kstore/nfsinst.py ([mountd] port=20048)` |
| Partages et stockage | Clients NFS 3 | kstore | `32765` | TCP et UDP | entrant | rpc.statd (état des verrous) | pour NFS 3 | non | fixé par kstore | `kstore/agent/shares.py et kstore/nfsinst.py ([statd] port=32765)` |
| Partages et stockage | Clients NFS 3 | kstore | `32803` | TCP | entrant | lockd (verrous NLM) | pour NFS 3 | non | fixé par kstore | `kstore/agent/shares.py et kstore/nfsinst.py ([lockd] port=32803)` |
| Partages et stockage | Clients NFS 3 | kstore | `32769` | UDP | entrant | lockd (verrous NLM) | pour NFS 3 | non | fixé par kstore | `kstore/agent/shares.py et kstore/nfsinst.py ([lockd] udp-port=32769)` |
| Partages et stockage | kstore | Clients NFS 3 | `32766` | UDP | sortant (port source) | rpc.statd : avis de redémarrage (SM_NOTIFY) | pour NFS 3 | non | fixé par kstore | `kstore/agent/shares.py et kstore/nfsinst.py ([statd] outgoing-port=32766)` |
| Partages et stockage | Clients SMB | kstore | `445` | TCP | entrant | SMB 2 et 3 (smbd) | pour SMB | selon le réglage de chiffrement SMB3 | fixe (smb ports = 445, NetBIOS désactivé) | `kstore/agent/shares.py, packaging/debian/postinst, relevé` |
| Partages et stockage | Initiateurs iSCSI | kstore | `3260` | TCP | entrant | iSCSI (LIO) | pour iSCSI | non (CHAP : authentification seulement) | 3260, par cible (page iSCSI / NVMe) | `kstore/schema.py (IscsiTarget.port)` |
| Partages et stockage | Hôtes NVMe/TCP | kstore | `4420` | TCP | entrant | NVMe/TCP (données et découverte) | pour NVMe/TCP | non | 4420, par sous-système (page iSCSI / NVMe) | `kstore/schema.py (NvmeSubsystem.port)` |
| Partages et stockage | Applications S3 | kstore | `9000` | TCP | entrant | Stockage objet S3 (kstore-s3gw) | optionnel | oui (TLS, certificat de kstore) | 9000 (page Stockage objet S3, 1024 à 65535) | `kstore/schema.py (S3Config.port), kstore/agent/network.py` |
| Haute disponibilité | Nœud HA | Autre nœud | `7789` | TCP | entre nœuds | Réplication DRBD (ressource A) | en HA | non (authentifiée : cram-hmac sha256) | 7789 (port_drbd, fichier de configuration) | `kstore/agent/ha.py, kstore/configfile.py, kstore/agent/network.py (nft_conf)` |
| Haute disponibilité | Nœud HA | Autre nœud | `7790` | TCP | entre nœuds | Réplication DRBD (ressource B, ou 2e ressource à 3 nœuds) | actif / actif, 3 nœuds | non (authentifiée : cram-hmac sha256) | port_drbd + 1 | `kstore/agent/ha.py, kstore/agent/network.py` |
| Haute disponibilité | Nœud HA | Autre nœud | `7791` | TCP | entre nœuds | Réplication DRBD (3e ressource) | 3 nœuds | non (authentifiée : cram-hmac sha256) | port_drbd + 2 | `kstore/agent/network.py (nft_conf, mode n3)` |
| Haute disponibilité | Nœud HA | Autre nœud | `7795` | UDP | entre nœuds | kstore-ha : battements (chaque seconde, réplication et management) | en HA | non (signé HMAC-SHA256, horodaté) | 7795 (port_ha, fichier de configuration) | `kstore/had.py, kstore/agent/ha.py` |
| Haute disponibilité | Nœud HA | Autre nœud | `7795` | TCP | entre nœuds | kstore-ha : requêtes (état désiré, maintenance, certificat) | en HA | non (signé HMAC-SHA256, horodaté) | 7795 (port_ha) | `kstore/had.py` |
| Haute disponibilité | Nœud HA (adresse de management) | Témoin | `7796` | UDP | sortant | kstore-witness : 3e voix | actif / actif | non (signé HMAC-SHA256, horodaté) | 7796 (port_temoin, repris par le témoin) | `kstore/witness.py, kstore/agent/ha.py (PORT_TEMOIN), kstore/had.py` |
| Réplication et agrégation | kstore source | kstore cible | `443` | TCP | sortant | Appairage (une fois, empreinte du certificat épinglée) | optionnel | oui (TLS) | port de l'interface de la cible | `kstore/agent/repl.py` |
| Réplication et agrégation | kstore source | kstore cible | `2222` | TCP | sortant | Transferts (SSH dédié kstore-repl-sshd : zfs send, rsync) | optionnel | oui (SSH) | 2222 (page Réplication, réception ; 1024 à 65535) | `kstore/schema.py (ReplRecv.port), kstore/agent/repl.py` |
| Réplication et agrégation | Tête d'agrégat | Membre | `3260` | TCP | sortant | LUN iSCSI du membre | optionnel | non (CHAP) | port de la cible du membre (jeton membre) | `kstore/agent/agregat.py` |
| Services sortants | kstore | Serveurs DNS | `53` | TCP et UDP | sortant | DNS (systemd-resolved) | obligatoire | non | serveurs DNS de la page Réseau | `kstore/agent/network.py, relevé` |
| Services sortants | kstore | Serveurs NTP | `123` | UDP | sortant | NTP (chrony) | recommandé (indispensable avec AD) | non | 2.debian.pool.ntp.org et serveurs NTP reçus par DHCP | `relevé (/etc/chrony/chrony.conf de Debian)` |
| Services sortants | kstore | Serveur DHCP | `67` | UDP | sortant | Client DHCP (réponse sur 68/UDP) | avec DHCP | non | page Réseau | `kstore/agent/network.py (nft_conf : 67, 68, 546, 547)` |
| Services sortants | kstore | Serveur DHCPv6 | `547` | UDP | sortant | Client DHCPv6 (réponse sur 546/UDP) | avec DHCPv6 | non | page Réseau | `kstore/agent/network.py (nft_conf)` |
| Services sortants | kstore | deb.debian.org, security.debian.org | `80` | TCP | sortant | Mises à jour Debian (apt) | pour les mises à jour Debian | non (paquets signés OpenPGP) | /etc/apt/sources.list.d | `relevé (sources apt), iso/build-iso.sh` |
| Services sortants | kstore | api.github.com, github.com | `443` | TCP | sortant | Mises à jour de kstore (releases GitHub, source par défaut) | pour les mises à jour de kstore | oui (TLS) | page Mises à jour (GitHub, GitLab ou serveur HTTP : port de l'URL) | `kstore/api/updates.py` |
| Services sortants | kstore | Serveur SMTP | `587` | TCP | sortant | Alertes par e-mail (STARTTLS) | optionnel | oui (STARTTLS ; TLS implicite sur 465 ; aucun sur 25) | 587 (page Alertes) | `kstore/schema.py (Smtp.port), kstore/agent/alertes.py` |
| Services sortants | kstore | login.microsoftonline.com | `443` | TCP | sortant | Jeton OAuth 2.0 pour l'envoi par Microsoft 365 | optionnel | oui (TLS) | page Alertes (Microsoft) | `kstore/agent/alertes.py` |
| Services sortants | kstore | Serveur syslog | `514` | UDP | sortant | Journaux distants (rsyslog) | optionnel | non | 514 (page Journaux) | `kstore/schema.py (Syslog), kstore/agent/system.py` |
| Services sortants | kstore | Serveur syslog | `514` | TCP | sortant | Journaux distants (rsyslog) | optionnel | non | 514 (page Journaux) | `kstore/schema.py (Syslog), kstore/agent/system.py` |
| Services sortants | kstore | Serveur syslog | `6514` | TCP | sortant | Journaux distants sur TLS (RFC 5425) | optionnel | oui (TLS) | 6514 proposé pour TLS (page Journaux) | `kstore/api/static/pages/system.js, kstore/agent/system.py` |
| Services sortants | kstore | Keycloak (OIDC) | `443` | TCP | sortant | Découverte, clés JWKS et jetons de l'émetteur | optionnel | oui (TLS) | port de l'URL de l'émetteur (page Accès & sécurité) | `kstore/api/auth.py` |
| Active Directory | kstore | Contrôleurs de domaine | `53` | TCP et UDP | sortant | DNS du domaine (enregistrements SRV, inscription de kstore) | pour AD | non | serveurs DNS de la page Réseau | `kstore/agent/identity.py (getaddrinfo, net ads dns register)` |
| Active Directory | kstore | Contrôleurs de domaine | `88` | TCP et UDP | sortant | Kerberos | pour AD | oui (Kerberos) | fixe | `kstore/agent/identity.py (/etc/krb5.conf, net ads join)` |
| Active Directory | kstore | Contrôleurs de domaine | `389` | TCP | sortant | LDAP (signé et scellé) | pour AD | oui (SASL Kerberos) | fixe | `kstore/agent/identity.py (net ads, winbind)` |
| Active Directory | kstore | Contrôleurs de domaine | `389` | UDP | sortant | CLDAP (recherche du contrôleur) | pour AD | non | fixe | `kstore/agent/identity.py (net ads lookup)` |
| Active Directory | kstore | Contrôleurs de domaine | `445` | TCP | sortant | SMB et RPC (jonction, winbind, heure du contrôleur) | pour AD | oui (signé) | fixe | `kstore/agent/identity.py (net ads join, net time, winbind)` |
| Active Directory | kstore | Contrôleurs de domaine | `464` | TCP et UDP | sortant | kpasswd (mot de passe du compte machine) | pour AD | oui (Kerberos) | fixe | `kstore/agent/identity.py (net ads join)` |
| Intégration vCenter | Navigateur (vSphere Client) | Appliance kstore-vcenter | `443` | TCP | entrant | Interface du plugin | avec le plugin | oui (TLS) | fixe (appliance) | `plugin : appliance/systemd/kstore-vcenter.service, appliance/nftables.conf` |
| Intégration vCenter | Appliance kstore-vcenter | vCenter Server | `443` | TCP | sortant | API vSphere, enregistrement du plugin | avec le plugin | oui (TLS, empreinte épinglée) | fixe | `plugin` |
| Intégration vCenter | Appliance kstore-vcenter | kstore | `443` | TCP | sortant | API /api/v1/vsphere (jeton vsphere) | avec le plugin | oui (TLS, empreinte épinglée) | port de l'interface de kstore | `kstore/vsphere.py, plugin` |
| Intégration vCenter | Appliance kstore-vcenter | BMC du serveur physique | `443` | TCP | sortant | Redfish (installation de kstore par la BMC) | pour un serveur physique | oui (TLS, empreinte épinglée) | fixe | `plugin` |
| Intégration vCenter | BMC du serveur physique | Appliance kstore-vcenter | `443` | TCP | entrant | ISO de kstore en média virtuel | pour un serveur physique | oui (TLS) | fixe | `plugin` |
| Intégration vCenter | Hôtes ESXi | kstore | `2049` | TCP | entrant | Datastore NFS 3 | pour NFS | non | fixe | `plugin (datastore de type NFS), relevé` |
| Intégration vCenter | Hôtes ESXi | kstore | `111` | TCP | entrant | rpcbind (montage NFS 3) | pour NFS | non | fixe | `relevé (rpcinfo)` |
| Intégration vCenter | Hôtes ESXi | kstore | `20048` | TCP | entrant | rpc.mountd (montage NFS 3) | pour NFS | non | fixé par kstore | `kstore/agent/shares.py` |
| Intégration vCenter | Hôtes ESXi | kstore | `3260` | TCP | entrant | Datastore iSCSI (VMFS) | pour iSCSI | non (CHAP possible) | 3260, par cible | `kstore/vsphere.py` |
| Intégration vCenter | Hôtes ESXi | kstore | `4420` | TCP | entrant | NVMe/TCP (sous-système créé dans kstore, hors plugin) | optionnel | non | 4420, par sous-système | `kstore/schema.py (NvmeSubsystem.port)` |
| Intégration vCenter | Navigateur (vSphere Client) | kstore | `443` | TCP | entrant | Pages de kstore dans le vSphere Client (cadre) | optionnel (désactivé par défaut) | oui (TLS) | page Accès & sécurité, Intégration vCenter | `kstore/api/main.py (frame-ancestors)` |
| Système Debian | Réseau local | kstore | `5355` | TCP et UDP | entrant | LLMNR (systemd-resolved, actif par défaut sous Debian ; kstore ne s'en sert pas) | inutile | non | LLMNR=no dans /etc/systemd/resolved.conf | `relevé (ss, resolvectl)` |

## Ports fixés par kstore

Les services RPC de NFS 3 prennent d'ordinaire un port au hasard à chaque démarrage. kstore les fixe pour qu'un pare-feu puisse les ouvrir : fichier `/etc/nfs.conf.d/kstore.conf` écrit par `kstore/agent/shares.py` (serveur NFS de la machine) et par `kstore/nfsinst.py` (un serveur NFS par ressource en haute disponibilité actif / actif, mêmes ports, redirigés vers l'adresse de la ressource) :

```
[mountd]
port=20048
[statd]
port=32765
outgoing-port=32766
[lockd]
port=32803
udp-port=32769
```

Les ports ouverts par le pare-feu intégré pour chaque service sont dans `kstore/agent/network.py` (`PORTS`) ; les ports de la haute disponibilité y sont ajoutés seuls, depuis les adresses du pair (`nft_conf`). Les ports que S3 et la réception des réplications ne peuvent pas prendre sont dans `kstore/schema.py` (`PORTS_RESERVES`).

## Écoutes locales, jamais joignables depuis le réseau

- `25` TCP : exim4 (dépendance Debian ; les alertes partent directement vers le serveur SMTP)
- `53` TCP et UDP : résolveur local systemd-resolved (127.0.0.53, 127.0.0.54)
- `323` UDP : commande de chronyd
- `662` UDP : rpc.statd (échanges avec lockd)

## Ports absents de kstore

- `80` TCP : pas de redirection HTTP : l'interface ne répond qu'en HTTPS
- `137-139` TCP et UDP : NetBIOS désactivé (disable netbios = yes)
- `8009` TCP : pas de contrôleur de découverte NVMe séparé : la découverte répond sur le port du sous-système
- `636 et 3268` TCP : LDAPS et catalogue global : non utilisés par la jonction (LDAP 389 signé et scellé)
- `2049` UDP : NFS sur UDP désactivé (noyau Debian 13)

## Annexe : règles de pare-feu

### nftables sur kstore

Le pare-feu intégré (page Réseau, pare-feu par service) produit ces règles pour les services choisis et ajoute seul celles de la haute disponibilité. Ce fichier sert si vous gérez le pare-feu vous-même ; il s'ajoute au pare-feu intégré : un paquet doit être accepté par les deux.

```
#!/usr/sbin/nft -f
# kstore : pare-feu d'exemple, cohérent avec le tableau des ports.
# Remplacer les réseaux d'exemple (RFC 5737) par les vôtres ; retirer les services inutilisés.
table inet kstore_exemple
delete table inet kstore_exemple
table inet kstore_exemple {
  set admin4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 } }
  set clients4 { type ipv4_addr; flags interval; elements = { 198.51.100.0/24 } }
  set pair4 { type ipv4_addr; elements = { 192.0.2.12, 203.0.113.12 } }
  set sources_repl4 { type ipv4_addr; elements = { 192.0.2.11, 192.0.2.12 } }
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto { icmp, ipv6-icmp } accept
    # réponses DHCP et DHCPv6 (machine en DHCP)
    udp dport { 67, 68, 546, 547 } accept
    # administration : interface web, API, /metrics, SSH
    ip saddr @admin4 tcp dport { 443, 22 } accept
    # NFS 4.1 / 4.2
    ip saddr @clients4 tcp dport 2049 accept
    # NFS 3 : rpcbind, mountd, statd, lockd (ports fixés par kstore)
    ip saddr @clients4 tcp dport { 111, 20048, 32765, 32766, 32803 } accept
    ip saddr @clients4 udp dport { 111, 20048, 32765, 32766, 32769 } accept
    # SMB
    ip saddr @clients4 tcp dport 445 accept
    # iSCSI et NVMe/TCP
    ip saddr @clients4 tcp dport { 3260, 4420 } accept
    # stockage objet S3 (optionnel)
    ip saddr @clients4 tcp dport 9000 accept
    # réception des réplications (optionnel) : SSH dédié, depuis les kstore sources
    ip saddr @sources_repl4 tcp dport 2222 accept
    # haute disponibilité : DRBD et kstore-ha, depuis les deux adresses du pair
    ip saddr @pair4 tcp dport { 7789, 7790, 7795 } accept
    ip saddr @pair4 udp dport 7795 accept
    # machine témoin seulement : messages signés des nœuds
    # udp dport 7796 accept
  }
}
```

### Côté client (exemple)

Utile seulement si la sortie des clients est filtrée. NFS 4.1 et 4.2 n'ouvrent aucun port sur le client.

```
# Client Linux à sortie filtrée (iptables) : connexions vers kstore 198.51.100.10.
iptables -A OUTPUT -d 198.51.100.10 -p tcp -m multiport --dports 2049,445,3260,4420 -j ACCEPT
# NFS 3 seulement : rpcbind, mountd, statd et lockd
iptables -A OUTPUT -d 198.51.100.10 -p tcp -m multiport --dports 111,20048,32765,32803 -j ACCEPT
iptables -A OUTPUT -d 198.51.100.10 -p udp -m multiport --dports 111,20048,32765,32769 -j ACCEPT
# Équivalent ufw
ufw allow out to 198.51.100.10 port 2049,445,3260,4420 proto tcp
# Machine témoin hors kstore filtrée par ufw : battements des deux nœuds
ufw allow from 192.0.2.11 to any port 7796 proto udp
ufw allow from 192.0.2.12 to any port 7796 proto udp
```

Source : tools/docs/schema-ports.py (code de kstore et relevé réel sur kstore 1.7.2).
