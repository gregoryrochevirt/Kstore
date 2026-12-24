#!/bin/bash
# Exécuté dans le système installé (debian-installer, preseed/late_command → in-target) à la fin de l'installation.
# Journal : /var/log/kstore-postinstall.log.
set -euxo pipefail
exec > >(tee -a /var/log/kstore-postinstall.log) 2>&1   # in-target envoie sa sortie au syslog de l'installateur
D=/var/cache/kstore-install
PROFIL="$(cat "$D/PROFILE")"
NET="$(cat "$D/NET")"
export DEBIAN_FRONTEND=noninteractive

# --- aucune mise à jour automatique : tout passe par la page Mises à jour de kstore (décision du 2026-12-05).
# Le preseed ne l'installe pas (pkgsel/update-policy none) ; le paquet kstore le déclare en conflit et livre
# /etc/apt/apt.conf.d/20kstore-pas-de-maj-auto.
apt-get purge -y unattended-upgrades || true

# --- SSH : clés seulement
install -d -m 0755 /etc/ssh/sshd_config.d
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/10-kstore.conf
if [ -s "$D/authorized_keys" ]; then
  install -d -m 0700 -o kstore-ops -g kstore-ops /home/kstore-ops/.ssh
  install -m 0600 -o kstore-ops -g kstore-ops "$D/authorized_keys" /home/kstore-ops/.ssh/authorized_keys
fi

# l'entrée « deb cdrom: » de l'ISO netinst n'est commentée qu'à la fin de l'installation : apt-get update échouerait
sed -i 's|^deb cdrom:|# deb cdrom:|' /etc/apt/sources.list
apt-get update
if [ "$PROFIL" = kstore ]; then
  ls "$D"/kstore_*.deb >/dev/null 2>&1 || { echo "kstore : paquet absent de l'ISO (build-iso.sh --deb)" >&2; exit 1; }
  # Une seule transaction apt : kstore et toutes ses dépendances (netplan.io, systemd-resolved compris), ZFS (contrib :
  # zfs-dkms compilé pour le noyau installé, d'où les en-têtes). systemd-resolved remplace /etc/resolv.conf : plus
  # aucun téléchargement n'est possible dans le chroot après cette commande.
  apt-get install -y linux-headers-amd64 zfs-dkms zfsutils-linux "$D"/kstore_*.deb
  # version installée conservée : nécessaire au retour arrière de la première mise à jour par l'interface
  install -d -m 0700 /var/lib/kstore-agent/debs
  cp "$D"/kstore_*.deb /var/lib/kstore-agent/debs/
else
  # contrôleur Samba AD de test : provisionné au premier démarrage (réseau et nom définitifs)
  apt-get install -y samba-ad-dc krb5-user winbind smbclient ldb-tools chrony netplan.io systemd-resolved
  install -m 0755 /dev/stdin /usr/local/sbin/testad-provision <<'PROV'
#!/bin/bash
# Provisionne la forêt de test « testad.lab » (NetBIOS TESTAD) une seule fois.
set -euo pipefail
[ -f /var/lib/samba/private/sam.ldb ] && exit 0
umask 077
PW="$(openssl rand -hex 10)Aa1!"
# redirecteur DNS = passerelle par défaut de la machine (aucune adresse en dur)
GW="$(ip -4 route show default | awk '{print $3; exit}')"
[ -n "$GW" ] || { echo "testad : pas de passerelle par défaut pour le redirecteur DNS" >&2; exit 1; }
printf '%s\n' "$PW" > /root/testad-admin-password
systemctl disable --now smbd nmbd winbind systemd-resolved || true
rm -f /etc/samba/smb.conf
samba-tool domain provision --realm=TESTAD.LAB --domain=TESTAD --server-role=dc --dns-backend=SAMBA_INTERNAL \
  --adminpass="$PW" --option="dns forwarder = $GW"
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
# Samba 4.22 (Debian 13) : la provision ne mappe pas S-1-1-0 (Tout le monde) dans idmap.ldb ; toute ouverture de
# session SMB / RPC sur le DC échoue alors en NT_STATUS_INVALID_SID (constaté le 2026-12-20, DC recréé)
L=/var/lib/samba/private/idmap.ldb
X=$(ldbsearch -H "$L" '(cn=CONFIG)' xidNumber | sed -n 's/^xidNumber: //p')
printf 'dn: CN=S-1-1-0\ncn: S-1-1-0\nobjectClass: sidMap\nobjectSid: S-1-1-0\ntype: ID_TYPE_BOTH\nxidNumber: %s\n' "$X" | ldbadd -H "$L"
printf 'dn: CN=CONFIG\nchangetype: modify\nreplace: xidNumber\nxidNumber: %s\n' "$((X + 1))" | ldbmodify -H "$L"
rm -f /etc/resolv.conf; printf 'nameserver 127.0.0.1\nsearch testad.lab\n' > /etc/resolv.conf
systemctl unmask samba-ad-dc; systemctl enable --now samba-ad-dc
PROV
  cat > /etc/systemd/system/testad-provision.service <<'UNIT'
[Unit]
Description=Provisionnement du DC Samba AD de test (testad.lab)
After=network-online.target
Wants=network-online.target
ConditionPathExists=!/var/lib/samba/private/sam.ldb
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/testad-provision
[Install]
WantedBy=multi-user.target
UNIT
  systemctl enable testad-provision.service
fi

# --- réseau : l'installateur configure ifupdown ; kstore gère le réseau par netplan (renderer networkd) comme avant.
# NET : « dhcp » ou « adresse/préfixe,passerelle,dns [dns…] » ; NET_IFACE (carte choisie, sinon toutes les en*) et
# NET_VLAN (VLAN de management) sont écrits par l'assistant de l'ISO (iso/setup/late.sh).
install -d -m 0755 /etc/netplan
IFACE="$(cat "$D/NET_IFACE" 2>/dev/null || true)"
VLAN="$(cat "$D/NET_VLAN" 2>/dev/null || true)"
if [ -n "$IFACE" ]; then CARTE="    $IFACE:"; else CARTE="    prem:
      match: {name: \"en*\"}"; fi
if [ "$NET" = dhcp ]; then
  ADR_YAML="dhcp4: true"
else
  IFS=, read -r ADR GW DNS <<< "$NET"
  DNS_LISTE="$(printf '%s' "$DNS" | tr -s ' ' '\n' | paste -sd, - | sed 's/,/, /g')"
  ADR_YAML="addresses: [$ADR]
      routes: [{to: default, via: $GW}]
      nameservers: {addresses: [$DNS_LISTE]}"
fi
if [ -z "$VLAN" ]; then
  cat > /etc/netplan/01-installation.yaml <<NP
# Réseau posé à l'installation ; remplacé par 90-kstore.yaml au premier essai réseau de l'interface.
network:
  version: 2
  renderer: networkd
  ethernets:
$CARTE
      $ADR_YAML
      optional: true
NP
else
  # VLAN : la carte (nommée, obligatoire pour le lien du VLAN) sans adresse, l'adresse sur <carte>.<vlan>
  [ -n "$IFACE" ] || IFACE="$(ls /sys/class/net | grep -E '^en' | head -1)"
  cat > /etc/netplan/01-installation.yaml <<NP
# Réseau posé à l'installation (VLAN $VLAN) ; remplacé par 90-kstore.yaml au premier essai réseau de l'interface.
network:
  version: 2
  renderer: networkd
  ethernets:
    $IFACE: {}
  vlans:
    $IFACE.$VLAN:
      id: $VLAN
      link: $IFACE
      $ADR_YAML
NP
fi
chmod 0600 /etc/netplan/01-installation.yaml
printf '# Réseau géré par netplan (/etc/netplan), voir kstore.\nauto lo\niface lo inet loopback\n' > /etc/network/interfaces
apt-get purge -y ifupdown isc-dhcp-client dhcpcd-base 2>/dev/null || apt-get purge -y ifupdown || true
systemctl enable systemd-networkd.service
if [ "$PROFIL" = kstore ]; then systemctl enable systemd-resolved.service; fi
# --- fichier de configuration de l'installation (assistant de l'ISO) : lu et appliqué par kstore-ctl firstboot
if [ "$PROFIL" = kstore ] && [ -f "$D/install-config.yaml" ]; then
  [ -d /etc/kstore ] || install -d -m 0750 /etc/kstore
  install -m 0600 -o root -g root "$D/install-config.yaml" /etc/kstore/install-config.yaml
  [ -f "$D/install-config.pass" ] && install -m 0600 -o root -g root "$D/install-config.pass" /etc/kstore/install-config.pass
fi
rm -f "$D/install-config.yaml" "$D/install-config.pass" "$D/kstore-config.yaml" "$D/kstore-config.pass"

# --- miroir RAID 1 du disque système : partition EFI du second disque = copie de la première (le chemin amovible
# EFI/BOOT/BOOTX64.EFI y est : le micrologiciel démarre sur le second disque si le premier manque) ; en BIOS, GRUB
# est aussi installé sur le second disque
if [ -s "$D/MIROIR" ]; then
  M="$(cat "$D/MIROIR")"
  if [ -d /sys/firmware/efi ]; then
    case "$M" in *[0-9]) P="${M}p1" ;; *) P="${M}1" ;; esac
    install -d /boot/efi2
    mount "$P" /boot/efi2
    cp -a /boot/efi/. /boot/efi2/
    umount /boot/efi2
    U="$(blkid -s UUID -o value "$P")"
    echo "UUID=$U /boot/efi2 vfat umask=0077,nofail 0 1" >> /etc/fstab
    efibootmgr -c -d "$M" -p 1 -L "kstore (miroir)" -l '\EFI\debian\shimx64.efi' || true
  else
    grub-install "$M"
  fi
fi
apt-get clean
