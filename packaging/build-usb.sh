#!/usr/bin/env bash
# Image kstore « clé USB » amd64 : système en lecture seule, fonctionnement en RAM, quasi aucune écriture sur la clé.
#
# Clé (table MBR, démarrage BIOS et EFI) :
#   1  ESP FAT32 « KSTORE-ESP » (--esp, 256 Mio) : GRUB i386-pc (MBR) + EFI (EFI/BOOT/BOOTX64.EFI), grub.cfg,
#      grubenv (emplacement validé / à essayer), noyau + initramfs de chaque emplacement (kstore/a, kstore/b)
#   2  emplacement A (--slot, 1536 Mio) : système complet en squashfs (zstd), lecture seule
#   3  emplacement B (même taille) : vide ; écrit par la première mise à jour
#   4  configuration « kstore-conf » (ext4, reste de l'image, 256 Mio par défaut) : montée en lecture seule,
#      écrite seulement à l'enregistrement d'une modification (kstore/usbsys.py)
# Racine au démarrage : overlay (configuration enregistrée + squashfs, couche haute en tmpfs) monté par le script
# initramfs « boot=kstore » (packaging/usb/initramfs-kstore). Journaux en RAM (journald volatile), aucun swap.
#
# Système : Debian 13 « trixie » par mmdebstrap (deb.debian.org, main + contrib + non-free-firmware), noyau
# linux-image-amd64, kstore et ses dépendances (avec les Recommends, comme l'ISO), ZFS compilé par DKMS pour le noyau
# de l'image, SSH par clé seulement, compte console kstore-ops verrouillé (options --ssh-key / --password-hash comme
# l'ISO), fr_FR.UTF-8, clavier fr, Europe/Paris.
#
# Usage (root, sur Debian 13) : packaging/build-usb.sh --deb dist/kstore_<v>_all.deb --out dist/kstore-<v>-usb-amd64.img.xz
#        [--hostname kstore] [--ssh-key <fichier.pub>] [--password-hash '<hash crypt>'] [--slot 1536] [--esp 256]
#        [--conf 256] [--raw <image non compressée, en plus>]   (tailles en Mio)
# Paquets hôtes : mmdebstrap squashfs-tools grub-pc-bin grub-efi-amd64-bin grub-common dosfstools fdisk e2fsprogs xz-utils
# Écriture sur la clé : xzcat <image.img.xz> | dd of=/dev/sdX bs=4M conv=fsync status=progress
set -euo pipefail
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
SUITE=trixie
CACHE="${KSTORE_BUILD_DIR:-$RACINE/build}/usb"
# même compression que les images construites sur la machine à chaque mise à jour (kstore/usbsys.py, MKSQ)
MKSQ=(-noappend -comp zstd -Xcompression-level 15 -b 1M -no-progress)

DEB="" OUT="" HOST="kstore" SSHKEY="" PWHASH="" SLOT=1536 ESPM=256 CONFM=256 RAW=""
while [ $# -gt 0 ]; do
  case "$1" in
    --deb) DEB="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --hostname) HOST="$2"; shift 2 ;;
    --ssh-key) SSHKEY="$2"; shift 2 ;;
    --password-hash) PWHASH="$2"; shift 2 ;;
    --slot) SLOT="$2"; shift 2 ;;
    --esp) ESPM="$2"; shift 2 ;;
    --conf) CONFM="$2"; shift 2 ;;
    --raw) RAW="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "à lancer en root (mmdebstrap, losetup, mount, chroot)" >&2; exit 1; }
[ -f "$DEB" ] && [ -n "$OUT" ] || { echo "usage : $0 --deb <kstore.deb> --out <image.img.xz>" >&2; exit 2; }
[[ "$HOST" =~ ^[a-z][a-z0-9-]{0,14}$ ]] || { echo "nom d'hôte invalide : $HOST" >&2; exit 2; }
for n in "$SLOT" "$ESPM" "$CONFM"; do [[ "$n" =~ ^[0-9]+$ ]] || { echo "taille invalide : $n" >&2; exit 2; }; done
[ "$CONFM" -ge 64 ] && [ "$ESPM" -ge 128 ] && [ "$SLOT" -ge 1024 ] || { echo "tailles minimales : --esp 128, --slot 1024, --conf 64" >&2; exit 2; }
if [ -n "$PWHASH" ] && [[ "$PWHASH" =~ [[:space:]] ]]; then echo "hash de mot de passe invalide" >&2; exit 2; fi
for c in mmdebstrap mksquashfs sfdisk mkfs.vfat mkfs.ext4 grub-install grub-editenv losetup xz; do
  command -v "$c" >/dev/null || { echo "$c absent (voir les paquets hôtes en tête du script)" >&2; exit 1; }
done
[ -d /usr/lib/grub/i386-pc ] && [ -d /usr/lib/grub/x86_64-efi ] || { echo "grub-pc-bin et grub-efi-amd64-bin requis" >&2; exit 1; }
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"

install -d "$CACHE"
W="$(mktemp -d "$CACHE/travail.XXXXXX")"
R="$W/racine"
LOOP="" FINI=""
demonter() {
  for p in /proc/[0-9]*; do
    [ "$(readlink "$p/root" 2>/dev/null)" = "$R" ] && kill -9 "${p#/proc/}" 2>/dev/null
  done
  for m in dev/pts dev proc sys run; do mountpoint -q "$R/$m" && umount -R "$R/$m"; done
  mountpoint -q "$W/esp" && umount "$W/esp"
  return 0
}
nettoyer() {
  set +e
  demonter
  [ -n "$LOOP" ] && losetup -d "$LOOP"
  if [ -n "$FINI" ]; then rm -rf "$W"; else echo "échec : dossier de travail conservé pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT

# ------------------------------------------------------------------ système de base (mmdebstrap)
M=http://deb.debian.org/debian
S=http://security.debian.org/debian-security
C="main contrib non-free-firmware"
mmdebstrap --mode=root --variant=important --include=ca-certificates,initramfs-tools "$SUITE" "$R" \
  "deb $M $SUITE $C" "deb $M $SUITE-updates $C" "deb $S $SUITE-security $C"

install -d -m 0755 "$R/var/cache/kstore-install"
cp "$DEB" "$R/var/cache/kstore-install/"
[ -n "$SSHKEY" ] && { tr -d '\n' < "$SSHKEY"; echo; } > "$R/var/cache/kstore-install/authorized_keys"
printf '%s' "$PWHASH" > "$R/var/cache/kstore-install/pwhash"
printf '%s' "$HOST" > "$R/var/cache/kstore-install/hostname"
for m in dev dev/pts proc sys run; do install -d "$R/$m"; mount --bind "/$m" "$R/$m"; done
rm -f "$R/etc/resolv.conf"
install -m 0644 /etc/resolv.conf "$R/etc/resolv.conf"
printf '#!/bin/sh\nexit 101\n' > "$R/usr/sbin/policy-rc.d"; chmod 0755 "$R/usr/sbin/policy-rc.d"

# ------------------------------------------------------------------ personnalisation (chroot)
chroot "$R" /bin/bash -euxo pipefail <<'CHROOT'
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
D=/var/cache/kstore-install
debconf-set-selections <<'DEBCONF'
locales locales/locales_to_be_generated multiselect fr_FR.UTF-8 UTF-8, en_US.UTF-8 UTF-8
locales locales/default_environment_locale select fr_FR.UTF-8
keyboard-configuration keyboard-configuration/xkb-keymap select fr
keyboard-configuration keyboard-configuration/layoutcode string fr
keyboard-configuration keyboard-configuration/modelcode string pc105
tzdata tzdata/Areas select Europe
tzdata tzdata/Zones/Europe select Paris
DEBCONF
ln -sf /usr/share/zoneinfo/Europe/Paris /etc/localtime
echo Europe/Paris > /etc/timezone
apt-get update
apt-get install -y --no-install-recommends locales console-setup keyboard-configuration
# noyau d'abord : les en-têtes et ZFS DKMS suivent ce noyau
apt-get install -y --no-install-recommends linux-image-amd64 firmware-linux-free firmware-realtek
# une transaction : kstore AVEC ses Recommends (comme l'ISO : open-vm-tools, lm-sensors, ZFS), SSH, sudo, outils de
# la clé (squashfs-tools : construction des images A/B sur la machine ; grub-common : grub-editenv)
apt-get install -y linux-headers-amd64 zfs-dkms zfsutils-linux openssh-server sudo curl openssl squashfs-tools \
  grub-common dosfstools busybox zstd "$D"/kstore_*.deb
KVER="$(ls /lib/modules | sort -V | tail -1)"
for P in $(dpkg-query -W -f '${Package}\n' 'linux-image-[0-9]*'); do
  [ "$P" = "linux-image-$KVER" ] || apt-get purge -y "$P"
done
dkms status
ls "/lib/modules/$KVER/updates/dkms/zfs.ko"* >/dev/null 2>&1 || dkms autoinstall -k "$KVER"
ls "/lib/modules/$KVER/updates/dkms/zfs.ko"*
depmod -a "$KVER"
# aucune mise à jour automatique ; réseau par netplan uniquement
apt-get purge -y unattended-upgrades ifupdown isc-dhcp-client dhcpcd-base 2>/dev/null || true
install -d -m 0755 /etc/netplan
cat > /etc/netplan/01-installation.yaml <<'NP'
# Réseau de la clé USB kstore (DHCP sur toutes les cartes Ethernet) ; remplacé par 90-kstore.yaml au premier essai
# réseau de l'interface.
network:
  version: 2
  renderer: networkd
  ethernets:
    tous:
      match: {name: "en*"}
      dhcp4: true
      optional: true
    eth:
      match: {name: "eth*"}
      dhcp4: true
      optional: true
NP
chmod 0600 /etc/netplan/01-installation.yaml
systemctl enable systemd-networkd.service systemd-resolved.service
# SSH : clés seulement ; clés d'hôte générées au premier démarrage (kstore-sshkeys.service)
install -d -m 0755 /etc/ssh/sshd_config.d
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/10-kstore.conf
rm -f /etc/ssh/ssh_host_*
# groupe sudo seulement avec une clé SSH (accès de maintenance ouvert dès la construction) ; sinon sudo limité à
# /usr/sbin/kstore-ctl (/etc/sudoers.d/kstore-ops, livré par le paquet)
id kstore-ops >/dev/null 2>&1 || useradd -m -s /bin/bash kstore-ops
if [ -s "$D/authorized_keys" ]; then usermod -aG sudo kstore-ops; else gpasswd -d kstore-ops sudo 2>/dev/null || true; fi
if [ -s "$D/pwhash" ]; then usermod -p "$(cat "$D/pwhash")" kstore-ops; else usermod -L kstore-ops; fi
if [ -s "$D/authorized_keys" ]; then
  install -d -m 0700 -o kstore-ops -g kstore-ops /home/kstore-ops/.ssh
  install -m 0600 -o kstore-ops -g kstore-ops "$D/authorized_keys" /home/kstore-ops/.ssh/authorized_keys
fi
HN="$(cat "$D/hostname")"
echo "$HN" > /etc/hostname
printf '127.0.0.1\tlocalhost\n127.0.1.1\t%s\n::1\tlocalhost ip6-localhost ip6-loopback\n' "$HN" > /etc/hosts
# exim (dépendance des alertes locales) : nom de la clé, jamais celui de la machine de construction
echo "$HN" > /etc/mailname
if [ -f /etc/exim4/update-exim4.conf.conf ]; then
  sed -i "s/^dc_other_hostnames=.*/dc_other_hostnames=''/" /etc/exim4/update-exim4.conf.conf
  update-exim4.conf
fi
# clé USB : script initramfs boot=kstore, journald en RAM, unités d'enregistrement et de validation, fstab vide
kstore-ctl usb-integrer
update-initramfs -c -k "$KVER" 2>/dev/null || update-initramfs -u -k "$KVER"
rm -f /var/lib/dkms/mok.key /var/lib/dkms/mok.pub
apt-get clean
rm -rf "$D" /var/lib/apt/lists/*_Packages /var/lib/apt/lists/*_Translation-* /var/lib/apt/lists/*_InRelease \
  /tmp/* /var/tmp/* /var/log/apt/* /var/log/dpkg.log /var/log/alternatives.log /var/cache/debconf/*-old
: > /etc/machine-id
rm -f /var/lib/dbus/machine-id
CHROOT

# résolveur : celui de systemd-resolved (dépendance de kstore), jamais celui de la machine de construction
rm -f "$R/usr/sbin/policy-rc.d" "$R/etc/resolv.conf" "$R/etc/resolv.conf.kstore-image" "$R/etc/.resolv.conf.systemd-resolved.bak"
ln -s ../run/systemd/resolve/stub-resolv.conf "$R/etc/resolv.conf"
for p in unattended-upgrades ifupdown; do ! chroot "$R" dpkg -s "$p" >/dev/null 2>&1 || { echo "$p encore installé" >&2; exit 1; }; done
chroot "$R" dpkg-query -W -f '${Package} ${Version}\n' kstore zfs-dkms zfsutils-linux linux-image-amd64 squashfs-tools grub-common
KVER="$(ls "$R/lib/modules" | sort -V | tail -1)"
VER="$(chroot "$R" dpkg-query -W -f '${Version}' kstore)"
demonter

# ------------------------------------------------------------------ image système (squashfs)
# horodatages fixés par SOURCE_DATE_EPOCH (lu par mksquashfs 4.6 ; incompatible avec -mkfs-time / -all-time)
mksquashfs "$R" "$W/systeme.sqfs" "${MKSQ[@]}" -wildcards -e 'proc/*' 'sys/*' 'dev/*' 'run/*' 'tmp/*'
SQ="$(stat -c %s "$W/systeme.sqfs")"
echo "image système : $((SQ / 1048576)) Mio (système décompressé : $(du -sm --exclude=proc --exclude=sys "$R" | cut -f1) Mio)"
[ "$SQ" -le $((SLOT * 1048576 * 85 / 100)) ] || { echo "image système trop grande pour un emplacement de $SLOT Mio (marge de 15 % pour les mises à jour)" >&2; exit 1; }

# ------------------------------------------------------------------ clé (MBR : ESP, A, B, configuration)
IMG="$W/cle.img"
TOTAL=$((1 + ESPM + 2 * SLOT + CONFM))
truncate -s "${TOTAL}M" "$IMG"
sfdisk --quiet --label dos "$IMG" <<SF
start=2048, size=${ESPM}MiB, type=ef, bootable
size=${SLOT}MiB, type=83
size=${SLOT}MiB, type=83
type=83
SF
LOOP="$(losetup -fP --show "$IMG")"
udevadm settle || true
for _ in $(seq 20); do [ -b "${LOOP}p4" ] && break; partx -u "$LOOP" 2>/dev/null || true; sleep 1; done
mkfs.vfat -F 32 -n KSTORE-ESP "${LOOP}p1" >/dev/null
dd if="$W/systeme.sqfs" of="${LOOP}p2" bs=4M conv=fsync status=none
dd if=/dev/zero of="${LOOP}p3" bs=1M count=4 conv=fsync status=none
# initialisation complète à la création (lazy_*=0) : ext4lazyinit n'écrit rien sur la clé après le premier montage
mkfs.ext4 -q -F -L kstore-conf -m 0 -E lazy_itable_init=0,lazy_journal_init=0 "${LOOP}p4"
tune2fs -c 0 -i 0 "${LOOP}p4" >/dev/null
install -d "$W/esp"
mount "${LOOP}p1" "$W/esp"
grub-install --target=i386-pc --boot-directory="$W/esp/boot" --modules="part_msdos fat" "$LOOP"
grub-install --target=x86_64-efi --efi-directory="$W/esp" --boot-directory="$W/esp/boot" --removable --no-nvram \
  --no-uefi-secure-boot --modules="part_msdos fat"
install -m 0644 "$ICI/usb/grub.cfg" "$W/esp/boot/grub/grub.cfg"
grub-editenv "$W/esp/boot/grub/grubenv" create
grub-editenv "$W/esp/boot/grub/grubenv" set kstore_slot=a
install -d "$W/esp/kstore/a" "$W/esp/kstore/b"
cp "$R/boot/vmlinuz-$KVER" "$W/esp/kstore/a/vmlinuz"
cp "$R/boot/initrd.img-$KVER" "$W/esp/kstore/a/initrd.img"
printf '{"version": "%s", "noyau": "%s", "construite": %s, "debs": ["%s"], "apt": null, "depuis": null, "partition_octets": %s}\n' \
  "$VER" "$KVER" "$SOURCE_DATE_EPOCH" "$(basename "$DEB")" $((SLOT * 1048576)) > "$W/esp/kstore/a/version.json"
ls -la "$W/esp/kstore/a" "$W/esp/EFI/BOOT"
df -h "$W/esp" | tail -1
umount "$W/esp"
losetup -d "$LOOP"; LOOP=""

install -d "$(dirname "$OUT")"
[ -n "$RAW" ] && cp --sparse=always "$IMG" "$RAW"
xz -T0 -6 -c "$IMG" > "$OUT.part"
mv "$OUT.part" "$OUT"
(cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256")
if [ -n "${SUDO_UID:-}" ]; then chown "$SUDO_UID:$SUDO_GID" "$OUT" "$OUT.sha256"; [ -n "$RAW" ] && chown "$SUDO_UID:$SUDO_GID" "$RAW"; fi
chmod 0644 "$OUT" "$OUT.sha256"
FINI=1
echo "image : $OUT ($TOTAL Mio une fois écrite : clé de 4 Go ou plus)"
cat "$OUT.sha256"
