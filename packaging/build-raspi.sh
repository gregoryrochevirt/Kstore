#!/usr/bin/env bash
# Image kstore pour Raspberry Pi 3 / 4 (arm64), flashable sur carte SD ou SSD USB (rpi-imager « image perso », dd).
#
# Base : image officielle de l'équipe Cloud de Debian « debian-13-raspi-arm64 » (cloud.debian.org, successeur de
# raspi.debian.net), version figée ci-dessous et vérifiée par SHA512. Noyau Debian linux-image-arm64 + raspi-firmware,
# réseau netplan/systemd-networkd/systemd-resolved, compte root verrouillé, aucune cloud-init.
# Personnalisation dans un chroot arm64 (qemu-user-static + binfmt, aucun runner arm) : paquet kstore et dépendances,
# ZFS (zfs-dkms compilé pour le noyau de l'image), SSH par clé seulement, compte console kstore-ops, unattended-upgrades
# retiré, partition racine agrandie au premier démarrage (kstore-growroot).
#
# Usage (root) : packaging/build-raspi.sh --deb dist/kstore_<v>_all.deb --out dist/kstore-<v>-raspi-arm64.img.xz
#                [--hostname kstore] [--ssh-key ~/.ssh/id_ed25519.pub] [--password-hash '<hash crypt>'] [--size 4G]
#                [--raw <fichier .img non compressé, en plus>]
# Sans --ssh-key ni --password-hash : aucun accès console/SSH, administration par l'interface web uniquement (comme
# l'ISO générique). Paquets hôtes : qemu-user-static, cloud-guest-utils, gdisk, e2fsprogs, dosfstools, xz-utils, curl.
set -euo pipefail
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
BASE_VER="20261130-2678"
BASE_URL="https://cloud.debian.org/images/cloud/trixie/$BASE_VER"
BASE_TXZ="debian-13-raspi-arm64-$BASE_VER.tar.xz"
CACHE="$RACINE/build/raspi"

DEB="" OUT="" HOST="kstore" SSHKEY="" PWHASH="" SIZE="4G" RAW=""
while [ $# -gt 0 ]; do
  case "$1" in
    --deb) DEB="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --hostname) HOST="$2"; shift 2 ;;
    --ssh-key) SSHKEY="$2"; shift 2 ;;
    --password-hash) PWHASH="$2"; shift 2 ;;
    --size) SIZE="$2"; shift 2 ;;
    --raw) RAW="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "à lancer en root (losetup, mount, chroot)" >&2; exit 1; }
[ -f "$DEB" ] && [ -n "$OUT" ] || { echo "usage : $0 --deb <kstore.deb> --out <image.img.xz>" >&2; exit 2; }
[[ "$HOST" =~ ^[a-z][a-z0-9-]{0,14}$ ]] || { echo "nom d'hôte invalide : $HOST" >&2; exit 2; }
[ -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ] || { echo "binfmt qemu-aarch64 absent (apt install qemu-user-static)" >&2; exit 1; }

# ------------------------------------------------------------------ image de base (cache, empreinte SHA512 officielle)
install -d "$CACHE"
curl -fsSL "$BASE_URL/SHA512SUMS" -o "$CACHE/SHA512SUMS-$BASE_VER"
if [ ! -f "$CACHE/$BASE_TXZ" ]; then
  curl -fSL --progress-bar "$BASE_URL/$BASE_TXZ" -o "$CACHE/$BASE_TXZ.part"
  mv "$CACHE/$BASE_TXZ.part" "$CACHE/$BASE_TXZ"
fi
(cd "$CACHE" && grep " $BASE_TXZ\$" "SHA512SUMS-$BASE_VER" | sha512sum -c -)

W="$(mktemp -d "$CACHE/travail.XXXXXX")"
R="$W/racine"
LOOP=""
FINI=""
demonter() {
  # processus encore lancés dans le chroot (démons démarrés par un postinst) : arrêtés avant de démonter
  for p in /proc/[0-9]*; do
    [ "$(readlink "$p/root" 2>/dev/null)" = "$R" ] && kill -9 "${p#/proc/}" 2>/dev/null
  done
  # -R : sous-montages créés dans le chroot (configfs monté sous /sys/kernel/config par les paquets LIO, constaté)
  for m in boot/firmware dev/pts dev proc sys run; do mountpoint -q "$R/$m" && umount -R "$R/$m"; done
  return 0
}
nettoyer() {
  set +e
  demonter
  mountpoint -q "$R" && umount "$R"
  [ -n "$LOOP" ] && losetup -d "$LOOP"
  if [ -n "$FINI" ]; then rm -rf "$W"; else echo "échec : image de travail conservée pour diagnostic dans $W" >&2; fi
}
trap nettoyer EXIT

tar -xJf "$CACHE/$BASE_TXZ" -C "$W" disk.raw
IMG="$W/disk.raw"
# place pour les paquets et la compilation DKMS ; la partition prend toute la carte au premier démarrage
truncate -s "$SIZE" "$IMG"
sgdisk -e "$IMG" >/dev/null                      # en-tête GPT de secours déplacé en fin d'image
growpart "$IMG" 1 || [ $? -eq 1 ]
LOOP="$(losetup -fP --show "$IMG")"
# partitions du périphérique loop : attendre udev (constaté : /dev/loopNp1 absent juste après losetup)
udevadm settle || true
for _ in $(seq 20); do [ -b "${LOOP}p1" ] && [ -b "${LOOP}p15" ] && break; partx -u "$LOOP" 2>/dev/null || true; sleep 1; done
e2fsck -fy "${LOOP}p1" >/dev/null || [ $? -le 1 ]
resize2fs "${LOOP}p1" >/dev/null
install -d "$R"
mount "${LOOP}p1" "$R"
mount "${LOOP}p15" "$R/boot/firmware"
for m in dev dev/pts proc sys run; do mount --bind "/$m" "$R/$m"; done

# ------------------------------------------------------------------ personnalisation (chroot arm64)
install -d -m 0755 "$R/var/cache/kstore-install"
cp "$DEB" "$R/var/cache/kstore-install/"
# cache du module ZFS compilé (voir plus bas) : fourni au chroot s'il existe
install -d "$CACHE/cache"
cp "$CACHE"/cache/zfs-*.tar "$R/var/cache/kstore-install/" 2>/dev/null || true
[ -n "$SSHKEY" ] && cp "$SSHKEY" "$R/var/cache/kstore-install/authorized_keys"
printf '%s' "$PWHASH" > "$R/var/cache/kstore-install/pwhash"
printf '%s' "$HOST" > "$R/var/cache/kstore-install/hostname"
install -m 0755 "$ICI/raspi/kstore-growroot" "$R/usr/local/sbin/kstore-growroot"
install -m 0644 "$ICI/raspi/kstore-growroot.service" "$R/etc/systemd/system/kstore-growroot.service"
# résolveur du chroot : /etc/resolv.conf de l'image pointe vers le stub systemd-resolved (inactif ici)
mv "$R/etc/resolv.conf" "$R/etc/resolv.conf.kstore-image"
install -m 0644 /etc/resolv.conf "$R/etc/resolv.conf"   # lisible par _apt
printf '#!/bin/sh\nexit 101\n' > "$R/usr/sbin/policy-rc.d"; chmod 0755 "$R/usr/sbin/policy-rc.d"
# sous qemu-user, les méthodes apt lancées en _apt ne résolvent pas les noms (nss-resolve sans systemd-resolved) :
# téléchargements en root le temps de la construction seulement (fichier retiré ensuite)
echo 'APT::Sandbox::User "root";' > "$R/etc/apt/apt.conf.d/00kstore-construction"

chroot "$R" /bin/bash -euxo pipefail <<'CHROOT'
export DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
D=/var/cache/kstore-install
# aucune mise à jour automatique : tout passe par la page Mises à jour de kstore
apt-get purge -y unattended-upgrades
# ZFS est dans contrib
sed -i '/^Components:/{/contrib/!s/$/ contrib/}' /etc/apt/sources.list.d/debian.sources
cat /etc/apt/sources.list.d/debian.sources
apt-get update
# Noyau à jour AVANT de choisir le cache ZFS : linux-headers-arm64 tire sinon le dernier noyau de sécurité
# (6.12.122 alors que l'image de base est en 6.12.118, constaté le 2026-12-19) et DKMS recompilait ZFS (~1 h 25)
# à chaque construction, le cache étant cherché sous l'ancien noyau. Un seul noyau dans l'image ensuite.
apt-get install -y --no-install-recommends linux-image-arm64
KVER="$(ls /lib/modules | sort -V | tail -1)"
for P in $(dpkg-query -W -f '${Package}\n' 'linux-image-[0-9]*'); do
  [ "$P" = "linux-image-$KVER" ] || apt-get purge -y "$P"
done
ZV="$(apt-cache policy zfs-dkms | awk '/Candidate:/{print $2}' | cut -d- -f1)"
CACHEF="$D/zfs-$ZV-$KVER.tar"
if [ -f "$CACHEF" ]; then
  # Cache ZFS (build/raspi/cache/) : module déjà compilé pour ce noyau et cette version de ZFS.
  # 1) sans les en-têtes : le postinst de zfs-dkms enregistre la source sans compiler ;
  apt-get install -y --no-install-recommends zfs-dkms zfsutils-linux openssh-server "$D"/kstore_*.deb
  # 2) arbre DKMS « construit » restauré depuis le cache (pas les .ko de /lib/modules : DKMS refuse d'écraser un
  #    module qu'il n'a pas installé lui-même, « already installed … override by specifying --force », constaté) ;
  tar -C / -xf "$CACHEF" "var/lib/dkms/zfs/$ZV/$KVER"
  # 3) en-têtes (DKMS reste actif sur le Pi pour les noyaux suivants) : leur postinst lance dkms autoinstall, qui
  #    trouve le module déjà construit et l'installe sans recompiler
  apt-get install -y --no-install-recommends "linux-headers-$KVER" linux-headers-arm64
else
  # Une transaction : kstore (sans ses Recommends x86 : open-vm-tools), ZFS compilé par DKMS pour le noyau de
  # l'image (~1 h 45 sous émulation), SSH (absent de l'image de base)
  apt-get install -y --no-install-recommends "linux-headers-$KVER" linux-headers-arm64 zfs-dkms zfsutils-linux \
    openssh-server "$D"/kstore_*.deb
fi
# module ZFS bien construit pour le noyau de l'image (DKMS ne voit pas ce noyau via uname -r dans le chroot)
dkms status
ls "/lib/modules/$KVER/updates/dkms/zfs.ko"* >/dev/null 2>&1 || dkms autoinstall -k "$KVER"
ls "/lib/modules/$KVER/updates/dkms/zfs.ko"*
depmod -a "$KVER"
install -d -m 0700 /var/lib/kstore-agent/debs
cp "$D"/kstore_*.deb /var/lib/kstore-agent/debs/
# SSH : clés seulement ; clés d'hôte régénérées au premier démarrage (kstore-sshkeys.service)
install -d -m 0755 /etc/ssh/sshd_config.d
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/10-kstore.conf
rm -f /etc/ssh/ssh_host_*
# compte console kstore-ops : mot de passe seulement si un hash est fourni, clé SSH si fournie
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
grep -q '^127.0.1.1' /etc/hosts && sed -i "s/^127\.0\.1\.1.*/127.0.1.1 $HN/" /etc/hosts || echo "127.0.1.1 $HN" >> /etc/hosts
systemctl enable kstore-growroot.service
# Pi avec la seule carte SD : smartd ne trouve aucun disque SMART et s'arrête en échec (constaté sous QEMU raspi4b,
# service affiché en échec dans kstore). -q never (man smartd) : il reste actif sans disque (SSD USB branchés ensuite :
# relus au rechargement ou au redémarrage du service).
sed -i 's/^#\?smartd_opts=.*/smartd_opts="-q never"/' /etc/default/smartmontools
grep -q '^smartd_opts="-q never"' /etc/default/smartmontools || echo 'smartd_opts="-q never"' >> /etc/default/smartmontools
# clé de signature DKMS (MOK) générée pendant la construction : propre à chaque machine, recréée au besoin
rm -f /var/lib/dkms/mok.key /var/lib/dkms/mok.pub
apt-get clean
rm -rf "$D" /var/lib/apt/lists/*_Packages /var/lib/apt/lists/*_Translation-* /tmp/* /var/tmp/*
: > /etc/machine-id
CHROOT

# cache ZFS : la compilation sous émulation prend ~1 h 45 ; le résultat est gardé pour les constructions suivantes
# (même noyau, même version de ZFS : sinon nom de fichier différent, nouvelle compilation)
KV="$(ls "$R/lib/modules" | sort -V | tail -1)"
ZV="$(chroot "$R" dpkg-query -W -f '${Version}' zfs-dkms | cut -d- -f1)"
if [ ! -f "$CACHE/cache/zfs-$ZV-$KV.tar" ]; then
  tar -C "$R" -cf "$CACHE/cache/zfs-$ZV-$KV.tar.part" "var/lib/dkms/zfs/$ZV/$KV" "lib/modules/$KV/updates/dkms"
  mv "$CACHE/cache/zfs-$ZV-$KV.tar.part" "$CACHE/cache/zfs-$ZV-$KV.tar"
fi
rm -f "$R/usr/sbin/policy-rc.d" "$R/etc/resolv.conf" "$R/etc/apt/apt.conf.d/00kstore-construction"
mv "$R/etc/resolv.conf.kstore-image" "$R/etc/resolv.conf"
# contrôles : rien d'interdit, l'essentiel présent
for p in unattended-upgrades; do ! chroot "$R" dpkg -s "$p" >/dev/null 2>&1 || { echo "$p encore installé" >&2; exit 1; }; done
chroot "$R" dpkg-query -W -f '${Package} ${Version}\n' kstore zfs-dkms zfsutils-linux linux-image-arm64 raspi-firmware openssh-server
sync
fstrim -v "$R" || true
demonter
umount "$R"
e2fsck -fy "${LOOP}p1" >/dev/null || [ $? -le 1 ]
losetup -d "$LOOP"; LOOP=""

install -d "$(dirname "$OUT")"
[ -n "$RAW" ] && cp --sparse=always "$IMG" "$RAW"
xz -T0 -6 -c "$IMG" > "$OUT.part"
mv "$OUT.part" "$OUT"
(cd "$(dirname "$OUT")" && sha256sum "$(basename "$OUT")" > "$(basename "$OUT").sha256")
# lancé par sudo : livrables rendus à l'utilisateur appelant, lisibles (sortaient en root:root 0600, 2026-12-19)
if [ -n "${SUDO_UID:-}" ]; then chown "$SUDO_UID:$SUDO_GID" "$OUT" "$OUT.sha256"; fi
chmod 0644 "$OUT" "$OUT.sha256"
FINI=1
echo "image : $OUT"
cat "$OUT.sha256"
