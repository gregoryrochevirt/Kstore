#!/usr/bin/env bash
# Construit une ISO d'installation automatique (debian-installer + preseed) à partir de l'ISO netinst officielle
# Debian 13 « trixie ».
#
# Usage : iso/build-iso.sh --profile kstore|testad --out <iso> [--deb <kstore.deb>] [--ssh-key <fichier.pub>]
#                          [--password-hash <hash sha512>] [--hostname <nom>] [--net ip/cidr,passerelle,dns]
#
# - Profil « kstore » : Debian 13 + le paquet kstore et ses dépendances, tirées de deb.debian.org (main + contrib)
#   pendant l'installation, ZFS compris (zfs-dkms compilé pour le noyau installé). Disque OS = le plus petit disque
#   (les disques de données sont ajoutés après coup).
# - Profil « testad » : Debian 13 + paquets d'un contrôleur de domaine Samba AD jetable (test de jonction).
#
# Aucune question pendant l'installation : « auto=true priority=critical preseed/file=/cdrom/preseed.cfg » est passé
# au noyau de l'installateur (manuel d'installation Debian, annexe B.2.5). L'installation télécharge les paquets : la
# machine doit joindre deb.debian.org et security.debian.org.
# Reproductible : l'ISO d'origine est vérifiée par SHA256SUMS ; xorriso rejoue les images de démarrage d'origine.
set -euo pipefail

ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/.." && pwd)"
DEBIAN_VER="13.8.0"
ISO_NOM="debian-${DEBIAN_VER}-amd64-netinst.iso"
# « current » ne sert que la dernière version intermédiaire ; les précédentes passent dans « cdimage/archive »
URLS="https://cdimage.debian.org/debian-cd/${DEBIAN_VER}/amd64/iso-cd https://cdimage.debian.org/cdimage/archive/${DEBIAN_VER}/amd64/iso-cd"
CACHE="${KSTORE_BUILD_DIR:-$RACINE/build}/iso"

PROFIL="" ; RESEAU="" ; SORTIE="" ; DEB="" ; CLE="" ; HASH="" ; NOM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFIL="$2"; shift 2 ;;
    --out) SORTIE="$2"; shift 2 ;;
    --deb) DEB="$2"; shift 2 ;;
    --ssh-key) CLE="$2"; shift 2 ;;
    --password-hash) HASH="$2"; shift 2 ;;
    --hostname) NOM="$2"; shift 2 ;;
    --net) RESEAU="$2"; shift 2 ;;   # « ip/cidr,passerelle,dns » (sinon DHCP)
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
case "$PROFIL" in kstore|testad) ;; *) echo "--profile kstore|testad requis" >&2; exit 2 ;; esac
[ -n "$SORTIE" ] || { echo "--out requis" >&2; exit 2; }
[ -z "$NOM" ] && NOM=$([ "$PROFIL" = kstore ] && echo kstore || echo testad)
[[ "$NOM" =~ ^[a-z][a-z0-9-]{0,14}$ ]] || { echo "hostname invalide (minuscules, 15 car. max)" >&2; exit 2; }
command -v xorriso >/dev/null || { echo "xorriso absent" >&2; exit 1; }

mkdir -p "$CACHE"
SUMS="" ; BASE=""
for u in $URLS; do
  if SUMS="$(curl -fsSL "$u/SHA256SUMS" 2>/dev/null)"; then BASE="$u"; break; fi
done
[ -n "$BASE" ] || { echo "SHA256SUMS de Debian ${DEBIAN_VER} introuvable" >&2; exit 1; }
printf '%s\n' "$SUMS" | grep "  ${ISO_NOM}\$" > "$CACHE/SHA256SUMS.${DEBIAN_VER}"
if [ ! -f "$CACHE/$ISO_NOM" ]; then
  curl -fsSL -o "$CACHE/$ISO_NOM.part" "$BASE/${ISO_NOM}"
  mv "$CACHE/$ISO_NOM.part" "$CACHE/$ISO_NOM"
fi
(cd "$CACHE" && sha256sum -c "SHA256SUMS.${DEBIAN_VER}")

TRAVAIL="$(mktemp -d "${CACHE}/travail.XXXXXX")"
trap 'rm -rf "$TRAVAIL"' EXIT
mkdir -p "$TRAVAIL/kstore"

# Mot de passe du compte console « kstore-ops » : verrouillé (« ! ») si aucun hash n'est fourni (accès par clé SSH
# ou console via « kstore-ctl », l'administration se fait dans l'interface web).
[ -z "$HASH" ] && HASH='!'
if [ -n "$CLE" ]; then
  tr -d '\n' < "$CLE" > "$TRAVAIL/kstore/authorized_keys"; echo >> "$TRAVAIL/kstore/authorized_keys"
fi

python3 - "$ICI/preseed.cfg.in" "$TRAVAIL/preseed.cfg" "$TRAVAIL/kstore/NET" "$NOM" "$HASH" "$RESEAU" <<'PY'
import ipaddress, re, sys
src, dst, netf, nom, hsh, reseau = sys.argv[1:7]
if any(c in hsh for c in '\n\r '):
    sys.exit('hash de mot de passe invalide')
t = open(src, encoding='utf-8').read()
if reseau:
    ip, gw, dns = reseau.split(',')
    itf = ipaddress.ip_interface(ip)
    ipaddress.ip_address(gw)
    ipaddress.ip_address(dns)
    net = ('d-i netcfg/disable_autoconfig boolean true\n'
           f'd-i netcfg/get_ipaddress string {itf.ip}\n'
           f'd-i netcfg/get_netmask string {itf.netmask}\n'
           f'd-i netcfg/get_gateway string {gw}\n'
           f'd-i netcfg/get_nameservers string {dns}\n'
           'd-i netcfg/confirm_static boolean true')
    open(netf, 'w').write(f'{itf},{gw},{dns}\n')
else:
    net = 'd-i netcfg/dhcp_timeout string 60'
    open(netf, 'w').write('dhcp\n')
t = t.replace('@@NETCFG@@', net).replace('@@HOSTNAME@@', nom).replace('@@PASSWORD_HASH@@', hsh)
assert not re.search(r'@@[A-Z_]+@@', t), 'gabarit incomplet'
open(dst, 'w', encoding='utf-8').write(t)
PY

if [ -n "$DEB" ]; then
  cp "$DEB" "$TRAVAIL/kstore/"
fi
cp "$ICI/kstore-postinstall.sh" "$TRAVAIL/kstore/postinstall.sh"
printf '%s\n' "$PROFIL" > "$TRAVAIL/kstore/PROFILE"

# Démarrage : entrée automatique en tête, en EFI (GRUB) comme en BIOS (isolinux)
ARGS="auto=true priority=critical preseed/file=/cdrom/preseed.cfg locale=fr_FR.UTF-8 keymap=fr hostname=${NOM} domain="
xorriso -osirrox on -indev "$CACHE/$ISO_NOM" -extract /boot/grub/grub.cfg "$TRAVAIL/grub.cfg" >/dev/null 2>&1
chmod u+w "$TRAVAIL/grub.cfg"
python3 - "$TRAVAIL/grub.cfg" "$PROFIL" "$ARGS" <<'PY'
import sys
p, profil, args = sys.argv[1:4]
t = open(p).read()
entree = ('set default=0\nset timeout=3\n'
          'menuentry "Installer kstore (%s, automatique, Debian 13)" {\n    set background_color=black\n'
          '    linux    /install.amd/vmlinuz %s --- quiet\n'
          '    initrd   /install.amd/initrd.gz\n}\n') % (profil, args)
i = t.index('menuentry ')
t = t[:i] + entree + t[i:]
open(p, 'w').write(t)
PY
cat > "$TRAVAIL/isolinux.cfg" <<ISO
# kstore : installation automatique (profil ${PROFIL})
default kstore
prompt 0
timeout 0
label kstore
  kernel /install.amd/vmlinuz
  append initrd=/install.amd/initrd.gz ${ARGS} --- quiet
ISO

rm -f "$SORTIE"
xorriso -indev "$CACHE/$ISO_NOM" -outdev "$SORTIE" \
  -map "$TRAVAIL/preseed.cfg" /preseed.cfg \
  -map "$TRAVAIL/kstore" /kstore \
  -map "$TRAVAIL/grub.cfg" /boot/grub/grub.cfg \
  -map "$TRAVAIL/isolinux.cfg" /isolinux/isolinux.cfg \
  -boot_image any replay -volid "KSTORE_${PROFIL^^}" 2>&1 | grep -E "Writing|ISO image produced|FAILURE|SORRY" || true
[ -s "$SORTIE" ] || { echo "ISO non produite" >&2; exit 1; }
sha256sum "$SORTIE" > "$SORTIE.sha256"
echo "ISO : $SORTIE"
