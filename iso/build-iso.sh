#!/usr/bin/env bash
# Construit une ISO d'installation automatique (debian-installer + preseed) à partir de l'ISO netinst officielle
# Debian 13 « trixie ».
#
# Usage : iso/build-iso.sh --profile kstore|testad --out <iso> [--deb <kstore.deb>] [--ssh-key <fichier.pub>]
#                          [--password-hash <hash sha512>] [--hostname <nom>] [--net ip/cidr,passerelle,dns]
#                          [--net-iface <carte|adresse MAC>] [--auto] [--config <kstore-config.yaml> [--config-pass <fichier>]] [--kstore-config <binaire>]
#
# Profil « kstore » : deux entrées de démarrage.
# - « Installer kstore (assistant) », par défaut : assistant interactif (iso/setup/) — langue, clavier, fuseau,
#   disque système (miroir RAID 1 sur 2 disques en option), réseau de management (DHCP / IP fixe / VLAN), nom d'hôte,
#   mot de passe admin, fichier de configuration facultatif (CD : --config, ou clé USB / CD de volume KSTORE-CFG),
#   récapitulatif. Un fichier complet (nom d'hôte, réseau, compte admin) installe sans aucune question.
# - « Installer kstore (automatique) » : le profil automatique d'origine (valeurs de --hostname/--net/--password-hash,
#   aucune question) ; entrée par défaut avec --auto (construction de l'OVA, tests). Le réseau (--net, sinon DHCP)
#   est posé sur UNE carte : --net-iface (nom « ens192 » ou adresse MAC « 00:50:56:aa:bb:cc »), sinon la carte que
#   l'installateur a utilisée (netcfg : première carte avec un lien). Sans --net ni --net-iface : DHCP sur toutes les
#   cartes en* (copies d'OVA dont la carte change de nom).
# Le binaire statique kstore-config (tools/kstore-config, cible musl) est embarqué dans /kstore/ : il lit et valide le
# fichier de configuration dans l'installateur (mêmes règles que kstore) et calcule le hash du mot de passe admin.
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

PROFIL="" ; RESEAU="" ; CARTE="" ; SORTIE="" ; DEB="" ; CLE="" ; HASH="" ; NOM="" ; AUTO=0 ; CONFIG="" ; CONFIG_PASS="" ; KCBIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFIL="$2"; shift 2 ;;
    --out) SORTIE="$2"; shift 2 ;;
    --deb) DEB="$2"; shift 2 ;;
    --ssh-key) CLE="$2"; shift 2 ;;
    --password-hash) HASH="$2"; shift 2 ;;
    --hostname) NOM="$2"; shift 2 ;;
    --net) RESEAU="$2"; shift 2 ;;   # « ip/cidr,passerelle,dns » (sinon DHCP)
    --net-iface) CARTE="$2"; shift 2 ;;   # carte de management : nom ou adresse MAC (sinon celle de l'installateur)
    --auto) AUTO=1; shift ;;
    --config) CONFIG="$2"; shift 2 ;;
    --config-pass) CONFIG_PASS="$2"; shift 2 ;;
    --kstore-config) KCBIN="$2"; shift 2 ;;
    *) echo "option inconnue : $1" >&2; exit 2 ;;
  esac
done
case "$PROFIL" in kstore|testad) ;; *) echo "--profile kstore|testad requis" >&2; exit 2 ;; esac
[ -n "$SORTIE" ] || { echo "--out requis" >&2; exit 2; }
[ -z "$NOM" ] && NOM=$([ "$PROFIL" = kstore ] && echo kstore || echo testad)
[[ "$NOM" =~ ^[a-z][a-z0-9-]{0,14}$ ]] || { echo "hostname invalide (minuscules, 15 car. max)" >&2; exit 2; }
# nom de carte (règle IFNAME de kstore/configfile.py) ou adresse MAC en minuscules, deux-points (format de netcfg)
CARTE="${CARTE,,}"
[ -z "$CARTE" ] || [[ "$CARTE" =~ ^[a-z][a-z0-9.]{1,14}$ ]] || [[ "$CARTE" =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] \
  || { echo "--net-iface : nom de carte (ens192) ou adresse MAC (00:50:56:aa:bb:cc) attendu" >&2; exit 2; }
command -v xorriso >/dev/null || { echo "xorriso absent" >&2; exit 1; }
[ "$PROFIL" = testad ] && AUTO=1
if [ "$PROFIL" = kstore ]; then
  if [ -z "$KCBIN" ]; then
    V="$(sed -n 's/^version = "\(.*\)"/\1/p' "$RACINE/tools/kstore-config/Cargo.toml" | head -1)"
    for c in "$RACINE/dist/kstore-config-$V-linux-amd64" "$RACINE/tools/kstore-config/target/x86_64-unknown-linux-musl/release/kstore-config"; do
      [ -x "$c" ] && { KCBIN="$c"; break; }
    done
  fi
  [ -x "$KCBIN" ] || { echo "binaire kstore-config (musl) introuvable : tools/kstore-config/build.sh, ou --kstore-config" >&2; exit 1; }
  file -b "$KCBIN" 2>/dev/null | grep -q 'statically linked\|static-pie' || { echo "$KCBIN : binaire statique attendu (cible musl)" >&2; exit 1; }
  if [ -n "$CONFIG" ]; then "$KCBIN" validate "$CONFIG" || { echo "fichier de configuration refusé : $CONFIG" >&2; exit 1; }; fi
fi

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

python3 - "$ICI/preseed.cfg.in" "$TRAVAIL/preseed.cfg" "$TRAVAIL/kstore/NET" "$NOM" "$HASH" "$RESEAU" "$CARTE" <<'PY'
import ipaddress, re, sys
src, dst, netf, nom, hsh, reseau, carte = sys.argv[1:8]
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
# netcfg accepte un nom de carte ou une adresse MAC (aa:bb:cc:dd:ee:ff, netcfg-common.c : netcfg_get_interface)
t = t.replace('@@IFACE@@', carte or 'auto')
t = t.replace('@@NETCFG@@', net).replace('@@HOSTNAME@@', nom).replace('@@PASSWORD_HASH@@', hsh)
assert not re.search(r'@@[A-Z_]+@@', t), 'gabarit incomplet'
open(dst, 'w', encoding='utf-8').write(t)
PY

# carte de management du profil automatique (postinstall.sh) ; l'assistant écrit la sienne (late.sh)
[ -n "$CARTE" ] && printf '%s\n' "$CARTE" > "$TRAVAIL/kstore/NET_IFACE"
if [ -n "$DEB" ]; then
  cp "$DEB" "$TRAVAIL/kstore/"
fi
cp "$ICI/kstore-postinstall.sh" "$TRAVAIL/kstore/postinstall.sh"
if [ "$PROFIL" = kstore ]; then
  # assistant : scripts, questions FR/EN, binaire kstore-config, fichier de configuration facultatif ; setup.cfg =
  # preseed.cfg sans les réponses que pose l'assistant (langue, clavier, fuseau, réseau, nom, mot de passe, disque)
  mkdir -p "$TRAVAIL/kstore/setup"
  install -m 0755 "$ICI/setup/phase1.sh" "$ICI/setup/phase2.sh" "$ICI/setup/late.sh" "$ICI/setup/macs.sh" "$ICI/setup/slot.sh" "$TRAVAIL/kstore/setup/"
  python3 "$ICI/setup/textes.py" "$TRAVAIL/kstore/setup/kstore-setup.templates"
  install -m 0755 "$KCBIN" "$TRAVAIL/kstore/kstore-config"
  [ -n "$CONFIG" ] && install -m 0644 "$CONFIG" "$TRAVAIL/kstore/kstore-config.yaml"
  [ -n "$CONFIG_PASS" ] && install -m 0644 "$CONFIG_PASS" "$TRAVAIL/kstore/kstore-config.pass"
  # emplacement de configuration (iso/setup/slot.sh) : 1 Mio, magie puis octets nuls, réécrit en place par un outil
  # de déploiement dans une copie de l'ISO (aucune reconstruction, amorçage intact)
  { printf 'KSTORE-CONFIG-SLOT-V1\n'; head -c $((1048576 - 22)) /dev/zero; } > "$TRAVAIL/kstore/config-slot.bin"
  python3 - "$TRAVAIL/preseed.cfg" "$TRAVAIL/setup.cfg" <<'PY'
import re, sys
src, dst = sys.argv[1:3]
t = open(src, encoding='utf-8').read()
# lignes logiques (continuations « \ » jointes) : les réponses posées par l'assistant sont retirées
lignes = re.split(r'(?<!\\)\n', t)
retire = ('d-i debian-installer/locale', 'd-i keyboard-configuration/xkb-keymap', 'd-i time/zone', 'd-i netcfg/',
          'd-i passwd/user-password-crypted', 'd-i partman/early_command', 'd-i preseed/late_command')
garde = [l for l in lignes if not l.startswith(retire)]
garde.insert(1, '# Assistant d\'installation kstore (iso/setup/) : généré par build-iso.sh depuis preseed.cfg.')
garde += [
    'd-i preseed/early_command string sh /cdrom/kstore/setup/phase1.sh',
    'd-i partman/early_command string sh /cdrom/kstore/setup/phase2.sh',
    'd-i preseed/late_command string \\\n  mkdir -p /target/var/cache/kstore-install; cp -a /cdrom/kstore/. /target/var/cache/kstore-install/; \\\n'
    '  rm -rf /target/var/cache/kstore-install/setup /target/var/cache/kstore-install/kstore-config; \\\n'
    '  sh /cdrom/kstore/setup/late.sh avant && in-target /bin/bash /var/cache/kstore-install/postinstall.sh && \\\n'
    '  sh /cdrom/kstore/setup/late.sh apres',
    '']
open(dst, 'w', encoding='utf-8').write('\n'.join(garde))
PY
fi
printf '%s\n' "$PROFIL" > "$TRAVAIL/kstore/PROFILE"

# Démarrage, en EFI (GRUB) comme en BIOS (isolinux) : assistant en tête (profil kstore), puis automatique ; --auto
# (et le profil testad) met l'entrée automatique par défaut
ARGS="auto=true priority=critical preseed/file=/cdrom/preseed.cfg locale=fr_FR.UTF-8 keymap=fr hostname=${NOM} domain="
ARGS_SETUP="auto=true priority=critical preseed/file=/cdrom/setup.cfg"
xorriso -osirrox on -indev "$CACHE/$ISO_NOM" -extract /boot/grub/grub.cfg "$TRAVAIL/grub.cfg" >/dev/null 2>&1
chmod u+w "$TRAVAIL/grub.cfg"
python3 - "$TRAVAIL/grub.cfg" "$PROFIL" "$ARGS" "$ARGS_SETUP" "$AUTO" "$TRAVAIL/isolinux.cfg" <<'PY'
import sys
p, profil, args, args_setup, auto, isolinux = sys.argv[1:7]
t = open(p).read()
entrees = []
if profil == 'kstore':
    entrees.append(('Installer kstore (assistant, Debian 13)', 'setup', args_setup))
entrees.append(('Installer kstore (%s, automatique, Debian 13)' % profil, 'kstore', args))
if auto == '1':
    entrees.sort(key=lambda e: e[1] != 'kstore')
g = 'set default=0\nset timeout=5\n'
for titre, _, a in entrees:
    g += ('menuentry "%s" {\n    set background_color=black\n    linux    /install.amd/vmlinuz %s --- quiet\n'
          '    initrd   /install.amd/initrd.gz\n}\n') % (titre, a)
i = t.index('menuentry ')
open(p, 'w').write(t[:i] + g + t[i:])
iso = '# kstore : installation (profil %s)\ndefault %s\nprompt 1\ntimeout 50\n' % (profil, entrees[0][1])
for titre, lab, a in entrees:
    iso += 'label %s\n  say %s : %s\n  kernel /install.amd/vmlinuz\n  append initrd=/install.amd/initrd.gz %s --- quiet\n' % (lab, lab, titre, a)
open(isolinux, 'w').write(iso)
PY

rm -f "$SORTIE"
EXTRA=()
[ -f "$TRAVAIL/setup.cfg" ] && EXTRA=(-map "$TRAVAIL/setup.cfg" /setup.cfg)
xorriso -indev "$CACHE/$ISO_NOM" -outdev "$SORTIE" \
  -map "$TRAVAIL/preseed.cfg" /preseed.cfg \
  "${EXTRA[@]}" \
  -map "$TRAVAIL/kstore" /kstore \
  -map "$TRAVAIL/grub.cfg" /boot/grub/grub.cfg \
  -map "$TRAVAIL/isolinux.cfg" /isolinux/isolinux.cfg \
  -boot_image any replay -volid "KSTORE_${PROFIL^^}" 2>&1 | grep -E "Writing|ISO image produced|FAILURE|SORRY" || true
[ -s "$SORTIE" ] || { echo "ISO non produite" >&2; exit 1; }
sha256sum "$SORTIE" > "$SORTIE.sha256"
echo "ISO : $SORTIE"
