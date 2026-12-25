#!/bin/sh
# Assistant d'installation kstore, phase 1 (preseed/early_command, juste après la lecture de /cdrom/setup.cfg) :
# fichier de configuration (CD ou support amovible KSTORE-CFG), langue, clavier, fuseau, réseau de management
# (DHCP / IP fixe / VLAN), nom d'hôte, mot de passe admin. Les réponses sont passées à debian-installer par
# debconf-set-selections (questions marquées vues : l'installateur ne les repose pas) et gardées dans
# /var/lib/kstore-setup/reponses pour la phase 2 (disques, récapitulatif) et la fin (late.sh).
# Fichier complet (nom d'hôte, réseau, compte admin) : aucune question. sh de busybox (pas de bash dans d-i).
set -u
D=/var/lib/kstore-setup
K=/cdrom/kstore
mkdir -p $D
exec 2>>$D/journal
# questions de l'assistant chargées avant d'ouvrir le dialogue debconf (la sortie standard d'un script debconf est
# le canal du protocole : rien d'autre ne doit y écrire)
debconf-loadtemplate kstore $K/setup/kstore-setup.templates >>$D/journal 2>&1
. /usr/share/debconf/confmodule
cp $K/kstore-config $D/kstore-config && chmod 0755 $D/kstore-config
KC=$D/kstore-config
db_settitle kstore/title
: > $D/reponses
rep() { printf "%s='%s'\n" "$1" "$(printf %s "$2" | sed "s/'/'\\\\''/g")" >> $D/reponses; eval "$1=\$2"; }

# --- pilotes réseau (pas dans l'initrd : les cartes doivent être visibles pour la question « carte de management »)
for u in /cdrom/pool/main/l/linux-signed-amd64/nic-shared-modules-*.udeb /cdrom/pool/main/l/linux-signed-amd64/nic-modules-*.udeb; do
  [ -f "$u" ] && udpkg --unpack "$u" >>$D/journal 2>&1
done
depmod -a 2>>$D/journal
# l'installateur ne charge pas seul les modules ajoutés : chargement par l'alias des seuls contrôleurs réseau (classe
# PCI 0x02…, périphérique virtio n° 1) — charger tout (pilote graphique compris) casserait l'affichage de l'installateur
for p in /sys/bus/pci/devices/*; do
  case "$(cat $p/class 2>/dev/null)" in 0x02*) modprobe -q "$(cat $p/modalias)" 2>>$D/journal ;; esac
done
for p in /sys/bus/virtio/devices/*; do
  case "$(cat $p/modalias 2>/dev/null)" in virtio:d00000001v*) modprobe -q "$(cat $p/modalias)" 2>>$D/journal ;; esac
done
udevadm settle --timeout=20 >/dev/null 2>&1

# --- question : $1 = nom, renvoie la réponse dans RET ; « Retour » repose la même question
ask() {
  db_fset "$1" seen false
  db_input critical "$1" || true
  db_go || true
  db_get "$1"
}
erreur() { db_subst $L/error MSG "$1"; db_fset $L/error seen false; db_input critical $L/error || true; db_go || true; }

# --- questions du réseau de management (carte, DHCP / IP fixe, VLAN, adresse, passerelle, DNS)
pose_reseau() {
  IFACE=""; MODE=""; ADRP=""; GW=""; DNS=""; VLAN=""
  # cartes : « nom — adresse MAC — câble branché / débranché » (lien lu après mise en service de la carte)
  CARTES=""; N=0; SEULE=""
  for n in /sys/class/net/*; do n=${n##*/}
    case "$n" in lo|sit*|tun*|wl*|dummy*) continue ;; esac
    ip link set "$n" up 2>/dev/null
    N=$((N + 1)); SEULE=$n
  done
  [ $N -gt 1 ] && sleep 3   # négociation du lien
  for n in /sys/class/net/*; do n=${n##*/}
    case "$n" in lo|sit*|tun*|wl*|dummy*) continue ;; esac
    if [ "$(cat /sys/class/net/$n/carrier 2>/dev/null)" = 1 ]; then
      LIEN=$([ "$LANGUE" = fr ] && echo "câble branché" || echo "link up")
    else LIEN=$([ "$LANGUE" = fr ] && echo "pas de lien" || echo "no link"); fi
    CARTES="$CARTES${CARTES:+, }$n — $(cat /sys/class/net/$n/address) — $LIEN"
  done
  if [ $N -gt 1 ]; then
    db_subst $L/net_iface CHOIX "$CARTES"; ask $L/net_iface; IFACE=${RET%% *}
  else
    IFACE=$SEULE
  fi
  ask $L/net_mode; MODE=$RET
  while :; do ask $L/net_vlan; if m=$($KC installer-check vlan "$RET" 2>&1); then VLAN=$RET; break; else erreur "$m"; fi; done
  if [ "$MODE" = static ]; then
    while :; do ask $L/net_address; if m=$($KC installer-check address "$RET" 2>&1); then ADRP=$RET; break; else erreur "$m"; fi; done
    while :; do ask $L/net_gateway; if m=$($KC installer-check gateway "$RET" "$ADRP" 2>&1); then GW=$RET; break; else erreur "$m"; fi; done
    db_set $L/net_dns "$GW"
    while :; do ask $L/net_dns; if m=$($KC installer-check dns "$RET" 2>&1) && [ -n "$RET" ]; then DNS=$RET; break; else erreur "${m:-DNS ?}"; fi; done
  fi
  rep NET_DEMANDE 1
}

# --- réseau provisoire de l'installateur (téléchargement du fichier par URL), retiré avant netcfg
reseau_up() {
  DEV=$IFACE
  ip link set "$IFACE" up 2>>$D/journal
  if [ -n "$VLAN" ]; then
    modprobe -q 8021q 2>>$D/journal
    ip link add link "$IFACE" name "$IFACE.$VLAN" type vlan id "$VLAN" 2>>$D/journal; DEV=$IFACE.$VLAN
    ip link set "$DEV" up 2>>$D/journal
  fi
  if [ "$MODE" = static ]; then
    ip addr add "$ADRP" dev "$DEV" 2>>$D/journal
    [ -n "$GW" ] && ip route add default via "$GW" dev "$DEV" 2>>$D/journal
    : > /etc/resolv.conf; for s in $DNS; do echo "nameserver $s" >> /etc/resolv.conf; done
  else
    udhcpc -i "$DEV" -n -q -t 6 -T 3 >>$D/journal 2>&1
  fi
}
reseau_down() {
  ip -4 addr flush dev "$DEV" 2>>$D/journal
  [ "$DEV" != "$IFACE" ] && ip link del "$DEV" 2>>$D/journal
  rm -f /etc/resolv.conf /var/lib/udhcp/udhcpc.leases
}

# --- fichier par URL (https vérifié par les autorités de ca-certificates-udeb, ou http) : GNU wget de l'installateur
# (wget-udeb, +https/openssl). Renvoie 0 si le fichier est valide.
par_url() {
  reseau_up
  while :; do
    ask $L/url; U=$RET
    [ -z "$U" ] && { reseau_down; return 1; }
    case "$U" in
      https://*|http://*) ;;
      *) erreur "$([ "$LANGUE" = fr ] && echo "URL en https:// (ou http://) attendue : $U" || echo "https:// (or http://) URL expected: $U")"; continue ;;
    esac
    rm -f $D/config.yaml
    if wget -q -T 20 -t 2 -O $D/config.yaml "$U" 2>>$D/journal && [ -s $D/config.yaml ] \
       && [ "$(wc -c < $D/config.yaml)" -le 4194304 ]; then
      SRC="$U"
      if charge; then reseau_down; return 0; fi
      erreur "$SRC : $KS_ERRORS"
    else
      erreur "$([ "$LANGUE" = fr ] && echo "Téléchargement impossible : $U (réseau, nom, certificat ?)" || echo "Download failed: $U (network, name, certificate?)")"
    fi
  done
}

# --- fichier de configuration : embarqué dans l'ISO (build-iso.sh --config), sinon support KSTORE-CFG
CFG="" ; SRC=""
cherche_media() {
  for dev in $(blkid -t LABEL=KSTORE-CFG -o device 2>/dev/null); do
    mkdir -p /media/kstore-cfg
    mount -o ro "$dev" /media/kstore-cfg 2>/dev/null || mount -t vfat -o ro "$dev" /media/kstore-cfg 2>/dev/null \
      || mount -t iso9660 -o ro "$dev" /media/kstore-cfg 2>/dev/null || continue
    for f in kstore-config.yaml kstore-config.yml kstore-config.json; do
      if [ -f /media/kstore-cfg/$f ]; then
        cp /media/kstore-cfg/$f $D/config.yaml
        [ -f /media/kstore-cfg/kstore-config.pass ] && cp /media/kstore-cfg/kstore-config.pass $D/config.pass
        SRC="$dev:/$f"; echo "$dev" > $D/media-dev
      fi
    done
    umount /media/kstore-cfg 2>/dev/null
    [ -n "$SRC" ] && return 0
  done
  return 1
}
. $K/setup/slot.sh
if [ -f $K/kstore-config.yaml ]; then
  cp $K/kstore-config.yaml $D/config.yaml; SRC="CD kstore (/kstore/kstore-config.yaml)"
  [ -f $K/kstore-config.pass ] && cp $K/kstore-config.pass $D/config.pass
elif lire_emplacement $K/config-slot.bin $D/config.yaml $D/config.pass; then
  SRC="CD kstore (emplacement de configuration)"
else
  modprobe usb-storage 2>/dev/null; modprobe uas 2>/dev/null; modprobe vfat 2>/dev/null; modprobe isofs 2>/dev/null
  udevadm settle --timeout=10 >/dev/null 2>&1
  cherche_media || true
fi

. $K/setup/macs.sh
charge() {   # analyse $D/config.yaml → variables KS_* ; 0 si valide (cartes désignées par MAC traduites en noms)
  cartes_par_mac $D/config.yaml
  $KC installer-env $D/config.yaml > $D/env 2>>$D/journal
  . $D/env
  [ "$KS_VALID" = 1 ]
}

L=kstore-fr
UTILISE=0
if [ -n "$SRC" ]; then
  if charge; then
    if [ -z "$KS_MISSING" ]; then
      UTILISE=1   # fichier complet : installation sans question
    else
      L=kstore-${KS_LANG:-fr}; [ "$L" = kstore- ] && L=kstore-fr
      db_subst $L/found SOURCE "$SRC"
      if [ "$L" = kstore-en ]; then db_subst $L/found ETAT "Missing: $KS_MISSING"; else db_subst $L/found ETAT "Manquant : $KS_MISSING"; fi
      ask $L/found; [ "$RET" = true ] && UTILISE=1
    fi
  else
    erreur "$SRC : $KS_ERRORS"
  fi
fi
if [ $UTILISE = 0 ]; then
  rm -f $D/config.yaml $D/config.pass $D/env
  KS_LANG=""; KS_KEYMAP=""; KS_TZ=""; KS_HOSTNAME=""; KS_NET_MODE=""; KS_ADMIN=0; KS_CONSOLE_HASH=""
  KS_DISK1=""; KS_DISK2=""; KS_MIRROR=0; KS_UNATTENDED=0; KS_SECRETS=0; KS_MISSING="hostname network admin"
  KS_NET_IFACE=""; KS_NET_CIDR=""; KS_NET_ADDR=""; KS_NET_MASK=""; KS_NET_GW=""; KS_NET_DNS=""; KS_NET_VLAN=""
fi
COMPLET=0; [ $UTILISE = 1 ] && [ -z "$KS_MISSING" ] && COMPLET=1
[ "$KS_UNATTENDED" = 1 ] && COMPLET=1
rep COMPLET $COMPLET
rep UTILISE $UTILISE

# --- langue, clavier, fuseau
LANGUE=$KS_LANG
if [ -z "$LANGUE" ]; then
  if [ $COMPLET = 1 ]; then LANGUE=fr; else ask kstore/language; LANGUE=$RET; fi
fi
L=kstore-$LANGUE
db_settitle $L/title
rep LANGUE $LANGUE
CLAVIER=$KS_KEYMAP
[ "$CLAVIER" = fr ] && CLAVIER="fr(latin9)"   # disposition française de debian-installer (seule présente dans l'ekmap)
if [ -z "$CLAVIER" ]; then
  if [ $COMPLET = 1 ]; then CLAVIER=$([ "$LANGUE" = fr ] && echo "fr(latin9)" || echo us)
  else
    db_set $L/keyboard "$([ "$LANGUE" = fr ] && echo "fr(latin9)" || echo us)"; ask $L/keyboard; CLAVIER=$RET
  fi
fi
rep CLAVIER "$CLAVIER"
# disposition appliquée tout de suite (cartes de console de l'installateur, ckbcomp-mini) : les réponses suivantes
# sont tapées avec le bon clavier
DISPO=${CLAVIER%%(*}; VARIANTE=""; case "$CLAVIER" in *"("*) VARIANTE=${CLAVIER#*(}; VARIANTE=${VARIANTE%)} ;; esac
if ckbcomp -layout "$DISPO" ${VARIANTE:+-variant "$VARIANTE"} > $D/clavier.km 2>>$D/journal && [ "$(wc -l < $D/clavier.km)" -gt 10 ]; then
  loadkeys $D/clavier.km >/dev/null 2>>$D/journal || true
fi
# --- pas de fichier trouvé : en charger un (support inséré maintenant, ou URL) ou répondre aux questions
while [ $UTILISE = 0 ] && [ $COMPLET = 0 ]; do
  ask $L/source
  case "$RET" in
    media)
      modprobe usb-storage 2>/dev/null; modprobe uas 2>/dev/null; modprobe vfat 2>/dev/null; modprobe isofs 2>/dev/null
      udevadm settle --timeout=10 >/dev/null 2>&1; sleep 2
      if cherche_media && charge; then UTILISE=1
      elif [ -n "$SRC" ]; then erreur "$SRC : $KS_ERRORS"; SRC=""
      else erreur "$([ "$LANGUE" = fr ] && echo "Aucun volume KSTORE-CFG avec kstore-config.yaml." || echo "No KSTORE-CFG volume with kstore-config.yaml.")"; fi ;;
    url)
      [ "${NET_DEMANDE:-0}" = 1 ] || pose_reseau
      par_url && UTILISE=1 ;;
    *) break ;;
  esac
done
# fichier chargé ici : il répond aux questions suivantes (fuseau, nom, compte admin, disques) ; langue, clavier et
# réseau déjà répondus gardent la réponse donnée (late.sh les reporte dans le fichier final)
if [ $UTILISE = 1 ]; then
  rep UTILISE 1
else
  rm -f $D/config.yaml $D/config.pass $D/env
fi
FUSEAU=$KS_TZ
while [ -z "$FUSEAU" ]; do
  if [ $COMPLET = 1 ]; then FUSEAU=Europe/Paris; break; fi
  ask $L/timezone
  if m=$($KC installer-check timezone "$RET" 2>&1); then FUSEAU=$RET; else erreur "$m"; fi
done
rep FUSEAU "$FUSEAU"

# --- réseau de management (questions ; aussi avant le téléchargement d'un fichier par URL)
if [ "${NET_DEMANDE:-0}" != 1 ]; then   # (déjà posées si le fichier vient d'une URL)
  IFACE=$KS_NET_IFACE; MODE=$KS_NET_MODE; ADRP=$KS_NET_CIDR; GW=$KS_NET_GW; DNS=$KS_NET_DNS; VLAN=$KS_NET_VLAN
  [ -n "$MODE" ] || pose_reseau
fi
rep IFACE "$IFACE"; rep MODE "$MODE"; rep ADRP "$ADRP"; rep GW "$GW"; rep DNS "$DNS"; rep VLAN "$VLAN"

# --- nom d'hôte
NOM=$KS_HOSTNAME
while [ -z "$NOM" ]; do
  ask $L/hostname
  if m=$($KC installer-check hostname "$RET" 2>&1); then NOM=$RET; else erreur "$m"; fi
done
rep NOM "$NOM"

# --- mot de passe admin (interface web kstore-admin + console kstore-ops)
MDP=""
if [ "$KS_ADMIN" != 1 ]; then
  while :; do
    ask $L/password; P1=$RET; ask $L/password_again; P2=$RET
    db_set $L/password ""; db_set $L/password_again ""
    if [ "$P1" != "$P2" ]; then
      erreur "$([ "$LANGUE" = fr ] && echo 'Les deux mots de passe diffèrent.' || echo 'The two passwords differ.')"; continue
    fi
    if m=$($KC installer-check password "$P1" 2>&1); then MDP=$P1; break; else erreur "$m"; fi
  done
  rep ADMIN_HASH "$(printf %s "$MDP" | $KC hash-password)"
fi

# --- phrase de passe des secrets chiffrés du fichier
if [ $UTILISE = 1 ] && [ "$KS_SECRETS" = 1 ] && [ ! -s $D/config.pass ] && [ $COMPLET = 0 ]; then
  while :; do
    ask $L/passphrase; db_set $L/passphrase ""
    [ -z "$RET" ] && break
    printf '%s\n' "$RET" > $D/config.pass
    if m=$($KC installer-check secrets $D/config.yaml $D/config.pass 2>&1); then break; else rm -f $D/config.pass; erreur "$m"; fi
  done
fi

# --- réponses pour debian-installer
masque() {   # préfixe → masque pointé (192.0.2.0/24 → 255.255.255.0)
  p=$1; m=""; for i in 1 2 3 4; do
    if [ "$p" -ge 8 ]; then o=255; p=$((p - 8)); else o=$(( (255 << (8 - p)) & 255 )); p=0; fi
    m="$m${m:+.}$o"; done; echo "$m"
}
LOC=$([ "$LANGUE" = fr ] && echo fr_FR.UTF-8 || echo en_US.UTF-8)
PAYS=$([ "$LANGUE" = fr ] && echo FR || echo US)
{
  echo "d-i debian-installer/language string $LANGUE"
  echo "d-i debian-installer/country string $PAYS"
  echo "d-i debian-installer/locale string $LOC"
  echo "d-i localechooser/supported-locales multiselect $LOC"
  echo "d-i keyboard-configuration/xkb-keymap select $CLAVIER"
  echo "d-i time/zone string $FUSEAU"
  echo "d-i netcfg/choose_interface select ${IFACE:-auto}"
  # réseau du système installé écrit par postinstall.sh (une carte) : rien de l'installateur (00-installer-config.yaml)
  echo "d-i netcfg/target_network_config select loopback"
  echo "d-i netcfg/get_hostname string $NOM"
  echo "d-i netcfg/hostname string $NOM"
  echo "d-i netcfg/get_domain string"
  if [ -n "$VLAN" ]; then
    echo "d-i netcfg/use_vlan boolean true"
    echo "d-i netcfg/vlan_id string $VLAN"
  fi
  if [ "$MODE" = static ]; then
    IP=${ADRP%/*}; PFX=${ADRP#*/}
    echo "d-i netcfg/disable_autoconfig boolean true"
    echo "d-i netcfg/get_ipaddress string $IP"
    echo "d-i netcfg/get_netmask string $(masque "$PFX")"
    echo "d-i netcfg/get_gateway string $GW"
    echo "d-i netcfg/get_nameservers string $DNS"
    echo "d-i netcfg/confirm_static boolean true"
  else
    echo "d-i netcfg/dhcp_timeout string 60"
  fi
  if [ -n "$KS_CONSOLE_HASH" ]; then
    echo "d-i passwd/user-password-crypted password $KS_CONSOLE_HASH"
  elif [ -z "$MDP" ]; then
    echo "d-i passwd/user-password-crypted password !"
  fi
} > $D/selections
debconf-set-selections $D/selections
if [ -n "$MDP" ] && [ -z "$KS_CONSOLE_HASH" ]; then
  # questions de user-setup pas encore déclarées (udeb chargé plus tard) : debconf-set-selections les crée, comme
  # un fichier preseed ; fichier en mémoire (initrd) effacé aussitôt
  umask 077
  printf 'd-i passwd/user-password password %s\nd-i passwd/user-password-again password %s\n' "$MDP" "$MDP" > $D/mdp
  debconf-set-selections $D/mdp
  rm -f $D/mdp
fi
MDP=""; P1=""; P2=""
echo "phase1 : terminée" >&2
exit 0
