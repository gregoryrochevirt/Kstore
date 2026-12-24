#!/bin/sh
# Assistant d'installation kstore, fin (preseed/late_command, avant postinstall.sh) : fichier de configuration final
# (fichier chargé + réponses de l'assistant, validé par kstore-config avec les règles de kstore), réseau posé par
# postinstall.sh, clés SSH du fichier, miroir ; après postinstall.sh : adresse de l'interface affichée.
# $1 = « avant » (fichier et réseau, avant postinstall.sh) ou « apres » (écran de fin).
set -u
. /usr/share/debconf/confmodule
D=/var/lib/kstore-setup
C=/target/var/cache/kstore-install
exec 2>>$D/journal
. $D/reponses
[ -f $D/env ] && . $D/env
L=kstore-$LANGUE
db_settitle $L/title
KC=$D/kstore-config

if [ "$1" = avant ]; then
  BASE=""; [ "$UTILISE" = 1 ] && [ -f $D/config.yaml ] && BASE="--base $D/config.yaml"
  DISQUES="$DISQUE1${DISQUE2:+ $DISQUE2}"
  MIROIR=0; [ -n "$DISQUE2" ] && MIROIR=1
  # réponses de l'assistant seulement si elles ont été posées (sinon celles du fichier restent)
  set -- language="$LANGUE" keyboard="$CLAVIER" timezone="$FUSEAU" hostname="$NOM"
  if [ "${NET_DEMANDE:-0}" = 1 ]; then
    set -- "$@" net_mode="$MODE" net_iface="$IFACE" net_address="$ADRP" net_gateway="$GW" net_dns="$DNS" net_vlan="$VLAN"
  fi
  [ -n "${ADMIN_HASH:-}" ] && set -- "$@" admin_hash="$ADMIN_HASH"
  [ -z "${KS_DISK1:-}" ] && set -- "$@" disks="$DISQUES" mirror="$MIROIR"
  # shellcheck disable=SC2086
  if ! $KC installer-merge $BASE --out $C/install-config.yaml "$@" 2>>$D/journal; then
    logger -t kstore-setup "fichier de configuration final refusé (voir $D/journal)"
    exit 1
  fi
  chmod 0600 $C/install-config.yaml
  [ -s $D/config.pass ] && install -m 0600 $D/config.pass $C/install-config.pass
  # réseau de l'installation pour postinstall.sh : « dhcp » ou « adresse/préfixe,passerelle,dns1 dns2 » + carte, VLAN
  if [ "$MODE" = static ]; then echo "$ADRP,$GW,$DNS" > $C/NET; else echo dhcp > $C/NET; fi
  printf '%s\n' "$IFACE" > $C/NET_IFACE
  printf '%s\n' "$VLAN" > $C/NET_VLAN
  [ -n "${KS_SSH_KEYS:-}" ] && printf '%s\n' "$KS_SSH_KEYS" >> $C/authorized_keys
  [ -n "$DISQUE2" ] && printf '%s\n' "$DISQUE2" > $C/MIROIR
  exit 0
fi

# --- écran de fin : adresse de l'interface (adresse fixe, sinon adresse DHCP obtenue par l'installateur)
IP=${ADRP%/*}
[ -z "$IP" ] && IP=$(ip -4 -o addr show scope global 2>/dev/null | sed -n 's/.* inet \([0-9.]*\)\/.*/\1/p' | head -1)
if [ "$LANGUE" = fr ]; then
  if [ -n "${ADMIN_HASH:-}" ] || [ "${KS_ADMIN:-0}" = 1 ]; then
    CPT="Première connexion : compte kstore-admin et son mot de passe, puis enrôlement du code TOTP."
  else CPT="Première connexion : code d'enrôlement affiché sur la console après le redémarrage."; fi
else
  if [ -n "${ADMIN_HASH:-}" ] || [ "${KS_ADMIN:-0}" = 1 ]; then
    CPT="First sign-in: kstore-admin account and its password, then TOTP code enrolment."
  else CPT="First sign-in: enrolment code shown on the console after the restart."; fi
fi
logger -t kstore-setup "interface : https://${IP:-?}/"
if [ "$COMPLET" != 1 ]; then
  db_subst $L/done URL "https://${IP:-<adresse>}/"
  db_subst $L/done COMPTE "$CPT"
  db_fset $L/done seen false
  db_input critical $L/done || true
  db_go || true
fi
exit 0
