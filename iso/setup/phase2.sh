#!/bin/sh
# Assistant d'installation kstore, phase 2 (partman/early_command, juste avant le partitionnement) : disque système,
# miroir RAID 1 facultatif sur un second disque, récapitulatif et confirmation, puis réglages de partman.
# Sans miroir : recette « atomic » LVM sur le disque choisi (comme le profil automatique). Avec miroir : sur chaque
# disque une partition EFI (ou BIOS boot), un RAID 1 swap et un RAID 1 système ext4 (partman-auto-raid) ; la
# partition EFI du second disque est remplie par late.sh / postinstall (démarrage si le premier disque manque).
set -u
. /usr/share/debconf/confmodule
D=/var/lib/kstore-setup
exec 2>>$D/journal
. $D/reponses
[ -f $D/env ] && . $D/env
L=kstore-$LANGUE
db_settitle $L/title
KC=$D/kstore-config
FR=0; [ "$LANGUE" = fr ] && FR=1

ask() { db_fset "$1" seen false; db_input critical "$1" || true; db_go || true; db_get "$1"; }

# disques candidats : tous les disques sauf le support KSTORE-CFG ; libellé « /dev/sdX — 40 Go — modèle »
MEDIA=""; [ -f $D/media-dev ] && MEDIA=$(cat $D/media-dev)
taille() { echo $(( $(cat /sys/block/${1#/dev/}/size) / 2097152 )); }
libelle() {
  m=$(cat /sys/block/${1#/dev/}/device/model 2>/dev/null | sed 's/ *$//;s/,/ /g')
  echo "$1 — $(taille $1) Go${m:+ — $m}"
}
DISQUES=""
for d in $(list-devices disk); do
  case "$MEDIA" in "$d"*) [ -n "$MEDIA" ] && continue ;; esac
  DISQUES="$DISQUES $d"
done
PETIT=""; ps=0
for d in $DISQUES; do s=$(cat /sys/block/${d#/dev/}/size); if [ -z "$PETIT" ] || [ "$s" -lt "$ps" ]; then PETIT=$d; ps=$s; fi; done

resout() { [ -n "$1" ] && readlink -f "$1" 2>/dev/null; }
D1=$(resout "${KS_DISK1:-}"); D2=$(resout "${KS_DISK2:-}")
[ "${KS_MIRROR:-0}" = 1 ] || D2=""

while :; do
  if [ -z "$D1" ]; then
    if [ "$COMPLET" = 1 ]; then D1=$PETIT
    else
      CH=""; for d in $DISQUES; do CH="$CH${CH:+, }$(libelle $d)"; done
      db_subst $L/disk CHOIX "$CH"; db_set $L/disk "$(libelle $PETIT)"
      ask $L/disk; D1=${RET%% *}
      AUTRES=""; for d in $DISQUES; do [ "$d" = "$D1" ] || AUTRES="$AUTRES${AUTRES:+, }$(libelle $d)"; done
      if [ -n "$AUTRES" ]; then
        AUCUN=$([ $FR = 1 ] && echo "aucun miroir" || echo "no mirror")
        db_subst $L/disk2 CHOIX "$AUCUN, $AUTRES"; db_set $L/disk2 "$AUCUN"
        ask $L/disk2; case "$RET" in /dev/*) D2=${RET%% *} ;; *) D2="" ;; esac
      fi
    fi
  fi
  [ "$COMPLET" = 1 ] && break
  # récapitulatif : une ligne par paragraphe (${R1}…${R5} du gabarit ; une substitution ne porte pas de saut de ligne)
  if [ $FR = 1 ]; then
    R1="Nom : $NOM — langue $LANGUE, clavier $CLAVIER, fuseau $FUSEAU"
    if [ "$MODE" = static ]; then R2="Réseau : ${IFACE:-carte auto} $ADRP, passerelle $GW, DNS $DNS"; else R2="Réseau : ${IFACE:-carte auto} en DHCP"; fi
    [ -n "$VLAN" ] && R2="$R2, VLAN $VLAN"
    R3="Disque système : $(libelle $D1)"
    R4=""; [ -n "$D2" ] && R4="Miroir RAID 1 : $(libelle $D2)"
    R5=""; [ "$UTILISE" = 1 ] && R5="Fichier de configuration : oui (le reste est appliqué au premier démarrage)"
  else
    R1="Name: $NOM — language $LANGUE, keyboard $CLAVIER, time zone $FUSEAU"
    if [ "$MODE" = static ]; then R2="Network: ${IFACE:-auto card} $ADRP, gateway $GW, DNS $DNS"; else R2="Network: ${IFACE:-auto card} DHCP"; fi
    [ -n "$VLAN" ] && R2="$R2, VLAN $VLAN"
    R3="System disk: $(libelle $D1)"
    R4=""; [ -n "$D2" ] && R4="RAID 1 mirror: $(libelle $D2)"
    R5=""; [ "$UTILISE" = 1 ] && R5="Configuration file: yes (the rest is applied at first boot)"
  fi
  for i in 1 2 3 4 5; do eval "db_subst \$L/recap R$i \"\$R$i\""; done
  ask $L/recap
  [ "$RET" = true ] && break
  D1=""; D2=""
done

part() { case "$1" in *[0-9]) echo "${1}p$2" ;; *) echo "$1$2" ;; esac; }
{
  echo "DISQUE1='$D1'"; echo "DISQUE2='$D2'"
} >> $D/reponses
if [ -z "$D2" ]; then
  debconf-set partman-auto/disk "$D1"
  debconf-set partman-auto/method lvm
else
  if [ -d /sys/firmware/efi ]; then
    AMORCE='538 538 1075 free $iflabel{ gpt } $reusemethod{ } method{ efi } format{ } .'
  else
    AMORCE='1 1 1 free $iflabel{ gpt } $reusemethod{ } method{ biosgrub } .'
  fi
  cat > $D/raid.cfg <<EOF
d-i partman-auto/method string raid
d-i partman-auto/disk string $D1 $D2
d-i partman-auto/expert_recipe string kstoremiroir :: $AMORCE 2048 2048 2048 raid \$primary{ } method{ raid } . 8192 20000 -1 raid \$primary{ } method{ raid } .
d-i partman-auto-raid/recipe string 1 2 0 swap - $(part $D1 2)#$(part $D2 2) . 1 2 0 ext4 / $(part $D1 3)#$(part $D2 3) .
d-i partman-auto/choose_recipe select kstoremiroir
d-i partman-md/confirm boolean true
d-i partman-md/confirm_nooverwrite boolean true
d-i partman-md/device_remove_md boolean true
d-i mdadm/boot_degraded boolean true
d-i partman-partitioning/confirm_write_new_label boolean true
EOF
  debconf-set-selections $D/raid.cfg
fi
# chargeur de démarrage sur le ou les disques choisis : « default » (preseed) désigne le premier disque vu par le
# noyau, qui n'est pas forcément le disque système (ordre d'énumération variable, disque le plus petit choisi en
# installation automatique). Sur un disque de données vierge, grub-installer échouait (« Can't read partition table »).
debconf-set grub-installer/bootdev "$D1${D2:+ $D2}"
echo "phase2 : terminée" >&2
exit 0
