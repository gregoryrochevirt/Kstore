#!/bin/sh
# Emplacement de configuration de l'ISO (/kstore/config-slot.bin, 1 Mio réservé par build-iso.sh) : un outil de
# déploiement qui ne peut pas reconstruire l'ISO (plugin vCenter, installation d'un serveur physique par sa BMC)
# écrit en place, dans une copie de l'ISO, le fichier de configuration et sa phrase de passe, sans toucher à
# l'amorçage. Format (texte, puis octets nuls jusqu'à la fin de l'emplacement) :
#   KSTORE-CONFIG-SLOT-V1
#   ---8<--- pass
#   <phrase de passe des secrets, ou ligne vide>
#   ---8<--- yaml
#   <kstore-config.yaml>
#   ---8<--- fin
# Emplacement vierge (magie suivie de nuls) : rien. Usage : . slot.sh ; lire_emplacement <slot> <yaml> <pass>
lire_emplacement() {
  _s="$1"; _y="$2"; _p="$3"
  [ -f "$_s" ] || return 1
  _t=/tmp/kstore-slot.$$
  head -c 1048576 "$_s" | tr -d '\000' > $_t
  [ "$(head -n 1 $_t)" = KSTORE-CONFIG-SLOT-V1 ] || { rm -f $_t; return 1; }
  grep -qx -- '---8<--- fin' $_t || { rm -f $_t; return 1; }
  sed -n '/^---8<--- yaml$/,/^---8<--- fin$/p' $_t | sed '1d;$d' > "$_y"
  sed -n '/^---8<--- pass$/,/^---8<--- yaml$/p' $_t | sed '1d;$d' > "$_p"
  rm -f $_t
  [ -s "$_y" ] || { rm -f "$_y" "$_p"; return 1; }
  [ -s "$_p" ] && [ -n "$(tr -d ' \n' < "$_p")" ] || rm -f "$_p"
  return 0
}
