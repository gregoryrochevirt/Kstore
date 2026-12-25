#!/bin/sh
# Cartes réseau désignées par leur adresse MAC dans le fichier de configuration (outil de déploiement qui ne voit que
# les MAC, par exemple le plugin vCenter par la BMC d'un serveur physique) : chaque MAC est remplacée par le nom de la
# carte qui la porte, avant la validation du fichier. Le fichier final (late.sh) ne contient donc que des noms, les
# mêmes que sur le système installé (noms prévisibles, identiques dans debian-installer et dans Debian).
# Usage : . macs.sh ; cartes_par_mac <fichier> [répertoire sysfs, défaut /sys/class/net]
cartes_par_mac() {
  _f="$1"; _s="${2:-/sys/class/net}"
  [ -f "$_f" ] || return 0
  for _c in "$_s"/*; do
    _n=${_c##*/}
    [ -r "$_c/address" ] || continue
    _m=$(tr 'A-F' 'a-f' < "$_c/address")
    case "$_m" in ''|00:00:00:00:00:00) continue ;; esac
    _M=$(printf %s "$_m" | tr 'a-f' 'A-F')
    sed -i "s/$_m/$_n/g; s/$_M/$_n/g" "$_f"
  done
}
