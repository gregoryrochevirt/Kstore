#!/usr/bin/env bash
# Construit kstore_<version>_all.deb (reproductible : horodatages fixés à SOURCE_DATE_EPOCH, tri des fichiers).
# Usage : packaging/build-deb.sh [dossier de sortie]   (version lue dans kstore/__init__.py)
set -euo pipefail
ICI="$(cd "$(dirname "$0")" && pwd)"; RACINE="$(cd "$ICI/.." && pwd)"
OUT="${1:-$RACINE/build/deb}"
VER="$(python3 -c 'import re,sys; print(re.search(r"__version__ = \"([^\"]+)\"", open(sys.argv[1]).read()).group(1))' "$RACINE/kstore/__init__.py")"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$RACINE" log -1 --format=%ct 2>/dev/null || date +%s)}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
P="$T/kstore_${VER}_all"
install -d "$P/DEBIAN" "$P/usr/lib/python3/dist-packages" "$P/usr/sbin" "$P/lib/systemd/system" \
  "$P/etc/systemd/system/rtslib-fb-targetctl.service.d" "$P/usr/share/doc/kstore" \
  "$P/etc/apt/apt.conf.d" "$P/etc/kernel/postinst.d" "$P/usr/lib/modprobe.d"
rsync -a --chmod=D0755,F0644 --exclude '__pycache__' --exclude '*.pyc' "$RACINE/kstore" "$P/usr/lib/python3/dist-packages/"
printf '#!/bin/sh\nexec /usr/bin/python3 -m kstore.cli "$@"\n' > "$P/usr/sbin/kstore-ctl"
printf '#!/bin/sh\nexec /usr/bin/python3 -m kstore.agent.server "$@"\n' > "$P/usr/sbin/kstore-agent"
chmod 0755 "$P/usr/sbin/"*
for u in kstore-agent kstore-api kstore-firstboot kstore-nvmet kstore-firewall kstore-sshkeys kstore-ha kstore-drbd-arret kstore-witness kstore-hw kstore-vdo kstore-recycle kstore-s3 kstore-repl-sshd kstore-usb-persist kstore-usb-bootok kstore-usb-garde kstore-nfs@; do install -m 0644 "$ICI/systemd/$u.service" "$P/lib/systemd/system/"; done
install -m 0644 "$ICI/systemd/kstore-recycle.timer" "$P/lib/systemd/system/"
# réplication : commande forcée des sources (root par une règle sudo limitée à elle seule)
install -d "$P/usr/libexec/kstore" "$P/etc/sudoers.d"
printf '#!/bin/sh\nexec /usr/bin/python3 -I -m kstore.replserve "$@"\n' > "$P/usr/libexec/kstore/repl-serve"
printf '#!/bin/sh\nexec /usr/bin/python3 -I -m kstore.corbeille "$@"\n' > "$P/usr/libexec/kstore/corbeille-prep"   # corbeille SMB (root preexec)
chmod 0755 "$P/usr/libexec/kstore/repl-serve" "$P/usr/libexec/kstore/corbeille-prep"
install -m 0440 "$ICI/debian/files/sudoers-kstore-repl" "$P/etc/sudoers.d/kstore-repl"
# compte console kstore-ops : sudo limité à /usr/sbin/kstore-ctl (socle des appliances, 1.7.5)
install -m 0440 "$ICI/debian/files/sudoers-kstore-ops" "$P/etc/sudoers.d/kstore-ops"
install -m 0644 "$ICI/systemd/kstore-ha-actif.target" "$P/lib/systemd/system/"
# kstore sur clé USB : fichiers posés dans l'image par « kstore-ctl usb-integrer » (packaging/build-usb.sh, et à
# chaque nouvelle image A/B) ; inertes sur une installation classique (unités conditionnées par boot=kstore)
install -d "$P/usr/lib/kstore/usb"
for f in initramfs-kstore initramfs-hook journald-kstore-usb.conf emergency-kstore-usb.conf; do install -m 0644 "$ICI/usb/$f" "$P/usr/lib/kstore/usb/"; done
install -m 0644 "$ICI/systemd/rtslib-fb-targetctl-kstore.conf" "$P/etc/systemd/system/rtslib-fb-targetctl.service.d/kstore.conf"
install -m 0644 "$ICI/debian/files/20kstore-pas-de-maj-auto" "$P/etc/apt/apt.conf.d/20kstore-pas-de-maj-auto"
install -m 0755 "$ICI/debian/files/zz-kstore-reboot-required" "$P/etc/kernel/postinst.d/zz-kstore-reboot-required"
install -m 0644 "$ICI/debian/files/kstore-drbd.conf" "$P/usr/lib/modprobe.d/kstore-drbd.conf"
# README public (docs/public/, le même que sur GitHub) : le README.md racine est le journal interne du projet
install -m 0644 "$RACINE/docs/public/README.md" "$P/usr/share/doc/kstore/README.md"
install -m 0644 "$RACINE/docs/public/README.fr.md" "$P/usr/share/doc/kstore/README.fr.md"
install -m 0644 "$ICI/debian/copyright" "$P/usr/share/doc/kstore/copyright"   # licence AGPL-3.0-or-later (2026-12-20)
sed "s/@VERSION@/$VER/" "$ICI/debian/control.in" > "$P/DEBIAN/control"
for s in postinst prerm postrm; do install -m 0755 "$ICI/debian/$s" "$P/DEBIAN/$s"; done
printf '%s\n' /etc/systemd/system/rtslib-fb-targetctl.service.d/kstore.conf /etc/apt/apt.conf.d/20kstore-pas-de-maj-auto \
  /etc/kernel/postinst.d/zz-kstore-reboot-required /etc/sudoers.d/kstore-repl /etc/sudoers.d/kstore-ops > "$P/DEBIAN/conffiles"
find "$P" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
mkdir -p "$OUT"
dpkg-deb --root-owner-group -Zxz --build "$P" "$OUT/kstore_${VER}_all.deb" >/dev/null
sha256sum "$OUT/kstore_${VER}_all.deb" | awk '{print $1}' > "$OUT/kstore_${VER}_all.deb.sha256"
# manifeste pour la source de mises à jour « HTTP » (servir $OUT tel quel suffit) ; notes reprises de CHANGELOG.md
python3 - "$RACINE/CHANGELOG.md" "$VER" "$(cat "$OUT/kstore_${VER}_all.deb.sha256")" "$SOURCE_DATE_EPOCH" > "$OUT/kstore-latest.json" <<'PY2'
import json, re, sys, datetime
cl, ver, sha, epoch = sys.argv[1:5]
m = re.search(rf'^## {re.escape(ver)}\b.*?$(.*?)(?=^## |\Z)', open(cl).read(), re.M | re.S)
print(json.dumps({'version': ver, 'deb': f'kstore_{ver}_all.deb', 'sha256': sha, 'notes': m.group(1).strip() if m else '',
                  'released_at': datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).isoformat()},
                 ensure_ascii=False, indent=1))
PY2
echo "$OUT/kstore_${VER}_all.deb"
