#!/usr/bin/env bash
# Construit kstore-config pour Linux amd64 (statique musl : tourne partout, y compris dans l'installateur Debian de
# l'ISO) et Windows x64 (x86_64-pc-windows-msvc par cargo-xwin), à pleine puissance (-j nproc). Sorties dans dist/ :
#   kstore-config-<version>-linux-amd64, kstore-config-<version>-windows-x64.exe (+ .sha256)
# Prérequis : rustup (cibles x86_64-unknown-linux-musl et x86_64-pc-windows-msvc), cargo-xwin + LLVM (lld-link),
# zig (compilateur C musl, variable ZIG ; aucun code C aujourd'hui) ; aucun paquet système, pas de root.
set -euo pipefail
ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(cd "$ICI/../.." && pwd)"
ZIG="${ZIG:-$HOME/.local/opt/zig-x86_64-linux-0.17.1/zig}"
export PATH="$HOME/.cargo/bin:$PATH"
# chemins de la machine de construction retirés des binaires (messages de panique, dépendances)
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$RACINE=/src"
[ -x "$ZIG" ] || { echo "zig introuvable : $ZIG (variable ZIG)" >&2; exit 1; }
V="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ICI/Cargo.toml" | head -1)"
W="$ICI/target/zig"
mkdir -p "$W" "$RACINE/dist"
# enveloppes « cc » de zig : les options propres à gcc que rustc ajoute sont retirées
cat > "$W/cc-musl" <<SH
#!/bin/bash
a=(); for x in "\$@"; do case "\$x" in --target=*) ;; *) a+=("\$x");; esac; done
exec "$ZIG" cc -target x86_64-linux-musl "\${a[@]}"
SH
chmod 0755 "$W/cc-musl"
rustup target add x86_64-unknown-linux-musl x86_64-pc-windows-msvc >/dev/null
cd "$ICI"
# musl : éditeur de liens rust-lld et objets de démarrage autonomes de la chaîne Rust (aucun code C à compiler)
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld CC_x86_64_unknown_linux_musl="$W/cc-musl" \
  cargo build --release --locked -j"$(nproc)" --target x86_64-unknown-linux-musl
# Windows : cible MSVC par cargo-xwin (SDK Windows et CRT téléchargés dans ~/.cache/cargo-xwin, comme kabel) ;
# lld-link / clang-cl de LLVM (variable LLVM_BIN, défaut : LLVM 19 extrait dans ~/.local/opt/sysroot-tools)
LLVM_BIN="${LLVM_BIN:-$HOME/.local/opt/sysroot-tools/usr/lib/llvm-19/bin}"
PATH="$LLVM_BIN:$PATH" LD_LIBRARY_PATH="$HOME/.local/opt/sysroot-tools/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
  cargo xwin build --release --locked -j"$(nproc)" --target x86_64-pc-windows-msvc
L="$RACINE/dist/kstore-config-$V-linux-amd64"
X="$RACINE/dist/kstore-config-$V-windows-x64.exe"
install -m 0755 target/x86_64-unknown-linux-musl/release/kstore-config "$L"
install -m 0644 target/x86_64-pc-windows-msvc/release/kstore-config.exe "$X"
(cd "$RACINE/dist" && sha256sum "$(basename "$L")" > "$(basename "$L").sha256" && sha256sum "$(basename "$X")" > "$(basename "$X").sha256")
ls -l "$L" "$X"
