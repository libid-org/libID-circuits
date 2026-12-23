#!/usr/bin/env bash
# Install the pinned nargo, noir-execute and bb into <bin-dir>, each from its x86_64 Linux
# release archive, refusing an archive whose sha256 is not toolchain.env's.
#
# Usage:
#   scripts/install-toolchain.sh <bin-dir>
#
# Requires curl, tar and sha256sum.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../toolchain.env
# shellcheck disable=SC1091
source "$ROOT/toolchain.env"

BIN="${1:?usage: $0 <bin-dir>}"
if [[ "$(uname -sm)" != "Linux x86_64" ]]; then
  echo "error: toolchain.env pins the x86_64 Linux archives, this is $(uname -sm)." >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$BIN"
BIN="$(cd "$BIN" && pwd)"

# <url> <sha256> <each binary's path in the archive>...
install_from() {
  local url="$1" want="$2" archive got
  shift 2
  archive="$WORK/${url##*/}"
  curl -fsSL --retry 3 -o "$archive" "$url"
  got="$(sha256sum "$archive" | cut -d' ' -f1)"
  if [[ "$got" != "$want" ]]; then
    echo "error: $url has sha256 $got, toolchain.env pins $want." >&2
    exit 1
  fi
  tar -xzf "$archive" -C "$WORK" "$@"
  (cd "$WORK" && install -m 755 "$@" "$BIN/")
}

install_from "https://github.com/noir-lang/noir/releases/download/v$NARGO_VERSION/noir-x86_64-unknown-linux-gnu.tar.gz" \
  "$NARGO_SHA256" ./nargo ./noir-execute
install_from "https://github.com/AztecProtocol/aztec-packages/releases/download/v$BB_VERSION/barretenberg-amd64-linux.tar.gz" \
  "$BB_SHA256" bb

"$BIN/nargo" --version
"$BIN/bb" --version
