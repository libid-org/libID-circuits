#!/usr/bin/env bash
# Build the proving artifacts for every circuit in circuits/.
#
# Artifacts are NEVER committed to this repo — they ship exclusively as
# release assets, rebuilt from source by the release workflow. This script is
# the single build path: developers run it locally, CI runs it to prove the
# circuits compile and the vks generate, and the release workflow runs it to
# produce the assets it packages.
#
# For each circuit this produces, under <out>/<circuit>/:
#   <package>.json  ACIR + ABI from `nargo compile`, with file_map paths
#                   normalized (see below) so the file is byte-identical no
#                   matter which machine built it
#   vk              Barretenberg verification key
#                   (`bb write_vk --oracle_hash keccak` — keccak because the
#                   consumer is an EVM Solidity verifier)
#   vk_hash         32-byte hash of the vk, as written by the same command
#   <Contract>.sol  the EVM Solidity verifier bb derives from the vk, the
#                   contract named after the circuit (bearer-link ->
#                   BearerLinkHonkVerifier); see scripts/gen-verifier.sh.
#                   Ships so that consumers compile it and never run bb.
#   platforms.json  each platform's node tags, buffers and id shape, the
#                   source of lib/identity's table.nr
#   handles.json    the shared vector table, the source of its table_tests.nr
#
# and <out>/commit: the circuits commit built, with `-dirty` when the tree has
# modified or untracked files, or `unknown` outside a readable git work tree.
#
# A circuit with a max_log_size fails the build when the log circuit size
# its vk records exceeds it.
#
# The vk derives from the ACIR bytecode alone, and the Solidity verifier from
# the vk alone — so a release tarball is the complete, sufficient input for
# reproducing every byte of the on-chain verifier.
#
# Path normalization: nargo embeds absolute source paths in the ACIR json's
# file_map (used only for diagnostics; the bytecode, abi, debug_symbols and
# hash fields are machine-independent — verified empirically). It rewrites
#   <repo root>/…        -> …            (circuit sources)
#   $HOME/nargo/…        -> nargo/…      (git dependency cache)
# so the json is byte-reproducible across machines — critical so a
# release-time CI build produces exactly the bytes a local pinned-toolchain
# build produces. The json is re-emitted by jq (stable formatting) as part of
# the same normalization.
#
# Usage:
#   scripts/build.sh              build into ./artifacts/ (gitignored)
#   scripts/build.sh --out <dir>  build into <dir>
#
# Requires the pinned toolchain from toolchain.env; refuses to run otherwise,
# because artifacts built by any other version are not comparable.
# `nargo compile` fetches git dependencies (zkpassport/noir-lang) over the
# network on a cold cache; scripts/noir-libraries.py then refuses one that is
# not at the commit noir-libraries.lock names.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../toolchain.env
# shellcheck disable=SC1091
source "$ROOT/toolchain.env"

OUT="$ROOT/artifacts"
if [[ "${1:-}" == "--out" ]]; then
  OUT="${2:?--out needs a directory}"
  mkdir -p "$OUT"
  OUT="$(cd "$OUT" && pwd)"
elif [[ $# -gt 0 ]]; then
  echo "usage: $0 [--out <dir>]" >&2
  exit 2
fi

# --- Toolchain gate ----------------------------------------------------------
have_nargo="$(nargo --version 2>/dev/null | sed -n 's/^nargo version = //p')"
if [[ "$have_nargo" != "$NARGO_VERSION" ]]; then
  echo "error: nargo $NARGO_VERSION required (toolchain.env), found '${have_nargo:-not installed}'." >&2
  echo "  install: noirup --version $NARGO_VERSION" >&2
  exit 1
fi
have_bb="$(bb --version 2>/dev/null | tail -1)"
if [[ "$have_bb" != "$BB_VERSION" ]]; then
  echo "error: bb $BB_VERSION required (toolchain.env), found '${have_bb:-not installed}'." >&2
  echo "  install: bbup --version $BB_VERSION" >&2
  exit 1
fi

# Log2 of a circuit's largest allowed size: crossing a power of two doubles
# proving time and memory.
max_log_size() { case "$1" in bearer-link) echo 16 ;; oidc-telegram) echo 18 ;; esac; }

PLATFORMS="$ROOT/lib/identity/platforms.json"
HANDLES="$ROOT/lib/identity/handles.json"

# Read before building, so build output cannot mark the tree dirty. Unless
# git reads $ROOT as its own work tree (not a parent's), the commit is `unknown`.
if [[ "$(git -C "$ROOT" rev-parse --show-toplevel 2>/dev/null)" == "$(cd "$ROOT" && pwd -P)" ]] \
  && commit="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null)" \
  && status="$(git -C "$ROOT" status --porcelain 2>/dev/null)"; then
  [[ -z "$status" ]] || commit="$commit-dirty"
else
  commit=unknown
  echo "warning: git cannot read $ROOT; recording commit 'unknown'." >&2
fi

# --- Build -------------------------------------------------------------------
for dir in "$ROOT"/circuits/*/; do
  circuit="$(basename "$dir")"
  pkg="$(sed -n 's/^name *= *"\(.*\)"/\1/p' "$dir/Nargo.toml")"
  echo "==> $circuit (package $pkg)"

  (cd "$dir" && nargo compile --silence-warnings)
  python3 -I "$ROOT/scripts/noir-libraries.py" "$dir"

  mkdir -p "$OUT/$circuit"

  # Normalize file_map paths (machine-specific absolute paths -> stable
  # relative forms), re-emitting through jq for stable byte layout.
  jq --arg root "$ROOT/" --arg cache "$HOME/nargo/" '
    .file_map |= with_entries(
      .value.path |= (
        if   startswith($root)  then ltrimstr($root)
        elif startswith($cache) then "nargo/" + ltrimstr($cache)
        else . end
      )
    )' "$dir/target/$pkg.json" > "$OUT/$circuit/$pkg.json"

  # vk + vk_hash from the raw compile output (bb reads only the bytecode, so
  # raw vs normalized json is equivalent; raw is what bb documents).
  vk_tmp="$(mktemp -d)"
  bb write_vk -b "$dir/target/$pkg.json" -o "$vk_tmp" --oracle_hash keccak
  mv "$vk_tmp/vk" "$OUT/$circuit/vk"
  mv "$vk_tmp/vk_hash" "$OUT/$circuit/vk_hash"
  rmdir "$vk_tmp"

  limit="$(max_log_size "$circuit")"
  if [[ -n "$limit" ]]; then
    # The vk's first 32-byte field is the log circuit size.
    field="$(od -An -tx1 -v -N32 "$OUT/$circuit/vk" | tr -d ' \n')"
    if [[ ! "$field" =~ ^0{62}([0-9a-f]{2})$ ]]; then
      echo "error: $circuit's vk does not start with a log circuit size ($field); has bb's vk layout changed?" >&2
      exit 1
    fi
    log_size=$((16#${BASH_REMATCH[1]}))
    if ((log_size > limit)); then
      echo "error: $circuit's circuit size is 2^$log_size, over its 2^$limit limit." >&2
      exit 1
    fi
    echo "    circuit size 2^$log_size (limit 2^$limit)"
  fi

  # The Solidity verifier, next to the vk it derives from. gen-verifier.sh
  # names the contract after the circuit directory and checks the pinned
  # names, so a renamed directory fails here instead of at a consumer.
  "$ROOT/scripts/gen-verifier.sh" "$circuit" --artifacts "$OUT"

  # The platform table and the vectors the circuit was built from, for
  # consumers to generate their own tables from.
  cp "$PLATFORMS" "$HANDLES" "$OUT/$circuit/"
done

echo "$commit" > "$OUT/commit"
echo "OK: artifacts written to $OUT ($commit)"
