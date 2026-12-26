#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 6 || "$1" != "--shared-root" || "$3" != "--private-root" || "$5" != "--report" ]]; then
  printf '%s\n' 'usage: scripts/probe-shared-snapshots.sh --shared-root DIR --private-root DIR --report FILE' >&2
  exit 2
fi
shared_root="$2"
private_root="$4"
report_path="$6"
if [[ ! -d "$shared_root" || ! -d "$private_root" ]]; then
  printf '%s\n' 'shared and private roots must already exist as directories' >&2
  exit 2
fi
if [[ -e "$report_path" || -L "$report_path" ]]; then
  printf '%s\n' 'report already exists; refusing to replace it' >&2
  exit 2
fi
cargo build --locked --manifest-path "$repo_root/Cargo.toml" -p oblivion-server --bin oblivion-server --example shared-snapshot-probe
OBLIVION_SERVER_BIN="$repo_root/target/debug/oblivion-server" \
  "$repo_root/target/debug/examples/shared-snapshot-probe" \
  --shared-root "$shared_root" \
  --private-root "$private_root" \
  --report "$report_path"
