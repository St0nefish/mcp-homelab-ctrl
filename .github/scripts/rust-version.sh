#!/usr/bin/env bash
# Prints the Rust toolchain channel from rust-toolchain.toml — the only place the Rust
# version is written. Workflows pass it to dtolnay/rust-toolchain (`toolchain:`) and to
# the Dockerfile (`--build-arg RUST_VERSION=`). Fails unless it is <major>.<minor>.<patch>.
# Usage: rust-version.sh [<path to rust-toolchain.toml>]
set -euo pipefail
shopt -s inherit_errexit

file=${1:-rust-toolchain.toml}
channel=$(awk '
  /^\[/ { in_table = ($0 == "[toolchain]") }
  in_table && /^channel *=/ { sub(/^channel *= *"/, ""); sub(/".*$/, ""); print; exit }
' "$file")
if [[ ! "$channel" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::${file}: [toolchain] channel is '${channel}', not <major>.<minor>.<patch>" >&2
  exit 1
fi
echo "$channel"
