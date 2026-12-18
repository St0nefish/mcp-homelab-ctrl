#!/usr/bin/env bash
# Fails if any tracked file other than rust-toolchain.toml hard-codes a Rust version.
# rust-toolchain.toml is the only place it appears: rustup reads it for the cargo checks,
# and crate-meta.sh passes it to the Dockerfile as RUST_VERSION (no default there, so a
# build without the argument fails loudly).
# Usage: check-rust-pin.sh   (from the repo root)
set -euo pipefail

# rust:1.x image tags, dtolnay/rust-toolchain@1.x, RUST_VERSION=1.x defaults, and a
# `toolchain: 1.x` action input.
pattern='rust:1\.[0-9]|rust-toolchain@1\.[0-9]|RUST_VERSION[:=] *"?1\.[0-9]|toolchain: *"?1\.[0-9]'

hits=$(git ls-files -z | grep -zv '^rust-toolchain\.toml$' | xargs -0 grep -nE "$pattern" -- || true)
if [[ -n "$hits" ]]; then
  echo "::error::a Rust version is hard-coded outside rust-toolchain.toml:"
  echo "$hits"
  exit 1
fi
echo "ok: the Rust version appears only in rust-toolchain.toml"
