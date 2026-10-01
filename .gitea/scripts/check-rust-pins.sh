#!/usr/bin/env bash
# Fails if any tracked file other than rust-toolchain.toml hard-codes a Rust version,
# so the toolchain cannot drift back into a workflow or the Dockerfile. Catches the
# usual spellings: a rust image tag (`rust` + `:1.NN`), a dtolnay/rust-toolchain
# version ref (`@1.NN`), a `toolchain:` input, a RUST_VERSION default, and a
# rustup install/default of a numbered toolchain.
# Usage: check-rust-pins.sh   (from the repository root)
set -euo pipefail
shopt -s inherit_errexit

patterns=(
  -e 'rust:1\.[0-9]'
  -e 'rust-toolchain@1\.[0-9]'
  -e 'toolchain: *["'"'"']?1\.[0-9]'
  -e 'RUST_VERSION *[=:] *["'"'"']?1\.[0-9]'
  -e 'rustup +(toolchain +install|default|install) +1\.[0-9]'
)

hits=$(git ls-files -z -- . ':!rust-toolchain.toml' | xargs -0 grep -nIE "${patterns[@]}" -- || true)
if [ -n "$hits" ]; then
  echo "::error::Rust version hard-coded outside rust-toolchain.toml (read it with .gitea/scripts/rust-version.sh instead):"
  printf '%s\n' "$hits"
  exit 1
fi
echo "ok: rust-toolchain.toml is the only file naming a Rust version"
