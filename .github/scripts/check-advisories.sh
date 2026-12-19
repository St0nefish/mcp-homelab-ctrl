#!/usr/bin/env bash
# Fails if Cargo.lock holds a crate with a RustSec advisory (vulnerable, unsound,
# unmaintained), a yanked version or a dependency licence outside deny.toml's allow list. Runs the pinned,
# checksum-verified cargo-deny (install-cargo-deny.sh). Needs a Rust toolchain on PATH
# (cargo-deny reads the dependency graph through `cargo metadata --locked`) and network
# access to crates.io and the RustSec advisory database. Holds no secret.
# Usage: check-advisories.sh [cargo-deny global flags, e.g. --manifest-path X]
#        (from the repository root)
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

deny=$("${here}/install-cargo-deny.sh" "$tmp")
"$deny" --locked --color never "$@" check advisories licenses
