#!/usr/bin/env bash
# Moves the manifest in the working copy one patch version up and prints the new
# version. The roll PR's only change (open-roll-pr.sh commits the result). Changes no
# git state, contacts no registry.
#
# Rust workspace: `cargo release version patch` rewrites `[workspace.package] version`,
# every internal pin in `[workspace.dependencies]` and the members' Cargo.lock entries
# together (verified with cargo-release 1.1.6); check-workspace-version.sh then proves the
# pins agree before anything is committed.
#
# Usage: roll-version.sh   (from the repository root)
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
cargo release version patch --execute --no-confirm >&2
# A check only: its outputs must not land in the calling job step's $GITHUB_OUTPUT.
GITHUB_OUTPUT=/dev/null "${here}/check-workspace-version.sh" --worktree >&2

"${here}/manifest-version.sh" --worktree
