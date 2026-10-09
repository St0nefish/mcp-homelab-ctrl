#!/usr/bin/env bash
# Prints the project's own version at a commit (or tree; default HEAD), read from the
# manifest without a toolchain. Fails unless it is <major>.<minor>.<patch>.
#
# The ONE place the manifest format is read; every workflow and script calls this. On
# master the manifest always names the NEXT release (the release workflow's roll PR moves
# it one patch past every release; a minor/major bump is made by hand in the PR that
# warrants it).
#
# This repo is a Rust workspace: the root Cargo.toml's `[workspace.package] version`,
# which every member inherits (`version.workspace = true`) and every internal pin in
# `[workspace.dependencies]` repeats (check-workspace-version.sh enforces both).
#
# Usage: manifest-version.sh [<commit or tree> | --worktree]   (--worktree: the file on disk)
set -euo pipefail
shopt -s inherit_errexit

rev=${1:-HEAD}
read_manifest() { if [[ "$rev" == --worktree ]]; then cat Cargo.toml; else git show "${rev}:Cargo.toml"; fi; }
version=$(read_manifest | awk '
  /^\[/ { in_table = ($0 == "[workspace.package]") }
  in_table && /^version *=/ { sub(/^version *= *"/, ""); sub(/".*$/, ""); print; exit }
')
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error::the manifest version at ${rev} is '${version}', not <major>.<minor>.<patch>" >&2
  exit 1
fi
echo "$version"
