#!/usr/bin/env bash
# The workspace version rules, read without a toolchain. Fails unless, in the root
# Cargo.toml (and the member manifests) at <rev>:
#
#   1. `[workspace.package] version` is <major>.<minor>.<patch> (manifest-version.sh);
#   2. every `[workspace] members` crate inherits it: its [package] has
#      `version.workspace = true` and no version of its own — a crate left on its own
#      version would be skipped by `cargo publish` as "already exists" and silently not
#      ship its changes;
#   3. every internal crate in `[workspace.dependencies]` (an entry with `path =`) whose
#      crate is publishable carries `version = "<that version>"`. Cargo needs the pin to
#      package a dependent crate, and reads "0.2.1" as ^0.2.1, so a stale pin still builds
#      and the published crates would declare a stale minimum.
#
# Called by ci.yml `ci-fast` (every PR, so a hand bump that misses a pin fails before
# review), release-check.sh (the tagged commit) and roll-version.sh (the roll's result).
#
# Usage: check-workspace-version.sh [<commit or tree> | --worktree]   (default HEAD)
# Outputs (stdout, and $GITHUB_OUTPUT when set): version, publishable (the publishable
#   members' package names, space-separated, in [workspace] members order).
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
rev=${1:-HEAD}
show() { if [[ "$rev" == --worktree ]]; then cat "$1"; else git show "${rev}:$1"; fi; }
fail() {
  echo "::error::workspace version check at ${rev}: $*" >&2
  exit 1
}

version=$("${here}/manifest-version.sh" "$rev")
root=$(show Cargo.toml)

members=$(awk '
  /^\[/ { in_ws = ($0 == "[workspace]"); collecting = 0 }
  in_ws && /^members *= *\[/ { collecting = 1 }
  collecting {
    line = $0
    while (match(line, /"[^"]+"/)) { print substr(line, RSTART + 1, RLENGTH - 2); line = substr(line, RSTART + RLENGTH) }
    if ($0 ~ /\]/) collecting = 0
  }
' <<<"$root")
[[ -n "$members" ]] || fail "no [workspace] members found in Cargo.toml."

# One "<package name> <member path> <publishable>" line per member.
declare -A crate_dir=() crate_publish=()
publishable=()
while IFS= read -r member; do
  manifest=$(show "${member}/Cargo.toml") || fail "${member}/Cargo.toml is missing."
  read -r name inherits own_version no_publish < <(awk '
    /^\[/ { in_pkg = ($0 == "[package]") }
    in_pkg && /^name *=/ { n = $0; sub(/^name *= *"/, "", n); sub(/".*$/, "", n) }
    in_pkg && /^version\.workspace *= *true *$/ { inh = "yes" }
    in_pkg && /^version *=/ { own = "yes" }
    in_pkg && /^publish *= *false *$/ { nopub = "yes" }
    END { print (n == "" ? "-" : n), (inh == "" ? "no" : inh), (own == "" ? "no" : own), (nopub == "" ? "no" : nopub) }
  ' <<<"$manifest")
  [[ "$name" != - ]] || fail "${member}/Cargo.toml has no [package] name."
  [[ "$inherits" == yes && "$own_version" == no ]] ||
    fail "${member}/Cargo.toml (${name}) does not inherit the workspace version: it needs \`version.workspace = true\` and no version of its own."
  crate_dir[$name]=$member
  if [[ "$no_publish" == yes ]]; then
    crate_publish[$name]=no
  else
    crate_publish[$name]=yes
    publishable+=("$name")
  fi
done <<<"$members"
echo "ok: every member inherits ${version}: ${!crate_dir[*]}" >&2

# Internal entries of [workspace.dependencies]: "<name> <path> <pinned version or ->".
pins=$(awk '
  /^\[/ { in_deps = ($0 == "[workspace.dependencies]") }
  in_deps && /^[A-Za-z0-9_-]+ *= *\{.*path *= *"/ {
    name = $0; sub(/ *=.*/, "", name)
    p = $0; sub(/.*path *= *"/, "", p); sub(/".*$/, "", p)
    v = "-"
    if ($0 ~ /version *= *"/) { v = $0; sub(/.*version *= *"/, "", v); sub(/".*$/, "", v) }
    print name, p, v
  }
' <<<"$root")
while read -r name path pinned; do
  [[ -n "$name" ]] || continue
  [[ -n "${crate_publish[$name]:-}" ]] || fail "[workspace.dependencies] ${name} (path ${path}) is not a workspace member."
  [[ "${crate_dir[$name]}" == "$path" ]] || fail "[workspace.dependencies] ${name} points at ${path}, but the member is ${crate_dir[$name]}."
  if [[ "${crate_publish[$name]}" == no ]]; then
    continue
  fi
  [[ "$pinned" == "$version" ]] ||
    fail "[workspace.dependencies] ${name} pins version '${pinned}', not the workspace version ${version}. Bump with \`cargo release version <level> --execute --no-confirm\`, which moves the pins too."
done <<<"$pins"
echo "ok: every internal pin in [workspace.dependencies] equals ${version}" >&2

{
  echo "version=${version}"
  echo "publishable=${publishable[*]}"
} | tee -a "${GITHUB_OUTPUT:-/dev/null}"
