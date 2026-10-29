#!/usr/bin/env bash
# Prints `true` when the change from <from> to <to> touches a code path, `false` when it
# does not. The ONE definition of "code path": ci.yml `ci-fast` (whether the Rust checks
# run), ci.yml `ci-slow` (whether the merged tree is tested, VM suite included, and its
# image built) and master.yml (whether a commit without a tested image needs the fallback
# build, or may inherit its parent's) all call this, so they cannot disagree.
#
# Code paths: anything compiled into, tested against, or building the artifacts:
#   crates/** docker/** integration/** packaging/** .cargo/** .gitea/workflows/**
#   .gitea/scripts/** Cargo.toml Cargo.lock rust-toolchain.toml rustfmt.toml
# minus documentation: a `*.md` file is never a code path (archive/ and docs/ are not code
# paths at all; packaging/ is, since tests read its policy files and the VM suite installs
# its units), except under `crates/*/docs/`: those are compiled in with include_str! and
# pinned by tests (crates/hlctrl-core/docs/service-usage.md), so they are code.
#
# One exception: a change to the manifest/lockfile that ONLY moves the workspace's own
# version (the roll PR, a hand minor/major bump) is not a code change. In Cargo.toml that
# is `[workspace.package] version` and the `version = "..."` pins of the internal crates
# in `[workspace.dependencies]`; in Cargo.lock the `version` of every workspace member
# (a package entry without a `source`). Such a PR gets ci-fast lint and a green ci-slow
# without a build; master.yml gives it no image (its version names a build that does
# not exist yet), so releasing it fails closed.
#
# Usage: code-paths.sh <from> <to>   (commits or trees; both must be in the local clone)
set -euo pipefail
shopt -s inherit_errexit

from=${1:?usage: code-paths.sh <from> <to>}
to=${2:?usage: code-paths.sh <from> <to>}

CODE_RE='^(crates/|docker/|integration/|packaging/|\.cargo/|\.gitea/workflows/|\.gitea/scripts/)|^(Cargo\.toml|Cargo\.lock|rust-toolchain\.toml|rustfmt\.toml)$'
DOCS_RE='\.md$'
CRATE_DOCS_RE='^crates/[^/]+/docs/'

# Cargo.toml with [workspace.package] version and the internal pins' versions blanked.
normalize_manifest() {
  awk '
    /^\[/ { table = $0 }
    table == "[workspace.package]" && /^version *=/ { print "version = \"<own version>\""; next }
    table == "[workspace.dependencies]" && /path *= *"/ && /version *= *"/ {
      line = $0; sub(/version *= *"[^"]*"/, "version = \"<own version>\"", line); print line; next
    }
    { print }
  '
}

# Cargo.lock with the version of every workspace member blanked: a [[package]] entry
# without a `source` line is a path (workspace) package.
normalize_lock() {
  awk '
    function flush() {
      for (i = 1; i <= n; i++) {
        if (in_pkg && !has_source && buf[i] ~ /^version = /) print "version = \"<own version>\""
        else print buf[i]
      }
      n = 0; has_source = 0
    }
    /^\[\[package\]\]$/ { flush(); in_pkg = 1 }
    { buf[++n] = $0 }
    /^source = / { has_source = 1 }
    END { flush() }
  '
}

show() { git show "${1}:${2}" 2>/dev/null || true; }
version_only() { [[ "$(show "$from" "$1" | "$2")" == "$(show "$to" "$1" | "$2")" ]]; }

changed=$(git diff --no-renames --name-only "$from" "$to")
code=false
while IFS= read -r path; do
  [[ -n "$path" && "$path" =~ $CODE_RE && ( ! "$path" =~ $DOCS_RE || "$path" =~ $CRATE_DOCS_RE ) ]] || continue
  case "$path" in
    Cargo.toml) version_only Cargo.toml normalize_manifest && continue ;;
    Cargo.lock) version_only Cargo.lock normalize_lock && continue ;;
  esac
  echo "code path changed: ${path}" >&2
  code=true
  break
done <<<"$changed"

echo "$code"
