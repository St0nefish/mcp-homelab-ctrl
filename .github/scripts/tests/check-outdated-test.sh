#!/usr/bin/env bash
# Tests check-outdated.sh with a canned `cargo metadata` document and a canned crates.io
# sparse index (a local directory read through file://), so it needs no network and no
# cargo. Run from anywhere; exits 1 if any case fails. ci.yml `lint` runs it.
set -euo pipefail
shopt -s inherit_errexit

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
script="${root}/.github/scripts/check-outdated.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

crates=registry+https://github.com/rust-lang/crates.io-index
# Workspace crate "app" depends on: serde (current), tokio (patch behind), toml (a major
# behind; the sparse index also lists a prerelease and a yanked newer version), rmcp
# (behind), a path crate and a git crate (never looked up).
cat >"${work}/metadata.json" <<JSON
{
  "workspace_members": ["path+file:///w/app#0.1.0"],
  "packages": [
    {"id": "path+file:///w/app#0.1.0", "name": "app", "version": "0.1.0", "source": null},
    {"id": "${crates}#serde@1.0.200", "name": "serde", "version": "1.0.200", "source": "${crates}"},
    {"id": "${crates}#tokio@1.40.0", "name": "tokio", "version": "1.40.0", "source": "${crates}"},
    {"id": "${crates}#toml@0.8.23", "name": "toml", "version": "0.8.23", "source": "${crates}"},
    {"id": "${crates}#rmcp@1.8.0", "name": "rmcp", "version": "1.8.0", "source": "${crates}"},
    {"id": "path+file:///w/dep#0.1.0", "name": "dep", "version": "0.1.0", "source": null},
    {"id": "git+https://example.org/g#g@0.1.0", "name": "g", "version": "0.1.0", "source": "git+https://example.org/g"}
  ],
  "resolve": {"nodes": [
    {"id": "path+file:///w/app#0.1.0", "deps": [
      {"name": "serde", "pkg": "${crates}#serde@1.0.200"},
      {"name": "tokio", "pkg": "${crates}#tokio@1.40.0"},
      {"name": "toml", "pkg": "${crates}#toml@0.8.23"},
      {"name": "rmcp", "pkg": "${crates}#rmcp@1.8.0"},
      {"name": "dep", "pkg": "path+file:///w/dep#0.1.0"},
      {"name": "g", "pkg": "git+https://example.org/g#g@0.1.0"}
    ]},
    {"id": "${crates}#serde@1.0.200", "deps": []}
  ]}
}
JSON

mkdir -p "${work}/index/se/rd" "${work}/index/to/ki" "${work}/index/to/ml" "${work}/index/rm/cp"
entry() { printf '{"name":"x","vers":"%s","yanked":%s}\n' "$1" "$2"; }
{ entry 1.0.199 false; entry 1.0.200 false; } >"${work}/index/se/rd/serde"
{ entry 1.40.0 false; entry 1.52.3 false; entry 1.53.0-rc.1 false; } >"${work}/index/to/ki/tokio"
{ entry 0.8.23 false; entry 1.2.1+spec-1.1.0 false; entry 2.0.0 true; entry 2.1.0-beta.1 false; } >"${work}/index/to/ml/toml"
{ entry 1.8.0 false; entry 3.9.0 false; } >"${work}/index/rm/cp/rmcp"

run() {
  CARGO_METADATA_FILE="${work}/metadata.json" CRATES_INDEX_URL="file://${work}/index" \
    OUTDATED_EXCEPTIONS="${work}/exceptions.txt" "$script"
}

failed=0
expect() {
  local name=$1 want_rc=$2 want_out=$3 rc=0 out
  out=$(run 2>&1) || rc=$?
  if [[ "$rc" -ne "$want_rc" ]]; then
    echo "FAIL: ${name}: exit ${rc}, want ${want_rc}"
    printf '%s\n' "$out"
    failed=1
  elif [[ -n "$want_out" ]] && ! grep -qF -- "$want_out" <<<"$out"; then
    echo "FAIL: ${name}: output lacks '${want_out}'"
    printf '%s\n' "$out"
    failed=1
  else
    echo "ok: ${name}"
  fi
  last=$out
}

: >"${work}/exceptions.txt"
expect "outdated crates fail the check" 1 "| tokio | 1.40.0 | 1.52.3 | app |"
grep -qF "| toml | 0.8.23 | 1.2.1+spec-1.1.0 | app |" <<<"$last" || { echo "FAIL: a yanked or prerelease toml was offered, or the major was missed"; failed=1; }
grep -qF "| serde |" <<<"$last" && { echo "FAIL: a current crate is listed"; failed=1; }
grep -qE '\| (dep|g) \|' <<<"$last" && { echo "FAIL: a path or git crate is listed"; failed=1; }
grep -qF "| tokio | 1.40.0 | 1.53.0-rc.1" <<<"$last" && { echo "FAIL: a prerelease was offered"; failed=1; }

printf '# comment\nrmcp  held for the 3.x port; issue #1\ntoml\ttoo\ntokio  no\n' >"${work}/exceptions.txt"
expect "all outdated crates excepted passes" 0 "Excepted"
grep -qF "Outdated direct dependencies" <<<"$last" && { echo "FAIL: excepted crates are still reported as failures"; failed=1; }

printf 'rmcp  held\n' >"${work}/exceptions.txt"
expect "an exception covers only its crate" 1 "| tokio |"
if ! { grep -qF "Excepted" <<<"$last" && grep -qF "| rmcp |" <<<"$last"; }; then
  echo "FAIL: rmcp is not shown as excepted"
  failed=1
fi

exit "$failed"
