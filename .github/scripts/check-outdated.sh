#!/usr/bin/env bash
# Lists every direct dependency of a workspace crate (normal, build and dev; workspace-
# inherited ones included) that is locked at a version older than the newest stable release
# on crates.io, majors included. Prints a markdown table and exits 1 when there is one.
# A crate named in .github/outdated-exceptions.txt is listed separately and does not fail
# the check (see "Dependencies stay current" in AGENTS.md).
#
# This reads Cargo.lock's resolution (`cargo metadata --locked`) and the crates.io sparse
# index; it installs nothing. cargo-outdated is not used: it skips dependencies declared
# with `workspace = true`.
#
# Usage: check-outdated.sh   (from the repository root; needs cargo, curl, jq)
# Env:   CARGO_METADATA_FILE  use this `cargo metadata` JSON instead of running cargo
#        CRATES_INDEX_URL     sparse index base URL (default https://index.crates.io)
#        OUTDATED_EXCEPTIONS  exceptions file (default .github/outdated-exceptions.txt)
set -euo pipefail
shopt -s inherit_errexit

index=${CRATES_INDEX_URL:-https://index.crates.io}
exceptions=${OUTDATED_EXCEPTIONS:-.github/outdated-exceptions.txt}

if [[ -n "${CARGO_METADATA_FILE:-}" ]]; then
  metadata=$(<"$CARGO_METADATA_FILE")
else
  metadata=$(cargo metadata --locked --format-version 1)
fi

# name<TAB>locked version<TAB>comma-separated workspace crates that depend on it
deps=$(jq -r '
  (.packages | map({key: .id, value: {name, version, source}}) | from_entries) as $pk
  | .workspace_members as $ws
  | [ .resolve.nodes[] | select(.id as $i | $ws | index($i)) | .id as $user
      | .deps[] | $pk[.pkg] as $p
      | select($p.source != null
               and ($p.source | startswith("registry+https://github.com/rust-lang/crates.io-index")
                    or startswith("sparse+https://index.crates.io")))
      | {name: $p.name, version: $p.version, user: $pk[$user].name} ]
  | group_by([.name, .version])
  | map([.[0].name, .[0].version, (map(.user) | unique | join(","))])
  | .[] | @tsv' <<<"$metadata")

# Path of a crate in the sparse index.
index_path() {
  local n=${1,,}
  case ${#n} in
    1) echo "1/${n}" ;;
    2) echo "2/${n}" ;;
    3) echo "3/${n:0:1}/${n}" ;;
    *) echo "${n:0:2}/${n:2:2}/${n}" ;;
  esac
}

# Newest non-yanked, non-prerelease version of a crate.
latest_stable() {
  curl -fsS --retry 3 "${index%/}/$(index_path "$1")" |
    jq -rs '[.[] | select(.yanked | not) | .vers | select(split("+")[0] | contains("-") | not)] | .[]' |
    sort -V | tail -n 1
}

excepted() {
  [[ -f "$exceptions" ]] && grep -qE "^$1([[:space:]]|\$)" <(grep -vE '^[[:space:]]*(#|$)' "$exceptions")
}

rows=""
excepted_rows=""
while IFS=$'\t' read -r name locked users; do
  [[ -n "$name" ]] || continue
  latest=$(latest_stable "$name")
  [[ -n "$latest" ]] || {
    echo "::error::no stable release of ${name} found in the index" >&2
    exit 2
  }
  have=${locked%%+*}
  want=${latest%%+*}
  [[ "$have" != "$want" ]] || continue
  [[ "$(printf '%s\n%s\n' "$have" "$want" | sort -V | tail -n 1)" == "$want" ]] || continue
  row="| ${name} | ${locked} | ${latest} | ${users} |"
  if excepted "$name"; then
    excepted_rows+="${row}"$'\n'
  else
    rows+="${row}"$'\n'
  fi
done <<<"$deps"

header=$'| crate | locked | latest | used by |\n|---|---|---|---|'
if [[ -n "$excepted_rows" ]]; then
  printf 'Excepted (.github/outdated-exceptions.txt):\n\n%s\n%s\n\n' "$header" "${excepted_rows%$'\n'}"
fi
if [[ -n "$rows" ]]; then
  printf 'Outdated direct dependencies:\n\n%s\n%s\n' "$header" "${rows%$'\n'}"
  exit 1
fi
echo "ok: every direct dependency is on its newest stable release"
