#!/usr/bin/env bash
# Deletes all but the newest <keep> versions of a Gitea package whose version (for a
# container image: the tag) matches <regex>. Tags outside every regex given (latest, dev,
# buildcache) are never touched. A failed delete warns and continues.
#
# Usage: prune-packages.sh <container|cargo> <name> <keep> <regex>...
# Inputs (env): TOKEN (package write), REGISTRY (host), OWNER.
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=.gitea/scripts/lib/curl-auth.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/curl-auth.sh"

type=${1:?usage: prune-packages.sh <type> <name> <keep> <regex>...}
name=${2:?name}
keep=${3:?keep}
shift 3
(($# > 0)) || set -- '.'
: "${TOKEN:?}" "${REGISTRY:?}" "${OWNER:?}"

api="https://${REGISTRY}/api/v1/packages/${OWNER}"
list=$(curl_auth "token ${TOKEN}" -fsS "${api}?type=${type}&q=${name}&limit=100")
for pattern in "$@"; do
  jq -r --arg n "$name" --arg p "$pattern" --argjson k "$keep" \
    '[.[] | select(.name == $n and (.version | test($p)))] | sort_by(.created_at) | reverse | .[$k:][] | .version' \
    <<<"$list" |
    while read -r ver; do
      echo "pruning ${type} ${name} ${ver}"
      curl_auth "token ${TOKEN}" -fsS -X DELETE "${api}/${type}/${name}/${ver}" ||
        echo "::warning::could not delete ${type} ${name} ${ver}"
    done
done
