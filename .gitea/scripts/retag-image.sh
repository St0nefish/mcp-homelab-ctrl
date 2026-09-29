#!/usr/bin/env bash
# Adds tags to an image already in the registry, by digest, and proves they took.
#
# `imagetools create --prefer-index=false` copies the source manifest as-is, so each new
# tag names exactly <digest> — no rebuild, no layer push. (Without --prefer-index=false a
# single-manifest source is wrapped in a new index with a different digest.) Afterwards
# every tag is read back and must name <digest>; anything else fails.
#
# Usage: retag-image.sh <image> <digest> <tag>...
# Needs: docker (buildx), jq, and a login to the registry with push rights.
set -euo pipefail
shopt -s inherit_errexit

# shellcheck source=.gitea/scripts/lib/registry.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/registry.sh"

image=${1:?usage: retag-image.sh <image> <digest> <tag>...}
digest=${2:?usage: retag-image.sh <image> <digest> <tag>...}
shift 2
(($# > 0)) || {
  echo "::error::retag-image.sh: no tags given"
  exit 1
}
if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "::error::retag-image.sh: '${digest}' is not a sha256 digest"
  exit 1
fi

args=()
for tag in "$@"; do
  args+=(--tag "${image}:${tag}")
done
docker buildx imagetools create --prefer-index=false "${args[@]}" "${image}@${digest}"

for tag in "$@"; do
  got=$(registry_digest "${image}:${tag}")
  if [[ "$got" != "$digest" ]]; then
    echo "::error::${image}:${tag} is '${got}' after the retag, expected ${digest}."
    exit 1
  fi
  echo "${image}:${tag} -> ${digest}"
done
