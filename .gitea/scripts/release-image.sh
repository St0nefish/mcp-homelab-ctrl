#!/usr/bin/env bash
# release.yml (module: image): pins the image a release promotes and proves it is the
# tested build of the tagged commit's code. Never builds, never waits (release-check.sh
# already waited for master.yml's `verified` status).
#
#   1. `:sha-<commit>` must resolve to a digest (fail closed otherwise).
#   2. Its org.opencontainers.image.revision label is the git tree it was built from.
#      Either that is the commit's own tree, or — a docs-only commit that inherited its
#      parent's image (master-plan.sh `inherit`) — the diff from that tree to the commit
#      touches no code path and leaves the manifest version unchanged.
#
# Inputs (env): IMAGE, COMMIT (full sha; full history in the clone). Registry login done.
# Outputs (stdout, and $GITHUB_OUTPUT when set): digest, revision.
set -euo pipefail
shopt -s inherit_errexit

here=$(dirname "${BASH_SOURCE[0]}")
# shellcheck source=.gitea/scripts/lib/registry.sh
source "${here}/lib/registry.sh"

: "${IMAGE:?}" "${COMMIT:?}"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || {
  echo "::error::COMMIT must be a full commit sha, got '${COMMIT}'."
  exit 1
}

digest=$(registry_digest "${IMAGE}:sha-${COMMIT}")
if [[ -z "$digest" ]]; then
  echo "::error::no ${IMAGE}:sha-${COMMIT}: nothing tested to promote. A version-only commit (a roll PR, a hand bump) has none; release a commit master.yml attached an image to."
  exit 1
fi

revision=$(docker buildx imagetools inspect "${IMAGE}@${digest}" --format '{{json .Image}}' |
  jq -r 'if has("config") then . else (to_entries[0].value) end | .config.Labels["org.opencontainers.image.revision"] // empty')
tree=$(git rev-parse "${COMMIT}^{tree}")
if [[ "$revision" == "$tree" ]]; then
  echo "ok: ${IMAGE}:sha-${COMMIT} (${digest}) was built from this commit's tree ${tree}"
elif [[ "$(git cat-file -t "$revision" 2>/dev/null || true)" == tree ]]; then
  if [[ "$("${here}/code-paths.sh" "$revision" "$COMMIT")" != false ]]; then
    echo "::error::${IMAGE}:sha-${COMMIT} was built from tree ${revision}, and code changed between it and ${COMMIT}; refusing to promote it."
    exit 1
  fi
  if [[ "$("${here}/manifest-version.sh" "$revision")" != "$("${here}/manifest-version.sh" "$COMMIT")" ]]; then
    echo "::error::${IMAGE}:sha-${COMMIT} was built from tree ${revision}, whose version differs from ${COMMIT}'s; refusing to promote it."
    exit 1
  fi
  echo "ok: ${IMAGE}:sha-${COMMIT} (${digest}) was inherited from tree ${revision}; nothing but non-code files differ"
else
  echo "::error::${IMAGE}@${digest} has revision label '${revision}', which is no tree in this repository."
  exit 1
fi

{
  echo "digest=${digest}"
  echo "revision=${revision}"
} | tee -a "${GITHUB_OUTPUT:-/dev/null}"
