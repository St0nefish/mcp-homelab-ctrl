#!/usr/bin/env bash
# Finds the image dev.yaml built for the commit a release targets.
#
# dev.yaml builds every master commit that touches a source path once, and tags it
# sha-<full commit sha> only after its smoke test passes (build-<sha> is a staging tag
# nothing reads). A release promotes that build and never builds one itself, so this waits
# (bounded, backing off) for the dev build of RELEASE_SHA to appear and then fails closed.
# Read-only: safe to run locally against any commit after `docker login git.example.org`.
#
# Inputs (env): IMAGE (e.g. git.example.org/stonefish/hlctrl-mcp), RELEASE_SHA (full
#   sha); optional RESOLVE_TIMEOUT (seconds, default 1200), OUTPUT_PREFIX (prepended to
#   each output name, default empty).
# Outputs (stdout, and $GITHUB_OUTPUT when set): <prefix>sha_tag, <prefix>digest,
#   <prefix>image_ref.
set -euo pipefail
shopt -s inherit_errexit

: "${IMAGE:?}" "${RELEASE_SHA:?}"
if [[ ! "$RELEASE_SHA" =~ ^[0-9a-f]{40}$ ]]; then
  echo "::error::RELEASE_SHA must be a full 40-character commit sha, got '${RELEASE_SHA}'."
  exit 1
fi
sha_tag="sha-${RELEASE_SHA}"
timeout="${RESOLVE_TIMEOUT:-1200}"
prefix="${OUTPUT_PREFIX:-}"

deadline=$((SECONDS + timeout))
delay=15
while :; do
  if out=$(docker buildx imagetools inspect "${IMAGE}:${sha_tag}" --format '{{json .Manifest}}' 2>&1); then
    digest=$(jq -r '.digest // empty' <<<"$out")
    break
  fi
  if ! grep -qiE 'not found|manifest unknown' <<<"$out"; then
    echo "::error::Cannot inspect ${IMAGE}:${sha_tag}: ${out}"
    exit 1
  fi
  if ((SECONDS + delay > deadline)); then
    echo "::error::No ${IMAGE}:${sha_tag} after ${timeout}s. A release promotes the image dev.yaml built for the tagged commit and never builds one. Check that dev.yaml ran and passed for ${RELEASE_SHA}; it runs only for master commits that touch crates/, Cargo.toml, Cargo.lock, docker/, integration/, .gitea/ or rust-toolchain.toml, so a release must target such a commit (the version-bump commit always is)."
    exit 1
  fi
  echo "Waiting for ${IMAGE}:${sha_tag} (dev build not pushed yet); next check in ${delay}s."
  sleep "$delay"
  delay=$((delay * 2 > 120 ? 120 : delay * 2))
done

if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "::error::${IMAGE}:${sha_tag} resolved to no usable digest: ${out}"
  exit 1
fi

{
  echo "${prefix}sha_tag=${sha_tag}"
  echo "${prefix}digest=${digest}"
  echo "${prefix}image_ref=${IMAGE}@${digest}"
} | tee -a "${GITHUB_OUTPUT:-/dev/null}"
