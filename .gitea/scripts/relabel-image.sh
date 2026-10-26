#!/usr/bin/env bash
# Pushes <image>:<tag>: the tested image <base digest> with the revision label and the
# HLCTRL_MCP_GIT_SHA environment of a different tree. Nothing is compiled; the binary and
# every other layer are the base's. This is what lets a tree whose hlctrl-mcp inputs did
# not change (image-src-key.sh) reuse the earlier image and still carry its own identity
# (release-check.sh reads the label; /healthz reports the sha).
#
# Usage: relabel-image.sh <image> <base digest> <tag> <revision>
#   <revision>  the git TREE hash the image is for, as build-image.sh takes it
# Needs: docker buildx and a registry login with push rights.
set -euo pipefail
shopt -s inherit_errexit

usage="usage: relabel-image.sh <image> <base digest> <tag> <revision>"
image=${1:?$usage}
digest=${2:?$usage}
tag=${3:?$usage}
revision=${4:?$usage}
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "::error::relabel-image.sh: '${digest}' is not a sha256 digest"
  exit 1
}
[[ "$revision" =~ ^[0-9a-f]{40}$ ]] || {
  echo "::error::relabel-image.sh: '${revision}' is not a full tree hash"
  exit 1
}

# An empty context: the Dockerfile copies nothing.
ctx=$(mktemp -d)
trap 'rm -rf "$ctx"' EXIT
docker buildx build --push --provenance=false --tag "${image}:${tag}" --file - "$ctx" <<EOF_DOCKERFILE
FROM ${image}@${digest}
LABEL org.opencontainers.image.revision=${revision}
ENV HLCTRL_MCP_GIT_SHA=${revision:0:7}
EOF_DOCKERFILE
