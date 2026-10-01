#!/usr/bin/env bash
# Builds a release image with buildx. The one place the image build invocation lives:
# dev.yaml pushes with it and ci.yaml dry-runs it, so a PR exercises the real build.
#
# Usage: build-image.sh push <image> <dockerfile> <sha-build-arg> <short-sha> <tag>
#        build-image.sh load <image> <dockerfile> <sha-build-arg> <short-sha> <tag>
#
#   push  builds and pushes <image>:<tag>; the registry :buildcache is read and
#         rewritten (cache-to, mode=max).
#   load  builds into the local docker daemon as <image>:<tag> and pushes nothing. The
#         registry :buildcache is read (cache-from) but never written, and only when
#         the daemon is logged in to the registry; otherwise the build runs uncached.
#
# Needs: docker buildx and jq, run from the repository root.
set -euo pipefail
shopt -s inherit_errexit

usage="usage: build-image.sh <push|load> <image> <dockerfile> <sha-build-arg> <short-sha> <tag>"
mode=${1:?$usage}
image=${2:?$usage}
dockerfile=${3:?$usage}
sha_arg=${4:?$usage}
short_sha=${5:?$usage}
tag=${6:?$usage}

rust_version=$("$(dirname "${BASH_SOURCE[0]}")/rust-version.sh")

args=(
  --tag "${image}:${tag}"
  --build-arg "RUST_VERSION=${rust_version}"
  --build-arg "${sha_arg}=${short_sha}"
  --file "${dockerfile}"
)
echo "building ${image}:${tag} with RUST_VERSION=${rust_version}"

case "$mode" in
  push)
    args+=(
      --push
      --cache-from "type=registry,ref=${image}:buildcache"
      --cache-to "type=registry,ref=${image}:buildcache,mode=max"
    )
    ;;
  load)
    args+=(--load)
    registry=${image%%/*}
    if jq -e --arg r "$registry" '.auths // {} | has($r)' "${DOCKER_CONFIG:-$HOME/.docker}/config.json" >/dev/null 2>&1; then
      args+=(--cache-from "type=registry,ref=${image}:buildcache")
    else
      echo "not logged in to ${registry}: building without the registry cache"
    fi
    ;;
  *)
    echo "::error::build-image.sh: unknown mode '${mode}' (push|load)"
    exit 2
    ;;
esac

docker buildx build "${args[@]}" .
