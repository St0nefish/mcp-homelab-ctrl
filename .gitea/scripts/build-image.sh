#!/usr/bin/env bash
# Builds the hlctrl-mcp image (docker/mcp/Dockerfile) with buildx. The one place the build
# invocation lives (called by build-tested-image.sh for ci.yml `ci-slow` and master.yml's
# fallback). RUST_VERSION comes from rust-toolchain.toml (.gitea/scripts/rust-version.sh);
# the Dockerfile has no default for it.
#
# Usage: build-image.sh push <image> <tag> <revision>
#        build-image.sh load <image> <tag> <revision>
#
#   <revision>  the git TREE hash being built; becomes the image's
#               org.opencontainers.image.revision label (REVISION) and, as its first 7
#               characters, HLCTRL_MCP_GIT_SHA — the `sha` hlctrl-mcp reports on /healthz,
#               which release.yml's deploy gate compares. A tree, not a commit: ci-slow
#               builds a merge that becomes a commit only later, with the same tree.
#   push  builds and pushes <image>:<tag> as a single manifest (provenance off, so a
#         retag copies it verbatim); the registry :buildcache is read and rewritten.
#   load  builds into the local docker daemon as <image>:<tag> and pushes nothing (a copy
#         of the repo that crate-meta.sh calls uninitialised); :buildcache is read only
#         when logged in.
#
# Both values are set in the runtime stage, after the binary is copied in, so a rebuild of
# an unchanged tree's code is fully cached.
#
# Needs: docker buildx and jq, run from the repository root.
set -euo pipefail
shopt -s inherit_errexit

usage="usage: build-image.sh <push|load> <image> <tag> <revision>"
mode=${1:?$usage}
image=${2:?$usage}
tag=${3:?$usage}
revision=${4:?$usage}

rust_version=$("$(dirname "${BASH_SOURCE[0]}")/rust-version.sh")
args=(
  --tag "${image}:${tag}"
  --build-arg "RUST_VERSION=${rust_version}"
  --build-arg "REVISION=${revision}"
  --build-arg "HLCTRL_MCP_GIT_SHA=${revision:0:7}"
  --file docker/mcp/Dockerfile
)

case "$mode" in
  push)
    args+=(
      --push
      --provenance=false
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

echo "building ${image}:${tag} (revision ${revision}) with RUST_VERSION=${rust_version}"
docker buildx build "${args[@]}" .
