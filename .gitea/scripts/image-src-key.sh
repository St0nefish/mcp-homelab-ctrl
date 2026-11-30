#!/usr/bin/env bash
# Prints the key under which a tested hlctrl-mcp image can be reused: a hash of everything
# that decides the bytes of the compiled `hlctrl-mcp` and of the image around it. Two trees
# with the same key build the same image apart from its revision label and the
# HLCTRL_MCP_GIT_SHA the runtime stage sets, so the workflows pass it to the ci-tools
# image-build action (`src-key`), which relabels the earlier, already tested `:src-<key>`
# image with those two (`relabel-lines`) instead of compiling again.
#
# The inputs, each as a git tree/blob id at <tree-ish> (so a rename or mode change counts):
#   - the crates hlctrl-mcp is compiled from (check-image-inputs.sh proves this list covers
#     its dependency closure, so a new dependency on another workspace crate cannot be missed)
#   - Cargo.toml and Cargo.lock (the workspace version is compiled in), rust-toolchain.toml,
#     .cargo/, the Dockerfile with its ignore file and the entrypoint it copies in
#   - the ISO week: the runtime stage floats on alpine:3.21 and its package set, which a reused
#     image would otherwise freeze, so a key lives at most a week
#
# Fails closed: a missing input or an unreadable tree prints nothing and exits non-zero, and
# the caller builds from source.
#
# Usage: image-src-key.sh [<tree-ish>]   (default HEAD)
set -euo pipefail
shopt -s inherit_errexit

# Keep in step with the closure of hlctrl-mcp; check-image-inputs.sh fails CI when a
# workspace crate it depends on is missing here.
IMAGE_INPUTS=(
  crates/hlctrl-mcp
  crates/hlctrl-core
  crates/hlctrl-validate
  crates/hlctrl-compose
  crates/hlctrl-priv
  Cargo.toml
  Cargo.lock
  rust-toolchain.toml
  .cargo
  docker/mcp/Dockerfile
  docker/mcp/Dockerfile.dockerignore
  docker/mcp/entrypoint.sh
  docker/mcp/entrypoint-lib.sh
)

# Sourced by check-image-inputs.sh for the list alone.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
  return 0
fi

tree=${1:-HEAD}
{
  for path in "${IMAGE_INPUTS[@]}"; do
    id=$(git rev-parse --verify --quiet "${tree}:${path}") || {
      echo "::error::image-src-key.sh: ${path} is not in ${tree}" >&2
      exit 1
    }
    printf '%s %s\n' "$path" "$id"
  done
  printf 'week %s\n' "$(date -u +%G-W%V)"
} | sha256sum | cut -d' ' -f1
