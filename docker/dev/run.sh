#!/usr/bin/env bash
# run.sh - run a command in the Linux dev container (for work on macOS)
#
# `hlctrl-priv` only compiles on Linux, so on a Mac cargo cannot build most of
# the workspace. This builds docker/dev/Dockerfile (once, and again when the
# Rust toolchain pin or the Dockerfile changes) and runs a command in it with
# the workspace mounted at /work.
#
# Prerequisites: a Docker daemon (e.g. `colima start`).
#
# Usage (from anywhere inside the repository or one of its worktrees):
#   docker/dev/run.sh                                  # fmt --check, clippy, unit tests
#   docker/dev/run.sh cargo test -p hlctrl-mcp         # any command
#   docker/dev/run.sh cargo test --workspace --all-targets --no-run
#   docker/dev/run.sh --shell                          # interactive shell
#   docker/dev/run.sh --rebuild [cmd...]               # force an image rebuild
#   docker/dev/run.sh --reset                          # drop the cargo and target volumes
#
# State: the image `hlctrl-dev`, plus the volumes `hlctrl-dev-cargo` (registry
# cache) and `hlctrl-dev-target` (build output, kept off the host so Linux and
# macOS artifacts never mix). CARGO_REGISTRIES_GITEA_TOKEN, if set, is passed
# through for the private registry.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(git -C "${SCRIPT_DIR}" rev-parse --show-toplevel)"
IMAGE=hlctrl-dev
CARGO_VOLUME=hlctrl-dev-cargo
TARGET_VOLUME=hlctrl-dev-target

rebuild=0
shell=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rebuild)
      rebuild=1
      shift
      ;;
    --shell)
      shell=1
      shift
      ;;
    --reset)
      docker volume rm "${CARGO_VOLUME}" "${TARGET_VOLUME}"
      exit 0
      ;;
    -h | --help)
      sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed '$d'
      exit 0
      ;;
    *) break ;;
  esac
done

if ! docker info >/dev/null 2>&1; then
  echo "error: no Docker daemon reachable (try: colima start)" >&2
  exit 1
fi

rust_version="$("${ROOT}/.github/scripts/rust-version.sh" "${ROOT}/rust-toolchain.toml")"
# The tag carries the toolchain pin and the Dockerfile content, so a bump of
# either builds a fresh image and an unchanged one is reused.
dockerfile_hash="$(shasum -a 256 "${SCRIPT_DIR}/Dockerfile" | cut -c1-8)"
tag="${IMAGE}:${rust_version}-${dockerfile_hash}"

if [[ "${rebuild}" -eq 1 ]] || ! docker image inspect "${tag}" >/dev/null 2>&1; then
  docker build \
    --build-arg "RUST_VERSION=${rust_version}" \
    -f "${SCRIPT_DIR}/Dockerfile" \
    -t "${tag}" \
    "${SCRIPT_DIR}"
fi

args=(
  run --rm
  -v "${ROOT}:/work"
  -v "${CARGO_VOLUME}:/usr/local/cargo/registry"
  -v "${TARGET_VOLUME}:/target"
  -e CARGO_TARGET_DIR=/target
  -e CARGO_TERM_COLOR=always
  # Line tables only: full debuginfo makes linking the large test binaries
  # exhaust a small Docker VM's memory.
  -e CARGO_PROFILE_DEV_DEBUG=line-tables-only
  -w /work
)

# In a git worktree `.git` is a file pointing into the main repository's
# .git directory; mount that directory at the same path so git works inside.
git_common="$(git -C "${ROOT}" rev-parse --path-format=absolute --git-common-dir)"
if [[ "${git_common}" != "${ROOT}"/* ]]; then
  args+=(-v "${git_common}:${git_common}")
fi

if [[ -n "${CARGO_REGISTRIES_GITEA_TOKEN:-}" ]]; then
  args+=(-e CARGO_REGISTRIES_GITEA_TOKEN)
fi

if [[ "${shell}" -eq 1 ]]; then
  exec docker "${args[@]}" -it "${tag}" bash
fi

if [[ $# -gt 0 ]]; then
  exec docker "${args[@]}" "${tag}" "$@"
fi

exec docker "${args[@]}" "${tag}" bash -euo pipefail -c '
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  .github/scripts/cargo-test.sh
'
