#!/usr/bin/env bash
# nix-check.sh - validate flake.nix WITHOUT a host Nix install
#
# Runs the flake's checks inside a pinned `nixos/nix` container, the same
# approach as the nix-config repo's tools/check.sh. With no arguments it runs
# `nix flake check` (builds hlctrl-priv, so it is slow on a cold cache); with
# names it builds only those checks, e.g. the eval-only module check:
#
#   docker/dev/nix-check.sh                        # nix flake check
#   docker/dev/nix-check.sh module-policy-modes    # just that check (seconds)
#   docker/dev/nix-check.sh policy-example hlctrl-priv
#
# State: the named volume NIX_VOLUME holds /nix across runs (Docker seeds it
# from the image the first time), so the store stays warm.
# Env knobs: NIX_IMAGE (pinned default below), NIX_VOLUME, NIX_SYSTEM
# (default x86_64-linux, the flake's only system).
#
# Flakes only see git-tracked files: `git add` new files (or commit) first, or
# the validator checks the last committed state. Works from a git worktree: the
# main repository's .git is mounted read-only at its host path.
#
# Prerequisites: a Docker daemon.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(git -C "${SCRIPT_DIR}" rev-parse --show-toplevel)"
NIX_IMAGE="${NIX_IMAGE:-nixos/nix:2.34.7}"
NIX_VOLUME="${NIX_VOLUME:-hlctrl-nix-store}"
NIX_SYSTEM="${NIX_SYSTEM:-x86_64-linux}"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,/^set -/p' "${BASH_SOURCE[0]}" | sed '$d'
  exit 0
fi

if ! docker info >/dev/null 2>&1; then
  echo "error: no Docker daemon reachable" >&2
  exit 1
fi

# Never write flake.lock: the repository is mounted read-only.
nf='--no-write-lock-file --print-build-logs'
# Nix runs as root on a bind mount owned by the host user; tell libgit2 to
# trust it (read-only mount, no risk).
script="printf '[safe]\n\tdirectory = *\n' > /root/.gitconfig"
if [[ $# -eq 0 ]]; then
  script+="
echo '== nix flake check =='
nix flake check /repo ${nf}"
else
  for check in "$@"; do
    if [[ ! "${check}" =~ ^[A-Za-z0-9_-]+$ ]]; then
      echo "error: not a check name: ${check}" >&2
      exit 2
    fi
    script+="
echo '== ${check} =='
nix build /repo#checks.${NIX_SYSTEM}.${check} ${nf} --no-link --print-out-paths"
  done
fi

# Stable CI name: ci-<repo>-<job>-<purpose>-<run>-<attempt> (lowercase, [a-z0-9-]).
ci_job="$(printf '%s' "${GITHUB_JOB:-local}" | tr 'A-Z_' 'a-z-')"
ci_run="${GITHUB_RUN_ID:-local}"

args=(
  run --rm
  --name "ci-hlctrl-${ci_job}-nixcheck-${ci_run}-${GITHUB_RUN_ATTEMPT:-1}"
  --label ci.repo=hlctrl --label "ci.job=${ci_job}" --label "ci.run=${ci_run}"
  -e NIX_CONFIG="experimental-features = nix-command flakes"
  -v "${ROOT}:/repo:ro"
  -v "${NIX_VOLUME}:/nix"
)

# In a git worktree `.git` is a pointer file into the main repository's .git
# directory; mount that directory (and the worktree) at their host paths so
# the pointer resolves.
git_common="$(git -C "${ROOT}" rev-parse --path-format=absolute --git-common-dir)"
if [[ "${git_common}" != "${ROOT}"/* ]]; then
  args+=(-v "${git_common}:${git_common}:ro" -v "${ROOT}:${ROOT}:ro")
fi

echo ">> validating flake.nix via ${NIX_IMAGE} (cache volume: ${NIX_VOLUME})"
exec docker "${args[@]}" "${NIX_IMAGE}" sh -c "${script}"
