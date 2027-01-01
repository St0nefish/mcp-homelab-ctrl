#!/usr/bin/env bash
# nix-check.sh - validate flake.nix, with or without a host Nix install
#
# Direct mode: when `nix` is on PATH (the CI runner image bakes it in, so no Docker
# daemon is needed) the checks run straight on the checkout. Otherwise they run inside a
# pinned `nixos/nix` container, the same approach as the nix-config repo's
# tools/check.sh. NIX_DIRECT=1 forces direct mode (error if no nix), NIX_DIRECT=0 forces
# the container. With no arguments it runs
# `nix flake check` (builds hlctrl-priv, so it is slow on a cold cache); with
# names it builds only those checks, e.g. the eval-only module check:
#
#   docker/dev/nix-check.sh                        # nix flake check
#   docker/dev/nix-check.sh module-policy-modes    # just that check (seconds)
#   docker/dev/nix-check.sh policy-example hlctrl-priv
#
# State (container mode): the named volume NIX_VOLUME holds /nix across runs (Docker seeds it
# from the image the first time), so the store stays warm.
# Env knobs: NIX_DIRECT, NIX_IMAGE (pinned default below), NIX_VOLUME, NIX_SYSTEM
# (default x86_64-linux, the flake's only system).
#
# Flakes only see git-tracked files: `git add` new files (or commit) first, or
# the validator checks the last committed state. Works from a git worktree: the
# main repository's .git is mounted read-only at its host path.
#
# Prerequisites: nix on PATH, or a Docker daemon.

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

case "${NIX_DIRECT:-}" in
  1) direct=1 ;;
  0) direct=0 ;;
  "") if command -v nix >/dev/null 2>&1; then direct=1; else direct=0; fi ;;
  *)
    echo "error: NIX_DIRECT must be 1, 0 or unset (got '${NIX_DIRECT}')" >&2
    exit 2
    ;;
esac

if [[ "${direct}" == 1 ]]; then
  if ! command -v nix >/dev/null 2>&1; then
    echo "error: NIX_DIRECT=1 but no nix on PATH" >&2
    exit 1
  fi
  for check in "$@"; do
    if [[ ! "${check}" =~ ^[A-Za-z0-9_-]+$ ]]; then
      echo "error: not a check name: ${check}" >&2
      exit 2
    fi
  done
  # As root (CI) the checkout may be owned by someone else, which libgit2 refuses;
  # trust it the way the container run does. A normal user's git config is untouched.
  if [[ "$(id -u)" == 0 ]] && ! git config --global --get-all safe.directory 2>/dev/null | grep -qx '\*'; then
    git config --global --add safe.directory '*'
  fi
  export NIX_CONFIG="experimental-features = nix-command flakes"
  echo ">> validating flake.nix with $(nix --version) (direct, no docker)"
  if [[ $# -eq 0 ]]; then
    echo '== nix flake check =='
    nix flake check "${ROOT}" --no-write-lock-file --print-build-logs
  else
    for check in "$@"; do
      echo "== ${check} =="
      nix build "${ROOT}#checks.${NIX_SYSTEM}.${check}" --no-write-lock-file --print-build-logs --no-link --print-out-paths
    done
  fi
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
# The VM check (k3s-node) boots one.
if [[ -e /dev/kvm ]]; then
  args+=(--device /dev/kvm)
  script="export NIX_CONFIG=\"\${NIX_CONFIG}
system-features = nixos-test benchmark big-parallel kvm\"
${script}"
fi

# In a git worktree `.git` is a pointer file into the main repository's .git
# directory; mount that directory (and the worktree) at their host paths so
# the pointer resolves.
git_common="$(git -C "${ROOT}" rev-parse --path-format=absolute --git-common-dir)"
if [[ "${git_common}" != "${ROOT}"/* ]]; then
  args+=(-v "${git_common}:${git_common}:ro" -v "${ROOT}:${ROOT}:ro")
fi

echo ">> validating flake.nix via ${NIX_IMAGE} (cache volume: ${NIX_VOLUME})"
if [[ -n "${DOCKER_HOST:-}" ]]; then
  # A remote daemon (a CI runner's dind) cannot bind-mount this checkout: copy the tracked
  # files into a created container instead and run it there.
  name="ci-hlctrl-${ci_job}-nixcheck-${ci_run}-${GITHUB_RUN_ATTEMPT:-1}"
  rargs=(
    create
    --name "${name}"
    --label ci.repo=hlctrl --label "ci.job=${ci_job}" --label "ci.run=${ci_run}"
    -e NIX_CONFIG="experimental-features = nix-command flakes"
    -v "${NIX_VOLUME}:/nix"
  )
  cid=$(docker "${rargs[@]}" "${NIX_IMAGE}" sh -c "${script}")
  trap 'docker rm -f "${cid}" >/dev/null 2>&1 || true' EXIT
  (cd "${ROOT}" && git ls-files -z | tar --null -T - --transform 's,^,repo/,' -cf -) | docker cp - "${cid}:/"
  docker start -a "${cid}"
  exit $?
fi
exec docker "${args[@]}" "${NIX_IMAGE}" sh -c "${script}"
