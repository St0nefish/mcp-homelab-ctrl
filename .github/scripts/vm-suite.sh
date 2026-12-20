#!/usr/bin/env bash
# Runs the VM-backed integration suites against the checked-out tree: boots a fresh test
# VM on the VM host (VM_HOST_ADDR) on the LAN bridge, installs the node helper in it, and runs
# the core (with the helper suite), mcp, compose and cli suites inside the ci-test
# container. The one definition of the VM suite: checks.yml's `vm` job (part of the slow tier
# `ci-slow` gates on) runs it on the PR merged onto master, master.yml's fallback on a merge
# commit nobody tested.
#
# The VM host's SSH key is the one secret here that reaches beyond the run, and the tree
# under test may be a PR's. So the suite runs in phases, and only `boot` and `stop` hold the
# key:
#
#   boot   (host key) SSH material for the VM host in a temp dir removed on exit; the
#          guest's throwaway key pair (.vm_ssh_keys in the workspace); a leftover VM of this
#          namespace stopped; the VM booted on the host. checks.yml runs it before any code
#          of the tree under test has run in the job, from master's checkout (VM_TOOLING).
#   build  (no secret) the app binaries (debug hlctrl-mcp, hlctrl) and the four integration
#          test binaries, stripped to $GITHUB_WORKSPACE/integration-{core,mcp,compose,cli};
#          the ci-test image: when integration/ci-test-image/ differs between CI_TEST_BASE
#          and HEAD, built from this tree into the local daemon (master.yml pushes :latest
#          only after the change merged), otherwise :latest is pulled. Sets CI_TEST_IMAGE
#          (in GITHUB_ENV when set).
#   test   (no host key) the tree's own integration/vm-test.sh: wait for the guest's SSH,
#          provision HLCTRL_PRIV_BIN (the static helper build-priv-binary.sh staged, the
#          exact file the release later publishes), compose up, run the suites; always
#          compose down.
#   stop   (host key) stop the VM and remove its disks on the host. checks.yml runs it in
#          its own job (`vm-stop`), which runs no code of the tree under test.
#
# With no phase it runs all four in order (local use, and an older checks.yml).
#
# The VM base image is the newest ${VM_BASE_IMAGE_NAME}-*.qcow2 on the VM host
# (integration/vm.conf; master.yml rebuilds it when integration/packer/ changes).
#
# Logs: the VM host's values are secrets, masked where they appear verbatim. What is derived
# from them is masked here too (::add-mask::): the guest's address and every address the VM
# host and the guest resolve to. VM_DEBUG is forced to 0 in `boot` and `stop` (it prints
# addresses and routes).
#
# Inputs (env):
#   VM_NAMESPACE (all), VM_GUEST_SUFFIX or VM_GUEST_ADDR (boot, test, stop), VM_RUN_ID
#     (optional: the VM's disks are named by it, so a `stop` in another job finds them)
#   boot, stop: VM_HOST_SSH_KEY_CONTENT (the secret VM_HOST_SSH_KEY: the private key itself;
#     vm.conf's VM_HOST_SSH_KEY is an identity FILE path, so the content must not travel
#     under that name), VM_HOST_KNOWN_HOSTS (required: the VM host's known_hosts lines, see
#     vm-host-ssh.sh), VM_HOST_ADDR, VM_HOST_USER, VM_IMAGE_DIR, VM_RUN_DIR, VM_BRIDGE,
#     optionally VM_EXTRA_SSH_KEY and VM_TOOLING (the checkout whose integration/vm-test.sh
#     drives the host; default: this script's own checkout)
#   build: CI_TEST_IMAGE_REPO, optionally CI_TEST_BASE
#   test: HLCTRL_PRIV_BIN, CI_TEST_IMAGE, VM_GUEST_PORT, optionally VM_DEBUG
# Run from the root of the tree under test, after a registry login and with the toolchain
# (musl target) installed.
set -euo pipefail
shopt -s inherit_errexit

phase=${1:-all}
workspace=${GITHUB_WORKSPACE:-$(pwd)}
export GITHUB_WORKSPACE=$workspace
self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tooling=${VM_TOOLING:-$(cd "${self_dir}/../.." && pwd)}
keys="${workspace}/.vm_ssh_keys"

# ::add-mask:: for a value and every address it resolves to (GitHub Actions only).
mask_host() {
  [[ "${GITHUB_ACTIONS:-}" == true && -n "${1:-}" ]] || return 0
  local addr
  echo "::add-mask::$1"
  while read -r addr; do
    [[ -n "$addr" ]] && echo "::add-mask::${addr}"
  done < <(getent ahosts "$1" 2>/dev/null | awk '{print $1}' | sort -u || true)
}

# The namespace names the VM's tap device (tap-vm-<namespace>), which Linux caps at 15
# characters, so it may be at most 8. A longer one (ci-<run id>) is shortened to ci- plus its
# last five digits. The guest registers as hlctrl-testvm-<namespace><suffix> on the LAN; the
# suffix is a secret and is read here, never passed on a step's env line as a whole address.
names() {
  : "${VM_NAMESPACE:?}"
  if ((${#VM_NAMESPACE} > 8)); then
    local short="ci-${VM_NAMESPACE: -5}" prefix="hlctrl-testvm-${VM_NAMESPACE}"
    # A caller-supplied guest address carries the namespace: follow it.
    if [[ "${VM_GUEST_ADDR:-}" == "$prefix"* ]]; then
      VM_GUEST_ADDR="hlctrl-testvm-${short}${VM_GUEST_ADDR#"$prefix"}"
    fi
    VM_NAMESPACE=$short
  fi
  VM_GUEST_ADDR=${VM_GUEST_ADDR:-hlctrl-testvm-${VM_NAMESPACE}${VM_GUEST_SUFFIX:?VM_GUEST_SUFFIX (or VM_GUEST_ADDR) is not set}}
  export VM_NAMESPACE VM_GUEST_ADDR
  mask_host "$VM_GUEST_ADDR"
}

# The VM host's key and its pinned host keys live in a temp dir that the caller's EXIT trap
# removes; vm-test.sh reaches the host with exactly that key, that known_hosts and that
# ssh_config (VM_HOST_SSH_KEY, VM_HOST_KNOWN_HOSTS_FILE, VM_HOST_SSH_CONFIG). Nothing is
# written to ~/.ssh and nothing from it is read. PATH holds only the system's directories,
# so no program a build put in a user directory (~/.cargo/bin) runs with the key.
host_ssh_dir=""
host_ssh() {
  : "${VM_HOST_SSH_KEY_CONTENT:?the VM_HOST_SSH_KEY secret is not set}"
  : "${VM_HOST_ADDR:?set the VM_HOST_ADDR secret to the KVM host the suite boots its VM on}"
  : "${VM_HOST_KNOWN_HOSTS:?set the VM_HOST_KNOWN_HOSTS secret to the known_hosts lines of the KVM host (ssh-keyscan <host>, checked against the host)}"
  export PATH=/usr/bin:/bin:/usr/sbin:/sbin VM_DEBUG=0
  mask_host "$VM_HOST_ADDR"
  echo "::group::SSH to the VM host"
  host_ssh_dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/vm-host-ssh.XXXXXX")
  "${tooling}/.github/scripts/vm-host-ssh.sh" "$host_ssh_dir"
  unset VM_HOST_SSH_KEY_CONTENT
  export VM_HOST_SSH_KEY="${host_ssh_dir}/id" VM_HOST_KNOWN_HOSTS_FILE="${host_ssh_dir}/known_hosts" \
    VM_HOST_SSH_CONFIG="${host_ssh_dir}/config"
  echo "::endgroup::"
}
drop_host_ssh() {
  [[ -z "$host_ssh_dir" ]] || rm -rf "$host_ssh_dir"
}

phase_boot() {
  names
  trap drop_host_ssh EXIT
  host_ssh
  vm_test="${tooling}/integration/vm-test.sh"

  # A leftover of this namespace (a re-run of the same run id) goes first.
  "$vm_test" --stop || true

  rm -rf "$keys"
  mkdir -p "$keys"
  ssh-keygen -q -t ed25519 -f "${keys}/id_ed25519" -N "" -C "ci-vm-test"
  VM_SSH_PUBKEY=$(<"${keys}/id_ed25519.pub")
  export VM_SSH_PUBKEY

  echo "::group::Boot the VM"
  timeout 180 "$vm_test" --boot
  echo "::endgroup::"
}

phase_stop() {
  names
  trap drop_host_ssh EXIT
  host_ssh
  echo "::group::Stop the VM"
  "${tooling}/integration/vm-test.sh" --stop || true
  echo "::endgroup::"
}

phase_build() {
  : "${CI_TEST_IMAGE_REPO:?CI_TEST_IMAGE_REPO (the ci-test image repository, ghcr.io/<owner>/<repo>/ci-test) is not set}"
  local ci_test_repo=$CI_TEST_IMAGE_REPO crate bin ci_test_changed=false

  echo "::group::Build the test and app binaries"
  cargo build --locked -p hlctrl-mcp -p hlctrl-cli
  # cargo emits JSON on stdout and progress on stderr; only the JSON reaches jq.
  for crate in core mcp compose cli; do
    bin=$(cargo test --locked -p "hlctrl-${crate}" --test integration --no-run --message-format=json |
      jq -r --arg p "hlctrl-${crate}" 'select(.reason == "compiler-artifact" and (.target.kind[]? == "test") and (.target.name == "integration") and (.package_id | contains($p))) | .executable // empty' |
      tail -n 1)
    if [[ -z "$bin" ]]; then
      echo "::error::the hlctrl-${crate} integration test binary was not found"
      exit 1
    fi
    strip "$bin" -o "${workspace}/integration-${crate}"
    chmod +x "${workspace}/integration-${crate}"
    ls -lh "${workspace}/integration-${crate}"
  done
  echo "::endgroup::"

  # Builds the ci-test image into the local daemon. The registry layer cache may not exist
  # yet (nothing has pushed one), and a missing cache ref fails the build: retry without it.
  build_ci_test_image() {
    docker buildx build --load --tag "$1" \
      --cache-from "type=registry,ref=${ci_test_repo}:buildcache" \
      --file integration/ci-test-image/Dockerfile . ||
      docker buildx build --load --tag "$1" \
        --file integration/ci-test-image/Dockerfile .
  }

  echo "::group::The ci-test image"
  if [[ -n "${CI_TEST_BASE:-}" ]] &&
    ! git diff --quiet "${CI_TEST_BASE}" HEAD -- integration/ci-test-image/; then
    ci_test_changed=true
  fi
  if [[ "$ci_test_changed" == true ]]; then
    CI_TEST_IMAGE="${ci_test_repo}:tree-$(git rev-parse 'HEAD^{tree}')"
    echo "integration/ci-test-image/ changed since ${CI_TEST_BASE}: building ${CI_TEST_IMAGE} locally"
    build_ci_test_image "$CI_TEST_IMAGE"
  else
    CI_TEST_IMAGE="${ci_test_repo}:latest"
    if ! docker pull --quiet "$CI_TEST_IMAGE"; then
      # No :latest yet (master.yml `build-ci-test-image` has not pushed one): build it here.
      CI_TEST_IMAGE="${ci_test_repo}:tree-$(git rev-parse 'HEAD^{tree}')"
      echo "no ${ci_test_repo}:latest to pull: building ${CI_TEST_IMAGE} locally"
      build_ci_test_image "$CI_TEST_IMAGE"
    fi
  fi
  export CI_TEST_IMAGE
  if [[ -n "${GITHUB_ENV:-}" ]]; then echo "CI_TEST_IMAGE=${CI_TEST_IMAGE}" >>"$GITHUB_ENV"; fi
  if [[ -n "${CI_TEST_IMAGE_OUT:-}" ]]; then echo "$CI_TEST_IMAGE" >"$CI_TEST_IMAGE_OUT"; fi
  echo "::endgroup::"
}

phase_test() {
  names
  : "${HLCTRL_PRIV_BIN:?}" "${CI_TEST_IMAGE:?CI_TEST_IMAGE is not set (the build phase sets it)}"
  [[ -x "$HLCTRL_PRIV_BIN" ]] || {
    echo "::error::HLCTRL_PRIV_BIN '${HLCTRL_PRIV_BIN}' is not an executable file."
    exit 1
  }
  [[ -f "${keys}/id_ed25519" ]] || {
    echo "::error::no guest key at ${keys}/id_ed25519 (the boot phase makes it)"
    exit 1
  }
  export VM_SSH_PUBKEY VM_SSH_PRIVATE_KEY="${keys}/id_ed25519" HLCTRL_PRIV_BIN CI_TEST_IMAGE
  VM_SSH_PUBKEY=$(<"${keys}/id_ed25519.pub")
  # The tree's own driver: the guest steps are part of the suite under test.
  vm_test="${workspace}/integration/vm-test.sh"
  trap '"$vm_test" --compose-down || true' EXIT

  echo "::group::Wait for the VM"
  timeout 180 "$vm_test" --wait-ssh
  mask_host "$VM_GUEST_ADDR"
  echo "::endgroup::"

  # The helper, its units and sshd block (packaging/), the suite policy and the fixtures,
  # installed in the guest over the login user's sudo.
  echo "::group::Provision the node helper"
  timeout 600 "$vm_test" --provision-helper
  echo "::endgroup::"

  echo "::group::Start the test infrastructure"
  "$vm_test" --compose-down || true
  "$vm_test" --compose-up
  echo "::endgroup::"

  # core (with the helper suite) -> mcp -> compose -> cli, sequentially in the ci-test container.
  timeout 4200 "$vm_test" --compose-test
  echo "VM suites passed."
}

case "$phase" in
  boot) phase_boot ;;
  build) phase_build ;;
  test) phase_test ;;
  stop) phase_stop ;;
  all)
    # Each phase in its own process (its own errexit and traps); stop always runs.
    rc=0
    CI_TEST_IMAGE_OUT=$(mktemp)
    export CI_TEST_IMAGE_OUT
    bash "${BASH_SOURCE[0]}" boot || rc=$?
    if ((rc == 0)); then bash "${BASH_SOURCE[0]}" build || rc=$?; fi
    if ((rc == 0)); then
      CI_TEST_IMAGE=$(<"$CI_TEST_IMAGE_OUT") bash "${BASH_SOURCE[0]}" test || rc=$?
    fi
    bash "${BASH_SOURCE[0]}" stop || true
    rm -f "$CI_TEST_IMAGE_OUT"
    exit "$rc"
    ;;
  *)
    echo "usage: vm-suite.sh [boot|build|test|stop]" >&2
    exit 1
    ;;
esac
