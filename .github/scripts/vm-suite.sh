#!/usr/bin/env bash
# Runs the VM-backed integration suites against the checked-out tree: boots a fresh test
# VM on the VM host (VM_HOST_ADDR) on the LAN bridge, installs the node helper in it, and runs
# the core (with the helper suite), mcp, compose and cli suites inside the ci-test
# container. The one definition of the VM suite: checks.yml's `vm` job (part of the slow tier `ci-slow` gates on)
# runs it on the PR merged onto master, master.yml's fallback on a merge commit nobody tested.
#
#   1. SSH to the VM host, clean a leftover run of this namespace, and start booting the
#      VM in the background (the guest does not need the binaries until the suites run)
#   2. builds the app binaries (debug hlctrl-mcp, hlctrl) and the four integration test
#      binaries, stripped to $GITHUB_WORKSPACE/integration-{core,mcp,compose,cli}
#   3. the ci-test image: when integration/ci-test-image/ differs between CI_TEST_BASE and
#      HEAD, it is built from this tree into the local daemon (master.yml pushes :latest
#      only after the change merged); otherwise :latest is pulled
#   4. waits for the boot and for SSH, provisions HLCTRL_PRIV_BIN (the static helper
#      build-priv-binary.sh staged — the exact file the release later publishes), compose
#      up, runs the suites
#   5. always: compose down, stop the VM
#
# The VM base image is the newest ${VM_BASE_IMAGE_NAME}-*.qcow2 on the VM host
# (integration/vm.conf; master.yml rebuilds it when integration/packer/ changes).
#
# Inputs (env): HLCTRL_PRIV_BIN, VM_HOST_SSH_KEY_CONTENT (the secret VM_HOST_SSH_KEY: the
#   private key itself; vm.conf's VM_HOST_SSH_KEY is an identity FILE path, so the content
#   must not travel under that name), VM_HOST_KNOWN_HOSTS (required: the VM host's known_hosts
#   lines, see vm-host-ssh.sh), VM_HOST_ADDR, VM_HOST_USER,
#   VM_IMAGE_DIR, VM_RUN_DIR, VM_BRIDGE, VM_NAMESPACE, VM_GUEST_ADDR, VM_GUEST_PORT, and
#   CI_TEST_IMAGE_REPO, and optionally VM_EXTRA_SSH_KEY, VM_DEBUG, CI_TEST_BASE. Run from the
#   repository root after a registry login and with the toolchain (musl target) installed.
set -euo pipefail
shopt -s inherit_errexit

: "${HLCTRL_PRIV_BIN:?}" "${VM_HOST_SSH_KEY_CONTENT:?the VM_HOST_SSH_KEY secret is not set}"
: "${VM_HOST_ADDR:?set the VM_HOST_ADDR repository variable to the KVM host the suite boots its VM on}"
: "${VM_HOST_KNOWN_HOSTS:?set the VM_HOST_KNOWN_HOSTS repository variable to the known_hosts lines of the KVM host (ssh-keyscan <host>, checked against the host)}"
: "${VM_NAMESPACE:?}"
# The namespace names the VM's tap device (tap-vm-<namespace>), which Linux caps at 15
# characters, so it may be at most 8. A longer one (ci-<run id>) is shortened to ci- plus its
# last five digits.
if ((${#VM_NAMESPACE} > 8)); then
  short="ci-${VM_NAMESPACE: -5}"
  # A caller-supplied guest address carries the namespace: follow it.
  prefix="hlctrl-testvm-${VM_NAMESPACE}"
  if [[ "${VM_GUEST_ADDR:-}" == "$prefix"* ]]; then
    VM_GUEST_ADDR="hlctrl-testvm-${short}${VM_GUEST_ADDR#"$prefix"}"
  fi
  VM_NAMESPACE=$short
  export VM_NAMESPACE
fi
# The guest registers as hlctrl-testvm-<namespace><suffix> on the LAN; the suffix is a secret and
# is read here, never passed on a step's env line as a whole address.
VM_GUEST_ADDR=${VM_GUEST_ADDR:-hlctrl-testvm-${VM_NAMESPACE}${VM_GUEST_SUFFIX:?VM_GUEST_SUFFIX (or VM_GUEST_ADDR) is not set}}
export VM_GUEST_ADDR
: "${CI_TEST_IMAGE_REPO:?CI_TEST_IMAGE_REPO (the ci-test image repository, ghcr.io/<owner>/<repo>/ci-test) is not set}"
workspace=${GITHUB_WORKSPACE:-$(pwd)}
export GITHUB_WORKSPACE=$workspace
ci_test_repo=$CI_TEST_IMAGE_REPO
[[ -x "$HLCTRL_PRIV_BIN" ]] || {
  echo "::error::HLCTRL_PRIV_BIN '${HLCTRL_PRIV_BIN}' is not an executable file."
  exit 1
}

# The VM host's key and its pinned host keys live in a temp dir that the EXIT trap
# removes; vm-test.sh reaches the host with exactly that key and that known_hosts
# (VM_HOST_SSH_KEY, VM_HOST_KNOWN_HOSTS_FILE). Nothing is written to ~/.ssh.
echo "::group::SSH to the VM host"
host_ssh=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/vm-host-ssh.XXXXXX")
trap 'rm -rf "$host_ssh"' EXIT
"$(dirname "${BASH_SOURCE[0]}")/vm-host-ssh.sh" "$host_ssh"
unset VM_HOST_SSH_KEY_CONTENT
export VM_HOST_SSH_KEY="${host_ssh}/id" VM_HOST_KNOWN_HOSTS_FILE="${host_ssh}/known_hosts"
echo "::endgroup::"

# A leftover of this namespace (a re-run of the same run id) goes first.
./integration/vm-test.sh --compose-down || true
./integration/vm-test.sh --stop || true

boot_pid=""
cleanup() {
  [[ -z "$boot_pid" ]] || kill "$boot_pid" 2>/dev/null || true
  echo "::group::Tear down"
  ./integration/vm-test.sh --compose-down || true
  ./integration/vm-test.sh --stop || true
  rm -rf "$host_ssh"
  echo "::endgroup::"
}
trap cleanup EXIT

keys="${workspace}/.vm_ssh_keys"
rm -rf "$keys"
mkdir -p "$keys"
ssh-keygen -q -t ed25519 -f "${keys}/id_ed25519" -N "" -C "ci-vm-test"
VM_SSH_PUBKEY=$(<"${keys}/id_ed25519.pub")
export VM_SSH_PUBKEY VM_SSH_PRIVATE_KEY="${keys}/id_ed25519" HLCTRL_PRIV_BIN

# Booting overlaps the builds above and below: its output goes to a file, shown once the
# boot is done.
boot_log="${workspace}/.vm_boot.log"
timeout 180 ./integration/vm-test.sh --boot >"$boot_log" 2>&1 &
boot_pid=$!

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
ci_test_changed=false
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
echo "::endgroup::"

echo "::group::Boot the VM"
boot_rc=0
wait "$boot_pid" || boot_rc=$?
boot_pid=""
cat "$boot_log"
[[ "$boot_rc" -eq 0 ]] || {
  echo "::error::booting the VM failed (exit ${boot_rc})"
  exit "$boot_rc"
}
timeout 180 ./integration/vm-test.sh --wait-ssh
echo "::endgroup::"

# The helper, its units and sshd block (packaging/), the suite policy and the fixtures,
# installed in the guest over the login user's sudo.
echo "::group::Provision the node helper"
timeout 600 ./integration/vm-test.sh --provision-helper
echo "::endgroup::"

echo "::group::Start the test infrastructure"
./integration/vm-test.sh --compose-up
echo "::endgroup::"

# core (with the helper suite) -> mcp -> compose -> cli, sequentially in the ci-test container.
timeout 4200 ./integration/vm-test.sh --compose-test
echo "VM suites passed."
