#!/bin/bash
# provision-helper.sh - install the node helper and its fixtures in a booted test VM.
#
# Copies the static hlctrl-priv binary, the units and sshd block from packaging/, the
# suite's policy (integration/helper/policy.yaml) and the guest's own SSH public key into
# the guest, then runs integration/helper/guest-setup.sh there as root (the login user,
# VM_GUEST_USER, has passwordless sudo in the base image). After it the guest serves
# /run/hlctrl-priv.sock and accepts the test key as `hlctrl`, from this host's address only,
# with the relay as its forced command.
#
# Environment:
#   VM_GUEST_ADDR / VM_GUEST_PORT / VM_GUEST_USER   how to reach the guest (vm.conf)
#   VM_SSH_PRIVATE_KEY   the guest's private key; its public half is authorized for hlctrl
#   HLCTRL_PRIV_BIN      the static helper to install (default: build it with cargo,
#                        target x86_64-unknown-linux-musl, which must be installed)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INTEGRATION_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORKSPACE_ROOT="$(cd "${INTEGRATION_DIR}/.." && pwd)"

source "${INTEGRATION_DIR}/vm.conf"
[[ -f "${INTEGRATION_DIR}/vm.conf.local" ]] && source "${INTEGRATION_DIR}/vm.conf.local"

key="${VM_SSH_PRIVATE_KEY:?VM_SSH_PRIVATE_KEY is required}"
[[ -f "${key}" ]] || {
  echo "SSH key not found: ${key}" >&2
  exit 1
}

bin="${HLCTRL_PRIV_BIN:-}"
if [[ -z "${bin}" ]]; then
  echo "==> Building hlctrl-priv (x86_64-unknown-linux-musl)..."
  (cd "${WORKSPACE_ROOT}" && cargo build --release --locked -p hlctrl-priv --target x86_64-unknown-linux-musl)
  bin="${WORKSPACE_ROOT}/target/x86_64-unknown-linux-musl/release/hlctrl-priv"
fi
[[ -x "${bin}" ]] || {
  echo "helper binary not found or not executable: ${bin}" >&2
  exit 1
}

stage="$(mktemp -d)"
trap 'rm -rf "${stage}"' EXIT
install -m 0755 "${bin}" "${stage}/hlctrl-priv"
for f in hlctrl-priv.socket hlctrl-priv@.service hlctrl-priv.tmpfiles.conf; do
  install -m 0644 "${WORKSPACE_ROOT}/packaging/systemd/${f}" "${stage}/${f}"
done
install -m 0644 "${WORKSPACE_ROOT}/packaging/sshd/50-hlctrl.conf" "${stage}/50-hlctrl.conf"
install -m 0644 "${INTEGRATION_DIR}/helper/policy.yaml" "${stage}/policy.yaml"
install -m 0755 "${INTEGRATION_DIR}/helper/guest-setup.sh" "${stage}/guest-setup.sh"
ssh-keygen -y -f "${key}" >"${stage}/authorized_key"

ssh_opts=(-i "${key}" -p "${VM_GUEST_PORT}" -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=10)
target="${VM_GUEST_USER}@${VM_GUEST_ADDR}"
remote_dir="/tmp/hlctrl-provision"

# The key's from= range: this host's address as the guest sees it (the suites connect from
# here too).
# shellcheck disable=SC2016 # expanded by the guest's shell
source_addr="$(ssh "${ssh_opts[@]}" "${target}" 'echo "${SSH_CONNECTION%% *}"')"
[[ "${source_addr}" =~ ^[0-9A-Fa-f.:]+$ ]] || {
  echo "cannot tell the controller's address as the guest sees it: '${source_addr}'" >&2
  exit 1
}
if [[ "${source_addr}" == *:* ]]; then
  echo "${source_addr}/128" >"${stage}/allowed_sources"
else
  echo "${source_addr}/32" >"${stage}/allowed_sources"
fi

echo "==> Provisioning the helper in ${target}:${VM_GUEST_PORT}..."
# The staging dir goes over as a tar stream: no scp quoting, one round trip.
tar -C "${stage}" -cf - . |
  ssh "${ssh_opts[@]}" "${target}" "rm -rf ${remote_dir} && mkdir -m 0700 ${remote_dir} && tar -C ${remote_dir} -xf -"
ssh "${ssh_opts[@]}" "${target}" "sudo bash ${remote_dir}/guest-setup.sh ${remote_dir} && rm -rf ${remote_dir}"
echo "==> Helper provisioned"
