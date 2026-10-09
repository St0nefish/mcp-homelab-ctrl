#!/bin/bash
# vm-local-test.sh - Run VM integration tests locally against a remote QEMU host
#
# This is a convenience wrapper for local development. It:
#   1. Generates ephemeral SSH keys for VM access
#   2. Boots a fresh VM on the configured host (2-disk: vdb=ZFS, vdc=btrfs)
#   3. Waits for SSH and cloud-init to finish
#   4. Installs the node helper (hlctrl-priv), its policy and fixtures in the guest
#   5. Runs the integration suites directly via cargo (core with the helper suite,
#      mcp, compose, cli)
#   6. Stops and cleans up everything on exit
#
# Prerequisites:
#   - vm.conf.local configured for your environment
#   - SSH access to VM_HOST_ADDR as VM_HOST_USER
#   - Rust toolchain available locally, with the x86_64-unknown-linux-musl target
#     (the helper is built static and copied into the guest)
#   - A pre-built base image (base-ubuntu-zfs-ctrl-*.qcow2) on VM_HOST
#
# Usage:
#   ./vm-local-test.sh                           # Run every VM suite
#   ./vm-local-test.sh helper_                   # Run the helper suite only (name filter)
#   ./vm-local-test.sh helper_happy::helper_btrfs_snapshot   # One test by full name
#   ./vm-local-test.sh --shell                   # Boot and provision a VM, then wait
#   ./vm-local-test.sh --no-cleanup              # Keep VM running after tests
#
# The trailing argument is passed to every suite as a libtest name filter.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
KEYS_DIR="${WORKSPACE_ROOT}/.vm_ssh_keys"

# Load config (sets VM_NAMESPACE and others)
source "${SCRIPT_DIR}/vm.conf"
[[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info() { echo -e "${GREEN}==>${NC} $*"; }
warn() { echo -e "${YELLOW}==>${NC} $*"; }
error() { echo -e "${RED}==>${NC} $*" >&2; }

cleanup() {
  local exit_code=$?
  if [[ "${SKIP_CLEANUP:-}" != "1" ]]; then
    info "Cleaning up (namespace: ${VM_NAMESPACE})..."
    "${SCRIPT_DIR}/vm-test.sh" --stop 2>/dev/null || true
  fi
  exit $exit_code
}

# Parse args
TEST_PATTERN=""
SHELL_ONLY=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --shell)
      SHELL_ONLY=1
      shift
      ;;
    --no-cleanup)
      SKIP_CLEANUP=1
      shift
      ;;
    -*)
      error "Unknown option: $1"
      exit 1
      ;;
    *)
      TEST_PATTERN="$1"
      shift
      ;;
  esac
done

trap cleanup EXIT

# Step 1: Generate SSH keys if needed
info "Setting up SSH keys..."
mkdir -p "${KEYS_DIR}"
if [[ ! -f "${KEYS_DIR}/id_ed25519" ]]; then
  ssh-keygen -t ed25519 -f "${KEYS_DIR}/id_ed25519" -N "" -C "vm-local-test"
fi
chmod 600 "${KEYS_DIR}/id_ed25519"

export VM_SSH_PUBKEY="$(cat "${KEYS_DIR}/id_ed25519.pub")"
export VM_SSH_PRIVATE_KEY="${KEYS_DIR}/id_ed25519"

# Step 2: Boot VM
info "Booting VM on ${VM_HOST_ADDR}..."
"${SCRIPT_DIR}/vm-test.sh" --boot

# Step 3: Wait for SSH
"${SCRIPT_DIR}/vm-test.sh" --wait-ssh

info "VM ready at ${VM_GUEST_ADDR}:${VM_GUEST_PORT}"

# Step 4: Install the helper, its policy and the suites' fixtures
"${SCRIPT_DIR}/vm-test.sh" --provision-helper

if [[ $SHELL_ONLY -eq 1 ]]; then
  warn "Shell mode - VM is running. Press Ctrl+C to stop."
  echo ""
  echo "SSH to VM:  ssh -i ${KEYS_DIR}/id_ed25519 -p ${VM_GUEST_PORT} ${VM_GUEST_USER}@${VM_GUEST_ADDR}"
  echo ""
  while true; do sleep 3600; done
fi

# Step 5: Run the suites
info "Running the VM suites${TEST_PATTERN:+ (filter: ${TEST_PATTERN})}..."
VM_TEST_FILTER="${TEST_PATTERN}" "${SCRIPT_DIR}/vm-test.sh" --test-local
