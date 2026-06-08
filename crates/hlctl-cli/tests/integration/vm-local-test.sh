#!/bin/bash
# vm-local-test.sh - Run VM integration tests locally against a remote QEMU host
#
# This is a convenience wrapper for local development. The hlctl-compose engine
# is a Rust LIBRARY tested in-process — the Rust test binary SSHes to the VM
# and drives hlctl-compose directly. No "deployer container" is needed.
#
# The script:
#   1. Generates ephemeral SSH keys for VM access
#   2. Boots a fresh VM on the configured host
#   3. Waits for SSH to be ready
#   4. Runs Rust integration tests via cargo test (in-process, SSHes to VM)
#   5. Stops and cleans up everything
#
# Prerequisites:
#   - vm.conf.local configured for your environment
#   - SSH access to VM_HOST_ADDR as VM_HOST_USER
#
# Usage:
#   ./vm-local-test.sh              # Run all VM tests
#   ./vm-local-test.sh smoke        # Run a whole test module
#   ./vm-local-test.sh deploy::test_deploy_lifecycle   # Run a single test by full name
#   ./vm-local-test.sh --shell      # Just boot VM and get a shell
#   ./vm-local-test.sh --no-cleanup # Keep VM running after tests
#
# The trailing argument is passed verbatim to the test binary as a libtest
# name filter, so any substring (module, or fully-qualified module::test_name)
# selects the matching tests.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
KEYS_DIR="${PROJECT_ROOT}/.vm_ssh_keys"

# Export PROJECT_ROOT for potential use
export PROJECT_ROOT

# Load config (sets VM_NAMESPACE)
source "${SCRIPT_DIR}/vm.conf"
[[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"

# Export namespace
export VM_NAMESPACE

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

info() { echo -e "${GREEN}==>${NC} $*"; }
warn() { echo -e "${YELLOW}==>${NC} $*"; }
error() { echo -e "${RED}==>${NC} $*" >&2; }

cleanup() {
  local exit_code=$?
  if [[ "${SKIP_CLEANUP:-}" != "1" ]]; then
    info "Cleaning up (namespace: ${VM_NAMESPACE})..."
    # Stop VM (vm-test.sh uses same namespace from config)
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

# Ensure cleanup on exit
trap cleanup EXIT

# Step 1: Generate SSH keys if needed
info "Setting up SSH keys..."
mkdir -p "${KEYS_DIR}"
if [[ ! -f "${KEYS_DIR}/id_ed25519" ]]; then
  ssh-keygen -t ed25519 -f "${KEYS_DIR}/id_ed25519" -N "" -C "vm-local-test"
fi
chmod 600 "${KEYS_DIR}/id_ed25519"

# Export keys for vm-test.sh
export VM_SSH_PUBKEY="$(cat "${KEYS_DIR}/id_ed25519.pub")"
export VM_SSH_PRIVATE_KEY="${KEYS_DIR}/id_ed25519"

# Step 2: Boot VM
info "Booting VM on ${VM_HOST_ADDR}..."
"${SCRIPT_DIR}/vm-test.sh" --boot

# Step 3: Wait for SSH (vm-test.sh logs progress)
"${SCRIPT_DIR}/vm-test.sh" --wait-ssh

# Export VM_GUEST_* for the test binary
export VM_GUEST_ADDR
export VM_GUEST_PORT
export VM_GUEST_USER
export VM_GUEST_SSH_KEY="${KEYS_DIR}/id_ed25519"

info "VM ready at ${VM_GUEST_ADDR}:${VM_GUEST_PORT}"

# If shell only, just provide instructions and wait
if [[ $SHELL_ONLY -eq 1 ]]; then
  warn "Shell mode - VM is running. Press Ctrl+C to stop."
  echo ""
  echo "SSH to VM:  ssh -i ${KEYS_DIR}/id_ed25519 -p ${VM_GUEST_PORT} ${VM_GUEST_USER}@${VM_GUEST_ADDR}"
  echo ""
  # Wait forever until Ctrl+C
  while true; do sleep 3600; done
fi

# Step 4: Run tests
info "Running integration tests..."

cd "${PROJECT_ROOT}"

TEST_ARGS="--ignored --test-threads=1 --nocapture"
if [[ -n "${TEST_PATTERN}" ]]; then
  TEST_ARGS="${TEST_ARGS} ${TEST_PATTERN}"
fi

# shellcheck disable=SC2086
cargo test -p hlctl-cli --test integration -- ${TEST_ARGS}

info "Tests complete!"
