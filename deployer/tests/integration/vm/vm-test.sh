#!/bin/bash
# vm-test.sh - Run VM-based integration tests
#
# This script handles the VM test lifecycle:
#   1. SSH to VM_HOST to run QEMU commands
#   2. Run pytest in container (connects to VM via SSH)
#   3. Stop VM and cleanup (unless --keep-vm)
#
# Usage:
#   ./vm-test.sh [options]
#
# Options:
#   --build-only   Only build base image, don't run tests
#   --boot         Boot VM only (no tests)
#   --pytest       Run pytest only (assumes VM already running)
#   --stop         Stop VM and clean ephemeral disks
#   --shell        SSH into the running VM
#   --clean        Clean up test artifacts
#   --clean-all    Also remove base image
#   --keep-vm      Don't stop VM after tests (for manual inspection)
#
# Environment:
#   VM_HOST        Host where QEMU runs (required, e.g. charlie.local.example.org)
#   VM_USER        SSH user for VM_HOST (default: current user)
#   VM_SSH_KEY     SSH key for VM_HOST (default: ~/.ssh/id_rsa)
#
# Configuration is loaded from vm.conf (and vm.conf.local if present)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"

# Load config
source "${SCRIPT_DIR}/vm.conf"
[[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"

# VM_HOST is required - no "local" mode, always SSH to the host
if [[ -z "${VM_HOST:-}" ]]; then
    echo "ERROR: VM_HOST must be set (e.g. VM_HOST=charlie.local.example.org)"
    echo "This is the host where QEMU will run and where tests will connect."
    exit 1
fi

VM_USER="${VM_USER:-$(whoami)}"
VM_SSH_KEY="${VM_SSH_KEY:-${HOME}/.ssh/id_rsa}"

# ============================================================================
# Validate SSH key and connectivity (fail fast)
# ============================================================================

if [[ ! -f "$VM_SSH_KEY" ]]; then
    echo "ERROR: SSH key not found: $VM_SSH_KEY"
    echo "Set VM_SSH_KEY to a valid key that can connect to $VM_HOST"
    exit 1
fi

echo "==> Validating SSH connectivity to ${VM_HOST}..."
if ! ssh -i "$VM_SSH_KEY" \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=10 \
    -o BatchMode=yes \
    "${VM_USER}@${VM_HOST}" "echo ok" >/dev/null 2>&1; then
    echo "ERROR: Cannot SSH to ${VM_USER}@${VM_HOST} with key $VM_SSH_KEY"
    echo "Verify the host is reachable and the key is authorized."
    exit 1
fi
echo "==> SSH connectivity OK"

ACTION="test"
KEEP_VM=false

usage() {
    sed -n '/^# Usage:/,/^# Configuration/p' "$0" | grep '^#' | sed 's/^# \?//'
    exit 1
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --build-only) ACTION="build-only"; shift ;;
        --boot)       ACTION="boot"; shift ;;
        --pytest)     ACTION="pytest"; shift ;;
        --stop)       ACTION="stop"; shift ;;
        --shell)      ACTION="shell"; shift ;;
        --clean)      ACTION="clean"; shift ;;
        --clean-all)  ACTION="clean-all"; shift ;;
        --keep-vm)    KEEP_VM=true; shift ;;
        -h|--help)    usage ;;
        *)            echo "Unknown option: $1"; usage ;;
    esac
done

# ============================================================================
# SSH helpers
# ============================================================================

# Run command on VM host via SSH (no multiplexing - simpler and more reliable)
run_on_host() {
    ssh -i "$VM_SSH_KEY" \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        "${VM_USER}@${VM_HOST}" \
        "$@"
}

# ============================================================================
# Functions
# ============================================================================

run_make() {
    local target="$1"
    run_on_host "make -C ${SCRIPT_DIR} ${target}"
}

boot_vm() {
    echo "==> Booting VM on ${VM_HOST}..."
    run_on_host "${SCRIPT_DIR}/qemu/launch-vm.sh --background"
}

stop_vm() {
    echo "==> Stopping VM..."
    run_on_host "pkill -f 'qemu-system-x86_64.*test-node-' || true"
    run_on_host "rm -f '${VM_RUN_DIR}'/overlay-*.qcow2 '${VM_RUN_DIR}'/zfs-disk-*.qcow2 '${VM_RUN_DIR}'/btrfs-disk-*.qcow2 '${VM_RUN_DIR}'/cloud-init-*.iso || true"
}

run_pytest() {
    echo "==> Running pytest (connecting to VM at ${VM_HOST}:${VM_SSH_PORT})..."
    cd "${PROJECT_ROOT}"

    export VM_TEST_HOST="$VM_HOST"
    export VM_SSH_PORT

    # When VM_HOST is localhost, use host networking so container can reach QEMU's port forward
    if [[ "$VM_HOST" == "localhost" ]]; then
        docker compose -f docker-compose.dev.yml -f docker-compose.vm-local.yml run --rm vm-test
    else
        docker compose -f docker-compose.dev.yml run --rm vm-test
    fi
}

open_shell() {
    local ssh_key="${VM_RUN_DIR}/ssh_keys/id_rsa"

    echo "==> Opening shell to VM..."
    ssh -i "$ssh_key" \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -p "$VM_SSH_PORT" \
        "deploy@${VM_HOST}"
}

cleanup() {
    stop_vm
}

# ============================================================================
# Actions
# ============================================================================

echo "==> VM_HOST=${VM_HOST}"

case "$ACTION" in
    test)
        run_make "check-deps"
        run_make "check-base-image" || run_make "build-base"
        # NOTE: Cleanup trap disabled for now - VM stays up after tests
        # Re-enable once test stability is confirmed
        # if [[ "$KEEP_VM" == "false" ]]; then
        #     trap cleanup EXIT
        # fi
        boot_vm
        run_pytest
        echo ""
        echo "==> VM still running. Stop with: make vm-stop"
        ;;
    build-only)
        run_make "check-deps"
        run_make "build-base"
        ;;
    boot)
        run_make "check-base-image"
        boot_vm
        echo ""
        echo "VM is running. Run pytest with: make vm-pytest"
        echo "Stop VM with: make vm-stop"
        ;;
    pytest)
        run_pytest
        ;;
    stop)
        stop_vm
        ;;
    shell)
        open_shell
        ;;
    clean)
        run_make "clean"
        ;;
    clean-all)
        run_make "clean-all"
        ;;
esac

echo "==> Done"
