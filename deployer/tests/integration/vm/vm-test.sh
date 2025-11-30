#!/bin/bash
# vm-test.sh - Run VM-based integration tests
#
# This script handles the VM test lifecycle:
#   1. Boot VM on host (requires KVM)
#   2. Run pytest in container (connects to VM via VM_GUEST_ADDR:VM_GUEST_PORT)
#   3. Stop VM and cleanup
#
# Usage:
#   ./vm-test.sh [options]
#
# Options:
#   --build-only   Only build base image, don't run tests
#   --boot         Boot VM only (no tests)
#   --pytest       Run pytest only (assumes VM already running)
#   --stop         Stop VM and clean ephemeral disks
#   --shell        Boot VM and open interactive shell
#   --clean        Clean up test artifacts
#   --clean-all    Also remove base image
#
# Configuration is loaded from vm.conf (and vm.conf.local if present)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"

# Load config
source "${SCRIPT_DIR}/vm.conf"
[[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"

ACTION="test"

usage() {
    sed -n '/^# Usage:/,/^[^#]/p' "$0" | grep '^#' | sed 's/^# //'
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
        -h|--help)    usage ;;
        *)            echo "Unknown option: $1"; usage ;;
    esac
done

# ============================================================================
# Validation
# ============================================================================

validate_config() {
    local errors=0

    echo "==> Validating configuration..."

    # Required for VM host access
    if [[ -z "${VM_HOST_ADDR:-}" ]]; then
        echo "  ERROR: VM_HOST_ADDR not set"
        errors=$((errors + 1))
    else
        echo "  VM_HOST_ADDR: ${VM_HOST_ADDR}"
    fi

    if [[ -z "${VM_HOST_USER:-}" ]]; then
        echo "  ERROR: VM_HOST_USER not set"
        errors=$((errors + 1))
    else
        echo "  VM_HOST_USER: ${VM_HOST_USER}"
    fi

    # Required for guest VM access
    if [[ -z "${VM_GUEST_ADDR:-}" ]]; then
        echo "  ERROR: VM_GUEST_ADDR not set"
        errors=$((errors + 1))
    else
        echo "  VM_GUEST_ADDR: ${VM_GUEST_ADDR}"
    fi

    if [[ -z "${VM_GUEST_PORT:-}" ]]; then
        echo "  ERROR: VM_GUEST_PORT not set"
        errors=$((errors + 1))
    else
        echo "  VM_GUEST_PORT: ${VM_GUEST_PORT}"
    fi

    # Required paths
    if [[ -z "${VM_IMAGE_DIR:-}" ]]; then
        echo "  ERROR: VM_IMAGE_DIR not set"
        errors=$((errors + 1))
    else
        echo "  VM_IMAGE_DIR: ${VM_IMAGE_DIR}"
    fi

    if [[ -z "${VM_RUN_DIR:-}" ]]; then
        echo "  ERROR: VM_RUN_DIR not set"
        errors=$((errors + 1))
    else
        echo "  VM_RUN_DIR: ${VM_RUN_DIR}"
    fi

    if [[ $errors -gt 0 ]]; then
        echo ""
        echo "ERROR: $errors configuration error(s) found"
        echo "Set variables via environment or vm.conf.local"
        exit 1
    fi

    echo "  Configuration OK"
    echo ""

    # Validate SSH connection to VM host
    echo "==> Testing SSH connection to VM host..."
    echo "  Target: ${VM_HOST_USER}@${VM_HOST_ADDR}"

    if ! ssh -o BatchMode=yes \
            -o ConnectTimeout=10 \
            -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null \
            "${VM_HOST_USER}@${VM_HOST_ADDR}" \
            "echo 'SSH connection OK'" 2>/dev/null; then
        echo ""
        echo "ERROR: Cannot SSH to ${VM_HOST_USER}@${VM_HOST_ADDR}"
        echo ""
        echo "Possible causes:"
        echo "  - User '${VM_HOST_USER}' does not exist on ${VM_HOST_ADDR}"
        echo "  - SSH key not authorized for ${VM_HOST_USER}"
        echo "  - sshd not running on ${VM_HOST_ADDR}"
        echo "  - Firewall blocking SSH"
        echo ""
        echo "To fix, ensure:"
        echo "  1. User '${VM_HOST_USER}' exists: sudo useradd -m ${VM_HOST_USER}"
        echo "  2. SSH key is authorized in ~${VM_HOST_USER}/.ssh/authorized_keys"
        echo "  3. sshd is running: sudo systemctl start sshd"
        exit 1
    fi
}

# ============================================================================
# Functions
# ============================================================================

run_make() {
    local target="$1"
    make -C "${SCRIPT_DIR}" "$target"
}

boot_vm() {
    echo "==> Booting VM..."
    "${SCRIPT_DIR}/qemu/launch-vm.sh" --background
}

stop_vm() {
    echo "==> Stopping VM..."
    pkill -f "qemu-system-x86_64.*test-node-" || true
    rm -f "${VM_RUN_DIR}"/overlay-*.qcow2
    rm -f "${VM_RUN_DIR}"/zfs-disk-*.qcow2
    rm -f "${VM_RUN_DIR}"/btrfs-disk-*.qcow2
    rm -f "${VM_RUN_DIR}"/cloud-init-*.iso
}

run_pytest() {
    echo "==> Running pytest in container..."
    cd "${PROJECT_ROOT}"
    export VM_GUEST_ADDR VM_GUEST_PORT VM_GUEST_USER

    # Use host networking when VM_GUEST_ADDR is localhost
    local compose_files="-f docker-compose.dev.yml"
    if [[ "${VM_GUEST_ADDR}" == "localhost" ]]; then
        compose_files="${compose_files} -f docker-compose.vm-local.yml"
        echo "    Using host networking (VM_GUEST_ADDR=localhost)"
    fi

    docker compose ${compose_files} run --rm vm-test
}

# ============================================================================
# Actions
# ============================================================================

case "$ACTION" in
    test)
        validate_config
        run_make "check-deps"
        run_make "check-base-image" || run_make "build-base"
        trap stop_vm EXIT
        boot_vm
        run_pytest
        ;;
    build-only)
        validate_config
        run_make "check-deps"
        run_make "build-base"
        ;;
    boot)
        validate_config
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
        run_make "shell"
        ;;
    clean)
        run_make "clean"
        ;;
    clean-all)
        run_make "clean-all"
        ;;
esac

echo "==> Done"
