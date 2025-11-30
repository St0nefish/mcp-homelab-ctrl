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
        run_make "check-deps"
        run_make "check-base-image" || run_make "build-base"
        trap stop_vm EXIT
        boot_vm
        run_pytest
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
