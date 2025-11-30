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

# SSH options for VM_HOST connections
SSH_OPTS="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"

# Run a command on VM_HOST via SSH
run_on_host() {
    ssh ${SSH_OPTS} "${VM_HOST_USER}@${VM_HOST_ADDR}" "$@"
}

# Copy scripts to VM_HOST and return the remote path
copy_scripts_to_host() {
    local remote_dir="/tmp/vm-test-$$"
    echo "==> Copying scripts to VM_HOST:${remote_dir}..."
    run_on_host "mkdir -p ${remote_dir}"
    scp ${SSH_OPTS} -r "${SCRIPT_DIR}"/* "${VM_HOST_USER}@${VM_HOST_ADDR}:${remote_dir}/" >/dev/null
    echo "${remote_dir}"
}

run_make() {
    local target="$1"
    make -C "${SCRIPT_DIR}" "$target"
}

# Run make target on VM_HOST
run_make_on_host() {
    local target="$1"
    local remote_dir="$2"
    run_on_host "make -C ${remote_dir} ${target}"
}

boot_vm() {
    local remote_dir="$1"
    echo "==> Booting VM on ${VM_HOST_ADDR}..."

    # Export config variables for remote script
    run_on_host "cd ${remote_dir} && \
        VM_IMAGE_DIR='${VM_IMAGE_DIR}' \
        VM_RUN_DIR='${VM_RUN_DIR}' \
        VM_BRIDGE='${VM_BRIDGE}' \
        VM_HOSTNAME='${VM_HOSTNAME}' \
        VM_GUEST_PORT='${VM_GUEST_PORT}' \
        VM_QEMU_MEMORY='${VM_QEMU_MEMORY}' \
        VM_QEMU_CPUS='${VM_QEMU_CPUS}' \
        VM_EXTRA_SSH_KEY='${VM_EXTRA_SSH_KEY:-}' \
        ./qemu/launch-vm.sh --background"
}

stop_vm() {
    echo "==> Stopping VM on ${VM_HOST_ADDR}..."
    run_on_host "pkill -f 'qemu-system-x86_64.*test-node-' || true"
    run_on_host "rm -f '${VM_RUN_DIR}'/overlay-*.qcow2"
    run_on_host "rm -f '${VM_RUN_DIR}'/zfs-disk-*.qcow2"
    run_on_host "rm -f '${VM_RUN_DIR}'/btrfs-disk-*.qcow2"
    run_on_host "rm -f '${VM_RUN_DIR}'/cloud-init-*.iso"
    # Clean up tap device if it exists
    run_on_host "sudo /usr/bin/ip link delete tap-vm 2>/dev/null || true"
}

cleanup_remote_scripts() {
    local remote_dir="$1"
    if [[ -n "${remote_dir:-}" ]]; then
        echo "==> Cleaning up remote scripts..."
        run_on_host "rm -rf '${remote_dir}'" 2>/dev/null || true
    fi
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

REMOTE_SCRIPT_DIR=""

cleanup_all() {
    stop_vm
    cleanup_remote_scripts "${REMOTE_SCRIPT_DIR}"
}

case "$ACTION" in
    test)
        validate_config
        REMOTE_SCRIPT_DIR="$(copy_scripts_to_host)"
        trap cleanup_all EXIT
        run_make_on_host "check-deps" "${REMOTE_SCRIPT_DIR}"
        run_make_on_host "check-base-image" "${REMOTE_SCRIPT_DIR}"
        boot_vm "${REMOTE_SCRIPT_DIR}"
        run_pytest
        ;;
    build-only)
        validate_config
        REMOTE_SCRIPT_DIR="$(copy_scripts_to_host)"
        trap 'cleanup_remote_scripts "${REMOTE_SCRIPT_DIR}"' EXIT
        run_make_on_host "check-deps" "${REMOTE_SCRIPT_DIR}"
        run_make_on_host "build-base" "${REMOTE_SCRIPT_DIR}"
        ;;
    boot)
        validate_config
        REMOTE_SCRIPT_DIR="$(copy_scripts_to_host)"
        run_make_on_host "check-base-image" "${REMOTE_SCRIPT_DIR}"
        boot_vm "${REMOTE_SCRIPT_DIR}"
        echo ""
        echo "VM is running. Run pytest with: ./vm-test.sh --pytest"
        echo "Stop VM with: ./vm-test.sh --stop"
        echo "Note: Remote scripts at ${REMOTE_SCRIPT_DIR} will remain until --stop"
        ;;
    pytest)
        run_pytest
        ;;
    stop)
        stop_vm
        ;;
    shell)
        validate_config
        REMOTE_SCRIPT_DIR="$(copy_scripts_to_host)"
        trap cleanup_all EXIT
        run_make_on_host "check-base-image" "${REMOTE_SCRIPT_DIR}"
        run_on_host "cd ${REMOTE_SCRIPT_DIR} && \
            VM_IMAGE_DIR='${VM_IMAGE_DIR}' \
            VM_RUN_DIR='${VM_RUN_DIR}' \
            VM_BRIDGE='${VM_BRIDGE}' \
            VM_HOSTNAME='${VM_HOSTNAME}' \
            VM_GUEST_PORT='${VM_GUEST_PORT}' \
            VM_QEMU_MEMORY='${VM_QEMU_MEMORY}' \
            VM_QEMU_CPUS='${VM_QEMU_CPUS}' \
            VM_EXTRA_SSH_KEY='${VM_EXTRA_SSH_KEY:-}' \
            ./qemu/launch-vm.sh --interactive"
        ;;
    clean)
        run_on_host "rm -f '${VM_RUN_DIR}'/overlay-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/zfs-disk-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/btrfs-disk-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/cloud-init-*.iso"
        run_on_host "rm -rf '${VM_RUN_DIR}'/ssh_keys"
        ;;
    clean-all)
        run_on_host "rm -f '${VM_RUN_DIR}'/overlay-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/zfs-disk-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/btrfs-disk-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/cloud-init-*.iso"
        run_on_host "rm -rf '${VM_RUN_DIR}'/ssh_keys"
        run_on_host "rm -f '${VM_IMAGE_DIR}'/*.qcow2"
        ;;
esac

echo "==> Done"
