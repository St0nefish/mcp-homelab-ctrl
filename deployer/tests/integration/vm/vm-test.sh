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

# Debug logging (set VM_DEBUG=1 or VM_DEBUG=2 for verbose)
VM_DEBUG="${VM_DEBUG:-0}"

debug() {
    [[ "${VM_DEBUG}" -ge 1 ]] && echo "[DEBUG] $*" >&2 || true
}

debug2() {
    [[ "${VM_DEBUG}" -ge 2 ]] && echo "[DEBUG2] $*" >&2 || true
}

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
# LogLevel=ERROR suppresses "Warning: Permanently added" messages
SSH_OPTS="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

# Run a command on VM_HOST via SSH
run_on_host() {
    debug "run_on_host: $*"
    local output
    if output=$(ssh ${SSH_OPTS} "${VM_HOST_USER}@${VM_HOST_ADDR}" "$@" 2>&1); then
        debug2 "run_on_host output: ${output}"
        echo "${output}"
        return 0
    else
        local rc=$?
        debug "run_on_host FAILED (rc=${rc}): ${output}"
        echo "${output}"
        return ${rc}
    fi
}

# Check dependencies on VM_HOST
check_host_deps() {
    echo "==> Checking VM_HOST dependencies..."
    local errors=0

    # Check required commands
    for cmd in qemu-system-x86_64 qemu-img cloud-localds; do
        debug "Checking for ${cmd}..."
        if run_on_host "command -v ${cmd}" >/dev/null 2>&1; then
            echo "  ✓ ${cmd}"
        else
            echo "  ✗ ${cmd} not found"
            errors=$((errors + 1))
        fi
    done

    # Check /dev/kvm
    debug "Checking /dev/kvm..."
    if run_on_host "test -r /dev/kvm -a -w /dev/kvm" 2>/dev/null; then
        echo "  ✓ /dev/kvm accessible"
    else
        echo "  ✗ /dev/kvm not accessible (user needs kvm group)"
        errors=$((errors + 1))
    fi

    # Check directories
    for dir in "${VM_IMAGE_DIR}" "${VM_RUN_DIR}"; do
        debug "Checking directory ${dir}..."
        if run_on_host "test -d '${dir}' -a -w '${dir}'" 2>/dev/null; then
            echo "  ✓ ${dir}"
        else
            echo "  ✗ ${dir} not accessible"
            errors=$((errors + 1))
        fi
    done

    # Check bridge exists
    debug "Checking bridge ${VM_BRIDGE}..."
    if run_on_host "ip link show '${VM_BRIDGE}'" >/dev/null 2>&1; then
        echo "  ✓ bridge ${VM_BRIDGE}"
    else
        echo "  ✗ bridge ${VM_BRIDGE} not found"
        errors=$((errors + 1))
    fi

    if [[ ${errors} -gt 0 ]]; then
        echo ""
        echo "ERROR: ${errors} dependency check(s) failed on VM_HOST"
        return 1
    fi
    echo "  All dependencies OK"
}

# Check base image exists on VM_HOST
check_base_image() {
    echo "==> Checking base image on VM_HOST..."

    # Get latest base image path (sorted by modification time)
    # Image naming: base-ubuntu-zfs-0.1.4.qcow2 (no 'v' prefix)
    local base_image
    base_image=$(run_on_host "ls -t '${VM_IMAGE_DIR}/${VM_BASE_IMAGE_NAME}'-*.qcow2 2>/dev/null | head -1" || true)

    if [[ -z "${base_image}" ]]; then
        echo "  ✗ No base image found in ${VM_IMAGE_DIR}"
        echo "  Expected: ${VM_BASE_IMAGE_NAME}-*.qcow2"
        return 1
    fi

    echo "  ✓ Found: ${base_image}"
    # Export for use in boot_vm
    VM_BASE_IMAGE="${base_image}"
}

# Unique run ID for this session
RUN_ID=""

boot_vm() {
    echo "==> Booting VM on ${VM_HOST_ADDR}..."

    RUN_ID="$(date +%s)-$$"
    debug "RUN_ID: ${RUN_ID}"

    local overlay_disk="${VM_RUN_DIR}/overlay-${RUN_ID}.qcow2"
    local zfs_disk="${VM_RUN_DIR}/zfs-disk-${RUN_ID}.qcow2"
    local btrfs_disk="${VM_RUN_DIR}/btrfs-disk-${RUN_ID}.qcow2"
    local cloud_init_iso="${VM_RUN_DIR}/cloud-init-${RUN_ID}.iso"
    local ssh_key_dir="${VM_RUN_DIR}/ssh_keys"
    local ssh_private_key="${ssh_key_dir}/id_rsa"
    local ssh_public_key="${ssh_key_dir}/id_rsa.pub"

    debug "overlay_disk: ${overlay_disk}"
    debug "zfs_disk: ${zfs_disk}"
    debug "btrfs_disk: ${btrfs_disk}"
    debug "cloud_init_iso: ${cloud_init_iso}"

    # Generate SSH keys if needed
    echo "  Checking SSH keys..."
    run_on_host "mkdir -p '${ssh_key_dir}'"
    if ! run_on_host "test -f '${ssh_private_key}'" 2>/dev/null; then
        echo "  Generating SSH keys..."
        run_on_host "ssh-keygen -t rsa -b 2048 -f '${ssh_private_key}' -N '' -C 'vm-test@homelab-deployer'" >/dev/null
    fi

    local ssh_pubkey
    ssh_pubkey=$(run_on_host "cat '${ssh_public_key}'")
    debug "ssh_pubkey: ${ssh_pubkey}"

    # Create disks
    echo "  Creating overlay disk..."
    run_on_host "qemu-img create -f qcow2 -b '${VM_BASE_IMAGE}' -F qcow2 '${overlay_disk}'" >/dev/null

    echo "  Creating ZFS test disk (5G)..."
    run_on_host "qemu-img create -f qcow2 '${zfs_disk}' 5G" >/dev/null

    echo "  Creating btrfs test disk (5G)..."
    run_on_host "qemu-img create -f qcow2 '${btrfs_disk}' 5G" >/dev/null

    # Generate cloud-init
    echo "  Generating cloud-init ISO..."
    local extra_key="${VM_EXTRA_SSH_KEY:-}"
    run_on_host "
        CLOUD_INIT_DIR=\$(mktemp -d)
        cat > \"\${CLOUD_INIT_DIR}/meta-data\" <<METADATA
instance-id: ${VM_HOSTNAME}-${RUN_ID}
local-hostname: ${VM_HOSTNAME}
METADATA
        cat > \"\${CLOUD_INIT_DIR}/user-data\" <<USERDATA
#cloud-config
users:
  - name: deploy
    ssh_authorized_keys:
      - ${ssh_pubkey}
      - ${extra_key}
USERDATA
        cloud-localds '${cloud_init_iso}' \"\${CLOUD_INIT_DIR}/user-data\" \"\${CLOUD_INIT_DIR}/meta-data\"
        rm -rf \"\${CLOUD_INIT_DIR}\"
    "

    # Setup tap device
    echo "  Setting up tap device..."
    run_on_host "sudo /usr/bin/ip link delete tap-vm 2>/dev/null || true"
    run_on_host "sudo /usr/bin/ip tuntap add dev tap-vm mode tap user ${VM_HOST_USER}"
    run_on_host "sudo /usr/bin/ip link set tap-vm master ${VM_BRIDGE}"
    run_on_host "sudo /usr/bin/ip link set tap-vm up"

    # Boot QEMU
    echo "  Starting QEMU..."
    local qemu_log="${VM_RUN_DIR}/qemu-console.log"
    run_on_host "
        nohup qemu-system-x86_64 \
            -name '${VM_HOSTNAME}-${RUN_ID}' \
            -machine 'type=q35,accel=kvm' \
            -cpu host \
            -m '${VM_QEMU_MEMORY}' \
            -smp '${VM_QEMU_CPUS}' \
            -drive 'file=${overlay_disk},format=qcow2,if=virtio' \
            -drive 'file=${zfs_disk},format=qcow2,if=virtio' \
            -drive 'file=${btrfs_disk},format=qcow2,if=virtio' \
            -drive 'file=${cloud_init_iso},format=raw,if=virtio,readonly=on' \
            -netdev 'user,id=net0,hostfwd=tcp::${VM_GUEST_PORT}-:22' \
            -device 'virtio-net-pci,netdev=net0,mac=52:54:00:00:00:01' \
            -netdev 'tap,id=net1,ifname=tap-vm,script=no,downscript=no' \
            -device 'virtio-net-pci,netdev=net1,mac=52:54:00:00:00:02' \
            -nographic \
            -serial mon:stdio \
            > '${qemu_log}' 2>&1 &
        echo \$!
    "

    # Verify QEMU process started
    echo "  Verifying QEMU process..."
    sleep 2  # Give it a moment to start
    if ! run_on_host "pgrep -f 'qemu-system-x86_64.*${VM_HOSTNAME}'" >/dev/null 2>&1; then
        echo "  ✗ QEMU process not found - VM failed to start"
        echo "  Check ${VM_RUN_DIR}/qemu-console.log for errors"
        return 1
    fi
    echo "  ✓ QEMU process running"

    # Wait for SSH (check QEMU is still alive between attempts)
    echo "  Waiting for VM SSH (${VM_GUEST_ADDR}:${VM_GUEST_PORT})..."
    local max_attempts=30
    local attempt=0
    while [[ ${attempt} -lt ${max_attempts} ]]; do
        # First verify QEMU is still running
        if ! run_on_host "pgrep -f 'qemu-system-x86_64.*${VM_HOSTNAME}'" >/dev/null 2>&1; then
            echo "  ✗ QEMU process died unexpectedly"
            return 1
        fi

        if run_on_host "ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o LogLevel=ERROR -i '${ssh_private_key}' -p '${VM_GUEST_PORT}' deploy@localhost echo ok" >/dev/null 2>&1; then
            echo "  ✓ VM is ready"
            return 0
        fi
        attempt=$((attempt + 1))
        echo "  SSH attempt ${attempt}/${max_attempts}..."
        sleep 5
    done

    echo "  ✗ VM failed to become ready after ${max_attempts} attempts"
    return 1
}

stop_vm() {
    echo "==> Stopping VM on ${VM_HOST_ADDR}..."

    debug "Killing QEMU processes..."
    run_on_host "pkill -f 'qemu-system-x86_64.*${VM_HOSTNAME}' || true" 2>/dev/null || true

    debug "Cleaning ephemeral disks..."
    run_on_host "rm -f '${VM_RUN_DIR}'/overlay-*.qcow2" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}'/zfs-disk-*.qcow2" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}'/btrfs-disk-*.qcow2" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}'/cloud-init-*.iso" 2>/dev/null || true

    debug "Removing tap device..."
    run_on_host "sudo /usr/bin/ip link delete tap-vm 2>/dev/null || true" 2>/dev/null || true

    echo "  Done"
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
        # Full test cycle - use discrete steps in CI instead
        # This is for local development convenience only
        validate_config
        check_host_deps
        check_base_image
        boot_vm
        run_pytest
        stop_vm
        ;;
    build-only)
        echo "ERROR: build-only not supported via remote execution"
        echo "Run packer directly on VM_HOST to build base images"
        exit 1
        ;;
    boot)
        validate_config
        check_base_image
        boot_vm
        echo ""
        echo "VM is running. Run pytest with: ./vm-test.sh --pytest"
        echo "Stop VM with: ./vm-test.sh --stop"
        ;;
    pytest)
        run_pytest
        ;;
    stop)
        validate_config
        stop_vm
        ;;
    shell)
        echo "ERROR: shell not supported via remote execution"
        echo "SSH directly to VM_HOST and run ./qemu/launch-vm.sh --interactive"
        exit 1
        ;;
    clean)
        validate_config
        echo "==> Cleaning ephemeral disks on VM_HOST..."
        run_on_host "rm -f '${VM_RUN_DIR}'/overlay-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/zfs-disk-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/btrfs-disk-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/cloud-init-*.iso"
        echo "  Done"
        ;;
    clean-all)
        validate_config
        echo "==> Cleaning all VM artifacts on VM_HOST..."
        run_on_host "rm -f '${VM_RUN_DIR}'/overlay-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/zfs-disk-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/btrfs-disk-*.qcow2"
        run_on_host "rm -f '${VM_RUN_DIR}'/cloud-init-*.iso"
        run_on_host "rm -rf '${VM_RUN_DIR}'/ssh_keys"
        run_on_host "rm -f '${VM_IMAGE_DIR}'/*.qcow2"
        echo "  Done"
        ;;
esac

echo "==> Done"
