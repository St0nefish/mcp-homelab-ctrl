#!/bin/bash
# vm-test-remote.sh - Run VM-based integration tests on a remote host
#
# This script handles the full remote execution flow:
#   1. Rsync VM test infrastructure to remote host
#   2. Build base image if needed (Packer)
#   3. Run tests (QEMU + pytest)
#   4. Return results
#
# Usage:
#   ./vm-test-remote.sh [options]
#
# Options:
#   --host HOST          Remote host (overrides VM_HOST from config)
#   --user USER          SSH user (overrides VM_USER from config)
#   --key PATH           SSH private key (overrides VM_SSH_KEY from config)
#   --remote-path PATH   Path on remote host (overrides VM_REMOTE_PATH)
#   --build-only         Only build base image, don't run tests
#   --test-only          Only run tests, assume image exists
#   --shell              Boot VM and open interactive shell
#   --clean              Clean up remote test artifacts
#   --clean-all          Also remove base image
#
# Configuration is loaded from vm.conf (and vm.conf.local if present)
# CLI options override config values

set -euo pipefail

# Script directory (where vm/ configs live)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Load config
source "${SCRIPT_DIR}/vm.conf"
[[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"

ACTION="test"  # test, build-only, test-only, shell, clean, clean-all

usage() {
    sed -n '/^# Usage:/,/^[^#]/p' "$0" | grep '^#' | sed 's/^# //'
    exit 1
}

# Parse arguments (override config values)
while [[ $# -gt 0 ]]; do
    case $1 in
        --host)
            VM_HOST="$2"
            shift 2
            ;;
        --user)
            VM_USER="$2"
            shift 2
            ;;
        --key)
            VM_SSH_KEY="$2"
            shift 2
            ;;
        --remote-path)
            VM_REMOTE_PATH="$2"
            shift 2
            ;;
        --build-only)
            ACTION="build-only"
            shift
            ;;
        --test-only)
            ACTION="test-only"
            shift
            ;;
        --shell)
            ACTION="shell"
            shift
            ;;
        --clean)
            ACTION="clean"
            shift
            ;;
        --clean-all)
            ACTION="clean-all"
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Unknown option: $1"
            usage
            ;;
    esac
done

# Validate required config
if [[ "$VM_HOST" == "localhost" ]]; then
    echo "Error: VM_HOST is 'localhost' - set in vm.conf.local or use --host"
    exit 1
fi

if [[ -z "$VM_SSH_KEY" ]]; then
    echo "Error: VM_SSH_KEY not set - set in vm.conf.local or use --key"
    exit 1
fi

if [[ ! -f "$VM_SSH_KEY" ]]; then
    echo "Error: SSH key not found: $VM_SSH_KEY"
    exit 1
fi

# SSH options
SSH_OPTS=(
    -i "$VM_SSH_KEY"
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o BatchMode=yes
    -o ConnectTimeout=10
)

ssh_cmd() {
    ssh "${SSH_OPTS[@]}" "${VM_USER}@${VM_HOST}" "$@"
}

rsync_cmd() {
    rsync -avz --delete \
        -e "ssh ${SSH_OPTS[*]}" \
        "$@"
}

# ============================================================================
# Main functions
# ============================================================================

sync_files() {
    echo "==> Syncing VM test infrastructure to ${VM_HOST}:${VM_REMOTE_PATH}..."

    # Create remote directory
    ssh_cmd "mkdir -p ${VM_REMOTE_PATH}"

    # Sync packer configs, cloud-init, qemu scripts, Makefile, and config
    rsync_cmd \
        "${SCRIPT_DIR}/packer" \
        "${SCRIPT_DIR}/cloud-init" \
        "${SCRIPT_DIR}/qemu" \
        "${SCRIPT_DIR}/Makefile" \
        "${SCRIPT_DIR}/vm.conf" \
        "${VM_USER}@${VM_HOST}:${VM_REMOTE_PATH}/"

    # Also sync local config if it exists
    if [[ -f "${SCRIPT_DIR}/vm.conf.local" ]]; then
        rsync_cmd \
            "${SCRIPT_DIR}/vm.conf.local" \
            "${VM_USER}@${VM_HOST}:${VM_REMOTE_PATH}/"
    fi

    echo "==> Sync complete"
}

run_remote_make() {
    local target="$1"
    echo "==> Running 'make ${target}' on ${VM_HOST}..."
    ssh_cmd "cd ${VM_REMOTE_PATH} && make ${target}"
}

# ============================================================================
# Actions
# ============================================================================

case "$ACTION" in
    test)
        sync_files
        run_remote_make "build-base"
        run_remote_make "test"
        ;;
    build-only)
        sync_files
        run_remote_make "build-base"
        ;;
    test-only)
        sync_files
        run_remote_make "test"
        ;;
    shell)
        sync_files
        run_remote_make "shell"
        ;;
    clean)
        ssh_cmd "cd ${VM_REMOTE_PATH} && make clean" || true
        ;;
    clean-all)
        ssh_cmd "cd ${VM_REMOTE_PATH} && make clean-all" || true
        ;;
esac

echo "==> Done"
