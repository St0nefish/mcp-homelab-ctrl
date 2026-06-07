#!/bin/bash
# vm-build-base.sh - Build VM base image locally or in CI
#
# This script builds a new VM base image with Packer. It works the same way
# in both CI and local environments:
#   - Copies packer files to the QEMU host via SCP
#   - Runs packer build remotely via SSH
#   - Moves the resulting image to VM_IMAGE_DIR
#
# The only difference between CI and local is where config comes from:
#   - CI: Environment variables from workflow
#   - Local: vm.conf.local file + default SSH key
#
# Prerequisites:
#   - SSH access to VM_HOST_ADDR as VM_HOST_USER
#   - Packer installed on VM_HOST_ADDR
#   - KVM available on VM_HOST_ADDR
#
# Usage:
#   ./vm-build-base.sh           # Build new base image
#   ./vm-build-base.sh --dry-run # Show what would be done

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKER_DIR="${SCRIPT_DIR}/packer"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info() { echo -e "${GREEN}==>${NC} $*"; }
warn() { echo -e "${YELLOW}==>${NC} $*"; }
error() { echo -e "${RED}==>${NC} $*" >&2; }

# Load config - works for both CI (env vars already set) and local (from file)
load_config() {
    # Source config files if they exist (local mode)
    [[ -f "${SCRIPT_DIR}/vm.conf" ]] && source "${SCRIPT_DIR}/vm.conf"
    [[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"

    # Validate required vars (set by env in CI, or by config files locally)
    local missing=()
    [[ -z "${VM_HOST_ADDR:-}" ]] && missing+=("VM_HOST_ADDR")
    [[ -z "${VM_HOST_USER:-}" ]] && missing+=("VM_HOST_USER")
    [[ -z "${VM_IMAGE_DIR:-}" ]] && missing+=("VM_IMAGE_DIR")

    if [[ ${#missing[@]} -gt 0 ]]; then
        error "Missing required config: ${missing[*]}"
        error "Set these in vm.conf.local or as environment variables"
        exit 1
    fi
}

# Calculate next version number
calculate_version() {
    info "Calculating version..."

    # Get current max version from existing images
    local current
    current=$(ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" \
        "ls -1 ${VM_IMAGE_DIR}/base-ubuntu-zfs-*.qcow2 2>/dev/null | sed 's/.*base-ubuntu-zfs-//' | sed 's/.qcow2//' | sort -V | tail -1" \
        2>/dev/null || echo "0.1.0")

    if [[ -z "$current" || "$current" == "" ]]; then
        current="0.1.0"
    fi

    # Increment patch version
    local major minor patch
    major=$(echo "$current" | cut -d. -f1)
    minor=$(echo "$current" | cut -d. -f2)
    patch=$(echo "$current" | cut -d. -f3)

    NEW_VERSION="${major}.${minor}.$((patch + 1))"
    IMAGE_NAME="base-ubuntu-zfs-${NEW_VERSION}"

    info "  Current version: ${current}"
    info "  New version: ${NEW_VERSION}"
    info "  Image name: ${IMAGE_NAME}"
}

# Build the image
build_image() {
    info "Building base image on ${VM_HOST_ADDR}..."

    # Create temp build dir on remote host
    BUILD_DIR=$(ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "mktemp -d")
    info "  Build directory: ${BUILD_DIR}"

    # Ensure cleanup on exit
    trap 'info "Cleaning up..."; ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "rm -rf ${BUILD_DIR}" 2>/dev/null || true' EXIT

    # Copy packer files
    info "  Copying packer files..."
    scp -r "${PACKER_DIR}"/* "${VM_HOST_USER}@${VM_HOST_ADDR}:${BUILD_DIR}/"

    # Run packer build
    info "  Running packer build (this takes several minutes)..."
    ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" bash -c "'
        set -euo pipefail
        cd ${BUILD_DIR}

        echo \"==> Initializing packer...\"
        packer init .

        echo \"==> Building image...\"
        packer build \
            -var output_directory=output \
            -var image_name=${IMAGE_NAME} \
            .

        echo \"==> Moving image to ${VM_IMAGE_DIR}/\"
        mv output/${IMAGE_NAME}.qcow2 ${VM_IMAGE_DIR}/

        echo \"==> Build complete!\"
        ls -lh ${VM_IMAGE_DIR}/${IMAGE_NAME}.qcow2
    '"

    info "Base image built: ${VM_IMAGE_DIR}/${IMAGE_NAME}.qcow2"
}

# Main
main() {
    local dry_run=0

    while [[ $# -gt 0 ]]; do
        case $1 in
            --dry-run) dry_run=1; shift ;;
            --help|-h)
                echo "Usage: $0 [--dry-run]"
                echo ""
                echo "Build a new VM base image with pre-pulled Docker images."
                echo ""
                echo "Options:"
                echo "  --dry-run  Show what would be done without building"
                echo ""
                echo "Configuration:"
                echo "  Set VM_HOST_ADDR, VM_HOST_USER, VM_IMAGE_DIR in:"
                echo "    - Environment variables (CI)"
                echo "    - tests/integration/vm.conf.local (local)"
                exit 0
                ;;
            *) error "Unknown option: $1"; exit 1 ;;
        esac
    done

    load_config

    info "Configuration:"
    info "  VM_HOST_ADDR: ${VM_HOST_ADDR}"
    info "  VM_HOST_USER: ${VM_HOST_USER}"
    info "  VM_IMAGE_DIR: ${VM_IMAGE_DIR}"
    echo ""

    # Test SSH connectivity
    info "Testing SSH connection..."
    if ! ssh -o ConnectTimeout=5 "${VM_HOST_USER}@${VM_HOST_ADDR}" "echo ok" >/dev/null 2>&1; then
        error "Cannot SSH to ${VM_HOST_USER}@${VM_HOST_ADDR}"
        error "Ensure SSH access is configured (uses your default SSH key)"
        exit 1
    fi
    info "  SSH connection OK"
    echo ""

    calculate_version
    echo ""

    if [[ $dry_run -eq 1 ]]; then
        warn "Dry run - would build: ${IMAGE_NAME}"
        exit 0
    fi

    build_image
}

main "$@"
