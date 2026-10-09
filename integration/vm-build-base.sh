#!/bin/bash
# vm-build-base.sh - Build VM base image (base-ubuntu-zfs-ctrl) locally or in CI
#
# Copies packer files to the QEMU host via SCP and runs packer build remotely.
# The resulting image is moved to VM_IMAGE_DIR on the host.
#
# The base image contains: Ubuntu 24.04 + Docker + ZFS + btrfs + pre-pulled
# test images + the 'deployer' user. It is the foundation for the 2-disk VM
# used by the VM integration tests (hlctrl-deploy suite archived; hlctrl-mcp and the helper suite).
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

load_config() {
  [[ -f "${SCRIPT_DIR}/vm.conf" ]] && source "${SCRIPT_DIR}/vm.conf"
  [[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"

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

calculate_version() {
  info "Calculating version..."

  local current
  current=$(ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" \
    "ls -1 ${VM_IMAGE_DIR}/${VM_BASE_IMAGE_NAME}-*.qcow2 2>/dev/null | sed 's/.*${VM_BASE_IMAGE_NAME}-//' | sed 's/.qcow2//' | sort -V | tail -1" \
    2>/dev/null || echo "0.1.0")

  if [[ -z "$current" ]]; then
    current="0.1.0"
  fi

  local major minor patch
  major=$(echo "$current" | cut -d. -f1)
  minor=$(echo "$current" | cut -d. -f2)
  patch=$(echo "$current" | cut -d. -f3)

  NEW_VERSION="${major}.${minor}.$((patch + 1))"
  IMAGE_NAME="${VM_BASE_IMAGE_NAME}-${NEW_VERSION}"

  info "  Current version: ${current}"
  info "  New version: ${NEW_VERSION}"
  info "  Image name: ${IMAGE_NAME}"
}

build_image() {
  info "Building base image on ${VM_HOST_ADDR}..."

  BUILD_DIR=$(ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "mktemp -d")
  info "  Build directory: ${BUILD_DIR}"

  trap 'info "Cleaning up..."; ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "rm -rf ${BUILD_DIR}" 2>/dev/null || true' EXIT

  info "  Copying packer files..."
  scp -r "${PACKER_DIR}"/* "${VM_HOST_USER}@${VM_HOST_ADDR}:${BUILD_DIR}/"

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

        # Additive only: never replace an image already in the shared dir.
        if [ -e ${VM_IMAGE_DIR}/${IMAGE_NAME}.qcow2 ]; then echo \"refusing to overwrite ${VM_IMAGE_DIR}/${IMAGE_NAME}.qcow2\" >&2; exit 1; fi
        echo \"==> Moving image to ${VM_IMAGE_DIR}/\"
        mv -n output/${IMAGE_NAME}.qcow2 ${VM_IMAGE_DIR}/

        echo \"==> Build complete!\"
        ls -lh ${VM_IMAGE_DIR}/${IMAGE_NAME}.qcow2
    '"

  info "Base image built: ${VM_IMAGE_DIR}/${IMAGE_NAME}.qcow2"
}

main() {
  local dry_run=0

  while [[ $# -gt 0 ]]; do
    case $1 in
      --dry-run)
        dry_run=1
        shift
        ;;
      --help | -h)
        echo "Usage: $0 [--dry-run]"
        echo ""
        echo "Build a new VM base image (base-ubuntu-zfs-ctrl) with Docker, ZFS, btrfs."
        echo ""
        echo "Options:"
        echo "  --dry-run  Show what would be done without building"
        echo ""
        echo "Configuration:"
        echo "  Set VM_HOST_ADDR, VM_HOST_USER, VM_IMAGE_DIR in:"
        echo "    - Environment variables (CI)"
        echo "    - integration/vm.conf.local (local)"
        exit 0
        ;;
      *)
        error "Unknown option: $1"
        exit 1
        ;;
    esac
  done

  load_config

  info "Configuration:"
  info "  VM_HOST_ADDR: ${VM_HOST_ADDR}"
  info "  VM_HOST_USER: ${VM_HOST_USER}"
  info "  VM_IMAGE_DIR: ${VM_IMAGE_DIR}"
  echo ""

  info "Testing SSH connection..."
  if ! ssh -o ConnectTimeout=5 "${VM_HOST_USER}@${VM_HOST_ADDR}" "echo ok" >/dev/null 2>&1; then
    error "Cannot SSH to ${VM_HOST_USER}@${VM_HOST_ADDR}"
    error "Ensure SSH access is configured"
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
