#!/bin/bash
# check-deps.sh - Validate host dependencies for VM-based testing
#
# Checks for required tools, KVM access, and directory permissions.
# Prints helpful install/fix instructions for any missing dependencies.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="$(dirname "$SCRIPT_DIR")"

# Load config
source "${VM_DIR}/vm.conf"
[[ -f "${VM_DIR}/vm.conf.local" ]] && source "${VM_DIR}/vm.conf.local"

errors=0

check_command() {
    local cmd="$1"
    local pkg="$2"
    local extra="${3:-}"

    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "ERROR: $cmd not found"
        echo "  Install: sudo apt install $pkg"
        [[ -n "$extra" ]] && echo "  $extra"
        echo
        ((errors++))
    fi
}

check_kvm() {
    if [[ ! -e /dev/kvm ]]; then
        echo "ERROR: /dev/kvm not found - KVM not available"
        echo "  KVM requires CPU virtualization support (VT-x/AMD-V)"
        echo "  Check BIOS settings or verify you're not in a VM without nested virt"
        echo
        ((errors++))
        return
    fi

    if [[ ! -r /dev/kvm ]] || [[ ! -w /dev/kvm ]]; then
        echo "ERROR: /dev/kvm not accessible - permission denied"
        echo "  Add yourself to the kvm group:"
        echo "    sudo usermod -aG kvm $USER"
        echo "  Then log out and back in (or run: newgrp kvm)"
        echo
        ((errors++))
    fi
}

check_directory() {
    local dir="$1"
    local desc="$2"

    if [[ ! -d "$dir" ]]; then
        echo "ERROR: $desc directory does not exist: $dir"
        echo "  Create it with appropriate permissions"
        echo
        ((errors++))
        return
    fi

    if [[ ! -w "$dir" ]]; then
        echo "ERROR: $desc directory not writable: $dir"
        echo "  Fix permissions: sudo chown $USER:$USER $dir"
        echo
        ((errors++))
    fi
}

echo "Checking VM test infrastructure dependencies..."
echo

# Required commands
check_command "qemu-system-x86_64" "qemu-system-x86"
check_command "qemu-img" "qemu-utils"
check_command "packer" "packer" "Or install from: https://developer.hashicorp.com/packer/install"
check_command "cloud-localds" "cloud-image-utils"

# KVM access
check_kvm

# Storage directories
check_directory "$VM_IMAGE_DIR" "Base image"
check_directory "$VM_RUN_DIR" "Ephemeral disk"

if [[ $errors -gt 0 ]]; then
    echo "Found $errors error(s). Fix the above issues and try again."
    exit 1
fi

echo "All dependencies available"
