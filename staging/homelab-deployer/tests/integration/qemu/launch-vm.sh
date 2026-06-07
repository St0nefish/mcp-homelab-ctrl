#!/bin/bash
# launch-vm.sh - Boot a test VM with QEMU
#
# This script:
#   1. Creates an overlay disk (copy-on-write) from the base image
#   2. Creates fresh sparse disks for ZFS and btrfs testing
#   3. Generates cloud-init ISO with SSH keys
#   4. Boots the VM with QEMU
#   5. Waits for SSH to be ready
#
# Usage:
#   ./launch-vm.sh [options]
#
# Options:
#   --interactive    Drop into SSH shell after boot (for debugging)
#   --background     Start VM in background, print SSH command
#
# Configuration is loaded from vm.conf (and vm.conf.local if present)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VM_DIR="$(dirname "$SCRIPT_DIR")"

# Load config
source "${VM_DIR}/vm.conf"
[[ -f "${VM_DIR}/vm.conf.local" ]] && source "${VM_DIR}/vm.conf.local"

# Calculate base image path from version.sh
VM_BASE_IMAGE="$("${VM_DIR}/scripts/version.sh" --latest-image)"

# Validate required config
for var in VM_IMAGE_DIR VM_RUN_DIR VM_BASE_IMAGE VM_QEMU_MEMORY VM_QEMU_CPUS VM_GUEST_PORT VM_BRIDGE VM_HOSTNAME; do
  if [[ -z "${!var:-}" ]]; then
    echo "Error: $var not set in vm.conf"
    exit 1
  fi
done

# Runtime settings
MODE="foreground"

# Disk sizes
ZFS_DISK_SIZE="5G"
BTRFS_DISK_SIZE="5G"

# Parse arguments
while [[ $# -gt 0 ]]; do
  case $1 in
    --interactive)
      MODE="interactive"
      shift
      ;;
    --background)
      MODE="background"
      shift
      ;;
    *)
      echo "Unknown option: $1"
      exit 1
      ;;
  esac
done

# Generate unique ID for this run
RUN_ID="$(date +%s)-$$"

# Paths for ephemeral disks (in fast transient storage)
OVERLAY_DISK="${VM_RUN_DIR}/overlay-${RUN_ID}.qcow2"
ZFS_DISK="${VM_RUN_DIR}/zfs-disk-${RUN_ID}.qcow2"
BTRFS_DISK="${VM_RUN_DIR}/btrfs-disk-${RUN_ID}.qcow2"
CLOUD_INIT_ISO="${VM_RUN_DIR}/cloud-init-${RUN_ID}.iso"
SSH_KEY_DIR="${VM_RUN_DIR}/ssh_keys"
PID_FILE="${VM_RUN_DIR}/vm-${RUN_ID}.pid"

# tap device name — namespaced to match vm-test.sh semantics and avoid
# collisions with concurrent runs (#157 R6#6).
# VM_NAMESPACE is loaded from vm.conf (and vm.conf.local); defaults to "local".
VM_NAMESPACE="${VM_NAMESPACE:-local}"
TAP_DEV="tap-vm-${VM_NAMESPACE}"

# ============================================================================
# Setup
# ============================================================================

cleanup() {
  echo "==> Cleaning up ephemeral disks..."
  rm -f "$OVERLAY_DISK" "$ZFS_DISK" "$BTRFS_DISK" "$CLOUD_INIT_ISO"
  rm -f "$PID_FILE"
  # Clean up tap device
  if ip link show "$TAP_DEV" &>/dev/null; then
    echo "==> Removing tap device..."
    sudo ip link delete "$TAP_DEV"
  fi
  # Keep SSH keys for potential debugging
}

# Only cleanup on exit if not in background mode
if [[ "$MODE" != "background" ]]; then
  trap cleanup EXIT
fi

# Validate base image exists
if [[ ! -f "$VM_BASE_IMAGE" ]]; then
  echo "Error: Base image not found: $VM_BASE_IMAGE"
  echo "Run 'make build-base' first"
  exit 1
fi

mkdir -p "$VM_RUN_DIR"

# ============================================================================
# Generate SSH keys if needed
# ============================================================================

mkdir -p "$SSH_KEY_DIR"
SSH_PRIVATE_KEY="${SSH_KEY_DIR}/id_rsa"
SSH_PUBLIC_KEY="${SSH_KEY_DIR}/id_rsa.pub"

if [[ ! -f "$SSH_PRIVATE_KEY" ]]; then
  echo "==> Generating SSH keys..."
  ssh-keygen -t rsa -b 2048 -f "$SSH_PRIVATE_KEY" -N "" -C "vm-test@homelab-deployer"
fi

SSH_PUBKEY_CONTENT="$(cat "$SSH_PUBLIC_KEY")"

# ============================================================================
# Create disks
# ============================================================================

echo "==> Creating overlay disk (backed by base image)..."
qemu-img create -f qcow2 -b "$VM_BASE_IMAGE" -F qcow2 "$OVERLAY_DISK"

echo "==> Creating sparse ZFS test disk (${ZFS_DISK_SIZE})..."
qemu-img create -f qcow2 "$ZFS_DISK" "$ZFS_DISK_SIZE"

echo "==> Creating sparse btrfs test disk (${BTRFS_DISK_SIZE})..."
qemu-img create -f qcow2 "$BTRFS_DISK" "$BTRFS_DISK_SIZE"

# ============================================================================
# Generate cloud-init ISO
# ============================================================================

echo "==> Generating cloud-init ISO..."
CLOUD_INIT_DIR=$(mktemp -d)

# meta-data
cat >"${CLOUD_INIT_DIR}/meta-data" <<EOF
instance-id: ${VM_HOSTNAME}-${RUN_ID}
local-hostname: ${VM_HOSTNAME}
EOF

# Get extra SSH key (single key, optional)
EXTRA_SSH_KEY="${VM_EXTRA_SSH_KEY:-}"

# user-data (simple substitution)
sed -e "s|{{ ssh_public_key }}|${SSH_PUBKEY_CONTENT}|g" \
  -e "s|{{ extra_ssh_key }}|${EXTRA_SSH_KEY}|g" \
  "${VM_DIR}/cloud-init/user-data.yaml.j2" >"${CLOUD_INIT_DIR}/user-data"

# Generate ISO
cloud-localds "$CLOUD_INIT_ISO" "${CLOUD_INIT_DIR}/user-data" "${CLOUD_INIT_DIR}/meta-data"
rm -rf "$CLOUD_INIT_DIR"

# ============================================================================
# Setup tap device on bridge for external network access
# ============================================================================

echo "==> Creating tap device on bridge ${VM_BRIDGE}..."

# Clean up any existing tap device
if ip link show "$TAP_DEV" &>/dev/null; then
  sudo ip link delete "$TAP_DEV"
fi

# Create tap device and attach to bridge
sudo ip tuntap add dev "$TAP_DEV" mode tap user "$(whoami)"
sudo ip link set "$TAP_DEV" master "$VM_BRIDGE"
sudo ip link set "$TAP_DEV" up

echo "==> tap device ready: $TAP_DEV (on bridge: $VM_BRIDGE)"

# ============================================================================
# Boot VM
# ============================================================================

QEMU_ARGS=(
  -name "${VM_HOSTNAME}-${RUN_ID}"
  -machine "type=q35,accel=kvm"
  -cpu host
  -m "$VM_QEMU_MEMORY"
  -smp "$VM_QEMU_CPUS"

  # Root disk (overlay backed by base image)
  -drive "file=${OVERLAY_DISK},format=qcow2,if=virtio"

  # ZFS test disk
  -drive "file=${ZFS_DISK},format=qcow2,if=virtio"

  # btrfs test disk
  -drive "file=${BTRFS_DISK},format=qcow2,if=virtio"

  # cloud-init config
  -drive "file=${CLOUD_INIT_ISO},format=raw,if=virtio,readonly=on"

  # Network 1: user mode with SSH port forward (reliable, for localhost/CI access)
  # VM_QEMU_FWD_PORT is for the host port forward, defaults to VM_GUEST_PORT for backward compat.
  # Bind to 0.0.0.0 (empty host addr would bind 127.0.0.1) so the forward is
  # reachable from bridge-networked CI containers via the QEMU host's address.
  -netdev "user,id=net0,hostfwd=tcp:0.0.0.0:${VM_QEMU_FWD_PORT:-${VM_GUEST_PORT}}-:22"
  -device "virtio-net-pci,netdev=net0,mac=52:54:00:00:00:01"

  # Network 2: tap on bridge for external LAN access (depends on external DHCP)
  -netdev "tap,id=net1,ifname=${TAP_DEV},script=no,downscript=no"
  -device "virtio-net-pci,netdev=net1,mac=52:54:00:00:00:02"

  # No graphics
  -nographic
  -serial mon:stdio
)

echo "==> Booting VM..."
echo "    SSH (localhost):  ssh -i ${SSH_PRIVATE_KEY} -p ${VM_GUEST_PORT} deploy@localhost"
echo "    SSH (network):    ssh -i ${SSH_PRIVATE_KEY} deploy@${VM_HOSTNAME}.local.example.org"

case "$MODE" in
  foreground)
    qemu-system-x86_64 "${QEMU_ARGS[@]}"
    ;;
  background)
    # Redirect QEMU output to log file so SSH can return
    QEMU_LOG="${VM_RUN_DIR}/qemu-console.log"
    qemu-system-x86_64 "${QEMU_ARGS[@]}" >"$QEMU_LOG" 2>&1 &
    echo $! >"$PID_FILE"
    echo "==> VM started in background (PID: $(cat "$PID_FILE"))"
    echo "==> Waiting for SSH on localhost:${VM_GUEST_PORT}..."
    "${SCRIPT_DIR}/wait-for-ssh.sh" --port "$VM_GUEST_PORT" --key "$SSH_PRIVATE_KEY"
    echo ""
    echo "VM is ready. Connect with:"
    echo "  ssh -i ${SSH_PRIVATE_KEY} -o StrictHostKeyChecking=no -p ${VM_GUEST_PORT} deploy@localhost"
    echo "  ssh -i ${SSH_PRIVATE_KEY} -o StrictHostKeyChecking=no deploy@${VM_HOSTNAME}.local.example.org"
    echo ""
    echo "Stop VM with:"
    echo "  kill $(cat "$PID_FILE")"
    ;;
  interactive)
    qemu-system-x86_64 "${QEMU_ARGS[@]}" &
    QEMU_PID=$!
    echo "==> Waiting for SSH..."
    "${SCRIPT_DIR}/wait-for-ssh.sh" --port "$VM_GUEST_PORT" --key "$SSH_PRIVATE_KEY"
    echo "==> Connecting to VM..."
    ssh -i "$SSH_PRIVATE_KEY" \
      -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null \
      -p "$VM_GUEST_PORT" \
      deploy@localhost
    echo "==> Shutting down VM..."
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
    ;;
esac
