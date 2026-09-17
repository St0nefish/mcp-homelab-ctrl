#!/bin/bash
# launch-vm.sh - Boot a 2-disk test VM with QEMU (local/interactive helper)
#
# This script is for LOCAL use when you want to boot and interact with the VM
# directly from the QEMU host (not via the CI SSH-remote model).
# For CI and the standard test flow, use ../vm-test.sh --boot instead.
#
# The VM gets three drives:
#   vda - Root disk (qcow2 overlay backed by base image)
#   vdb - ZFS test disk (5G sparse)
#   vdc - btrfs test disk (5G sparse)
#
# Usage:
#   ./launch-vm.sh [options]
#
# Options:
#   --interactive    Drop into SSH shell after boot (for debugging)
#   --background     Start VM in background, print SSH command
#
# Configuration is loaded from ../vm.conf (and ../vm.conf.local if present)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# integration/ is the parent of qemu/
INTEGRATION_DIR="$(dirname "$SCRIPT_DIR")"

# Load config
source "${INTEGRATION_DIR}/vm.conf"
[[ -f "${INTEGRATION_DIR}/vm.conf.local" ]] && source "${INTEGRATION_DIR}/vm.conf.local"

# Locate latest base image
if [[ -z "${VM_BASE_IMAGE:-}" ]]; then
  VM_BASE_IMAGE=$("${INTEGRATION_DIR}/scripts/version.sh" --latest-image)
fi

# Validate required config
for var in VM_IMAGE_DIR VM_RUN_DIR VM_BASE_IMAGE VM_QEMU_MEMORY VM_QEMU_CPUS VM_GUEST_PORT VM_HOSTNAME; do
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

# Namespace from config (defaults to "local" for this local helper)
VM_NAMESPACE="${VM_NAMESPACE:-local}"
TAP_DEV="tap-vm-${VM_NAMESPACE}"

# MAC for the bridge NIC, derived from the namespace so concurrent VMs differ.
#
# This MUST be unique per running VM. pfSense keys DHCP leases by MAC and
# Unbound registers one hostname per lease, so two VMs sharing a MAC contend
# for a single lease and only one of their hostnames resolves — the other gets
# NXDOMAIN until it times out. That is not hypothetical: it took down the
# release run for fef99c5, whose VM never resolved while a concurrent run's
# did, with both booting in the same second.
#
# Keeps QEMU's 52:54:00 prefix and takes the low three bytes from a hash of the
# namespace (ci-<run_id> in CI, "local" otherwise), so the address is stable for
# a given namespace and distinct across concurrent runs.
BRIDGE_MAC="52:54:00:$(printf '%s' "$VM_NAMESPACE" | md5sum | sed 's/\(..\)\(..\)\(..\).*/\1:\2:\3/')"

# Ephemeral disk paths
OVERLAY_DISK="${VM_RUN_DIR}/overlay-${RUN_ID}.qcow2"
ZFS_DISK="${VM_RUN_DIR}/zfs-disk-${RUN_ID}.qcow2"
BTRFS_DISK="${VM_RUN_DIR}/btrfs-disk-${RUN_ID}.qcow2"
CLOUD_INIT_ISO="${VM_RUN_DIR}/cloud-init-${RUN_ID}.iso"
SSH_KEY_DIR="${VM_RUN_DIR}/ssh_keys"
PID_FILE="${VM_RUN_DIR}/vm-${RUN_ID}.pid"

# ============================================================================
# Setup
# ============================================================================

cleanup() {
  echo "==> Cleaning up ephemeral disks..."
  rm -f "$OVERLAY_DISK" "$ZFS_DISK" "$BTRFS_DISK" "$CLOUD_INIT_ISO"
  rm -f "$PID_FILE"
  if ip link show "$TAP_DEV" &>/dev/null; then
    echo "==> Removing tap device..."
    sudo ip link delete "$TAP_DEV"
  fi
}

# Only cleanup on exit if not in background mode
if [[ "$MODE" != "background" ]]; then
  trap cleanup EXIT
fi

# Validate base image exists
if [[ ! -f "$VM_BASE_IMAGE" ]]; then
  echo "Error: Base image not found: $VM_BASE_IMAGE"
  echo "Run './vm-build-base.sh' first"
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
  ssh-keygen -t rsa -b 2048 -f "$SSH_PRIVATE_KEY" -N "" -C "vm-test@hlctrl"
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
# Generate cloud-init ISO from the per-run template
# ============================================================================

echo "==> Generating cloud-init ISO..."
CLOUD_INIT_DIR=$(mktemp -d)

# meta-data
cat >"${CLOUD_INIT_DIR}/meta-data" <<EOF
instance-id: ${VM_HOSTNAME}-${RUN_ID}
local-hostname: ${VM_HOSTNAME}
EOF

EXTRA_SSH_KEY="${VM_EXTRA_SSH_KEY:-}"

# user-data: substitute template variables
sed -e "s|{{ ssh_public_key }}|${SSH_PUBKEY_CONTENT}|g" \
  -e "s|{{ extra_ssh_key }}|${EXTRA_SSH_KEY}|g" \
  "${INTEGRATION_DIR}/cloud-init/user-data.yaml.j2" >"${CLOUD_INIT_DIR}/user-data"

cloud-localds "$CLOUD_INIT_ISO" "${CLOUD_INIT_DIR}/user-data" "${CLOUD_INIT_DIR}/meta-data"
rm -rf "$CLOUD_INIT_DIR"

# ============================================================================
# Setup tap device (only when VM_BRIDGE is set)
# ============================================================================

if [[ -n "${VM_BRIDGE:-}" ]]; then
  echo "==> Creating tap device on bridge ${VM_BRIDGE}..."

  if ip link show "$TAP_DEV" &>/dev/null; then
    sudo ip link delete "$TAP_DEV"
  fi

  sudo ip tuntap add dev "$TAP_DEV" mode tap user "$(whoami)"
  sudo ip link set "$TAP_DEV" master "$VM_BRIDGE"
  sudo ip link set "$TAP_DEV" up

  echo "==> tap device ready: $TAP_DEV (on bridge: $VM_BRIDGE)"
fi

# ============================================================================
# Boot VM
# ============================================================================

QEMU_ARGS=(
  -name "${VM_HOSTNAME}-${RUN_ID}"
  -machine "type=q35,accel=kvm"
  -cpu host
  -m "$VM_QEMU_MEMORY"
  -smp "$VM_QEMU_CPUS"

  # Root disk (overlay backed by base image) -> /dev/vda
  -drive "file=${OVERLAY_DISK},format=qcow2,if=virtio"

  # ZFS test disk -> /dev/vdb
  -drive "file=${ZFS_DISK},format=qcow2,if=virtio"

  # btrfs test disk -> /dev/vdc
  -drive "file=${BTRFS_DISK},format=qcow2,if=virtio"

  # cloud-init seed
  -drive "file=${CLOUD_INIT_ISO},format=raw,if=virtio,readonly=on"

  # NIC 1: user-mode with SSH port forward.
  # Bind to 0.0.0.0 so the forward is reachable from bridge-networked containers.
  -netdev "user,id=net0,hostfwd=tcp:0.0.0.0:${VM_QEMU_FWD_PORT:-${VM_GUEST_PORT}}-:22"
  -device "virtio-net-pci,netdev=net0,mac=52:54:00:00:00:01"
)

# NIC 2: tap on the LAN bridge. Present whenever VM_BRIDGE is set, which CI
# does (br-ci0) -- this is the interface the suite actually reaches the guest
# on, via the DHCP-registered hostname, not just a local debugging aid.
#
# Unlike NIC 1 above, this MAC must be unique: NIC 1 is user-mode (SLIRP), whose
# network is private to each QEMU process, so a fixed MAC there cannot collide.
# This one is on a real shared L2 segment.
if [[ -n "${VM_BRIDGE:-}" ]]; then
  QEMU_ARGS+=(
    -netdev "tap,id=net1,ifname=${TAP_DEV},script=no,downscript=no"
    -device "virtio-net-pci,netdev=net1,mac=${BRIDGE_MAC}"
  )
fi

QEMU_ARGS+=(
  -nographic
  -serial mon:stdio
)

echo "==> Booting VM..."
echo "    SSH (localhost): ssh -i ${SSH_PRIVATE_KEY} -p ${VM_GUEST_PORT} deployer@localhost"

case "$MODE" in
  foreground)
    qemu-system-x86_64 "${QEMU_ARGS[@]}"
    ;;
  background)
    QEMU_LOG="${VM_RUN_DIR}/qemu-console.log"
    qemu-system-x86_64 "${QEMU_ARGS[@]}" >"$QEMU_LOG" 2>&1 &
    echo $! >"$PID_FILE"
    echo "==> VM started in background (PID: $(cat "$PID_FILE"))"
    echo "==> Waiting for SSH on localhost:${VM_GUEST_PORT}..."
    "${SCRIPT_DIR}/wait-for-ssh.sh" --port "$VM_GUEST_PORT" --key "$SSH_PRIVATE_KEY"
    echo ""
    echo "VM is ready. Connect with:"
    echo "  ssh -i ${SSH_PRIVATE_KEY} -o StrictHostKeyChecking=no -p ${VM_GUEST_PORT} deployer@localhost"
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
      deployer@localhost
    echo "==> Shutting down VM..."
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
    ;;
esac
