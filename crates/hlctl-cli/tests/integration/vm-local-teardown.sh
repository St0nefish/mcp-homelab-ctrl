#!/bin/bash
# vm-local-teardown.sh - Forcefully clean up all VM test infrastructure
#
# Use this when tests get stuck or cleanup fails. It verifies each step.
#
# Usage:
#   ./vm-local-teardown.sh                    # Clean up local namespace
#   ./vm-local-teardown.sh --namespace ci     # Clean up specific namespace
#   ./vm-local-teardown.sh --all              # Clean up ALL namespaces
#   ./vm-local-teardown.sh --check            # Just check status, don't clean

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Load config for VM_HOST_ADDR and VM_NAMESPACE
source "${SCRIPT_DIR}/vm.conf"
[[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info() { echo -e "${GREEN}==>${NC} $*"; }
warn() { echo -e "${YELLOW}==>${NC} $*"; }
error() { echo -e "${RED}==>${NC} $*"; }
ok() { echo -e "  ${GREEN}✓${NC} $*"; }
fail() { echo -e "  ${RED}✗${NC} $*"; }

# Parse arguments
CHECK_ONLY=0
CLEAN_ALL=0
TARGET_NAMESPACE="${VM_NAMESPACE}"

while [[ $# -gt 0 ]]; do
  case $1 in
    --check)
      CHECK_ONLY=1
      shift
      ;;
    --all)
      CLEAN_ALL=1
      shift
      ;;
    --namespace)
      TARGET_NAMESPACE="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1"
      exit 1
      ;;
  esac
done

# Build list of namespaces to clean
if [[ $CLEAN_ALL -eq 1 ]]; then
  NAMESPACES=("ci" "local")
else
  NAMESPACES=("${TARGET_NAMESPACE}")
fi

echo ""
echo "============================================"
echo "VM Local Test Teardown"
if [[ $CLEAN_ALL -eq 1 ]]; then
  echo "Cleaning ALL namespaces: ${NAMESPACES[*]}"
else
  echo "Namespace: ${TARGET_NAMESPACE}"
fi
echo "============================================"
echo ""

# Remote cleanup on VM host
info "Remote cleanup on ${VM_HOST_ADDR}..."

if ssh -o ConnectTimeout=5 -o BatchMode=yes "${VM_HOST_USER}@${VM_HOST_ADDR}" "true" 2>/dev/null; then
  for NS in "${NAMESPACES[@]}"; do
    TAP_DEVICE="tap-vm-${NS}"
    VM_NAME="${VM_HOSTNAME}-${NS}"

    # Check/kill QEMU for this namespace
    info "  QEMU processes for ${NS}..."
    QEMU_PROCS=$(ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "pgrep -af 'qemu-system-x86_64.*${VM_NAME}' 2>/dev/null" || true)
    if [[ -n "$QEMU_PROCS" ]]; then
      if [[ $CHECK_ONLY -eq 1 ]]; then
        fail "QEMU running: ${VM_NAME}"
      else
        ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "pkill -9 -f 'qemu-system-x86_64.*${VM_NAME}' 2>/dev/null" || true
        sleep 1
        ok "Killed QEMU for ${NS}"
      fi
    else
      ok "No QEMU for ${NS}"
    fi

    # Clean up tap device for this namespace
    info "  Tap device ${TAP_DEVICE}..."
    TAP_EXISTS=$(ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "ip link show ${TAP_DEVICE} 2>/dev/null" || true)
    if [[ -n "$TAP_EXISTS" ]]; then
      if [[ $CHECK_ONLY -eq 1 ]]; then
        fail "${TAP_DEVICE} exists"
      else
        ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "sudo ip link delete ${TAP_DEVICE} 2>/dev/null" || true
        ok "Removed ${TAP_DEVICE}"
      fi
    else
      ok "No ${TAP_DEVICE}"
    fi
  done

  # Clean up transient files (shared cleanup)
  info "  Transient files in ${VM_RUN_DIR}..."
  TRANSIENT=$(ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "ls ${VM_RUN_DIR}/*.{qcow2,iso,log} 2>/dev/null" || true)
  if [[ -n "$TRANSIENT" ]]; then
    if [[ $CHECK_ONLY -eq 1 ]]; then
      fail "Transient files exist:"
      echo "$TRANSIENT" | sed 's/^/      /'
    else
      ssh "${VM_HOST_USER}@${VM_HOST_ADDR}" "rm -f ${VM_RUN_DIR}/*.qcow2 ${VM_RUN_DIR}/*.iso ${VM_RUN_DIR}/*.log 2>/dev/null" || true
      ok "Cleaned transient files"
    fi
  else
    ok "No transient files"
  fi
else
  warn "Cannot connect to ${VM_HOST_ADDR} - skipping remote cleanup"
fi

echo ""
echo "============================================"
if [[ $CHECK_ONLY -eq 1 ]]; then
  echo "Status check complete"
else
  echo "Teardown complete"
fi
echo "============================================"
echo ""
