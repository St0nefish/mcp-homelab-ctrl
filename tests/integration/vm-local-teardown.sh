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
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
COMPOSE_FILE="${PROJECT_ROOT}/docker-compose.vm-test.yml"
COMPOSE_LOCAL_FILE="${PROJECT_ROOT}/docker-compose.vm-test.local.yml"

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
        --check) CHECK_ONLY=1; shift ;;
        --all) CLEAN_ALL=1; shift ;;
        --namespace) TARGET_NAMESPACE="$2"; shift 2 ;;
        *) echo "Unknown option: $1"; exit 1 ;;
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

# Process each namespace
for NS in "${NAMESPACES[@]}"; do
    info "Processing namespace: ${NS}"

    # Namespaced resource names
    CONTAINER_DEPLOYER="deployer-test-${NS}"
    CONTAINER_CI_TEST="ci-test-${NS}"
    TAP_DEVICE="tap-vm-${NS}"
    VM_NAME="${VM_HOSTNAME}-${NS}"
    COMPOSE_PROJECT="vm-test-${NS}"

    # 1. Check/kill local containers for this namespace
    info "  Docker containers..."
    for c in "$CONTAINER_DEPLOYER" "$CONTAINER_CI_TEST"; do
        if docker ps -a --format '{{.Names}}' | grep -q "^${c}$"; then
            if [[ $CHECK_ONLY -eq 1 ]]; then
                fail "Container running: $c"
            else
                docker rm -f "$c" >/dev/null 2>&1 && ok "Killed $c" || fail "Failed to kill $c"
            fi
        fi
    done

    # Also check for compose-generated containers
    COMPOSE_CONTAINERS=$(docker ps -a --format '{{.Names}}' | grep -E "^${COMPOSE_PROJECT}" || true)
    if [[ -n "$COMPOSE_CONTAINERS" ]]; then
        if [[ $CHECK_ONLY -eq 1 ]]; then
            fail "Compose containers:"
            echo "$COMPOSE_CONTAINERS" | sed 's/^/        /'
        else
            for c in $COMPOSE_CONTAINERS; do
                docker rm -f "$c" >/dev/null 2>&1 && ok "Killed $c" || fail "Failed to kill $c"
            done
        fi
    fi

    # 2. Check/stop compose services for this namespace
    info "  Compose project ${COMPOSE_PROJECT}..."
    if [[ -f "$COMPOSE_FILE" ]]; then
        export DEPLOYER_IMAGE="${DEPLOYER_IMAGE:-homelab-deployer:local}"
        export PROJECT_ROOT
        export VM_NAMESPACE="$NS"
        export VM_GUEST_ADDR="${VM_GUEST_ADDR:-localhost}"
        export VM_GUEST_PORT="${VM_GUEST_PORT:-2222}"
        export VM_GUEST_USER="${VM_GUEST_USER:-deploy}"

        COMPOSE_PS=$(docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" ps -q 2>/dev/null || true)
        if [[ -n "$COMPOSE_PS" ]]; then
            if [[ $CHECK_ONLY -eq 1 ]]; then
                fail "Compose services running"
            else
                docker compose -p "$COMPOSE_PROJECT" -f "$COMPOSE_FILE" down >/dev/null 2>&1 \
                    && ok "Stopped compose project" \
                    || fail "Failed to stop compose project"
            fi
        else
            ok "No compose services"
        fi
    fi
done

# Remote cleanup on VM host (shared across namespaces)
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
