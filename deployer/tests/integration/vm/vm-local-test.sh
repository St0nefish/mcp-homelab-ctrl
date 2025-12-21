#!/bin/bash
# vm-local-test.sh - Run VM integration tests locally against a remote QEMU host
#
# This is a convenience wrapper for local development. It uses the same
# docker-compose infrastructure as CI, with a local override for bind mounts.
#
# The script:
#   1. Generates ephemeral SSH keys for VM access
#   2. Boots a fresh VM on the configured host
#   3. Builds the deployer image from source
#   4. Starts test infrastructure with bind mounts (no copy step)
#   5. Runs pytest via ci-test container
#   6. Stops and cleans up everything
#
# Uses docker-compose.vm-test.yml + docker-compose.vm-test.local.yml
# The local override replaces the CI named volume with bind mounts for
# instant visibility of local changes.
#
# Prerequisites:
#   - vm.conf.local configured for your environment
#   - SSH access to VM_HOST_ADDR as VM_HOST_USER
#   - Docker running locally
#
# Usage:
#   ./vm-local-test.sh              # Run all VM tests
#   ./vm-local-test.sh multi_backend   # Run specific test file
#   ./vm-local-test.sh --shell      # Just boot VM and get a shell

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../../../.." && pwd)"
KEYS_DIR="${PROJECT_ROOT}/.vm_ssh_keys"
COMPOSE_FILE="${PROJECT_ROOT}/docker-compose.vm-test.yml"
COMPOSE_LOCAL_FILE="${PROJECT_ROOT}/docker-compose.vm-test.local.yml"

# Export PROJECT_ROOT for bind mount in local compose override
export PROJECT_ROOT

# Load config (sets VM_NAMESPACE)
source "${SCRIPT_DIR}/vm.conf"
[[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"

# Namespaced compose project and container names (allows parallel CI + local runs)
COMPOSE_PROJECT="vm-test-${VM_NAMESPACE}"
COMPOSE_CMD="docker compose -p ${COMPOSE_PROJECT} -f ${COMPOSE_FILE} -f ${COMPOSE_LOCAL_FILE}"
CONTAINER_DEPLOYER="deployer-test-${VM_NAMESPACE}"
CONTAINER_CI_TEST="ci-test-${VM_NAMESPACE}"

# Export namespace for docker-compose variable substitution
export VM_NAMESPACE

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

info() { echo -e "${GREEN}==>${NC} $*"; }
warn() { echo -e "${YELLOW}==>${NC} $*"; }
error() { echo -e "${RED}==>${NC} $*" >&2; }

cleanup() {
    local exit_code=$?
    if [[ "${SKIP_CLEANUP:-}" != "1" ]]; then
        info "Cleaning up (namespace: ${VM_NAMESPACE})..."
        # Stop compose infrastructure (no -v, bind mounts don't need cleanup)
        DEPLOYER_IMAGE="${DEPLOYER_IMAGE:-cleanup}" \
            ${COMPOSE_CMD} down 2>/dev/null || true
        docker rm -f "${CONTAINER_DEPLOYER}" "${CONTAINER_CI_TEST}" 2>/dev/null || true
        # Stop VM (vm-test.sh uses same namespace from config)
        "${SCRIPT_DIR}/vm-test.sh" --stop 2>/dev/null || true
    fi
    exit $exit_code
}

# Parse args
TEST_PATTERN=""
SHELL_ONLY=0
while [[ $# -gt 0 ]]; do
    case $1 in
        --shell) SHELL_ONLY=1; shift ;;
        --no-cleanup) SKIP_CLEANUP=1; shift ;;
        -*) error "Unknown option: $1"; exit 1 ;;
        *) TEST_PATTERN="$1"; shift ;;
    esac
done

# Ensure cleanup on exit
trap cleanup EXIT

# Step 1: Generate SSH keys if needed
info "Setting up SSH keys..."
mkdir -p "${KEYS_DIR}"
if [[ ! -f "${KEYS_DIR}/id_ed25519" ]]; then
    ssh-keygen -t ed25519 -f "${KEYS_DIR}/id_ed25519" -N "" -C "vm-local-test"
fi
chmod 600 "${KEYS_DIR}/id_ed25519"

# Export keys for vm-test.sh
export VM_SSH_PUBKEY="$(cat "${KEYS_DIR}/id_ed25519.pub")"
export VM_SSH_PRIVATE_KEY="${KEYS_DIR}/id_ed25519"

# Step 2: Boot VM
info "Booting VM on ${VM_HOST_ADDR}..."
"${SCRIPT_DIR}/vm-test.sh" --boot

# Step 3: Wait for SSH
info "Waiting for VM SSH..."
"${SCRIPT_DIR}/vm-test.sh" --wait-ssh

# Get the actual VM guest address (might be hostname from DHCP)
info "VM ready at ${VM_GUEST_ADDR}:${VM_GUEST_PORT}"

# Export VM_GUEST_* for docker-compose variable substitution
export VM_GUEST_ADDR
export VM_GUEST_PORT
export VM_GUEST_USER

# If shell only, just provide instructions and wait
if [[ $SHELL_ONLY -eq 1 ]]; then
    warn "Shell mode - VM is running. Press Ctrl+C to stop."
    echo ""
    echo "SSH to VM:  ssh -i ${KEYS_DIR}/id_ed25519 -p ${VM_GUEST_PORT} ${VM_GUEST_USER}@${VM_GUEST_ADDR}"
    echo ""
    # Wait forever until Ctrl+C
    while true; do sleep 3600; done
fi

# Step 4: Build images

# Check if ci-test image needs rebuilding
CI_TEST_IMAGE="git.example.org/stonefish/homelab-deployer/ci-test:latest"
CI_TEST_DOCKERFILE="${SCRIPT_DIR}/ci-test-image/Dockerfile"
PYPROJECT="${PROJECT_ROOT}/pyproject.toml"

needs_rebuild() {
    # Rebuild if image doesn't exist locally
    if ! docker image inspect "${CI_TEST_IMAGE}" >/dev/null 2>&1; then
        return 0
    fi
    # Rebuild if Dockerfile or pyproject.toml are newer than image
    local image_created
    image_created=$(docker image inspect "${CI_TEST_IMAGE}" --format '{{.Created}}' 2>/dev/null)
    local image_ts
    image_ts=$(date -d "${image_created}" +%s 2>/dev/null || echo 0)

    for f in "${CI_TEST_DOCKERFILE}" "${PYPROJECT}"; do
        if [[ -f "$f" ]]; then
            local file_ts
            file_ts=$(stat -c %Y "$f" 2>/dev/null || echo 0)
            if [[ $file_ts -gt $image_ts ]]; then
                return 0
            fi
        fi
    done
    return 1
}

if needs_rebuild; then
    info "Building ci-test image..."
    docker build -t "${CI_TEST_IMAGE}" -f "${CI_TEST_DOCKERFILE}" "${PROJECT_ROOT}"
else
    info "ci-test image up to date"
fi

info "Building deployer image..."
docker build -t homelab-deployer:local -f "${PROJECT_ROOT}/Dockerfile" "${PROJECT_ROOT}"
export DEPLOYER_IMAGE="homelab-deployer:local"

# Step 5: Start test infrastructure
info "Starting test infrastructure (project: ${COMPOSE_PROJECT})..."

# Cleanup from any previous run
${COMPOSE_CMD} down 2>/dev/null || true
docker rm -f "${CONTAINER_DEPLOYER}" "${CONTAINER_CI_TEST}" 2>/dev/null || true

# No copy needed - local override uses bind mounts directly

# Start deployer container (tests use docker exec into this)
info "  Starting deployer container..."
${COMPOSE_CMD} up -d deployer

# Step 6: Run tests
info "Running tests..."

# Build pytest command
PYTEST_CMD="pytest deployer/tests/integration/vm/ -v"
if [[ -n "${TEST_PATTERN}" ]]; then
    # Normalize the pattern - accept both "multi_backend" and "test_multi_backend"
    if [[ "${TEST_PATTERN}" == *.py ]]; then
        # Already has .py extension
        TEST_FILE="${TEST_PATTERN}"
    elif [[ "${TEST_PATTERN}" == test_* ]]; then
        # Already has test_ prefix
        TEST_FILE="${TEST_PATTERN}.py"
    else
        # Add test_ prefix
        TEST_FILE="test_${TEST_PATTERN}.py"
    fi
    PYTEST_CMD="pytest deployer/tests/integration/vm/${TEST_FILE} -v"
fi

# Run tests via ci-test container (same as CI)
${COMPOSE_CMD} run --rm ci-test \
    sh -c "pip install -q --root-user-action=ignore --disable-pip-version-check -e . && ${PYTEST_CMD}"

info "Tests complete!"
