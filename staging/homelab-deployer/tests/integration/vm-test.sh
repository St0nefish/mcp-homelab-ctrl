#!/bin/bash
# vm-test.sh - Run VM-based integration tests
#
# This script handles the VM test lifecycle:
#   1. Boot VM on host (requires KVM)
#   2. Run integration tests in container (connects to VM via VM_GUEST_ADDR:VM_GUEST_PORT)
#   3. Stop VM and cleanup
#
# Usage:
#   ./vm-test.sh [options]
#
# Options:
#   --boot            Boot VM (requires VM_SSH_PUBKEY env var)
#   --wait-ssh        Wait for VM SSH to be ready (requires VM_SSH_PRIVATE_KEY)
#   --compose-up      Start test infrastructure via docker-compose (requires DEPLOYER_IMAGE)
#   --compose-test    Run integration tests via docker-compose
#   --compose-down    Stop and clean up docker-compose infrastructure
#   --test-local      Run integration tests directly via cargo (requires VM_SSH_PRIVATE_KEY)
#   --stop            Stop VM and clean ephemeral disks
#   --clean           Clean up ephemeral disks
#   --clean-all       Also remove base images
#
# Environment:
#   VM_SSH_PUBKEY      Public key to inject into VM (for --boot)
#   VM_SSH_PRIVATE_KEY Private key path for SSH access
#   DEPLOYER_IMAGE     Docker image to use for deployer container
#
# Configuration is loaded from vm.conf (and vm.conf.local if present)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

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
    --boot)
      ACTION="boot"
      shift
      ;;
    --wait-ssh)
      ACTION="wait-ssh"
      shift
      ;;
    --compose-up)
      ACTION="compose-up"
      shift
      ;;
    --compose-test)
      ACTION="compose-test"
      shift
      ;;
    --compose-down)
      ACTION="compose-down"
      shift
      ;;
    --test-local)
      ACTION="test-local"
      shift
      ;;
    --stop)
      ACTION="stop"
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
    -h | --help) usage ;;
    *)
      echo "Unknown option: $1"
      usage
      ;;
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

  # Retry generously. A transient host/network blip — sshd MaxStartups, iptables
  # churn from concurrent CI jobs, a brief load/IO stall — can refuse or drop
  # connections for tens of seconds. ~12 attempts over ~96s rides through a
  # bounded blip. Every failure logs the real ssh stderr plus a network snapshot
  # so a genuine outage is fully explained in the logs (no more blind debugging).
  local ssh_ok=false attempt err=""
  local max_attempts=12 interval=8
  for attempt in $(seq 1 "${max_attempts}"); do
    if err=$(ssh -o BatchMode=yes \
      -o ConnectTimeout=10 \
      -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null \
      ${VM_HOST_SSH_KEY:+-o IdentitiesOnly=yes -i ${VM_HOST_SSH_KEY}} \
      "${VM_HOST_USER}@${VM_HOST_ADDR}" \
      "echo 'SSH connection OK'" 2>&1); then
      ssh_ok=true
      [[ "${attempt}" -gt 1 ]] && echo "  ✓ SSH recovered on attempt ${attempt}/${max_attempts}"
      break
    fi
    echo "  SSH attempt ${attempt}/${max_attempts} failed: ${err:-<no stderr>}"
    # Snapshot the network on the first miss to capture a blip while it happens.
    [[ "${attempt}" -eq 1 ]] && net_diagnostics "${VM_HOST_ADDR}" 22
    [[ "${attempt}" -lt "${max_attempts}" ]] && sleep "${interval}"
  done

  if [[ "${ssh_ok}" != "true" ]]; then
    echo ""
    echo "ERROR: Cannot SSH to ${VM_HOST_USER}@${VM_HOST_ADDR} after ${max_attempts} attempts (~$((max_attempts * interval))s)"
    echo "  Last error: ${err:-<no stderr>}"
    net_diagnostics "${VM_HOST_ADDR}" 22
    echo "  === verbose SSH (-vvv, last 30 lines) ==="
    ssh -vvv -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null \
      ${VM_HOST_SSH_KEY:+-o IdentitiesOnly=yes -i ${VM_HOST_SSH_KEY}} \
      "${VM_HOST_USER}@${VM_HOST_ADDR}" "echo ok" 2>&1 | sed 's/^/    /' | tail -30 || true
    echo ""
    echo "Possible causes: user missing / key not authorized / sshd down / firewall / transient network blip"
    echo "Fix: ensure '${VM_HOST_USER}' exists, its key is in ~/.ssh/authorized_keys, and sshd is up on ${VM_HOST_ADDR}"
    exit 1
  fi
}

# ============================================================================
# Functions
# ============================================================================

# SSH options for VM_HOST connections
# LogLevel=ERROR suppresses "Warning: Permanently added" messages.
# VM_HOST_SSH_KEY (optional, from vm.conf.local) pins a specific identity with
# IdentitiesOnly so agent/other keys aren't tried; empty => default resolution.
SSH_OPTS="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR${VM_HOST_SSH_KEY:+ -o IdentitiesOnly=yes -i ${VM_HOST_SSH_KEY}}"

# Namespaced resource names (allows parallel CI + local runs)
TAP_DEVICE="tap-vm-${VM_NAMESPACE}"
VM_NAME="${VM_HOSTNAME}-${VM_NAMESPACE}"
CONTAINER_DEPLOYER="deployer-test-${VM_NAMESPACE}"
CONTAINER_CI_TEST="ci-test-${VM_NAMESPACE}"

# Export namespace for docker-compose variable substitution
export VM_NAMESPACE

# Run a command on VM_HOST via SSH
run_on_host() {
  debug "run_on_host: $*"
  local output
  # Feed the command to a remote `bash -s` over stdin rather than letting the
  # remote login shell interpret it. The commands below use bash syntax
  # (VAR=$(...), heredocs, $!, & backgrounding); if VM_HOST_USER's login shell
  # is not bash (e.g. fish/zsh), parsing them directly would fail. `bash -s`
  # reads the script verbatim from stdin, immune to the login shell.
  if output=$(ssh ${SSH_OPTS} "${VM_HOST_USER}@${VM_HOST_ADDR}" bash -s <<<"$*" 2>&1); then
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

  # Check bridge exists (skipped in user-mode-only: VM_BRIDGE empty)
  if [[ -n "${VM_BRIDGE}" ]]; then
    debug "Checking bridge ${VM_BRIDGE}..."
    if run_on_host "ip link show '${VM_BRIDGE}'" >/dev/null 2>&1; then
      echo "  ✓ bridge ${VM_BRIDGE}"
    else
      echo "  ✗ bridge ${VM_BRIDGE} not found"
      errors=$((errors + 1))
    fi
  else
    echo "  ⇢ user-mode networking (no bridge)"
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

  # Honor an explicitly pinned image (e.g. from vm.conf.local).
  if [[ -n "${VM_BASE_IMAGE:-}" ]]; then
    echo "  ✓ Using pinned: ${VM_BASE_IMAGE}"
    return 0
  fi

  # Get latest base image path (sorted by modification time).
  # Image naming: base-ubuntu-zfs-0.1.4.qcow2 (no 'v' prefix).
  # Use the raw ls binary with --color=never: some hosts colorize/alias ls and
  # embedded ANSI escapes would corrupt the captured path.
  local base_image
  base_image=$(run_on_host "/usr/bin/ls --color=never -t '${VM_IMAGE_DIR}/${VM_BASE_IMAGE_NAME}'-*.qcow2 2>/dev/null | head -1" || true)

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

  # Persist RUN_ID so stop_vm (called in a separate invocation) can clean up
  # the exact disks belonging to this run rather than using bare globs that
  # collide with concurrent runs (#155).
  local run_id_file="${SCRIPT_DIR}/.run_id_${VM_NAMESPACE}"
  echo "${RUN_ID}" >"${run_id_file}"
  debug "Persisted RUN_ID to ${run_id_file}"
  # Also export to GITHUB_ENV when running in CI
  if [[ -n "${GITHUB_ENV:-}" ]]; then
    echo "RUN_ID=${RUN_ID}" >>"${GITHUB_ENV}"
    debug "Exported RUN_ID to GITHUB_ENV"
  fi

  local overlay_disk="${VM_RUN_DIR}/overlay-${RUN_ID}.qcow2"
  local zfs_disk="${VM_RUN_DIR}/zfs-disk-${RUN_ID}.qcow2"
  local btrfs_disk="${VM_RUN_DIR}/btrfs-disk-${RUN_ID}.qcow2"
  local cloud_init_iso="${VM_RUN_DIR}/cloud-init-${RUN_ID}.iso"

  debug "overlay_disk: ${overlay_disk}"
  debug "zfs_disk: ${zfs_disk}"
  debug "btrfs_disk: ${btrfs_disk}"
  debug "cloud_init_iso: ${cloud_init_iso}"

  # Get SSH public key from environment (generated by CI)
  local ssh_pubkey="${VM_SSH_PUBKEY:-}"
  if [[ -z "${ssh_pubkey}" ]]; then
    echo "  ERROR: VM_SSH_PUBKEY not set"
    echo "  Generate a key pair and set VM_SSH_PUBKEY to the public key"
    return 1
  fi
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
instance-id: ${VM_HOSTNAME}-${VM_NAMESPACE}-${RUN_ID}
local-hostname: ${VM_HOSTNAME}-${VM_NAMESPACE}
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

  # Setup tap device (namespaced to allow parallel runs).
  # Skipped in user-mode-only networking (VM_BRIDGE empty) so no host
  # network interfaces are touched.
  if [[ -n "${VM_BRIDGE}" ]]; then
    echo "  Setting up tap device ${TAP_DEVICE}..."
    run_on_host "sudo /usr/bin/ip link delete ${TAP_DEVICE} 2>/dev/null || true"
    run_on_host "sudo /usr/bin/ip tuntap add dev ${TAP_DEVICE} mode tap user ${VM_HOST_USER}"
    run_on_host "sudo /usr/bin/ip link set ${TAP_DEVICE} master ${VM_BRIDGE}"
    run_on_host "sudo /usr/bin/ip link set ${TAP_DEVICE} up"
  fi

  # Boot QEMU (namespaced VM name for process identification)
  echo "  Starting QEMU..."
  local qemu_log="${VM_RUN_DIR}/qemu-${VM_NAMESPACE}.log"

  # Build user-mode netdev (with or without port forward).
  # Bind the forward to 0.0.0.0 (not the empty host addr, which QEMU/libslirp
  # binds to 127.0.0.1) so the guest's SSH is reachable from bridge-networked
  # CI containers via the QEMU host's address — no host networking required.
  local user_netdev="user,id=net0"
  if [[ -n "${VM_QEMU_FWD_PORT:-}" ]]; then
    user_netdev="${user_netdev},hostfwd=tcp:0.0.0.0:${VM_QEMU_FWD_PORT}-:22"
  fi

  # Second (bridged tap) NIC — only when a bridge is configured. In
  # user-mode-only networking (VM_BRIDGE empty) the VM boots with just the
  # user-mode NIC (eth-lan is marked optional in the base image).
  local tap_netdev=""
  if [[ -n "${VM_BRIDGE}" ]]; then
    tap_netdev="-netdev tap,id=net1,ifname=${TAP_DEVICE},script=no,downscript=no -device virtio-net-pci,netdev=net1,mac=52:54:00:00:00:02"
  fi

  run_on_host "
        nohup qemu-system-x86_64 \
            -name '${VM_NAME}-${RUN_ID}' \
            -machine 'type=q35,accel=kvm' \
            -cpu host \
            -m '${VM_QEMU_MEMORY}' \
            -smp '${VM_QEMU_CPUS}' \
            -drive 'file=${overlay_disk},format=qcow2,if=virtio' \
            -drive 'file=${zfs_disk},format=qcow2,if=virtio' \
            -drive 'file=${btrfs_disk},format=qcow2,if=virtio' \
            -drive 'file=${cloud_init_iso},format=raw,if=virtio,readonly=on' \
            -netdev '${user_netdev}' \
            -device 'virtio-net-pci,netdev=net0,mac=52:54:00:00:00:01' \
            ${tap_netdev} \
            -nographic \
            -serial mon:stdio \
            > '${qemu_log}' 2>&1 &
        echo \$!
    "

  # Verify QEMU process started
  echo "  Verifying QEMU process..."
  sleep 3 # Give it a moment to start
  if ! run_on_host "pgrep -f 'qemu-system-x86_64.*${VM_NAME}'" >/dev/null 2>&1; then
    echo "  ✗ QEMU process not found - VM failed to start"
    echo "  Check ${VM_RUN_DIR}/qemu-${VM_NAMESPACE}.log for errors"
    return 1
  fi
  echo "  ✓ QEMU process running"
}

# Emit cheap network diagnostics for host:port. Called when an SSH attempt fails
# so the CI log always carries enough to root-cause a transient blip after the
# fact, without needing to reproduce it.
net_diagnostics() {
  local host="$1" port="${2:-22}"
  echo "  --- net diagnostics ${host}:${port} @ $(date -u '+%H:%M:%SZ') ---"
  echo "    DNS: $(getent hosts "${host}" 2>/dev/null | awk '{print $1}' | paste -sd, - 2>/dev/null || echo RESOLVE-FAILED)"
  if timeout 5 bash -c "exec 3<>/dev/tcp/${host}/${port}" 2>/dev/null; then
    echo "    TCP/${port}: OPEN"
    exec 3>&- 2>/dev/null || true
  else
    echo "    TCP/${port}: UNREACHABLE (refused or timed out)"
  fi
  if command -v ping >/dev/null 2>&1; then
    ping -c1 -W2 "${host}" >/dev/null 2>&1 && echo "    ICMP: reply" || echo "    ICMP: no-reply"
  fi
  echo "    ifaces: $(ip -br -4 addr 2>/dev/null | awk '{print $1"="$3}' | paste -sd' ' - 2>/dev/null || echo n/a)"
  echo "    default route: $(ip route show default 2>/dev/null | head -1 || echo n/a)"
}

wait_for_ssh() {
  echo "==> Waiting for VM SSH..."

  local ssh_key="${VM_SSH_PRIVATE_KEY:-}"
  if [[ -z "${ssh_key}" ]]; then
    echo "  ERROR: VM_SSH_PRIVATE_KEY not set"
    return 1
  fi

  if [[ ! -f "${ssh_key}" ]]; then
    echo "  ERROR: SSH key not found: ${ssh_key}"
    return 1
  fi

  local max_attempts=30
  local attempt=0 err=""
  while [[ ${attempt} -lt ${max_attempts} ]]; do
    if err=$(ssh -i "${ssh_key}" \
      -p "${VM_GUEST_PORT}" \
      -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null \
      -o ConnectTimeout=5 \
      -o BatchMode=yes \
      -o LogLevel=ERROR \
      "${VM_GUEST_USER}@${VM_GUEST_ADDR}" echo "ok" 2>&1); then
      echo "  ✓ SSH ready (attempt $((attempt + 1)))"
      return 0
    fi
    attempt=$((attempt + 1))
    # Surface the real ssh error periodically (not just a counter), and snapshot
    # the network on the first miss, so a stuck guest forward is diagnosable
    # straight from the CI log.
    if [[ $((attempt % 5)) -eq 1 ]]; then
      echo "  Attempt ${attempt}/${max_attempts}: ${err:-<no stderr>}"
    else
      echo "  Attempt ${attempt}/${max_attempts}..."
    fi
    [[ ${attempt} -eq 1 ]] && net_diagnostics "${VM_GUEST_ADDR}" "${VM_GUEST_PORT}"
    sleep 5
  done

  echo "  ✗ SSH failed to become ready after ${max_attempts} attempts"
  echo "  Last SSH error: ${err:-<no stderr>}"
  net_diagnostics "${VM_GUEST_ADDR}" "${VM_GUEST_PORT}"
  return 1
}

stop_vm() {
  echo "==> Stopping VM on ${VM_HOST_ADDR} (namespace: ${VM_NAMESPACE})..."

  debug "Killing QEMU processes matching ${VM_NAME}..."
  run_on_host "pkill -f 'qemu-system-x86_64.*${VM_NAME}' || true" 2>/dev/null || true

  # Load the RUN_ID that was persisted by boot_vm so that we clean up only
  # the exact disks belonging to this run, not disks from concurrent runs
  # (issue #155 — bare * globs risk collision on shared VM_RUN_DIR).
  local run_id_file="${SCRIPT_DIR}/.run_id_${VM_NAMESPACE}"
  local stored_run_id=""
  if [[ -f "${run_id_file}" ]]; then
    stored_run_id=$(cat "${run_id_file}")
    debug "Loaded RUN_ID=${stored_run_id} from ${run_id_file}"
  elif [[ -n "${RUN_ID:-}" ]]; then
    stored_run_id="${RUN_ID}"
    debug "Using in-process RUN_ID=${stored_run_id}"
  fi

  debug "Cleaning ephemeral disks..."
  if [[ -n "${stored_run_id}" ]]; then
    run_on_host "rm -f '${VM_RUN_DIR}/overlay-${stored_run_id}.qcow2'" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}/zfs-disk-${stored_run_id}.qcow2'" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}/btrfs-disk-${stored_run_id}.qcow2'" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}/cloud-init-${stored_run_id}.iso'" 2>/dev/null || true
    rm -f "${run_id_file}" 2>/dev/null || true
  else
    # Fallback when RUN_ID is unknown (e.g. manual cleanup after a crash).
    # Still delete by glob, but warn so the operator knows this is imprecise.
    echo "  WARNING: RUN_ID unknown — falling back to glob cleanup (may affect concurrent runs)"
    run_on_host "rm -f '${VM_RUN_DIR}'/overlay-*.qcow2" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}'/zfs-disk-*.qcow2" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}'/btrfs-disk-*.qcow2" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}'/cloud-init-*.iso" 2>/dev/null || true
  fi
  run_on_host "rm -f '${VM_RUN_DIR}'/qemu-${VM_NAMESPACE}.log" 2>/dev/null || true

  debug "Removing tap device ${TAP_DEVICE}..."
  run_on_host "sudo /usr/bin/ip link delete ${TAP_DEVICE} 2>/dev/null || true" 2>/dev/null || true

  echo "  Done"
}

# Docker Compose file for VM tests
COMPOSE_FILE="${PROJECT_ROOT}/docker-compose.vm-test.yml"
# Use namespace as compose project name for container isolation
COMPOSE_PROJECT="vm-test-${VM_NAMESPACE}"

compose_up() {
  echo "==> Starting test infrastructure via docker-compose (project: ${COMPOSE_PROJECT})..."

  local image="${DEPLOYER_IMAGE:-}"
  if [[ -z "${image}" ]]; then
    echo "  ERROR: DEPLOYER_IMAGE not set"
    return 1
  fi

  echo "  Deployer image: ${image}"

  # Namespaced volume - isolated per run, cleaned up after
  local volume_name="ci-workspace-${VM_NAMESPACE}"

  # Preemptive cleanup - handle failed previous runs
  echo "  Cleaning up previous run..."
  docker compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v 2>/dev/null || true
  docker rm -f "${CONTAINER_DEPLOYER}" "${CONTAINER_CI_TEST}" 2>/dev/null || true
  docker volume rm "${volume_name}" 2>/dev/null || true

  # Create fresh volume and populate with workspace contents
  echo "  Creating volume ${volume_name}..."
  docker volume create "${volume_name}"

  echo "  Copying workspace to volume..."
  # Use tar to copy, excluding .git and __pycache__ for speed
  tar -cf - --exclude='.git' --exclude='__pycache__' --exclude='*.pyc' -C "${GITHUB_WORKSPACE:-.}" . |
    docker run --rm -i -v "${volume_name}:/data" alpine tar -xf - -C /data

  # Start long-running deployer container (tests use docker exec)
  echo "  Starting deployer container..."
  docker compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" up -d deployer

  echo "  ✓ Infrastructure ready"
}

compose_test() {
  echo "==> Running tests via docker-compose (project: ${COMPOSE_PROJECT})..."

  docker compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" run --rm ci-test \
    /workspace/integration --ignored --test-threads=1 --nocapture
}

compose_down() {
  echo "==> Stopping test infrastructure (project: ${COMPOSE_PROJECT})..."
  local volume_name="ci-workspace-${VM_NAMESPACE}"

  # Set dummy image for compose file parsing (actual value doesn't matter for down)
  DEPLOYER_IMAGE="${DEPLOYER_IMAGE:-cleanup}" \
    docker compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v 2>/dev/null || true
  # Cleanup namespaced resources
  docker rm -f "${CONTAINER_DEPLOYER}" "${CONTAINER_CI_TEST}" 2>/dev/null || true
  docker volume rm "${volume_name}" 2>/dev/null || true
  echo "  Done"
}

run_test_local() {
  echo "==> Running integration tests..."

  local ssh_key="${VM_SSH_PRIVATE_KEY:-}"
  if [[ -z "${ssh_key}" ]]; then
    echo "  ERROR: VM_SSH_PRIVATE_KEY not set"
    return 1
  fi

  cd "${PROJECT_ROOT}"

  # Export env vars for test binary
  export VM_GUEST_ADDR="${VM_GUEST_ADDR}"
  export VM_GUEST_PORT="${VM_GUEST_PORT}"
  export VM_GUEST_USER="${VM_GUEST_USER}"
  export VM_GUEST_SSH_KEY="${ssh_key}"

  cargo test --test integration -- --ignored --test-threads=1 --nocapture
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
    wait_for_ssh
    compose_up
    compose_test
    compose_down
    stop_vm
    ;;
  boot)
    validate_config
    check_host_deps
    check_base_image
    boot_vm
    echo ""
    echo "VM started. Next: ./vm-test.sh --wait-ssh"
    ;;
  wait-ssh)
    wait_for_ssh
    ;;
  compose-up)
    compose_up
    ;;
  compose-test)
    compose_test
    ;;
  compose-down)
    compose_down
    ;;
  test-local)
    run_test_local
    ;;
  stop)
    validate_config
    stop_vm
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
    run_on_host "rm -f '${VM_IMAGE_DIR}'/*.qcow2"
    echo "  Done"
    ;;
esac

echo "==> Done"
