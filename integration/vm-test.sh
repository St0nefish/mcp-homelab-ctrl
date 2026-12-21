#!/bin/bash
# vm-test.sh - Workspace-level VM test lifecycle driver
#
# Boots and manages a 2-disk KVM guest (vdb=ZFS, vdc=btrfs) used by
# the VM integration suites, and installs the node helper (hlctrl-priv) in it.
#
# Usage:
#   ./vm-test.sh [options]
#
# Options:
#   --boot            Boot VM (requires VM_SSH_PUBKEY env var)
#   --wait-ssh        Wait for VM SSH to be ready
#   --provision-helper Install hlctrl-priv, its units, policy and fixtures in the guest
#                     (requires VM_SSH_PRIVATE_KEY; HLCTRL_PRIV_BIN or a cargo toolchain)
#   --compose-up      Copy workspace into ci-workspace volume (requires GITHUB_WORKSPACE)
#   --compose-test    Run the integration suites in the ci-test container
#   --compose-down    Stop and clean up compose infrastructure
#   --test-local      Run the integration suites via cargo (requires VM_SSH_PRIVATE_KEY;
#                     VM_TEST_FILTER, if set, is passed to each suite as a name filter)
#   --stop            Stop VM and clean ephemeral disks
#   --clean           Clean up ephemeral disks (all for namespace)
#   --clean-all       Also remove base images
#
# Environment:
#   VM_SSH_PUBKEY      Public key to inject into VM (for --boot)
#   VM_SSH_PRIVATE_KEY Private key path for SSH access
#   GITHUB_WORKSPACE   Workspace root to copy into the volume (for --compose-up)
#   VM_RUN_ID          Optional run id naming the VM's disks (--boot); --stop uses it when
#                      this checkout holds no .run_id file (a stop from another CI job)
#   VM_HOST_SSH_CONFIG Optional ssh_config for every connection to VM_HOST (ssh -F)
#
# Configuration is loaded from vm.conf (and vm.conf.local if present)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Workspace root is one level above integration/
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Load config
source "${SCRIPT_DIR}/vm.conf"
[[ -f "${SCRIPT_DIR}/vm.conf.local" ]] && source "${SCRIPT_DIR}/vm.conf.local"
# shellcheck source=integration/lib/bridge-net.sh
source "${SCRIPT_DIR}/lib/bridge-net.sh"

# SSH options for every connection to VM_HOST. The host's key is always checked
# (StrictHostKeyChecking=yes): against VM_HOST_KNOWN_HOSTS_FILE alone when set (CI: the
# pinned keys, integration/vm-test.sh), else against the user's own known_hosts.
# VM_HOST_SSH_KEY (optional) pins a specific identity; empty => default resolution.
# VM_HOST_SSH_CONFIG (optional) is an ssh_config passed with -F, so neither ~/.ssh/config
# nor /etc/ssh/ssh_config is read (CI: the one .github/scripts/vm-host-ssh.sh writes).
# The guest is different: it is a fresh VM with a new host key on every boot, reached
# with a throwaway key, so its connections (wait_for_vm_ssh, the suites) do not check
# its host key.
VM_HOST_SSH_OPTS="${VM_HOST_SSH_CONFIG:+-F ${VM_HOST_SSH_CONFIG} }-o BatchMode=yes -o StrictHostKeyChecking=yes${VM_HOST_KNOWN_HOSTS_FILE:+ -o UserKnownHostsFile=${VM_HOST_KNOWN_HOSTS_FILE} -o GlobalKnownHostsFile=/dev/null}${VM_HOST_SSH_KEY:+ -o IdentitiesOnly=yes -i ${VM_HOST_SSH_KEY}}"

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
    --provision-helper)
      ACTION="provision-helper"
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

  # Retry generously. A transient host/network blip can refuse or drop
  # connections for tens of seconds. ~12 attempts over ~96s rides through a
  # bounded blip. Every failure logs the real ssh stderr plus a network snapshot
  # so a genuine outage is fully explained in the logs.
  local ssh_ok=false attempt err=""
  local max_attempts=12 interval=8
  for attempt in $(seq 1 "${max_attempts}"); do
    if err=$(ssh ${VM_HOST_SSH_OPTS} \
      -o ConnectTimeout=10 \
      "${VM_HOST_USER}@${VM_HOST_ADDR}" \
      "echo 'SSH connection OK'" 2>&1); then
      ssh_ok=true
      [[ "${attempt}" -gt 1 ]] && echo "  SSH recovered on attempt ${attempt}/${max_attempts}"
      break
    fi
    echo "  SSH attempt ${attempt}/${max_attempts} failed: ${err:-<no stderr>}"
    [[ "${attempt}" -eq 1 ]] && net_diagnostics "${VM_HOST_ADDR}" 22
    [[ "${attempt}" -lt "${max_attempts}" ]] && sleep "${interval}"
  done

  if [[ "${ssh_ok}" != "true" ]]; then
    echo ""
    echo "ERROR: Cannot SSH to ${VM_HOST_USER}@${VM_HOST_ADDR} after ${max_attempts} attempts (~$((max_attempts * interval))s)"
    echo "  Last error: ${err:-<no stderr>}"
    net_diagnostics "${VM_HOST_ADDR}" 22
    # The trace names the resolved address and the keys offered: only on request.
    if [[ "${VM_DEBUG}" -ge 2 ]]; then
      echo "  === verbose SSH (-vvv, last 30 lines) ==="
      ssh -vvv ${VM_HOST_SSH_OPTS} -o ConnectTimeout=10 \
        "${VM_HOST_USER}@${VM_HOST_ADDR}" "echo ok" 2>&1 | sed 's/^/    /' | tail -30 || true
    fi
    echo ""
    echo "Possible causes: user missing / key not authorized / sshd down / firewall / transient network blip"
    exit 1
  fi
}

# ============================================================================
# Functions
# ============================================================================

# SSH options for run_on_host (VM_HOST_SSH_OPTS above); LogLevel=ERROR keeps ssh's
# notices out of the captured output.
SSH_OPTS="${VM_HOST_SSH_OPTS} -o LogLevel=ERROR"

# Namespaced resource names (allows parallel CI + local runs)
TAP_DEVICE="tap-vm-${VM_NAMESPACE}"
VM_NAME="${VM_HOSTNAME}-${VM_NAMESPACE}"
# Stable CI container names: ci-<repo>-<job>-<purpose>-<run> (lowercase, [a-z0-9-]).
CI_JOB="$(printf '%s' "${GITHUB_JOB:-local}" | tr 'A-Z_' 'a-z-')"
CI_RUN="${GITHUB_RUN_ID:-local}"
CI_LABELS=(--label ci.repo=hlctrl --label "ci.job=${CI_JOB}" --label "ci.run=${CI_RUN}")
CONTAINER_CI_TEST="ci-hlctrl-${CI_JOB}-citest-${CI_RUN}"
CONTAINER_WSLOAD="ci-hlctrl-${CI_JOB}-wsload-${CI_RUN}"

# Export namespace and test container name for docker-compose substitution
export VM_NAMESPACE CONTAINER_CI_TEST

# Docker Compose files
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.vm-test.yml"
# Use namespace as compose project name for container isolation
COMPOSE_PROJECT="hlctrl-vm-test-${VM_NAMESPACE}"

# Run a command on VM_HOST via SSH
# In CI the host checks every line of the script against an allowlist of the commands this
# file sends (AGENTS.md, *VM host*): a new or reworded host-side command here needs the
# owner to extend that allowlist first, or the VM tier fails with "ci-vm-gate: refused".
run_on_host() {
  debug "run_on_host: $*"
  local output
  # Feed the command to a remote `bash -s` over stdin rather than letting the
  # remote login shell interpret it. Commands use bash syntax; if VM_HOST_USER's
  # login shell is not bash (e.g. fish/zsh), parsing them directly would fail.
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

  for cmd in qemu-system-x86_64 qemu-img cloud-localds; do
    debug "Checking for ${cmd}..."
    if run_on_host "command -v ${cmd}" >/dev/null 2>&1; then
      echo "  ${cmd}"
    else
      echo "  ${cmd} not found"
      errors=$((errors + 1))
    fi
  done

  debug "Checking /dev/kvm..."
  if run_on_host "test -r /dev/kvm -a -w /dev/kvm" 2>/dev/null; then
    echo "  /dev/kvm accessible"
  else
    echo "  /dev/kvm not accessible (user needs kvm group)"
    errors=$((errors + 1))
  fi

  for dir in "${VM_IMAGE_DIR}" "${VM_RUN_DIR}"; do
    debug "Checking directory ${dir}..."
    if run_on_host "test -d '${dir}' -a -w '${dir}'" 2>/dev/null; then
      echo "  ${dir}"
    else
      echo "  ${dir} not accessible"
      errors=$((errors + 1))
    fi
  done

  if [[ -n "${VM_BRIDGE}" ]]; then
    debug "Checking bridge ${VM_BRIDGE}..."
    if run_on_host "ip link show '${VM_BRIDGE}'" >/dev/null 2>&1; then
      echo "  bridge ${VM_BRIDGE}"
    else
      echo "  bridge ${VM_BRIDGE} not found"
      errors=$((errors + 1))
    fi
  else
    echo "  user-mode networking (no bridge)"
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

  if [[ -n "${VM_BASE_IMAGE:-}" ]]; then
    echo "  Using pinned: ${VM_BASE_IMAGE}"
    return 0
  fi

  local base_image
  base_image=$(run_on_host "/usr/bin/ls --color=never -t '${VM_IMAGE_DIR}/${VM_BASE_IMAGE_NAME}'-*.qcow2 2>/dev/null | head -1" || true)

  if [[ -z "${base_image}" ]]; then
    echo "  No base image found in ${VM_IMAGE_DIR}"
    echo "  Expected: ${VM_BASE_IMAGE_NAME}-*.qcow2"
    return 1
  fi

  echo "  Found: ${base_image}"
  VM_BASE_IMAGE="${base_image}"
}

# Unique run ID for this session
RUN_ID=""

boot_vm() {
  echo "==> Booting VM on ${VM_HOST_ADDR}..."

  # VM_RUN_ID (optional) lets a caller that stops the VM from another job name the run.
  RUN_ID="${VM_RUN_ID:-$(date +%s)-$$}"
  [[ "${RUN_ID}" =~ ^[A-Za-z0-9-]+$ ]] || {
    echo "  ERROR: VM_RUN_ID '${RUN_ID}' may hold only letters, digits and '-'"
    return 1
  }
  debug "RUN_ID: ${RUN_ID}"

  # Persist RUN_ID so stop_vm (called in a separate invocation) can clean up
  # the exact disks belonging to this run rather than using bare globs that
  # collide with concurrent runs.
  local run_id_file="${SCRIPT_DIR}/.run_id_${VM_NAMESPACE}"
  echo "${RUN_ID}" >"${run_id_file}"
  debug "Persisted RUN_ID to ${run_id_file}"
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

  # Generate cloud-init ISO from the per-run template
  echo "  Generating cloud-init ISO..."
  local extra_key="${VM_EXTRA_SSH_KEY:-}"

  # Read the user-data template and substitute the two variables
  local user_data_template="${SCRIPT_DIR}/cloud-init/user-data.yaml.j2"
  if [[ ! -f "${user_data_template}" ]]; then
    echo "  ERROR: cloud-init template not found: ${user_data_template}"
    return 1
  fi
  local user_data
  user_data=$(sed \
    -e "s|{{ ssh_public_key }}|${ssh_pubkey}|g" \
    -e "s|{{ extra_ssh_key }}|${extra_key}|g" \
    "${user_data_template}")

  local meta_data
  meta_data="instance-id: ${VM_HOSTNAME}-${VM_NAMESPACE}-${RUN_ID}
local-hostname: ${VM_HOSTNAME}-${VM_NAMESPACE}"

  # The bridge NIC's MAC is unique per run and the guest is told it through cloud-init's
  # network-config (lib/bridge-net.sh). Only when a bridge is configured.
  local bridge_mac="" network_config="" write_network_config="" network_config_flag=""
  if [[ -n "${VM_BRIDGE}" ]]; then
    bridge_mac=$(bridge_mac_for "${VM_NAMESPACE}")
    debug "bridge MAC: ${bridge_mac}"
    network_config=$(bridge_network_config "${bridge_mac}")
    # Single-quoted on purpose: ${CLOUD_INIT_DIR} is expanded on the host, not here.
    # shellcheck disable=SC2016
    write_network_config='cat > "${CLOUD_INIT_DIR}/network-config" <<'"'"'NETWORKCONFIG_EOF'"'"'
'"${network_config}"'
NETWORKCONFIG_EOF'
    # shellcheck disable=SC2016
    network_config_flag='--network-config "${CLOUD_INIT_DIR}/network-config"'
  fi

  # Ship user-data and meta-data to the host, then generate the ISO
  run_on_host "
        CLOUD_INIT_DIR=\$(mktemp -d)
        cat > \"\${CLOUD_INIT_DIR}/meta-data\" <<'METADATA_EOF'
${meta_data}
METADATA_EOF
        cat > \"\${CLOUD_INIT_DIR}/user-data\" <<'USERDATA_EOF'
${user_data}
USERDATA_EOF
        ${write_network_config}
        cloud-localds ${network_config_flag} '${cloud_init_iso}' \"\${CLOUD_INIT_DIR}/user-data\" \"\${CLOUD_INIT_DIR}/meta-data\"
        rm -rf \"\${CLOUD_INIT_DIR}\"
    "

  # Setup tap device (only when bridge is configured)
  if [[ -n "${VM_BRIDGE}" ]]; then
    echo "  Setting up tap device ${TAP_DEVICE}..."
    run_on_host "sudo /usr/bin/ip link delete ${TAP_DEVICE} 2>/dev/null || true"
    run_on_host "sudo /usr/bin/ip tuntap add dev ${TAP_DEVICE} mode tap user ${VM_HOST_USER}"
    run_on_host "sudo /usr/bin/ip link set ${TAP_DEVICE} master ${VM_BRIDGE}"
    run_on_host "sudo /usr/bin/ip link set ${TAP_DEVICE} up"
  fi

  # Boot QEMU
  echo "  Starting QEMU..."
  local qemu_log="${VM_RUN_DIR}/qemu-${VM_NAMESPACE}.log"

  # Build user-mode netdev.  Bind to 0.0.0.0 so the guest SSH is reachable
  # from bridge-networked CI containers via the QEMU host's address.
  local user_netdev="user,id=net0"
  if [[ -n "${VM_QEMU_FWD_PORT:-}" ]]; then
    user_netdev="${user_netdev},hostfwd=tcp:0.0.0.0:${VM_QEMU_FWD_PORT}-:22"
  fi

  local tap_netdev=""
  if [[ -n "${VM_BRIDGE}" ]]; then
    tap_netdev="-netdev tap,id=net1,ifname=${TAP_DEVICE},script=no,downscript=no -device virtio-net-pci,netdev=net1,mac=${bridge_mac}"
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

  echo "  Verifying QEMU process..."
  sleep 3
  if ! run_on_host "pgrep -f 'qemu-system-x86_64.*${VM_NAME}'" >/dev/null 2>&1; then
    echo "  QEMU process not found - VM failed to start"
    echo "  Check ${VM_RUN_DIR}/qemu-${VM_NAMESPACE}.log for errors"
    return 1
  fi
  echo "  QEMU process running"
}

# Emit cheap network diagnostics for host:port.
net_diagnostics() {
  local host="$1" port="${2:-22}"
  echo "  --- net diagnostics ${host}:${port} @ $(date -u '+%H:%M:%SZ') ---"
  # Addresses, interfaces and routes are printed only with VM_DEBUG: CI logs of a public
  # repository must not carry the LAN's layout.
  if [[ "${VM_DEBUG}" -ge 1 ]]; then
    echo "    DNS: $(getent hosts "${host}" 2>/dev/null | awk '{print $1}' | paste -sd, - 2>/dev/null || echo RESOLVE-FAILED)"
  fi
  if timeout 5 bash -c "exec 3<>/dev/tcp/${host}/${port}" 2>/dev/null; then
    echo "    TCP/${port}: OPEN"
    exec 3>&- 2>/dev/null || true
  else
    echo "    TCP/${port}: UNREACHABLE (refused or timed out)"
  fi
  if command -v ping >/dev/null 2>&1; then
    ping -c1 -W2 "${host}" >/dev/null 2>&1 && echo "    ICMP: reply" || echo "    ICMP: no-reply"
  fi
  if [[ "${VM_DEBUG}" -ge 1 ]]; then
    echo "    ifaces: $(ip -br -4 addr 2>/dev/null | awk '{print $1"="$3}' | paste -sd' ' - 2>/dev/null || echo n/a)"
    echo "    default route: $(ip route show default 2>/dev/null | head -1 || echo n/a)"
  fi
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
      "${VM_GUEST_USER}@${VM_GUEST_ADDR}" \
      "test -f /run/cloud-init-complete" 2>&1); then
      echo "  SSH ready (attempt $((attempt + 1)))"
      return 0
    fi
    attempt=$((attempt + 1))
    if [[ $((attempt % 5)) -eq 1 ]]; then
      echo "  Attempt ${attempt}/${max_attempts}: ${err:-<no stderr>}"
    else
      echo "  Attempt ${attempt}/${max_attempts}..."
    fi
    [[ ${attempt} -eq 1 ]] && net_diagnostics "${VM_GUEST_ADDR}" "${VM_GUEST_PORT}"
    sleep 5
  done

  echo "  SSH failed to become ready after ${max_attempts} attempts"
  echo "  Last SSH error: ${err:-<no stderr>}"
  net_diagnostics "${VM_GUEST_ADDR}" "${VM_GUEST_PORT}"
  return 1
}

stop_vm() {
  echo "==> Stopping VM on ${VM_HOST_ADDR} (namespace: ${VM_NAMESPACE})..."

  debug "Killing QEMU processes matching ${VM_NAME}..."
  run_on_host "pkill -f 'qemu-system-x86_64.*${VM_NAME}' || true" 2>/dev/null || true

  local run_id_file="${SCRIPT_DIR}/.run_id_${VM_NAMESPACE}"
  local stored_run_id=""
  if [[ -f "${run_id_file}" ]]; then
    stored_run_id=$(cat "${run_id_file}")
    debug "Loaded RUN_ID=${stored_run_id} from ${run_id_file}"
  elif [[ -n "${RUN_ID:-}" ]]; then
    stored_run_id="${RUN_ID}"
    debug "Using in-process RUN_ID=${stored_run_id}"
  elif [[ "${VM_RUN_ID:-}" =~ ^[A-Za-z0-9-]+$ ]]; then
    stored_run_id="${VM_RUN_ID}"
    debug "Using VM_RUN_ID=${stored_run_id}"
  fi

  debug "Cleaning ephemeral disks..."
  if [[ -n "${stored_run_id}" ]]; then
    run_on_host "rm -f '${VM_RUN_DIR}/overlay-${stored_run_id}.qcow2'" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}/zfs-disk-${stored_run_id}.qcow2'" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}/btrfs-disk-${stored_run_id}.qcow2'" 2>/dev/null || true
    run_on_host "rm -f '${VM_RUN_DIR}/cloud-init-${stored_run_id}.iso'" 2>/dev/null || true
    rm -f "${run_id_file}" 2>/dev/null || true
  else
    echo "  WARNING: RUN_ID unknown -- falling back to glob cleanup (may affect concurrent runs)"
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

compose_up() {
  echo "==> Populating ci-workspace volume (project: ${COMPOSE_PROJECT})..."

  # Namespaced volume — isolated per run, cleaned up after
  local volume_name="ci-workspace-${VM_NAMESPACE}"

  # Preemptive cleanup — handle failed previous runs
  echo "  Cleaning up previous run..."
  docker compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v 2>/dev/null || true
  docker rm -f "${CONTAINER_CI_TEST}" "${CONTAINER_WSLOAD}" 2>/dev/null || true
  docker volume rm "${volume_name}" 2>/dev/null || true

  # Create fresh volume and populate with workspace contents.
  # The volume must contain:
  #   target/debug/hlctrl-mcp       — hlctrl-mcp binary
  #   target/debug/hlctrl           — hlctrl app binary (used by the cli suite via HLCTRL_BIN)
  #   integration-mcp               — stripped integration test binary (hlctrl-mcp suite)
  #   integration-compose           — stripped integration test binary (hlctrl-compose suite)
  #   integration-core              — stripped integration test binary (hlctrl-core suite)
  #   integration-cli               — stripped integration test binary (hlctrl-cli suite)
  #   .vm_ssh_keys/id_ed25519       — SSH private key for the test VM
  # These are produced by CI steps before calling compose_up; this function
  # tar-copies the workspace tree (minus .git and target/, bar the two binaries) so they
  # all arrive together.
  echo "  Creating volume ${volume_name}..."
  docker volume create "${volume_name}"

  echo "  Copying workspace to volume..."
  # Everything but .git, __pycache__/*.pyc and target/, plus the two binaries the suites
  # run as subprocesses (HLCTRL_BIN, HLCTRL_MCP_BIN in the compose file): target/ holds
  # gigabytes of build output the test container never reads. The integration-* test
  # binaries and the SSH keys sit outside target/ and travel with the rest.
  # GITHUB_WORKSPACE defaults to the workspace root if unset (local use).
  local ws="${GITHUB_WORKSPACE:-${WORKSPACE_ROOT}}" bin
  {
    find "${ws}" -mindepth 1 \
      \( -path "${ws}/.git" -o -path "${ws}/target" -o -name __pycache__ \) -prune -o \
      ! -name '*.pyc' -printf '%P\0'
    for bin in hlctrl hlctrl-mcp; do
      [[ -f "${ws}/target/debug/${bin}" ]] || {
        echo "  ERROR: ${ws}/target/debug/${bin} is missing; build it before --compose-up" >&2
        return 1
      }
      printf 'target/debug/%s\0' "${bin}"
    done
  } | tar -cf - -C "${ws}" --null --no-recursion -T - |
    docker run --rm -i --name "${CONTAINER_WSLOAD}" "${CI_LABELS[@]}" -v "${volume_name}:/data" alpine tar -xf - -C /data

  echo "  Volume ${volume_name} ready"
  echo "  Infrastructure ready"
}

compose_test() {
  echo "==> Running integration tests via docker-compose (project: ${COMPOSE_PROJECT})..."

  # Run the four test suites sequentially inside the ci-test container.
  # --ignored: run tests gated with #[ignore] (the VM-dependent tests).
  # --test-threads: 1 unless a suite says otherwise. The suites share one guest, and only
  # the compose suite has #[parallel] tests (its own uniquely named projects); the rest
  # are all #[serial]. COMPOSE_TEST_THREADS (default 3) bounds the compose suite.
  # --nocapture: surface eprintln! infrastructure validation output in CI logs.
  #
  # All suites run even if an earlier one fails, then the step fails at the
  # end if any did. Fail-fast (set -e) would hide later suites' failures behind
  # the first, turning each red suite into a separate ~40-min CI cycle to find.
  # Each test is #[serial] with RAII teardown, so suites don't contaminate.
  docker compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" run --rm -e COMPOSE_TEST_THREADS --name "${CONTAINER_CI_TEST}" "${CI_LABELS[@]}" ci-test \
    sh -c '
      rc=0
      run_suite() {
        echo "=== $1 ==="
        if "$2" --ignored --test-threads="${3:-1}" --nocapture; then
          echo "=== $1: PASS ==="
        else
          echo "=== $1: FAIL (exit $?) ==="
          rc=1
        fi
      }
      # core holds the node-helper suite (helper_*), which needs the guest
      # provisioned first (--provision-helper).
      run_suite "[1/4] core"    /workspace/integration-core
      run_suite "[2/4] mcp"     /workspace/integration-mcp
      run_suite "[3/4] compose" /workspace/integration-compose "${COMPOSE_TEST_THREADS:-3}"
      run_suite "[4/4] cli"     /workspace/integration-cli
      echo "=== SUITE SUMMARY: overall $( [ $rc -eq 0 ] && echo PASS || echo FAIL ) (rc=$rc) ==="
      exit $rc
    '
}

compose_down() {
  echo "==> Stopping test infrastructure (project: ${COMPOSE_PROJECT})..."
  local volume_name="ci-workspace-${VM_NAMESPACE}"

  docker compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v 2>/dev/null || true
  # Belt-and-suspenders: remove namespaced container and volume directly in case
  # compose missed them (e.g. a container exited uncleanly before compose knew).
  docker rm -f "${CONTAINER_CI_TEST}" 2>/dev/null || true
  docker volume rm "${volume_name}" 2>/dev/null || true
  echo "  Done"
}

run_test_local() {
  echo "==> Running hlctrl integration tests locally (cargo)..."

  local ssh_key="${VM_SSH_PRIVATE_KEY:-}"
  if [[ -z "${ssh_key}" ]]; then
    echo "  ERROR: VM_SSH_PRIVATE_KEY not set"
    return 1
  fi

  cd "${WORKSPACE_ROOT}"

  # Export the four env vars the Rust test harness reads
  export VM_GUEST_ADDR="${VM_GUEST_ADDR}"
  export VM_GUEST_PORT="${VM_GUEST_PORT}"
  export VM_GUEST_USER="${VM_GUEST_USER}"
  export VM_GUEST_SSH_KEY="${ssh_key}"

  # The binaries the cli and mcp suites run as subprocesses.
  cargo build -p hlctrl-cli -p hlctrl-mcp
  export HLCTRL_BIN="${WORKSPACE_ROOT}/target/debug/hlctrl"
  export HLCTRL_MCP_BIN="${WORKSPACE_ROOT}/target/debug/hlctrl-mcp"

  # Every suite runs even if an earlier one fails; the action fails at the end
  # if any did (as --compose-test does).
  local rc=0 crate
  for crate in hlctrl-core hlctrl-mcp hlctrl-compose hlctrl-cli; do
    echo "  Running ${crate} integration tests..."
    # Only the compose suite has #[parallel] tests (see its main.rs); the rest run one at a time.
    local threads=1
    [[ "${crate}" == hlctrl-compose ]] && threads="${COMPOSE_TEST_THREADS:-3}"
    if ! cargo test -p "${crate}" --test integration -- ${VM_TEST_FILTER:+"${VM_TEST_FILTER}"} \
      --ignored --test-threads="${threads}" --nocapture; then
      echo "  ${crate}: FAIL"
      rc=1
    fi
  done
  return ${rc}
}

# ============================================================================
# Actions
# ============================================================================

case "$ACTION" in
  test)
    # Full test cycle (local convenience only -- use discrete steps in CI)
    validate_config
    check_host_deps
    check_base_image
    boot_vm
    wait_for_ssh
    "${SCRIPT_DIR}/scripts/provision-helper.sh"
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
  provision-helper)
    "${SCRIPT_DIR}/scripts/provision-helper.sh"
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
