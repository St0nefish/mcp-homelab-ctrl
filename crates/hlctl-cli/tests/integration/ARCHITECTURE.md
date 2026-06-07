# VM Integration Tests - Architecture

## Overview

VM-based integration tests validate hlctl-compose against a real Docker Engine
running inside a QEMU guest VM. Tests run in-process: the Rust test binary
itself SSHes to the VM and drives hlctl-compose directly. No separate "deployer
container" or compose runner is needed.

## Test Model

```text
┌─────────────────────────────────────────┐
│  Rust test binary (cargo test)          │
│  crates/hlctl-cli/tests/integration/   │
│                                         │
│  - reads VM_GUEST_* env vars           │
│  - SSHes directly to the QEMU VM       │
│  - drives hlctl-compose in-process     │
│  - asserts on outcome                  │
└────────────────────┬────────────────────┘
                     │ SSH (VM_GUEST_ADDR:VM_GUEST_PORT)
                     ▼
┌─────────────────────────────────────────┐
│  QEMU VM (Ubuntu 24.04)                 │
│  - Docker Engine + compose plugin       │
│  - deploy user (docker group)           │
│  - pre-pulled test images               │
│  - single root disk (qcow2 overlay)     │
└─────────────────────────────────────────┘
```

The test binary reads `VM_GUEST_SSH_KEY`, `VM_GUEST_ADDR`, `VM_GUEST_PORT`, and
`VM_GUEST_USER` from the environment to construct SSH connections. These are set
by `vm-test.sh` (in CI) or `vm-local-test.sh` (locally).

## QEMU Lifecycle

VM lifecycle is managed by `vm-test.sh` (run on the CI runner or dev workstation):

- `vm-test.sh --boot` - SSH to VM_HOST, run QEMU in background (single overlay disk)
- `vm-test.sh --wait-ssh` - Wait for VM SSH to be ready
- `vm-test.sh --test-local` - Run `cargo test -p hlctl-cli --test integration`
- `vm-test.sh --stop` - SSH to VM_HOST, stop QEMU, cleanup ephemeral disks

## CI Pipeline Flow

```text
1. build-base job (on demand): Build base-ubuntu-docker-*.qcow2 via vm-build-base.sh
2. integration-tests job:
   a. Cleanup any leftover VMs
   b. Boot VM via vm-test.sh --boot
   c. Wait for SSH via vm-test.sh --wait-ssh
   d. Run tests: cargo test -p hlctl-cli --test integration -- --ignored --test-threads=1
   e. Stop VM and cleanup (always, even on failure)
3. release job: Add version/latest tags, push git tag
```

CI runs with `VM_BRIDGE` empty (user-mode-only networking) — see @CLAUDE.md for why.
The Rust test binary connects via `VM_HOST_ADDR:VM_GUEST_PORT` (QEMU's user-mode
port-forward, bound on `0.0.0.0`).

## Guest VM — Docker-only

The base image (`base-ubuntu-docker-*.qcow2`) provides:

- Ubuntu 24.04 LTS
- Docker Engine (`docker-ce`) + compose plugin (`docker-compose-plugin`)
- `deploy` user in the `docker` group (no sudo needed for docker commands)
- `openssh-server`, `qemu-guest-agent`, `rsync`, `git`, `python3`
- Pre-pulled test images (alpine, busybox, nginx, redis, python, curl)
- `systemd-networkd-wait-online --any` (prevents boot hang on optional NIC2)
- Netplan dual-NIC config (MAC-based, `eth-internal` + `eth-lan`)

No ZFS, no btrfs, no extra disks — hlctl-compose is a docker-compose
orchestrator and needs only a working Docker daemon.

## Test Fixtures

Source-controlled in `tests/integration/fixtures/` (created by the Rust tests agent):

- Compose project definitions used by the in-process tests
- Tests create, deploy, and verify docker compose projects on the guest VM via SSH

## Network Architecture

See @CLAUDE.md for:

- Dual-NIC setup (user-mode + bridge+tap)
- Cloud-init SSH key configuration
- Critical warnings about network interfaces

## Environment Variables

### VM_HOST_* - The hypervisor running QEMU

- `VM_HOST_ADDR` - Hostname of QEMU host (default: `localhost`)
- `VM_HOST_USER` - SSH user for QEMU host (default: `deployer`)
- `VM_HOST_SSH_KEY` - Optional SSH key path for host access

### VM_GUEST_* - The test VM guest

- `VM_GUEST_ADDR` - Hostname to reach VM — set to `VM_HOST_ADDR` in CI so the
  test binary reaches the QEMU host's user-mode port-forward directly
- `VM_GUEST_PORT` - SSH port for VM — a unique high port computed per run
  (20000–39999) and exported to QEMU (`VM_QEMU_FWD_PORT`)
- `VM_GUEST_USER` - SSH user inside VM (default: `deploy`)
- `VM_GUEST_SSH_KEY` - Path to SSH private key for VM access (read by Rust harness)

### QEMU host paths

- `VM_IMAGE_DIR` - Where base images are stored (default: `/var/lib/qemu/images`)
- `VM_RUN_DIR` - Where ephemeral disks go (overlay + cloud-init ISO per run)

### Namespace

- `VM_NAMESPACE` - Isolates resources for parallel runs (default: `ci`)
  Namespaced: tap device (`tap-vm-ci`), VM name (`hlctl-vm-ci`), run ID files

### Base image

- `VM_BASE_IMAGE_NAME` - Image name prefix (default: `base-ubuntu-docker`)
- `VM_BASE_IMAGE` - Optional: pin a specific image path (overrides auto-pick)
