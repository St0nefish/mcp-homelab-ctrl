# VM Integration Tests - Architecture

## Overview

VM-based integration tests validate the deployer against real ZFS/btrfs filesystems. Tests run in a CI container that orchestrates deployments to a QEMU VM via the production deployer image.

## Container Architecture

### Named Volume: `homelab-deployer`

Project-specific volume (avoids collisions on shared Docker host):

- Persists git checkout between CI runs for faster fetch+reset vs full clone
- Shared between ci-test and deployer containers
- Single Gitea runner means no concurrent job conflicts

### Compose-based Infrastructure

`docker-compose.vm-test.yml` defines two services sharing the volume:

```text
┌─────────────────────────────────────┐
│  ci-test container                  │
│  - mounts homelab-deployer:/workspace
│  - mounts /var/run/docker.sock      │
│  - runs integration tests, execs into deployer │
└─────────────────────────────────────┘
            │
            │ docker exec deployer-test homelab-deploy deploy project ...
            ▼
┌─────────────────────────────────────┐
│  deployer container (long-running)  │
│  - mounts homelab-deployer:/deploy  │
│  - exec'd multiple times per test   │
│  - rsyncs fixtures to VM            │
│  - runs docker compose on VM        │
└─────────────────────────────────────┘
```

Using a single long-running deployer container with exec avoids container startup overhead for each deployment phase (v1 → v2 → rollback).

### CI Test Image

The ci-test container uses a pre-built image (`ci-test-image/Dockerfile`) with:

- Alpine + static Rust test binary (mounted at runtime via volume)
- `openssh-client` for SSH connections
- `docker-cli` for exec'ing into the deployer container

The image is rebuilt automatically when `ci-test-image/` changes.

## CI Pipeline Flow

```text
1. build job: Build deployer image (sha tag)
2. build-ci-test-image job: Rebuild ci-test image if changed (runs in parallel)
3. integration-tests job (after both complete):
   a. Cleanup any leftover VMs/containers
   b. Boot VM via vm-test.sh --boot
   c. Pull deployer and ci-test images
   d. Start compose infrastructure (vm-test.sh --compose-up)
   e. Run tests (vm-test.sh --compose-test)
   f. Stop VM and cleanup (always, even on failure)
4. release job: Add version/latest tags, push git tag
```

When `VM_HOST_ADDR=localhost` (default), the CI container uses `--network=host` so SSH to localhost reaches the Docker host.

## Test Fixtures

Source-controlled in `tests/integration/fixtures/`:

- `project-v1/` - initial deployment
- `project-v2/` - update deployment
- `project-v2-broken/` - triggers rollback

Fixtures are already in the volume (part of repo checkout). Tests use `--base-dir` to point deployer at the fixture path:

```bash
deployer deploy node vm-node --base-dir /deploy/tests/integration/fixtures/project-v1
```

## QEMU Lifecycle

Separate scripts handle VM boot/stop (run on CI runner, not in container):

- `vm-boot.sh` - SSH to VM_HOST, run QEMU in background, wait for SSH ready
- `vm-stop.sh` - SSH to VM_HOST, stop QEMU, cleanup ephemeral disks

These just need SSH access to VM_HOST.

## Test Progression

Tests are incremental - simpler cases first:

**Phase 1: Fresh deployments**

- `test_deploy_fresh_zfs` - deploy new project to `/testpool/deployments/`
- `test_deploy_fresh_btrfs` - deploy new project to `/testbtrfs/deployments/`

**Phase 2: Updates**

- `test_update_zfs` - deploy v1, then v2, verify update worked
- `test_update_btrfs` - same on btrfs

**Phase 3: Rollbacks**

- `test_rollback_zfs` - deploy v1, deploy v2 (fails), verify rollback to v1
- `test_rollback_btrfs` - same on btrfs

## Network Architecture

See @CLAUDE.md for:

- Dual-NIC setup (user-mode + bridge+tap)
- Cloud-init SSH key configuration
- Critical warnings about network interfaces

## Environment Variables

### VM_HOST_* - The hypervisor running QEMU

- `VM_HOST_ADDR` - Hostname of QEMU host (default: `localhost`)
- `VM_HOST_USER` - SSH user for QEMU host (default: `deployer`)

### VM_GUEST_* - The test VM guest

- `VM_GUEST_ADDR` - Hostname to reach VM (default: `localhost` via port forward)
- `VM_GUEST_PORT` - SSH port for VM (default: `2222`)
- `VM_GUEST_USER` - SSH user inside VM (default: `deploy`)
