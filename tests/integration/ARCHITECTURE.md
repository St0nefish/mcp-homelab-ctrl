# VM Integration Tests - Architecture

## Overview

VM-based integration tests validate the deployer against real ZFS/btrfs filesystems. Tests run in a CI container that orchestrates deployments to a QEMU VM via the production deployer image.

## Container Architecture

### Named Volume: `ci-workspace-${VM_NAMESPACE}`

Namespaced volume (avoids collisions on shared Docker host, e.g., `ci-workspace-ci`):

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

CI runs all containers on the default bridge network (no host networking). The VM guest is reached via QEMU's user-mode port-forward bound on the QEMU host (`VM_HOST_ADDR`) at `VM_GUEST_PORT` (a unique high port computed per run). NIC2 (bridge+tap / LAN IP) is retained for interactive debugging from other machines but is not used by CI.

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

VM lifecycle is managed by `vm-test.sh` (run on CI runner, not in container):

- `vm-test.sh --boot` - SSH to VM_HOST, run QEMU in background
- `vm-test.sh --wait-ssh` - Wait for VM SSH to be ready
- `vm-test.sh --stop` - SSH to VM_HOST, stop QEMU, cleanup ephemeral disks

These just need SSH access to VM_HOST.

## Test Progression

Tests are organized by module, simpler cases first:

**Smoke tests** (`smoke.rs`): `test_ssh_connectivity`, `test_zfs_available`, `test_btrfs_available`, `test_docker_available`

**CLI tests** (`cli.rs`): `test_validate_valid_compose`, `test_validate_invalid_compose`, `test_dry_run_no_changes`

**ZFS tests** (`zfs.rs`): Dataset creation, properties, snapshots, rollback, cleanup

**Btrfs tests** (`btrfs.rs`): Subvolume creation, snapshots, rollback, cleanup

**Deployment lifecycle** (`deployment.rs`): `test_deployment_lifecycle_zfs` — full v1 → v2 → broken → rollback flow

**Multi-backend tests** (`multi_backend.rs`): All storage backends, env cascade, service filtering, disabled projects, SSH healthchecks

**Healthcheck types** (`healthcheck_types.rs`): Container and command healthcheck success/failure

**Error scenarios** (`error_scenarios.rs`): Permission denied handling, clear error messages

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

- `VM_GUEST_ADDR` - Hostname to reach VM — set to `VM_HOST_ADDR` in CI so containers
  reach the QEMU host's user-mode port-forward directly (no host networking needed)
- `VM_GUEST_PORT` - SSH port for VM — a unique high port computed per run (20000–39999)
  and exported to both QEMU (`VM_QEMU_FWD_PORT`) and the containers (`VM_GUEST_PORT`)
- `VM_GUEST_USER` - SSH user inside VM (default: `deploy`)
