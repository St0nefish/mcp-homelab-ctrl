# Testing Guide

This project has two test tiers: unit tests (Rust) and integration tests (Rust, run against a QEMU VM).

## Quick Reference

```bash
make clippy                # Clippy lint checks
make test                  # Unit tests (cargo test)
make test-integration      # Integration tests (auto-detects CI vs local)
```

## Unit Tests

Inline Rust tests in each source module.

**Location:** `src/*.rs` (via `#[cfg(test)]` modules)

**Run:**

```bash
make test    # or: cargo test
```

**Characteristics:**

- All external dependencies mocked
- Fast execution
- Clippy with `-D warnings` enforced in CI

**Coverage:**

- Configuration parsing and validation
- CLI command parsing
- Deployment orchestration logic
- Storage managers (ZFS, Btrfs, directory)
- SSH operations (mocked)
- Docker operations (mocked)
- Environment variable merging
- Healthcheck implementations

## Integration Tests

Rust integration tests that exercise the compiled deployer binary against a QEMU VM with ZFS and Btrfs filesystems.

**Location:** `tests/integration/`

### Running Tests

The test runner auto-detects whether you're in CI or local development:

```bash
make test-integration              # Run all integration tests
make test-integration-zfs          # Run ZFS tests only
make test-integration-btrfs        # Run btrfs tests only
make test-integration-multi_backend # Run multi-backend tests
```

**Debugging:**

```bash
make test-integration-shell    # Boot VM and get shell access (local only)
make test-integration-cleanup  # Clean up leftover VMs/containers
```

### Local Development Prerequisites

- `tests/integration/vm.conf.local` configured
- SSH access to VM host

### What Integration Tests Cover

- **ZFS operations**: Pool creation, dataset management, snapshots, rollback
- **Btrfs operations**: Subvolume creation, snapshots, rollback
- **Directory backend**: Plain directories with git-based rollback
- **Full deployment lifecycle**: v1 -> v2 update -> broken -> rollback
- **Multi-backend scenarios**: Mixed storage backends on same node
- **Environment variable handling**: Full 4-level cascade (global → node → auto-injected → project)
- **Healthchecks**: docker, sidecar, command-host, and command-container health verification
- **Error scenarios**: Permission denied, broken healthchecks
- **CLI validation**: Compose validation, dry-run mode

### Test Fixtures

**Shared fixtures:** `tests/fixtures/` (node configs, `global.env`)

**Integration fixtures:** `tests/integration/fixtures/`

- `project-v1/`, `project-v2/`, `project-v2-broken/` - Update/rollback flow
- `multi-backend/` - Comprehensive backend testing:
  - `zfs-basic/`, `zfs-webapp/` - ZFS-backed services
  - `btrfs-basic/`, `btrfs-webapp/` - Btrfs-backed services
  - `dir-basic/`, `dir-webapp/` - Directory-backed services
  - `healthcheck-command/`, `healthcheck-container/`, `healthcheck-ssh/` - Healthcheck types (`command-container`, `sidecar`, `command-host`)
  - `service-filter/` - Service array filtering
  - `disabled-app/` - Disabled project handling
- `error-scenarios/` - Error handling tests:
  - `healthcheck-container-broken/` - Broken healthcheck detection
  - `permission-denied/` - Permission error handling

## VM Configuration

**Base config:** `tests/integration/vm.conf`
**Local overrides:** `tests/integration/vm.conf.local`

Key variables:

```bash
VM_HOST_ADDR="localhost"      # QEMU hypervisor address
VM_HOST_USER="deployer"       # SSH user on hypervisor
VM_GUEST_ADDR="localhost"     # VM address from test perspective
VM_GUEST_PORT="2222"          # VM SSH port (forwarded)
VM_GUEST_USER="deploy"        # SSH user inside VM
VM_NAMESPACE="local"          # Namespace for container/volume isolation
VM_QEMU_MEMORY="2048"        # VM memory in MB
VM_QEMU_CPUS="2"             # VM CPU count
VM_IMAGE_DIR=""               # Directory for VM disk images
VM_RUN_DIR=""                 # Directory for VM runtime files
VM_BRIDGE=""                  # Network bridge for LAN access
```

## Troubleshooting

### Integration tests fail to connect

1. Check VM host is accessible: `ssh $VM_HOST_USER@$VM_HOST_ADDR`
2. Check `vm.conf.local` exists and is configured
3. Try manual cleanup: `make test-integration-cleanup`

### Integration tests fail with storage errors

The VM may have residual state. Clean and retry:

```bash
make test-integration-cleanup
make test-integration
```
