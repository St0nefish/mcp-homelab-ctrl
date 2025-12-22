# Testing Guide

This project has two test tiers: unit tests and integration tests. **All tests run inside Docker containers.**

## Quick Reference

```bash
make test-typecheck        # Run mypy type checking
make test-unit             # Unit tests (includes typecheck)
make test                  # Same as test-unit
make test-integration      # Integration tests (auto-detects CI vs local)
```

## Unit Tests

Fast, mocked tests for individual modules.

**Location:** `deployer/tests/test_*.py`

**Run:**
```bash
make test-unit
```

**Characteristics:**
- Run in dev container
- All external dependencies mocked (SSH, Docker, filesystem)
- Fast execution (< 5 seconds)
- Type checking via mypy in strict mode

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

Tests against a QEMU VM with ZFS and Btrfs filesystems.

**Location:** `deployer/tests/integration/`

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

- `deployer/tests/integration/vm.conf.local` configured
- SSH access to VM host

### What Integration Tests Cover

- **ZFS operations**: Pool creation, dataset management, snapshots, rollback
- **Btrfs operations**: Subvolume creation, snapshots, rollback
- **Directory backend**: Plain directories with git-based rollback
- **Full deployment lifecycle**: v1 → v2 update → broken → rollback
- **Multi-backend scenarios**: Mixed storage backends on same node
- **Environment variable handling**: Full 3-tier cascade
- **Healthchecks**: Docker and SSH-based health verification

### Test Fixtures

**Fixtures:** `deployer/tests/integration/fixtures/`
- `project-v1/`, `project-v2/`, `project-v2-broken/` - Update/rollback flow
- `multi-backend/` - Comprehensive backend testing:
  - `zfs-basic/`, `zfs-webapp/` - ZFS-backed services
  - `btrfs-basic/`, `btrfs-webapp/` - Btrfs-backed services
  - `dir-basic/`, `dir-webapp/` - Directory-backed services

## Pytest Markers

```python
@pytest.mark.integration  # All integration tests
@pytest.mark.vm           # VM-based tests
@pytest.mark.zfs          # ZFS-specific tests
@pytest.mark.btrfs        # Btrfs-specific tests
@pytest.mark.deployment   # Full deployment flow tests
```

**Running by marker:**
```bash
# Inside dev container
pytest -m "not integration"        # Unit tests only
pytest -m integration              # All integration tests
pytest -m zfs                      # ZFS tests only
pytest -m "vm and deployment"      # VM deployment tests
```

## Type Checking

Strict mypy configuration enforced:

```toml
[tool.mypy]
python_version = "3.10"
strict = true
disallow_untyped_defs = true
disallow_any_unimported = true
no_implicit_optional = true
```

**Run:**
```bash
make test-typecheck
```

Must pass with zero errors before committing.

## Test Configuration

### pyproject.toml

```toml
[tool.pytest.ini_options]
testpaths = ["deployer/tests"]
python_files = "test_*.py"
markers = [
    "integration: marks tests as integration tests",
    "vm: marks tests that run against QEMU VM",
    "zfs: marks tests that require ZFS filesystem",
    "btrfs: marks tests that require btrfs filesystem",
    "deployment: marks tests that exercise full deployment flow",
]
```

### VM Configuration

**Base config:** `deployer/tests/integration/vm.conf`
**Local overrides:** `deployer/tests/integration/vm.conf.local`

Key variables:
```bash
VM_HOST_ADDR="localhost"      # QEMU hypervisor address
VM_HOST_USER="deployer"       # SSH user on hypervisor
VM_GUEST_ADDR="localhost"     # VM address from test perspective
VM_GUEST_PORT="2222"          # VM SSH port (forwarded)
VM_GUEST_USER="deploy"        # SSH user inside VM
```

## Troubleshooting

### Unit tests fail with import errors

Check for accidental local installs:
```bash
find . -name "*.egg-info" -type d
```
Delete any found and rebuild dev container: `make dev-build`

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
