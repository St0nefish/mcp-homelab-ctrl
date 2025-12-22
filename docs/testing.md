# Testing Guide

This project has three test tiers: unit tests, Docker-in-Docker (DinD) integration tests, and VM-based integration tests. **All tests run inside Docker containers.**

## Quick Reference

```bash
make test-typecheck    # Run mypy type checking
make test-unit         # Unit tests (includes typecheck)
make test-integration  # DinD integration tests
make test              # All tests (unit + DinD integration)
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

## DinD Integration Tests

Tests against a Docker-in-Docker container simulating a real deployment target.

**Location:** `deployer/tests/integration/test_integration_*.py`

**Run:**
```bash
make test-integration
```

**What it tests:**
- SSH connectivity and key setup
- Basic project deployment
- Environment variable cascade (global → node → project)
- Docker Compose validation
- Healthcheck verification (Docker and SSH-based)
- Multi-container deployments
- Service filtering

**Infrastructure:**
- Custom DinD container with SSH server and Docker
- Orchestrated via `docker-compose.test.yml`
- Automatic SSH key generation
- Full cleanup on exit

**Limitations:**
- No real ZFS/Btrfs filesystems
- Cannot test snapshot/rollback functionality

## VM Integration Tests

Tests against a QEMU VM with real ZFS and Btrfs filesystems.

**Location:** `deployer/tests/integration/vm/`

### Local Development

**Prerequisites:**
- `deployer/tests/integration/vm/vm.conf.local` configured (already set up for charlie)
- SSH access to VM host

**Run all tests:**
```bash
make vm-local
```

**Run specific test:**
```bash
make vm-local-test TEST=zfs        # ZFS tests only
make vm-local-test TEST=btrfs      # Btrfs tests only
make vm-local-test TEST=multi_backend  # Multi-backend tests
make vm-local-test TEST=deployment     # Deployment flow tests
```

**Debugging:**
```bash
make vm-local-shell        # Boot VM and get shell access
make vm-local-nocleanup    # Run tests, keep VM for inspection
make vm-local-cleanup      # Clean up leftover VMs/containers
```

### CI Pipeline (Gitea Actions)

CI uses these targets automatically:
```bash
make vm-test       # Full cycle: boot, test, cleanup
make vm-boot       # Just boot VM
make vm-pytest     # Run pytest (VM must be running)
make vm-stop       # Stop VM
make vm-clean      # Full cleanup
```

### What VM Tests Cover

- **Real ZFS operations**: Pool creation, dataset management, snapshots, rollback
- **Real Btrfs operations**: Subvolume creation, snapshots, rollback
- **Directory backend**: Plain directories with git-based rollback
- **Full deployment lifecycle**: v1 → v2 update → broken → rollback
- **Multi-backend scenarios**: Mixed storage backends on same node
- **Environment variable handling**: Full 3-tier cascade
- **Healthchecks**: Docker and SSH-based health verification

### Test Fixtures

**DinD fixtures:** `deployer/tests/fixtures/nodes/test-node/`
- `test-app-basic/` - Simple deployment
- `test-app-with-env/` - Environment variable testing
- `test-app-disabled/` - Disabled project testing
- `test-app-healthcheck/` - Docker healthcheck
- `test-app-healthcheck-ssh/` - SSH healthcheck

**VM fixtures:** `deployer/tests/integration/vm/fixtures/`
- `project-v1/`, `project-v2/`, `project-v2-broken/` - Update/rollback flow
- `multi-backend/` - Comprehensive backend testing:
  - `zfs-basic/`, `zfs-webapp/` - ZFS-backed services
  - `btrfs-basic/`, `btrfs-webapp/` - Btrfs-backed services
  - `dir-basic/`, `dir-webapp/` - Directory-backed services

## Pytest Markers

```python
@pytest.mark.integration  # All integration tests
@pytest.mark.dind         # Docker-in-Docker tests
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
    "dind: marks tests that run against Docker-in-Docker",
    "vm: marks tests that run against QEMU VM",
    "zfs: marks tests that require ZFS filesystem",
    "btrfs: marks tests that require btrfs filesystem",
    "deployment: marks tests that exercise full deployment flow",
]
```

### VM Configuration

**Base config:** `deployer/tests/integration/vm/vm.conf`
**Local overrides:** `deployer/tests/integration/vm/vm.conf.local`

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

### DinD tests hang

Check Docker daemon is running and has enough resources. Try cleanup:
```bash
make clean
```

### VM tests fail to connect

1. Check VM host is accessible: `ssh $VM_HOST_USER@$VM_HOST_ADDR`
2. Check `vm.conf.local` exists and is configured
3. Try manual cleanup: `make vm-local-cleanup`

### VM tests fail with storage errors

The VM may have residual state. Clean and retry:
```bash
make vm-local-cleanup
make vm-local
```
