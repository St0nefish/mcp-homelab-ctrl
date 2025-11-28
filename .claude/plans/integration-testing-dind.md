# homelab-deployer Testing Plan

**Created**: 2025-11-26
**Status**: In Progress
**Goal**: Comprehensive testing to validate readiness for homelab integration

## Process

**One test file at a time, run `make test` and ensure all pass before moving on.**

This ensures:
- Type errors are caught immediately (mypy runs first)
- Tests are validated incrementally
- Issues don't compound across multiple files

## Current State

### Project Overview
- Python-based Docker Compose deployment orchestrator
- Type-safe design with mypy strict mode + Pydantic
- SSH-based remote execution (subprocess, not Paramiko)
- 7-level environment variable merging
- ZFS dataset support with properties
- Priority-based deployment ordering

### Test Coverage

| Module | Lines | Tests | Status |
|--------|-------|-------|--------|
| `config.py` | ~80 | ✅ Has tests | Pre-existing |
| `env_merger.py` | ~60 | ✅ Has tests | Pre-existing |
| `ssh.py` | ~100 | ✅ Has tests | **Done** (20 tests) |
| `validation.py` | ~60 | ✅ Has tests | **Done** (12 tests) |
| `zfs.py` | ~120 | ✅ Has tests | **Done** (10 tests) |
| `deployment.py` | ~100 | ✅ Has tests | **Done** (21 tests) |
| `node_deployment.py` | ~80 | ✅ Has tests | **Done** (15 tests) |
| `cli.py` | ~100 | ✅ Has tests | **Done** (16 tests) |
| `output.py` | ~30 | ✅ Has tests | **Done** (10 tests) |
| `remote/docker_manager.py` | ~100 | ❌ No tests | Via integration |
| `remote/zfs_manager.py` | ~60 | ❌ No tests | Via integration |

**Progress: 118 tests passing (was 14)**

---

## Phase 1: Unit Tests (Mocked)

### 1.1 SSH Operations (`test_ssh.py`) ✅ DONE - 20 tests
### 1.2 Validation (`test_validation.py`) ✅ DONE - 12 tests
### 1.3 ZFS Manager (`test_zfs.py`) ✅ DONE - 10 tests
### 1.4 Deployment Orchestrator (`test_deployment.py`) ✅ DONE - 21 tests
### 1.5 Node Deployment (`test_node_deployment.py`) ✅ DONE - 15 tests

---

## Phase 2: Integration Tests (Docker-in-Docker)

### 2.1 Architecture

**Approach**: Docker-in-Docker (DinD) container as deployment target

The test infrastructure runs a container with:
- **SSH daemon** (OpenSSH) on port 2222
- **Docker daemon** (DinD) for container orchestration
- **Python 3** for remote utilities
- **SSH key auth** pre-configured
- `/opt/homelab/bin` directory for remote utilities

**Why DinD?**
- Self-contained, no external dependencies
- Fast iteration (no image rebuild needed for code changes)
- CI-friendly (GitHub Actions supports DinD)
- Isolated from host system

**ZFS Limitation**: ZFS requires kernel modules and cannot run in containers.
ZFS commands are verified via unit test mocks. Manual testing against a real
ZFS host (e.g., `charlie`) can be done separately if needed.

### 2.2 Directory Structure

```
tests/
├── integration/
│   ├── conftest.py                     # DinD fixture, SSH keys, cleanup
│   ├── test_integration_ssh.py         # SSH connectivity, rsync, commands
│   ├── test_integration_deploy.py      # Single project deployment
│   └── test_integration_node.py        # Multi-project node deployment
└── fixtures/
    └── test-node/
        ├── deploy.json                 # Node config (host: localhost, port: 2222)
        ├── test-app-basic/
        │   ├── deploy.json             # Minimal config
        │   └── docker-compose.yml      # nginx hello-world
        ├── test-app-with-env/
        │   ├── deploy.json
        │   ├── docker-compose.yml      # App that echoes env vars
        │   └── project.env             # Test environment variables
        ├── test-app-priority/
        │   ├── deploy.json             # priority: 10 (runs first)
        │   └── docker-compose.yml
        └── test-app-disabled/
            ├── deploy.json             # enabled: false
            └── docker-compose.yml
```

### 2.3 Test Container

**Dockerfile** (`tests/integration/Dockerfile.test-node`):
- Base: `docker:dind`
- Add: OpenSSH server, Python 3
- Configure: SSH key auth, create deploy user
- Expose: Port 22 (mapped to 2222 on host)

**docker-compose.test.yml**:
```yaml
services:
  test-node:
    build:
      context: tests/integration
      dockerfile: Dockerfile.test-node
    privileged: true  # Required for DinD
    ports:
      - "2222:22"
    volumes:
      - test-node-docker:/var/lib/docker
    healthcheck:
      test: ["CMD", "docker", "info"]
      interval: 5s
      timeout: 10s
      retries: 5

volumes:
  test-node-docker:
```

### 2.4 Pytest Fixtures (`conftest.py`)

```python
@pytest.fixture(scope="session")
def test_node():
    """Start DinD container, yield when ready, cleanup after."""
    # Start container
    # Wait for healthcheck
    # Sync remote utilities
    yield node_info
    # Stop and remove container

@pytest.fixture
def ssh_client(test_node):
    """Provide connected SSH client."""
    client = SSHClient(test_node.host, test_node.user, test_node.port)
    yield client
    client.close()

@pytest.fixture
def test_project_dir(tmp_path, test_node):
    """Create temporary project structure for testing."""
    # Copy fixtures to tmp_path
    # Return path to test-node directory
```

### 2.5 Test Cases

#### SSH Integration (`test_integration_ssh.py`)
- [ ] `test_ssh_connect` - Establish SSH connection to DinD
- [ ] `test_ssh_run_command` - Execute `echo hello` remotely
- [ ] `test_ssh_run_command_failure` - Handle failed command
- [ ] `test_ssh_rsync_files` - Sync directory to remote
- [ ] `test_ssh_write_remote_file` - Write file via SSH
- [ ] `test_ssh_prepare_directory` - Create dir with permissions

#### Deploy Integration (`test_integration_deploy.py`)
- [ ] `test_deploy_basic_project` - Deploy nginx, verify running
- [ ] `test_deploy_with_env_vars` - Deploy app, verify env injection
- [ ] `test_deploy_updates_existing` - Redeploy, verify updated
- [ ] `test_deploy_skips_disabled` - Disabled project not deployed
- [ ] `test_deploy_syncs_files` - Verify compose file on remote

#### Node Integration (`test_integration_node.py`)
- [ ] `test_node_deploy_all` - Deploy all enabled projects
- [ ] `test_node_deploy_priority_order` - Verify priority ordering
- [ ] `test_node_deploy_skips_disabled` - Disabled projects skipped
- [ ] `test_node_deploy_continues_on_failure` - One failure doesn't stop others

### 2.6 Implementation Order

1. Create `Dockerfile.test-node` (DinD + SSH + Python)
2. Create `docker-compose.test.yml`
3. Create test fixtures (node config, test projects)
4. Write `conftest.py` with DinD fixture
5. Write `test_integration_ssh.py` - verify SSH works
6. Write `test_integration_deploy.py` - verify single deploy
7. Write `test_integration_node.py` - verify multi-project deploy
8. Add `make test-integration` target
9. Update CI to run integration tests

---

## Phase 3: End-to-End Validation

### 3.1 Manual Smoke Test Checklist
- [ ] `homelab-deploy --help` displays help
- [ ] `homelab-deploy --version` shows version
- [ ] `homelab-deploy setup-ssh <node>` syncs utilities
- [ ] `homelab-deploy validate <node> <project>` validates compose
- [ ] `homelab-deploy deploy project <node> <project>` deploys
- [ ] `homelab-deploy deploy node <node>` deploys all projects
- [ ] Priority ordering works (infra before apps)
- [ ] Environment merging works (secrets override base)
- [ ] Disabled projects are skipped

### 3.2 CI Pipeline Validation
- [ ] `make typecheck` passes
- [ ] `make test` passes (unit + integration)
- [ ] Docker image builds successfully
- [ ] Image runs and shows help

### 3.3 Real Deployment Test (Post-Integration)
- [ ] Deploy to staging node
- [ ] Verify containers running
- [ ] Verify environment variables correct
- [ ] Verify file permissions correct
- [ ] Test rollback/redeploy

---

## Implementation Order

1. ~~**Phase 1.1**: SSH unit tests~~ ✅ DONE
2. ~~**Phase 1.2**: Validation unit tests~~ ✅ DONE
3. ~~**Phase 1.3**: ZFS unit tests~~ ✅ DONE
4. ~~**Phase 1.4**: Deployment unit tests~~ ✅ DONE
5. ~~**Phase 1.5**: Node deployment unit tests~~ ✅ DONE
6. ~~**Phase 1.6**: CLI unit tests~~ ✅ DONE
7. ~~**Phase 1.7**: Output unit tests~~ ✅ DONE
8. **Phase 2.1**: DinD test container setup ← NEXT
9. **Phase 2.2**: Test fixtures (node config, test projects)
10. **Phase 2.3**: Integration test conftest.py
11. **Phase 2.4**: SSH integration tests
12. **Phase 2.5**: Deploy integration tests
13. **Phase 2.6**: Node integration tests
14. **Phase 2.7**: Makefile targets and CI updates
15. **Phase 3**: Manual validation and CI verification

---

## Success Criteria

- [ ] All unit tests pass (`make test`)
- [ ] Type checking passes (`make typecheck`)
- [ ] Integration tests pass against test-node
- [ ] Manual smoke tests complete
- [ ] CI pipeline green
- [ ] Ready for homelab integration

---

## Notes

- **ZFS**: Cannot run in Docker (requires kernel modules). Unit tests mock ZFS commands.
  Manual testing against real ZFS host (e.g., `charlie`) can verify actual behavior.
- **Blue-green deployment**: Stubbed but not implemented - `log_error` if selected.
- **Remote utilities**: `docker_manager.py` tested via integration. `zfs_manager.py`
  tested via unit mocks only (no ZFS in containers).
- **Test isolation**: Integration tests use DinD container, completely isolated from host.
- **CI considerations**: Integration tests require Docker-in-Docker support. GitHub Actions
  supports this natively. May need `privileged: true` in CI container.
