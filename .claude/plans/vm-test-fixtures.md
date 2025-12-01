# VM Test Fixtures Plan

## Overview

Design for three deployment fixtures (`project-v1`, `project-v2`, `project-v2-broken`) that exercise the maximum deployment functionality across the three-phase test cycle: fresh deploy → update → rollback.

## Fixture Structure

```
deployer/tests/integration/vm/fixtures/
├── nodes/
│   └── vm-node/
│       ├── deploy.json              # Node config (SSH to VM)
│       ├── node.env                 # Node-level env vars
│       └── testapp/
│           ├── deploy.json          # Project config (varies per version)
│           ├── docker-compose.yml   # Service definitions (varies per version)
│           └── project.env          # Project-level env vars
└── global.env                       # Global env vars
```

Each fixture version (`project-v1/`, `project-v2/`, `project-v2-broken/`) contains a complete `nodes/vm-node/testapp/` structure that gets pointed to via `--base-dir`.

---

## Feature Coverage Matrix

| Feature | v1 (Fresh) | v2 (Update) | v2-broken (Rollback) |
|---------|------------|-------------|----------------------|
| Basic deployment | ✓ | ✓ | ✓ |
| ZFS dataset creation | ✓ (creates) | ✓ (validates) | ✓ (validates) |
| ZFS properties | ✓ compression=lz4 | ✓ same | ✓ same |
| ZFS snapshots | ✓ (pre-deploy) | ✓ (pre-deploy) | ✓ (pre-deploy) |
| Snapshot cleanup | - | ✓ | - |
| Docker healthcheck | ✓ passes | ✓ passes | ✓ **FAILS** |
| Env var merging | ✓ 3-level | ✓ 3-level | ✓ 3-level |
| PROJECT_BASE_PATH | ✓ injected | ✓ injected | ✓ injected |
| Image pulling | ✓ pull=true | ✓ pull=true | ✓ pull=true |
| Service filtering | - | ✓ specific services | - |
| Container state tracking | ✓ Created | ✓ Recreated | ✓ Recreated→Rollback |
| Image digest capture | ✓ | ✓ | ✓ |
| ZFS rollback | - | - | ✓ **TRIGGERED** |
| Docker digest rollback | - | - | ✓ **TRIGGERED** |
| Multi-service | ✓ 2 services | ✓ 2 services | ✓ 2 services |
| Volume mounts | ✓ ZFS-backed | ✓ ZFS-backed | ✓ ZFS-backed |

---

## Fixture Definitions

### project-v1 (Fresh Deployment)

**Purpose**: Initial deployment with all features enabled. Creates ZFS dataset, deploys healthy services.

**nodes/vm-node/deploy.json** (node config):
```json
{
  "host": "${VM_GUEST_ADDR}",
  "user": "deploy",
  "port": 2222
}
```
*Note: Tests will template `${VM_GUEST_ADDR}` or use localhost*

**nodes/vm-node/testapp/deploy.json**:
```json
{
  "enabled": true,
  "pull": true,
  "path": "/testpool/deployments/testapp",
  "owner": "deploy",
  "group": "deploy",
  "priority": 1,
  "services": [],
  "datasets": [
    {
      "name": "testpool/testapp-data",
      "mountpoint": "/testpool/testapp-data",
      "owner": "deploy",
      "group": "deploy",
      "properties": {
        "compression": "lz4"
      }
    }
  ],
  "healthcheck": {
    "type": "docker",
    "timeout": 60,
    "interval": 2
  },
  "snapshots": {
    "keep": 3,
    "prefix": "deploy"
  }
}
```

**nodes/vm-node/testapp/docker-compose.yml**:
```yaml
services:
  web:
    image: nginx:1.25-alpine
    container_name: testapp-web
    ports:
      - "8080:80"
    volumes:
      - ${PROJECT_BASE_PATH}/html:/usr/share/nginx/html:ro
      - /testpool/testapp-data:/data
    environment:
      - APP_VERSION=v1
      - GLOBAL_VAR=${GLOBAL_VAR}
      - NODE_VAR=${NODE_VAR}
      - PROJECT_VAR=${PROJECT_VAR}
    healthcheck:
      test: ["CMD", "wget", "-q", "--spider", "http://localhost/"]
      interval: 5s
      timeout: 3s
      retries: 3
      start_period: 5s

  api:
    image: hashicorp/http-echo:0.2.3
    container_name: testapp-api
    command: ["-text=v1-healthy", "-listen=:8081"]
    ports:
      - "8081:8081"
    healthcheck:
      test: ["CMD", "wget", "-q", "-O-", "http://localhost:8081/"]
      interval: 5s
      timeout: 3s
      retries: 3
      start_period: 2s
```

**nodes/vm-node/testapp/html/index.html** (static content for nginx):
```html
<!DOCTYPE html>
<html><body><h1>Version 1</h1></body></html>
```

**global.env**:
```
GLOBAL_VAR=from-global
SHARED_VAR=global-value
```

**nodes/vm-node/node.env**:
```
NODE_VAR=from-node
SHARED_VAR=node-value
```

**nodes/vm-node/testapp/project.env**:
```
PROJECT_VAR=from-project-v1
SHARED_VAR=project-value
```

---

### project-v2 (Update Deployment)

**Purpose**: Update existing deployment. Changes image versions, content, and env vars. Tests service filtering.

**nodes/vm-node/testapp/deploy.json** (changes from v1):
```json
{
  "enabled": true,
  "pull": true,
  "path": "/testpool/deployments/testapp",
  "owner": "deploy",
  "group": "deploy",
  "priority": 1,
  "services": ["web", "api"],
  "datasets": [
    {
      "name": "testpool/testapp-data",
      "mountpoint": "/testpool/testapp-data",
      "owner": "deploy",
      "group": "deploy",
      "properties": {
        "compression": "lz4"
      }
    }
  ],
  "healthcheck": {
    "type": "docker",
    "timeout": 60,
    "interval": 2
  },
  "snapshots": {
    "keep": 3,
    "prefix": "deploy"
  }
}
```
*Change: Added explicit `services` filter (tests service targeting)*

**nodes/vm-node/testapp/docker-compose.yml** (changes from v1):
```yaml
services:
  web:
    image: nginx:1.26-alpine    # <-- CHANGED: newer image
    container_name: testapp-web
    ports:
      - "8080:80"
    volumes:
      - ${PROJECT_BASE_PATH}/html:/usr/share/nginx/html:ro
      - /testpool/testapp-data:/data
    environment:
      - APP_VERSION=v2          # <-- CHANGED
      - GLOBAL_VAR=${GLOBAL_VAR}
      - NODE_VAR=${NODE_VAR}
      - PROJECT_VAR=${PROJECT_VAR}
    healthcheck:
      test: ["CMD", "wget", "-q", "--spider", "http://localhost/"]
      interval: 5s
      timeout: 3s
      retries: 3
      start_period: 5s

  api:
    image: hashicorp/http-echo:0.2.3
    container_name: testapp-api
    command: ["-text=v2-healthy", "-listen=:8081"]  # <-- CHANGED
    ports:
      - "8081:8081"
    healthcheck:
      test: ["CMD", "wget", "-q", "-O-", "http://localhost:8081/"]
      interval: 5s
      timeout: 3s
      retries: 3
      start_period: 2s
```

**nodes/vm-node/testapp/html/index.html**:
```html
<!DOCTYPE html>
<html><body><h1>Version 2</h1></body></html>
```

**nodes/vm-node/testapp/project.env**:
```
PROJECT_VAR=from-project-v2
SHARED_VAR=project-value
```

---

### project-v2-broken (Rollback Trigger)

**Purpose**: Deploy that passes validation but fails healthcheck. Triggers full rollback.

**nodes/vm-node/testapp/deploy.json** (same as v2):
```json
{
  "enabled": true,
  "pull": true,
  "path": "/testpool/deployments/testapp",
  "owner": "deploy",
  "group": "deploy",
  "priority": 1,
  "services": [],
  "datasets": [
    {
      "name": "testpool/testapp-data",
      "mountpoint": "/testpool/testapp-data",
      "owner": "deploy",
      "group": "deploy",
      "properties": {
        "compression": "lz4"
      }
    }
  ],
  "healthcheck": {
    "type": "docker",
    "timeout": 30,
    "interval": 2
  },
  "snapshots": {
    "keep": 3,
    "prefix": "deploy"
  }
}
```
*Change: Shorter timeout (30s) so test fails faster*

**nodes/vm-node/testapp/docker-compose.yml**:
```yaml
services:
  web:
    image: nginx:1.26-alpine
    container_name: testapp-web
    ports:
      - "8080:80"
    volumes:
      - ${PROJECT_BASE_PATH}/html:/usr/share/nginx/html:ro
      - /testpool/testapp-data:/data
    environment:
      - APP_VERSION=v2-broken
      - GLOBAL_VAR=${GLOBAL_VAR}
      - NODE_VAR=${NODE_VAR}
      - PROJECT_VAR=${PROJECT_VAR}
    healthcheck:
      # BROKEN: Check nonexistent path - will always fail
      test: ["CMD", "wget", "-q", "--spider", "http://localhost/nonexistent"]
      interval: 2s
      timeout: 2s
      retries: 2
      start_period: 1s

  api:
    image: hashicorp/http-echo:0.2.3
    container_name: testapp-api
    command: ["-text=v2-broken", "-listen=:8081"]
    ports:
      - "8081:8081"
    healthcheck:
      test: ["CMD", "wget", "-q", "-O-", "http://localhost:8081/"]
      interval: 5s
      timeout: 3s
      retries: 3
      start_period: 2s
```
*Key change: `web` service healthcheck targets `/nonexistent` - will fail*

**nodes/vm-node/testapp/html/index.html**:
```html
<!DOCTYPE html>
<html><body><h1>Version 2 BROKEN</h1></body></html>
```

**nodes/vm-node/testapp/project.env**:
```
PROJECT_VAR=from-project-v2-broken
SHARED_VAR=project-value
```

---

## Test Scenarios

### Test 1: `test_deploy_fresh_zfs`
```python
# Uses: project-v1
# Verifies:
# - ZFS dataset created with correct properties
# - Containers created and healthy
# - Env vars merged correctly (check container env)
# - Snapshot created
# - Volume mounted from ZFS dataset
```

### Test 2: `test_update_zfs`
```python
# Uses: project-v1 → project-v2
# Verifies:
# - Containers recreated (new image)
# - New snapshot created
# - Old snapshots still exist (not yet cleaned up beyond keep limit)
# - Content updated (check /html/index.html)
# - Env vars updated
```

### Test 3: `test_rollback_zfs`
```python
# Uses: project-v1 → project-v2-broken
# Verifies:
# - v2-broken deployed, healthcheck fails
# - Automatic rollback triggered
# - ZFS snapshot rolled back (verify file content)
# - Docker images rolled back (verify image digest)
# - Service restored to healthy state
# - Deployment exits with error
```

### Test 4: `test_deploy_fresh_btrfs`
```python
# Uses: project-v1 (with btrfs dataset config variant)
# Same as test_deploy_fresh_zfs but on /testbtrfs
```

### Test 5: `test_rollback_btrfs`
```python
# Uses: project-v1 → project-v2-broken (btrfs variant)
# Same rollback test but on btrfs
```

---

## Coverage Gaps

### Features NOT covered by v1/v2/v2-broken:

| Feature | Gap | Closure Strategy |
|---------|-----|------------------|
| `enabled: false` | No disabled project in fixtures | Add `project-disabled/` fixture or test in unit tests |
| `pull: false` | All fixtures use pull=true | Add variant or test with `--no-pull` flag |
| Priority ordering | Single project, no ordering test | Add second project with different priority |
| Command healthcheck | Uses Docker healthcheck only | Add variant with `type: command-ssh` |
| Container healthcheck | Uses Docker healthcheck only | Add variant with `type: container` |
| Baseline unhealthy | Baseline always healthy pre-deploy | Add test that starts with broken service |
| Legacy health scripts | No `ci/tests/*.sh` scripts | Add legacy script variant |
| State tracking (Gitea) | No Gitea in VM tests | Separate test or mock Gitea |
| Nested datasets | Single dataset | Add parent/child dataset config |
| Multiple datasets | Single dataset per project | Add second dataset |
| Services filter edge cases | v2 filters but v1/v2-broken don't | Covered minimally |

### Recommended Additional Fixtures:

1. **`project-v1-multiservice/`** - 3+ services with different priorities
2. **`project-v1-ssh-healthcheck/`** - Uses `command-ssh` healthcheck type
3. **`project-disabled/`** - Tests `enabled: false` skip behavior
4. **`project-baseline-unhealthy/`** - Starts broken, tests rollback-disabled path

### Btrfs Considerations:

The VM has `/dev/vdc` for btrfs. Options:
1. **Separate fixtures**: `project-v1-btrfs/` with btrfs-specific paths
2. **Test-time patching**: Use same fixtures, patch paths in test
3. **Fixture templating**: Generate fixtures with variable paths

Recommendation: Use **test-time patching** - same fixtures, different mount points.

---

## Implementation Notes

### File Synchronization

Tests use `--base-dir` to point deployer at fixture directory:
```bash
docker exec deployer homelab-deploy deploy node vm-node \
  --base-dir /deploy/deployer/tests/integration/vm/fixtures/project-v1
```

### Marker File for Data Verification

Add a marker file to ZFS dataset to verify rollback:
```python
# In test, after v1 deploy:
ssh.run("echo 'v1-data' > /testpool/testapp-data/marker.txt")

# After v2-broken rollback:
result = ssh.run("cat /testpool/testapp-data/marker.txt")
assert "v1-data" in result  # Rollback restored data
```

### VM Pool Setup

Tests must create the ZFS pool before running:
```bash
sudo zpool create testpool /dev/vdb
```
This is handled by the `zfs_pool` pytest fixture in `test_zfs.py`.

### Container Image Caching

To speed up tests, the VM base image could pre-pull:
- `nginx:1.25-alpine`
- `nginx:1.26-alpine`
- `hashicorp/http-echo:0.2.3`

---

## Test Execution Flow

```
1. Boot VM (vm-test.sh --boot)
2. Create testpool on /dev/vdb
3. Deploy project-v1 → verify healthy
4. Write marker to ZFS dataset
5. Deploy project-v2 → verify updated + healthy
6. Deploy project-v2-broken → verify rollback triggered
7. Verify marker file restored (ZFS rollback worked)
8. Verify containers running v1 images (Docker rollback worked)
9. Cleanup: destroy testpool
10. Stop VM (vm-test.sh --stop)
```
