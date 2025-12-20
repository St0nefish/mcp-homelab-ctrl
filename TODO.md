# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->

## VM Integration Tests

See `deployer/tests/integration/vm/ARCHITECTURE.md` for full design.

**Completed:**
- VM infrastructure working in CI/CD
- QEMU lifecycle via `vm-test.sh` (--boot, --stop, --wait-ssh, --pytest)
- Base Ubuntu image with ZFS/btrfs/Docker
- SSH key injection via cloud-init
- Gated releases (integration tests must pass)
- Test fixtures (project-v1, project-v2, project-v2-broken)
- ZFS rollback tests (fresh, update, rollback)
- Btrfs rollback tests (fresh, update, rollback)
- Local VM testing via `vm-local-test.sh`
- Git-based rollback (fallback when no ZFS/Btrfs configured)

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback

---

## Ownership Configuration Refactor

**Status**: In Progress (Multi-session)

### Problem Summary

1. **Redundant ownership config**: `deploy.json` has ownership at both top-level and in ZFS/Btrfs
2. **No multi-directory support**: Can't specify different ownership for subdirectories (e.g., database dirs)
3. **File permission mismatch**: rsync `-a` preserves source permissions (git user), but containers need specific ownership
4. **No unified storage interface**: ZFS, Btrfs, and plain directories handled separately with duplicate logic

### Goals

1. Create unified `StorageManager` interface with ZFS/Btrfs/Directory implementations
2. Remove top-level owner/group, replace with `directories` list
3. Support multiple directories with different ownership/permissions
4. Control ownership/permissions on synced files (not inherited from git)

### Unified StorageManager Interface

**File:** `deployer/storage.py` (new)

```python
from abc import ABC, abstractmethod

class StorageManager(ABC):
    """Abstract base class for filesystem storage managers."""

    @abstractmethod
    def prepare(self) -> None:
        """Prepare storage (create directories/datasets/subvolumes with ownership)."""

    @abstractmethod
    def snapshot(self, prefix: str, git_sha: str) -> list[str]:
        """Create pre-deploy snapshots. Returns list of snapshot identifiers."""

    @abstractmethod
    def rollback(self, snapshot_id: str) -> None:
        """Rollback to a previous snapshot."""

    @abstractmethod
    def cleanup(self, prefix: str, keep: int) -> int:
        """Clean up old snapshots. Returns count deleted."""

    @property
    @abstractmethod
    def supports_snapshots(self) -> bool:
        """Whether this storage backend supports snapshots."""
```

**Implementations:**

| Class | File | `supports_snapshots` | Notes |
|-------|------|---------------------|-------|
| `ZFSManager` | `deployer/zfs.py` | `True` | Implements StorageManager directly |
| `BtrfsManager` | `deployer/btrfs.py` | `True` | Implements StorageManager directly |
| `DirectoryStorageManager` | `deployer/storage_directory.py` | `False` | Creates dirs, uses git for rollback |

### Implementation Phases

#### Phase 1: StorageManager Interface (Foundation) ✓
Completed - Modified existing managers to implement interface directly (simpler than wrappers):
- `deployer/storage.py` - Abstract StorageManager base class
- `deployer/zfs.py` - ZFSManager implements StorageManager
- `deployer/btrfs.py` - BtrfsManager implements StorageManager
- `deployer/deployment.py` - Uses unified `_storage` member

#### Phase 2: Directory Implementation ✓
Completed - DirectoryStorageManager for projects without ZFS/Btrfs:
- `deployer/config.py` - Added DirectoryConfig, DirectoriesConfig
- `deployer/storage_directory.py` - DirectoryStorageManager (supports_snapshots=False)
- `deployer/ssh.py` - Added optional mode parameter to prepare_directory()
- `deployer/deployment.py` - Factory returns DirectoryStorageManager for directories config
- `deployer/tests/test_storage_directory.py` - Unit tests (12 tests)

#### Phase 3: Rsync Permission Control
- [ ] Update `ssh.py` rsync() with owner/group/mode params
- [ ] Add `FilesConfig` to config.py
- [ ] Add `get_files_config()` fallback method
- [ ] Update `_sync_files()` in deployment.py
- [ ] Update rsync tests
- [ ] Verify file permissions applied correctly

#### Phase 4: Schema Migration
- [ ] Remove top-level owner/group from ProjectConfig
- [ ] Add validation for ownership sources
- [ ] Update all test fixtures
- [ ] Update documentation
- [ ] Verify all tests pass, integration tests work

### New Schema Example

```json
{
  "enabled": true,
  "path": "/opt/app",
  "directories": [
    { "path": "/opt/app", "owner": "appuser", "group": "appgroup" },
    { "path": "/opt/app/data", "owner": "dbuser", "group": "dbgroup", "mode": "700" }
  ],
  "files": {
    "owner": "appuser",
    "group": "appgroup",
    "dir_mode": "755",
    "file_mode": "644",
    "rules": [
      { "pattern": "*.sh", "mode": "755" },
      { "pattern": "secrets/*", "mode": "600", "owner": "root" }
    ],
    "overrides": [
      { "path": "database.conf", "owner": "postgres", "group": "postgres", "mode": "600" }
    ]
  }
}
```

For ZFS/Btrfs projects (minimal - inherits owner/group from first dataset):
```json
{
  "path": "/data/app",
  "zfs": {
    "datasets": [
      { "name": "tank/app", "mountpoint": "/data/app", "owner": "appuser", "group": "appgroup" }
    ]
  }
}
```

#### Files Config Details

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `owner` | string | Yes* | Default file owner |
| `group` | string | Yes* | Default file group |
| `dir_mode` | string | No | Directory permissions (default: "755") |
| `file_mode` | string | No | File permissions (default: "644") |
| `rules` | array | No | Pattern-based permission rules |
| `overrides` | array | No | Explicit file permission overrides |

*If `files` not specified, derived from first directory/dataset/subvolume.

**Implementation:**
1. rsync with `--chmod=D{dir_mode},F{file_mode} --chown={owner}:{group}`
2. Apply `rules` via `find -name "pattern" -exec chmod/chown`
3. Apply `overrides` via direct `chmod/chown` on paths

### Design Decisions

1. **Breaking change**: Remove top-level `owner`/`group` immediately
2. **Unified StorageManager interface**: ABC with ZFS/Btrfs/Directory implementations
3. **directories as list**: Support multiple directories with different ownership/mode
4. **rsync permissions**: Use `-rl --checksum --chmod --chown` instead of `-a`
5. **files config optional**: If not specified, derive from first directory/dataset/subvolume
