# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback

---

## Ownership Configuration Refactor

**Status**: In Progress - Phases 1-2 complete, Phases 3-4 remaining

### Remaining Goals

1. Control ownership/permissions on synced files (not inherited from git)
2. Remove top-level owner/group, derive from storage config

### Remaining Phases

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

### Target Schema

```json
{
  "enabled": true,
  "path": "/opt/app",
  "directories": {
    "paths": [
      { "path": "/opt/app", "owner": "appuser", "group": "appgroup" },
      { "path": "/opt/app/data", "owner": "dbuser", "group": "dbgroup", "mode": "700" }
    ]
  },
  "files": {
    "owner": "appuser",
    "group": "appgroup",
    "dir_mode": "755",
    "file_mode": "644"
  }
}
```

For ZFS/Btrfs projects (inherits owner/group from first dataset/subvolume):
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

### Implementation Notes

- rsync with `--chmod=D{dir_mode},F{file_mode} --chown={owner}:{group}`
- If `files` not specified, derive from first directory/dataset/subvolume
