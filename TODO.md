# Homelab Deployer - Roadmap

<!-- Delete completed items, don't check them off -->

## Features
- [ ] Web dashboard - Deployment status, history, one-click rollback

---

## Ownership Configuration Refactor

**Status**: In Progress - Phases 1-3 complete, Phase 4 remaining

### Remaining Goal

Remove top-level owner/group from ProjectConfig, derive from storage config.

### Remaining Phase

#### Phase 4: Schema Migration
- [ ] Remove top-level owner/group from ProjectConfig
- [ ] Add validation for ownership sources
- [ ] Update all test fixtures
- [ ] Update documentation
- [ ] Verify all tests pass, integration tests work

### Current Schema

```json
{
  "path": "/opt/app",
  "owner": "appuser",
  "group": "appgroup",
  "directories": {
    "paths": [
      { "path": "/opt/app", "owner": "appuser", "group": "appgroup" },
      { "path": "/opt/app/data", "owner": "dbuser", "group": "dbgroup", "mode": "700" }
    ]
  },
  "files": [
    { "path": "docker-compose.yml", "owner": "root", "group": "docker" },
    { "path": "config/secrets.env", "mode": "600" }
  ]
}
```

For ZFS/Btrfs projects:
```json
{
  "path": "/data/app",
  "owner": "appuser",
  "group": "appgroup",
  "zfs": {
    "datasets": [
      { "name": "tank/app", "mountpoint": "/data/app", "owner": "appuser", "group": "appgroup" }
    ]
  }
}
```
