# Homelab Deployer

## Development

All development tasks run inside Docker containers. Never run pytest, mypy, or other tools directly on the host.

### Testing
```bash
make test              # Run all tests (unit + integration)
make test-typecheck    # Run mypy type checking
make test-unit         # Run unit tests only (includes typecheck)
make test-integration  # Run integration tests (DinD)
```

### VM Integration Tests

VM tests validate against real ZFS/Btrfs filesystems using a QEMU VM hosted on charlie.
Uses the same docker-compose infrastructure as CI (docker-compose.vm-test.yml) - builds
deployer image locally, starts deployer-test container, runs pytest via docker exec.

```bash
# Run all VM tests (boots fresh VM, builds image, runs tests, cleans up)
make vm-local

# Run specific test file (with or without test_ prefix)
./deployer/tests/integration/vm/vm-local-test.sh test_multi_backend
./deployer/tests/integration/vm/vm-local-test.sh test_zfs
./deployer/tests/integration/vm/vm-local-test.sh deployment  # also works without test_

# Boot VM and get shell access (for debugging)
./deployer/tests/integration/vm/vm-local-test.sh --shell

# Keep VM running after tests (skip cleanup)
./deployer/tests/integration/vm/vm-local-test.sh --no-cleanup
```

Configuration is in `deployer/tests/integration/vm/vm.conf.local` (already configured for charlie).

Test fixtures are in `deployer/tests/integration/vm/fixtures/`:
- `project-v1/`, `project-v2/`, `project-v2-broken/` - Deploy/update/rollback flow
- `multi-backend/` - Comprehensive tests for ZFS, Btrfs, and directory backends

### Other commands
```bash
make dev-build     # Build dev container
make dev-shell     # Interactive shell in dev container
make clean         # Clean up containers and caches
```

## Architecture

- `deployer/` - Main Python package (runs in CI container)
- All operations execute via direct SSH commands (no remote scripts)
- Docker state tracked via `docker compose ps/images --format json`
- ZFS operations via `sudo zfs list/create` commands
- Btrfs operations via `sudo btrfs subvolume create/snapshot` commands
- Tests use pytest with `integration` marker for DinD tests

## Project Configuration

Each project has a `deploy.json` file. Ownership is derived from storage configuration (ZFS datasets, Btrfs subvolumes, or directories).

### For ZFS projects:
```json
{
  "enabled": true,
  "path": "/data/app",
  "priority": 1,
  "zfs": {
    "datasets": [
      { "name": "tank/app", "mountpoint": "/data/app", "owner": "appuser", "group": "appgroup" }
    ],
    "snapshots": { "keep": 5, "prefix": "deploy" }
  },
  "files": [
    { "path": "docker-compose.yml", "owner": "root", "group": "docker" },
    { "path": "config/secrets.env", "mode": "600" }
  ],
  "healthcheck": { "type": "docker", "timeout": 60 }
}
```

### For Btrfs projects:
```json
{
  "enabled": true,
  "path": "/data/app",
  "btrfs": {
    "subvolumes": [
      { "path": "/data/app", "owner": "appuser", "group": "appgroup" }
    ],
    "snapshots": { "keep": 5, "prefix": "deploy" }
  }
}
```

### For plain directory projects (no snapshots):
```json
{
  "enabled": true,
  "path": "/opt/app",
  "directories": {
    "paths": [
      { "path": "/opt/app", "owner": "appuser", "group": "appgroup" },
      { "path": "/opt/app/data", "owner": "dbuser", "group": "dbgroup", "mode": "700" }
    ]
  }
}
```

### All fields:
- `enabled` (default: true) - Deploy this project
- `sync_only` (default: false) - Sync files only, skip docker compose up
- `pull` (default: true) - Pull images before deploy
- `path` (required) - Deployment path on target host
- `priority` (default: 1) - Lower = deploy first (0=infrastructure, 1=apps)
- `services` (default: []) - Specific services to deploy (empty = all)
- `zfs` - ZFS dataset configuration with snapshots
- `btrfs` - Btrfs subvolume configuration with snapshots
- `directories` - Plain directories (no snapshot support, uses git rollback)
- `files` - Per-file permission overrides (owner, group, mode)
- `healthcheck` - Healthcheck config (docker, container, command, command-ssh)

## Key Features

- Git-crypt support for encrypted .env files (`unlock-secrets` command)
- 3-file env hierarchy with auto-injection: `global.env` → `node.env` → `project.env` (plus `PROJECT_BASE_PATH` from deploy.json)
- All .env files can be git-crypt encrypted (no separate secrets/ directory)
- Docker Compose deployment with change detection
- Image pulling with project-level control (`"pull": false` in deploy.json)
- CLI override: `--pull` or `--no-pull` flags override all project configs
- Priority-based deployment ordering
- ZFS dataset and Btrfs subvolume preparation with snapshot-based rollback
- Plain directory support with git-based rollback fallback
- Per-file permission overrides for fine-grained control
- Sync-only mode (`"sync_only": true`) - sync files/env without restarting containers (for Gitea, etc.)
