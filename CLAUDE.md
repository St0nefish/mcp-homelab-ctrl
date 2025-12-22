# Homelab Deployer

## Development

**IMPORTANT: All development runs inside Docker containers. Never install dependencies or run Python tools on the host.**

- No `pip install` on host - all dependencies are in containers
- No `pytest`, `mypy`, or any Python tools directly on host
- Use `make` targets which run everything in containers
- If you see `*.egg-info` directories, delete them - they indicate accidental local installs

### Unit Tests
```bash
make test-typecheck    # Run mypy type checking
make test-unit         # Run unit tests (includes typecheck)
```

### Integration Tests (DinD)

Basic integration tests using Docker-in-Docker (no real ZFS/Btrfs):
```bash
make test-integration  # Run DinD integration tests
make test              # Run all tests (unit + DinD integration)
```

### VM Integration Tests

VM tests validate against real ZFS/Btrfs filesystems using a QEMU VM on charlie.
Two paths depending on where you're running from:

**Local development (from bravo or any machine with charlie access):**
```bash
make vm-local                    # Run all VM tests
make vm-local-test TEST=zfs      # Run specific test (zfs, btrfs, multi_backend, deployment)
make vm-local-shell              # Boot VM and get shell (for debugging)
make vm-local-nocleanup          # Run tests but keep VM running after
make vm-local-cleanup            # Clean up leftover VMs/containers from failed runs
```

Requires `deployer/tests/integration/vm/vm.conf.local` configured (already set up for charlie).

**CI pipeline (runs automatically on charlie via Gitea Actions):**
```bash
make vm-test       # Full CI flow (boot, test, cleanup)
make vm-boot       # Just boot VM
make vm-pytest     # Just run pytest (VM must be running)
make vm-stop       # Stop VM
make vm-clean      # Full cleanup
```

Test fixtures in `deployer/tests/integration/vm/fixtures/`:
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

## Node Configuration

Each node has a `deploy.json` file in `nodes/{node}/deploy.json` with SSH connection settings:

```json
{
  "enabled": true,
  "host": "192.168.1.100",
  "user": "deploy",
  "port": 22
}
```

### Node fields:
- `enabled` (default: true) - Deploy to this node (set to false to disable all deployments)
- `host` (required) - SSH hostname or IP address
- `user` (required) - SSH username
- `port` (default: 22) - SSH port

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
- Node-level enable/disable (`"enabled": false` in node deploy.json) - skip all deployments to a node
