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

Each project has a `deploy.json` file with these fields:

```json
{
  "enabled": true,        // Deploy this project (default: true)
  "sync_only": false,     // Sync files only, skip docker compose up (default: false)
  "pull": true,           // Pull images before deploy (default: true)
  "path": "/path/on/host",
  "owner": "user",
  "group": "group",
  "priority": 1,          // Lower = deploy first (default: 1)
  "services": [],         // Specific services to deploy (default: all)
  "zfs": {                // ZFS configuration (optional)
    "datasets": [],       // ZFS datasets to create
    "snapshots": {        // Snapshot retention (default: keep 5)
      "keep": 5,
      "prefix": "deploy"
    }
  },
  "btrfs": {              // Btrfs configuration (optional, alternative to zfs)
    "subvolumes": [],     // Btrfs subvolumes to create
    "snapshots": {        // Snapshot retention (default: keep 5)
      "keep": 5,
      "prefix": "deploy"
    }
  },
  "healthcheck": {}       // Optional healthcheck config (docker, container, command, command-ssh)
}
```

## Key Features

- Git-crypt support for encrypted .env files (`unlock-secrets` command)
- 3-file env hierarchy with auto-injection: `global.env` → `node.env` → `project.env` (plus `PROJECT_BASE_PATH` from deploy.json)
- All .env files can be git-crypt encrypted (no separate secrets/ directory)
- Docker Compose deployment with change detection
- Image pulling with project-level control (`"pull": false` in deploy.json)
- CLI override: `--pull` or `--no-pull` flags override all project configs
- Priority-based deployment ordering
- ZFS dataset and Btrfs subvolume preparation with snapshot-based rollback
- Sync-only mode (`"sync_only": true`) - sync files/env without restarting containers (for Gitea, etc.)
