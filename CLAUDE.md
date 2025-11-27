# Homelab Deployer

## Development

All development tasks run inside Docker containers. Never run pytest, mypy, or other tools directly on the host.

### Testing
```bash
make test          # Run unit tests (includes typecheck)
make test-unit     # Run unit tests only
make test-integration  # Run integration tests (DinD)
make test-all      # Run all tests
```

### Other commands
```bash
make dev-build     # Build dev container
make dev-shell     # Interactive shell in dev container
make typecheck     # Run mypy type checking
make clean         # Clean up containers and caches
```

## Architecture

- `deployer/` - Main Python package (runs in CI container)
- All operations execute via direct SSH commands (no remote scripts)
- Docker state tracked via `docker compose ps/images --format json`
- ZFS operations via `sudo zfs list/create` commands
- Tests use pytest with `integration` marker for DinD tests

## Project Configuration

Each project has a `deploy.json` file with these fields:

```json
{
  "enabled": true,        // Deploy this project (default: true)
  "pull": true,           // Pull images before deploy (default: true)
  "path": "/path/on/host",
  "owner": "user",
  "group": "group",
  "priority": 1,          // Lower = deploy first (default: 1)
  "services": [],         // Specific services to deploy (default: all)
  "datasets": []          // ZFS datasets to create
}
```

## Key Features

- Git-crypt support for encrypted .env files (`unlock-secrets` command)
- Simple 3-tier env hierarchy: `global.env` → `nodes/{node}/node.env` → `nodes/{node}/{project}/project.env`
- All .env files can be git-crypt encrypted (no separate secrets/ directory)
- Docker Compose deployment with change detection
- Image pulling with project-level control (`"pull": false` in deploy.json)
- CLI override: `--pull` or `--no-pull` flags override all project configs
- Priority-based deployment ordering
- ZFS dataset preparation
