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
- `remote/` - Scripts deployed to target nodes (docker_manager.py)
- Tests use pytest with `integration` marker for DinD tests

## Key Features

- Git-crypt support for encrypted secrets (`unlock-secrets` command)
- Environment variable merging (global → node → project, env and secrets)
- Docker Compose deployment with change detection
- `--pull/--no-pull` flag for image updates (default: pull)
