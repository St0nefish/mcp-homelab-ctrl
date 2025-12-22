# Homelab Deployer

A type-safe, Python-based deployment system for managing Docker Compose stacks across homelab infrastructure.

## Features

- **Full Type Safety**: 100% type hints with mypy strict mode
- **SSH Support**: Both SSH agent (1Password) and explicit keys
- **Priority Ordering**: Deploy infrastructure projects before applications
- **ZFS Management**: Automatic dataset creation and configuration
- **Environment Merging**: Four-level hierarchy (global → node → path → project)
- **Rich Output**: Colored, formatted console output
- **Service Selection**: Deploy subset of compose services

## Quick Start

### Using Docker (Recommended)

```bash
# Build the image
docker build -t homelab-deployer:latest .

# Setup SSH
docker run --rm \
  -v $PWD:/workspace \
  -v $SSH_AUTH_SOCK:/ssh-agent \
  -e SSH_AUTH_SOCK=/ssh-agent \
  homelab-deployer:latest \
  homelab-deploy setup-ssh charlie

# Deploy a project
docker run --rm \
  -v $PWD:/workspace \
  -v $SSH_AUTH_SOCK:/ssh-agent \
  -e SSH_AUTH_SOCK=/ssh-agent \
  homelab-deployer:latest \
  homelab-deploy deploy project charlie myproject
```

### Local Development

**All development runs inside Docker containers.** Never install dependencies directly.

```bash
# Build dev container
make dev-build

# Interactive shell in dev container
make dev-shell

# Run type checks
make test-typecheck

# Run tests
make test
```

## CLI Commands

### `homelab-deploy setup-ssh <node> [node2...]`

Configure SSH for deployment and sync remote utilities.

```bash
# Using SSH agent (1Password, ssh-agent)
homelab-deploy setup-ssh charlie alpha

# Using explicit key
SSH_KEY="$(cat ~/.ssh/id_rsa)" homelab-deploy setup-ssh charlie
```

### `homelab-deploy deploy project <node> <project>`

Deploy a single project.

```bash
homelab-deploy deploy project charlie media
```

### `homelab-deploy deploy node <node>`

Deploy ALL enabled projects on a node in priority order.

```bash
homelab-deploy deploy node charlie

# With CI state tracking (skips unchanged projects)
homelab-deploy deploy node charlie --ci

# Control image pulling
homelab-deploy deploy node charlie --pull      # Force pull all
homelab-deploy deploy node charlie --no-pull   # Skip all pulls
```

The `--ci` flag enables state tracking via Gitea commit statuses:
- Tracks deployment status per project at each commit
- Skips projects whose files haven't changed since last successful deploy
- Propagates status forward to new commits automatically

### `homelab-deploy validate <node> <project>`

Validate Docker Compose file syntax.

```bash
homelab-deploy validate charlie media
```

## Configuration

Projects require two configuration files:

### `nodes/{node}/deploy.json` (Node Config)

Connection details for the target node:

```json
{
  "host": "charlie.local.example.org",
  "user": "stonefish",
  "port": 22
}
```

### `nodes/{node}/{project}/deploy.json` (Project Config)

Deployment configuration (ownership derived from storage config):

```json
{
  "enabled": true,
  "pull": true,
  "path": "/fast/docker/data/myproject",
  "priority": 1,
  "services": [],
  "zfs": {
    "datasets": [
      {
        "name": "fast/myproject",
        "mountpoint": "/fast/myproject",
        "owner": "stonefish",
        "group": "stonefish",
        "properties": {
          "compression": "lz4",
          "quota": "1T"
        }
      }
    ],
    "snapshots": {
      "keep": 5,
      "prefix": "deploy"
    }
  },
  "healthcheck": {
    "type": "docker",
    "timeout": 60,
    "interval": 2
  }
}
```

See [docs/configuration.md](docs/configuration.md) for all options including healthcheck types (docker, container, command, command-ssh).

## Architecture

### Core Components

- **`deployer/cli.py`** - Click-based CLI interface
- **`deployer/config.py`** - Pydantic configuration models
- **`deployer/run_config.py`** - Runtime configuration (single source of truth)
- **`deployer/deployment.py`** - Single project deployment orchestration
- **`deployer/node_deployment.py`** - Multi-project node orchestration
- **`deployer/ssh.py`** - SSH operations with connection multiplexing
- **`deployer/docker.py`** - Docker Compose operations
- **`deployer/zfs.py`** - ZFS dataset and snapshot management
- **`deployer/btrfs.py`** - Btrfs subvolume and snapshot management
- **`deployer/healthcheck.py`** - Healthcheck runners (docker, container, command, ssh)
- **`deployer/env_merger.py`** - Environment variable merging
- **`deployer/validation.py`** - Docker Compose validation
- **`deployer/git.py`** - Git operations for state tracking
- **`deployer/gitea.py`** - Gitea commit status API client
- **`deployer/exceptions.py`** - Exception hierarchy
- **`deployer/output.py`** - Rich console output

### Type Safety

All code passes mypy strict mode:

```toml
[tool.mypy]
python_version = "3.10"
strict = true
disallow_any_unimported = true
```

Pydantic models use strict validation:

```python
class ProjectConfig(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True)
    enabled: bool
    path: str
    owner: str
    group: str
    priority: int = Field(default=1)
```

## Testing

All tests run inside Docker containers. Never run pytest, mypy, or other tools directly on the host.

### Make Targets

```bash
make test              # Run all tests (unit + integration)
make test-typecheck    # Run mypy type checking
make test-unit         # Run unit tests only (includes typecheck)
make test-integration  # Run integration tests (DinD)
```

### VM-Based Integration Tests

For ZFS/btrfs rollback testing, VM-based tests run against real QEMU virtual machines:

```bash
make vm-test           # Full cycle: boot VM, run tests, stop VM
make vm-build          # Build base VM image only
make vm-boot           # Boot VM
make vm-pytest         # Run pytest against running VM
make vm-stop           # Stop VM
make vm-shell          # SSH into VM for debugging
make vm-clean          # Clean ephemeral VM disks
```

See `deployer/tests/integration/vm/` for VM test architecture documentation.

## CI/CD Integration

Example Gitea Actions workflow:

```yaml
name: Deploy to Charlie

on:
  push:
    branches: [master]
    paths:
      - 'nodes/charlie/**'

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Deploy
        run: |
          docker run --rm \
            -v $PWD:/workspace \
            -e SSH_KEY="${{ secrets.SSH_KEY_CHARLIE }}" \
            homelab-deployer:latest \
            homelab-deploy deploy node charlie
```

## Development

### Type Checking

```bash
make typecheck
```

Must pass with zero errors before committing.

### Adding Features

1. Add logic to `deployer/` modules
2. Run `make typecheck` - must pass
3. Add tests in `deployer/tests/`
4. Update documentation

### Code Standards

- Full type hints on all functions
- No `Any` types (use Pydantic for validation)
- Pydantic models with `ConfigDict(strict=True, frozen=True)`
- NewType for domain types (NodeName, ProjectName)
- Rich console for colored output
- Fail fast on errors

## License

MIT

## Author

stonefish
