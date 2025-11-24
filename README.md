# Homelab Deployer

A type-safe, Python-based deployment system for managing Docker Compose stacks across homelab infrastructure.

## Features

- **Full Type Safety**: 100% type hints with mypy strict mode
- **SSH Support**: Both SSH agent (1Password) and explicit keys
- **Priority Ordering**: Deploy infrastructure projects before applications
- **ZFS Management**: Automatic dataset creation and configuration
- **Environment Merging**: Four-level hierarchy (global → node → project → secrets)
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

```bash
# Install dependencies
pip install -e .[dev]

# Run type checks
make typecheck

# Run tests
make test

# Development shell
make dev-shell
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
```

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

Deployment configuration:

```json
{
  "enabled": true,
  "path": "/fast/docker/data/myproject",
  "owner": "stonefish",
  "group": "stonefish",
  "priority": 1,
  "services": [],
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
  ]
}
```

## Architecture

### Core Components

- **`deployer/cli.py`** - Click-based CLI interface
- **`deployer/config.py`** - Pydantic configuration models
- **`deployer/deployment.py`** - Main deployment orchestration
- **`deployer/ssh.py`** - SSH operations using subprocess
- **`deployer/zfs.py`** - ZFS dataset management
- **`deployer/env_merger.py`** - Environment variable merging
- **`deployer/validation.py`** - Docker Compose validation
- **`deployer/output.py`** - Rich console output

### Remote Utilities

Scripts synced to `/opt/homelab/bin/` on target nodes:

- **`remote/zfs_manager.py`** - ZFS operations
- **`remote/docker_manager.py`** - Docker Compose operations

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

### Test Infrastructure

Docker-based test environment:

```bash
cd test-infra
./test-deployment.sh
```

See `test-infra/README.md` for complete testing guide.

### Unit Tests

```bash
# Run all tests
make test

# Type checking only
make typecheck
```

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
