# Homelab Deployer

A Rust-based deployment system for managing Docker Compose stacks across homelab infrastructure via SSH.

## Features

- **Type-safe Rust CLI** built with clap
- **SSH Support**: Both SSH agent (1Password) and explicit keys
- **Priority Ordering**: Deploy infrastructure projects before applications
- **Storage Backends**: ZFS datasets, Btrfs subvolumes, and plain directories
- **Snapshot Rollback**: Automatic snapshots with rollback on failed deploys
- **Environment Merging**: Three-level hierarchy (global -> node -> project)
- **Healthchecks**: Docker, container, command, and SSH-based checks
- **CI Integration**: State tracking via Gitea commit statuses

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
make dev-build     # Build dev container
make dev-shell     # Interactive shell in dev container
make clippy        # Run clippy lints
make test          # Run unit tests (cargo test)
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

### `homelab-deploy validate <node> <project>`

Validate Docker Compose file syntax.

## Configuration

Projects require two configuration files:

### `nodes/{node}/deploy.json` (Node Config)

```json
{
  "host": "charlie.local.example.org",
  "user": "stonefish",
  "port": 22
}
```

### `nodes/{node}/{project}/deploy.json` (Project Config)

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

### Module Structure

```text
src/
├── main.rs             # Entry point
├── lib.rs              # Module declarations
├── cli.rs              # Clap-based CLI interface
├── config.rs           # Configuration models (serde)
├── run_config.rs       # Runtime configuration hub
├── deployment.rs       # Single project deployment
├── node_deployment.rs  # Multi-project orchestration
├── ssh.rs              # SSH operations with multiplexing
├── docker.rs           # Docker Compose operations
├── storage/
│   ├── mod.rs          # StorageManager trait
│   ├── zfs.rs          # ZFS dataset/snapshot management
│   ├── btrfs.rs        # Btrfs subvolume/snapshot management
│   └── directory.rs    # Plain directory support
├── healthcheck/
│   ├── mod.rs          # Healthcheck trait + factory
│   ├── docker_hc.rs    # Docker HEALTHCHECK
│   ├── container_hc.rs # Sidecar container check
│   ├── command_hc.rs   # Local command check
│   └── command_ssh_hc.rs # Remote SSH command check
├── env_merger.rs       # Environment variable merging
├── validation.rs       # Docker Compose validation
├── git.rs              # Git operations
├── gitea.rs            # Gitea API client
├── error.rs            # Error types (thiserror)
└── output.rs           # Colored console output
```

See [docs/architecture.md](docs/architecture.md) for design details.

## Testing

```bash
make test              # Unit tests (cargo test)
make clippy            # Lint checks
make test-integration  # VM-based integration tests
```

See [docs/testing.md](docs/testing.md) for the full testing guide.

## License

MIT

## Author

stonefish
