<!-- ci workflow test v6 - GIT_PUSH_TOKEN -->

# homelab-deployer

A Rust-based CLI tool for deploying Docker Compose stacks to remote homelab servers over SSH. Supports multi-backend storage (ZFS, Btrfs, plain directories) with snapshot-based rollback, encrypted secrets, CI/CD integration via Gitea, and health checking.

## Features

- **Automated SSH deployments** — rsync files, run `docker compose up`, check health
- **Snapshot & rollback** — ZFS datasets, Btrfs subvolumes, or plain directories
- **Encrypted secrets** — git-crypt integration for `.env` file encryption
- **CI/CD integration** — Gitea commit status tracking, skip unchanged projects
- **Flexible health checks** — Docker HEALTHCHECK, sidecar containers, local or remote commands
- **Priority-ordered deploys** — deploy all projects on a node in a defined order
- **Dry-run mode** — preview what would change without touching anything
- **4-level environment variables** — global → node → auto-injected → project

## Prerequisites

The SSH user on each target host (typically `deploy`) needs passwordless `sudo` for several
commands. See [Remote host setup](docs/getting-started.md#remote-host-setup) in the getting-started
guide for the required `/etc/sudoers.d/homelab-deploy` entries per storage backend.

## Quick Start

### Docker (recommended)

```bash
# Pull the image or build it
docker build -t homelab-deployer:latest .

# First-time SSH setup (adds host keys to known_hosts)
docker run --rm \
  -v $PWD:/workspace \
  -v $SSH_AUTH_SOCK:/ssh-agent \
  -e SSH_AUTH_SOCK=/ssh-agent \
  homelab-deployer:latest \
  homelab-deploy setup-ssh myserver

# Deploy all projects on a node
docker run --rm \
  -v $PWD:/workspace \
  -v $SSH_AUTH_SOCK:/ssh-agent \
  -e SSH_AUTH_SOCK=/ssh-agent \
  homelab-deployer:latest \
  homelab-deploy deploy node myserver

# Deploy a single project
docker run --rm \
  -v $PWD:/workspace \
  -v $SSH_AUTH_SOCK:/ssh-agent \
  -e SSH_AUTH_SOCK=/ssh-agent \
  homelab-deployer:latest \
  homelab-deploy deploy project myserver myapp
```

## Repository Layout

The tool expects a specific directory structure in your workspace:

```text
/workspace
├── deploy.json                       # Optional: global config (snapshot defaults)
├── global.env                        # Variables injected into all deployments
└── nodes/
    └── myserver/
        ├── deploy.json               # Node config (host, user, port)
        ├── node.env                  # Variables for all projects on this node
        └── myapp/
            ├── deploy.json           # Project config (path, storage, healthcheck)
            ├── docker-compose.yml
            └── project.env           # Project-specific variables
```

### Node config (`nodes/myserver/deploy.json`)

```json
{
  "enabled": true,
  "host": "192.168.1.100",
  "user": "deploy",
  "port": 22
}
```

### Project config (`nodes/myserver/myapp/deploy.json`)

```json
{
  "version": 1,
  "enabled": true,
  "path": "/opt/docker/myapp",
  "priority": 1,
  "pull": true,
  "healthcheck": { "type": "docker", "timeout": 60 },
  "zfs": {
    "datasets": [{ "name": "tank/docker/myapp" }],
    "snapshots": { "keep": 5, "prefix": "deploy" }
  }
}
```

See [`docs/configuration.md`](docs/configuration.md) for the full configuration reference.

## CLI Reference

```text
homelab-deploy <COMMAND>

Commands:
  deploy node <node>                    Deploy all enabled projects on a node (stops on first failure)
  deploy project <node> <project>       Deploy a single project
  validate <node> <project>             Validate config files (deploy.json, docker-compose, env-var references)
  setup-ssh <nodes...>                  Configure SSH known_hosts
  unlock-secrets                        Decrypt git-crypt encrypted secrets
  rollback <node> <project>             Roll back a project to its previous snapshot
  status <node> [project]               Show container health for one or all projects
  list-deployments <node> <project>     List deployment snapshots for a project
```

Key options for `deploy`:

| Flag | Description |
|------|-------------|
| `--dry-run` | Preview without making changes |
| `--pull` / `--no-pull` | Force image pull behavior |
| `--ci` | Enable Gitea commit status reporting |
| `--base-dir` | Workspace root (default: current directory) |
| `--ssh-key` | Path to SSH private key file |

See [`docs/cli.md`](docs/cli.md) for full command reference.

## CI/CD Integration (Gitea)

Set these environment variables to enable commit status updates:

| Variable | Description |
|----------|-------------|
| `GITEA_URL` | Gitea server URL |
| `GITEA_OWNER` | Repository owner |
| `GITEA_REPO` | Repository name |
| `GITEA_TOKEN` | API token with repo write access |

With `--ci` flag, the tool posts `pending`/`success`/`failure` statuses per project and skips projects whose git SHA hasn't changed since the last successful deploy.

## Encrypted Secrets

Use git-crypt to encrypt `.env` files containing secrets. Unlock before deploying:

```bash
homelab-deploy unlock-secrets --key "$GIT_CRYPT_KEY"
```

Where `GIT_CRYPT_KEY` is a base64-encoded git-crypt symmetric key.

## Documentation

| Doc | Contents |
|-----|----------|
| [`docs/getting-started.md`](docs/getting-started.md) | Step-by-step setup guide |
| [`docs/configuration.md`](docs/configuration.md) | All config options, storage backends, healthchecks |
| [`docs/cli.md`](docs/cli.md) | Full CLI reference |
| [`docs/architecture.md`](docs/architecture.md) | Codebase design and deployment lifecycle |
| [`docs/testing.md`](docs/testing.md) | Unit and VM-based integration tests |
| [`docs/troubleshooting.md`](docs/troubleshooting.md) | Diagnosing failed deploys, rollback, SSH errors, exit codes |

## Development

All development runs inside Docker containers. Never install or run anything directly on the host.

```bash
make dev-build       # Build dev container
make dev-shell       # Interactive shell in dev container
make clippy          # Lint (clippy -D warnings)
make test            # Unit tests
make ci-quick        # Fast PR-gate check: clippy + unit tests + integration compile-check
make test-integration            # Integration tests (requires VM infrastructure)
make test-integration-<name>     # Run specific integration test (e.g., zfs)
make test-integration-shell      # Boot VM and get shell for debugging
make test-integration-cleanup    # Clean up failed integration test runs
make clean           # Remove containers and caches
```

## License

[MIT](LICENSE)
