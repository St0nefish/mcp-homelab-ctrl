# Getting Started

This guide walks you through deploying your first Docker Compose project with homelab-deployer.

## Prerequisites

- A target Linux server with Docker and Docker Compose installed
- SSH access to the target server (key-based auth)
- Docker on your local machine (to run homelab-deployer)

## Remote host setup

homelab-deployer SSHes into each target node as a dedicated user (typically `deploy`) and runs
privileged commands via `sudo`. Without the right sudoers entries those commands fail with a
non-obvious sudo error — see the [Common SSH/sudo errors](troubleshooting.md#common-sshsudo-errors-and-remedies)
section of the troubleshooting guide for what those errors look like and how to resolve them.

> **Automated bootstrap:** rather than doing the steps below by hand, run the Ansible playbook in
> [`provisioning/`](../provisioning/README.md). It creates the `deploy` user, installs its SSH key,
> adds it to the `docker` group, and writes the sudoers drop-in (validated with `visudo`) — all
> idempotently. `provisioning/templates/sudoers.j2` is the canonical source for the drop-in below;
> keep the two in sync if you edit either. The rest of this section documents what that playbook
> sets up (and how to do it manually if you prefer).

### What needs sudo

Every storage backend issues its own set of privileged commands. The table below lists each one,
taken directly from the source:

| File | Lines | Command | Backend |
|------|-------|---------|---------|
| `src/ssh.rs` | 377 | `rsync` (via `--rsync-path=sudo rsync`) | All backends (file sync) |
| `src/ssh.rs` | 419, 442 | `chown` | All backends (ownership fix-up) |
| `src/ssh.rs` | 448 | `chmod` | All backends (permission fix-up) |
| `src/ssh.rs` | 600, 605 | `mkdir -p`, `chown`, `chmod` | Directory backend |
| `src/storage/zfs.rs` | 31, 276 | `zfs list` | ZFS |
| `src/storage/zfs.rs` | 50 | `zfs create` | ZFS |
| `src/storage/zfs.rs` | 72 | `chown` | ZFS |
| `src/storage/zfs.rs` | 100 | `zfs get` | ZFS |
| `src/storage/zfs.rs` | 196 | `zfs list -t snapshot` | ZFS |
| `src/storage/zfs.rs` | 263 | `zfs rollback` | ZFS |
| `src/storage/zfs.rs` | 358 | `zfs snapshot` | ZFS |
| `src/storage/zfs.rs` | 425 | `zfs destroy` | ZFS |
| `src/storage/btrfs.rs` | 42 | `btrfs subvolume snapshot` | Btrfs |
| `src/storage/btrfs.rs` | 51 | `btrfs subvolume show` | Btrfs |
| `src/storage/btrfs.rs` | 107, 138 | `mkdir -p` | Btrfs |
| `src/storage/btrfs.rs` | 113, 383 | `btrfs subvolume create/snapshot` | Btrfs |
| `src/storage/btrfs.rs` | 121, 140 | `chown` | Btrfs |
| `src/storage/btrfs.rs` | 198, 265 | `btrfs subvolume list` | Btrfs |
| `src/storage/btrfs.rs` | 296, 306 | `btrfs subvolume delete` | Btrfs |
| `src/storage/btrfs.rs` | 398, 420, 427 | `mv` | Btrfs (atomic swap) |

### Recommended sudoers drop-in

Create `/etc/sudoers.d/homelab-deploy` on the **target host**. Use `visudo -f` or your config
management tool — never write this file by hand without syntax checking.

> **Note:** Binary paths vary by distribution. Run `which zfs btrfs rsync chown chmod mkdir mv`
> on your remote host and adjust the paths in the snippets below to match.

#### All backends (required in every setup)

```sudoers
# /etc/sudoers.d/homelab-deploy
# Required for all storage backends
deploy ALL=(root) NOPASSWD: /usr/bin/rsync *, \
                             /usr/bin/chown *, \
                             /usr/bin/chmod *, \
                             /usr/bin/mkdir *
```

> **Note:** `rsync` is invoked with `--rsync-path=sudo rsync` so the remote rsync process runs as
> root. This is intentional — it lets homelab-deployer write files owned by users other than
> `deploy` without a separate privilege-escalation step after the transfer.

#### ZFS backend (add when using `"zfs"` in deploy.json)

```sudoers
# ZFS dataset and snapshot management
deploy ALL=(root) NOPASSWD: /usr/sbin/zfs *
```

#### Btrfs backend (add when using `"btrfs"` in deploy.json)

```sudoers
# Btrfs subvolume and snapshot management
deploy ALL=(root) NOPASSWD: /usr/bin/btrfs *, \
                             /usr/bin/mv *
```

#### Combined example (all backends)

```sudoers
# /etc/sudoers.d/homelab-deploy
# homelab-deployer — passwordless sudo for the deploy user
# See: https://github.com/your-org/homelab-deployer/issues/173

deploy ALL=(root) NOPASSWD: /usr/bin/rsync *, \
                             /usr/bin/chown *, \
                             /usr/bin/chmod *, \
                             /usr/bin/mkdir *, \
                             /usr/sbin/zfs *, \
                             /usr/bin/btrfs *, \
                             /usr/bin/mv *
```

#### Tighter alternative (per-subcommand profile)

The snippets above permit any arguments to each binary. If you prefer a stricter policy that
allows only the subcommands homelab-deployer actually issues, use the following instead.
The subcommand list is cross-referenced against `src/storage/zfs.rs` and `src/storage/btrfs.rs`.

```sudoers
# /etc/sudoers.d/homelab-deploy  (tighter per-subcommand variant)

# All backends
deploy ALL=(root) NOPASSWD: /usr/bin/rsync *, \
                             /usr/bin/chown *, \
                             /usr/bin/chmod *, \
                             /usr/bin/mkdir *

# ZFS backend — subcommands used: list, create, get, snapshot, rollback, destroy
deploy ALL=(root) NOPASSWD: /usr/sbin/zfs list *, \
                             /usr/sbin/zfs create *, \
                             /usr/sbin/zfs get *, \
                             /usr/sbin/zfs snapshot *, \
                             /usr/sbin/zfs rollback *, \
                             /usr/sbin/zfs destroy *

# Btrfs backend — subcommands used: subvolume create, snapshot, show, list, delete
deploy ALL=(root) NOPASSWD: /usr/bin/btrfs subvolume create *, \
                             /usr/bin/btrfs subvolume snapshot *, \
                             /usr/bin/btrfs subvolume show *, \
                             /usr/bin/btrfs subvolume list *, \
                             /usr/bin/btrfs subvolume delete *, \
                             /usr/bin/mv *
```

### Directory ownership

- **Directory backend** — The `deploy` user does not need to own the target directory in advance;
  `mkdir -p` + `chown` via sudo will create and set ownership. The owner/group you specify in
  `directories.paths[].owner` and `.group` must be a valid user/group on the target host.
- **ZFS backend** — The `deploy` user needs no dataset pre-created; `zfs create` runs as root via
  sudo. The `owner`/`group` on each dataset entry controls the mountpoint ownership after creation.
- **Btrfs backend** — Similarly, subvolumes and snapshots are created by root via sudo. The parent
  directory of each subvolume must exist and be writable by root (which it will be, since mkdir
  also runs via sudo).

## Directory Structure

homelab-deployer expects this structure in your repository:

```text
your-repo/
├── deploy.json                   # Optional: global config (snapshot defaults)
├── global.env                    # Optional: env vars for all projects
├── nodes/
│   └── {node}/
│       ├── deploy.json           # Node connection config
│       ├── node.env              # Optional: env vars for all projects on this node
│       └── {project}/
│           ├── deploy.json       # Project deployment config
│           ├── project.env       # Optional: env vars for this project
│           └── docker-compose.yml
```

> **Naming:** Node and project names must use only `A–Z`, `a–z`, `0–9`, `_`, and `-`. Dots,
> slashes, and other characters are rejected at validation time.

## Step 1: Create Node Configuration

Create `nodes/myserver/deploy.json` with your server's connection details:

```json
{
  "host": "192.168.1.100",
  "user": "deploy",
  "port": 22
}
```

## Step 2: Create Project Configuration

Create `nodes/myserver/nginx/deploy.json`:

```json
{
  "version": 1,
  "enabled": true,
  "path": "/opt/docker/nginx",
  "directories": {
    "paths": [
      {
        "path": "/opt/docker/nginx",
        "owner": "deploy",
        "group": "deploy"
      }
    ]
  }
}
```

Fields:

- `enabled`: Set to `false` to skip this project during node deploys
- `path`: Where files will be deployed on the target server
- `directories.paths`: Directory configuration with ownership (or use `zfs` or `btrfs` for snapshot support)

## Step 3: Create Docker Compose File

Create `nodes/myserver/nginx/docker-compose.yml`:

```yaml
services:
  nginx:
    image: nginx:alpine
    ports:
      - "8080:80"
    restart: unless-stopped
```

## Step 4: Deploy

```bash
# Build the deployer image (first time only)
docker build -t homelab-deployer:latest .

# Setup SSH (adds host key to known_hosts)
docker run --rm \
  -v $PWD:/workspace \
  -v $SSH_AUTH_SOCK:/ssh-agent \
  -e SSH_AUTH_SOCK=/ssh-agent \
  homelab-deployer:latest \
  homelab-deploy setup-ssh myserver

# Deploy the project
docker run --rm \
  -v $PWD:/workspace \
  -v $SSH_AUTH_SOCK:/ssh-agent \
  -e SSH_AUTH_SOCK=/ssh-agent \
  homelab-deployer:latest \
  homelab-deploy deploy project myserver nginx
```

If using an explicit SSH key instead of an agent:

```bash
docker run --rm \
  -v $PWD:/workspace \
  -e SSH_KEY="$(cat ~/.ssh/id_rsa)" \
  homelab-deployer:latest \
  homelab-deploy deploy project myserver nginx
```

## What Happens During Deployment

1. Validates `docker-compose.yml` syntax
2. Creates deployment directory on target (`/opt/docker/nginx`)
3. Syncs files via rsync over SSH
4. Merges environment files into `.env`
5. Runs `docker compose up -d` on target

## Adding Environment Variables

Create `nodes/myserver/nginx/project.env`:

```bash
NGINX_HOST=example.com
NGINX_PORT=80
```

Reference in `docker-compose.yml`:

```yaml
services:
  nginx:
    image: nginx:alpine
    environment:
      - NGINX_HOST=${NGINX_HOST}
      - NGINX_PORT=${NGINX_PORT}
```

## Environment Variable Hierarchy

Variables are merged in order (later wins):

1. `global.env` - All nodes and projects
2. `nodes/{node}/node.env` - All projects on this node
3. `PROJECT_BASE_PATH` - Auto-set from deploy.json `path`
4. `nodes/{node}/{project}/project.env` - This project only

## Encrypting Secrets with git-crypt

All `.env` files can be encrypted with git-crypt:

```bash
# Initialize git-crypt (first time)
git-crypt init

# Create .gitattributes
echo "*.env filter=git-crypt diff=git-crypt" >> .gitattributes

# Export key for CI/CD (base64 encoded)
git-crypt export-key /tmp/key && base64 < /tmp/key
```

In CI/CD, set `GIT_CRYPT_KEY` environment variable and run:

```bash
homelab-deploy unlock-secrets
```

## Deploying Multiple Projects

Deploy all enabled projects on a node:

```bash
homelab-deploy deploy node myserver
```

Projects deploy in priority order (lower number = earlier):

```json
{
  "version": 1,
  "enabled": true,
  "path": "/opt/docker/database",
  "priority": 0,
  "directories": {
    "paths": [
      { "path": "/opt/docker/database", "owner": "deploy", "group": "deploy" }
    ]
  }
}
```

Default priority is 1. Use priority 0 for infrastructure (databases, etc.) that other projects depend on.

## ZFS Dataset Management

For projects requiring ZFS datasets with snapshot-based rollback:

```json
{
  "version": 1,
  "enabled": true,
  "path": "/tank/docker/media",
  "zfs": {
    "datasets": [
      {
        "name": "tank/media",
        "mountpoint": "/tank/media",
        "owner": "media",
        "group": "media",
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
  }
}
```

Datasets are created automatically if they don't exist. Snapshots enable automatic rollback on failed deployments.

## CI/CD Integration

Example Gitea Actions workflow:

```yaml
name: Deploy

on:
  push:
    branches: [main]
    paths:
      - 'nodes/myserver/**'

jobs:
  deploy:
    runs-on: ubuntu-latest
    container:
      image: your-registry/homelab-deployer:latest
    steps:
      - uses: actions/checkout@v4

      - name: Unlock secrets
        if: ${{ secrets.GIT_CRYPT_KEY }}
        env:
          GIT_CRYPT_KEY: ${{ secrets.GIT_CRYPT_KEY }}
        run: homelab-deploy unlock-secrets

      - name: Setup SSH
        env:
          SSH_KEY: ${{ secrets.SSH_KEY }}
        run: homelab-deploy setup-ssh myserver

      - name: Deploy
        run: homelab-deploy deploy node myserver
```

To enable Gitea commit-status tracking (skip unchanged projects, `pending`/`success`/`failure` per project), add `--ci` and the four `GITEA_*` variables:

```yaml
      - name: Deploy (CI mode with Gitea status tracking)
        env:
          # Required for --ci state tracking
          GITEA_URL: ${{ secrets.GITEA_URL }}
          GITEA_OWNER: ${{ gitea.repository_owner }}
          GITEA_REPO: ${{ gitea.event.repository.name }}
          GITEA_TOKEN: ${{ secrets.GITEA_TOKEN }}
          # SHA of the current commit; enables per-project skip-unchanged logic
          CURRENT_SHA: ${{ gitea.sha }}
        run: homelab-deploy deploy node myserver --ci
```

## Next Steps

- [Configuration Reference](configuration.md) - All deploy.json options
- [CLI Reference](cli.md) - All commands and flags
- [Troubleshooting Guide](troubleshooting.md) - Diagnosing failed deploys, SSH errors, rollback, exit codes
- [Testing Guide](testing.md) - How to run tests
- [Architecture](architecture.md) - Codebase design and patterns
