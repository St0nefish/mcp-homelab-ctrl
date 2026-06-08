# Configuration Reference

Complete reference for all configuration files and options.

## Directory Structure

```text
your-repo/
├── deploy.json                       # Optional: global config (snapshot defaults)
├── global.env                        # Global environment variables
├── nodes/
│   └── {node}/
│       ├── deploy.json               # Node connection config
│       ├── node.env                  # Node environment variables
│       └── {project}/
│           ├── deploy.json           # Project deployment config
│           ├── project.env           # Project environment variables
│           └── docker-compose.yml    # Docker Compose definition
```

> **Naming:** Node and project names must use only `A–Z`, `a–z`, `0–9`, `_`, and `-`. Dots,
> slashes, and other characters are rejected at validation time with a clear error message.

## Global Configuration

**File:** `deploy.json` (repository root, optional)

Provides repository-wide defaults for snapshot retention.

```json
{
  "snapshots": {
    "keep": 5,
    "prefix": "deploy"
  }
}
```

### Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `snapshots` | SnapshotConfig | No | - | Default snapshot retention for all projects |

## Node Configuration

**File:** `nodes/{node}/deploy.json`

Defines SSH connection details and node-level settings.

```json
{
  "enabled": true,
  "host": "192.168.1.100",
  "user": "deploy",
  "port": 22,
  "snapshots": {
    "keep": 5,
    "prefix": "deploy"
  }
}
```

### Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enabled` | bool | No | `true` | Deploy to this node (false = skip all deployments) |
| `host` | string | Yes | - | Target host IP or hostname |
| `user` | string | Yes | - | SSH user for deployment |
| `port` | int | No | `22` | SSH port |
| `snapshots` | SnapshotConfig | No | - | Node-level snapshot retention defaults |

## Project Configuration

**File:** `nodes/{node}/{project}/deploy.json`

Defines deployment settings for a project. **Ownership is derived from storage configuration** (ZFS datasets, Btrfs subvolumes, or directories).

### Core Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `version` | int | No | `null` | Schema version for forward compatibility. Recommended value is `1`. When absent a deprecation warning is emitted; when present must be `1` (higher values are reserved for future binary versions). |
| `enabled` | bool | No | `true` | Whether to deploy this project |
| `sync_only` | bool | No | `false` | Sync files only, skip docker compose up |
| `pull` | bool | No | `true` | Pull latest images before deploying |
| `path` | string | Yes | - | Deployment path on target host |
| `priority` | int | No | `1` | Deployment order (lower = earlier) |
| `services` | string[] | No | `[]` | Services to deploy (empty = all) |
| `zfs` | ZFSConfig | No | - | ZFS dataset configuration |
| `btrfs` | BtrfsConfig | No | - | Btrfs subvolume configuration |
| `directories` | DirectoriesConfig | No | - | Plain directory configuration |
| `files` | FilePermissionConfig[] | No | `[]` | Per-file permission overrides |
| `healthcheck` | HealthcheckConfig | No | - | Healthcheck configuration (singular, project-wide) |
| `healthchecks` | HealthcheckConfig[] | No | - | Per-service healthcheck list (mutually exclusive with `healthcheck`) |

### Priority

Controls deployment order when running `deploy node`:

- `0` - Infrastructure (databases, networking, etc.)
- `1` - Applications (default)
- `2+` - Lower priority services

Projects with the same priority deploy in alphabetical order.

### Services

Deploy only specific services from your compose file:

```json
{
  "services": ["web", "api"]
}
```

Empty array (default) deploys all services.

### Sync-Only Mode

For services like Gitea that shouldn't be restarted during config updates:

```json
{
  "sync_only": true
}
```

This syncs files and environment variables but skips `docker compose up`.

## Storage Backends

You must configure **one** storage backend per project. Ownership is derived from the first configured storage entry.

### ZFS Configuration

For projects requiring ZFS datasets with snapshot-based rollback:

```json
{
  "version": 1,
  "path": "/tank/docker/media",
  "zfs": {
    "datasets": [
      {
        "name": "tank/media/data",
        "mountpoint": "/tank/media/data",
        "owner": "media",
        "group": "media",
        "properties": {
          "compression": "lz4",
          "quota": "2T",
          "recordsize": "1M"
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

#### ZFSConfig Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `datasets` | DatasetConfig[] | No | `[]` | ZFS datasets to create |
| `snapshots` | SnapshotConfig | No | see below | Snapshot retention settings |

#### Dataset Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | Yes | - | ZFS dataset name (e.g., `tank/media`) |
| `mountpoint` | string | Yes | - | Mount path |
| `owner` | string | No | `root` | Mountpoint owner |
| `group` | string | No | `root` | Mountpoint group |
| `properties` | object | No | `{}` | ZFS properties |

#### Common ZFS Properties

| Property | Example | Description |
|----------|---------|-------------|
| `compression` | `lz4`, `zstd`, `off` | Compression algorithm |
| `quota` | `1T`, `500G` | Maximum size |
| `recordsize` | `128K`, `1M` | Block size (1M for media) |
| `atime` | `off` | Disable access time updates |
| `xattr` | `sa` | Store xattrs in inodes |

### Btrfs Configuration

For projects requiring Btrfs subvolumes with snapshot-based rollback:

```json
{
  "version": 1,
  "path": "/data/docker/myapp",
  "btrfs": {
    "subvolumes": [
      {
        "path": "/data/myapp",
        "owner": "app",
        "group": "app"
      }
    ],
    "snapshots": {
      "keep": 5,
      "prefix": "deploy"
    }
  }
}
```

#### BtrfsConfig Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `subvolumes` | SubvolumeConfig[] | No | `[]` | Btrfs subvolumes to create |
| `snapshots` | SnapshotConfig | No | see below | Snapshot retention settings |

#### Subvolume Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `path` | string | Yes | - | Subvolume path (e.g., `/data/myapp`) |
| `owner` | string | No | `root` | Directory owner |
| `group` | string | No | `root` | Directory group |

#### Snapshot Storage

Btrfs snapshots are stored in a `.snapshots` subdirectory within each subvolume:

```text
/data/myapp/
├── .snapshots/
│   ├── deploy-abc1234-20250101T120000
│   └── deploy-def5678-20250102T120000
└── ... (application data)
```

### Directory Configuration

For projects without ZFS/Btrfs. **No snapshot support** — falls back to git-based rollback via Gitea integration (requires `GITEA_URL`, `GITEA_OWNER`, `GITEA_REPO`, `GITEA_TOKEN` environment variables). Without Gitea configured, directory-backed projects have no rollback capability.

When a directory-backed deployment fails and Gitea integration is configured, the git-rollback mechanism locates the most recent successful deployment SHA by scanning Gitea commit statuses for the project's context (`deploy/{node}/{project}`). It then uses `git checkout` to restore the project files at that SHA, rsyncs them to the remote host, rewrites the `.env` file from the rolled-back environment, and only then restarts the containers. Container restart is gated on every preceding step succeeding — if the `.env` write fails, rollback is aborted and an error is surfaced rather than starting containers with a stale or missing environment.

```json
{
  "version": 1,
  "path": "/opt/docker/myapp",
  "directories": {
    "paths": [
      {
        "path": "/opt/docker/myapp",
        "owner": "deploy",
        "group": "deploy"
      },
      {
        "path": "/opt/docker/myapp/data",
        "owner": "app",
        "group": "app",
        "mode": "700"
      }
    ]
  }
}
```

#### DirectoriesConfig Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `paths` | DirectoryConfig[] | No | `[]` | Directories to create |

#### Directory Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `path` | string | Yes | - | Directory path |
| `owner` | string | No | `root` | Directory owner |
| `group` | string | No | `root` | Directory group |
| `mode` | string | No | `755` | Directory permissions (octal) |

## Snapshot Configuration

Shared by ZFS and Btrfs backends:

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `keep` | int | No | `5` | Number of deploy snapshots to retain. **Minimum value is `1`** — setting `keep: 0` is rejected at validation time to prevent accidentally deleting all snapshots. |
| `prefix` | string | No | `deploy` | Snapshot name prefix |

Snapshot config is resolved with the following precedence (first match wins):

1. Project-level ZFS/Btrfs `snapshots` config
2. Node-level `snapshots` config
3. Global `deploy.json` `snapshots` config
4. Defaults (`keep: 5`, `prefix: "deploy"`)

Snapshots are named: `{prefix}-{build_id}-{timestamp}`

The `build_id` is resolved from (in order): CI environment variables (`CI_BUILD_NUMBER`, `GITHUB_RUN_NUMBER`, `CI_PIPELINE_ID`, `BUILD_NUMBER`), then first 7 characters of the current git SHA, then `"unknown"`.

Example: `deploy-42-20250127T143022` (CI) or `deploy-a1b2c3d-20250127T143022` (local)

## File Permission Overrides

Override permissions for specific files after rsync:

```json
{
  "files": [
    { "path": "docker-compose.yml", "owner": "root", "group": "docker" },
    { "path": "config/secrets.env", "mode": "600" },
    { "path": "scripts/init.sh", "owner": "root", "mode": "755" }
  ]
}
```

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `path` | string | Yes | - | Relative path within project |
| `owner` | string | No | - | File owner (null = use default) |
| `group` | string | No | - | File group (null = use default) |
| `mode` | string | No | - | File permissions (null = use default) |

## Healthcheck Configuration

Healthchecks enable automatic rollback on deployment failure. A project uses **either** a
singular `healthcheck` (project-wide shorthand) **or** a `healthchecks` list (per-service);
the two forms are mutually exclusive.

The recommended starting point is `{ "type": "docker" }` — it polls every container's native
Docker `HEALTHCHECK` status and requires no extra configuration. The other types are escape
hatches for images that don't ship a usable `HEALTHCHECK` directive.

### Singular vs. list form

**Singular** (`healthcheck`) — checks all containers in the project (or one service when
`service` is set):

```json
{
  "healthcheck": { "type": "docker" }
}
```

**List** (`healthchecks`) — per-service checks; every entry **must** set `service`; the deploy
is healthy only when **all** entries pass:

```json
{
  "healthchecks": [
    { "type": "docker", "service": "web" },
    { "type": "docker", "service": "worker" },
    {
      "type": "command-container",
      "service": "db",
      "command": "pg_isready -U postgres",
      "retries": 5
    }
  ]
}
```

### `service` field

All healthcheck types accept an optional `service` field that scopes the check to a single
compose service. For `docker`, omitting `service` checks all containers in the project.
For `command-container`, `service` is **required** (it identifies which container to exec into).
In `healthchecks` list mode, every entry must set `service`.

### docker (primary)

Polls each container's native Docker `HEALTHCHECK` status over SSH. Use this whenever your
images define a `HEALTHCHECK` directive — it is the simplest, most reliable option.

```json
{
  "healthcheck": { "type": "docker" }
}
```

Scope to one service:

```json
{
  "healthcheck": { "type": "docker", "service": "web" }
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `service` | string | null | Scope to one compose service (omit = all containers) |
| `timeout` | int | `60` | Max seconds to wait for healthy |
| `interval` | int | `2` | Seconds between status polls |

### sidecar

Runs a throwaway `docker run --rm` container on the docker host to probe the application over
the network. Use when the app image has no `HEALTHCHECK` but a curl/wget image can reach it.

```json
{
  "healthcheck": {
    "type": "sidecar",
    "image": "curlimages/curl",
    "command": "curl -f http://web:8080/health",
    "network": "myapp_default",
    "timeout": 30,
    "retries": 3,
    "interval": 2,
    "start_period": 5
  }
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `image` | string | required | Container image to run |
| `command` | string | required | Command passed to the container |
| `network` | string | null | Docker network to attach to |
| `service` | string | null | Informational service label |
| `timeout` | int | `30` | Max seconds for the command |
| `retries` | int | `1` | Number of attempts |
| `interval` | int | `2` | Seconds between retries |
| `start_period` | int | `0` | Seconds to wait before first check |

### command-host

Runs a command on the docker host over SSH. Useful for port checks, marker files, or any probe
that can be expressed as a shell one-liner on the host (e.g. `nc`, `redis-cli`).

```json
{
  "healthcheck": {
    "type": "command-host",
    "command": "docker exec postgres pg_isready -U postgres",
    "timeout": 30,
    "retries": 3,
    "interval": 2,
    "start_period": 0
  }
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `command` | string | required | Command to run on the remote docker host |
| `service` | string | null | Informational service label |
| `timeout` | int | `30` | Max seconds for the command |
| `retries` | int | `1` | Number of attempts |
| `interval` | int | `2` | Seconds between retries |
| `start_period` | int | `0` | Seconds to wait before first check |

### command-container

Runs `docker compose exec -T <service> sh -c '<command>'` on the docker host — i.e. executes
the command **inside** the running service container. Ideal for minimal images that have
in-container tools (`pgrep`, `redis-cli ping`, busybox `wget`) but no native `HEALTHCHECK`.
`service` is **required**.

```json
{
  "healthcheck": {
    "type": "command-container",
    "service": "app",
    "command": "wget -q -O - http://localhost:8080/health | grep -q ok",
    "timeout": 30,
    "retries": 3,
    "interval": 2,
    "start_period": 5
  }
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `command` | string | required | Command to run inside the container (via `sh -c`) |
| `service` | string | **required** | Compose service to exec into |
| `timeout` | int | `30` | Max seconds for the command |
| `retries` | int | `1` | Number of attempts |
| `interval` | int | `2` | Seconds between retries |
| `start_period` | int | `0` | Seconds to wait before first check |

## Environment Variables

### File Hierarchy

Variables merge in order (later wins):

1. `global.env`
2. `nodes/{node}/node.env`
3. `PROJECT_BASE_PATH` (auto-set from deploy.json `path`)
4. `nodes/{node}/{project}/project.env`

### File Format

Standard `.env` format:

```bash
# Comments are supported
DATABASE_URL=postgres://localhost/mydb
API_KEY=secret123

# Multi-line values use quotes
MULTILINE="line1
line2"
```

### Auto-Injected Variables

| Variable | Source | Description |
|----------|--------|-------------|
| `PROJECT_BASE_PATH` | deploy.json `path` | Deployment directory |

### Encryption with git-crypt

All `.env` files can be encrypted:

```bash
# .gitattributes
*.env filter=git-crypt diff=git-crypt
```

Set `GIT_CRYPT_KEY` in CI and run `unlock-secrets` before deployment.

## Complete Examples

### ZFS-backed Database

```json
{
  "version": 1,
  "enabled": true,
  "path": "/tank/docker/postgres",
  "priority": 0,
  "zfs": {
    "datasets": [
      {
        "name": "tank/postgres/data",
        "mountpoint": "/tank/postgres/data",
        "owner": "999",
        "group": "999",
        "properties": {
          "compression": "lz4",
          "recordsize": "8K",
          "atime": "off"
        }
      }
    ],
    "snapshots": { "keep": 10, "prefix": "deploy" }
  },
  "healthcheck": {
    "type": "command-host",
    "command": "docker exec postgres pg_isready -U postgres",
    "timeout": 60,
    "retries": 5,
    "interval": 5
  }
}
```

### Btrfs-backed Web Application

```json
{
  "version": 1,
  "enabled": true,
  "path": "/data/docker/webapp",
  "btrfs": {
    "subvolumes": [
      {
        "path": "/data/webapp/uploads",
        "owner": "www-data",
        "group": "www-data"
      }
    ]
  },
  "healthcheck": {
    "type": "docker",
    "timeout": 120
  }
}
```

### Simple Directory-based Service

```json
{
  "version": 1,
  "enabled": true,
  "path": "/opt/docker/nginx",
  "directories": {
    "paths": [
      {
        "path": "/opt/docker/nginx",
        "owner": "root",
        "group": "docker"
      }
    ]
  },
  "files": [
    { "path": "nginx.conf", "mode": "644" }
  ]
}
```

### Sync-Only Service (Gitea)

```json
{
  "version": 1,
  "enabled": true,
  "sync_only": true,
  "path": "/data/docker/gitea",
  "zfs": {
    "datasets": [
      {
        "name": "tank/gitea",
        "mountpoint": "/data/gitea",
        "owner": "git",
        "group": "git"
      }
    ]
  }
}
```

## Custom Health Checks (Legacy)

In addition to the declarative `healthcheck` field in `deploy.json`, homelab-deployer supports
a legacy shell-script hook for custom post-deploy validation.

### Naming convention

Place the script at:

```text
ci/tests/{node}-{project}.sh
```

Where `{node}` and `{project}` match the node and project names exactly (case-sensitive). For
example, a project deployed as `deploy project myserver webapp` would use
`ci/tests/myserver-webapp.sh`.

### Execution

The script is run **on the deploy host** (not the remote node) after `docker compose up -d`
succeeds and after the declarative post-deploy healthcheck passes (step 12 in the deployment flow).
The SSH target string (`user@host:port`) is passed as the first argument (`$1`), which scripts
can use to run remote commands.

### Exit codes

| Exit code | Meaning |
|-----------|---------|
| `0` | Health check passed — deployment continues normally |
| Non-zero | Health check failed — rollback is triggered (if baseline was healthy) |

Failure semantics are identical to a declarative healthcheck failure: if a pre-deploy baseline
was established (baseline was healthy), the deployer initiates automatic rollback to the
pre-deploy snapshot. See [When automatic rollback fires vs not](troubleshooting.md#when-automatic-rollback-fires-vs-not).

### Recommended pattern

Keep scripts idempotent and self-contained. A minimal example:

```bash
#!/usr/bin/env bash
set -euo pipefail

SSH_TARGET="$1"  # e.g. deploy@192.168.1.100:22

# Run a check on the remote host
ssh "$SSH_TARGET" 'curl -sf http://localhost:8080/health'
```

> **Note:** This hook is a legacy mechanism for use cases not covered by the declarative
> `healthcheck` types (`docker`, `sidecar`, `command-host`, `command-container`). For new
> projects, prefer the declarative `healthcheck` field in `deploy.json`.
