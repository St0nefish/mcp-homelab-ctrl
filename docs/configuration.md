# Configuration Reference

Complete reference for all configuration files and options.

## File Locations

```
your-repo/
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

## Node Configuration

**File:** `nodes/{node}/deploy.json`

Defines SSH connection details for a target node.

```json
{
  "host": "192.168.1.100",
  "user": "deploy",
  "port": 22
}
```

### Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `host` | string | Yes | - | Target host IP or hostname |
| `user` | string | Yes | - | SSH user for deployment |
| `port` | int | No | `22` | SSH port |

## Project Configuration

**File:** `nodes/{node}/{project}/deploy.json`

Defines deployment settings for a project.

### Minimal Example

```json
{
  "path": "/opt/docker/myproject",
  "owner": "deploy",
  "group": "deploy"
}
```

### Full Example

```json
{
  "enabled": true,
  "pull": true,
  "path": "/opt/docker/myproject",
  "owner": "deploy",
  "group": "deploy",
  "priority": 1,
  "services": [],
  "datasets": []
}
```

### Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enabled` | bool | No | `true` | Whether to deploy this project |
| `pull` | bool | No | `true` | Pull latest images before deploying |
| `path` | string | Yes | - | Deployment path on target host |
| `owner` | string | Yes | - | Directory owner |
| `group` | string | Yes | - | Directory group |
| `priority` | int | No | `1` | Deployment order (lower = earlier) |
| `services` | string[] | No | `[]` | Services to deploy (empty = all) |
| `zfs` | ZFSConfig | No | `null` | ZFS dataset and snapshot configuration |
| `btrfs` | BtrfsConfig | No | `null` | Btrfs subvolume and snapshot configuration |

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

## ZFS Configuration

**Field:** `zfs` in project deploy.json

Automatically creates ZFS datasets before deployment and manages snapshots for rollback.

```json
{
  "zfs": {
    "datasets": [
      {
        "name": "tank/media/movies",
        "mountpoint": "/tank/media/movies",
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

### ZFSConfig Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `datasets` | DatasetConfig[] | No | `[]` | ZFS datasets to create |
| `snapshots` | SnapshotConfig | No | `{keep: 5, prefix: "deploy"}` | Snapshot retention settings |

### Dataset Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `name` | string | Yes | - | ZFS dataset name |
| `mountpoint` | string | Yes | - | Mount path |
| `owner` | string | No | `root` | Mountpoint owner |
| `group` | string | No | `root` | Mountpoint group |
| `properties` | object | No | `{}` | ZFS properties |

### Common ZFS Properties

| Property | Example | Description |
|----------|---------|-------------|
| `compression` | `lz4`, `zstd`, `off` | Compression algorithm |
| `quota` | `1T`, `500G` | Maximum size |
| `recordsize` | `128K`, `1M` | Block size (1M for media) |
| `atime` | `off` | Disable access time updates |
| `xattr` | `sa` | Store xattrs in inodes |

## Btrfs Configuration

**Field:** `btrfs` in project deploy.json

Automatically creates Btrfs subvolumes before deployment and manages snapshots for rollback.

```json
{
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

### BtrfsConfig Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `subvolumes` | SubvolumeConfig[] | No | `[]` | Btrfs subvolumes to create |
| `snapshots` | SnapshotConfig | No | `{keep: 5, prefix: "deploy"}` | Snapshot retention settings |

### Subvolume Fields

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `path` | string | Yes | - | Subvolume path (e.g., `/data/myapp`) |
| `owner` | string | No | `root` | Directory owner |
| `group` | string | No | `root` | Directory group |

### Snapshot Storage

Btrfs snapshots are stored in a `.snapshots` subdirectory within each subvolume:

```
/data/myapp/
├── .snapshots/
│   ├── deploy-abc1234-20250101T120000
│   └── deploy-def5678-20250102T120000
└── ... (application data)
```

## Snapshot Configuration (Shared)

Both ZFS and Btrfs use the same snapshot retention settings:

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `keep` | int | No | `5` | Number of deploy snapshots to retain |
| `prefix` | string | No | `"deploy"` | Snapshot name prefix |

Snapshots are named: `{prefix}-{git_sha_short}-{timestamp}`
Example: `deploy-a1b2c3d-20250127T143022`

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

These are automatically added to the merged `.env`:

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

## Docker Compose File

**File:** `nodes/{node}/{project}/docker-compose.yml`

Standard Docker Compose format. Reference environment variables with `${VAR}`:

```yaml
services:
  app:
    image: myapp:latest
    environment:
      - DATABASE_URL=${DATABASE_URL}
    volumes:
      - ${PROJECT_BASE_PATH}/data:/data
```

### Validation

Compose files are validated before deployment using `docker compose config`. Missing variables referenced with `${VAR}` will cause validation warnings but not failures (they're provided at runtime via `.env`).

## Examples

### Simple Web App

```
nodes/webserver/webapp/
├── deploy.json
├── project.env
└── docker-compose.yml
```

**deploy.json:**
```json
{
  "path": "/opt/docker/webapp",
  "owner": "www-data",
  "group": "www-data"
}
```

**project.env:**
```bash
NODE_ENV=production
PORT=3000
```

**docker-compose.yml:**
```yaml
services:
  app:
    image: node:20-alpine
    working_dir: /app
    environment:
      - NODE_ENV=${NODE_ENV}
      - PORT=${PORT}
    ports:
      - "${PORT}:${PORT}"
```

### Database with ZFS

```json
{
  "path": "/tank/docker/postgres",
  "owner": "postgres",
  "group": "postgres",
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
    ]
  }
}
```

### Application with Btrfs

```json
{
  "path": "/data/docker/myapp",
  "owner": "app",
  "group": "app",
  "btrfs": {
    "subvolumes": [
      {
        "path": "/data/myapp/uploads",
        "owner": "app",
        "group": "app"
      }
    ]
  }
}
```

### Multi-Service with Selection

Deploy only specific services:

```json
{
  "path": "/opt/docker/stack",
  "owner": "deploy",
  "group": "deploy",
  "services": ["frontend", "api"]
}
```

This deploys only `frontend` and `api` services, skipping others in the compose file.
