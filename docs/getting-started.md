# Getting Started

This guide walks you through deploying your first Docker Compose project with homelab-deployer.

## Prerequisites

- A target Linux server with Docker and Docker Compose installed
- SSH access to the target server (key-based auth)
- Docker on your local machine (to run homelab-deployer)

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

## Next Steps

- [Configuration Reference](configuration.md) - All deploy.json options
- [CLI Reference](cli.md) - All commands and flags
- [Testing Guide](testing.md) - How to run tests
- [Architecture](architecture.md) - Codebase design and patterns
