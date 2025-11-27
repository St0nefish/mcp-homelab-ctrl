# CLI Reference

Complete reference for all homelab-deploy commands.

## Global Options

```bash
homelab-deploy --version  # Show version
homelab-deploy --help     # Show help
```

## Commands

### deploy project

Deploy a single project to a node.

```bash
homelab-deploy deploy project <node> <project> [options]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `node` | Node name (matches `nodes/{node}/` directory) |
| `project` | Project name (matches `nodes/{node}/{project}/` directory) |

**Options:**

| Option | Default | Description |
|--------|---------|-------------|
| `--mode` | `fast` | Deployment mode: `fast` or `blue-green` |
| `--pull` | from config | Pull latest images before deploying |
| `--no-pull` | - | Skip image pulling |

**Examples:**

```bash
# Basic deployment
homelab-deploy deploy project myserver nginx

# Force pull latest images
homelab-deploy deploy project myserver nginx --pull

# Skip pulling (use cached images)
homelab-deploy deploy project myserver nginx --no-pull

# Blue-green deployment (zero downtime)
homelab-deploy deploy project myserver nginx --mode blue-green
```

### deploy node

Deploy all enabled projects on a node in priority order.

```bash
homelab-deploy deploy node <node> [options]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `node` | Node name (matches `nodes/{node}/` directory) |

**Options:**

| Option | Default | Description |
|--------|---------|-------------|
| `--pull` | from config | Pull latest images for all projects |
| `--no-pull` | - | Skip image pulling for all projects |

**Examples:**

```bash
# Deploy all enabled projects
homelab-deploy deploy node myserver

# Deploy all, forcing image pulls
homelab-deploy deploy node myserver --pull
```

**Behavior:**

1. Discovers all projects in `nodes/{node}/*/`
2. Filters to `enabled: true` projects
3. Sorts by `priority` (ascending), then alphabetically
4. Deploys each project sequentially
5. Stops on first failure

### validate

Validate a project's docker-compose.yml syntax.

```bash
homelab-deploy validate <node> <project>
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `node` | Node name |
| `project` | Project name |

**Examples:**

```bash
homelab-deploy validate myserver nginx
```

**Behavior:**

Runs `docker compose config --quiet` to validate syntax. Missing environment variables show warnings but don't fail validation (they're provided at runtime).

### setup-ssh

Configure SSH for deployment.

```bash
homelab-deploy setup-ssh <nodes...> [options]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `nodes` | One or more node names |

**Options:**

| Option | Env Var | Description |
|--------|---------|-------------|
| `--key` | `SSH_KEY` | SSH private key content |

**Examples:**

```bash
# Using SSH agent (1Password, ssh-agent, etc.)
homelab-deploy setup-ssh myserver

# Multiple nodes
homelab-deploy setup-ssh server1 server2 server3

# Using explicit key
SSH_KEY="$(cat ~/.ssh/id_rsa)" homelab-deploy setup-ssh myserver

# Or via option
homelab-deploy setup-ssh myserver --key "$(cat ~/.ssh/id_rsa)"
```

**Behavior:**

1. If `SSH_KEY` provided: writes to `~/.ssh/id_rsa` with `0600` permissions
2. For each node:
   - Reads hostname from `nodes/{node}/deploy.json`
   - Runs `ssh-keyscan` to get host key
   - Appends to `~/.ssh/known_hosts`

### unlock-secrets

Decrypt git-crypt encrypted files.

```bash
homelab-deploy unlock-secrets [options]
```

**Options:**

| Option | Env Var | Required | Description |
|--------|---------|----------|-------------|
| `--key` | `GIT_CRYPT_KEY` | Yes | Base64-encoded git-crypt key |

**Examples:**

```bash
# Using environment variable
GIT_CRYPT_KEY="base64..." homelab-deploy unlock-secrets

# Using option
homelab-deploy unlock-secrets --key "base64..."
```

**Behavior:**

1. Decodes base64 key
2. Writes to temporary file
3. Runs `git-crypt unlock`
4. Deletes temporary key file

**Generating the key:**

```bash
git-crypt export-key /tmp/key && base64 < /tmp/key && rm /tmp/key
```

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Error (check stderr for details) |

## Environment Variables

| Variable | Command | Description |
|----------|---------|-------------|
| `SSH_KEY` | `setup-ssh` | SSH private key content |
| `SSH_AUTH_SOCK` | all | SSH agent socket path |
| `GIT_CRYPT_KEY` | `unlock-secrets` | Base64-encoded git-crypt key |

## Docker Usage

Run commands via Docker container:

```bash
# With SSH agent
docker run --rm \
  -v $PWD:/workspace \
  -v $SSH_AUTH_SOCK:/ssh-agent \
  -e SSH_AUTH_SOCK=/ssh-agent \
  homelab-deployer:latest \
  homelab-deploy <command>

# With explicit SSH key
docker run --rm \
  -v $PWD:/workspace \
  -e SSH_KEY="$(cat ~/.ssh/id_rsa)" \
  homelab-deployer:latest \
  homelab-deploy <command>

# With git-crypt key
docker run --rm \
  -v $PWD:/workspace \
  -e GIT_CRYPT_KEY="base64..." \
  homelab-deployer:latest \
  homelab-deploy unlock-secrets
```

## Deployment Flow

When running `deploy project`, the following steps execute:

1. **Validate** - Check docker-compose.yml syntax
2. **Prepare ZFS** - Create datasets if configured
3. **Prepare Directory** - Create deployment path with correct ownership
4. **Sync Files** - rsync project files to target
5. **Merge Environment** - Combine env files into `.env`
6. **Deploy** - Run `docker compose up -d`

Each step logs progress. Deployment stops on first error.
