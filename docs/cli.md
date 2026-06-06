# CLI Reference

Complete reference for all `homelab-deploy` commands.

## Global Options

```bash
homelab-deploy --version  # Show version
homelab-deploy --help     # Show help
```

### Global Flags

These flags are accepted by every subcommand and can be placed before or after the subcommand name.

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--verbose` | `-v` / `-vv` | off | Increase output verbosity. `-v` enables debug output (SSH commands, raw stderr); `-vv` enables trace output. |
| `--no-color` | - | false | Disable colored output. Also honoured via the `NO_COLOR` environment variable (any non-empty value). |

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
| `--pull / --no-pull` | from config | Pull latest images before deploying |
| `--dry-run` | false | Show what would be deployed without making changes |
| `--ci` | false | Enable CI mode with state tracking (requires `GITEA_URL`, `GITEA_OWNER`, `GITEA_REPO`, `GITEA_TOKEN`) |
| `--base-dir PATH` | cwd | Base directory containing `nodes/` |
| `--ssh-key PATH` | SSH agent | Path to SSH private key file |
| `--no-strict-host-check` | false | Disable SSH strict host key checking |
| `--host HOST` | from config | Override SSH host |
| `--port PORT` | from config | Override SSH port |

**Examples:**

```bash
# Basic deployment
homelab-deploy deploy project myserver nginx

# Force pull latest images
homelab-deploy deploy project myserver nginx --pull

# Skip pulling (use cached images)
homelab-deploy deploy project myserver nginx --no-pull

# Dry run (preview changes)
homelab-deploy deploy project myserver nginx --dry-run

# Use specific SSH key
homelab-deploy deploy project myserver nginx --ssh-key ~/.ssh/deploy_key

# Override host for testing
homelab-deploy deploy project myserver nginx --host 192.168.1.100 --port 2222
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
| `--pull / --no-pull` | from config | Pull latest images for all projects |
| `--dry-run` | false | Show what would be deployed without making changes |
| `--ci` | false | Enable CI mode with state tracking |
| `--base-dir PATH` | cwd | Base directory containing `nodes/` |
| `--ssh-key PATH` | SSH agent | Path to SSH private key file |
| `--no-strict-host-check` | false | Disable SSH strict host key checking |
| `--host HOST` | from config | Override SSH host |
| `--port PORT` | from config | Override SSH port |

**Examples:**

```bash
# Deploy all enabled projects
homelab-deploy deploy node myserver

# Deploy all, forcing image pulls
homelab-deploy deploy node myserver --pull

# CI mode with state tracking
homelab-deploy deploy node myserver --ci

# Dry run to preview changes
homelab-deploy deploy node myserver --dry-run
```

**Behavior:**

1. Discovers all projects in `nodes/{node}/*/`
2. Filters to `enabled: true` projects (also checks node `enabled`)
3. Sorts by `priority` (ascending), then alphabetically
4. Deploys each project sequentially
5. Stops on first failure

On partial failure the command exits non-zero, the failed project is named in the error message, and any remaining enabled projects are skipped (not attempted). When Gitea integration is active, skipped projects that already had a `pending` commit status are flipped to `failure` so they do not remain stuck in progress.

**CI Mode (`--ci`):**

When `--ci` is enabled:

- Tracks deployment state via Gitea commit statuses
- Skips projects whose files haven't changed since last successful deploy
- Propagates previous status forward to new commits
- Probes baseline health for long-running projects without previous status

Requires environment variables:

- `GITEA_URL` - Gitea server URL
- `GITEA_OWNER` - Repository owner
- `GITEA_REPO` - Repository name
- `GITEA_TOKEN` - API token with commit status permissions

### validate

Validate a project's docker-compose.yml syntax.

```bash
homelab-deploy validate <node> <project> [options]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `node` | Node name |
| `project` | Project name |

**Options:**

| Option | Default | Description |
|--------|---------|-------------|
| `--strict` | false | Treat missing env-var warnings as errors (exit non-zero) |
| `--base-dir PATH` | cwd | Base directory containing `nodes/` |

**Examples:**

```bash
homelab-deploy validate myserver nginx
homelab-deploy validate myserver nginx --base-dir /path/to/config
```

**Behavior:**

Runs `docker compose config` locally to validate syntax. Environment variables that are only available on the remote host (e.g. secrets injected at deploy time) are printed as a clearly-labeled warning section rather than silently suppressed — validation still exits 0, but operators can see exactly which vars are missing locally. Pass `--strict` to exit non-zero when any env vars are missing locally. Run `validate` against a representative `.env` to suppress these warnings.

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
| `--force` | - | Overwrite an existing `~/.ssh/id_rsa` without prompting |
| `--expected-fingerprint FINGERPRINT` | - | Expected SSH host key fingerprint (SHA256 format, e.g. `SHA256:abc...`). When provided, aborts if the fingerprint returned by ssh-keyscan does not match. When omitted, a TOFU warning is printed. |
| `--base-dir PATH` | - | Base directory containing `nodes/` (used to locate deploy.json files) |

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
homelab-deploy unlock-secrets
```

**Key supply:** The key must be supplied via the `GIT_CRYPT_KEY` environment variable
(base64-encoded). There is no `--key` CLI flag — it is intentionally omitted to prevent
the key from appearing in `ps aux` output.

| Env Var | Required | Description |
|---------|----------|-------------|
| `GIT_CRYPT_KEY` | Yes | Base64-encoded git-crypt key |

**Example:**

```bash
GIT_CRYPT_KEY="base64..." homelab-deploy unlock-secrets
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

### rollback

Roll back a project to its previous snapshot.

```bash
homelab-deploy rollback <node> <project> [options]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `node` | Node name |
| `project` | Project name |

**Options:**

| Option | Default | Description |
|--------|---------|-------------|
| `--to SNAPSHOT` | most recent | Specific snapshot identifier to roll back to |
| `--list` | false | List available snapshots and exit (no rollback) |
| `--dry-run` | false | Show what would be done without making changes |
| `--yes` | false | Skip the confirmation prompt |
| `--ssh-key PATH` | SSH agent | Path to SSH private key file |
| `--no-strict-host-check` | false | Disable SSH strict host key checking |
| `--base-dir PATH` | cwd | Base directory containing `nodes/` |

**Examples:**

```bash
# Roll back myapp to its most recent snapshot
homelab-deploy rollback myserver myapp

# Roll back to a specific snapshot
homelab-deploy rollback myserver myapp --to pool/srv@deploy-abc-20260430T150000

# List available snapshots
homelab-deploy rollback myserver myapp --list

# Dry run (preview only)
homelab-deploy rollback myserver myapp --dry-run

# Skip confirmation
homelab-deploy rollback myserver myapp --yes
```

### status

Show deployment status (container health) for one or all projects on a node.

```bash
homelab-deploy status <node> [project] [options]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `node` | Node name |
| `project` | (optional) Project name; omit for all projects |

**Options:**

| Option | Default | Description |
|--------|---------|-------------|
| `--json` | false | Emit JSON output |
| `--ssh-key PATH` | SSH agent | Path to SSH private key file |
| `--no-strict-host-check` | false | Disable SSH strict host key checking |
| `--base-dir PATH` | cwd | Base directory containing `nodes/` |

**Examples:**

```bash
# Show all projects on a node
homelab-deploy status myserver

# Show one project
homelab-deploy status myserver myapp

# JSON output for CI/scripts
homelab-deploy status myserver --json
```

**Output (text):**

```text
node: myserver
  myapp                healthy    3/3
  postgres             unhealthy  0/1
```

**Output (JSON):**

When `--json` is passed, the command emits a JSON array — one object per project — on stdout.
Each object has the following fields:

| Field | Type | Description |
|-------|------|-------------|
| `node` | string | Node name |
| `project` | string | Project name |
| `health` | string | `"healthy"`, `"unhealthy"`, or `"no containers"` |
| `running` | number | Number of running containers |
| `total` | number | Total number of containers |

Example:

```json
[
  {
    "node": "myserver",
    "project": "myapp",
    "health": "healthy",
    "running": 3,
    "total": 3
  },
  {
    "node": "myserver",
    "project": "postgres",
    "health": "unhealthy",
    "running": 0,
    "total": 1
  }
]
```

### list-deployments

List deployment snapshots for a project.

```bash
homelab-deploy list-deployments <node> <project> [options]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `node` | Node name |
| `project` | Project name |

**Options:**

| Option | Default | Description |
|--------|---------|-------------|
| `--limit N` | all | Maximum number of entries to show (newest first) |
| `--ssh-key PATH` | SSH agent | Path to SSH private key file |
| `--no-strict-host-check` | false | Disable SSH strict host key checking |
| `--base-dir PATH` | cwd | Base directory containing `nodes/` |

**Examples:**

```bash
# List all snapshots
homelab-deploy list-deployments myserver myapp

# Show the 10 most recent
homelab-deploy list-deployments myserver myapp --limit 10
```

### clear-lock

Remove a stranded remote deploy lock left behind when a previous deploy was
SIGKILL'd or OOM-killed (RAII Drop never ran).

```bash
homelab-deploy clear-lock <node> <project> [options]
```

**Arguments:**

| Argument | Description |
|----------|-------------|
| `node` | Node name |
| `project` | Project name |

**Options:**

| Option | Default | Description |
|--------|---------|-------------|
| `--force` | false | Clear the lock without validating its metadata (blind force) |
| `--ssh-key PATH` | SSH agent | Path to SSH private key file |
| `--no-strict-host-check` | false | Disable SSH strict host key checking |
| `--base-dir PATH` | cwd | Base directory containing `nodes/` |

**Examples:**

```bash
# Inspect the lock metadata and clear only if validated as orphaned
homelab-deploy clear-lock myserver myapp

# Clear unconditionally (e.g. metadata is missing/corrupt)
homelab-deploy clear-lock myserver myapp --force

# With an explicit SSH key
homelab-deploy clear-lock myserver myapp --ssh-key ~/.ssh/deploy_key
```

**Behavior:**

The deploy lock is a directory at `<docker_root>/.deployer/locks/<project>.lock`
on the remote host (a hidden peer of the service dir at the docker root — see
[deploy-lock.md](deploy-lock.md)), created atomically with `sudo mkdir` and
carrying structured JSON metadata at `<lock>/meta.json`.
It is normally removed by the deployer's RAII guard on exit. When the deployer
is killed with SIGKILL or OOM-killed the guard's `Drop` never runs, leaving the
directory behind; subsequent deploys for that node/project fail with "Another
deploy is in progress".

By default `clear-lock` is **metadata-aware**: it reads the lock metadata and
clears the lock only when it is validated as orphaned —

- the CI run that held the lock has finished on the forge (checked via the Gitea
  Actions API of the repo recorded in the lock metadata, when `GITEA_URL` and
  `GITEA_TOKEN` are set), **or**
- the lock is older than its TTL (`ttl_secs`, default 3600s).

A lock judged still-live is left in place. A lock with **missing or unreadable
metadata** is refused unless `--force` is given. `--force` skips all validation
and removes the lock unconditionally (the old blind behaviour).

| Outcome | Exit code | Message |
|---------|-----------|---------|
| Lock cleared (orphaned or `--force`) | 0 | "Deploy lock cleared: ... has been removed" |
| No lock present | 0 | "No lock present at ... — nothing to clear" |
| Lock judged active | non-zero | "Lock at ... appears active ... re-run with --force" |
| Missing/unreadable metadata (no `--force`) | non-zero | Refusal suggesting `--force` |
| Lock in use (EBUSY on removal) | non-zero | Warning that original process may still be alive |

The on-disk metadata schema and the cross-tool mutex protocol (shared with
homelab-ctl) are documented in [deploy-lock.md](deploy-lock.md). Even with
validation, when in doubt verify no deploy is actively in progress before
forcing — removing a live lock breaks the mutual-exclusion guarantee.

## Exit Codes

| Code | Meaning | Retryable? |
|------|---------|------------|
| `0` | Success | — |
| `1` | Configuration or validation error (bad config, missing file, invalid compose) | No — fix the config |
| `2` | Runtime / infrastructure error (SSH unreachable, Docker failure, IO error) | Possibly — transient infra issue |

CI pipelines can use these codes to differentiate non-retryable developer mistakes (exit 1) from potentially transient infrastructure failures (exit 2) and alert or retry accordingly.

## Environment Variables

| Variable | Command | Description |
|----------|---------|-------------|
| `NO_COLOR` | all | Set to any non-empty value to disable colored output (per [no-color.org](https://no-color.org/)) |
| `SSH_KEY` | `setup-ssh` | SSH private key content |
| `SSH_AUTH_SOCK` | all | SSH agent socket path |
| `GIT_CRYPT_KEY` | `unlock-secrets` | Base64-encoded git-crypt key |
| `GITEA_URL` | `deploy node --ci`, `deploy project --ci` | Gitea server URL |
| `GITEA_OWNER` | `deploy node --ci`, `deploy project --ci` | Repository owner |
| `GITEA_REPO` | `deploy node --ci`, `deploy project --ci` | Repository name |
| `GITEA_TOKEN` | `deploy node --ci`, `deploy project --ci` | Gitea API token |
| `CI_BUILD_NUMBER` | `deploy` | Snapshot build ID (highest priority) |
| `GITHUB_RUN_NUMBER` | `deploy` | Snapshot build ID (second priority) |
| `CI_PIPELINE_ID` | `deploy` | Snapshot build ID (third priority) |
| `BUILD_NUMBER` | `deploy` | Snapshot build ID (fourth priority) |
| `DEPLOY_PREV_SHA` | `deploy` | SHA of the last successfully deployed commit. Used to compute the diff window (which projects changed since last deploy). Must be a 40-character hex SHA-1. When unset, falls back to `HEAD~1` with a warning — set this in CI to ensure correct skip-unchanged behaviour. In `release.yaml`, this is resolved automatically from the Gitea API before each deploy. |
| `CURRENT_SHA` | `deploy node --ci`, `deploy project --ci` | The git SHA of the commit being deployed. When set, enables Gitea commit-status state tracking in `--ci` mode. When unset with `--ci`, a warning is printed and state tracking is disabled for the run. |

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

# CI mode with Gitea integration
docker run --rm \
  -v $PWD:/workspace \
  -e SSH_KEY="$SSH_KEY" \
  -e GITEA_URL="$GITEA_URL" \
  -e GITEA_OWNER="$GITEA_OWNER" \
  -e GITEA_REPO="$GITEA_REPO" \
  -e GITEA_TOKEN="$GITEA_TOKEN" \
  homelab-deployer:latest \
  homelab-deploy deploy node myserver --ci
```

## Deployment Flow

When running `deploy project`, the following steps execute:

1. **Validate** - Check docker-compose.yml syntax locally
2. **Pre-healthcheck** - Establish baseline (if configured)
3. **Prepare storage** - Create ZFS datasets / Btrfs subvolumes / directories
4. **Snapshot** - Create pre-deploy filesystem snapshot (if healthy and supported)
5. **Capture digests** - Store current image digests for rollback
6. **Prepare directory** - Create deployment path with ownership
7. **Merge environment** - Combine env files into `.env`
8. **Sync files** - rsync project files to target
9. **Write .env** - Write merged environment file (mode 0600)
10. **Deploy** - Run `docker compose up -d` (with optional `pull`; skipped if `sync_only`)
11. **Post-healthcheck** - Verify health, rollback if failed
12. **Legacy health checks** - Run `ci/tests/{node}-{project}.sh` if present
13. **Cleanup** - Remove old snapshots

Each step logs progress. Deployment stops on first error.
