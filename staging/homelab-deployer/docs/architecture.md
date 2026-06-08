# Architecture

Technical deep-dive into the homelab-deployer codebase design and patterns.

## Overview

Homelab-deployer is a Rust CLI tool for deploying Docker Compose stacks to remote servers via SSH. Key design principles:

- **No remote scripts**: All operations via direct SSH commands
- **Type safety**: Rust's type system with serde for config validation
- **Storage abstraction**: Unified trait for ZFS, Btrfs, and directories
- **Error handling**: `thiserror`-based error hierarchy

## Module Structure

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
│   ├── mod.rs                  # Healthcheck trait + factory
│   ├── docker_hc.rs            # Docker HEALTHCHECK polling
│   ├── sidecar_hc.rs           # Sidecar container check
│   ├── command_host_hc.rs      # Remote SSH command check
│   └── command_container_hc.rs # docker compose exec check
├── env_merger.rs       # Environment variable merging
├── validation.rs       # Docker Compose validation
├── git.rs              # Git operations
├── gitea.rs            # Gitea API client
├── error.rs            # Error types (thiserror)
├── output.rs           # Colored console output
└── test_utils.rs       # Test helpers (MockCommandRunner, mock_ssh_client)
```

## Core Patterns

### RunConfig Pattern

`RunConfig` is the single source of truth for deployment configuration. Created once by CLI and passed to deployer structs.

Benefits:

- Avoids parameter explosion in constructors
- Single place to modify configuration behavior
- Supports `with_project()` for per-project copies

### Storage Backend Trait

Unified trait for different storage backends:

Implementations:

- `ZfsManager` - ZFS datasets with snapshots
- `BtrfsManager` - Btrfs subvolumes with snapshots
- `DirectoryStorageManager` - Plain directories (no snapshots, git fallback)

### Healthcheck System

Factory pattern with trait objects:

Types:

- `docker` - Polls each container's native Docker `HEALTHCHECK` status over SSH (primary/recommended)
- `sidecar` - Runs a throwaway `docker run --rm` container on the docker host to probe the app
- `command-host` - Runs a command on the docker host over SSH (port checks, marker files, etc.)
- `command-container` - Runs `docker compose exec -T <service> sh -c '...'` inside a running container

## Deployment Flow

### Single Project (`Deployer`)

Sequential execution in `deployment.rs`:

1. **Validate** - Local docker-compose syntax check
2. **Pre-healthcheck** - Establish baseline (if configured)
3. **Storage prepare** - Create ZFS datasets/Btrfs subvolumes
4. **Snapshot** - Capture pre-deploy state (if healthy)
5. **Capture digests** - Store current image digests for rollback
6. **Prepare directory** - Create deployment path
7. **Merge environment** - Combine env files (global -> node -> project)
8. **Sync files** - rsync with explicit permissions
9. **Write .env** - Single combined environment file
10. **Docker deploy** - `docker compose up -d` with optional pull
11. **Post-healthcheck** - Verify health or trigger rollback
12. **Legacy health checks** - Run `ci/tests/{node}-{project}.sh` if present
13. **Snapshot cleanup** - Remove old snapshots

### Node-Level (`NodeDeployer`)

Multi-project orchestration in `node_deployment.rs`:

1. **Project discovery** - Find all `docker-compose.yml` files
2. **Priority sorting** - Sort by `priority` field (lower first)
3. **State tracking** (with `--ci`):
   - Check if files changed via `git diff`
   - Skip unchanged projects
   - Probe baseline health for existing deployments
4. **Sequential deploy** - Deploy in order, stop on failure
5. **Status aggregation** - Write per-project Gitea statuses

## SSH Execution Model

`ssh.rs` - Direct SSH commands, no remote scripts.

**Features:**

- **Connection multiplexing**: ControlMaster sockets persist 60s
- **Security**: All inputs quoted with `shlex`
- **Operations**:
  - `run_remote(command)` - Execute arbitrary command
  - `rsync(source, dest, exclude, dir_mode, file_mode, owner, group)` - Sync files
  - `prepare_directory(path, owner, group)` - Create/validate directory
  - `write_remote_file(content, path, mode)` - Write file via pipe
  - `apply_ownership(path, owner, group, recursive)` - Set file/directory ownership
  - `apply_file_permissions(base_path, file_configs)` - Apply per-file permission overrides

**Design decisions:**

- rsync uses `--checksum` (content comparison, not mtime)
- Ownership applied only to synced files (not pre-existing data)
- Directory preparation doesn't modify existing directories

## Environment Variable System

`env_merger.rs` - 4-level hierarchy:

1. `global.env` - Global variables
2. `nodes/{node}/node.env` - Node-specific
3. `PROJECT_BASE_PATH` - Auto-injected from deploy.json `path`
4. `nodes/{node}/{project}/project.env` - Project-specific

All files can be git-crypt encrypted.

## Design Decisions

### No remote scripts

All operations via direct SSH commands for:

- Auditability (every command logged)
- Simplicity (no script management)
- Security (no remote code execution)

### Per-file rsync

Only synced files get ownership changes:

- Pre-existing data untouched
- Prevents breaking running containers
- Explicit control over file permissions

### Snapshot-based rollback with git fallback

Prefer filesystem snapshots (fast, atomic):

- ZFS: `zfs rollback -r`
- Btrfs: Atomic snapshot replacement

Fall back to git for directories:

- Restore files from previous successful commit
- Requires Gitea integration

### Priority-based ordering

Projects deploy in configured order:

- `priority: 0` - Infrastructure (databases, etc.)
- `priority: 1` - Applications (default)
- Alphabetical within same priority

### State tracking via git

With `--ci` flag:

- Skip unchanged projects (via `git diff`)
- Import existing deployments by probing health
- Propagate status forward to new commits
