# Architecture

Technical deep-dive into the homelab-deployer codebase design and patterns.

## Overview

Homelab-deployer is a Python CLI tool for deploying Docker Compose stacks to remote servers via SSH. Key design principles:

- **No remote scripts**: All operations via direct SSH commands
- **Type safety**: 100% type hints with mypy strict mode
- **Storage abstraction**: Unified interface for ZFS, Btrfs, and directories
- **Configuration validation**: Pydantic models with frozen dataclasses

## Module Structure

```
deployer/
├── cli.py              # Click-based CLI interface
├── config.py           # Pydantic configuration models
├── run_config.py       # Runtime configuration hub
├── deployment.py       # Single project deployment
├── node_deployment.py  # Multi-project orchestration
├── ssh.py              # SSH operations with multiplexing
├── docker.py           # Docker Compose operations
├── zfs.py              # ZFS dataset/snapshot management
├── btrfs.py            # Btrfs subvolume/snapshot management
├── storage.py          # Storage abstraction layer
├── storage_directory.py # Plain directory support
├── healthcheck.py      # Healthcheck implementations
├── env_merger.py       # Environment variable merging
├── validation.py       # Docker Compose validation
├── git.py              # Git operations
├── gitea.py            # Gitea API client
├── exceptions.py       # Exception hierarchy
└── output.py           # Rich console output
```

## Core Patterns

### RunConfig Pattern

`RunConfig` is the single source of truth for deployment configuration. Created once by CLI and passed to deployer classes.

```python
# deployer/run_config.py
class RunConfig:
    node_config: NodeConfig
    project_config: ProjectConfig | None
    ssh_settings: SSHSettings
    deployment_flags: DeploymentFlags
    gitea_client: GiteaClient | None  # Lazy-initialized
```

Benefits:
- Avoids parameter explosion in constructors
- Single place to modify configuration behavior
- Supports `with_project()` for per-project copies

### Storage Backend Abstraction

Unified interface for different storage backends:

```python
# deployer/storage.py
class StorageManager(ABC):
    @abstractmethod
    def prepare(self) -> None: ...

    @abstractmethod
    def snapshot(self, prefix: str, git_sha: str) -> str | None: ...

    @abstractmethod
    def rollback(self, snapshot_id: str) -> None: ...

    @abstractmethod
    def cleanup(self, prefix: str, keep: int) -> None: ...

    @property
    @abstractmethod
    def supports_snapshots(self) -> bool: ...
```

Implementations:
- `ZFSManager` - ZFS datasets with snapshots
- `BtrfsManager` - Btrfs subvolumes with snapshots
- `DirectoryStorageManager` - Plain directories (no snapshots, git fallback)

### Healthcheck Plugin System

Discriminated union pattern with factory function:

```python
# deployer/healthcheck.py
class BaseHealthcheck(ABC):
    @abstractmethod
    def run(self, timeout: int) -> HealthcheckResult: ...

def create_healthcheck(config: HealthcheckConfig) -> BaseHealthcheck:
    match config.type:
        case "docker": return DockerHealthcheckRunner(...)
        case "container": return ContainerHealthcheckRunner(...)
        case "command": return CommandHealthcheckRunner(...)
        case "command-ssh": return CommandSSHHealthcheckRunner(...)
```

Types:
- `docker` - Uses container's built-in HEALTHCHECK
- `container` - Spins up sidecar container
- `command` - Local command from CI
- `command-ssh` - Remote command via SSH

## Deployment Flow

### Single Project (`Deployer`)

Sequential execution in `deployer/deployment.py`:

1. **Validate** - Local docker-compose syntax check
2. **Pre-healthcheck** - Establish baseline (if configured)
3. **Storage prepare** - Create ZFS datasets/Btrfs subvolumes
4. **Snapshot** - Capture pre-deploy state (if healthy)
5. **Capture digests** - Store current image digests for rollback
6. **Prepare directory** - Create deployment path
7. **Merge environment** - Combine env files (global → node → project)
8. **Sync files** - rsync with explicit permissions
9. **Write .env** - Single combined environment file
10. **Docker deploy** - `docker compose up -d` with optional pull
11. **Post-healthcheck** - Verify health or trigger rollback
12. **Snapshot cleanup** - Remove old snapshots

### Node-Level (`NodeDeployer`)

Multi-project orchestration in `deployer/node_deployment.py`:

1. **Project discovery** - Find all `docker-compose.yml` files
2. **Priority sorting** - Sort by `priority` field (lower first)
3. **State tracking** (with `--ci`):
   - Check if files changed via `git diff`
   - Skip unchanged projects
   - Probe baseline health for existing deployments
4. **Sequential deploy** - Deploy in order, stop on failure
5. **Status aggregation** - Write per-project Gitea statuses

## SSH Execution Model

`deployer/ssh.py` - Direct SSH commands, no remote scripts.

**Features:**
- **Connection multiplexing**: ControlMaster sockets persist 60s
- **Security**: All inputs quoted with `shlex.quote()`
- **Operations**:
  - `run_remote(command)` - Execute arbitrary command
  - `rsync(source, dest, owner, group)` - Sync files
  - `prepare_directory(path, owner, group)` - Create/validate directory
  - `write_remote_file(content, path, mode)` - Write file via pipe

**Design decisions:**
- rsync uses `--checksum` (content comparison, not mtime)
- Ownership applied only to synced files (not pre-existing data)
- Directory preparation doesn't modify existing directories

## Configuration Models

Pydantic models in `deployer/config.py`:

```python
class NodeConfig(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True)
    enabled: bool = True
    host: str
    user: str
    port: int = 22

class ProjectConfig(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True)
    enabled: bool = True
    sync_only: bool = False
    pull: bool = True
    path: str
    priority: int = Field(default=1, ge=0)
    services: list[str] = []
    zfs: ZFSConfig | None = None
    btrfs: BtrfsConfig | None = None
    directories: DirectoriesConfig | None = None
    files: list[FilePermissionConfig] = []
    healthcheck: HealthcheckConfig | None = None
```

**Validation:**
- Strict mode: No implicit type coercion
- Frozen: Immutable after creation
- Ownership derived from first storage config

## Environment Variable System

`deployer/env_merger.py` - 3-tier hierarchy:

1. `global.env` - Global variables
2. `nodes/{node}/node.env` - Node-specific
3. `PROJECT_BASE_PATH` - Auto-injected from deploy.json `path`
4. `nodes/{node}/{project}/project.env` - Project-specific

All files can be git-crypt encrypted.

## Error Handling

`deployer/exceptions.py`:

```
DeployerError (base)
├── SSHError
│   ├── SSHConnectionError
│   └── SSHCommandError
├── DockerError
├── ZFSError
├── BtrfsError
├── ConfigError
├── ValidationError
└── DeploymentError
```

## Class Relationships

```
RunConfig (configuration hub)
├── NodeConfig
├── ProjectConfig
├── GiteaClient (lazy)
└── SSHClient

Deployer (single project)
├── SSHClient
├── StorageManager (polymorphic)
├── ComposeValidator
├── EnvMerger
├── DockerComposeClient
└── HealthcheckRunner (polymorphic)

NodeDeployer (multi-project)
├── Creates RunConfig copies
├── Creates Deployer per project
└── Aggregates results
```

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

### Discriminated union healthchecks

Type-safe configuration via Pydantic discriminators:
- Extensible without if/elif chains
- Each type has its own config schema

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
