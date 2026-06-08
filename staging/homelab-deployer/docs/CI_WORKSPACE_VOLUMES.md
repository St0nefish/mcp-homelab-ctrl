# CI Workspace Volumes

## Overview

CI jobs use persistent Docker named volumes for workspace storage. This enables:
- **Incremental checkouts**: `git fetch` instead of full clone
- **No copy step**: Volume is shared directly between job and test containers
- **Project isolation**: Each project gets its own named volume

## Volume Naming Convention

Volumes follow the pattern: `ci-workspace-<project-name>`

Examples:
- `ci-workspace-homelab-deployer`
- `ci-workspace-my-other-project`

The runner config whitelists `ci-workspace-*`, so new projects work automatically
without requiring runner reconfiguration.

## How It Works

### CI Flow

```
┌─────────────────────────────────────────────────────────────┐
│  Job Container (catthehacker/ubuntu:act-latest)             │
│  - Volume: ci-workspace-<project>:/workspace                │
│  - actions/checkout writes to /workspace                    │
│  - Incremental: git fetch + reset (not full clone)          │
└─────────────────────────────────────────────────────────────┘
                           │
                           │ same volume
                           ▼
┌─────────────────────────────────────────────────────────────┐
│  Test Containers (deployer, ci-test, etc.)                  │
│  - Mount same volume read-only or read-write                │
│  - No copy step needed                                      │
└─────────────────────────────────────────────────────────────┘
```

### Local Development Flow

```
┌─────────────────────────────────────────────────────────────┐
│  Host Filesystem                                            │
│  - /path/to/project                                         │
└─────────────────────────────────────────────────────────────┘
                           │
                           │ bind mount
                           ▼
┌─────────────────────────────────────────────────────────────┐
│  Test Containers (deployer, ci-test, etc.)                  │
│  - Mount project directory directly                         │
│  - Changes immediately visible                              │
└─────────────────────────────────────────────────────────────┘
```

## Implementing in a New Project

### 1. Runner Configuration (one-time setup)

The runner config at `/mnt/fast/docker/data/gitea/runner/config.yaml` already
whitelists `ci-workspace-*`:

```yaml
container:
  valid_volumes:
    - ci-workspace-*
```

No changes needed for new projects.

### 2. Workflow file (`.gitea/workflows/build.yaml`)

Add volume mount to job containers:

```yaml
jobs:
  build:
    runs-on: ubuntu-latest
    container:
      image: catthehacker/ubuntu:act-latest
      volumes:
        - ci-workspace-<project-name>:/workspace
    steps:
      - uses: actions/checkout@v4
      # ... rest of job
```

### 3. Test containers (if applicable)

If your CI spawns additional containers that need repo access:

```yaml
# docker-compose.test.yml
services:
  test-runner:
    volumes:
      - ci-workspace-<project-name>:/workspace:ro

volumes:
  ci-workspace-<project-name>:
    external: true
```

### 4. Local development override

For local dev, use bind mounts instead:

```yaml
# docker-compose.test.local.yml
services:
  test-runner:
    volumes:
      - ${PROJECT_ROOT:-.}:/workspace:ro

# Override external volume declaration
volumes:
  ci-workspace-<project-name>:
    external: false
```

Then run with both files:
```bash
export PROJECT_ROOT=/path/to/project
docker compose -f docker-compose.test.yml -f docker-compose.test.local.yml up
```

## First Run Bootstrap

On first CI run, the volume is created automatically by Docker when the
checkout step runs. No manual setup required.

## Cleanup

To remove a project's volume (e.g., after deleting the project):
```bash
docker volume rm ci-workspace-<project-name>
```

To list all CI workspace volumes:
```bash
docker volume ls | grep ci-workspace-
```

## Troubleshooting

### "volume not found" error in CI

The volume should be created automatically by the job container. If you see this
error, check that:
1. The workflow has `volumes:` configured in the container section
2. The volume name matches exactly between workflow and docker-compose files

### Permission issues in containers

The volume is populated by the job container running as root. If your test
containers run as a different user, you may need to adjust permissions or run
containers as root.

### Stale data in volume

The volume persists between runs. If you need a clean slate:
```bash
docker volume rm ci-workspace-<project-name>
```
The next CI run will recreate it.
