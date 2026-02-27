# Phase 5 — Image Update Checker

## Goal

Implement `dcc check` — compare running containers' image digests against local images
and optionally against remote registry digests. This detects stale containers that need
rebuilding and available upstream updates.

## Context: Current dctl Behavior

`dctl check` does:
1. For each non-excluded project, get running containers
2. For each container, compare:
   - Container's image digest (what it was created with)
   - Local image digest (what `docker images` shows)
   - If they differ → container is stale (needs `up -d` to recreate)
3. Also compares version labels between container and image
4. Output: table showing project, service, container digest, image digest, match status

This is actually the most useful feature of dctl — knowing which containers are running
stale images after a `docker compose pull`.

## Task 1: Container/Image Digest Comparison

```rust
// src/checker.rs
use std::collections::HashMap;

pub struct ContainerCheck {
    pub project_key: String,
    pub service: String,
    pub container_name: String,
    pub container_digest: String,   // Image digest the container was created with
    pub local_digest: String,       // Current local image digest
    pub is_stale: bool,             // container_digest != local_digest
    pub container_version: Option<String>,  // Version label from container
    pub image_version: Option<String>,      // Version label from local image
}

pub async fn check_project(
    project_key: &str,
    compose_file: &std::path::Path,
) -> anyhow::Result<Vec<ContainerCheck>> {
    // 1. docker compose ps --format json → get running containers + their images
    // 2. For each container:
    //    - docker inspect <container> → get .Image (digest it was created with)
    //    - docker inspect <image> → get current local digest
    //    - Compare digests
    //    - Extract version labels (org.opencontainers.image.version, etc.)
}
```

### Docker commands used:

```bash
# Get running containers for a project
docker compose -f <file> ps --format json

# Get container's image digest
docker inspect --format '{{.Image}}' <container_name>

# Get local image digest
docker inspect --format '{{.Id}}' <image_name>

# Get labels
docker inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' <name>
```

## Task 2: Registry Digest Check (stretch goal)

Check if newer images are available upstream without pulling:

```rust
pub struct RegistryCheck {
    pub image: String,
    pub local_digest: String,
    pub remote_digest: Option<String>,
    pub update_available: bool,
}

pub async fn check_registry(image: &str) -> anyhow::Result<RegistryCheck> {
    // Option A: Use `docker manifest inspect` (requires experimental CLI features)
    // Option B: Use Docker Registry HTTP API v2 directly
    // Option C: Use `skopeo inspect` if available
    // Option D: Use bollard crate with registry API
}
```

**Recommendation:** Start with Option A (`docker manifest inspect --verbose <image>`)
as it's simplest. Fall back gracefully if not available.

## Task 3: Output Formatting

### CLI output (`dcc check`):

```
Project              Service          Status    Version
────────────────────────────────────────────────────────
ollama               ollama           ✓ Current  0.3.12
open-webui           open-webui       ✗ Stale    0.4.1 → 0.4.3
comfyui              comfyui          ✓ Current  -
stable-diffusion     sd-webui         ✗ Stale    1.9.3 → 1.9.4
stable-diffusion     model-loader     ✓ Current  -

Summary: 2/5 containers need update (docker compose up -d)
```

### TUI output (integrated into Phase 4):

Add a `Check` mode to the TUI that shows the table above with color coding:
- Green: current
- Yellow: stale (local image updated, container not recreated)
- Red: failed to check

## Task 4: Integration with Commands

`dcc check` is a read-only operation — it doesn't modify anything. It should:
1. Load config, filter projects
2. Run checks in parallel (one tokio task per project)
3. Collect results
4. Display table (or TUI if not `--sequential`)
5. Exit with code 0 if all current, 1 if any stale

This exit code is useful for scripting: `dcc check && echo "All up to date"`.

## Estimated Scope

- 1-2 source files (~200-300 lines)
- Requires Docker to be running for integration tests
- The core logic (digest comparison) is simple; output formatting is the bulk
- Should be completable in one agent context window
