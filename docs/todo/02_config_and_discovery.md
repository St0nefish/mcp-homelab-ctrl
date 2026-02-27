# Phase 2 — Config & Discovery

## Goal

Implement compose file discovery, config file management, and project listing.
This phase produces a usable `dcc config init`, `dcc config show`, and `dcc list`.

## Context: Current dctl Behavior

`dctl config init` walks the base path looking for `docker-compose.yml`, `.yaml`, and
`compose.yml` files. It skips `.git/`, `repositories/`, hidden directories, and
`archive/` directories. Each discovered compose file becomes a project keyed by its
relative path with `/` replaced by `-`.

`dctl config update` rescans and adds new projects while preserving existing `exclude`
flags.

## Task 1: Config Model

```rust
// src/config.rs
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize)]
pub struct Config {
    pub base_path: PathBuf,
    pub last_scan: String,  // ISO 8601
    pub version: String,
    pub projects: BTreeMap<String, Project>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Project {
    pub path: String,           // Relative path from base_path
    pub compose_name: String,   // e.g., "docker-compose.yml"
    #[serde(default)]
    pub exclude: bool,
}

impl Config {
    pub fn config_path(base_path: &PathBuf) -> PathBuf {
        base_path.join(".dcc-config.json")
    }

    pub fn load(path: &PathBuf) -> anyhow::Result<Self> { /* ... */ }
    pub fn save(&self) -> anyhow::Result<()> { /* ... */ }

    /// Get non-excluded projects, optionally filtered
    pub fn active_projects(
        &self,
        include: &[String],
        exclude: &[String],
    ) -> Vec<(&String, &Project)> { /* ... */ }
}
```

## Task 2: Compose File Discovery

```rust
// src/discovery.rs
use std::path::{Path, PathBuf};
use std::fs;

const COMPOSE_FILENAMES: &[&str] = &[
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

const IGNORE_DIRS: &[&str] = &[".git", "repositories", "archive"];

pub fn discover_compose_files(base_path: &Path) -> anyhow::Result<Vec<DiscoveredProject>> {
    let mut projects = Vec::new();
    walk_directory(base_path, base_path, &mut projects)?;
    projects.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(projects)
}

pub struct DiscoveredProject {
    pub key: String,            // e.g., "ai-ollama"
    pub relative_path: String,  // e.g., "ai/ollama"
    pub compose_file: String,   // e.g., "docker-compose.yml"
}

fn walk_directory(
    base: &Path,
    current: &Path,
    projects: &mut Vec<DiscoveredProject>,
) -> anyhow::Result<()> {
    // Skip ignored directories
    // Skip hidden directories (starting with .)
    // Check for compose files in current directory
    // Recurse into subdirectories
    // Key = relative path with '/' replaced by '-'
}
```

**Design decision:** Use `walkdir` crate or manual `fs::read_dir` recursion?
Manual recursion is fine here — the directory trees are shallow (2-3 levels typically)
and we need custom skip logic.

## Task 3: Glob-Based Project Filtering

```rust
// In config.rs or a separate filter.rs
use glob::Pattern;

pub fn filter_projects<'a>(
    projects: &'a BTreeMap<String, Project>,
    include_patterns: &[String],
    exclude_patterns: &[String],
) -> Vec<(&'a String, &'a Project)> {
    let base: Vec<_> = if include_patterns.is_empty() {
        // Default: all non-excluded projects
        projects.iter().filter(|(_, p)| !p.exclude).collect()
    } else {
        // --include overrides exclude flags, uses all projects as base
        projects.iter()
            .filter(|(key, _)| {
                include_patterns.iter().any(|pat| {
                    Pattern::new(pat).map(|p| p.matches(key)).unwrap_or(false)
                })
            })
            .collect()
    };

    // Apply --exclude patterns
    base.into_iter()
        .filter(|(key, _)| {
            !exclude_patterns.iter().any(|pat| {
                Pattern::new(pat).map(|p| p.matches(key)).unwrap_or(false)
            })
        })
        .collect()
}
```

Add `glob = "0.3"` to Cargo.toml.

## Task 4: Config Commands

### `dcc config init`
1. Resolve base path (CLI arg → `$DOCKER_DATA_PATH` env → current dir)
2. Discover compose files
3. Build config with all projects, `exclude: false`
4. Write `.dcc-config.json`
5. Print summary: "Found N compose projects in /path"

### `dcc config update`
1. Load existing config
2. Discover compose files
3. Add new projects (preserve existing exclude flags)
4. Remove projects whose compose files no longer exist
5. Update `last_scan` timestamp
6. Save and print diff: "Added N, removed M projects"

### `dcc config show`
1. Load config
2. Pretty-print JSON (or formatted table)

### `dcc list`
1. Load config
2. Apply filter flags
3. Print table: project name, path, compose file, excluded status

## Task 5: Legacy Config Support

Read `.dctl-config.json` if `.dcc-config.json` doesn't exist:

```rust
pub fn find_config(base_path: &Path) -> Option<PathBuf> {
    let dcc = base_path.join(".dcc-config.json");
    if dcc.exists() { return Some(dcc); }

    let dctl = base_path.join(".dctl-config.json");
    if dctl.exists() { return Some(dctl); }

    None
}
```

The JSON structure is identical — just different filename. On first `dcc config update`,
save as `.dcc-config.json`.

## Additional Dependencies

```toml
glob = "0.3"
chrono = "0.4"   # For ISO 8601 timestamps
```

## Estimated Scope

- 3 source files (~300-400 lines total)
- Testable with mock directory structures
- No Docker interaction needed (just filesystem walks)
- Should be completable in one agent context window
