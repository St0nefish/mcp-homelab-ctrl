# Phase 3 — Execution Engine

## Goal

Execute Docker Compose commands across multiple projects, both sequentially and in
parallel. Capture structured output per project. This is the core of what dctl does —
replacing the tmux worker/monitor approach with tokio tasks.

## Context: Current dctl Behavior

`dctl pull` (and other commands) works like this:
1. Filter projects based on --include/--exclude
2. If tmux is available and not --no-parallel: create tmux session with 2 worker panes
3. Workers pop from a queue file (atomic via `mkdir` lock), run `docker compose <cmd>`
4. Monitor pane polls completion count and shows progress
5. On finish, aggregate stats and print summary

Problems with tmux approach:
- Fixed 2 workers regardless of project count
- No way to view individual project logs after completion
- Queue management via temp files is fragile
- PTY color preservation requires `script` command wrapper
- Monitor can't show per-project status, just aggregate count

## Task 1: Docker Compose Command Abstraction

```rust
// src/docker.rs
use std::path::Path;
use std::process::Stdio;
use tokio::process::Command;

pub enum ComposeCmd {
    Pull,
    Up,        // up -d
    Rebuild,   // up -d --build
    Stop,
    Down,
    Restart,
    Rm,        // rm -f
    Rmi,       // down --rmi local
}

impl ComposeCmd {
    pub fn args(&self) -> Vec<&str> {
        match self {
            ComposeCmd::Pull => vec!["pull"],
            ComposeCmd::Up => vec!["up", "-d"],
            ComposeCmd::Rebuild => vec!["up", "-d", "--build"],
            ComposeCmd::Stop => vec!["stop"],
            ComposeCmd::Down => vec!["down"],
            ComposeCmd::Restart => vec!["restart"],
            ComposeCmd::Rm => vec!["rm", "-f"],
            ComposeCmd::Rmi => vec!["down", "--rmi", "local"],
        }
    }
}

pub struct ComposeResult {
    pub project_key: String,
    pub success: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration: std::time::Duration,
    pub containers_affected: usize,
}

pub async fn run_compose(
    project_key: &str,
    compose_file: &Path,
    cmd: &ComposeCmd,
) -> anyhow::Result<ComposeResult> {
    let start = std::time::Instant::now();
    let dir = compose_file.parent().unwrap();

    let output = Command::new("docker")
        .args(["compose", "-f", compose_file.file_name().unwrap().to_str().unwrap()])
        .args(cmd.args())
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let containers = parse_affected_containers(&stdout, &stderr, cmd);

    Ok(ComposeResult {
        project_key: project_key.to_string(),
        success: output.status.success(),
        exit_code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
        duration: start.elapsed(),
        containers_affected: containers,
    })
}

fn parse_affected_containers(stdout: &str, stderr: &str, cmd: &ComposeCmd) -> usize {
    // Parse docker compose output to count affected containers
    // Patterns vary by command:
    //   pull: count "Pull complete" lines
    //   up:   count "Started" / "Created" lines
    //   stop: count "Stopped" lines
    //   etc.
}
```

## Task 2: Parallel Execution Engine

```rust
// src/runner.rs
use tokio::sync::mpsc;
use std::sync::Arc;

/// Event sent from workers to the coordinator
pub enum RunEvent {
    /// A project started execution
    Started { project_key: String },
    /// Progress output from a project (streamed line-by-line)
    Output { project_key: String, line: String, is_stderr: bool },
    /// A project finished
    Completed { result: ComposeResult },
}

pub struct Runner {
    /// Max concurrent operations
    concurrency: usize,
}

impl Runner {
    pub fn new(concurrency: usize) -> Self {
        Self { concurrency }
    }

    /// Run a command across all projects, streaming events
    pub async fn run(
        &self,
        projects: Vec<(String, PathBuf)>,  // (key, compose_file_path)
        cmd: ComposeCmd,
        event_tx: mpsc::Sender<RunEvent>,
    ) -> Vec<ComposeResult> {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(self.concurrency));
        let mut handles = Vec::new();

        for (key, path) in projects {
            let sem = semaphore.clone();
            let tx = event_tx.clone();
            let cmd_clone = cmd.clone();

            let handle = tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                tx.send(RunEvent::Started { project_key: key.clone() }).await.ok();

                let result = run_compose(&key, &path, &cmd_clone).await
                    .unwrap_or_else(|e| ComposeResult {
                        project_key: key.clone(),
                        success: false,
                        exit_code: -1,
                        stdout: String::new(),
                        stderr: e.to_string(),
                        duration: std::time::Duration::ZERO,
                        containers_affected: 0,
                    });

                tx.send(RunEvent::Completed { result: result.clone() }).await.ok();
                result
            });

            handles.push(handle);
        }

        let mut results = Vec::new();
        for handle in handles {
            if let Ok(result) = handle.await {
                results.push(result);
            }
        }
        results
    }
}
```

**Key improvement over dctl:** Concurrency is configurable (default: number of projects
up to some cap, e.g., 4). dctl was hardcoded to 2.

## Task 3: Streaming Output (for TUI)

For the TUI (Phase 4), we need line-by-line output streaming, not just final results.
Modify `run_compose` to accept an event sender and stream lines:

```rust
pub async fn run_compose_streaming(
    project_key: &str,
    compose_file: &Path,
    cmd: &ComposeCmd,
    tx: mpsc::Sender<RunEvent>,
) -> anyhow::Result<ComposeResult> {
    // Use Command::spawn() instead of .output()
    // Pipe stdout/stderr through BufReader::lines()
    // Send each line as RunEvent::Output
    // Collect all output for the final ComposeResult
}
```

This lets the TUI show real-time per-project output as Docker Compose runs.

## Task 4: Sequential Mode

When `--sequential` is passed (or as fallback for simple output):

```rust
pub async fn run_sequential(
    projects: Vec<(String, PathBuf)>,
    cmd: ComposeCmd,
    quiet: bool,
) -> Vec<ComposeResult> {
    let mut results = Vec::new();
    for (key, path) in &projects {
        if !quiet {
            println!("==> {} ({})", key, cmd.label());
        }
        let result = run_compose(key, path, &cmd).await.unwrap();
        if !quiet {
            if result.success {
                println!("    ✓ {} containers affected ({:.1}s)",
                    result.containers_affected, result.duration.as_secs_f64());
            } else {
                eprintln!("    ✗ failed (exit {})", result.exit_code);
                if !result.stderr.is_empty() {
                    eprintln!("{}", result.stderr);
                }
            }
        }
        results.push(result);
    }
    results
}
```

## Task 5: Summary Statistics

```rust
pub fn print_summary(results: &[ComposeResult], cmd: &ComposeCmd) {
    let succeeded = results.iter().filter(|r| r.success).count();
    let failed = results.iter().filter(|r| !r.success).count();
    let total_containers: usize = results.iter().map(|r| r.containers_affected).sum();
    let total_duration = results.iter().map(|r| r.duration).max().unwrap_or_default();

    println!("\n─── Summary ───");
    println!("{}: {}/{} projects succeeded",
        cmd.label(), succeeded, results.len());
    if failed > 0 {
        println!("Failed:");
        for r in results.iter().filter(|r| !r.success) {
            println!("  ✗ {} (exit {})", r.project_key, r.exit_code);
        }
    }
    println!("Containers affected: {}", total_containers);
    println!("Total time: {:.1}s", total_duration.as_secs_f64());
}
```

## Task 6: Dry-Run Mode

When `--dry-run` is passed, list what would happen without executing:

```rust
if filter.dry_run {
    println!("Would run '{}' on {} projects:", cmd.label(), projects.len());
    for (key, path) in &projects {
        println!("  {} ({})", key, path.display());
    }
    return Ok(());
}
```

## Estimated Scope

- 2-3 source files (~400-500 lines)
- Integration tests need Docker available (use `#[ignore]` for CI)
- Core logic (runner, events) is unit-testable without Docker
- Should be completable in one agent context window
