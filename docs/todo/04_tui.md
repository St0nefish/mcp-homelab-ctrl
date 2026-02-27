# Phase 4 — TUI

## Goal

Replace the tmux 2-pane + monitor hack with a proper ratatui TUI. Real-time per-project
status, scrollable logs, keyboard navigation.

## Context: What the tmux approach looks like today

```
┌─────────────────────────┬─────────────────────────┐
│ Worker 1                │ Worker 2                │
│ (raw docker output)     │ (raw docker output)     │
│                         │                         │
│                         │                         │
├─────────────────────────┴─────────────────────────┤
│ Monitor: 3/8 complete, 2 in progress, 3 queued    │
└───────────────────────────────────────────────────┘
```

Problems: fixed 2 workers, no per-project view, can't scroll, can't review completed
project output, no error highlighting, session cleanup is fragile.

## Target TUI Layout

```
┌─ dcc pull ── 5/8 projects ── 12.3s ──────────────┐
│                                                    │
│  Project            Status      Duration  Details  │
│  ─────────────────────────────────────────────────│
│  ollama             ✓ Done      3.2s      2 pulled │
│  open-webui         ✓ Done      5.1s      1 pulled │
│  comfyui            ⟳ Running   8.4s      pulling  │
│▸ stable-diffusion   ⟳ Running   6.1s      pulling  │
│  whisper            ◌ Queued    -         -        │
│  home-assistant     ◌ Queued    -         -        │
│  grafana            ◌ Queued    -         -        │
│  prometheus         ◌ Queued    -         -        │
│                                                    │
├────────────────────────────────────────────────────┤
│ ▸ stable-diffusion                                 │
│   Pulling sd-webui ... 45%                         │
│   [===========================                  ]  │
│   Pulling model-loader ... done                    │
│   Layer abc123: Downloading  234MB/512MB           │
│                                                    │
│                                                    │
└─ j/k: navigate │ Enter: focus │ q: quit ──────────┘
```

Two panels:
- **Top: Project table** — all projects with status indicators
- **Bottom: Log viewer** — output from the selected/focused project

## Additional Dependencies

```toml
ratatui = "0.29"
crossterm = "0.28"
```

## Task 1: App State

```rust
// src/tui/mod.rs
use tokio::sync::mpsc;

pub enum AppMode {
    Running,    // Operations in progress
    Complete,   // All done, viewing results
}

pub struct App {
    pub mode: AppMode,
    pub projects: Vec<ProjectState>,
    pub selected_index: usize,
    pub log_scroll: usize,
    pub command_label: String,
    pub start_time: std::time::Instant,
    pub event_rx: mpsc::Receiver<RunEvent>,
}

pub struct ProjectState {
    pub key: String,
    pub status: ProjectStatus,
    pub output_lines: Vec<OutputLine>,
    pub duration: Option<std::time::Duration>,
    pub containers_affected: usize,
}

pub enum ProjectStatus {
    Queued,
    Running,
    Success,
    Failed { exit_code: i32 },
}

pub struct OutputLine {
    pub text: String,
    pub is_stderr: bool,
    pub timestamp: std::time::Instant,
}
```

## Task 2: Event Loop

```rust
// src/tui/event.rs
use crossterm::event::{self, Event, KeyCode, KeyEvent};
use std::time::Duration;

pub enum AppEvent {
    Key(KeyEvent),
    Tick,
    Docker(RunEvent),
}

pub async fn next_event(
    docker_rx: &mut mpsc::Receiver<RunEvent>,
) -> AppEvent {
    // Poll for keyboard input (non-blocking)
    // Check for docker events
    // Tick every 100ms for UI refresh (duration counters, spinners)
    tokio::select! {
        Some(docker_event) = docker_rx.recv() => AppEvent::Docker(docker_event),
        _ = tokio::time::sleep(Duration::from_millis(100)) => {
            if event::poll(Duration::ZERO).unwrap_or(false) {
                if let Ok(Event::Key(key)) = event::read() {
                    return AppEvent::Key(key);
                }
            }
            AppEvent::Tick
        }
    }
}
```

## Task 3: Key Bindings

| Key | Action |
|---|---|
| `j` / `↓` | Move selection down in project list |
| `k` / `↑` | Move selection up in project list |
| `Enter` | Toggle focus between project table and log viewer |
| `g` / `Home` | Jump to first project |
| `G` / `End` | Jump to last project |
| `Tab` | Jump to next running/queued project |
| `q` / `Ctrl-C` | Quit (confirm if still running) |
| `J` / `Shift-↓` | Scroll log down (when log focused) |
| `K` / `Shift-↑` | Scroll log up (when log focused) |

## Task 4: UI Rendering

```rust
// src/tui/ui.rs
use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Cell, Row, Table, Paragraph, Scrollbar},
    Frame,
};

pub fn draw(frame: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(5),          // Project table (grows)
            Constraint::Percentage(40),  // Log viewer (fixed ratio)
        ])
        .split(frame.area());

    draw_project_table(frame, app, chunks[0]);
    draw_log_viewer(frame, app, chunks[1]);
}

fn draw_project_table(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    // Header with command name, progress count, elapsed time
    // Table rows with status icon, project name, duration, details
    // Highlight selected row
    // Status icons: ✓ (green), ✗ (red), ⟳ (yellow, animated), ◌ (dim)
}

fn draw_log_viewer(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    // Show output from selected project
    // Stderr lines in red/yellow
    // Scrollable with scrollbar widget
    // Auto-scroll to bottom for running projects
    // Title shows project name
}
```

## Task 5: Integration with Runner

The runner (Phase 3) sends `RunEvent`s through an mpsc channel. The TUI event loop
receives these and updates `App` state:

```rust
fn handle_docker_event(app: &mut App, event: RunEvent) {
    match event {
        RunEvent::Started { project_key } => {
            if let Some(proj) = app.find_project_mut(&project_key) {
                proj.status = ProjectStatus::Running;
            }
        }
        RunEvent::Output { project_key, line, is_stderr } => {
            if let Some(proj) = app.find_project_mut(&project_key) {
                proj.output_lines.push(OutputLine {
                    text: line,
                    is_stderr,
                    timestamp: std::time::Instant::now(),
                });
            }
        }
        RunEvent::Completed { result } => {
            if let Some(proj) = app.find_project_mut(&result.project_key) {
                proj.status = if result.success {
                    ProjectStatus::Success
                } else {
                    ProjectStatus::Failed { exit_code: result.exit_code }
                };
                proj.duration = Some(result.duration);
                proj.containers_affected = result.containers_affected;
            }
        }
    }
}
```

## Task 6: Fallback Mode

When stdout is not a TTY (piped output, CI, `--sequential` flag), skip the TUI entirely
and use the sequential text output from Phase 3. Detect with:

```rust
use std::io::IsTerminal;

if !std::io::stdout().is_terminal() || filter.sequential {
    return run_sequential(projects, cmd, filter.quiet).await;
}
```

## Estimated Scope

- 4 source files in `src/tui/` (~500-600 lines)
- Requires Phase 3 (execution engine) to be complete
- The TUI event loop and rendering are the most complex part of the entire project
- Consider splitting: Task 1-3 (skeleton + keybinds) and Task 4-6 (rendering + integration)
  as separate context windows if needed
