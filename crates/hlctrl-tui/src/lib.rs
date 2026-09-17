//! `hlctrl-tui` — a ratatui TUI for streaming `hlctrl-compose` `RunEvent`s.
//!
//! # Entry Points
//! - [`run_tui`] — run the compose-progress TUI (full-screen) and return a
//!   [`RunOutcome`] when all work is done or the user quits.
//! - [`run_home_tui`] — run the project/action picker home screen and return
//!   the user's selection.
//!
//! # Decoupling guarantees
//! - No `anyhow` / `dirs` / YAML / SSH — pure `std::io::Error` surface.
//! - No desktop notifications — the *caller* reads [`RunOutcome`] and decides.
//! - Terminal lifecycle (raw mode + alternate screen) is owned here via a
//!   [`TerminalGuard`] RAII type; callers don't import `crossterm`.
//! - All engine types come from `hlctrl_compose::{event, model}`; nothing from
//!   a dcc binary module leaks in.

pub mod app;
pub mod event;
pub mod home;
pub mod home_ui;
pub mod ui;
pub mod widgets;

pub use app::{App, AppMode, FocusPane, ProjectState, ProjectStatus, TuiAreas};
pub use home::{HomeAction, HomeApp, HomePanel, HomeSelection};

use crossterm::{
    event::EnableMouseCapture,
    execute,
    terminal::{EnterAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use hlctrl_compose::event::RunEvent;
use ratatui::{Terminal, backend::CrosstermBackend};
use std::io::{self, Stdout};
use tokio::sync::mpsc;

// ──────────────────────────────────────────────────────────────────────────────
// Public value types
// ──────────────────────────────────────────────────────────────────────────────

/// Configuration for the run-TUI layout and timing.
#[derive(Debug, Clone)]
pub struct TuiConfig {
    /// Number of log-pane columns.
    pub columns: usize,
    /// Number of log-pane rows.
    pub rows: usize,
    /// Milliseconds between tick events (governs re-render cadence).
    pub tick_ms: u64,
    /// Percentage of terminal height to give to the log pane area.
    pub summary_height_pct: u16,
    /// Scheduler concurrency cap (global semaphore capacity).
    ///
    /// Used to display "Slot X of N" correctly in the info popup — N is the
    /// max-concurrent value the scheduler uses, not the number of projects.
    /// Set to `0` to fall back to the project count (the old incorrect
    /// behavior), which callers that don't know the cap can use as a safe
    /// default.
    pub concurrency_cap: usize,
}

impl Default for TuiConfig {
    fn default() -> Self {
        Self {
            columns: 2,
            rows: 1,
            tick_ms: 100,
            summary_height_pct: 40,
            concurrency_cap: 0, // 0 = fall back to project count in run_tui
        }
    }
}

/// Summary of what a [`run_tui`] session accomplished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutcome {
    pub succeeded: usize,
    pub failed: usize,
    pub total: usize,
    /// `true` when the user pressed `b` on the completion screen to go back to
    /// the home screen.
    pub back_to_home: bool,
}

// ──────────────────────────────────────────────────────────────────────────────
// RAII terminal guard  (coupling #5)
// ──────────────────────────────────────────────────────────────────────────────

/// RAII guard that enables raw mode + alternate screen on creation and
/// restores the terminal on drop (even on panic).
pub struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn setup() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
        let backend = CrosstermBackend::new(io::stdout());
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        // Best-effort teardown; ignore errors (we're likely already unwinding).
        let _ = disable_raw_mode();
        let _ = execute!(
            io::stdout(),
            crossterm::terminal::LeaveAlternateScreen,
            crossterm::event::DisableMouseCapture,
        );
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Public entry points
// ──────────────────────────────────────────────────────────────────────────────

/// Run the compose-progress TUI.
///
/// Ownership of `event_rx` is taken; the function returns when all projects
/// finish (or the user quits).  The caller is responsible for desktop
/// notifications; inspect [`RunOutcome`] to decide.
pub async fn run_tui(
    project_keys: Vec<String>,
    command_label: String,
    mut event_rx: mpsc::Receiver<RunEvent>,
    cfg: &TuiConfig,
) -> io::Result<RunOutcome> {
    // Use the explicit scheduler concurrency cap when provided; fall back to
    // the project count only if the caller didn't supply it (cap == 0).
    // The project count is always wrong as the "N" in "Slot X of N" because
    // the scheduler semaphore is sized by global_concurrency, not project count.
    let concurrency = if cfg.concurrency_cap > 0 {
        cfg.concurrency_cap
    } else {
        project_keys.len()
    };
    let mut guard = TerminalGuard::setup()?;

    let mut app = App::new(
        project_keys,
        command_label,
        cfg.columns,
        cfg.rows,
        concurrency,
    );

    let mut input_stream = crossterm::event::EventStream::new();

    loop {
        guard.terminal.draw(|f| ui::draw(f, &mut app))?;

        let app_event = event::next_event(&mut event_rx, &mut input_stream, cfg.tick_ms).await;

        match app_event {
            event::AppEvent::Docker(ev) => {
                app.handle_run_event(ev);
            }
            event::AppEvent::Key(key) => {
                if event::handle_key(&mut app, key) {
                    break;
                }
            }
            event::AppEvent::Mouse(mouse) => {
                event::handle_mouse(&mut app, mouse);
            }
            event::AppEvent::Tick => {
                // re-render on next loop iteration
            }
            // Terminal closed (EOF / SIGHUP) or unrecoverable input error.
            // Break cleanly — TerminalGuard::drop() restores raw mode.
            event::AppEvent::Quit => {
                break;
            }
        }

        if app.is_complete() && matches!(app.mode, AppMode::Complete) {
            // Stay in the loop to let the user read the summary, but
            // check for a quit/back-to-home signal in handle_key above.
            // The loop only breaks when handle_key returns true.
        }
    }

    let outcome = RunOutcome {
        succeeded: app.succeeded_count(),
        failed: app.failed_count(),
        total: app.projects.len(),
        back_to_home: app.mode == AppMode::BackToHome,
    };

    Ok(outcome)
}

// ──────────────────────────────────────────────────────────────────────────────
// Home-loop event classification helper (testable, reused by run_home_tui)
// ──────────────────────────────────────────────────────────────────────────────

/// What `run_home_tui`'s event loop should do after receiving a timeout result.
#[derive(Debug, PartialEq)]
pub(crate) enum HomeLoopAction {
    /// Terminal has closed (EOF / SIGHUP) or an unrecoverable IO error occurred.
    /// The loop must return `Ok(None)` to avoid spinning at near-zero latency.
    TerminalClose,
    /// The 100 ms tick fired — just redraw, no input to process.
    Tick,
    /// A key-press event is ready to be dispatched to `handle_home_key`.
    Key(crossterm::event::KeyEvent),
    /// Any other event (resize, focus, mouse, non-press key) — ignore.
    Other,
}

/// Classify the result of `tokio::time::timeout(…, input_stream.next())`.
///
/// This is the central decision point that keeps `run_home_tui` from spinning
/// when the terminal closes (defect 2-N3): `Ok(None)` and `Ok(Some(Err(_)))`
/// must map to [`HomeLoopAction::TerminalClose`], not silently fall through to
/// `Other` (which would redraw and immediately repeat with 0 ms latency).
pub(crate) fn classify_home_timeout(
    result: Result<Option<Result<crossterm::event::Event, io::Error>>, tokio::time::error::Elapsed>,
) -> HomeLoopAction {
    match result {
        // Timeout elapsed — normal 100 ms tick.
        Err(_elapsed) => HomeLoopAction::Tick,
        // Terminal closed or unrecoverable IO error.
        Ok(ref inner) if event::is_terminal_close(inner) => HomeLoopAction::TerminalClose,
        // A real key-press.
        Ok(Some(Ok(crossterm::event::Event::Key(key))))
            if key.kind == crossterm::event::KeyEventKind::Press =>
        {
            HomeLoopAction::Key(key)
        }
        // Anything else (resize, focus, mouse, non-press key).
        Ok(_) => HomeLoopAction::Other,
    }
}

/// Run the home-screen project/action picker.
///
/// Returns `None` when the user quits without confirming; returns `Some(sel)`
/// when the user presses Enter on an action with projects selected.
pub async fn run_home_tui(
    projects: Vec<(String, std::path::PathBuf)>,
) -> io::Result<Option<HomeSelection>> {
    let mut guard = TerminalGuard::setup()?;
    let mut app = HomeApp::new(projects);
    let mut input_stream = crossterm::event::EventStream::new();

    loop {
        guard.terminal.draw(|f| home_ui::draw_home(f, &app))?;

        use futures::StreamExt;
        let timeout_result =
            tokio::time::timeout(std::time::Duration::from_millis(100), input_stream.next()).await;

        match classify_home_timeout(timeout_result) {
            HomeLoopAction::TerminalClose => return Ok(None),
            HomeLoopAction::Key(key) => home::handle_home_key(&mut app, key),
            HomeLoopAction::Tick | HomeLoopAction::Other => {}
        }

        if app.quit {
            return Ok(None);
        }
        if app.confirmed.is_some() {
            return Ok(app.confirmed.take());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEventKind, KeyEventState, KeyModifiers};

    // ── classify_home_timeout: terminal-close paths (defect 2-N3) ─────────────

    #[test]
    fn classify_home_timeout_eof_is_terminal_close() {
        // Ok(None) = EOF / SIGHUP — the stream is dead; must quit, not spin.
        let result: Result<Option<Result<crossterm::event::Event, io::Error>>, _> = Ok(None);
        assert_eq!(classify_home_timeout(result), HomeLoopAction::TerminalClose,);
    }

    #[test]
    fn classify_home_timeout_io_error_is_terminal_close() {
        // Ok(Some(Err(_))) = unrecoverable IO error — must quit, not spin.
        let result: Result<Option<Result<crossterm::event::Event, io::Error>>, _> =
            Ok(Some(Err(io::Error::new(io::ErrorKind::BrokenPipe, "hup"))));
        assert_eq!(classify_home_timeout(result), HomeLoopAction::TerminalClose,);
    }

    // ── classify_home_timeout: normal event paths ─────────────────────────────

    #[test]
    fn classify_home_timeout_key_press_is_key() {
        let key_event = crossterm::event::KeyEvent {
            code: KeyCode::Char('q'),
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        };
        let result: Result<Option<Result<crossterm::event::Event, io::Error>>, _> =
            Ok(Some(Ok(crossterm::event::Event::Key(key_event))));
        assert_eq!(
            classify_home_timeout(result),
            HomeLoopAction::Key(key_event),
        );
    }

    #[test]
    fn classify_home_timeout_key_release_is_other() {
        // Non-press key events must NOT be dispatched (they would double-fire
        // on terminals that report release events).
        let result: Result<Option<Result<crossterm::event::Event, io::Error>>, _> = Ok(Some(Ok(
            crossterm::event::Event::Key(crossterm::event::KeyEvent {
                code: KeyCode::Char('q'),
                modifiers: KeyModifiers::NONE,
                kind: KeyEventKind::Release,
                state: KeyEventState::NONE,
            }),
        )));
        assert_eq!(classify_home_timeout(result), HomeLoopAction::Other);
    }

    #[test]
    fn classify_home_timeout_resize_is_other() {
        let result: Result<Option<Result<crossterm::event::Event, io::Error>>, _> =
            Ok(Some(Ok(crossterm::event::Event::Resize(80, 24))));
        assert_eq!(classify_home_timeout(result), HomeLoopAction::Other);
    }
}
