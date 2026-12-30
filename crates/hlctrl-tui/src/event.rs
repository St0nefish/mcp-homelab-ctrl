//! Event loop for the run-TUI.
//!
//! `RunEvent` is imported from `hlctrl_compose::event` — no local definition.

use crossterm::event::{
    EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind,
};
use futures::{FutureExt, StreamExt};
use hlctrl_compose::event::RunEvent;
use tokio::sync::mpsc;

pub enum AppEvent {
    Key(KeyEvent),
    Mouse(MouseEvent),
    Tick,
    Docker(Box<RunEvent>),
    /// Terminal closed (EOF / SIGHUP) or unrecoverable input error — the run
    /// loop must break and restore the terminal cleanly.
    Quit,
}

/// Extract a key press from a crossterm event, if applicable.
fn as_key_press(event: &crossterm::event::Event) -> Option<KeyEvent> {
    match event {
        crossterm::event::Event::Key(key) if key.kind == KeyEventKind::Press => Some(*key),
        _ => None,
    }
}

/// Extract a mouse event from a crossterm event, if applicable.
fn as_mouse(event: &crossterm::event::Event) -> Option<MouseEvent> {
    match event {
        crossterm::event::Event::Mouse(mouse) => Some(*mouse),
        _ => None,
    }
}

/// Poll for the next event: keyboard/mouse input and docker events are handled
/// fairly.  `tick_ms` controls the re-render cadence.
///
/// # Starvation prevention
/// The former `biased;` ordering checked the docker channel FIRST on every
/// iteration.  During a busy `docker compose pull`/`up` the channel is
/// continuously non-empty so keyboard/mouse events were starved for the
/// entire deploy.  Removing `biased;` lets Tokio pick a ready arm at random,
/// guaranteeing input is serviced even under a flood of docker events.
///
/// # Terminal-close handling
/// When `input_stream.next()` returns `None` (EOF/SIGHUP) or `Some(Err(_))`
/// the function returns [`AppEvent::Quit`] so the run loop can exit cleanly
/// instead of spinning at near-zero latency in raw mode.
/// Whether a poll of the input stream means the terminal has gone away: `None`
/// is EOF/SIGHUP, `Some(Err(_))` is an unrecoverable read error.  In either case
/// the run loop must quit rather than spin on a no-op `Tick`.
pub fn is_terminal_close(
    maybe_event: &Option<Result<crossterm::event::Event, std::io::Error>>,
) -> bool {
    matches!(maybe_event, None | Some(Err(_)))
}

pub async fn next_event(
    docker_rx: &mut mpsc::Receiver<RunEvent>,
    input_stream: &mut EventStream,
    tick_ms: u64,
) -> AppEvent {
    tokio::select! {
        // No `biased;` — fair scheduling prevents keyboard/mouse starvation
        // when docker events arrive continuously.

        Some(docker_event) = docker_rx.recv() => {
            AppEvent::Docker(Box::new(docker_event))
        }
        maybe_event = input_stream.next() => {
            // Terminal closed (EOF/SIGHUP → None) or unrecoverable error — signal
            // a clean quit instead of falling through to a no-op Tick (which spins).
            if is_terminal_close(&maybe_event) {
                return AppEvent::Quit;
            }
            match maybe_event {
                Some(Ok(ref evt)) if as_mouse(evt).is_some() => {
                    return AppEvent::Mouse(as_mouse(evt).unwrap());
                }
                _ => {}
            }

            let mut last_key = match maybe_event {
                Some(Ok(ref evt)) => as_key_press(evt),
                _ => None,
            };
            while let Some(Some(Ok(evt))) = input_stream.next().now_or_never() {
                if let Some(mouse) = as_mouse(&evt) {
                    return AppEvent::Mouse(mouse);
                }
                if let Some(key) = as_key_press(&evt) {
                    last_key = Some(key);
                }
            }
            match last_key {
                Some(key) => AppEvent::Key(key),
                None => AppEvent::Tick,
            }
        }
        _ = tokio::time::sleep(std::time::Duration::from_millis(tick_ms)) => {
            AppEvent::Tick
        }
    }
}

/// Translate a visual click row inside the summary table to a project index,
/// accounting for the table's scroll offset.
///
/// `visual_row` is the y-coordinate of the click within the table body
/// (0 = first visible data row, already adjusted for border + header).
/// `scroll_offset` is the number of rows the table has been scrolled down.
///
/// Returns `None` when the computed index is out of range.
pub fn click_row_to_project_index(
    visual_row: u16,
    scroll_offset: usize,
    project_count: usize,
) -> Option<usize> {
    let idx = visual_row as usize + scroll_offset;
    if idx < project_count { Some(idx) } else { None }
}

/// Handle a mouse event.
pub fn handle_mouse(app: &mut super::app::App, mouse: MouseEvent) {
    match mouse.kind {
        MouseEventKind::ScrollDown => {
            if let Some(panel_idx) = app.tui_areas.log_panel_at(mouse.column, mouse.row) {
                app.scroll_pane_down(panel_idx);
            } else if app.tui_areas.summary_contains(mouse.column, mouse.row) {
                app.select_next();
            }
        }
        MouseEventKind::ScrollUp => {
            if let Some(panel_idx) = app.tui_areas.log_panel_at(mouse.column, mouse.row) {
                app.scroll_pane_up(panel_idx);
            } else if app.tui_areas.summary_contains(mouse.column, mouse.row) {
                app.select_prev();
            }
        }
        MouseEventKind::Down(_) => {
            if let Some(panel_idx) = app.tui_areas.log_panel_at(mouse.column, mouse.row) {
                app.focus = super::app::FocusPane::Log(panel_idx);
            } else if app.tui_areas.summary_contains(mouse.column, mouse.row) {
                app.focus = super::app::FocusPane::Table;
                // Subtract border (1) + header row (1) = +2 to get data row.
                // Add the table's scroll offset so clicks select the correct
                // project even when the table has been scrolled down.
                let row_in_summary = mouse.row.saturating_sub(app.tui_areas.summary.y + 2);
                if let Some(idx) =
                    click_row_to_project_index(row_in_summary, app.table_scroll, app.projects.len())
                {
                    app.selected_index = idx;
                }
            }
        }
        _ => {}
    }
}

/// Handle a key event, returning `true` if the app should quit.
pub fn handle_key(app: &mut super::app::App, key: KeyEvent) -> bool {
    use super::app::{AppMode, FocusPane};

    // Ctrl-C always quits
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return true;
    }

    // Ctrl-d / Ctrl-u for page scroll
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('d') => {
                app.scroll_focused_down_page();
                return false;
            }
            KeyCode::Char('u') => {
                app.scroll_focused_up_page();
                return false;
            }
            _ => {}
        }
    }

    // Dismiss info popup on Esc or 'i'
    if app.show_info {
        match key.code {
            KeyCode::Char('i') | KeyCode::Esc => app.show_info = false,
            _ => {}
        }
        return false;
    }

    match key.code {
        KeyCode::Char('q') => return true,
        KeyCode::Char('b') if app.is_complete() => {
            app.mode = AppMode::BackToHome;
            return true;
        }
        KeyCode::Char('j') | KeyCode::Down => match app.focus {
            FocusPane::Table => app.select_next(),
            FocusPane::Log(n) => app.scroll_pane_down(n),
        },
        KeyCode::Char('k') | KeyCode::Up => match app.focus {
            FocusPane::Table => app.select_prev(),
            FocusPane::Log(n) => app.scroll_pane_up(n),
        },
        KeyCode::Char('J') => app.scroll_focused_down(),
        KeyCode::Char('K') => app.scroll_focused_up(),
        KeyCode::Char('g') | KeyCode::Home => app.select_first(),
        KeyCode::Char('G') | KeyCode::End => app.select_last(),
        KeyCode::PageDown => app.scroll_focused_down_page(),
        KeyCode::PageUp => app.scroll_focused_up_page(),
        KeyCode::Char('n') => app.select_next_running(),
        KeyCode::Char('i') => app.show_info = true,
        KeyCode::Tab | KeyCode::Enter => app.cycle_focus(),
        _ => {}
    }

    false
}

#[cfg(test)]
mod tests {
    use super::super::app::{App, AppMode, FocusPane};
    use super::*;
    use crossterm::event::KeyEventState;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn key_with_mods(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent {
            code,
            modifiers,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn make_app(keys: &[&str]) -> App {
        let (_tx, rx) = tokio::sync::mpsc::channel(16);
        App::with_receiver(
            keys.iter().map(|k| k.to_string()).collect(),
            "pull".to_string(),
            rx,
            2,
            1,
            2,
        )
    }

    #[test]
    fn test_q_quits() {
        let mut app = make_app(&["a", "b"]);
        assert!(handle_key(&mut app, key(KeyCode::Char('q'))));
    }

    #[test]
    fn test_ctrl_c_quits() {
        let mut app = make_app(&["a", "b"]);
        assert!(handle_key(
            &mut app,
            key_with_mods(KeyCode::Char('c'), KeyModifiers::CONTROL)
        ));
    }

    #[test]
    fn test_j_moves_down() {
        let mut app = make_app(&["a", "b", "c"]);
        assert!(!handle_key(&mut app, key(KeyCode::Char('j'))));
        assert_eq!(app.selected_index, 1);
    }

    #[test]
    fn test_k_moves_up() {
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 2;
        assert!(!handle_key(&mut app, key(KeyCode::Char('k'))));
        assert_eq!(app.selected_index, 1);
    }

    #[test]
    fn test_arrow_keys() {
        let mut app = make_app(&["a", "b", "c"]);
        handle_key(&mut app, key(KeyCode::Down));
        assert_eq!(app.selected_index, 1);
        handle_key(&mut app, key(KeyCode::Up));
        assert_eq!(app.selected_index, 0);
    }

    #[test]
    fn test_g_and_shift_g() {
        let mut app = make_app(&["a", "b", "c"]);
        handle_key(&mut app, key(KeyCode::Char('G')));
        assert_eq!(app.selected_index, 2);
        handle_key(&mut app, key(KeyCode::Char('g')));
        assert_eq!(app.selected_index, 0);
    }

    #[test]
    fn test_home_end() {
        let mut app = make_app(&["a", "b", "c"]);
        handle_key(&mut app, key(KeyCode::End));
        assert_eq!(app.selected_index, 2);
        handle_key(&mut app, key(KeyCode::Home));
        assert_eq!(app.selected_index, 0);
    }

    #[test]
    fn test_tab_cycles_focus() {
        let mut app = make_app(&["a"]);
        assert_eq!(app.focus, FocusPane::Table);
        handle_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.focus, FocusPane::Log(0));
        handle_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.focus, FocusPane::Log(1));
        handle_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.focus, FocusPane::Table);
    }

    #[test]
    fn test_enter_cycles_focus() {
        let mut app = make_app(&["a"]);
        assert_eq!(app.focus, FocusPane::Table);
        handle_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.focus, FocusPane::Log(0));
        handle_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.focus, FocusPane::Log(1));
        handle_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.focus, FocusPane::Table);
    }

    #[test]
    fn test_j_k_in_log_0_scrolls() {
        let mut app = make_app(&["a", "b"]);
        app.focus = FocusPane::Log(0);
        handle_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.log_scrolls[0], 3);
        assert_eq!(app.selected_index, 0);
        handle_key(&mut app, key(KeyCode::Char('k')));
        assert_eq!(app.log_scrolls[0], 0);
    }

    #[test]
    fn test_j_k_in_log_1_scrolls() {
        let mut app = make_app(&["a", "b"]);
        app.focus = FocusPane::Log(1);
        handle_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.log_scrolls[1], 3);
        assert_eq!(app.selected_index, 0);
        handle_key(&mut app, key(KeyCode::Char('k')));
        assert_eq!(app.log_scrolls[1], 0);
    }

    #[test]
    fn test_shift_j_k_scrolls_focused_pane() {
        let mut app = make_app(&["a", "b"]);
        assert_eq!(app.focus, FocusPane::Table);
        handle_key(&mut app, key(KeyCode::Char('J')));
        assert_eq!(app.log_scrolls[0], 3);
        handle_key(&mut app, key(KeyCode::Char('K')));
        assert_eq!(app.log_scrolls[0], 0);

        app.focus = FocusPane::Log(1);
        handle_key(&mut app, key(KeyCode::Char('J')));
        assert_eq!(app.log_scrolls[1], 3);
        handle_key(&mut app, key(KeyCode::Char('K')));
        assert_eq!(app.log_scrolls[1], 0);
    }

    #[test]
    fn test_page_down_scrolls_15() {
        let mut app = make_app(&["a"]);
        app.focus = FocusPane::Log(0);
        handle_key(&mut app, key(KeyCode::PageDown));
        assert_eq!(app.log_scrolls[0], 15);
    }

    #[test]
    fn test_page_up_scrolls_15() {
        let mut app = make_app(&["a"]);
        app.focus = FocusPane::Log(0);
        app.log_scrolls[0] = 20;
        handle_key(&mut app, key(KeyCode::PageUp));
        assert_eq!(app.log_scrolls[0], 5);
    }

    #[test]
    fn test_ctrl_d_scrolls_page_down() {
        let mut app = make_app(&["a"]);
        app.focus = FocusPane::Log(0);
        handle_key(
            &mut app,
            key_with_mods(KeyCode::Char('d'), KeyModifiers::CONTROL),
        );
        assert_eq!(app.log_scrolls[0], 15);
    }

    #[test]
    fn test_ctrl_u_scrolls_page_up() {
        let mut app = make_app(&["a"]);
        app.focus = FocusPane::Log(0);
        app.log_scrolls[0] = 20;
        handle_key(
            &mut app,
            key_with_mods(KeyCode::Char('u'), KeyModifiers::CONTROL),
        );
        assert_eq!(app.log_scrolls[0], 5);
    }

    #[test]
    fn test_n_selects_next_running() {
        let mut app = make_app(&["a", "b", "c"]);
        app.projects[0].status = super::super::app::ProjectStatus::Success;
        app.projects[1].status = super::super::app::ProjectStatus::Running;
        handle_key(&mut app, key(KeyCode::Char('n')));
        assert_eq!(app.selected_index, 1);
    }

    #[test]
    fn test_unknown_key_does_not_quit() {
        let mut app = make_app(&["a"]);
        assert!(!handle_key(&mut app, key(KeyCode::Char('x'))));
    }

    #[test]
    fn test_b_sets_back_to_home_when_complete() {
        let mut app = make_app(&["a"]);
        app.mode = AppMode::Complete;
        let quit = handle_key(&mut app, key(KeyCode::Char('b')));
        assert!(quit);
        assert_eq!(app.mode, AppMode::BackToHome);
    }

    #[test]
    fn test_b_is_noop_when_not_complete() {
        let mut app = make_app(&["a"]);
        assert_eq!(app.mode, AppMode::Running);
        let quit = handle_key(&mut app, key(KeyCode::Char('b')));
        assert!(!quit);
        assert_eq!(app.mode, AppMode::Running);
    }

    #[test]
    fn test_i_opens_info_popup() {
        let mut app = make_app(&["a"]);
        assert!(!app.show_info);
        handle_key(&mut app, key(KeyCode::Char('i')));
        assert!(app.show_info);
    }

    #[test]
    fn test_i_closes_info_popup_when_open() {
        let mut app = make_app(&["a"]);
        app.show_info = true;
        handle_key(&mut app, key(KeyCode::Char('i')));
        assert!(!app.show_info);
    }

    #[test]
    fn test_esc_closes_info_popup() {
        let mut app = make_app(&["a"]);
        app.show_info = true;
        handle_key(&mut app, key(KeyCode::Esc));
        assert!(!app.show_info);
    }

    #[test]
    fn test_q_does_not_quit_when_popup_open() {
        let mut app = make_app(&["a"]);
        app.show_info = true;
        let quit = handle_key(&mut app, key(KeyCode::Char('q')));
        assert!(!quit);
        assert!(app.show_info);
    }

    #[test]
    fn test_ctrl_c_quits_when_popup_open() {
        let mut app = make_app(&["a"]);
        app.show_info = true;
        let quit = handle_key(
            &mut app,
            key_with_mods(KeyCode::Char('c'), KeyModifiers::CONTROL),
        );
        assert!(quit);
    }

    #[test]
    fn test_handle_mouse_scroll_in_panel() {
        let mut app = make_app(&["a"]);
        app.tui_areas.log_panels = vec![ratatui::layout::Rect::new(0, 0, 40, 10)];
        app.tui_areas.summary = ratatui::layout::Rect::new(0, 10, 80, 5);

        let scroll_down = MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 5,
            row: 5,
            modifiers: KeyModifiers::NONE,
        };
        handle_mouse(&mut app, scroll_down);
        assert_eq!(app.log_scrolls[0], 3);

        let scroll_up = MouseEvent {
            kind: MouseEventKind::ScrollUp,
            column: 5,
            row: 5,
            modifiers: KeyModifiers::NONE,
        };
        handle_mouse(&mut app, scroll_up);
        assert_eq!(app.log_scrolls[0], 0);
    }

    #[test]
    fn test_handle_mouse_scroll_in_summary() {
        let mut app = make_app(&["a", "b", "c"]);
        app.tui_areas.log_panels = vec![];
        app.tui_areas.summary = ratatui::layout::Rect::new(0, 10, 80, 5);

        let scroll_down = MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 5,
            row: 12,
            modifiers: KeyModifiers::NONE,
        };
        handle_mouse(&mut app, scroll_down);
        assert_eq!(app.selected_index, 1);
    }

    #[test]
    fn test_handle_mouse_click_panel_focuses() {
        let mut app = make_app(&["a"]);
        app.tui_areas.log_panels = vec![
            ratatui::layout::Rect::new(0, 0, 40, 10),
            ratatui::layout::Rect::new(40, 0, 40, 10),
        ];

        let click = MouseEvent {
            kind: MouseEventKind::Down(crossterm::event::MouseButton::Left),
            column: 45,
            row: 5,
            modifiers: KeyModifiers::NONE,
        };
        handle_mouse(&mut app, click);
        assert_eq!(app.focus, FocusPane::Log(1));
    }

    #[test]
    fn test_handle_mouse_click_summary_unfocuses() {
        let mut app = make_app(&["a", "b"]);
        app.focus = FocusPane::Log(0);
        app.tui_areas.log_panels = vec![];
        app.tui_areas.summary = ratatui::layout::Rect::new(0, 10, 80, 5);

        let click = MouseEvent {
            kind: MouseEventKind::Down(crossterm::event::MouseButton::Left),
            column: 5,
            row: 12,
            modifiers: KeyModifiers::NONE,
        };
        handle_mouse(&mut app, click);
        assert_eq!(app.focus, FocusPane::Table);
        assert_eq!(app.selected_index, 0);
    }

    // ── Finding 2.6b: AppEvent::Quit on terminal close ────────────────────────

    // These exercise the real `is_terminal_close` helper that `next_event` uses to
    // decide between `AppEvent::Quit` and continuing — so a regression in that
    // decision (the cause of the infinite-spin bug) is actually caught.

    #[test]
    fn test_is_terminal_close_none_is_quit() {
        // None = EOF/SIGHUP → terminal closed → quit.
        assert!(is_terminal_close(&None));
    }

    #[test]
    fn test_is_terminal_close_err_is_quit() {
        // Some(Err(_)) = unrecoverable read error → quit.
        let err = Some(Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "hup",
        )));
        assert!(is_terminal_close(&err));
    }

    #[test]
    fn test_is_terminal_close_ok_is_not_quit() {
        // A real event must NOT be treated as a terminal close.
        let evt = Some(Ok(crossterm::event::Event::FocusGained));
        assert!(!is_terminal_close(&evt));
    }

    // ── Finding MEDIUM: click_row_to_project_index scroll offset math ─────────

    #[test]
    fn test_click_row_to_project_index_no_scroll() {
        // With zero scroll offset, visual row == project index.
        assert_eq!(click_row_to_project_index(0, 0, 5), Some(0));
        assert_eq!(click_row_to_project_index(3, 0, 5), Some(3));
        assert_eq!(click_row_to_project_index(4, 0, 5), Some(4));
        assert_eq!(click_row_to_project_index(5, 0, 5), None); // out of range
    }

    #[test]
    fn test_click_row_to_project_index_with_scroll() {
        // Clicking visual row R with scroll offset S selects project R + S.
        assert_eq!(click_row_to_project_index(0, 3, 10), Some(3));
        assert_eq!(click_row_to_project_index(2, 3, 10), Some(5));
        assert_eq!(click_row_to_project_index(6, 3, 10), Some(9));
        assert_eq!(click_row_to_project_index(7, 3, 10), None); // 7+3=10 out of range
    }

    #[test]
    fn test_click_row_to_project_index_out_of_range() {
        // Any combination that would index past the end returns None.
        assert_eq!(click_row_to_project_index(0, 0, 0), None);
        assert_eq!(click_row_to_project_index(10, 5, 3), None);
    }

    #[test]
    fn test_handle_mouse_click_with_scroll_offset() {
        // Verify that handle_mouse uses the scroll offset stored in app.
        let mut app = make_app(&["a", "b", "c", "d", "e"]);
        app.tui_areas.log_panels = vec![];
        // summary starts at y=10; row 12 → row_in_summary = 12 - 10 - 2 = 0
        app.tui_areas.summary = ratatui::layout::Rect::new(0, 10, 80, 10);
        app.table_scroll = 2; // user has scrolled the table 2 rows down

        let click = MouseEvent {
            kind: MouseEventKind::Down(crossterm::event::MouseButton::Left),
            column: 5,
            row: 12, // row_in_summary = 0
            modifiers: KeyModifiers::NONE,
        };
        handle_mouse(&mut app, click);
        // visual_row=0 + scroll=2 → project index 2 ("c")
        assert_eq!(app.selected_index, 2);
    }
}
