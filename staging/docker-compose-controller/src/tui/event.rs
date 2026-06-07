use crate::runner::RunEvent;
use crossterm::event::{
    EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent, MouseEventKind,
};
use futures::{FutureExt, StreamExt};
use tokio::sync::mpsc;

pub enum AppEvent {
    Key(KeyEvent),
    Mouse(MouseEvent),
    Tick,
    Docker(RunEvent),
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

/// Poll for the next event: docker events take priority, then keyboard/mouse, then tick.
/// When a key event arrives, drains all additional buffered key events and returns
/// only the last one. This prevents held-key queue buildup from freezing the UI.
pub async fn next_event(
    docker_rx: &mut mpsc::Receiver<RunEvent>,
    input_stream: &mut EventStream,
) -> AppEvent {
    tokio::select! {
        biased;

        Some(docker_event) = docker_rx.recv() => {
            AppEvent::Docker(docker_event)
        }
        maybe_event = input_stream.next() => {
            // Check for mouse event first
            if let Some(Ok(ref evt)) = maybe_event
                && let Some(mouse) = as_mouse(evt) {
                    return AppEvent::Mouse(mouse);
            }

            let mut last_key = match maybe_event {
                Some(Ok(ref evt)) => as_key_press(evt),
                _ => None,
            };
            // Drain all buffered events, keeping only the last key press.
            // This coalesces held-key repeats into a single event per frame.
            while let Some(Some(Ok(evt))) = input_stream.next().now_or_never() {
                if let Some(mouse) = as_mouse(&evt) {
                    // If we encounter a mouse event while draining, return it
                    // (key events are coalesced but mouse events are immediate)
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
        _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {
            AppEvent::Tick
        }
    }
}

/// Handle a mouse event.
pub fn handle_mouse(app: &mut super::App, mouse: MouseEvent) {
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
                app.focus = super::FocusPane::Log(panel_idx);
            } else if app.tui_areas.summary_contains(mouse.column, mouse.row) {
                app.focus = super::FocusPane::Table;
                // Select row based on click position relative to summary area
                let row_in_summary = mouse.row.saturating_sub(app.tui_areas.summary.y + 2); // +2 for border + header
                let idx = row_in_summary as usize;
                if idx < app.projects.len() {
                    app.selected_index = idx;
                }
            }
        }
        _ => {}
    }
}

/// Handle a key event, returning true if the app should quit.
pub fn handle_key(app: &mut super::App, key: KeyEvent) -> bool {
    use super::FocusPane;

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
            app.mode = super::AppMode::BackToHome;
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

    fn make_app(keys: &[&str]) -> super::super::App {
        let (_tx, rx) = tokio::sync::mpsc::channel(16);
        super::super::App::new(
            keys.iter().map(|k| k.to_string()).collect(),
            "pull".to_string(),
            rx,
            2,
            2,
            1,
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
        assert_eq!(app.focus, super::super::FocusPane::Table);
        handle_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.focus, super::super::FocusPane::Log(0));
        handle_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.focus, super::super::FocusPane::Log(1));
        handle_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.focus, super::super::FocusPane::Table);
    }

    #[test]
    fn test_enter_cycles_focus() {
        let mut app = make_app(&["a"]);
        assert_eq!(app.focus, super::super::FocusPane::Table);
        handle_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.focus, super::super::FocusPane::Log(0));
        handle_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.focus, super::super::FocusPane::Log(1));
        handle_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.focus, super::super::FocusPane::Table);
    }

    #[test]
    fn test_j_k_in_log_0_scrolls() {
        let mut app = make_app(&["a", "b"]);
        app.focus = super::super::FocusPane::Log(0);
        handle_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.log_scrolls[0], 3); // scrolls 3 lines per keystroke
        assert_eq!(app.selected_index, 0); // didn't move selection
        handle_key(&mut app, key(KeyCode::Char('k')));
        assert_eq!(app.log_scrolls[0], 0);
    }

    #[test]
    fn test_j_k_in_log_1_scrolls() {
        let mut app = make_app(&["a", "b"]);
        app.focus = super::super::FocusPane::Log(1);
        handle_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.log_scrolls[1], 3); // scrolls 3 lines per keystroke
        assert_eq!(app.selected_index, 0);
        handle_key(&mut app, key(KeyCode::Char('k')));
        assert_eq!(app.log_scrolls[1], 0);
    }

    #[test]
    fn test_shift_j_k_scrolls_focused_pane() {
        let mut app = make_app(&["a", "b"]);
        // Table focused: J/K scroll pane 0
        assert_eq!(app.focus, super::super::FocusPane::Table);
        handle_key(&mut app, key(KeyCode::Char('J')));
        assert_eq!(app.log_scrolls[0], 3);
        handle_key(&mut app, key(KeyCode::Char('K')));
        assert_eq!(app.log_scrolls[0], 0);

        // Log(1) focused: J/K scroll pane 1
        app.focus = super::super::FocusPane::Log(1);
        handle_key(&mut app, key(KeyCode::Char('J')));
        assert_eq!(app.log_scrolls[1], 3);
        handle_key(&mut app, key(KeyCode::Char('K')));
        assert_eq!(app.log_scrolls[1], 0);
    }

    #[test]
    fn test_page_down_scrolls_15() {
        let mut app = make_app(&["a"]);
        app.focus = super::super::FocusPane::Log(0);
        handle_key(&mut app, key(KeyCode::PageDown));
        assert_eq!(app.log_scrolls[0], 15);
    }

    #[test]
    fn test_page_up_scrolls_15() {
        let mut app = make_app(&["a"]);
        app.focus = super::super::FocusPane::Log(0);
        app.log_scrolls[0] = 20;
        handle_key(&mut app, key(KeyCode::PageUp));
        assert_eq!(app.log_scrolls[0], 5);
    }

    #[test]
    fn test_ctrl_d_scrolls_page_down() {
        let mut app = make_app(&["a"]);
        app.focus = super::super::FocusPane::Log(0);
        handle_key(
            &mut app,
            key_with_mods(KeyCode::Char('d'), KeyModifiers::CONTROL),
        );
        assert_eq!(app.log_scrolls[0], 15);
    }

    #[test]
    fn test_ctrl_u_scrolls_page_up() {
        let mut app = make_app(&["a"]);
        app.focus = super::super::FocusPane::Log(0);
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
        app.projects[0].status = super::super::ProjectStatus::Success;
        app.projects[1].status = super::super::ProjectStatus::Running;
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
        app.mode = super::super::AppMode::Complete;
        let quit = handle_key(&mut app, key(KeyCode::Char('b')));
        assert!(quit);
        assert_eq!(app.mode, super::super::AppMode::BackToHome);
    }

    #[test]
    fn test_b_is_noop_when_not_complete() {
        let mut app = make_app(&["a"]);
        assert_eq!(app.mode, super::super::AppMode::Running);
        let quit = handle_key(&mut app, key(KeyCode::Char('b')));
        assert!(!quit);
        assert_eq!(app.mode, super::super::AppMode::Running);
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
        // Popup stays open (q is consumed but doesn't close it)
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
        assert_eq!(app.focus, super::super::FocusPane::Log(1));
    }

    #[test]
    fn test_handle_mouse_click_summary_unfocuses() {
        let mut app = make_app(&["a", "b"]);
        app.focus = super::super::FocusPane::Log(0);
        app.tui_areas.log_panels = vec![];
        app.tui_areas.summary = ratatui::layout::Rect::new(0, 10, 80, 5);

        let click = MouseEvent {
            kind: MouseEventKind::Down(crossterm::event::MouseButton::Left),
            column: 5,
            row: 12,
            modifiers: KeyModifiers::NONE,
        };
        handle_mouse(&mut app, click);
        assert_eq!(app.focus, super::super::FocusPane::Table);
        assert_eq!(app.selected_index, 0);
    }
}
