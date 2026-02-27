use crate::runner::RunEvent;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use std::time::Duration;
use tokio::sync::mpsc;

pub enum AppEvent {
    Key(KeyEvent),
    Tick,
    Docker(RunEvent),
}

/// Poll for the next event: docker events take priority, then keyboard, then tick.
pub async fn next_event(docker_rx: &mut mpsc::Receiver<RunEvent>) -> AppEvent {
    tokio::select! {
        biased;

        Some(docker_event) = docker_rx.recv() => {
            AppEvent::Docker(docker_event)
        }
        _ = tokio::time::sleep(Duration::from_millis(100)) => {
            // Check for keyboard input during tick
            if event::poll(Duration::ZERO).unwrap_or(false)
                && let Ok(Event::Key(key)) = event::read()
            {
                return AppEvent::Key(key);
            }
            AppEvent::Tick
        }
    }
}

/// Handle a key event, returning true if the app should quit.
pub fn handle_key(app: &mut super::App, key: KeyEvent) -> bool {
    // Ctrl-C always quits
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return true;
    }

    match key.code {
        KeyCode::Char('q') => return true,
        KeyCode::Char('j') | KeyCode::Down => {
            if app.log_focused {
                app.scroll_log_down();
            } else {
                app.select_next();
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            if app.log_focused {
                app.scroll_log_up();
            } else {
                app.select_prev();
            }
        }
        KeyCode::Char('J') => app.scroll_log_down(),
        KeyCode::Char('K') => app.scroll_log_up(),
        KeyCode::Char('g') | KeyCode::Home => app.select_first(),
        KeyCode::Char('G') | KeyCode::End => app.select_last(),
        KeyCode::Tab => app.select_next_running(),
        KeyCode::Enter => app.toggle_log_focus(),
        _ => {}
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyEventKind, KeyEventState};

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
    fn test_g_and_shift_g_jump() {
        let mut app = make_app(&["a", "b", "c"]);
        handle_key(&mut app, key(KeyCode::Char('G')));
        assert_eq!(app.selected_index, 2);
        handle_key(&mut app, key(KeyCode::Char('g')));
        assert_eq!(app.selected_index, 0);
    }

    #[test]
    fn test_home_end_jump() {
        let mut app = make_app(&["a", "b", "c"]);
        handle_key(&mut app, key(KeyCode::End));
        assert_eq!(app.selected_index, 2);
        handle_key(&mut app, key(KeyCode::Home));
        assert_eq!(app.selected_index, 0);
    }

    #[test]
    fn test_enter_toggles_focus() {
        let mut app = make_app(&["a"]);
        assert!(!app.log_focused);
        handle_key(&mut app, key(KeyCode::Enter));
        assert!(app.log_focused);
        handle_key(&mut app, key(KeyCode::Enter));
        assert!(!app.log_focused);
    }

    #[test]
    fn test_j_k_in_log_focus_scrolls() {
        let mut app = make_app(&["a", "b"]);
        app.log_focused = true;
        handle_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.log_scroll, 1);
        assert_eq!(app.selected_index, 0); // didn't move selection
        handle_key(&mut app, key(KeyCode::Char('k')));
        assert_eq!(app.log_scroll, 0);
    }

    #[test]
    fn test_shift_j_k_always_scrolls() {
        let mut app = make_app(&["a", "b"]);
        assert!(!app.log_focused);
        handle_key(&mut app, key(KeyCode::Char('J')));
        assert_eq!(app.log_scroll, 1);
        handle_key(&mut app, key(KeyCode::Char('K')));
        assert_eq!(app.log_scroll, 0);
    }

    #[test]
    fn test_tab_selects_next_running() {
        let mut app = make_app(&["a", "b", "c"]);
        app.projects[0].status = super::super::ProjectStatus::Success;
        app.projects[1].status = super::super::ProjectStatus::Running;
        handle_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.selected_index, 1);
    }

    #[test]
    fn test_unknown_key_does_not_quit() {
        let mut app = make_app(&["a"]);
        assert!(!handle_key(&mut app, key(KeyCode::Char('x'))));
    }
}
