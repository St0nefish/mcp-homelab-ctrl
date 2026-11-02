//! Home-screen project/action picker.
//!
//! `HomeAction::to_compose_cmd()` returns `hlctrl_compose::model::ComposeCmd`
//! (coupling #3 — pointing at the shared enum, not dcc's local docker::ComposeCmd).

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use hlctrl_compose::model::ComposeCmd;
use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HomePanel {
    Projects,
    Actions,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HomeAction {
    Pull,
    Up,
    Rebuild,
    Stop,
    Down,
    Restart,
    Rm,
    Rmi,
}

impl HomeAction {
    pub fn all() -> &'static [HomeAction] {
        &[
            HomeAction::Pull,
            HomeAction::Up,
            HomeAction::Rebuild,
            HomeAction::Stop,
            HomeAction::Down,
            HomeAction::Restart,
            HomeAction::Rm,
            HomeAction::Rmi,
        ]
    }

    pub fn label(&self) -> &str {
        match self {
            HomeAction::Pull => "pull",
            HomeAction::Up => "up",
            HomeAction::Rebuild => "rebuild",
            HomeAction::Stop => "stop",
            HomeAction::Down => "down",
            HomeAction::Restart => "restart",
            HomeAction::Rm => "rm",
            HomeAction::Rmi => "rmi",
        }
    }

    pub fn description(&self) -> &str {
        match self {
            HomeAction::Pull => "Pull latest images",
            HomeAction::Up => "Start services (up -d)",
            HomeAction::Rebuild => "Rebuild and start (up -d --build)",
            HomeAction::Stop => "Stop running services",
            HomeAction::Down => "Stop and remove containers",
            HomeAction::Restart => "Restart services",
            HomeAction::Rm => "Remove stopped containers",
            HomeAction::Rmi => "Remove images",
        }
    }

    /// Map to the shared [`ComposeCmd`] vocabulary (coupling #3).
    pub fn to_compose_cmd(self) -> ComposeCmd {
        match self {
            HomeAction::Pull => ComposeCmd::Pull,
            HomeAction::Up => ComposeCmd::Up,
            HomeAction::Rebuild => ComposeCmd::Rebuild(Default::default()),
            HomeAction::Stop => ComposeCmd::Stop,
            HomeAction::Down => ComposeCmd::Down,
            HomeAction::Restart => ComposeCmd::Restart,
            HomeAction::Rm => ComposeCmd::Rm,
            HomeAction::Rmi => ComposeCmd::Rmi,
        }
    }
}

#[derive(Debug)]
pub struct HomeSelection {
    pub projects: Vec<(String, PathBuf)>,
    pub action: HomeAction,
}

pub struct HomeApp {
    pub all_projects: Vec<(String, PathBuf)>,
    pub selected_set: BTreeSet<usize>,
    pub project_cursor: usize,
    pub action_cursor: usize,
    pub focused_panel: HomePanel,
    pub confirmed: Option<HomeSelection>,
    pub quit: bool,
}

impl HomeApp {
    pub fn new(projects: Vec<(String, PathBuf)>) -> Self {
        Self {
            all_projects: projects,
            selected_set: BTreeSet::new(),
            project_cursor: 0,
            action_cursor: 0,
            focused_panel: HomePanel::Projects,
            confirmed: None,
            quit: false,
        }
    }

    pub fn toggle_project(&mut self) {
        if self.all_projects.is_empty() {
            return;
        }
        if self.selected_set.contains(&self.project_cursor) {
            self.selected_set.remove(&self.project_cursor);
        } else {
            self.selected_set.insert(self.project_cursor);
        }
    }

    pub fn select_all(&mut self) {
        for i in 0..self.all_projects.len() {
            self.selected_set.insert(i);
        }
    }

    pub fn deselect_all(&mut self) {
        self.selected_set.clear();
    }

    pub fn selected_action(&self) -> HomeAction {
        HomeAction::all()[self.action_cursor]
    }

    fn confirm(&mut self) {
        if self.selected_set.is_empty() {
            return;
        }
        let projects: Vec<(String, PathBuf)> = self
            .selected_set
            .iter()
            .filter_map(|&i| self.all_projects.get(i).cloned())
            .collect();
        let action = self.selected_action();
        self.confirmed = Some(HomeSelection { projects, action });
    }
}

/// Handle a key event for the home screen. Check `app.quit` / `app.confirmed` after.
pub fn handle_home_key(app: &mut HomeApp, key: KeyEvent) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.quit = true;
        return;
    }

    match key.code {
        KeyCode::Char('q') => {
            app.quit = true;
        }
        KeyCode::Char('j') | KeyCode::Down => match app.focused_panel {
            HomePanel::Projects => {
                if !app.all_projects.is_empty() {
                    app.project_cursor = (app.project_cursor + 1).min(app.all_projects.len() - 1);
                }
            }
            HomePanel::Actions => {
                app.action_cursor = (app.action_cursor + 1).min(HomeAction::all().len() - 1);
            }
        },
        KeyCode::Char('k') | KeyCode::Up => match app.focused_panel {
            HomePanel::Projects => {
                app.project_cursor = app.project_cursor.saturating_sub(1);
            }
            HomePanel::Actions => {
                app.action_cursor = app.action_cursor.saturating_sub(1);
            }
        },
        KeyCode::Char('g') | KeyCode::Home => match app.focused_panel {
            HomePanel::Projects => app.project_cursor = 0,
            HomePanel::Actions => app.action_cursor = 0,
        },
        KeyCode::Char('G') | KeyCode::End => match app.focused_panel {
            HomePanel::Projects => {
                if !app.all_projects.is_empty() {
                    app.project_cursor = app.all_projects.len() - 1;
                }
            }
            HomePanel::Actions => {
                app.action_cursor = HomeAction::all().len() - 1;
            }
        },
        KeyCode::Char(' ') if app.focused_panel == HomePanel::Projects => {
            app.toggle_project();
        }
        KeyCode::Char('a') => {
            app.select_all();
        }
        KeyCode::Char('A') => {
            app.deselect_all();
        }
        KeyCode::Tab | KeyCode::Right => {
            app.focused_panel = HomePanel::Actions;
        }
        KeyCode::BackTab | KeyCode::Left => {
            app.focused_panel = HomePanel::Projects;
        }
        KeyCode::Enter => match app.focused_panel {
            HomePanel::Projects => {
                app.focused_panel = HomePanel::Actions;
            }
            HomePanel::Actions => {
                app.confirm();
            }
        },
        _ => {}
    }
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

    fn make_app() -> HomeApp {
        HomeApp::new(vec![
            (
                "web-app".to_string(),
                PathBuf::from("/a/docker-compose.yml"),
            ),
            (
                "web-api".to_string(),
                PathBuf::from("/b/docker-compose.yml"),
            ),
            (
                "db-main".to_string(),
                PathBuf::from("/c/docker-compose.yml"),
            ),
        ])
    }

    #[test]
    fn test_toggle_project() {
        let mut app = make_app();
        assert!(app.selected_set.is_empty());
        app.toggle_project();
        assert!(app.selected_set.contains(&0));
        app.toggle_project();
        assert!(!app.selected_set.contains(&0));
    }

    #[test]
    fn test_select_all() {
        let mut app = make_app();
        app.select_all();
        assert_eq!(app.selected_set.len(), 3);
    }

    #[test]
    fn test_deselect_all() {
        let mut app = make_app();
        app.select_all();
        app.deselect_all();
        assert!(app.selected_set.is_empty());
    }

    #[test]
    fn test_cursor_clamping_projects() {
        let mut app = make_app();
        for _ in 0..10 {
            handle_home_key(&mut app, key(KeyCode::Char('j')));
        }
        assert_eq!(app.project_cursor, 2);

        for _ in 0..10 {
            handle_home_key(&mut app, key(KeyCode::Char('k')));
        }
        assert_eq!(app.project_cursor, 0);
    }

    #[test]
    fn test_cursor_clamping_actions() {
        let mut app = make_app();
        app.focused_panel = HomePanel::Actions;
        let action_count = HomeAction::all().len();
        for _ in 0..20 {
            handle_home_key(&mut app, key(KeyCode::Char('j')));
        }
        assert_eq!(app.action_cursor, action_count - 1);

        for _ in 0..20 {
            handle_home_key(&mut app, key(KeyCode::Char('k')));
        }
        assert_eq!(app.action_cursor, 0);
    }

    #[test]
    fn test_confirm_with_selection() {
        let mut app = make_app();
        app.selected_set.insert(0);
        app.selected_set.insert(2);
        app.focused_panel = HomePanel::Actions;
        handle_home_key(&mut app, key(KeyCode::Enter));
        assert!(app.confirmed.is_some());
        let sel = app.confirmed.as_ref().unwrap();
        assert_eq!(sel.projects.len(), 2);
        assert_eq!(sel.projects[0].0, "web-app");
        assert_eq!(sel.projects[1].0, "db-main");
        assert_eq!(sel.action, HomeAction::Pull);
    }

    #[test]
    fn test_confirm_without_selection_does_nothing() {
        let mut app = make_app();
        app.focused_panel = HomePanel::Actions;
        handle_home_key(&mut app, key(KeyCode::Enter));
        assert!(app.confirmed.is_none());
    }

    #[test]
    fn test_enter_on_projects_moves_to_actions() {
        let mut app = make_app();
        assert_eq!(app.focused_panel, HomePanel::Projects);
        handle_home_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.focused_panel, HomePanel::Actions);
    }

    #[test]
    fn test_tab_switches_to_actions() {
        let mut app = make_app();
        handle_home_key(&mut app, key(KeyCode::Tab));
        assert_eq!(app.focused_panel, HomePanel::Actions);
    }

    #[test]
    fn test_backtab_switches_to_projects() {
        let mut app = make_app();
        app.focused_panel = HomePanel::Actions;
        handle_home_key(&mut app, key(KeyCode::BackTab));
        assert_eq!(app.focused_panel, HomePanel::Projects);
    }

    #[test]
    fn test_right_left_arrows_switch_panels() {
        let mut app = make_app();
        handle_home_key(&mut app, key(KeyCode::Right));
        assert_eq!(app.focused_panel, HomePanel::Actions);
        handle_home_key(&mut app, key(KeyCode::Left));
        assert_eq!(app.focused_panel, HomePanel::Projects);
    }

    #[test]
    fn test_q_quits() {
        let mut app = make_app();
        handle_home_key(&mut app, key(KeyCode::Char('q')));
        assert!(app.quit);
    }

    #[test]
    fn test_ctrl_c_quits() {
        let mut app = make_app();
        handle_home_key(
            &mut app,
            key_with_mods(KeyCode::Char('c'), KeyModifiers::CONTROL),
        );
        assert!(app.quit);
    }

    #[test]
    fn test_space_toggles_in_projects_panel() {
        let mut app = make_app();
        handle_home_key(&mut app, key(KeyCode::Char(' ')));
        assert!(app.selected_set.contains(&0));
        handle_home_key(&mut app, key(KeyCode::Char(' ')));
        assert!(!app.selected_set.contains(&0));
    }

    #[test]
    fn test_space_does_nothing_in_actions_panel() {
        let mut app = make_app();
        app.focused_panel = HomePanel::Actions;
        handle_home_key(&mut app, key(KeyCode::Char(' ')));
        assert!(app.selected_set.is_empty());
    }

    #[test]
    fn test_g_and_shift_g_jump() {
        let mut app = make_app();
        handle_home_key(&mut app, key(KeyCode::Char('G')));
        assert_eq!(app.project_cursor, 2);
        handle_home_key(&mut app, key(KeyCode::Char('g')));
        assert_eq!(app.project_cursor, 0);
    }

    #[test]
    fn test_home_end_jump() {
        let mut app = make_app();
        handle_home_key(&mut app, key(KeyCode::End));
        assert_eq!(app.project_cursor, 2);
        handle_home_key(&mut app, key(KeyCode::Home));
        assert_eq!(app.project_cursor, 0);
    }

    #[test]
    fn test_action_selection() {
        let mut app = make_app();
        app.focused_panel = HomePanel::Actions;
        assert_eq!(app.selected_action(), HomeAction::Pull);
        handle_home_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.selected_action(), HomeAction::Up);
        handle_home_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.selected_action(), HomeAction::Rebuild);
    }

    #[test]
    fn test_empty_projects() {
        let mut app = HomeApp::new(vec![]);
        // Should not panic
        handle_home_key(&mut app, key(KeyCode::Char('j')));
        handle_home_key(&mut app, key(KeyCode::Char(' ')));
        handle_home_key(&mut app, key(KeyCode::Char('a')));
        assert_eq!(app.project_cursor, 0);
    }

    #[test]
    fn test_home_action_all_count() {
        assert_eq!(HomeAction::all().len(), 8);
    }

    /// Verify the HomeAction → ComposeCmd mapping is exhaustive and correct.
    /// Note: hlctrl_compose::model::ComposeCmd has no `label()` method, so we
    /// verify identity by matching on the enum variant directly.
    #[test]
    fn test_home_action_to_compose_cmd() {
        assert_eq!(HomeAction::Pull.to_compose_cmd(), ComposeCmd::Pull);
        assert_eq!(HomeAction::Up.to_compose_cmd(), ComposeCmd::Up);
        assert_eq!(
            HomeAction::Rebuild.to_compose_cmd(),
            ComposeCmd::Rebuild(Default::default())
        );
        assert_eq!(HomeAction::Stop.to_compose_cmd(), ComposeCmd::Stop);
        assert_eq!(HomeAction::Down.to_compose_cmd(), ComposeCmd::Down);
        assert_eq!(HomeAction::Restart.to_compose_cmd(), ComposeCmd::Restart);
        assert_eq!(HomeAction::Rm.to_compose_cmd(), ComposeCmd::Rm);
        assert_eq!(HomeAction::Rmi.to_compose_cmd(), ComposeCmd::Rmi);
    }

    #[test]
    fn test_confirm_with_non_default_action() {
        let mut app = make_app();
        app.selected_set.insert(0);
        app.focused_panel = HomePanel::Actions;
        handle_home_key(&mut app, key(KeyCode::Char('j')));
        assert_eq!(app.selected_action(), HomeAction::Up);
        handle_home_key(&mut app, key(KeyCode::Enter));
        assert!(app.confirmed.is_some());
        assert_eq!(app.confirmed.as_ref().unwrap().action, HomeAction::Up);
    }

    #[test]
    fn test_g_and_shift_g_in_actions_panel() {
        let mut app = make_app();
        app.focused_panel = HomePanel::Actions;
        handle_home_key(&mut app, key(KeyCode::Char('G')));
        assert_eq!(app.action_cursor, HomeAction::all().len() - 1);
        handle_home_key(&mut app, key(KeyCode::Char('g')));
        assert_eq!(app.action_cursor, 0);
    }

    #[test]
    fn test_home_end_in_actions_panel() {
        let mut app = make_app();
        app.focused_panel = HomePanel::Actions;
        handle_home_key(&mut app, key(KeyCode::End));
        assert_eq!(app.action_cursor, HomeAction::all().len() - 1);
        handle_home_key(&mut app, key(KeyCode::Home));
        assert_eq!(app.action_cursor, 0);
    }

    #[test]
    fn test_select_all_then_confirm() {
        let mut app = make_app();
        handle_home_key(&mut app, key(KeyCode::Char('a')));
        assert_eq!(app.selected_set.len(), 3);
        app.focused_panel = HomePanel::Actions;
        handle_home_key(&mut app, key(KeyCode::Enter));
        assert!(app.confirmed.is_some());
        assert_eq!(app.confirmed.as_ref().unwrap().projects.len(), 3);
    }

    #[test]
    fn test_a_and_shift_a_key_wiring() {
        let mut app = make_app();
        handle_home_key(&mut app, key(KeyCode::Char('a')));
        assert_eq!(app.selected_set.len(), 3);
        handle_home_key(&mut app, key(KeyCode::Char('A')));
        assert!(app.selected_set.is_empty());
    }
}
