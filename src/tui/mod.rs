pub mod event;
pub mod home;
pub mod home_ui;
pub mod ui;
pub mod widgets;

use crate::runner::RunEvent;
use ratatui::layout::Rect;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq)]
pub enum AppMode {
    Running,
    Complete,
    BackToHome,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FocusPane {
    Table,
    Log(usize),
}

#[derive(Debug, Clone, PartialEq)]
pub enum ProjectStatus {
    Queued,
    Waiting,
    Running,
    Success,
    Failed { exit_code: i32 },
    Skipped,
}

#[derive(Debug, Clone)]
pub struct OutputLine {
    pub text: String,
    #[allow(dead_code)]
    pub is_stderr: bool,
    pub timestamp: Instant,
}

#[derive(Debug, Clone)]
pub struct LayerProgress {
    pub id: String,
    pub phase: String,
    pub current: u64,
    pub total: u64,
    pub percent: u8,
    pub done: bool,
}

#[derive(Debug, Clone)]
pub struct ImageProgress {
    pub image_ref: String,
    pub layers: Vec<LayerProgress>,
    pub done: bool,
    pub phase: String,
}

#[derive(Debug)]
pub struct ProjectState {
    pub key: String,
    pub status: ProjectStatus,
    pub output_lines: Vec<OutputLine>,
    pub image_progress: Vec<ImageProgress>,
    pub duration: Option<Duration>,
    pub containers_affected: usize,
    pub worker_slot: Option<usize>,
    pub started_at: Option<Instant>,
}

impl ProjectState {
    /// Total line count for the log/progress view, used for scroll clamping.
    pub fn progress_line_count(&self) -> usize {
        if self.image_progress.is_empty() {
            return self.output_lines.len();
        }
        let mut count = 0;
        for img in &self.image_progress {
            count += 1; // image header line
            if !img.done {
                count += img.layers.len(); // one line per active layer
            }
        }
        // Also count any raw output lines
        count += self.output_lines.len();
        count
    }
}

/// Cached layout areas for mouse hit-testing, updated each frame by draw().
#[derive(Debug, Clone, Default)]
pub struct TuiAreas {
    pub log_panels: Vec<Rect>,
    pub summary: Rect,
}

impl TuiAreas {
    /// Return the log panel index at the given terminal position.
    pub fn log_panel_at(&self, col: u16, row: u16) -> Option<usize> {
        self.log_panels
            .iter()
            .position(|r| col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height)
    }

    /// Whether the position is inside the summary table area.
    pub fn summary_contains(&self, col: u16, row: u16) -> bool {
        let r = &self.summary;
        col >= r.x && col < r.x + r.width && row >= r.y && row < r.y + r.height
    }
}

pub struct App {
    pub mode: AppMode,
    pub projects: Vec<ProjectState>,
    pub selected_index: usize,
    pub log_scrolls: Vec<usize>,
    pub focus: FocusPane,
    pub command_label: String,
    pub start_time: Instant,
    pub completed_at: Option<Instant>,
    pub event_rx: mpsc::Receiver<RunEvent>,
    pub show_info: bool,
    pub concurrency: usize,
    pub pane_targets: Vec<Option<usize>>,
    pub layout_columns: usize,
    pub layout_rows: usize,
    /// Last known visible height per pane (updated each render), used to clamp scroll.
    pub pane_visible_heights: Vec<usize>,
    /// Cached layout rects, updated each frame
    pub tui_areas: TuiAreas,
}

impl App {
    pub fn new(
        project_keys: Vec<String>,
        command_label: String,
        event_rx: mpsc::Receiver<RunEvent>,
        concurrency: usize,
        layout_columns: usize,
        layout_rows: usize,
    ) -> Self {
        let pane_count = layout_columns * layout_rows;
        let projects = project_keys
            .into_iter()
            .map(|key| ProjectState {
                key,
                status: ProjectStatus::Queued,
                output_lines: Vec::new(),
                image_progress: Vec::new(),
                duration: None,
                containers_affected: 0,
                worker_slot: None,
                started_at: None,
            })
            .collect();

        Self {
            mode: AppMode::Running,
            projects,
            selected_index: 0,
            log_scrolls: vec![0; pane_count],
            focus: FocusPane::Table,
            command_label,
            start_time: Instant::now(),
            completed_at: None,
            event_rx,
            show_info: false,
            concurrency,
            pane_targets: vec![None; pane_count],
            layout_columns,
            layout_rows,
            pane_visible_heights: vec![0; pane_count],
            tui_areas: TuiAreas::default(),
        }
    }

    pub fn pane_count(&self) -> usize {
        self.layout_columns * self.layout_rows
    }

    pub fn is_complete(&self) -> bool {
        self.mode == AppMode::Complete
    }

    pub fn progress(&self) -> (usize, usize) {
        let done = self
            .projects
            .iter()
            .filter(|p| {
                matches!(
                    p.status,
                    ProjectStatus::Success | ProjectStatus::Failed { .. } | ProjectStatus::Skipped
                )
            })
            .count();
        (done, self.projects.len())
    }

    pub fn succeeded_count(&self) -> usize {
        self.projects
            .iter()
            .filter(|p| p.status == ProjectStatus::Success)
            .count()
    }

    pub fn failed_count(&self) -> usize {
        self.projects
            .iter()
            .filter(|p| matches!(p.status, ProjectStatus::Failed { .. }))
            .count()
    }

    pub fn find_project_mut(&mut self, project_key: &str) -> Option<&mut ProjectState> {
        self.projects.iter_mut().find(|p| p.key == project_key)
    }

    fn project_index(&self, project_key: &str) -> Option<usize> {
        self.projects.iter().position(|p| p.key == project_key)
    }

    /// Get the key of the currently selected project.
    pub fn selected_project_key(&self) -> Option<&str> {
        self.projects.get(self.selected_index).map(|p| p.key.as_str())
    }

    fn update_pane_target(&mut self, idx: usize) {
        if idx == self.selected_index {
            return;
        }
        // Find a pane (1..N) that isn't already showing this project, or pick
        // the least-recently-assigned one.
        let pane_count = self.pane_count();
        if pane_count <= 1 {
            return;
        }
        // Check if already targeted by some pane
        for p in 1..pane_count {
            if self.pane_targets[p] == Some(idx) {
                return;
            }
        }
        // Find an empty pane slot first
        for p in 1..pane_count {
            if self.pane_targets[p].is_none() {
                self.pane_targets[p] = Some(idx);
                self.log_scrolls[p] = 0;
                return;
            }
        }
        // All panes occupied — overwrite pane 1 (round-robin could be fancier)
        // Find the pane whose target is no longer active
        for p in 1..pane_count {
            if let Some(target_idx) = self.pane_targets[p]
                && target_idx < self.projects.len()
                && !matches!(
                    self.projects[target_idx].status,
                    ProjectStatus::Running | ProjectStatus::Queued | ProjectStatus::Waiting
                )
            {
                self.pane_targets[p] = Some(idx);
                self.log_scrolls[p] = 0;
                return;
            }
        }
        // Last resort: overwrite pane 1
        self.pane_targets[1] = Some(idx);
        self.log_scrolls[1] = 0;
    }

    pub fn handle_docker_event(&mut self, event: RunEvent) {
        match event {
            RunEvent::Started { project_key, worker_slot } => {
                let idx = self.project_index(&project_key);
                if let Some(project) = self.find_project_mut(&project_key) {
                    project.status = ProjectStatus::Running;
                    project.worker_slot = Some(worker_slot);
                    project.started_at = Some(Instant::now());
                }
                if let Some(idx) = idx {
                    self.update_pane_target(idx);
                }
            }
            RunEvent::Waiting { project_key } => {
                if let Some(project) = self.find_project_mut(&project_key) {
                    project.status = ProjectStatus::Waiting;
                }
            }
            RunEvent::Skipped { project_key } => {
                if let Some(project) = self.find_project_mut(&project_key) {
                    project.status = ProjectStatus::Skipped;
                }
                self.check_all_done();
            }
            RunEvent::Output {
                project_key,
                line,
                is_stderr,
            } => {
                let idx = self.project_index(&project_key);
                let is_running = self.projects.iter().any(|p| {
                    p.key == project_key && p.status == ProjectStatus::Running
                });
                if let Some(project) = self.find_project_mut(&project_key) {
                    project.output_lines.push(OutputLine {
                        text: line,
                        is_stderr,
                        timestamp: Instant::now(),
                    });
                }
                if let Some(idx) = idx
                    && is_running
                {
                    self.update_pane_target(idx);
                }
            }
            RunEvent::Progress {
                project_key,
                id,
                parent_id,
                status,
                text,
                current,
                total,
                percent,
            } => {
                if let Some(project) = self.find_project_mut(&project_key) {
                    let done = status == "Done";
                    match parent_id {
                        None => {
                            // Image/container-level event
                            if let Some(img) = project
                                .image_progress
                                .iter_mut()
                                .find(|i| i.image_ref == id)
                            {
                                img.phase = text;
                                img.done = done;
                            } else {
                                project.image_progress.push(ImageProgress {
                                    image_ref: id,
                                    layers: Vec::new(),
                                    done,
                                    phase: text,
                                });
                            }
                        }
                        Some(parent) => {
                            // Layer-level event — find or create parent image
                            let img = if let Some(pos) = project
                                .image_progress
                                .iter()
                                .position(|i| i.image_ref == parent)
                            {
                                &mut project.image_progress[pos]
                            } else {
                                project.image_progress.push(ImageProgress {
                                    image_ref: parent,
                                    layers: Vec::new(),
                                    done: false,
                                    phase: String::new(),
                                });
                                project.image_progress.last_mut().unwrap()
                            };

                            if let Some(layer) =
                                img.layers.iter_mut().find(|l| l.id == id)
                            {
                                layer.phase = text;
                                layer.current = current.unwrap_or(layer.current);
                                layer.total = total.unwrap_or(layer.total);
                                layer.percent = percent.unwrap_or(layer.percent);
                                layer.done = done;
                            } else {
                                img.layers.push(LayerProgress {
                                    id,
                                    phase: text,
                                    current: current.unwrap_or(0),
                                    total: total.unwrap_or(0),
                                    percent: percent.unwrap_or(0),
                                    done,
                                });
                            }
                        }
                    }
                }
            }
            RunEvent::Completed { result } => {
                if let Some(project) = self.find_project_mut(&result.project_key) {
                    project.status = if result.success {
                        ProjectStatus::Success
                    } else {
                        ProjectStatus::Failed {
                            exit_code: result.exit_code,
                        }
                    };
                    project.duration = Some(result.duration);
                    project.containers_affected = result.containers_affected;
                }
                self.check_all_done();
            }
        }
    }

    fn check_all_done(&mut self) {
        let all_done = self.projects.iter().all(|p| {
            matches!(
                p.status,
                ProjectStatus::Success | ProjectStatus::Failed { .. } | ProjectStatus::Skipped
            )
        });
        if all_done {
            self.completed_at = Some(Instant::now());
            self.mode = AppMode::Complete;
            // If focused on a non-primary log pane, snap back to table
            if let FocusPane::Log(n) = self.focus
                && n > 0
            {
                self.focus = FocusPane::Table;
            }
            crate::notify::send_completion_notification(
                self.succeeded_count(),
                self.failed_count(),
                self.projects.len(),
            );
        }
    }

    // Navigation methods — no longer reset scroll
    pub fn select_next(&mut self) {
        if !self.projects.is_empty() {
            self.selected_index = (self.selected_index + 1).min(self.projects.len() - 1);
            self.reset_log_scrolls();
        }
    }

    pub fn select_prev(&mut self) {
        self.selected_index = self.selected_index.saturating_sub(1);
        self.reset_log_scrolls();
    }

    pub fn select_first(&mut self) {
        self.selected_index = 0;
        self.reset_log_scrolls();
    }

    pub fn select_last(&mut self) {
        if !self.projects.is_empty() {
            self.selected_index = self.projects.len() - 1;
            self.reset_log_scrolls();
        }
    }

    pub fn select_next_running(&mut self) {
        let start = self.selected_index;
        for i in 1..self.projects.len() {
            let idx = (start + i) % self.projects.len();
            if matches!(
                self.projects[idx].status,
                ProjectStatus::Running | ProjectStatus::Queued | ProjectStatus::Waiting
            ) {
                self.selected_index = idx;
                self.reset_log_scrolls();
                return;
            }
        }
    }

    fn reset_log_scrolls(&mut self) {
        for s in &mut self.log_scrolls {
            *s = 0;
        }
    }

    pub fn cycle_focus(&mut self) {
        let pane_count = self.pane_count();
        self.focus = match self.focus {
            FocusPane::Table => FocusPane::Log(0),
            FocusPane::Log(n) => {
                let next = n + 1;
                if next >= pane_count || self.is_complete() {
                    FocusPane::Table
                } else {
                    FocusPane::Log(next)
                }
            }
        };
    }

    /// Returns the project index to show in pane `pane` (0 = selected project, 1..N = auto-assigned).
    pub fn pane_project_index(&self, pane: usize) -> Option<usize> {
        if self.projects.is_empty() {
            return None;
        }
        if pane == 0 {
            return Some(self.selected_index);
        }
        // Use tracked target if still active
        if let Some(idx) = self.pane_targets.get(pane).copied().flatten()
            && idx < self.projects.len()
            && idx != self.selected_index
            && matches!(
                self.projects[idx].status,
                ProjectStatus::Running | ProjectStatus::Queued | ProjectStatus::Waiting
            )
        {
            return Some(idx);
        }
        // Fallback: scan for next active project not already shown in other panes
        let shown: Vec<Option<usize>> = (0..pane)
            .map(|p| self.pane_project_index(p))
            .collect();
        for i in 1..self.projects.len() {
            let idx = (self.selected_index + i) % self.projects.len();
            if matches!(
                self.projects[idx].status,
                ProjectStatus::Running | ProjectStatus::Queued | ProjectStatus::Waiting
            ) && !shown.contains(&Some(idx))
            {
                return Some(idx);
            }
        }
        None
    }

    /// Clamp scroll offset for a pane so it doesn't exceed content.
    /// Only clamps after the first render (when visible height is known).
    fn clamp_scroll(&mut self, pane: usize) {
        let visible = self.pane_visible_heights.get(pane).copied().unwrap_or(0);
        if visible == 0 {
            return; // Haven't rendered yet, can't clamp
        }
        let project_idx = self.pane_project_index(pane);
        let total_lines = project_idx
            .and_then(|i| self.projects.get(i))
            .map(|p| p.progress_line_count())
            .unwrap_or(0);
        let max = total_lines.saturating_sub(visible);
        if let Some(s) = self.log_scrolls.get_mut(pane) {
            *s = (*s).min(max);
        }
    }

    pub fn scroll_pane_down(&mut self, pane: usize) {
        if let Some(s) = self.log_scrolls.get_mut(pane) {
            *s += 3;
        }
        self.clamp_scroll(pane);
    }

    pub fn scroll_pane_up(&mut self, pane: usize) {
        if let Some(s) = self.log_scrolls.get_mut(pane) {
            *s = s.saturating_sub(3);
        }
    }

    pub fn scroll_pane_down_page(&mut self, pane: usize) {
        if let Some(s) = self.log_scrolls.get_mut(pane) {
            *s += 15;
        }
        self.clamp_scroll(pane);
    }

    pub fn scroll_pane_up_page(&mut self, pane: usize) {
        if let Some(s) = self.log_scrolls.get_mut(pane) {
            *s = s.saturating_sub(15);
        }
    }

    pub fn scroll_focused_down(&mut self) {
        match self.focus {
            FocusPane::Table => self.scroll_pane_down(0),
            FocusPane::Log(n) => self.scroll_pane_down(n),
        }
    }

    pub fn scroll_focused_up(&mut self) {
        match self.focus {
            FocusPane::Table => self.scroll_pane_up(0),
            FocusPane::Log(n) => self.scroll_pane_up(n),
        }
    }

    pub fn scroll_focused_down_page(&mut self) {
        match self.focus {
            FocusPane::Table => self.scroll_pane_down_page(0),
            FocusPane::Log(n) => self.scroll_pane_down_page(n),
        }
    }

    pub fn scroll_focused_up_page(&mut self) {
        match self.focus {
            FocusPane::Table => self.scroll_pane_up_page(0),
            FocusPane::Log(n) => self.scroll_pane_up_page(n),
        }
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docker::ComposeResult;

    fn make_app(keys: &[&str]) -> App {
        let (_tx, rx) = tokio::sync::mpsc::channel(16);
        App::new(
            keys.iter().map(|k| k.to_string()).collect(),
            "pull".to_string(),
            rx,
            2,
            2,
            1,
        )
    }

    #[test]
    fn test_new_initializes_all_queued() {
        let app = make_app(&["a", "b", "c"]);
        assert_eq!(app.projects.len(), 3);
        assert!(app.projects.iter().all(|p| p.status == ProjectStatus::Queued));
        assert_eq!(app.mode, AppMode::Running);
        assert_eq!(app.selected_index, 0);
        assert_eq!(app.pane_count(), 2);
    }

    #[test]
    fn test_progress_none_done() {
        let app = make_app(&["a", "b", "c"]);
        assert_eq!(app.progress(), (0, 3));
    }

    #[test]
    fn test_progress_partial() {
        let mut app = make_app(&["a", "b", "c"]);
        app.projects[0].status = ProjectStatus::Success;
        app.projects[1].status = ProjectStatus::Failed { exit_code: 1 };
        assert_eq!(app.progress(), (2, 3));
    }

    #[test]
    fn test_succeeded_and_failed_counts() {
        let mut app = make_app(&["a", "b", "c", "d"]);
        app.projects[0].status = ProjectStatus::Success;
        app.projects[1].status = ProjectStatus::Success;
        app.projects[2].status = ProjectStatus::Failed { exit_code: 1 };
        assert_eq!(app.succeeded_count(), 2);
        assert_eq!(app.failed_count(), 1);
    }

    #[test]
    fn test_is_complete() {
        let mut app = make_app(&["a"]);
        assert!(!app.is_complete());
        app.mode = AppMode::Complete;
        assert!(app.is_complete());
    }

    #[test]
    fn test_select_next_clamps() {
        let mut app = make_app(&["a", "b", "c"]);
        assert_eq!(app.selected_index, 0);
        app.select_next();
        assert_eq!(app.selected_index, 1);
        app.select_next();
        assert_eq!(app.selected_index, 2);
        app.select_next(); // at end, should stay
        assert_eq!(app.selected_index, 2);
    }

    #[test]
    fn test_select_prev_clamps() {
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 1;
        app.select_prev();
        assert_eq!(app.selected_index, 0);
        app.select_prev(); // at start, should stay
        assert_eq!(app.selected_index, 0);
    }

    #[test]
    fn test_select_first_and_last() {
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 1;
        app.select_first();
        assert_eq!(app.selected_index, 0);
        app.select_last();
        assert_eq!(app.selected_index, 2);
    }

    #[test]
    fn test_select_next_running_wraps() {
        let mut app = make_app(&["a", "b", "c", "d"]);
        app.projects[0].status = ProjectStatus::Success;
        app.projects[1].status = ProjectStatus::Success;
        app.projects[2].status = ProjectStatus::Running;
        app.projects[3].status = ProjectStatus::Queued;

        app.selected_index = 0;
        app.select_next_running();
        assert_eq!(app.selected_index, 2);

        app.select_next_running();
        assert_eq!(app.selected_index, 3);

        app.select_next_running();
        assert_eq!(app.selected_index, 2);
    }

    #[test]
    fn test_select_next_running_no_running() {
        let mut app = make_app(&["a", "b"]);
        app.projects[0].status = ProjectStatus::Success;
        app.projects[1].status = ProjectStatus::Success;
        app.selected_index = 0;
        app.select_next_running();
        assert_eq!(app.selected_index, 0);
    }

    #[test]
    fn test_cycle_focus() {
        let mut app = make_app(&["a"]);
        assert_eq!(app.focus, FocusPane::Table);
        app.cycle_focus();
        assert_eq!(app.focus, FocusPane::Log(0));
        app.cycle_focus();
        assert_eq!(app.focus, FocusPane::Log(1));
        app.cycle_focus();
        assert_eq!(app.focus, FocusPane::Table);
    }

    #[test]
    fn test_pane_project_index() {
        let mut app = make_app(&["a", "b", "c", "d"]);
        app.projects[0].status = ProjectStatus::Success;
        app.projects[1].status = ProjectStatus::Running;
        app.projects[2].status = ProjectStatus::Success;
        app.projects[3].status = ProjectStatus::Queued;

        // Pane 0 always returns selected_index
        app.selected_index = 0;
        assert_eq!(app.pane_project_index(0), Some(0));

        // Pane 1: from selected_index 0, next active is index 1
        assert_eq!(app.pane_project_index(1), Some(1));

        // From selected_index 1, pane 1 next active is index 3
        app.selected_index = 1;
        assert_eq!(app.pane_project_index(1), Some(3));

        // From selected_index 3, wraps to index 1
        app.selected_index = 3;
        assert_eq!(app.pane_project_index(1), Some(1));
    }

    #[test]
    fn test_pane_project_index_none_when_no_active() {
        let mut app = make_app(&["a", "b"]);
        app.projects[0].status = ProjectStatus::Success;
        app.projects[1].status = ProjectStatus::Success;
        // Pane 0 still returns selected
        assert_eq!(app.pane_project_index(0), Some(0));
        // Pane 1 has no active project
        assert_eq!(app.pane_project_index(1), None);
    }

    #[test]
    fn test_scroll_panes() {
        let mut app = make_app(&["a"]);
        assert_eq!(app.log_scrolls[0], 0);
        assert_eq!(app.log_scrolls[1], 0);

        app.scroll_pane_down(0);
        assert_eq!(app.log_scrolls[0], 3);
        app.scroll_pane_down(0);
        assert_eq!(app.log_scrolls[0], 6);
        app.scroll_pane_up(0);
        assert_eq!(app.log_scrolls[0], 3);
        app.scroll_pane_up(0);
        assert_eq!(app.log_scrolls[0], 0);
        app.scroll_pane_up(0); // doesn't go below 0
        assert_eq!(app.log_scrolls[0], 0);

        app.scroll_pane_down(1);
        assert_eq!(app.log_scrolls[1], 3);
        app.scroll_pane_up(1);
        assert_eq!(app.log_scrolls[1], 0);
        app.scroll_pane_up(1);
        assert_eq!(app.log_scrolls[1], 0);
    }

    #[test]
    fn test_scroll_pane_page() {
        let mut app = make_app(&["a"]);
        app.scroll_pane_down_page(0);
        assert_eq!(app.log_scrolls[0], 15);
        app.scroll_pane_down_page(0);
        assert_eq!(app.log_scrolls[0], 30);
        app.scroll_pane_up_page(0);
        assert_eq!(app.log_scrolls[0], 15);
        app.scroll_pane_up_page(0);
        assert_eq!(app.log_scrolls[0], 0);
        app.scroll_pane_up_page(0); // doesn't go below 0
        assert_eq!(app.log_scrolls[0], 0);
    }

    #[test]
    fn test_scroll_clamps_at_content_boundary() {
        let mut app = make_app(&["a"]);
        // Simulate 10 output lines and a visible height of 5
        for i in 0..10 {
            app.projects[0].output_lines.push(OutputLine {
                text: format!("line {}", i),
                is_stderr: false,
                timestamp: Instant::now(),
            });
        }
        app.pane_visible_heights[0] = 5;
        // max_scroll = 10 - 5 = 5
        app.scroll_pane_down(0);
        assert_eq!(app.log_scrolls[0], 3);
        app.scroll_pane_down(0);
        assert_eq!(app.log_scrolls[0], 5); // clamped at max, not 6
        app.scroll_pane_down(0);
        assert_eq!(app.log_scrolls[0], 5); // stays clamped
    }

    #[test]
    fn test_scroll_page_clamps_at_content_boundary() {
        let mut app = make_app(&["a"]);
        for i in 0..20 {
            app.projects[0].output_lines.push(OutputLine {
                text: format!("line {}", i),
                is_stderr: false,
                timestamp: Instant::now(),
            });
        }
        app.pane_visible_heights[0] = 10;
        // max_scroll = 20 - 10 = 10
        app.scroll_pane_down_page(0);
        assert_eq!(app.log_scrolls[0], 10); // clamped at max, not 15
    }

    #[test]
    fn test_navigation_does_not_reset_scroll() {
        let mut app = make_app(&["a", "b", "c"]);
        app.log_scrolls[0] = 5;
        app.log_scrolls[1] = 3;
        app.select_next();
        assert_eq!(app.log_scrolls[0], 0);
        assert_eq!(app.log_scrolls[1], 0);

        app.log_scrolls[0] = 5;
        app.log_scrolls[1] = 3;
        app.select_prev();
        assert_eq!(app.log_scrolls[0], 0);
        assert_eq!(app.log_scrolls[1], 0);

        app.log_scrolls[0] = 5;
        app.log_scrolls[1] = 3;
        app.select_first();
        assert_eq!(app.log_scrolls[0], 0);
        assert_eq!(app.log_scrolls[1], 0);

        app.log_scrolls[0] = 5;
        app.log_scrolls[1] = 3;
        app.select_last();
        assert_eq!(app.log_scrolls[0], 0);
        assert_eq!(app.log_scrolls[1], 0);
    }

    #[test]
    fn test_handle_started_event() {
        let mut app = make_app(&["a", "b"]);
        app.handle_docker_event(RunEvent::Started {
            project_key: "a".to_string(),
            worker_slot: 0,
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Running);
        assert_eq!(app.projects[1].status, ProjectStatus::Queued);
        assert_eq!(app.projects[0].worker_slot, Some(0));
    }

    #[test]
    fn test_handle_output_event() {
        let mut app = make_app(&["a"]);
        app.handle_docker_event(RunEvent::Output {
            project_key: "a".to_string(),
            line: "Pulling image...".to_string(),
            is_stderr: false,
        });
        app.handle_docker_event(RunEvent::Output {
            project_key: "a".to_string(),
            line: "Warning: slow".to_string(),
            is_stderr: true,
        });
        assert_eq!(app.projects[0].output_lines.len(), 2);
        assert!(!app.projects[0].output_lines[0].is_stderr);
        assert!(app.projects[0].output_lines[1].is_stderr);
        assert_eq!(app.projects[0].output_lines[0].text, "Pulling image...");
    }

    #[test]
    fn test_handle_completed_success() {
        let mut app = make_app(&["a", "b"]);
        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "a".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration: std::time::Duration::from_secs(2),
                containers_affected: 3,
            },
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Success);
        assert_eq!(app.projects[0].containers_affected, 3);
        assert_eq!(
            app.projects[0].duration,
            Some(std::time::Duration::from_secs(2))
        );
        assert_eq!(app.mode, AppMode::Running); // b still queued
    }

    #[test]
    fn test_handle_completed_failure() {
        let mut app = make_app(&["a"]);
        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "a".to_string(),
                success: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "error".to_string(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 0,
            },
        });
        assert_eq!(
            app.projects[0].status,
            ProjectStatus::Failed { exit_code: 1 }
        );
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_all_completed_sets_mode_complete() {
        let mut app = make_app(&["a", "b"]);
        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "a".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 1,
            },
        });
        assert_eq!(app.mode, AppMode::Running);

        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "b".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 1,
            },
        });
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_output_line_timestamp_relative_to_start() {
        let mut app = make_app(&["a"]);
        let start = app.start_time;

        app.handle_docker_event(RunEvent::Output {
            project_key: "a".to_string(),
            line: "hello".to_string(),
            is_stderr: false,
        });

        let line = &app.projects[0].output_lines[0];
        let relative = line.timestamp.duration_since(start);
        assert!(relative.as_secs() < 1);
    }

    #[test]
    fn test_is_complete_reflects_all_done() {
        let mut app = make_app(&["a", "b"]);
        assert!(!app.is_complete());

        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "a".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 1,
            },
        });
        assert!(!app.is_complete());

        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "b".to_string(),
                success: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "err".to_string(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 0,
            },
        });
        assert!(app.is_complete());
    }

    #[test]
    fn test_handle_waiting_event() {
        let mut app = make_app(&["a", "b"]);
        app.handle_docker_event(RunEvent::Waiting {
            project_key: "b".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Queued);
        assert_eq!(app.projects[1].status, ProjectStatus::Waiting);
        assert_eq!(app.mode, AppMode::Running);
    }

    #[test]
    fn test_handle_skipped_event() {
        let mut app = make_app(&["a", "b"]);
        app.handle_docker_event(RunEvent::Skipped {
            project_key: "b".to_string(),
        });
        assert_eq!(app.projects[1].status, ProjectStatus::Skipped);
        assert_eq!(app.mode, AppMode::Running); // a still queued
    }

    #[test]
    fn test_skipped_counts_as_done_in_progress() {
        let mut app = make_app(&["a", "b", "c"]);
        app.projects[0].status = ProjectStatus::Success;
        app.projects[1].status = ProjectStatus::Skipped;
        assert_eq!(app.progress(), (2, 3));
    }

    #[test]
    fn test_all_skipped_sets_mode_complete() {
        let mut app = make_app(&["a", "b"]);
        app.handle_docker_event(RunEvent::Skipped {
            project_key: "a".to_string(),
        });
        assert_eq!(app.mode, AppMode::Running);
        app.handle_docker_event(RunEvent::Skipped {
            project_key: "b".to_string(),
        });
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_completed_and_skipped_sets_mode_complete() {
        let mut app = make_app(&["a", "b"]);
        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "a".to_string(),
                success: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: "error".to_string(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 0,
            },
        });
        assert_eq!(app.mode, AppMode::Running);
        app.handle_docker_event(RunEvent::Skipped {
            project_key: "b".to_string(),
        });
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_select_next_running_includes_waiting() {
        let mut app = make_app(&["a", "b", "c", "d"]);
        app.projects[0].status = ProjectStatus::Success;
        app.projects[1].status = ProjectStatus::Skipped;
        app.projects[2].status = ProjectStatus::Waiting;
        app.projects[3].status = ProjectStatus::Running;

        app.selected_index = 0;
        app.select_next_running();
        assert_eq!(app.selected_index, 2);

        app.select_next_running();
        assert_eq!(app.selected_index, 3);

        app.select_next_running();
        assert_eq!(app.selected_index, 2);
    }

    #[test]
    fn test_select_next_running_skips_skipped() {
        let mut app = make_app(&["a", "b", "c"]);
        app.projects[0].status = ProjectStatus::Skipped;
        app.projects[1].status = ProjectStatus::Skipped;
        app.projects[2].status = ProjectStatus::Running;

        app.selected_index = 0;
        app.select_next_running();
        assert_eq!(app.selected_index, 2);
    }

    #[test]
    fn test_handle_waiting_then_started_then_completed() {
        let mut app = make_app(&["a"]);
        assert_eq!(app.projects[0].status, ProjectStatus::Queued);

        app.handle_docker_event(RunEvent::Waiting {
            project_key: "a".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Waiting);

        app.handle_docker_event(RunEvent::Started {
            project_key: "a".to_string(),
            worker_slot: 0,
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Running);

        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "a".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 2,
            },
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Success);
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_handle_waiting_then_skipped() {
        let mut app = make_app(&["a"]);
        app.handle_docker_event(RunEvent::Waiting {
            project_key: "a".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Waiting);

        app.handle_docker_event(RunEvent::Skipped {
            project_key: "a".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Skipped);
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_handle_waiting_unknown_project_ignored() {
        let mut app = make_app(&["a"]);
        app.handle_docker_event(RunEvent::Waiting {
            project_key: "nonexistent".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Queued);
    }

    #[test]
    fn test_handle_skipped_unknown_project_ignored() {
        let mut app = make_app(&["a"]);
        app.handle_docker_event(RunEvent::Skipped {
            project_key: "nonexistent".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Queued);
        assert_eq!(app.mode, AppMode::Running);
    }

    // --- update_pane_target branch coverage ---

    #[test]
    fn test_pane_target_selected_project_not_assigned() {
        // Starting a project at selected_index should NOT assign it to pane 1
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 0;
        app.handle_docker_event(RunEvent::Started {
            project_key: "a".to_string(),
            worker_slot: 0,
        });
        // Pane targets[1] should remain None (project 0 is already in pane 0 via selected_index)
        assert_eq!(app.pane_targets[1], None);
    }

    #[test]
    fn test_pane_target_non_selected_fills_empty_slot() {
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 0;
        app.handle_docker_event(RunEvent::Started {
            project_key: "b".to_string(),
            worker_slot: 1,
        });
        // b is index 1, not selected, should fill pane_targets[1]
        assert_eq!(app.pane_targets[1], Some(1));
    }

    #[test]
    fn test_pane_target_already_targeted_no_change() {
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 0;
        // First start assigns b to pane 1
        app.handle_docker_event(RunEvent::Started {
            project_key: "b".to_string(),
            worker_slot: 0,
        });
        assert_eq!(app.pane_targets[1], Some(1));
        // Output event for b — already targeted, no change
        app.projects[1].status = ProjectStatus::Running;
        app.handle_docker_event(RunEvent::Output {
            project_key: "b".to_string(),
            line: "test".to_string(),
            is_stderr: false,
        });
        assert_eq!(app.pane_targets[1], Some(1));
    }

    #[test]
    fn test_pane_target_stale_slot_overwritten() {
        // With 2 panes (default make_app: 2 columns * 1 row = 2 panes)
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 0;
        // Start b — fills pane 1
        app.handle_docker_event(RunEvent::Started {
            project_key: "b".to_string(),
            worker_slot: 0,
        });
        assert_eq!(app.pane_targets[1], Some(1));
        // Complete b — it's no longer active
        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "b".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 1,
            },
        });
        // Start c — should overwrite stale pane 1 slot
        app.handle_docker_event(RunEvent::Started {
            project_key: "c".to_string(),
            worker_slot: 1,
        });
        assert_eq!(app.pane_targets[1], Some(2));
    }

    #[test]
    fn test_pane_target_all_active_last_resort_overwrite() {
        // Create app with 3 panes (3 columns * 1 row)
        let (_tx, rx) = tokio::sync::mpsc::channel(16);
        let mut app = App::new(
            vec!["a", "b", "c", "d"]
                .into_iter()
                .map(|s| s.to_string())
                .collect(),
            "pull".to_string(),
            rx,
            4,
            3,
            1,
        );
        app.selected_index = 0;
        // Start b and c — fills panes 1 and 2
        app.handle_docker_event(RunEvent::Started {
            project_key: "b".to_string(),
            worker_slot: 0,
        });
        app.handle_docker_event(RunEvent::Started {
            project_key: "c".to_string(),
            worker_slot: 1,
        });
        assert_eq!(app.pane_targets[1], Some(1));
        assert_eq!(app.pane_targets[2], Some(2));
        // Start d — all slots occupied by active projects, last resort overwrites pane 1
        app.handle_docker_event(RunEvent::Started {
            project_key: "d".to_string(),
            worker_slot: 2,
        });
        assert_eq!(app.pane_targets[1], Some(3));
    }

    // --- check_all_done focus snap ---

    #[test]
    fn test_focus_snap_log1_to_table_on_complete() {
        let mut app = make_app(&["a"]);
        app.focus = FocusPane::Log(1);
        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "a".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 1,
            },
        });
        assert_eq!(app.mode, AppMode::Complete);
        assert_eq!(app.focus, FocusPane::Table);
    }

    #[test]
    fn test_focus_stays_on_log0_on_complete() {
        let mut app = make_app(&["a"]);
        app.focus = FocusPane::Log(0);
        app.handle_docker_event(RunEvent::Completed {
            result: ComposeResult {
                project_key: "a".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration: std::time::Duration::from_secs(1),
                containers_affected: 1,
            },
        });
        assert_eq!(app.mode, AppMode::Complete);
        assert_eq!(app.focus, FocusPane::Log(0));
    }

    #[test]
    fn test_handle_event_unknown_project_ignored() {
        let mut app = make_app(&["a"]);
        app.handle_docker_event(RunEvent::Started {
            project_key: "nonexistent".to_string(),
            worker_slot: 0,
        });
        app.handle_docker_event(RunEvent::Output {
            project_key: "nonexistent".to_string(),
            line: "test".to_string(),
            is_stderr: false,
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Queued);
    }

    #[test]
    fn test_tui_areas_log_panel_at() {
        let areas = TuiAreas {
            log_panels: vec![
                Rect::new(0, 0, 40, 10),
                Rect::new(40, 0, 40, 10),
            ],
            summary: Rect::new(0, 10, 80, 5),
        };
        assert_eq!(areas.log_panel_at(5, 5), Some(0));
        assert_eq!(areas.log_panel_at(45, 5), Some(1));
        assert_eq!(areas.log_panel_at(5, 12), None);
    }

    #[test]
    fn test_tui_areas_summary_contains() {
        let areas = TuiAreas {
            log_panels: vec![],
            summary: Rect::new(0, 10, 80, 5),
        };
        assert!(areas.summary_contains(5, 12));
        assert!(!areas.summary_contains(5, 5));
        assert!(!areas.summary_contains(5, 16)); // outside bottom
    }
}
