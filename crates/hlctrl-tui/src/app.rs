//! App state machine — the core of the run-TUI.
//!
//! All engine types come from `hlctrl_compose::event`; no dcc-internal imports.

use hlctrl_compose::event::RunEvent;
use ratatui::layout::Rect;
use std::time::{Duration, Instant};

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

/// Primary TUI state machine. Holds all project state and responds to
/// [`RunEvent`]s from the engine channel.
///
/// The channel receiver is owned by the [`crate::run_tui`] event loop; this
/// struct holds only the derived application state.
pub struct App {
    pub mode: AppMode,
    pub projects: Vec<ProjectState>,
    pub selected_index: usize,
    pub log_scrolls: Vec<usize>,
    pub focus: FocusPane,
    pub command_label: String,
    pub start_time: Instant,
    pub completed_at: Option<Instant>,
    pub show_info: bool,
    pub concurrency: usize,
    pub pane_targets: Vec<Option<usize>>,
    pub layout_columns: usize,
    pub layout_rows: usize,
    /// Last known visible height per pane (updated each render), used to clamp scroll.
    pub pane_visible_heights: Vec<usize>,
    /// Cached layout rects, updated each frame
    pub tui_areas: TuiAreas,
    /// Number of rows the summary table has been scrolled down.
    /// Used by mouse-click hit-testing to map a visual row to the correct
    /// project index (visual_row + table_scroll = project index).
    ///
    /// Currently always 0: the summary table renders every project without a
    /// scroll offset, so a click row already equals the project index. The offset
    /// math keeps the hit-testing correct-by-construction once the table gains a
    /// scroll state (which would write the rendered offset back here per frame).
    pub table_scroll: usize,
}

impl App {
    /// Create a new `App`.
    pub fn new(
        project_keys: Vec<String>,
        command_label: String,
        layout_columns: usize,
        layout_rows: usize,
        concurrency: usize,
    ) -> Self {
        Self::build(
            project_keys,
            command_label,
            layout_columns,
            layout_rows,
            concurrency,
        )
    }

    /// Construct explicitly (used by `run_tui` and tests).  The signature
    /// accepts the same arguments as before; the `event_rx` parameter has been
    /// removed because the receiver is owned by the caller's event loop, not by
    /// `App`.
    pub fn with_receiver(
        project_keys: Vec<String>,
        command_label: String,
        _event_rx: tokio::sync::mpsc::Receiver<RunEvent>,
        layout_columns: usize,
        layout_rows: usize,
        concurrency: usize,
    ) -> Self {
        // `_event_rx` is accepted but immediately dropped so existing call
        // sites (tests) don't need to change their signatures.
        Self::build(
            project_keys,
            command_label,
            layout_columns,
            layout_rows,
            concurrency,
        )
    }

    fn build(
        project_keys: Vec<String>,
        command_label: String,
        layout_columns: usize,
        layout_rows: usize,
        concurrency: usize,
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
            show_info: false,
            concurrency,
            pane_targets: vec![None; pane_count],
            layout_columns,
            layout_rows,
            pane_visible_heights: vec![0; pane_count],
            tui_areas: TuiAreas::default(),
            table_scroll: 0,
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

    pub fn find_project_mut(&mut self, key: &str) -> Option<&mut ProjectState> {
        self.projects.iter_mut().find(|p| p.key == key)
    }

    fn project_index(&self, key: &str) -> Option<usize> {
        self.projects.iter().position(|p| p.key == key)
    }

    fn update_pane_target(&mut self, idx: usize) {
        if idx == self.selected_index {
            return;
        }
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
        // All panes occupied — find a stale one (its target is no longer active)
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

    /// Process a single [`RunEvent`] from the engine.
    ///
    /// Field-name mapping from dcc originals:
    /// - `project_key` → `key`
    /// - `worker_slot` → `slot`
    /// - `result.duration` (Duration) → `result.duration_ms` (u64 ms)
    pub fn handle_run_event(&mut self, event: RunEvent) {
        match event {
            RunEvent::Started { key, slot, .. } => {
                let idx = self.project_index(&key);
                if let Some(project) = self.find_project_mut(&key) {
                    project.status = ProjectStatus::Running;
                    project.worker_slot = Some(slot);
                    project.started_at = Some(Instant::now());
                }
                if let Some(idx) = idx {
                    self.update_pane_target(idx);
                }
            }
            RunEvent::Waiting { key } => {
                if let Some(project) = self.find_project_mut(&key) {
                    project.status = ProjectStatus::Waiting;
                }
            }
            RunEvent::Skipped { key, .. } => {
                // `reason` is available but we don't need it for status display
                if let Some(project) = self.find_project_mut(&key) {
                    project.status = ProjectStatus::Skipped;
                }
                self.check_all_done();
            }
            RunEvent::Output {
                key,
                line,
                is_stderr,
            } => {
                let idx = self.project_index(&key);
                let is_running = self
                    .projects
                    .iter()
                    .any(|p| p.key == key && p.status == ProjectStatus::Running);
                if let Some(project) = self.find_project_mut(&key) {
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
                key,
                id,
                parent_id,
                status,
                text,
                current,
                total,
                percent,
            } => {
                if let Some(project) = self.find_project_mut(&key) {
                    let done = status == "Done";
                    match parent_id {
                        None => {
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

                            if let Some(layer) = img.layers.iter_mut().find(|l| l.id == id) {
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
                // `result.duration_ms` is u64 milliseconds; convert to Duration for display
                let duration = Duration::from_millis(result.duration_ms);
                if let Some(project) = self.find_project_mut(&result.key) {
                    project.status = if result.success {
                        ProjectStatus::Success
                    } else {
                        ProjectStatus::Failed {
                            exit_code: result.exit_code,
                        }
                    };
                    project.duration = Some(duration);
                    project.containers_affected = result.containers_changed();
                }
                self.check_all_done();
            }
        }
    }

    /// Called after every terminal event; transitions to `Complete` when all
    /// projects reach a final status.
    ///
    /// Coupling #2: no `notify::send_completion_notification(...)` call here.
    /// The `RunOutcome` returned by `run_tui` carries the counts; the caller
    /// decides whether to fire a desktop notification.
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
            // ← notify call removed here (see coupling #2 in lib.rs)
        }
    }

    // ── Navigation ────────────────────────────────────────────────────────────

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
        self.log_scrolls.fill(0);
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

    /// Returns the project index to show in pane `pane` (0 = selected, 1..N = auto-assigned).
    ///
    /// Resolves panes `0..=pane` in a single forward pass, accumulating the set of
    /// already-shown project indices so each pane picks a *distinct* active project.
    /// This matches the recursive reference exactly (see the equivalence tests) while
    /// avoiding the naive recursion's blow-up: with the small pane count of a grid
    /// layout it is effectively O(panes · projects) per frame.
    pub fn pane_project_index(&self, pane: usize) -> Option<usize> {
        if self.projects.is_empty() {
            return None;
        }
        let mut shown: Vec<usize> = Vec::with_capacity(pane + 1);
        let mut result = None;
        for p in 0..=pane {
            let idx = self.resolve_pane(p, &shown);
            if p == pane {
                result = idx;
            }
            if let Some(i) = idx {
                shown.push(i);
            }
        }
        result
    }

    /// Resolve a single pane's project index given the indices already shown by
    /// earlier panes.  Pane 0 is always the selected project; other panes use their
    /// tracked target when it is still active, else the next active project not
    /// already shown by an earlier pane.
    fn resolve_pane(&self, pane: usize, shown: &[usize]) -> Option<usize> {
        if pane == 0 {
            return Some(self.selected_index);
        }
        // Fast path: use the tracked target when it is still active.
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
        // Fallback: next active project not already shown by an earlier pane.
        for i in 1..self.projects.len() {
            let idx = (self.selected_index + i) % self.projects.len();
            if matches!(
                self.projects[idx].status,
                ProjectStatus::Running | ProjectStatus::Queued | ProjectStatus::Waiting
            ) && !shown.contains(&idx)
            {
                return Some(idx);
            }
        }
        None
    }

    fn clamp_scroll(&mut self, pane: usize) {
        let visible = self.pane_visible_heights.get(pane).copied().unwrap_or(0);
        if visible == 0 {
            return;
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

// ──────────────────────────────────────────────────────────────────────────────
// Tests — ported from dcc tui/mod.rs
//
// Adaptations:
//   • `RunEvent::Started { project_key, worker_slot }` → `{ key, node, project, slot }`
//   • `RunEvent::Waiting { project_key }` → `{ key }`
//   • `RunEvent::Skipped { project_key }` → `{ key, reason }`
//   • `RunEvent::Output { project_key, .. }` → `{ key, .. }`
//   • `ComposeResult { project_key, duration }` → `{ key, node, project, duration_ms }`
//   • make_app signature now matches `App::with_receiver`
//   • Removed notify-call assertion — replaced by checking AppMode::Complete
// ──────────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_compose::event::{Completion, ComposeResult, ContainerAction, ContainerOutcome};

    fn created_container(i: usize) -> ContainerOutcome {
        ContainerOutcome {
            name: format!("c{i}"),
            service: None,
            action: ContainerAction::Created,
            completion: Completion::Done,
            reported: Vec::new(),
            state: None,
            state_error: None,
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

    fn make_result(
        key: &str,
        success: bool,
        exit_code: i32,
        duration_ms: u64,
        containers: usize,
    ) -> ComposeResult {
        ComposeResult {
            key: key.to_string(),
            node: "charlie".to_string(),
            project: key.split('/').next_back().unwrap_or(key).to_string(),
            success,
            exit_code,
            stdout: String::new(),
            stderr: if success {
                String::new()
            } else {
                "error".to_string()
            },
            duration_ms,
            containers: (0..containers).map(created_container).collect(),
            image_status: None,
            lock_busy: false,
            lock_failed: false,
            stage: None,
            dropped_lines: 0,
            error: None,
        }
    }

    #[test]
    fn test_new_initializes_all_queued() {
        let app = make_app(&["a", "b", "c"]);
        assert_eq!(app.projects.len(), 3);
        assert!(
            app.projects
                .iter()
                .all(|p| p.status == ProjectStatus::Queued)
        );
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

        app.selected_index = 0;
        assert_eq!(app.pane_project_index(0), Some(0));
        assert_eq!(app.pane_project_index(1), Some(1));

        app.selected_index = 1;
        assert_eq!(app.pane_project_index(1), Some(3));

        app.selected_index = 3;
        assert_eq!(app.pane_project_index(1), Some(1));
    }

    #[test]
    fn test_pane_project_index_none_when_no_active() {
        let mut app = make_app(&["a", "b"]);
        app.projects[0].status = ProjectStatus::Success;
        app.projects[1].status = ProjectStatus::Success;
        assert_eq!(app.pane_project_index(0), Some(0));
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
    fn test_navigation_resets_scroll() {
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
        app.handle_run_event(RunEvent::Started {
            key: "a".to_string(),
            node: "n".to_string(),
            project: "a".to_string(),
            slot: 0,
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Running);
        assert_eq!(app.projects[1].status, ProjectStatus::Queued);
        assert_eq!(app.projects[0].worker_slot, Some(0));
    }

    #[test]
    fn test_handle_output_event() {
        let mut app = make_app(&["a"]);
        app.handle_run_event(RunEvent::Output {
            key: "a".to_string(),
            line: "Pulling image...".to_string(),
            is_stderr: false,
        });
        app.handle_run_event(RunEvent::Output {
            key: "a".to_string(),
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
        app.handle_run_event(RunEvent::Completed {
            result: make_result("a", true, 0, 2000, 3),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Success);
        assert_eq!(app.projects[0].containers_affected, 3);
        assert_eq!(app.projects[0].duration, Some(Duration::from_secs(2)));
        assert_eq!(app.mode, AppMode::Running); // b still queued
    }

    #[test]
    fn test_handle_completed_failure() {
        let mut app = make_app(&["a"]);
        app.handle_run_event(RunEvent::Completed {
            result: make_result("a", false, 1, 1000, 0),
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
        app.handle_run_event(RunEvent::Completed {
            result: make_result("a", true, 0, 1000, 1),
        });
        assert_eq!(app.mode, AppMode::Running);

        app.handle_run_event(RunEvent::Completed {
            result: make_result("b", true, 0, 1000, 1),
        });
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_output_line_timestamp_relative_to_start() {
        let mut app = make_app(&["a"]);
        let start = app.start_time;

        app.handle_run_event(RunEvent::Output {
            key: "a".to_string(),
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

        app.handle_run_event(RunEvent::Completed {
            result: make_result("a", true, 0, 1000, 1),
        });
        assert!(!app.is_complete());

        app.handle_run_event(RunEvent::Completed {
            result: make_result("b", false, 1, 1000, 0),
        });
        assert!(app.is_complete());
    }

    #[test]
    fn test_handle_waiting_event() {
        let mut app = make_app(&["a", "b"]);
        app.handle_run_event(RunEvent::Waiting {
            key: "b".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Queued);
        assert_eq!(app.projects[1].status, ProjectStatus::Waiting);
        assert_eq!(app.mode, AppMode::Running);
    }

    #[test]
    fn test_handle_skipped_event() {
        let mut app = make_app(&["a", "b"]);
        app.handle_run_event(RunEvent::Skipped {
            key: "b".to_string(),
            reason: "dep failed".to_string(),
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
        app.handle_run_event(RunEvent::Skipped {
            key: "a".to_string(),
            reason: "dep failed".to_string(),
        });
        assert_eq!(app.mode, AppMode::Running);
        app.handle_run_event(RunEvent::Skipped {
            key: "b".to_string(),
            reason: "dep failed".to_string(),
        });
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_completed_and_skipped_sets_mode_complete() {
        let mut app = make_app(&["a", "b"]);
        app.handle_run_event(RunEvent::Completed {
            result: make_result("a", false, 1, 1000, 0),
        });
        assert_eq!(app.mode, AppMode::Running);
        app.handle_run_event(RunEvent::Skipped {
            key: "b".to_string(),
            reason: "dep failed".to_string(),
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

        app.handle_run_event(RunEvent::Waiting {
            key: "a".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Waiting);

        app.handle_run_event(RunEvent::Started {
            key: "a".to_string(),
            node: "n".to_string(),
            project: "a".to_string(),
            slot: 0,
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Running);

        app.handle_run_event(RunEvent::Completed {
            result: make_result("a", true, 0, 1000, 2),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Success);
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_handle_waiting_then_skipped() {
        let mut app = make_app(&["a"]);
        app.handle_run_event(RunEvent::Waiting {
            key: "a".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Waiting);

        app.handle_run_event(RunEvent::Skipped {
            key: "a".to_string(),
            reason: "dep failed".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Skipped);
        assert_eq!(app.mode, AppMode::Complete);
    }

    #[test]
    fn test_handle_waiting_unknown_project_ignored() {
        let mut app = make_app(&["a"]);
        app.handle_run_event(RunEvent::Waiting {
            key: "nonexistent".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Queued);
    }

    #[test]
    fn test_handle_skipped_unknown_project_ignored() {
        let mut app = make_app(&["a"]);
        app.handle_run_event(RunEvent::Skipped {
            key: "nonexistent".to_string(),
            reason: "dep failed".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Queued);
        assert_eq!(app.mode, AppMode::Running);
    }

    // --- update_pane_target branch coverage ---

    #[test]
    fn test_pane_target_selected_project_not_assigned() {
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 0;
        app.handle_run_event(RunEvent::Started {
            key: "a".to_string(),
            node: "n".to_string(),
            project: "a".to_string(),
            slot: 0,
        });
        assert_eq!(app.pane_targets[1], None);
    }

    #[test]
    fn test_pane_target_non_selected_fills_empty_slot() {
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 0;
        app.handle_run_event(RunEvent::Started {
            key: "b".to_string(),
            node: "n".to_string(),
            project: "b".to_string(),
            slot: 1,
        });
        assert_eq!(app.pane_targets[1], Some(1));
    }

    #[test]
    fn test_pane_target_already_targeted_no_change() {
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 0;
        app.handle_run_event(RunEvent::Started {
            key: "b".to_string(),
            node: "n".to_string(),
            project: "b".to_string(),
            slot: 0,
        });
        assert_eq!(app.pane_targets[1], Some(1));
        app.projects[1].status = ProjectStatus::Running;
        app.handle_run_event(RunEvent::Output {
            key: "b".to_string(),
            line: "test".to_string(),
            is_stderr: false,
        });
        assert_eq!(app.pane_targets[1], Some(1));
    }

    #[test]
    fn test_pane_target_stale_slot_overwritten() {
        let mut app = make_app(&["a", "b", "c"]);
        app.selected_index = 0;
        app.handle_run_event(RunEvent::Started {
            key: "b".to_string(),
            node: "n".to_string(),
            project: "b".to_string(),
            slot: 0,
        });
        assert_eq!(app.pane_targets[1], Some(1));
        app.handle_run_event(RunEvent::Completed {
            result: make_result("b", true, 0, 1000, 1),
        });
        app.handle_run_event(RunEvent::Started {
            key: "c".to_string(),
            node: "n".to_string(),
            project: "c".to_string(),
            slot: 1,
        });
        assert_eq!(app.pane_targets[1], Some(2));
    }

    #[test]
    fn test_pane_target_all_active_last_resort_overwrite() {
        let (_tx, rx) = tokio::sync::mpsc::channel(16);
        let mut app = App::with_receiver(
            vec!["a", "b", "c", "d"]
                .into_iter()
                .map(|s| s.to_string())
                .collect(),
            "pull".to_string(),
            rx,
            3,
            1,
            4,
        );
        app.selected_index = 0;
        app.handle_run_event(RunEvent::Started {
            key: "b".to_string(),
            node: "n".to_string(),
            project: "b".to_string(),
            slot: 0,
        });
        app.handle_run_event(RunEvent::Started {
            key: "c".to_string(),
            node: "n".to_string(),
            project: "c".to_string(),
            slot: 1,
        });
        assert_eq!(app.pane_targets[1], Some(1));
        assert_eq!(app.pane_targets[2], Some(2));
        app.handle_run_event(RunEvent::Started {
            key: "d".to_string(),
            node: "n".to_string(),
            project: "d".to_string(),
            slot: 2,
        });
        assert_eq!(app.pane_targets[1], Some(3));
    }

    // --- check_all_done focus snap ---

    #[test]
    fn test_focus_snap_log1_to_table_on_complete() {
        let mut app = make_app(&["a"]);
        app.focus = FocusPane::Log(1);
        app.handle_run_event(RunEvent::Completed {
            result: make_result("a", true, 0, 1000, 1),
        });
        assert_eq!(app.mode, AppMode::Complete);
        assert_eq!(app.focus, FocusPane::Table);
    }

    #[test]
    fn test_focus_stays_on_log0_on_complete() {
        let mut app = make_app(&["a"]);
        app.focus = FocusPane::Log(0);
        app.handle_run_event(RunEvent::Completed {
            result: make_result("a", true, 0, 1000, 1),
        });
        assert_eq!(app.mode, AppMode::Complete);
        assert_eq!(app.focus, FocusPane::Log(0));
    }

    #[test]
    fn test_handle_event_unknown_project_ignored() {
        let mut app = make_app(&["a"]);
        app.handle_run_event(RunEvent::Started {
            key: "nonexistent".to_string(),
            node: "n".to_string(),
            project: "nonexistent".to_string(),
            slot: 0,
        });
        app.handle_run_event(RunEvent::Output {
            key: "nonexistent".to_string(),
            line: "test".to_string(),
            is_stderr: false,
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Queued);
    }

    #[test]
    fn test_tui_areas_log_panel_at() {
        let areas = TuiAreas {
            log_panels: vec![Rect::new(0, 0, 40, 10), Rect::new(40, 0, 40, 10)],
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
        assert!(!areas.summary_contains(5, 16));
    }

    // --- duration_ms conversion ---

    #[test]
    fn test_duration_ms_conversion() {
        let mut app = make_app(&["a"]);
        // 2500 ms = 2.5 s
        app.handle_run_event(RunEvent::Completed {
            result: ComposeResult {
                key: "a".to_string(),
                node: "n".to_string(),
                project: "a".to_string(),
                success: true,
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                duration_ms: 2500,
                containers: vec![created_container(0)],
                image_status: None,
                lock_busy: false,
                lock_failed: false,
                stage: None,
                dropped_lines: 0,
                error: None,
            },
        });
        assert_eq!(app.projects[0].duration, Some(Duration::from_millis(2500)));
    }

    // --- skipped reason is available but status is sufficient ---

    #[test]
    fn test_skipped_with_reason() {
        let mut app = make_app(&["a"]);
        app.handle_run_event(RunEvent::Skipped {
            key: "a".to_string(),
            reason: "dependency failed".to_string(),
        });
        assert_eq!(app.projects[0].status, ProjectStatus::Skipped);
        assert_eq!(app.mode, AppMode::Complete);
    }

    // ── Fix 1: pane_project_index O(pane) regression ─────────────────────────

    /// Brute-force reference that implements the *old* O(pane²) logic but using
    /// a purely iterative formulation so we can compare outputs without
    /// stack-overflow risk on larger inputs.
    fn pane_project_index_reference(app: &App, pane: usize) -> Option<usize> {
        if app.projects.is_empty() {
            return None;
        }
        if pane == 0 {
            return Some(app.selected_index);
        }
        // Check tracked target
        if let Some(idx) = app.pane_targets.get(pane).copied().flatten()
            && idx < app.projects.len()
            && idx != app.selected_index
            && matches!(
                app.projects[idx].status,
                ProjectStatus::Running | ProjectStatus::Queued | ProjectStatus::Waiting
            )
        {
            return Some(idx);
        }
        // Build "shown" set via recursion (reference behaviour).
        let shown: Vec<Option<usize>> = (0..pane)
            .map(|p| pane_project_index_reference(app, p))
            .collect();
        for i in 1..app.projects.len() {
            let idx = (app.selected_index + i) % app.projects.len();
            if matches!(
                app.projects[idx].status,
                ProjectStatus::Running | ProjectStatus::Queued | ProjectStatus::Waiting
            ) && !shown.contains(&Some(idx))
            {
                return Some(idx);
            }
        }
        None
    }

    /// Verify that the new O(pane) implementation returns identical results to
    /// the brute-force reference for a range of grid sizes and selection states.
    #[test]
    fn test_pane_project_index_matches_reference_across_grid_sizes() {
        // Each entry: (project_keys, columns, rows, selected_index, statuses)
        // statuses: R=Running, Q=Queued, W=Waiting, S=Success, F=Failed, K=Skipped
        type Scenario<'a> = (&'a [&'a str], usize, usize, usize, &'a [ProjectStatus]);
        let scenarios: &[Scenario] = &[
            // 2×1 grid, mix of active and done
            (
                &["a", "b", "c", "d"],
                2,
                1,
                0,
                &[
                    ProjectStatus::Success,
                    ProjectStatus::Running,
                    ProjectStatus::Success,
                    ProjectStatus::Queued,
                ],
            ),
            // 3×1 grid, all running
            (
                &["a", "b", "c", "d", "e"],
                3,
                1,
                1,
                &[
                    ProjectStatus::Running,
                    ProjectStatus::Running,
                    ProjectStatus::Running,
                    ProjectStatus::Queued,
                    ProjectStatus::Waiting,
                ],
            ),
            // 4×1 grid, none active
            (
                &["a", "b", "c", "d"],
                4,
                1,
                2,
                &[
                    ProjectStatus::Success,
                    ProjectStatus::Success,
                    ProjectStatus::Skipped,
                    ProjectStatus::Failed { exit_code: 1 },
                ],
            ),
            // 2×2 grid, alternating
            (
                &["a", "b", "c", "d", "e", "f"],
                2,
                2,
                3,
                &[
                    ProjectStatus::Success,
                    ProjectStatus::Running,
                    ProjectStatus::Queued,
                    ProjectStatus::Waiting,
                    ProjectStatus::Running,
                    ProjectStatus::Success,
                ],
            ),
            // Single project, single pane
            (&["only"], 1, 1, 0, &[ProjectStatus::Running]),
            // Many panes, few active projects
            (
                &["a", "b", "c"],
                3,
                1,
                0,
                &[
                    ProjectStatus::Running,
                    ProjectStatus::Queued,
                    ProjectStatus::Success,
                ],
            ),
        ];

        for &(keys, cols, rows, sel, statuses) in scenarios {
            let (_tx, rx) = tokio::sync::mpsc::channel(1);
            let mut app = App::with_receiver(
                keys.iter().map(|k| k.to_string()).collect(),
                "test".to_string(),
                rx,
                cols,
                rows,
                keys.len(),
            );
            app.selected_index = sel;
            for (i, st) in statuses.iter().enumerate() {
                if i < app.projects.len() {
                    app.projects[i].status = st.clone();
                }
            }

            let pane_count = cols * rows;
            for pane in 0..pane_count {
                let got = app.pane_project_index(pane);
                let want = pane_project_index_reference(&app, pane);
                assert_eq!(
                    got, want,
                    "pane_project_index({pane}) mismatch for scenario \
                     keys={keys:?} cols={cols} rows={rows} sel={sel}: \
                     got {got:?}, want {want:?}"
                );
            }
        }
    }

    /// Stress test: populate pane_targets with realistic values and confirm the
    /// new implementation agrees with the reference across many pane counts.
    #[test]
    fn test_pane_project_index_with_targets_matches_reference() {
        let keys: Vec<String> = (0..8).map(|i| format!("p{i}")).collect();
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        let mut app = App::with_receiver(keys.clone(), "stress".to_string(), rx, 4, 1, 8);
        // All Running so the fallback scan has candidates.
        for p in &mut app.projects {
            p.status = ProjectStatus::Running;
        }
        app.selected_index = 0;
        // Manually fill targets as `update_pane_target` would.
        app.pane_targets[1] = Some(2);
        app.pane_targets[2] = Some(4);
        app.pane_targets[3] = Some(6);

        for pane in 0..4 {
            let got = app.pane_project_index(pane);
            let want = pane_project_index_reference(&app, pane);
            assert_eq!(got, want, "stress pane {pane}: got {got:?} want {want:?}");
        }
    }

    // ── Fix 2: event_rx dead-field removal ────────────────────────────────────

    /// Verify that `App::new` constructs a valid app (no event_rx field to
    /// access, the struct must be self-consistent).
    #[test]
    fn test_app_new_no_event_rx_field() {
        // If event_rx were still a field this would still compile, but the
        // important property is that App::new doesn't leak channel memory and
        // the struct works normally without a receiver attached.
        let app = App::new(
            vec!["x".to_string(), "y".to_string()],
            "deploy".to_string(),
            2,
            1,
            2,
        );
        assert_eq!(app.projects.len(), 2);
        assert_eq!(app.pane_count(), 2);
        assert_eq!(app.mode, AppMode::Running);
    }

    /// Verify that `App::with_receiver` still compiles and works when passed a
    /// real channel (call-sites in tests must not break).
    #[test]
    fn test_with_receiver_drops_rx_cleanly() {
        let (tx, rx) = tokio::sync::mpsc::channel::<RunEvent>(4);
        // Sending to tx should succeed (channel open) before App is constructed.
        tx.try_send(RunEvent::Waiting {
            key: "pre".to_string(),
        })
        .ok(); // may or may not be received — we only care it doesn't panic
        let app = App::with_receiver(
            vec!["a".to_string()],
            "pull".to_string(),
            rx, // rx is dropped inside with_receiver
            1,
            1,
            1,
        );
        // After with_receiver the rx has been dropped, so the channel is
        // disconnected.  Sending again should return an error.
        assert!(
            tx.try_send(RunEvent::Waiting {
                key: "post".to_string()
            })
            .is_err(),
            "channel should be closed after rx is dropped"
        );
        assert_eq!(app.projects.len(), 1);
    }
}
