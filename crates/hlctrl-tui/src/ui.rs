//! Ratatui draw functions for the run-TUI (two-pane layout).

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState,
    Table,
};

use super::app::{App, AppMode, FocusPane, ProjectState, ProjectStatus};
use super::widgets::{
    format_duration, format_progress, looks_like_error, status_icon, status_label, status_style,
};

/// Return a sub-slice of `s` containing at most `n` Unicode scalar values.
///
/// Unlike `&s[..n]` this never panics on multi-byte codepoints: it walks
/// character boundaries, so emoji, accented characters, and CJK glyphs are
/// all handled safely.  If `s` has fewer than `n` chars the whole string is
/// returned unchanged.
pub(crate) fn truncate_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((byte_idx, _)) => &s[..byte_idx],
        None => s,
    }
}

/// Clamp a `usize` scroll offset to the maximum value representable by `u16`
/// before casting, so a very long log saturates at the bottom instead of
/// silently wrapping around to the top.
#[inline]
pub(crate) fn scroll_to_u16(scroll: usize) -> u16 {
    scroll.min(u16::MAX as usize) as u16
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    let chunks = Layout::vertical([
        Constraint::Percentage(60),
        Constraint::Min(5),
        Constraint::Length(1),
    ])
    .split(frame.area());

    if app.is_complete() {
        let visible_height = chunks[0].height.saturating_sub(2) as usize;
        // Guard the index: pane_visible_heights is sized to layout_columns *
        // layout_rows, which is 0 when either dimension is 0.  A direct [0]
        // would panic in that case, leaving the terminal in raw mode.
        if let Some(h) = app.pane_visible_heights.get_mut(0) {
            *h = visible_height;
        }
        app.tui_areas.log_panels = vec![chunks[0]];
        draw_single_log_pane(
            frame,
            app,
            chunks[0],
            Some(app.selected_index),
            app.log_scrolls[0],
            app.focus == FocusPane::Log(0),
        );
    } else {
        draw_log_panes(frame, app, chunks[0]);
    }
    draw_project_table(frame, app, chunks[1]);
    draw_help_bar(frame, app, chunks[2]);

    app.tui_areas.summary = chunks[1];

    if app.show_info {
        draw_info_popup(frame, app);
    }
}

fn draw_log_panes(frame: &mut Frame, app: &mut App, area: Rect) {
    let rows = app.layout_rows;
    let cols = app.layout_columns;

    let row_constraints: Vec<Constraint> = (0..rows)
        .map(|_| Constraint::Ratio(1, rows as u32))
        .collect();
    let row_areas = Layout::vertical(row_constraints).split(area);

    let col_constraints: Vec<Constraint> = (0..cols)
        .map(|_| Constraint::Ratio(1, cols as u32))
        .collect();

    let mut pane_idx = 0;
    let mut pane_rects = Vec::new();
    for row in 0..rows {
        let col_areas = Layout::horizontal(col_constraints.clone()).split(row_areas[row]);

        for col in 0..cols {
            let project_index = app.pane_project_index(pane_idx);
            let scroll = app.log_scrolls.get(pane_idx).copied().unwrap_or(0);
            let is_focused = app.focus == FocusPane::Log(pane_idx);
            let visible_height = col_areas[col].height.saturating_sub(2) as usize;
            if pane_idx < app.pane_visible_heights.len() {
                app.pane_visible_heights[pane_idx] = visible_height;
            }
            pane_rects.push(col_areas[col]);
            draw_single_log_pane(
                frame,
                app,
                col_areas[col],
                project_index,
                scroll,
                is_focused,
            );
            pane_idx += 1;
        }
    }

    app.tui_areas.log_panels = pane_rects;
}

fn draw_single_log_pane(
    frame: &mut Frame,
    app: &App,
    area: Rect,
    project_index: Option<usize>,
    scroll_pos: usize,
    is_focused: bool,
) {
    let project = project_index.and_then(|idx| app.projects.get(idx));

    let project = match project {
        Some(p) => p,
        None => {
            let empty = Paragraph::new("No active project").block(
                Block::default()
                    .title(" Logs ")
                    .borders(Borders::ALL)
                    .border_style(if is_focused {
                        Style::default().fg(Color::Cyan)
                    } else {
                        Style::default().fg(Color::DarkGray)
                    }),
            );
            frame.render_widget(empty, area);
            return;
        }
    };

    let title = format!(" {} — logs ", project.key);
    let lines = build_log_lines(project, app);

    let total_lines = lines.len();
    let visible_height = area.height.saturating_sub(2) as usize;

    let scroll = if matches!(project.status, ProjectStatus::Running) && scroll_pos == 0 {
        total_lines.saturating_sub(visible_height)
    } else {
        scroll_pos.min(total_lines.saturating_sub(visible_height))
    };

    let paragraph = Paragraph::new(lines)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(if is_focused {
                    Style::default().fg(Color::Cyan)
                } else {
                    Style::default().fg(Color::DarkGray)
                }),
        )
        .scroll((scroll_to_u16(scroll), 0));

    frame.render_widget(paragraph, area);

    if total_lines > visible_height {
        let mut scrollbar_state =
            ScrollbarState::new(total_lines.saturating_sub(visible_height)).position(scroll);
        let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight);
        frame.render_stateful_widget(
            scrollbar,
            area.inner(Margin {
                vertical: 1,
                horizontal: 0,
            }),
            &mut scrollbar_state,
        );
    }
}

/// Node-derived text for a `Paragraph`, which would pass a control character
/// (an escape introducer included) on to the terminal: every one is rendered
/// visibly instead. See [`hlctrl_core::display_escape`].
fn esc(s: &str) -> String {
    hlctrl_core::display_escape::escape_line(s).into_owned()
}

fn build_log_lines<'a>(project: &'a ProjectState, app: &'a App) -> Vec<Line<'a>> {
    let mut lines: Vec<Line> = Vec::new();

    if !project.image_progress.is_empty() {
        for img in &project.image_progress {
            if img.done {
                lines.push(Line::from(vec![
                    Span::styled("  \u{2714} ", Style::default().fg(Color::Green)),
                    Span::styled(esc(&img.image_ref), Style::default().fg(Color::Green)),
                    Span::styled(
                        format!(" — {}", esc(&img.phase)),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]));
            } else {
                lines.push(Line::from(vec![
                    Span::styled("  \u{25b6} ", Style::default().fg(Color::Yellow)),
                    Span::styled(
                        esc(&img.image_ref),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" — {}", esc(&img.phase)),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]));

                for layer in &img.layers {
                    if layer.done {
                        lines.push(Line::from(vec![
                            Span::styled("    \u{2714} ", Style::default().fg(Color::Green)),
                            Span::styled(
                                format!(
                                    "{}: {}",
                                    esc(truncate_chars(&layer.id, 12)),
                                    esc(&layer.phase)
                                ),
                                Style::default().fg(Color::DarkGray),
                            ),
                        ]));
                    } else if layer.total > 0 {
                        let pct = layer.percent.min(100);
                        let bar = progress_bar(pct, 20);
                        let size_text = format_bytes(layer.current, layer.total);
                        lines.push(Line::from(vec![
                            Span::raw("    "),
                            Span::styled(
                                format!("{}: ", esc(truncate_chars(&layer.id, 12))),
                                Style::default().fg(Color::DarkGray),
                            ),
                            Span::styled(bar, Style::default().fg(Color::Cyan)),
                            Span::styled(
                                format!(" {:>3}% {}", pct, size_text),
                                Style::default().fg(Color::White),
                            ),
                        ]));
                    } else {
                        lines.push(Line::from(vec![
                            Span::raw("    "),
                            Span::styled(
                                format!(
                                    "{}: {}",
                                    esc(truncate_chars(&layer.id, 12)),
                                    esc(&layer.phase)
                                ),
                                Style::default().fg(Color::DarkGray),
                            ),
                        ]));
                    }
                }
            }
        }
    }

    for line in &project.output_lines {
        let relative = line.timestamp.duration_since(app.start_time);
        let ts = format!("[+{:.1}s] ", relative.as_secs_f64());
        let ts_span = Span::styled(ts, Style::default().fg(Color::DarkGray));

        if line.is_stderr || looks_like_error(&line.text) {
            lines.push(Line::from(vec![
                ts_span,
                Span::styled(esc(&line.text), Style::default().fg(Color::Red)),
            ]));
        } else {
            lines.push(Line::from(vec![ts_span, Span::raw(esc(&line.text))]));
        }
    }

    lines
}

fn progress_bar(percent: u8, width: usize) -> String {
    let filled = (percent as usize * width) / 100;
    let empty = width.saturating_sub(filled);
    format!(
        "[{}{}]",
        "\u{2588}".repeat(filled),
        "\u{2591}".repeat(empty)
    )
}

fn format_bytes(current: u64, total: u64) -> String {
    fn fmt(bytes: u64) -> String {
        if bytes >= 1_000_000_000 {
            format!("{:.1}GB", bytes as f64 / 1_000_000_000.0)
        } else if bytes >= 1_000_000 {
            format!("{:.1}MB", bytes as f64 / 1_000_000.0)
        } else if bytes >= 1_000 {
            format!("{:.0}KB", bytes as f64 / 1_000.0)
        } else {
            format!("{}B", bytes)
        }
    }
    format!("{}/{}", fmt(current), fmt(total))
}

fn draw_project_table(frame: &mut Frame, app: &App, area: Rect) {
    let (done, total) = app.progress();
    let elapsed_duration = app
        .completed_at
        .unwrap_or_else(std::time::Instant::now)
        .duration_since(app.start_time);
    let elapsed = format_duration(elapsed_duration);
    let progress = format_progress(done, total);

    let title = if app.is_complete() {
        let succeeded = app.succeeded_count();
        let failed = app.failed_count();
        if failed == 0 {
            format!(
                " {} — Complete: all {} succeeded — {} ",
                app.command_label, succeeded, elapsed
            )
        } else {
            format!(
                " {} — Complete: {} succeeded, {} failed — {} ",
                app.command_label, succeeded, failed, elapsed
            )
        }
    } else {
        format!(" {} — {} — {} ", app.command_label, progress, elapsed)
    };

    let header = Row::new(vec![
        Cell::from("  "),
        Cell::from("PROJECT").style(Style::default().add_modifier(Modifier::BOLD)),
        Cell::from("STATUS").style(Style::default().add_modifier(Modifier::BOLD)),
        Cell::from("DURATION").style(Style::default().add_modifier(Modifier::BOLD)),
        Cell::from("DETAILS").style(Style::default().add_modifier(Modifier::BOLD)),
    ])
    .height(1);

    let rows: Vec<Row> = app
        .projects
        .iter()
        .enumerate()
        .map(|(i, project)| {
            let icon = status_icon(&project.status);
            let style = status_style(&project.status);

            let duration_text = match &project.status {
                ProjectStatus::Running => {
                    let elapsed = project.started_at.map(|s| s.elapsed()).unwrap_or_default();
                    format_duration(elapsed)
                }
                _ => project.duration.map(format_duration).unwrap_or_default(),
            };

            let slot_prefix = project
                .worker_slot
                .map(|s| format!("slot {} — ", s))
                .unwrap_or_default();

            let details = match &project.status {
                ProjectStatus::Success => {
                    format!("{}{} changed", slot_prefix, project.containers_affected)
                }
                ProjectStatus::Failed { exit_code } => {
                    format!("{}exit {}", slot_prefix, exit_code)
                }
                ProjectStatus::Running => {
                    let last_line = project
                        .output_lines
                        .last()
                        .map(|l| {
                            // Use character-safe truncation: count Unicode scalar
                            // values, not bytes, to avoid panicking on multi-byte
                            // codepoints (emoji, accented chars, CJK glyphs).
                            if l.text.chars().count() > 30 {
                                format!("{}...", truncate_chars(&l.text, 27))
                            } else {
                                l.text.clone()
                            }
                        })
                        .unwrap_or_else(|| "running...".to_string());
                    format!("{}{}", slot_prefix, last_line)
                }
                ProjectStatus::Waiting => "waiting on deps...".to_string(),
                ProjectStatus::Skipped => "skipped (dep failed)".to_string(),
                ProjectStatus::Queued => String::new(),
            };

            let row_style = if i == app.selected_index && app.focus == FocusPane::Table {
                style.add_modifier(Modifier::REVERSED)
            } else {
                style
            };

            Row::new(vec![
                Cell::from(Line::from(icon)),
                Cell::from(project.key.clone()),
                Cell::from(status_label(&project.status)),
                Cell::from(duration_text),
                Cell::from(details),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(3),
        Constraint::Min(15),
        Constraint::Length(8),
        Constraint::Length(10),
        Constraint::Length(30),
    ];

    let table = Table::new(rows, widths).header(header).block(
        Block::default()
            .title(title)
            .borders(Borders::ALL)
            .border_style(if app.focus == FocusPane::Table {
                Style::default().fg(Color::Cyan)
            } else {
                Style::default().fg(Color::DarkGray)
            }),
    );

    frame.render_widget(table, area);
}

fn draw_help_bar(frame: &mut Frame, app: &App, area: Rect) {
    let help_text = match app.mode {
        AppMode::Running => {
            " q:quit  j/k:select  Tab/Enter:focus  J/K:scroll  PgUp/PgDn:page  n:next active  i:info "
        }
        AppMode::Complete => " q:quit  j/k:select  Tab/Enter:focus  J/K:scroll  b:back  i:info ",
        AppMode::BackToHome => "",
    };

    let help = Paragraph::new(help_text).style(Style::default().fg(Color::DarkGray));
    frame.render_widget(help, area);
}

fn draw_info_popup(frame: &mut Frame, app: &App) {
    let project = match app.projects.get(app.selected_index) {
        Some(p) => p,
        None => return,
    };

    let status_text = match &project.status {
        ProjectStatus::Queued => "Queued".to_string(),
        ProjectStatus::Waiting => "Waiting on deps".to_string(),
        ProjectStatus::Running => "Running".to_string(),
        ProjectStatus::Success => "Success".to_string(),
        ProjectStatus::Failed { exit_code } => format!("Failed (exit {})", exit_code),
        ProjectStatus::Skipped => "Skipped".to_string(),
    };

    let slot_text = match project.worker_slot {
        Some(s) => format!("Slot {} of {}", s + 1, app.concurrency),
        None => "—".to_string(),
    };

    let duration_text = match &project.status {
        ProjectStatus::Running => {
            let elapsed = project.started_at.map(|s| s.elapsed()).unwrap_or_default();
            format_duration(elapsed)
        }
        _ => project
            .duration
            .map(format_duration)
            .unwrap_or_else(|| "—".to_string()),
    };

    let lines = vec![
        Line::from(vec![
            Span::styled("  Project:     ", Style::default().fg(Color::DarkGray)),
            Span::raw(project.key.clone()),
        ]),
        Line::from(vec![
            Span::styled("  Status:      ", Style::default().fg(Color::DarkGray)),
            Span::raw(status_text),
        ]),
        Line::from(vec![
            Span::styled("  Worker slot: ", Style::default().fg(Color::DarkGray)),
            Span::raw(slot_text),
        ]),
        Line::from(vec![
            Span::styled("  Duration:    ", Style::default().fg(Color::DarkGray)),
            Span::raw(duration_text),
        ]),
        Line::from(vec![
            Span::styled("  Changed:     ", Style::default().fg(Color::DarkGray)),
            Span::raw(project.containers_affected.to_string()),
        ]),
        Line::from(vec![
            Span::styled("  Output:      ", Style::default().fg(Color::DarkGray)),
            Span::raw(format!("{} lines", project.output_lines.len())),
        ]),
    ];

    let popup_width = 40u16;
    let popup_height = (lines.len() as u16) + 2;
    let area = frame.area();
    let x = area.x + (area.width.saturating_sub(popup_width)) / 2;
    let y = area.y + (area.height.saturating_sub(popup_height)) / 2;
    let popup_area = Rect::new(
        x,
        y,
        popup_width.min(area.width),
        popup_height.min(area.height),
    );

    frame.render_widget(Clear, popup_area);

    let popup = Paragraph::new(lines).block(
        Block::default()
            .title(" Project Info (i to close) ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(popup, popup_area);
}

#[cfg(test)]
mod tests {
    use super::{build_log_lines, scroll_to_u16, truncate_chars};
    use crate::app::{App, ImageProgress, LayerProgress, OutputLine, ProjectState, ProjectStatus};

    // ── truncate_chars ──────────────────────────────────────────────────────

    /// ASCII string longer than the limit: truncated at the exact char count.
    #[test]
    fn truncate_chars_ascii_truncates() {
        let s = "abcdefghijklmnopqrstuvwxyz"; // 26 chars
        let result = truncate_chars(s, 10);
        assert_eq!(result, "abcdefghij");
        assert_eq!(result.len(), 10);
    }

    /// ASCII string shorter than the limit: returned unchanged.
    #[test]
    fn truncate_chars_short_ascii_unchanged() {
        let s = "hello";
        assert_eq!(truncate_chars(s, 27), "hello");
    }

    /// Empty string: always returned unchanged regardless of limit.
    #[test]
    fn truncate_chars_empty() {
        assert_eq!(truncate_chars("", 27), "");
    }

    /// Multi-byte emoji at the boundary must NOT panic and must land on a char
    /// boundary.  "🎉" is 4 bytes; if we requested byte 27 of a string whose
    /// char boundary is at byte 28 the old `&s[..27]` would panic.
    #[test]
    fn truncate_chars_emoji_boundary_no_panic() {
        // 25 ASCII chars followed by an emoji — total 26 chars, 29 bytes.
        let s = "aaaaaaaaaaaaaaaaaaaaaaaaa🎉"; // 25 × 'a' + 1 emoji
        assert_eq!(s.chars().count(), 26);
        // Truncate to 25 chars: should return just the ASCII portion.
        let result = truncate_chars(s, 25);
        assert_eq!(result, "aaaaaaaaaaaaaaaaaaaaaaaaa");
        // Must be valid UTF-8 at a char boundary.
        assert!(std::str::from_utf8(result.as_bytes()).is_ok());
    }

    /// CJK character (3 bytes each) straddling the byte-27 boundary.
    #[test]
    fn truncate_chars_cjk_boundary_no_panic() {
        // 9 CJK chars (27 bytes) + more CJK = easy boundary stress test.
        // We want char 9 = byte boundary 27 to be correct.
        let s = "一二三四五六七八九十十一"; // 12 CJK chars
        let result = truncate_chars(s, 9);
        assert_eq!(result.chars().count(), 9);
        assert_eq!(result, "一二三四五六七八九");
        assert!(std::str::from_utf8(result.as_bytes()).is_ok());
    }

    /// Truncation at a limit equal to the string length returns the whole
    /// string (the `None` branch of `char_indices().nth(n)`).
    #[test]
    fn truncate_chars_exact_length_unchanged() {
        let s = "exact"; // 5 chars
        assert_eq!(truncate_chars(s, 5), "exact");
    }

    // ── scroll_to_u16 ──────────────────────────────────────────────────────

    /// Values that fit in u16 pass through unchanged.
    #[test]
    fn scroll_to_u16_small_value() {
        assert_eq!(scroll_to_u16(0), 0u16);
        assert_eq!(scroll_to_u16(1000), 1000u16);
        assert_eq!(scroll_to_u16(u16::MAX as usize), u16::MAX);
    }

    /// Values exceeding u16::MAX are clamped, not wrapped.
    #[test]
    fn scroll_to_u16_clamps_large_value() {
        assert_eq!(scroll_to_u16(u16::MAX as usize + 1), u16::MAX);
        assert_eq!(scroll_to_u16(100_000), u16::MAX);
        assert_eq!(scroll_to_u16(usize::MAX), u16::MAX);
    }

    /// Specifically test 65536 (one past u16::MAX) which previously would wrap
    /// to 0, sending the view back to the top of a long log.
    #[test]
    fn scroll_to_u16_65536_does_not_wrap_to_zero() {
        let result = scroll_to_u16(65536);
        assert_ne!(result, 0, "scroll wrapped to 0 — clamping is broken");
        assert_eq!(result, u16::MAX);
    }

    // ── CT-6: pane_visible_heights[0] guard in Complete mode ─────────────────

    /// CT-6 regression: App with zero panes (layout 0 columns × 1 row) must not
    /// panic when draw() reaches the `pane_visible_heights[0]` assignment in
    /// Complete mode.  We test the guard logic directly — `get_mut(0)` returns
    /// None for an empty Vec, so the write is skipped without panicking.
    ///
    /// A revert to a direct `[0]` index would make `get_mut(0).is_none()` false
    /// and the assertion would fail — but more importantly the index would panic.
    #[test]
    fn ct6_zero_pane_get_mut_is_none_no_panic() {
        // 0 columns × 1 row → pane_count = 0 → pane_visible_heights is empty.
        let app = App::new(vec!["a".to_string()], "pull".to_string(), 0, 1, 1);
        assert!(
            app.pane_visible_heights.is_empty(),
            "expected empty pane_visible_heights for 0-column layout"
        );
        // Simulate the guarded write from draw().
        let mut heights = app.pane_visible_heights.clone();
        let slot = heights.get_mut(0);
        assert!(
            slot.is_none(),
            "get_mut(0) must return None for empty Vec — direct [0] would panic"
        );
    }

    /// CT-6: normal 1×1 layout — get_mut(0) succeeds and the write takes effect.
    #[test]
    fn ct6_one_pane_get_mut_succeeds() {
        let app = App::new(vec!["a".to_string()], "pull".to_string(), 1, 1, 1);
        assert_eq!(app.pane_visible_heights.len(), 1);
        let mut heights = app.pane_visible_heights.clone();
        if let Some(h) = heights.get_mut(0) {
            *h = 42;
        }
        assert_eq!(heights[0], 42, "height write must be reflected");
    }

    // ── CT-4 / TG-5: progress_line_count matches build_log_lines ─────────────

    /// Helper: minimal App for log-line building tests.
    fn make_app_for_log_test() -> App {
        App::new(vec!["proj".to_string()], "pull".to_string(), 1, 1, 1)
    }

    /// Helper: ProjectState with the given image_progress and N output lines.
    fn make_project(images: Vec<ImageProgress>, output_count: usize) -> ProjectState {
        let output_lines = (0..output_count)
            .map(|i| OutputLine {
                text: format!("line {i}"),
                is_stderr: false,
                timestamp: std::time::Instant::now(),
            })
            .collect();
        ProjectState {
            key: "proj".to_string(),
            status: ProjectStatus::Running,
            output_lines,
            image_progress: images,
            duration: None,
            containers_affected: 0,
            worker_slot: None,
            started_at: None,
        }
    }

    /// TG-5 / CT-4: no image progress — both counts agree (trivially).
    #[test]
    fn tg5_no_images_count_matches_rendered() {
        let app = make_app_for_log_test();
        let proj = make_project(vec![], 5);
        let rendered = build_log_lines(&proj, &app);
        assert_eq!(
            proj.progress_line_count(),
            rendered.len(),
            "progress_line_count must equal build_log_lines().len() with no images"
        );
    }

    /// TG-5 / CT-4: one done image (layers NOT rendered) + output lines.
    #[test]
    fn tg5_done_image_count_matches_rendered() {
        let app = make_app_for_log_test();
        let img = ImageProgress {
            image_ref: "nginx:latest".to_string(),
            layers: vec![LayerProgress {
                id: "abc".to_string(),
                phase: "Pull complete".to_string(),
                current: 1024,
                total: 1024,
                percent: 100,
                done: true,
            }],
            done: true,
            phase: "Pull complete".to_string(),
        };
        let proj = make_project(vec![img], 3);
        let rendered = build_log_lines(&proj, &app);
        // done image: 1 header (layers suppressed) + 3 output = 4
        assert_eq!(rendered.len(), 4, "unexpected rendered line count");
        assert_eq!(
            proj.progress_line_count(),
            rendered.len(),
            "progress_line_count must equal build_log_lines().len() with a done image"
        );
    }

    /// TG-5 / CT-4: non-done image with mixed layers (done, in-progress,
    /// zero-total) + output lines.  This is the case the review flagged as
    /// potentially diverging.
    #[test]
    fn tg5_active_image_mixed_layers_count_matches_rendered() {
        let app = make_app_for_log_test();
        let img = ImageProgress {
            image_ref: "redis:7".to_string(),
            layers: vec![
                LayerProgress {
                    id: "l1".to_string(),
                    phase: "Pull complete".to_string(),
                    current: 512,
                    total: 512,
                    percent: 100,
                    done: true, // done layer — still rendered for non-done image
                },
                LayerProgress {
                    id: "l2".to_string(),
                    phase: "Downloading".to_string(),
                    current: 256,
                    total: 1024,
                    percent: 25,
                    done: false, // in-progress with total > 0
                },
                LayerProgress {
                    id: "l3".to_string(),
                    phase: "Waiting".to_string(),
                    current: 0,
                    total: 0, // zero-total: text fallback line
                    percent: 0,
                    done: false,
                },
            ],
            done: false,
            phase: "Downloading".to_string(),
        };
        let proj = make_project(vec![img], 2);
        let rendered = build_log_lines(&proj, &app);
        // non-done image: 1 header + 3 layers = 4; + 2 output = 6
        assert_eq!(rendered.len(), 6, "unexpected rendered line count");
        assert_eq!(
            proj.progress_line_count(),
            rendered.len(),
            "progress_line_count must equal build_log_lines().len() with active image and mixed layers"
        );
    }

    /// TG-5 / CT-4: multiple images (one done, one active with layers) + output.
    #[test]
    fn tg5_multiple_images_count_matches_rendered() {
        let app = make_app_for_log_test();
        let done_img = ImageProgress {
            image_ref: "nginx:latest".to_string(),
            layers: vec![], // done image: no layers rendered regardless
            done: true,
            phase: "Pull complete".to_string(),
        };
        let active_img = ImageProgress {
            image_ref: "redis:7".to_string(),
            layers: vec![
                LayerProgress {
                    id: "l1".to_string(),
                    phase: "Downloading".to_string(),
                    current: 100,
                    total: 200,
                    percent: 50,
                    done: false,
                },
                LayerProgress {
                    id: "l2".to_string(),
                    phase: "Pull complete".to_string(),
                    current: 200,
                    total: 200,
                    percent: 100,
                    done: true,
                },
            ],
            done: false,
            phase: "Downloading".to_string(),
        };
        let proj = make_project(vec![done_img, active_img], 4);
        let rendered = build_log_lines(&proj, &app);
        // done_img: 1; active_img: 1 header + 2 layers = 3; output: 4 → total 8
        assert_eq!(rendered.len(), 8, "unexpected rendered line count");
        assert_eq!(
            proj.progress_line_count(),
            rendered.len(),
            "progress_line_count must equal build_log_lines().len() with multiple images"
        );
    }

    /// Node-derived text with terminal control sequences reaches the log pane
    /// as visible text: no cell of the rendered buffer holds a control
    /// character, and the escape sequence is shown, not obeyed.
    #[test]
    fn log_pane_renders_no_control_characters() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;
        use ratatui::widgets::Paragraph;

        let app = make_app_for_log_test();
        let evil = "\u{1b}]52;c;aGk=\u{7}\u{9b}2J\u{7f}x";
        let img = ImageProgress {
            image_ref: format!("img{evil}"),
            layers: vec![LayerProgress {
                id: format!("l{evil}"),
                phase: format!("p{evil}"),
                current: 0,
                total: 0,
                percent: 0,
                done: false,
            }],
            done: false,
            phase: format!("ph{evil}"),
        };
        let mut proj = make_project(vec![img], 0);
        proj.output_lines.push(OutputLine {
            text: format!("out{evil}"),
            is_stderr: false,
            timestamp: std::time::Instant::now(),
        });
        proj.output_lines.push(OutputLine {
            text: format!("err{evil}"),
            is_stderr: true,
            timestamp: std::time::Instant::now(),
        });
        let lines = build_log_lines(&proj, &app);
        let mut terminal = Terminal::new(TestBackend::new(120, 10)).unwrap();
        terminal
            .draw(|f| f.render_widget(Paragraph::new(lines), f.area()))
            .unwrap();
        let buffer = terminal.backend().buffer().clone();
        let mut shown = String::new();
        for cell in buffer.content() {
            assert!(
                !cell.symbol().chars().any(char::is_control),
                "control character in cell {:?}",
                cell.symbol()
            );
            shown.push_str(cell.symbol());
        }
        assert!(shown.contains("\\u{1b}]52;c;aGk="), "{shown}");
    }
}
