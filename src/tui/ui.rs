use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState,
    Table,
};

use super::widgets::{
    format_duration, format_progress, looks_like_error, status_icon, status_label, status_style,
};
use super::{App, AppMode, FocusPane, ProjectState, ProjectStatus};

pub fn draw(frame: &mut Frame, app: &mut App) {
    let chunks = Layout::vertical([
        Constraint::Percentage(60),
        Constraint::Min(5),
        Constraint::Length(1),
    ])
    .split(frame.area());

    if app.is_complete() {
        let visible_height = chunks[0].height.saturating_sub(2) as usize;
        app.pane_visible_heights[0] = visible_height;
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

    // Store summary area for mouse hit-testing
    app.tui_areas.summary = chunks[1];

    if app.show_info {
        draw_info_popup(frame, app);
    }
}

fn draw_log_panes(frame: &mut Frame, app: &mut App, area: Rect) {
    let rows = app.layout_rows;
    let cols = app.layout_columns;

    // Split into rows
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

    // Auto-scroll for running projects, respect manual scroll otherwise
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
        .scroll((scroll as u16, 0));

    frame.render_widget(paragraph, area);

    // Scrollbar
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

/// Build the display lines for a project's log pane.
/// If structured progress data is available, render progress gauges; otherwise raw log lines.
fn build_log_lines<'a>(project: &'a ProjectState, app: &'a App) -> Vec<Line<'a>> {
    let mut lines: Vec<Line> = Vec::new();

    if !project.image_progress.is_empty() {
        for img in &project.image_progress {
            if img.done {
                // Completed image: single summary line
                lines.push(Line::from(vec![
                    Span::styled("  \u{2714} ", Style::default().fg(Color::Green)),
                    Span::styled(img.image_ref.clone(), Style::default().fg(Color::Green)),
                    Span::styled(
                        format!(" — {}", img.phase),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]));
            } else {
                // In-progress image: header + per-layer progress
                lines.push(Line::from(vec![
                    Span::styled("  \u{25b6} ", Style::default().fg(Color::Yellow)),
                    Span::styled(
                        img.image_ref.clone(),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" — {}", img.phase),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]));

                for layer in &img.layers {
                    if layer.done {
                        lines.push(Line::from(vec![
                            Span::styled("    \u{2714} ", Style::default().fg(Color::Green)),
                            Span::styled(
                                format!("{}: {}", &layer.id[..layer.id.len().min(12)], layer.phase),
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
                                format!("{}: ", &layer.id[..layer.id.len().min(12)]),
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
                                format!("{}: {}", &layer.id[..layer.id.len().min(12)], layer.phase),
                                Style::default().fg(Color::DarkGray),
                            ),
                        ]));
                    }
                }
            }
        }
    }

    // Append raw output lines
    for line in &project.output_lines {
        let relative = line.timestamp.duration_since(app.start_time);
        let ts = format!("[+{:.1}s] ", relative.as_secs_f64());
        let ts_span = Span::styled(ts, Style::default().fg(Color::DarkGray));

        if line.is_stderr || looks_like_error(&line.text) {
            lines.push(Line::from(vec![
                ts_span,
                Span::styled(line.text.clone(), Style::default().fg(Color::Red)),
            ]));
        } else {
            lines.push(Line::from(vec![ts_span, Span::raw(line.text.clone())]));
        }
    }

    lines
}

/// Render a text-based progress bar of given width.
fn progress_bar(percent: u8, width: usize) -> String {
    let filled = (percent as usize * width) / 100;
    let empty = width.saturating_sub(filled);
    format!(
        "[{}{}]",
        "\u{2588}".repeat(filled),
        "\u{2591}".repeat(empty)
    )
}

/// Format byte sizes for display.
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
                    format!("{}{} containers", slot_prefix, project.containers_affected)
                }
                ProjectStatus::Failed { exit_code } => {
                    format!("{}exit {}", slot_prefix, exit_code)
                }
                ProjectStatus::Running => {
                    // Show last log line, truncated
                    let last_line = project
                        .output_lines
                        .last()
                        .map(|l| {
                            if l.text.len() > 30 {
                                format!("{}...", &l.text[..27])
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

            // Highlight selected row when table is focused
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
            Span::raw(&project.key),
        ]),
        Line::from(vec![
            Span::styled("  Status:      ", Style::default().fg(Color::DarkGray)),
            Span::raw(&status_text),
        ]),
        Line::from(vec![
            Span::styled("  Worker slot: ", Style::default().fg(Color::DarkGray)),
            Span::raw(&slot_text),
        ]),
        Line::from(vec![
            Span::styled("  Duration:    ", Style::default().fg(Color::DarkGray)),
            Span::raw(&duration_text),
        ]),
        Line::from(vec![
            Span::styled("  Containers:  ", Style::default().fg(Color::DarkGray)),
            Span::raw(project.containers_affected.to_string()),
        ]),
        Line::from(vec![
            Span::styled("  Output:      ", Style::default().fg(Color::DarkGray)),
            Span::raw(format!("{} lines", project.output_lines.len())),
        ]),
    ];

    let popup_width = 40u16;
    let popup_height = (lines.len() as u16) + 2; // +2 for borders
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
