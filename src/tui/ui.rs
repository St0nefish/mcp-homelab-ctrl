use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Table,
    TableState,
};
use ratatui::Frame;

use super::widgets::{format_duration, format_progress, status_icon, status_style};
use super::{App, FocusPane, ProjectStatus};

pub fn draw(frame: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(60), Constraint::Min(5)])
        .split(frame.area());

    draw_log_panes(frame, app, chunks[0]);
    draw_project_table(frame, app, chunks[1]);
}

fn draw_log_panes(frame: &mut Frame, app: &App, area: Rect) {
    let panes = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    draw_single_log_pane(
        frame,
        app,
        panes[0],
        Some(app.selected_index),
        app.log_scroll_left,
        app.focus == FocusPane::LogLeft,
    );

    let right_index = app.right_pane_index();
    draw_single_log_pane(
        frame,
        app,
        panes[1],
        right_index,
        app.log_scroll_right,
        app.focus == FocusPane::LogRight,
    );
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

    let lines: Vec<Line> = project
        .output_lines
        .iter()
        .map(|line| {
            let relative = line.timestamp.duration_since(app.start_time);
            let ts = format!("[+{:.1}s] ", relative.as_secs_f64());
            let ts_span = Span::styled(ts, Style::default().fg(Color::DarkGray));

            if line.is_stderr {
                Line::from(vec![
                    ts_span,
                    Span::styled(line.text.clone(), Style::default().fg(Color::Red)),
                ])
            } else {
                Line::from(vec![ts_span, Span::raw(line.text.clone())])
            }
        })
        .collect();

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
            area.inner(ratatui::layout::Margin {
                vertical: 1,
                horizontal: 0,
            }),
            &mut scrollbar_state,
        );
    }
}

fn draw_project_table(frame: &mut Frame, app: &App, area: Rect) {
    let (done, total) = app.progress();
    let elapsed = format_duration(app.start_time.elapsed());
    let progress = format_progress(done, total);

    let status_text = if app.is_complete() {
        let succeeded = app.succeeded_count();
        let failed = app.failed_count();
        if failed == 0 {
            format!(
                "{} — Complete: all {} succeeded — {}",
                app.command_label, succeeded, elapsed
            )
        } else {
            format!(
                "{} — Complete: {} succeeded, {} failed — {}",
                app.command_label, succeeded, failed, elapsed
            )
        }
    } else {
        format!("{} — {} — {}", app.command_label, progress, elapsed)
    };

    let header = Row::new(vec![
        Cell::from("  "),
        Cell::from("PROJECT").style(Style::default().add_modifier(Modifier::BOLD)),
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
                ProjectStatus::Running => format_duration(app.start_time.elapsed()),
                _ => project.duration.map(format_duration).unwrap_or_default(),
            };

            let details = match &project.status {
                ProjectStatus::Success => {
                    format!("{} containers", project.containers_affected)
                }
                ProjectStatus::Failed { exit_code } => format!("exit {}", exit_code),
                ProjectStatus::Running => "running...".to_string(),
                ProjectStatus::Waiting => "waiting on deps...".to_string(),
                ProjectStatus::Skipped => "skipped (dep failed)".to_string(),
                ProjectStatus::Queued => String::new(),
            };

            let row_style = if i == app.selected_index {
                style.add_modifier(Modifier::REVERSED)
            } else {
                style
            };

            Row::new(vec![
                Cell::from(Line::from(icon)),
                Cell::from(project.key.clone()),
                Cell::from(duration_text),
                Cell::from(details),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(3),
        Constraint::Min(20),
        Constraint::Length(10),
        Constraint::Length(20),
    ];

    let table = Table::new(rows, widths).header(header).block(
        Block::default()
            .title(status_text)
            .borders(Borders::ALL)
            .border_style(if app.focus == FocusPane::Table {
                Style::default().fg(Color::Cyan)
            } else {
                Style::default().fg(Color::DarkGray)
            }),
    );

    let mut table_state = TableState::default();
    table_state.select(Some(app.selected_index));
    frame.render_stateful_widget(table, area, &mut table_state);
}
