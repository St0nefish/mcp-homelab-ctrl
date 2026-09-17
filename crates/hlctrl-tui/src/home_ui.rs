//! Ratatui draw functions for the home-screen project/action picker.

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};

use super::home::{HomeAction, HomeApp, HomePanel};

pub fn draw_home(frame: &mut Frame, app: &HomeApp) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(3),
        ])
        .split(frame.area());

    draw_header(frame, app, chunks[0]);
    draw_main(frame, app, chunks[1]);
    draw_footer(frame, chunks[2]);
}

fn draw_header(frame: &mut Frame, app: &HomeApp, area: Rect) {
    let count = app.all_projects.len();
    let selected = app.selected_set.len();
    let text = if selected > 0 {
        format!(
            "  hlctrl \u{2014} Homelab Controller    {} projects loaded, {} selected",
            count, selected
        )
    } else {
        format!(
            "  hlctrl \u{2014} Homelab Controller    {} projects loaded",
            count
        )
    };
    let paragraph = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    frame.render_widget(paragraph, area);
}

fn draw_main(frame: &mut Frame, app: &HomeApp, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

    draw_project_list(frame, app, cols[0]);
    draw_action_list(frame, app, cols[1]);
}

fn draw_project_list(frame: &mut Frame, app: &HomeApp, area: Rect) {
    let items: Vec<ListItem> = app
        .all_projects
        .iter()
        .enumerate()
        .map(|(i, (key, _))| {
            let selected_marker = if app.selected_set.contains(&i) {
                "\u{25cf}"
            } else {
                "\u{25cb}"
            };
            let style = if i == app.project_cursor && app.focused_panel == HomePanel::Projects {
                Style::default().add_modifier(Modifier::REVERSED)
            } else if app.selected_set.contains(&i) {
                Style::default().fg(Color::Green)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::raw(format!(" {} ", selected_marker)),
                Span::raw(key.as_str()),
            ]))
            .style(style)
        })
        .collect();

    let border_style = if app.focused_panel == HomePanel::Projects {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let list = List::new(items).block(
        Block::default()
            .title(" PROJECTS ")
            .borders(Borders::ALL)
            .border_style(border_style),
    );
    frame.render_widget(list, area);
}

fn draw_action_list(frame: &mut Frame, app: &HomeApp, area: Rect) {
    let actions = HomeAction::all();
    let items: Vec<ListItem> = actions
        .iter()
        .enumerate()
        .map(|(i, action)| {
            let cursor = if i == app.action_cursor && app.focused_panel == HomePanel::Actions {
                ">"
            } else {
                " "
            };
            let style = if i == app.action_cursor && app.focused_panel == HomePanel::Actions {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::raw(format!(" {} ", cursor)),
                Span::styled(
                    format!("{:<10}", action.label()),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::styled(action.description(), Style::default().fg(Color::DarkGray)),
            ]))
            .style(style)
        })
        .collect();

    let border_style = if app.focused_panel == HomePanel::Actions {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let list = List::new(items).block(
        Block::default()
            .title(" ACTIONS ")
            .borders(Borders::ALL)
            .border_style(border_style),
    );
    frame.render_widget(list, area);
}

fn draw_footer(frame: &mut Frame, area: Rect) {
    let keys = Line::from(vec![
        Span::styled(" j/k ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw("Navigate  "),
        Span::styled("Space ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw("Toggle  "),
        Span::styled("a ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw("All  "),
        Span::styled("A ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw("None  "),
        Span::styled(
            "Tab/\u{2192} ",
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Span::raw("Actions  "),
        Span::styled("Enter ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw("Go  "),
        Span::styled("q ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw("Quit"),
    ]);

    let paragraph = Paragraph::new(keys).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    frame.render_widget(paragraph, area);
}
