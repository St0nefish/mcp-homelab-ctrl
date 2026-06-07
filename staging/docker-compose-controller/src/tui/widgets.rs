use ratatui::style::{Color, Style};
use ratatui::text::Span;

use super::ProjectStatus;

pub fn status_icon(status: &ProjectStatus) -> Span<'static> {
    match status {
        ProjectStatus::Queued => Span::styled("◌ ", Style::default().fg(Color::DarkGray)),
        ProjectStatus::Waiting => Span::styled("⋯ ", Style::default().fg(Color::Blue)),
        ProjectStatus::Running => Span::styled("⟳ ", Style::default().fg(Color::Yellow)),
        ProjectStatus::Success => Span::styled("✓ ", Style::default().fg(Color::Green)),
        ProjectStatus::Failed { .. } => Span::styled("✗ ", Style::default().fg(Color::Red)),
        ProjectStatus::Skipped => Span::styled("⊘ ", Style::default().fg(Color::DarkGray)),
    }
}

pub fn status_style(status: &ProjectStatus) -> Style {
    match status {
        ProjectStatus::Queued => Style::default().fg(Color::DarkGray),
        ProjectStatus::Waiting => Style::default().fg(Color::Blue),
        ProjectStatus::Running => Style::default().fg(Color::Yellow),
        ProjectStatus::Success => Style::default().fg(Color::Green),
        ProjectStatus::Failed { .. } => Style::default().fg(Color::Red),
        ProjectStatus::Skipped => Style::default().fg(Color::DarkGray),
    }
}

pub fn status_label(status: &ProjectStatus) -> &'static str {
    match status {
        ProjectStatus::Queued => "queued",
        ProjectStatus::Waiting => "waiting",
        ProjectStatus::Running => "running",
        ProjectStatus::Success => "done",
        ProjectStatus::Failed { .. } => "failed",
        ProjectStatus::Skipped => "skipped",
    }
}

/// Heuristic: does this log line look like an actual error?
/// Docker compose sends most output to stderr, so we can't rely on is_stderr alone.
pub fn looks_like_error(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("error")
        || lower.contains("failed")
        || lower.contains("fatal")
        || lower.contains("panic")
        || (lower.contains("exit code") && !lower.contains("exit code 0"))
}

pub fn format_duration(d: std::time::Duration) -> String {
    let secs = d.as_secs_f64();
    if secs < 60.0 {
        format!("{:.1}s", secs)
    } else {
        let mins = secs as u64 / 60;
        let remaining = secs as u64 % 60;
        format!("{}m{}s", mins, remaining)
    }
}

pub fn format_progress(done: usize, total: usize) -> String {
    format!("{}/{} projects", done, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_duration_seconds() {
        assert_eq!(
            format_duration(std::time::Duration::from_secs_f64(0.0)),
            "0.0s"
        );
        assert_eq!(
            format_duration(std::time::Duration::from_secs_f64(1.5)),
            "1.5s"
        );
        assert_eq!(
            format_duration(std::time::Duration::from_secs_f64(59.9)),
            "59.9s"
        );
    }

    #[test]
    fn test_format_duration_minutes() {
        assert_eq!(format_duration(std::time::Duration::from_secs(60)), "1m0s");
        assert_eq!(format_duration(std::time::Duration::from_secs(90)), "1m30s");
        assert_eq!(format_duration(std::time::Duration::from_secs(125)), "2m5s");
    }

    #[test]
    fn test_format_progress() {
        assert_eq!(format_progress(0, 5), "0/5 projects");
        assert_eq!(format_progress(3, 5), "3/5 projects");
        assert_eq!(format_progress(5, 5), "5/5 projects");
    }

    #[test]
    fn test_status_icon_variants() {
        let _ = status_icon(&ProjectStatus::Queued);
        let _ = status_icon(&ProjectStatus::Waiting);
        let _ = status_icon(&ProjectStatus::Running);
        let _ = status_icon(&ProjectStatus::Success);
        let _ = status_icon(&ProjectStatus::Failed { exit_code: 1 });
        let _ = status_icon(&ProjectStatus::Skipped);
    }

    #[test]
    fn test_status_style_variants() {
        let _ = status_style(&ProjectStatus::Queued);
        let _ = status_style(&ProjectStatus::Waiting);
        let _ = status_style(&ProjectStatus::Running);
        let _ = status_style(&ProjectStatus::Success);
        let _ = status_style(&ProjectStatus::Failed { exit_code: 1 });
        let _ = status_style(&ProjectStatus::Skipped);
    }

    #[test]
    fn test_status_label() {
        assert_eq!(status_label(&ProjectStatus::Queued), "queued");
        assert_eq!(status_label(&ProjectStatus::Waiting), "waiting");
        assert_eq!(status_label(&ProjectStatus::Running), "running");
        assert_eq!(status_label(&ProjectStatus::Success), "done");
        assert_eq!(
            status_label(&ProjectStatus::Failed { exit_code: 1 }),
            "failed"
        );
        assert_eq!(status_label(&ProjectStatus::Skipped), "skipped");
    }

    #[test]
    fn test_looks_like_error() {
        assert!(looks_like_error("Error: something broke"));
        assert!(looks_like_error("command failed"));
        assert!(looks_like_error("FATAL: crash"));
        assert!(looks_like_error("panic: runtime error"));
        assert!(looks_like_error("exit code 1"));
        assert!(!looks_like_error("exit code 0"));
        assert!(!looks_like_error("Pulling image..."));
        assert!(!looks_like_error("Container started"));
        assert!(!looks_like_error("")); // empty string
    }
}
