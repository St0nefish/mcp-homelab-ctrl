use std::process::Command;

/// Build the notification message from completion counts.
fn build_message(succeeded: usize, failed: usize, total: usize) -> String {
    if failed == 0 {
        format!("{}/{} projects succeeded", succeeded, total)
    } else {
        format!(
            "{}/{} projects succeeded ({} failed)",
            succeeded, total, failed
        )
    }
}

/// Send a desktop notification when all projects have completed.
/// Fire-and-forget: failures are silently ignored (missing tools, headless servers, etc.).
pub fn send_completion_notification(succeeded: usize, failed: usize, total: usize) {
    let message = build_message(succeeded, failed, total);
    let _ = send(&message);
}

#[cfg(target_os = "macos")]
fn send(message: &str) -> Result<(), std::io::Error> {
    Command::new("osascript")
        .arg("-e")
        .arg(format!(
            "display notification \"{}\" with title \"dcc\"",
            message
        ))
        .spawn()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn send(message: &str) -> Result<(), std::io::Error> {
    Command::new("notify-send")
        .arg("dcc")
        .arg(message)
        .spawn()?;
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn send(_message: &str) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_all_succeeded() {
        assert_eq!(build_message(5, 0, 5), "5/5 projects succeeded");
    }

    #[test]
    fn test_message_some_failed() {
        assert_eq!(build_message(3, 2, 5), "3/5 projects succeeded (2 failed)");
    }

    #[test]
    fn test_message_all_failed() {
        assert_eq!(build_message(0, 3, 3), "0/3 projects succeeded (3 failed)");
    }

    #[test]
    fn test_message_single_project() {
        assert_eq!(build_message(1, 0, 1), "1/1 projects succeeded");
    }

    #[test]
    fn test_message_single_failure() {
        assert_eq!(build_message(4, 1, 5), "4/5 projects succeeded (1 failed)");
    }

    #[test]
    fn test_send_does_not_panic() {
        // Verifies fire-and-forget doesn't panic even if the command fails
        send_completion_notification(1, 0, 1);
    }
}
