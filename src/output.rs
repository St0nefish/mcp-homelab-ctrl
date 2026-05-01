use colored::Colorize;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU8, Ordering};

/// Global verbosity level (0 = quiet, 1 = -v, 2 = -vv).
static VERBOSITY: AtomicU8 = AtomicU8::new(0);

/// Set the process-wide verbosity level. Called once from `cli::run()`.
pub fn set_verbosity(level: u8) {
    VERBOSITY.store(level, Ordering::Relaxed);
}

/// Returns the current verbosity level.
pub fn verbosity() -> u8 {
    VERBOSITY.load(Ordering::Relaxed)
}

/// Returns `true` when the verbosity level is at least `required`.
pub fn is_verbose(required: u8) -> bool {
    VERBOSITY.load(Ordering::Relaxed) >= required
}

/// Initialize color output.  When `no_color` is `true` **or** the `NO_COLOR`
/// environment variable is set (any value), colored output is disabled via
/// `colored::control::set_override(false)`.
pub fn init_color(no_color: bool) {
    if no_color || std::env::var("NO_COLOR").is_ok() {
        colored::control::set_override(false);
    }
}

pub fn log_info(message: &str) {
    println!("{}", format!("ℹ {message}").blue());
}

pub fn log_step(message: &str) {
    println!("{}", format!("▶ {message}").blue());
}

pub fn log_success(message: &str) {
    println!("{}", format!("✓ {message}").green());
}

pub fn log_warn(message: &str) {
    println!("{}", format!("⚠ {message}").yellow());
}

pub fn log_error(message: &str) {
    let _ = writeln!(io::stderr(), "{}", format!("✗ {message}").red().bold());
}

/// Print a debug message to stderr, but only when verbosity >= `level`.
/// Use `level = 1` for `-v` messages and `level = 2` for `-vv` messages.
pub fn log_verbose(level: u8, message: &str) {
    if is_verbose(level) {
        let _ = writeln!(io::stderr(), "{}", format!("[debug] {message}").dimmed());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_info_does_not_panic() {
        log_info("test");
    }

    #[test]
    fn test_log_step_does_not_panic() {
        log_step("test");
    }

    #[test]
    fn test_log_success_does_not_panic() {
        log_success("test");
    }

    #[test]
    fn test_log_warn_does_not_panic() {
        log_warn("test");
    }

    #[test]
    fn test_set_and_get_verbosity() {
        // Save original so other tests are not affected.
        let orig = verbosity();
        set_verbosity(2);
        assert_eq!(verbosity(), 2);
        assert!(is_verbose(1));
        assert!(is_verbose(2));
        assert!(!is_verbose(3));
        // Restore.
        set_verbosity(orig);
    }

    #[test]
    fn test_is_verbose_zero_returns_false_for_nonzero_required() {
        let orig = verbosity();
        set_verbosity(0);
        assert!(!is_verbose(1));
        assert!(!is_verbose(2));
        set_verbosity(orig);
    }

    #[test]
    fn test_log_verbose_does_not_panic() {
        // Just verify neither branch panics.
        let orig = verbosity();
        set_verbosity(0);
        log_verbose(1, "suppressed message");
        set_verbosity(1);
        log_verbose(1, "visible message");
        set_verbosity(orig);
    }

    #[test]
    fn test_init_color_no_color_flag() {
        // Calling with true should not panic; we cannot easily assert the
        // global state without races, so we just verify it doesn't panic.
        init_color(true);
        // Reset to default so other tests keep colors.
        colored::control::unset_override();
    }

    #[test]
    fn test_init_color_false_does_not_disable() {
        // When no_color=false and NO_COLOR is not set, set_override should NOT
        // be called.  We verify by checking that unset_override followed by
        // init_color(false) leaves coloring in its natural state (no panic).
        colored::control::unset_override();
        init_color(false);
        // No assertion on global state — just must not panic.
    }
}
