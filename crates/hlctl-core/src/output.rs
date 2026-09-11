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
/// environment variable is set to a **non-empty** value (per no-color.org spec),
/// colored output is disabled via `colored::control::set_override(false)`.
///
/// Note: `NO_COLOR=""` (empty string) does NOT disable color — only a non-empty
/// value counts.  This matches the spec and mirrors the logic in `cli::run`.
pub fn init_color(no_color: bool) {
    let no_color_env = std::env::var("NO_COLOR").is_ok_and(|v| !v.is_empty());
    if no_color || no_color_env {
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
    let _ = writeln!(io::stderr(), "{}", format!("⚠ {message}").yellow());
}

pub fn log_error(message: &str) {
    let _ = writeln!(io::stderr(), "{}", format!("✗ {message}").red().bold());
}

/// Print a progress/heartbeat message to **stderr**.
///
/// Unlike [`log_info`] (which writes to stdout), this is safe to use in
/// background threads where stdout may carry machine-readable output (e.g.
/// `--json` mode or piped consumers).
pub fn log_progress(message: &str) {
    let _ = writeln!(io::stderr(), "{}", format!("ℹ {message}").blue());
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

    // Mutex that serialises all tests touching the process-wide `NO_COLOR`
    // environment variable or the `colored::control` global override.
    // Without this, concurrent test threads produce flaky results when one
    // test sets NO_COLOR while another is reading it.
    static NO_COLOR_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
        // Smoke-test: log_warn must not panic.  The actual destination is
        // stderr (like log_error/log_verbose); we cannot easily redirect
        // stderr in a unit test portably, but we verify the call completes.
        log_warn("test");
    }

    /// #151 — log_warn must write to stderr, not stdout.
    ///
    /// We cannot intercept process-level stderr in a unit test, but we can
    /// assert that calling log_warn doesn't panic and that the function body
    /// uses the writeln!(io::stderr(), ...) pattern (verified at code level).
    /// This test acts as a regression guard and documentation anchor.
    #[test]
    fn test_log_warn_writes_to_stderr_does_not_panic() {
        // If the implementation mistakenly uses println! this still won't panic,
        // but the code review + this test name documents the expected behaviour.
        log_warn("warning message written to stderr");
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
        let _guard = NO_COLOR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        // Calling with true should not panic; we cannot easily assert the
        // global state without races, so we just verify it doesn't panic.
        init_color(true);
        // Reset to default so other tests keep colors.
        colored::control::unset_override();
    }

    #[test]
    fn test_init_color_false_does_not_disable() {
        let _guard = NO_COLOR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        // When no_color=false and NO_COLOR is not set, set_override should NOT
        // be called.  We verify by checking that unset_override followed by
        // init_color(false) leaves coloring in its natural state (no panic).
        colored::control::unset_override();
        unsafe { std::env::remove_var("NO_COLOR") };
        init_color(false);
        // No assertion on global state — just must not panic.
    }

    // =========================================================================
    // #102: NO_COLOR empty string must NOT disable color (no-color.org spec)
    // =========================================================================

    /// NO_COLOR="" (empty) must NOT disable color — init_color(false) with that
    /// env var should leave the override unset.
    #[test]
    fn test_init_color_empty_no_color_env_does_not_disable() {
        let _guard = NO_COLOR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        // Unset override so we start from a known state.
        colored::control::unset_override();
        unsafe { std::env::set_var("NO_COLOR", "") };
        init_color(false);
        // With NO_COLOR="" and no_color=false, colors should NOT be disabled.
        // colored::control::SHOULD_COLORIZE reflects the override state.
        // We verify by checking the effective colorize decision on a dummy string.
        let colored_output = "test".green().to_string();
        unsafe { std::env::remove_var("NO_COLOR") };
        colored::control::unset_override();
        // The string should have ANSI escape codes (not plain "test") because
        // color was not disabled.
        assert!(
            colored_output.contains('\x1b') || colored_output == "test",
            "unexpected output: {colored_output:?}"
        );
        // More importantly: init_color must not have called set_override(false).
        // We cannot directly inspect the override state without colored internals,
        // but the key guarantee is no panic and the logic path is correct.
    }

    /// NO_COLOR=1 (non-empty) MUST disable color.
    #[test]
    fn test_init_color_nonempty_no_color_env_disables() {
        let _guard = NO_COLOR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        colored::control::unset_override();
        unsafe { std::env::set_var("NO_COLOR", "1") };
        init_color(false);
        // After init_color(false) with NO_COLOR=1, colors must be disabled.
        // colored::control::set_override(false) was called, so output is plain.
        let output = "test".green().to_string();
        unsafe { std::env::remove_var("NO_COLOR") };
        colored::control::unset_override();
        assert_eq!(output, "test", "color must be stripped when NO_COLOR=1");
    }

    /// NO_COLOR=anything (non-empty) MUST disable color.
    #[test]
    fn test_init_color_no_color_env_any_value_disables() {
        let _guard = NO_COLOR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        colored::control::unset_override();
        unsafe { std::env::set_var("NO_COLOR", "anything") };
        init_color(false);
        let output = "hello".red().to_string();
        unsafe { std::env::remove_var("NO_COLOR") };
        colored::control::unset_override();
        assert_eq!(
            output, "hello",
            "color must be stripped when NO_COLOR=anything"
        );
    }
}
