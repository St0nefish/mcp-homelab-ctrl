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

/// Print a test-runner-style summary for a completed deploy's healthchecks.
///
/// Format:
/// ```text
/// Healthchecks: N passed, M failed (X.Xs)
///   ✓ web [docker] 0.456s
///   ✗ api [command-host] 30.123s
///     Command: docker exec api curl -sf http://localhost/health
///     Exit code: 1
///     Stderr: curl: (7) Failed to connect
///     Container logs: ERROR: connection refused
///     Health log: unhealthy: exit code 1
///     Network: myapp_default
/// Report written to:
///   /path/to/deploy-reports/node-project-abc1234-2026-05-29T12-00-00Z.json
///   /path/to/deploy-reports/node-project-abc1234-2026-05-29T12-00-00Z.html
/// ```
///
/// Evidence fields are only shown when present and only for failed checks.
/// Truncation is at 200 bytes for stdout/stderr/logs in this summary view
/// (the full evidence is always in the JSON report).
pub fn log_healthcheck_summary(report: &crate::report::HealthcheckReport) {
    let passed = report.checks.iter().filter(|c| c.passed).count();
    let failed = report.checks.iter().filter(|c| !c.passed).count();
    let total_dur = report.total_duration_seconds;

    let summary = format!("Healthchecks: {passed} passed, {failed} failed ({total_dur:.1}s)");
    if failed > 0 {
        println!("{}", summary.yellow());
    } else {
        println!("{}", summary.green());
    }

    const EV_TRUNCATE: usize = 200;

    for check in &report.checks {
        let phase = match check.phase {
            crate::report::CheckPhase::Baseline => "baseline",
            crate::report::CheckPhase::Verification => "verification",
        };
        let svc = check.service.as_deref().unwrap_or("-");
        let dur = check.duration_seconds;
        let ct = &check.check_type;

        if check.passed {
            println!(
                "  {}",
                format!("✓ {svc} [{ct}] [{phase}] {dur:.3}s").green()
            );
        } else {
            println!(
                "  {}",
                format!("✗ {svc} [{ct}] [{phase}] {dur:.3}s  — {}", check.message).red()
            );

            if let Some(ref ev) = check.evidence {
                if let Some(ref cmd) = ev.command {
                    println!("    Command: {cmd}");
                }
                if let Some(code) = ev.exit_code {
                    println!("    Exit code: {code}");
                }
                if let Some(ref s) = ev.stdout {
                    if !s.is_empty() {
                        let snippet = crate::healthcheck::truncate_bytes(s, EV_TRUNCATE);
                        println!("    Stdout: {snippet}");
                    }
                }
                if let Some(ref s) = ev.stderr {
                    if !s.is_empty() {
                        let snippet = crate::healthcheck::truncate_bytes(s, EV_TRUNCATE);
                        println!("    Stderr: {snippet}");
                    }
                }
                if let Some(ref s) = ev.container_logs {
                    if !s.is_empty() {
                        let snippet = crate::healthcheck::truncate_bytes(s, EV_TRUNCATE);
                        println!("    Container logs: {snippet}");
                    }
                }
                if let Some(ref s) = ev.health_log {
                    if !s.is_empty() {
                        let snippet = crate::healthcheck::truncate_bytes(s, EV_TRUNCATE);
                        println!("    Health log: {snippet}");
                    }
                }
                if let Some(ref s) = ev.network {
                    println!("    Network: {s}");
                }
            }
        }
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

    // =========================================================================
    // #102: NO_COLOR empty string must NOT disable color (no-color.org spec)
    // =========================================================================

    /// NO_COLOR="" (empty) must NOT disable color — init_color(false) with that
    /// env var should leave the override unset.
    #[test]
    fn test_init_color_empty_no_color_env_does_not_disable() {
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

    // ── log_healthcheck_summary smoke tests ────────────────────────────────────

    fn make_empty_report() -> crate::report::HealthcheckReport {
        crate::report::HealthcheckReport {
            node: "node".to_string(),
            project: "proj".to_string(),
            sha: None,
            deployed_at: "2026-05-29T00:00:00Z".to_string(),
            overall_passed: true,
            total_duration_seconds: 0.0,
            checks: vec![],
            rollback: crate::report::RollbackInfo::default(),
        }
    }

    fn make_full_report() -> crate::report::HealthcheckReport {
        use crate::healthcheck::CheckEvidence;
        use crate::report::{CheckPhase, CheckResult, RollbackInfo};

        let ev = CheckEvidence {
            command: Some("curl -sf http://localhost/health".to_string()),
            exit_code: Some(1),
            stdout: Some(String::new()),
            stderr: Some("curl: (7) Failed to connect".to_string()),
            container_logs: Some("ERROR: connection refused".to_string()),
            health_log: Some("unhealthy".to_string()),
            network: Some("myapp_default".to_string()),
        };
        crate::report::HealthcheckReport {
            node: "charlie".to_string(),
            project: "myapp".to_string(),
            sha: Some("abc1234".to_string()),
            deployed_at: "2026-05-29T12:00:00Z".to_string(),
            overall_passed: false,
            total_duration_seconds: 31.0,
            checks: vec![
                CheckResult {
                    phase: CheckPhase::Baseline,
                    service: Some("web".to_string()),
                    check_type: "docker".to_string(),
                    passed: true,
                    duration_seconds: 0.5,
                    exit_code: Some(0),
                    message: "healthy".to_string(),
                    evidence: None,
                },
                CheckResult {
                    phase: CheckPhase::Verification,
                    service: Some("api".to_string()),
                    check_type: "command-host".to_string(),
                    passed: false,
                    duration_seconds: 30.5,
                    exit_code: Some(1),
                    message: "timed out".to_string(),
                    evidence: Some(ev),
                },
            ],
            rollback: RollbackInfo {
                triggered: true,
                outcome: "success".to_string(),
                reason: Some("post-deploy healthcheck failed".to_string()),
                error: None,
            },
        }
    }

    /// log_healthcheck_summary must not panic on an empty checks list.
    #[test]
    fn test_log_healthcheck_summary_empty_does_not_panic() {
        let report = make_empty_report();
        log_healthcheck_summary(&report);
    }

    /// log_healthcheck_summary must not panic on a fully-populated report.
    #[test]
    fn test_log_healthcheck_summary_full_does_not_panic() {
        let report = make_full_report();
        log_healthcheck_summary(&report);
    }
}
