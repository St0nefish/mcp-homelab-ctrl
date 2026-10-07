//! Local `docker compose config` validation (async).
//!
//! `validate_compose` runs `docker compose config -f <file>` with a 30 s
//! timeout and parses the stderr output to distinguish "variable is not set"
//! informational warnings from genuine configuration errors.

use std::path::Path;
use std::time::Duration;

use tokio::process::Command;

use crate::error::DeployError;
use crate::output;

/// Run `docker compose config -f <compose_file>` and verify it succeeds.
///
/// - On exit 0: surfaces any "variable is not set" warnings found in stderr.
///   In `--strict` mode these become a hard error.
/// - On exit non-0: reports critical stderr lines (keywords: error, invalid,
///   unknown, deprecated) while still surfacing unset-var warnings.
/// - Times out after 30 s to guard against an unresponsive Docker daemon.
pub async fn validate_compose(compose_file: &Path, strict: bool) -> Result<(), DeployError> {
    output::log_step(&format!("Validating {}", compose_file.display()));

    if !compose_file.exists() {
        output::log_error(&format!(
            "Compose file not found: {}",
            compose_file.display()
        ));
        return Err(DeployError::Validation(format!(
            "Compose file not found: {}",
            compose_file.display()
        )));
    }

    // 30 s matches the deployer timeout. On a healthy host the command
    // completes in under a second; 30 s tolerates a slow daemon while still
    // bounding the hang that occurs when Docker is completely unresponsive.
    let timeout = Duration::from_secs(30);

    let mut cmd = Command::new("docker");
    cmd.args(["compose", "-f"]);
    cmd.arg(compose_file);
    cmd.arg("config");
    // Kill the subprocess when the future is dropped (e.g. on timeout) so
    // it does not linger as an orphan process.
    cmd.kill_on_drop(true);

    let output_result = tokio::time::timeout(timeout, cmd.output()).await;

    let result = match output_result {
        Ok(Ok(out)) => out,
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            output::log_error(
                "docker command not found. Is Docker installed?\nValidation requires docker to be available locally.",
            );
            return Err(DeployError::Validation("docker command not found".into()));
        }
        Ok(Err(e)) => {
            output::log_error(&format!("Validation failed: {e}"));
            return Err(DeployError::Validation(format!("Validation failed: {e}")));
        }
        Err(_elapsed) => {
            // The subprocess is killed via kill_on_drop; partial stderr is
            // unavailable at this point — we accept that trade-off.
            output::log_error(&format!(
                "docker compose config timed out after {}s",
                timeout.as_secs()
            ));
            return Err(DeployError::Validation(format!(
                "docker compose config timed out after {}s",
                timeout.as_secs()
            )));
        }
    };

    if result.status.success() {
        // Exit 0: compose is valid. Surface any "variable is not set" warnings
        // even on success, so operators know what to expect at deploy time.
        let stderr = String::from_utf8_lossy(&result.stderr);
        let lines: Vec<&str> = stderr.lines().collect();
        let filtered = filter_critical_stderr(&lines);
        print_unset_var_warnings(&filtered.unset_vars, strict)?;

        output::log_success("Validation passed");
        return Ok(());
    }

    // Non-zero exit: scan stderr for the most actionable line.
    let stderr = String::from_utf8_lossy(&result.stderr);
    let lines: Vec<&str> = stderr.lines().collect();
    let filtered = filter_critical_stderr(&lines);

    // Surface unset-var warnings even on the failure path.
    // Ignore the strict-mode error here — the compose error takes precedence.
    let _ = print_unset_var_warnings(&filtered.unset_vars, strict);

    let error_msg = build_error_message(&filtered, &stderr);
    output::log_error(&format!("Compose file has critical errors:\n{error_msg}"));
    Err(DeployError::Validation(format!(
        "Compose file has critical errors:\n{error_msg}"
    )))
}

/// Print a clearly-labeled warning section for env vars that are not set locally.
///
/// When `strict` is `true`, missing vars are treated as a hard error.
fn print_unset_var_warnings(unset_vars: &[String], strict: bool) -> Result<(), DeployError> {
    if unset_vars.is_empty() {
        return Ok(());
    }
    let var_list = unset_vars
        .iter()
        .map(|v| format!("  - {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    if strict {
        output::log_error(&format!(
            "The following environment variables are referenced but not set locally \
             (--strict mode):\n\
             {var_list}\n\
             Set the missing vars locally or remove --strict to allow them to be \
             substituted on the remote host."
        ));
        return Err(DeployError::Validation(format!(
            "Missing env vars in strict mode: {}",
            unset_vars.join(", ")
        )));
    }
    output::log_warn(&format!(
        "The following environment variables are referenced but not available locally:\n\
         {var_list}\n\
         These will be substituted on the remote host. If they are also not set there, \
         the deploy will fail. Run `hlctrl-deploy validate --strict` to treat missing \
         vars as an error."
    ));
    Ok(())
}

/// The result of filtering docker compose stderr output.
pub(crate) struct FilteredStderr<'a> {
    /// Lines containing actionable error keywords, excluding "variable is not set".
    pub critical: Vec<&'a str>,
    /// Variable names extracted from "variable is not set" lines.
    pub unset_vars: Vec<String>,
}

/// Build the error message for a non-zero docker compose exit.
///
/// When `filtered.critical` is non-empty the specific critical lines are used.
/// When it is empty (no recognized keywords in stderr), the raw stderr is used
/// as the fallback so that operators always receive actionable output even for
/// unfamiliar error messages.
pub(crate) fn build_error_message(filtered: &FilteredStderr<'_>, raw_stderr: &str) -> String {
    if filtered.critical.is_empty() {
        raw_stderr.to_string()
    } else {
        filtered.critical.join("\n")
    }
}

/// Split docker compose stderr into critical errors and unset-var warnings.
///
/// Returns a [`FilteredStderr`] with:
/// - `critical`: lines that contain `error`, `invalid`, `unknown`, or
///   `deprecated` but do NOT contain `"variable is not set"`.
/// - `unset_vars`: variable names parsed from `"variable is not set"` lines.
pub(crate) fn filter_critical_stderr<'a>(lines: &[&'a str]) -> FilteredStderr<'a> {
    let mut critical = Vec::new();
    let mut unset_vars = Vec::new();

    for &line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_lowercase();
        if lower.contains("variable is not set") {
            // Extract the variable name from patterns like:
            //   WARN: variable is not set: VAR_NAME
            //   error: variable is not set: VAR_NAME
            //   variable is not set: VAR_NAME
            let var_name = line
                .split("variable is not set")
                .nth(1)
                .map(|s| s.trim_start_matches(':').trim())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| line.to_string());
            unset_vars.push(var_name);
        } else if ["error", "invalid", "unknown", "deprecated"]
            .iter()
            .any(|kw| lower.contains(kw))
        {
            critical.push(line);
        }
    }

    FilteredStderr {
        critical,
        unset_vars,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn filter_critical(input: &str) -> Vec<&str> {
        let lines: Vec<&str> = input.lines().collect();
        filter_critical_stderr(&lines).critical
    }

    fn filter_unset(input: &str) -> Vec<String> {
        let lines: Vec<&str> = input.lines().collect();
        filter_critical_stderr(&lines).unset_vars
    }

    #[test]
    fn test_error_keyword_is_flagged() {
        let result = filter_critical("some error occurred in service web");
        assert_eq!(result, vec!["some error occurred in service web"]);
    }

    #[test]
    fn test_invalid_keyword_is_flagged() {
        let result = filter_critical("invalid configuration for service db");
        assert_eq!(result, vec!["invalid configuration for service db"]);
    }

    #[test]
    fn test_unknown_keyword_is_flagged() {
        let result = filter_critical("unknown key 'replicas' in service app");
        assert_eq!(result, vec!["unknown key 'replicas' in service app"]);
    }

    #[test]
    fn test_deprecated_keyword_is_flagged() {
        let result = filter_critical("deprecated: 'links' is no longer recommended");
        assert_eq!(result, vec!["deprecated: 'links' is no longer recommended"]);
    }

    #[test]
    fn test_variable_is_not_set_not_in_critical() {
        let result = filter_critical("WARN: variable is not set: DB_PASSWORD");
        assert!(
            result.is_empty(),
            "\"variable is not set\" lines must not appear in critical errors, got: {result:?}"
        );
    }

    #[test]
    fn test_variable_is_not_set_captured_in_unset_vars() {
        let result = filter_unset("WARN: variable is not set: DB_PASSWORD");
        assert_eq!(
            result,
            vec!["DB_PASSWORD"],
            "variable name must be extracted into unset_vars: {result:?}"
        );
    }

    #[test]
    fn test_variable_is_not_set_with_error_keyword_goes_to_unset_vars() {
        let critical = filter_critical("error: variable is not set: MY_VAR");
        assert!(
            critical.is_empty(),
            "line with both 'error' and 'variable is not set' must not be in critical: {critical:?}"
        );
        let unset = filter_unset("error: variable is not set: MY_VAR");
        assert_eq!(
            unset,
            vec!["MY_VAR"],
            "variable name must be captured in unset_vars: {unset:?}"
        );
    }

    #[test]
    fn test_plain_info_line_ignored() {
        let result = filter_critical("Validating compose file...");
        assert!(
            result.is_empty(),
            "plain info lines must be ignored: {result:?}"
        );
    }

    #[test]
    fn test_empty_line_ignored() {
        let result = filter_critical("");
        assert!(result.is_empty(), "empty lines must be ignored: {result:?}");
    }

    #[test]
    fn test_mixed_lines_only_critical_flagged() {
        let input = "\
Validating compose file...
WARN: variable is not set: SMTP_PASS
error: service web has no image or build
Parsing network default
deprecated: version field is obsolete
";
        let result = filter_critical(input);
        assert_eq!(
            result,
            vec![
                "error: service web has no image or build",
                "deprecated: version field is obsolete",
            ],
            "only critical lines should be returned"
        );
    }

    #[test]
    fn test_keyword_match_is_case_insensitive() {
        let result = filter_critical("ERROR: something went wrong");
        assert_eq!(result, vec!["ERROR: something went wrong"]);

        let result2 = filter_critical("DEPRECATED usage of volumes_from");
        assert_eq!(result2, vec!["DEPRECATED usage of volumes_from"]);
    }

    #[test]
    fn test_no_critical_lines_returns_empty() {
        let input = "\
Starting service web
Pulling image nginx:latest
Network created
";
        let result = filter_critical(input);
        assert!(result.is_empty(), "no critical lines expected: {result:?}");
    }

    #[test]
    fn test_unset_vars_separated_from_critical_errors() {
        let input = "\
Validating compose file...
WARN: variable is not set: VAR_A
error: service web has no image or build
WARN: variable is not set: VAR_B
deprecated: version field is obsolete
error: variable is not set: ALSO_UNSET
";
        let lines: Vec<&str> = input.lines().collect();
        let filtered = filter_critical_stderr(&lines);

        assert_eq!(
            filtered.critical,
            vec![
                "error: service web has no image or build",
                "deprecated: version field is obsolete",
            ],
            "critical must contain only genuine errors: {:?}",
            filtered.critical
        );

        assert_eq!(
            filtered.unset_vars,
            vec!["VAR_A", "VAR_B", "ALSO_UNSET"],
            "unset_vars must list extracted variable names: {:?}",
            filtered.unset_vars
        );
    }

    #[test]
    fn test_deprecation_warning_flagged_by_filter_but_exit0_gates_first() {
        let result = filter_critical(
            "WARN[0000] /docker-compose.yml: deprecated `version` field will be ignored",
        );
        assert_eq!(
            result.len(),
            1,
            "filter still flags 'deprecated' lines for use on failure path: {result:?}"
        );

        let obsolete_result = filter_critical(
            "WARN[0000] /docker-compose.yml: the attribute `version` is obsolete, it will be ignored",
        );
        assert!(
            obsolete_result.is_empty(),
            "docker's 'obsolete' warning does not contain 'deprecated' and must not be flagged: {obsolete_result:?}"
        );
    }

    /// Regression: when docker compose exits non-zero with stderr that contains
    /// no recognized keyword (error/invalid/unknown/deprecated), the error
    /// message must fall back to the raw stderr rather than producing a blank
    /// failure that gives the operator no information.
    ///
    /// This calls `build_error_message` — the real helper used by `validate_compose`
    /// — so the assertion guards the actual fallback branch.
    #[test]
    fn test_keyword_free_stderr_falls_back_to_raw_content() {
        // Simulated non-zero exit output with no recognized keywords.
        let raw = "something went completely sideways\nstatus: exit code 1";
        let lines: Vec<&str> = raw.lines().collect();
        let filtered = filter_critical_stderr(&lines);

        // Pre-condition: no critical lines found (no recognized keyword).
        assert!(
            filtered.critical.is_empty(),
            "expected no critical lines for keyword-free stderr, got: {:?}",
            filtered.critical
        );

        // Call the real production helper — must fall back to raw stderr.
        let error_msg = build_error_message(&filtered, raw);

        assert!(
            !error_msg.is_empty(),
            "fallback error message must not be empty when stderr has no keywords"
        );
        assert!(
            error_msg.contains("something went completely sideways"),
            "fallback message must include raw stderr content, got: {error_msg:?}"
        );
    }

    /// When critical lines ARE present, build_error_message must return those
    /// lines joined — not the raw stderr — so the operator sees the most
    /// actionable output first.
    #[test]
    fn test_build_error_message_prefers_critical_lines() {
        let raw = "noise\nerror: service web missing image\nmore noise";
        let lines: Vec<&str> = raw.lines().collect();
        let filtered = filter_critical_stderr(&lines);

        assert!(
            !filtered.critical.is_empty(),
            "pre-condition: critical line must be detected"
        );

        let error_msg = build_error_message(&filtered, raw);

        // Must contain the actionable critical line.
        assert!(
            error_msg.contains("error: service web missing image"),
            "error message must contain the critical line: {error_msg:?}"
        );
        // Must NOT contain the raw noise that would obscure the real error.
        assert!(
            !error_msg.contains("more noise"),
            "error message must not include non-critical lines: {error_msg:?}"
        );
    }

    // ── --strict flag tests ──────────────────────────────────────────────────

    #[test]
    fn test_print_unset_var_warnings_non_strict_returns_ok() {
        let vars = vec!["DB_PASSWORD".to_string(), "SMTP_KEY".to_string()];
        let result = print_unset_var_warnings(&vars, false);
        assert!(
            result.is_ok(),
            "non-strict mode must return Ok for missing vars, got: {result:?}"
        );
    }

    #[test]
    fn test_print_unset_var_warnings_non_strict_empty_returns_ok() {
        let result = print_unset_var_warnings(&[], false);
        assert!(result.is_ok(), "empty vars must always return Ok");
    }

    #[test]
    fn test_print_unset_var_warnings_strict_returns_err() {
        let vars = vec!["DB_PASSWORD".to_string()];
        let result = print_unset_var_warnings(&vars, true);
        assert!(
            result.is_err(),
            "strict mode must return Err for missing vars, got: {result:?}"
        );
    }

    #[test]
    fn test_print_unset_var_warnings_strict_err_names_vars() {
        let vars = vec!["VAR_A".to_string(), "VAR_B".to_string()];
        let err = print_unset_var_warnings(&vars, true).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("VAR_A") && msg.contains("VAR_B"),
            "error message must name each missing variable, got: {msg}"
        );
    }

    #[test]
    fn test_print_unset_var_warnings_strict_empty_returns_ok() {
        let result = print_unset_var_warnings(&[], true);
        assert!(
            result.is_ok(),
            "strict mode with no missing vars must return Ok"
        );
    }

    /// validate_compose on a non-existent file returns Err without spawning Docker.
    /// This is the only validate_compose test that can run offline.
    #[tokio::test]
    async fn test_validate_compose_missing_file_returns_err() {
        let result = validate_compose(Path::new("/nonexistent/docker-compose.yml"), false).await;
        assert!(result.is_err(), "missing file must return Err");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("not found") || msg.contains("Compose file"),
            "error should mention the missing file: {msg}"
        );
    }

    /// Full docker integration test — requires a real `docker` binary.
    /// Skipped in offline/CI environments where docker is unavailable.
    #[tokio::test]
    #[ignore = "requires docker; run manually with `cargo test -- --ignored`"]
    async fn test_validate_compose_valid_file_passes() {
        let dir = tempfile::tempdir().unwrap();
        let compose = dir.path().join("docker-compose.yml");
        std::fs::write(&compose, "services:\n  web:\n    image: nginx:latest\n").unwrap();
        let result = validate_compose(&compose, false).await;
        assert!(result.is_ok(), "valid compose file must pass: {result:?}");
    }

    #[tokio::test]
    #[ignore = "requires docker; run manually with `cargo test -- --ignored`"]
    async fn test_validate_compose_invalid_file_returns_err() {
        let dir = tempfile::tempdir().unwrap();
        let compose = dir.path().join("docker-compose.yml");
        // Deliberately invalid YAML / compose syntax
        std::fs::write(&compose, "services:\n  web:\n    invalid_key: bad_value\n").unwrap();
        let result = validate_compose(&compose, false).await;
        assert!(result.is_err(), "invalid compose file must return Err");
    }
}
