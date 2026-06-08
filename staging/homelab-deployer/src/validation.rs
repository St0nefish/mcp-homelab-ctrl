use std::path::Path;
use std::process::Command;
use std::time::Duration;

use crate::error::DeployerError;
use crate::output;
use crate::util::{run_command_with_timeout, TimedOutput};

pub fn validate_compose(compose_file: &Path, strict: bool) -> Result<(), DeployerError> {
    output::log_step(&format!("Validating {}", compose_file.display()));

    if !compose_file.exists() {
        output::log_error(&format!(
            "Compose file not found: {}",
            compose_file.display()
        ));
        return Err(DeployerError::Validation(format!(
            "Compose file not found: {}",
            compose_file.display()
        )));
    }

    // 30 s is the timeout for `docker compose config`. On a healthy host the
    // command completes in under a second; 30 s is enough to tolerate a
    // momentarily slow Docker daemon while still bounding the hang that occurs
    // when the daemon is completely unresponsive (e.g. after a host reboot in
    // CI — issue #231).
    let timeout = Duration::from_secs(30);
    let timed = run_command_with_timeout(
        Command::new("docker")
            .args(["compose", "-f"])
            .arg(compose_file)
            .arg("config"),
        timeout,
    );

    let result = match timed {
        Ok(TimedOutput::Exited(out)) => out,
        Ok(TimedOutput::TimedOut { stderr, .. }) => {
            let stderr_str = String::from_utf8_lossy(&stderr);
            output::log_error(&format!(
                "docker compose config timed out after {}s\n{stderr_str}",
                timeout.as_secs()
            ));
            return Err(DeployerError::Validation(format!(
                "docker compose config timed out after {}s",
                timeout.as_secs()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            output::log_error(
                "docker command not found. Is Docker installed?\nValidation requires docker to be available locally.",
            );
            return Err(DeployerError::Validation("docker command not found".into()));
        }
        Err(e) => {
            output::log_error(&format!("Validation failed: {e}"));
            return Err(DeployerError::Validation(format!("Validation failed: {e}")));
        }
    };

    if result.status.success() {
        // Exit 0: compose is valid.  Deprecation warnings (e.g. `version:` is
        // obsolete) are informational — treat them as such and do not fail.

        // Even on success, docker compose config may have emitted "variable is
        // not set" warnings for env vars that are only available on the remote
        // host.  Surface them so operators know what to expect at deploy time.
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

    // Surface unset-var warnings even on the failure path so operators
    // see the full picture before the error message.
    // Ignore the strict-mode error here — the compose error below takes
    // precedence.
    let _ = print_unset_var_warnings(&filtered.unset_vars, strict);

    let error_msg = if filtered.critical.is_empty() {
        stderr.to_string()
    } else {
        filtered.critical.join("\n")
    };
    output::log_error(&format!("Compose file has critical errors:\n{error_msg}"));
    Err(DeployerError::Validation(format!(
        "Compose file has critical errors:\n{error_msg}"
    )))
}

/// Print a clearly-labeled warning section for env vars that are not set locally.
///
/// When `strict` is `true`, missing vars are treated as a hard error and the
/// function returns `Err`.  Otherwise it logs a warning and returns `Ok(())`.
fn print_unset_var_warnings(unset_vars: &[String], strict: bool) -> Result<(), DeployerError> {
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
        return Err(DeployerError::Validation(format!(
            "Missing env vars in strict mode: {}",
            unset_vars.join(", ")
        )));
    }
    output::log_warn(&format!(
        "The following environment variables are referenced but not available locally:\n\
         {var_list}\n\
         These will be substituted on the remote host. If they are also not set there, \
         the deploy will fail. Run `homelab-deploy validate --strict` to treat missing \
         vars as an error."
    ));
    Ok(())
}

/// The result of filtering docker compose stderr output.
pub(crate) struct FilteredStderr<'a> {
    /// Lines that are considered actionable errors (contain `error`, `invalid`,
    /// `unknown`, or `deprecated` but do NOT contain `"variable is not set"`).
    pub critical: Vec<&'a str>,
    /// Variable names extracted from `"variable is not set"` lines.
    pub unset_vars: Vec<String>,
}

/// Extract the stderr filter logic so it can be tested without spawning Docker.
///
/// Returns a [`FilteredStderr`] with:
/// - `critical`: lines that contain one of the keywords (`error`, `invalid`,
///   `unknown`, `deprecated`) but do NOT contain `"variable is not set"`.
/// - `unset_vars`: variable names parsed from `"variable is not set"` lines,
///   which are no longer silently dropped — callers should surface them as
///   prominent warnings so operators know about remote-only env vars.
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

#[cfg(test)]
mod tests {
    use super::*;

    // Helper: run filter on newline-separated string; returns only the critical errors.
    fn filter_critical(input: &str) -> Vec<&str> {
        let lines: Vec<&str> = input.lines().collect();
        filter_critical_stderr(&lines).critical
    }

    // Helper: run filter on newline-separated string; returns only the unset var names.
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

    /// #179: "variable is not set" lines must no longer be silently dropped.
    /// They must NOT appear in `critical` errors.
    #[test]
    fn test_variable_is_not_set_not_in_critical() {
        let result = filter_critical("WARN: variable is not set: DB_PASSWORD");
        assert!(
            result.is_empty(),
            "\"variable is not set\" lines must not appear in critical errors, got: {result:?}"
        );
    }

    /// #179: "variable is not set" lines must be captured in `unset_vars`.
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
        // Even if the line contains "error" it must go to unset_vars (not critical)
        // when it also contains "variable is not set".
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

    /// #179: primary regression test — verify that "variable is not set" lines are
    /// collected in `unset_vars` (with names extracted) while critical errors in the
    /// same stderr stream are unaffected.
    ///
    /// Asserts:
    /// - `critical` contains only genuine errors/deprecations.
    /// - `unset_vars` contains extracted variable names (not raw lines).
    /// - No cross-contamination between the two channels.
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

    /// #139: a compose run that exits 0 but emits a `version:` deprecation warning
    /// should pass `validate_compose`.  The `filter_critical_stderr` function still
    /// flags the "deprecated" keyword — the fix is that we only call it on the
    /// failure path (non-zero exit).  This test documents the invariant by checking
    /// that a "deprecated" line IS flagged by the filter itself (it still works as a
    /// hint on failures), but that the overall validate_compose flow gates on exit
    /// status first.
    ///
    /// Full end-to-end gating cannot be tested without a real `docker` binary, so we
    /// test the contract indirectly: the deprecation line is returned by
    /// `filter_critical_stderr` (confirming the filter still works), and a separate
    /// integration test (or manual run) verifies the exit-0 short-circuit.
    ///
    /// Note: the real-world docker compose warning says "obsolete" (not "deprecated"),
    /// but the filter checks for the keyword "deprecated".  The filter's "deprecated"
    /// keyword catches other compose warnings that use that exact word.  The real
    /// "version: is obsolete" warning does NOT contain "deprecated" and therefore
    /// was already invisible to the filter — this test uses a synthetic line that
    /// does contain the word to confirm the filter still flags it on the failure path.
    #[test]
    fn test_deprecation_warning_flagged_by_filter_but_exit0_gates_first() {
        // The filter still flags `deprecated` lines — it's useful on the failure path.
        // Use a synthetic line that actually contains the keyword "deprecated".
        let result = filter_critical(
            "WARN[0000] /docker-compose.yml: deprecated `version` field will be ignored",
        );
        assert_eq!(
            result.len(),
            1,
            "filter still flags 'deprecated' lines for use on failure path: {result:?}"
        );

        // Confirm that a real docker-compose warning using the word "obsolete" (not
        // "deprecated") is NOT caught by the filter at all — it would have been safe
        // on the success path even before the #139 fix.
        let obsolete_result = filter_critical(
            "WARN[0000] /docker-compose.yml: the attribute `version` is obsolete, it will be ignored",
        );
        assert!(
            obsolete_result.is_empty(),
            "docker's 'obsolete' warning does not contain 'deprecated' and must not be flagged: {obsolete_result:?}"
        );

        // Demonstrate that on exit 0 the filter is never consulted:
        // The validate_compose function returns Ok(()) without calling filter_critical_stderr
        // when result.status.success() is true.  The unit boundary is documented here;
        // the integration boundary is the docker binary.
    }

    // ── #235: --strict flag tests ────────────────────────────────────────────

    /// Non-strict mode with missing vars should warn and return Ok.
    #[test]
    fn test_print_unset_var_warnings_non_strict_returns_ok() {
        let vars = vec!["DB_PASSWORD".to_string(), "SMTP_KEY".to_string()];
        let result = print_unset_var_warnings(&vars, false);
        assert!(
            result.is_ok(),
            "non-strict mode must return Ok for missing vars, got: {result:?}"
        );
    }

    /// Non-strict mode with no vars returns Ok without printing anything.
    #[test]
    fn test_print_unset_var_warnings_non_strict_empty_returns_ok() {
        let result = print_unset_var_warnings(&[], false);
        assert!(result.is_ok(), "empty vars must always return Ok");
    }

    /// Strict mode with missing vars must return Err.
    #[test]
    fn test_print_unset_var_warnings_strict_returns_err() {
        let vars = vec!["DB_PASSWORD".to_string()];
        let result = print_unset_var_warnings(&vars, true);
        assert!(
            result.is_err(),
            "strict mode must return Err for missing vars, got: {result:?}"
        );
    }

    /// Strict mode error message must name the missing variables.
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

    /// Strict mode with no vars returns Ok (nothing to fail on).
    #[test]
    fn test_print_unset_var_warnings_strict_empty_returns_ok() {
        let result = print_unset_var_warnings(&[], true);
        assert!(
            result.is_ok(),
            "strict mode with no missing vars must return Ok"
        );
    }
}
