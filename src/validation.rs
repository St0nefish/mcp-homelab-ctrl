use std::path::Path;
use std::process::Command;

use crate::error::DeployerError;
use crate::output;

pub fn validate_compose(compose_file: &Path) -> Result<(), DeployerError> {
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

    match Command::new("docker")
        .args(["compose", "-f"])
        .arg(compose_file)
        .arg("config")
        .output()
    {
        Ok(result) => {
            let stderr = String::from_utf8_lossy(&result.stderr);
            let critical_errors: Vec<&str> = stderr
                .lines()
                .filter(|line| {
                    !line.is_empty()
                        && !line.to_lowercase().contains("variable is not set")
                        && ["error", "invalid", "unknown", "deprecated"]
                            .iter()
                            .any(|kw| line.to_lowercase().contains(kw))
                })
                .collect();

            if !result.status.success() || !critical_errors.is_empty() {
                let error_msg = if critical_errors.is_empty() {
                    stderr.to_string()
                } else {
                    critical_errors.join("\n")
                };
                output::log_error(&format!("Compose file has critical errors:\n{error_msg}"));
                return Err(DeployerError::Validation(format!(
                    "Compose file has critical errors:\n{error_msg}"
                )));
            }

            output::log_success("Validation passed");
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            output::log_error(
                "docker command not found. Is Docker installed?\nValidation requires docker to be available locally.",
            );
            Err(DeployerError::Validation("docker command not found".into()))
        }
        Err(e) => {
            output::log_error(&format!("Validation failed: {e}"));
            Err(DeployerError::Validation(format!("Validation failed: {e}")))
        }
    }
}

/// Extract the stderr filter logic so it can be tested without spawning Docker.
///
/// Returns the subset of `stderr_lines` that are considered critical errors:
/// lines that contain one of the keywords (`error`, `invalid`, `unknown`,
/// `deprecated`) but do NOT contain `"variable is not set"`.
pub(crate) fn filter_critical_stderr<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    lines
        .iter()
        .copied()
        .filter(|line| {
            !line.is_empty()
                && !line.to_lowercase().contains("variable is not set")
                && ["error", "invalid", "unknown", "deprecated"]
                    .iter()
                    .any(|kw| line.to_lowercase().contains(kw))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper: run filter on newline-separated string for ergonomic test input.
    fn filter(input: &str) -> Vec<&str> {
        let lines: Vec<&str> = input.lines().collect();
        filter_critical_stderr(&lines)
    }

    #[test]
    fn test_error_keyword_is_flagged() {
        let result = filter("some error occurred in service web");
        assert_eq!(result, vec!["some error occurred in service web"]);
    }

    #[test]
    fn test_invalid_keyword_is_flagged() {
        let result = filter("invalid configuration for service db");
        assert_eq!(result, vec!["invalid configuration for service db"]);
    }

    #[test]
    fn test_unknown_keyword_is_flagged() {
        let result = filter("unknown key 'replicas' in service app");
        assert_eq!(result, vec!["unknown key 'replicas' in service app"]);
    }

    #[test]
    fn test_deprecated_keyword_is_flagged() {
        let result = filter("deprecated: 'links' is no longer recommended");
        assert_eq!(result, vec!["deprecated: 'links' is no longer recommended"]);
    }

    #[test]
    fn test_variable_is_not_set_suppressed() {
        let result = filter("WARN: variable is not set: DB_PASSWORD");
        assert!(
            result.is_empty(),
            "\"variable is not set\" lines must be suppressed, got: {result:?}"
        );
    }

    #[test]
    fn test_variable_is_not_set_with_error_keyword_suppressed() {
        // Even if the line contains "error" it must be suppressed when it also
        // contains "variable is not set".
        let result = filter("error: variable is not set: MY_VAR");
        assert!(
            result.is_empty(),
            "line with both 'error' and 'variable is not set' must be suppressed: {result:?}"
        );
    }

    #[test]
    fn test_plain_info_line_ignored() {
        let result = filter("Validating compose file...");
        assert!(
            result.is_empty(),
            "plain info lines must be ignored: {result:?}"
        );
    }

    #[test]
    fn test_empty_line_ignored() {
        let result = filter("");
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
        let result = filter(input);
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
        let result = filter("ERROR: something went wrong");
        assert_eq!(result, vec!["ERROR: something went wrong"]);

        let result2 = filter("DEPRECATED usage of volumes_from");
        assert_eq!(result2, vec!["DEPRECATED usage of volumes_from"]);
    }

    #[test]
    fn test_no_critical_lines_returns_empty() {
        let input = "\
Starting service web
Pulling image nginx:latest
Network created
";
        let result = filter(input);
        assert!(result.is_empty(), "no critical lines expected: {result:?}");
    }
}
