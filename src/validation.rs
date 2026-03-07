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
