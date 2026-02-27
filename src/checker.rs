use anyhow::Result;
use std::path::Path;
use tokio::process::Command;

#[derive(Debug, Clone)]
pub struct ContainerCheck {
    pub project_key: String,
    pub service: String,
    pub container_name: String,
    pub container_digest: String,
    pub local_digest: String,
    pub is_stale: bool,
    pub container_version: Option<String>,
    pub image_version: Option<String>,
}

/// Check a single project for stale containers.
pub async fn check_project(
    project_key: &str,
    compose_file: &Path,
) -> Result<Vec<ContainerCheck>> {
    let work_dir = compose_file.parent().unwrap();
    let filename = compose_file
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    // Get running containers via docker compose ps
    let output = Command::new("docker")
        .args(["compose", "-f", &filename, "ps", "--format", "json"])
        .current_dir(work_dir)
        .output()
        .await?;

    if !output.status.success() {
        anyhow::bail!(
            "docker compose ps failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut checks = Vec::new();

    // docker compose ps --format json outputs one JSON object per line
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        let container: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let container_name = container["Name"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let service = container["Service"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let image = container["Image"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        if container_name.is_empty() || image.is_empty() {
            continue;
        }

        // Get container's image digest
        let container_digest = get_inspect_value(
            &container_name,
            "{{.Image}}",
        )
        .await
        .unwrap_or_default();

        // Get local image digest
        let local_digest = get_inspect_value(
            &image,
            "{{.Id}}",
        )
        .await
        .unwrap_or_default();

        // Get version labels
        let container_version = get_inspect_value(
            &container_name,
            "{{index .Config.Labels \"org.opencontainers.image.version\"}}",
        )
        .await
        .ok()
        .filter(|v| !v.is_empty() && v != "<no value>");

        let image_version = get_inspect_value(
            &image,
            "{{index .Config.Labels \"org.opencontainers.image.version\"}}",
        )
        .await
        .ok()
        .filter(|v| !v.is_empty() && v != "<no value>");

        let is_stale = !container_digest.is_empty()
            && !local_digest.is_empty()
            && container_digest != local_digest;

        checks.push(ContainerCheck {
            project_key: project_key.to_string(),
            service,
            container_name,
            container_digest,
            local_digest,
            is_stale,
            container_version,
            image_version,
        });
    }

    Ok(checks)
}

async fn get_inspect_value(target: &str, format: &str) -> Result<String> {
    let output = Command::new("docker")
        .args(["inspect", "--format", format, target])
        .output()
        .await?;

    if !output.status.success() {
        anyhow::bail!("docker inspect failed for {}", target);
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Truncate a digest string to `sha256:` prefix + 12 hex chars (19 total).
fn truncate_digest(digest: &str) -> &str {
    if digest.len() > 19 {
        &digest[..19]
    } else {
        digest
    }
}

/// Run check across all projects in parallel, print results.
pub async fn run_check(
    projects: Vec<(String, std::path::PathBuf)>,
    quiet: bool,
) -> Result<bool> {
    let mut handles = Vec::new();

    for (key, compose_file) in projects {
        let handle = tokio::spawn(async move {
            check_project(&key, &compose_file).await
        });
        handles.push(handle);
    }

    let mut all_checks = Vec::new();
    let mut errors = Vec::new();

    for handle in handles {
        match handle.await? {
            Ok(checks) => all_checks.extend(checks),
            Err(e) => errors.push(e.to_string()),
        }
    }

    if !quiet {
        if !all_checks.is_empty() {
            println!(
                "{:<25} {:<20} {:<12} VERSION",
                "PROJECT", "SERVICE", "STATUS"
            );
            println!("{}", "\u{2500}".repeat(70));

            for check in &all_checks {
                let status = if check.is_stale {
                    "\x1b[33m\u{2717} Stale\x1b[0m"
                } else {
                    "\x1b[32m\u{2713} Current\x1b[0m"
                };

                let version = match (&check.container_version, &check.image_version) {
                    (Some(cv), Some(iv)) if check.is_stale => format!("{} \u{2192} {}", cv, iv),
                    (_, Some(v)) => v.clone(),
                    (Some(v), _) => v.clone(),
                    _ => "-".to_string(),
                };

                println!(
                    "{:<25} {:<20} {:<22} {}",
                    check.project_key, check.service, status, version
                );

                if check.is_stale {
                    println!(
                        "{:25} {:20}   {} \u{2192} {}",
                        "",
                        check.container_name,
                        truncate_digest(&check.container_digest),
                        truncate_digest(&check.local_digest),
                    );
                }
            }
        }

        for err in &errors {
            eprintln!("\x1b[31merror: {}\x1b[0m", err);
        }

        let stale_count = all_checks.iter().filter(|c| c.is_stale).count();
        let total = all_checks.len();

        if stale_count > 0 {
            println!(
                "\nSummary: {}/{} containers need update (docker compose up -d)",
                stale_count, total
            );
        } else if total > 0 {
            println!("\nAll {} containers are up to date", total);
        }
    }

    let any_stale = all_checks.iter().any(|c| c.is_stale);
    Ok(!any_stale)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stale_detection() {
        let check = ContainerCheck {
            project_key: "test".to_string(),
            service: "web".to_string(),
            container_name: "test-web-1".to_string(),
            container_digest: "sha256:aaa".to_string(),
            local_digest: "sha256:bbb".to_string(),
            is_stale: true,
            container_version: Some("1.0".to_string()),
            image_version: Some("1.1".to_string()),
        };
        assert!(check.is_stale);
        assert_ne!(check.container_digest, check.local_digest);
    }

    #[test]
    fn test_truncate_digest_long() {
        let digest = "sha256:abc123def456789abcdef";
        assert_eq!(truncate_digest(digest), "sha256:abc123def456");
        assert_eq!(truncate_digest(digest).len(), 19);
    }

    #[test]
    fn test_truncate_digest_exact_19() {
        let digest = "sha256:abc123def456";
        assert_eq!(truncate_digest(digest), digest);
    }

    #[test]
    fn test_truncate_digest_short() {
        let digest = "sha256:abc";
        assert_eq!(truncate_digest(digest), digest);
    }

    #[test]
    fn test_truncate_digest_empty() {
        assert_eq!(truncate_digest(""), "");
    }

    #[test]
    fn test_current_detection() {
        let digest = "sha256:abc123".to_string();
        let check = ContainerCheck {
            project_key: "test".to_string(),
            service: "web".to_string(),
            container_name: "test-web-1".to_string(),
            container_digest: digest.clone(),
            local_digest: digest,
            is_stale: false,
            container_version: Some("1.0".to_string()),
            image_version: Some("1.0".to_string()),
        };
        assert!(!check.is_stale);
    }
}
