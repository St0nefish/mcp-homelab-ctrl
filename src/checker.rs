use crate::docker::apply_context;
use anyhow::Result;
use std::collections::HashMap;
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
    pub image: String,
    pub registry_digest: Option<String>,
    pub registry_error: Option<String>,
    pub update_available: bool,
}

/// Returns true if the image reference is pinned to a specific digest.
fn is_digest_pinned(image: &str) -> bool {
    image.contains("@sha256:")
}

/// Pure logic: determine if a container is stale based on digests.
fn compute_is_stale(container_digest: &str, local_digest: &str) -> bool {
    !container_digest.is_empty() && !local_digest.is_empty() && container_digest != local_digest
}

/// Pure logic: determine if an update is available based on digests.
fn compute_update_available(local_digest: &str, registry_digest: &str) -> bool {
    !local_digest.is_empty() && registry_digest != local_digest
}

/// Check a single project for stale containers.
pub async fn check_project(
    project_key: &str,
    compose_file: &Path,
    docker_context: Option<&str>,
) -> Result<Vec<ContainerCheck>> {
    let work_dir = compose_file.parent().unwrap();
    let filename = compose_file
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    // Get running containers via docker compose ps
    let mut builder = Command::new("docker");
    apply_context(&mut builder, docker_context);
    let output = builder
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

        let container_name = container["Name"].as_str().unwrap_or_default().to_string();
        let service = container["Service"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let image = container["Image"].as_str().unwrap_or_default().to_string();

        if container_name.is_empty() || image.is_empty() {
            continue;
        }

        // Get container's image digest
        let container_digest = get_inspect_value(&container_name, "{{.Image}}", docker_context)
            .await
            .unwrap_or_default();

        // Get local image digest
        let local_digest = get_inspect_value(&image, "{{.Id}}", docker_context)
            .await
            .unwrap_or_default();

        // Get version labels
        let container_version = get_inspect_value(
            &container_name,
            "{{index .Config.Labels \"org.opencontainers.image.version\"}}",
            docker_context,
        )
        .await
        .ok()
        .filter(|v| !v.is_empty() && v != "<no value>");

        let image_version = get_inspect_value(
            &image,
            "{{index .Config.Labels \"org.opencontainers.image.version\"}}",
            docker_context,
        )
        .await
        .ok()
        .filter(|v| !v.is_empty() && v != "<no value>");

        let is_stale = compute_is_stale(&container_digest, &local_digest);

        checks.push(ContainerCheck {
            project_key: project_key.to_string(),
            service,
            container_name,
            container_digest,
            local_digest,
            is_stale,
            container_version,
            image_version,
            image,
            registry_digest: None,
            registry_error: None,
            update_available: false,
        });
    }

    Ok(checks)
}

async fn get_inspect_value(
    target: &str,
    format: &str,
    docker_context: Option<&str>,
) -> Result<String> {
    let mut builder = Command::new("docker");
    apply_context(&mut builder, docker_context);
    let output = builder
        .args(["inspect", "--format", format, target])
        .output()
        .await?;

    if !output.status.success() {
        anyhow::bail!("docker inspect failed for {}", target);
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Fetch the registry config digest for an image without pulling it.
///
/// Returns the image config digest from the registry manifest, which can be
/// compared directly against the local image ID (`docker inspect --format '{{.Id}}'`).
///
/// For manifest lists (multi-platform images), detects the local platform and
/// fetches the platform-specific manifest.
async fn get_registry_config_digest(
    image: &str,
    docker_context: Option<&str>,
) -> Result<Option<String>> {
    // Run docker manifest inspect to get the manifest
    let mut builder = Command::new("docker");
    apply_context(&mut builder, docker_context);
    let output = builder
        .args(["manifest", "inspect", "--verbose", image])
        .output()
        .await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "docker manifest inspect failed for {}: {}",
            image,
            stderr.trim()
        );
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let manifest: serde_json::Value = serde_json::from_str(&stdout)?;

    // Single-platform manifest: object with SchemaV2Manifest.config.digest
    if let Some(config_digest) = manifest
        .pointer("/SchemaV2Manifest/config/digest")
        .and_then(|v| v.as_str())
    {
        return Ok(Some(config_digest.to_string()));
    }

    // Multi-platform manifest list: array of manifests
    if let Some(manifests) = manifest.as_array() {
        // Detect local platform from the image
        let platform = get_inspect_value(image, "{{.Os}}/{{.Architecture}}", docker_context)
            .await
            .unwrap_or_else(|_| "linux/amd64".to_string());

        let (target_os, target_arch) = platform.split_once('/').unwrap_or(("linux", "amd64"));

        // Find the matching platform entry
        for entry in manifests {
            let descriptor = &entry["Descriptor"];
            let plat = &descriptor["platform"];
            let os = plat["os"].as_str().unwrap_or_default();
            let arch = plat["architecture"].as_str().unwrap_or_default();

            if os == target_os && arch == target_arch {
                // Check if this entry already has the config digest
                if let Some(config_digest) = entry
                    .pointer("/SchemaV2Manifest/config/digest")
                    .and_then(|v| v.as_str())
                {
                    return Ok(Some(config_digest.to_string()));
                }

                // Otherwise fetch the platform-specific manifest by digest
                if let Some(digest) = descriptor["digest"].as_str() {
                    let platform_ref = format!("{}@{}", image, digest);
                    let mut platform_builder = Command::new("docker");
                    apply_context(&mut platform_builder, docker_context);
                    let platform_output = platform_builder
                        .args(["manifest", "inspect", "--verbose", &platform_ref])
                        .output()
                        .await?;

                    if platform_output.status.success() {
                        let platform_stdout = String::from_utf8_lossy(&platform_output.stdout);
                        let platform_manifest: serde_json::Value =
                            serde_json::from_str(&platform_stdout)?;

                        if let Some(config_digest) = platform_manifest
                            .pointer("/SchemaV2Manifest/config/digest")
                            .and_then(|v| v.as_str())
                        {
                            return Ok(Some(config_digest.to_string()));
                        }
                    }
                }
            }
        }
    }

    Ok(None)
}

/// Fetch registry digests for all unique images, deduplicating requests.
async fn fetch_registry_digests(
    checks: &[ContainerCheck],
    docker_context: Option<&str>,
) -> HashMap<String, Result<Option<String>, String>> {
    let mut unique_images: Vec<String> = checks
        .iter()
        .map(|c| c.image.clone())
        .filter(|img| !is_digest_pinned(img))
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .collect();
    unique_images.sort();

    let mut handles = Vec::new();
    for image in unique_images {
        let img = image.clone();
        let ctx = docker_context.map(str::to_string);
        let handle = tokio::spawn(async move {
            let result = get_registry_config_digest(&img, ctx.as_deref()).await;
            (img, result)
        });
        handles.push(handle);
    }

    let mut results = HashMap::new();
    for handle in handles {
        match handle.await {
            Ok((image, Ok(digest))) => {
                results.insert(image, Ok(digest));
            }
            Ok((image, Err(e))) => {
                results.insert(image, Err(e.to_string()));
            }
            Err(e) => {
                // JoinError — shouldn't happen normally
                eprintln!("task join error: {}", e);
            }
        }
    }

    results
}

/// Truncate a digest string to `sha256:` prefix + 12 hex chars (19 total).
fn truncate_digest(digest: &str) -> &str {
    if digest.len() > 19 {
        &digest[..19]
    } else {
        digest
    }
}

fn print_check_results(all_checks: &[ContainerCheck], errors: &[String], check_registry: bool) {
    if !all_checks.is_empty() {
        if check_registry {
            println!(
                "{:<25} {:<20} {:<12} {:<15} REGISTRY",
                "PROJECT", "SERVICE", "STATUS", "VERSION"
            );
            println!("{}", "\u{2500}".repeat(90));
        } else {
            println!(
                "{:<25} {:<20} {:<12} VERSION",
                "PROJECT", "SERVICE", "STATUS"
            );
            println!("{}", "\u{2500}".repeat(70));
        }

        for check in all_checks {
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

            if check_registry {
                let registry_status = if is_digest_pinned(&check.image) {
                    "\x1b[90m- Pinned\x1b[0m".to_string()
                } else if let Some(ref err) = check.registry_error {
                    format!("\x1b[31m? {}\x1b[0m", truncate_error(err))
                } else if check.update_available {
                    "\x1b[36m\u{21e1} Update available\x1b[0m".to_string()
                } else if check.registry_digest.is_some() {
                    "\x1b[32m\u{2713} Up to date\x1b[0m".to_string()
                } else {
                    "\x1b[90m- Unknown\x1b[0m".to_string()
                };

                println!(
                    "{:<25} {:<20} {:<22} {:<15} {}",
                    check.project_key, check.service, status, version, registry_status
                );
            } else {
                println!(
                    "{:<25} {:<20} {:<22} {}",
                    check.project_key, check.service, status, version
                );
            }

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

    for err in errors {
        eprintln!("\x1b[31merror: {}\x1b[0m", err);
    }

    let stale_count = all_checks.iter().filter(|c| c.is_stale).count();
    let update_count = all_checks.iter().filter(|c| c.update_available).count();
    let total = all_checks.len();

    if check_registry && update_count > 0 {
        println!(
            "\nSummary: {}/{} containers have registry updates available (dcc pull)",
            update_count, total
        );
    }
    if stale_count > 0 {
        println!(
            "\nSummary: {}/{} containers need restart (docker compose up -d)",
            stale_count, total
        );
    } else if total > 0 && update_count == 0 {
        println!("\nAll {} containers are up to date", total);
    }
}

/// Truncate an error message for display in the table.
fn truncate_error(err: &str) -> &str {
    let max = 30;
    if err.len() > max { &err[..max] } else { err }
}

/// Run check across all projects in parallel, print results.
pub async fn run_check(
    projects: Vec<(String, std::path::PathBuf)>,
    quiet: bool,
    check_registry: bool,
    json: bool,
    docker_context: Option<String>,
) -> Result<bool> {
    let mut handles = Vec::new();

    for (key, compose_file) in projects {
        let ctx = docker_context.clone();
        let handle =
            tokio::spawn(async move { check_project(&key, &compose_file, ctx.as_deref()).await });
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

    // Phase 2: registry checks
    if check_registry && !all_checks.is_empty() {
        let registry_results = fetch_registry_digests(&all_checks, docker_context.as_deref()).await;

        for check in &mut all_checks {
            if is_digest_pinned(&check.image) {
                continue;
            }
            if let Some(result) = registry_results.get(&check.image) {
                match result {
                    Ok(Some(registry_digest)) => {
                        check.update_available =
                            compute_update_available(&check.local_digest, registry_digest);
                        check.registry_digest = Some(registry_digest.clone());
                    }
                    Ok(None) => {
                        // Could not determine registry digest
                    }
                    Err(e) => {
                        check.registry_error = Some(e.clone());
                    }
                }
            }
        }
    }

    // Phase 3: print results
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&crate::json::build_check(&all_checks))?
        );
    } else if !quiet {
        print_check_results(&all_checks, &errors, check_registry);
    }

    let any_stale = all_checks.iter().any(|c| c.is_stale);
    let any_update = check_registry && all_checks.iter().any(|c| c.update_available);
    Ok(!any_stale && !any_update)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_check(overrides: impl FnOnce(&mut ContainerCheck)) -> ContainerCheck {
        let mut check = ContainerCheck {
            project_key: "test".to_string(),
            service: "web".to_string(),
            container_name: "test-web-1".to_string(),
            container_digest: "sha256:abc123".to_string(),
            local_digest: "sha256:abc123".to_string(),
            is_stale: false,
            container_version: None,
            image_version: None,
            image: "nginx:latest".to_string(),
            registry_digest: None,
            registry_error: None,
            update_available: false,
        };
        overrides(&mut check);
        check
    }

    #[test]
    fn test_stale_detection() {
        let check = make_check(|c| {
            c.container_digest = "sha256:aaa".to_string();
            c.local_digest = "sha256:bbb".to_string();
            c.is_stale = true;
            c.container_version = Some("1.0".to_string());
            c.image_version = Some("1.1".to_string());
        });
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
        let check = make_check(|c| {
            c.container_digest = digest.clone();
            c.local_digest = digest;
            c.container_version = Some("1.0".to_string());
            c.image_version = Some("1.0".to_string());
        });
        assert!(!check.is_stale);
    }

    #[test]
    fn test_is_digest_pinned() {
        assert!(is_digest_pinned(
            "nginx@sha256:abc123def456789abcdef0123456789abcdef0123456789abcdef0123456789a"
        ));
        assert!(!is_digest_pinned("nginx:latest"));
        assert!(!is_digest_pinned("nginx:1.25"));
        assert!(!is_digest_pinned("registry.example.com/app:v1"));
    }

    #[test]
    fn test_update_available_flag() {
        let check = make_check(|c| {
            c.local_digest = "sha256:aaa".to_string();
            c.registry_digest = Some("sha256:bbb".to_string());
            c.update_available = true;
        });
        assert!(check.update_available);
        assert!(!check.is_stale);
    }

    #[test]
    fn test_registry_error_flag() {
        let check = make_check(|c| {
            c.registry_error = Some("unauthorized".to_string());
        });
        assert!(check.registry_error.is_some());
        assert!(!check.update_available);
    }

    #[test]
    fn test_truncate_error_short() {
        assert_eq!(truncate_error("short"), "short");
    }

    #[test]
    fn test_truncate_error_long() {
        let long = "a]".repeat(20);
        assert_eq!(truncate_error(&long).len(), 30);
    }

    // --- compute_is_stale tests ---

    #[test]
    fn test_compute_is_stale_both_empty() {
        assert!(!compute_is_stale("", ""));
    }

    #[test]
    fn test_compute_is_stale_container_empty() {
        assert!(!compute_is_stale("", "sha256:abc"));
    }

    #[test]
    fn test_compute_is_stale_local_empty() {
        assert!(!compute_is_stale("sha256:abc", ""));
    }

    #[test]
    fn test_compute_is_stale_matching() {
        assert!(!compute_is_stale("sha256:abc", "sha256:abc"));
    }

    #[test]
    fn test_compute_is_stale_differing() {
        assert!(compute_is_stale("sha256:abc", "sha256:def"));
    }

    // --- compute_update_available tests ---

    #[test]
    fn test_compute_update_available_empty_local() {
        assert!(!compute_update_available("", "sha256:abc"));
    }

    #[test]
    fn test_compute_update_available_matching() {
        assert!(!compute_update_available("sha256:abc", "sha256:abc"));
    }

    #[test]
    fn test_compute_update_available_differing() {
        assert!(compute_update_available("sha256:abc", "sha256:def"));
    }

    // --- is_digest_pinned edge cases ---

    #[test]
    fn test_is_digest_pinned_empty_string() {
        assert!(!is_digest_pinned(""));
    }

    #[test]
    fn test_is_digest_pinned_at_without_sha256() {
        assert!(!is_digest_pinned("nginx@md5:abc123"));
    }
}
