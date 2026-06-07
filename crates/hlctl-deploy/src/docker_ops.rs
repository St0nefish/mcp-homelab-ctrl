//! Container/image inspection, health, digests, and `deploy_with_digests`.
//!
//! Wraps `Arc<dyn SshRunner>`; compose pull/up are delegated to
//! `hlctl-compose::dispatch::run_compose_streaming` in Wave 6.  The direct
//! two-`-f` override `up` in `deploy_with_digests` is invoked here because it
//! does NOT go through `run_compose_streaming` (it uses a special on-the-fly
//! override file).
//!
//! Ported from `staging/homelab-deployer/src/docker.rs`, approximately
//! lines 25–582.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use hlctl_core::ssh::{SshRunner, shell_quote};
use serde::Serialize;

use crate::error::DeployError;
use crate::ssh_push::SshPush;

// ---------------------------------------------------------------------------
// Public structs — ported from deployer's docker.rs:25-66
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ContainerState {
    pub name: String,
    pub service: String,
    pub image: String,
    pub created_at: String,
    pub state: String,
}

#[derive(Debug, Clone)]
pub struct ImageState {
    pub container_name: String,
    pub image_id: String,
    pub repository: String,
    pub tag: String,
}

#[derive(Debug, Clone)]
pub struct ImageDigest {
    pub service: String,
    pub image_ref: String,
    pub digest: String,
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // Wave 6
pub struct DeployResult {
    pub container_actions: HashMap<String, String>,
    pub images_pulled: Vec<String>,
}

/// Per-container health information gathered from `docker inspect`.
///
/// `health_status` holds the Docker HEALTHCHECK state (`"healthy"`, `"unhealthy"`,
/// `"starting"`) or `None` when the container has no HEALTHCHECK defined or the
/// HEALTHCHECK directive is `HEALTHCHECK NONE`.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerHealthInfo {
    pub name: String,
    /// Whether the container process is running.
    pub running: bool,
    /// `Some(status)` when the container has a HEALTHCHECK, `None` when it does not.
    pub health_status: Option<String>,
}

/// Actions taken per container in a deployment (for summary display).
#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // Wave 6
pub struct ContainerActions {
    pub recreated: Vec<String>,
    pub started: Vec<String>,
    pub created: Vec<String>,
    pub unchanged: Vec<String>,
}

// ---------------------------------------------------------------------------
// Internal serde types for the digest-override YAML
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct ServiceOverride {
    image: String,
}

#[derive(Debug, Serialize)]
struct ComposeOverride {
    services: BTreeMap<String, ServiceOverride>,
}

// ---------------------------------------------------------------------------
// DockerOps
// ---------------------------------------------------------------------------

/// Async docker-operations helper that wraps an `Arc<dyn SshRunner>`.
///
/// All commands are issued via `runner.run_remote(&self.host, &self.user, ...)`.
pub struct DockerOps {
    pub runner: Arc<dyn SshRunner>,
    pub host: String,
    pub user: String,
    pub compose_dir: String,
}

impl DockerOps {
    pub fn new(
        runner: Arc<dyn SshRunner>,
        host: impl Into<String>,
        user: impl Into<String>,
        compose_dir: impl Into<String>,
    ) -> Self {
        Self {
            runner,
            host: host.into(),
            user: user.into(),
            compose_dir: compose_dir.into(),
        }
    }

    // -------------------------------------------------------------------------
    // Helper: run a remote docker compose subcommand
    // -------------------------------------------------------------------------

    async fn run_compose(&self, subcmd: &str) -> Result<String, DeployError> {
        let dir_quoted = shell_quote(&self.compose_dir)?;
        let full_cmd = format!("cd {dir_quoted} && docker compose {subcmd}");
        let out = self
            .runner
            .run_remote(&self.host, &self.user, &full_cmd)
            .await?;
        if out.exit_code != 0 {
            return Err(DeployError::Docker(format!(
                "docker compose {subcmd} failed on {}: exit {}\nstderr: {}",
                self.host, out.exit_code, out.stderr
            )));
        }
        Ok(out.stdout)
    }

    // -------------------------------------------------------------------------
    // validate — docker compose config
    // -------------------------------------------------------------------------

    /// Validate the remote compose configuration with `docker compose config`.
    ///
    /// Ported from deployer's docker.rs:86.
    pub async fn validate(&self) -> Result<(), DeployError> {
        tracing::info!(host = %self.host, "docker_ops: validating compose config");
        self.run_compose("config").await?;
        tracing::info!(host = %self.host, "docker_ops: validation passed");
        Ok(())
    }

    // -------------------------------------------------------------------------
    // get_container_states — docker compose ps --format json -a
    // -------------------------------------------------------------------------

    /// Return a map of container name → `ContainerState`.
    ///
    /// Output is NDJSON (one JSON object per line).  On SSH or parse failure,
    /// returns an empty map (best-effort, mirrors deployer).
    ///
    /// Ported from deployer's docker.rs:93.
    pub async fn get_container_states(&self) -> HashMap<String, ContainerState> {
        let output = match self.run_compose("ps --format json -a").await {
            Ok(o) => o,
            Err(_) => return HashMap::new(),
        };

        let mut states = HashMap::new();
        for line in output.lines() {
            if line.is_empty() {
                continue;
            }
            if let Ok(data) = serde_json::from_str::<serde_json::Value>(line) {
                let name = data.get("Name").and_then(|v| v.as_str()).unwrap_or("");
                if !name.is_empty() {
                    states.insert(
                        name.to_string(),
                        ContainerState {
                            name: name.to_string(),
                            service: data
                                .get("Service")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            image: data
                                .get("Image")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            created_at: data
                                .get("CreatedAt")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            state: data
                                .get("State")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                        },
                    );
                }
            }
        }
        states
    }

    // -------------------------------------------------------------------------
    // get_container_health_infos — docker compose ps -q + docker inspect (chunked)
    // -------------------------------------------------------------------------

    /// Return per-container health information for all running compose containers.
    ///
    /// Issues `docker compose ps -q` to get container IDs, then `docker inspect`
    /// in **chunks of 20** to avoid ARG_MAX on large stacks (#238).
    ///
    /// HEALTHCHECK NONE handling (#120): when the container's
    /// `Config.Healthcheck.Test[0]` is `"NONE"` (case-insensitive), it is treated
    /// as "no healthcheck" and `health_status` is set to `None`.
    ///
    /// On SSH or JSON-parse failure, returns an empty `Vec` (best-effort).
    ///
    /// Ported from deployer's docker.rs:150.
    pub async fn get_container_health_infos(&self) -> Vec<ContainerHealthInfo> {
        let dir_quoted = match shell_quote(&self.compose_dir) {
            Ok(q) => q,
            Err(_) => return Vec::new(),
        };

        let ps_cmd = format!("cd {dir_quoted} && docker compose ps -q");
        let ps_output = match self
            .runner
            .run_remote(&self.host, &self.user, &ps_cmd)
            .await
        {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };

        let container_ids: Vec<&str> = ps_output
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        if container_ids.is_empty() {
            return Vec::new();
        }

        // Shell-quote each container ID before chunking.
        let ids_quoted: Vec<String> = container_ids
            .iter()
            .map(|id| {
                shlex::try_quote(id.trim())
                    .unwrap_or(std::borrow::Cow::Borrowed(id.trim()))
                    .into_owned()
            })
            .collect();

        // Chunk into groups of 20 to avoid ARG_MAX on large stacks (#238).
        const INSPECT_CHUNK_SIZE: usize = 20;
        let mut containers: Vec<serde_json::Value> = Vec::new();

        for chunk in ids_quoted.chunks(INSPECT_CHUNK_SIZE) {
            let inspect_cmd = format!("docker inspect {}", chunk.join(" "));
            let inspect_output = match self
                .runner
                .run_remote(&self.host, &self.user, &inspect_cmd)
                .await
            {
                Ok(o) => o,
                Err(_) => return Vec::new(),
            };
            let chunk_containers: Vec<serde_json::Value> =
                match serde_json::from_str(&inspect_output.stdout) {
                    Ok(c) => c,
                    Err(_) => return Vec::new(),
                };
            containers.extend(chunk_containers);
        }

        containers
            .iter()
            .filter_map(|container| {
                let name = container
                    .get("Name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim_start_matches('/');
                if name.is_empty() {
                    return None;
                }

                let running = container
                    .pointer("/State/Running")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                // #120: `HEALTHCHECK NONE` → `{"Test":["NONE"]}` means no real
                // healthcheck.  We check both None (no Healthcheck key) and the
                // NONE directive, mapping both to health_status=None.
                let has_healthcheck = {
                    let hc = container.pointer("/Config/Healthcheck");
                    match hc {
                        None => false,
                        Some(hc_val) => {
                            let is_none_directive = hc_val
                                .pointer("/Test")
                                .and_then(|t| t.as_array())
                                .map(|arr| {
                                    arr.first()
                                        .and_then(|v| v.as_str())
                                        .map(|s| s.eq_ignore_ascii_case("NONE"))
                                        .unwrap_or(false)
                                })
                                .unwrap_or(false);
                            !is_none_directive
                        }
                    }
                };

                let health_status = if has_healthcheck {
                    Some(
                        container
                            .pointer("/State/Health/Status")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_string(),
                    )
                } else {
                    None
                };

                Some(ContainerHealthInfo {
                    name: name.to_string(),
                    running,
                    health_status,
                })
            })
            .collect()
    }

    // -------------------------------------------------------------------------
    // get_image_states — docker compose images --format json
    // -------------------------------------------------------------------------

    /// Return a map of container name → `ImageState`.
    ///
    /// On SSH or JSON-parse failure, returns an empty map (best-effort).
    ///
    /// Ported from deployer's docker.rs:252.
    pub async fn get_image_states(&self) -> HashMap<String, ImageState> {
        let output = match self.run_compose("images --format json").await {
            Ok(o) => o,
            Err(_) => return HashMap::new(),
        };

        let mut states = HashMap::new();
        if let Ok(data) = serde_json::from_str::<Vec<serde_json::Value>>(&output) {
            for item in data {
                let container_name = item
                    .get("ContainerName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !container_name.is_empty() {
                    states.insert(
                        container_name.to_string(),
                        ImageState {
                            container_name: container_name.to_string(),
                            image_id: item
                                .get("ID")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            repository: item
                                .get("Repository")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            tag: item
                                .get("Tag")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                        },
                    );
                }
            }
        }
        states
    }

    // -------------------------------------------------------------------------
    // get_image_digests — docker compose ps -q + docker inspect + docker image inspect
    // -------------------------------------------------------------------------

    /// Return per-service image digests.
    ///
    /// Issues `docker compose ps -q`, then `docker inspect` to find the
    /// per-service image ID, then `docker image inspect --format '{{index .RepoDigests 0}}'`
    /// to extract the `sha256:` digest.
    ///
    /// SSH errors on `ps -q` are propagated (not swallowed) because a failure
    /// here is unambiguous and should abort the caller.  The image inspect call
    /// for each container swallows errors (best-effort digest extraction).
    ///
    /// Ported from deployer's docker.rs:405.
    pub async fn get_image_digests(
        &self,
        services: &[String],
    ) -> Result<Vec<ImageDigest>, DeployError> {
        let dir_quoted = shell_quote(&self.compose_dir)?;
        let ps_cmd = format!("cd {dir_quoted} && docker compose ps -q");
        let ps_out = self
            .runner
            .run_remote(&self.host, &self.user, &ps_cmd)
            .await?;

        if ps_out.exit_code != 0 {
            return Err(DeployError::Docker(format!(
                "docker compose ps -q failed on {}: exit {}\nstderr: {}",
                self.host, ps_out.exit_code, ps_out.stderr
            )));
        }

        let container_ids: Vec<&str> = ps_out
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        if container_ids.is_empty() {
            return Ok(Vec::new());
        }

        let ids_quoted: Vec<String> = container_ids
            .iter()
            .map(|id| shell_quote(id.trim()))
            .collect::<Result<Vec<_>, _>>()?;

        let inspect_cmd = format!("docker inspect {}", ids_quoted.join(" "));
        let inspect_out = match self
            .runner
            .run_remote(&self.host, &self.user, &inspect_cmd)
            .await
        {
            Ok(o) => o,
            Err(_) => return Ok(Vec::new()),
        };

        let containers: Vec<serde_json::Value> = match serde_json::from_str(&inspect_out.stdout) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("get_image_digests: failed to parse docker inspect output: {e}");
                return Ok(Vec::new());
            }
        };

        let mut result = Vec::new();
        for container in &containers {
            let service = container
                .pointer("/Config/Labels/com.docker.compose.service")
                .and_then(|v| v.as_str())
                .unwrap_or("");

            if !services.is_empty() && !services.iter().any(|s| s == service) {
                continue;
            }

            let image_ref = container
                .pointer("/Config/Image")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let image_id = container
                .get("Image")
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let mut digest = String::new();
            if !image_id.is_empty() {
                let id_quoted = shell_quote(image_id)?;
                let img_cmd = format!(
                    "docker image inspect {id_quoted} --format '{{{{index .RepoDigests 0}}}}'"
                );
                if let Ok(img_out) = self
                    .runner
                    .run_remote(&self.host, &self.user, &img_cmd)
                    .await
                    && img_out.stdout.contains("@sha256:")
                    && let Some(d) = img_out.stdout.split('@').nth(1)
                {
                    digest = d.trim().to_string();
                }
            }

            result.push(ImageDigest {
                service: service.to_string(),
                image_ref,
                digest,
            });
        }

        Ok(result)
    }

    // -------------------------------------------------------------------------
    // deploy_with_digests — rollback path
    // -------------------------------------------------------------------------

    /// Redeploy containers pinned to specific image digests (rollback path).
    ///
    /// Generates a `docker-compose.override.yml` pinning image digests via
    /// `serde_yaml_ng`, writes it to the remote host with `push.write_remote_file`
    /// (mode 0o600), runs `docker compose -f docker-compose.yml -f <override> up -d`
    /// via `runner.run_remote`, then cleans up the override file.
    ///
    /// The override up command does NOT go through `run_compose_streaming` because
    /// it uses a special two-`-f` invocation that is specific to this rollback path.
    ///
    /// The override file is named `.docker-compose.rollback.<PID>.yml` to avoid
    /// collisions between concurrent runs (#157).
    ///
    /// Ported from deployer's docker.rs:486.
    pub async fn deploy_with_digests(
        &self,
        digests: &[ImageDigest],
        services: &[String],
        push: &SshPush,
    ) -> Result<(), DeployError> {
        if digests.is_empty() {
            return Ok(());
        }

        tracing::info!(host = %self.host, "deploy_with_digests: redeploying with pinned digests");

        let mut overrides: HashMap<&str, String> = HashMap::new();
        for d in digests {
            if !services.is_empty() && !services.iter().any(|s| s == &d.service) {
                continue;
            }
            if !d.digest.is_empty() {
                let repo = strip_tag(&d.image_ref);
                overrides.insert(&d.service, format!("{repo}@{}", d.digest));
            } else {
                overrides.insert(&d.service, d.image_ref.clone());
            }
        }

        if overrides.is_empty() {
            tracing::info!("deploy_with_digests: no image overrides to apply");
            return Ok(());
        }

        let compose_override = ComposeOverride {
            services: overrides
                .into_iter()
                .map(|(svc, img)| (svc.to_string(), ServiceOverride { image: img }))
                .collect(),
        };
        let override_yaml = serde_yaml_ng::to_string(&compose_override).map_err(|e| {
            DeployError::Docker(format!("failed to serialize compose override YAML: {e}"))
        })?;

        // Per-process unique filename to avoid collisions with concurrent runs.
        let pid = std::process::id();
        let override_filename = format!(".docker-compose.rollback.{pid}.yml");
        let override_path = format!("{}/{override_filename}", self.compose_dir);

        // Write the override file atomically with mode 0o600 (#249: override
        // contains image refs/registry URLs that should not be world-readable).
        push.write_remote_file(override_yaml.as_bytes(), &override_path, 0o600)
            .await?;

        // Run `docker compose -f docker-compose.yml -f <override> up -d`.
        let up_cmd_suffix = build_override_up_cmd(&override_filename)?;
        let dir_quoted = shell_quote(&self.compose_dir)?;
        let up_cmd = format!("cd {dir_quoted} && docker compose {up_cmd_suffix}");

        let up_result = self
            .runner
            .run_remote(&self.host, &self.user, &up_cmd)
            .await;

        // Clean up override file regardless of success/failure.
        let rm_path = shell_quote(&override_path)?;
        let _ = self
            .runner
            .run_remote(&self.host, &self.user, &format!("rm -f {rm_path}"))
            .await;

        // Now surface any error from the up command.
        let up_out = up_result?;
        if up_out.exit_code != 0 {
            return Err(DeployError::Docker(format!(
                "deploy_with_digests: compose up failed on {}: exit {}\nstderr: {}",
                self.host, up_out.exit_code, up_out.stderr
            )));
        }

        tracing::info!(host = %self.host, "deploy_with_digests: redeployed with previous images");
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// build_override_up_cmd — testable helper
// ---------------------------------------------------------------------------

/// Build the `docker compose` sub-command string for a digest-override up.
///
/// The filename is shell-quoted to prevent injection.
pub(crate) fn build_override_up_cmd(override_filename: &str) -> Result<String, DeployError> {
    let quoted = shell_quote(override_filename)?;
    Ok(format!("-f docker-compose.yml -f {quoted} up -d"))
}

// ---------------------------------------------------------------------------
// strip_tag — port of deployer's docker.rs strip_tag
// ---------------------------------------------------------------------------

/// Strip the `:tag` suffix from an image reference, handling registries with ports.
///
/// The tag separator is the last `:` that occurs after the last `/` in the
/// reference.  This means `registry:5000/image:tag` → `registry:5000/image`.
///
/// If the reference is already digest-pinned (`@sha256:...`), it is returned
/// unchanged.
fn strip_tag(image_ref: &str) -> &str {
    if image_ref.contains('@') {
        return image_ref; // already digest-pinned
    }
    let last_slash = image_ref.rfind('/').map(|i| i + 1).unwrap_or(0);
    let name_part = &image_ref[last_slash..];
    if let Some(colon_in_name) = name_part.rfind(':') {
        &image_ref[..last_slash + colon_in_name]
    } else {
        image_ref
    }
}

// ---------------------------------------------------------------------------
// print_deployment_summary — Wave 6
// ---------------------------------------------------------------------------

/// Print a human-readable deployment summary to stdout.
///
/// Ported from deployer's docker.rs:582.
#[allow(dead_code)] // Wave 6: called from the deployment pipeline
pub fn print_deployment_summary(result: &DeployResult) {
    let actions = &result.container_actions;
    let images_pulled = &result.images_pulled;

    if actions.is_empty() {
        println!("\n▶ Deployment summary: No containers found");
        return;
    }

    let mut recreated = Vec::new();
    let mut started = Vec::new();
    let mut created = Vec::new();
    let mut unchanged = Vec::new();

    for (container, action) in actions {
        match action.as_str() {
            "Recreated" => recreated.push(container.as_str()),
            "Started" => started.push(container.as_str()),
            "Created" => created.push(container.as_str()),
            "Unchanged" => unchanged.push(container.as_str()),
            _ => started.push(container.as_str()),
        }
    }

    println!();
    println!("{}", "=".repeat(50));
    println!("▶ Deployment Summary");
    println!("{}", "=".repeat(50));

    if !images_pulled.is_empty() {
        println!("\n  [v] Images pulled ({}):", images_pulled.len());
        let mut sorted = images_pulled.clone();
        sorted.sort();
        for c in &sorted {
            println!("      - {c}");
        }
    }

    if !recreated.is_empty() {
        recreated.sort();
        println!("\n  [~] Recreated ({}):", recreated.len());
        for c in &recreated {
            println!("      - {c}");
        }
    }

    if !created.is_empty() {
        created.sort();
        println!("\n  [+] Created ({}):", created.len());
        for c in &created {
            println!("      - {c}");
        }
    }

    if !started.is_empty() {
        started.sort();
        println!("\n  [>] Started ({}):", started.len());
        for c in &started {
            println!("      - {c}");
        }
    }

    if !unchanged.is_empty() {
        unchanged.sort();
        println!("\n  [=] Unchanged ({}):", unchanged.len());
        for c in &unchanged {
            println!("      - {c}");
        }
    }

    let total = actions.len();
    let changed = recreated.len() + created.len() + started.len();
    println!(
        "\n  Total: {total} containers, {changed} changed, {} unchanged",
        unchanged.len()
    );
    if !images_pulled.is_empty() {
        println!("  Images: {} pulled", images_pulled.len());
    }
    println!("{}", "=".repeat(50));
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctl_core::ssh::{MockSshRunner, SshOutput};

    use super::*;

    fn make_ops(mock: Arc<MockSshRunner>) -> DockerOps {
        DockerOps::new(mock, "test-host", "deploy", "/srv/app")
    }

    fn make_push(mock: Arc<MockSshRunner>) -> SshPush {
        SshPush::new(mock, "test-host", "deploy", None, None, true)
    }

    fn ok(stdout: &str) -> std::result::Result<SshOutput, hlctl_core::error::SshError> {
        Ok(SshOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            exit_code: 0,
        })
    }

    fn err_resp() -> std::result::Result<SshOutput, hlctl_core::error::SshError> {
        Err(hlctl_core::error::SshError::Command {
            message: "simulated error".into(),
            returncode: 1,
            stderr: "simulated error".into(),
        })
    }

    // ── strip_tag ─────────────────────────────────────────────────────────────

    #[test]
    fn strip_tag_plain() {
        assert_eq!(strip_tag("image:tag"), "image");
    }

    #[test]
    fn strip_tag_registry_slash() {
        assert_eq!(strip_tag("registry/image:tag"), "registry/image");
    }

    #[test]
    fn strip_tag_registry_port() {
        assert_eq!(strip_tag("registry:5000/image:tag"), "registry:5000/image");
    }

    #[test]
    fn strip_tag_digest_unchanged() {
        assert_eq!(strip_tag("image@sha256:abc"), "image@sha256:abc");
    }

    #[test]
    fn strip_tag_no_tag() {
        assert_eq!(strip_tag("image"), "image");
    }

    // ── build_override_up_cmd ─────────────────────────────────────────────────

    #[test]
    fn build_override_up_cmd_structure() {
        let cmd = build_override_up_cmd(".docker-compose.rollback.12345.yml").unwrap();
        assert!(cmd.starts_with("-f docker-compose.yml -f "), "got: {cmd}");
        assert!(cmd.ends_with(" up -d"), "got: {cmd}");
    }

    #[test]
    fn build_override_up_cmd_quotes_metachar_filename() {
        let hostile = "'; touch /tmp/pwn; #";
        let cmd = build_override_up_cmd(hostile).unwrap();
        assert!(cmd.starts_with("-f docker-compose.yml -f "), "got: {cmd}");
        assert!(cmd.ends_with(" up -d"), "got: {cmd}");
        // Extract the quoted token.
        let prefix = "-f docker-compose.yml -f ";
        let suffix = " up -d";
        let quoted_token = &cmd[prefix.len()..cmd.len() - suffix.len()];
        let is_single_quoted = quoted_token.starts_with('\'') && quoted_token.ends_with('\'');
        let is_double_quoted = quoted_token.starts_with('"') && quoted_token.ends_with('"');
        assert!(
            is_single_quoted || is_double_quoted,
            "filename token must be shell-quoted; got: {quoted_token:?}"
        );
    }

    // ── get_container_states ──────────────────────────────────────────────────

    #[tokio::test]
    async fn get_container_states_single() {
        let ndjson = r#"{"Name":"app-web-1","Service":"web","Image":"nginx:latest","CreatedAt":"2024-01-01","State":"running"}"#;
        let mock = Arc::new(MockSshRunner::new(vec![ok(ndjson)]));
        let ops = make_ops(Arc::clone(&mock));
        let states = ops.get_container_states().await;
        assert_eq!(states.len(), 1);
        let s = states.get("app-web-1").unwrap();
        assert_eq!(s.service, "web");
        assert_eq!(s.state, "running");
    }

    #[tokio::test]
    async fn get_container_states_multiple() {
        let ndjson = concat!(
            r#"{"Name":"app-web-1","Service":"web","Image":"nginx:latest","CreatedAt":"2024-01-01","State":"running"}"#,
            "\n",
            r#"{"Name":"app-db-1","Service":"db","Image":"postgres:15","CreatedAt":"2024-01-01","State":"running"}"#
        );
        let mock = Arc::new(MockSshRunner::new(vec![ok(ndjson)]));
        let ops = make_ops(Arc::clone(&mock));
        let states = ops.get_container_states().await;
        assert_eq!(states.len(), 2);
    }

    #[tokio::test]
    async fn get_container_states_ssh_error_returns_empty() {
        let mock = Arc::new(MockSshRunner::new(vec![err_resp()]));
        let ops = make_ops(Arc::clone(&mock));
        let states = ops.get_container_states().await;
        assert!(states.is_empty());
    }

    #[tokio::test]
    async fn get_container_states_blank_lines_skipped() {
        let ndjson = concat!(
            r#"{"Name":"app-web-1","Service":"web","Image":"nginx:latest","CreatedAt":"2024-01-01","State":"running"}"#,
            "\n\n",
            r#"{"Name":"app-db-1","Service":"db","Image":"postgres:15","CreatedAt":"2024-01-01","State":"running"}"#
        );
        let mock = Arc::new(MockSshRunner::new(vec![ok(ndjson)]));
        let ops = make_ops(Arc::clone(&mock));
        let states = ops.get_container_states().await;
        assert_eq!(states.len(), 2);
    }

    // ── get_container_health_infos ────────────────────────────────────────────

    #[tokio::test]
    async fn health_infos_healthy_container() {
        let ps_out = ok("abc123");
        let inspect_json = r#"[{"Name":"/web_1","Config":{"Healthcheck":{}},"State":{"Running":true,"Health":{"Status":"healthy"}}}]"#;
        let mock = Arc::new(MockSshRunner::new(vec![ps_out, ok(inspect_json)]));
        let ops = make_ops(Arc::clone(&mock));
        let infos = ops.get_container_health_infos().await;
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].name, "web_1");
        assert!(infos[0].running);
        assert_eq!(infos[0].health_status.as_deref(), Some("healthy"));
    }

    #[tokio::test]
    async fn health_infos_no_healthcheck_returns_none() {
        let ps_out = ok("abc123");
        let inspect_json = r#"[{"Name":"/web_1","Config":{},"State":{"Running":true}}]"#;
        let mock = Arc::new(MockSshRunner::new(vec![ps_out, ok(inspect_json)]));
        let ops = make_ops(Arc::clone(&mock));
        let infos = ops.get_container_health_infos().await;
        assert_eq!(infos.len(), 1);
        assert!(
            infos[0].health_status.is_none(),
            "no healthcheck must give None"
        );
    }

    #[tokio::test]
    async fn health_infos_healthcheck_none_directive_returns_none() {
        // HEALTHCHECK NONE → Test:["NONE"] → health_status=None (#120)
        let ps_out = ok("abc123");
        let inspect_json = r#"[{"Name":"/web_1","Config":{"Healthcheck":{"Test":["NONE"]}},"State":{"Running":true}}]"#;
        let mock = Arc::new(MockSshRunner::new(vec![ps_out, ok(inspect_json)]));
        let ops = make_ops(Arc::clone(&mock));
        let infos = ops.get_container_health_infos().await;
        assert_eq!(infos.len(), 1);
        assert!(
            infos[0].health_status.is_none(),
            "HEALTHCHECK NONE must produce health_status=None"
        );
    }

    #[tokio::test]
    async fn health_infos_chunked_for_large_stack() {
        // 25 containers → 1 ps call + 2 inspect chunks (20 + 5).
        let n = 25usize;
        let ids: Vec<String> = (0..n).map(|i| format!("id{i:04}")).collect();
        let ps_out = ok(&(ids.join("\n") + "\n"));

        fn mk_container(i: usize) -> String {
            format!(r#"{{"Name":"/web_{i}","Config":{{}},"State":{{"Running":true}}}}"#)
        }
        let chunk1 = format!(
            "[{}]",
            (0..20).map(mk_container).collect::<Vec<_>>().join(",")
        );
        let chunk2 = format!(
            "[{}]",
            (20..n).map(mk_container).collect::<Vec<_>>().join(",")
        );

        let mock = Arc::new(MockSshRunner::new(vec![ps_out, ok(&chunk1), ok(&chunk2)]));
        let ops = make_ops(Arc::clone(&mock));
        let infos = ops.get_container_health_infos().await;
        assert_eq!(infos.len(), n, "expected {n} containers");
        // 1 ps + 2 inspect chunks = 3 calls total
        assert_eq!(
            mock.recorded_calls().len(),
            3,
            "expected 3 SSH calls: 1 ps + 2 inspect chunks"
        );
    }

    #[tokio::test]
    async fn health_infos_ps_error_returns_empty() {
        let mock = Arc::new(MockSshRunner::new(vec![err_resp()]));
        let ops = make_ops(Arc::clone(&mock));
        assert!(ops.get_container_health_infos().await.is_empty());
    }

    // ── get_image_states ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn get_image_states_normal() {
        let json = r#"[{"ContainerName":"app-web-1","ID":"sha256:abc","Repository":"nginx","Tag":"latest"}]"#;
        let mock = Arc::new(MockSshRunner::new(vec![ok(json)]));
        let ops = make_ops(Arc::clone(&mock));
        let states = ops.get_image_states().await;
        assert_eq!(states.len(), 1);
        let s = states.get("app-web-1").unwrap();
        assert_eq!(s.image_id, "sha256:abc");
    }

    #[tokio::test]
    async fn get_image_states_ssh_error_returns_empty() {
        let mock = Arc::new(MockSshRunner::new(vec![err_resp()]));
        let ops = make_ops(Arc::clone(&mock));
        assert!(ops.get_image_states().await.is_empty());
    }

    // ── get_image_digests ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn get_image_digests_empty_containers() {
        let mock = Arc::new(MockSshRunner::new(vec![ok("")]));
        let ops = make_ops(Arc::clone(&mock));
        let digests = ops.get_image_digests(&[]).await.unwrap();
        assert!(digests.is_empty());
    }

    #[tokio::test]
    async fn get_image_digests_service_label_and_sha256_extraction() {
        let inspect_json = r#"[{
            "Image": "sha256:abc",
            "Config": {
                "Image": "nginx:latest",
                "Labels": {"com.docker.compose.service": "web"}
            }
        }]"#;
        let digest_output = "nginx@sha256:deadbeef";
        let mock = Arc::new(MockSshRunner::new(vec![
            ok("abc123"),
            ok(inspect_json),
            ok(digest_output),
        ]));
        let ops = make_ops(Arc::clone(&mock));
        let digests = ops.get_image_digests(&[]).await.unwrap();
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].service, "web");
        assert_eq!(digests[0].digest, "sha256:deadbeef");
    }

    #[tokio::test]
    async fn get_image_digests_propagates_ps_error() {
        // ps -q SSH failure must propagate as Err, not silently return empty vec.
        let mock = Arc::new(MockSshRunner::new(vec![err_resp()]));
        let ops = make_ops(Arc::clone(&mock));
        assert!(
            ops.get_image_digests(&[]).await.is_err(),
            "ps -q SSH error must propagate"
        );
    }

    #[tokio::test]
    async fn get_image_digests_service_filtering() {
        let inspect_json = r#"[
            {
                "Image": "sha256:aaa",
                "Config": {"Image": "nginx:latest", "Labels": {"com.docker.compose.service": "web"}}
            },
            {
                "Image": "sha256:bbb",
                "Config": {"Image": "postgres:15", "Labels": {"com.docker.compose.service": "db"}}
            }
        ]"#;
        let mock = Arc::new(MockSshRunner::new(vec![
            ok("abc123\ndef456"),
            ok(inspect_json),
            ok("nginx@sha256:webdigest"), // only web's image inspect is called
        ]));
        let ops = make_ops(Arc::clone(&mock));
        let services = vec!["web".to_string()];
        let digests = ops.get_image_digests(&services).await.unwrap();
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].service, "web");
    }

    // ── deploy_with_digests ───────────────────────────────────────────────────

    #[tokio::test]
    async fn deploy_with_digests_empty_is_noop() {
        let ops_mock = Arc::new(MockSshRunner::new(vec![]));
        let push_mock = Arc::new(MockSshRunner::new(vec![]));
        let ops = make_ops(Arc::clone(&ops_mock));
        let push = make_push(Arc::clone(&push_mock));
        ops.deploy_with_digests(&[], &[], &push).await.unwrap();
        assert!(ops_mock.recorded_calls().is_empty());
        assert!(push_mock.recorded_stdin_calls().is_empty());
    }

    #[tokio::test]
    async fn deploy_with_digests_writes_override_and_runs_up_and_cleans_up() {
        // Sequence: write_remote_file (stdin) → up -d (run_remote) → rm -f (run_remote)
        let push_mock = Arc::new(MockSshRunner::new(vec![
            // write_remote_file uses run_remote_with_stdin
            ok(""),
        ]));
        let ops_mock = Arc::new(MockSshRunner::new(vec![
            // up -d
            ok(""),
            // rm -f cleanup
            ok(""),
        ]));

        let ops = make_ops(Arc::clone(&ops_mock));
        let push = make_push(Arc::clone(&push_mock));

        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:abc".to_string(),
        };

        ops.deploy_with_digests(&[digest], &[], &push)
            .await
            .unwrap();

        // write_remote_file was called
        let stdin_calls = push_mock.recorded_stdin_calls();
        assert_eq!(stdin_calls.len(), 1, "expected 1 write_remote_file call");
        let (_, _, write_cmd, _) = &stdin_calls[0];
        assert!(
            write_cmd.contains("install -m 600")
                && !write_cmd.contains("sudo install")
                && write_cmd.contains("/dev/stdin"),
            "write must use atomic install (no sudo): {write_cmd}"
        );

        // up -d was called, then rm -f
        let ops_calls = ops_mock.recorded_calls();
        assert_eq!(ops_calls.len(), 2, "expected up + rm calls: {ops_calls:?}");
        let (_, _, up_cmd) = &ops_calls[0];
        assert!(
            up_cmd.contains("-f docker-compose.yml") && up_cmd.contains("up -d"),
            "up call must use two -f flags: {up_cmd}"
        );
        let (_, _, rm_cmd) = &ops_calls[1];
        assert!(rm_cmd.contains("rm -f"), "cleanup must use rm -f: {rm_cmd}");
    }

    #[tokio::test]
    async fn deploy_with_digests_override_written_mode_600() {
        let push_mock = Arc::new(MockSshRunner::new(vec![ok("")]));
        let ops_mock = Arc::new(MockSshRunner::new(vec![
            ok(""), // up
            ok(""), // rm
        ]));

        let ops = make_ops(Arc::clone(&ops_mock));
        let push = make_push(Arc::clone(&push_mock));

        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:abc".to_string(),
        };

        ops.deploy_with_digests(&[digest], &[], &push)
            .await
            .unwrap();

        let stdin_calls = push_mock.recorded_stdin_calls();
        let (_, _, write_cmd, _) = &stdin_calls[0];
        assert!(
            write_cmd.contains("install -m 600"),
            "override file must be written with mode 600; got: {write_cmd}"
        );
    }

    #[tokio::test]
    async fn deploy_with_digests_override_contains_services_block() {
        let push_mock = Arc::new(MockSshRunner::new(vec![ok("")]));
        let ops_mock = Arc::new(MockSshRunner::new(vec![
            ok(""), // up
            ok(""), // rm
        ]));

        let ops = make_ops(Arc::clone(&ops_mock));
        let push = make_push(Arc::clone(&push_mock));

        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:deadbeef".to_string(),
        };

        ops.deploy_with_digests(&[digest], &[], &push)
            .await
            .unwrap();

        let stdin_calls = push_mock.recorded_stdin_calls();
        let (_, _, _, yaml_bytes) = &stdin_calls[0];
        let yaml = std::str::from_utf8(yaml_bytes).expect("yaml must be UTF-8");
        assert!(yaml.contains("services:"), "YAML must have services: block");
        // strip_tag("nginx:latest") = "nginx"; with sha256:deadbeef → nginx@sha256:deadbeef
        assert!(
            yaml.contains("nginx@sha256:deadbeef"),
            "YAML must contain pinned digest: {yaml}"
        );
    }

    #[tokio::test]
    async fn deploy_with_digests_filename_includes_pid() {
        let pid = std::process::id();
        let push_mock = Arc::new(MockSshRunner::new(vec![ok("")]));
        let ops_mock = Arc::new(MockSshRunner::new(vec![
            ok(""), // up
            ok(""), // rm
        ]));

        let ops = make_ops(Arc::clone(&ops_mock));
        let push = make_push(Arc::clone(&push_mock));

        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:abc".to_string(),
        };

        ops.deploy_with_digests(&[digest], &[], &push)
            .await
            .unwrap();

        // The write_remote_file command path must include the PID.
        let stdin_calls = push_mock.recorded_stdin_calls();
        let (_, _, write_cmd, _) = &stdin_calls[0];
        assert!(
            write_cmd.contains(&pid.to_string()),
            "override file path must include PID {pid}; got: {write_cmd}"
        );

        // The rm -f cleanup must also include the PID.
        let ops_calls = ops_mock.recorded_calls();
        let (_, _, rm_cmd) = &ops_calls[1];
        assert!(
            rm_cmd.contains(&pid.to_string()),
            "rm cleanup must include PID {pid}; got: {rm_cmd}"
        );
    }

    // ── print_deployment_summary (smoke) ──────────────────────────────────────

    #[test]
    fn print_deployment_summary_smoke() {
        let mut actions = HashMap::new();
        actions.insert("app-web-1".to_string(), "Recreated".to_string());
        actions.insert("app-db-1".to_string(), "Unchanged".to_string());
        let result = DeployResult {
            container_actions: actions,
            images_pulled: vec!["app-web-1".to_string()],
        };
        // Should not panic.
        print_deployment_summary(&result);
    }
}
