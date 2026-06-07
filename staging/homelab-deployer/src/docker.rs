use std::collections::BTreeMap;
use std::collections::HashMap;
use std::time::Duration;

use serde::Serialize;

use crate::error::DeployerError;
use crate::output;
use crate::progress::HeartbeatGuard;
use crate::ssh::{self, SshClient};

// ── Typed structs for serde_yaml digest-override serialization ────────────────

#[derive(Debug, Serialize)]
struct ServiceOverride {
    image: String,
}

#[derive(Debug, Serialize)]
struct ComposeOverride {
    services: BTreeMap<String, ServiceOverride>,
}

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
pub struct DeployResult {
    pub container_actions: HashMap<String, String>,
    pub images_pulled: Vec<String>,
}

/// Per-container health information gathered from `docker inspect`.
///
/// `health_status` holds the Docker HEALTHCHECK state (`"healthy"`, `"unhealthy"`,
/// `"starting"`) or `None` when the container has no HEALTHCHECK defined.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ContainerHealthInfo {
    pub name: String,
    /// Whether the container process is running.
    pub running: bool,
    /// `Some(status)` when the container has a HEALTHCHECK, `None` when it does not.
    pub health_status: Option<String>,
}

pub struct DockerComposeClient<'a> {
    ssh: &'a SshClient,
    compose_dir: String,
}

impl<'a> DockerComposeClient<'a> {
    pub fn new(ssh: &'a SshClient, compose_dir: &str) -> Self {
        Self {
            ssh,
            compose_dir: compose_dir.to_string(),
        }
    }

    fn run(&self, cmd: &str, hide_output: bool) -> Result<String, DeployerError> {
        let compose_dir_quoted = ssh::shell_quote(&self.compose_dir)?;
        let full_cmd = format!("cd {compose_dir_quoted} && docker compose {cmd}");
        self.ssh.run_remote(&full_cmd, hide_output, true)
    }

    pub fn validate(&self) -> Result<(), DeployerError> {
        output::log_step("Validating compose configuration...");
        self.run("config", true)?;
        output::log_info("Validation passed");
        Ok(())
    }

    pub fn get_container_states(&self) -> HashMap<String, ContainerState> {
        let output = match self.run("ps --format json -a", true) {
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

    /// Query `docker inspect` for all containers in this compose project and return
    /// per-container health information.
    ///
    /// - Containers with a HEALTHCHECK (other than `HEALTHCHECK NONE`) populate
    ///   `health_status` with the Docker-reported value (`"healthy"`, `"unhealthy"`,
    ///   `"starting"`).
    /// - Containers without a HEALTHCHECK have `health_status = None`; their
    ///   contribution to project health is determined by `running` alone.
    ///
    /// On SSH or JSON-parse failure the method returns an empty `Vec` rather than
    /// propagating the error, matching the best-effort semantics of `get_container_states`.
    pub fn get_container_health_infos(&self) -> Vec<ContainerHealthInfo> {
        let compose_dir_quoted = match ssh::shell_quote(&self.compose_dir) {
            Ok(q) => q,
            Err(_) => return Vec::new(),
        };

        let names_cmd = format!("cd {compose_dir_quoted} && docker compose ps -q");
        let ps_output = match self.ssh.run_remote(&names_cmd, true, true) {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };

        let container_ids: Vec<&str> = ps_output.lines().filter(|l| !l.trim().is_empty()).collect();
        if container_ids.is_empty() {
            return Vec::new();
        }

        let ids_arg: Vec<String> = container_ids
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
        for chunk in ids_arg.chunks(INSPECT_CHUNK_SIZE) {
            let inspect_cmd = format!("docker inspect {}", chunk.join(" "));
            let inspect_output = match self.ssh.run_remote(&inspect_cmd, true, true) {
                Ok(o) => o,
                Err(_) => return Vec::new(),
            };
            let chunk_containers: Vec<serde_json::Value> =
                match serde_json::from_str(&inspect_output) {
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

                // #120: `HEALTHCHECK NONE` → {"Test":["NONE"]} means no real healthcheck.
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

    pub fn get_image_states(&self) -> HashMap<String, ImageState> {
        let output = match self.run("images --format json", true) {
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

    pub fn pull(&self, services: &[String]) -> Result<(), DeployerError> {
        output::log_step("Pulling latest images...");
        let mut cmd = "pull".to_string();
        for s in services {
            let quoted = ssh::shell_quote(s)?;
            cmd.push(' ');
            cmd.push_str(&quoted);
        }
        // #253: stream Docker's own pull progress to the terminal and print a
        // periodic heartbeat so the operator knows the pull hasn't hung.
        // `hide_output=false` lets Docker's buffered output print at completion;
        // the heartbeat covers the silence during the transfer itself.
        let heartbeat = HeartbeatGuard::start("pulling images", Duration::from_secs(30));
        self.run(&cmd, false)?;
        drop(heartbeat);
        output::log_info("Images pulled");
        Ok(())
    }

    pub fn up(&self, services: &[String]) -> Result<(), DeployerError> {
        output::log_step("Deploying with docker compose...");
        let mut cmd = "up -d".to_string();
        for s in services {
            let quoted = ssh::shell_quote(s)?;
            cmd.push(' ');
            cmd.push_str(&quoted);
        }
        // #253: stream Docker's startup output and keep the terminal alive.
        let heartbeat = HeartbeatGuard::start("starting containers", Duration::from_secs(30));
        self.run(&cmd, false)?;
        drop(heartbeat);
        output::log_info("Containers started");
        Ok(())
    }

    pub fn deploy(
        &self,
        services: &[String],
        pull: bool,
        dry_run: bool,
    ) -> Result<DeployResult, DeployerError> {
        let containers_before = self.get_container_states();
        let images_before = self.get_image_states();

        let mut images_pulled = Vec::new();
        if pull {
            if dry_run {
                let services_str = if services.is_empty() {
                    "all services".to_string()
                } else {
                    services.join(" ")
                };
                output::log_info(&format!("[DRY RUN] Would pull images for: {services_str}"));
            } else {
                self.pull(services)?;
                let images_after_pull = self.get_image_states();
                for (name, img_state) in &images_after_pull {
                    match images_before.get(name) {
                        None => images_pulled.push(name.clone()),
                        Some(before) => {
                            if before.image_id != img_state.image_id {
                                images_pulled.push(name.clone());
                            }
                        }
                    }
                }
            }
        }

        let containers_after = if dry_run {
            let services_str = if services.is_empty() {
                "all services".to_string()
            } else {
                services.join(" ")
            };
            output::log_info(&format!(
                "[DRY RUN] Would start containers for: {services_str}"
            ));
            containers_before.clone()
        } else {
            self.up(services)?;
            self.get_container_states()
        };

        let mut actions = HashMap::new();
        for (name, after) in &containers_after {
            match containers_before.get(name) {
                None => {
                    actions.insert(name.clone(), "Created".to_string());
                }
                Some(before) => {
                    if before.created_at != after.created_at {
                        actions.insert(name.clone(), "Recreated".to_string());
                    } else if before.state != "running" && after.state == "running" {
                        actions.insert(name.clone(), "Started".to_string());
                    } else {
                        actions.insert(name.clone(), "Unchanged".to_string());
                    }
                }
            }
        }

        Ok(DeployResult {
            container_actions: actions,
            images_pulled,
        })
    }

    pub fn ps(&self) -> Result<String, DeployerError> {
        self.run("ps", true)
    }

    pub fn get_image_digests(
        &self,
        services: &[String],
    ) -> Result<Vec<ImageDigest>, DeployerError> {
        // Propagate SSH/exec errors: an SSH failure here is unambiguous and
        // should abort rather than silently returning empty results.
        let output = self.run("ps -q", true)?;

        let container_ids: Vec<&str> = output.lines().filter(|l| !l.trim().is_empty()).collect();
        if container_ids.is_empty() {
            return Ok(Vec::new());
        }

        let ids_arg: Vec<String> = container_ids
            .iter()
            .map(|id| ssh::shell_quote(id.trim()))
            .collect::<Result<Vec<_>, _>>()?;
        let inspect_cmd = format!("docker inspect {}", ids_arg.join(" "));

        let inspect_output = match self.ssh.run_remote(&inspect_cmd, true, true) {
            Ok(o) => o,
            Err(_) => return Ok(Vec::new()),
        };

        let containers: Vec<serde_json::Value> = match serde_json::from_str(&inspect_output) {
            Ok(c) => c,
            Err(e) => {
                output::log_warn(&format!(
                    "get_image_digests: failed to parse docker inspect output: {e}"
                ));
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
                let id_quoted = ssh::shell_quote(image_id)?;
                let img_cmd = format!(
                    "docker image inspect {id_quoted} --format '{{{{index .RepoDigests 0}}}}'"
                );
                if let Ok(img_output) = self.ssh.run_remote(&img_cmd, true, true) {
                    if img_output.contains("@sha256:") {
                        if let Some(d) = img_output.split('@').nth(1) {
                            digest = d.trim().to_string();
                        }
                    }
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

    pub fn deploy_with_digests(
        &self,
        digests: &[ImageDigest],
        services: &[String],
    ) -> Result<(), DeployerError> {
        if digests.is_empty() {
            return Ok(());
        }

        output::log_step("Redeploying previous images...");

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
            output::log_info("No image overrides to apply");
            return Ok(());
        }

        let compose_override = ComposeOverride {
            services: overrides
                .into_iter()
                .map(|(svc, img)| (svc.to_string(), ServiceOverride { image: img }))
                .collect(),
        };
        let override_yaml = serde_yaml::to_string(&compose_override).map_err(|e| {
            DeployerError::Docker(format!("Failed to serialize compose override YAML: {e}"))
        })?;

        // Use a per-process unique filename to avoid collisions and stale-state confusion.
        // Aborted runs may leave residue (e.g. .docker-compose.rollback.<old-pid>.yml), but
        // the unique name prevents collisions with concurrent or future runs.
        // Future runs can probe for and warn about any leftover .docker-compose.rollback.*.yml files.
        let pid = std::process::id();
        let override_filename = format!(".docker-compose.rollback.{pid}.yml");
        let override_path = format!("{}/{override_filename}", self.compose_dir);

        self.ssh
            .write_remote_file(&override_yaml, &override_path, 0o600)?;

        let result = self.run(&Self::build_override_up_cmd(&override_filename)?, true);

        // Clean up the specific per-process override file regardless of success/failure.
        let rm_path = ssh::shell_quote(&override_path)?;
        let _ = self.ssh.run_remote(&format!("rm -f {rm_path}"), true, true);

        result?;
        output::log_info("Redeployed with previous images");
        Ok(())
    }

    /// Build the `docker compose` sub-command string for a digest-override up.
    ///
    /// The filename is shell-quoted so that future changes to how the name is
    /// derived cannot introduce shell injection.
    pub(crate) fn build_override_up_cmd(override_filename: &str) -> Result<String, DeployerError> {
        let quoted = ssh::shell_quote(override_filename)?;
        Ok(format!("-f docker-compose.yml -f {quoted} up -d"))
    }
}

/// Strip the `:tag` suffix from an image reference, handling registries with ports.
///
/// The tag separator is the last `:` that occurs after the last `/` in the reference.
/// This means `registry:5000/image:tag` → `registry:5000/image`, not `registry`.
///
/// Examples:
///   `"image:tag"`                        → `"image"`
///   `"registry/image:tag"`               → `"registry/image"`
///   `"registry:5000/image:tag"`          → `"registry:5000/image"`
///   `"registry:5000/path/image:tag"`     → `"registry:5000/path/image"`
///   `"image@sha256:abc"`                 → `"image@sha256:abc"` (digest-pinned, unchanged)
///   `"image"`                            → `"image"`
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{mock_ssh_client, MockCommandRunner, MockResponse};

    fn ok(stdout: &str) -> MockResponse {
        MockResponse {
            stdout: stdout.to_string(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    fn err_resp() -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: "simulated error".to_string(),
            exit_code: 1,
        }
    }

    fn compose_client(ssh: &SshClient) -> DockerComposeClient<'_> {
        DockerComposeClient::new(ssh, "/app")
    }

    // ── get_container_states ──────────────────────────────────────────────────

    #[test]
    fn get_container_states_single() {
        let ndjson = r#"{"Name":"app-web-1","Service":"web","Image":"nginx:latest","CreatedAt":"2024-01-01","State":"running"}"#;
        let (client, _) = mock_ssh_client(vec![ok(ndjson)]);
        let states = compose_client(&client).get_container_states();
        assert_eq!(states.len(), 1);
        let s = states.get("app-web-1").unwrap();
        assert_eq!(s.service, "web");
        assert_eq!(s.image, "nginx:latest");
        assert_eq!(s.state, "running");
    }

    #[test]
    fn get_container_states_multiple() {
        let ndjson = "{\
\"Name\":\"app-web-1\",\"Service\":\"web\",\"Image\":\"nginx:latest\",\"CreatedAt\":\"2024-01-01\",\"State\":\"running\"}\n\
{\"Name\":\"app-db-1\",\"Service\":\"db\",\"Image\":\"postgres:15\",\"CreatedAt\":\"2024-01-01\",\"State\":\"running\"}";
        let (client, _) = mock_ssh_client(vec![ok(ndjson)]);
        let states = compose_client(&client).get_container_states();
        assert_eq!(states.len(), 2);
        assert!(states.contains_key("app-web-1"));
        assert!(states.contains_key("app-db-1"));
    }

    #[test]
    fn get_container_states_empty_output() {
        let (client, _) = mock_ssh_client(vec![ok("")]);
        let states = compose_client(&client).get_container_states();
        assert!(states.is_empty());
    }

    #[test]
    fn get_container_states_blank_lines_between_json() {
        let ndjson = "{\
\"Name\":\"app-web-1\",\"Service\":\"web\",\"Image\":\"nginx:latest\",\"CreatedAt\":\"2024-01-01\",\"State\":\"running\"}\n\
\n\
{\"Name\":\"app-db-1\",\"Service\":\"db\",\"Image\":\"postgres:15\",\"CreatedAt\":\"2024-01-01\",\"State\":\"running\"}";
        let (client, _) = mock_ssh_client(vec![ok(ndjson)]);
        let states = compose_client(&client).get_container_states();
        assert_eq!(states.len(), 2);
    }

    #[test]
    fn get_container_states_ssh_error_returns_empty() {
        let (client, _) = mock_ssh_client(vec![err_resp()]);
        let states = compose_client(&client).get_container_states();
        assert!(states.is_empty());
    }

    #[test]
    fn get_container_states_invalid_json_line_skipped() {
        let ndjson = "not-valid-json\n\
{\"Name\":\"app-web-1\",\"Service\":\"web\",\"Image\":\"nginx:latest\",\"CreatedAt\":\"2024-01-01\",\"State\":\"running\"}";
        let (client, _) = mock_ssh_client(vec![ok(ndjson)]);
        let states = compose_client(&client).get_container_states();
        assert_eq!(states.len(), 1);
        assert!(states.contains_key("app-web-1"));
    }

    // ── get_image_states ──────────────────────────────────────────────────────

    #[test]
    fn get_image_states_normal() {
        let json = r#"[{"ContainerName":"app-web-1","ID":"sha256:abc123","Repository":"nginx","Tag":"latest"}]"#;
        let (client, _) = mock_ssh_client(vec![ok(json)]);
        let states = compose_client(&client).get_image_states();
        assert_eq!(states.len(), 1);
        let s = states.get("app-web-1").unwrap();
        assert_eq!(s.image_id, "sha256:abc123");
        assert_eq!(s.repository, "nginx");
        assert_eq!(s.tag, "latest");
    }

    #[test]
    fn get_image_states_empty_array() {
        let (client, _) = mock_ssh_client(vec![ok("[]")]);
        let states = compose_client(&client).get_image_states();
        assert!(states.is_empty());
    }

    #[test]
    fn get_image_states_ssh_error_returns_empty() {
        let (client, _) = mock_ssh_client(vec![err_resp()]);
        let states = compose_client(&client).get_image_states();
        assert!(states.is_empty());
    }

    #[test]
    fn get_image_states_invalid_json_returns_empty() {
        let (client, _) = mock_ssh_client(vec![ok("not-json-at-all")]);
        let states = compose_client(&client).get_image_states();
        assert!(states.is_empty());
    }

    // ── deploy ────────────────────────────────────────────────────────────────

    fn container_json(name: &str, service: &str, created_at: &str, state: &str) -> String {
        format!(
            r#"{{"Name":"{name}","Service":"{service}","Image":"nginx:latest","CreatedAt":"{created_at}","State":"{state}"}}"#
        )
    }

    fn image_json(container_name: &str, id: &str) -> String {
        format!(
            r#"[{{"ContainerName":"{container_name}","ID":"{id}","Repository":"nginx","Tag":"latest"}}]"#
        )
    }

    #[test]
    fn deploy_created_container() {
        // containers_before: empty
        // images_before: empty
        // up -d: ok
        // containers_after: one new container
        let after = container_json("app-web-1", "web", "2024-01-01", "running");
        let (client, _) = mock_ssh_client(vec![
            ok(""),     // ps --format json -a (before)
            ok("[]"),   // images --format json (before)
            ok(""),     // up -d
            ok(&after), // ps --format json -a (after)
        ]);
        let result = compose_client(&client).deploy(&[], false, false).unwrap();
        assert_eq!(
            result
                .container_actions
                .get("app-web-1")
                .map(|s| s.as_str()),
            Some("Created")
        );
    }

    #[test]
    fn deploy_recreated_container() {
        // container exists before and after but with different created_at
        let before = container_json("app-web-1", "web", "2024-01-01", "running");
        let after = container_json("app-web-1", "web", "2024-01-02", "running");
        let (client, _) = mock_ssh_client(vec![
            ok(&before), // ps (before)
            ok("[]"),    // images (before)
            ok(""),      // up -d
            ok(&after),  // ps (after)
        ]);
        let result = compose_client(&client).deploy(&[], false, false).unwrap();
        assert_eq!(
            result
                .container_actions
                .get("app-web-1")
                .map(|s| s.as_str()),
            Some("Recreated")
        );
    }

    #[test]
    fn deploy_unchanged_container() {
        // same created_at, same state
        let c = container_json("app-web-1", "web", "2024-01-01", "running");
        let (client, _) = mock_ssh_client(vec![
            ok(&c),   // ps (before)
            ok("[]"), // images (before)
            ok(""),   // up -d
            ok(&c),   // ps (after)
        ]);
        let result = compose_client(&client).deploy(&[], false, false).unwrap();
        assert_eq!(
            result
                .container_actions
                .get("app-web-1")
                .map(|s| s.as_str()),
            Some("Unchanged")
        );
    }

    #[test]
    fn deploy_started_container() {
        // same created_at, was stopped before, now running
        let before = container_json("app-web-1", "web", "2024-01-01", "exited");
        let after = container_json("app-web-1", "web", "2024-01-01", "running");
        let (client, _) = mock_ssh_client(vec![
            ok(&before), // ps (before)
            ok("[]"),    // images (before)
            ok(""),      // up -d
            ok(&after),  // ps (after)
        ]);
        let result = compose_client(&client).deploy(&[], false, false).unwrap();
        assert_eq!(
            result
                .container_actions
                .get("app-web-1")
                .map(|s| s.as_str()),
            Some("Started")
        );
    }

    #[test]
    fn deploy_no_pull_skips_pull_command() {
        // pull=false → only 4 calls: ps_before, images_before, up, ps_after
        let c = container_json("app-web-1", "web", "2024-01-01", "running");
        let (client, calls) = mock_ssh_client(vec![
            ok(&c),   // ps (before)
            ok("[]"), // images (before)
            ok(""),   // up -d
            ok(&c),   // ps (after)
        ]);
        compose_client(&client).deploy(&[], false, false).unwrap();
        let recorded = calls.lock().unwrap();
        // 4 SSH calls, none should contain "pull"
        assert_eq!(recorded.len(), 4);
        let all_cmds: Vec<String> = recorded
            .iter()
            .flat_map(|args| args.iter().cloned())
            .collect();
        assert!(!all_cmds.iter().any(|s| s.contains("pull")));
    }

    #[test]
    fn deploy_dry_run_skips_up_command() {
        // dry_run=true, pull=false → only 2 calls: ps_before, images_before
        let c = container_json("app-web-1", "web", "2024-01-01", "running");
        let (client, calls) = mock_ssh_client(vec![
            ok(&c),   // ps (before)
            ok("[]"), // images (before)
        ]);
        compose_client(&client).deploy(&[], false, true).unwrap();
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let all_cmds: Vec<String> = recorded
            .iter()
            .flat_map(|args| args.iter().cloned())
            .collect();
        assert!(!all_cmds.iter().any(|s| s.contains("up")));
    }

    #[test]
    fn deploy_images_pulled_tracking() {
        // pull=true → after pull image_id changes, so it should be tracked
        let c = container_json("app-web-1", "web", "2024-01-01", "running");
        let images_before = image_json("app-web-1", "sha256:old");
        let images_after = image_json("app-web-1", "sha256:new");
        let (client, _) = mock_ssh_client(vec![
            ok(&c),             // ps (before)
            ok(&images_before), // images (before)
            ok(""),             // pull --quiet
            ok(&images_after),  // images (after pull)
            ok(""),             // up -d
            ok(&c),             // ps (after)
        ]);
        let result = compose_client(&client).deploy(&[], true, false).unwrap();
        assert!(result.images_pulled.contains(&"app-web-1".to_string()));
    }

    // ── get_image_digests ─────────────────────────────────────────────────────

    #[test]
    fn get_image_digests_empty_containers() {
        // ps -q returns empty → early return with empty vec
        let (client, _) = mock_ssh_client(vec![ok("")]);
        let digests = compose_client(&client).get_image_digests(&[]).unwrap();
        assert!(digests.is_empty());
    }

    #[test]
    fn get_image_digests_service_label_parsing() {
        let inspect_json = r#"[{
            "Image": "sha256:abc",
            "Config": {
                "Image": "nginx:latest",
                "Labels": {
                    "com.docker.compose.service": "web"
                }
            }
        }]"#;
        let digest_output = "nginx@sha256:deadbeef";
        let (client, _) = mock_ssh_client(vec![
            ok("abc123"),      // ps -q
            ok(inspect_json),  // docker inspect abc123
            ok(digest_output), // docker image inspect sha256:abc --format ...
        ]);
        let digests = compose_client(&client).get_image_digests(&[]).unwrap();
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].service, "web");
    }

    #[test]
    fn get_image_digests_sha256_extraction() {
        let inspect_json = r#"[{
            "Image": "sha256:abc",
            "Config": {
                "Image": "nginx:latest",
                "Labels": {
                    "com.docker.compose.service": "web"
                }
            }
        }]"#;
        let digest_output = "nginx@sha256:deadbeef123";
        let (client, _) = mock_ssh_client(vec![ok("abc123"), ok(inspect_json), ok(digest_output)]);
        let digests = compose_client(&client).get_image_digests(&[]).unwrap();
        assert_eq!(digests[0].digest, "sha256:deadbeef123");
    }

    #[test]
    fn get_image_digests_no_digest_fallback() {
        // image inspect output doesn't contain @sha256:
        let inspect_json = r#"[{
            "Image": "sha256:abc",
            "Config": {
                "Image": "nginx:latest",
                "Labels": {
                    "com.docker.compose.service": "web"
                }
            }
        }]"#;
        let (client, _) = mock_ssh_client(vec![
            ok("abc123"),
            ok(inspect_json),
            ok(""), // no digest output
        ]);
        let digests = compose_client(&client).get_image_digests(&[]).unwrap();
        assert_eq!(digests.len(), 1);
        assert!(digests[0].digest.is_empty());
    }

    #[test]
    fn get_image_digests_service_filtering() {
        // two containers, services filter includes only "web"
        let inspect_json = r#"[
            {
                "Image": "sha256:aaa",
                "Config": {
                    "Image": "nginx:latest",
                    "Labels": {"com.docker.compose.service": "web"}
                }
            },
            {
                "Image": "sha256:bbb",
                "Config": {
                    "Image": "postgres:15",
                    "Labels": {"com.docker.compose.service": "db"}
                }
            }
        ]"#;
        let (client, _) = mock_ssh_client(vec![
            ok("abc123\ndef456"), // ps -q (two IDs)
            ok(inspect_json),     // docker inspect
            ok("nginx@sha256:webdigest"), // image inspect for web container
                                  // db container image inspect is never called because it's filtered out
        ]);
        let services = vec!["web".to_string()];
        let digests = compose_client(&client)
            .get_image_digests(&services)
            .unwrap();
        assert_eq!(digests.len(), 1);
        assert_eq!(digests[0].service, "web");
    }

    // ── deploy_with_digests ───────────────────────────────────────────────────

    #[test]
    fn deploy_with_digests_empty_is_noop() {
        let (client, calls) = mock_ssh_client(vec![]);
        compose_client(&client)
            .deploy_with_digests(&[], &[])
            .unwrap();
        let recorded = calls.lock().unwrap();
        assert!(recorded.is_empty());
    }

    #[test]
    fn deploy_with_digests_yaml_has_services_section() {
        // Verify write_remote_file is called with YAML containing "services:"
        // write_remote_file → run_with_stdin → mock run → 1 call
        // then "up -d" → 1 call
        // then "rm -f ..." cleanup → 1 call
        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:abc".to_string(),
        };
        let (client, calls) = mock_ssh_client(vec![
            ok(""), // write_remote_file (run_with_stdin)
            ok(""), // up -d
            ok(""), // rm -f cleanup
        ]);
        compose_client(&client)
            .deploy_with_digests(&[digest], &[])
            .unwrap();
        let recorded = calls.lock().unwrap();
        // The write_remote_file call carries the YAML in stdin (not args),
        // but the SSH command arg contains the `install -m … /dev/stdin`
        // remote cmd (#72: atomic create-with-mode replaced cat>+chmod).
        let write_call = &recorded[0];
        let write_cmd = write_call.join(" ");
        assert!(
            write_cmd.contains("install -m") && write_cmd.contains("/dev/stdin"),
            "expected install -m … /dev/stdin in write call: {write_cmd}"
        );
    }

    // ── #249: rollback override file must be written owner-only (0o600) ─────────

    #[test]
    fn deploy_with_digests_override_file_written_mode_600() {
        // The rollback compose-override file contains image refs and registry URLs
        // that should not be world-readable.  Verify the `install -m` call uses 600,
        // not 644.
        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:abc".to_string(),
        };
        let (client, calls) = mock_ssh_client(vec![
            ok(""), // write_remote_file
            ok(""), // up -d
            ok(""), // rm -f cleanup
        ]);
        compose_client(&client)
            .deploy_with_digests(&[digest], &[])
            .unwrap();
        let recorded = calls.lock().unwrap();
        let write_cmd = recorded[0].join(" ");
        assert!(
            write_cmd.contains("install -m 600"),
            "rollback override must be written with mode 600; got: {write_cmd}"
        );
    }

    #[test]
    fn deploy_with_digests_digest_override_format() {
        // When digest is non-empty, image should be repo@sha256:digest
        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:deadbeef".to_string(),
        };
        // We can't easily inspect the YAML content written via stdin in these tests,
        // but we can verify the call sequence completes without error and uses 3 calls.
        let (client, calls) = mock_ssh_client(vec![
            ok(""), // write_remote_file
            ok(""), // up -d
            ok(""), // rm -f
        ]);
        let result = compose_client(&client).deploy_with_digests(&[digest], &[]);
        assert!(result.is_ok());
        assert_eq!(calls.lock().unwrap().len(), 3);
    }

    #[test]
    fn deploy_with_digests_image_ref_fallback_no_digest() {
        // When digest is empty, image_ref is used directly
        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:1.25".to_string(),
            digest: String::new(),
        };
        let (client, calls) = mock_ssh_client(vec![
            ok(""), // write_remote_file
            ok(""), // up -d
            ok(""), // rm -f
        ]);
        let result = compose_client(&client).deploy_with_digests(&[digest], &[]);
        assert!(result.is_ok());
        assert_eq!(calls.lock().unwrap().len(), 3);
    }

    #[test]
    fn deploy_with_digests_cleanup_rm_called() {
        // Verify the rm -f cleanup SSH call is made even after successful up
        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:abc".to_string(),
        };
        let (client, calls) = mock_ssh_client(vec![
            ok(""), // write_remote_file
            ok(""), // up -d
            ok(""), // rm -f
        ]);
        compose_client(&client)
            .deploy_with_digests(&[digest], &[])
            .unwrap();
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 3);
        // Third call should be the rm -f cleanup
        let rm_call = recorded[2].join(" ");
        assert!(
            rm_call.contains("rm -f"),
            "expected rm -f in cleanup call: {rm_call}"
        );
    }

    // ── print_deployment_summary ──────────────────────────────────────────────

    #[test]
    fn print_summary_empty_no_panic() {
        let result = DeployResult {
            container_actions: HashMap::new(),
            images_pulled: vec![],
        };
        // Should not panic; prints "No containers found"
        print_deployment_summary(&result);
    }

    #[test]
    fn print_summary_recreated_no_panic() {
        let mut actions = HashMap::new();
        actions.insert("app-web-1".to_string(), "Recreated".to_string());
        let result = DeployResult {
            container_actions: actions,
            images_pulled: vec![],
        };
        print_deployment_summary(&result);
    }

    #[test]
    fn print_summary_created_no_panic() {
        let mut actions = HashMap::new();
        actions.insert("app-web-1".to_string(), "Created".to_string());
        let result = DeployResult {
            container_actions: actions,
            images_pulled: vec![],
        };
        print_deployment_summary(&result);
    }

    #[test]
    fn print_summary_started_no_panic() {
        let mut actions = HashMap::new();
        actions.insert("app-web-1".to_string(), "Started".to_string());
        let result = DeployResult {
            container_actions: actions,
            images_pulled: vec![],
        };
        print_deployment_summary(&result);
    }

    #[test]
    fn print_summary_unchanged_no_panic() {
        let mut actions = HashMap::new();
        actions.insert("app-web-1".to_string(), "Unchanged".to_string());
        let result = DeployResult {
            container_actions: actions,
            images_pulled: vec![],
        };
        print_deployment_summary(&result);
    }

    #[test]
    fn print_summary_images_pulled_section_no_panic() {
        let mut actions = HashMap::new();
        actions.insert("app-web-1".to_string(), "Recreated".to_string());
        let result = DeployResult {
            container_actions: actions,
            images_pulled: vec!["app-web-1".to_string()],
        };
        print_deployment_summary(&result);
    }

    #[test]
    fn print_summary_totals_no_panic() {
        let mut actions = HashMap::new();
        actions.insert("app-web-1".to_string(), "Recreated".to_string());
        actions.insert("app-db-1".to_string(), "Unchanged".to_string());
        actions.insert("app-cache-1".to_string(), "Created".to_string());
        let result = DeployResult {
            container_actions: actions,
            images_pulled: vec!["app-web-1".to_string()],
        };
        // Verify it runs to completion without panic; totals line covers all categories
        print_deployment_summary(&result);
    }

    // ── compose override YAML serialization ───────────────────────────────────

    /// Helper: build a ComposeOverride from a slice of (service, image) pairs
    /// and serialize it, mirroring the logic in deploy_with_digests.
    fn build_override_yaml(pairs: &[(&str, &str)]) -> String {
        let services: BTreeMap<String, ServiceOverride> = pairs
            .iter()
            .map(|(svc, img)| {
                (
                    svc.to_string(),
                    ServiceOverride {
                        image: img.to_string(),
                    },
                )
            })
            .collect();
        let co = ComposeOverride { services };
        serde_yaml::to_string(&co).expect("serde_yaml::to_string must not fail for these inputs")
    }

    #[test]
    fn override_yaml_round_trip_canonical() {
        // Normal service + image: the YAML must parse back to exactly the expected shape.
        let yaml = build_override_yaml(&[("web", "nginx:latest")]);

        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&yaml).expect("produced YAML must parse cleanly");

        // Top-level key is "services"
        let services = parsed
            .get("services")
            .expect("must have top-level 'services' key");
        // Exactly one service
        let map = services.as_mapping().expect("services must be a mapping");
        assert_eq!(map.len(), 1, "expected exactly one service");
        // service key is "web"
        let svc = services.get("web").expect("must have service key 'web'");
        // image value is correct
        let image = svc
            .get("image")
            .and_then(|v| v.as_str())
            .expect("must have image field");
        assert_eq!(image, "nginx:latest");
    }

    #[test]
    fn override_yaml_hostile_service_names_and_images() {
        // Each pair exercises a YAML-special character in either position.
        let hostile_pairs: &[(&str, &str)] = &[
            ("svc:colon", "repo/img:tag"),
            ("svc\nnewline", "img:v1"),
            ("svc\"quote", "img:v2"),
            ("svc#hash", "img:v3"),
            ("svc'apostrophe", "img:v4"),
            ("-leading-dash", "img:v5"),
            (" leading-space", "img:v6"),
            ("normal", "img@sha256:abc\nnewline-injected: true"),
        ];

        for (svc, img) in hostile_pairs {
            let yaml = build_override_yaml(&[(svc, img)]);

            // Must parse cleanly as YAML
            let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap_or_else(|e| {
                panic!("YAML parse failed for service={svc:?} image={img:?}: {e}\nYAML:\n{yaml}")
            });

            // No extra top-level keys — only "services"
            let top = parsed.as_mapping().expect("top level must be a mapping");
            assert_eq!(
                top.len(),
                1,
                "extra top-level keys injected for service={svc:?} image={img:?}\nYAML:\n{yaml}"
            );
            assert!(
                top.contains_key("services"),
                "missing 'services' key for service={svc:?}\nYAML:\n{yaml}"
            );

            // services must contain exactly one entry
            let services = parsed.get("services").unwrap();
            let svc_map = services.as_mapping().expect("services must be a mapping");
            assert_eq!(
                svc_map.len(),
                1,
                "wrong number of service entries for service={svc:?}\nYAML:\n{yaml}"
            );

            // The service key must round-trip to the original name
            let (key, val) = svc_map.iter().next().unwrap();
            let key_str = key.as_str().expect("service key must be a string");
            assert_eq!(
                key_str, *svc,
                "service name round-trip failed for service={svc:?}\nYAML:\n{yaml}"
            );

            // The image value must round-trip to the original image ref
            let image_val = val
                .get("image")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| {
                    panic!("missing or non-string image for service={svc:?}\nYAML:\n{yaml}")
                });
            assert_eq!(
                image_val, *img,
                "image ref round-trip failed for service={svc:?}\nYAML:\n{yaml}"
            );
        }
    }

    #[test]
    fn override_yaml_multi_service() {
        // Multiple services must all appear with correct image refs.
        let pairs = &[
            ("web", "nginx@sha256:aaa"),
            ("db", "postgres:15"),
            ("cache", "redis:alpine"),
        ];
        let yaml = build_override_yaml(pairs);

        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&yaml).expect("multi-service YAML must parse cleanly");

        // Only one top-level key
        let top = parsed.as_mapping().unwrap();
        assert_eq!(top.len(), 1);

        let services = parsed.get("services").unwrap();
        let svc_map = services.as_mapping().unwrap();
        assert_eq!(svc_map.len(), 3, "expected 3 service entries");

        for (svc, img) in pairs {
            let svc_entry = services
                .get(*svc)
                .unwrap_or_else(|| panic!("missing service '{svc}' in YAML:\n{yaml}"));
            let image_val = svc_entry
                .get("image")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("missing image for service '{svc}'\nYAML:\n{yaml}"));
            assert_eq!(image_val, *img, "image mismatch for service '{svc}'");
        }
    }

    // ── #147: get_image_digests error propagation ─────────────────────────────

    #[test]
    fn get_image_digests_propagates_ssh_error_on_ps_q() {
        // ps -q SSH failure must propagate as Err, not silently return empty vec.
        let (client, _) = mock_ssh_client(vec![err_resp()]);
        let result = compose_client(&client).get_image_digests(&[]);
        assert!(
            result.is_err(),
            "#147: ps -q SSH error must propagate as Err, not Ok(Vec::new())"
        );
    }

    // ── #146: strip_tag unit tests ────────────────────────────────────────────

    #[test]
    fn strip_tag_plain_image_with_tag() {
        assert_eq!(strip_tag("image:tag"), "image");
    }

    #[test]
    fn strip_tag_registry_slash_image_with_tag() {
        assert_eq!(strip_tag("registry/image:tag"), "registry/image");
    }

    #[test]
    fn strip_tag_registry_port_image_with_tag() {
        assert_eq!(strip_tag("registry:5000/image:tag"), "registry:5000/image");
    }

    #[test]
    fn strip_tag_registry_port_path_image_with_tag() {
        assert_eq!(
            strip_tag("registry:5000/path/image:tag"),
            "registry:5000/path/image"
        );
    }

    #[test]
    fn strip_tag_digest_pinned_unchanged() {
        // Digest-pinned references must be returned unchanged.
        assert_eq!(strip_tag("image@sha256:abc"), "image@sha256:abc");
    }

    #[test]
    fn strip_tag_no_tag_unchanged() {
        assert_eq!(strip_tag("image"), "image");
    }

    // ── #157 R3#7: deploy_with_digests filename includes PID ─────────────────

    #[test]
    fn deploy_with_digests_filename_includes_pid() {
        // The override file written and removed must both contain the current PID.
        let pid = std::process::id();
        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:abc".to_string(),
        };
        let (client, calls) = mock_ssh_client(vec![
            ok(""), // write_remote_file
            ok(""), // up -d
            ok(""), // rm -f cleanup
        ]);
        compose_client(&client)
            .deploy_with_digests(&[digest], &[])
            .unwrap();
        let recorded = calls.lock().unwrap();
        // write_remote_file (call 0): path in SSH command must include the PID
        let write_cmd = recorded[0].join(" ");
        assert!(
            write_cmd.contains(&pid.to_string()),
            "write path must include PID {pid}; got: {write_cmd}"
        );
        // rm -f (call 2): path must also include the PID
        let rm_cmd = recorded[2].join(" ");
        assert!(
            rm_cmd.contains(&pid.to_string()),
            "rm path must include PID {pid}; got: {rm_cmd}"
        );
    }

    // ── #157 R3#8: stdin YAML contains services block ─────────────────────────

    #[test]
    fn deploy_with_digests_stdin_yaml_contains_services_block() {
        // Verify that the YAML piped into install -m /dev/stdin contains the expected
        // services: block with the correct image@digest entry.
        let digest = ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:deadbeef".to_string(),
        };
        let mock = MockCommandRunner::new(vec![
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            }, // write
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            }, // up -d
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            }, // rm -f
        ]);
        let stdin_calls = mock.stdin_calls.clone();
        let client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));
        DockerComposeClient::new(&client, "/app")
            .deploy_with_digests(&[digest], &[])
            .unwrap();
        let recorded_stdin = stdin_calls.lock().unwrap();
        assert!(
            !recorded_stdin.is_empty(),
            "expected at least one stdin call (the YAML write)"
        );
        let yaml = &recorded_stdin[0];
        assert!(
            yaml.contains("services:"),
            "YAML must contain 'services:' block; got:\n{yaml}"
        );
        // strip_tag("nginx:latest") = "nginx", so image should be "nginx@sha256:deadbeef"
        assert!(
            yaml.contains("nginx@sha256:deadbeef"),
            "YAML must contain 'nginx@sha256:deadbeef'; got:\n{yaml}"
        );
    }

    // ── #174: build_override_up_cmd shell-quotes the filename ────────────────

    #[test]
    fn build_override_up_cmd_quotes_metachar_filename() {
        // A filename with shell metacharacters must be shell-quoted in the output
        // so that it cannot be interpreted as shell syntax.
        let hostile = "'; touch /tmp/pwn; #";
        let cmd = DockerComposeClient::build_override_up_cmd(hostile).unwrap();
        // The command must still reference the two compose files and end with up -d.
        assert!(cmd.starts_with("-f docker-compose.yml -f "), "got: {cmd}");
        assert!(cmd.ends_with(" up -d"), "got: {cmd}");
        // Extract the quoted filename token (everything between the second -f and " up -d").
        let prefix = "-f docker-compose.yml -f ";
        let suffix = " up -d";
        let quoted_token = &cmd[prefix.len()..cmd.len() - suffix.len()];
        // The token must be enclosed in shell quotes (single or double), never raw.
        let is_single_quoted = quoted_token.starts_with('\'') && quoted_token.ends_with('\'');
        let is_double_quoted = quoted_token.starts_with('"') && quoted_token.ends_with('"');
        assert!(
            is_single_quoted || is_double_quoted,
            "filename token must be shell-quoted (single or double); token was: {quoted_token:?}"
        );
        // The shell-quoted token, when parsed by shlex, must round-trip to the original value.
        let parsed =
            shlex::split(quoted_token).expect("shell-quoted token must be parseable by shlex");
        assert_eq!(
            parsed,
            vec![hostile],
            "shell-quoted filename must round-trip to original value"
        );
    }

    #[test]
    fn build_override_up_cmd_plain_filename_unquoted() {
        // A plain alphanumeric filename (like the PID-based default) needs no quoting
        // but shlex may still wrap it in single quotes; either way, the value must
        // round-trip cleanly and the command structure must be correct.
        let plain = ".docker-compose.rollback.12345.yml";
        let cmd = DockerComposeClient::build_override_up_cmd(plain).unwrap();
        assert!(cmd.starts_with("-f docker-compose.yml -f "), "got: {cmd}");
        assert!(cmd.ends_with(" up -d"), "got: {cmd}");
        // The plain filename (possibly quoted) must appear somewhere in the command.
        assert!(
            cmd.contains(plain) || cmd.contains(&format!("'{plain}'")),
            "plain filename must appear in command; got: {cmd}"
        );
    }

    // ── #239: get_container_health_infos ─────────────────────────────────────

    fn inspect_health_response(json: &str) -> MockResponse {
        MockResponse {
            stdout: json.to_string(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    #[test]
    fn get_container_health_infos_healthy_container() {
        // Container with HEALTHCHECK=healthy must return has health_status=Some("healthy").
        let ps_resp = ok("abc123");
        let inspect_json = r#"[{"Name":"/web_1","Config":{"Healthcheck":{}},"State":{"Running":true,"Health":{"Status":"healthy"}}}]"#;
        let (client, _) = mock_ssh_client(vec![ps_resp, inspect_health_response(inspect_json)]);
        let infos = compose_client(&client).get_container_health_infos();
        assert_eq!(infos.len(), 1, "expected 1 container");
        let info = &infos[0];
        assert_eq!(info.name, "web_1");
        assert!(info.running);
        assert_eq!(info.health_status.as_deref(), Some("healthy"));
    }

    #[test]
    fn get_container_health_infos_unhealthy_container() {
        // Container with HEALTHCHECK=unhealthy must surface health_status=Some("unhealthy").
        let ps_resp = ok("abc123");
        let inspect_json = r#"[{"Name":"/web_1","Config":{"Healthcheck":{}},"State":{"Running":true,"Health":{"Status":"unhealthy"}}}]"#;
        let (client, _) = mock_ssh_client(vec![ps_resp, inspect_health_response(inspect_json)]);
        let infos = compose_client(&client).get_container_health_infos();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].health_status.as_deref(), Some("unhealthy"));
    }

    #[test]
    fn get_container_health_infos_starting_container() {
        // HEALTHCHECK in "starting" state must be surfaced as Some("starting").
        let ps_resp = ok("abc123");
        let inspect_json = r#"[{"Name":"/web_1","Config":{"Healthcheck":{}},"State":{"Running":true,"Health":{"Status":"starting"}}}]"#;
        let (client, _) = mock_ssh_client(vec![ps_resp, inspect_health_response(inspect_json)]);
        let infos = compose_client(&client).get_container_health_infos();
        assert_eq!(infos[0].health_status.as_deref(), Some("starting"));
    }

    #[test]
    fn get_container_health_infos_no_healthcheck_container() {
        // Container with no Healthcheck key → health_status=None.
        let ps_resp = ok("abc123");
        let inspect_json = r#"[{"Name":"/web_1","Config":{},"State":{"Running":true}}]"#;
        let (client, _) = mock_ssh_client(vec![ps_resp, inspect_health_response(inspect_json)]);
        let infos = compose_client(&client).get_container_health_infos();
        assert_eq!(infos.len(), 1);
        assert!(
            infos[0].health_status.is_none(),
            "container without HEALTHCHECK must have health_status=None"
        );
    }

    #[test]
    fn get_container_health_infos_healthcheck_none_directive() {
        // Container with HEALTHCHECK NONE → Test:["NONE"] → health_status=None.
        let ps_resp = ok("abc123");
        let inspect_json = r#"[{"Name":"/web_1","Config":{"Healthcheck":{"Test":["NONE"]}},"State":{"Running":true}}]"#;
        let (client, _) = mock_ssh_client(vec![ps_resp, inspect_health_response(inspect_json)]);
        let infos = compose_client(&client).get_container_health_infos();
        assert_eq!(infos.len(), 1);
        assert!(
            infos[0].health_status.is_none(),
            "HEALTHCHECK NONE must produce health_status=None"
        );
    }

    #[test]
    fn get_container_health_infos_stopped_container() {
        // Container with Running=false must report running=false.
        let ps_resp = ok("abc123");
        let inspect_json = r#"[{"Name":"/web_1","Config":{},"State":{"Running":false}}]"#;
        let (client, _) = mock_ssh_client(vec![ps_resp, inspect_health_response(inspect_json)]);
        let infos = compose_client(&client).get_container_health_infos();
        assert_eq!(infos.len(), 1);
        assert!(
            !infos[0].running,
            "stopped container must report running=false"
        );
    }

    #[test]
    fn get_container_health_infos_mixed_containers() {
        // Mixed: healthy container + stopped container + starting container.
        let ps_resp = ok("id1\nid2\nid3");
        let inspect_json = r#"[
            {"Name":"/web_1","Config":{"Healthcheck":{}},"State":{"Running":true,"Health":{"Status":"healthy"}}},
            {"Name":"/db_1","Config":{},"State":{"Running":false}},
            {"Name":"/cache_1","Config":{"Healthcheck":{}},"State":{"Running":true,"Health":{"Status":"starting"}}}
        ]"#;
        let (client, _) = mock_ssh_client(vec![ps_resp, inspect_health_response(inspect_json)]);
        let mut infos = compose_client(&client).get_container_health_infos();
        infos.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(infos.len(), 3);

        let cache = infos.iter().find(|c| c.name == "cache_1").unwrap();
        assert_eq!(cache.health_status.as_deref(), Some("starting"));

        let db = infos.iter().find(|c| c.name == "db_1").unwrap();
        assert!(!db.running);
        assert!(db.health_status.is_none());

        let web = infos.iter().find(|c| c.name == "web_1").unwrap();
        assert_eq!(web.health_status.as_deref(), Some("healthy"));
    }

    #[test]
    fn get_container_health_infos_ps_error_returns_empty() {
        // SSH failure on ps -q must return empty vec (best-effort).
        let (client, _) = mock_ssh_client(vec![err_resp()]);
        let infos = compose_client(&client).get_container_health_infos();
        assert!(infos.is_empty(), "ps error must return empty vec");
    }

    #[test]
    fn get_container_health_infos_inspect_error_returns_empty() {
        // SSH failure on docker inspect must return empty vec (best-effort).
        let (client, _) = mock_ssh_client(vec![ok("abc123"), err_resp()]);
        let infos = compose_client(&client).get_container_health_infos();
        assert!(infos.is_empty(), "inspect error must return empty vec");
    }

    #[test]
    fn get_container_health_infos_chunked_for_large_stack() {
        // 25 containers should produce 1 ps call + 2 inspect chunks.
        let n = 25usize;
        let ids: Vec<String> = (0..n).map(|i| format!("id{i:04}")).collect();
        let ps_resp = MockResponse {
            stdout: ids.join("\n") + "\n",
            stderr: String::new(),
            exit_code: 0,
        };

        fn mk_container(i: usize) -> String {
            format!(r#"{{"Name":"/web_{i}","Config":{{}},"State":{{"Running":true}}}}"#)
        }
        let chunk1: String = format!(
            "[{}]",
            (0..20).map(mk_container).collect::<Vec<_>>().join(",")
        );
        let chunk2: String = format!(
            "[{}]",
            (20..n).map(mk_container).collect::<Vec<_>>().join(",")
        );

        let (client, calls) = mock_ssh_client(vec![
            ps_resp,
            inspect_health_response(&chunk1),
            inspect_health_response(&chunk2),
        ]);
        let infos = compose_client(&client).get_container_health_infos();
        assert_eq!(infos.len(), n, "expected {n} containers");
        assert_eq!(
            calls.lock().unwrap().len(),
            3,
            "expected 3 SSH calls: 1 ps + 2 inspect chunks"
        );
    }
}
