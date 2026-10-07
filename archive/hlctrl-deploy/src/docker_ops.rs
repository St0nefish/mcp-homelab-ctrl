//! Container/image inspection, health, digests, and `deploy_with_digests`.
//!
//! Wraps `Arc<dyn SshRunner>`; compose pull/up are delegated to
//! `hlctrl-compose::dispatch::run_compose_streaming` in Wave 6.  The direct
//! two-`-f` override `up` in `deploy_with_digests` is invoked here because it
//! does NOT go through `run_compose_streaming` (it uses a special on-the-fly
//! override file).
//!
//! Ported from the legacy homelab-deployer `docker.rs`, approximately
//! lines 25–582.

use hlctrl_core::frag;
use hlctrl_core::remote_cmd::Frag;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::SshRunner;
use serde::Serialize;

use crate::error::DeployError;
use crate::ssh_push::SshPush;

// ---------------------------------------------------------------------------
// Per-process invocation counter — combined with pid + nanoseconds to make
// every override filename unique even across near-simultaneous calls.
// Mirrors the nonce approach from hlctrl_core::lock::generate_nonce.
// ---------------------------------------------------------------------------

static OVERRIDE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Generate a unique suffix for one override-file lifetime.
///
/// `pid:08x + nanos:016x + seq:08x` — hex-only, no shell metacharacters.
fn override_nonce() -> String {
    let pid = std::process::id() as u64;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let seq = OVERRIDE_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{pid:08x}{ts:016x}{seq:08x}")
}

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

    async fn run_compose(&self, subcmd: Frag) -> Result<String, DeployError> {
        // `subcmd` is a compile-time-checked `Frag`, so the sub-command is
        // structure, never a runtime value: it goes through `push_literal` like
        // every other fixed fragment.
        let full_cmd = RemoteCmd::new("docker")?
            .push_literal(frag!("compose"))
            .push_literal(subcmd)
            .in_dir(&self.compose_dir)?;
        // `run_remote` returns Err(SshError::RemoteExit { stderr, .. }) on any
        // non-zero exit; the `?` here propagates it as DeployError::Ssh, which
        // carries the remote stderr via RemoteExit's Display.  No redundant
        // exit-code check is needed — `Ok` always means exit 0.
        let out = self
            .runner
            .run_remote(&self.host, &self.user, &full_cmd)
            .await?;
        Ok(out.stdout)
    }

    // -------------------------------------------------------------------------
    // stop — docker compose stop
    // -------------------------------------------------------------------------

    /// Stop all containers in the compose stack without removing them.
    ///
    /// Used before filesystem-snapshot rollbacks so that ZFS/btrfs can
    /// operate on the dataset without live container fds holding it busy
    /// (ZFS `rollback -r` returns EBUSY on a mounted live dataset; btrfs
    /// rename leaves stale fds that cause silent split-view corruption).
    ///
    /// A failure here is non-fatal — the caller logs a warning and continues
    /// with the rollback attempt (a best-effort stop is better than skipping
    /// the rollback entirely).
    pub(crate) async fn stop(&self) -> Result<(), DeployError> {
        tracing::info!(host = %self.host, "docker_ops: stopping compose stack before rollback");
        self.run_compose(frag!("stop")).await?;
        tracing::info!(host = %self.host, "docker_ops: compose stack stopped");
        Ok(())
    }

    // -------------------------------------------------------------------------
    // validate — docker compose config
    // -------------------------------------------------------------------------

    /// Validate the remote compose configuration with `docker compose config`.
    ///
    /// Ported from deployer's docker.rs:86.
    pub async fn validate(&self) -> Result<(), DeployError> {
        tracing::info!(host = %self.host, "docker_ops: validating compose config");
        self.run_compose(frag!("config")).await?;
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
        let output = match self.run_compose(frag!("ps --format json -a")).await {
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
        let ps_cmd = match RemoteCmd::new("docker")
            .map(|c| c.push_literal(frag!("compose ps -q")))
            .and_then(|c| c.in_dir(&self.compose_dir))
        {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let ps_output = match self
            .runner
            .run_remote(&self.host, &self.user, &ps_cmd)
            .await
        {
            Ok(o) => o,
            Err(_) => return Vec::new(),
        };

        // `str::lines()` is the splitter; the rows it yields are taken
        // verbatim. The filter drops blank rows only — it is a row filter,
        // not a strip, and no ID reaches `docker inspect` altered.
        let ids: Vec<&str> = ps_output
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        if ids.is_empty() {
            return Vec::new();
        }

        // Chunk into groups of 20 to avoid ARG_MAX on large stacks (#238).
        const INSPECT_CHUNK_SIZE: usize = 20;
        let mut containers: Vec<serde_json::Value> = Vec::new();

        for chunk in ids.chunks(INSPECT_CHUNK_SIZE) {
            // On a quoting failure (null byte in an ID) skip the entire list
            // rather than issuing a partial inspect.
            let inspect_cmd = match RemoteCmd::new("docker")
                .map(|c| c.push_literal(frag!("inspect")))
                .and_then(|c| c.args(chunk.iter().copied()))
            {
                Ok(c) => c,
                Err(_) => return Vec::new(),
            };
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
        let output = match self.run_compose(frag!("images --format json")).await {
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
    /// SSH errors on `ps -q` and `docker inspect` are both propagated as `Err`
    /// so that mid-loop daemon crashes do not silently yield an empty digest list
    /// (which would cause image pinning to be silently skipped).  A
    /// `tracing::warn!` is emitted before propagating inspect errors to make the
    /// failure visible in logs.  The per-image `docker image inspect` call (digest
    /// extraction only) still swallows errors as best-effort.
    ///
    /// Ported from deployer's docker.rs:405.
    pub async fn get_image_digests(
        &self,
        services: &[String],
    ) -> Result<Vec<ImageDigest>, DeployError> {
        let ps_cmd = RemoteCmd::new("docker")?
            .push_literal(frag!("compose ps -q"))
            .in_dir(&self.compose_dir)?;
        // `?` propagates RemoteExit (with stderr) on non-zero exit — no
        // redundant exit-code check required.
        let ps_out = self
            .runner
            .run_remote(&self.host, &self.user, &ps_cmd)
            .await?;

        // Rows come from `str::lines()` verbatim; the filter drops blank rows
        // only. See `get_container_health_infos` for the same shape.
        let ids: Vec<&str> = ps_out
            .stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        if ids.is_empty() {
            return Ok(Vec::new());
        }

        // Chunk into groups of INSPECT_CHUNK_SIZE to avoid ARG_MAX on large
        // stacks (#426), identical to the chunking in get_container_health_infos.
        const INSPECT_CHUNK_SIZE: usize = 20;
        let mut containers: Vec<serde_json::Value> = Vec::new();

        for chunk in ids.chunks(INSPECT_CHUNK_SIZE) {
            let inspect_cmd = RemoteCmd::new("docker")?
                .push_literal(frag!("inspect"))
                .args(chunk.iter().copied())?;
            let inspect_out = match self
                .runner
                .run_remote(&self.host, &self.user, &inspect_cmd)
                .await
            {
                Ok(o) => o,
                Err(e) => {
                    // Propagate the SSH error — consistent with the `ps -q` path
                    // above.  A mid-loop daemon crash or network failure should
                    // abort the digest collection rather than silently returning
                    // a partial (or empty) list, which would cause image pinning
                    // to be silently skipped in deploy_with_digests.
                    tracing::warn!(
                        host = %self.host,
                        error = %e,
                        "get_image_digests: docker inspect SSH error; aborting digest collection"
                    );
                    return Err(e.into());
                }
            };
            let chunk_containers: Vec<serde_json::Value> =
                match serde_json::from_str(&inspect_out.stdout) {
                    Ok(c) => c,
                    Err(e) => {
                        // DC-4: return Err consistent with the SSH-error path above.
                        // Returning Ok(vec![]) would silently degrade rollback to
                        // `:latest` instead of pinned digests.
                        return Err(DeployError::Deployment(format!(
                            "docker inspect: invalid JSON — cannot collect image digests for \
                             rollback pinning: {e}"
                        )));
                    }
                };
            containers.extend(chunk_containers);
        }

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
                let img_cmd = RemoteCmd::new("docker")?
                    .push_literal(frag!("image inspect"))
                    .arg(image_id)?
                    .push_literal(frag!("--format"))
                    .arg("{{index .RepoDigests 0}}")?;
                if let Ok(img_out) = self
                    .runner
                    .run_remote(&self.host, &self.user, &img_cmd)
                    .await
                    && img_out.stdout.contains("@sha256:")
                    && let Some(d) = img_out.stdout.split('@').nth(1)
                {
                    // The transport already removed the one line ending
                    // `--format` emits, so the tail after `@` is the digest
                    // itself. It is pinned into a compose `image:` on the
                    // rollback path, so it is sent exactly as the daemon
                    // reported it.
                    digest = d.to_string();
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
    /// (mode 0o600), runs `docker compose -f <base> -f <override> up -d`
    /// via `runner.run_remote`, then cleans up the override file.
    ///
    /// The override up command does NOT go through `run_compose_streaming` because
    /// it uses a special two-`-f` invocation that is specific to this rollback path.
    ///
    /// `base_compose_file` is the actual compose filename present on the remote host
    /// (e.g. `"docker-compose.yml"`, `"compose.yaml"`, `"compose.yml"`).  This is
    /// threaded through to `build_override_up_cmd` so stacks that use a non-default
    /// filename are handled correctly (#2.18).
    ///
    /// The override file is named `.docker-compose.rollback.<nonce>.yml` where the
    /// nonce is `pid:08x + nanos:016x + seq:08x` — unique even across near-simultaneous
    /// calls on the same host (#425).
    ///
    /// Ported from deployer's docker.rs:486.
    pub async fn deploy_with_digests(
        &self,
        digests: &[ImageDigest],
        services: &[String],
        push: &SshPush,
        base_compose_file: &str,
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

        // Unique filename per invocation: pid + nanos + monotonic counter avoids
        // collisions even with near-simultaneous concurrent calls (#425).
        let nonce = override_nonce();
        let override_filename = format!(".docker-compose.rollback.{nonce}.yml");
        let override_path = format!("{}/{override_filename}", self.compose_dir);

        // Write the override file atomically with mode 0o600 (#249: override
        // contains image refs/registry URLs that should not be world-readable).
        push.write_remote_file(override_yaml.as_bytes(), &override_path, 0o600)
            .await?;

        // Run `docker compose -f <base_compose_file> -f <override> up -d`.
        // Pass the actual base compose filename so stacks using compose.yaml /
        // compose.yml / docker-compose.yaml are handled correctly (#2.18).
        let up_cmd = RemoteCmd::new("docker")?
            .push_literal(frag!("compose"))
            .append(build_override_up_cmd(
                base_compose_file,
                &override_filename,
            )?)
            .in_dir(&self.compose_dir)?;

        let up_result = self
            .runner
            .run_remote(&self.host, &self.user, &up_cmd)
            .await;

        // Clean up override file regardless of success/failure.
        let rm_cmd = RemoteCmd::new("rm")?
            .push_literal(frag!("-f"))
            .arg(&override_path)?;
        let _ = self
            .runner
            .run_remote(&self.host, &self.user, &rm_cmd)
            .await;

        // Propagate any error from the up command.  `run_remote` already returns
        // Err(SshError::RemoteExit { stderr, .. }) on non-zero exit, so the `?`
        // carries the remote docker stderr through the error chain.
        up_result?;

        tracing::info!(host = %self.host, "deploy_with_digests: redeployed with previous images");
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// build_override_up_cmd — testable helper
// ---------------------------------------------------------------------------

/// Build the `docker compose` sub-command string for a digest-override up.
///
/// `base_compose_file` is the actual compose file on the remote host
/// (e.g. `"docker-compose.yml"`, `"compose.yaml"`).  Both the base filename
/// and the override filename are shell-quoted to prevent injection.
pub(crate) fn build_override_up_cmd(
    base_compose_file: &str,
    override_filename: &str,
) -> Result<RemoteCmd, DeployError> {
    Ok(RemoteCmd::literal(frag!("-f"))
        .arg(base_compose_file)?
        .push_literal(frag!("-f"))
        .arg(override_filename)?
        .push_literal(frag!("up -d")))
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
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_core::ssh::{MockSshRunner, SshOutput};

    use super::*;

    fn make_ops(mock: Arc<MockSshRunner>) -> DockerOps {
        DockerOps::new(mock, "test-host", "deploy", "/srv/app")
    }

    fn make_push(mock: Arc<MockSshRunner>) -> SshPush {
        SshPush::new(mock, "test-host", "deploy", None, None, true)
    }

    fn ok(stdout: &str) -> std::result::Result<SshOutput, hlctrl_core::error::SshError> {
        Ok(SshOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            exit_code: 0,
        })
    }

    fn err_resp() -> std::result::Result<SshOutput, hlctrl_core::error::SshError> {
        Err(hlctrl_core::error::SshError::RemoteExit {
            node: "test-host".into(),
            code: 1,
            stderr: "simulated error".into(),
        })
    }

    // ── stop ─────────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn stop_emits_compose_stop_command() {
        // Regression: stop() must issue `docker compose stop` in the compose dir
        // so that the ZFS/btrfs dataset is quiesced before snapshot rollback.
        let mock = Arc::new(MockSshRunner::new(vec![ok("")]));
        let ops = make_ops(Arc::clone(&mock));
        ops.stop().await.expect("stop should succeed");

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1, "exactly one SSH call expected");
        let (_, _, cmd) = &calls[0];
        assert!(
            cmd.contains("docker compose stop"),
            "command must contain 'docker compose stop'; got: {cmd}"
        );
        // Must be scoped to the compose dir.
        assert!(
            cmd.contains("/srv/app"),
            "command must cd into compose_dir; got: {cmd}"
        );
    }

    #[tokio::test]
    async fn stop_propagates_remote_error() {
        let mock = Arc::new(MockSshRunner::new(vec![err_resp()]));
        let ops = make_ops(Arc::clone(&mock));
        assert!(
            ops.stop().await.is_err(),
            "SSH error from compose stop must propagate"
        );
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
        let cmd = build_override_up_cmd("docker-compose.yml", ".docker-compose.rollback.12345.yml")
            .unwrap()
            .build();
        assert!(cmd.starts_with("-f docker-compose.yml -f "), "got: {cmd}");
        assert!(cmd.ends_with(" up -d"), "got: {cmd}");
    }

    #[test]
    fn build_override_up_cmd_alternate_base_filename() {
        // Regression for #2.18: stacks using compose.yaml must not emit
        // `-f docker-compose.yml` but the actual base filename.
        let cmd = build_override_up_cmd("compose.yaml", ".docker-compose.rollback.999.yml")
            .unwrap()
            .build();
        assert!(
            cmd.starts_with("-f compose.yaml -f "),
            "must use compose.yaml as base; got: {cmd}"
        );
        assert!(cmd.ends_with(" up -d"), "got: {cmd}");
        // Must NOT fall back to the old hardcoded name.
        assert!(
            !cmd.contains("docker-compose.yml"),
            "must not contain hardcoded docker-compose.yml; got: {cmd}"
        );
    }

    #[test]
    fn build_override_up_cmd_quotes_metachar_filename() {
        let hostile = "'; touch /tmp/pwn; #";
        let cmd = build_override_up_cmd("docker-compose.yml", hostile)
            .unwrap()
            .build();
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
        ops.deploy_with_digests(&[], &[], &push, "docker-compose.yml")
            .await
            .unwrap();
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

        ops.deploy_with_digests(&[digest], &[], &push, "docker-compose.yml")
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

        ops.deploy_with_digests(&[digest], &[], &push, "docker-compose.yml")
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

        ops.deploy_with_digests(&[digest], &[], &push, "docker-compose.yml")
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
    async fn deploy_with_digests_filename_includes_pid_in_nonce() {
        // The nonce is pid:08x + nanos + seq; check the pid hex fragment appears
        // in both the write command and the rm -f cleanup.
        let pid = std::process::id();
        let pid_hex = format!("{pid:08x}");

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

        ops.deploy_with_digests(&[digest], &[], &push, "docker-compose.yml")
            .await
            .unwrap();

        // The write_remote_file command path must include the PID hex fragment.
        let stdin_calls = push_mock.recorded_stdin_calls();
        let (_, _, write_cmd, _) = &stdin_calls[0];
        assert!(
            write_cmd.contains(&pid_hex),
            "override file path must include PID hex {pid_hex}; got: {write_cmd}"
        );

        // The rm -f cleanup must also include the PID hex fragment.
        let ops_calls = ops_mock.recorded_calls();
        let (_, _, rm_cmd) = &ops_calls[1];
        assert!(
            rm_cmd.contains(&pid_hex),
            "rm cleanup must include PID hex {pid_hex}; got: {rm_cmd}"
        );
    }

    // ── new regression tests ──────────────────────────────────────────────────

    // 2.17: compose failures surface docker stderr in the returned error
    #[tokio::test]
    async fn run_compose_failure_surfaces_docker_stderr() {
        // When a docker compose subcommand exits non-zero, the RemoteExit error
        // carries the stderr text.  Verify the error Display contains it.
        use hlctrl_core::error::SshError;

        let mock = Arc::new(MockSshRunner::new(vec![Err(SshError::RemoteExit {
            node: "test-host".into(),
            code: 1,
            stderr: "no such service: web".into(),
        })]));
        let ops = make_ops(Arc::clone(&mock));
        let err = ops.stop().await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no such service: web"),
            "docker stderr must appear in the error; got: {msg}"
        );
    }

    // 2.18: stack with compose.yaml produces correct -f flag
    #[tokio::test]
    async fn deploy_with_digests_uses_actual_base_compose_filename() {
        // Regression for #2.18: a stack whose base file is compose.yaml must
        // NOT produce `-f docker-compose.yml` in the up command.
        let push_mock = Arc::new(MockSshRunner::new(vec![ok("")]));
        let ops_mock = Arc::new(MockSshRunner::new(vec![
            ok(""), // up
            ok(""), // rm
        ]));

        let ops = make_ops(Arc::clone(&ops_mock));
        let push = make_push(Arc::clone(&push_mock));

        let digest = ImageDigest {
            service: "app".to_string(),
            image_ref: "myimage:v1".to_string(),
            digest: "sha256:cafebabe".to_string(),
        };

        ops.deploy_with_digests(&[digest], &[], &push, "compose.yaml")
            .await
            .unwrap();

        let ops_calls = ops_mock.recorded_calls();
        let (_, _, up_cmd) = &ops_calls[0];
        assert!(
            up_cmd.contains("-f compose.yaml"),
            "up command must use compose.yaml as base; got: {up_cmd}"
        );
        assert!(
            !up_cmd.contains("docker-compose.yml"),
            "up command must NOT contain hardcoded docker-compose.yml; got: {up_cmd}"
        );
    }

    // 425: two concurrent override filenames must differ
    #[test]
    fn override_nonce_is_unique_per_call() {
        // Two successive nonces must always differ due to the monotonic counter.
        let n1 = override_nonce();
        let n2 = override_nonce();
        assert_ne!(
            n1, n2,
            "successive override nonces must differ (counter must be monotonic)"
        );
        // All characters must be hex digits — no shell metacharacters.
        for ch in n1.chars().chain(n2.chars()) {
            assert!(
                ch.is_ascii_hexdigit(),
                "nonce chars must be hex digits; got '{ch}'"
            );
        }
    }

    // 426: get_image_digests chunks large stacks across multiple inspect calls
    #[tokio::test]
    async fn get_image_digests_chunked_for_large_stack() {
        // 25 container IDs → 1 ps call + 2 inspect chunks (20 + 5).
        // Each chunk returns an empty JSON array (no containers with matching
        // service labels); we only care that two inspect commands are issued.
        let n = 25usize;
        let ids: Vec<String> = (0..n).map(|i| format!("cid{i:04}")).collect();
        let ps_out = ok(&(ids.join("\n") + "\n"));

        let mock = Arc::new(MockSshRunner::new(vec![
            ps_out,
            ok("[]"), // first chunk: 20 IDs
            ok("[]"), // second chunk: 5 IDs
        ]));
        let ops = make_ops(Arc::clone(&mock));
        let digests = ops.get_image_digests(&[]).await.unwrap();
        assert!(
            digests.is_empty(),
            "no containers with labels → empty digests"
        );

        let calls = mock.recorded_calls();
        // 1 ps + 2 inspect chunks = 3 calls
        assert_eq!(
            calls.len(),
            3,
            "expected 3 SSH calls (1 ps + 2 inspect chunks); got: {calls:?}"
        );
        // Verify the second call (first inspect chunk) contains the first 20 IDs.
        let (_, _, inspect_cmd1) = &calls[1];
        let id_count_in_chunk1 = ids
            .iter()
            .take(20)
            .filter(|id| inspect_cmd1.contains(id.as_str()))
            .count();
        assert_eq!(
            id_count_in_chunk1, 20,
            "first inspect chunk must contain exactly 20 IDs; got: {inspect_cmd1}"
        );
        // The third call (second inspect chunk) contains the remaining 5.
        let (_, _, inspect_cmd2) = &calls[2];
        let id_count_in_chunk2 = ids
            .iter()
            .skip(20)
            .filter(|id| inspect_cmd2.contains(id.as_str()))
            .count();
        assert_eq!(
            id_count_in_chunk2, 5,
            "second inspect chunk must contain exactly 5 IDs; got: {inspect_cmd2}"
        );
    }

    /// §5.6 concurrent deploy_with_digests: two concurrent calls with DIFFERENT
    /// digest maps and the SAME compose_dir must each write an ISOLATED override
    /// file — neither call's override YAML should contain the other's image digest.
    ///
    /// This test FAILS if `deploy_with_digests` uses a hard-coded override filename
    /// (e.g. `.docker-compose.rollback.yml`) with no nonce, because then two
    /// concurrent calls would race to write the same filename and each `up` would
    /// run against whichever YAML was last written — potentially the wrong one.
    ///
    /// Because `DockerOps` uses `override_nonce()` (pid + nanos + monotonic counter),
    /// each call produces a unique filename and therefore an isolated override YAML.
    #[tokio::test]
    async fn deploy_with_digests_concurrent_calls_use_isolated_override_files() {
        // Helper: build independent mock + push for each call.
        fn make_isolated_mocks() -> (Arc<MockSshRunner>, SshPush) {
            // Each write_remote_file call needs: 1 stdin response (write ok)
            let push_mock = Arc::new(MockSshRunner::new(vec![ok("")]));
            let push = SshPush::new(
                Arc::clone(&push_mock) as Arc<dyn hlctrl_core::ssh::SshRunner>,
                "test-host",
                "deploy",
                None,
                None,
                true,
            );
            (push_mock, push)
        }

        // Build two independent ops runners (each gets up + rm responses).
        let ops_mock_a = Arc::new(MockSshRunner::new(vec![ok(""), ok("")]));
        let ops_mock_b = Arc::new(MockSshRunner::new(vec![ok(""), ok("")]));
        let (push_mock_a, push_a) = make_isolated_mocks();
        let (push_mock_b, push_b) = make_isolated_mocks();

        let ops_a = DockerOps::new(
            Arc::clone(&ops_mock_a) as Arc<dyn hlctrl_core::ssh::SshRunner>,
            "test-host",
            "deploy",
            "/srv/app",
        );
        let ops_b = DockerOps::new(
            Arc::clone(&ops_mock_b) as Arc<dyn hlctrl_core::ssh::SshRunner>,
            "test-host",
            "deploy",
            "/srv/app", // same compose_dir
        );

        // Two different digest maps — "web" vs "api".
        let digests_a = vec![ImageDigest {
            service: "web".to_string(),
            image_ref: "nginx:latest".to_string(),
            digest: "sha256:aaaa1111".to_string(),
        }];
        let digests_b = vec![ImageDigest {
            service: "api".to_string(),
            image_ref: "myapi:v2".to_string(),
            digest: "sha256:bbbb2222".to_string(),
        }];
        let services: Vec<String> = vec![];

        // Run both calls concurrently.
        let (res_a, res_b) = tokio::join!(
            ops_a.deploy_with_digests(&digests_a, &services, &push_a, "docker-compose.yml"),
            ops_b.deploy_with_digests(&digests_b, &services, &push_b, "docker-compose.yml"),
        );
        res_a.expect("deploy_with_digests call A must succeed");
        res_b.expect("deploy_with_digests call B must succeed");

        // Extract the YAML that was written for each call.
        let stdin_a = push_mock_a.recorded_stdin_calls();
        let stdin_b = push_mock_b.recorded_stdin_calls();
        assert_eq!(stdin_a.len(), 1, "call A must produce exactly one write");
        assert_eq!(stdin_b.len(), 1, "call B must produce exactly one write");

        let (_, _, override_cmd_a, yaml_bytes_a) = &stdin_a[0];
        let (_, _, override_cmd_b, yaml_bytes_b) = &stdin_b[0];

        let yaml_a = std::str::from_utf8(yaml_bytes_a).expect("yaml_a must be UTF-8");
        let yaml_b = std::str::from_utf8(yaml_bytes_b).expect("yaml_b must be UTF-8");

        // Each YAML must contain its own service/digest and NOT the other's.
        assert!(
            yaml_a.contains("aaaa1111"),
            "yaml_a must contain call-A digest; got: {yaml_a}"
        );
        assert!(
            !yaml_a.contains("bbbb2222"),
            "yaml_a must NOT contain call-B digest; got: {yaml_a}"
        );
        assert!(
            yaml_b.contains("bbbb2222"),
            "yaml_b must contain call-B digest; got: {yaml_b}"
        );
        assert!(
            !yaml_b.contains("aaaa1111"),
            "yaml_b must NOT contain call-A digest; got: {yaml_b}"
        );

        // The override filenames in the write commands must differ (unique nonce).
        assert_ne!(
            override_cmd_a, override_cmd_b,
            "concurrent calls must produce different override filenames"
        );
    }

    /// Regression: a `docker inspect` SSH error mid-loop must propagate as `Err`
    /// rather than silently returning `Ok(Vec::new())`.  Previously the bail-out
    /// was silent, causing image pinning to be skipped without any warning.
    /// Now it emits a `tracing::warn!` and returns `Err` — consistent with the
    /// `ps -q` path.
    #[tokio::test]
    async fn get_image_digests_inspect_ssh_error_propagates() {
        // Sequence: ps -q succeeds → docker inspect fails with SSH error.
        let mock = Arc::new(MockSshRunner::new(vec![
            ok("abc123"), // ps -q
            err_resp(),   // docker inspect — SSH error
        ]));
        let ops = make_ops(Arc::clone(&mock));
        let result = ops.get_image_digests(&[]).await;
        assert!(
            result.is_err(),
            "docker inspect SSH error must propagate as Err, got: {result:?}"
        );
    }

    /// DC-4 regression: `docker inspect` returning non-JSON output (exit 0) must
    /// now propagate as `Err`, not silently return `Ok(vec![])`.
    ///
    /// Previously the JSON parse error was swallowed and the function returned
    /// `Ok(Vec::new())`, causing rollback to silently fall back to `:latest`
    /// images instead of the pinned pre-deploy digests.
    #[tokio::test]
    async fn get_image_digests_json_parse_error_propagates_as_err() {
        // Sequence: ps -q succeeds → docker inspect exits 0 with non-JSON stdout.
        let mock = Arc::new(MockSshRunner::new(vec![
            ok("abc123"),   // ps -q — one container ID
            ok("not-json"), // docker inspect — exits 0 but stdout is not JSON
        ]));
        let ops = make_ops(Arc::clone(&mock));
        let result = ops.get_image_digests(&[]).await;
        assert!(
            result.is_err(),
            "DC-4: JSON parse error must propagate as Err (not Ok(vec![])), got: {result:?}"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("JSON") || msg.contains("json") || msg.contains("parse"),
            "DC-4: error must describe the JSON parse failure: {msg}"
        );
    }
}
