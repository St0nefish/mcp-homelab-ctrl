//! Image-staleness detection for remote compose nodes.
//!
//! Runs a sequence of `docker` commands over SSH (buffered; no streaming
//! required) to determine whether any running container is using an outdated
//! image layer.
//!
//! # Per-container command sequence
//!
//! 1. `docker compose -f <compose_path> ps --format json`
//!    → list containers (JSON array *or* NDJSON, handled in `parse_ps_output`)
//! 2. `docker inspect --format '{{.Image}}' <container_name>`
//!    → the image-ID or digest the running container was started from
//! 3. `docker inspect --format '{{.Id}}' <image_ref>`
//!    → the current local image digest for the compose-file's reference
//!
//! If `check_registry=true` two extra commands are issued per unique image ref:
//!
//! 4. `docker manifest inspect --verbose <image_ref>`
//!    → JSON manifest (single-arch or multi-arch list)
//! 5. (multi-arch only) `docker inspect --format '{{.Os}}/{{.Architecture}}/{{.Variant}}' <image_ref>`
//!    → detect local platform, then pick the right manifest entry
//! 6. (multi-arch only, if needed) `docker manifest inspect --verbose <image_ref@digest>`
//!    → platform-specific manifest for the config-digest
//!
//! # Missing / failed containers
//!
//! * Empty `ps` output → empty `Vec<ContainerCheck>`, no error.
//! * `docker inspect` failure for a container → that container is **skipped**
//!   (partial result rather than aborting the whole project).
//! * A `docker compose ps` that cannot open a project file (compose file,
//!   `.env`, `env_file`) for lack of read permission → `HlError::Unreadable`
//!   naming the file, with the command failure as its source.
//! * An SSH connection failure or timeout → `HlError::Unreachable`.
//! * Any other failing `docker compose ps`, or SSH error →
//!   propagated as `HlError::Ssh`.

use hlctrl_core::frag;
use std::collections::HashMap;
use std::sync::Arc;

use futures::future::join_all;
use serde::Serialize;

use crate::model::ComposeTarget;
use hlctrl_core::error::{HlError, Result, SshError};
use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::{SshOutput, SshRunner};

// ---------------------------------------------------------------------------
// ContainerCheck
// ---------------------------------------------------------------------------

/// Staleness report for a single running container in a compose project.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ContainerCheck {
    /// `"<node>/<project>"` — stable identifier for this target.
    pub key: String,
    pub node: String,
    pub project: String,
    pub service: String,
    pub container_name: String,
    /// Digest (image ID) of the image the running container was **started from**.
    pub container_digest: String,
    /// Digest of the **current** local image for the compose-file's reference.
    pub local_digest: String,
    /// `true` when `container_digest != local_digest` — container is running an
    /// older image and needs a `docker compose up -d`.
    pub is_stale: bool,
    /// Config-digest fetched from the registry (present only when
    /// `check_registry=true` succeeds).
    pub registry_digest: Option<String>,
    /// `true` when `local_digest != registry_digest` — a newer image is in the
    /// registry and a `docker compose pull` would fetch it.
    pub update_available: bool,
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// `true` if `container_digest != local_digest` (and neither is empty).
fn compute_is_stale(container_digest: &str, local_digest: &str) -> bool {
    !container_digest.is_empty() && !local_digest.is_empty() && container_digest != local_digest
}

/// `true` if `local_digest != registry_digest` (both must be non-empty).
///
/// An empty `registry_digest` means the registry lookup failed or returned no
/// result — it does NOT mean "the registry has an empty image".  Treat it as
/// "unknown" and return `false` rather than spuriously reporting an update.
fn compute_update_available(local_digest: &str, registry_digest: &str) -> bool {
    !local_digest.is_empty() && !registry_digest.is_empty() && registry_digest != local_digest
}

/// `true` when the image ref is pinned to a specific digest (`image@sha256:…`).
fn is_digest_pinned(image: &str) -> bool {
    image.contains("@sha256:")
}

/// Extract the config digest from a `docker manifest inspect --verbose` entry,
/// tolerating both manifest shapes.
///
/// The embedded manifest is keyed by its media type: images pushed as
/// `application/vnd.docker.distribution.manifest.v2+json` appear under
/// `SchemaV2Manifest`, while OCI images
/// (`application/vnd.oci.image.manifest.v1+json`) appear under `OCIManifest`.
///
/// OCI is now what buildx and most upstream registries emit by default — as of
/// this writing every image running in the homelab reports `OCIManifest`,
/// including `traefik:latest`. Probing only `SchemaV2Manifest` therefore
/// returned `None` for effectively every image, which the caller could not
/// distinguish from "the registry has nothing newer".
fn config_digest_from_manifest(v: &serde_json::Value) -> Option<String> {
    [
        "/SchemaV2Manifest/config/digest",
        "/OCIManifest/config/digest",
    ]
    .iter()
    .find_map(|p| v.pointer(p).and_then(|d| d.as_str()))
    .map(str::to_string)
}

// ---------------------------------------------------------------------------
// Command builders (pure fns — trivially unit-testable)
// ---------------------------------------------------------------------------

/// Build: `docker compose -f <compose_path> ps --format json`
pub fn cmd_ps(compose_path: &str) -> Result<RemoteCmd> {
    Ok(RemoteCmd::new("docker")
        .and_then(|c| c.push_literal(frag!("compose -f")).arg(compose_path))
        .map_err(HlError::from)?
        .push_literal(frag!("ps --format json")))
}

/// Build: `docker inspect --format '{{.Image}}' <container_name>`
pub fn cmd_inspect_image_ref(container_name: &str) -> Result<RemoteCmd> {
    RemoteCmd::new("docker")
        .and_then(|c| {
            c.push_literal(frag!("inspect --format"))
                .arg("{{.Image}}")?
                .arg(container_name)
        })
        .map_err(HlError::from)
}

/// Build: `docker inspect --format '{{.Id}}' <image_ref>`
pub fn cmd_inspect_id(image_ref: &str) -> Result<RemoteCmd> {
    RemoteCmd::new("docker")
        .and_then(|c| {
            c.push_literal(frag!("inspect --format"))
                .arg("{{.Id}}")?
                .arg(image_ref)
        })
        .map_err(HlError::from)
}

/// Build: `docker manifest inspect --verbose <image_ref>`
pub fn cmd_manifest_inspect(image_ref: &str) -> Result<RemoteCmd> {
    RemoteCmd::new("docker")
        .and_then(|c| {
            c.push_literal(frag!("manifest inspect --verbose"))
                .arg(image_ref)
        })
        .map_err(HlError::from)
}

/// Build: `docker inspect --format '{{.Os}}/{{.Architecture}}/{{.Variant}}' <image_ref>`
///
/// `.Variant` is included so multi-arch ARM images report e.g. `linux/arm/v7`
/// rather than an ambiguous `linux/arm`. When the image has no variant the Go
/// template renders an empty final component (`linux/amd64/`), which the
/// `splitn(3, '/')` parse in `get_registry_config_digest` treats as "no variant".
pub fn cmd_inspect_platform(image_ref: &str) -> Result<RemoteCmd> {
    RemoteCmd::new("docker")
        .and_then(|c| {
            c.push_literal(frag!("inspect --format"))
                .arg("{{.Os}}/{{.Architecture}}/{{.Variant}}")?
                .arg(image_ref)
        })
        .map_err(HlError::from)
}

// ---------------------------------------------------------------------------
// Parse `docker compose ps --format json`
// ---------------------------------------------------------------------------

/// Parse docker compose `ps --format json` output, which may be either:
/// - A JSON array (newer Docker versions), or
/// - Newline-delimited JSON objects (older versions).
///
/// Returns one `serde_json::Value` per container.  Silently drops lines that
/// fail to parse (so a partially-populated project is not an error).
fn parse_ps_output(stdout: &str) -> Vec<serde_json::Value> {
    if stdout.trim().is_empty() {
        return Vec::new();
    }

    // Attempt JSON array first. `serde_json::from_str` already skips leading
    // and trailing whitespace around the value it parses, so `stdout` is
    // passed as received rather than a separately-trimmed copy.
    if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(stdout) {
        return arr;
    }

    // Fall back to NDJSON (one object per line). No trim is layered over
    // `str::lines()` here: a JSON object is self-delimiting (it always ends
    // in `}`), so surrounding whitespace on a row is never part of the data,
    // and a blank/whitespace-only row simply fails to parse and is dropped
    // by `.ok()` like any other malformed line — the same outcome the old
    // explicit blank-line check produced.
    stdout
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// SSH helpers
// ---------------------------------------------------------------------------

/// Run `cmd` over SSH and return trimmed stdout, or an `HlError`.
async fn ssh_exec(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    cmd: &RemoteCmd,
) -> Result<SshOutput> {
    runner
        .run_remote(host, user, cmd)
        .await
        .map_err(HlError::from)
}

// ---------------------------------------------------------------------------
// `docker compose ps` failure classification
// ---------------------------------------------------------------------------

/// Classify a failed `docker compose ps` run as `user`.
///
/// `docker compose` opens the compose file, the project's `.env` and every
/// `env_file` entry as the SSH user. When one of those exists but is not
/// readable, compose exits non-zero with Go's `open <path>: permission
/// denied`. That failure becomes [`HlError::Unreadable`] naming the file, with
/// the original [`SshError`] kept as its source. Every other failure is
/// classified by `From<SshError> for HlError`: a connection failure or timeout
/// is `HlError::Unreachable`, anything else `HlError::Ssh`, unchanged.
///
/// The check fails either way: an unreadable `.env` is never skipped, because
/// compose would then interpolate empty values and report on a different
/// project than the one deployed.
fn classify_ps_failure(err: SshError, user: &str) -> HlError {
    if let SshError::RemoteExit { node, stderr, .. } = &err
        && let Some(path) = permission_denied_open_path(stderr)
    {
        return HlError::Unreadable {
            node: node.clone(),
            user: user.to_string(),
            path: path.to_string(),
            source: Box::new(err),
        };
    }
    HlError::from(err)
}

/// The path in the first stderr row of the form `open <path>: permission
/// denied`, optionally behind a wrapping `<context>: ` prefix.
///
/// Rows come from `str::lines()` and are not trimmed: bytes surrounding the
/// path belong to it, and a row with anything after `permission denied` is
/// not this shape. Only absolute paths match — compose resolves every file it
/// opens to one.
fn permission_denied_open_path(stderr: &str) -> Option<&str> {
    stderr.lines().find_map(|row| {
        let head = row.strip_suffix(": permission denied")?;
        let path = match head.strip_prefix("open ") {
            Some(path) => path,
            None => head.rsplit_once(": open ")?.1,
        };
        path.starts_with('/').then_some(path)
    })
}

// ---------------------------------------------------------------------------
// Registry phase
// ---------------------------------------------------------------------------

/// Fetch the registry config digest for `image`, issuing commands over SSH.
///
/// Returns `Ok(None)` if the manifest cannot be parsed into a known shape
/// (rather than returning an error — the caller can treat `None` as "unknown").
/// Returns `Err` only on SSH / command failures.
async fn get_registry_config_digest(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    image: &str,
) -> Result<Option<String>> {
    let cmd = cmd_manifest_inspect(image)?;
    let out = ssh_exec(runner, host, user, &cmd).await?;

    let manifest: serde_json::Value = serde_json::from_str(&out.stdout)
        .map_err(|e| HlError::Compose(format!("manifest inspect parse error for {image}: {e}")))?;

    // Single-platform manifest: `{ SchemaV2Manifest|OCIManifest: { config: { digest: "…" } } }`
    if let Some(config_digest) = config_digest_from_manifest(&manifest) {
        return Ok(Some(config_digest));
    }

    // Multi-platform manifest list: array of per-platform entries.
    if let Some(manifests) = manifest.as_array() {
        // Detect local platform from the image already pulled.
        //
        // `.trim()` on whole command output is a stream-trim in general, but
        // this value's grammar is "os/arch[/variant]" — `docker inspect`
        // never emits a literal space in an os/arch/variant component, so
        // unlike a ZFS/btrfs name (see `hlctrl_core::line`) there is no
        // legitimate trailing whitespace here to lose.
        let plat_cmd = cmd_inspect_platform(image)?;
        let plat_out = ssh_exec(runner, host, user, &plat_cmd).await;
        let platform = plat_out
            .map(|o| o.stdout.trim().to_string())
            .unwrap_or_else(|_| "linux/amd64".to_string());

        // Platform string from `docker inspect` is "os/arch" or "os/arch/variant"
        // (e.g. "linux/amd64", "linux/arm/v7", "linux/arm64/v8").
        // Split into at most three components; the variant is optional.
        let mut parts = platform.splitn(3, '/');
        let target_os = parts.next().unwrap_or("linux");
        let target_arch = parts.next().unwrap_or("amd64");
        let target_variant: Option<&str> = parts.next().filter(|s| !s.is_empty());

        for entry in manifests {
            let descriptor = &entry["Descriptor"];
            let plat = &descriptor["platform"];
            let os = plat["os"].as_str().unwrap_or_default();
            let arch = plat["architecture"].as_str().unwrap_or_default();

            if os != target_os || arch != target_arch {
                continue;
            }

            // When we have a target variant (e.g. "v7"), the manifest entry
            // must also carry the same variant.  Entries with a different
            // variant (or no variant when we need one) are skipped so that
            // e.g. linux/arm/v6 is not mistakenly used for linux/arm/v7.
            if let Some(tv) = target_variant {
                let entry_variant = plat["variant"].as_str().unwrap_or_default();
                if entry_variant != tv {
                    continue;
                }
            }

            // Some multi-arch entries already carry the full embedded manifest.
            if let Some(config_digest) = config_digest_from_manifest(entry) {
                return Ok(Some(config_digest));
            }

            // Otherwise fetch the platform-specific manifest by digest.
            if let Some(digest) = descriptor["digest"].as_str() {
                let platform_ref = format!("{image}@{digest}");
                let plat_manifest_cmd = cmd_manifest_inspect(&platform_ref)?;
                let plat_manifest_out = ssh_exec(runner, host, user, &plat_manifest_cmd).await?;
                let plat_manifest: serde_json::Value =
                    serde_json::from_str(&plat_manifest_out.stdout).map_err(|e| {
                        HlError::Compose(format!(
                            "platform manifest parse error for {platform_ref}: {e}"
                        ))
                    })?;
                if let Some(config_digest) = config_digest_from_manifest(&plat_manifest) {
                    return Ok(Some(config_digest));
                }
            }
        }
    }

    Ok(None)
}

// The registry-digest fetcher used by check_project takes an explicit
// `image_refs` slice so ContainerCheck doesn't need to carry the image string.
//
// CM-6 fix: per-image manifest-inspect calls run concurrently via `join_all`
// rather than sequentially.  Each `get_registry_config_digest` call can issue
// 2–3 SSH round-trips; for a project with N unique images the sequential loop
// paid N × (2–3) serial round-trips.  With `join_all` all images are inspected
// in parallel — the latency is now max(per-image latency) rather than sum().
//
// Correctness: all futures share the same `runner` reference (not spawned, so
// no `Send` bound is needed) and each produces an `(image, result)` pair.
// The pairs are collected into the HashMap preserving every entry exactly once.
async fn fetch_registry_digests_for(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    image_refs: &[String],
) -> HashMap<String, std::result::Result<Option<String>, String>> {
    use futures::future::join_all;

    // Build one future per non-pinned image.  The futures borrow `runner`,
    // `host`, and `user` directly (no `move`), which is fine because
    // `join_all` drives them all within this async frame — no spawning.
    let futures: Vec<_> = image_refs
        .iter()
        .filter(|img| !is_digest_pinned(img))
        .map(|image| async move {
            let result = get_registry_config_digest(runner, host, user, image).await;
            (image.clone(), result)
        })
        .collect();

    join_all(futures)
        .await
        .into_iter()
        .map(|(image, result)| {
            let mapped = match result {
                Ok(digest) => Ok(digest),
                Err(e) => Err(e.to_string()),
            };
            (image, mapped)
        })
        .collect()
}

// ---------------------------------------------------------------------------
// check_project
// ---------------------------------------------------------------------------

/// Check all containers in one compose project on its node.
///
/// Issues SSH commands in sequence:
/// 1. `docker compose ps --format json` to enumerate containers.
/// 2. For each container: `docker inspect --format '{{.Image}}'` (container digest).
/// 3. For each container: `docker inspect --format '{{.Id}}'` (local image digest).
/// 4. If `check_registry`: `docker manifest inspect --verbose` per unique image.
///
/// **Failures:**
/// - `docker compose ps` unable to open a project file (compose file, `.env`,
///   `env_file`) for lack of read permission → `Err(HlError::Unreadable)`
///   naming the file; a connection failure or timeout on `ps` →
///   `Err(HlError::Unreachable)`; any other `ps` failure → `Err(HlError::Ssh)`.
/// - A per-container inspect failing (including a connection failure) → that
///   container is **skipped** with a `tracing::warn!` log; the rest are still
///   returned.
pub async fn check_project(
    runner: &dyn SshRunner,
    target: &ComposeTarget,
    check_registry: bool,
) -> Result<Vec<ContainerCheck>> {
    let host = &target.ssh_host;
    let user = &target.ssh_user;

    // --- Step 1: list containers ---
    let ps_cmd = cmd_ps(&target.compose_path)?;
    let ps_out = runner
        .run_remote(host, user, &ps_cmd)
        .await
        .map_err(|e| classify_ps_failure(e, user))?;

    let containers = parse_ps_output(&ps_out.stdout);
    if containers.is_empty() {
        return Ok(Vec::new());
    }

    // --- Steps 2 & 3: per-container digest inspection ---
    let mut checks: Vec<ContainerCheck> = Vec::new();
    // Track image refs alongside checks for the registry phase.
    let mut image_refs: Vec<String> = Vec::new();

    for container in &containers {
        let container_name = match container["Name"].as_str() {
            Some(n) if !n.is_empty() => n.to_string(),
            _ => continue,
        };

        // Skip containers that are not in the "running" state (e.g. exited,
        // created, dead, paused).  A stopped container cannot be meaningfully
        // checked for staleness — its local image may already have been
        // removed, and raising a stale/update alert for it would be spurious.
        let state = container["State"].as_str().unwrap_or_default();
        if state != "running" {
            tracing::debug!(
                target = %target.key,
                container = %container_name,
                state = %state,
                "skipping container: not in running state"
            );
            continue;
        }

        let service = container["Service"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let image_ref = container["Image"].as_str().unwrap_or_default().to_string();

        if image_ref.is_empty() {
            tracing::warn!(
                target = %target.key,
                container = %container_name,
                "skipping container: missing Image field in ps output"
            );
            continue;
        }

        // Step 2: running container's image ID (what it was started from).
        //
        // `.trim()` here strips only the transport's line ending plus
        // whatever else surrounds it — safe because a `sha256:<hex>` digest
        // has no character set that admits whitespace, so there is no data
        // to lose (contrast the ZFS/btrfs row formats in `hlctrl_core::line`,
        // whose last field legitimately can contain one).
        let inspect_ref_cmd = cmd_inspect_image_ref(&container_name)?;
        let container_digest = match ssh_exec(runner, host, user, &inspect_ref_cmd).await {
            Ok(o) => o.stdout.trim().to_string(),
            Err(e) => {
                tracing::warn!(
                    target = %target.key,
                    container = %container_name,
                    "skipping container: inspect .Image failed: {e}"
                );
                continue;
            }
        };

        // Step 3: current local image digest — same digest grammar as Step 2,
        // so the same `.trim()` justification applies.
        let inspect_id_cmd = cmd_inspect_id(&image_ref)?;
        let local_digest = match ssh_exec(runner, host, user, &inspect_id_cmd).await {
            Ok(o) => o.stdout.trim().to_string(),
            Err(e) => {
                tracing::warn!(
                    target = %target.key,
                    container = %container_name,
                    "skipping container: inspect .Id failed: {e}"
                );
                continue;
            }
        };

        let is_stale = compute_is_stale(&container_digest, &local_digest);

        checks.push(ContainerCheck {
            key: target.key.clone(),
            node: target.node.clone(),
            project: target.project.clone(),
            service,
            container_name,
            container_digest,
            local_digest,
            is_stale,
            registry_digest: None,
            update_available: false,
        });
        image_refs.push(image_ref);
    }

    // --- Step 4 (optional): registry phase ---
    if check_registry && !checks.is_empty() {
        // Collect unique image refs (dedup, skip digest-pinned).
        let unique_images: Vec<String> = {
            let mut seen = std::collections::HashSet::new();
            image_refs
                .iter()
                .filter(|img| !is_digest_pinned(img))
                .filter(|img| seen.insert(img.to_string()))
                .cloned()
                .collect()
        };

        let registry_results = fetch_registry_digests_for(runner, host, user, &unique_images).await;

        for (check, image_ref) in checks.iter_mut().zip(image_refs.iter()) {
            if is_digest_pinned(image_ref) {
                continue;
            }
            if let Some(result) = registry_results.get(image_ref) {
                match result {
                    Ok(Some(reg_digest)) => {
                        check.update_available =
                            compute_update_available(&check.local_digest, reg_digest);
                        check.registry_digest = Some(reg_digest.clone());
                    }
                    Ok(None) => {
                        // Unknown registry digest — leave update_available=false.
                        // Logged because a silent None is indistinguishable from
                        // "no update available" in the output, which is exactly
                        // how the OCIManifest gap went unnoticed.
                        tracing::warn!(
                            target = %target.key,
                            image = %image_ref,
                            "registry digest unavailable: manifest carried no recognised config digest"
                        );
                    }
                    Err(e) => {
                        // Registry error — leave update_available=false.
                        // ContainerCheck has no field for the detail, so the
                        // error is logged rather than discarded outright.
                        tracing::warn!(
                            target = %target.key,
                            image = %image_ref,
                            "registry digest lookup failed: {e}"
                        );
                    }
                }
            }
        }
    }

    Ok(checks)
}

// ---------------------------------------------------------------------------
// check_targets
// ---------------------------------------------------------------------------

/// Maximum number of targets checked concurrently in [`check_targets`].
///
/// Each in-flight target opens 2–3 SSH connections (ps + inspect × N), so an
/// unbounded `join_all` over many projects fires dozens of concurrent SSH
/// commands at the same host, risking mux-daemon saturation.  Eight concurrent
/// target checks is a sensible upper bound for read-only staleness polling;
/// it doubles the scheduler's global deploy cap (4) to reflect the lighter
/// per-command cost of read-only docker inspect vs. a full compose-up.
const MAX_CONCURRENT_CHECKS: usize = 8;

/// Check all `targets` concurrently, bounded by [`MAX_CONCURRENT_CHECKS`].
///
/// Returns one `Result<Vec<ContainerCheck>>` per target, in input order.
/// Per-target errors are preserved (not flattened) so the caller can decide
/// whether a single node failure should abort the whole run.
///
/// No scheduler lock is acquired — this function is read-only.
pub async fn check_targets(
    runner: Arc<dyn SshRunner>,
    targets: Vec<ComposeTarget>,
    check_registry: bool,
) -> Vec<Result<Vec<ContainerCheck>>> {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CHECKS));

    let futures: Vec<_> = targets
        .into_iter()
        .map(|target| {
            let runner = Arc::clone(&runner);
            let sem = Arc::clone(&semaphore);
            async move {
                // Acquire a permit before opening any SSH connections for this
                // target.  The permit is released when `_permit` drops (i.e. when
                // check_project returns), so the slot is freed promptly.
                let _permit = sem
                    .acquire_owned()
                    .await
                    .expect("check_targets semaphore unexpectedly closed");
                check_project(runner.as_ref(), &target, check_registry).await
            }
        })
        .collect();

    join_all(futures).await
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::error::SshError;
    use hlctrl_core::ssh::{MockSshRunner, SshOutput};

    // -----------------------------------------------------------------------
    // Command builder unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn cmd_ps_plain_path() {
        let cmd = cmd_ps("/opt/app/docker-compose.yml").unwrap().build();
        assert_eq!(
            cmd,
            "docker compose -f /opt/app/docker-compose.yml ps --format json"
        );
    }

    #[test]
    fn cmd_ps_path_with_spaces() {
        let cmd = cmd_ps("/opt/my app/docker-compose.yml").unwrap().build();
        assert_eq!(
            cmd,
            "docker compose -f '/opt/my app/docker-compose.yml' ps --format json"
        );
    }

    #[test]
    fn cmd_inspect_image_ref_plain() {
        let cmd = cmd_inspect_image_ref("myapp-web-1").unwrap().build();
        assert_eq!(cmd, "docker inspect --format '{{.Image}}' myapp-web-1");
    }

    #[test]
    fn cmd_inspect_image_ref_with_special_chars() {
        let cmd = cmd_inspect_image_ref("my-app_web.1").unwrap().build();
        // shlex safe: only alphanumeric, hyphen, underscore, dot — no quoting needed
        assert!(cmd.contains("my-app_web.1"));
    }

    #[test]
    fn cmd_inspect_id_plain() {
        let cmd = cmd_inspect_id("nginx:latest").unwrap().build();
        assert_eq!(cmd, "docker inspect --format '{{.Id}}' nginx:latest");
    }

    #[test]
    fn cmd_manifest_inspect_plain() {
        let cmd = cmd_manifest_inspect("nginx:latest").unwrap().build();
        assert_eq!(cmd, "docker manifest inspect --verbose nginx:latest");
    }

    // ── config_digest_from_manifest ───────────────────────────────────────────
    //
    // Regression coverage for the OCI gap: `docker manifest inspect --verbose`
    // keys the embedded manifest by media type, and probing only
    // `SchemaV2Manifest` returned None for every OCI image (which is what every
    // image in the homelab actually reports, `traefik:latest` included). The
    // caller could not distinguish that None from "no update available", so the
    // whole registry comparison silently no-op'd.

    #[test]
    fn config_digest_reads_schema_v2_manifest() {
        let v = serde_json::json!({
            "SchemaV2Manifest": { "config": { "digest": "sha256:aaa" } }
        });
        assert_eq!(
            config_digest_from_manifest(&v).as_deref(),
            Some("sha256:aaa")
        );
    }

    #[test]
    fn config_digest_reads_oci_manifest() {
        let v = serde_json::json!({
            "OCIManifest": { "config": { "digest": "sha256:bbb" } }
        });
        assert_eq!(
            config_digest_from_manifest(&v).as_deref(),
            Some("sha256:bbb")
        );
    }

    #[test]
    fn config_digest_prefers_schema_v2_when_both_present() {
        let v = serde_json::json!({
            "SchemaV2Manifest": { "config": { "digest": "sha256:aaa" } },
            "OCIManifest":      { "config": { "digest": "sha256:bbb" } }
        });
        assert_eq!(
            config_digest_from_manifest(&v).as_deref(),
            Some("sha256:aaa")
        );
    }

    #[test]
    fn config_digest_none_when_neither_key_present() {
        // Non-vacuous: a manifest entry carrying only Descriptor/Ref (the
        // shape of a multi-arch index entry) must yield None so the caller
        // falls through to fetching the platform-specific manifest by digest.
        let v = serde_json::json!({
            "Ref": "docker.io/library/nginx:latest",
            "Descriptor": { "digest": "sha256:ccc" }
        });
        assert_eq!(config_digest_from_manifest(&v), None);
    }

    #[test]
    fn cmd_inspect_platform_plain() {
        let cmd = cmd_inspect_platform("nginx:latest").unwrap().build();
        assert_eq!(
            cmd,
            "docker inspect --format '{{.Os}}/{{.Architecture}}/{{.Variant}}' nginx:latest"
        );
    }

    // -----------------------------------------------------------------------
    // parse_ps_output tests
    // -----------------------------------------------------------------------

    #[test]
    fn parse_ps_json_array() {
        let json = r#"[{"Name":"myapp-web-1","Service":"web","Image":"nginx:latest"}]"#;
        let result = parse_ps_output(json);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0]["Name"].as_str(), Some("myapp-web-1"));
    }

    #[test]
    fn parse_ps_ndjson() {
        let ndjson = r#"{"Name":"myapp-web-1","Service":"web","Image":"nginx:latest"}
{"Name":"myapp-db-1","Service":"db","Image":"postgres:15"}"#;
        let result = parse_ps_output(ndjson);
        assert_eq!(result.len(), 2);
        assert_eq!(result[0]["Name"].as_str(), Some("myapp-web-1"));
        assert_eq!(result[1]["Name"].as_str(), Some("myapp-db-1"));
    }

    #[test]
    fn parse_ps_empty() {
        assert!(parse_ps_output("").is_empty());
        assert!(parse_ps_output("   \n  ").is_empty());
    }

    #[test]
    fn parse_ps_ndjson_with_blank_lines() {
        let ndjson = "\n{\"Name\":\"c1\",\"Service\":\"svc\",\"Image\":\"img\"}\n\n";
        let result = parse_ps_output(ndjson);
        assert_eq!(result.len(), 1);
    }

    // -----------------------------------------------------------------------
    // compute_is_stale / compute_update_available
    // -----------------------------------------------------------------------

    #[test]
    fn stale_when_digests_differ() {
        assert!(compute_is_stale("sha256:aaa", "sha256:bbb"));
    }

    #[test]
    fn not_stale_when_digests_match() {
        assert!(!compute_is_stale("sha256:aaa", "sha256:aaa"));
    }

    #[test]
    fn not_stale_when_either_empty() {
        assert!(!compute_is_stale("", "sha256:bbb"));
        assert!(!compute_is_stale("sha256:aaa", ""));
        assert!(!compute_is_stale("", ""));
    }

    #[test]
    fn update_available_when_digests_differ() {
        assert!(compute_update_available("sha256:local", "sha256:registry"));
    }

    #[test]
    fn no_update_when_digests_match() {
        assert!(!compute_update_available("sha256:aaa", "sha256:aaa"));
    }

    #[test]
    fn no_update_when_local_empty() {
        assert!(!compute_update_available("", "sha256:registry"));
    }

    // -----------------------------------------------------------------------
    // Helper: build a standard ComposeTarget
    // -----------------------------------------------------------------------

    fn target() -> ComposeTarget {
        ComposeTarget::new(
            "charlie",
            "myapp",
            "charlie.lan",
            "deploy",
            "/opt/myapp/docker-compose.yml",
        )
    }

    // -----------------------------------------------------------------------
    // Scenario 1: current container (is_stale=false)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn current_container_not_stale() {
        let ps_json =
            r#"[{"Name":"myapp-web-1","Service":"web","State":"running","Image":"nginx:latest"}]"#;
        let digest = "sha256:abc123def456";
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)), // docker compose ps
            Ok(SshOutput::ok(digest)),  // docker inspect .Image (container)
            Ok(SshOutput::ok(digest)),  // docker inspect .Id (local image)
        ]);

        let result = check_project(&mock, &target(), false).await.unwrap();
        assert_eq!(result.len(), 1);
        let check = &result[0];
        assert_eq!(check.key, "charlie/myapp");
        assert_eq!(check.service, "web");
        assert_eq!(check.container_name, "myapp-web-1");
        assert_eq!(check.container_digest, digest);
        assert_eq!(check.local_digest, digest);
        assert!(!check.is_stale);
        assert!(!check.update_available);
        assert!(check.registry_digest.is_none());
    }

    // -----------------------------------------------------------------------
    // Scenario 2: stale container (is_stale=true)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn stale_container_detected() {
        let ps_json =
            r#"[{"Name":"myapp-web-1","Service":"web","State":"running","Image":"nginx:latest"}]"#;
        let container_digest = "sha256:old000000000";
        let local_digest = "sha256:new111111111";
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(container_digest)),
            Ok(SshOutput::ok(local_digest)),
        ]);

        let result = check_project(&mock, &target(), false).await.unwrap();
        assert_eq!(result.len(), 1);
        let check = &result[0];
        assert!(check.is_stale, "expected is_stale=true");
        assert_eq!(check.container_digest, container_digest);
        assert_eq!(check.local_digest, local_digest);
    }

    // -----------------------------------------------------------------------
    // Scenario 3: check_registry=true, update available
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn registry_update_available() {
        let ps_json =
            r#"[{"Name":"myapp-web-1","Service":"web","State":"running","Image":"nginx:latest"}]"#;
        let local_digest = "sha256:localdigest000";
        let registry_config_digest = "sha256:newregistry111";
        // Simulate a single-arch manifest response.
        let manifest_json = format!(
            r#"{{"SchemaV2Manifest":{{"config":{{"digest":"{registry_config_digest}"}}}}}}"#
        );

        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),        // ps
            Ok(SshOutput::ok(local_digest)),   // inspect .Image (container)
            Ok(SshOutput::ok(local_digest)),   // inspect .Id (local image — same, not stale)
            Ok(SshOutput::ok(&manifest_json)), // manifest inspect
        ]);

        let result = check_project(&mock, &target(), true).await.unwrap();
        assert_eq!(result.len(), 1);
        let check = &result[0];
        assert!(!check.is_stale);
        assert!(check.update_available, "expected update_available=true");
        assert_eq!(
            check.registry_digest.as_deref(),
            Some(registry_config_digest)
        );
    }

    // -----------------------------------------------------------------------
    // Scenario 4: empty ps output → empty Vec, no error
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn empty_ps_output_returns_empty_vec() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // ps returns nothing
        ]);

        let result = check_project(&mock, &target(), false).await.unwrap();
        assert!(result.is_empty());
    }

    // -----------------------------------------------------------------------
    // Scenario 5a: ps --format json as JSON array
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn ps_json_array_shape_parsed() {
        let ps_json = r#"[{"Name":"c1","Service":"svc","State":"running","Image":"img:latest"}]"#;
        let digest = "sha256:digest1";
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(digest)),
            Ok(SshOutput::ok(digest)),
        ]);

        let result = check_project(&mock, &target(), false).await.unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].service, "svc");
    }

    // -----------------------------------------------------------------------
    // Scenario 5b: ps --format json as NDJSON
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn ps_ndjson_shape_parsed() {
        let ps_ndjson =
            "{\"Name\":\"c1\",\"Service\":\"svc\",\"State\":\"running\",\"Image\":\"img:latest\"}";
        let digest = "sha256:digest2";
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_ndjson)),
            Ok(SshOutput::ok(digest)),
            Ok(SshOutput::ok(digest)),
        ]);

        let result = check_project(&mock, &target(), false).await.unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].service, "svc");
    }

    // -----------------------------------------------------------------------
    // Scenario 6: multi-service project → one ContainerCheck per service
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn multi_service_project() {
        let ps_json = r#"[
            {"Name":"myapp-web-1","Service":"web","State":"running","Image":"nginx:latest"},
            {"Name":"myapp-db-1","Service":"db","State":"running","Image":"postgres:15"}
        ]"#;
        let web_digest = "sha256:webdigest111";
        let db_digest = "sha256:dbdigest222";

        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),    // ps
            Ok(SshOutput::ok(web_digest)), // inspect web container .Image
            Ok(SshOutput::ok(web_digest)), // inspect web image .Id
            Ok(SshOutput::ok(db_digest)),  // inspect db container .Image
            Ok(SshOutput::ok(db_digest)),  // inspect db image .Id
        ]);

        let result = check_project(&mock, &target(), false).await.unwrap();
        assert_eq!(result.len(), 2);

        let services: Vec<&str> = result.iter().map(|c| c.service.as_str()).collect();
        assert!(services.contains(&"web"), "expected web service");
        assert!(services.contains(&"db"), "expected db service");

        for check in &result {
            assert!(!check.is_stale, "{} should not be stale", check.service);
        }
    }

    // -----------------------------------------------------------------------
    // Scenario 7: command string quoting via recorded_calls
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn commands_are_correctly_shaped() {
        let ps_json =
            r#"[{"Name":"myapp-web-1","Service":"web","State":"running","Image":"nginx:latest"}]"#;
        let digest = "sha256:abc";
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(digest)),
            Ok(SshOutput::ok(digest)),
        ]);

        let _ = check_project(&mock, &target(), false).await.unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 3);

        // All calls go to the right host/user.
        for (host, user, _) in &calls {
            assert_eq!(host, "charlie.lan");
            assert_eq!(user, "deploy");
        }

        // First call: docker compose ps
        assert!(
            calls[0].2.contains("docker compose -f"),
            "first call should be docker compose ps: {}",
            calls[0].2
        );
        assert!(
            calls[0].2.contains("ps --format json"),
            "first call should contain ps --format json: {}",
            calls[0].2
        );
        assert!(
            calls[0].2.contains("/opt/myapp/docker-compose.yml"),
            "first call should include the compose path: {}",
            calls[0].2
        );

        // Second call: inspect .Image on the container name
        assert!(
            calls[1].2.contains("docker inspect"),
            "second call should be docker inspect: {}",
            calls[1].2
        );
        assert!(
            calls[1].2.contains(".Image"),
            "second call should query .Image: {}",
            calls[1].2
        );
        assert!(
            calls[1].2.contains("myapp-web-1"),
            "second call should target container name: {}",
            calls[1].2
        );

        // Third call: inspect .Id on the image ref
        assert!(
            calls[2].2.contains("docker inspect"),
            "third call should be docker inspect: {}",
            calls[2].2
        );
        assert!(
            calls[2].2.contains(".Id"),
            "third call should query .Id: {}",
            calls[2].2
        );
        assert!(
            calls[2].2.contains("nginx:latest"),
            "third call should target the image ref: {}",
            calls[2].2
        );
    }

    // -----------------------------------------------------------------------
    // Scenario 7b: path with spaces is shell-quoted
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn compose_path_with_spaces_is_quoted() {
        let t = ComposeTarget::new(
            "charlie",
            "myapp",
            "charlie.lan",
            "deploy",
            "/opt/my project/docker-compose.yml",
        );
        let ps_json = r#"[{"Name":"c1","Service":"svc","State":"running","Image":"img:latest"}]"#;
        let digest = "sha256:digest";
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(digest)),
            Ok(SshOutput::ok(digest)),
        ]);

        let _ = check_project(&mock, &t, false).await.unwrap();

        let calls = mock.recorded_calls();
        let ps_cmd = &calls[0].2;
        assert!(
            ps_cmd.contains("'/opt/my project/docker-compose.yml'"),
            "path with space must be single-quoted: {ps_cmd}"
        );
    }

    // -----------------------------------------------------------------------
    // Scenario 8: docker command failure surfaces as Err
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn ps_command_failure_returns_err() {
        // SSH error from docker compose ps → HlError::Ssh
        let mock = MockSshRunner::new(vec![Err(SshError::RemoteExit {
            node: "charlie.lan".into(),
            code: 127,
            stderr: "command not found: docker".into(),
        })]);

        let result = check_project(&mock, &target(), false).await;
        assert!(result.is_err(), "expected Err from ps failure");
        match result.unwrap_err() {
            HlError::Ssh(_) => {}
            other => panic!("expected HlError::Ssh, got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // `docker compose ps` failure classification
    // -----------------------------------------------------------------------

    fn remote_exit(stderr: &str) -> SshError {
        SshError::RemoteExit {
            node: "charlie.lan".into(),
            code: 1,
            stderr: stderr.into(),
        }
    }

    /// Assert `stderr` classifies as `Unreadable` naming `want_path`, with the
    /// original `RemoteExit` (same stderr) kept as the source.
    fn assert_unreadable(stderr: &str, want_path: &str) {
        match classify_ps_failure(remote_exit(stderr), "deploy") {
            HlError::Unreadable {
                node,
                user,
                path,
                source,
            } => {
                assert_eq!(node, "charlie.lan");
                assert_eq!(user, "deploy");
                assert_eq!(path, want_path);
                match *source {
                    SshError::RemoteExit {
                        stderr: kept, code, ..
                    } => {
                        assert_eq!(kept, stderr, "source stderr must be kept whole");
                        assert_eq!(code, 1);
                    }
                    other => panic!("source must stay RemoteExit; got {other:?}"),
                }
            }
            other => panic!("expected HlError::Unreadable; got {other:?}"),
        }
    }

    #[test]
    fn unreadable_dotenv_names_the_file() {
        assert_unreadable(
            "open /fast/docker/data/jellyfin/.env: permission denied",
            "/fast/docker/data/jellyfin/.env",
        );
    }

    #[test]
    fn unreadable_env_file_entry_names_the_file() {
        assert_unreadable(
            "failed to read /srv/app/secrets/app.env: open /srv/app/secrets/app.env: permission denied",
            "/srv/app/secrets/app.env",
        );
    }

    #[test]
    fn unreadable_compose_file_names_the_file() {
        assert_unreadable(
            "open /opt/myapp/docker-compose.yml: permission denied",
            "/opt/myapp/docker-compose.yml",
        );
    }

    #[test]
    fn unreadable_row_found_among_other_stderr_rows() {
        assert_unreadable(
            "time=\"2026-01-01\" level=warning msg=\"version is obsolete\"\n\
             open /srv/app/.env: permission denied",
            "/srv/app/.env",
        );
    }

    #[test]
    fn crlf_rows_split_by_str_lines() {
        assert_unreadable(
            "warning: something\r\nopen /srv/app/.env: permission denied\r\ntrailing row",
            "/srv/app/.env",
        );
    }

    #[test]
    fn whitespace_before_the_separator_belongs_to_the_path() {
        // Not trimmed: the space is part of the path compose reported.
        assert_unreadable("open /srv/app/.env : permission denied", "/srv/app/.env ");
    }

    #[test]
    fn trailing_whitespace_after_the_row_is_not_this_shape() {
        // Rows are not trimmed, so bytes after `permission denied` mean the row
        // is not the recognised shape; the failure stays a plain `ssh` error.
        let err = classify_ps_failure(
            remote_exit("open /srv/app/.env: permission denied \t"),
            "deploy",
        );
        assert!(matches!(err, HlError::Ssh(_)), "got {err:?}");
    }

    #[test]
    fn socket_permission_denied_is_not_unreadable() {
        let stderr = "permission denied while trying to connect to the Docker daemon socket at \
                      unix:///var/run/docker.sock: Get \"http://%2Fvar%2Frun%2Fdocker.sock/v1.47/containers/json\": \
                      dial unix /var/run/docker.sock: connect: permission denied";
        let err = classify_ps_failure(remote_exit(stderr), "deploy");
        match err {
            HlError::Ssh(SshError::RemoteExit { stderr: kept, .. }) => assert_eq!(kept, stderr),
            other => panic!("expected unchanged HlError::Ssh; got {other:?}"),
        }
    }

    #[test]
    fn unrelated_compose_error_is_unchanged() {
        let stderr = "no configuration file provided: not found";
        let err = classify_ps_failure(remote_exit(stderr), "deploy");
        match err {
            HlError::Ssh(SshError::RemoteExit {
                stderr: kept, code, ..
            }) => {
                assert_eq!(kept, stderr);
                assert_eq!(code, 1);
            }
            other => panic!("expected unchanged HlError::Ssh; got {other:?}"),
        }
    }

    #[test]
    fn non_exit_failures_are_unchanged() {
        let err = classify_ps_failure(
            SshError::Signaled {
                node: "charlie.lan".into(),
            },
            "deploy",
        );
        assert!(
            matches!(err, HlError::Ssh(SshError::Signaled { .. })),
            "got {err:?}"
        );
    }

    #[test]
    fn connection_failure_classifies_as_unreachable() {
        let err = classify_ps_failure(SshError::connection("charlie.lan", "refused"), "deploy");
        match err {
            HlError::Unreachable { node, message } => {
                assert_eq!(node, "charlie.lan");
                assert!(message.contains("refused"), "got {message:?}");
            }
            other => panic!("expected HlError::Unreachable; got {other:?}"),
        }
    }

    #[test]
    fn timeout_classifies_as_unreachable() {
        let err = classify_ps_failure(
            SshError::Timeout {
                node: "charlie.lan".into(),
            },
            "deploy",
        );
        assert!(
            matches!(&err, HlError::Unreachable { node, .. } if node == "charlie.lan"),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn ps_connection_failure_is_unreachable() {
        let mock = MockSshRunner::new(vec![Err(SshError::connection("charlie.lan", "refused"))]);
        let err = check_project(&mock, &target(), false).await.unwrap_err();
        assert!(
            matches!(&err, HlError::Unreachable { node, .. } if node == "charlie.lan"),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn ps_timeout_is_unreachable() {
        let mock = MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "charlie.lan".into(),
        })]);
        let err = check_project(&mock, &target(), false).await.unwrap_err();
        assert!(
            matches!(&err, HlError::Unreachable { node, .. } if node == "charlie.lan"),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn ssh_exec_classifies_connection_and_timeout_as_unreachable() {
        let mock = MockSshRunner::new(vec![
            Err(SshError::connection("charlie.lan", "refused")),
            Err(SshError::Timeout {
                node: "charlie.lan".into(),
            }),
        ]);
        let cmd = cmd_inspect_id("nginx:latest").unwrap();
        for _ in 0..2 {
            let err = ssh_exec(&mock, "charlie.lan", "deploy", &cmd)
                .await
                .unwrap_err();
            assert!(matches!(err, HlError::Unreachable { .. }), "got {err:?}");
        }
    }

    #[tokio::test]
    async fn ps_unreadable_env_surfaces_as_unreadable() {
        let mock = MockSshRunner::new(vec![Err(remote_exit(
            "open /opt/myapp/.env: permission denied",
        ))]);

        let err = check_project(&mock, &target(), false)
            .await
            .expect_err("an unreadable .env must fail the check");
        let text = err.to_string();
        assert!(text.starts_with("unreadable: "), "{text}");
        assert!(text.contains("'deploy'"), "user missing: {text}");
        assert!(text.contains("/opt/myapp/.env"), "path missing: {text}");
        assert!(
            text.contains("exit 1"),
            "cause must be kept in the text: {text}"
        );
        assert!(
            std::error::Error::source(&err).is_some(),
            "the SshError must be kept as #[source]"
        );
    }

    #[tokio::test]
    async fn per_container_inspect_failure_skips_container() {
        // ps succeeds, but docker inspect .Image fails → container is skipped,
        // function returns Ok(empty Vec) rather than Err.
        let ps_json =
            r#"[{"Name":"myapp-web-1","Service":"web","State":"running","Image":"nginx:latest"}]"#;
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Err(SshError::RemoteExit {
                node: "charlie.lan".into(),
                code: 1,
                stderr: "no such container".into(),
            }),
        ]);

        let result = check_project(&mock, &target(), false).await.unwrap();
        assert!(
            result.is_empty(),
            "failed per-container inspect should skip the container, got: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // check_targets: concurrent dispatch
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn check_targets_returns_per_target_results() {
        // Two targets, each with one healthy container.
        let ps_json =
            r#"[{"Name":"web-1","Service":"web","State":"running","Image":"nginx:latest"}]"#;
        let digest = "sha256:same";

        let t1 = ComposeTarget::new("node1", "app", "n1.lan", "deploy", "/opt/app/compose.yml");
        let t2 = ComposeTarget::new("node2", "app", "n2.lan", "deploy", "/opt/app/compose.yml");

        let mock = MockSshRunner::new(vec![
            // target 1
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(digest)),
            Ok(SshOutput::ok(digest)),
            // target 2
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(digest)),
            Ok(SshOutput::ok(digest)),
        ]);

        let runner: Arc<dyn SshRunner> = Arc::new(mock);
        let results = check_targets(runner, vec![t1, t2], false).await;
        assert_eq!(results.len(), 2);
        for res in &results {
            assert!(res.is_ok(), "each target should succeed: {res:?}");
            assert_eq!(res.as_ref().unwrap().len(), 1);
        }
    }

    // -----------------------------------------------------------------------
    // TG-5: check_targets mixed success + SSH error — per-target isolation
    // -----------------------------------------------------------------------
    /// One target succeeds, another fails with an SSH transport error.
    /// The per-target results must be independent: the failure of target 2 must
    /// not corrupt or abort target 1's result, and both slots must be populated.
    #[tokio::test]
    async fn check_targets_mixed_success_and_ssh_error() {
        let ps_json =
            r#"[{"Name":"web-1","Service":"web","State":"running","Image":"nginx:latest"}]"#;
        let digest = "sha256:ok";

        let t1 = ComposeTarget::new("node1", "app", "n1.lan", "deploy", "/opt/app/compose.yml");
        let t2 = ComposeTarget::new(
            "node2",
            "broken",
            "n2.lan",
            "deploy",
            "/opt/broken/compose.yml",
        );

        // target 1: normal 3-call sequence (ps + 2× inspect) → success
        // target 2: ps call fails with SSH error → Err result
        //
        // MockSshRunner serves calls in FIFO order across all concurrent futures.
        // Because check_targets drives both futures concurrently via join_all,
        // we must supply enough responses for whichever interleaving occurs.
        // To keep the mock deterministic we give target 1 its 3 responses first,
        // then target 2's error.  In practice the join_all schedules them
        // cooperatively on the single-threaded test runtime, so target 1's calls
        // are issued first (it appears first in the Vec).
        let mock = MockSshRunner::new(vec![
            // target 1 — success
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(digest)),
            Ok(SshOutput::ok(digest)),
            // target 2 — SSH error on ps
            Err(SshError::RemoteExit {
                node: "n2.lan".into(),
                code: 255,
                stderr: "Connection refused".into(),
            }),
        ]);

        let runner: Arc<dyn SshRunner> = Arc::new(mock);
        let results = check_targets(runner, vec![t1, t2], false).await;

        assert_eq!(results.len(), 2, "must have one result per target");

        // Target 1 must have succeeded with one ContainerCheck.
        let r1 = &results[0];
        assert!(
            r1.is_ok(),
            "target 1 (success) must not be an error; got: {:?}",
            r1
        );
        assert_eq!(
            r1.as_ref().unwrap().len(),
            1,
            "target 1 must have one container check"
        );

        // Target 2 must have returned an error (SSH failure on ps).
        let r2 = &results[1];
        assert!(
            r2.is_err(),
            "target 2 (ssh error) must return Err; got: {:?}",
            r2
        );
        // The error from target 2 must be an SSH error, not a compose error.
        match r2.as_ref().unwrap_err() {
            HlError::Ssh(_) => {}
            other => panic!("expected HlError::Ssh for target 2, got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // CM-6: fetch_registry_digests_for — all digests collected for N images
    // -----------------------------------------------------------------------
    /// With multiple unique images, `fetch_registry_digests_for` (now concurrent)
    /// must still collect all results correctly.  This test asserts correctness
    /// of the result map with two images; the concurrency is structural (all
    /// futures driven by `join_all` in a single task) and is verified by
    /// asserting that BOTH results appear in the output regardless of scheduling
    /// order.  The MockSshRunner is sequential so timing concurrency is not
    /// observable, but the result-correctness invariant covers the CM-6 change.
    #[tokio::test]
    async fn fetch_registry_digests_concurrent_collects_all_images() {
        let ps_json = r#"[
            {"Name":"svc1-1","Service":"svc1","State":"running","Image":"nginx:latest"},
            {"Name":"svc2-1","Service":"svc2","State":"running","Image":"redis:7"}
        ]"#;
        let local_digest_nginx = "sha256:nginxlocal";
        let local_digest_redis = "sha256:redislocal";
        let reg_digest_nginx = "sha256:nginxreg111";
        let reg_digest_redis = "sha256:redisreg222";

        let manifest_nginx =
            format!(r#"{{"SchemaV2Manifest":{{"config":{{"digest":"{reg_digest_nginx}"}}}}}}"#);
        let manifest_redis =
            format!(r#"{{"SchemaV2Manifest":{{"config":{{"digest":"{reg_digest_redis}"}}}}}}"#);

        // Call order:
        //   1. docker compose ps
        //   2. inspect .Image for svc1 container
        //   3. inspect .Id  for nginx:latest
        //   4. inspect .Image for svc2 container
        //   5. inspect .Id  for redis:7
        //   6. manifest inspect nginx:latest
        //   7. manifest inspect redis:7
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(local_digest_nginx)), // svc1 container digest
            Ok(SshOutput::ok(local_digest_nginx)), // nginx local image id
            Ok(SshOutput::ok(local_digest_redis)), // svc2 container digest
            Ok(SshOutput::ok(local_digest_redis)), // redis local image id
            Ok(SshOutput::ok(&manifest_nginx)),    // registry: nginx
            Ok(SshOutput::ok(&manifest_redis)),    // registry: redis
        ]);

        let result = check_project(&mock, &target(), true).await.unwrap();
        assert_eq!(result.len(), 2, "expected one check per service");

        let nginx_check = result.iter().find(|c| c.service == "svc1").unwrap();
        let redis_check = result.iter().find(|c| c.service == "svc2").unwrap();

        // Both registry digests must be populated.
        assert_eq!(
            nginx_check.registry_digest.as_deref(),
            Some(reg_digest_nginx),
            "nginx registry_digest mismatch"
        );
        assert_eq!(
            redis_check.registry_digest.as_deref(),
            Some(reg_digest_redis),
            "redis registry_digest mismatch"
        );

        // Both must show update_available (local != registry).
        assert!(
            nginx_check.update_available,
            "nginx should have update_available=true"
        );
        assert!(
            redis_check.update_available,
            "redis should have update_available=true"
        );
    }

    // -----------------------------------------------------------------------
    // TG-8 feasibility note: diamond discover→build→run integration test
    // -----------------------------------------------------------------------
    // A full end-to-end test combining `discover_projects_on_node` +
    // `ProjectGraph::build` + `Scheduler::run` on a diamond topology (projects
    // A and B both depend on C which owns a shared network) requires either:
    //
    //   (a) A real remote VM with Docker installed (the discovery SSH commands
    //       parse actual docker-compose.yml files), or
    //   (b) An extended MockSshRunner that emits realistic `docker compose ps`
    //       and `find` stdout for a fake filesystem layout.
    //
    // The existing MockSshRunner (sequential response queue) can model the
    // scheduler's SSH calls (compose ps, inspect, manifest) but cannot model
    // the `find` + `test -d` + `cat docker-compose.yml` sequence that
    // `discover_projects_on_node` issues, because those responses depend on
    // a filesystem that does not exist in tests.
    //
    // Decision: do NOT fake it.  This integration scenario is recorded here
    // as a comment and left for the integration test harness (which provisions
    // a real or containerised Docker host).  The unit coverage of each module
    // independently is comprehensive.

    // -----------------------------------------------------------------------
    // check_registry=true with a registry_digest matching local → no update
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn registry_no_update_when_digests_match() {
        let ps_json =
            r#"[{"Name":"myapp-web-1","Service":"web","State":"running","Image":"nginx:latest"}]"#;
        let local_digest = "sha256:current000000";
        let manifest_json =
            format!(r#"{{"SchemaV2Manifest":{{"config":{{"digest":"{local_digest}"}}}}}}"#);

        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(local_digest)),
            Ok(SshOutput::ok(local_digest)),
            Ok(SshOutput::ok(&manifest_json)),
        ]);

        let result = check_project(&mock, &target(), true).await.unwrap();
        assert_eq!(result.len(), 1);
        let check = &result[0];
        assert!(!check.is_stale);
        assert!(!check.update_available);
        assert_eq!(check.registry_digest.as_deref(), Some(local_digest));
    }

    // -----------------------------------------------------------------------
    // FIX 1: empty registry digest → NOT update_available
    // -----------------------------------------------------------------------

    #[test]
    fn no_update_when_registry_digest_empty() {
        // An empty registry digest means "lookup failed / unknown", not "newer".
        // compute_update_available must return false in that case.
        assert!(
            !compute_update_available("sha256:localdigest", ""),
            "empty registry digest must not be treated as an update"
        );
    }

    #[test]
    fn update_available_requires_both_digests_non_empty() {
        // Sanity: both non-empty and differing → true; empty registry → false.
        assert!(compute_update_available("sha256:old", "sha256:new"));
        assert!(!compute_update_available("sha256:old", ""));
        assert!(!compute_update_available("", "sha256:new"));
        assert!(!compute_update_available("", ""));
    }

    #[tokio::test]
    async fn empty_registry_digest_does_not_trigger_update() {
        // Simulate a registry manifest that parses to None (unknown digest).
        // The check_project registry phase should leave update_available=false.
        let ps_json =
            r#"[{"Name":"myapp-web-1","Service":"web","State":"running","Image":"nginx:latest"}]"#;
        let local_digest = "sha256:localdigest";
        // Return an empty manifest body (not a valid manifest) — get_registry_config_digest
        // will fail to parse and return Ok(None), which maps to update_available=false.
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(local_digest)), // inspect .Image
            Ok(SshOutput::ok(local_digest)), // inspect .Id
            Err(hlctrl_core::error::SshError::RemoteExit {
                node: "charlie.lan".into(),
                code: 1,
                stderr: "manifest unknown".into(),
            }), // manifest inspect fails → registry error → update_available stays false
        ]);

        let result = check_project(&mock, &target(), true).await.unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            !result[0].update_available,
            "registry failure must not set update_available=true"
        );
        assert!(result[0].registry_digest.is_none());
    }

    // -----------------------------------------------------------------------
    // FIX 2: stopped/exited containers are skipped
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn exited_containers_are_skipped() {
        // One running container and one exited container in the ps output.
        // Only the running one should be inspected and produce a ContainerCheck.
        let ps_json = r#"[
            {"Name":"myapp-web-1","Service":"web","State":"running","Image":"nginx:latest"},
            {"Name":"myapp-db-1","Service":"db","State":"exited","Image":"postgres:15"}
        ]"#;
        let digest = "sha256:webdigest";

        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)), // ps
            Ok(SshOutput::ok(digest)),  // inspect web container .Image
            Ok(SshOutput::ok(digest)),  // inspect web image .Id
                                        // No further calls expected — db container is skipped.
        ]);

        let result = check_project(&mock, &target(), false).await.unwrap();
        assert_eq!(
            result.len(),
            1,
            "only the running container should produce a ContainerCheck"
        );
        assert_eq!(result[0].service, "web");
    }

    #[tokio::test]
    async fn created_and_dead_containers_are_skipped() {
        // "created" and "dead" states must also be excluded.
        let ps_json = r#"[
            {"Name":"c-created","Service":"init","State":"created","Image":"busybox:latest"},
            {"Name":"c-dead","Service":"defunct","State":"dead","Image":"busybox:latest"},
            {"Name":"c-running","Service":"app","State":"running","Image":"busybox:latest"}
        ]"#;
        let digest = "sha256:busybox";

        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(digest)), // running container .Image
            Ok(SshOutput::ok(digest)), // running image .Id
        ]);

        let result = check_project(&mock, &target(), false).await.unwrap();
        assert_eq!(result.len(), 1, "only the running container should appear");
        assert_eq!(result[0].service, "app");
    }

    // -----------------------------------------------------------------------
    // FIX 3: ARM variant matching (linux/arm/v7)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn arm_v7_platform_matches_correct_manifest_entry() {
        // Verify that a linux/arm/v7 platform string selects the entry with
        // os=linux, architecture=arm, variant=v7 — and not the v6 entry.
        let ps_json =
            r#"[{"Name":"armapp-1","Service":"app","State":"running","Image":"myimage:latest"}]"#;
        let local_digest = "sha256:armlocal";
        let registry_arm_v7_digest = "sha256:armv7registry";

        // Multi-arch manifest list: two ARM entries, v6 and v7.
        // Only the v7 entry should be selected.
        let manifest_json = format!(
            r#"[
                {{
                    "Descriptor": {{
                        "digest": "sha256:armv6manifest",
                        "platform": {{"os": "linux", "architecture": "arm", "variant": "v6"}}
                    }},
                    "SchemaV2Manifest": {{
                        "config": {{"digest": "sha256:armv6config"}}
                    }}
                }},
                {{
                    "Descriptor": {{
                        "digest": "sha256:armv7manifest",
                        "platform": {{"os": "linux", "architecture": "arm", "variant": "v7"}}
                    }},
                    "SchemaV2Manifest": {{
                        "config": {{"digest": "{registry_arm_v7_digest}"}}
                    }}
                }}
            ]"#
        );

        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),        // ps
            Ok(SshOutput::ok(local_digest)),   // inspect .Image
            Ok(SshOutput::ok(local_digest)),   // inspect .Id
            Ok(SshOutput::ok(&manifest_json)), // manifest inspect (multi-arch)
            Ok(SshOutput::ok("linux/arm/v7")), // inspect platform
        ]);

        let result = check_project(&mock, &target(), true).await.unwrap();
        assert_eq!(result.len(), 1);
        let check = &result[0];
        assert_eq!(
            check.registry_digest.as_deref(),
            Some(registry_arm_v7_digest),
            "should select the arm/v7 manifest entry, not arm/v6"
        );
        assert!(
            check.update_available,
            "local digest differs from arm/v7 registry digest → update_available"
        );
    }

    #[tokio::test]
    async fn arm_v7_does_not_match_v6_entry() {
        // When the only manifest entry is arm/v6, a linux/arm/v7 host must NOT
        // pick it up — update_available should remain false (no matching entry).
        let ps_json =
            r#"[{"Name":"armapp-1","Service":"app","State":"running","Image":"myimage:latest"}]"#;
        let local_digest = "sha256:armlocal";

        // Only a v6 entry in the manifest.
        let manifest_json = r#"[
            {
                "Descriptor": {
                    "digest": "sha256:armv6manifest",
                    "platform": {"os": "linux", "architecture": "arm", "variant": "v6"}
                },
                "SchemaV2Manifest": {
                    "config": {"digest": "sha256:armv6config"}
                }
            }
        ]"#;

        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok(ps_json)),
            Ok(SshOutput::ok(local_digest)),
            Ok(SshOutput::ok(local_digest)),
            Ok(SshOutput::ok(manifest_json)),  // manifest inspect
            Ok(SshOutput::ok("linux/arm/v7")), // local platform is v7
        ]);

        let result = check_project(&mock, &target(), true).await.unwrap();
        assert_eq!(result.len(), 1);
        let check = &result[0];
        assert!(
            check.registry_digest.is_none(),
            "no v7 entry in manifest → registry_digest should be None"
        );
        assert!(
            !check.update_available,
            "no matching manifest entry → update_available must be false"
        );
    }
}
