//! Image-staleness detection for remote compose nodes.
//!
//! Asks the node's helper (§11.9–§11.10 of
//! `docs/node-privileged-helper.md`) whether any running container
//! is using an outdated image.
//!
//! # Per-project sequence
//!
//! 1. `compose.ps` → the project's containers (name, service, state, image).
//! 2. `docker.container_inspect` per running container → the image id the
//!    container was **started from**.
//! 3. `docker.image_inspect` per running container's image reference → the
//!    **current** local image id, its `RepoDigests`, and its
//!    os/architecture/variant.
//!
//! If `check_registry=true`, each unique image reference that is not pinned
//! to a digest is looked up in its registry from the controller
//! ([`crate::registry`], which holds the comparison rules for both of
//! docker's image stores).
//!
//! # Missing / failed containers
//!
//! * No containers → empty [`ProjectCheck`], no error.
//! * A per-container inspect failure → a [`ContainerCheckError`] in
//!   [`ProjectCheck::errors`], keeping the helper's error as its source; the
//!   project's other containers are still checked (a partial result, never a
//!   silently short one).
//! * The node unreachable → `HlError::Unreachable`, at `compose.ps` or at any
//!   later per-container call (a node lost mid-check is the project's error,
//!   not one entry per container); `compose.ps` refused by
//!   the helper → its error, unchanged.
//! * A project name outside the helper's grammar → `HlError::InvalidInput`,
//!   before any call.

use std::collections::HashMap;
use std::sync::Arc;

use futures::future::join_all;
use serde::Serialize;

use hlctrl_core::error::{HlError, Result, error_chain};
use hlctrl_core::ssh::SshRunner;
use hlctrl_priv::proto::docker_ops::{
    ComposePs, ContainerParams, ContainerRef, DockerContainerInspect, DockerImageInspect,
    ImageInspectParams, ImageRef, PsParams,
};
use hlctrl_priv::proto::types::ProjectName;

use crate::model::ComposeTarget;
use crate::registry::{
    Comparison, LocalImage, Platform, RegistryClient, RegistryError, RegistryErrorKind,
};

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
    /// The digest the registry serves for the image's tag (present only when
    /// [`registry`](Self::registry) is [`RegistryCheck::Checked`]). On the
    /// classic image store `local_digest` is a config digest, so the two
    /// differ even for a current image; compare `update_available`, not them.
    pub registry_digest: Option<String>,
    /// `Some(true)` when the registry's tag holds a newer image for this
    /// platform and a `docker compose pull` would fetch it.
    /// `Some(false)` only when the registry answered with the local image;
    /// `None` whenever the registry was not asked or could not tell.
    pub update_available: Option<bool>,
    /// Whether, and how, the registry was asked.
    pub registry: RegistryCheck,
}

/// The registry phase's outcome for one container's image.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RegistryCheck {
    /// The registry was not asked (`check_registry` off).
    NotChecked,
    /// The image reference is pinned to a digest: nothing newer to ask about.
    Pinned,
    /// The registry answered; `registry_digest` is the digest it serves.
    Checked,
    /// The registry could not tell. `kind` says why; `message` is the error
    /// with its causes, for a human.
    CheckFailed {
        kind: RegistryErrorKind,
        message: String,
    },
}

/// The per-container step that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStep {
    /// `docker.container_inspect`: the image id the container was started from.
    ContainerInspect,
    /// `docker.image_inspect`: the current local image for its reference.
    ImageInspect,
}

impl std::fmt::Display for CheckStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CheckStep::ContainerInspect => "docker.container_inspect",
            CheckStep::ImageInspect => "docker.image_inspect",
        })
    }
}

/// A running container that could not be checked. The cause is kept whole
/// (`source`): an unreachable node stays [`HlError::Unreachable`], and a
/// helper error keeps the classification the client gave it.
#[derive(Debug, thiserror::Error)]
#[error("{key}: container {container}: {step} failed: {source}")]
pub struct ContainerCheckError {
    /// `"<node>/<project>"`, as [`ContainerCheck::key`].
    pub key: String,
    pub node: String,
    pub project: String,
    pub service: String,
    pub container: String,
    pub step: CheckStep,
    #[source]
    pub source: HlError,
}

/// One project's check: a report per running container that was checked, and
/// an error per running container that could not be.
#[derive(Debug, Default)]
pub struct ProjectCheck {
    pub checks: Vec<ContainerCheck>,
    pub errors: Vec<ContainerCheckError>,
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// Whether a failed per-container helper call is the container's own
/// failure (`Ok`, recorded in [`ProjectCheck::errors`]) or the node being lost
/// (`Err`, the typed [`HlError::Unreachable`] for the whole project): once the
/// transport is gone every remaining container would fail the same way, and a
/// caller could not tell "node down" from "container broken".
fn per_container(e: HlError) -> Result<HlError> {
    match e {
        HlError::Unreachable { .. } => Err(e),
        other => Ok(other),
    }
}

/// `true` if `container_digest != local_digest` (and neither is empty).
fn compute_is_stale(container_digest: &str, local_digest: &str) -> bool {
    !container_digest.is_empty() && !local_digest.is_empty() && container_digest != local_digest
}

/// `true` when the image ref is pinned to a specific digest (`image@sha256:…`).
fn is_digest_pinned(image: &str) -> bool {
    image.contains("@sha256:")
}

// ---------------------------------------------------------------------------
// Registry phase
// ---------------------------------------------------------------------------

/// Look up every image in `images` (`(reference, local image)`, unique, not
/// digest-pinned) concurrently: latency is the slowest lookup, not the sum.
async fn fetch_registry_digests_for(
    registry: &RegistryClient,
    images: &[(String, LocalImage)],
) -> HashMap<String, std::result::Result<Comparison, RegistryError>> {
    let futures: Vec<_> = images
        .iter()
        .map(|(image, local)| async move { (image.clone(), registry.compare(image, local).await) })
        .collect();
    join_all(futures).await.into_iter().collect()
}

// ---------------------------------------------------------------------------
// check_project
// ---------------------------------------------------------------------------

/// Check all containers in one compose project on its node.
///
/// With `check_registry`, registries are asked with the credentials of the
/// file named by [`crate::registry::AUTH_FILE_ENV`]; a file that cannot be
/// used is `Err(HlError::Config)`.
///
/// **Failures:**
/// - `compose.ps` failing → `Err`: `HlError::Unreachable` for a node that is
///   down, the helper's error otherwise.
/// - A per-container inspect failing (or a container name / image reference
///   the helper's grammar refuses) → a [`ContainerCheckError`] in
///   [`ProjectCheck::errors`]; the rest are still checked.
/// - A per-container call failing because the node was lost (connection
///   failure or timeout, `HlError::Unreachable`) → `Err` with that error for
///   the whole project, not a per-container entry.
pub async fn check_project(
    runner: &dyn SshRunner,
    target: &ComposeTarget,
    check_registry: bool,
) -> Result<ProjectCheck> {
    let registry = if check_registry {
        Some(RegistryClient::from_env().map_err(|e| HlError::Config(error_chain(&e)))?)
    } else {
        None
    };
    check_project_with(runner, target, registry.as_ref()).await
}

/// [`check_project`], asking `registry` (when given) for update availability.
pub async fn check_project_with(
    runner: &dyn SshRunner,
    target: &ComposeTarget,
    registry: Option<&RegistryClient>,
) -> Result<ProjectCheck> {
    let project = ProjectName::parse(&target.project).map_err(|e| HlError::InvalidInput {
        message: format!("project '{}': {e}", target.project),
    })?;
    let client = runner.priv_client(&target.ssh_host, &target.ssh_user);

    // --- Step 1: list containers ---
    let role = target.caller.role_for([&project]);
    let rows = client
        .call::<ComposePs>(&PsParams {
            project,
            role: role.clone(),
        })
        .await?;

    // --- Steps 2 & 3: per-container digest inspection ---
    let mut checks: Vec<ContainerCheck> = Vec::new();
    let mut errors: Vec<ContainerCheckError> = Vec::new();
    // The image ref and local image of each check, for the registry phase.
    let mut images: Vec<(String, LocalImage)> = Vec::new();

    for row in rows {
        // Skip containers that are not in the "running" state (e.g. exited,
        // created, dead, paused).  A stopped container cannot be meaningfully
        // checked for staleness — its local image may already have been
        // removed, and raising a stale/update alert for it would be spurious.
        if row.state != "running" {
            tracing::debug!(
                target = %target.key,
                container = %row.name,
                state = %row.state,
                "skipping container: not in running state"
            );
            continue;
        }
        // A target naming services is checked for those only: no inspect calls
        // for the rest of the project. No check caller names services, so for
        // them this skips nothing.
        if !target.services.is_empty() && !target.services.contains(&row.service) {
            continue;
        }
        if row.image.is_empty() {
            tracing::warn!(
                target = %target.key,
                container = %row.name,
                "skipping container: no image in compose.ps"
            );
            continue;
        }

        let failed = |step: CheckStep, source: HlError| ContainerCheckError {
            key: target.key.clone(),
            node: target.node.clone(),
            project: target.project.clone(),
            service: row.service.clone(),
            container: row.name.clone(),
            step,
            source,
        };

        // Step 2: the running container's image id (what it was started from).
        let container_image = match ContainerRef::parse(&row.name) {
            Ok(container) => {
                match client
                    .call::<DockerContainerInspect>(&ContainerParams {
                        container,
                        role: role.clone(),
                    })
                    .await
                {
                    Ok(c) => (c.image_id, c.image_ref),
                    Err(e) => {
                        errors.push(failed(CheckStep::ContainerInspect, per_container(e)?));
                        continue;
                    }
                }
            }
            Err(e) => {
                errors.push(failed(
                    CheckStep::ContainerInspect,
                    HlError::InvalidInput {
                        message: format!("container name {:?}: {e}", row.name),
                    },
                ));
                continue;
            }
        };

        // Step 3: the current local image for the container's reference. That
        // is the reference it was created from (`.Config.Image`), not
        // compose.ps's image column: once a pull moves the tag, docker reports
        // the running container's image by id there, and the id compared with
        // itself is never stale.
        let (container_digest, image_ref) = container_image;
        let image_ref = if image_ref.is_empty() {
            row.image.clone()
        } else {
            image_ref
        };
        let local = match ImageRef::parse(&image_ref) {
            Ok(image) => {
                match client
                    .call::<DockerImageInspect>(&ImageInspectParams { image })
                    .await
                {
                    Ok(i) => i,
                    Err(e) => {
                        errors.push(failed(CheckStep::ImageInspect, per_container(e)?));
                        continue;
                    }
                }
            }
            Err(e) => {
                errors.push(failed(
                    CheckStep::ImageInspect,
                    HlError::InvalidInput {
                        message: format!("image reference {image_ref:?}: {e}"),
                    },
                ));
                continue;
            }
        };

        let is_stale = compute_is_stale(&container_digest, &local.id);
        checks.push(ContainerCheck {
            key: target.key.clone(),
            node: target.node.clone(),
            project: target.project.clone(),
            service: row.service,
            container_name: row.name,
            container_digest,
            local_digest: local.id.clone(),
            is_stale,
            registry_digest: None,
            update_available: None,
            registry: RegistryCheck::NotChecked,
        });
        images.push((
            image_ref,
            LocalImage {
                id: local.id,
                repo_digests: local.repo_digests,
                platform: Platform {
                    os: local.os,
                    arch: local.arch,
                    variant: local.variant.filter(|v| !v.is_empty()),
                },
            },
        ));
    }

    // --- Step 4 (optional): registry phase ---
    if let Some(registry) = registry {
        ask_registry(registry, &mut checks, &images).await;
    }

    Ok(ProjectCheck { checks, errors })
}

/// Ask the registry whether each check's image (the reference and the local
/// image beside it in `images`) has an update.
pub(crate) async fn ask_registry(
    registry: &RegistryClient,
    checks: &mut [ContainerCheck],
    images: &[(String, LocalImage)],
) {
    // Unique image refs, digest-pinned ones skipped.
    let unique: Vec<(String, LocalImage)> = {
        let mut seen = std::collections::HashSet::new();
        images
            .iter()
            .filter(|(img, _)| !is_digest_pinned(img))
            .filter(|(img, _)| seen.insert(img.clone()))
            .cloned()
            .collect()
    };

    let registry_results = fetch_registry_digests_for(registry, &unique).await;

    for (check, (image_ref, _)) in checks.iter_mut().zip(images.iter()) {
        match registry_results.get(image_ref) {
            Some(Ok(answer)) => {
                // An empty id says nothing about the local image.
                check.update_available =
                    (!check.local_digest.is_empty()).then_some(answer.update_available);
                check.registry_digest = Some(answer.digest.clone());
                check.registry = RegistryCheck::Checked;
            }
            Some(Err(e)) => {
                // The registry could not tell: never "up to date".
                check.registry = RegistryCheck::CheckFailed {
                    kind: e.kind(),
                    message: error_chain(e),
                };
            }
            // Not asked: only a digest-pinned reference is skipped.
            None => check.registry = RegistryCheck::Pinned,
        }
    }
}

// ---------------------------------------------------------------------------
// check_targets
// ---------------------------------------------------------------------------

/// Maximum number of targets checked concurrently in [`check_targets`].
///
/// Each in-flight target issues 1 + 2×N helper calls (ps, inspect × N), plus
/// registry lookups. Eight concurrent target checks is a sensible upper bound
/// for read-only staleness polling.
const MAX_CONCURRENT_CHECKS: usize = 8;

/// Check all `targets` concurrently, bounded by [`MAX_CONCURRENT_CHECKS`].
///
/// Returns one `Result<ProjectCheck>` per target, in input order.
/// Per-target errors are preserved (not flattened) so the caller can decide
/// whether a single node failure should abort the whole run.  With
/// `check_registry` and an auth file that cannot be used, every target is
/// `Err(HlError::Config)` and nothing is asked.
///
/// No lock is taken — this function is read-only.
pub async fn check_targets(
    runner: Arc<dyn SshRunner>,
    targets: Vec<ComposeTarget>,
    check_registry: bool,
) -> Vec<Result<ProjectCheck>> {
    let registry = if check_registry {
        match RegistryClient::from_env() {
            Ok(r) => Some(Arc::new(r)),
            Err(e) => {
                return targets
                    .iter()
                    .map(|_| Err(HlError::Config(error_chain(&e))))
                    .collect();
            }
        }
    } else {
        None
    };
    check_targets_with(runner, targets, registry).await
}

/// [`check_targets`] with the registry client given.
pub async fn check_targets_with(
    runner: Arc<dyn SshRunner>,
    targets: Vec<ComposeTarget>,
    registry: Option<Arc<RegistryClient>>,
) -> Vec<Result<ProjectCheck>> {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CHECKS));

    let futures: Vec<_> = targets
        .into_iter()
        .map(|target| {
            let runner = Arc::clone(&runner);
            let sem = Arc::clone(&semaphore);
            let registry = registry.clone();
            async move {
                // The permit is released when `_permit` drops (i.e. when
                // check_project_with returns), so the slot is freed promptly.
                let _permit = sem
                    .acquire_owned()
                    .await
                    .expect("check_targets semaphore unexpectedly closed");
                check_project_with(runner.as_ref(), &target, registry.as_deref()).await
            }
        })
        .collect();

    join_all(futures).await
}

/// The errors of one target's check, as the entries of a report's `errors`
/// array (shared by `homelab_check` and `hlctrl compose check`, so both name
/// the same fields).
///
/// Every entry is `{"node", "project", "key", "error"}`, `error` being the
/// cause's [`hlctrl_core::error::envelope`] (its `error` code, `message` and
/// `data`). A running container that could not be checked adds `"service"`,
/// `"container"` and `"step"` (the [`CheckStep`], snake_case). A target that
/// failed as a whole is one entry named after `target`, since the cause alone
/// (`Err`) says nothing of which project it concerned. An `Ok` result with no
/// errors yields none.
pub fn check_errors(
    target: &ComposeTarget,
    result: &Result<ProjectCheck>,
) -> Vec<serde_json::Value> {
    use serde_json::json;
    match result {
        Ok(project) => project.errors.iter().map(container_error).collect(),
        Err(e) => vec![json!({
            "node": target.node,
            "project": target.project,
            "key": target.key,
            "error": hlctrl_core::error::envelope(e),
        })],
    }
}

/// One container's entry of [`check_errors`].
pub fn container_error(e: &ContainerCheckError) -> serde_json::Value {
    serde_json::json!({
        "node": e.node,
        "project": e.project,
        "key": e.key,
        "service": e.service,
        "container": e.container,
        "step": e.step,
        "error": hlctrl_core::error::envelope(&e.source),
    })
}

/// The `(checks, errors)` arrays of a check report, one result per target in
/// `targets`' order (`check_targets`'s contract). Shared by `homelab_check`
/// and `hlctrl compose check`; `errors` is built by [`check_errors`].
pub fn check_report_parts(
    targets: &[ComposeTarget],
    results: &[Result<ProjectCheck>],
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let mut checks = Vec::new();
    let mut errors = Vec::new();
    for (target, r) in targets.iter().zip(results) {
        if let Ok(project) = r {
            // `registry.state` tells "nothing newer" (checked,
            // `update_available: false`) from "never asked" and
            // "could not tell" (`update_available: null`).
            checks.extend(
                project
                    .checks
                    .iter()
                    .map(|c| serde_json::to_value(c).unwrap_or_else(|_| serde_json::json!({}))),
            );
        }
        errors.extend(check_errors(target, r));
    }
    (checks, errors)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use hlctrl_core::priv_client::testing::FakeHelper;
    use hlctrl_core::test_nodes::Nodes;
    use hlctrl_priv::proto::docker_ops::{ComposePsRow, ContainerInspect, ImageInspect};
    use hlctrl_priv::proto::error::{ErrorKind, HelperError};
    use hlctrl_priv::proto::method::Method;

    // -----------------------------------------------------------------------
    // compute_is_stale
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

    // -----------------------------------------------------------------------
    // A node helper answering compose.ps and the two inspects
    // -----------------------------------------------------------------------

    fn target() -> ComposeTarget {
        ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "deploy",
            "/opt/myapp/docker-compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        )
    }

    fn ps_row(name: &str, service: &str, state: &str, image: &str) -> ComposePsRow {
        ComposePsRow {
            name: name.into(),
            service: service.into(),
            state: state.into(),
            image: image.into(),
        }
    }

    /// A helper whose project `myapp` has `rows`; each container runs the
    /// image id `containers[name]`, each image reference is the local image
    /// `images[ref]` on linux/amd64. A name or reference missing from its
    /// map fails its inspect (`not_found`).
    fn helper(
        rows: Vec<ComposePsRow>,
        containers: &[(&str, &str)],
        images: &[(&str, &str)],
    ) -> FakeHelper {
        let containers: HashMap<String, String> = containers
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let images: HashMap<String, String> = images
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let h = FakeHelper::new();
        h.on::<ComposePs, _>(move |p| {
            Ok(if p.project.as_str() == "myapp" {
                rows.clone()
            } else {
                vec![]
            })
        });
        h.on::<DockerContainerInspect, _>(move |p| {
            let name = p.container.as_str().to_string();
            let image_id = containers
                .get(&name)
                .cloned()
                .ok_or_else(|| HelperError::new(ErrorKind::NotFound, "no such container"))?;
            Ok(ContainerInspect {
                id: "0".repeat(64),
                name,
                image_id,
                image_ref: String::new(),
                state: "running".into(),
                pid: 1,
                privileged: false,
                unjudged_mounts: vec![],
                labels: Default::default(),
            })
        });
        h.on::<DockerImageInspect, _>(move |p| {
            let id = images
                .get(p.image.as_str())
                .cloned()
                .ok_or_else(|| HelperError::new(ErrorKind::NotFound, "no such image"))?;
            Ok(ImageInspect {
                id,
                repo_digests: vec![],
                os: "linux".into(),
                arch: "amd64".into(),
                variant: None,
                healthcheck: None,
            })
        });
        h
    }

    // -----------------------------------------------------------------------
    // Scenario 1: current container (is_stale=false)
    // -----------------------------------------------------------------------

    /// A target naming services is checked for those only: the other
    /// containers are never inspected.
    #[tokio::test]
    async fn named_services_are_the_only_ones_inspected() {
        let h = helper(
            vec![
                ps_row("myapp-web-1", "web", "running", "img:web"),
                ps_row("myapp-db-1", "db", "running", "img:db"),
            ],
            &[("myapp-web-1", "sha256:old"), ("myapp-db-1", "sha256:old")],
            &[("img:web", "sha256:new"), ("img:db", "sha256:new")],
        );
        let t = target().with_services(vec!["web".into()]);
        let result = check_project(&h, &t, false).await.unwrap();

        assert_eq!(result.checks.len(), 1);
        assert_eq!(result.checks[0].service, "web");
        assert!(result.checks[0].is_stale);
        assert_eq!(h.calls_of(Method::DockerContainerInspect).len(), 1);
        assert_eq!(h.calls_of(Method::DockerImageInspect).len(), 1);
    }

    /// After a pull moves the tag, compose.ps reports the running container's
    /// image by id (`sha256:old`). The check follows the reference the
    /// container was created from, so the moved tag is seen as stale.
    #[tokio::test]
    async fn a_moved_tag_is_stale_though_compose_ps_shows_the_image_id() {
        let h = FakeHelper::new();
        h.on::<ComposePs, _>(|_| Ok(vec![ps_row("myapp-web-1", "web", "running", "sha256:old")]));
        h.on::<DockerContainerInspect, _>(|p| {
            Ok(ContainerInspect {
                id: "0".repeat(64),
                name: p.container.as_str().to_string(),
                image_id: "sha256:old".into(),
                image_ref: "nginx:latest".into(),
                state: "running".into(),
                pid: 1,
                privileged: false,
                unjudged_mounts: vec![],
                labels: Default::default(),
            })
        });
        h.on::<DockerImageInspect, _>(|p| {
            // Only the original reference resolves: asking for the image id
            // would answer the container's own image and hide the update.
            let id = match p.image.as_str() {
                "nginx:latest" => "sha256:new",
                "sha256:old" => "sha256:old",
                _ => return Err(HelperError::new(ErrorKind::NotFound, "no such image")),
            };
            Ok(ImageInspect {
                id: id.into(),
                repo_digests: vec![],
                os: "linux".into(),
                arch: "amd64".into(),
                variant: None,
                healthcheck: None,
            })
        });

        let result = check_project(&h, &target(), false).await.unwrap();
        assert_eq!(result.checks.len(), 1);
        assert!(result.checks[0].is_stale);
        assert_eq!(result.checks[0].local_digest, "sha256:new");
    }

    #[tokio::test]
    async fn current_container_not_stale() {
        let digest = "sha256:abc123def456";
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", "nginx:latest")],
            &[("myapp-web-1", digest)],
            &[("nginx:latest", digest)],
        );

        let result = check_project(&h, &target(), false).await.unwrap().checks;
        assert_eq!(result.len(), 1);
        let check = &result[0];
        assert_eq!(check.key, "box4/myapp");
        assert_eq!(check.service, "web");
        assert_eq!(check.container_name, "myapp-web-1");
        assert_eq!(check.container_digest, digest);
        assert_eq!(check.local_digest, digest);
        assert!(!check.is_stale);
        assert_eq!(check.update_available, None);
        assert!(check.registry_digest.is_none());
        assert_eq!(check.registry, RegistryCheck::NotChecked);
    }

    // -----------------------------------------------------------------------
    // Scenario 2: stale container (is_stale=true)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn stale_container_detected() {
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", "nginx:latest")],
            &[("myapp-web-1", "sha256:old000000000")],
            &[("nginx:latest", "sha256:new111111111")],
        );
        let result = check_project(&h, &target(), false).await.unwrap().checks;
        assert_eq!(result.len(), 1);
        let check = &result[0];
        assert!(check.is_stale, "expected is_stale=true");
        assert_eq!(check.container_digest, "sha256:old000000000");
        assert_eq!(check.local_digest, "sha256:new111111111");
    }

    /// Each call names what the helper resolves: the project, the container,
    /// the image reference — and nothing else is asked of the node.
    #[tokio::test]
    async fn requests_are_correctly_shaped() {
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", "ghcr.io/a/web:1.2")],
            &[("myapp-web-1", "sha256:a")],
            &[("ghcr.io/a/web:1.2", "sha256:a")],
        );
        check_project(&h, &target(), false).await.unwrap();
        assert_eq!(
            h.methods(),
            [
                Method::ComposePs,
                Method::DockerContainerInspect,
                Method::DockerImageInspect
            ]
        );
        let calls = h.calls();
        assert_eq!(calls[0].host, "box4.lan");
        assert_eq!(
            calls[0].params,
            serde_json::json!({"role": "admin", "project": "myapp"})
        );
        assert_eq!(
            calls[1].params,
            serde_json::json!({"role": "admin", "container": "myapp-web-1"})
        );
        assert_eq!(
            calls[2].params,
            serde_json::json!({"image": "ghcr.io/a/web:1.2"})
        );
    }

    // -----------------------------------------------------------------------
    // Scenario 4: no containers → empty Vec, no error
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn no_containers_returns_empty_vec() {
        let h = helper(vec![], &[], &[]);
        let result = check_project(&h, &target(), false).await.unwrap().checks;
        assert!(result.is_empty());
        assert_eq!(h.methods(), [Method::ComposePs]);
    }

    #[tokio::test]
    async fn multi_service_project() {
        let h = helper(
            vec![
                ps_row("myapp-web-1", "web", "running", "nginx:latest"),
                ps_row("myapp-db-1", "db", "running", "postgres:15"),
            ],
            &[("myapp-web-1", "sha256:w"), ("myapp-db-1", "sha256:old")],
            &[("nginx:latest", "sha256:w"), ("postgres:15", "sha256:new")],
        );
        let result = check_project(&h, &target(), false).await.unwrap().checks;
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].service, "web");
        assert!(!result[0].is_stale);
        assert_eq!(result[1].service, "db");
        assert!(result[1].is_stale);
    }

    #[tokio::test]
    async fn containers_not_running_are_skipped() {
        let h = helper(
            vec![
                ps_row("myapp-web-1", "web", "exited", "nginx:latest"),
                ps_row("myapp-db-1", "db", "running", "postgres:15"),
            ],
            &[("myapp-db-1", "sha256:d")],
            &[("postgres:15", "sha256:d")],
        );
        let result = check_project(&h, &target(), false).await.unwrap().checks;
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].container_name, "myapp-db-1");
    }

    /// `created` and `dead` are not running either: neither is inspected.
    #[tokio::test]
    async fn created_and_dead_containers_are_skipped() {
        let h = helper(
            vec![
                ps_row("c-created", "init", "created", "busybox:latest"),
                ps_row("c-dead", "defunct", "dead", "busybox:latest"),
                ps_row("c-running", "app", "running", "busybox:latest"),
            ],
            &[
                ("c-created", "sha256:b"),
                ("c-dead", "sha256:b"),
                ("c-running", "sha256:b"),
            ],
            &[("busybox:latest", "sha256:b")],
        );
        let result = check_project(&h, &target(), false).await.unwrap().checks;
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].service, "app");
        let inspected: Vec<_> = h
            .calls()
            .iter()
            .filter(|c| c.method == Method::DockerContainerInspect)
            .map(|c| c.params["container"].clone())
            .collect();
        assert_eq!(inspected, [serde_json::json!("c-running")]);
    }

    /// A compose path with spaces never reaches the node: the helper is asked
    /// for the project by name and resolves its files itself.
    #[tokio::test]
    async fn a_compose_path_with_spaces_is_not_sent() {
        let t = ComposeTarget::new(
            "box4",
            "myapp",
            "box4.lan",
            "deploy",
            "/opt/my project/docker-compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );
        let h = helper(
            vec![ps_row("c1", "svc", "running", "img:latest")],
            &[("c1", "sha256:d")],
            &[("img:latest", "sha256:d")],
        );
        let result = check_project(&h, &t, false).await.unwrap().checks;
        assert_eq!(result.len(), 1);
        let calls = h.calls();
        assert_eq!(calls[0].method, Method::ComposePs);
        assert_eq!(
            calls[0].params,
            serde_json::json!({"role": "admin", "project": "myapp"})
        );
        assert!(
            calls
                .iter()
                .all(|c| !c.params.to_string().contains("my project")),
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn per_container_inspect_failure_is_reported_not_skipped() {
        // web's container inspect fails; db's image inspect fails; cache is fine.
        let h = helper(
            vec![
                ps_row("myapp-web-1", "web", "running", "nginx:latest"),
                ps_row("myapp-db-1", "db", "running", "postgres:15"),
                ps_row("myapp-cache-1", "cache", "running", "redis:7"),
            ],
            &[("myapp-db-1", "sha256:d"), ("myapp-cache-1", "sha256:c")],
            &[("nginx:latest", "sha256:w"), ("redis:7", "sha256:c")],
        );
        let result = check_project(&h, &target(), false).await.unwrap();
        assert_eq!(result.checks.len(), 1);
        assert_eq!(result.checks[0].container_name, "myapp-cache-1");

        let got: Vec<_> = result
            .errors
            .iter()
            .map(|e| (e.container.as_str(), e.service.as_str(), e.step))
            .collect();
        assert_eq!(
            got,
            [
                ("myapp-web-1", "web", CheckStep::ContainerInspect),
                ("myapp-db-1", "db", CheckStep::ImageInspect),
            ]
        );
        for e in &result.errors {
            assert_eq!(e.key, "box4/myapp");
            assert_eq!(e.node, "box4");
            // The helper's error is kept, classified, as the source: a
            // `not_found` from the helper stays `NotFound`.
            assert!(
                matches!(&e.source, HlError::NotFound { .. }),
                "{:?}",
                e.source
            );
        }
        let msg = result.errors[1].to_string();
        assert!(
            msg.contains("myapp-db-1") && msg.contains("docker.image_inspect"),
            "{msg}"
        );
    }

    /// Every container's image inspect failing (an older helper's template on
    /// an image without a variant) is one error per container, never a
    /// clean empty result.
    #[tokio::test]
    async fn an_image_inspect_command_failure_is_an_error_not_an_empty_result() {
        let h = FakeHelper::new();
        h.on::<ComposePs, _>(|_| {
            Ok(vec![ps_row(
                "myapp-web-1",
                "web",
                "running",
                "nginx:latest",
            )])
        });
        h.on::<DockerContainerInspect, _>(|p| {
            Ok(ContainerInspect {
                id: "0".repeat(64),
                name: p.container.as_str().to_string(),
                image_id: "sha256:w".into(),
                image_ref: String::new(),
                state: "running".into(),
                pid: 1,
                privileged: false,
                unjudged_mounts: vec![],
                labels: Default::default(),
            })
        });
        h.on::<DockerImageInspect, _>(|_| {
            Err(HelperError::new(
                ErrorKind::CommandFailed,
                "map has no entry for key \"Variant\"",
            ))
        });
        let result = check_project(&h, &target(), false).await.unwrap();
        assert!(result.checks.is_empty());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].step, CheckStep::ImageInspect);
        assert!(
            matches!(&result.errors[0].source, HlError::Helper { error, .. } if error.kind == ErrorKind::CommandFailed),
            "{:?}",
            result.errors[0].source
        );
    }

    #[tokio::test]
    async fn ps_failure_returns_the_helpers_error() {
        let h = FakeHelper::new();
        h.on::<ComposePs, _>(|_| {
            Err(HelperError::new(
                ErrorKind::Unavailable,
                "docker is not installed",
            ))
        });
        let err = check_project(&h, &target(), false).await.unwrap_err();
        match err {
            HlError::Helper { error, .. } => assert_eq!(error.kind, ErrorKind::Unavailable),
            other => panic!("expected the helper's error; got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn ps_on_an_unreachable_node_is_unreachable() {
        let nodes = Nodes::new().down("box4.lan", "connection refused", "refused");
        let err = check_project(&nodes, &target(), false).await.unwrap_err();
        match err {
            HlError::Unreachable { node, message, .. } => {
                assert_eq!(node, "box4.lan");
                assert!(message.contains("refused"), "{message}");
            }
            other => panic!("expected Unreachable; got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // A node lost after compose.ps
    // -----------------------------------------------------------------------

    /// A runner over one [`FakeHelper`] whose calls time out after `limit`,
    /// so a slow handler is a real `SshError::Timeout`.
    struct Bounded {
        inner: FakeHelper,
        limit: std::time::Duration,
    }

    #[async_trait::async_trait]
    impl SshRunner for Bounded {
        async fn run_remote(
            &self,
            host: &str,
            user: &str,
            command: &hlctrl_core::remote_cmd::RemoteCmd,
        ) -> std::result::Result<hlctrl_core::ssh::SshOutput, hlctrl_core::error::SshError>
        {
            self.inner.run_remote(host, user, command).await
        }

        async fn run_remote_streaming(
            &self,
            host: &str,
            user: &str,
            command: &hlctrl_core::remote_cmd::RemoteCmd,
            tx: tokio::sync::mpsc::Sender<hlctrl_core::ssh::SshLine>,
        ) -> std::result::Result<hlctrl_core::ssh::SshOutput, hlctrl_core::error::SshError>
        {
            self.inner
                .run_remote_streaming(host, user, command, tx)
                .await
        }

        async fn run_remote_with_stdin(
            &self,
            host: &str,
            user: &str,
            command: &hlctrl_core::remote_cmd::RemoteCmd,
            stdin: &[u8],
        ) -> std::result::Result<hlctrl_core::ssh::SshOutput, hlctrl_core::error::SshError>
        {
            self.inner
                .run_remote_with_stdin(host, user, command, stdin)
                .await
        }

        fn priv_client(&self, host: &str, user: &str) -> hlctrl_core::priv_client::PrivClient {
            self.inner
                .priv_client(host, user)
                .with_call_timeout(Some(self.limit))
        }
    }

    fn two_running() -> Vec<ComposePsRow> {
        vec![
            ps_row("myapp-web-1", "web", "running", "img:web"),
            ps_row("myapp-db-1", "db", "running", "img:db"),
        ]
    }

    /// The node drops after `compose.ps`: the project is `Unreachable`, not
    /// one per-container error for each of its containers.
    #[tokio::test]
    async fn a_connection_lost_after_ps_is_unreachable_for_the_project() {
        let h = helper(
            two_running(),
            &[("myapp-web-1", "sha256:a"), ("myapp-db-1", "sha256:a")],
            &[("img:web", "sha256:a"), ("img:db", "sha256:a")],
        );
        let rows = two_running();
        let dropper = h.clone();
        h.on::<ComposePs, _>(move |_| {
            dropper.lose_node(true);
            Ok(rows.clone())
        });
        let err = check_project(&h, &target(), false).await.unwrap_err();
        assert!(matches!(err, HlError::Unreachable { .. }), "{err:?}");
    }

    /// A call that times out after `compose.ps` is `Unreachable` too.
    #[tokio::test]
    async fn a_timeout_after_ps_is_unreachable_for_the_project() {
        let h = helper(
            two_running(),
            &[("myapp-web-1", "sha256:a"), ("myapp-db-1", "sha256:a")],
            &[("img:web", "sha256:a"), ("img:db", "sha256:a")],
        );
        h.on::<DockerContainerInspect, _>(|_| {
            std::thread::sleep(std::time::Duration::from_millis(600));
            Err(HelperError::new(ErrorKind::NotFound, "too late"))
        });
        let runner = Bounded {
            inner: h,
            limit: std::time::Duration::from_millis(100),
        };
        let err = check_project(&runner, &target(), false).await.unwrap_err();
        assert!(matches!(err, HlError::Unreachable { .. }), "{err:?}");
    }

    /// An inspect the helper answers with an error is the container's own
    /// failure: recorded per container, the rest still checked.
    #[tokio::test]
    async fn a_helper_error_on_inspect_stays_per_container() {
        let h = helper(
            two_running(),
            &[("myapp-web-1", "sha256:a")],
            &[("img:web", "sha256:a"), ("img:db", "sha256:a")],
        );
        let result = check_project(&h, &target(), false).await.unwrap();
        assert_eq!(result.checks.len(), 1);
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].container, "myapp-db-1");
        assert!(matches!(result.errors[0].source, HlError::NotFound { .. }));
    }

    #[tokio::test]
    async fn a_project_outside_the_grammar_is_refused_before_any_call() {
        let h = helper(vec![], &[], &[]);
        let t = ComposeTarget::new(
            "box4",
            "My App",
            "box4.lan",
            "deploy",
            "/p",
            hlctrl_core::caller::CallerRole::Admin,
        );
        let err = check_project(&h, &t, false).await.unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        assert!(h.calls().is_empty());
    }

    // -----------------------------------------------------------------------
    // check_targets
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn check_targets_returns_per_target_results() {
        let mk = || {
            helper(
                vec![ps_row("web-1", "web", "running", "nginx:latest")],
                &[("web-1", "sha256:same")],
                &[("nginx:latest", "sha256:same")],
            )
        };
        let t1 = ComposeTarget::new(
            "node1",
            "myapp",
            "n1.lan",
            "deploy",
            "/opt/app/compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );
        let t2 = ComposeTarget::new(
            "node2",
            "myapp",
            "n2.lan",
            "deploy",
            "/opt/app/compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );
        let runner: Arc<dyn SshRunner> =
            Arc::new(Nodes::new().up("n1.lan", mk()).up("n2.lan", mk()));
        let results = check_targets(runner, vec![t1, t2], false).await;
        assert_eq!(results.len(), 2);
        for (res, node) in results.iter().zip(["node1", "node2"]) {
            let res = res.as_ref().expect("each target should succeed");
            assert!(res.errors.is_empty());
            let checks = &res.checks;
            assert_eq!(checks.len(), 1);
            assert_eq!(checks[0].node, node);
        }
    }

    /// One target succeeds, another's node is down. The per-target results
    /// are independent, in input order, and the failure keeps its structure.
    #[tokio::test]
    async fn check_targets_mixed_success_and_unreachable() {
        let t1 = ComposeTarget::new(
            "node1",
            "myapp",
            "n1.lan",
            "deploy",
            "/opt/app/compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );
        let t2 = ComposeTarget::new(
            "node2",
            "myapp",
            "n2.lan",
            "deploy",
            "/opt/app/compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        );
        let runner: Arc<dyn SshRunner> = Arc::new(
            Nodes::new()
                .up(
                    "n1.lan",
                    helper(
                        vec![ps_row("web-1", "web", "running", "nginx:latest")],
                        &[("web-1", "sha256:ok")],
                        &[("nginx:latest", "sha256:ok")],
                    ),
                )
                .down("n2.lan", "Connection refused", "refused"),
        );
        let results = check_targets(runner, vec![t1, t2], false).await;
        assert_eq!(results.len(), 2, "must have one result per target");
        assert_eq!(results[0].as_ref().unwrap().checks.len(), 1);
        match &results[1] {
            Err(HlError::Unreachable { .. }) => {}
            other => panic!("expected Unreachable for target 2, got: {other:?}"),
        }
    }

    fn target_of(node: &str, project: &str) -> ComposeTarget {
        ComposeTarget::new(
            node,
            project,
            "h.lan",
            "deploy",
            "/opt/app/compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        )
    }

    /// A failed target is one entry carrying its own node, project and key
    /// and the cause's envelope (its code, not a sentence).
    #[test]
    fn check_errors_names_the_target_of_a_failed_result() {
        let r: Result<ProjectCheck> = Err(HlError::Unreachable {
            node: "box4".into(),
            message: "connection refused".into(),
            outcome_unknown: false,
        });
        let errs = check_errors(&target_of("box4", "sonarr"), &r);
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0]["node"], "box4");
        assert_eq!(errs[0]["project"], "sonarr");
        assert_eq!(errs[0]["key"], "box4/sonarr");
        assert_eq!(errs[0]["error"]["error"], "unreachable");
        assert!(errs[0].get("service").is_none() && errs[0].get("step").is_none());
    }

    /// A container that could not be checked adds its service, container and
    /// step, and keeps the helper's error classification in the envelope.
    #[test]
    fn check_errors_carries_the_container_and_step() {
        let r: Result<ProjectCheck> = Ok(ProjectCheck {
            checks: vec![],
            errors: vec![ContainerCheckError {
                key: "box4/sonarr".into(),
                node: "box4".into(),
                project: "sonarr".into(),
                service: "web".into(),
                container: "sonarr-web-1".into(),
                step: CheckStep::ImageInspect,
                source: HlError::InvalidInput {
                    message: "boom".into(),
                },
            }],
        });
        let errs = check_errors(&target_of("box4", "sonarr"), &r);
        assert_eq!(errs.len(), 1);
        let e = &errs[0];
        assert_eq!(e["key"], "box4/sonarr");
        assert_eq!(e["service"], "web");
        assert_eq!(e["container"], "sonarr-web-1");
        assert_eq!(e["step"], "image_inspect");
        assert_eq!(e["error"]["error"], "invalid_input");
        assert_eq!(e["error"]["message"], "boom");
    }

    #[test]
    fn check_errors_is_empty_for_a_clean_result() {
        let r: Result<ProjectCheck> = Ok(ProjectCheck::default());
        assert!(check_errors(&target_of("n", "p"), &r).is_empty());
    }

    // -----------------------------------------------------------------------
    // Registry phase — against a local registry stub
    // -----------------------------------------------------------------------

    /// The single manifest [`registry_stub`] serves for the config digest
    /// `config`.
    fn manifest_of(config: &str) -> String {
        serde_json::json!({"schemaVersion": 2, "config": {"digest": config}}).to_string()
    }

    /// The digest the registry serves [`manifest_of`] `config` under.
    fn served(config: &str) -> String {
        crate::registry::body_digest(manifest_of(config).as_bytes())
    }

    /// A registry answering `/v2/<repo>/manifests/<tag>` with a single
    /// manifest whose config digest is `manifests[<repo>:<tag>]`; any other
    /// path is 404. Records every path asked.
    async fn registry_stub(manifests: &[(&str, &str)]) -> (String, Arc<Mutex<Vec<String>>>) {
        use axum::extract::{Request, State};
        use axum::response::IntoResponse;

        type St = (HashMap<String, String>, Arc<Mutex<Vec<String>>>);
        let manifests: HashMap<String, String> = manifests
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        async fn handle(State((m, seen)): State<St>, req: Request) -> axum::response::Response {
            let path = req.uri().path().to_string();
            seen.lock().unwrap().push(path.clone());
            let key = path
                .strip_prefix("/v2/")
                .and_then(|p| p.split_once("/manifests/"))
                .map(|(repo, tag)| format!("{repo}:{tag}"));
            match key.and_then(|k| m.get(&k).cloned()) {
                Some(d) => {
                    let mut r = manifest_of(&d).into_response();
                    r.headers_mut().insert(
                        "content-type",
                        "application/vnd.oci.image.manifest.v1+json"
                            .parse()
                            .unwrap(),
                    );
                    r
                }
                // `library/refused` is a repository the anonymous caller
                // may not read: a 401 with no challenge.
                None if path.starts_with("/v2/library/refused/") => {
                    axum::http::StatusCode::UNAUTHORIZED.into_response()
                }
                None => axum::http::StatusCode::NOT_FOUND.into_response(),
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = listener.local_addr().unwrap().to_string();
        let app = axum::Router::new()
            .fallback(handle)
            .with_state((manifests, Arc::clone(&seen)));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (base, seen)
    }

    /// A client serving `docker.io` from the stub at `host`, over plain HTTP.
    fn stub_client(host: &str) -> RegistryClient {
        RegistryClient::new(crate::registry::RegistryConfig {
            insecure: ["docker.io".to_string()].into(),
            ..Default::default()
        })
        .unwrap()
        .with_endpoint("docker.io", host)
    }

    #[tokio::test]
    async fn registry_update_available() {
        let (base, _) = registry_stub(&[("library/nginx:latest", "sha256:newregistry111")]).await;
        let local = "sha256:localdigest000";
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", "nginx:latest")],
            &[("myapp-web-1", local)],
            &[("nginx:latest", local)],
        );
        let result = check_project_with(&h, &target(), Some(&stub_client(&base)))
            .await
            .unwrap()
            .checks;
        let check = &result[0];
        assert!(!check.is_stale);
        assert_eq!(check.update_available, Some(true));
        assert_eq!(check.registry, RegistryCheck::Checked);
        assert_eq!(check.registry_digest, Some(served("sha256:newregistry111")));
    }

    #[tokio::test]
    async fn registry_no_update_when_digests_match() {
        let (base, _) = registry_stub(&[("library/nginx:latest", "sha256:same")]).await;
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", "nginx:latest")],
            &[("myapp-web-1", "sha256:same")],
            &[("nginx:latest", "sha256:same")],
        );
        let result = check_project_with(&h, &target(), Some(&stub_client(&base)))
            .await
            .unwrap()
            .checks;
        assert_eq!(result[0].update_available, Some(false));
        assert_eq!(result[0].registry_digest, Some(served("sha256:same")));
        assert_eq!(result[0].registry, RegistryCheck::Checked);
    }

    /// Two images, one shared by two containers: each unique image is looked
    /// up once, and every result lands on its own containers.
    #[tokio::test]
    async fn registry_digests_collected_for_every_unique_image() {
        let (base, seen) = registry_stub(&[
            ("library/nginx:latest", "sha256:nginxreg"),
            ("library/redis:7", "sha256:redisreg"),
        ])
        .await;
        let h = helper(
            vec![
                ps_row("a-1", "a", "running", "nginx:latest"),
                ps_row("b-1", "b", "running", "redis:7"),
                ps_row("c-1", "c", "running", "nginx:latest"),
            ],
            &[
                ("a-1", "sha256:n"),
                ("b-1", "sha256:r"),
                ("c-1", "sha256:n"),
            ],
            &[("nginx:latest", "sha256:n"), ("redis:7", "sha256:r")],
        );
        let result = check_project_with(&h, &target(), Some(&stub_client(&base)))
            .await
            .unwrap()
            .checks;
        let got: Vec<_> = result
            .iter()
            .map(|c| (c.container_name.as_str(), c.registry_digest.clone()))
            .collect();
        assert_eq!(
            got,
            [
                ("a-1", Some(served("sha256:nginxreg"))),
                ("b-1", Some(served("sha256:redisreg"))),
                ("c-1", Some(served("sha256:nginxreg"))),
            ]
        );
        let mut paths = seen.lock().unwrap().clone();
        paths.sort();
        assert_eq!(
            paths,
            [
                "/v2/library/nginx/manifests/latest",
                "/v2/library/redis/manifests/7"
            ]
        );
    }

    /// A registry failure leaves the check unknown — never "update
    /// available", and never "up to date": `update_available` is null and
    /// the state says why.
    #[tokio::test]
    async fn a_registry_failure_is_check_failed_with_its_kind() {
        let (base, _) = registry_stub(&[]).await;
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", "nginx:latest")],
            &[("myapp-web-1", "sha256:l")],
            &[("nginx:latest", "sha256:l")],
        );
        let result = check_project_with(&h, &target(), Some(&stub_client(&base)))
            .await
            .unwrap()
            .checks;
        assert_eq!(result[0].update_available, None);
        assert_eq!(result[0].registry_digest, None);
        match &result[0].registry {
            RegistryCheck::CheckFailed { kind, message } => {
                assert_eq!(*kind, RegistryErrorKind::NotFound);
                assert!(message.contains("404"), "{message}");
            }
            other => panic!("expected check_failed; got {other:?}"),
        }
        let v = serde_json::to_value(&result[0]).unwrap();
        assert_eq!(v["update_available"], serde_json::Value::Null);
        assert_eq!(v["registry"]["state"], "check_failed");
        assert_eq!(v["registry"]["kind"], "not_found");
    }

    /// A registry refusing the caller (401) is `auth`, not "up to date".
    #[tokio::test]
    async fn a_registry_auth_failure_is_check_failed_auth() {
        let (base, _) = registry_stub(&[]).await;
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", "refused:1")],
            &[("myapp-web-1", "sha256:l")],
            &[("refused:1", "sha256:l")],
        );
        let result = check_project_with(&h, &target(), Some(&stub_client(&base)))
            .await
            .unwrap()
            .checks;
        assert_eq!(result[0].update_available, None);
        assert!(
            matches!(
                &result[0].registry,
                RegistryCheck::CheckFailed {
                    kind: RegistryErrorKind::Auth,
                    ..
                }
            ),
            "{:?}",
            result[0].registry
        );
    }

    /// An image on a loopback registry names the node's own registry: it is
    /// `node_local_registry` and the controller asks nothing.
    #[tokio::test]
    async fn a_node_local_registry_is_check_failed_without_a_request() {
        let (base, seen) = registry_stub(&[]).await;
        let image = "localhost:5000/app:1";
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", image)],
            &[("myapp-web-1", "sha256:l")],
            &[(image, "sha256:l")],
        );
        let result = check_project_with(&h, &target(), Some(&stub_client(&base)))
            .await
            .unwrap()
            .checks;
        assert_eq!(result[0].update_available, None);
        assert!(
            matches!(
                &result[0].registry,
                RegistryCheck::CheckFailed {
                    kind: RegistryErrorKind::NodeLocalRegistry,
                    ..
                }
            ),
            "{:?}",
            result[0].registry
        );
        assert!(seen.lock().unwrap().is_empty());
    }

    /// A digest-pinned image is never looked up.
    #[tokio::test]
    async fn digest_pinned_images_are_not_looked_up() {
        let (base, seen) = registry_stub(&[]).await;
        let pinned = "nginx@sha256:0123456789abcdef";
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", pinned)],
            &[("myapp-web-1", "sha256:l")],
            &[(pinned, "sha256:l")],
        );
        let result = check_project_with(&h, &target(), Some(&stub_client(&base)))
            .await
            .unwrap()
            .checks;
        assert_eq!(result[0].registry_digest, None);
        assert_eq!(result[0].update_available, None);
        assert_eq!(result[0].registry, RegistryCheck::Pinned);
        assert!(seen.lock().unwrap().is_empty());
    }

    /// An auth file that cannot be read fails every target, before any node
    /// is asked.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_unusable_auth_file_fails_every_target() {
        let h = helper(vec![], &[], &[]);
        let runner: Arc<dyn SshRunner> = Arc::new(h.clone());
        // SAFETY: serialised with every other test that touches the variable.
        unsafe {
            std::env::set_var(
                crate::registry::AUTH_FILE_ENV,
                "/nonexistent/hl-registry-auth.json",
            )
        };
        let results = check_targets(runner, vec![target(), target()], true).await;
        // SAFETY: as above.
        unsafe { std::env::remove_var(crate::registry::AUTH_FILE_ENV) };
        assert_eq!(results.len(), 2);
        for r in &results {
            match r {
                Err(HlError::Config(m)) => {
                    assert!(m.contains("/nonexistent/hl-registry-auth.json"), "{m}");
                    // The cause rides along, not only the summary.
                    assert!(m.contains("No such file"), "{m}");
                }
                other => panic!("expected Config; got {other:?}"),
            }
        }
        assert!(h.calls().is_empty());
    }

    /// An `HL_REGISTRY_INSECURE` entry that is not a host fails every target,
    /// before any node is asked: never a silent fallback to "all HTTPS".
    #[tokio::test]
    #[serial_test::serial]
    async fn an_unusable_insecure_list_fails_every_target() {
        let h = helper(vec![], &[], &[]);
        let runner: Arc<dyn SshRunner> = Arc::new(h.clone());
        // SAFETY: serialised with every other test that touches the variable.
        unsafe { std::env::set_var(crate::registry::INSECURE_ENV, "http://reg.lan") };
        let results = check_targets(runner, vec![target()], true).await;
        // SAFETY: as above.
        unsafe { std::env::remove_var(crate::registry::INSECURE_ENV) };
        match &results[0] {
            Err(HlError::Config(m)) => assert!(
                m.contains(crate::registry::INSECURE_ENV) && m.contains("http://reg.lan"),
                "{m}"
            ),
            other => panic!("expected Config; got {other:?}"),
        }
        assert!(h.calls().is_empty());
    }

    // -----------------------------------------------------------------------
    // Both image stores, single manifests and indexes
    // -----------------------------------------------------------------------

    const REPO: &str = "ghcr.io/st0nefish/mcp-md-wiki";
    const INDEX_TYPE: &str = "application/vnd.oci.image.index.v1+json";
    const MANIFEST_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

    /// A full digest from the leading hex of one.
    fn digest(prefix: &str) -> String {
        format!("sha256:{prefix:0<64}")
    }

    /// The image a node holds as current: its index, amd64 manifest and
    /// config digests.
    fn index_digest() -> String {
        digest("1e5bd755")
    }
    fn manifest_digest() -> String {
        digest("18565bb9")
    }
    fn config_digest() -> String {
        digest("540f4cf4")
    }

    /// One manifest the stub serves: the reference it answers to, its media
    /// type, body, and `Docker-Content-Digest` (absent when `None`).
    #[derive(Clone)]
    struct Served {
        reference: String,
        media: &'static str,
        body: String,
        digest: Option<String>,
    }

    fn single(reference: &str, digest: &str, config: &str) -> Served {
        Served {
            reference: reference.into(),
            media: MANIFEST_TYPE,
            body: manifest_of(config),
            digest: Some(digest.into()),
        }
    }

    /// An index of an amd64 manifest, an arm64 one and an attestation.
    fn index(reference: &str, digest: &str, amd64: &str, others: &str) -> Served {
        let body = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": INDEX_TYPE,
            "manifests": [
                {"digest": amd64, "platform": {"os": "linux", "architecture": "amd64"}},
                {"digest": format!("{others}-arm"), "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": format!("{others}-att"), "platform": {"os": "unknown", "architecture": "unknown"}},
            ]
        });
        Served {
            reference: reference.into(),
            media: INDEX_TYPE,
            body: body.to_string(),
            digest: Some(digest.into()),
        }
    }

    /// Check one container of `REPO:latest` whose local image has `id` and
    /// `RepoDigests` for `pulled`, against a registry serving `manifests`.
    /// Returns the check and the references asked.
    async fn check_one(
        id: &str,
        pulled: &[String],
        manifests: Vec<Served>,
    ) -> (ContainerCheck, Vec<String>) {
        use axum::extract::Request;
        use axum::response::IntoResponse;

        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let asked = Arc::clone(&seen);
        let app = axum::Router::new().fallback(move |req: Request| async move {
            let reference = req.uri().path().rsplit('/').next().unwrap().to_string();
            asked.lock().unwrap().push(reference.clone());
            let Some(m) = manifests.iter().find(|m| m.reference == reference) else {
                return axum::http::StatusCode::NOT_FOUND.into_response();
            };
            let mut r = m.body.clone().into_response();
            r.headers_mut()
                .insert("content-type", m.media.parse().unwrap());
            if let Some(d) = &m.digest {
                r.headers_mut()
                    .insert("docker-content-digest", d.parse().unwrap());
            }
            r
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = RegistryClient::new(crate::registry::RegistryConfig {
            insecure: ["ghcr.io".to_string()].into(),
            ..Default::default()
        })
        .unwrap()
        .with_endpoint("ghcr.io", &host);

        let image = format!("{REPO}:latest");
        let h = helper(
            vec![ps_row("myapp-web-1", "web", "running", &image)],
            &[("myapp-web-1", id)],
            &[(&image, id)],
        );
        let id = id.to_string();
        let repo_digests: Vec<String> = pulled.iter().map(|d| format!("{REPO}@{d}")).collect();
        h.on::<DockerImageInspect, _>(move |_| {
            Ok(ImageInspect {
                id: id.clone(),
                repo_digests: repo_digests.clone(),
                os: "linux".into(),
                arch: "amd64".into(),
                variant: None,
                healthcheck: None,
            })
        });
        let mut checks = check_project_with(&h, &target(), Some(&client))
            .await
            .unwrap()
            .checks;
        let asked = seen.lock().unwrap().clone();
        (checks.remove(0), asked)
    }

    /// The index the tag serves now, and the manifest behind its amd64 entry.
    fn current_index() -> Vec<Served> {
        vec![
            index("latest", &index_digest(), &manifest_digest(), "a"),
            single(&manifest_digest(), &manifest_digest(), &config_digest()),
        ]
    }

    /// A tag serving an index whose amd64 image is newer than the local one.
    fn newer_index() -> Vec<Served> {
        vec![
            index("latest", &digest("aaaa"), &digest("bbbb"), "b"),
            single(&digest("bbbb"), &digest("bbbb"), &digest("cccc")),
        ]
    }

    /// The containerd store's image id is the index digest, never the config
    /// digest: a current image needs one request and reports no update.
    #[tokio::test]
    async fn containerd_current_multi_platform_image_has_no_update() {
        let (c, asked) = check_one(&index_digest(), &[index_digest()], current_index()).await;
        assert_eq!(c.update_available, Some(false));
        assert_eq!(c.registry, RegistryCheck::Checked);
        assert_eq!(c.registry_digest, Some(index_digest()));
        assert_eq!(asked, ["latest"]);
    }

    #[tokio::test]
    async fn classic_current_multi_platform_image_has_no_update() {
        // Pulled: the index digest is recorded.
        let (c, asked) = check_one(&config_digest(), &[index_digest()], current_index()).await;
        assert_eq!(c.update_available, Some(false));
        assert_eq!(c.registry_digest, Some(index_digest()));
        assert_eq!(asked, ["latest"]);
        // Loaded: nothing recorded, so the config digest decides.
        let (c, asked) = check_one(&config_digest(), &[], current_index()).await;
        assert_eq!(c.update_available, Some(false));
        assert_eq!(asked, ["latest".to_string(), manifest_digest()]);
    }

    #[tokio::test]
    async fn current_single_manifest_image_has_no_update_on_either_store() {
        let m = manifest_digest();
        for (id, pulled) in [
            (m.clone(), vec![m.clone()]),
            (config_digest(), vec![m.clone()]),
            (config_digest(), vec![]),
        ] {
            let served = vec![single("latest", &m, &config_digest())];
            let (c, _) = check_one(&id, &pulled, served).await;
            assert_eq!(c.update_available, Some(false), "{id} {pulled:?}");
            assert_eq!(c.registry_digest.as_ref(), Some(&m));
        }
    }

    /// The image was pulled by a platform manifest, and the tag now serves an
    /// index listing it.
    #[tokio::test]
    async fn a_platform_manifest_already_held_has_no_update() {
        let (c, asked) = check_one(&manifest_digest(), &[manifest_digest()], current_index()).await;
        assert_eq!(c.update_available, Some(false));
        assert_eq!(asked, ["latest"]);
    }

    #[tokio::test]
    async fn a_newer_single_manifest_is_an_update_on_either_store() {
        for id in [manifest_digest(), config_digest()] {
            let served = vec![single("latest", &digest("bbbb"), &digest("cccc"))];
            let (c, asked) = check_one(&id, &[manifest_digest()], served).await;
            assert_eq!(c.update_available, Some(true), "{id}");
            assert_eq!(c.registry_digest, Some(digest("bbbb")));
            assert_eq!(asked, ["latest"]);
        }
    }

    #[tokio::test]
    async fn classic_newer_multi_platform_image_is_an_update() {
        for pulled in [vec![index_digest()], vec![]] {
            let (c, asked) = check_one(&config_digest(), &pulled, newer_index()).await;
            assert_eq!(c.update_available, Some(true), "{pulled:?}");
            assert_eq!(asked, ["latest".to_string(), digest("bbbb")]);
        }
    }

    #[tokio::test]
    async fn containerd_newer_multi_platform_image_is_an_update() {
        let mut served = newer_index();
        served.push(index(
            &index_digest(),
            &index_digest(),
            &manifest_digest(),
            "a",
        ));
        let (c, asked) = check_one(&index_digest(), &[index_digest()], served).await;
        assert_eq!(c.update_available, Some(true));
        assert_eq!(c.registry_digest, Some(digest("aaaa")));
        assert_eq!(
            asked,
            ["latest".to_string(), digest("bbbb"), index_digest()]
        );
    }

    /// The index changed for another platform or an attestation only.
    #[tokio::test]
    async fn containerd_index_changed_elsewhere_is_no_update() {
        let served = vec![
            index("latest", &digest("aaaa"), &manifest_digest(), "b"),
            single(&manifest_digest(), &manifest_digest(), &config_digest()),
            index(&index_digest(), &index_digest(), &manifest_digest(), "a"),
        ];
        let (c, _) = check_one(&index_digest(), &[index_digest()], served).await;
        assert_eq!(c.update_available, Some(false));
        assert_eq!(c.registry_digest, Some(digest("aaaa")));
    }

    /// The local id was a single manifest; the tag now serves an index
    /// without it.
    #[tokio::test]
    async fn containerd_single_manifest_replaced_by_an_index_is_an_update() {
        let mut served = newer_index();
        served.push(single(
            &manifest_digest(),
            &manifest_digest(),
            &config_digest(),
        ));
        let (c, _) = check_one(&manifest_digest(), &[manifest_digest()], served).await;
        assert_eq!(c.update_available, Some(true));
    }

    /// The registry does not serve the local digest: the index was replaced,
    /// or the image was built here and never pushed. The message fits both.
    #[tokio::test]
    async fn containerd_previous_index_gone_cannot_be_compared() {
        let (c, _) = check_one(&index_digest(), &[index_digest()], newer_index()).await;
        assert_eq!(c.update_available, None);
        assert_eq!(c.registry_digest, None);
        match &c.registry {
            RegistryCheck::CheckFailed { kind, message } => {
                assert_eq!(*kind, RegistryErrorKind::NotFound);
                assert!(
                    message.contains("replaced since, or built locally"),
                    "{message}"
                );
            }
            other => panic!("expected check_failed; got {other:?}"),
        }
    }

    /// Without the digest header the served digest is the body's hash.
    #[tokio::test]
    async fn a_current_image_without_a_digest_header_has_no_update() {
        let mut served = index("latest", "", &manifest_digest(), "a");
        served.digest = None;
        let d = crate::registry::body_digest(served.body.as_bytes());
        let (c, asked) = check_one(&d, std::slice::from_ref(&d), vec![served]).await;
        assert_eq!(c.update_available, Some(false));
        assert_eq!(c.registry_digest, Some(d));
        assert_eq!(asked, ["latest"]);
    }
}
