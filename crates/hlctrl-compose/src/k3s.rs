//! What k3s shares with the compose engine: the staleness check, and a build.
//!
//! k3s builds nothing and keeps images of its own, so an image of ours is
//! built as it is for docker, by a compose project's `build`, and then given
//! to k3s.

use hlctrl_core::error::{HlError, Result};
use hlctrl_core::kube::write::{Cluster, Workload};
use hlctrl_core::ssh::SshRunner;
use hlctrl_priv::proto::docker_ops::{ImageInspect, ImageRef};
use hlctrl_priv::proto::kube_write::KubeImagesResult;
use hlctrl_priv::proto::types::ProjectName;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::checker::{
    CheckStep, ContainerCheck, ContainerCheckError, ProjectCheck, RegistryCheck, ask_registry,
};
use crate::event::{ComposeResult, RunEvent};
use crate::model::{BuildOpts, ComposeTarget};
use crate::registry::{LocalImage, Platform, RegistryClient};

/// Whether `image_id`, which a container's status reports
/// (`<repository>@<digest>` or an image id), is the image `local`.
fn is_current(image_id: &str, local: &ImageInspect) -> bool {
    let digest = digest_of(image_id);
    digest == local.id || local.repo_digests.iter().any(|d| digest_of(d) == digest)
}

fn digest_of(id: &str) -> &str {
    id.rsplit_once('@').map_or(id, |(_, d)| d)
}

/// [`check_project_with`](crate::checker::check_project_with) of the running
/// containers of a workload: behind when k3s holds another image for the tag
/// than the container was started from.
///
/// # Errors
///
/// A node that cannot be reached. What one container's check fails with is in
/// [`ProjectCheck::errors`].
pub async fn check_workload(
    cluster: &Cluster<'_>,
    w: &Workload,
    registry: Option<&RegistryClient>,
) -> Result<ProjectCheck> {
    let (mut checks, mut errors, mut images) = (Vec::new(), Vec::new(), Vec::new());
    let project = w.workload.qualified();
    let key = format!("{}/{project}", w.node);
    for pod in &w.workload.pods {
        for c in &pod.containers {
            if c.state != "running" || c.image_id.is_empty() {
                continue;
            }
            let local = match ImageRef::parse(&c.image) {
                Ok(image) => cluster.image(&w.node, &image).await,
                Err(e) => Err(HlError::InvalidInput {
                    message: format!("image reference {:?}: {e}", c.image),
                }),
            };
            let local = match local {
                Ok(l) => l,
                Err(e @ HlError::Unreachable { .. }) => return Err(e),
                Err(source) => {
                    errors.push(ContainerCheckError {
                        key: key.clone(),
                        node: w.node.clone(),
                        project: project.clone(),
                        service: c.name.clone(),
                        container: pod.name.clone(),
                        step: CheckStep::ImageInspect,
                        source,
                    });
                    continue;
                }
            };
            checks.push(ContainerCheck {
                key: key.clone(),
                node: w.node.clone(),
                project: project.clone(),
                service: c.name.clone(),
                container_name: pod.name.clone(),
                container_digest: digest_of(&c.image_id).to_string(),
                local_digest: local.id.clone(),
                is_stale: !is_current(&c.image_id, &local),
                registry_digest: None,
                update_available: None,
                registry: RegistryCheck::NotChecked,
            });
            images.push((
                c.image.clone(),
                LocalImage {
                    id: local.id,
                    repo_digests: local.repo_digests,
                    platform: Platform {
                        os: local.os,
                        arch: local.arch,
                        variant: local.variant,
                    },
                },
            ));
        }
    }
    if let Some(registry) = registry {
        ask_registry(registry, &mut checks, &images).await;
    }
    Ok(ProjectCheck { checks, errors })
}

/// A build of a workload's images.
#[derive(Debug)]
pub struct Built {
    pub build: ComposeResult,
    /// What k3s was given; `None` when the build failed.
    pub loaded: Option<KubeImagesResult>,
}

/// Build the images of the compose project `target` with the node's docker,
/// start nothing, and give k3s those that `w` names.
///
/// # Errors
///
/// A name outside its grammar; the helper's refusal to load what was built.
/// A build that fails is a result.
pub async fn build(
    runner: &dyn SshRunner,
    cluster: &Cluster<'_>,
    w: &Workload,
    target: &ComposeTarget,
    opts: BuildOpts,
    tx: mpsc::Sender<RunEvent>,
) -> Result<Built> {
    let project = ProjectName::parse(&target.project).map_err(|e| HlError::InvalidInput {
        message: format!("project '{}': {e}", target.project),
    })?;
    let build = crate::dispatch::build_only(runner, target, opts, tx).await?;
    if !build.success {
        return Ok(Built {
            build,
            loaded: None,
        });
    }
    let role = target.caller.role_for([&project]);
    let loaded = cluster.load_images(w, project, role).await?;
    Ok(Built {
        build,
        loaded: Some(loaded),
    })
}

/// A build as both edges give it.
pub fn build_body(w: &Workload, built: &Built, changelog: Value) -> Value {
    let b = &built.build;
    let mut v = json!({
        "ok": b.success,
        "node": w.node,
        "workload": w.workload.qualified(),
        "project": b.project,
        "build": {"exit_code": b.exit_code, "stdout": b.stdout, "stderr": b.stderr,
                  "duration_ms": b.duration_ms, "dropped_lines": b.dropped_lines},
        "changelog": changelog,
    });
    if let Some(e) = &b.error {
        v["error"] = json!("build_failed");
        v["build"]["error"] = json!(e);
    } else if !b.success {
        v["error"] = json!("build_failed");
    }
    if let Some(l) = &built.loaded {
        hlctrl_core::kube::write::add_images(&mut v, w, l);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_container_is_current_by_digest_or_id() {
        let local = ImageInspect {
            id: "sha256:c0".into(),
            repo_digests: vec!["docker.io/library/web@sha256:d1".into()],
            os: "linux".into(),
            arch: "amd64".into(),
            variant: None,
            healthcheck: None,
        };
        for (id, current) in [
            ("docker.io/library/web@sha256:d1", true),
            ("sha256:c0", true),
            ("docker.io/library/web@sha256:d0", false),
            ("sha256:b0", false),
        ] {
            assert_eq!(is_current(id, &local), current, "{id}");
        }
    }
}
