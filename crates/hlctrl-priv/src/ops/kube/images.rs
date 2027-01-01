//! `kube.image`, `kube.pull` and `kube.image_load`: the images k3s holds on
//! this node.
//!
//! They ask k3s's own containerd (`k3s crictl`, `k3s ctr`), not the API, so
//! on a cluster of several machines they speak of this one alone. An image
//! is a tag here as everywhere: nothing runs or records a digest in place of
//! it.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::AtFlags;
use serde_json::Value;

use super::{KubeEnv, bound, in_scope, pod_specs, require_namespace, run};
use crate::compose::hostfs::RealHostFs;
use crate::compose::image::repository;
use crate::docker::argv_err;
use crate::exec::cmd::sealed;
use crate::exec::{ArgValue, CaptureLimits, Captured, Cmd, Program};
use crate::kube::{Api, judge};
use crate::lock::{KeySet, LockTarget};
use crate::ops::caller::Caller;
use crate::ops::denied;
use crate::proto::docker_ops::{ImageInspect, ImageRef};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::kube_write::{
    KubeImage, KubeImageLoad, KubeImageLoadParams, KubeImageState, KubeImagesResult, KubePull,
    KubePullParams, KubeRole, ObjectRef,
};
use crate::proto::ops::LockMode;
use crate::proto::types::LockName;
use crate::server::{CallContext, Dispatcher};

/// An image of some gigabytes, over a slow line or to a slow disk.
const MOVE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const LOCK_NAME: &str = ".kube-images";

/// The archive an image is moved in.
struct Archive;

impl Archive {
    const NAME: &str = "image.tar";
}

impl sealed::Sealed for Archive {}
impl ArgValue for Archive {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(Self::NAME))
    }
}

pub(super) fn register(d: &mut Dispatcher, env: &Arc<KubeEnv>) {
    let e = env.clone();
    d.register::<KubeImage, _>(move |_ctx, p| {
        e.manifests()?;
        inspect(&e, &p.image)?.ok_or_else(|| {
            HelperError::new(
                ErrorKind::NotFound,
                format!("k3s has no image {:?} on this node", p.image.as_str()),
            )
            .with("target", p.image.as_str())
        })
    });
    let e = env.clone();
    d.register::<KubePull, _>(move |_ctx, p| {
        require_namespace(&p.role, &p.namespace)?;
        pull(&e, &p)
    });
    let e = env.clone();
    d.register::<KubeImageLoad, _>(move |ctx, p| {
        require_namespace(&p.role, &p.namespace)?;
        let caller = Caller::of(&p.project_role);
        caller.require_project(&p.project)?;
        load(&e, ctx, &p)
    });
}

fn k3s<'a>(env: &'a KubeEnv, words: &[&'static str]) -> Result<Cmd<'a>, HelperError> {
    let program = env.rt.programs.get(Program::K3s)?;
    Ok(Cmd::new(program).lits(words))
}

fn moving(c: &Cmd<'_>) -> Result<Captured, HelperError> {
    let limits = CaptureLimits {
        timeout: MOVE_TIMEOUT,
        ..CaptureLimits::default()
    };
    Ok(c.capture(&limits)?)
}

/// The image the tag `image` names in k3s's store now.
fn inspect(env: &KubeEnv, image: &ImageRef) -> Result<Option<ImageInspect>, HelperError> {
    let out = k3s(env, &["crictl", "inspecti", "--output", "json"])?
        .arg(image)
        .map_err(argv_err)?
        .capture(&CaptureLimits::default())?;
    if !out.status().success() && out.stderr().text.contains("no such image") {
        return Ok(None);
    }
    let out = out.success()?;
    let bad = |why: &str| {
        HelperError::internal(format!("crictl printed no image: {why}"))
            .with("reason", "unparsable_output")
            .with("program", "k3s")
    };
    let v: Value = serde_json::from_slice(out.stdout_bytes()).map_err(|e| bad(&e.to_string()))?;
    let text = |p: &str| {
        v.pointer(p)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    Ok(Some(ImageInspect {
        id: text("/status/id").ok_or_else(|| bad("no id"))?,
        repo_digests: v
            .pointer("/status/repoDigests")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|d| d.as_str().map(str::to_string))
            .collect(),
        os: text("/info/imageSpec/os").unwrap_or_default(),
        arch: text("/info/imageSpec/architecture").unwrap_or_default(),
        variant: text("/info/imageSpec/variant"),
        healthcheck: None,
    }))
}

/// The images the pods of the live workload `o` are made from, each once.
fn images(api: &Api<'_>, o: &ObjectRef, uid: &str) -> Result<Vec<ImageRef>, HelperError> {
    let (_, v) = run::fetch(api, o, uid)?;
    let mut out: Vec<ImageRef> = Vec::new();
    for list in ["initContainers", "containers"] {
        let list = v.pointer(&format!("/spec/template/spec/{list}"));
        for c in list.and_then(Value::as_array).into_iter().flatten() {
            let image = c.get("image").and_then(Value::as_str).unwrap_or_default();
            let image = ImageRef::parse(image)
                .map_err(|e| HelperError::invalid_input(format!("{o}: {e}")))?;
            if !out.contains(&image) {
                out.push(image);
            }
        }
    }
    Ok(out)
}

/// What `go` did to the tag `image`.
fn around(
    env: &KubeEnv,
    image: ImageRef,
    go: impl FnOnce(&ImageRef) -> Result<(), HelperError>,
) -> Result<KubeImageState, HelperError> {
    let before = inspect(env, &image)?.map(|i| i.id);
    go(&image)?;
    let id = inspect(env, &image)?
        .ok_or_else(|| {
            HelperError::internal(format!(
                "k3s does not have {:?} after it was brought there",
                image.as_str()
            ))
        })?
        .id;
    Ok(KubeImageState {
        changed: before.as_ref() != Some(&id),
        image,
        before,
        id,
    })
}

fn pull(env: &KubeEnv, p: &KubePullParams) -> Result<KubeImagesResult, HelperError> {
    let o = ObjectRef {
        kind: p.kind.as_str().to_string(),
        namespace: p.namespace.to_string(),
        name: p.name.to_string(),
    };
    let api = env.open(&env.read)?;
    let images = images(&api, &o, &p.uid)?
        .into_iter()
        .map(|image| {
            around(env, image, |i| {
                let c = k3s(env, &["crictl", "pull"])?.arg(i).map_err(argv_err)?;
                moving(&c)?.success()?;
                Ok(())
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(KubeImagesResult {
        images,
        left: Vec::new(),
    })
}

/// The tag k3s files the image `image` under; `None` for one named by its
/// digest alone, which no load can change.
fn full_name(image: &str) -> Option<String> {
    let repository = repository(image)?;
    let (named, digest) = image
        .split_once('@')
        .map_or((image, false), |(n, _)| (n, true));
    let last = named.rsplit('/').next().unwrap_or_default();
    match last.split_once(':') {
        Some((_, tag)) => Some(format!("{repository}:{tag}")),
        None if digest => None,
        None => Some(format!("{repository}:latest")),
    }
}

/// Whether `image` is in the repository kept for what `project` builds. No
/// registry serves `localhost/`, so nothing of the cluster (its pause and
/// helper images, which no object names) and nobody's later manifest means
/// another image by such a name.
fn is_of_project(image: &str, project: &str) -> bool {
    repository(image).is_some_and(|r| {
        r.strip_prefix("localhost/")
            .and_then(|r| r.split('/').next())
            .is_some_and(|p| p == project)
    })
}

/// The images the pod spec `spec` names.
fn named(spec: &Value) -> impl Iterator<Item = &str> {
    let list = |k: &str| spec.get(k).and_then(Value::as_array).into_iter().flatten();
    ["initContainers", "containers", "ephemeralContainers"]
        .into_iter()
        .flat_map(list)
        .filter_map(|c| c.get("image"))
        .chain(list("volumes").filter_map(|v| v.pointer("/image/reference")))
        .filter_map(Value::as_str)
}

/// A tenant's build becomes the tag's image for every pod of the node. So
/// the tag has to be one of the project's own, nothing outside the tenant's
/// namespaces may use it, and what reaches out of its namespace only where
/// the tenant may run a command in such a pod.
fn require_own_tag(
    env: &KubeEnv,
    api: &Api<'_>,
    p: &KubeImageLoadParams,
    built: &[ImageRef],
) -> Result<(), HelperError> {
    let KubeRole::Tenant(t) = &p.role else {
        return Ok(());
    };
    if let Some(i) = built
        .iter()
        .find(|i| !is_of_project(i.as_str(), p.project.as_str()))
    {
        return Err(denied(
            "kube:image_name",
            i.as_str(),
            format!(
                "{:?} is not in localhost/{}/, the images this caller may give to k3s",
                i.as_str(),
                p.project
            ),
        ));
    }
    let tags: BTreeSet<String> = built.iter().filter_map(|i| full_name(i.as_str())).collect();
    let specs = pod_specs(api)?;
    let mounted = judge::Mounted::of(specs.iter().map(|(_, s)| s), &RealHostFs);
    let roots = crate::ops::compose::host_roots(&env.rt);
    let bound = bound(api);
    for (o, spec) in &specs {
        let Some(tag) = named(spec).filter_map(full_name).find(|i| tags.contains(i)) else {
            continue;
        };
        if !in_scope(&p.role, &o.namespace) {
            return Err(denied(
                "kube:image_shared",
                &tag,
                format!("{tag:?} is the image of something outside this caller's namespaces too"),
            ));
        }
        let m = Some(&mounted);
        if !t.exec_privileged
            && judge::reaches_out(spec, &o.namespace, &bound, &RealHostFs, &roots, m)
        {
            return Err(denied(
                "kube:image_privileged",
                &tag,
                format!(
                    "{o} runs {tag:?} and reaches the host or has an identity in the cluster, \
                     and the grant has no exec_privileged"
                ),
            ));
        }
    }
    Ok(())
}

fn load(
    env: &KubeEnv,
    ctx: &CallContext<'_>,
    p: &KubeImageLoadParams,
) -> Result<KubeImagesResult, HelperError> {
    let o = ObjectRef {
        kind: p.kind.as_str().to_string(),
        namespace: p.namespace.to_string(),
        name: p.name.to_string(),
    };
    // The tags are judged and moved under the one lock.
    let name = LockName::parse(LOCK_NAME).map_err(|e| HelperError::internal(e.to_string()))?;
    let keys = KeySet::new().with(LockTarget::project(&name), LockMode::Ex);
    let _lock = env.rt.locker.scope(ctx, &keys)?;
    let api = env.open(&env.read)?;
    let (mut built, mut left) = (Vec::new(), Vec::new());
    for image in images(&api, &o, &p.uid)? {
        match crate::docker::built_image(&env.rt.programs, &image)? {
            Some(b) if b.project.as_deref() == Some(p.project.as_str()) => built.push((image, b)),
            _ => left.push(image),
        }
    }
    if built.is_empty() {
        return Err(HelperError::new(
            ErrorKind::NotFound,
            format!(
                "docker has no image of {o} that the project {} built: the `image` of a service \
                 with a `build` must be the one the workload names",
                p.project
            ),
        )
        .with("target", p.project.as_str()));
    }
    let tags: Vec<ImageRef> = built.iter().map(|(i, _)| i.clone()).collect();
    require_own_tag(env, &api, p, &tags)?;
    let dir = env.records.scratch()?;
    let images = built
        .into_iter()
        .map(|(image, was)| {
            around(env, image, |i| {
                let docker = crate::docker::docker(&env.rt.programs)?;
                let save = crate::docker::cmd(docker)
                    .lits(&["image", "save", "--output"])
                    .fd_child(dir.as_fd(), &Archive)
                    .and_then(|c| c.end_of_options().arg(i))
                    .map_err(argv_err)?;
                let moved = moving(&save).and_then(|c| Ok(c.success()?)).and_then(|_| {
                    // Docker has no lock of ours: another build may have
                    // taken the tag since it was judged.
                    if crate::docker::built_image(&env.rt.programs, i)?.as_ref() != Some(&was) {
                        return Err(HelperError::new(
                            ErrorKind::Conflict,
                            format!("docker has another image as {:?} by now", i.as_str()),
                        )
                        .with("reason", "changed"));
                    }
                    let c = k3s(env, &["ctr", "--namespace", "k8s.io", "images", "import"])?
                        .fd_child(dir.as_fd(), &Archive)
                        .map_err(argv_err)?;
                    Ok(moving(&c)?.success()?)
                });
                // One name, under one lock: what a killed helper left is
                // overwritten by the next load.
                let _ = rustix::fs::unlinkat(&dir, Archive::NAME, AtFlags::empty());
                moved.map(drop)
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(KubeImagesResult { images, left })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tag_has_one_name() {
        for (image, want) in [
            ("web", Some("docker.io/library/web:latest")),
            ("docker.io/web", Some("docker.io/library/web:latest")),
            ("index.docker.io/web:2", Some("docker.io/library/web:2")),
            ("me/web:2", Some("docker.io/me/web:2")),
            ("registry:5000/web", Some("registry:5000/web:latest")),
            ("localhost/web/a:V1", Some("localhost/web/a:V1")),
            ("web:2@sha256:ab", Some("docker.io/library/web:2")),
            ("web@sha256:ab", None),
        ] {
            assert_eq!(full_name(image).as_deref(), want, "{image}");
        }
    }

    #[test]
    fn a_projects_repository_is_its_own() {
        for (image, want) in [
            ("localhost/web/app:latest", true),
            ("localhost/web", true),
            ("localhost/web2/app", false),
            ("localhost/other/web", false),
            ("localhost:5000/web/app", false),
            ("web/app", false),
            ("docker.io/localhost/web", false),
            ("rancher/mirrored-pause:3.6", false),
        ] {
            assert_eq!(is_of_project(image, "web"), want, "{image}");
        }
    }

    #[test]
    fn every_image_of_a_pod_is_named() {
        let spec = serde_json::json!({
            "initContainers": [{"image": "a"}], "containers": [{"image": "b"}, {}],
            "ephemeralContainers": [{"image": "c"}],
            "volumes": [{"name": "v", "image": {"reference": "d"}}, {"name": "w"}]});
        assert_eq!(named(&spec).collect::<Vec<_>>(), ["a", "b", "c", "d"]);
    }
}
