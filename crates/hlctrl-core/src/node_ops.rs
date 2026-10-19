//! Node-scoped helper ops that name no service and no dataset: the docker
//! image surface (`docker.image_ls`, `docker.df`, `docker.image_prune`),
//! `docker.exec` into an already-resolved container, and `lock.status`.
//!
//! The caller names a node of the inventory; it is a lookup key, never a
//! host. Every value a caller adds becomes the helper's own newtype in this
//! module's `parse_*` functions before anything is sent.

use std::time::Instant;

use hlctrl_priv::proto::docker_ops::{
    ContainerRef, DfResult, DockerDf, DockerExec, DockerImageLs, DockerImagePrune, EXEC_ARGV_MAX,
    ExecArg, ExecOutputMax, ExecParams, ExecTimeoutSecs, ExecUser, ExecWorkdir, ImagePruneParams,
    ImagePruneResult, ImageRow, PruneHours, PruneMode,
};
use hlctrl_priv::proto::ops::{
    LockHolder, LockKind, LockRef, LockStatus, LockStatusParams, NoParams,
};
use hlctrl_priv::proto::types::LockName;
use hlctrl_priv::proto::zfs_ops::Dataset;
use serde::Serialize;

use crate::error::{HlError, Result, holder_age};
use crate::fs::resolve::reject_wildcard;
use crate::inventory::Inventory;
use crate::priv_client::{PrivClient, StreamBuffers};
use crate::ssh::SshRunner;

/// The helper client of the enabled inventory node `node`.
///
/// # Errors
///
/// [`HlError::UnknownNode`] for a name that is not an enabled node.
pub fn node_client(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
) -> Result<PrivClient> {
    let entry = inv
        .get(node)
        .filter(|e| e.enabled)
        .ok_or_else(|| HlError::UnknownNode {
            node: node.to_string(),
        })?;
    Ok(runner.priv_client(&entry.ssh_host, user))
}

/// What `docker.image_prune` removes, from the caller's one optional number:
/// dangling images without it, every unused image older than that many hours
/// with it.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for hours outside the helper's range.
pub fn prune_mode(unused_older_than_hours: Option<u32>) -> Result<PruneMode> {
    match unused_older_than_hours {
        None => Ok(PruneMode::Dangling),
        Some(h) => PruneHours::parse(h)
            .map(PruneMode::UnusedOlderThan)
            .map_err(|e| HlError::InvalidInput {
                message: e.to_string(),
            }),
    }
}

/// The images on a node (`docker.image_ls`).
///
/// # Errors
///
/// [`HlError::UnknownNode`]; the helper's errors (`unreachable`,
/// `helper_unavailable`, ...) as they are.
pub async fn docker_image_ls(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
) -> Result<Vec<ImageRow>> {
    node_client(runner, inv, user, node)?
        .call::<DockerImageLs>(&NoParams {})
        .await
}

/// Docker's disk usage on a node (`docker.df`).
///
/// # Errors
///
/// As [`docker_image_ls`].
pub async fn docker_df(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
) -> Result<DfResult> {
    node_client(runner, inv, user, node)?
        .call::<DockerDf>(&NoParams {})
        .await
}

/// Remove images on a node (`docker.image_prune`). IRREVERSIBLE. Images
/// only: never volumes, containers or networks.
///
/// # Errors
///
/// As [`docker_image_ls`].
pub async fn docker_image_prune(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    mode: PruneMode,
) -> Result<ImagePruneResult> {
    node_client(runner, inv, user, node)?
        .call::<DockerImagePrune>(&ImagePruneParams { mode })
        .await
}

/// What [`docker_exec`] runs in the container: every value already the
/// helper's own newtype (build one with [`exec_request`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecRequest {
    /// 1..=[`EXEC_ARGV_MAX`] elements; run as argv, never through a shell.
    pub argv: Vec<ExecArg>,
    pub user: Option<ExecUser>,
    pub workdir: Option<ExecWorkdir>,
    /// `None` is the helper's default (`limits::EXEC_TIMEOUT_DEFAULT_SECS`).
    pub timeout_secs: Option<ExecTimeoutSecs>,
    /// `None` is the helper's default (`limits::EXEC_OUTPUT_DEFAULT`).
    pub max_output_bytes: Option<ExecOutputMax>,
}

/// The caller's raw values as an [`ExecRequest`].
///
/// # Errors
///
/// [`HlError::InvalidInput`] for an empty argv or one over
/// [`EXEC_ARGV_MAX`] elements, an element, user or workdir the helper's
/// newtype refuses, or a timeout or output cap outside the helper's range.
/// Nothing is stripped or rewritten: a bad value is refused whole.
pub fn exec_request(
    argv: &[String],
    user: Option<&str>,
    workdir: Option<&str>,
    timeout_secs: Option<u32>,
    max_output_bytes: Option<u32>,
) -> Result<ExecRequest> {
    fn invalid(e: impl std::fmt::Display) -> HlError {
        HlError::InvalidInput {
            message: e.to_string(),
        }
    }
    if argv.is_empty() || argv.len() > EXEC_ARGV_MAX {
        return Err(invalid(format_args!(
            "argv must have 1 to {EXEC_ARGV_MAX} elements"
        )));
    }
    Ok(ExecRequest {
        argv: argv
            .iter()
            .map(|a| ExecArg::parse(a).map_err(invalid))
            .collect::<Result<_>>()?,
        user: user
            .map(|u| ExecUser::parse(u).map_err(invalid))
            .transpose()?,
        workdir: workdir
            .map(|w| ExecWorkdir::parse(w).map_err(invalid))
            .transpose()?,
        timeout_secs: timeout_secs
            .map(|t| ExecTimeoutSecs::parse(t).map_err(invalid))
            .transpose()?,
        max_output_bytes: max_output_bytes
            .map(|m| ExecOutputMax::parse(m).map_err(invalid))
            .transpose()?,
    })
}

/// How a [`docker_exec`] ended. `stdout` and `stderr` are the bytes the
/// helper streamed, exactly: nothing is trimmed, split or decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerExecResult {
    /// The command's exit code, or 128 + signal; for a killed run, how the
    /// killed `docker exec` ended.
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// The helper killed the run at its timeout.
    pub timed_out: bool,
    /// The helper killed the run at its output cap; `stdout` and `stderr`
    /// together hold exactly the cap's bytes.
    pub truncated: bool,
    /// Wall time of the call, as the controller measured it.
    pub duration_ms: u64,
}

/// Run `req` in `container` on `node` (`docker.exec`, no stdin).
///
/// `container` must be a container this codebase resolved itself (the name
/// discovery returned, or an id from `docker.ps`), never the caller's
/// string; the helper resolves it to an id against `docker ps -a`.
///
/// # Errors
///
/// [`HlError::UnknownNode`]; the helper's errors (`not_found`, `denied` for
/// `exec_into_privileged`, `unreachable`, `helper_unavailable`, ...) as they
/// are. A run killed at its timeout or output cap is not an error: see
/// [`DockerExecResult::timed_out`] and [`DockerExecResult::truncated`].
pub async fn docker_exec(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    container: ContainerRef,
    req: ExecRequest,
) -> Result<DockerExecResult> {
    let client = node_client(runner, inv, user, node)?;
    let params = ExecParams {
        container,
        argv: req.argv,
        user: req.user,
        workdir: req.workdir,
        stdin: false,
        timeout_secs: req.timeout_secs,
        max_output_bytes: req.max_output_bytes,
    };
    let mut out = StreamBuffers::default();
    let started = Instant::now();
    let r = client
        .call_streaming::<DockerExec>(&params, None, &mut out)
        .await?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(DockerExecResult {
        exit_code: r.exit_code,
        stdout: out.out,
        stderr: out.err,
        timed_out: r.timed_out,
        truncated: r.truncated,
        duration_ms,
    })
}

/// A held lock with how long it has been held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeldLock {
    #[serde(flatten)]
    pub lock: LockHolder,
    /// e.g. `3m12s`, when the holder recorded when it took the lock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age: Option<String>,
}

/// The filter of a `lock.status` call: project directory names and dataset
/// names, each at most once. Empty is every lock.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a project that is not a lock name, a dataset
/// that is not a canonical dataset name, or more than 4096 keys.
pub fn lock_filter(projects: &[String], datasets: &[String]) -> Result<Option<Vec<LockRef>>> {
    let invalid = |e: String| HlError::InvalidInput { message: e };
    let mut keys = Vec::new();
    for p in projects {
        reject_wildcard("project", p)?;
        let name = LockName::parse(p).map_err(|e| invalid(e.to_string()))?;
        keys.push(LockRef {
            kind: LockKind::Project,
            // The helper spells project keys lowercased (§9.2).
            name: name.as_str().to_ascii_lowercase(),
        });
    }
    for d in datasets {
        let d = Dataset::parse(d).map_err(|e| invalid(e.to_string()))?;
        keys.push(LockRef {
            kind: LockKind::Dataset,
            name: d.to_string(),
        });
    }
    keys.sort();
    keys.dedup();
    if keys.len() > 4096 {
        return Err(invalid("at most 4096 keys".to_string()));
    }
    Ok((!keys.is_empty()).then_some(keys))
}

/// Every flock the node's helper sees held (`lock.status`), or those on the
/// `filter`'s keys. Read-only: takes no lock.
///
/// # Errors
///
/// As [`docker_image_ls`].
pub async fn lock_status(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    filter: Option<Vec<LockRef>>,
) -> Result<Vec<HeldLock>> {
    let held = node_client(runner, inv, user, node)?
        .call::<LockStatus>(&LockStatusParams { keys: filter })
        .await?;
    let now = chrono::Utc::now();
    Ok(held
        .into_iter()
        .map(|lock| HeldLock {
            age: lock.since.as_deref().and_then(|s| holder_age(s, now)),
            lock,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use hlctrl_priv::proto::docker_ops::{DfRow, ExecResult};
    use hlctrl_priv::proto::ops::{Holder, HolderTool, LockMode};
    use hlctrl_priv::proto::stream::{STREAM_ERR, STREAM_OUT};
    use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

    use super::*;
    use crate::priv_client::testing::FakeHelper;

    fn inv() -> Inventory {
        Inventory::from_str(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    \
             docker_root: /srv\n    zfs: false\n    enabled: true\n  \
             off:\n    ssh_host: off-host\n    ssh_user: admin\n    docker_root: /srv\n    \
             zfs: false\n    enabled: false\n",
        )
        .unwrap()
    }

    fn image(tag: &str) -> ImageRow {
        ImageRow {
            id: "sha256:abc".into(),
            repository: "nginx".into(),
            tag: tag.into(),
            digest: "sha256:def".into(),
            created_at: "2026-01-01 00:00:00 +0000 UTC".into(),
            size: "190MB".into(),
        }
    }

    #[tokio::test]
    async fn image_ls_and_df_return_what_the_helper_says() {
        let h = FakeHelper::new();
        h.on::<DockerImageLs, _>(|_| Ok(vec![image("1.27")]));
        h.on::<DockerDf, _>(|_| {
            Ok(DfResult {
                images: DfRow {
                    total: "4".into(),
                    active: "2".into(),
                    size: "1GB".into(),
                    reclaimable: "500MB".into(),
                },
                ..Default::default()
            })
        });
        let rows = docker_image_ls(&h, &inv(), "hlctrl", "charlie")
            .await
            .unwrap();
        assert_eq!(rows[0].tag, "1.27");
        let df = docker_df(&h, &inv(), "hlctrl", "charlie").await.unwrap();
        assert_eq!(df.images.reclaimable, "500MB");
    }

    #[tokio::test]
    async fn an_unknown_or_disabled_node_is_unknown_node_and_nothing_is_called() {
        let h = FakeHelper::new();
        for node in ["nope", "off", "charlie*"] {
            let e = docker_df(&h, &inv(), "hlctrl", node).await.unwrap_err();
            assert!(matches!(e, HlError::UnknownNode { .. }), "{node}: {e:?}");
        }
        assert!(h.calls().is_empty());
    }

    #[tokio::test]
    async fn image_prune_sends_the_mode_and_keeps_a_helper_refusal_typed() {
        let h = FakeHelper::new();
        h.on::<DockerImagePrune, _>(|p| {
            assert_eq!(
                p.mode,
                PruneMode::UnusedOlderThan(PruneHours::parse(72).unwrap())
            );
            Ok(ImagePruneResult {
                deleted: vec!["sha256:abc".into()],
                untagged: vec![],
                space_reclaimed: "1.2GB".into(),
            })
        });
        let mode = prune_mode(Some(72)).unwrap();
        let out = docker_image_prune(&h, &inv(), "hlctrl", "charlie", mode)
            .await
            .unwrap();
        assert_eq!(out.space_reclaimed, "1.2GB");

        h.on::<DockerImagePrune, _>(|_| Err(HelperError::new(ErrorKind::Denied, "no docker")));
        let e = docker_image_prune(&h, &inv(), "hlctrl", "charlie", PruneMode::Dangling)
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|a| (*a).to_string()).collect()
    }

    fn exec_req(argv: &[&str]) -> ExecRequest {
        exec_request(&strings(argv), None, None, None, None).unwrap()
    }

    fn container() -> ContainerRef {
        ContainerRef::parse("abc123").unwrap()
    }

    #[tokio::test]
    async fn exec_sends_our_container_and_keeps_output_bytes_exact() {
        let h = FakeHelper::new();
        h.on_ctx::<DockerExec, _>(|ctx, p| {
            assert_eq!(p.container.as_str(), "abc123");
            let argv: Vec<&str> = p.argv.iter().map(ExecArg::as_str).collect();
            assert_eq!(argv, ["sh", "-c", "echo hi"]);
            assert_eq!(p.user.as_ref().map(ExecUser::as_str), Some("www-data"));
            assert_eq!(p.workdir.as_ref().map(ExecWorkdir::as_str), Some("/app"));
            assert_eq!(p.timeout_secs.map(ExecTimeoutSecs::get), Some(5));
            assert_eq!(p.max_output_bytes.map(ExecOutputMax::get), Some(4096));
            assert!(!p.stdin);
            ctx.write_output(STREAM_OUT, b"a \r\r\n")?;
            ctx.write_output(STREAM_ERR, b"\twarn ")?;
            ctx.write_output(STREAM_OUT, b"\n\n")?;
            Ok(ExecResult {
                exit_code: 2,
                timed_out: false,
                truncated: false,
            })
        });
        let req = exec_request(
            &strings(&["sh", "-c", "echo hi"]),
            Some("www-data"),
            Some("/app"),
            Some(5),
            Some(4096),
        )
        .unwrap();
        let out = docker_exec(&h, &inv(), "hlctrl", "charlie", container(), req)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 2);
        assert_eq!(out.stdout, b"a \r\r\n\n\n", "no byte trimmed");
        assert_eq!(out.stderr, b"\twarn ");
        assert!(!out.timed_out && !out.truncated);
        assert_eq!(h.calls_of(Method::DockerExec).len(), 1);
    }

    #[tokio::test]
    async fn exec_reports_timeout_and_truncation_and_keeps_errors_typed() {
        let h = FakeHelper::new();
        h.on::<DockerExec, _>(|_| {
            Ok(ExecResult {
                exit_code: 143,
                timed_out: true,
                truncated: false,
            })
        });
        let out = docker_exec(&h, &inv(), "hlctrl", "charlie", container(), exec_req(&["x"]))
            .await
            .unwrap();
        assert!(out.timed_out && !out.truncated);
        assert_eq!(out.exit_code, 143);

        h.on::<DockerExec, _>(|_| {
            Ok(ExecResult {
                exit_code: 0,
                timed_out: false,
                truncated: true,
            })
        });
        let out = docker_exec(&h, &inv(), "hlctrl", "charlie", container(), exec_req(&["x"]))
            .await
            .unwrap();
        assert!(out.truncated && !out.timed_out);

        h.on::<DockerExec, _>(|_| Err(HelperError::new(ErrorKind::Denied, "privileged")));
        let e = docker_exec(&h, &inv(), "hlctrl", "charlie", container(), exec_req(&["x"]))
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");

        h.on::<DockerExec, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "gone")));
        let e = docker_exec(&h, &inv(), "hlctrl", "charlie", container(), exec_req(&["x"]))
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");

        let calls = h.calls().len();
        let e = docker_exec(&h, &inv(), "hlctrl", "off", container(), exec_req(&["x"]))
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::UnknownNode { .. }), "{e:?}");
        assert_eq!(h.calls().len(), calls, "nothing called for an unknown node");
    }

    #[test]
    fn exec_request_refuses_bad_values_whole() {
        let ok = exec_request(&strings(&["ls", " -la "]), None, None, None, None).unwrap();
        assert_eq!(ok.argv[1].as_str(), " -la ", "kept as given");
        let too_many = vec!["x".to_string(); EXEC_ARGV_MAX + 1];
        let ls = || strings(&["ls"]);
        type Case<'a> = (
            Vec<String>,
            Option<&'a str>,
            Option<&'a str>,
            Option<u32>,
            Option<u32>,
        );
        let cases: Vec<Case<'_>> = vec![
            (vec![], None, None, None, None),
            (too_many, None, None, None, None),
            (strings(&["a\0b"]), None, None, None, None),
            (strings(&[""]), None, None, None, None),
            (ls(), Some("-u"), None, None, None),
            (ls(), None, Some("rel"), None, None),
            (ls(), None, None, Some(0), None),
            (ls(), None, None, Some(3601), None),
            (ls(), None, None, None, Some(0)),
            (ls(), None, None, None, Some(16 * 1024 * 1024 + 1)),
        ];
        for (argv, user, workdir, t, m) in cases {
            let r = exec_request(&argv, user, workdir, t, m);
            assert!(
                matches!(r, Err(HlError::InvalidInput { .. })),
                "{user:?} {workdir:?} {t:?} {m:?}: {r:?}"
            );
        }
    }

    #[test]
    fn prune_mode_is_dangling_or_a_bounded_age() {
        assert_eq!(prune_mode(None).unwrap(), PruneMode::Dangling);
        assert!(prune_mode(Some(1)).is_ok());
        assert!(prune_mode(Some(8760)).is_ok());
        for bad in [0, 8761] {
            assert!(matches!(
                prune_mode(Some(bad)),
                Err(HlError::InvalidInput { .. })
            ));
        }
    }

    #[test]
    fn lock_filter_builds_the_helpers_keys_and_refuses_bad_names() {
        assert_eq!(lock_filter(&[], &[]).unwrap(), None);
        let f = lock_filter(&["MyApp".into()], &["tank/app".into()])
            .unwrap()
            .unwrap();
        assert_eq!(f.len(), 2);
        assert!(
            f.iter()
                .any(|k| k.kind == LockKind::Project && k.name == "myapp")
        );
        assert!(
            f.iter()
                .any(|k| k.kind == LockKind::Dataset && k.name == "tank/app")
        );
        assert!(lock_filter(&["a/b".into()], &[]).is_err());
        assert!(lock_filter(&["*".into()], &[]).is_err());
        assert!(lock_filter(&[], &["tank//app".into()]).is_err());
        assert!(lock_filter(&[], &["tank/*".into()]).is_err());
    }

    #[tokio::test]
    async fn lock_status_reports_holders_with_their_age() {
        let h = FakeHelper::new();
        h.on::<LockStatus, _>(|p| {
            assert_eq!(p.keys.as_ref().map(Vec::len), Some(1));
            Ok(vec![LockHolder {
                key: LockRef {
                    kind: LockKind::Project,
                    name: "myapp".into(),
                },
                mode: LockMode::Ex,
                pid: 412,
                peer_uid: Some(991),
                holder: Some(Holder {
                    tool: HolderTool::Mcp,
                    op: "file.write".into(),
                    reason: Some("edit".into()),
                }),
                since: Some("2020-01-01T00:00:00Z".into()),
            }])
        });
        let filter = lock_filter(&["myapp".into()], &[]).unwrap();
        let held = lock_status(&h, &inv(), "hlctrl", "charlie", filter)
            .await
            .unwrap();
        assert_eq!(held.len(), 1);
        assert!(held[0].age.is_some());
        let v = serde_json::to_value(&held[0]).unwrap();
        assert_eq!(v["key"]["name"], "myapp");
        assert_eq!(v["holder"]["op"], "file.write");
        assert_eq!(v["pid"], 412);
        assert!(v["age"].is_string());
        assert_eq!(h.calls_of(Method::LockStatus).len(), 1);
    }

    #[tokio::test]
    async fn lock_status_with_nothing_held_is_empty() {
        let h = FakeHelper::new();
        h.on::<LockStatus, _>(|p| {
            assert!(p.keys.is_none());
            Ok(vec![])
        });
        assert!(
            lock_status(&h, &inv(), "hlctrl", "charlie", None)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
