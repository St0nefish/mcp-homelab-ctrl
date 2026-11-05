//! Node-scoped helper ops that name no service and no dataset: the docker
//! image surface (`docker.image_ls`, `docker.df`, `docker.image_prune`),
//! `docker.exec` into an already-resolved container, and `lock.status`.
//!
//! The caller names a node of the inventory; it is a lookup key, never a
//! host. Every value a caller adds becomes the helper's own newtype in this
//! module's `parse_*` functions before anything is sent.

use std::time::Instant;

use hlctrl_priv::proto::Method;
use hlctrl_priv::proto::docker_ops::{
    ContainerRef, DfResult, DockerDf, DockerExec, DockerImageLs, DockerImagePrune, EXEC_ARGV_MAX,
    ExecArg, ExecOutputMax, ExecParams, ExecTimeoutSecs, ExecUser, ExecWorkdir, ImagePruneParams,
    ImagePruneResult, ImageRow, PruneHours, PruneMode,
};
use hlctrl_priv::proto::ops::{
    HelperVersion, LockHolder, LockKind, LockRef, LockStatus, LockStatusParams, NoParams, Platform,
    UpdateState,
};
use hlctrl_priv::proto::types::LockName;
use hlctrl_priv::proto::zfs_ops::Dataset;
use serde::Serialize;

use crate::error::{HlError, Result, holder_age};
use crate::fs::resolve::reject_wildcard;
use crate::helper_update::{NodeUpdate, Plan, UpdateOpts, plan, update_node};
use crate::inventory::Inventory;
use crate::priv_client::{PrivClient, StreamBuffers};
use crate::ssh::SshRunner;
use crate::types::ServiceMatch;

/// The helper client of the enabled inventory node `node`. A node marked
/// `helper: false` (a firewall) is refused before it is contacted.
///
/// # Errors
///
/// [`HlError::UnknownNode`] for a name that is not an enabled node;
/// [`HlError::NotFound`] (`data.reason: no_helper`) for a node marked
/// `helper: false`.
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
    if !entry.has_helper() {
        return Err(no_helper(node));
    }
    Ok(runner.priv_client(&entry.ssh_host, user))
}

/// The refusal of a node marked `helper: false`: `not_found`, with
/// `data.reason: no_helper` and the `node`.
pub fn no_helper(node: &str) -> HlError {
    let mut data = crate::error::ErrorData::new();
    data.insert("reason".into(), "no_helper".into());
    data.insert("node".into(), node.into());
    HlError::NotFound {
        message: format!("node {node} has no helper (`helper: false` in the inventory)"),
        data,
    }
}

/// `helper.update` to `target` on `node`'s helper, waiting for a started
/// update to finish ([`update_node`]: a helper at or past the target, or
/// with a version that is not `X.Y.Z`, is not sent the update).
///
/// # Errors
///
/// As [`node_client`]. The update's own failures are in the returned
/// [`NodeUpdate`].
pub async fn helper_update(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    target: &HelperVersion,
    opts: &UpdateOpts,
) -> Result<NodeUpdate> {
    let client = node_client(runner, inv, user, node)?;
    Ok(update_node(&client, target, opts).await)
}

/// What `node`'s helper is, and whether an update is in progress on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HelperStatus {
    /// The version the helper reports now (`meta.hello`, fetched fresh).
    pub helper_version: String,
    /// This server's own build version.
    pub client_version: String,
    /// The helper's version against this build's: `behind`, `current`,
    /// `ahead` or `unparseable`.
    pub plan: Plan,
    /// The platform the helper reports in `meta.hello`.
    pub platform: Platform,
    /// The update state (`helper.update_status`); `None` from a helper that
    /// does not serve that op (one that predates self-update).
    pub state: Option<UpdateState>,
    /// On NixOS, the upgrade unit's `ActiveState`, `SubState` and `Result`.
    pub detail: Option<String>,
    /// The filesystem the inventory declares for the node.
    pub filesystem: crate::fs::capability::Filesystem,
    /// Why `filesystem` and the binaries the helper reports in `meta.hello`
    /// disagree ([`crate::fs::capability::features_mismatch`]); `None` when
    /// they agree. A warning only: the features say what is installed, not
    /// where the project roots live.
    pub filesystem_warning: Option<String>,
}

/// `meta.hello` (fresh) and `helper.update_status` on `node`'s helper, set
/// against `client_version` (this build's). A helper that does not list
/// `helper.update_status` (or whose schema for it differs) still answers with
/// its version and `plan`; `state` and `detail` are then `None`.
///
/// # Errors
///
/// As [`node_client`]; the helper's or the transport's error otherwise.
pub async fn helper_status(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    client_version: &HelperVersion,
) -> Result<HelperStatus> {
    let client = node_client(runner, inv, user, node)?;
    let hello = client.fresh_hello().await?;
    let status = if hello.hello.has_op(Method::HelperUpdateStatus) {
        match client.update_status().await {
            Ok(s) => Some(s),
            Err(HlError::UnsupportedOperation { .. } | HlError::HelperSchemaMismatch { .. }) => {
                None
            }
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    // `node_client` resolved the node, so it is in the inventory.
    let filesystem = inv.get(node).map(|e| e.filesystem).unwrap_or_default();
    Ok(HelperStatus {
        filesystem,
        filesystem_warning: crate::fs::capability::features_mismatch(
            filesystem,
            &hello.hello.features,
        ),
        plan: plan(&hello.hello.helper_version, client_version),
        helper_version: hello.hello.helper_version.clone(),
        client_version: client_version.to_string(),
        platform: hello.hello.platform,
        state: status.as_ref().map(|s| s.state),
        detail: status.and_then(|s| s.detail),
    })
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
/// As [`node_client`]; the helper's errors (`unreachable`,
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
    /// How many occurrences of a known secret value the helper replaced with
    /// `<redacted>` in `stdout` and `stderr`.
    pub redactions: u32,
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
    // The env vars the controller judges secret, by name: the helper scrubs
    // their values (and those of the project's `secrets/`) from the output.
    // A container whose env cannot be read is not run in.
    let scrub_env = crate::inspect::secret_env_names(&client, &container).await?;
    let params = ExecParams {
        container,
        argv: req.argv,
        user: req.user,
        workdir: req.workdir,
        stdin: false,
        timeout_secs: req.timeout_secs,
        max_output_bytes: req.max_output_bytes,
        scrub_env,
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
        redactions: r.redactions,
        duration_ms,
    })
}

/// What a killed exec leaves behind, said in its response.
pub const EXEC_KILLED_NOTE: &str = "the helper killed the `docker exec` client; the command it \
                                    started inside the container may still be running";

/// The argv an exec's audit row records: the JSON array, cut to this many
/// bytes.
pub const EXEC_ARGV_RECORD_MAX: usize = 1024;

/// What an exec's changelog entry names in place of a program it may not
/// show.
pub const EXEC_PROGRAM_WITHHELD: &str = "<withheld>";

/// The longest `argv[0]` the changelog records; a longer one is withheld.
pub const EXEC_PROGRAM_MAX_BYTES: usize = 256;

/// The program an exec's changelog entry names: `argv[0]` alone, never the
/// arguments (which can carry a secret, and the changelog is a git
/// repository). An `argv[0]` holding a backtick, whitespace or a control
/// character would not render as one code span in the entry's markdown, so
/// it is [`EXEC_PROGRAM_WITHHELD`] instead; so is a missing one.
pub fn exec_changelog_program<S: AsRef<str>>(argv: &[S]) -> &str {
    match argv.first().map(AsRef::as_ref) {
        Some(p)
            if !p.is_empty()
                && p.len() <= EXEC_PROGRAM_MAX_BYTES
                && !p
                    .chars()
                    .any(|c| c == '`' || c.is_whitespace() || c.is_control()) =>
        {
            p
        }
        _ => EXEC_PROGRAM_WITHHELD,
    }
}

/// The subject of an exec's changelog entry: `<container>: <program>`
/// ([`exec_changelog_program`]). Nothing else of the argv.
pub fn exec_changelog_subject<S: AsRef<str>>(m: &ServiceMatch, argv: &[S]) -> String {
    format!("{}: {}", m.container, exec_changelog_program(argv))
}

/// `argv` as a JSON array, cut at a char boundary to
/// [`EXEC_ARGV_RECORD_MAX`] bytes with a trailing `…` when longer, and
/// whether it was cut. Cut-ness is decided against the original length: the
/// cut text plus `…` can itself be exactly [`EXEC_ARGV_RECORD_MAX`] bytes.
pub fn exec_cut_argv<S: AsRef<str>>(argv: &[S]) -> (String, bool) {
    let s = serde_json::json!(argv.iter().map(AsRef::as_ref).collect::<Vec<&str>>()).to_string();
    if s.len() <= EXEC_ARGV_RECORD_MAX {
        return (s, false);
    }
    let mut end = EXEC_ARGV_RECORD_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (format!("{}…", &s[..end]), true)
}

/// Whether a failed exec may have run its command: false only for a refusal
/// made before the helper started `docker exec` (bad input, not found,
/// denied, out of scope, this server's own container, a busy lock, a helper
/// schema mismatch refused client-side, a node that was never reached).
/// `Unreachable` counts as run only when `outcome_unknown` says the
/// connection was lost after the request was sent.
pub fn exec_may_have_run(e: &HlError) -> bool {
    if let HlError::Unreachable {
        outcome_unknown, ..
    } = e
    {
        return *outcome_unknown;
    }
    !matches!(
        e,
        HlError::NotFound { .. }
            | HlError::HelperSchemaMismatch { .. }
            | HlError::Ambiguous { .. }
            | HlError::ReasonRequired
            | HlError::Schema { .. }
            | HlError::InvalidInput { .. }
            | HlError::Denied { .. }
            | HlError::SelfTarget { .. }
            | HlError::ForbiddenByGrant { .. }
            | HlError::UnknownNode { .. }
            | HlError::Locked { .. }
            | HlError::Busy { .. }
            | HlError::UnsupportedOperation { .. }
    )
}

/// The response body of an exec that ran in the container `m`. Bytes become
/// text here, at the edge, and nowhere below: invalid UTF-8 is replaced
/// (U+FFFD), nothing is trimmed. `note` is present only for a killed run.
pub fn exec_response_body(
    m: &ServiceMatch,
    out: &DockerExecResult,
    changelog: serde_json::Value,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "node": m.node,
        "service": m.service,
        "container": m.container,
        "exit_code": out.exit_code,
        "stdout": String::from_utf8_lossy(&out.stdout),
        "stderr": String::from_utf8_lossy(&out.stderr),
        "timed_out": out.timed_out,
        "truncated": out.truncated,
        "redactions": out.redactions,
        "duration_ms": out.duration_ms,
        "changelog": changelog,
    });
    if out.timed_out || out.truncated {
        body["note"] = serde_json::json!(EXEC_KILLED_NOTE);
    }
    body
}

/// Run an exec in the resolved container `m` through `run` and record it in
/// the changelog (`docker` / `exec`, subject `<container>: <program>`, the
/// program being [`exec_changelog_program`], never the arguments), the one
/// path both the CLI and the MCP server take.
///
/// `run` is the call itself (the caller's own gate, then [`docker_exec`]).
/// A failed call that [`exec_may_have_run`] is still recorded, its subject
/// suffixed `(outcome unknown: the call failed)`, and its error returned
/// unchanged. A completed call is recorded and answered with
/// [`exec_response_body`].
///
/// # Errors
///
/// Whatever `run` returns, as it is.
pub async fn run_recorded_exec(
    cfg: &crate::config::Config,
    git: &crate::git::GitRepo,
    guard: &tokio::sync::RwLock<()>,
    m: &ServiceMatch,
    argv: &[String],
    reason: Option<&str>,
    run: impl std::future::Future<Output = Result<DockerExecResult>>,
) -> Result<serde_json::Value> {
    let subject = exec_changelog_subject(m, argv);
    let out = match run.await {
        Ok(out) => out,
        Err(e) => {
            // The command may have run (the session dropped, the helper
            // failed mid-run): record it, outcome unknown.
            if exec_may_have_run(&e) {
                let subject = format!("{subject} (outcome unknown: the call failed)");
                crate::changelog::log_change(
                    cfg,
                    git,
                    guard,
                    crate::changelog::ChangeRecord {
                        area: "docker",
                        op: "exec",
                        node: &m.node,
                        subject: &subject,
                    },
                    reason,
                    crate::changelog::EntryMode::Write,
                )
                .await;
            }
            return Err(e);
        }
    };
    let changelog = crate::changelog::log_change(
        cfg,
        git,
        guard,
        crate::changelog::ChangeRecord {
            area: "docker",
            op: "exec",
            node: &m.node,
            subject: &subject,
        },
        reason,
        crate::changelog::EntryMode::Write,
    )
    .await;
    Ok(exec_response_body(m, &out, changelog))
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
    use hlctrl_priv::proto::docker_ops::{DfRow, DockerContainerDetail, ExecResult};
    use hlctrl_priv::proto::ops::{Holder, HolderTool, LockMode};
    use hlctrl_priv::proto::stream::{STREAM_ERR, STREAM_OUT};
    use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

    use super::*;
    use crate::priv_client::testing::FakeHelper;

    fn inv() -> Inventory {
        Inventory::from_str(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    \
             docker_root: /srv\n    enabled: true\n  \
             off:\n    ssh_host: off-host\n    ssh_user: admin\n    docker_root: /srv\n    \
             enabled: false\n",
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
    async fn helper_status_of_a_helper_without_update_status_has_no_state() {
        use hlctrl_priv::proto::ops::{HelperUpdateStatus, HelperUpdateStatusResult, UpdateState};
        let target = HelperVersion::parse("0.2.0").unwrap();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        let st = helper_status(&h, &inv(), "hlctrl", "charlie", &target)
            .await
            .unwrap();
        assert_eq!(st.helper_version, "0.1.0");
        assert_eq!(st.plan, Plan::Behind);
        assert_eq!(st.state, None);
        assert_eq!(st.detail, None);
        assert!(h.calls_of(Method::HelperUpdateStatus).is_empty());

        h.on::<HelperUpdateStatus, _>(|_| {
            Ok(HelperUpdateStatusResult {
                platform: hlctrl_priv::proto::ops::Platform::Debian,
                state: UpdateState::Idle,
                installed_version: "0.1.0".into(),
                detail: Some("d".into()),
            })
        });
        let st = helper_status(&h, &inv(), "hlctrl", "charlie", &target)
            .await
            .unwrap();
        assert_eq!(st.state, Some(UpdateState::Idle));
        assert_eq!(st.detail.as_deref(), Some("d"));
    }

    /// A node marked `helper: false` is refused by every node op before it
    /// is contacted, with the same `not_found` / `no_helper` the CLI and the
    /// tools surface.
    #[tokio::test]
    async fn a_helper_less_node_is_refused_before_any_call() {
        let inv = Inventory::from_str(
            "nodes:\n  pfsense:\n    ssh_host: gate01\n    ssh_user: admin\n    \
             context: null\n    docker_root: null\n    helper: false\n    enabled: true\n",
        )
        .unwrap();
        let h = FakeHelper::new();
        let target = HelperVersion::parse("0.2.0").unwrap();
        let check = |e: HlError| {
            let body = crate::error::envelope(&e);
            assert_eq!(body["error"], "not_found", "{body}");
            assert_eq!(body["data"]["reason"], "no_helper", "{body}");
            assert_eq!(body["data"]["node"], "pfsense", "{body}");
        };
        check(
            helper_update(
                &h,
                &inv,
                "hlctrl",
                "pfsense",
                &target,
                &UpdateOpts::default(),
            )
            .await
            .unwrap_err(),
        );
        check(
            helper_status(&h, &inv, "hlctrl", "pfsense", &target)
                .await
                .unwrap_err(),
        );
        check(
            docker_image_ls(&h, &inv, "hlctrl", "pfsense")
                .await
                .unwrap_err(),
        );
        assert!(h.calls().is_empty());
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

    /// The changelog names the program only; one that would break the
    /// entry's code span is withheld.
    #[test]
    fn exec_changelog_program_is_argv0_or_withheld() {
        assert_eq!(
            exec_changelog_program(&["psql", "postgres://u:secret@db/x"]),
            "psql"
        );
        assert_eq!(exec_changelog_program(&["/usr/bin/env"]), "/usr/bin/env");
        for bad in [
            "a`b", "a b", "a\tb", "a\nb", "a\u{7}b", "a\u{85}b", "a\u{a0}b", "",
        ] {
            assert_eq!(
                exec_changelog_program(&[bad]),
                EXEC_PROGRAM_WITHHELD,
                "{bad:?}"
            );
        }
        let long = "a".repeat(EXEC_PROGRAM_MAX_BYTES + 1);
        assert_eq!(exec_changelog_program(&[long]), EXEC_PROGRAM_WITHHELD);
        let longest = "a".repeat(EXEC_PROGRAM_MAX_BYTES);
        assert_eq!(exec_changelog_program(&[longest.as_str()]), longest);
        assert_eq!(exec_changelog_program::<&str>(&[]), EXEC_PROGRAM_WITHHELD);
        assert_eq!(
            exec_changelog_subject(&matched(), &["sh", "-c", "echo $TOKEN"]),
            "app-web-1: sh"
        );
        assert_eq!(
            exec_changelog_subject(&matched(), &["x`y", "secret"]),
            "app-web-1: <withheld>"
        );
    }

    #[test]
    fn exec_cut_argv_is_the_json_array_cut_at_the_limit() {
        assert_eq!(
            exec_cut_argv(&["ls", "-la"]),
            (r#"["ls","-la"]"#.to_string(), false)
        );
        assert_eq!(exec_cut_argv(&["ls"]), (r#"["ls"]"#.to_string(), false));

        let long = "x".repeat(4096);
        let (cut, was_cut) = exec_cut_argv(&[long.as_str()]);
        assert!(was_cut);
        assert!(cut.ends_with('…'));
        assert_eq!(cut.len(), EXEC_ARGV_RECORD_MAX + '…'.len_utf8());

        // A cut never splits a multi-byte char: `é` is two bytes, and the
        // JSON opens with `["` so the limit lands inside one.
        let wide = "é".repeat(2048);
        let (cut, was_cut) = exec_cut_argv(&[wide.as_str()]);
        assert!(was_cut);
        assert!(cut.ends_with('…'));
        assert!(cut.len() <= EXEC_ARGV_RECORD_MAX + '…'.len_utf8());

        // Exactly the limit is not a cut: `["` and `"]` are four bytes.
        let exact = "y".repeat(EXEC_ARGV_RECORD_MAX - 4);
        let (text, was_cut) = exec_cut_argv(&[exact.as_str()]);
        assert!(!was_cut);
        assert_eq!(text.len(), EXEC_ARGV_RECORD_MAX);
    }

    #[test]
    fn exec_may_have_run_is_false_only_for_a_refusal_before_the_run() {
        let nf = || HlError::NotFound {
            data: Default::default(),
            message: "x".into(),
        };
        for refused in [
            nf(),
            HlError::ReasonRequired,
            HlError::InvalidInput {
                message: "x".into(),
            },
            HlError::Denied {
                message: "x".into(),
                data: Default::default(),
            },
            HlError::SelfTarget {
                message: "x".into(),
            },
            HlError::ForbiddenByGrant { op: "x".into() },
            HlError::UnknownNode { node: "x".into() },
            HlError::unreachable("charlie", "never reached"),
        ] {
            assert!(!exec_may_have_run(&refused), "{refused:?}");
        }
        let lost = HlError::Unreachable {
            node: "charlie".into(),
            message: "dropped".into(),
            outcome_unknown: true,
        };
        assert!(exec_may_have_run(&lost));
        assert!(exec_may_have_run(&HlError::ValidationFailed {
            message: "x".into(),
        }));
    }

    fn matched() -> ServiceMatch {
        ServiceMatch {
            project: "app".into(),
            service: "web".into(),
            node: "charlie".into(),
            container: "app-web-1".into(),
            state: "running".into(),
            status: "Up".into(),
            image: "img".into(),
            compose_path: "/srv/app/compose.yaml".into(),
            ports: vec![],
            root: None,
        }
    }

    fn result(timed_out: bool, truncated: bool) -> DockerExecResult {
        DockerExecResult {
            exit_code: 3,
            stdout: b"out \xff\n".to_vec(),
            stderr: b"err\n\n".to_vec(),
            timed_out,
            truncated,
            redactions: 0,
            duration_ms: 12,
        }
    }

    #[test]
    fn exec_response_body_has_the_documented_shape_and_a_note_only_for_a_kill() {
        let body = exec_response_body(
            &matched(),
            &result(false, false),
            serde_json::json!({"a": 1}),
        );
        assert_eq!(body["node"], "charlie");
        assert_eq!(body["service"], "web");
        assert_eq!(body["container"], "app-web-1");
        assert_eq!(body["exit_code"], 3);
        assert_eq!(body["stdout"], "out \u{fffd}\n", "lossy, nothing trimmed");
        assert_eq!(body["stderr"], "err\n\n");
        assert_eq!(body["timed_out"], false);
        assert_eq!(body["truncated"], false);
        assert_eq!(body["duration_ms"], 12);
        assert_eq!(body["changelog"], serde_json::json!({"a": 1}));
        assert!(body.get("note").is_none(), "{body}");

        for (t, c) in [(true, false), (false, true), (true, true)] {
            let body = exec_response_body(&matched(), &result(t, c), serde_json::json!({}));
            assert_eq!(body["note"], EXEC_KILLED_NOTE, "{t} {c}");
        }
    }

    #[tokio::test]
    async fn run_recorded_exec_answers_with_the_body_and_returns_a_failure_unchanged() {
        let cfg = crate::config::Config::with_state_root("/nonexistent");
        let git = crate::git::GitRepo::new(&cfg.state_root);
        let guard = tokio::sync::RwLock::new(());
        let argv = strings(&["ls"]);

        let body = run_recorded_exec(
            &cfg,
            &git,
            &guard,
            &matched(),
            &argv,
            Some("look around"),
            async { Ok(result(false, true)) },
        )
        .await
        .unwrap();
        assert_eq!(body["container"], "app-web-1");
        assert_eq!(body["note"], EXEC_KILLED_NOTE);
        // The state clone does not exist here: reported, not raised.
        assert_eq!(body["changelog"]["logged"], false);
        assert!(body["changelog"].get("error").is_some(), "{body}");

        let e = run_recorded_exec(&cfg, &git, &guard, &matched(), &argv, None, async {
            Err(HlError::Denied {
                message: "no".into(),
                data: Default::default(),
            })
        })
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
        h.with_container_env(&[]);
        h.on_ctx::<DockerExec, _>(|ctx, p| {
            assert_eq!(p.container.as_str(), "abc123");
            assert!(p.scrub_env.is_empty());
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
                redactions: 0,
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
    async fn exec_names_the_env_vars_it_judges_secret_and_never_their_values() {
        let h = FakeHelper::new();
        h.with_container_env(&[
            ("DB_PASSWORD", "hunter22"),
            ("API_TOKEN", "tok"),
            ("LOG_LEVEL", "debug"),
            ("EMPTY_SECRET", ""),
            ("DOTTED.NAME_KEY", "abcdefgh"),
        ]);
        h.on::<DockerExec, _>(|p| {
            let names: Vec<&str> = p.scrub_env.iter().map(|k| k.as_str()).collect();
            assert_eq!(names, ["DB_PASSWORD", "API_TOKEN", "DOTTED.NAME_KEY"]);
            Ok(ExecResult {
                exit_code: 0,
                timed_out: false,
                truncated: false,
                redactions: 3,
            })
        });
        let out = docker_exec(
            &h,
            &inv(),
            "hlctrl",
            "charlie",
            container(),
            exec_req(&["env"]),
        )
        .await
        .unwrap();
        assert_eq!(out.redactions, 3);
        let body = exec_response_body(&matched(), &out, serde_json::json!({}));
        assert_eq!(body["redactions"], 3);
        let sent = &h.calls_of(Method::DockerExec)[0].params;
        assert!(!sent.to_string().contains("hunter22"), "{sent}");
    }

    #[tokio::test]
    async fn exec_is_not_run_when_the_containers_env_cannot_be_read() {
        let h = FakeHelper::new();
        h.on::<DockerContainerDetail, _>(|_| {
            Err(HelperError::new(ErrorKind::NotFound, "no such container"))
        });
        let e = docker_exec(
            &h,
            &inv(),
            "hlctrl",
            "charlie",
            container(),
            exec_req(&["env"]),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        assert!(h.calls_of(Method::DockerExec).is_empty());
    }

    #[tokio::test]
    async fn exec_reports_timeout_and_truncation_and_keeps_errors_typed() {
        let h = FakeHelper::new();
        h.with_container_env(&[]);
        h.on::<DockerExec, _>(|_| {
            Ok(ExecResult {
                exit_code: 143,
                timed_out: true,
                truncated: false,
                redactions: 0,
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
                redactions: 0,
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
