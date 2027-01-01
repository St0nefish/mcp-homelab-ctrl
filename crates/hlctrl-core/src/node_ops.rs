//! Node-scoped helper ops that name no service and no dataset: the docker
//! image surface (`docker.image_ls`, `docker.df`, `docker.image_prune`),
//! the node's load (`system.stats`),
//! `docker.exec` into an already-resolved container, `compose.oneshot` in a
//! service of an already-resolved compose project, `compose.job_start` in one
//! of them (a detached run whose container is left behind), and `lock.status`.
//!
//! The caller names a node of the inventory; it is a lookup key, never a
//! host. Every value a caller adds becomes the helper's own newtype in this
//! module's `parse_*` functions before anything is sent.
//!
//! A destructive op of this module has a `*_preflight` beside it: the reads the
//! op resolves its target from, and none of the op. It locks nothing,
//! snapshots nothing, asks nothing and logs nothing, and a refusal the real
//! call would make comes back inside the result rather than as its error.

use crate::caller::CallerRole;
use hlctrl_priv::proto::role::Role;
use std::time::{Duration, Instant};

use hlctrl_priv::proto::Method;
use hlctrl_priv::proto::docker_ops::{
    ComposeJobStartParams, ComposeOneshot, ContainerParams, ContainerPath, ContainerRef,
    ContainerRemoveKind, ContainerRow, CopyInMode, CopyInParams, CopyInSize, DfResult,
    DockerContainerDetail, DockerDf, DockerExec, DockerImageLs, DockerImagePrune, EXEC_ARGV_MAX,
    ExecArg, ExecOutputMax, ExecParams, ExecTimeoutSecs, ExecUser, ExecWorkdir, ImagePruneParams,
    ImagePruneResult, ImageRow, JobStartResult, OneshotParams, PruneHours, PruneMode, PsFilter,
    VolumeDetail, VolumeLsResult, VolumeUser,
};
use hlctrl_priv::proto::ops::{
    HelperVersion, LockHolder, LockKind, LockRef, LockStatus, LockStatusParams, NoParams, Platform,
    UpdateState,
};
use hlctrl_priv::proto::role::VolumeName;
use hlctrl_priv::proto::stream::Sha256Hex;
use hlctrl_priv::proto::system_ops::{
    OutOfRange, SystemStats, SystemStatsParams, SystemStatsResult, TopCount, WindowSeconds,
};
use hlctrl_priv::proto::types::{LockName, ProjectName, ServiceName};
use hlctrl_priv::proto::zfs_ops::Dataset;
use hlctrl_priv::proto::{ErrorKind, HelperError};
use serde::Serialize;
use serde_json::Value;

use crate::error::{HlError, Result, envelope, holder_age};
use crate::fs::resolve::reject_wildcard;
use crate::helper_update::{NodeUpdate, Plan, UpdateOpts, plan, update_node};
use crate::inventory::Inventory;
use crate::priv_client::{PrivClient, StreamBuffers};
use crate::ssh::SshRunner;
use crate::types::ServiceMatch;
use crate::verify::PostState;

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

/// What `system.stats` may take beyond its window: `nvidia-smi` is given up on
/// after 10 seconds and may run twice past it, `docker ps` after 10, and the
/// scan of open GPU files after 3.
const STATS_OVERHEAD: Duration = Duration::from_secs(40);

/// The bound of a `system.stats` call that samples for `window`: the client's
/// own bound, extended by the window and [`STATS_OVERHEAD`].
fn stats_timeout(client: Option<Duration>, window: WindowSeconds) -> Option<Duration> {
    client.map(|t| t + Duration::from_secs(window.get().into()) + STATS_OVERHEAD)
}

/// A node's CPU, memory and GPU use (`system.stats`), sampled for `window`
/// seconds, with the `top` processes by memory and by GPU memory. An omitted
/// number is the helper protocol's default. The helper leaves the process
/// list out for a tenant.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a number outside its range, before anything
/// is sent; otherwise as [`docker_image_ls`].
pub async fn node_stats(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    window: Option<u32>,
    top: Option<u32>,
    caller: CallerRole,
) -> Result<SystemStatsResult> {
    let invalid = |e: OutOfRange| HlError::InvalidInput {
        message: e.to_string(),
    };
    let window_seconds = window
        .map(WindowSeconds::new)
        .transpose()
        .map_err(invalid)?
        .unwrap_or_default();
    let top = top
        .map(TopCount::new)
        .transpose()
        .map_err(invalid)?
        .unwrap_or_default();
    let client = node_client(runner, inv, user, node)?;
    let timeout = stats_timeout(client.call_timeout(), window_seconds);
    client
        .with_call_timeout(timeout)
        .call::<SystemStats>(&SystemStatsParams {
            role: caller.role_outside_projects(),
            window_seconds,
            top,
        })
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

/// Which volumes [`docker_volume_ls`] keeps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolumeFilter {
    /// Only volumes no container references.
    pub orphans_only: bool,
    /// Only volumes whose `com.docker.compose.project` label is exactly
    /// this.
    pub project: Option<String>,
}

impl VolumeFilter {
    /// The filter for the caller's raw values.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a project that is not a project name
    /// (a wildcard is refused, never expanded).
    pub fn new(orphans_only: bool, project: Option<&str>) -> Result<Self> {
        let project = match project {
            Some(p) => {
                reject_wildcard("project", p)?;
                Some(
                    ProjectName::parse(p)
                        .map_err(|e| HlError::InvalidInput {
                            message: e.to_string(),
                        })?
                        .as_str()
                        .to_string(),
                )
            }
            None => None,
        };
        Ok(Self {
            orphans_only,
            project,
        })
    }

    fn keeps(&self, v: &VolumeDetail) -> bool {
        (!self.orphans_only || v.orphan)
            && self
                .project
                .as_deref()
                .is_none_or(|p| v.project.as_deref() == Some(p))
    }
}

/// The volumes of a node (`docker.volume_ls`), narrowed by `filter`. The
/// helper's `truncated` is kept as it is.
///
/// # Errors
///
/// As [`docker_image_ls`]; `denied` (`tenant_scope`) for a tenant.
pub async fn docker_volume_ls(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    caller: CallerRole,
    include_size: bool,
    filter: &VolumeFilter,
) -> Result<VolumeLsResult> {
    let mut out = node_client(runner, inv, user, node)?
        .docker_volume_ls(include_size, &caller.role_outside_projects())
        .await?;
    out.volumes.retain(|v| filter.keeps(v));
    Ok(out)
}

/// A volume removed ([`docker_volume_remove`]) and what the node holds
/// afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumeRemoval {
    pub name: String,
    /// The volume's compose project label, when it had one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Whether a volume of that name is listed after the removal; `None`
    /// when the listing could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exists: Option<bool>,
    /// The volumes still labelled with the removed volume's project, for
    /// finding what else it left; empty for a volume with no project.
    pub residual: Vec<VolumeDetail>,
}

/// Remove volume `name` on a node (`docker.volume_remove`), then read the
/// node's volumes back for the post-state. IRREVERSIBLE: the volume's data
/// is gone. A volume any container mounts, running or stopped, is
/// `conflict` (reason `in_use`); `name` is only a lookup key into the
/// helper's own `docker volume ls`.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a name or project that is not valid or
/// holds a wildcard; as [`docker_image_ls`] otherwise. A failed read-back
/// is not an error: `exists` is `None`.
pub async fn docker_volume_remove(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    caller: CallerRole,
    name: &str,
    expect_project: Option<&str>,
) -> Result<VolumeRemoval> {
    let (wanted, expect) = volume_remove_names(name, expect_project)?;
    let client = node_client(runner, inv, user, node)?;
    // The project a tenant's role is confined to is the one it expects.
    let role = caller.role_for(expect.as_ref());
    let removed = client
        .docker_volume_remove(&wanted, expect.as_ref(), &role)
        .await?;
    // The read-back is the admin's listing; a tenant gets none.
    let (exists, residual) = match caller {
        CallerRole::Admin => match client.docker_volume_ls(false, &Role::Admin).await {
            Ok(after) => (
                Some(after.volumes.iter().any(|v| v.name == removed.name)),
                after
                    .volumes
                    .into_iter()
                    .filter(|v| removed.project.is_some() && v.project == removed.project)
                    .collect(),
            ),
            Err(_) => (None, Vec::new()),
        },
        CallerRole::Tenant(_) => (None, Vec::new()),
    };
    Ok(VolumeRemoval {
        name: removed.name,
        project: removed.project,
        exists,
        residual,
    })
}

/// Whether a [`docker_volume_remove`] preflight would remove the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeWould {
    /// The node would take the volume.
    Remove,
    /// The node would refuse: [`VolumeRemovePreflight::would_refuse` says
    /// why](VolumeRemovePreflight::would_refuse).
    Refuse,
}

/// What removing one docker volume would do, from the read the removal is
/// resolved from: the node's own volume listing, which is where the helper
/// resolves the name, reads its project label and sees which containers
/// mount it.
///
/// A preflight is a read. It never sends `docker.volume_remove`, opens no
/// lock, takes no snapshot, asks the admin nothing and writes no changelog
/// entry, so there is nothing to undo and no state left behind.
///
/// A refusal the real call would answer with is in
/// [`would_refuse`](Self::would_refuse), in that refusal's own envelope, and
/// the preflight itself is `Ok`: a preflight reports, it does not fail for
/// the thing it is checking. What the real call refuses of the *call* stays
/// an error: a name or project that is not valid (`invalid_input`, checked
/// before the node is asked, exactly as the removal checks it) and a name the
/// node does not list (`not_found`, which is what the removal answers for it).
///
/// The row is what `docker.volume_ls` reports. It has no mountpoint and no
/// arbitrary labels: docker's own listing is what the removal resolves from,
/// and a preflight adds no read of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumeRemovePreflight {
    /// The node the volume was looked up on.
    pub node: String,
    /// The volume's name, as the node lists it.
    pub name: String,
    /// The volume's driver.
    pub driver: String,
    /// docker's own size, when the listing carried one. A preflight does not
    /// ask docker to size the volume — that scan is slow, and the removal
    /// does not run it — so this is present only when the node reported a
    /// size without being asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    /// The `com.docker.compose.project` label, when the volume has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// The `com.docker.compose.volume` label: the volume's key in the
    /// compose file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compose_volume: Option<String>,
    /// Every container that mounts the volume, running or stopped.
    pub containers: Vec<VolumeUser>,
    /// More containers reference the volume than were listed.
    pub containers_truncated: bool,
    /// No container references the volume.
    pub orphan: bool,
    /// `remove` when the node would take the volume, `refuse` when it would
    /// not.
    pub would: VolumeWould,
    /// The refusal the real call would answer with, in its own envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_refuse: Option<Value>,
}

/// The caller's volume name and expected project as the helper's own
/// newtypes, refused the way [`docker_volume_remove`] refuses them: a
/// wildcard or a name docker would not accept is `invalid_input`, before any
/// node is asked. Both edges call this before they ask the admin anything, so
/// a call that cannot run never spends an approval.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn volume_remove_names(
    name: &str,
    expect_project: Option<&str>,
) -> Result<(VolumeName, Option<ProjectName>)> {
    reject_wildcard("volume", name)?;
    let wanted = VolumeName::parse(name).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let expect = match expect_project {
        Some(p) => {
            reject_wildcard("project", p)?;
            Some(ProjectName::parse(p).map_err(|e| HlError::InvalidInput {
                message: e.to_string(),
            })?)
        }
        None => None,
    };
    Ok((wanted, expect))
}

/// The `not_found` the helper answers for a name its own `docker volume ls`
/// does not list, so a preflight of a missing volume fails exactly as the
/// removal does.
fn volume_not_found(name: &str) -> HlError {
    let mut data = crate::error::ErrorData::new();
    data.insert("target".into(), name.into());
    HlError::NotFound {
        message: format!("volume {name:?} does not exist"),
        data,
    }
}

/// The helper's `conflict` / `project_mismatch`, judged from the label the
/// listing reports instead of from `volume inspect`.
fn volume_project_mismatch(node: &str, name: &str, found: Option<&str>, expect: &str) -> HlError {
    HlError::Helper {
        node: node.to_string(),
        error: Box::new(
            HelperError::new(
                ErrorKind::Conflict,
                format!(
                    "volume {name} belongs to compose project {}, not {expect}",
                    found.unwrap_or("(none)")
                ),
            )
            .with("reason", "project_mismatch")
            .with("target", name),
        ),
    }
}

/// The helper's `conflict` / `in_use`, naming the containers that mount the
/// volume and, apart, the ones running.
fn volume_in_use(node: &str, name: &str, users: &[VolumeUser]) -> HlError {
    let containers: Vec<&str> = users.iter().map(|u| u.container.as_str()).collect();
    let running: Vec<&str> = users
        .iter()
        .filter(|u| u.running)
        .map(|u| u.container.as_str())
        .collect();
    HlError::Helper {
        node: node.to_string(),
        error: Box::new(
            HelperError::new(
                ErrorKind::Conflict,
                format!(
                    "volume {name} is referenced by containers ({}); remove those containers \
                     first (docker keeps a volume as long as any container, stopped or running, \
                     mounts it)",
                    containers.join(", ")
                ),
            )
            .with("reason", "in_use")
            .with("target", name)
            .with("containers", containers)
            .with("running", running),
        ),
    }
}

/// What [`docker_volume_remove`] would do to `name` on a node: the same
/// lookup the helper resolves the name from, and none of the removal. No
/// `docker.volume_remove` is sent, nothing is locked, and nothing is logged.
///
/// The two refusals the helper makes from that same read are reported as
/// [`would_refuse`](VolumeRemovePreflight::would_refuse), in the helper's own
/// envelopes and in the helper's own order: the project label first, then the
/// containers that mount the volume. What it can only learn under the lock —
/// that the label changed between its two inspects — is not a preflight's to
/// guess at.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a bad name or project; [`HlError::NotFound`]
/// for a name the node does not list; what the listing fails with otherwise.
pub async fn docker_volume_remove_preflight(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    caller: CallerRole,
    name: &str,
    expect_project: Option<&str>,
) -> Result<VolumeRemovePreflight> {
    let (wanted, expect) = volume_remove_names(name, expect_project)?;
    let listed = docker_volume_ls(
        runner,
        inv,
        user,
        node,
        caller,
        false,
        &VolumeFilter::default(),
    )
    .await?;
    let row = listed
        .volumes
        .iter()
        .find(|v| v.name == wanted.as_str())
        .ok_or_else(|| volume_not_found(name))?;
    let mut pre = VolumeRemovePreflight {
        node: node.to_string(),
        name: row.name.clone(),
        driver: row.driver.clone(),
        size: row.size.clone(),
        project: row.project.clone(),
        compose_volume: row.compose_volume.clone(),
        containers: row.containers.clone(),
        containers_truncated: row.containers_truncated,
        orphan: row.orphan,
        would: VolumeWould::Remove,
        would_refuse: None,
    };
    let refuse = if let Some(expect) = &expect
        && row.project.as_deref() != Some(expect.as_str())
    {
        volume_project_mismatch(node, name, row.project.as_deref(), expect.as_str())
    } else if !row.containers.is_empty() {
        volume_in_use(node, name, &row.containers)
    } else {
        return Ok(pre);
    };
    pre.would = VolumeWould::Refuse;
    pre.would_refuse = Some(envelope(&refuse));
    Ok(pre)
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

/// How a [`docker_exec`] or a [`compose_oneshot`] ended. `stdout` and
/// `stderr` are the bytes the helper streamed, exactly: nothing is trimmed,
/// split or decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandResult {
    /// The command's exit code, or 128 + signal; for a killed run, how the
    /// killed `docker exec` or `docker compose run` client ended.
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
    /// The helper's scrub set was incomplete (`docker.exec`): a project or
    /// an entry it needed could not be read and was skipped (logged on the
    /// node). A value it held may be in the output in clear.
    pub scrub_incomplete: bool,
    /// Wall time of the call, as the controller measured it.
    pub duration_ms: u64,
    /// A [`compose_oneshot`] only: after killing the run, the helper could
    /// not remove its one-off container, which may still be running.
    pub container_left: bool,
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
/// [`CommandResult::timed_out`] and [`CommandResult::truncated`].
///
/// `role` is the caller's for the container's compose project, as discovery
/// reported it ([`crate::caller::CallerRole::role_for_label`]).
pub async fn docker_exec(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    role: Role,
    container: ContainerRef,
    req: ExecRequest,
) -> Result<CommandResult> {
    let client = node_client(runner, inv, user, node)?;
    // The env vars the controller judges secret, by name: the helper scrubs
    // their values (and those of the project's `secrets/`) from the output.
    // A container whose env cannot be read is not run in.
    let scrub_env = crate::inspect::secret_env_names(&client, &container, &role).await?;
    let params = ExecParams {
        container,
        argv: req.argv,
        user: req.user,
        workdir: req.workdir,
        stdin: false,
        timeout_secs: req.timeout_secs,
        max_output_bytes: req.max_output_bytes,
        scrub_env,
        role,
    };
    let mut out = StreamBuffers::default();
    let started = Instant::now();
    let r = client
        .call_streaming::<DockerExec>(&params, None, &mut out)
        .await?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(CommandResult {
        exit_code: r.exit_code,
        stdout: out.out,
        stderr: out.err,
        timed_out: r.timed_out,
        truncated: r.truncated,
        redactions: r.redactions,
        scrub_incomplete: r.scrub_incomplete,
        duration_ms,
        container_left: false,
    })
}

/// Run `req` in a new container of compose service `service` of project
/// `project` on `node` (`compose.oneshot`: `docker compose run --rm`, no
/// stdin, no TTY).
///
/// `project` must be the project this codebase resolved itself (the one
/// discovery returned for the caller's name), never the caller's string.
/// `service` is a lookup key the helper resolves against the project's own
/// rendered services. Both are already the helper's newtypes.
///
/// # Errors
///
/// [`HlError::UnknownNode`]; the helper's errors (`not_found` for a project
/// or service it does not have, `bind_denied` for a service definition the
/// bind or capability checks refuse, `denied` for `exec_into_privileged`,
/// `locked`, `unreachable`, `helper_unavailable`, ...) as they are, a
/// tenant's content refusal annotated with what the call consulted
/// ([`crate::consulted::annotate`]). A run
/// killed at its timeout or output cap is not an error: see
/// [`CommandResult::timed_out`], [`CommandResult::truncated`] and
/// [`CommandResult::container_left`].
#[allow(
    clippy::too_many_arguments,
    reason = "the caller's role is one of the call's own inputs, beside the rest"
)]
pub async fn compose_oneshot(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    caller: CallerRole,
    project: ProjectName,
    service: ServiceName,
    req: ExecRequest,
) -> Result<CommandResult> {
    let client = node_client(runner, inv, user, node)?;
    let name = project.as_str().to_string();
    let params = OneshotParams {
        role: caller.role_for([&project]),
        project,
        service,
        argv: req.argv,
        user: req.user,
        workdir: req.workdir,
        timeout_secs: req.timeout_secs,
        max_output_bytes: req.max_output_bytes,
    };
    let mut out = StreamBuffers::default();
    let started = Instant::now();
    let r = crate::consulted::annotated(
        client
            .call_streaming::<ComposeOneshot>(&params, None, &mut out)
            .await,
        &caller,
        node,
        &name,
    )?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(CommandResult {
        exit_code: r.exit_code,
        stdout: out.out,
        stderr: out.err,
        timed_out: r.timed_out,
        truncated: r.truncated,
        redactions: r.redactions,
        scrub_incomplete: false,
        duration_ms,
        container_left: r.container_left,
    })
}

/// The project of the resolved match `m` as the helper's newtype: the
/// project label discovery read (or the name its helper enumerated), never
/// the caller's string.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a project label the helper's grammar
/// refuses (a container not started by compose).
pub fn oneshot_project(m: &ServiceMatch) -> Result<ProjectName> {
    ProjectName::parse(&m.project).map_err(|e| HlError::InvalidInput {
        message: format!("project {:?}: {e}", m.project),
    })
}

/// The compose service a [`compose_oneshot`] runs in, as the helper's
/// newtype.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a wildcard or a name the helper's grammar
/// refuses; nothing is stripped or rewritten.
pub fn oneshot_service(service: &str) -> Result<ServiceName> {
    reject_wildcard("compose_service", service)?;
    ServiceName::parse(service).map_err(|e| HlError::InvalidInput {
        message: format!("compose_service: {e}"),
    })
}

// ---- compose.job_start ---------------------------------------------------

/// What [`job_start`] runs: every value already the helper's own newtype
/// (build one with [`job_request`]). A job has no timeout and no output cap:
/// the call ends once the container is started, and what the job writes is
/// read afterwards from its logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRequest {
    /// 1..=[`EXEC_ARGV_MAX`] elements; run as argv, never through a shell.
    pub argv: Vec<ExecArg>,
    pub user: Option<ExecUser>,
    pub workdir: Option<ExecWorkdir>,
}

/// The caller's raw values as a [`JobRequest`].
///
/// # Errors
///
/// [`HlError::InvalidInput`] for an empty argv or one over
/// [`EXEC_ARGV_MAX`] elements, or an element, user or workdir the helper's
/// newtype refuses. Nothing is stripped or rewritten: a bad value is refused
/// whole.
pub fn job_request(
    argv: &[String],
    user: Option<&str>,
    workdir: Option<&str>,
) -> Result<JobRequest> {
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
    Ok(JobRequest {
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
    })
}

/// Start `req` in a new, detached container of compose service `service` of
/// project `project` on `node` (`compose.job_start`: `docker compose run -d`,
/// no `--rm`, no stdin, no TTY), and leave the container behind: its logs and
/// exit code are read afterwards and it is removed by name.
///
/// `project` must be the project this codebase resolved itself (the one
/// discovery returned for the caller's name), never the caller's string.
/// `service` is a lookup key the helper resolves against the project's own
/// rendered services. Both are already the helper's newtypes. The container's
/// name is the helper's, never a caller's.
///
/// # Errors
///
/// [`HlError::UnknownNode`]; the helper's errors (`not_found` for a project
/// or service it does not have, `bind_denied` for a service definition the
/// bind or capability checks refuse, `denied` for `exec_into_privileged`,
/// `conflict` with `reason: too_many_jobs` when the project already holds
/// [`hlctrl_priv::proto::docker_ops::JOB_MAX`] job containers, `locked`,
/// `unreachable`, `helper_unavailable`, ...) as they are, a tenant's content
/// refusal annotated with what the call consulted
/// ([`crate::consulted::annotate`]).
#[allow(
    clippy::too_many_arguments,
    reason = "the caller's role is one of the call's own inputs, beside the rest"
)]
pub async fn job_start(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    caller: CallerRole,
    project: ProjectName,
    service: ServiceName,
    req: JobRequest,
) -> Result<JobStartResult> {
    let client = node_client(runner, inv, user, node)?;
    let name = project.as_str().to_string();
    let params = ComposeJobStartParams {
        role: caller.role_for([&project]),
        project,
        service,
        argv: req.argv,
        user: req.user,
        workdir: req.workdir,
    };
    crate::consulted::annotated(
        client.compose_job_start(&params).await,
        &caller,
        node,
        &name,
    )
}

/// Where a [`job_start`] ran: the compose project discovery resolved, and the
/// compose service the job runs, as the caller named it.
#[derive(Debug, Clone, Copy)]
pub struct JobSite<'a> {
    pub project: &'a ServiceMatch,
    pub service: &'a str,
}

/// The subject of a job's changelog entry: `<project>/<service> job <job_id>:
/// <program>` ([`exec_changelog_program`]). Nothing else of the argv: the
/// changelog is a git repository and the arguments can carry a secret. A call
/// that failed before the helper named the job has no id to name (`job_id`
/// `None`), so it says `job unknown`.
pub fn job_changelog_subject(
    site: JobSite<'_>,
    job_id: Option<&str>,
    argv: &[impl AsRef<str>],
) -> String {
    format!(
        "{}/{} job {}: {}",
        site.project.project,
        site.service,
        job_id.unwrap_or("unknown"),
        exec_changelog_program(argv)
    )
}

/// Whether a failed [`job_start`] may have left a container behind: false for
/// every refusal the helper makes before it runs compose — the refusals
/// [`exec_may_have_run`] refuses, plus the job cap, which is counted under the
/// project lock before compose is reached and so started nothing.
pub fn job_may_have_run(e: &HlError) -> bool {
    match e {
        // `too_many_jobs` is the only conflict this op can answer.
        HlError::Helper { error, .. } if error.kind == hlctrl_priv::proto::ErrorKind::Conflict => {
            false
        }
        other => exec_may_have_run(other),
    }
}

/// The calls that follow a started job: its logs by the container the helper
/// named, and its status and removal by the job id. `homelab_job_status` and
/// `homelab_job_remove` are the tools that read and remove a job afterwards.
pub fn job_next(site: JobSite<'_>, out: &JobStartResult) -> Vec<crate::explore::NextCall> {
    use crate::explore::NextCall;
    [
        NextCall {
            tool: "homelab_logs".to_string(),
            args: serde_json::json!({
                "service": out.container,
                "node": site.project.node,
            }),
            why: "what the job has written so far".to_string(),
        },
        NextCall {
            tool: "homelab_job_status".to_string(),
            args: serde_json::json!({
                "service": site.project.project,
                "node": site.project.node,
                "job_id": out.job_id,
            }),
            why: "whether the job is still running and what it exited with".to_string(),
        },
        NextCall {
            tool: "homelab_job_remove".to_string(),
            args: serde_json::json!({
                "service": site.project.project,
                "node": site.project.node,
                "job_id": out.job_id,
            }),
            why: "remove the job's container once its output has been read".to_string(),
        },
    ]
    .into()
}

/// The response body of a job started at `site`: the job's identity and the
/// calls that follow it. The project and the service are the ones this
/// codebase resolved and the caller named, not the helper's echo; the job id
/// and the container are the helper's, since it chose them. The job's own
/// output is not here: the call ended when the container started.
pub fn job_response_body(
    site: JobSite<'_>,
    out: &JobStartResult,
    changelog: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "node": site.project.node,
        "project": site.project.project,
        "service": site.service,
        "job_id": out.job_id,
        "container": out.container,
        "next": job_next(site, out),
        "changelog": changelog,
    })
}

/// Start a job at `site` through `run` and record it in the changelog (area
/// `docker`, op `job`, subject [`job_changelog_subject`]), the one path both
/// the CLI and the MCP server take for `compose.job_start`.
///
/// `run` is the call itself (the caller's own gate, then [`job_start`]). A
/// failed call that [`job_may_have_run`] is still recorded, its subject
/// suffixed `(outcome unknown: the call failed)`, and its error returned
/// unchanged. A started job is recorded and answered with
/// [`job_response_body`]. Both entries are written under `mode`.
///
/// # Errors
///
/// Whatever `run` returns, as it is.
#[allow(
    clippy::too_many_arguments,
    reason = "the changelog's own inputs (reason, entry mode) travel beside the call's"
)]
pub async fn run_recorded_job(
    cfg: &crate::config::Config,
    git: &crate::git::GitRepo,
    guard: &tokio::sync::RwLock<()>,
    site: JobSite<'_>,
    argv: &[String],
    reason: Option<&str>,
    mode: crate::changelog::EntryMode,
    run: impl std::future::Future<Output = Result<JobStartResult>>,
) -> Result<serde_json::Value> {
    let out = match run.await {
        Ok(out) => out,
        Err(e) => {
            // The container may have started (the session dropped, the helper
            // failed after compose ran): record it, outcome unknown.
            if job_may_have_run(&e) {
                let subject = format!(
                    "{} (outcome unknown: the call failed)",
                    job_changelog_subject(site, None, argv)
                );
                crate::changelog::log_change(
                    cfg,
                    git,
                    guard,
                    crate::changelog::ChangeRecord {
                        area: "docker",
                        op: "job",
                        node: &site.project.node,
                        subject: &subject,
                    },
                    reason,
                    mode,
                )
                .await;
            }
            return Err(e);
        }
    };
    let subject = job_changelog_subject(site, Some(&out.job_id), argv);
    let changelog = crate::changelog::log_change(
        cfg,
        git,
        guard,
        crate::changelog::ChangeRecord {
            area: "docker",
            op: "job",
            node: &site.project.node,
            subject: &subject,
        },
        reason,
        mode,
    )
    .await;
    Ok(job_response_body(site, &out, changelog))
}

// ---- a job's status and removal ------------------------------------------

/// The hex characters a job container's name ends with. The node's helper
/// requires the same of `docker.container_remove` with kind `job`
/// (`hlctrl_priv::ops::docker::JOB_HEX_LEN`), so a name this parses is a name
/// that op accepts.
pub const JOB_HEX_LEN: usize = 16;

/// Whether `hex` is a job id: exactly [`JOB_HEX_LEN`] lowercase hex.
fn is_job_hex(hex: &str) -> bool {
    hex.len() == JOB_HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What a job container's name names: the compose service the job ran as, and
/// the job id the helper chose for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobName<'a> {
    pub service: &'a str,
    pub job_id: &'a str,
}

/// Parse `name` as a job container of `project`: `<project>-<service>-job-`
/// and then exactly [`JOB_HEX_LEN`] lowercase hex; `None` for any other name.
///
/// This is the controller's one parser of that shape: the lifecycle's split of
/// a service's containers into orphans and jobs, and the job tools, both read
/// a container's name through it. It agrees with the helper's own
/// (`hlctrl_priv::ops::docker::is_project_job_name`), including a service name
/// that holds `-job-`: the last `-job-` is the separator, and the service is
/// everything before it.
///
/// The name is the node's text. Nothing here trusts it further than as a
/// lookup key: a caller that acts on a job is sent the container this code
/// enumerated, never the caller's own string.
pub fn job_name<'a>(name: &'a str, project: &str) -> Option<JobName<'a>> {
    let rest = name.strip_prefix(&format!("{project}-"))?;
    let (service, hex) = rest.rsplit_once("-job-")?;
    (!service.is_empty() && is_job_hex(hex)).then_some(JobName {
        service,
        job_id: hex,
    })
}

/// `job_id` as a job id, or `invalid_input` saying what a job id is. A bad one
/// is refused whole; nothing is stripped or rewritten.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for anything but [`JOB_HEX_LEN`] lowercase hex.
pub fn parse_job_id(job_id: &str) -> Result<&str> {
    if is_job_hex(job_id) {
        Ok(job_id)
    } else {
        Err(HlError::InvalidInput {
            message: format!("job_id must be {JOB_HEX_LEN} lowercase hex characters"),
        })
    }
}

/// The label docker gives a `docker compose run` one-off, and the value it
/// carries on a job's container. The node's helper requires both of
/// `docker.container_remove` with kind `job` (`hlctrl_priv::ops::docker`:
/// `ONEOFF_LABEL`, and `True` for a detached run), so a container without them
/// is not a job here either, whatever its name says.
pub(crate) const ONEOFF_LABEL: &str = "com.docker.compose.oneoff";
pub(crate) const ONEOFF_TRUE: &str = "True";

/// Whether a `docker.ps` row is a job container of `project`: it carries the
/// project's label, its name parses as a job of the project, and its compose
/// service label is the service its name names.
///
/// The service label is required to agree because that is what the helper
/// matches the name against when it removes a job: a container that carries
/// the name but a different service is a look-alike, and status and removal
/// must not disagree about what is a job.
fn job_of_project<'a>(row: &'a ContainerRow, project: &str) -> Option<JobName<'a>> {
    if row.project.as_deref() != Some(project) {
        return None;
    }
    let name = job_name(&row.name, project)?;
    (row.service.as_deref() == Some(name.service)).then_some(name)
}

/// The project's containers, stopped ones included (`docker.ps` filtered to
/// the project), as the node lists them.
///
/// A node whose helper reports docker as absent has none, as in
/// [`crate::discovery::ps_on_node`], which this calls.
async fn project_rows(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    project: &ProjectName,
) -> Result<Vec<ContainerRow>> {
    // The same node checks [`node_client`] makes, so an unknown node or a
    // firewall is refused before a session is opened for the listing.
    let entry = inv
        .get(node)
        .filter(|e| e.enabled)
        .ok_or_else(|| HlError::UnknownNode {
            node: node.to_string(),
        })?;
    if !entry.has_helper() {
        return Err(no_helper(node));
    }
    crate::discovery::ps_on_node(
        runner,
        &entry.ssh_host,
        user,
        PsFilter::Project(project.clone()),
        true,
    )
    .await
}

/// One job of a project, and what the node reports of its container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobStatus {
    /// The 16 hex the helper chose for the job.
    pub job_id: String,
    /// The container's name, as the node lists it.
    pub container: String,
    /// Its compose service label, which its name also names.
    pub service: String,
    /// `created`, `running`, `paused`, `restarting`, `removing`, `exited`,
    /// `dead` — the node's word for it.
    pub state: String,
    /// Its exit code: what it exited with, or 0 while it still runs.
    pub exit_code: i64,
    /// RFC 3339, as docker reports it (`0001-01-01T00:00:00Z` for never).
    pub started_at: String,
    /// As [`Self::started_at`]; docker's never-stopped value while it runs.
    pub finished_at: String,
    /// Whether docker says it was killed for memory.
    pub oom_killed: bool,
}

/// The jobs of `project` on `node`, in the order the node lists them.
///
/// `job_id` narrows the answer to the one job with that id; `None` lists every
/// job of the project. A job's state, exit code and timestamps come from
/// `docker.container_detail` for its container, so a container that vanishes
/// between the listing and the detail is left out rather than guessed at.
///
/// # Errors
///
/// [`HlError::NotFound`] when `job_id` names no job of the project;
/// [`HlError::UnknownNode`]; the helper's errors (`unreachable`,
/// `helper_unavailable`, `denied` (`tenant_scope`) for a tenant that names a
/// project it does not hold, ...) as they are.
pub async fn job_status(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    caller: CallerRole,
    project: &ProjectName,
    job_id: Option<&str>,
) -> Result<Vec<JobStatus>> {
    let want = job_id.map(parse_job_id).transpose()?;
    let rows = project_rows(runner, inv, user, node, project).await?;
    let wanted: Vec<(ContainerRow, JobName<'_>)> = rows
        .iter()
        .filter_map(|r| job_of_project(r, project.as_str()).map(|j| (r.clone(), j)))
        .filter(|(_, j)| want.is_none_or(|id| j.job_id == id))
        .collect();
    if let Some(id) = want
        && wanted.is_empty()
    {
        return Err(HlError::NotFound {
            data: crate::error::ErrorData::new(),
            message: format!("no job {id} in project {}", project.as_str()),
        });
    }

    let client = node_client(runner, inv, user, node)?;
    let role = caller.role_for([project]);
    let mut jobs = Vec::with_capacity(wanted.len());
    for (row, name) in wanted {
        let detail = match client
            .call::<DockerContainerDetail>(&ContainerParams {
                container: ContainerRef::parse(&row.name).map_err(|e| HlError::InvalidInput {
                    message: format!("{}: {e}", row.name),
                })?,
                role: role.clone(),
            })
            .await
        {
            Ok(d) => d,
            // The container went away between the listing and the detail: it
            // is not in the answer. Anything else — the node went down, the
            // call was refused, the lock was held — is not this container's
            // absence, and a caller that got a short list would read it as
            // "these are all the jobs", so it is the caller's to see.
            Err(HlError::NotFound { .. }) => continue,
            Err(e) => return Err(e),
        };
        // The one-off label is what makes a job a job; a container that
        // carries the name without it is a look-alike, and is not listed.
        if detail.labels.get(ONEOFF_LABEL).map(String::as_str) != Some(ONEOFF_TRUE) {
            continue;
        }
        jobs.push(JobStatus {
            job_id: name.job_id.to_string(),
            container: row.name,
            service: name.service.to_string(),
            state: detail.state.status,
            exit_code: detail.state.exit_code,
            started_at: detail.state.started_at,
            finished_at: detail.state.finished_at,
            oom_killed: detail.state.oom_killed,
        });
    }
    if let Some(id) = want
        && jobs.is_empty()
    {
        // It was listed and then was not: the detail could not be read.
        return Err(HlError::NotFound {
            data: crate::error::ErrorData::new(),
            message: format!("no job {id} in project {}", project.as_str()),
        });
    }
    Ok(jobs)
}

/// What [`job_remove`] did to one job container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JobRemoval {
    pub job_id: String,
    pub container: String,
    pub service: String,
    /// Always true: a removal that did not happen is an error.
    pub removed: bool,
    /// The read-back (§`crate::verify`): `false` when the node no longer lists
    /// the container, `null` when the read-back could not be made.
    #[serde(skip_serializing_if = "PostState::is_not_read")]
    pub exists: PostState,
}

/// Remove the job `job_id` of `project` on `node` (`docker.container_remove`
/// with kind `job`), stopping it first when `stop` and removing it as it is
/// when not, then read the container back.
///
/// The container is the one this code enumerated from the project's own
/// `docker.ps` rows, never a caller's string: `job_id` is a lookup key into
/// that listing. The helper makes its own judgement again (the name, the
/// one-off label, the project, and for a tenant the project's own) and a
/// running container without `stop` is its `conflict` (`reason: running`),
/// which passes through as it is. The container's volumes are never removed,
/// whatever the caller asked.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a `job_id` that is not [`JOB_HEX_LEN`]
/// lowercase hex; [`HlError::NotFound`] when the project has no such job;
/// [`HlError::VerifyFailed`] when the node still lists the container after the
/// removal reported success; [`HlError::UnknownNode`]; the helper's errors
/// (`conflict` (`running`, `not_a_job`, `changed`), `denied` (`tenant_scope`),
/// `locked`, `unreachable`, ...) as they are.
#[allow(
    clippy::too_many_arguments,
    reason = "the caller's role is one of the call's own inputs, beside the rest"
)]
pub async fn job_remove(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    caller: CallerRole,
    project: &ProjectName,
    job_id: &str,
    stop: bool,
) -> Result<JobRemoval> {
    let id = parse_job_id(job_id)?;
    let rows = project_rows(runner, inv, user, node, project).await?;
    let found = rows
        .iter()
        .filter_map(|r| job_of_project(r, project.as_str()).map(|j| (r.clone(), j)))
        .find(|(_, j)| j.job_id == id);
    let (row, name) = match found {
        Some(f) => f,
        None => {
            return Err(HlError::NotFound {
                data: crate::error::ErrorData::new(),
                message: format!("no job {id} in project {}", project.as_str()),
            });
        }
    };
    let client = node_client(runner, inv, user, node)?;
    let container = ContainerRef::parse(&row.name).map_err(|e| HlError::InvalidInput {
        message: format!("{}: {e}", row.name),
    })?;
    client
        .docker_container_remove(
            &container,
            ContainerRemoveKind::Job,
            stop,
            &caller.role_for([project]),
        )
        .await?;
    let exists = job_read_back(runner, inv, user, node, project, &row.name).await;
    match exists {
        PostState::There(true) => Err(HlError::verify_failed(
            "container",
            format!(
                "{} is still listed by {} after the removal reported success",
                row.name, node
            ),
            &[
                ("container", serde_json::json!(row.name)),
                ("job_id", serde_json::json!(id)),
            ],
        )),
        _ => Ok(JobRemoval {
            job_id: name.job_id.to_string(),
            container: row.name,
            service: name.service.to_string(),
            removed: true,
            exists,
        }),
    }
}

/// The read-back after a job removal: is the container still listed by the
/// project? A listing that could not be made is [`PostState::Unknown`], not a
/// failed removal — the container may well be gone, and nothing here can undo
/// what the node already did.
async fn job_read_back(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    project: &ProjectName,
    container: &str,
) -> PostState {
    match project_rows(runner, inv, user, node, project).await {
        Ok(rows) => PostState::there(
            rows.iter()
                .any(|r| r.name == container && r.project.as_deref() == Some(project.as_str())),
        ),
        Err(_) => PostState::Unknown,
    }
}

/// The calls that follow a job listing: for each job in it, its logs by its
/// own container and its removal by its own id. A listing of several jobs
/// names both for each, because both take one container.
pub fn job_status_next(
    node: &str,
    project: &str,
    jobs: &[JobStatus],
) -> Vec<crate::explore::NextCall> {
    use crate::explore::NextCall;
    jobs.iter()
        .flat_map(|j| {
            [
                NextCall {
                    tool: "homelab_logs".to_string(),
                    args: serde_json::json!({
                        "service": j.container,
                        "node": node,
                    }),
                    why: "what this job has written".to_string(),
                },
                NextCall {
                    tool: "homelab_job_remove".to_string(),
                    args: serde_json::json!({
                        "service": project,
                        "node": node,
                        "job_id": j.job_id,
                    }),
                    why: "remove this job's container once its output has been read".to_string(),
                },
            ]
        })
        .collect()
}

/// The response body of a job listing at `node`/`project`: the jobs and the
/// calls that follow each of them.
pub fn job_status_response_body(
    node: &str,
    project: &str,
    jobs: &[JobStatus],
) -> serde_json::Value {
    serde_json::json!({
        "node": node,
        "project": project,
        "jobs": jobs,
        "next": job_status_next(node, project, jobs),
    })
}

/// The subject of a job removal's changelog entry:
/// `<project>/<service> job <job_id> removed`.
pub fn job_remove_changelog_subject(project: &str, service: &str, job_id: &str) -> String {
    format!("{project}/{service} job {job_id} removed")
}

/// Remove a job at `site` through `run` and record it in the changelog (area
/// `docker`, op `job_remove`), the one path both the CLI and the MCP server
/// take. A removal that failed is not recorded: nothing was removed, and the
/// caller can see the refusal.
///
/// # Errors
///
/// Whatever `run` returns, as it is.
#[allow(
    clippy::too_many_arguments,
    reason = "the changelog's own inputs (reason, entry mode) travel beside the call's"
)]
pub async fn run_recorded_job_removal(
    cfg: &crate::config::Config,
    git: &crate::git::GitRepo,
    guard: &tokio::sync::RwLock<()>,
    node: &str,
    project: &str,
    job_id: &str,
    reason: Option<&str>,
    mode: crate::changelog::EntryMode,
    run: impl std::future::Future<Output = Result<JobRemoval>>,
) -> Result<serde_json::Value> {
    let out = run.await?;
    let subject = job_remove_changelog_subject(project, &out.service, job_id);
    let changelog = crate::changelog::log_change(
        cfg,
        git,
        guard,
        crate::changelog::ChangeRecord {
            area: "docker",
            op: "job_remove",
            node,
            subject: &subject,
        },
        reason,
        mode,
    )
    .await;
    Ok(serde_json::json!({
        "node": node,
        "project": project,
        "job_id": out.job_id,
        "container": out.container,
        "service": out.service,
        "removed": out.removed,
        "exists": out.exists,
        "changelog": changelog,
    }))
}

// ---- docker.copy_in ------------------------------------------------------

/// The largest file [`docker_copy_in`] carries: the helper's own input-stream
/// limit for the op, so a bigger file is refused here rather than in the
/// middle of a stream the helper has already been told the size of.
pub const COPY_IN_MAX_BYTES: u64 = hlctrl_priv::proto::frame::limits::STREAM_IN_COPY;

/// The longest base64 text [`copy_in_content`] will decode: 4 characters per
/// 3 bytes, plus the at-most-2 `=` of padding and a little slack. A text
/// longer than this cannot be [`COPY_IN_MAX_BYTES`] of file, and refusing it
/// on its length alone means a huge string is never decoded or allocated.
pub const COPY_IN_ENCODED_MAX: usize =
    (COPY_IN_MAX_BYTES as usize).div_ceil(3) * 4 + COPY_IN_ENCODED_SLACK;

/// The room in [`COPY_IN_ENCODED_MAX`] for base64 padding.
const COPY_IN_ENCODED_SLACK: usize = 4;

/// What [`docker_copy_in`] writes: every value already the helper's own
/// newtype (build one with [`copy_in_request`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyInRequest {
    /// The path inside the container, as the helper's grammar accepts it.
    pub path: ContainerPath,
    /// The declared stream size: `bytes.len()`, at most [`COPY_IN_MAX_BYTES`].
    pub size: CopyInSize,
    /// The declared stream digest: the sha256 of `bytes`.
    pub sha256: Sha256Hex,
    /// `None` is the helper's default (`0o644`).
    pub mode: Option<CopyInMode>,
    /// The owner uid; `None` is the helper's default (0).
    pub uid: Option<u32>,
    /// The owner gid; `None` is the helper's default (0).
    pub gid: Option<u32>,
    /// Whether a file already at `path` may be replaced.
    pub overwrite: bool,
}

/// The file's bytes from a caller that gave them as text (`content`) or as
/// base64 (`content_base64`) — exactly one of the two, or nothing runs.
///
/// # Errors
///
/// [`HlError::InvalidInput`] when both or neither are given, when the base64
/// text is not base64, when the text is longer than [`COPY_IN_ENCODED_MAX`]
/// (named beside that limit, refused before it is decoded), or when the
/// decoded bytes are more than [`COPY_IN_MAX_BYTES`] (again both sizes
/// named).
pub fn copy_in_content(content: Option<&str>, content_base64: Option<&str>) -> Result<Vec<u8>> {
    use base64::Engine as _;
    match (content, content_base64) {
        (Some(_), Some(_)) | (None, None) => Err(HlError::InvalidInput {
            message: "supply exactly one of `content` and `content_base64`".to_string(),
        }),
        (Some(text), None) => Ok(text.as_bytes().to_vec()),
        (None, Some(text)) => {
            // Bound the encoded text before decoding it: a caller that sends
            // a gigabyte of base64 is refused on its length, not on the
            // megabytes decoding it would allocate.
            if text.len() > COPY_IN_ENCODED_MAX {
                return Err(HlError::InvalidInput {
                    message: format!(
                        "content_base64 is {} bytes of base64, over the {COPY_IN_ENCODED_MAX} \
                         bytes that can hold the {COPY_IN_MAX_BYTES}-byte limit",
                        text.len()
                    ),
                });
            }
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(|e| HlError::InvalidInput {
                    message: format!("content_base64 is not base64: {e}"),
                })
        }
    }
}

/// The caller's raw values for a copy-in, as a [`CopyInRequest`]. `bytes` are
/// the file; `sha256` is what the caller says they hash to, if it said.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a path, mode or owner the helper's or this
/// crate's grammar refuses, for more than [`COPY_IN_MAX_BYTES`] bytes (both
/// sizes named), or for a `sha256` that is malformed or is not the digest of
/// `bytes`. Nothing is stripped or rewritten, and nothing is sent anywhere:
/// a caller's own mismatch is caught here, before any node is contacted.
pub fn copy_in_request(
    path: &str,
    mode: Option<&str>,
    owner: Option<&str>,
    overwrite: bool,
    bytes: &[u8],
    sha256: Option<&str>,
) -> Result<CopyInRequest> {
    fn invalid(e: impl std::fmt::Display) -> HlError {
        HlError::InvalidInput {
            message: e.to_string(),
        }
    }
    if bytes.len() as u64 > COPY_IN_MAX_BYTES {
        return Err(invalid(format_args!(
            "the file is {} bytes; the limit is {COPY_IN_MAX_BYTES} bytes",
            bytes.len()
        )));
    }
    let sha256 = match sha256 {
        Some(want) => {
            let want = Sha256Hex::parse(want).map_err(invalid)?;
            let got = Sha256Hex::of(bytes);
            if want != got {
                return Err(invalid(format_args!(
                    "sha256 {want} does not match the content, which hashes to {got}"
                )));
            }
            got
        }
        None => Sha256Hex::of(bytes),
    };
    let (uid, gid) = owner
        .map(copy_in_owner)
        .transpose()?
        .unwrap_or((None, None));
    Ok(CopyInRequest {
        path: ContainerPath::parse(path).map_err(invalid)?,
        size: CopyInSize::parse(bytes.len() as u64).map_err(invalid)?,
        sha256,
        mode: mode
            .map(|m| {
                // The same spelling `homelab_file_attrs` takes, widened to the
                // helper's own newtype for a copy-in's mode.
                crate::files::attrs::Mode::parse(m)
                    .map(|m| u32::from(m.bits()))
                    .and_then(|bits| CopyInMode::parse(bits).map_err(|e| invalid(e.to_string())))
            })
            .transpose()?,
        uid,
        gid,
        overwrite,
    })
}

/// A copy-in `owner` as the helper takes it: `uid:gid`, both numeric. A name
/// is refused rather than looked up: the helper sets the tar header's ids, and
/// there is no `chown` inside a container to resolve a name with.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for anything that is not two decimal numbers
/// with one colon between them.
pub fn copy_in_owner(owner: &str) -> Result<(Option<u32>, Option<u32>)> {
    let bad = || HlError::InvalidInput {
        message: format!(
            "invalid owner {owner:?}: use `uid:gid` with both parts a decimal number, \
             e.g. 1000:1000"
        ),
    };
    let (uid, gid) = owner.split_once(':').ok_or_else(bad)?;
    let number = |s: &str| {
        (!s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && s.len() <= 10
            && s.parse::<u32>().is_ok())
        .then(|| s.parse::<u32>().ok())
        .flatten()
        .ok_or_else(bad)
    };
    Ok((Some(number(uid)?), Some(number(gid)?)))
}

/// What a copy-in's read-back came back with: the digest and the size of the
/// file the container gave back, which on a confirmed write are the ones the
/// request declared.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CopyInReadBack {
    pub sha256: String,
    pub size: u64,
}

/// What a [`docker_copy_in`] wrote, as the container gave it back.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CopyInOutcome {
    /// The inventory node the container runs on.
    pub node: String,
    /// The container the call resolved to, as it was sent to the helper.
    pub container: String,
    /// The path the file was written to, as the request named it.
    pub path: String,
    /// The bytes written: what the request declared and sent.
    pub size: u64,
    /// The sha256 the request declared and sent.
    pub sha256: String,
    /// Always true here: a write the container would not read back is an
    /// error, not a result ([`HlError::VerifyFailed`]).
    pub verified: bool,
    /// Whether a file that was already there was replaced.
    pub replaced: bool,
    /// What the container gave back, or `None` when it gave nothing back. The
    /// helper echoes the declared digest and size when no read-back came
    /// back, so these matching [`Self::sha256`] and [`Self::size`] is the
    /// difference between "nothing confirmed it" and "the file there is
    /// another one".
    pub read_back: Option<CopyInReadBack>,
}

/// Why a copy-in's write was not confirmed. The helper answers `verified:
/// false` for two different things, and what the caller does next differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyInUnverified {
    /// The container took the write and then would not give the file back, so
    /// nothing says whether the bytes are there.
    ReadBackFailed,
    /// The container gave back a file, and it is not the one that was sent.
    Mismatch,
}

impl CopyInUnverified {
    fn as_str(self) -> &'static str {
        match self {
            Self::ReadBackFailed => "read_back_failed",
            Self::Mismatch => "mismatch",
        }
    }
}

impl CopyInOutcome {
    /// Which kind of unverified this write is, or `None` when the container
    /// confirmed it. The helper echoes the declared digest and the declared
    /// size when no read-back came back at all, so a write is
    /// [`CopyInUnverified::ReadBackFailed`] only when both of them match what
    /// was sent: anything that came back different — in its digest, in its
    /// size, or in both — is a [`CopyInUnverified::Mismatch`].
    fn kind(&self) -> Option<CopyInUnverified> {
        if self.verified {
            return None;
        }
        match &self.read_back {
            Some(got) if got.sha256 != self.sha256 || got.size != self.size => {
                Some(CopyInUnverified::Mismatch)
            }
            _ => Some(CopyInUnverified::ReadBackFailed),
        }
    }

    /// The refusal of a write the container would not confirm. `data` carries
    /// `reason` (which of the two failures it was), `exists: false`,
    /// `verified: false`, what the read-back gave back when there was one
    /// (`read_back_sha256`, `read_back_size`) and every name the call used, so
    /// the caller can say what it cannot confirm without re-reading its own
    /// request — and so [`unverified_copy_in`] can find the write again on the
    /// other side of the error.
    fn verify_failed(&self, why: CopyInUnverified) -> HlError {
        let mut data = crate::error::ErrorData::new();
        data.insert("what".into(), "upload".into());
        data.insert("reason".into(), why.as_str().into());
        data.insert("exists".into(), serde_json::Value::Bool(false));
        data.insert("verified".into(), serde_json::Value::Bool(false));
        data.insert("node".into(), self.node.clone().into());
        data.insert("container".into(), self.container.clone().into());
        data.insert("path".into(), self.path.clone().into());
        data.insert("size".into(), self.size.into());
        data.insert("sha256".into(), self.sha256.clone().into());
        data.insert("replaced".into(), self.replaced.into());
        if let Some(got) = &self.read_back {
            data.insert("read_back_sha256".into(), got.sha256.clone().into());
            data.insert("read_back_size".into(), got.size.into());
        }
        HlError::VerifyFailed {
            message: match why {
                CopyInUnverified::ReadBackFailed => format!(
                    "container {} took {} and then would not give the file back to be hashed; \
                     nothing confirms the bytes arrived",
                    self.container, self.path
                ),
                CopyInUnverified::Mismatch => match &self.read_back {
                    Some(got) => format!(
                        "container {} gave back a different file than the {} bytes it was sent \
                         for {}; what it gave back is {} bytes at sha256 {}",
                        self.container, self.size, self.path, got.size, got.sha256
                    ),
                    None => format!(
                        "container {} gave back a different file than the {} bytes it was sent \
                         for {}",
                        self.container, self.size, self.path
                    ),
                },
            },
            data,
        }
    }
}

/// The write behind a [`HlError::VerifyFailed`] from [`docker_copy_in`]: what
/// the container may or may not hold now. `None` for any other error, so a
/// caller that records what a call did can tell a write it cannot confirm
/// from a call that never wrote anything.
pub fn unverified_copy_in(e: &HlError) -> Option<CopyInOutcome> {
    let HlError::VerifyFailed { data, .. } = e else {
        return None;
    };
    let text = |key: &str| data.get(key).and_then(|v| v.as_str()).map(str::to_string);
    let read_back = match (
        data.get("read_back_sha256").and_then(|v| v.as_str()),
        data.get("read_back_size").and_then(|v| v.as_u64()),
    ) {
        (Some(sha256), Some(size)) => Some(CopyInReadBack {
            sha256: sha256.to_string(),
            size,
        }),
        _ => None,
    };
    Some(CopyInOutcome {
        node: text("node")?,
        container: text("container")?,
        path: text("path")?,
        size: data.get("size").and_then(serde_json::Value::as_u64)?,
        sha256: text("sha256")?,
        verified: false,
        replaced: data.get("replaced").and_then(serde_json::Value::as_bool)?,
        read_back,
    })
}

/// Write `bytes` to `req.path` in `container` on `node` (`docker.copy_in`).
///
/// `container` must be a container this codebase resolved itself (the name
/// discovery returned), never the caller's string; the helper resolves it to
/// an id against `docker ps -a`. `req` declares the stream, and must be the
/// one built from `bytes` ([`copy_in_request`]).
///
/// # Errors
///
/// [`HlError::UnknownNode`]; the helper's errors (`not_found`, `denied` for
/// `exec_into_privileged` or `tenant_scope`, `conflict` for `not_running`,
/// `exists`, `not_a_file`, `changed` or `checksum_mismatch`, `locked`,
/// `unreachable`, `helper_unavailable`, ...) as they are, with their own
/// `reason`. A write the container would not read back is
/// [`HlError::VerifyFailed`], not a success: the bytes may or may not be
/// there, and the error says which is unknown.
///
/// `role` is the caller's for the container's compose project, as discovery
/// reported it ([`crate::caller::CallerRole::role_for_label`]).
#[allow(
    clippy::too_many_arguments,
    reason = "the caller's role and the file's bytes are each one of the call's own inputs"
)]
pub async fn docker_copy_in(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    role: Role,
    container: ContainerRef,
    req: CopyInRequest,
    bytes: &[u8],
) -> Result<CopyInOutcome> {
    let client = node_client(runner, inv, user, node)?;
    let declared = req.sha256.as_str().to_string();
    let declared_size = req.size.get();
    let params = CopyInParams {
        container: container.clone(),
        path: req.path,
        size: req.size,
        sha256: req.sha256,
        mode: req.mode,
        uid: req.uid,
        gid: req.gid,
        overwrite: req.overwrite,
        role,
    };
    let r = client.docker_copy_in(&params, bytes).await?;
    copied(node, container.as_str(), &declared, declared_size, r)
}

/// What a copy-in of `size` bytes that hash to `sha256` came to, from the
/// helper's answer `r`.
///
/// # Errors
///
/// [`HlError::VerifyFailed`] when the container did not give the file back.
pub(crate) fn copied(
    node: &str,
    container: &str,
    sha256: &str,
    size: u64,
    r: hlctrl_priv::proto::docker_ops::CopyInResult,
) -> Result<CopyInOutcome> {
    let out = CopyInOutcome {
        node: node.to_string(),
        container: container.to_string(),
        path: r.path.as_str().to_string(),
        size,
        sha256: sha256.to_string(),
        verified: r.verified,
        replaced: r.replaced,
        // What the container gave back. The helper answers with the declared
        // digest and size when nothing came back, so an unverified write whose
        // read-back is the pair that was sent is "nothing confirmed it", and
        // any other pair is a file that came back different.
        read_back: Some(CopyInReadBack {
            sha256: r.sha256.as_str().to_string(),
            size: r.size,
        }),
    };
    if let Some(why) = out.kind() {
        return Err(out.verify_failed(why));
    }
    Ok(out)
}

/// The response body of a copy-in: the outcome's fields and the changelog
/// record beside them.
pub fn copy_in_response_body(
    out: &CopyInOutcome,
    changelog: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "node": out.node,
        "container": out.container,
        "path": out.path,
        "size": out.size,
        "sha256": out.sha256,
        "verified": out.verified,
        "replaced": out.replaced,
        "changelog": changelog,
    })
}

/// The body of a copy-in's changelog entry: `<container>:<path> (<n> bytes,
/// sha256 <x>)`, where the size and the digest are what the request sent. A
/// write the container would not confirm says which kind of unverified it was
/// in the same row: `, UNVERIFIED: read-back failed` when nothing came back to
/// compare, `, UNVERIFIED: read-back differs (<digest> / <size>)` when the
/// file that came back is another one. Never the content: the changelog is a
/// git repository, and a file put into a container is often one that holds a
/// secret.
pub fn copy_in_changelog_subject(out: &CopyInOutcome) -> String {
    let mark = match out.kind() {
        None => String::new(),
        Some(CopyInUnverified::ReadBackFailed) => ", UNVERIFIED: read-back failed".to_string(),
        Some(CopyInUnverified::Mismatch) => match &out.read_back {
            Some(got) => format!(
                ", UNVERIFIED: read-back differs ({} / {})",
                got.sha256, got.size
            ),
            None => ", UNVERIFIED: read-back differs".to_string(),
        },
    };
    format!(
        "{}:{} ({} bytes, sha256 {}{})",
        out.container, out.path, out.size, out.sha256, mark
    )
}

/// Write a file at `run`'s site and record it in the changelog (`area`, op
/// `copy_in`, body [`copy_in_changelog_subject`]: never the
/// content), the one path both the CLI and the MCP server take for
/// `docker.copy_in`.
///
/// `run` is the call itself ([`docker_copy_in`], after the caller's own
/// gate). Every other refusal the helper makes is made before it writes
/// anything, so nothing else is recorded. A write the container would not
/// read back is the exception: it may well have landed, and "the tool wrote
/// this and cannot confirm it" is exactly what someone reading the changelog
/// later needs to see, so it is recorded with [`CopyInOutcome::verified`]
/// false and the subject's `UNVERIFIED` marker. The call still fails.
///
/// # Errors
///
/// Whatever `run` returns, as it is.
pub async fn run_recorded_copy_in(
    cfg: &crate::config::Config,
    git: &crate::git::GitRepo,
    guard: &tokio::sync::RwLock<()>,
    area: &'static str,
    reason: Option<&str>,
    mode: crate::changelog::EntryMode,
    run: impl std::future::Future<Output = Result<CopyInOutcome>>,
) -> Result<serde_json::Value> {
    let out = match run.await {
        Ok(out) => out,
        Err(e) => {
            let Some(out) = unverified_copy_in(&e) else {
                return Err(e);
            };
            let subject = copy_in_changelog_subject(&out);
            let changelog = crate::changelog::log_change(
                cfg,
                git,
                guard,
                crate::changelog::ChangeRecord {
                    area,
                    op: "copy_in",
                    node: &out.node,
                    subject: &subject,
                },
                reason,
                mode,
            )
            .await;
            return Err(attach_changelog(e, &changelog));
        }
    };
    let subject = copy_in_changelog_subject(&out);
    let changelog = crate::changelog::log_change(
        cfg,
        git,
        guard,
        crate::changelog::ChangeRecord {
            area,
            op: "copy_in",
            node: &out.node,
            subject: &subject,
        },
        reason,
        mode,
    )
    .await;
    Ok(copy_in_response_body(&out, changelog))
}

/// Put an unverified copy-in's changelog row into the error that carries the
/// write, so the caller sees the record the call left behind along with the
/// refusal.
fn attach_changelog(e: HlError, changelog: &serde_json::Value) -> HlError {
    match e {
        HlError::VerifyFailed { message, mut data } => {
            data.insert("changelog".into(), changelog.clone());
            HlError::VerifyFailed { message, data }
        }
        other => other,
    }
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

/// What a killed compose one-shot leaves behind, said in its response.
pub const ONESHOT_KILLED_NOTE: &str = "the helper killed the `docker compose run` client and \
                                       removed its one-off container";

/// What a killed compose one-shot whose container could not be removed
/// leaves behind, said in its response.
pub const ONESHOT_LEFT_NOTE: &str = "the helper killed the `docker compose run` client but could \
                                     not remove its one-off container, which may still be \
                                     running; it is named <project>-<service>-oneshot-<hex>";

/// Where a recorded command ran: the one path ([`run_recorded_exec`]) both
/// `docker.exec` and `compose.oneshot` take through the changelog and the
/// response body.
#[derive(Debug, Clone, Copy)]
pub enum ExecSite<'a> {
    /// An existing container, as discovery resolved it (`docker.exec`).
    Container(&'a ServiceMatch),
    /// A new container of compose service `service` of the resolved
    /// project `project` (`compose.oneshot`).
    Oneshot {
        project: &'a ServiceMatch,
        service: &'a str,
    },
}

impl ExecSite<'_> {
    fn node(&self) -> &str {
        match self {
            ExecSite::Container(m) | ExecSite::Oneshot { project: m, .. } => &m.node,
        }
    }

    /// The changelog op tag (area `docker`).
    fn changelog_op(&self) -> &'static str {
        match self {
            ExecSite::Container(_) => "exec",
            ExecSite::Oneshot { .. } => "compose_run",
        }
    }
}

/// The subject of an exec's changelog entry: `<container>: <program>`, or
/// for a compose one-shot `<project>/<service>: <program>`
/// ([`exec_changelog_program`]). Nothing else of the argv.
pub fn exec_changelog_subject<S: AsRef<str>>(site: ExecSite<'_>, argv: &[S]) -> String {
    let program = exec_changelog_program(argv);
    match site {
        ExecSite::Container(m) => format!("{}: {program}", m.container),
        ExecSite::Oneshot { project, service } => {
            format!("{}/{service}: {program}", project.project)
        }
    }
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
/// made before the helper started `docker exec` or `docker compose run` (bad
/// input, not found, denied, a service definition the bind or capability
/// checks refuse, a project compose cannot render, out of scope, this
/// server's own container or project, a busy lock, a helper schema mismatch
/// refused client-side, a node that was never reached). `Unreachable` counts
/// as run only when `outcome_unknown` says the connection was lost after the
/// request was sent.
pub fn exec_may_have_run(e: &HlError) -> bool {
    match e {
        HlError::Unreachable {
            outcome_unknown, ..
        } => *outcome_unknown,
        HlError::Helper { error, .. } => {
            error.kind != hlctrl_priv::proto::error::ErrorKind::BindDenied
        }
        _ => !matches!(
            e,
            HlError::NotFound { .. }
                | HlError::HelperSchemaMismatch { .. }
                | HlError::Ambiguous { .. }
                | HlError::ReasonRequired
                | HlError::Schema { .. }
                | HlError::InvalidInput { .. }
                | HlError::Denied { .. }
                | HlError::SelfTarget { .. }
                | HlError::SelfNetwork { .. }
                | HlError::ForbiddenByGrant { .. }
                | HlError::UnknownNode { .. }
                | HlError::Locked { .. }
                | HlError::Busy { .. }
                | HlError::UnsupportedOperation { .. }
                | HlError::ValidationFailed { .. }
        ),
    }
}

/// The response body of a command that ran at `site`. Bytes become text
/// here, at the edge, and nowhere below: invalid UTF-8 is replaced (U+FFFD),
/// nothing is trimmed. `note` is present only for a killed run. An exec
/// names its `service` and `container`; a compose one-shot its `project`,
/// `service` and `container_left`.
pub fn exec_response_body(
    site: ExecSite<'_>,
    out: &CommandResult,
    changelog: serde_json::Value,
) -> serde_json::Value {
    let mut body = match site {
        ExecSite::Container(m) => serde_json::json!({
            "node": m.node,
            "service": m.service,
            "container": m.container,
        }),
        ExecSite::Oneshot { project, service } => serde_json::json!({
            "node": project.node,
            "project": project.project,
            "service": service,
            "container_left": out.container_left,
        }),
    };
    body["exit_code"] = serde_json::json!(out.exit_code);
    body["stdout"] = serde_json::json!(String::from_utf8_lossy(&out.stdout));
    body["stderr"] = serde_json::json!(String::from_utf8_lossy(&out.stderr));
    body["timed_out"] = serde_json::json!(out.timed_out);
    body["truncated"] = serde_json::json!(out.truncated);
    body["redactions"] = serde_json::json!(out.redactions);
    if out.scrub_incomplete {
        body["scrub_incomplete"] = serde_json::json!(true);
    }
    body["duration_ms"] = serde_json::json!(out.duration_ms);
    body["changelog"] = changelog;
    if out.timed_out || out.truncated {
        body["note"] = serde_json::json!(match site {
            ExecSite::Container(_) => EXEC_KILLED_NOTE,
            ExecSite::Oneshot { .. } if out.container_left => ONESHOT_LEFT_NOTE,
            ExecSite::Oneshot { .. } => ONESHOT_KILLED_NOTE,
        });
    }
    body
}

/// Run a command at `site` through `run` and record it in the changelog
/// (area `docker`, op `exec` or `compose_run`, subject
/// [`exec_changelog_subject`]: the program being [`exec_changelog_program`],
/// never the arguments), the one path both the CLI and the MCP server take
/// for `docker.exec` and `compose.oneshot`.
///
/// `run` is the call itself (the caller's own gate, then [`docker_exec`] or
/// [`compose_oneshot`]). A failed call that [`exec_may_have_run`] is still
/// recorded, its subject suffixed `(outcome unknown: the call failed)`, and
/// its error returned unchanged. A completed call is recorded and answered
/// with [`exec_response_body`]. Both entries are written under `mode`: an `exec` is
/// [routine](crate::changelog::ROUTINE_OPS), recorded only on request; a
/// one-shot (`compose_run`) is recorded by default.
///
/// # Errors
///
/// Whatever `run` returns, as it is.
#[allow(
    clippy::too_many_arguments,
    reason = "the changelog's own inputs (reason, entry mode) travel beside the call's"
)]
pub async fn run_recorded_exec(
    cfg: &crate::config::Config,
    git: &crate::git::GitRepo,
    guard: &tokio::sync::RwLock<()>,
    site: ExecSite<'_>,
    argv: &[String],
    reason: Option<&str>,
    mode: crate::changelog::EntryMode,
    run: impl std::future::Future<Output = Result<CommandResult>>,
) -> Result<serde_json::Value> {
    let subject = exec_changelog_subject(site, argv);
    let record = |subject| crate::changelog::ChangeRecord {
        area: "docker",
        op: site.changelog_op(),
        node: site.node(),
        subject,
    };
    let out = match run.await {
        Ok(out) => out,
        Err(e) => {
            // The command may have run (the session dropped, the helper
            // failed mid-run): record it, outcome unknown.
            if exec_may_have_run(&e) {
                let subject = format!("{subject} (outcome unknown: the call failed)");
                crate::changelog::log_change(cfg, git, guard, record(&subject), reason, mode).await;
            }
            return Err(e);
        }
    };
    let changelog =
        crate::changelog::log_change(cfg, git, guard, record(&subject), reason, mode).await;
    Ok(exec_response_body(site, &out, changelog))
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
    let now = jiff::Timestamp::now();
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
    use hlctrl_priv::proto::docker_ops::{
        ComposeJobStart, CopyInResult, DfRow, DockerContainerDetail, DockerCopyIn, DockerExec,
        ExecResult,
    };
    use hlctrl_priv::proto::ops::{Holder, HolderTool, LockMode};
    use hlctrl_priv::proto::stream::{STREAM_ERR, STREAM_OUT};
    use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

    use super::*;
    use crate::priv_client::testing::FakeHelper;

    fn inv() -> Inventory {
        Inventory::from_str(
            "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n    \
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

    fn volume(
        name: &str,
        project: Option<&str>,
        containers: &[(&str, bool)],
    ) -> hlctrl_priv::proto::docker_ops::VolumeDetail {
        use hlctrl_priv::proto::docker_ops::{VolumeDetail, VolumeUser};
        VolumeDetail {
            name: name.into(),
            driver: "local".into(),
            project: project.map(str::to_string),
            containers: containers
                .iter()
                .map(|(c, r)| VolumeUser {
                    container: (*c).into(),
                    running: *r,
                })
                .collect(),
            orphan: containers.is_empty(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn volume_ls_filters_orphans_and_project_and_is_the_admins() {
        let h = FakeHelper::new();
        h.with_volume_store(vec![
            volume("web_data", Some("web"), &[("web-1", true)]),
            volume("web_old", Some("web"), &[]),
            volume("api_old", Some("api"), &[]),
        ]);
        let ls = |orphans, project: Option<&'static str>, caller| {
            let h = &h;
            async move {
                let f = VolumeFilter::new(orphans, project)?;
                docker_volume_ls(h, &inv(), "hlctrl", "box4", caller, true, &f).await
            }
        };
        let all = ls(false, None, CallerRole::Admin).await.unwrap();
        assert_eq!(all.volumes.len(), 3);
        assert_eq!(
            h.calls_of(Method::DockerVolumeLs)[0].params["include_size"],
            true
        );
        let orphans = ls(true, None, CallerRole::Admin).await.unwrap();
        let names: Vec<&str> = orphans.volumes.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, ["web_old", "api_old"]);
        let web = ls(true, Some("web"), CallerRole::Admin).await.unwrap();
        assert_eq!(web.volumes.len(), 1);
        for bad in ["we*", "", "-x"] {
            assert!(
                matches!(
                    VolumeFilter::new(false, Some(bad)),
                    Err(HlError::InvalidInput { .. })
                ),
                "{bad}"
            );
        }
        let e = ls(false, None, CallerRole::Tenant(Default::default()))
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn volume_remove_reads_back_the_post_state_and_keeps_refusals_typed() {
        let h = FakeHelper::new();
        h.with_volume_store(vec![
            volume("web_data", Some("web"), &[("web-1", true)]),
            volume("web_old", Some("web"), &[]),
            volume("web_other", Some("web"), &[]),
            volume("loose", None, &[]),
        ]);
        let rm = |name: &'static str, expect: Option<&'static str>| {
            let h = &h;
            async move {
                docker_volume_remove(h, &inv(), "hlctrl", "box4", CallerRole::Admin, name, expect)
                    .await
            }
        };
        let done = rm("web_old", Some("web")).await.unwrap();
        assert_eq!(done.exists, Some(false));
        assert_eq!(done.project.as_deref(), Some("web"));
        let left: Vec<&str> = done.residual.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(left, ["web_data", "web_other"]);
        assert_eq!(rm("loose", None).await.unwrap().residual.len(), 0);

        let e = rm("web_data", None).await.unwrap_err();
        match e {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.data["reason"], "in_use");
            }
            e => panic!("{e:?}"),
        }
        assert!(matches!(
            rm("gone", None).await.unwrap_err(),
            HlError::NotFound { .. }
        ));
        let calls = h.calls_of(Method::DockerVolumeRemove);
        assert_eq!(calls[0].params["name"], "web_old");
        assert_eq!(calls[0].params["expect_project"], "web");
        assert_eq!(calls[0].params["role"], "admin");
        // Bad input is refused before anything is sent.
        let before = h.calls().len();
        for bad in ["web_*", "-x", "", "a/b"] {
            assert!(
                matches!(rm(bad, None).await, Err(HlError::InvalidInput { .. })),
                "{bad}"
            );
        }
        assert!(matches!(
            rm("loose", Some("w*")).await,
            Err(HlError::InvalidInput { .. })
        ));
        assert_eq!(h.calls().len(), before);
    }

    #[tokio::test]
    async fn a_tenant_removes_only_its_projects_volume_and_gets_no_listing() {
        let h = FakeHelper::new();
        h.with_volume_store(vec![
            volume("web_old", Some("web"), &[]),
            volume("api_old", Some("api"), &[]),
        ]);
        let tenant = || CallerRole::Tenant(Default::default());
        let rm = |name, expect| {
            let h = &h;
            async move {
                docker_volume_remove(h, &inv(), "hlctrl", "box4", tenant(), name, expect).await
            }
        };
        assert!(matches!(
            rm("api_old", Some("web")).await.unwrap_err(),
            HlError::Helper { .. }
        ));
        assert!(matches!(
            rm("api_old", None).await.unwrap_err(),
            HlError::Denied { .. }
        ));
        let done = rm("web_old", Some("web")).await.unwrap();
        assert_eq!(done.exists, None);
        assert!(done.residual.is_empty());
        assert_eq!(h.calls_of(Method::DockerVolumeLs).len(), 0);
    }

    // ---- the volume-removal preflight --------------------------------------
    //
    // The preflight is the removal's lookup without the removal. Every test
    // here asserts the same about the recorded requests: no
    // `docker.volume_remove` was sent.

    /// An orphan of its project: the preflight says it would be removed and
    /// carries the row the node lists.
    #[tokio::test]
    async fn volume_preflight_of_an_orphan_would_remove_it_and_never_removes() {
        let h = FakeHelper::new();
        h.with_volume_store(vec![
            volume("web_data", Some("web"), &[("web-1", true)]),
            volume("web_old", Some("web"), &[]),
        ]);
        let pre = docker_volume_remove_preflight(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            CallerRole::Admin,
            "web_old",
            Some("web"),
        )
        .await
        .unwrap();
        assert_eq!(pre.node, "box4");
        assert_eq!(pre.name, "web_old");
        assert_eq!(pre.project.as_deref(), Some("web"));
        assert!(pre.orphan);
        assert_eq!(pre.would, VolumeWould::Remove);
        assert_eq!(pre.would_refuse, None);
        let body = serde_json::to_value(&pre).unwrap();
        assert_eq!(body["would"], "remove");
        assert_eq!(body["driver"], "local");
        assert!(body.get("would_refuse").is_none(), "{body}");
        // The listing is the only read: no size scan, and no removal.
        let calls = h.calls_of(Method::DockerVolumeLs);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].params["include_size"], false);
        assert_eq!(calls[0].params["role"], "admin");
        assert!(h.calls_of(Method::DockerVolumeRemove).is_empty());
    }

    /// A volume a container mounts — running or stopped — is the removal's own
    /// `conflict` / `in_use`, named in the result with the containers beside
    /// it, and the call is ok.
    #[tokio::test]
    async fn volume_preflight_of_an_in_use_volume_reports_the_refusal() {
        for name in ["web_data", "web_stopped"] {
            let h = FakeHelper::new();
            h.with_volume_store(vec![
                volume("web_data", Some("web"), &[("web-1", true)]),
                volume("web_stopped", Some("web"), &[("web-old-1", false)]),
            ]);
            let pre = docker_volume_remove_preflight(
                &h,
                &inv(),
                "hlctrl",
                "box4",
                CallerRole::Admin,
                name,
                None,
            )
            .await
            .unwrap();
            assert_eq!(pre.would, VolumeWould::Refuse);
            let body = serde_json::to_value(&pre).unwrap();
            assert_eq!(body["would"], "refuse");
            assert_eq!(body["would_refuse"]["error"], "helper", "{body}");
            assert_eq!(body["would_refuse"]["kind"], "conflict");
            assert_eq!(body["would_refuse"]["data"]["reason"], "in_use");
            assert_eq!(body["would_refuse"]["data"]["target"], name);
            assert_eq!(
                body["containers"][0]["container"],
                if name == "web_data" {
                    "web-1"
                } else {
                    "web-old-1"
                }
            );
            assert!(h.calls_of(Method::DockerVolumeRemove).is_empty());
        }
    }

    /// A label that is not the one the call expected is the removal's own
    /// `project_mismatch`, and it is judged before the in-use check, as the
    /// helper judges it.
    #[tokio::test]
    async fn volume_preflight_of_a_project_mismatch_reports_the_refusal() {
        let h = FakeHelper::new();
        h.with_volume_store(vec![volume("api_old", Some("api"), &[])]);
        let pre = docker_volume_remove_preflight(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            CallerRole::Admin,
            "api_old",
            Some("web"),
        )
        .await
        .unwrap();
        let body = serde_json::to_value(&pre).unwrap();
        assert_eq!(body["would"], "refuse");
        assert_eq!(body["would_refuse"]["kind"], "conflict");
        assert_eq!(body["would_refuse"]["data"]["reason"], "project_mismatch");
        assert!(
            body["would_refuse"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("not web")),
            "{body}"
        );
        assert!(h.calls_of(Method::DockerVolumeRemove).is_empty());
    }

    /// A name the node does not list is the removal's own `not_found`: the
    /// preflight fails the same way, it does not report a removal.
    #[tokio::test]
    async fn volume_preflight_of_a_missing_volume_is_the_removals_not_found() {
        let h = FakeHelper::new();
        h.with_volume_store(vec![volume("web_old", Some("web"), &[])]);
        let e = docker_volume_remove_preflight(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            CallerRole::Admin,
            "gone",
            None,
        )
        .await
        .unwrap_err();
        match e {
            HlError::NotFound { message, data } => {
                assert_eq!(message, "volume \"gone\" does not exist");
                assert_eq!(data["target"], "gone");
            }
            e => panic!("{e:?}"),
        }
        assert!(h.calls_of(Method::DockerVolumeRemove).is_empty());
    }

    /// A bad name or project is refused before the node is asked, exactly as
    /// the removal refuses it, so a call that cannot run costs no round trip.
    #[tokio::test]
    async fn volume_preflight_refuses_bad_input_before_it_asks_the_node() {
        let h = FakeHelper::new();
        h.with_volume_store(vec![volume("web_old", Some("web"), &[])]);
        for bad in ["web_*", "-x", "", "a/b"] {
            assert!(
                matches!(
                    docker_volume_remove_preflight(
                        &h,
                        &inv(),
                        "hlctrl",
                        "box4",
                        CallerRole::Admin,
                        bad,
                        None,
                    )
                    .await,
                    Err(HlError::InvalidInput { .. })
                ),
                "{bad}"
            );
        }
        assert!(
            matches!(
                docker_volume_remove_preflight(
                    &h,
                    &inv(),
                    "hlctrl",
                    "box4",
                    CallerRole::Admin,
                    "web_old",
                    Some("w*"),
                )
                .await,
                Err(HlError::InvalidInput { .. })
            ),
            "a wildcard project"
        );
        assert!(h.calls().is_empty(), "nothing was sent to the node");
    }

    #[tokio::test]
    async fn helper_status_of_a_helper_without_update_status_has_no_state() {
        use hlctrl_priv::proto::ops::{HelperUpdateStatus, HelperUpdateStatusResult, UpdateState};
        let target = HelperVersion::parse("0.2.0").unwrap();
        let h = FakeHelper::new();
        h.with_helper_version("0.1.0");
        let st = helper_status(&h, &inv(), "hlctrl", "box4", &target)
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
        let st = helper_status(&h, &inv(), "hlctrl", "box4", &target)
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
            "nodes:\n  firewall:\n    ssh_host: box3\n    ssh_user: admin\n    \
             context: null\n    docker_root: null\n    helper: false\n    enabled: true\n",
        )
        .unwrap();
        let h = FakeHelper::new();
        let target = HelperVersion::parse("0.2.0").unwrap();
        let check = |e: HlError| {
            let body = crate::error::envelope(&e);
            assert_eq!(body["error"], "not_found", "{body}");
            assert_eq!(body["data"]["reason"], "no_helper", "{body}");
            assert_eq!(body["data"]["node"], "firewall", "{body}");
        };
        check(
            helper_update(
                &h,
                &inv,
                "hlctrl",
                "firewall",
                &target,
                &UpdateOpts::default(),
            )
            .await
            .unwrap_err(),
        );
        check(
            helper_status(&h, &inv, "hlctrl", "firewall", &target)
                .await
                .unwrap_err(),
        );
        check(
            docker_image_ls(&h, &inv, "hlctrl", "firewall")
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
        let rows = docker_image_ls(&h, &inv(), "hlctrl", "box4").await.unwrap();
        assert_eq!(rows[0].tag, "1.27");
        let df = docker_df(&h, &inv(), "hlctrl", "box4").await.unwrap();
        assert_eq!(df.images.reclaimable, "500MB");
    }

    #[tokio::test]
    async fn node_stats_sends_the_window_the_list_length_and_the_role() {
        let h = FakeHelper::new();
        h.on::<SystemStats, _>(|_| Ok(SystemStatsResult::default()));
        let (h, inv) = (&h, &inv());
        let ask = |window, top, caller| async move {
            node_stats(h, inv, "hlctrl", "box4", window, top, caller)
                .await
                .unwrap()
        };
        ask(None, None, CallerRole::Admin).await;
        ask(Some(30), Some(0), CallerRole::Tenant(Default::default())).await;
        let calls = h.calls_of(Method::SystemStats);
        assert_eq!(
            calls[0].params,
            serde_json::json!({
                "role": "admin",
                "window_seconds": WindowSeconds::default().get(),
                "top": TopCount::default().get(),
            })
        );
        assert_eq!(calls[1].params["window_seconds"], 30);
        assert_eq!(calls[1].params["top"], 0);
        assert!(
            calls[1].params["role"].get("tenant").is_some(),
            "{:?}",
            calls[1].params
        );
    }

    #[tokio::test]
    async fn node_stats_refuses_bad_numbers_and_nodes_and_calls_nothing() {
        let h = FakeHelper::new();
        for (window, top) in [(Some(0), None), (Some(31), None), (None, Some(51))] {
            let e = node_stats(&h, &inv(), "hlctrl", "box4", window, top, CallerRole::Admin)
                .await
                .unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        }
        for node in ["nope", "off", "box4*"] {
            let e = node_stats(&h, &inv(), "hlctrl", node, None, None, CallerRole::Admin)
                .await
                .unwrap_err();
            assert!(matches!(e, HlError::UnknownNode { .. }), "{node}: {e:?}");
        }
        assert!(h.calls().is_empty());
    }

    #[tokio::test]
    async fn node_stats_of_a_helper_without_the_op_is_unsupported() {
        let h = FakeHelper::new();
        let e = node_stats(&h, &inv(), "hlctrl", "box4", None, None, CallerRole::Admin)
            .await
            .unwrap_err();
        assert!(
            matches!(&e, HlError::UnsupportedOperation { op, .. } if op == "system.stats"),
            "{e:?}"
        );
    }

    #[test]
    fn the_stats_call_may_outlast_its_window() {
        let window = WindowSeconds::new(30).unwrap();
        assert_eq!(
            stats_timeout(Some(Duration::from_secs(60)), window),
            Some(Duration::from_secs(130))
        );
        assert_eq!(stats_timeout(None, window), None);
    }

    #[tokio::test]
    async fn an_unknown_or_disabled_node_is_unknown_node_and_nothing_is_called() {
        let h = FakeHelper::new();
        for node in ["nope", "off", "box4*"] {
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
        let out = docker_image_prune(&h, &inv(), "hlctrl", "box4", mode)
            .await
            .unwrap();
        assert_eq!(out.space_reclaimed, "1.2GB");

        h.on::<DockerImagePrune, _>(|_| Err(HelperError::new(ErrorKind::Denied, "no docker")));
        let e = docker_image_prune(&h, &inv(), "hlctrl", "box4", PruneMode::Dangling)
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");
    }

    /// Every exec site tags its changelog entry with an op the changelog
    /// prune counts as automatic (`changelog::AUTO_OPS`).
    #[test]
    fn exec_site_ops_are_auto_changelog_ops() {
        let m = matched();
        for site in [
            ExecSite::Container(&m),
            ExecSite::Oneshot {
                project: &m,
                service: "migrate",
            },
        ] {
            let op = site.changelog_op();
            assert!(crate::changelog::is_auto_op("docker", op), "{op}");
        }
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
            exec_changelog_subject(
                ExecSite::Container(&matched()),
                &["sh", "-c", "echo $TOKEN"]
            ),
            "app-web-1: sh"
        );
        assert_eq!(
            exec_changelog_subject(ExecSite::Container(&matched()), &["x`y", "secret"]),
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
            HlError::SelfNetwork {
                message: "x".into(),
                data: Default::default(),
            },
            HlError::ForbiddenByGrant { op: "x".into() },
            HlError::UnknownNode { node: "x".into() },
            HlError::unreachable("box4", "never reached"),
            // A compose one-shot's service definition refused, or a project
            // compose cannot render: judged before `docker compose run`.
            HlError::Helper {
                node: "box4".into(),
                error: Box::new(HelperError::new(ErrorKind::BindDenied, "x")),
            },
            HlError::ValidationFailed {
                message: "x".into(),
            },
        ] {
            assert!(!exec_may_have_run(&refused), "{refused:?}");
        }
        let lost = HlError::Unreachable {
            node: "box4".into(),
            message: "dropped".into(),
            outcome_unknown: true,
        };
        assert!(exec_may_have_run(&lost));
        assert!(exec_may_have_run(&HlError::Helper {
            node: "box4".into(),
            error: Box::new(HelperError::new(ErrorKind::Internal, "x")),
        }));
    }

    fn matched() -> ServiceMatch {
        ServiceMatch {
            project: "app".into(),
            service: "web".into(),
            node: "box4".into(),
            container: "app-web-1".into(),
            state: "running".into(),
            status: "Up".into(),
            image: "img".into(),
            compose_path: "/srv/app/compose.yaml".into(),
            ports: vec![],
            root: None,
        }
    }

    fn result(timed_out: bool, truncated: bool) -> CommandResult {
        CommandResult {
            exit_code: 3,
            stdout: b"out \xff\n".to_vec(),
            stderr: b"err\n\n".to_vec(),
            timed_out,
            truncated,
            redactions: 0,
            scrub_incomplete: false,
            duration_ms: 12,
            container_left: false,
        }
    }

    #[test]
    fn exec_response_body_has_the_documented_shape_and_a_note_only_for_a_kill() {
        let body = exec_response_body(
            ExecSite::Container(&matched()),
            &result(false, false),
            serde_json::json!({"a": 1}),
        );
        assert_eq!(body["node"], "box4");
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
            let body = exec_response_body(
                ExecSite::Container(&matched()),
                &result(t, c),
                serde_json::json!({}),
            );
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
            ExecSite::Container(&matched()),
            &argv,
            Some("look around"),
            crate::changelog::EntryMode::RECORD,
            async { Ok(result(false, true)) },
        )
        .await
        .unwrap();
        assert_eq!(body["container"], "app-web-1");
        assert_eq!(body["note"], EXEC_KILLED_NOTE);
        // The state clone does not exist here: reported, not raised.
        assert_eq!(body["changelog"]["logged"], false);
        assert!(body["changelog"].get("error").is_some(), "{body}");

        // An exec is routine: not asked to record, it writes nothing.
        let body = run_recorded_exec(
            &cfg,
            &git,
            &guard,
            ExecSite::Container(&matched()),
            &argv,
            Some("look around"),
            crate::changelog::EntryMode::DEFAULT,
            async { Ok(result(false, false)) },
        )
        .await
        .unwrap();
        assert_eq!(
            body["changelog"],
            serde_json::json!({"logged": false, "reason": "routine"})
        );

        let e = run_recorded_exec(
            &cfg,
            &git,
            &guard,
            ExecSite::Container(&matched()),
            &argv,
            None,
            crate::changelog::EntryMode::RECORD,
            async {
                Err(HlError::Denied {
                    message: "no".into(),
                    data: Default::default(),
                })
            },
        )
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
                scrub_incomplete: false,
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
        let out = docker_exec(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::priv_client::proto::Role::Admin,
            container(),
            req,
        )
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
                scrub_incomplete: false,
            })
        });
        let out = docker_exec(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::priv_client::proto::Role::Admin,
            container(),
            exec_req(&["env"]),
        )
        .await
        .unwrap();
        assert_eq!(out.redactions, 3);
        let body = exec_response_body(ExecSite::Container(&matched()), &out, serde_json::json!({}));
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
            "box4",
            crate::priv_client::proto::Role::Admin,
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
                scrub_incomplete: false,
            })
        });
        let out = docker_exec(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::priv_client::proto::Role::Admin,
            container(),
            exec_req(&["x"]),
        )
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
                scrub_incomplete: false,
            })
        });
        let out = docker_exec(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::priv_client::proto::Role::Admin,
            container(),
            exec_req(&["x"]),
        )
        .await
        .unwrap();
        assert!(out.truncated && !out.timed_out);

        h.on::<DockerExec, _>(|_| Err(HelperError::new(ErrorKind::Denied, "privileged")));
        let e = docker_exec(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::priv_client::proto::Role::Admin,
            container(),
            exec_req(&["x"]),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");

        h.on::<DockerExec, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "gone")));
        let e = docker_exec(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::priv_client::proto::Role::Admin,
            container(),
            exec_req(&["x"]),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");

        let calls = h.calls().len();
        let e = docker_exec(
            &h,
            &inv(),
            "hlctrl",
            "off",
            crate::priv_client::proto::Role::Admin,
            container(),
            exec_req(&["x"]),
        )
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

    fn project() -> ProjectName {
        ProjectName::parse("app").unwrap()
    }

    #[tokio::test]
    async fn oneshot_sends_our_project_and_service_and_keeps_output_bytes_exact() {
        let h = FakeHelper::new();
        h.on_ctx::<ComposeOneshot, _>(|ctx, p| {
            assert_eq!(p.project.as_str(), "app");
            assert_eq!(p.service.as_str(), "migrate");
            let argv: Vec<&str> = p.argv.iter().map(ExecArg::as_str).collect();
            assert_eq!(argv, ["manage", "migrate", " --plan "]);
            assert_eq!(p.user.as_ref().map(ExecUser::as_str), Some("app"));
            assert_eq!(p.workdir.as_ref().map(ExecWorkdir::as_str), Some("/srv"));
            assert_eq!(p.timeout_secs.map(ExecTimeoutSecs::get), Some(30));
            assert_eq!(p.max_output_bytes, None);
            ctx.write_output(STREAM_OUT, b"done \r\r\n")?;
            ctx.write_output(STREAM_ERR, b"\twarn ")?;
            Ok(hlctrl_priv::proto::docker_ops::OneshotResult {
                exit_code: 1,
                timed_out: true,
                truncated: false,
                redactions: 2,
                container_left: true,
            })
        });
        let req = exec_request(
            &strings(&["manage", "migrate", " --plan "]),
            Some("app"),
            Some("/srv"),
            Some(30),
            None,
        )
        .unwrap();
        let service = oneshot_service("migrate").unwrap();
        let out = compose_oneshot(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            project(),
            service,
            req,
        )
        .await
        .unwrap();
        assert_eq!(out.exit_code, 1);
        assert_eq!(out.stdout, b"done \r\r\n", "no byte trimmed");
        assert_eq!(out.stderr, b"\twarn ");
        assert!(out.timed_out && !out.truncated && out.container_left);
        assert_eq!(out.redactions, 2);
        assert_eq!(h.calls_of(Method::ComposeOneshot).len(), 1);
        // Nothing else was asked of the helper: no container to read.
        assert_eq!(h.calls_of(Method::DockerContainerDetail).len(), 0);

        let m = matched();
        let site = ExecSite::Oneshot {
            project: &m,
            service: "migrate",
        };
        let body = exec_response_body(site, &out, serde_json::json!({}));
        assert_eq!(body["node"], "box4");
        assert_eq!(body["project"], "app");
        assert_eq!(body["service"], "migrate");
        assert_eq!(body["container_left"], true);
        assert!(body.get("container").is_none(), "{body}");
        assert_eq!(body["stdout"], "done \r\r\n");
        assert_eq!(body["note"], ONESHOT_LEFT_NOTE);
        let removed = CommandResult {
            container_left: false,
            ..out
        };
        let body = exec_response_body(site, &removed, serde_json::json!({}));
        assert_eq!(body["note"], ONESHOT_KILLED_NOTE);
        assert_eq!(
            exec_changelog_subject(site, &["manage", "secret-arg"]),
            "app/migrate: manage"
        );
    }

    #[test]
    fn oneshot_service_is_the_helpers_newtype_or_refused_whole() {
        assert_eq!(
            oneshot_service("db-migrate").unwrap().as_str(),
            "db-migrate"
        );
        for bad in ["", "web*", "we?b", "[w]", "-web", "a b", " web", "a/b"] {
            assert!(
                matches!(oneshot_service(bad), Err(HlError::InvalidInput { .. })),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn oneshot_keeps_a_helper_refusal_typed() {
        let h = FakeHelper::new();
        h.on::<ComposeOneshot, _>(|_| {
            Err(HelperError::new(
                ErrorKind::BindDenied,
                "the bind policy refuses",
            ))
        });
        let e = compose_oneshot(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            project(),
            oneshot_service("web").unwrap(),
            exec_req(&["id"]),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&e, HlError::Helper { error, .. } if error.kind == ErrorKind::BindDenied),
            "{e:?}"
        );
        assert!(!exec_may_have_run(&e));
    }

    /// A tenant's `bind_denied` from `compose.oneshot` and
    /// `compose.job_start` says what the call consulted (`data.allowance`),
    /// as every other content refusal does; the admin's carries none.
    #[tokio::test]
    async fn oneshot_and_job_start_annotate_a_tenants_bind_denied() {
        use crate::caller::{CallerRole, TenantAllowance};
        let h = FakeHelper::new();
        let refuse = || HelperError::new(ErrorKind::BindDenied, "the bind policy refuses");
        h.on::<ComposeOneshot, _>(move |_| Err(refuse()));
        h.on::<ComposeJobStart, _>(move |_| Err(refuse()));
        let tenant = CallerRole::Tenant(TenantAllowance::none());
        let want = "allowance: empty (no rule with a compose allowance covers box4/app)";
        for caller in [tenant, CallerRole::Admin] {
            let oneshot = compose_oneshot(
                &h,
                &inv(),
                "hlctrl",
                "box4",
                caller.clone(),
                project(),
                oneshot_service("web").unwrap(),
                exec_req(&["id"]),
            )
            .await
            .unwrap_err();
            let job = job_start(
                &h,
                &inv(),
                "hlctrl",
                "box4",
                caller.clone(),
                project(),
                oneshot_service("migrate").unwrap(),
                job_req(&["id"]),
            )
            .await
            .unwrap_err();
            for e in [oneshot, job] {
                assert!(
                    matches!(&e, HlError::Helper { error, .. } if error.kind == ErrorKind::BindDenied),
                    "{e:?}"
                );
                let allowance = crate::error::envelope(&e)["data"].get("allowance").cloned();
                match caller {
                    CallerRole::Admin => assert!(allowance.is_none(), "{e:?}"),
                    _ => assert_eq!(allowance.unwrap()["text"], want, "{e:?}"),
                }
            }
        }
    }

    fn job_req(argv: &[&str]) -> JobRequest {
        job_request(&strings(argv), None, None).unwrap()
    }

    fn job_result() -> JobStartResult {
        JobStartResult {
            job_id: "0123456789abcdef".into(),
            container: "app-migrate-job-0123456789abcdef".into(),
            project: "app".into(),
            service: "migrate".into(),
        }
    }

    /// The op params carry the project and service this codebase resolved and
    /// the argv exactly as given; the reply is the job's identity, and the
    /// body names the calls that follow it.
    #[tokio::test]
    async fn job_start_sends_our_project_and_service_and_names_the_job() {
        let h = FakeHelper::new();
        h.on::<ComposeJobStart, _>(|p| {
            assert_eq!(p.project.as_str(), "app");
            assert_eq!(p.service.as_str(), "migrate");
            let argv: Vec<&str> = p.argv.iter().map(ExecArg::as_str).collect();
            assert_eq!(argv, ["manage", "migrate", " --plan "]);
            assert_eq!(p.user.as_ref().map(ExecUser::as_str), Some("app"));
            assert_eq!(p.workdir.as_ref().map(ExecWorkdir::as_str), Some("/srv"));
            Ok(job_result())
        });
        let req = job_request(
            &strings(&["manage", "migrate", " --plan "]),
            Some("app"),
            Some("/srv"),
        )
        .unwrap();
        let out = job_start(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            project(),
            oneshot_service("migrate").unwrap(),
            req,
        )
        .await
        .unwrap();
        assert_eq!(out.job_id, "0123456789abcdef");
        assert_eq!(out.container, "app-migrate-job-0123456789abcdef");
        assert_eq!(h.calls_of(Method::ComposeJobStart).len(), 1);
        // The job's output is not this call's: nothing is streamed.
        assert_eq!(h.calls_of(Method::DockerContainerDetail).len(), 0);

        let m = matched();
        let site = JobSite {
            project: &m,
            service: "migrate",
        };
        let body = job_response_body(site, &out, serde_json::json!({}));
        assert_eq!(body["node"], "box4");
        assert_eq!(body["project"], "app");
        assert_eq!(body["service"], "migrate");
        assert_eq!(body["job_id"], "0123456789abcdef");
        assert_eq!(body["container"], "app-migrate-job-0123456789abcdef");
        assert_eq!(
            body["next"],
            serde_json::json!([
                {"tool": "homelab_logs",
                 "args": {"service": "app-migrate-job-0123456789abcdef", "node": "box4"},
                 "why": "what the job has written so far"},
                {"tool": "homelab_job_status",
                 "args": {"service": "app", "node": "box4", "job_id": "0123456789abcdef"},
                 "why": "whether the job is still running and what it exited with"},
                {"tool": "homelab_job_remove",
                 "args": {"service": "app", "node": "box4", "job_id": "0123456789abcdef"},
                 "why": "remove the job's container once its output has been read"},
            ])
        );
        // The changelog names the project, the service, the job and the
        // program only, never the arguments.
        assert_eq!(
            job_changelog_subject(site, Some(&out.job_id), &strings(&["manage", "s3cr3t"])),
            "app/migrate job 0123456789abcdef: manage"
        );
        assert_eq!(
            job_changelog_subject(site, None, &strings(&["manage"])),
            "app/migrate job unknown: manage"
        );
    }

    #[test]
    fn job_request_is_the_helpers_newtypes_or_refused_whole() {
        assert_eq!(
            job_request(&strings(&["id"]), None, None).unwrap().argv[0].as_str(),
            "id"
        );
        for (argv, user, workdir) in [
            (vec![], None, None),
            (strings(&[""]), None, None),
            (strings(&["a\0b"]), None, None),
            (strings(&["id"]), Some("-u"), None),
            (strings(&["id"]), None, Some("relative")),
        ] {
            assert!(
                matches!(
                    job_request(&argv, user, workdir),
                    Err(HlError::InvalidInput { .. })
                ),
                "{argv:?} {user:?} {workdir:?}"
            );
        }
    }

    /// The job cap passes through as a structured `conflict` with its reason,
    /// and records no changelog entry: nothing ran.
    #[tokio::test]
    async fn job_start_keeps_the_job_cap_typed() {
        let h = FakeHelper::new();
        h.on::<ComposeJobStart, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Conflict, "the project has 16 jobs already")
                    .with("reason", "too_many_jobs"),
            )
        });
        let e = job_start(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            project(),
            oneshot_service("migrate").unwrap(),
            job_req(&["id"]),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&e, HlError::Helper { error, .. }
                if error.kind == ErrorKind::Conflict && error.data_str("reason") == Some("too_many_jobs")),
            "{e:?}"
        );
        assert!(!job_may_have_run(&e));
        // A refusal that ran nothing is not a changelog entry, and an
        // `unreachable` after the request was sent is.
        assert!(!job_may_have_run(&HlError::not_found("no service")));
        assert!(job_may_have_run(&HlError::Unreachable {
            node: "box4".into(),
            message: "lost".into(),
            outcome_unknown: true,
        }));
    }

    // ---- a job's status and removal --------------------------------------

    use hlctrl_priv::proto::docker_ops::{
        ContainerDetail, ContainerRemoveResult, DetailState, DockerContainerRemove, DockerPs,
    };

    /// A `docker.ps` row of `project`, with its compose labels set.
    fn row(project: &str, service: &str, name: &str, state: &str) -> ContainerRow {
        ContainerRow {
            id: format!("id-of-{name}"),
            name: name.into(),
            state: state.into(),
            status: state.into(),
            image: "nginx".into(),
            project: Some(project.into()),
            service: Some(service.into()),
            working_dir: None,
            config_files: None,
            ports: Vec::new(),
        }
    }

    /// A job container of `project`: the name, the service label and the
    /// one-off label that make a job a job.
    fn job_row(project: &str, service: &str, id: &str) -> ContainerRow {
        row(
            project,
            service,
            &format!("{project}-{service}-job-{id}"),
            "exited",
        )
    }

    /// What `docker.container_detail` answers for `name`: `oneoff` is the
    /// label docker gives a one-off (`None` leaves it out).
    fn detail(name: &str, state: &str, exit_code: i64, oneoff: Option<&str>) -> ContainerDetail {
        let mut labels = std::collections::BTreeMap::new();
        if let Some(v) = oneoff {
            labels.insert(ONEOFF_LABEL.to_string(), v.to_string());
        }
        ContainerDetail {
            id: format!("id-of-{name}"),
            name: name.into(),
            image_ref: "nginx".into(),
            state: DetailState {
                status: state.into(),
                exit_code,
                restart_count: 0,
                started_at: "2026-11-16T10:00:00Z".into(),
                finished_at: if state == "running" {
                    "0001-01-01T00:00:00Z".into()
                } else {
                    "2026-11-16T10:05:00Z".into()
                },
                oom_killed: false,
                error: String::new(),
            },
            health: None,
            env: Vec::new(),
            env_withheld: 0,
            mounts: Vec::new(),
            networks: Vec::new(),
            labels,
            restart_policy: "no".into(),
            truncated: false,
            redactions: 0,
            scrub_incomplete: false,
        }
    }

    /// The canned helper for the job tools: `rows` is what `docker.ps` lists
    /// for the project, each with whether docker gives it the one-off label;
    /// every name in it answers `docker.container_detail` with its state and
    /// that label, and `docker.container_remove` takes the container out of
    /// the listing, which is what the read-back then reports.
    fn jobs_helper(rows: Vec<(ContainerRow, bool)>) -> FakeHelper {
        let h = FakeHelper::new();
        let store = std::sync::Arc::new(std::sync::Mutex::new(rows));
        {
            let store = std::sync::Arc::clone(&store);
            h.on::<DockerPs, _>(move |p| {
                let want = match &p.filter {
                    PsFilter::Project(p) => p.as_str(),
                    _ => "",
                };
                Ok(store
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(r, _)| r.project.as_deref() == Some(want))
                    .map(|(r, _)| r.clone())
                    .collect())
            });
        }
        {
            let store = std::sync::Arc::clone(&store);
            h.on::<DockerContainerDetail, _>(move |p| {
                let name = p.container.as_str();
                let found = store
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(r, _)| r.name == name)
                    .cloned();
                match found {
                    Some((r, oneoff)) => Ok(detail(
                        name,
                        &r.state,
                        0,
                        Some(if oneoff { ONEOFF_TRUE } else { "False" }),
                    )),
                    None => Err(HelperError::new(
                        ErrorKind::NotFound,
                        format!("no container {name}"),
                    )),
                }
            });
        }
        {
            let store = std::sync::Arc::clone(&store);
            h.on::<DockerContainerRemove, _>(move |p| {
                let name = p.container.as_str().to_string();
                let mut rows = store.lock().unwrap();
                let before = rows.len();
                rows.retain(|(r, _)| r.name != name);
                if rows.len() == before {
                    return Err(HelperError::new(
                        ErrorKind::NotFound,
                        format!("no container {name}"),
                    ));
                }
                let service = name
                    .rsplit_once("-job-")
                    .and_then(|(head, _)| head.rsplit_once('-'))
                    .map(|(_, s)| s.to_string())
                    .unwrap_or_default();
                Ok(ContainerRemoveResult {
                    container: name,
                    id: "an-id".into(),
                    project: "app".into(),
                    service,
                    removed: true,
                })
            });
        }
        h
    }

    /// The same rows, every one of them a real one-off.
    fn job_rows(rows: Vec<ContainerRow>) -> Vec<(ContainerRow, bool)> {
        rows.into_iter().map(|r| (r, true)).collect()
    }

    /// The name parser: the helper's shape, and nothing beside it.
    #[test]
    fn job_name_is_the_helpers_shape_and_nothing_else() {
        let hex = "0123456789abcdef";
        assert_eq!(
            job_name(&format!("app-migrate-job-{hex}"), "app"),
            Some(JobName {
                service: "migrate",
                job_id: hex
            })
        );
        // A service name that holds `-job-`: the last one is the separator.
        assert_eq!(
            job_name(&format!("app-a-job-b-job-{hex}"), "app"),
            Some(JobName {
                service: "a-job-b",
                job_id: hex
            })
        );
        for name in [
            "app-migrate-job-0123456789abcde",   // one hex short
            "app-migrate-job-0123456789abcdef0", // one hex over
            "app-migrate-job-0123456789abcdeg",  // not hex
            "app-migrate-job-0123456789ABCDEF",  // not lowercase
            "app-migrate-job-",
            "app-migrate-1",
            "app-job-0123456789abcdef",           // no service
            "other-migrate-job-0123456789abcdef", // another project
            "app-migrate-job-0123456789abcdef-extra",
        ] {
            assert_eq!(job_name(name, "app"), None, "{name}");
        }
    }

    #[test]
    fn parse_job_id_is_16_lowercase_hex_or_invalid_input() {
        assert_eq!(
            parse_job_id("0123456789abcdef").unwrap(),
            "0123456789abcdef"
        );
        for bad in [
            "",
            "0",
            "0123456789abcde",
            "0123456789abcdef0",
            "deadbeefdeadbeef;",
        ] {
            assert!(
                matches!(parse_job_id(bad), Err(HlError::InvalidInput { .. })),
                "{bad:?}"
            );
        }
    }

    /// The listing is the project's job containers only: a service container,
    /// a look-alike name, a container whose service label contradicts its
    /// name, and a container that carries the name without the one-off label
    /// are none of them jobs.
    #[tokio::test]
    async fn job_status_lists_the_projects_jobs_only() {
        let h = jobs_helper(vec![
            (job_row("app", "migrate", "0123456789abcdef"), true),
            (job_row("app", "import", "fedcba9876543210"), true),
            (row("app", "web", "app-web-1", "running"), true),
            // A name one hex short, a service label that contradicts the name,
            // and a real one-off of another project.
            (
                row("app", "web", "app-web-job-0123456789abcde", "exited"),
                true,
            ),
            (
                row("app", "other", "app-web-job-1111111111111111", "exited"),
                true,
            ),
            (
                row("app", "web", "app-web-job-2222222222222222", "exited"),
                false,
            ),
            (
                row(
                    "other",
                    "migrate",
                    "other-migrate-job-0123456789abcdef",
                    "exited",
                ),
                true,
            ),
        ]);
        let jobs = job_status(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            jobs.iter()
                .map(|j| (j.job_id.as_str(), j.service.as_str(), j.state.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("0123456789abcdef", "migrate", "exited"),
                ("fedcba9876543210", "import", "exited"),
            ]
        );
        assert_eq!(jobs[0].container, "app-migrate-job-0123456789abcdef");
        assert_eq!(jobs[0].started_at, "2026-11-16T10:00:00Z");
        assert_eq!(jobs[0].finished_at, "2026-11-16T10:05:00Z");
        assert!(!jobs[0].oom_killed);
        // One detail call per job whose name parses, and none for a container
        // whose name is not a job name at all.
        assert_eq!(h.calls_of(Method::DockerContainerDetail).len(), 3);
        assert_eq!(h.calls_of(Method::DockerPs).len(), 1);
    }

    /// A running job reports docker's own state, exit code and timestamps; the
    /// detail's values are what the answer carries, not the row's.
    #[tokio::test]
    async fn job_status_reports_the_detail_of_each_job() {
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(|_| Ok(vec![job_row("app", "migrate", "0123456789abcdef")]));
        h.on::<DockerContainerDetail, _>(|p| {
            Ok(ContainerDetail {
                state: DetailState {
                    status: "running".into(),
                    exit_code: 0,
                    restart_count: 0,
                    started_at: "2026-11-16T10:00:00Z".into(),
                    finished_at: "0001-01-01T00:00:00Z".into(),
                    oom_killed: true,
                    error: String::new(),
                },
                ..detail(p.container.as_str(), "running", 0, Some(ONEOFF_TRUE))
            })
        });
        let jobs = job_status(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            Some("0123456789abcdef"),
        )
        .await
        .unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].state, "running");
        assert_eq!(jobs[0].exit_code, 0);
        assert_eq!(jobs[0].finished_at, "0001-01-01T00:00:00Z");
        assert!(jobs[0].oom_killed);
    }

    /// A job whose detail cannot be read because its container is gone is left
    /// out of the answer. A node that stops answering is not: a short list
    /// reads as "these are all the jobs", so that failure is the caller's.
    #[tokio::test]
    async fn job_status_propagates_a_failure_that_is_not_an_absent_container() {
        let h = jobs_helper(job_rows(vec![
            job_row("app", "migrate", "0123456789abcdef"),
            job_row("app", "seed", "1111111111111111"),
        ]));
        h.on::<DockerContainerDetail, _>(|p| {
            if p.container.as_str() == "app-seed-job-1111111111111111" {
                return Err(HelperError::new(ErrorKind::NotFound, "no such container"));
            }
            Ok(detail(
                p.container.as_str(),
                "running",
                0,
                Some(ONEOFF_TRUE),
            ))
        });
        let jobs = job_status(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(jobs.len(), 1, "the gone job is left out: {jobs:?}");
        assert_eq!(jobs[0].service, "migrate");

        // The same call, and the node stops answering for every container.
        h.on::<DockerContainerDetail, _>(|_| {
            Err(HelperError::new(
                ErrorKind::Unavailable,
                "the helper went away",
            ))
        });
        let e = job_status(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            None,
        )
        .await
        .unwrap_err();
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "helper", "{body}");
        assert_eq!(body["kind"], "unavailable", "{body}");
    }

    /// One job by id; an id the project has no job for — including a
    /// look-alike's — is `not_found`, and a malformed id is refused before
    /// anything is asked of the node.
    #[tokio::test]
    async fn job_status_one_by_id_and_an_unknown_id_is_not_found() {
        let h = jobs_helper(job_rows(vec![
            job_row("app", "migrate", "0123456789abcdef"),
            // The name says `web`; the service label says otherwise, so it is
            // not a job and its id is not one either.
            row("app", "other", "app-web-job-fedcba9876543210", "exited"),
        ]));
        let jobs = job_status(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            Some("0123456789abcdef"),
        )
        .await
        .unwrap();
        assert_eq!(jobs.len(), 1, "{jobs:?}");
        assert_eq!(jobs[0].service, "migrate");

        for id in ["ffffffffffffffff", "fedcba9876543210"] {
            let e = job_status(
                &h,
                &inv(),
                "hlctrl",
                "box4",
                crate::caller::CallerRole::Admin,
                &project(),
                Some(id),
            )
            .await
            .unwrap_err();
            assert!(matches!(e, HlError::NotFound { .. }), "{id}: {e:?}");
        }
        let asked = h.calls().len();
        let e = job_status(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            Some("nope"),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
        assert_eq!(
            h.calls().len(),
            asked,
            "a bad id is refused before the node"
        );
    }

    /// A tenant that names a project outside its grant is refused by the
    /// helper, and the refusal passes through as it is.
    #[tokio::test]
    async fn job_status_keeps_the_helpers_tenant_refusal_typed() {
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(|_| {
            Err(HelperError::new(ErrorKind::Denied, "not your project")
                .with("rule", "tenant_scope"))
        });
        let e = job_status(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none()),
            &project(),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&e, HlError::Denied { data, .. }
                if data.get("rule") == Some(&serde_json::json!("tenant_scope"))),
            "{e:?}"
        );
    }

    /// A removal sends the container this code enumerated, kind `job`, and
    /// reads the project back: gone is `exists: false`.
    #[tokio::test]
    async fn job_remove_sends_the_enumerated_container_and_reads_it_back() {
        let h = jobs_helper(job_rows(vec![
            job_row("app", "migrate", "0123456789abcdef"),
            row("app", "web", "app-web-1", "running"),
        ]));
        let out = job_remove(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            "0123456789abcdef",
            false,
        )
        .await
        .unwrap();
        assert_eq!(out.job_id, "0123456789abcdef");
        assert_eq!(out.container, "app-migrate-job-0123456789abcdef");
        assert_eq!(out.service, "migrate");
        assert!(out.removed);
        assert_eq!(out.exists, PostState::There(false));
        let calls = h.calls_of(Method::DockerContainerRemove);
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].params["container"],
            serde_json::json!("app-migrate-job-0123456789abcdef")
        );
        assert_eq!(calls[0].params["kind"], serde_json::json!("job"));
        assert_eq!(calls[0].params["stop"], serde_json::json!(false));
        // The listing before, and the read-back after.
        assert_eq!(h.calls_of(Method::DockerPs).len(), 2);
        assert_eq!(
            job_remove_changelog_subject("app", "migrate", "0123456789abcdef"),
            "app/migrate job 0123456789abcdef removed"
        );
    }

    /// `--stop` is the op's `stop: true`, and nothing else changes.
    #[tokio::test]
    async fn job_remove_with_stop_sends_stop_true() {
        let h = jobs_helper(job_rows(vec![job_row(
            "app",
            "migrate",
            "0123456789abcdef",
        )]));
        let out = job_remove(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            "0123456789abcdef",
            true,
        )
        .await
        .unwrap();
        assert_eq!(out.exists, PostState::There(false));
        let calls = h.calls_of(Method::DockerContainerRemove);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].params["stop"], serde_json::json!(true));
        assert_eq!(calls[0].params["kind"], serde_json::json!("job"));
    }

    /// A container the node still lists after a reported removal is
    /// `verify_failed`, with `exists: true` in its data.
    #[tokio::test]
    async fn job_remove_still_listed_is_verify_failed() {
        let h = jobs_helper(job_rows(vec![job_row(
            "app",
            "migrate",
            "0123456789abcdef",
        )]));
        h.on::<DockerContainerRemove, _>(|p| {
            Ok(ContainerRemoveResult {
                container: p.container.as_str().into(),
                id: "x".into(),
                project: "app".into(),
                service: "migrate".into(),
                removed: true,
            })
        });
        let e = job_remove(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            "0123456789abcdef",
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::VerifyFailed { .. }), "{e:?}");
        let data = match &e {
            HlError::VerifyFailed { data, .. } => data,
            _ => unreachable!(),
        };
        assert_eq!(data.get("exists"), Some(&serde_json::json!(true)));
        assert_eq!(
            data.get("container"),
            Some(&serde_json::json!("app-migrate-job-0123456789abcdef"))
        );
    }

    /// A running container without `stop`: the helper's `conflict`
    /// (`reason: running`) passes through structured, and nothing is read back.
    #[tokio::test]
    async fn job_remove_keeps_a_running_conflict_structured() {
        let h = jobs_helper(job_rows(vec![job_row(
            "app",
            "migrate",
            "0123456789abcdef",
        )]));
        h.on::<DockerContainerRemove, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Conflict, "the container is running")
                    .with("reason", "running"),
            )
        });
        let e = job_remove(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            "0123456789abcdef",
            false,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&e, HlError::Helper { error, .. }
                if error.kind == ErrorKind::Conflict
                    && error.data_str("reason") == Some("running")),
            "{e:?}"
        );
        assert_eq!(h.calls_of(Method::DockerPs).len(), 1, "no read-back");
    }

    /// A read-back that could not be made is `exists: null`, not a failure:
    /// the removal stands.
    #[tokio::test]
    async fn job_remove_an_unreadable_read_back_is_exists_null() {
        let h = jobs_helper(job_rows(vec![job_row(
            "app",
            "migrate",
            "0123456789abcdef",
        )]));
        h.on::<DockerContainerRemove, _>(|p| {
            Ok(ContainerRemoveResult {
                container: p.container.as_str().into(),
                id: "x".into(),
                project: "app".into(),
                service: "migrate".into(),
                removed: true,
            })
        });
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let calls = std::sync::Arc::clone(&calls);
            h.on::<DockerPs, _>(move |_| {
                let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 0 {
                    Ok(vec![job_row("app", "migrate", "0123456789abcdef")])
                } else {
                    Err(HelperError::new(
                        ErrorKind::CommandFailed,
                        "docker is unhappy",
                    ))
                }
            });
        }
        let out = job_remove(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            "0123456789abcdef",
            false,
        )
        .await
        .unwrap();
        assert_eq!(out.exists, PostState::Unknown);
        assert!(out.removed);
    }

    /// A job id the project has no container for is `not_found` and removes
    /// nothing; a malformed id is refused before the node is asked.
    #[tokio::test]
    async fn job_remove_an_unknown_job_removes_nothing() {
        let h = jobs_helper(job_rows(vec![row("app", "web", "app-web-1", "running")]));
        h.on::<DockerContainerRemove, _>(|_| panic!("nothing to remove"));
        let e = job_remove(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            "0123456789abcdef",
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        assert!(h.calls_of(Method::DockerContainerRemove).is_empty());
        let e = job_remove(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            crate::caller::CallerRole::Admin,
            &project(),
            "0123456789abcdeg",
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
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
        let held = lock_status(&h, &inv(), "hlctrl", "box4", filter)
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
            lock_status(&h, &inv(), "hlctrl", "box4", None)
                .await
                .unwrap()
                .is_empty()
        );
    }

    // ---- docker.copy_in --------------------------------------------------

    fn copy_in_result(verified: bool) -> CopyInResult {
        CopyInResult {
            path: ContainerPath::parse("/etc/app.conf").unwrap(),
            size: 3,
            sha256: Sha256Hex::of(b"abc"),
            verified,
            replaced: false,
        }
    }

    fn copy_req(bytes: &[u8]) -> CopyInRequest {
        copy_in_request("/etc/app.conf", None, None, false, bytes, None).unwrap()
    }

    /// Exactly one of the two content arguments, and never more than the
    /// limit: an oversized base64 text is refused on its own length, before
    /// it is decoded, and the message names both the size it got and the
    /// limit.
    #[test]
    fn copy_in_content_takes_one_argument_and_bounds_both_forms() {
        use base64::Engine as _;
        let engine = base64::engine::general_purpose::STANDARD;

        assert_eq!(copy_in_content(Some("abc"), None).unwrap(), b"abc");
        assert_eq!(
            copy_in_content(None, Some(&engine.encode(b"abc"))).unwrap(),
            b"abc"
        );
        // An empty `content` is a real empty file; `None` is the absence.
        assert_eq!(copy_in_content(Some(""), None).unwrap(), Vec::<u8>::new());

        for both in [(Some("a"), Some("YWJj")), (None, None)] {
            let e = copy_in_content(both.0, both.1).unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{both:?}: {e:?}");
        }
        assert!(copy_in_content(None, Some("!!!")).is_err(), "not base64");

        // One byte over what the limit can be, as base64: refused on the
        // encoded length, and the message names both sizes.
        let huge = "x".repeat(COPY_IN_ENCODED_MAX + 1);
        let e = copy_in_content(None, Some(&huge)).unwrap_err();
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "invalid_input", "{body}");
        let msg = body["message"].as_str().unwrap();
        assert!(
            msg.contains(&(COPY_IN_ENCODED_MAX + 1).to_string()),
            "{msg}"
        );
        assert!(msg.contains(&COPY_IN_ENCODED_MAX.to_string()), "{msg}");

        // The limit's own text decodes; one byte more does not fit the op.
        let at_limit = vec![b'a'; COPY_IN_MAX_BYTES as usize];
        assert_eq!(
            copy_in_content(None, Some(&engine.encode(&at_limit)))
                .unwrap()
                .len(),
            COPY_IN_MAX_BYTES as usize
        );
        let over = vec![b'a'; COPY_IN_MAX_BYTES as usize + 1];
        let e = copy_in_request("/p", None, None, false, &over, None).unwrap_err();
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "invalid_input", "{body}");
        let msg = body["message"].as_str().unwrap();
        assert!(msg.contains(&(COPY_IN_MAX_BYTES + 1).to_string()), "{msg}");
        assert!(msg.contains(&COPY_IN_MAX_BYTES.to_string()), "{msg}");
    }

    /// A `sha256` the caller brings is checked against the bytes here, so a
    /// mismatch is a refusal and never a stream sent to a node. The path,
    /// mode and owner are the helper's newtypes by the time anything runs.
    #[test]
    fn copy_in_request_checks_the_digest_and_parses_its_newtypes() {
        let want = Sha256Hex::of(b"abc");
        let r = copy_in_request(
            "/etc/app.conf",
            Some("0644"),
            Some("1000:1000"),
            true,
            b"abc",
            Some(want.as_str()),
        )
        .unwrap();
        assert_eq!(r.path.as_str(), "/etc/app.conf");
        assert_eq!(r.size.get(), 3);
        assert_eq!(r.sha256, want);
        assert_eq!(r.mode.map(CopyInMode::get), Some(0o644));
        assert_eq!((r.uid, r.gid), (Some(1000), Some(1000)));
        assert!(r.overwrite);

        // Absent optionals are the helper's defaults, and a 3-digit mode and
        // a 0 uid are values, not absences.
        let r = copy_in_request(
            "/etc/app.conf",
            Some("600"),
            Some("0:0"),
            false,
            b"abc",
            None,
        )
        .unwrap();
        assert_eq!(r.mode.map(CopyInMode::get), Some(0o600));
        assert_eq!((r.uid, r.gid), (Some(0), Some(0)));
        assert!(!r.overwrite);

        for (path, mode, owner, sha) in [
            ("etc/app.conf", None, None, None),
            ("/a/../b", None, None, None),
            ("/", None, None, None),
            ("/etc/app.conf", Some("0999"), None, None),
            ("/etc/app.conf", Some("4755"), None, None),
            ("/etc/app.conf", Some("64"), None, None),
            ("/etc/app.conf", None, Some("root:wheel"), None),
            ("/etc/app.conf", None, Some("1000"), None),
            ("/etc/app.conf", None, Some("1000:"), None),
            ("/etc/app.conf", None, Some(":1000"), None),
            ("/etc/app.conf", None, Some("-1:0"), None),
            ("/etc/app.conf", None, None, Some("nothex")),
            ("/etc/app.conf", None, None, Some("0".repeat(64).as_str())),
        ] {
            let e = copy_in_request(path, mode, owner, false, b"abc", sha);
            assert!(e.is_err(), "{path:?} {mode:?} {owner:?} {sha:?}");
        }
    }

    /// The changelog entry names the container, the path, the size and the
    /// digest — never a byte of the content — and says which kind of unverified
    /// a write it could not confirm was.
    #[test]
    fn copy_in_changelog_subject_never_names_the_content() {
        let out = CopyInOutcome {
            node: "box4".into(),
            container: "app-web-1".into(),
            path: "/etc/app.conf".into(),
            size: 12,
            sha256: Sha256Hex::of(b"hunter2 secret").to_string(),
            verified: true,
            replaced: true,
            read_back: Some(CopyInReadBack {
                sha256: Sha256Hex::of(b"hunter2 secret").to_string(),
                size: 12,
            }),
        };
        let subject = copy_in_changelog_subject(&out);
        assert_eq!(
            subject,
            format!(
                "app-web-1:/etc/app.conf (12 bytes, sha256 {})",
                Sha256Hex::of(b"hunter2 secret").as_str()
            )
        );
        assert!(!subject.contains("hunter2"), "{subject}");

        // Nothing came back to compare against: the row says the read-back
        // failed, and names no other digest.
        let out = CopyInOutcome {
            verified: false,
            read_back: Some(CopyInReadBack {
                sha256: Sha256Hex::of(b"hunter2 secret").to_string(),
                size: 12,
            }),
            ..out.clone()
        };
        let subject = copy_in_changelog_subject(&out);
        assert!(
            subject.ends_with(", UNVERIFIED: read-back failed)"),
            "{subject}"
        );
        assert!(!subject.contains("hunter2"), "{subject}");
        // The same, with no read-back at all behind it.
        let no_read_back = CopyInOutcome {
            read_back: None,
            ..out.clone()
        };
        assert_eq!(
            copy_in_changelog_subject(&no_read_back),
            copy_in_changelog_subject(&out)
        );

        // The file that came back is another one: the row names its digest and
        // its size, which is what the audit trail needs to say what the
        // container holds now.
        let out = CopyInOutcome {
            verified: false,
            read_back: Some(CopyInReadBack {
                sha256: Sha256Hex::of(b"what came back").to_string(),
                size: 7,
            }),
            ..out.clone()
        };
        let subject = copy_in_changelog_subject(&out);
        assert!(
            subject.ends_with(&format!(
                ", UNVERIFIED: read-back differs ({} / 7))",
                Sha256Hex::of(b"what came back").as_str()
            )),
            "{subject}"
        );
        assert!(
            subject.starts_with(&format!(
                "app-web-1:/etc/app.conf (12 bytes, sha256 {}",
                Sha256Hex::of(b"hunter2 secret").as_str()
            )),
            "{subject}"
        );
        assert!(!subject.contains("hunter2 secret"), "{subject}");
        assert!(!subject.contains("what came back"), "{subject}");
    }

    /// The stream the helper is sent is the file, and it is declared by the
    /// params exactly. A conflict keeps its kind and its `reason`.
    #[tokio::test]
    async fn copy_in_sends_the_declared_stream_and_keeps_a_conflict_typed() {
        use hlctrl_priv::proto::stream::StreamIn;
        let h = FakeHelper::new();
        h.on_ctx::<DockerCopyIn, _>(|ctx, p| {
            assert_eq!(p.container.as_str(), "app-web-1");
            assert_eq!(p.path.as_str(), "/etc/app.conf");
            assert_eq!(p.size.get(), 3);
            assert_eq!(p.sha256, Sha256Hex::of(b"abc"));
            assert_eq!(p.mode.map(CopyInMode::get), Some(0o640));
            assert_eq!((p.uid, p.gid), (Some(1000), Some(0)));
            assert!(!p.overwrite);
            assert_eq!(p.role, Role::Admin);
            assert_eq!(
                ctx.read_input(&StreamIn::for_bytes(b"abc")).unwrap(),
                b"abc"
            );
            Ok(copy_in_result(true))
        });
        let req = copy_in_request(
            "/etc/app.conf",
            Some("640"),
            Some("1000:0"),
            false,
            b"abc",
            None,
        )
        .unwrap();
        let out = docker_copy_in(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            Role::Admin,
            ContainerRef::parse("app-web-1").unwrap(),
            req,
            b"abc",
        )
        .await
        .unwrap();
        assert_eq!(out.node, "box4");
        assert_eq!(out.container, "app-web-1");
        assert_eq!(out.path, "/etc/app.conf");
        assert_eq!(out.size, 3);
        assert_eq!(out.sha256, Sha256Hex::of(b"abc").as_str());
        assert!(out.verified);
        assert!(!out.replaced);
        assert_eq!(h.calls_of(Method::DockerCopyIn).len(), 1);

        // `exists` is the helper's own structured refusal, kept whole.
        h.on::<DockerCopyIn, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Conflict, "a file is already there")
                    .with("reason", "exists")
                    .with("target", "/etc/app.conf"),
            )
        });
        let e = docker_copy_in(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            Role::Admin,
            ContainerRef::parse("app-web-1").unwrap(),
            copy_req(b"abc"),
            b"abc",
        )
        .await
        .unwrap_err();
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "helper", "{body}");
        assert_eq!(body["kind"], "conflict", "{body}");
        assert_eq!(body["data"]["reason"], "exists", "{body}");
        assert_eq!(body["data"]["target"], "/etc/app.conf", "{body}");
    }

    /// A write the container would not give back is not a success: the call
    /// is `verify_failed`, and its data says what cannot be confirmed.
    #[tokio::test]
    async fn a_write_the_container_would_not_read_back_is_verify_failed() {
        let h = FakeHelper::new();
        h.on::<DockerCopyIn, _>(|_| Ok(copy_in_result(false)));
        let e = docker_copy_in(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            Role::Admin,
            ContainerRef::parse("app-web-1").unwrap(),
            copy_req(b"abc"),
            b"abc",
        )
        .await
        .unwrap_err();
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "verify_failed", "{body}");
        assert_eq!(body["data"]["what"], "upload", "{body}");
        assert_eq!(body["data"]["exists"], false, "{body}");
        assert_eq!(body["data"]["verified"], false, "{body}");
        assert_eq!(body["data"]["path"], "/etc/app.conf", "{body}");
        assert_eq!(body["data"]["size"], 3, "{body}");
        assert_eq!(
            body["data"]["sha256"],
            Sha256Hex::of(b"abc").as_str(),
            "{body}"
        );
        assert_eq!(h.calls_of(Method::DockerCopyIn).len(), 1);
    }

    /// The two failures behind the helper's `verified: false` are told apart,
    /// and the error carries every name the call used: which of the two it
    /// was changes what the caller does next.
    #[tokio::test]
    async fn an_unverified_copy_in_says_which_kind_of_unverified_it_is() {
        let h = FakeHelper::new();
        let inventory = inv();
        let name = || ContainerRef::parse("app-web-1").unwrap();
        // There was no read-back to speak of, so the digest the result carries
        // is the one that was declared.
        h.on::<DockerCopyIn, _>(|_| Ok(copy_in_result(false)));
        let e = docker_copy_in(
            &h,
            &inventory,
            "hlctrl",
            "box4",
            Role::Admin,
            name(),
            copy_req(b"abc"),
            b"abc",
        )
        .await
        .unwrap_err();
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "verify_failed", "{body}");
        assert_eq!(body["data"]["reason"], "read_back_failed", "{body}");
        assert_eq!(body["data"]["node"], "box4", "{body}");
        assert_eq!(body["data"]["container"], "app-web-1", "{body}");
        assert_eq!(body["data"]["replaced"], false, "{body}");
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("would not give the file back")
        );
        let out = unverified_copy_in(&e).expect("the write behind the error");
        assert_eq!(
            copy_in_changelog_subject(&out),
            format!(
                "app-web-1:/etc/app.conf (3 bytes, sha256 {}, UNVERIFIED: read-back failed)",
                Sha256Hex::of(b"abc").as_str()
            )
        );

        // The read-back came back a different file, and its digest is that
        // file's, not the one that was sent.
        h.on::<DockerCopyIn, _>(|_| {
            let mut r = copy_in_result(false);
            r.sha256 = Sha256Hex::of(b"something else");
            r.replaced = true;
            Ok(r)
        });
        let e = docker_copy_in(
            &h,
            &inventory,
            "hlctrl",
            "box4",
            Role::Admin,
            name(),
            copy_req(b"abc"),
            b"abc",
        )
        .await
        .unwrap_err();
        let body = crate::error::envelope(&e);
        assert_eq!(body["data"]["reason"], "mismatch", "{body}");
        assert_eq!(body["data"]["replaced"], true, "{body}");
        // The row names what was sent, and the differs clause what came back.
        assert_eq!(
            body["data"]["sha256"],
            Sha256Hex::of(b"abc").as_str(),
            "{body}"
        );
        assert_eq!(
            body["data"]["read_back_sha256"],
            Sha256Hex::of(b"something else").as_str(),
            "{body}"
        );
        assert_eq!(body["data"]["read_back_size"], 3, "{body}");
        assert!(body["message"].as_str().unwrap().contains("different file"));
        let out = unverified_copy_in(&e).expect("the write behind the error");
        assert_eq!(
            copy_in_changelog_subject(&out),
            format!(
                "app-web-1:/etc/app.conf (3 bytes, sha256 {}, UNVERIFIED: read-back differs ({} / 3))",
                Sha256Hex::of(b"abc").as_str(),
                Sha256Hex::of(b"something else").as_str()
            )
        );

        // Anything else is not a write that cannot be confirmed.
        assert!(
            unverified_copy_in(&HlError::InvalidInput {
                message: "no".into()
            })
            .is_none()
        );
    }

    /// The helper echoes the declared digest *and* the declared size when no
    /// read-back came back, so a read-back that matches on the digest and not
    /// on the size is a file that came back different — not the absence of a
    /// read-back, which is the other thing `verified: false` means.
    #[tokio::test]
    async fn a_read_back_of_the_right_digest_and_the_wrong_size_is_a_mismatch() {
        let h = FakeHelper::new();
        h.on::<DockerCopyIn, _>(|_| {
            let mut r = copy_in_result(false);
            r.size = 9;
            Ok(r)
        });
        let e = docker_copy_in(
            &h,
            &inv(),
            "hlctrl",
            "box4",
            Role::Admin,
            ContainerRef::parse("app-web-1").unwrap(),
            copy_req(b"abc"),
            b"abc",
        )
        .await
        .unwrap_err();
        let body = crate::error::envelope(&e);
        assert_eq!(body["data"]["reason"], "mismatch", "{body}");
        assert_eq!(body["data"]["size"], 3, "{body}");
        assert_eq!(body["data"]["read_back_size"], 9, "{body}");
        assert_eq!(
            body["data"]["sha256"],
            body["data"]["read_back_sha256"].as_str().unwrap(),
            "the digest is the one that was sent: {body}"
        );
        let out = unverified_copy_in(&e).expect("the write behind the error");
        assert_eq!((out.size, out.read_back.as_ref().unwrap().size), (3, 9));
        let subject = copy_in_changelog_subject(&out);
        assert!(
            subject.contains("UNVERIFIED: read-back differs") && subject.ends_with("/ 9))"),
            "{subject}"
        );
    }

    /// A write the container would not confirm is still a write: it may well
    /// have landed, so the changelog records it, marked, and the call still
    /// fails with the same error.
    #[tokio::test]
    async fn an_unverified_copy_in_is_recorded_as_unverified() {
        let Some(lab) = crate::lifecycle::lab::Lab::new() else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let state = lab.state_repo(tmp.path());
        let cfg = crate::config::Config::with_state_root(&state);
        let git = crate::git::GitRepo::new(&cfg.state_root);
        let guard = tokio::sync::RwLock::new(());
        let h = FakeHelper::new();
        h.on::<DockerCopyIn, _>(|_| Ok(copy_in_result(false)));

        let e = run_recorded_copy_in(
            &cfg,
            &git,
            &guard,
            "docker",
            Some("rotate the token"),
            crate::changelog::EntryMode::DEFAULT,
            docker_copy_in(
                &h,
                &inv(),
                "hlctrl",
                "box4",
                Role::Admin,
                ContainerRef::parse("app-web-1").unwrap(),
                copy_req(b"abc"),
                b"abc",
            ),
        )
        .await
        .unwrap_err();
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "verify_failed", "{body}");
        assert_eq!(body["data"]["changelog"]["logged"], true, "{body}");

        let landed = crate::lifecycle::lab::Lab::landed(tmp.path());
        assert_eq!(landed.len(), 1, "{landed:?}");
        let entry = git_show(tmp.path(), &landed[0]);
        assert!(entry.contains("UNVERIFIED"), "{entry}");
        assert!(entry.contains("app-web-1:/etc/app.conf"), "{entry}");
        assert!(entry.contains("rotate the token"), "{entry}");
        assert!(!entry.contains("hunter2"), "{entry}");
    }

    /// A refusal that wrote nothing records nothing.
    #[tokio::test]
    async fn a_copy_in_that_never_wrote_is_not_recorded() {
        let Some(lab) = crate::lifecycle::lab::Lab::new() else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap();
        let state = lab.state_repo(tmp.path());
        let cfg = crate::config::Config::with_state_root(&state);
        let git = crate::git::GitRepo::new(&cfg.state_root);
        let guard = tokio::sync::RwLock::new(());
        let h = FakeHelper::new();
        h.on::<DockerCopyIn, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Conflict, "a file is already there")
                    .with("reason", "exists"),
            )
        });

        let e = run_recorded_copy_in(
            &cfg,
            &git,
            &guard,
            "docker",
            Some("rotate the token"),
            crate::changelog::EntryMode::DEFAULT,
            docker_copy_in(
                &h,
                &inv(),
                "hlctrl",
                "box4",
                Role::Admin,
                ContainerRef::parse("app-web-1").unwrap(),
                copy_req(b"abc"),
                b"abc",
            ),
        )
        .await
        .unwrap_err();
        assert!(matches!(e, HlError::Helper { .. }), "{e:?}");
        assert!(
            crate::lifecycle::lab::Lab::landed(tmp.path()).is_empty(),
            "nothing was written, so nothing was recorded"
        );
    }

    /// One entry as it landed in [`Lab::state_repo`]'s remote.
    fn git_show(tmp: &std::path::Path, path: &str) -> String {
        let out = std::process::Command::new("git")
            .args(["show", &format!("master:{path}")])
            .current_dir(tmp.join("state.git"))
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git show {path}");
        String::from_utf8_lossy(&out.stdout).to_string()
    }
}
