//! The `docker.*` ops (§11.9).
//!
//! A container the caller names is resolved through `docker ps -a`
//! (`docker::resolve_container`) and only the full id found there reaches
//! docker. No op takes a flag from the caller: every flag is a static
//! fragment chosen by the op, every value a validated newtype after the
//! flag that takes it or after `--`.

use super::caller::Caller;
use std::collections::BTreeSet;
use std::sync::Arc;

use super::scrub::Secrets;
use super::{Runtime, denied};
use crate::compose::{self, Files};
use crate::docker::args::{LabelFilter, UntilHours};
use crate::docker::{self, argv_err, bad_output, capture_ok, parse};
use crate::exec::scrub::{REDACTION_TOKEN, SecretSet};
use crate::exec::{ChildStatus, Cmd, ExecError, RunOptions, StderrExcerpt};
use crate::lock::KeySet;
use crate::proto::docker_ops::DockerCopyIn;
use crate::proto::docker_ops::{
    BUILTIN_NETWORKS, DockerNetworkRemove, NetworkRemoveParams, NetworkRemoveResult, NetworkRow,
};
use crate::proto::docker_ops::{
    ContainerDetail, ContainerInspect, ContainerParams, ContainerRef, ContainerRow, DfResult,
    DockerContainerDetail, DockerContainerInspect, DockerDf, DockerExec, DockerImageInspect,
    DockerImageLs, DockerImagePrune, DockerLogs, DockerPs, DockerPsParams, EXEC_ARGV_MAX,
    EXEC_SCRUB_ENV_MAX, EnvVar, ExecParams, ExecResult, ImageInspect, ImageInspectParams,
    ImagePruneParams, ImagePruneResult, ImageRow, LogsParams, LogsResult, PruneMode, PsFilter,
};
use crate::proto::docker_ops::{
    ContainerLabelsParams, ContainerLabelsResult, ContainerLabelsRow, DockerContainerLabels,
    DockerNetworks, DockerVolumes, LABEL_ROWS_MAX, NETWORK_MEMBERS_MAX, NETWORKS_MAX,
    NetworksResult, VOLUMES_MAX, VolumeRow, VolumesParams, VolumesResult, WellKnownLabel,
};
use crate::proto::docker_ops::{
    ContainerRemoveKind, ContainerRemoveParams, ContainerRemoveResult, DockerContainerRemove,
};
use crate::proto::docker_ops::{
    DockerVolumeLs, DockerVolumeRemove, VOLUME_USERS_MAX, VolumeDetail, VolumeLsParams,
    VolumeLsResult, VolumeRemoveParams, VolumeRemoveResult, VolumeUser,
};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::frame::limits;
use crate::proto::method::Method;
use crate::proto::ops::LockMode;
use crate::proto::ops::NoParams;
use crate::proto::types::LockName;
use crate::proto::types::ProjectName;
use crate::server::{CallContext, Dispatcher};

#[cfg(test)]
mod tests;

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<DockerPs, _>(move |_ctx, p| ps(&r, &p));
    let r = rt.clone();
    d.register::<DockerContainerInspect, _>(move |_ctx, p| {
        container_inspect(&r, &Caller::of(&p.role), &p)
    });
    let r = rt.clone();
    d.register::<DockerContainerDetail, _>(move |_ctx, p| {
        container_detail(&r, &Caller::of(&p.role), &p)
    });
    let r = rt.clone();
    d.register::<DockerImageInspect, _>(move |_ctx, p| image_inspect(&r, &p));
    let r = rt.clone();
    d.register::<DockerLogs, _>(move |ctx, p| logs(&r, ctx, &Caller::of(&p.role), &p));
    let r = rt.clone();
    d.register::<DockerExec, _>(move |ctx, p| exec(&r, ctx, &Caller::of(&p.role), &p));
    let r = rt.clone();
    d.register::<DockerImagePrune, _>(move |_ctx, p| image_prune(&r, &p));
    let r = rt.clone();
    d.register::<DockerImageLs, _>(move |_ctx, NoParams {}| image_ls(&r));
    let r = rt.clone();
    d.register::<DockerDf, _>(move |_ctx, NoParams {}| df(&r));
    let r = rt.clone();
    d.register::<DockerNetworks, _>(move |_ctx, p| networks(&r, &Caller::of(&p.role)));
    let r = rt.clone();
    d.register::<DockerVolumes, _>(move |_ctx, p| volumes(&r, &Caller::of(&p.role), &p));
    let r = rt.clone();
    d.register::<DockerContainerLabels, _>(move |_ctx, p| {
        container_labels(&r, &Caller::of(&p.role), &p)
    });
    let r = rt.clone();
    d.register::<DockerNetworkRemove, _>(move |ctx, p| {
        network_remove(&r, ctx, &Caller::of(&p.role), &p)
    });
    let r = rt.clone();
    d.register::<DockerVolumeLs, _>(move |_ctx, p| volume_ls(&r, &Caller::of(&p.role), &p));
    let r = rt.clone();
    d.register::<DockerVolumeRemove, _>(move |ctx, p| {
        volume_remove(&r, ctx, &Caller::of(&p.role), &p)
    });
    let r = rt.clone();
    d.register::<DockerContainerRemove, _>(move |ctx, p| {
        container_remove(&r, ctx, &Caller::of(&p.role), &p)
    });
    // `docker.copy_in`'s typed contract is in the catalogue and its params
    // decode, but the copy-in itself is not implemented yet. Registering it
    // anyway keeps `meta.hello`'s op list the whole catalogue — a client
    // reads an op it omits as missing (§4.6) — and answers every call with
    // the same `unsupported_operation` an unregistered method gets, so a
    // call is refused whole rather than half-run.
    d.register::<DockerCopyIn, _>(|_ctx, _p| {
        Err(HelperError::unsupported_operation(
            Method::DockerCopyIn.as_str(),
        ))
    });
}

fn ps(rt: &Runtime, p: &DockerPsParams) -> Result<Vec<ContainerRow>, HelperError> {
    let filter = match &p.filter {
        PsFilter::Project(n) => Some(LabelFilter::Project(n.clone())),
        PsFilter::Service(s) => Some(LabelFilter::Service(s.clone())),
        PsFilter::All | PsFilter::Name(_) => None,
    };
    let rows = docker::ps(&rt.programs, filter.as_ref(), p.include_stopped)?;
    Ok(rows
        .into_iter()
        .filter(|e| match &p.filter {
            PsFilter::Name(n) => e.names.iter().any(|x| x == n.as_str()),
            _ => true,
        })
        .map(|e| e.row)
        .collect())
}

/// The container `container` names, resolved, once `caller` may touch it:
/// a tenant only a container whose compose project label names one of its
/// projects (`denied`, rule `tenant_scope`).
fn resolve_for(
    rt: &Runtime,
    caller: &Caller,
    container: &ContainerRef,
) -> Result<docker::PsEntry, HelperError> {
    let found = docker::resolve_container(&rt.programs, container)?;
    caller.require_container_project(found.row.project.as_deref(), found.id.as_str())?;
    Ok(found)
}

fn container_inspect(
    rt: &Runtime,
    caller: &Caller,
    p: &ContainerParams,
) -> Result<ContainerInspect, HelperError> {
    let found = resolve_for(rt, caller, &p.container)?;
    docker::inspect(&rt.programs, &found.id)
}

fn container_detail(
    rt: &Runtime,
    caller: &Caller,
    p: &ContainerParams,
) -> Result<ContainerDetail, HelperError> {
    let found = resolve_for(rt, caller, &p.container)?;
    let mut detail = docker::inspect_detail(&rt.programs, &found.id)?;
    match container_scrub(rt, caller, &found, &[], Some(&detail)) {
        Ok(s) => {
            if !detail.env.is_empty() {
                detail.env_withheld = withhold_secret_env(&mut detail.env, s.names.as_ref());
            }
            scrub_detail(&s.set, &mut detail);
            detail.redactions = s.set.redactions();
            detail.scrub_incomplete = s.incomplete;
        }
        Err(_) => {
            // The values are unknown: no env value, health output, label
            // value or mount source leaves. State and networks carry none.
            if !detail.env.is_empty() {
                detail.env_withheld = withhold_secret_env(&mut detail.env, None);
            }
            detail.redactions = withhold_detail_text(&mut detail);
        }
    }
    Ok(detail)
}

/// Scrub the text of `detail` a value can reach: env values not withheld,
/// health output, label values, mount sources (§8.2).
fn scrub_detail(set: &Arc<SecretSet>, detail: &mut ContainerDetail) {
    if set.is_empty() {
        return;
    }
    for e in detail.env.iter_mut().filter(|e| !e.withheld) {
        set.scrub_in_place(&mut e.value);
    }
    if let Some(h) = &mut detail.health {
        for probe in &mut h.log {
            set.scrub_in_place(&mut probe.output);
        }
    }
    for v in detail.labels.values_mut() {
        set.scrub_in_place(v);
    }
    for m in &mut detail.mounts {
        set.scrub_in_place(&mut m.source);
    }
}

/// Replace every non-empty health output, label value and mount source of
/// `detail` by the redaction token; how many were.
fn withhold_detail_text(detail: &mut ContainerDetail) -> u32 {
    let mut n = 0;
    let mut withhold = |s: &mut String| {
        if !s.is_empty() {
            *s = REDACTION_TOKEN.to_string();
            n += 1;
        }
    };
    if let Some(h) = &mut detail.health {
        for probe in &mut h.log {
            withhold(&mut probe.output);
        }
    }
    for v in detail.labels.values_mut() {
        withhold(v);
    }
    for m in &mut detail.mounts {
        withhold(&mut m.source);
    }
    n
}

/// What an op on a container scrubs with ([`container_scrub`]).
pub(super) struct ContainerScrub {
    pub set: Arc<SecretSet>,
    /// The env names whose values are secret: `None` when they could not
    /// all be read, or when the container has no project directory of its
    /// own (no project label, or a project outside every projects root). The
    /// node-wide set it is then scrubbed with names what other projects'
    /// files assign, which says nothing of which of its env values are
    /// secret.
    pub names: Option<BTreeSet<String>>,
    /// A lenient part of the set was skipped ([`Secrets::incomplete`]).
    pub incomplete: bool,
}

/// The set an op on the container `found` scrubs with (§8.2): its compose
/// project's ([`Secrets::for_project`]), with what it gets from another
/// directory's `secrets/` ([`Secrets::delivered`]: its mounts, its env
/// files), or the node-wide set for a container in no project (the
/// admin's); plus the container's own values of the env names those files
/// assign and of `extra`. `detail` is the container's inspect when the
/// caller already read it. Also returns those names ([`ContainerScrub::names`]).
///
/// # Errors
///
/// The project's own set cannot be established ([`Secrets`]), or the
/// node-wide set is refused to a tenant; the inspect's error.
pub(super) fn container_scrub(
    rt: &Runtime,
    caller: &Caller,
    found: &docker::PsEntry,
    extra: &[String],
    detail: Option<&ContainerDetail>,
) -> Result<ContainerScrub, HelperError> {
    let project = found
        .row
        .project
        .as_deref()
        .and_then(|p| ProjectName::parse(p).ok());
    let own = match &project {
        Some(p) => Secrets::own(rt, p)?,
        None => None,
    };
    let node_wide = own.is_none();
    let mut secrets = match (own, &project) {
        (Some(s), _) => s,
        (None, Some(p)) => Secrets::node_for(rt, caller, p.as_str())?,
        (None, None) => Secrets::node_for(rt, caller, found.id.as_str())?,
    };
    // The container's mounts and env: read when the caller has not, and
    // only when something needs them.
    let needs_detail = project.is_some()
        || !extra.is_empty()
        || secrets.names.as_ref().is_some_and(|n| !n.is_empty());
    let read;
    let detail = match detail {
        Some(d) => Some(d),
        None if needs_detail => {
            read = docker::inspect_detail(&rt.programs, &found.id)?;
            Some(&read)
        }
        None => None,
    };
    let env = detail.map_or(&[][..], |d| d.env.as_slice());
    if let (Some(p), Some(detail)) = (&project, detail) {
        let mounts: Vec<&str> = detail
            .mounts
            .iter()
            .map(|m| m.source.as_str())
            .filter(|s| !s.is_empty())
            .collect();
        secrets.merge_lenient(Secrets::delivered(rt, p, &mounts, &detail.env));
    }
    // Every env var a file under `secrets/` assigns is secret in the
    // container too, whatever its name. If the names cannot be established,
    // the files' content is still scrubbed, and `extra`.
    let mut names: BTreeSet<String> = secrets.names.clone().unwrap_or_default();
    names.extend(extra.iter().cloned());
    if !names.is_empty() {
        secrets.extend(
            env.iter()
                .filter(|e| names.contains(e.name.as_str()))
                .map(|e| e.value.clone().into_bytes()),
        );
    }
    Ok(ContainerScrub {
        set: secrets.set()?,
        incomplete: secrets.is_incomplete(),
        names: if node_wide { None } else { secrets.names },
    })
}

/// Withhold, and count, every env value whose name `secret_names` holds (§8: a
/// value loaded from a write-only file under `secrets/` never leaves the helper),
/// and every value when the set is `None`: it could not be established (no
/// compose project label, the project did not resolve, a secrets directory
/// or file could not be read or parsed), so no value is known to be safe.
/// The op still answers, as compose stderr redaction does (§11.10): state,
/// health, mounts and networks carry no secret.
///
/// A name that was cut at `DETAIL_VALUE_MAX` is withheld when it is a prefix
/// of a secret name, since the cut can hide the match. A name shorter than
/// the limit (less one character boundary) was not cut, even when its value
/// was, and is matched exactly only.
fn withhold_secret_env(env: &mut [EnvVar], secret_names: Option<&BTreeSet<String>>) -> u32 {
    let mut count = 0;
    for e in env {
        let withhold = secret_names.is_none_or(|keys| {
            keys.contains(&e.name)
                || (name_may_be_cut(e)
                    && keys
                        .iter()
                        .any(|k| k.len() > e.name.len() && k.starts_with(e.name.as_str())))
        });
        if withhold {
            e.value.clear();
            e.withheld = true;
            count += 1;
        }
    }
    count
}

/// Whether `e`'s name may have been cut: the entry was cut and its name
/// reaches the limit (less one 4-byte character boundary).
fn name_may_be_cut(e: &EnvVar) -> bool {
    e.truncated && e.name.len() > crate::proto::docker_ops::DETAIL_VALUE_MAX - 4
}

fn image_inspect(rt: &Runtime, p: &ImageInspectParams) -> Result<ImageInspect, HelperError> {
    docker::image_inspect(&rt.programs, &p.image)?.ok_or_else(|| {
        HelperError::new(
            ErrorKind::NotFound,
            format!("image {:?} does not exist", p.image.as_str()),
        )
        .with("target", p.image.as_str())
    })
}

/// A streamed child's non-zero exit, as `command_failed`. Its stderr was
/// already streamed, so the error carries none.
fn streamed_failure(c: &Cmd<'_>, status: ChildStatus) -> HelperError {
    HelperError::from(ExecError::Failed {
        program: c.program(),
        argv: c.summary(),
        status,
        stderr: StderrExcerpt::default(),
    })
}

/// `docker logs --tail <n> [--since <s>] [--follow] -- <id>`.
pub fn logs_cmd<'a>(
    program: &'a crate::exec::ResolvedProgram,
    p: &LogsParams,
    id: &crate::docker::args::ContainerId,
) -> Result<Cmd<'a>, HelperError> {
    let mut c = docker::cmd(program)
        .lit("logs")
        .opt("--tail", &p.tail)
        .map_err(argv_err)?;
    if let Some(s) = &p.since {
        c = c.opt("--since", s).map_err(argv_err)?;
    }
    if p.follow {
        c = c.lit("--follow");
    }
    c.end_of_options().arg(id).map_err(argv_err)
}

/// The bounds of a `docker.logs` read: killed after [`limits::LOGS_TIMEOUT_SECS`]
/// or [`limits::LOGS_OUTPUT_MAX`] bytes of output.
fn logs_options() -> RunOptions {
    RunOptions {
        timeout: Some(std::time::Duration::from_secs(limits::LOGS_TIMEOUT_SECS)),
        output_max: Some(limits::LOGS_OUTPUT_MAX),
        ..RunOptions::default()
    }
}

/// A read that hit a bound is still a result: what was streamed stands, and
/// the flags say why it stops short. Any other failure stays the error it was.
fn logs_result(
    c: &Cmd<'_>,
    run: Result<ChildStatus, ExecError>,
) -> Result<LogsResult, HelperError> {
    match run {
        Ok(status) if status.success() => Ok(LogsResult::default()),
        Ok(status) => Err(streamed_failure(c, status)),
        Err(ExecError::Timeout { .. }) => Ok(LogsResult {
            timed_out: true,
            ..LogsResult::default()
        }),
        Err(ExecError::OutputLimit { .. }) => Ok(LogsResult {
            truncated: true,
            ..LogsResult::default()
        }),
        Err(e) => Err(e.into()),
    }
}

fn logs(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    caller: &Caller,
    p: &LogsParams,
) -> Result<LogsResult, HelperError> {
    let found = resolve_for(rt, caller, &p.container)?;
    let c = logs_cmd(docker::docker(&rt.programs)?, p, &found.id)?;
    // Built before the child starts: logs whose secrets cannot all be
    // matched are not read (§8.2).
    let s = container_scrub(rt, caller, &found, &[], None)?;
    let opts = RunOptions {
        scrub: (!s.set.is_empty()).then(|| s.set.clone()),
        ..logs_options()
    };
    let mut r = logs_result(&c, c.stream(ctx, &opts))?;
    r.redactions = s.set.redactions();
    r.scrub_incomplete = s.incomplete;
    Ok(r)
}

/// `docker exec [-i] [-u <user>] [-w <workdir>] -- <id> <argv…>` (§10.5).
/// Never `-t`, `--privileged`, `-e`, `--env-file` or `-d`: no code path
/// emits them.
pub fn exec_cmd<'a>(
    program: &'a crate::exec::ResolvedProgram,
    p: &ExecParams,
    id: &crate::docker::args::ContainerId,
) -> Result<Cmd<'a>, HelperError> {
    if p.argv.is_empty() || p.argv.len() > EXEC_ARGV_MAX {
        return Err(HelperError::schema(
            "argv",
            format!("argv must have 1 to {EXEC_ARGV_MAX} elements"),
        ));
    }
    let mut c = docker::cmd(program).lit("exec");
    if p.stdin {
        c = c.lit("-i");
    }
    if let Some(u) = &p.user {
        c = c.opt("-u", u).map_err(argv_err)?;
    }
    if let Some(w) = &p.workdir {
        c = c.opt("-w", w).map_err(argv_err)?;
    }
    c.end_of_options()
        .arg(id)
        .and_then(|c| c.args(p.argv.iter()))
        .map_err(argv_err)
}

fn exec(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    caller: &Caller,
    p: &ExecParams,
) -> Result<ExecResult, HelperError> {
    let found = resolve_for(rt, caller, &p.container)?;
    let program = docker::docker(&rt.programs)?;
    let c = exec_cmd(program, p, &found.id)?;
    // §10.6: a tenant whose allowance lacks `exec_privileged` is refused a
    // privileged target; an admin is not.
    if caller.refuses_privileged_exec() {
        let info = docker::inspect(&rt.programs, &found.id)?;
        if info.privileged {
            return Err(denied(
                "exec_into_privileged",
                found.id.as_str(),
                format!(
                    "container {} is privileged and this caller's allowance lacks exec_privileged",
                    info.name
                ),
            ));
        }
        if !info.unjudged_mounts.is_empty() {
            return Err(denied(
                "exec_into_privileged",
                found.id.as_str(),
                format!(
                    "container {} has mounts whose reach to the docker socket cannot be judged ({}), and this caller's allowance lacks exec_privileged",
                    info.name,
                    info.unjudged_mounts.join(", ")
                ),
            )
            .with("reason", "unjudgeable_mount")
            .with("mounts", info.unjudged_mounts.clone()));
        }
    }
    // Known secret values never leave the helper in the output. Built before
    // the child starts: if the set cannot be established nothing runs.
    let s = exec_secrets(rt, caller, &found, p)?;
    let opts = RunOptions {
        timeout: Some(p.timeout()),
        output_max: Some(p.output_max()),
        scrub: (!s.set.is_empty()).then(|| s.set.clone()),
        ..RunOptions::default()
    };
    let run = if p.stdin {
        c.interactive(ctx, &opts, limits::STREAM_IN_EXEC)
    } else {
        c.stream(ctx, &opts)
    };
    let mut r = exec_result(run, s.set.redactions())?;
    r.scrub_incomplete = s.incomplete;
    Ok(r)
}

/// The values `docker.exec` scrubs from a container's output (§10.5, §8.2):
/// the container's set ([`container_scrub`]), with the container's own values
/// of the env vars `p.scrub_env` names (a name the container does not have
/// scrubs nothing).
///
/// # Errors
///
/// `schema` for more than [`EXEC_SCRUB_ENV_MAX`] names; as [`container_scrub`].
fn exec_secrets(
    rt: &Runtime,
    caller: &Caller,
    found: &docker::PsEntry,
    p: &ExecParams,
) -> Result<ContainerScrub, HelperError> {
    if p.scrub_env.len() > EXEC_SCRUB_ENV_MAX {
        return Err(HelperError::new(
            ErrorKind::Schema,
            format!("scrub_env names more than {EXEC_SCRUB_ENV_MAX} variables"),
        )
        .with("field", "scrub_env"));
    }
    let extra: Vec<String> = p.scrub_env.iter().map(|n| n.as_str().to_string()).collect();
    container_scrub(rt, caller, found, &extra, None)
}

/// A killed run is still a result: the caller sees how the child ended and
/// why the helper ended it. One whose status could not be reaped stays the
/// error it was.
pub(super) fn exec_result(
    run: Result<ChildStatus, ExecError>,
    redactions: u32,
) -> Result<ExecResult, HelperError> {
    let (status, timed_out, truncated) = match run {
        Ok(status) => (status, false, false),
        Err(ExecError::Timeout {
            status: Some(status),
            ..
        }) => (status, true, false),
        Err(ExecError::OutputLimit {
            status: Some(status),
            ..
        }) => (status, false, true),
        Err(e) => return Err(e.into()),
    };
    Ok(ExecResult {
        exit_code: status.exit_code(),
        timed_out,
        truncated,
        redactions,
        scrub_incomplete: false,
    })
}

/// `docker image prune -f [-a --filter until=<N>h]`: images only.
pub fn prune_cmd<'a>(
    program: &'a crate::exec::ResolvedProgram,
    mode: &PruneMode,
) -> Result<Cmd<'a>, HelperError> {
    let c = docker::cmd(program).lits(&["image", "prune", "-f"]);
    match mode {
        PruneMode::Dangling => Ok(c),
        PruneMode::UnusedOlderThan(h) => c
            .lits(&["-a", "--filter"])
            .arg(&UntilHours(*h))
            .map_err(argv_err),
    }
}

fn image_prune(rt: &Runtime, p: &ImagePruneParams) -> Result<ImagePruneResult, HelperError> {
    let c = prune_cmd(docker::docker(&rt.programs)?, &p.mode)?;
    let out = capture_ok(&c)?;
    parse::image_prune(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

fn image_ls(rt: &Runtime) -> Result<Vec<ImageRow>, HelperError> {
    let c = docker::cmd(docker::docker(&rt.programs)?).lits(&[
        "image",
        "ls",
        "--no-trunc",
        "--digests",
        "--format",
        parse::JSON_ROW,
    ]);
    let out = capture_ok(&c)?;
    parse::image_ls(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

fn df(rt: &Runtime) -> Result<DfResult, HelperError> {
    let c = docker::cmd(docker::docker(&rt.programs)?).lits(&[
        "system",
        "df",
        "--format",
        parse::JSON_ROW,
    ]);
    let out = capture_ok(&c)?;
    parse::df(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

// ---------------------------------------------------------------------------
// docker.networks / docker.volumes / docker.container_labels
// ---------------------------------------------------------------------------

/// `denied` (`tenant_scope`) for a tenant: the op reads the whole node.
fn require_admin(caller: &Caller, what: &str) -> Result<(), HelperError> {
    match caller {
        Caller::Admin => Ok(()),
        Caller::Tenant(_) => Err(denied(
            super::caller::TENANT_SCOPE,
            what,
            format!("{what} reads every project's objects on the node; it is the admin's"),
        )),
    }
}

/// `docker.networks`: the first [`NETWORKS_MAX`] networks of `docker
/// network ls`, inspected.
fn networks(rt: &Runtime, caller: &Caller) -> Result<NetworksResult, HelperError> {
    require_admin(caller, "docker.networks")?;
    let names = docker::network_names(&rt.programs)?;
    let truncated = names.len() > NETWORKS_MAX;
    let names: Vec<&docker::args::NetworkName> = names.iter().take(NETWORKS_MAX).collect();
    let networks = docker::networks(&rt.programs, &names, NETWORK_MEMBERS_MAX)?;
    Ok(NetworksResult {
        networks,
        truncated,
    })
}

/// `docker.volumes`: the volumes labelled with `p.project`, by name.
fn volumes(rt: &Runtime, caller: &Caller, p: &VolumesParams) -> Result<VolumesResult, HelperError> {
    caller.require_project(&p.project)?;
    let names = docker::project_volume_names(&rt.programs, &p.project)?;
    let truncated = names.len() > VOLUMES_MAX;
    let names: Vec<&docker::args::VolumeName> = names.iter().take(VOLUMES_MAX).collect();
    let infos = docker::volume_inspect(&rt.programs, &names)?;
    Ok(VolumesResult {
        volumes: infos
            .into_iter()
            // docker's filter is the authority; the label is checked again
            // so a row can only ever be the project's own.
            .filter(|v| v.compose_project() == Some(p.project.as_str()))
            .map(|v| VolumeRow {
                name: v.name,
                driver: v.driver,
            })
            .collect(),
        truncated,
    })
}

/// `docker.container_labels`.
fn container_labels(
    rt: &Runtime,
    caller: &Caller,
    p: &ContainerLabelsParams,
) -> Result<ContainerLabelsResult, HelperError> {
    let filter = match (&p.project, caller) {
        (Some(project), _) => {
            caller.require_project(project)?;
            Some(LabelFilter::Project(project.clone()))
        }
        (None, Caller::Admin) => None,
        (None, Caller::Tenant(_)) => {
            return Err(denied(
                super::caller::TENANT_SCOPE,
                "docker.container_labels",
                "name one of this caller's projects: every container of the node is the admin's \
                 to list",
            ));
        }
    };
    let rows = docker::container_labels(&rt.programs, filter.as_ref(), p.include_stopped)?;
    let truncated = rows.len() > LABEL_ROWS_MAX;
    let containers = rows
        .into_iter()
        // docker's filter is the authority; the label is checked again for
        // a project-scoped listing.
        .filter(|r| match &p.project {
            Some(project) => {
                r.labels
                    .get(&WellKnownLabel::ComposeProject)
                    .map(String::as_str)
                    == Some(project.as_str())
            }
            None => true,
        })
        .take(LABEL_ROWS_MAX)
        .map(|r| ContainerLabelsRow {
            container: r.name,
            id: r.id.as_str().to_string(),
            values: p
                .keys
                .iter()
                .filter_map(|k| {
                    r.labels
                        .get(&k)
                        .map(|v| (k.as_str().to_string(), v.clone()))
                })
                .collect(),
        })
        .collect();
    Ok(ContainerLabelsResult {
        containers,
        truncated,
    })
}

// ---------------------------------------------------------------------------
// docker.network_remove
// ---------------------------------------------------------------------------

/// The rule id of a refused built-in network.
pub const BUILTIN_NETWORK: &str = "builtin_network";

/// `docker.network_remove`: `p.name` is resolved against `docker network
/// ls`; a built-in network is refused, as is (for a tenant) one no project
/// of its own labels. Under the labelled project's EX lock the network is
/// inspected again and removed by its id only when nothing is attached.
fn network_remove(
    rt: &Runtime,
    ctx: &CallContext<'_>,
    caller: &Caller,
    p: &NetworkRemoveParams,
) -> Result<NetworkRemoveResult, HelperError> {
    let wanted = p.name.as_str();
    if BUILTIN_NETWORKS.contains(&wanted) {
        return Err(denied(
            BUILTIN_NETWORK,
            wanted,
            format!("{wanted} is one of docker's own networks"),
        ));
    }
    let listed = docker::network_names(&rt.programs)?;
    let name = listed
        .into_iter()
        .find(|n| n.as_str() == wanted)
        .ok_or_else(|| {
            HelperError::new(
                ErrorKind::NotFound,
                format!("network {wanted:?} does not exist"),
            )
            .with("target", wanted)
        })?;
    let inspect = || -> Result<NetworkRow, HelperError> {
        docker::networks(&rt.programs, &[&name], NETWORK_MEMBERS_MAX)?
            .into_iter()
            .find(|n| n.name == wanted)
            .ok_or_else(|| {
                HelperError::new(
                    ErrorKind::NotFound,
                    format!("network {wanted:?} does not exist"),
                )
                .with("target", wanted)
            })
    };
    let row = inspect()?;
    let project = row.compose_project().map(str::to_string);
    if let Some(expect) = &p.expect_project
        && project.as_deref() != Some(expect.as_str())
    {
        return Err(HelperError::new(
            ErrorKind::Conflict,
            format!(
                "network {wanted} belongs to compose project {}, not {expect}",
                project.as_deref().unwrap_or("(none)")
            ),
        )
        .with("reason", "project_mismatch")
        .with("target", wanted));
    }
    caller.require_container_project(project.as_deref(), wanted)?;
    let keys = match project.as_deref().map(LockName::parse) {
        Some(Ok(lock)) => KeySet::project(&lock, LockMode::Ex),
        // A label that names no lockable project: the network is no
        // project's, so only the admin reaches here (a tenant was refused
        // above), and there is no project lock to take.
        _ => KeySet::new(),
    };
    let _scope = rt.locker.scope(ctx, &keys)?;
    let row = inspect()?;
    if row.compose_project() != project.as_deref() {
        return Err(HelperError::new(
            ErrorKind::Conflict,
            format!("network {wanted} changed while it was being removed"),
        )
        .with("reason", "changed")
        .with("target", wanted));
    }
    if !row.members.is_empty() {
        return Err(in_use(wanted, &row));
    }
    let id = docker::args::NetworkId::parse(&row.id).ok_or_else(|| {
        HelperError::internal(format!(
            "docker printed a network id that is not 64 hex: {:?}",
            row.id
        ))
    })?;
    let out = docker::network_rm(&rt.programs, &id)?;
    if !out.status().success() {
        if out.stderr().text.contains("active endpoints") {
            return Err(in_use(wanted, &inspect().unwrap_or(row)));
        }
        out.success().map_err(HelperError::from)?;
    }
    Ok(NetworkRemoveResult {
        name: row.name,
        id: row.id,
        project,
    })
}

/// `conflict` (reason `in_use`) naming the containers attached to `row`.
fn in_use(name: &str, row: &NetworkRow) -> HelperError {
    let containers: Vec<&str> = row.members.iter().map(|m| m.container.as_str()).collect();
    HelperError::new(
        ErrorKind::Conflict,
        format!(
            "network {name} has containers attached ({}); detach or remove them first",
            containers.join(", ")
        ),
    )
    .with("reason", "in_use")
    .with("target", name)
    .with("containers", containers)
}

// ---------------------------------------------------------------------------
// docker.volume_ls / docker.volume_remove
// ---------------------------------------------------------------------------

/// `docker.volume_ls`: the first [`VOLUMES_MAX`] volumes of `docker volume
/// ls`, inspected, each with the containers whose mounts name it.
fn volume_ls(
    rt: &Runtime,
    caller: &Caller,
    p: &VolumeLsParams,
) -> Result<VolumeLsResult, HelperError> {
    require_admin(caller, "docker.volume_ls")?;
    let names = docker::volume_names(&rt.programs)?;
    let truncated = names.len() > VOLUMES_MAX;
    let names: Vec<&docker::args::VolumeName> = names.iter().take(VOLUMES_MAX).collect();
    let infos = docker::volume_inspect(&rt.programs, &names)?;
    let users = docker::volume_users(&rt.programs)?;
    let sizes = if p.include_size {
        docker::volume_sizes(&rt.programs)
    } else {
        Default::default()
    };
    let volumes = infos
        .into_iter()
        .map(|v| {
            let all = volume_user_rows(&users, &v.name);
            let orphan = all.is_empty();
            let containers_truncated = all.len() > VOLUME_USERS_MAX;
            VolumeDetail {
                size: sizes.get(&v.name).cloned(),
                project: v.compose_project().map(str::to_string),
                compose_volume: v.label(parse::COMPOSE_VOLUME_LABEL).map(str::to_string),
                containers: all.into_iter().take(VOLUME_USERS_MAX).collect(),
                containers_truncated,
                orphan,
                name: v.name,
                driver: v.driver,
            }
        })
        .collect();
    Ok(VolumeLsResult { volumes, truncated })
}

/// The containers of `users` that mount volume `name`.
fn volume_user_rows(users: &[parse::VolumeUserLine], name: &str) -> Vec<VolumeUser> {
    users
        .iter()
        .filter(|u| u.mounts_volume(name))
        .map(|u| VolumeUser {
            container: u.name().to_string(),
            running: u.running(),
        })
        .collect()
}

/// `conflict` (reason `in_use`) naming the containers that mount `name`
/// and, apart, the ones running.
fn volume_in_use(name: &str, users: &[VolumeUser]) -> HelperError {
    let containers: Vec<&str> = users.iter().map(|u| u.container.as_str()).collect();
    let running: Vec<&str> = users
        .iter()
        .filter(|u| u.running)
        .map(|u| u.container.as_str())
        .collect();
    HelperError::new(
        ErrorKind::Conflict,
        format!(
            "volume {name} is referenced by containers ({}); remove those containers first \
             (docker keeps a volume as long as any container, stopped or running, mounts it)",
            containers.join(", ")
        ),
    )
    .with("reason", "in_use")
    .with("target", name)
    .with("containers", containers)
    .with("running", running)
}

/// `docker.volume_remove`: `p.name` is resolved against `docker volume
/// ls`; a tenant reaches only a volume its own project labels. Under the
/// labelled project's EX lock the volume is inspected again and removed,
/// by the name docker listed, only when no container (running or stopped)
/// mounts it. There is no force: docker itself keeps a volume that any
/// container references, and this op never removes a container.
fn volume_remove(
    rt: &Runtime,
    ctx: &CallContext<'_>,
    caller: &Caller,
    p: &VolumeRemoveParams,
) -> Result<VolumeRemoveResult, HelperError> {
    let wanted = p.name.as_str();
    let not_found = || {
        HelperError::new(
            ErrorKind::NotFound,
            format!("volume {wanted:?} does not exist"),
        )
        .with("target", wanted)
    };
    let name = docker::volume_names(&rt.programs)?
        .into_iter()
        .find(|n| n.as_str() == wanted)
        .ok_or_else(not_found)?;
    let inspect = || -> Result<docker::VolumeInfo, HelperError> {
        docker::volume_inspect(&rt.programs, &[&name])?
            .into_iter()
            .find(|v| v.name == wanted)
            .ok_or_else(not_found)
    };
    let info = inspect()?;
    let project = info.compose_project().map(str::to_string);
    if let Some(expect) = &p.expect_project
        && project.as_deref() != Some(expect.as_str())
    {
        return Err(HelperError::new(
            ErrorKind::Conflict,
            format!(
                "volume {wanted} belongs to compose project {}, not {expect}",
                project.as_deref().unwrap_or("(none)")
            ),
        )
        .with("reason", "project_mismatch")
        .with("target", wanted));
    }
    caller.require_container_project(project.as_deref(), wanted)?;
    let keys = match project.as_deref().map(LockName::parse) {
        Some(Ok(lock)) => KeySet::project(&lock, LockMode::Ex),
        // A label that names no lockable project: only the admin reaches
        // here (a tenant was refused above).
        _ => KeySet::new(),
    };
    let _scope = rt.locker.scope(ctx, &keys)?;
    if inspect()?.compose_project() != project.as_deref() {
        return Err(HelperError::new(
            ErrorKind::Conflict,
            format!("volume {wanted} changed while it was being removed"),
        )
        .with("reason", "changed")
        .with("target", wanted));
    }
    let users = volume_user_rows(&docker::volume_users(&rt.programs)?, wanted);
    if !users.is_empty() {
        return Err(volume_in_use(wanted, &users));
    }
    let out = docker::volume_rm(&rt.programs, &name)?;
    if !out.status().success() {
        if out.stderr().text.contains("in use") {
            let users = volume_user_rows(&docker::volume_users(&rt.programs)?, wanted);
            return Err(volume_in_use(wanted, &users));
        }
        out.success().map_err(HelperError::from)?;
    }
    Ok(VolumeRemoveResult {
        name: info.name,
        project,
    })
}

// ---------------------------------------------------------------------------
// docker.container_remove
// ---------------------------------------------------------------------------

/// The label docker gives a `docker compose run` one-off container.
pub const ONEOFF_LABEL: &str = "com.docker.compose.oneoff";

/// The hex characters a job container's name ends with.
pub const JOB_HEX_LEN: usize = 16;

/// `docker stop -t 10 -- <id>`: the id the helper resolved, never the
/// caller's string. The grace is the helper's own; no code path emits `-f`
/// or another `--time`.
pub fn stop_cmd<'a>(
    program: &'a crate::exec::ResolvedProgram,
    id: &crate::docker::args::ContainerId,
) -> Result<Cmd<'a>, HelperError> {
    docker::cmd(program)
        .lits(&["stop", "-t", "10"])
        .end_of_options()
        .arg(id)
        .map_err(argv_err)
}

/// `docker rm -- <id>`: the id the helper resolved. Never `-f` (a running
/// container is stopped first, or the removal is refused) and never `-v`:
/// the container's volumes stay, whatever the caller asked.
pub fn rm_cmd<'a>(
    program: &'a crate::exec::ResolvedProgram,
    id: &crate::docker::args::ContainerId,
) -> Result<Cmd<'a>, HelperError> {
    docker::cmd(program)
        .lit("rm")
        .end_of_options()
        .arg(id)
        .map_err(argv_err)
}

/// Whether `name` is the job name of `project`'s `service`:
/// `<project>-<service>-job-` and then exactly [`JOB_HEX_LEN`] lowercase hex.
fn is_job_name(name: &str, project: &str, service: &str) -> bool {
    let head = format!("{project}-{service}-job-");
    name.strip_prefix(head.as_str()).is_some_and(|hex| {
        hex.len() == JOB_HEX_LEN
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// `conflict` (reason `not_orphan`): the container is not an orphan, so
/// nothing was removed.
fn not_orphan(name: &str, why: &str) -> HelperError {
    HelperError::new(
        ErrorKind::Conflict,
        format!("container {name} is not an orphan: {why}"),
    )
    .with("reason", "not_orphan")
    .with("target", name)
}

/// `conflict` (reason `not_a_job`): the container is not a finished job, so
/// nothing was removed.
fn not_a_job(name: &str, why: &str) -> HelperError {
    HelperError::new(
        ErrorKind::Conflict,
        format!("container {name} is not a job container: {why}"),
    )
    .with("reason", "not_a_job")
    .with("target", name)
}

/// `docker.container_remove`: `p.container` is resolved against `docker ps -a`
/// and only the full id found there reaches docker. Under the labelled
/// project's EX lock the container is resolved again and judged for the kind
/// the request named: an orphan's service must be gone from the project's
/// rendered config (every profile enabled), a job's name must be the job name
/// of its own labels and docker must call it a one-off. A running container
/// is removed only with `stop`, and then stopped first, never forced; the
/// removal never takes the container's volumes.
fn container_remove(
    rt: &Runtime,
    ctx: &CallContext<'_>,
    caller: &Caller,
    p: &ContainerRemoveParams,
) -> Result<ContainerRemoveResult, HelperError> {
    let found = resolve_for(rt, caller, &p.container)?;
    let project = found.row.project.clone();
    let keys = match project.as_deref().map(LockName::parse) {
        Some(Ok(lock)) => KeySet::project(&lock, LockMode::Ex),
        // A label that names no lockable project: only the admin reaches
        // here (a tenant was refused above), and there is no project lock.
        _ => KeySet::new(),
    };
    let _scope = rt.locker.scope(ctx, &keys)?;
    // The container again under the lock: what is removed is what the kind
    // check below was made against.
    let found = docker::resolve_container(&rt.programs, &p.container)?;
    if found.row.project != project {
        return Err(HelperError::new(
            ErrorKind::Conflict,
            format!(
                "container {} changed while it was being removed",
                found.row.name
            ),
        )
        .with("reason", "changed")
        .with("target", found.row.name.as_str()));
    }
    let name = found.row.name.as_str();
    let service = found.row.service.as_deref();
    let (Some(project), Some(service)) = (project.as_deref(), service) else {
        return Err(match p.kind {
            ContainerRemoveKind::Orphan => {
                not_orphan(name, "it carries no compose project and service labels")
            }
            ContainerRemoveKind::Job => {
                not_a_job(name, "it carries no compose project and service labels")
            }
        });
    };
    match p.kind {
        ContainerRemoveKind::Orphan => {
            let wanted = ProjectName::parse(project).map_err(|_| {
                not_orphan(name, "its project label names no project the helper knows")
            })?;
            let o = compose::open(rt, &wanted)?;
            let refused = |stderr: String| {
                compose::validation_failed("docker compose config refused the project", &stderr)
            };
            // Every profile: a profiled service's container is the project's,
            // as `compose.drift` counts them.
            let profiles = compose::profiles(rt, &o, &Files::Real)?.map_err(refused)?;
            let rendered =
                compose::config_hashes(rt, &o, &Files::Real, &profiles)?.map_err(refused)?;
            if rendered.contains_key(service) {
                return Err(not_orphan(
                    name,
                    &format!("service {service} is still in the project's config"),
                ));
            }
        }
        ContainerRemoveKind::Job => {
            if !is_job_name(name, project, service) {
                return Err(not_a_job(
                    name,
                    &format!("its name is not {project}-{service}-job-<{JOB_HEX_LEN} hex>"),
                ));
            }
            let info = docker::inspect(&rt.programs, &found.id)?;
            let oneoff = info
                .labels
                .get(ONEOFF_LABEL)
                .map(String::as_str)
                .unwrap_or_default();
            if !oneoff.eq_ignore_ascii_case("true") {
                return Err(not_a_job(
                    name,
                    &format!("{ONEOFF_LABEL} is {oneoff:?}, not True"),
                ));
            }
        }
    }
    if found.row.state == "running" {
        if !p.stop {
            return Err(HelperError::new(
                ErrorKind::Conflict,
                format!("container {name} is running; pass stop to remove it"),
            )
            .with("reason", "running")
            .with("target", name));
        }
        let program = docker::docker(&rt.programs)?;
        capture_ok(&stop_cmd(program, &found.id)?)?;
    }
    let program = docker::docker(&rt.programs)?;
    capture_ok(&rm_cmd(program, &found.id)?)?;
    Ok(ContainerRemoveResult {
        container: name.to_string(),
        id: found.id.as_str().to_string(),
        project: project.to_string(),
        service: service.to_string(),
        removed: true,
    })
}
