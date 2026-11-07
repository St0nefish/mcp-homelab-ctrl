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

use super::{Runtime, denied};
use crate::docker::args::{LabelFilter, UntilHours};
use crate::docker::{self, argv_err, bad_output, capture_ok, parse};
use crate::exec::{ChildStatus, Cmd, ExecError, RunOptions, StderrExcerpt};
use crate::proto::docker_ops::{
    ContainerDetail, ContainerInspect, ContainerParams, ContainerRef, ContainerRow, DfResult,
    DockerContainerDetail, DockerContainerInspect, DockerDf, DockerExec, DockerImageInspect,
    DockerImageLs, DockerImagePrune, DockerLogs, DockerPs, DockerPsParams, EXEC_ARGV_MAX,
    EXEC_SCRUB_ENV_MAX, EnvVar, ExecParams, ExecResult, ImageInspect, ImageInspectParams,
    ImagePruneParams, ImagePruneResult, ImageRow, LogsParams, LogsResult, PruneMode, PsFilter,
};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::frame::limits;
use crate::proto::ops::NoParams;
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
    if !detail.env.is_empty() {
        let secret_names = found
            .row
            .project
            .as_deref()
            .and_then(|p| ProjectName::parse(p).ok())
            .and_then(|p| super::secret::scan_project_secrets(rt, &p).ok().flatten())
            .and_then(|scan| scan.names);
        detail.env_withheld = withhold_secret_env(&mut detail.env, secret_names.as_ref());
    }
    Ok(detail)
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
    logs_result(&c, c.stream(ctx, &logs_options()))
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
    let secrets = exec_secrets(rt, &found, p)?;
    let opts = RunOptions {
        timeout: Some(p.timeout()),
        output_max: Some(p.output_max()),
        scrub: (!secrets.is_empty()).then(|| secrets.clone()),
        ..RunOptions::default()
    };
    let run = if p.stdin {
        c.interactive(ctx, &opts, limits::STREAM_IN_EXEC)
    } else {
        c.stream(ctx, &opts)
    };
    exec_result(run, secrets.redactions())
}

/// The values `docker.exec` scrubs from a container's output (§10.5): the
/// content of the project's `secrets/` files (a compose `secrets:` file
/// kept elsewhere is not read), and the container's own values of the env
/// vars those files assign and of the ones `p.scrub_env` names (a name the
/// container does not have scrubs nothing).
///
/// # Errors
///
/// `schema` for more than [`EXEC_SCRUB_ENV_MAX`] names; whatever
/// [`super::secret::scan_project_secrets`] returns, or holds as its
/// `values_error`, when an entry directly in a `secrets` directory cannot be
/// read (nested entries are skipped, not errors); the inspect's error.
fn exec_secrets(
    rt: &Runtime,
    found: &docker::PsEntry,
    p: &ExecParams,
) -> Result<std::sync::Arc<crate::exec::scrub::SecretSet>, HelperError> {
    if p.scrub_env.len() > EXEC_SCRUB_ENV_MAX {
        return Err(HelperError::new(
            ErrorKind::Schema,
            format!("scrub_env names more than {EXEC_SCRUB_ENV_MAX} variables"),
        )
        .with("field", "scrub_env"));
    }
    let project = found
        .row
        .project
        .as_deref()
        .and_then(|p| ProjectName::parse(p).ok());
    // One walk of `secrets/` yields both the files' content and the env names
    // they assign. A project outside every policy root has no `secrets/`
    // directory this helper manages: nothing to scrub from files.
    let scan = project
        .as_ref()
        .map(|project| super::secret::scan_project_secrets(rt, project))
        .transpose()?
        .flatten()
        .unwrap_or_else(super::secret::SecretScan::empty);
    if let Some(e) = scan.values_error {
        return Err(e);
    }
    let mut values = scan.values;
    // Every env var a file under `secrets/` assigns is secret in the
    // container too, whatever its name: the same set `container_detail`
    // withholds. If it cannot be established (a `*.env` file that cannot be
    // read or parsed, or a walk cut short by a cap), the files' content above
    // is still scrubbed, and the controller's names below.
    let mut names: BTreeSet<String> = scan.names.unwrap_or_default();
    names.extend(p.scrub_env.iter().map(|n| n.as_str().to_string()));
    if !names.is_empty() {
        let detail = docker::inspect_detail(&rt.programs, &found.id)?;
        values.extend(
            detail
                .env
                .iter()
                .filter(|e| names.contains(e.name.as_str()))
                .map(|e| e.value.clone().into_bytes()),
        );
    }
    crate::exec::scrub::SecretSet::new(values)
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
