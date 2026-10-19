//! The `docker.*` ops (§11.9).
//!
//! A container the caller names is resolved through `docker ps -a`
//! (`docker::resolve_container`) and only the full id found there reaches
//! docker. No op takes a flag from the caller: every flag is a static
//! fragment chosen by the op, every value a validated newtype after the
//! flag that takes it or after `--`.

use std::sync::Arc;

use super::{Runtime, denied};
use crate::docker::args::{LabelFilter, UntilHours};
use crate::docker::{self, argv_err, bad_output, capture, capture_ok, parse, says_not_found};
use crate::exec::{ChildStatus, Cmd, ExecError, RunOptions, StderrExcerpt};
use crate::proto::docker_ops::{
    ContainerInspect, ContainerParams, ContainerRow, DfResult, DockerContainerInspect, DockerDf,
    DockerExec, DockerImageInspect, DockerImageLs, DockerImagePrune, DockerLogs, DockerPs,
    DockerPsParams, EXEC_ARGV_MAX, Empty, ExecParams, ExecResult, ImageInspect, ImageInspectParams,
    ImagePruneParams, ImagePruneResult, ImageRow, LogsParams, PruneMode, PsFilter,
};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::frame::limits;
use crate::proto::ops::NoParams;
use crate::server::{CallContext, Dispatcher};

#[cfg(test)]
mod tests;

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<DockerPs, _>(move |_ctx, p| ps(&r, &p));
    let r = rt.clone();
    d.register::<DockerContainerInspect, _>(move |_ctx, p| container_inspect(&r, &p));
    let r = rt.clone();
    d.register::<DockerImageInspect, _>(move |_ctx, p| image_inspect(&r, &p));
    let r = rt.clone();
    d.register::<DockerLogs, _>(move |ctx, p| logs(&r, ctx, &p));
    let r = rt.clone();
    d.register::<DockerExec, _>(move |ctx, p| exec(&r, ctx, &p));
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

fn container_inspect(rt: &Runtime, p: &ContainerParams) -> Result<ContainerInspect, HelperError> {
    let found = docker::resolve_container(&rt.programs, &p.container)?;
    docker::inspect(&rt.programs, &found.id)
}

fn image_inspect(rt: &Runtime, p: &ImageInspectParams) -> Result<ImageInspect, HelperError> {
    let c = docker::cmd(docker::docker(&rt.programs)?)
        .lits(&["image", "inspect", "--format", parse::IMAGE_FORMAT])
        .end_of_options()
        .arg(&p.image)
        .map_err(argv_err)?;
    let out = capture(&c)?;
    if !out.status().success() && says_not_found(&out) {
        return Err(HelperError::new(
            ErrorKind::NotFound,
            format!("image {:?} does not exist", p.image.as_str()),
        )
        .with("target", p.image.as_str()));
    }
    let out = out.success()?;
    parse::image_inspect(out.stdout_bytes()).map_err(|e| bad_output(&e))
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

fn logs(rt: &Runtime, ctx: &mut CallContext<'_>, p: &LogsParams) -> Result<Empty, HelperError> {
    let found = docker::resolve_container(&rt.programs, &p.container)?;
    let c = logs_cmd(docker::docker(&rt.programs)?, p, &found.id)?;
    let status = c.stream(ctx, &RunOptions::default())?;
    if !status.success() {
        return Err(streamed_failure(&c, status));
    }
    Ok(Empty {})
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
    p: &ExecParams,
) -> Result<ExecResult, HelperError> {
    let found = docker::resolve_container(&rt.programs, &p.container)?;
    let program = docker::docker(&rt.programs)?;
    let c = exec_cmd(program, p, &found.id)?;
    // §10.6: refuse a privileged target unless the policy allows it.
    if !rt.policy.exec_into_privileged() {
        let info = docker::inspect(&rt.programs, &found.id)?;
        if info.privileged {
            return Err(denied(
                "exec_into_privileged",
                found.id.as_str(),
                format!(
                    "container {} is privileged and this node's policy sets exec_into_privileged = false",
                    info.name
                ),
            ));
        }
        if !info.unjudged_mounts.is_empty() {
            return Err(denied(
                "exec_into_privileged",
                found.id.as_str(),
                format!(
                    "container {} has mounts whose reach to the docker socket cannot be judged ({}), and this node's policy sets exec_into_privileged = false",
                    info.name,
                    info.unjudged_mounts.join(", ")
                ),
            )
            .with("reason", "unjudgeable_mount")
            .with("mounts", info.unjudged_mounts.clone()));
        }
    }
    let opts = RunOptions {
        timeout: Some(p.timeout()),
        output_max: Some(p.output_max()),
        ..RunOptions::default()
    };
    let run = if p.stdin {
        c.interactive(ctx, &opts, limits::STREAM_IN_EXEC)
    } else {
        c.stream(ctx, &opts)
    };
    exec_result(run)
}

/// A killed run is still a result: the caller sees how the child ended and
/// why the helper ended it. One whose status could not be reaped stays the
/// error it was.
fn exec_result(run: Result<ChildStatus, ExecError>) -> Result<ExecResult, HelperError> {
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
