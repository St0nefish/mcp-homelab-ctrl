//! The `compose.*` ops (§11.10).
//!
//! Every op resolves its project through the helper's enumeration
//! (`compose::project`), and every compose invocation is preceded by the
//! pre-check of what compose reads (`compose::precheck`). `compose.run`'s
//! container-creating verbs (`up`, `rebuild`) also render the config and run
//! the bind check (§10.2) under the same EX project lock as the verb, which
//! then runs on the **real** files (never the rendered config on stdin, so
//! the `config_files` label keeps naming them).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::Runtime;
use crate::compose::{self, CandidateDir, Files, bind, validation_failed};
use crate::docker::{self, args::ProfileName, argv_err, bad_output, parse};
use crate::lock::KeySet;
use crate::proto::docker_ops::{
    ComposeConfig, ComposeDiscover, ComposeLocate, ComposePs, ComposePsRow, ComposeRun,
    ComposeVerb, ConfigParams, ConfigReport, DiscoverParams, DiscoverResult, ExitResult,
    LocateResult, ProjectParams, RUN_SERVICES_MAX, RunParams, SkippedDir,
};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::LockMode;
use crate::server::{CallContext, Dispatcher};

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<ComposeDiscover, _>(move |_ctx, p| discover(&r, &p));
    let r = rt.clone();
    d.register::<ComposeLocate, _>(move |_ctx, p| locate(&r, &p));
    let r = rt.clone();
    d.register::<ComposeConfig, _>(move |ctx, p| config(&r, ctx, p));
    let r = rt.clone();
    d.register::<ComposeRun, _>(move |ctx, p| run(&r, ctx, &p));
    let r = rt.clone();
    d.register::<ComposePs, _>(move |_ctx, p| ps(&r, &p));
}

fn discover(rt: &Runtime, p: &DiscoverParams) -> Result<DiscoverResult, HelperError> {
    if let Some(root) = &p.root
        && rt.roots.get(root).is_none()
    {
        return Err(HelperError::new(
            ErrorKind::NotFound,
            format!("root {:?} is not in this node's policy", root.as_str()),
        )
        .with("target", root.as_str()));
    }
    let e = compose::project::enumerate(&rt.roots, &rt.programs, p.root.as_ref())?;
    if let Some(err) = e.label_error {
        return Err(err);
    }
    Ok(DiscoverResult {
        projects: e
            .projects
            .iter()
            .map(compose::project::Project::to_wire)
            .collect(),
        skipped: e
            .skipped
            .into_iter()
            .map(|s| SkippedDir {
                root: s.root,
                name: s.name,
                reason: s.reason.as_wire(),
            })
            .collect(),
    })
}

fn locate(rt: &Runtime, p: &ProjectParams) -> Result<LocateResult, HelperError> {
    let project = compose::project::locate(&rt.roots, &rt.programs, &p.project)?;
    Ok(LocateResult {
        dir: project.dir_ref(),
        files: project.files,
        from: project.from,
    })
}

/// The base name of the `i`th copy in a candidate directory.
fn copy_name(i: usize, f: &crate::proto::types::RelPath) -> String {
    format!("{i}-{}", f.file_name())
}

fn config(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: ConfigParams,
) -> Result<ConfigReport, HelperError> {
    let o = compose::open(rt, &p.project)?;
    let candidate = match &p.candidate {
        Some(c) => {
            if !o.project.files.contains(&c.file) {
                return Err(HelperError::schema(
                    "candidate",
                    format!("{} is not one of the project's compose files", c.file),
                ));
            }
            Some((c.file.clone(), ctx.read_input(&c.content)?))
        }
        None => None,
    };
    let keys = KeySet::project(&o.project.dir_name, LockMode::Sh);
    let _scope = rt.locker.scope(ctx, &keys)?;

    let pre = compose::precheck(rt, &o, candidate.as_ref().map(|(f, b)| (f, b.as_slice())))?;
    if pre.refused() {
        return Ok(ConfigReport {
            ok: false,
            error: Some(pre.yaml_error.clone().unwrap_or_else(|| {
                "the project's compose files read a path the bind policy refuses; compose was not run".into()
            })),
            services: Vec::new(),
            host_paths: pre.reports,
        });
    }
    let copies = match &candidate {
        Some((file, bytes)) => {
            let mut contents = Vec::new();
            for (i, f) in o.project.files.iter().enumerate() {
                let b = if f == file {
                    bytes.clone()
                } else {
                    compose_file_bytes(&o, f)?
                };
                contents.push((copy_name(i, f), b));
            }
            let base = rt
                .locker
                .dirs()
                .locks
                .parent()
                .ok_or_else(|| HelperError::internal("the lock directory has no parent"))?
                .to_path_buf();
            Some(CandidateDir::create(&base, contents)?)
        }
        None => None,
    };
    let files = match &copies {
        Some(cd) => Files::Copy(cd),
        None => Files::Real,
    };
    match compose::render(rt, &o, &files, &[])? {
        Err(stderr) => Ok(ConfigReport {
            ok: false,
            error: Some(stderr),
            services: Vec::new(),
            host_paths: pre.reports,
        }),
        Ok(rendered) => {
            let (services, mut reports) = compose::full_check(rt, &o, &rendered)?;
            let mut all = pre.reports;
            all.append(&mut reports);
            let mut seen = BTreeSet::new();
            all.retain(|r| seen.insert((r.service.clone(), r.kind, r.path.clone())));
            Ok(ConfigReport {
                ok: true,
                error: None,
                services,
                host_paths: all,
            })
        }
    }
}

fn compose_file_bytes(
    o: &compose::Opened<'_>,
    f: &crate::proto::types::RelPath,
) -> Result<Vec<u8>, HelperError> {
    use std::os::fd::AsFd as _;
    let target = format!("{}/{f}", o.project.abs_dir);
    let fd = crate::fsops::resolve::open_beneath(
        o.dir.as_fd(),
        f.as_str(),
        crate::fsops::resolve::PATH_NOFOLLOW,
        "compose file",
    )
    .map_err(|e| super::helper_error(e, &target))?;
    let st =
        crate::fsops::resolve::fstat(fd.as_fd()).map_err(|e| super::helper_error(e, &target))?;
    let v = crate::fsops::edit::Verified::regular(fd, st, "compose file")
        .map_err(|e| super::helper_error(e, &target))?;
    v.read_all("compose file")
        .map(|(b, _)| b)
        .map_err(|e| super::helper_error(e, &target))
}

fn run(rt: &Runtime, ctx: &mut CallContext<'_>, p: &RunParams) -> Result<ExitResult, HelperError> {
    if let Some(s) = &p.services {
        if !p.verb.takes_services() {
            return Err(HelperError::schema(
                "services",
                "services may not be given for down or rmi",
            ));
        }
        if s.is_empty() || s.len() > RUN_SERVICES_MAX {
            return Err(HelperError::schema(
                "services",
                format!("services must have 1 to {RUN_SERVICES_MAX} elements"),
            ));
        }
    }
    let o = compose::open(rt, &p.project)?;
    let keys = KeySet::project(&o.project.dir_name, LockMode::Ex);
    let _scope = rt.locker.scope(ctx, &keys)?;

    compose::precheck(rt, &o, None)?.into_result()?;

    // Each named service is a lookup key into the project's services with
    // every profile enabled, so a service gated by a profile is addressable;
    // the run then enables exactly the profiles the named services are gated
    // by. A whole-project run enables none.
    let profiles = match &p.services {
        None => Vec::new(),
        Some(wanted) => {
            let known = compose::service_profiles(rt, &o)?.map_err(|stderr| {
                validation_failed("docker compose config refused the project", &stderr)
            })?;
            needed_profiles(&o.project.name, &known, wanted)?
        }
    };
    if p.verb.creates_containers() {
        // The bind check judges the config as this run renders it: with the
        // named services' profiles, so a profiled service's binds are checked.
        let rendered = compose::render(rt, &o, &Files::Real, &profiles)?.map_err(|stderr| {
            validation_failed("docker compose config refused the project", &stderr)
        })?;
        let (_, reports) = compose::full_check(rt, &o, &rendered)?;
        let v = bind::violations(&reports);
        if !v.is_empty() {
            return Err(bind::denied(v));
        }
    }

    let program = docker::docker(&rt.programs)?;
    let c = compose::compose_cmd(program, &o, &Files::Real, true)?;
    let mut c = compose::with_profiles(c, &profiles)?.lits(p.verb.words());
    if let Some(s) = &p.services {
        // `restart <service>` also restarts the services it depends on;
        // naming services means only those.
        if p.verb == ComposeVerb::Restart {
            c = c.lit("--no-deps");
        }
        c = c.end_of_options().args(s.iter()).map_err(argv_err)?;
    }
    let status = c.stream(ctx, &compose::stream_options())?;
    Ok(ExitResult {
        exit_code: status.exit_code(),
    })
}

/// The profiles `wanted` services are gated by, each service resolved against
/// `known` (every service with its profiles).
///
/// # Errors
///
/// `not_found` for a service the project does not have.
fn needed_profiles(
    project: &crate::proto::types::ProjectName,
    known: &BTreeMap<String, Vec<ProfileName>>,
    wanted: &[crate::proto::types::ServiceName],
) -> Result<Vec<ProfileName>, HelperError> {
    let mut need = BTreeSet::new();
    for s in wanted {
        let Some(gated_by) = known.get(s.as_str()) else {
            return Err(HelperError::new(
                ErrorKind::NotFound,
                format!("project {project} has no service {s:?}"),
            )
            .with("target", s.as_str()));
        };
        need.extend(gated_by.iter().cloned());
    }
    Ok(need.into_iter().collect())
}

fn ps(rt: &Runtime, p: &ProjectParams) -> Result<Vec<ComposePsRow>, HelperError> {
    let o = compose::open(rt, &p.project)?;
    compose::precheck(rt, &o, None)?.into_result()?;
    let program = docker::docker(&rt.programs)?;
    let c = compose::compose_cmd(program, &o, &Files::Real, false)?
        .lits(&["ps", "-a", "--format", "json"]);
    let out = compose::capture_ok(&c)?;
    parse::compose_ps(out.stdout_bytes()).map_err(|e| bad_output(&e))
}
