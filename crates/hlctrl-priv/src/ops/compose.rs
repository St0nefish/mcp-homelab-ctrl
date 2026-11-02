//! The `compose.*` ops (§11.10).
//!
//! Every op resolves its project through the helper's enumeration
//! (`compose::project`), and every compose invocation is preceded by the
//! pre-check of what compose reads (`compose::precheck`). `compose.run`'s
//! container-creating verbs (`up`, `rebuild`) and `compose.build` also render the config and run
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
    BuildParams, ComposeBuild, ComposeConfig, ComposeDiscover, ComposeLocate, ComposePs,
    ComposePsRow, ComposeRun, ComposeVerb, ConfigParams, ConfigReport, DiscoverParams,
    DiscoverResult, ExitResult, LocateResult, ProjectParams, RUN_SERVICES_MAX, RunParams,
    SkippedDir,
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
    d.register::<ComposeBuild, _>(move |ctx, p| build(&r, ctx, &p));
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
    if p.services.is_none() && p.verb.requires_services() {
        return Err(HelperError::schema(
            "services",
            "kill signals named services only; services must be given",
        ));
    }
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

    let profiles = prepare(rt, &o, p.services.as_deref(), p.verb.creates_containers())?;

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
    let status = c.stream(ctx, &compose::stream_options(compose::verb_timeout(p.verb)))?;
    Ok(ExitResult {
        exit_code: status.exit_code(),
    })
}

/// `compose.build`: `docker compose build [--no-cache] [--pull]
/// [--with-dependencies -- <service>…]` under the project's EX lock, after
/// the same pre-check and bind check a `compose.run` that creates containers
/// makes (a build reads the project's files and contexts like `up --build`
/// does).
fn build(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: &BuildParams,
) -> Result<ExitResult, HelperError> {
    if let Some(s) = &p.services
        && (s.is_empty() || s.len() > RUN_SERVICES_MAX)
    {
        return Err(HelperError::schema(
            "services",
            format!("services must have 1 to {RUN_SERVICES_MAX} elements"),
        ));
    }
    let o = compose::open(rt, &p.project)?;
    let keys = KeySet::project(&o.project.dir_name, LockMode::Ex);
    let _scope = rt.locker.scope(ctx, &keys)?;

    let profiles = prepare(rt, &o, p.services.as_deref(), true)?;

    let program = docker::docker(&rt.programs)?;
    let c = compose::compose_cmd(program, &o, &Files::Real, true)?;
    let mut c = compose::with_profiles(c, &profiles)?.lit("build");
    if p.no_cache {
        c = c.lit("--no-cache");
    }
    if p.pull {
        c = c.lit("--pull");
    }
    if let Some(s) = &p.services {
        // `build <service>` builds only that service; the services it
        // depends on are built too so that what `up` recreates is fresh.
        c = c
            .lit("--with-dependencies")
            .end_of_options()
            .args(s.iter())
            .map_err(argv_err)?;
    }
    let status = c.stream(ctx, &compose::stream_options(compose::BUILD_TIMEOUT))?;
    Ok(ExitResult {
        exit_code: status.exit_code(),
    })
}

/// What both `compose.run` and `compose.build` do under the project lock
/// before their child runs: the pre-check, the services resolved against the
/// project (the profiles they enable), and, when the run `creates` containers
/// or builds images, the bind check. Returns the profiles to enable.
fn prepare(
    rt: &Runtime,
    o: &compose::Opened<'_>,
    services: Option<&[crate::proto::types::ServiceName]>,
    creates: bool,
) -> Result<Vec<ProfileName>, HelperError> {
    compose::precheck(rt, o, None)?.into_result()?;

    // Each named service is a lookup key into the project's services with
    // every profile enabled, so a service gated by a profile is addressable;
    // the run then enables the profiles the named services are gated by, the
    // profiles compose's default already enabled, and those that services it
    // enables require (`needed_profiles`). A whole-project run enables none,
    // and a run naming only ungated services none either: compose's own
    // default (`COMPOSE_PROFILES`) applies.
    let refused =
        |stderr: &str| validation_failed("docker compose config refused the project", stderr);
    let (profiles, graph) = match services {
        None => (Vec::new(), None),
        Some(wanted) => match compose::service_graph(rt, o)? {
            Ok(graph) => {
                let default_enabled = || compose::services(rt, o)?.map_err(|e| refused(&e));
                (
                    needed_profiles(&o.project.name, &graph, wanted, default_enabled)?,
                    Some(graph),
                )
            }
            // A verb that creates nothing does not need the full render: a
            // project whose render fails (a missing `env_file`) can still be
            // stopped by service name, as compose itself allows. Its services
            // are then those `config --services` lists, which resolves no
            // `env_file` and enables no profile beyond compose's default, so
            // a service behind a profile cannot be addressed while the
            // project fails to render; a service it does not list (gated, or
            // not the project's at all) is the render's failure, saying so.
            Err(stderr) if !creates => {
                let listed = compose::services(rt, o)?.map_err(|e| refused(&e))?;
                if let Some(s) = wanted.iter().find(|s| !listed.contains(s.as_str())) {
                    return Err(validation_failed(
                        format!(
                            "docker compose config refused the project, and {:?} is not a \
                             default-enabled service of this project; services behind a \
                             profile cannot be addressed while the project fails to render",
                            s.as_str()
                        ),
                        &stderr,
                    )
                    .with("target", s.as_str()));
                }
                (Vec::new(), None)
            }
            Err(stderr) => return Err(refused(&stderr)),
        },
    };
    if creates {
        // The bind check judges the config as this run renders it: with the
        // run's profiles, so a profiled service's binds are checked. The
        // lookup's render already is that config when the run enables every
        // profile.
        let rendered = match graph {
            Some(g) if g.profiles == profiles => g.rendered,
            _ => compose::render(rt, o, &Files::Real, &profiles)?.map_err(|e| refused(&e))?,
        };
        let (_, reports) = compose::full_check(rt, o, &rendered)?;
        let v = bind::violations(&reports);
        if !v.is_empty() {
            return Err(bind::denied(v));
        }
    }
    Ok(profiles)
}

/// The profiles a run naming `wanted` enables, each service resolved against
/// `graph` (every service with its profiles and dependencies). None when no
/// named service is gated: compose's default then applies unchanged.
/// Otherwise:
///
/// - every profile a named service is gated by;
/// - every profile compose's default already enabled ([`default_profiles`]
///   of the services `default_enabled` lists, `config --services`):
///   `--profile` replaces `COMPOSE_PROFILES` rather than adding to it, so
///   without them a service the default enabled, an optional (`required:
///   false`) dependency included, would silently be disabled;
/// - then, until nothing changes, a profile of each service that a service
///   the run enables requires and that is not yet enabled, since compose
///   refuses the whole project when any enabled service requires a disabled
///   one. An optional dependency compose accepts disabled, so it enables
///   nothing it was not enabled by already.
///
/// # Errors
///
/// `not_found` for a service the project does not have; `default_enabled`'s.
fn needed_profiles(
    project: &crate::proto::types::ProjectName,
    graph: &compose::ServiceGraph,
    wanted: &[crate::proto::types::ServiceName],
    default_enabled: impl FnOnce() -> Result<BTreeSet<String>, HelperError>,
) -> Result<Vec<ProfileName>, HelperError> {
    let known: &BTreeMap<String, compose::ServiceNode> = &graph.services;
    let mut need = BTreeSet::new();
    for s in wanted {
        let Some(node) = known.get(s.as_str()) else {
            return Err(HelperError::new(
                ErrorKind::NotFound,
                format!("project {project} has no service {:?}", s.as_str()),
            )
            .with("target", s.as_str()));
        };
        need.extend(node.profiles.iter().cloned());
    }
    if need.is_empty() {
        return Ok(Vec::new());
    }
    need.extend(default_profiles(known, &default_enabled()?));
    let enabled = |n: &compose::ServiceNode, need: &BTreeSet<ProfileName>| {
        n.profiles.is_empty() || n.profiles.iter().any(|p| need.contains(p))
    };
    loop {
        let missing: Vec<ProfileName> = known
            .values()
            .filter(|n| enabled(n, &need))
            .flat_map(|n| n.depends_on.iter())
            .filter_map(|d| known.get(d))
            .filter(|d| !enabled(d, &need))
            .filter_map(|d| d.profiles.first().cloned())
            .collect();
        if missing.is_empty() {
            break;
        }
        need.extend(missing);
    }
    // Compose's order, so the argv is stable and a run enabling every
    // profile matches the lookup's render.
    Ok(graph
        .profiles
        .iter()
        .filter(|p| need.contains(*p))
        .cloned()
        .collect())
}

/// The profiles compose's default enables, from the services it enables
/// (`listed`): every profile all of whose services are listed. A profile
/// that is active has all its services listed, so each listed gated service
/// keeps a profile here; and a profile here enables only listed services, so
/// enabling exactly these reproduces the default's set of services, whether
/// it came from `COMPOSE_PROFILES` in the project's `.env` or elsewhere.
fn default_profiles(
    known: &BTreeMap<String, compose::ServiceNode>,
    listed: &BTreeSet<String>,
) -> BTreeSet<ProfileName> {
    let mut out = BTreeSet::new();
    let mut unlisted = BTreeSet::new();
    for (name, node) in known {
        let set = if listed.contains(name) {
            &mut out
        } else {
            &mut unlisted
        };
        set.extend(node.profiles.iter().cloned());
    }
    out.retain(|p| !unlisted.contains(p));
    out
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
