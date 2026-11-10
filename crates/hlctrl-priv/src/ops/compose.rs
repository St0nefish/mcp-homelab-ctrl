//! The `compose.*` ops (§11.10).
//!
//! Every op resolves its project through the helper's enumeration
//! (`compose::project`), and every compose invocation is preceded by the
//! pre-check of what compose reads (`compose::precheck`). `compose.run`'s
//! verbs that create or start containers (`up`, `rebuild`, `start`, `restart`) and
//! `compose.build` also render the config and run
//! the bind check (§10.2) under the same EX project lock as the verb
//! (for a tenant, `start` and `restart` also refuse a container created
//! from another config, `stale_container`), which
//! then runs on the **real** files (never the rendered config on stdin, so
//! the `config_files` label names them). So does `compose.oneshot`
//! (§10.5.1), a `docker compose run --rm` of one service with static flags.
//! A tenant's run that creates or starts containers first pulls each image
//! that qualifies a service (a vetted socket proxy's, its allowance's pinned
//! `image`; an admin's run pins nothing) and
//! judges and runs the project with a helper-owned override pinning those
//! services to the digests the pulls returned (`compose::image`), passed as
//! one more `-f` after the real files. Compose records it in the label too, as
//! the last entry; the `docker ps` parser drops it
//! (`compose::ends_in_pin_override`), so every reader of the label sees the
//! real files only.
//!
//! The runs that judge a render also keep the project's baseline
//! ([`crate::baseline`], [`prepare`]): an admin's records it, a tenant's
//! narrows it (seeding it first when there is none) and is decided with it.
//! `compose.config` judges with it, reports each render item's status
//! against it and writes nothing; `compose.baseline` reads it;
//! `compose.baseline_add` (the admin's) adds items to it.

use super::caller::{Caller, CallerKind};
use crate::baseline::item::{HostRoots, Item};
use crate::baseline::store::BaselineKey;
use crate::baseline::{
    Baseline, Narrowed, Record, Render, add_items, admin_baseline, admin_record, item, narrow,
    seed, seed_record,
};
use crate::compose::hostfs::RealHostFs;
use crate::lock::ExclusiveProjectLock;
use crate::proto::docker_ops::{
    BASELINE_ADD_ITEMS_MAX, BaselineAddParams, BaselineAddResult, BaselineOrigin, BaselineParams,
    BaselineSource, BaselineView, ComposeBaseline, ComposeBaselineAdd, ComposeNetworks,
    NetworksParams, NetworksReport,
};
use crate::proto::role::{Allowance, ProjectSet, TenantRole};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::Runtime;
use super::scrub::{Secrets, scrub_error};
use crate::compose::{self, CandidateDir, Files, bind, validation_failed};
use crate::docker::args::OneshotName;
use crate::docker::parse::{
    MountFact, MountJudgement, PrivilegeFacts, SocketReach, is_privileged_cap, judge_mounts,
};
use crate::docker::{self, args::ProfileName, argv_err, bad_output, parse};
use crate::exec::scrub::SecretSet;
use crate::lock::KeySet;
use crate::proto::docker_ops::{
    BuildParams, ComposeBuild, ComposeConfig, ComposeDiscover, ComposeLocate, ComposeOneshot,
    ComposePs, ComposePsRow, ComposeRun, ComposeVerb, ConfigParams, ConfigReport, DiscoverParams,
    DiscoverResult, EXEC_ARGV_MAX, ExitResult, LocateResult, OneshotParams, OneshotResult,
    ProjectParams, PsParams, RUN_SERVICES_MAX, RunParams, SkippedDir,
};
use crate::proto::docker_ops::{
    ComposeDrift, DriftContainer, DriftParams, DriftResult, DriftStatus,
};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::LockMode;
use crate::proto::types::ProjectName;
use crate::server::{CallContext, Dispatcher};

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<ComposeDiscover, _>(move |_ctx, p| discover(&r, &p));
    let r = rt.clone();
    d.register::<ComposeLocate, _>(move |_ctx, p| locate(&r, &p));
    let r = rt.clone();
    // A tenant reaches only its own projects (`tenant_scope`), checked
    // before anything is opened or run.
    d.register::<ComposeConfig, _>(move |ctx, p| {
        let caller = Caller::of(&p.role);
        caller.require_project(&p.project)?;
        let set = project_set(&r, &caller, &p.project)?;
        config(&r, ctx, p)
            .map(|report| scrub_report(&set, report))
            .map_err(|e| scrub_error(&set, e))
    });
    let r = rt.clone();
    d.register::<ComposeRun, _>(move |ctx, p| {
        let caller = Caller::of(&p.role);
        caller.require_project(&p.project)?;
        let set = project_set(&r, &caller, &p.project)?;
        run(&r, ctx, &p, &set).map_err(|e| scrub_error(&set, e))
    });
    let r = rt.clone();
    d.register::<ComposeBuild, _>(move |ctx, p| {
        let caller = Caller::of(&p.role);
        caller.require_project(&p.project)?;
        let set = project_set(&r, &caller, &p.project)?;
        build(&r, ctx, &p, &set).map_err(|e| scrub_error(&set, e))
    });
    let r = rt.clone();
    d.register::<ComposeOneshot, _>(move |ctx, p| {
        let caller = Caller::of(&p.role);
        caller.require_project(&p.project)?;
        // The set is built for an error that can carry output only: a
        // request refused on its params reads nothing.
        oneshot(&r, ctx, &caller, &p).map_err(|e| {
            if e.kind == ErrorKind::Schema {
                return e;
            }
            match project_set(&r, &caller, &p.project) {
                Ok(set) => scrub_error(&set, e),
                Err(unscrubbable) => unscrubbable,
            }
        })
    });
    let r = rt.clone();
    d.register::<ComposePs, _>(move |_ctx, p| {
        Caller::of(&p.role).require_project(&p.project)?;
        ps(&r, &p)
    });
    let r = rt.clone();
    d.register::<ComposeBaseline, _>(move |ctx, p| {
        let caller = Caller::of(&p.role);
        caller.require_project(&p.project)?;
        let set = project_set(&r, &caller, &p.project)?;
        baseline_view(&r, ctx, &p)
            .map(|view| scrub_baseline(&set, view))
            .map_err(|e| scrub_error(&set, e))
    });
    let r = rt.clone();
    d.register::<ComposeBaselineAdd, _>(move |ctx, p| baseline_add(&r, ctx, &p));
    let r = rt.clone();
    d.register::<ComposeDrift, _>(move |ctx, p| {
        let caller = Caller::of(&p.role);
        caller.require_project(&p.project)?;
        let set = project_set(&r, &caller, &p.project)?;
        drift(&r, ctx, &p).map_err(|e| scrub_error(&set, e))
    });
    let r = rt.clone();
    d.register::<ComposeNetworks, _>(move |ctx, p| {
        let caller = Caller::of(&p.role);
        if caller.kind() != CallerKind::Admin {
            return Err(super::denied(
                ADMIN_ONLY,
                p.project.as_str(),
                "compose.networks is the admin's",
            ));
        }
        let set = project_set(&r, &caller, &p.project)?;
        networks(&r, ctx, &p)
            .map(|report| scrub_networks(&set, report))
            .map_err(|e| scrub_error(&set, e))
    });
}

/// The rule id of an op a tenant may never call.
pub const ADMIN_ONLY: &str = "admin_only";

/// The project's whole secret set (§8.2) for `caller`, built before
/// anything runs: an op whose output cannot be scrubbed does not run. For
/// the admin it also holds what the compose files name to be read from
/// another directory's `secrets/` ([`Secrets::compose_read`]); for a
/// tenant, what the project's containers hold from those files
/// ([`Secrets::compose_delivered`]).
pub(super) fn project_set(
    rt: &Runtime,
    caller: &Caller,
    project: &ProjectName,
) -> Result<Arc<SecretSet>, HelperError> {
    project_secrets(rt, caller, project)?.set()
}

/// [`project_set`]'s values.
fn project_secrets(
    rt: &Runtime,
    caller: &Caller,
    project: &ProjectName,
) -> Result<Secrets, HelperError> {
    let mut secrets = Secrets::for_project(rt, caller, project)?;
    match compose::open(rt, project) {
        Ok(o) => {
            secrets.merge_lenient(Secrets::compose_read(rt, caller, &o));
            secrets.merge_lenient(Secrets::compose_delivered(rt, caller, &o));
        }
        Err(e) if e.kind == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    secrets.strict()
}

/// `view` with `set` scrubbed out of every text its items carry: values of
/// unjudged keys (stored as `canonical_json`, whose escaped forms the set
/// holds), definition options, bind sources.
fn scrub_baseline(set: &Arc<SecretSet>, mut view: BaselineView) -> BaselineView {
    if set.is_empty() {
        return view;
    }
    for i in &mut view.project_items {
        i.for_each_text(|s| set.scrub_in_place(s));
    }
    for svc in view.services.values_mut() {
        for i in &mut svc.items {
            i.item.for_each_text(|s| set.scrub_in_place(s));
        }
    }
    view
}

/// `opts` with `set` scrubbing streams 1 and 2 (after compose's stderr
/// redaction).
fn scrubbed(mut opts: crate::exec::RunOptions, set: &Arc<SecretSet>) -> crate::exec::RunOptions {
    opts.scrub = (!set.is_empty()).then(|| set.clone());
    opts
}

/// `report` with `set` scrubbed out of every text it carries: the error,
/// each host path and refusal path, and the items' values.
fn scrub_report(set: &Arc<SecretSet>, mut report: ConfigReport) -> ConfigReport {
    if set.is_empty() {
        return report;
    }
    if let Some(e) = &mut report.error {
        set.scrub_in_place(e);
    }
    for h in &mut report.host_paths {
        set.scrub_in_place(&mut h.path);
    }
    for r in &mut report.refusals {
        set.scrub_in_place(&mut r.path);
        if let Some(item) = &mut r.item {
            item.for_each_text(|s| set.scrub_in_place(s));
        }
    }
    for i in &mut report.items {
        i.item.for_each_text(|s| set.scrub_in_place(s));
    }
    if let Some(st) = &mut report.standards {
        for f in &mut st.files {
            set.scrub_in_place(&mut f.text);
            if let Some(b) = &mut f.base_path {
                set.scrub_in_place(b);
            }
        }
        scrub_value(set, &mut st.render);
        for h in st.image_healthchecks.values_mut() {
            for t in &mut h.test {
                set.scrub_in_place(t);
            }
        }
        for n in &mut st.networks {
            let old = std::mem::take(&mut n.spec.labels);
            for (mut k, mut v) in old {
                set.scrub_in_place(&mut k);
                set.scrub_in_place(&mut v);
                n.spec.labels.insert(k, v);
            }
        }
    }
    report.redactions = set.redactions();
    report
}

/// Every string of `v` (keys included) with `set` scrubbed out.
fn scrub_value(set: &Arc<SecretSet>, v: &mut serde_json::Value) {
    use serde_json::Value;
    match v {
        Value::String(s) => set.scrub_in_place(s),
        Value::Array(a) => a.iter_mut().for_each(|v| scrub_value(set, v)),
        Value::Object(m) => {
            let old = std::mem::take(m);
            for (mut k, mut v) in old {
                set.scrub_in_place(&mut k);
                scrub_value(set, &mut v);
                m.insert(k, v);
            }
        }
        _ => {}
    }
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

/// The token that `scope` holds `o`'s project key in EX.
fn exclusive<'s>(
    scope: &'s crate::lock::LockScope,
    o: &compose::Opened<'_>,
) -> Result<ExclusiveProjectLock<'s>, HelperError> {
    scope
        .exclusive_project_lock(&o.project.dir_name)
        .ok_or_else(|| HelperError::internal("the project's EX lock is not held"))
}

/// The base name of the `i`th copy in a candidate directory.
fn copy_name(i: usize, f: &crate::proto::types::RelPath) -> String {
    format!("{i}-{}", f.file_name())
}

/// `compose.config`: the judge-only dry run. The project is rendered with
/// every profile it declares enabled (R8, each `-f` file the candidate copy
/// when a candidate is given), checked as a run's render is, and decided for
/// the caller with the project's baseline: its record, or with none one
/// seeded from the containers in memory, intersected with the render as a
/// tenant run intersects it (an elevated item only while its definition pin
/// holds). Nothing is written.
///
/// The report holds every entry's verdict (`host_paths`), what a run by
/// this caller would refuse (`refusals`), and every out-of-scope item with
/// its status ([`compose::decide::report_items`]): the baseline holds it, a
/// tenant's allowance admits it, the request's `report_shared` fields would
/// admit it (reported only), or nothing does.
///
/// An admin's statuses read the baseline without the definition pin
/// ([`admin_baseline`]): the pin is a tenant protection, and the admin's run
/// records the new definition. A tenant's elevated baseline items are
/// judged as its run judges them, the image check included
/// ([`unverified_images`]).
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
    let scope = rt.locker.scope(ctx, &keys)?;

    let caller = Caller::of(&p.role);
    let roots = host_roots(rt);
    // A report writes no baseline: the record (or, with none, one seeded in
    // memory) is intersected with this render for the report only. A record
    // this helper cannot read refuses a tenant and is no record to an admin,
    // whose run overwrites it.
    let key = BaselineKey::of(&o.project);
    let lock = scope
        .project_lock(&o.project.dir_name)
        .ok_or_else(|| HelperError::internal("the project's lock is not held"))?;
    let stored = rt.baseline.read(&lock, &key)?;
    let record = match &caller {
        Caller::Tenant(_) => stored.for_tenant(&o.project.name)?,
        Caller::Admin => stored.for_admin(),
    };
    // Reported only: a tenant holding just these fields, never the caller.
    let shared = p
        .report_shared
        .map(|all| TenantRole::new(ProjectSet::one(p.project.clone()), Allowance::all(all)));
    let items = |findings: &[&compose::judge::Findings], baseline: &Baseline| {
        compose::decide::report_items(
            findings,
            &caller,
            baseline,
            shared.as_ref(),
            &roots,
            &RealHostFs,
        )
    };
    let provisional = record
        .as_ref()
        .map_or_else(Baseline::empty, |r| Baseline::provisional(r, &roots));
    let unjudged = if record.is_some() {
        BaselineSource::Recorded
    } else {
        BaselineSource::None
    };
    let pre = compose::precheck(&o, candidate.as_ref().map(|(f, b)| (f, b.as_slice())))?;
    let pre_findings = pre.findings.clone();
    let pre = pre.decide(&caller, &provisional);
    // A report that did not render: the pre-check's verdicts and items.
    let unrendered = |error: String, pre: compose::Prechecked| ConfigReport {
        ok: false,
        error: Some(error),
        services: Vec::new(),
        items: items(&[&pre_findings], &provisional),
        host_paths: pre.reports,
        refusals: pre.refusals,
        baseline: unjudged,
        depends_on: BTreeMap::new(),
        redactions: 0,
        standards: None,
    };
    if pre.refused() {
        let error = pre.yaml_error.clone().unwrap_or_else(|| {
            "the project's compose files read a path the compose check refuses for this caller; compose was not run".into()
        });
        return Ok(unrendered(error, pre));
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
            Some(CandidateDir::create(&compose::runtime_dir(rt)?, contents)?)
        }
        None => None,
    };
    let files = match &copies {
        Some(cd) => Files::Copy(cd),
        None => Files::Real,
    };
    // Every profile the files declare (R8): a profiled service is judged
    // and reported as the run that enables it would be.
    let profiles = match compose::profiles(rt, &o, &files)? {
        Ok(all) => all,
        Err(stderr) => return Ok(unrendered(stderr, pre)),
    };
    let rendered = match compose::render(rt, &o, &files, &profiles)? {
        Ok(r) => r,
        Err(stderr) => return Ok(unrendered(stderr, pre)),
    };
    let standards = compose::standards::sources(
        rt,
        &o,
        candidate.as_ref().map(|(f, b)| (f, b.as_slice())),
        &rendered,
    )?;
    // A report runs nothing and pulls nothing: each image a run would pin is
    // judged as pinned from its name (`compose::image`).
    let facts = compose::extract::rendered(&rendered, o.project.name.as_str())
        .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?
        .facts;
    let pins = compose::predicted_pins(&compose::pin_candidates(&caller, &facts));
    let (services, findings) = compose::full_check(rt, &o, &rendered, &pre.read_files, &pins)?;
    let render = render_items(&[&pre_findings, &findings], &rendered, &o, &roots)?;
    // The render enables every profile: its services are the project's.
    let defined: BTreeSet<String> = render.services.keys().cloned().collect();
    let bctx = BaselineCtx {
        rt,
        o: &o,
        key: &key,
        defined: Some(&defined),
    };
    let source = if record.is_some() {
        BaselineSource::Recorded
    } else {
        BaselineSource::Seeded
    };
    let (baseline, unverified) = match &caller {
        Caller::Tenant(t) => {
            let (mut baseline, pinned) = tenant_baseline(&bctx, t, record, &render, None)?;
            // A report pulls nothing: an elevated service whose image a run
            // would pull and pin is judged as pinned from its name.
            let unverified = unverified_images(rt, &facts, &pinned, None)?;
            strip_unverified(&mut baseline, &unverified);
            (baseline, unverified)
        }
        // The admin's report is judged with nothing: only its statuses read
        // the baseline, which holds what was established whatever the
        // definition is now.
        Caller::Admin => {
            let old = match record {
                Some(r) => r,
                None => seeded_record(&bctx, &render)?,
            };
            (admin_baseline(&old, &render), BTreeMap::new())
        }
    };
    let mut decision = compose::decide_for(&caller, &baseline, &findings);
    mark_unverified(&mut decision, &unverified);
    let mut all = pre.reports;
    all.extend(decision.reports);
    let mut seen = BTreeSet::new();
    all.retain(|r| seen.insert((r.service.clone(), r.kind, r.path.clone())));
    let mut refusals = pre.refusals;
    refusals.extend(decision.refusals);
    let mut seen = BTreeSet::new();
    refusals.retain(|r| seen.insert((r.service.clone(), r.kind, r.path.clone())));
    Ok(ConfigReport {
        ok: true,
        error: None,
        services,
        host_paths: all,
        items: items(&[&pre_findings, &findings], &baseline),
        refusals,
        baseline: source,
        depends_on: compose::dependency_edges(&rendered)?,
        redactions: 0,
        standards: Some(standards),
    })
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

fn run(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: &RunParams,
    set: &Arc<SecretSet>,
) -> Result<ExitResult, HelperError> {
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
    let scope = rt.locker.scope(ctx, &keys)?;

    let judge = match p.verb {
        // `restart <service>` runs with `--no-deps` (below): it starts the
        // named services only.
        ComposeVerb::Restart => Judge::Pin(Starts::Named),
        // `up`, `rebuild` and `start <service>` also start what the named
        // services depend on.
        v if v.starts_containers() => Judge::Pin(Starts::Closure),
        _ => Judge::None,
    };
    let caller = Caller::of(&p.role);
    let lock = exclusive(&scope, &o)?;
    let prepared = prepare(
        rt,
        &caller,
        &o,
        p.services.as_deref(),
        judge,
        Records::of_verb(p.verb),
        &lock,
    )?;
    let profiles = prepared.profiles;
    let files = Files::with_pins(prepared.pins.as_ref());
    // A tenant's `start`/`restart` compares the containers of the services
    // it starts: a stale one can hold an item the tenant may not bring back.
    // An admin's runs what exists.
    if matches!(p.verb, ComposeVerb::Start | ComposeVerb::Restart)
        && caller.kind() == CallerKind::Tenant
    {
        refuse_stale(rt, &o, &files, &profiles, prepared.started.as_ref())?;
    }

    let program = docker::docker(&rt.programs)?;
    let c = compose::compose_cmd(program, &o, &files, true)?;
    let mut c = compose::with_profiles(c, &profiles)?.lits(p.verb.words());
    if let Some(s) = &p.services {
        // `restart <service>` also restarts the services it depends on;
        // naming services means only those.
        if p.verb == ComposeVerb::Restart {
            c = c.lit("--no-deps");
        }
        c = c.end_of_options().args(s.iter()).map_err(argv_err)?;
    }
    let status = c.stream(
        ctx,
        &scrubbed(compose::stream_options(compose::verb_timeout(p.verb)), set),
    )?;
    Ok(ExitResult {
        exit_code: status.exit_code(),
        redactions: set.redactions(),
    })
}

/// A tenant's `start` and `restart` start containers that already exist, as
/// they were created: the check judged the current file, so a container
/// compose created from another config (an older file, or one judged by an
/// older helper) is refused (`stale_container`, [`compose::stale_containers`])
/// and the tenant runs `up`, which recreates it from the judged config. An
/// admin's `start` and `restart` run what exists.
///
/// The config is the current files rendered both with the run's pins
/// (`files`, what a tenant's `up` creates containers from) and without them
/// (what an admin's `up`, which pins nothing, creates them from): a
/// container of either was created from the files judged.
fn refuse_stale(
    rt: &Runtime,
    o: &compose::Opened<'_>,
    files: &Files<'_>,
    profiles: &[ProfileName],
    services: Option<&BTreeSet<String>>,
) -> Result<(), HelperError> {
    let hashes_of = |files: &Files<'_>| {
        compose::config_hashes(rt, o, files, profiles)?.map_err(|stderr| {
            validation_failed("docker compose config refused the project", &stderr)
        })
    };
    let pinned = hashes_of(files)?;
    let unpinned = match files {
        Files::Pinned(_) => Some(hashes_of(&Files::Real)?),
        Files::Real | Files::Copy(_) => None,
    };
    let hashes: Vec<&BTreeMap<String, String>> =
        std::iter::once(&pinned).chain(unpinned.as_ref()).collect();
    let containers = docker::container_hashes(
        &rt.programs,
        &docker::args::LabelFilter::Project(o.project.name.clone()),
    )?;
    let v: Vec<crate::proto::docker_ops::BindViolation> =
        compose::stale_containers(&hashes, &containers, services)
            .into_iter()
            .map(|r| crate::proto::docker_ops::BindViolation {
                service: r.service,
                kind: r.kind,
                path: r.path,
                rule: r.rule,
                item: None,
                written: r.written,
                detail: r.detail,
            })
            .collect();
    if v.is_empty() {
        Ok(())
    } else {
        Err(bind::denied(v))
    }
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
    set: &Arc<SecretSet>,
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
    let scope = rt.locker.scope(ctx, &keys)?;

    // A build starts no container: the images the helper pins are judged as
    // the run that starts them will pin them, and nothing is pulled.
    let lock = exclusive(&scope, &o)?;
    let profiles = prepare(
        rt,
        &Caller::of(&p.role),
        &o,
        p.services.as_deref(),
        Judge::Predict,
        Records::BUILD,
        &lock,
    )?
    .profiles;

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
    let status = c.stream(
        ctx,
        &scrubbed(compose::stream_options(compose::BUILD_TIMEOUT), set),
    )?;
    Ok(ExitResult {
        exit_code: status.exit_code(),
        redactions: set.redactions(),
    })
}

/// `docker compose … [--profile <p>…] run --rm --no-deps -T --pull never
/// --name <ours> [-u <user>] [-w <workdir>] -- <service> <argv…>` (§10.5).
/// `-v`, `-p`/`-P`/`--service-ports`, `--cap-add`, `--entrypoint`,
/// `--build`, `-l`, `-e`, `--env-file`, `-d`, `-t`/`--tty` and
/// `--privileged` have no code path: the container is the service as its
/// definition renders it, and nothing else. `--name` is the helper's own
/// [`OneshotName`], never a request's.
pub fn oneshot_cmd<'a>(
    c: crate::exec::Cmd<'a>,
    p: &'a OneshotParams,
    name: &'a OneshotName,
) -> Result<crate::exec::Cmd<'a>, HelperError> {
    if p.argv.is_empty() || p.argv.len() > EXEC_ARGV_MAX {
        return Err(HelperError::schema(
            "argv",
            format!("argv must have 1 to {EXEC_ARGV_MAX} elements"),
        ));
    }
    let mut c = c
        .lits(&["run", "--rm", "--no-deps", "-T", "--pull", "never"])
        .opt("--name", name)
        .map_err(argv_err)?;
    if let Some(u) = &p.user {
        c = c.opt("-u", u).map_err(argv_err)?;
    }
    if let Some(w) = &p.workdir {
        c = c.opt("-w", w).map_err(argv_err)?;
    }
    c.end_of_options()
        .arg(&p.service)
        .and_then(|c| c.args(p.argv.iter()))
        .map_err(argv_err)
}

/// `compose.oneshot`: one argv in a new container of one service, under the
/// project's EX lock. Before anything runs, the service is resolved against
/// the project's own services (a profiled one included, its profiles
/// enabled) and the config this run renders passes the bind and capability
/// checks `up` makes (`bind_denied` otherwise); for a tenant whose allowance
/// lacks `exec_privileged` the rendered service is judged as `docker.exec`
/// judges a container ([`refuse_privileged_service`]); an admin is not judged. The output is scrubbed of the project's `secrets/` values and
/// of the service's rendered values of the env vars those files assign.
/// A run killed at its timeout or output cap is a result, and its one-off
/// container is removed by the name the helper gave it.
fn oneshot(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    caller: &Caller,
    p: &OneshotParams,
) -> Result<OneshotResult, HelperError> {
    if p.argv.is_empty() || p.argv.len() > EXEC_ARGV_MAX {
        return Err(HelperError::schema(
            "argv",
            format!("argv must have 1 to {EXEC_ARGV_MAX} elements"),
        ));
    }
    let o = compose::open(rt, &p.project)?;
    let keys = KeySet::project(&o.project.dir_name, LockMode::Ex);
    let scope = rt.locker.scope(ctx, &keys)?;

    // `run --pull never` runs the image the check judged: the helper's own
    // pull, pinned by digest in the override, has already fetched it.
    let lock = exclusive(&scope, &o)?;
    let prepared = prepare(
        rt,
        caller,
        &o,
        Some(std::slice::from_ref(&p.service)),
        Judge::Pin(Starts::Named),
        Records::ONESHOT,
        &lock,
    )?;
    let profiles = prepared.profiles;
    let rendered = prepared
        .rendered
        .ok_or_else(|| HelperError::internal("a creating run judged no rendered config"))?;
    let files = Files::with_pins(prepared.pins.as_ref());
    let r = compose::extract::rendered(&rendered, o.project.name.as_str())
        .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?;
    let facts = r.facts.get(p.service.as_str()).ok_or_else(|| {
        HelperError::new(
            ErrorKind::NotFound,
            format!(
                "project {} has no service {:?}",
                o.project.name,
                p.service.as_str()
            ),
        )
        .with("target", p.service.as_str())
    })?;
    if caller.refuses_privileged_exec() {
        refuse_privileged_service(&p.service, facts, &r.host_paths)?;
    }
    // Known secret values never leave the helper in the output. Built before
    // the child starts: if the set cannot be established nothing runs.
    let secrets = oneshot_secrets(rt, caller, &o, &p.service, facts, &r.host_paths)?;

    let name = OneshotName::generate(&p.project, &p.service)?;
    let program = docker::docker(&rt.programs)?;
    let c = compose::compose_cmd_quiet(program, &o, &files)?;
    let c = oneshot_cmd(compose::with_profiles(c, &profiles)?, p, &name)?;
    let opts = crate::exec::RunOptions {
        timeout: Some(p.timeout()),
        output_max: Some(p.output_max()),
        scrub: (!secrets.is_empty()).then(|| secrets.clone()),
        ..crate::exec::RunOptions::default()
    };
    let run = c.stream(ctx, &opts);
    // A run that did not end on its own leaves its container to us: compose
    // removes it (`--rm`) only when it sees the command exit.
    let killed = run.is_err();
    let container_left = killed && !remove_oneshot(rt, &name);
    let r = super::docker::exec_result(run, secrets.redactions())?;
    Ok(OneshotResult {
        exit_code: r.exit_code,
        timed_out: r.timed_out,
        truncated: r.truncated,
        redactions: r.redactions,
        container_left,
    })
}

/// The privileged-exec refusal (§10.6) for a container that does not yet
/// exist, applied to a tenant whose allowance lacks `exec_privileged`: the service's rendered definition is judged by the predicate
/// `docker::parse::container_inspect_with` judges a container by
/// ([`PrivilegeFacts`], [`judge_mounts`]), over the facts the container
/// would have ([`service_privilege`]). Refused when it is privileged, shares
/// the host's pid or network namespace, adds a privileged capability, maps a
/// host device, mounts a path that reaches a docker socket, or binds a
/// privileged host directory writable; and, as `unjudgeable_mount`, when a
/// mount's reach to the socket cannot be judged.
fn refuse_privileged_service(
    service: &crate::proto::types::ServiceName,
    facts: &compose::extract::ServiceFacts,
    host_paths: &[compose::extract::HostPath],
) -> Result<(), HelperError> {
    let (privilege, mounts) = service_privilege(service, facts, host_paths, &|p| {
        docker::exposes_docker_socket(p, &compose::hostfs::RealHostFs)
    });
    if privilege.is_privileged(&mounts) {
        return Err(super::denied(
            "exec_into_privileged",
            service.as_str(),
            format!(
                "service {} is privileged and this caller's allowance lacks exec_privileged",
                service.as_str()
            ),
        ));
    }
    if !mounts.unjudged.is_empty() {
        let unjudged = mounts.unjudged;
        return Err(super::denied(
            "exec_into_privileged",
            service.as_str(),
            format!(
                "service {} has mounts whose reach to the docker socket cannot be judged ({}), \
                 and this caller's allowance lacks exec_privileged",
                service.as_str(),
                unjudged.join(", ")
            ),
        )
        .with("reason", "unjudgeable_mount")
        .with("mounts", unjudged));
    }
    Ok(())
}

/// The privileged-judgement facts of `service`'s container-to-be, from its
/// rendered definition: what `docker inspect` would report of it.
///
/// - Its mounts are every host source the service mounts: its volume binds,
///   the device-binding volumes it uses, and the top-level `secrets:` and
///   `configs:` file sources it references (compose bind-mounts those,
///   read-only). A device-binding volume (`VolumeDriverOpts`,
///   `VolumeExisting`) is judged as a bind here although docker reports it
///   as a `volume` mount, which the host-directory rule skips: a one-shot
///   is judged more strictly than `docker.exec` there, deliberately.
/// - It maps a host device when a `devices:` entry is a host path
///   (`HostPathKind::Device`) or a `device_cgroup_rules` entry is set. A
///   `devices:` entry naming a CDI device is a device request
///   (a tenant allowance's `devices`), not a mapping, and does not count.
/// - A `post_start`/`pre_stop` hook with `privileged: true` counts as
///   `privileged`; an attachment to the `host` network as host networking;
///   a named volume whose driver or `driver_opts` are not judged is an
///   unjudged mount (`volume:<name>`).
fn service_privilege(
    service: &crate::proto::types::ServiceName,
    facts: &compose::extract::ServiceFacts,
    host_paths: &[compose::extract::HostPath],
    exposes: &dyn Fn(&str) -> SocketReach,
) -> (PrivilegeFacts, MountJudgement) {
    use crate::proto::docker_ops::HostPathKind;
    let own = host_paths
        .iter()
        .filter(|h| h.service.as_deref() == Some(service.as_str()));
    let mounts = judge_mounts(
        own.clone()
            .filter(|h| {
                matches!(
                    h.kind,
                    HostPathKind::VolumeBind
                        | HostPathKind::VolumeDriverOpts
                        | HostPathKind::VolumeExisting
                        | HostPathKind::SecretFile
                        | HostPathKind::ConfigFile
                )
            })
            .map(|h| MountFact {
                source: &h.path,
                writable_bind: !h.read_only,
            }),
        exposes,
    );
    let host_mode = |key: &str| {
        facts
            .host_modes
            .iter()
            .any(|(k, v)| *k == key && v == "host")
    };
    // A volume whose driver or options are not judged mounts whatever they
    // name: its reach cannot be judged.
    let mut mounts = mounts;
    mounts
        .unjudged
        .extend(facts.unjudged_volumes.iter().map(|v| format!("volume:{v}")));
    let privilege = PrivilegeFacts {
        // A privileged lifecycle hook runs in the container with every
        // capability, as a privileged service does.
        privileged: facts.privileged || !facts.privileged_hooks.is_empty(),
        host_pid: host_mode("pid"),
        host_network: host_mode("network_mode"),
        privileged_cap: facts.cap_add.iter().any(|c| is_privileged_cap(c)),
        devices: own.clone().any(|h| h.kind == HostPathKind::Device)
            || !facts.device_cgroup_rules.is_empty(),
    };
    (privilege, mounts)
}

/// The values `compose.oneshot` scrubs from its output (§10.5): the
/// project's set ([`project_secrets`]), what the service's render (which
/// passed the bind check for this run) delivers from another directory's
/// `secrets/` ([`Secrets::rendered`]: its mounts, env files and the
/// project's `secrets:`/`configs:` files), and the service's rendered values
/// of the env vars those files assign (the values the container gets).
///
/// # Errors
///
/// As [`project_secrets`]; a delivered entry that cannot be read; as
/// [`super::scrub::Secrets::set`].
fn oneshot_secrets(
    rt: &Runtime,
    caller: &Caller,
    o: &compose::Opened<'_>,
    service: &crate::proto::types::ServiceName,
    facts: &compose::extract::ServiceFacts,
    host_paths: &[compose::extract::HostPath],
) -> Result<std::sync::Arc<crate::exec::scrub::SecretSet>, HelperError> {
    let mut secrets = project_secrets(rt, caller, &o.project.name)?;
    let paths: Vec<_> = host_paths
        .iter()
        .filter(|h| h.service.as_deref().is_none_or(|s| s == service.as_str()))
        .filter_map(|h| {
            let base = h
                .base
                .as_deref()
                .and_then(|b| crate::path::NormPath::parse(b).ok())
                .unwrap_or_else(|| o.project.abs_dir.clone());
            compose::bind::lexical(&h.path, &base).map(|p| (p, h.kind))
        })
        .collect();
    secrets.merge_lenient(Secrets::rendered(rt, &paths));
    let mut secrets = secrets.strict()?;
    let names = secrets.names.clone().unwrap_or_default();
    secrets.extend(
        facts
            .environment
            .iter()
            .filter(|(k, _)| names.contains(k.as_str()))
            .filter_map(|(_, v)| v.clone().map(String::into_bytes)),
    );
    secrets.set()
}

/// `docker rm -f -- <name>`: whether the one-off container is gone (removed
/// now, or already). Any other failure leaves it, and the result says so.
fn remove_oneshot(rt: &Runtime, name: &OneshotName) -> bool {
    let Ok(program) = docker::docker(&rt.programs) else {
        return false;
    };
    let Ok(c) = docker::cmd(program)
        .lits(&["rm", "-f"])
        .end_of_options()
        .arg(name)
    else {
        return false;
    };
    match docker::capture(&c) {
        Ok(out) => out.status().success() || docker::says_not_found(&out),
        Err(_) => false,
    }
}

/// What `compose.run`, `compose.build` and `compose.oneshot` do under the
/// project lock before their child runs: the pre-check, the services
/// resolved against the project (the profiles they enable), and, unless
/// `judge` is [`Judge::None`], the bind and content check — for a run that
/// creates or starts containers ([`Judge::Pin`]) over the config rendered
/// with the image pins the helper pulled for the services the verb starts.
///
/// The project's baseline ([`crate::baseline`]) is kept here, under the EX
/// lock `lock` proves:
///
/// - a tenant's record is read first; the pre-check is decided with what it
///   admits before the render is judged ([`Baseline::provisional`]);
/// - after the full check, when the verb `records` what it deploys
///   ([`Records`]: `up`, `rebuild` and `compose.build`), an admin's record
///   gets the render's items for the services the run deploys
///   ([`deployed_services`]; every service when it names none), once the
///   judge has admitted the run and before the verb runs (R11), so a verb
///   that then fails still leaves the admin's intent recorded;
/// - a tenant's record (seeded from the containers when there is none) is
///   intersected with the render and written back when it changed, then the
///   run is decided with it ([`tenant_baseline`]). A run that starts
///   containers also pulls the image of each service it starts that an
///   elevated baseline item is kept for on its definition pin alone, and
///   pins the run to the digest the registry served (within the same
///   `pull_budget_secs`; a failed pull refuses the run, reason
///   `image_pull_failed`); then it checks each such image
///   ([`unverified_images`]): one that does not render its pin or did not
///   come from a registry loses those items, and the run is refused
///   (`capability:image_unverified`).
#[allow(clippy::too_many_arguments)]
fn prepare(
    rt: &Runtime,
    caller: &Caller,
    o: &compose::Opened<'_>,
    services: Option<&[crate::proto::types::ServiceName]>,
    judge: Judge,
    records: Records,
    lock: &ExclusiveProjectLock<'_>,
) -> Result<Prepared, HelperError> {
    let creates = judge != Judge::None;
    let roots = host_roots(rt);
    let key = BaselineKey::of(&o.project);
    let record = match caller {
        Caller::Tenant(_) => rt
            .baseline
            .read(lock.shared(), &key)?
            .for_tenant(&o.project.name)?,
        Caller::Admin => None,
    };
    let provisional = record
        .as_ref()
        .map_or_else(Baseline::empty, |r| Baseline::provisional(r, &roots));
    let pre = compose::precheck(o, None)?;
    let pre_findings = pre.findings.clone();
    let read_files = pre.decide(caller, &provisional).into_result()?;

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
            // A verb that creates and starts nothing does not need the full render: a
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
    if judge == Judge::None {
        return Ok(Prepared {
            profiles,
            rendered: None,
            pins: None,
            started: None,
        });
    }
    // The services the project defines under every profile, when the
    // lookup rendered them: what a baseline entry of a service this run
    // does not render is kept for.
    let defined: Option<BTreeSet<String>> =
        graph.as_ref().map(|g| g.services.keys().cloned().collect());
    // The bind check judges the config as this run renders it: with the
    // run's profiles, so a profiled service's binds are checked. The
    // lookup's render already is that config when the run enables every
    // profile.
    let rendered = match graph {
        Some(g) if g.profiles == profiles => g.rendered,
        _ => compose::render(rt, o, &Files::Real, &profiles)?.map_err(|e| refused(&e))?,
    };
    let facts = compose::extract::rendered(&rendered, o.project.name.as_str())
        .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?
        .facts;
    let candidates = compose::pin_candidates(caller, &facts);
    let started = match (judge, services) {
        (Judge::Pin(Starts::Named), Some(s)) => {
            Some(s.iter().map(|n| n.as_str().to_string()).collect())
        }
        (Judge::Pin(Starts::Closure), Some(s)) => Some(compose::dependency_closure(&rendered, s)?),
        _ => None,
    };
    // A run that starts containers pulls each image that qualifies a service
    // it starts and pins the run to the digest the registry served
    // (`compose::image`): the config judged is the one rendered with the pin
    // override, and the verb runs with the same files. A candidate of a
    // service the run does not start is judged with its predicted pin, as a
    // report judges it: it is pulled when a run starts it.
    let (pulled, predicted) = match judge {
        Judge::Pin(_) => pinned_now(candidates, started.as_ref()),
        _ => (BTreeMap::new(), candidates),
    };
    // Both pull passes (these pins, then the images of a tenant's elevated
    // baseline services) share the one run budget.
    let budget = rt.policy.compose().pull_budget();
    let deadline = std::time::Instant::now() + budget;
    let mut pulled_pins = if pulled.is_empty() {
        compose::image::Pins::new()
    } else {
        compose::pull_pins_by(rt, &pulled, budget, deadline)?
    };
    let mut dir = compose::pin_dir(rt, &pulled_pins)?;
    let mut rendered = if dir.is_none() {
        rendered
    } else {
        compose::render(rt, o, &Files::with_pins(dir.as_ref()), &profiles)?
            .map_err(|e| refused(&e))?
    };
    let judged_pins = |pulled: &compose::image::Pins| {
        let mut pins = pulled.clone();
        pins.extend(compose::predicted_pins(&predicted));
        pins
    };
    let (_, mut findings) =
        compose::full_check(rt, o, &rendered, &read_files, &judged_pins(&pulled_pins))?;
    let render = render_items(&[&pre_findings, &findings], &rendered, o, &roots)?;
    let (baseline, unverified) = match caller {
        Caller::Admin => (Baseline::empty(), BTreeMap::new()),
        Caller::Tenant(t) => {
            let ctx = BaselineCtx {
                rt,
                o,
                key: &key,
                defined: defined.as_ref(),
            };
            let write = Write {
                lock,
                seed: records == Records::Deployed,
            };
            let (mut baseline, pinned) = tenant_baseline(&ctx, t, record, &render, Some(write))?;
            // A build starts nothing: the run that starts the service checks
            // its image.
            let unverified = if matches!(judge, Judge::Pin(_)) {
                let facts = rendered_facts(&rendered, o)?;
                // R2 (T2): each service the run starts that keeps an elevated
                // item on its definition pin alone runs the image the
                // registry serves now, pinned by digest, as an allowance's
                // image is: a local image of that name (built by the tenant,
                // or tagged over the registry's) is never what runs. The
                // config is rendered and judged again with the new pins, and
                // the verb runs with them.
                let elevated = elevated_pin_candidates(&facts, &pinned, &pulled_pins);
                let (now, _) = pinned_now(elevated, started.as_ref());
                let facts = if now.is_empty() {
                    facts
                } else {
                    pulled_pins.extend(compose::pull_pins_by(rt, &now, budget, deadline)?);
                    dir = compose::pin_dir(rt, &pulled_pins)?;
                    rendered = compose::render(rt, o, &Files::with_pins(dir.as_ref()), &profiles)?
                        .map_err(|e| refused(&e))?;
                    findings = compose::full_check(
                        rt,
                        o,
                        &rendered,
                        &read_files,
                        &judged_pins(&pulled_pins),
                    )?
                    .1;
                    rendered_facts(&rendered, o)?
                };
                // Only a service the run starts runs its image: one it does
                // not start is not inspected (LOW-1), and its items wait
                // for the run that starts it.
                let starting = started_only(&pinned, started.as_ref());
                unverified_images(rt, &facts, &starting, Some(&pulled_pins))?
            } else {
                BTreeMap::new()
            };
            strip_unverified(&mut baseline, &unverified);
            (baseline, unverified)
        }
    };
    let mut decision = compose::decide_for(caller, &baseline, &findings);
    mark_unverified(&mut decision, &unverified);
    if decision.refused() {
        return Err(bind::denied(decision.refusals));
    }
    if records == Records::Deployed && caller.kind() == CallerKind::Admin {
        let ctx = BaselineCtx {
            rt,
            o,
            key: &key,
            defined: defined.as_ref(),
        };
        let deployed = deployed_services(judge, services, started.as_ref(), &rendered)?;
        record_admin_run(&ctx, &render, deployed.as_ref(), lock)?;
    }
    Ok(Prepared {
        profiles,
        rendered: Some(rendered),
        pins: dir,
        started,
    })
}

/// What keeping a project's baseline needs beside the record and the render.
struct BaselineCtx<'a, 'r> {
    rt: &'a Runtime,
    o: &'a compose::Opened<'r>,
    key: &'a BaselineKey,
    /// The services the project defines under every profile, when they are
    /// known already.
    defined: Option<&'a BTreeSet<String>>,
}

impl BaselineCtx<'_, '_> {
    /// The services the project defines: the render's, and when `record`
    /// has an entry for a service the render does not hold, every service
    /// under every profile ([`compose::service_graph`], unless the run
    /// already rendered it). A project that does not render with every
    /// profile defines the render's services only.
    fn defined(
        &self,
        record: Option<&Record>,
        render: &Render,
    ) -> Result<BTreeSet<String>, HelperError> {
        let mut out: BTreeSet<String> = render.services.keys().cloned().collect();
        if !record.is_some_and(|r| r.has_service_outside(render)) {
            return Ok(out);
        }
        match self.defined {
            Some(d) => out.extend(d.iter().cloned()),
            None => {
                if let Ok(g) = compose::service_graph(self.rt, self.o)? {
                    out.extend(g.services.into_keys());
                }
            }
        }
        Ok(out)
    }
}

/// The node's policy roots, as [`crate::baseline::item::elevated`] reads
/// them: every root, project and data roots alike. Every `fs.allow_paths`
/// entry lies beneath one (the policy refuses one that does not,
/// `AllowPathOutsideRoots`), so a bind inside `fs.allow_paths` is inside
/// them.
pub(crate) fn host_roots(rt: &Runtime) -> HostRoots {
    HostRoots::new(rt.roots.iter().map(|r| r.path.clone()))
}

/// The out-of-scope items of a judged render ([`Render`]).
fn render_items(
    findings: &[&compose::judge::Findings],
    rendered: &[u8],
    o: &compose::Opened<'_>,
    roots: &HostRoots,
) -> Result<Render, HelperError> {
    let unparsable = |e: String| HelperError::internal(e).with("reason", "unparsable_output");
    let facts = compose::extract::rendered(rendered, o.project.name.as_str())
        .map_err(|e| unparsable(e.to_string()))?
        .facts;
    Render::new(findings, rendered, &facts, roots.clone()).map_err(unparsable)
}

/// The service facts of a rendered config.
fn rendered_facts(
    rendered: &[u8],
    o: &compose::Opened<'_>,
) -> Result<BTreeMap<String, compose::extract::ServiceFacts>, HelperError> {
    Ok(
        compose::extract::rendered(rendered, o.project.name.as_str())
            .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?
            .facts,
    )
}

/// The services of `pinned` ([`Narrowed::pinned`]: those the definition pin
/// alone keeps an elevated item for) whose image the run pulls and pins
/// (R2): each with an elevated item and an image that is an
/// [`ImageRef`](crate::proto::docker_ops::ImageRef), and not pinned already
/// (`pulled`). A service without an image of that form keeps no pin: the
/// image check refuses it ([`unverified_images`]).
fn elevated_pin_candidates(
    facts: &BTreeMap<String, compose::extract::ServiceFacts>,
    pinned: &BTreeMap<String, BTreeSet<Item>>,
    pulled: &compose::image::Pins,
) -> BTreeMap<String, crate::proto::docker_ops::ImageRef> {
    pinned
        .iter()
        .filter(|(svc, items)| !items.is_empty() && !pulled.contains_key(*svc))
        .filter_map(|(svc, _)| {
            let image = facts.get(svc)?.image.as_deref()?;
            let r = crate::proto::docker_ops::ImageRef::parse(image).ok()?;
            Some((svc.clone(), r))
        })
        .collect()
}

/// The image check of a tenant's elevated baseline items (R2): each
/// service of `pinned` (the services the definition pin alone keeps an
/// elevated item for, [`Narrowed::pinned`]; for a run, only those it starts,
/// [`started_only`]) must run an image that came from
/// a registry. A service the run pulled and pinned (`pulled`,
/// [`elevated_pin_candidates`]) must render its pin; then its rendered
/// image is inspected on the node: an
/// image docker does not have, or whose `RepoDigests` are empty (built or
/// tagged on the node), does not qualify. A service that builds its image,
/// or runs one another service of the project builds, never keeps the pin
/// ([`narrow`]). With `pulled` `None` (a report, which pulls nothing), a
/// service whose image a run would pull and pin is judged as pinned and
/// nothing is inspected. The services that fail, each with its elevated
/// items and its image (as rendered).
///
/// # Errors
///
/// docker's.
fn unverified_images(
    rt: &Runtime,
    facts: &BTreeMap<String, compose::extract::ServiceFacts>,
    pinned: &BTreeMap<String, BTreeSet<Item>>,
    pulled: Option<&compose::image::Pins>,
) -> Result<BTreeMap<String, (String, BTreeSet<Item>)>, HelperError> {
    let mut out = BTreeMap::new();
    for (svc, items) in pinned {
        if items.is_empty() {
            continue;
        }
        let image = facts.get(svc).and_then(|f| f.image.clone());
        let shows_pin = pulled.is_none_or(|p| {
            p.get(svc)
                .is_none_or(|p| image.as_deref() == Some(p.image.as_str()))
        });
        let ok = match image
            .as_deref()
            .and_then(|i| crate::proto::docker_ops::ImageRef::parse(i).ok())
        {
            Some(_) if pulled.is_none() => true,
            Some(r) if shows_pin => {
                docker::image_inspect(&rt.programs, &r)?.is_some_and(|i| !i.repo_digests.is_empty())
            }
            _ => false,
        };
        if !ok {
            out.insert(svc.clone(), (image.unwrap_or_default(), items.clone()));
        }
    }
    Ok(out)
}

/// The entries of `pinned` for the services a run starts (`started`;
/// `None`: every service).
fn started_only(
    pinned: &BTreeMap<String, BTreeSet<Item>>,
    started: Option<&BTreeSet<String>>,
) -> BTreeMap<String, BTreeSet<Item>> {
    pinned
        .iter()
        .filter(|(svc, _)| started.is_none_or(|s| s.contains(*svc)))
        .map(|(svc, items)| (svc.clone(), items.clone()))
        .collect()
}

/// `baseline` without the elevated items of the services whose image
/// [`unverified_images`] refused.
fn strip_unverified(
    baseline: &mut Baseline,
    unverified: &BTreeMap<String, (String, BTreeSet<Item>)>,
) {
    for (svc, (_, items)) in unverified {
        baseline.without(svc, items);
    }
}

/// Each refusal of an elevated item the image check took from the baseline
/// names why: `capability:image_unverified`, its path the image.
fn mark_unverified(
    decision: &mut compose::decide::Decision,
    unverified: &BTreeMap<String, (String, BTreeSet<Item>)>,
) {
    for v in &mut decision.refusals {
        let Some((image, items)) = v.service.as_ref().and_then(|s| unverified.get(s)) else {
            continue;
        };
        if v.item.as_ref().is_some_and(|i| items.contains(i)) {
            v.rule = crate::proto::docker_ops::FixedBindRule::CapImageUnverified
                .id()
                .to_string();
            v.path = format!("image:{image}");
        }
    }
}

/// A tenant's baseline for a judged render: its record (with none, one
/// seeded from the project's containers, [`seed_record`]) intersected with
/// the render ([`narrow`]); an elevated item survives only while its
/// definition pin holds or `t`'s allowance names it. With `write`, a record
/// that existed is written back when the intersection changed it (origin
/// `tenant_narrow`), and a seeded one is written (origin `seed`) when the
/// run records what it deploys ([`Write::seed`]); without (`compose.config`),
/// nothing is written. The elevated items the pin alone keeps ride along
/// ([`Narrowed::pinned`]).
fn tenant_baseline(
    ctx: &BaselineCtx<'_, '_>,
    t: &crate::proto::role::TenantRole,
    record: Option<Record>,
    render: &Render,
    write: Option<Write<'_, '_>>,
) -> Result<(Baseline, BTreeMap<String, BTreeSet<Item>>), HelperError> {
    let (n, seeded) = narrowed(ctx, record, render, &|svc, item| {
        compose::decide::allowance_names(t, svc, item)
    })?;
    if let Some(Write { lock, seed }) = write
        && (if seeded { seed } else { n.changed })
    {
        let mut r = n.record;
        if !seeded {
            r.origin = BaselineOrigin::TenantNarrow;
        }
        r.updated = crate::lock::now_rfc3339();
        ctx.rt.baseline.write(lock, ctx.key, &r)?;
    }
    Ok((n.baseline, n.pinned))
}

/// How a tenant's run writes its baseline back ([`tenant_baseline`]).
#[derive(Clone, Copy)]
struct Write<'l, 'a> {
    lock: &'l ExclusiveProjectLock<'a>,
    /// Write a record seeded from the containers: only a run that records
    /// what it deploys ([`Records::Deployed`]). A one-shot, `start` and
    /// `restart` record nothing (`docs/decisions/two-caller-roles.md`), so
    /// with no record they judge with the seed and leave none.
    seed: bool,
}

/// `record` (with none, one seeded from the project's containers,
/// [`seed_record`]) intersected with `render` ([`narrow`]); `names` says
/// which elevated items outlive a failed definition pin. Whether it was
/// seeded rides along.
fn narrowed(
    ctx: &BaselineCtx<'_, '_>,
    record: Option<Record>,
    render: &Render,
    names: &dyn Fn(Option<&str>, &Item) -> bool,
) -> Result<(Narrowed, bool), HelperError> {
    let (old, seeded) = match record {
        Some(r) => (r, false),
        None => (seeded_record(ctx, render)?, true),
    };
    let defined = ctx.defined(Some(&old), render)?;
    Ok((narrow(&old, render, &defined, names), seeded))
}

/// The record seeding the project from its running containers would write
/// ([`seed_record`]: no elevated item).
fn seeded_record(ctx: &BaselineCtx<'_, '_>, render: &Render) -> Result<Record, HelperError> {
    let project = &ctx.o.project.name;
    let items = seed::from_docker(&ctx.rt.programs, project, &RealHostFs)?;
    Ok(seed_record(
        project.as_str(),
        items,
        Some(render),
        &render.roots,
    ))
}

/// An admin run's record: the render's items replace the record's for the
/// services it deploys (`deployed`; `None`, every service) ([`admin_record`]).
/// A record this helper cannot read is overwritten.
fn record_admin_run(
    ctx: &BaselineCtx<'_, '_>,
    render: &Render,
    deployed: Option<&BTreeSet<String>>,
    lock: &ExclusiveProjectLock<'_>,
) -> Result<(), HelperError> {
    let old = ctx.rt.baseline.read(lock.shared(), ctx.key)?.for_admin();
    let defined = ctx.defined(old.as_ref(), render)?;
    let r = admin_record(
        ctx.o.project.name.as_str(),
        render,
        old.as_ref(),
        &defined,
        deployed,
    );
    ctx.rt.baseline.write(lock, ctx.key, &r)
}

/// The services a run deploys, when it names some: the named services for
/// a run that starts only those ([`Starts::Named`], `started`), else the
/// named services and every service they depend on
/// ([`compose::dependency_closure`]: `up`, `rebuild`, `compose.build`, which
/// builds with `--with-dependencies`). `None` for a run that names none: it
/// deploys every service.
fn deployed_services(
    judge: Judge,
    services: Option<&[crate::proto::types::ServiceName]>,
    started: Option<&BTreeSet<String>>,
    rendered: &[u8],
) -> Result<Option<BTreeSet<String>>, HelperError> {
    let Some(named) = services else {
        return Ok(None);
    };
    match (judge, started) {
        (Judge::Pin(_), Some(s)) => Ok(Some(s.clone())),
        _ => compose::dependency_closure(rendered, named).map(Some),
    }
}

/// What an admin's run records in the project's baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Records {
    /// Nothing.
    Nothing,
    /// The render's items of the services the run deploys
    /// ([`deployed_services`]).
    Deployed,
}

impl Records {
    /// `compose.build` records what it builds: the render the run that
    /// starts it deploys.
    const BUILD: Self = Records::Deployed;
    /// `compose.oneshot` records nothing. Its container is removed when the
    /// command ends, so it deploys nothing that lasts, and the owner is
    /// asked about the one-shot service's items only: recording the render
    /// would establish every other service's items, and re-pin their
    /// definitions, unasked. The server records the items the owner
    /// approved for the one-shot (`compose.baseline_add`), and nothing else.
    const ONESHOT: Self = Records::Nothing;

    /// `compose.run`'s: `start` and `restart` run the containers that exist
    /// and deploy no new content, so they record nothing; every other verb
    /// that judges a render records what it deploys.
    fn of_verb(v: ComposeVerb) -> Self {
        match v {
            ComposeVerb::Start | ComposeVerb::Restart => Records::Nothing,
            _ => Records::Deployed,
        }
    }
}

/// `candidates` split into those of the services a run starts (`started`;
/// `None`: every service), which it pulls and pins, and the rest, judged
/// with their predicted pins.
fn pinned_now(
    candidates: BTreeMap<String, crate::proto::docker_ops::ImageRef>,
    started: Option<&BTreeSet<String>>,
) -> (
    BTreeMap<String, crate::proto::docker_ops::ImageRef>,
    BTreeMap<String, crate::proto::docker_ops::ImageRef>,
) {
    candidates
        .into_iter()
        .partition(|(svc, _)| started.is_none_or(|s| s.contains(svc)))
}

/// What [`prepare`] judges, and how it treats the images the helper pins
/// (`compose::image`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judge {
    /// A verb that creates and starts nothing: the pre-check only.
    None,
    /// A verb that starts no container but is judged (`compose.build`): the
    /// full check, each image the run would pin judged as pinned from its
    /// name, nothing pulled.
    Predict,
    /// A verb that creates or starts containers: the full check over the
    /// config rendered with the pins the helper pulled for the services it
    /// starts.
    Pin(Starts),
}

/// Which services a [`Judge::Pin`] run starts, when it names services (a
/// run naming none starts every service).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Starts {
    /// The named services only (`restart` and `compose.oneshot`, which run
    /// with `--no-deps`).
    Named,
    /// The named services and every service they depend on
    /// ([`compose::dependency_closure`]): `up`, `rebuild` and `start`.
    Closure,
}

/// What [`prepare`] hands the verb.
struct Prepared {
    /// The profiles to enable.
    profiles: Vec<ProfileName>,
    /// The rendered config the full check judged, when it ran.
    rendered: Option<Vec<u8>>,
    /// The pin override the verb must run with ([`Files::with_pins`]); held
    /// until the verb ends.
    pins: Option<CandidateDir>,
    /// The services a [`Judge::Pin`] run starts; `None`: every service (or
    /// no run that starts any).
    started: Option<BTreeSet<String>>,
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

/// `compose.ps` takes no lock: a tenant's pre-check is decided with the
/// baseline record as last written whole ([`BaselineStore::read_snapshot`]),
/// which it never writes back.
///
/// [`BaselineStore::read_snapshot`]: crate::baseline::store::BaselineStore::read_snapshot
fn ps(rt: &Runtime, p: &PsParams) -> Result<Vec<ComposePsRow>, HelperError> {
    let o = compose::open(rt, &p.project)?;
    let caller = Caller::of(&p.role);
    let baseline = match caller.kind() {
        CallerKind::Tenant => rt
            .baseline
            .read_snapshot(&BaselineKey::of(&o.project))?
            .for_tenant(&o.project.name)?
            .as_ref()
            .map_or_else(Baseline::empty, |r| {
                Baseline::provisional(r, &host_roots(rt))
            }),
        CallerKind::Admin => Baseline::empty(),
    };
    compose::precheck(&o, None)?
        .decide(&caller, &baseline)
        .into_result()?;
    let program = docker::docker(&rt.programs)?;
    let c = compose::compose_cmd(program, &o, &Files::Real, false)?
        .lits(&["ps", "-a", "--format", "json"]);
    let out = compose::capture_ok(&c)?;
    parse::compose_ps(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// `compose.drift`: each container of the project against the config the
/// current files render, as `start` compares them (`refuse_stale`): the
/// render without pins, and the render with each service pinned to the
/// digest reference its own container was created from (what a tenant's run
/// creates containers from). Reads only; under the project's SH lock.
fn drift(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: &DriftParams,
) -> Result<DriftResult, HelperError> {
    let o = compose::open(rt, &p.project)?;
    let caller = Caller::of(&p.role);
    // A tenant's render reads only what the compose check lets it read, as
    // `compose.ps`.
    if caller.kind() == CallerKind::Tenant {
        let baseline = rt
            .baseline
            .read_snapshot(&BaselineKey::of(&o.project))?
            .for_tenant(&o.project.name)?
            .as_ref()
            .map_or_else(Baseline::empty, |r| {
                Baseline::provisional(r, &host_roots(rt))
            });
        compose::precheck(&o, None)?
            .decide(&caller, &baseline)
            .into_result()?;
    }
    let keys = KeySet::project(&o.project.dir_name, LockMode::Sh);
    let _scope = rt.locker.scope(ctx, &keys)?;
    let refused =
        |stderr: String| validation_failed("docker compose config refused the project", &stderr);
    // Every profile: a profiled service's container is the project's.
    let profiles = compose::profiles(rt, &o, &Files::Real)?.map_err(refused)?;
    let unpinned = compose::config_hashes(rt, &o, &Files::Real, &profiles)?.map_err(refused)?;
    let containers: Vec<docker::parse::ContainerHash> = docker::container_hashes(
        &rt.programs,
        &docker::args::LabelFilter::Project(o.project.name.clone()),
    )?
    .into_iter()
    .filter(|c| !c.oneoff.eq_ignore_ascii_case("true"))
    .collect();
    let mut pins = compose::image::Pins::new();
    for c in &containers {
        if unpinned.contains_key(&c.service) && compose::image::named_digest(&c.image).is_some() {
            pins.entry(c.service.clone())
                .or_insert_with(|| compose::image::Pin {
                    from: c.image.clone(),
                    image: c.image.clone(),
                });
        }
    }
    let dir = compose::pin_dir(rt, &pins)?;
    let pinned = match &dir {
        Some(d) => {
            Some(compose::config_hashes(rt, &o, &Files::Pinned(d), &profiles)?.map_err(refused)?)
        }
        None => None,
    };
    let mut created = BTreeSet::new();
    let containers = containers
        .iter()
        .map(|c| {
            created.insert(c.service.clone());
            let status = match unpinned.get(&c.service) {
                None => DriftStatus::OrphanService,
                Some(h) if *h == c.config_hash => DriftStatus::Current,
                Some(_)
                    if pinned
                        .as_ref()
                        .and_then(|m| m.get(&c.service))
                        .is_some_and(|h| *h == c.config_hash) =>
                {
                    DriftStatus::Current
                }
                Some(_) => DriftStatus::Stale,
            };
            DriftContainer {
                service: c.service.clone(),
                container: c.names.split(',').next().unwrap_or_default().to_string(),
                status,
            }
        })
        .collect();
    Ok(DriftResult {
        containers,
        not_created: unpinned
            .keys()
            .filter(|s| !created.contains(*s))
            .cloned()
            .collect(),
    })
}

/// `compose.baseline`: the project's record under its SH lock, or, with
/// none, a preview of what seeding it from the running containers would
/// record (no elevated item, so no definition digest). A record this helper cannot
/// read is `conflict` (`baseline_unreadable`) for either role.
fn baseline_view(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: &BaselineParams,
) -> Result<BaselineView, HelperError> {
    let project = compose::project::locate(&rt.roots, &rt.programs, &p.project)?;
    let keys = KeySet::project(&project.dir_name, LockMode::Sh);
    let scope = rt.locker.scope(ctx, &keys)?;
    let lock = scope
        .project_lock(&project.dir_name)
        .ok_or_else(|| HelperError::internal("the project's lock is not held"))?;
    let key = BaselineKey::of(&project);
    let roots = host_roots(rt);
    match rt.baseline.read(&lock, &key)?.for_tenant(&project.name)? {
        Some(r) => Ok(r.view(true, &roots)),
        None => {
            let items = seed::from_docker(&rt.programs, &project.name, &RealHostFs)?;
            Ok(seed_record(project.name.as_str(), items, None, &roots).view(false, &roots))
        }
    }
}

/// `compose.networks`: the project's top-level networks as compose renders
/// them (every profile enabled, after the admin's pre-check, under SH on the
/// project), each beside the live docker network of its name. A live
/// network is inspected only when `docker network ls` lists that name, and
/// by the name docker listed. A render compose or the pre-check refuses is
/// `ok: false` with why.
fn networks(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: &NetworksParams,
) -> Result<NetworksReport, HelperError> {
    let o = compose::open(rt, &p.project)?;
    let keys = KeySet::project(&o.project.dir_name, LockMode::Sh);
    let _scope = rt.locker.scope(ctx, &keys)?;
    let unrendered = |error: String| NetworksReport {
        ok: false,
        error: Some(error),
        networks: Vec::new(),
        redactions: 0,
    };
    let pre = compose::precheck(&o, None)?.decide(&Caller::Admin, &Baseline::empty());
    if pre.refused() {
        return Ok(unrendered(pre.yaml_error.clone().unwrap_or_else(|| {
            "the project's compose files read a path the compose check refuses; compose was \
             not run"
                .into()
        })));
    }
    let profiles = match compose::profiles(rt, &o, &Files::Real)? {
        Ok(all) => all,
        Err(stderr) => return Ok(unrendered(stderr)),
    };
    let rendered = match compose::render(rt, &o, &Files::Real, &profiles)? {
        Ok(r) => r,
        Err(stderr) => return Ok(unrendered(stderr)),
    };
    let mut networks = compose::extract::project_networks(&rendered, o.project.name.as_str())
        .map_err(|e| HelperError::internal(e.to_string()).with("reason", "unparsable_output"))?;
    let listed = docker::network_names(&rt.programs)?;
    let wanted: Vec<&docker::args::NetworkName> = listed
        .iter()
        .filter(|n| networks.iter().any(|d| d.name == n.as_str()))
        .collect();
    let live = docker::network_detail(&rt.programs, &wanted)?;
    for n in &mut networks {
        n.live = live
            .iter()
            .find(|(name, _)| *name == n.name)
            .map(|(_, l)| l.clone());
    }
    Ok(NetworksReport {
        ok: true,
        error: None,
        networks,
        redactions: 0,
    })
}

/// [`networks`]' report with every secret value of the project replaced.
fn scrub_networks(set: &Arc<SecretSet>, mut report: NetworksReport) -> NetworksReport {
    if set.is_empty() {
        return report;
    }
    if let Some(e) = &mut report.error {
        set.scrub_in_place(e);
    }
    let spec = |s: &mut crate::proto::docker_ops::NetworkSpec| {
        for v in s.options.values_mut().chain(s.labels.values_mut()) {
            set.scrub_in_place(v);
        }
    };
    for n in &mut report.networks {
        spec(&mut n.rendered);
        if let Some(l) = &mut n.live {
            spec(&mut l.spec);
        }
    }
    report.redactions = set.redactions();
    report
}

/// `compose.baseline_add`: the admin adds items to the project's record,
/// under its EX lock, so the runs that follow treat them as established
/// (what the server sends after the owner approved them). A tenant is
/// `denied` (rule `admin_only`) before anything is read.
///
/// - `items` holds 1 to [`BASELINE_ADD_ITEMS_MAX`] entries, each checked
///   ([`item::validate`]) before the project is opened: `schema` names the
///   first bad one, and nothing is written.
/// - The project is rendered with every profile enabled
///   ([`compose::service_graph`], the real files): a project that does not
///   render is `validation_failed`, and an item of a service the project
///   does not define is `not_found`.
/// - With no readable record, one is seeded from the running containers
///   first ([`seed_record`], no elevated item), so what a tenant would have
///   kept is kept; the items are then added to it (`created`).
/// - The record gets the union ([`add_items`]): an item the record already
///   admits is skipped, one that admits a recorded item (a writable bind
///   over a read-only one) replaces it. A service gaining an elevated item
///   is pinned by the render's definition digest of it only when every
///   elevated item it then holds was approved now or is already valid under
///   that digest.
/// - The record is written (origin `admin_run`) unless nothing was added to
///   an existing one. The items need not be in the render: a tenant run
///   keeps only those its render names.
fn baseline_add(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: &BaselineAddParams,
) -> Result<BaselineAddResult, HelperError> {
    if Caller::of(&p.role).kind() != CallerKind::Admin {
        return Err(super::denied(
            ADMIN_ONLY,
            p.project.as_str(),
            "compose.baseline_add is the admin's: a tenant never adds to a baseline",
        ));
    }
    if p.items.is_empty() || p.items.len() > BASELINE_ADD_ITEMS_MAX {
        return Err(HelperError::schema(
            "items",
            format!("items must have 1 to {BASELINE_ADD_ITEMS_MAX} elements"),
        ));
    }
    for (i, a) in p.items.iter().enumerate() {
        item::validate(a.service.as_ref().map(|s| s.as_str()), &a.item)
            .map_err(|e| HelperError::schema("items", format!("items[{i}]: {e}")))?;
    }
    let o = compose::open(rt, &p.project)?;
    let keys = KeySet::project(&o.project.dir_name, LockMode::Ex);
    let scope = rt.locker.scope(ctx, &keys)?;
    let lock = exclusive(&scope, &o)?;

    let graph = compose::service_graph(rt, &o)?.map_err(|stderr| {
        validation_failed("docker compose config refused the project", &stderr)
    })?;
    let unparsable = |e: String| HelperError::internal(e).with("reason", "unparsable_output");
    let facts = compose::extract::rendered(&graph.rendered, o.project.name.as_str())
        .map_err(|e| unparsable(e.to_string()))?
        .facts;
    let roots = host_roots(rt);
    let render = Render::new(&[], &graph.rendered, &facts, roots.clone()).map_err(unparsable)?;
    if let Some(s) = p
        .items
        .iter()
        .filter_map(|a| a.service.as_ref())
        .find(|s| !render.services.contains_key(s.as_str()))
    {
        return Err(HelperError::new(
            ErrorKind::NotFound,
            format!("project {} has no service {:?}", o.project.name, s.as_str()),
        )
        .with("target", s.as_str()));
    }

    let key = BaselineKey::of(&o.project);
    let (mut record, created) = match rt.baseline.read(lock.shared(), &key)?.for_admin() {
        Some(r) => (r, false),
        None => {
            let seeded = seed::from_docker(&rt.programs, &o.project.name, &RealHostFs)?;
            (
                seed_record(o.project.name.as_str(), seeded, Some(&render), &roots),
                true,
            )
        }
    };
    let wanted: Vec<(Option<&str>, &Item)> = p
        .items
        .iter()
        .map(|a| (a.service.as_ref().map(|s| s.as_str()), &a.item))
        .collect();
    let added = add_items(&mut record, &render, &wanted);
    if created || added > 0 {
        record.origin = BaselineOrigin::AdminRun;
        record.updated = crate::lock::now_rfc3339();
        rt.baseline.write(&lock, &key, &record)?;
    }
    Ok(BaselineAddResult { created, added })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compose::extract::{HostPath, ServiceFacts};
    use crate::proto::docker_ops::HostPathKind as K;
    use crate::proto::types::ServiceName;

    /// What an admin's run records: a one-shot nothing (the owner was asked
    /// about its own service only, HIGH-3), `start`/`restart` nothing, and a
    /// deploying verb the services it deploys: the named ones and their
    /// dependencies for `up web`, the named ones only for a `--no-deps` run,
    /// every service for a whole-project run.
    #[test]
    fn an_admin_run_records_only_what_it_deploys() {
        assert_eq!(Records::ONESHOT, Records::Nothing);
        assert_eq!(Records::of_verb(ComposeVerb::Start), Records::Nothing);
        assert_eq!(Records::of_verb(ComposeVerb::Restart), Records::Nothing);
        assert_eq!(Records::of_verb(ComposeVerb::Up), Records::Deployed);
        assert_eq!(Records::of_verb(ComposeVerb::Rebuild), Records::Deployed);
        assert_eq!(Records::BUILD, Records::Deployed);

        let rendered = br#"{"services": {
            "web": {"depends_on": {"db": {"condition": "service_started"}}},
            "db": {}, "other": {"privileged": true}}}"#;
        let web = [ServiceName::parse("web").unwrap()];
        let names = |s: Option<BTreeSet<String>>| s.map(|s| s.into_iter().collect::<Vec<_>>());
        let closure = compose::dependency_closure(rendered, &web).unwrap();
        assert_eq!(
            names(
                deployed_services(
                    Judge::Pin(Starts::Closure),
                    Some(&web),
                    Some(&closure),
                    rendered
                )
                .unwrap()
            ),
            Some(vec!["db".to_string(), "web".to_string()])
        );
        assert_eq!(
            names(deployed_services(Judge::Predict, Some(&web), None, rendered).unwrap()),
            Some(vec!["db".to_string(), "web".to_string()])
        );
        let named: BTreeSet<String> = ["web".to_string()].into();
        assert_eq!(
            names(
                deployed_services(
                    Judge::Pin(Starts::Named),
                    Some(&web),
                    Some(&named),
                    rendered
                )
                .unwrap()
            ),
            Some(vec!["web".to_string()])
        );
        assert_eq!(
            deployed_services(Judge::Pin(Starts::Closure), None, None, rendered).unwrap(),
            None
        );
    }

    /// A tenant run's image check covers only the services it starts: an
    /// elevated service `up web` does not start, on a local or not yet
    /// pulled tag, does not refuse the run (LOW-1). A whole-project run
    /// checks every one.
    #[test]
    fn the_image_check_covers_only_the_services_a_run_starts() {
        let pinned: BTreeMap<String, BTreeSet<Item>> = [
            ("web".to_string(), [Item::Privileged].into()),
            ("tool".to_string(), [Item::Privileged].into()),
        ]
        .into();
        let web: BTreeSet<String> = ["web".to_string()].into();
        assert_eq!(
            started_only(&pinned, Some(&web))
                .into_keys()
                .collect::<Vec<_>>(),
            ["web"]
        );
        assert_eq!(started_only(&pinned, None), pinned);
    }

    fn judged(facts: &ServiceFacts, paths: &[HostPath]) -> bool {
        let app = ServiceName::parse("app").unwrap();
        let (p, m) = service_privilege(&app, facts, paths, &|_| SocketReach::No);
        p.is_privileged(&m)
    }

    /// A daemon socket reached through a top-level `configs:` or `secrets:`
    /// file source the service references is privileged, as `docker.exec`
    /// judges the bind compose makes of it.
    #[test]
    fn a_socket_through_a_config_or_secret_file_source_is_privileged() {
        for kind in [K::ConfigFile, K::SecretFile] {
            let paths = [HostPath::new(
                Some("app"),
                kind,
                "/var/run/docker.sock",
                true,
            )];
            assert!(judged(&ServiceFacts::default(), &paths), "{kind:?}");
            // A project-level entry is not the service's mount.
            let paths = [HostPath::new(None, kind, "/var/run/docker.sock", true)];
            assert!(!judged(&ServiceFacts::default(), &paths), "{kind:?}");
        }
    }

    /// A privileged lifecycle hook makes the service privileged; a volume
    /// with an unjudged driver or options is an unjudged mount.
    #[test]
    fn a_privileged_hook_and_an_unjudged_volume_count() {
        let hook = ServiceFacts {
            hooks: true,
            privileged_hooks: vec!["post_start[0]".into()],
            ..ServiceFacts::default()
        };
        assert!(judged(&hook, &[]), "a privileged hook is privileged");
        let calm = ServiceFacts {
            hooks: true,
            ..ServiceFacts::default()
        };
        assert!(!judged(&calm, &[]), "an unprivileged hook is not");
        let vol = ServiceFacts {
            unjudged_volumes: vec!["web_disk".into()],
            ..ServiceFacts::default()
        };
        let app = ServiceName::parse("app").unwrap();
        let (_, m) = service_privilege(&app, &vol, &[], &|_| SocketReach::No);
        assert_eq!(m.unjudged, ["volume:web_disk"]);
    }

    /// A service whose only device is a CDI device (a device request, which
    /// a tenant allowance's `devices` admits) maps no host device; a `/dev/` path
    /// or a device cgroup rule does.
    #[test]
    fn only_a_host_device_or_a_cgroup_rule_counts_as_a_device() {
        let cdi = ServiceFacts {
            devices: true,
            ..ServiceFacts::default()
        };
        assert!(
            !judged(&cdi, &[]),
            "a CDI-only GPU service is not privileged"
        );
        let dev = [HostPath::new(Some("app"), K::Device, "/dev/dri", false)];
        assert!(judged(&cdi, &dev), "a /dev/ device is privileged");
        let rules = ServiceFacts {
            devices: true,
            device_cgroup_rules: vec!["c 226:* rmw".into()],
            ..ServiceFacts::default()
        };
        assert!(judged(&rules, &[]), "a device cgroup rule is privileged");
    }

    /// The service judgement and `docker inspect`'s agree on a table of
    /// cases: both are the one predicate (`PrivilegeFacts`,
    /// `judge_mounts`), fed the same facts.
    #[test]
    fn the_service_and_the_inspect_judgements_agree() {
        // (bind source, writable, a host device mapped, privileged)
        let cases: &[(&str, bool, bool, bool)] = &[
            ("/srv/data", true, false, false),
            ("/var/run/docker.sock", false, false, true),
            ("/etc", true, false, true),
            ("/etc", false, false, false),
            ("/srv/data", true, true, true),
        ];
        for &(source, rw, device, want) in cases {
            let devices = if device {
                r#"[{"PathOnHost":"/dev/dri"}]"#
            } else {
                "[]"
            };
            let line = format!(
                r#"{{"id":"{}","name":"/a","image":"sha256:1","config_image":"x","state":"running","pid":1,"privileged":false,"pid_mode":"","network_mode":"bridge","cap_add":null,"devices":{devices},"mounts":[{{"Type":"bind","Source":"{source}","Destination":"/m","RW":{rw}}}],"labels":null}}"#,
                "a".repeat(64)
            );
            let inspect = parse::container_inspect_with(line.as_bytes(), &|_| SocketReach::No)
                .expect("inspect parses");
            let mut paths = vec![HostPath::new(Some("app"), K::VolumeBind, source, !rw)];
            if device {
                paths.push(HostPath::new(Some("app"), K::Device, "/dev/dri", false));
            }
            let case = format!("{source} rw={rw} device={device}");
            assert_eq!(inspect.privileged, want, "inspect: {case}");
            assert_eq!(
                judged(&ServiceFacts::default(), &paths),
                want,
                "service: {case}"
            );
        }
    }
}
