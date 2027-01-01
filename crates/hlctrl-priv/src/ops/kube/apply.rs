//! `kube.diff`, `kube.apply` and `kube.remove`: an application's manifests.
//!
//! A diff renders the manifests, asks the API what an apply would leave
//! (`--dry-run=server`) and compares it with what runs. An apply does the
//! same and then applies exactly what it compared. What runs is the baseline:
//! an item a live object has is the status quo, a new one is the admin's to
//! approve and is refused to a tenant.
//!
//! | op | lock |
//! |---|---|
//! | `diff`, `apply`, `remove` | EX on the key [`LOCK_NAME`] |

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::fs::OFlags;
use serde_json::{Value, json};

use super::{KubeEnv, TENANT_SCOPE, in_scope, secrets};
use crate::compose::hostfs::RealHostFs;
use crate::exec::scrub::SecretSet;
use crate::exec::{CaptureLimits, Cmd, Program};
use crate::fsops::fixed::reopen;
use crate::fsops::resolve::open_path;
use crate::fsops::scratch::Scratch;
use crate::fsops::stat::kind_of;
use crate::kube::{Api, ApiPath, bad_output, diff, judge, kinds, render};
use crate::lock::{KeySet, LockScope, LockTarget};
use crate::ops::{denied, helper_error};
use crate::proto::digest::canonical_json;
use crate::proto::docker_ops::ItemStatus;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::frame::limits;
use crate::proto::kube_write::{
    ChangeAction, KubeApp, KubeApplied, KubeApply, KubeApplyParams, KubeDiff, KubePlan, KubeRemove,
    KubeRemoveParams, KubeRemoved, KubeRole, ObjectChange, ObjectRef,
};
use crate::proto::ops::LockMode;
use crate::proto::stream::Sha256Hex;
use crate::proto::types::{Kind, LockName, RelPath};
use crate::server::{CallContext, Dispatcher};

/// The lock of every op here. Not a project: a project name cannot start with
/// a `.`.
pub const LOCK_NAME: &str = ".kube";

pub(super) fn register(d: &mut Dispatcher, env: &Arc<KubeEnv>) {
    let e = env.clone();
    d.register::<KubeDiff, _>(move |ctx, p| {
        let _lock = lock(&e, ctx)?;
        Ok(planned(&e, &e.open(&e.deploy)?, &p.role, &p.app, p.prune)?.plan)
    });
    let e = env.clone();
    d.register::<KubeApply, _>(move |ctx, p| {
        let _lock = lock(&e, ctx)?;
        apply(&e, &p)
    });
    let e = env.clone();
    d.register::<KubeRemove, _>(move |ctx, p| {
        let _lock = lock(&e, ctx)?;
        remove(&e, &p)
    });
}

fn lock(env: &KubeEnv, ctx: &CallContext<'_>) -> Result<LockScope, HelperError> {
    let name = LockName::parse(LOCK_NAME).map_err(|e| HelperError::internal(e.to_string()))?;
    env.rt.locker.scope(
        ctx,
        &KeySet::new().with(LockTarget::project(&name), LockMode::Ex),
    )
}

/// What an application's manifests render to.
#[derive(Default)]
struct Rendered {
    /// The objects of a managed kind, in the order they are applied.
    managed: Vec<(ObjectRef, Value)>,
    unmanaged: Vec<ObjectRef>,
}

/// Render `app` from a private copy of its directory.
///
/// # Errors
///
/// `not_found` for no such directory; [`render::copy`]'s; kustomize's own.
fn rendered(env: &KubeEnv, app: &KubeApp, set: &Arc<SecretSet>) -> Result<Rendered, HelperError> {
    let dir = env.manifests()?;
    let target = format!("{dir}/{}", app.as_str());
    let host = env.rt.roots.host().map_err(|e| helper_error(e, &target))?;
    let rel = RelPath::parse(target.trim_start_matches('/'))
        .map_err(|e| HelperError::internal(e.to_string()))?;
    let (fd, st) = open_path(host, &rel).map_err(|e| helper_error(e, &target))?;
    if kind_of(st.st_mode) != Kind::Dir {
        return Err(
            HelperError::new(ErrorKind::NotFound, format!("{target} is no directory"))
                .with("target", target),
        );
    }
    let from =
        reopen(&fd, OFlags::RDONLY | OFlags::DIRECTORY).map_err(|e| helper_error(e, &target))?;
    let base = env
        .rt
        .locker
        .dirs()
        .locks
        .parent()
        .ok_or_else(|| HelperError::internal("the lock directory has no parent"))?;
    let scratch = Scratch::create(base, "kube")?;
    render::copy(from.as_fd(), scratch.dir.as_fd())?;
    let k3s = env
        .rt
        .programs
        .get(Program::K3s)
        .map_err(HelperError::from)?;
    let out = Cmd::new(k3s)
        .lits(&["kubectl", "kustomize", "."])
        .cwd(scratch.dir.as_fd())
        .capture(&CaptureLimits {
            stdout_max: limits::RESPONSE_LINE,
            ..CaptureLimits::default()
        })
        .and_then(|c| c.success())
        .map_err(|e| scrubbed(set, e.into()))?;
    let text = std::str::from_utf8(out.stdout_bytes())
        .map_err(|_| HelperError::internal("kustomize's output is not UTF-8"))?;
    let mut r = Rendered::default();
    for mut v in render::objects(text)? {
        let o = kinds::object_ref(&v);
        if kinds::of(&v).is_none() {
            r.unmanaged.push(o);
            continue;
        }
        if kinds::api_path(&o).is_none() {
            return Err(HelperError::new(
                ErrorKind::Conflict,
                format!("the manifests name {o}, which the API would refuse"),
            )
            .with("reason", "unsupported"));
        }
        // Spelled out, so no default of the credential's decides it.
        v["metadata"]["namespace"] = json!(o.namespace);
        r.managed.push((o, v));
    }
    r.managed
        .sort_by_key(|(o, _)| kinds::MANAGED.iter().position(|m| m.kind == o.kind));
    Ok(r)
}

/// `e` without the values of `set`: what a program says of a manifest may
/// quote it.
fn scrubbed(set: &Arc<SecretSet>, mut e: HelperError) -> HelperError {
    fn walk(set: &Arc<SecretSet>, v: &mut Value) {
        match v {
            Value::String(s) => set.scrub_in_place(s),
            Value::Array(a) => a.iter_mut().for_each(|v| walk(set, v)),
            Value::Object(o) => o.values_mut().for_each(|v| walk(set, v)),
            _ => {}
        }
    }
    set.scrub_in_place(&mut e.message);
    e.data.values_mut().for_each(|v| walk(set, v));
    e
}

/// # Errors
///
/// `denied` (`tenant_scope`) when an object is outside a tenant's namespaces,
/// or there is none to say whose the application is.
fn require_scope<'o>(
    role: &KubeRole,
    app: &KubeApp,
    objects: impl Iterator<Item = &'o ObjectRef>,
) -> Result<(), HelperError> {
    let KubeRole::Tenant(_) = role else {
        return Ok(());
    };
    let refuse = |what: String| {
        Err(denied(
            TENANT_SCOPE,
            app.as_str(),
            format!("application {} {what}", app.as_str()),
        ))
    };
    let mut any = false;
    for o in objects {
        any = true;
        if !in_scope(role, &o.namespace) {
            return refuse("has objects outside this caller's namespaces".to_string());
        }
    }
    if any {
        Ok(())
    } else {
        refuse("has no object in this caller's namespaces".to_string())
    }
}

fn namespaces<'o>(objects: impl Iterator<Item = &'o ObjectRef>) -> Vec<String> {
    let all: BTreeSet<&str> = objects.map(|o| o.namespace.as_str()).collect();
    all.into_iter().map(str::to_string).collect()
}

/// Objects as one `List` for kubectl's stdin.
fn list_of<'v>(objects: impl Iterator<Item = &'v Value>) -> Vec<u8> {
    json!({"apiVersion": "v1", "kind": "List", "items": objects.collect::<Vec<_>>()})
        .to_string()
        .into_bytes()
}

/// kubectl's answer about several objects: a `List`, the one object itself,
/// or nothing.
fn by_ref(out: &[u8]) -> Result<BTreeMap<ObjectRef, Value>, HelperError> {
    if out.is_empty() {
        return Ok(BTreeMap::new());
    }
    let v: Value = serde_json::from_slice(out).map_err(|e| bad_output(&e))?;
    let items = match v.get("items") {
        Some(Value::Array(a)) => a.clone(),
        _ => vec![v],
    };
    Ok(items
        .into_iter()
        .map(|v| (kinds::object_ref(&v), v))
        .collect())
}

/// `kubectl apply --server-side`: the API merges, so what another controller
/// wrote into an object stays, and a field of the manifests is the
/// manifests' whoever set it before.
fn apply_cmd<'a>(api: &'a Api<'_>, dry_run: bool) -> Result<Cmd<'a>, HelperError> {
    let mut c = api.kubectl()?.lits(&[
        "apply",
        "--server-side",
        "--field-manager=hlctrl",
        "--force-conflicts",
        "-o",
        "json",
    ]);
    if dry_run {
        c = c.lit("--dry-run=server");
    }
    Ok(c.lits(&["-f", "-"]))
}

/// A plan, and what carrying it out needs.
struct Planned {
    plan: KubePlan,
    managed: Vec<(ObjectRef, Value)>,
    /// What earlier applies made.
    recorded: BTreeSet<ObjectRef>,
    set: Arc<SecretSet>,
}

fn planned(
    env: &KubeEnv,
    api: &Api<'_>,
    role: &KubeRole,
    app: &KubeApp,
    prune: bool,
) -> Result<Planned, HelperError> {
    let set = secrets(&env.rt, role, &[app.as_str().to_string()].into()).set()?;
    let Rendered { managed, unmanaged } = rendered(env, app, &set)?;
    let recorded = env.records.read(app)?;
    let orphans = orphans(env, app, &recorded, &managed)?;
    require_scope(role, app, managed.iter().map(|(o, _)| o).chain(&orphans))?;

    let fail = |e| scrubbed(&set, e);
    let readable: Vec<&Value> = managed
        .iter()
        .filter(|(o, _)| o.kind != "Secret")
        .map(|(_, v)| v)
        .collect();
    let live = if readable.is_empty() {
        BTreeMap::new()
    } else {
        let c = api
            .kubectl()?
            .lits(&["get", "--ignore-not-found", "-o", "json", "-f", "-"]);
        by_ref(&api.run(&c, &list_of(readable.into_iter())).map_err(fail)?)?
    };
    let next = if managed.is_empty() {
        BTreeMap::new()
    } else {
        let input = list_of(managed.iter().map(|(_, v)| v));
        by_ref(&api.run(&apply_cmd(api, true)?, &input).map_err(fail)?)?
    };

    let roots = crate::ops::compose::host_roots(&env.rt);
    let mut plan = KubePlan {
        digest: Sha256Hex::of(b""),
        changes: Vec::new(),
        unchanged: 0,
        items: Vec::new(),
        unmanaged,
        namespaces: namespaces(managed.iter().map(|(o, _)| o).chain(&orphans)),
        orphans: orphans.into_iter().collect(),
        workloads: Vec::new(),
    };
    for (o, v) in &managed {
        let was = live.get(o);
        // What the API would leave, its defaults and what others own of the
        // object included.
        let then = next.get(o).ok_or_else(|| {
            HelperError::internal(format!("the API's dry run says nothing of {o}"))
        })?;
        let judged = judge::judge(then, &RealHostFs);
        if let Some((path, floor)) = judged.floor.first() {
            return Err(denied(
                "floor:host_path",
                path,
                format!("{o} mounts {path}, which reaches {floor}: no pod may, for any caller"),
            ));
        }
        let pod_spec = |v: &Value| {
            kinds::of(v)
                .and_then(|k| k.pod_spec)
                .and_then(|p| v.pointer(p).cloned())
        };
        let pinned = matches!(role, KubeRole::Tenant(_))
            && was.is_none_or(|w| pod_spec(w) != pod_spec(then));
        plan.items.extend(
            judge::items(
                &o.to_string(),
                &judged,
                was.map(|w| judge::judge(w, &RealHostFs)).as_ref(),
                &roots,
                pinned,
            )
            .into_iter()
            .filter(|i| i.status == ItemStatus::New),
        );
        let mut change = ObjectChange {
            object: o.clone(),
            action: ChangeAction::Create,
            fields: Vec::new(),
            more: 0,
        };
        if o.kind == "Secret" {
            change.action = ChangeAction::Write;
        } else if let Some(w) = was {
            (change.fields, change.more) = diff::fields(w, then, &|s| set.scrub_in_place(s));
            if change.fields.is_empty() {
                plan.unchanged += 1;
                continue;
            }
            change.action = ChangeAction::Update;
        }
        if kinds::of(v).is_some_and(|k| k.pod_spec.is_some()) {
            plan.workloads.push(o.clone());
        }
        plan.changes.push(change);
    }
    for i in &mut plan.items {
        i.item.for_each_text(|s| set.scrub_in_place(s));
    }
    let decided = json!({
        "objects": managed
            .iter()
            .map(|(o, v)| if o.kind == "Secret" { json!(o) } else { v.clone() })
            .collect::<Vec<_>>(),
        "items": plan.items,
        "prune": prune.then_some(&plan.orphans),
    });
    plan.digest = Sha256Hex::of(canonical_json(&decided).as_bytes());
    Ok(Planned {
        plan,
        managed,
        recorded,
        set,
    })
}

/// What earlier applies of `app` made and neither its manifests nor another
/// application's record hold.
fn orphans(
    env: &KubeEnv,
    app: &KubeApp,
    recorded: &BTreeSet<ObjectRef>,
    managed: &[(ObjectRef, Value)],
) -> Result<BTreeSet<ObjectRef>, HelperError> {
    let kept: BTreeSet<&ObjectRef> = managed.iter().map(|(o, _)| o).collect();
    let mut out: BTreeSet<ObjectRef> = recorded
        .iter()
        .filter(|o| !kept.contains(o))
        .cloned()
        .collect();
    if !out.is_empty() {
        for o in env.records.of_others(app)? {
            out.remove(&o);
        }
    }
    Ok(out)
}

fn changed(what: &str) -> HelperError {
    HelperError::new(
        ErrorKind::Conflict,
        format!("{what} changed since it was decided on: look at the new diff"),
    )
    .with("reason", "changed")
}

/// A tenant may not add what reaches out of its namespace, nor take away what
/// guards the pods in it.
fn require_contained(
    role: &KubeRole,
    plan: &KubePlan,
    deleted: &[ObjectRef],
) -> Result<(), HelperError> {
    let KubeRole::Tenant(_) = role else {
        return Ok(());
    };
    if let Some(i) = plan.items.first() {
        let what = i.service.as_deref().unwrap_or_default();
        return Err(denied(
            &i.rule,
            what,
            format!(
                "{what} would newly reach out of its namespace ({}): the admin adds that",
                i.rule
            ),
        )
        .with(
            "items",
            serde_json::to_value(&plan.items).unwrap_or_default(),
        ));
    }
    require_guards(role, deleted)
}

fn require_guards(role: &KubeRole, deleted: &[ObjectRef]) -> Result<(), HelperError> {
    match (role, deleted.iter().find(|o| o.kind == "NetworkPolicy")) {
        (KubeRole::Tenant(_), Some(o)) => Err(denied(
            "kube:network_policy",
            &o.to_string(),
            format!("{o} guards the namespace's pods: the admin deletes it"),
        )),
        _ => Ok(()),
    }
}

fn apply(env: &KubeEnv, p: &KubeApplyParams) -> Result<KubeApplied, HelperError> {
    let api = env.open(&env.deploy)?;
    let Planned {
        plan,
        managed,
        recorded,
        set,
    } = planned(env, &api, &p.role, &p.app, p.prune)?;
    if p.expected_digest
        .as_ref()
        .is_some_and(|d| *d != plan.digest)
    {
        return Err(changed("the application"));
    }
    let (kept, doomed): (Vec<ObjectRef>, Vec<ObjectRef>) = plan
        .orphans
        .iter()
        .cloned()
        .partition(|o| !p.prune || o.kind == CLAIM);
    require_contained(&p.role, &plan, &doomed)?;

    let objects: BTreeSet<ObjectRef> = managed.iter().map(|(o, _)| o.clone()).collect();
    // Before the cluster changes, so that an apply that fails half way leaves
    // nothing unaccounted for.
    env.records
        .write(&p.app, &objects.union(&recorded).cloned().collect())?;
    if !managed.is_empty() {
        let input = list_of(managed.iter().map(|(_, v)| v));
        api.run(&apply_cmd(&api, false)?, &input)
            .map_err(|e| scrubbed(&set, e))?;
    }
    let pruned = delete(&api, doomed)?;
    env.records
        .write(&p.app, &objects.into_iter().chain(kept).collect())?;
    Ok(KubeApplied { plan, pruned })
}

/// The kind never deleted here: its volume's data goes with it.
const CLAIM: &str = "PersistentVolumeClaim";

/// Delete `objects`, what exposes the pods first and what they read last.
/// Returns those that were there.
fn delete(api: &Api<'_>, mut objects: Vec<ObjectRef>) -> Result<Vec<ObjectRef>, HelperError> {
    objects
        .sort_by_key(|o| std::cmp::Reverse(kinds::MANAGED.iter().position(|m| m.kind == o.kind)));
    let mut gone = Vec::new();
    for o in objects {
        if api.delete(&o, None)? {
            gone.push(o);
        }
    }
    Ok(gone)
}

fn remove(env: &KubeEnv, p: &KubeRemoveParams) -> Result<KubeRemoved, HelperError> {
    let api = env.open(&env.deploy)?;
    let set = secrets(&env.rt, &p.role, &[p.app.as_str().to_string()].into()).set()?;
    let recorded = env.records.read(&p.app)?;
    let Rendered { managed, unmanaged } = match rendered(env, &p.app, &set) {
        // The manifests went first: what was applied is still known.
        Err(e) if e.kind == ErrorKind::NotFound && !recorded.is_empty() => Rendered::default(),
        r => r?,
    };
    let mut all: BTreeSet<ObjectRef> = managed.into_iter().map(|(o, _)| o).collect();
    all.extend(recorded);
    for o in env.records.of_others(&p.app)? {
        all.remove(&o);
    }
    require_scope(&p.role, &p.app, all.iter())?;
    let namespaces = namespaces(all.iter());
    let (kept, mut objects): (Vec<ObjectRef>, Vec<ObjectRef>) =
        all.into_iter().partition(|o| o.kind == CLAIM);
    // What is not there is not listed. A Secret cannot be looked at.
    let mut there = Vec::new();
    for o in objects.drain(..) {
        let found = o.kind == "Secret" || {
            let path = kinds::api_path(&o).unwrap_or_default();
            match api.get(&ApiPath::Object(&path)) {
                Ok(_) => true,
                Err(e) if e.kind == ErrorKind::NotFound => false,
                Err(e) => return Err(e),
            }
        };
        if found {
            there.push(o);
        }
    }
    require_guards(&p.role, &there)?;
    let digest = Sha256Hex::of(canonical_json(&json!(there)).as_bytes());
    if p.expected_digest.as_ref().is_some_and(|d| *d != digest) {
        return Err(changed("what the application has in the cluster"));
    }
    if !p.dry_run {
        there = delete(&api, there)?;
        env.records.write(&p.app, &kept.iter().cloned().collect())?;
    }
    Ok(KubeRemoved {
        digest,
        namespaces,
        objects: there,
        kept,
        unmanaged,
    })
}
