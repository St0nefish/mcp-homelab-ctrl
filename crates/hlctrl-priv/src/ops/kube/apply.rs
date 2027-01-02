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
//! | `diff`, `apply`, `remove`, and the `secret_*` ops that write | EX on the key [`LOCK_NAME`] |

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::fs::OFlags;
use serde_json::{Value, json};

use super::{KubeEnv, TENANT_SCOPE, bound, in_scope, pod_specs, secrets};
use crate::baseline::item::Item;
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
use crate::proto::docker_ops::{ItemStatus, RenderItem};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::frame::limits;
use crate::proto::kube_write::{
    ChangeAction, FieldChange, KubeApp, KubeApplied, KubeApply, KubeApplyParams, KubeDiff,
    KubePlan, KubeRemove, KubeRemoveParams, KubeRemoved, KubeRole, KubeSources, ObjectChange,
    ObjectRef, RenderedContainer,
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
    env.rt.locker.scope(ctx, &keys()?)
}

/// The lock of every op that reads or writes an application's files.
pub(super) fn keys() -> Result<KeySet, HelperError> {
    let name = LockName::parse(LOCK_NAME).map_err(|e| HelperError::internal(e.to_string()))?;
    Ok(KeySet::new().with(LockTarget::project(&name), LockMode::Ex))
}

/// What an application's manifests render to.
#[derive(Default)]
struct Rendered {
    /// The objects of a managed kind, in the order they are applied.
    managed: Vec<(ObjectRef, Value)>,
    unmanaged: Vec<ObjectRef>,
    standards: KubeSources,
}

/// The containers of `objects`, as the standards look at them.
fn containers_of(objects: &[(ObjectRef, Value)]) -> Vec<RenderedContainer> {
    let mut out = Vec::new();
    for (o, v) in objects {
        let Some(spec) = kinds::of(v)
            .and_then(|k| k.pod_spec)
            .and_then(|p| v.pointer(p))
        else {
            continue;
        };
        for (key, init) in [("initContainers", true), ("containers", false)] {
            for c in spec[key].as_array().into_iter().flatten() {
                let sec = &c["securityContext"];
                let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
                out.push(RenderedContainer {
                    workload: o.clone(),
                    name: text(&c["name"]),
                    image: text(&c["image"]),
                    init,
                    probed: ["readinessProbe", "livenessProbe", "startupProbe"]
                        .iter()
                        .any(|p| c[*p].is_object()),
                    privileged: sec["privileged"] == true,
                    no_new_privileges: sec["allowPrivilegeEscalation"] == false,
                    cap_add: sec["capabilities"]["add"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(text)
                        .collect(),
                });
            }
        }
    }
    out
}

/// Render `app` from a private copy of its directory.
///
/// # Errors
///
/// `not_found` for no such directory; [`render::copy`]'s; kustomize's own. A
/// tenant is told of them only when the application is known to be its own:
/// when what was applied of it (`recorded`), or the namespace its
/// kustomization puts everything in, is. Else it is `denied`
/// (`tenant_scope`), so that nothing is said of another's files.
fn rendered(
    env: &KubeEnv,
    role: &KubeRole,
    app: &KubeApp,
    recorded: &BTreeSet<ObjectRef>,
    set: &Arc<SecretSet>,
) -> Result<Rendered, HelperError> {
    let mut own = *role == KubeRole::Admin
        || (!recorded.is_empty() && recorded.iter().all(|o| in_scope(role, &o.namespace)));
    let got = render_copy(env, role, app, set, &mut own);
    got.map_err(|e| {
        if own {
            return e;
        }
        unknown_app(app)
    })
}

/// What a tenant is told of an application that is not known to be its own.
pub(super) fn unknown_app(app: &KubeApp) -> HelperError {
    denied(
        TENANT_SCOPE,
        app.as_str(),
        format!(
            "application {} is not there, or is not known to lie in this caller's \
             namespaces: its kustomization must name one as its `namespace`",
            app.as_str()
        ),
    )
}

/// [`rendered`], which sets `own` once the kustomization shows it.
fn render_copy(
    env: &KubeEnv,
    role: &KubeRole,
    app: &KubeApp,
    set: &Arc<SecretSet>,
    own: &mut bool,
) -> Result<Rendered, HelperError> {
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
    let copied = render::copy(from.as_fd(), scratch.dir.as_fd())?;
    *own |= copied.namespace().is_some_and(|ns| in_scope(role, &ns));
    copied.check()?;
    let k3s = env
        .rt
        .programs
        .get(Program::K3s)
        .map_err(HelperError::from)?;
    let out = Cmd::new(k3s)
        .lits(&["kubectl", "kustomize", "."])
        .cwd(scratch.dir.as_fd())
        .no_network()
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
    let containers = containers_of(&r.managed);
    let caps = containers.iter().flat_map(|c| c.cap_add.clone()).collect();
    let mut lines = copied.lines(&caps);
    for l in &mut lines {
        set.scrub_in_place(&mut l.text);
        if let Some(a) = &mut l.above {
            set.scrub_in_place(a);
        }
    }
    r.standards = KubeSources { containers, lines };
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
    /// The id of each orphan as it was looked at.
    uids: BTreeMap<ObjectRef, String>,
    set: Arc<SecretSet>,
}

/// Who applies what the helper does, in an object's `managedFields`.
const MANAGER: &str = "hlctrl";
/// Who looks at a Secret ([`secrets_live`]).
const LOOKER: &str = "hlctrl-look";

/// The Secrets `wanted` as they are in the cluster. The credential may not
/// read one, but the API answers a write with the object it leaves, and this
/// is a dry run that writes nothing into it: what it returns never leaves the
/// helper. One that is not there is not in the answer.
fn secrets_live<'o>(
    api: &Api<'_>,
    wanted: impl Iterator<Item = &'o ObjectRef>,
) -> Result<BTreeMap<ObjectRef, Value>, HelperError> {
    let bare: Vec<Value> = wanted
        .map(|o| {
            json!({"apiVersion": "v1", "kind": "Secret",
                   "metadata": {"name": o.name, "namespace": o.namespace}})
        })
        .collect();
    if bare.is_empty() {
        return Ok(BTreeMap::new());
    }
    let c = api.kubectl()?.lits(&[
        "apply",
        "--server-side",
        "--field-manager=hlctrl-look",
        "--dry-run=server",
        "--show-managed-fields",
        "-o",
        "json",
        "-f",
        "-",
    ]);
    let mut all = by_ref(&api.run(&c, &list_of(bare.iter()))?)?;
    all.retain(|_, v| managers(v).any(|(m, _)| m != LOOKER));
    Ok(all)
}

/// Who wrote into an object, and how (`Apply`, `Update`).
fn managers(v: &Value) -> impl Iterator<Item = (&str, &str)> {
    v.pointer("/metadata/managedFields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|m| {
            (
                m["manager"].as_str().unwrap_or_default(),
                m["operation"].as_str().unwrap_or_default(),
            )
        })
}

/// The objects `wanted` that are in the cluster.
fn live_of<'o>(
    api: &Api<'_>,
    wanted: impl Iterator<Item = &'o ObjectRef> + Clone,
) -> Result<BTreeMap<ObjectRef, Value>, HelperError> {
    let mut out = secrets_live(api, wanted.clone().filter(|o| o.kind == "Secret"))?;
    for o in wanted.filter(|o| o.kind != "Secret") {
        let path = kinds::api_path(o).unwrap_or_default();
        match api.get(&ApiPath::Object(&path)) {
            Ok(v) => {
                out.insert(o.clone(), v);
            }
            Err(e) if e.kind == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn uid(v: &Value) -> String {
    v.pointer("/metadata/uid")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// An object as it was decided on: without what the cluster itself keeps
/// writing into it.
fn steady(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("status");
    }
    if let Some(m) = v.get_mut("metadata").and_then(Value::as_object_mut) {
        for k in ["managedFields", "resourceVersion", "generation"] {
            m.remove(k);
        }
        if let Some(a) = m.get_mut("annotations").and_then(Value::as_object_mut) {
            a.remove("deployment.kubernetes.io/revision");
        }
    }
    v
}

/// The digest a decision is held to, keyed with the node's own key: some of
/// `v` is what a Secret holds.
fn digest(env: &KubeEnv, v: &Value) -> Result<Sha256Hex, HelperError> {
    let mut keyed = env.records.key()?.to_vec();
    keyed.extend(canonical_json(v).into_bytes());
    Ok(Sha256Hex::of(&keyed))
}

/// Refuse an object whose pods would mount what no pod may.
///
/// # Errors
///
/// `denied`: `floor:host_path`, or `floor:host_path_link`.
fn require_host_paths(o: &ObjectRef, judged: &judge::Judged) -> Result<(), HelperError> {
    if let Some((path, floor)) = judged.floor.first() {
        return Err(denied(
            "floor:host_path",
            path,
            format!("{o} mounts {path}, which reaches {floor}: no pod may, for any caller"),
        ));
    }
    require_links(o, judged)
}

/// # Errors
///
/// `denied` (`floor:host_path_link`) for a host path that goes through a link
/// others than root can change.
pub(super) fn require_links(o: &ObjectRef, judged: &judge::Judged) -> Result<(), HelperError> {
    match judged.links.first() {
        Some((path, at)) => Err(denied(
            "floor:host_path_link",
            path,
            format!(
                "{o} mounts {path}, and {at} on the way is a symlink that others than root can \
                 point anywhere: mount what it leads to, or remove the link"
            ),
        )),
        None => Ok(()),
    }
}

/// The ConfigMaps and Secrets that pods which reach out of their namespace
/// read, in `namespaces`: whoever changes one decides what those pods do.
fn read_by_privileged(
    env: &KubeEnv,
    bound: &judge::Bound,
    namespaces: &[String],
) -> Result<BTreeMap<ObjectRef, String>, HelperError> {
    let roots = crate::ops::compose::host_roots(&env.rt);
    let specs = pod_specs(&env.open(&env.read)?)?;
    let mounted = judge::Mounted::of(specs.iter().map(|(_, s)| s), &RealHostFs);
    let mut out = BTreeMap::new();
    for (o, s) in &specs {
        let (ns, m) = (&o.namespace, Some(&mounted));
        if !namespaces.contains(ns) || !judge::reaches_out(s, ns, bound, &RealHostFs, &roots, m) {
            continue;
        }
        for (kind, name) in judge::reads(s) {
            out.insert(
                ObjectRef {
                    kind: kind.to_string(),
                    namespace: ns.clone(),
                    name,
                },
                o.name.clone(),
            );
        }
    }
    Ok(out)
}

/// The names of a Secret's entries that differ, without a value.
fn secret_fields(was: &Value, then: &Value) -> Vec<FieldChange> {
    let keys = |v: &Value| -> BTreeMap<String, Value> {
        v["data"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    let (was, then) = (keys(was), keys(then));
    was.keys()
        .chain(then.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|k| was.get(*k) != then.get(*k))
        .map(|k| FieldChange {
            path: format!("data.{k}"),
            before: None,
            after: None,
        })
        .collect()
}

fn planned(
    env: &KubeEnv,
    api: &Api<'_>,
    role: &KubeRole,
    app: &KubeApp,
    prune: bool,
) -> Result<Planned, HelperError> {
    let set = secrets(&env.rt, role, &[app.as_str().to_string()].into()).set()?;
    let fail = |e| scrubbed(&set, e);
    let recorded = env.records.read(app)?;
    let Rendered {
        managed,
        unmanaged,
        standards,
    } = rendered(env, role, app, &recorded, &set)?;
    let orphans = orphans(env, app, &recorded, &managed)?;
    require_scope(role, app, managed.iter().map(|(o, _)| o).chain(&orphans))?;
    // Only what the helper applied is this application's to delete: a record
    // also holds what an apply that failed was about to make.
    let mut doomed = live_of(api, orphans.iter()).map_err(fail)?;
    doomed.retain(|_, v| managers(v).any(|m| m == (MANAGER, "Apply")));

    let readable: Vec<&Value> = managed
        .iter()
        .filter(|(o, _)| o.kind != "Secret")
        .map(|(_, v)| v)
        .collect();
    let mut live = if readable.is_empty() {
        BTreeMap::new()
    } else {
        let c = api
            .kubectl()?
            .lits(&["get", "--ignore-not-found", "-o", "json", "-f", "-"]);
        by_ref(&api.run(&c, &list_of(readable.into_iter())).map_err(fail)?)?
    };
    let secret = managed
        .iter()
        .map(|(o, _)| o)
        .filter(|o| o.kind == "Secret");
    live.extend(secrets_live(api, secret).map_err(fail)?);
    let next = if managed.is_empty() {
        BTreeMap::new()
    } else {
        let input = list_of(managed.iter().map(|(_, v)| v));
        by_ref(&api.run(&apply_cmd(api, true)?, &input).map_err(fail)?)?
    };

    let roots = crate::ops::compose::host_roots(&env.rt);
    let bound = bound(&env.open(&env.read)?);
    let mut plan = KubePlan {
        digest: Sha256Hex::of(b""),
        changes: Vec::new(),
        unchanged: 0,
        items: Vec::new(),
        unmanaged,
        claims: Vec::new(),
        namespaces: namespaces(managed.iter().map(|(o, _)| o).chain(doomed.keys())),
        orphans: doomed.keys().cloned().collect(),
        workloads: Vec::new(),
        standards: Some(standards),
    };
    let mut mounted: Option<judge::Mounted> = None;
    for (o, v) in &managed {
        let was = live.get(o);
        // What the API would leave, its defaults and what others own of the
        // object included.
        let then = next.get(o).ok_or_else(|| {
            HelperError::internal(format!("the API's dry run says nothing of {o}"))
        })?;
        let judged = judge::judge_bound(&judge::chosen(v, then), &RealHostFs, &bound);
        require_host_paths(o, &judged)?;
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
                was.map(|w| judge::judge_bound(w, &RealHostFs, &bound))
                    .as_ref(),
                &roots,
                pinned,
            )
            .into_iter()
            .filter(|i| i.status == ItemStatus::New),
        );
        // The pods run what the tenant says, and could swap what others mount.
        if pinned && let Some(spec) = pod_spec(then).filter(|s| s["volumes"].is_array()) {
            let all = match &mounted {
                Some(m) => m,
                None => {
                    let specs = pod_specs(&env.open(&env.read)?)?;
                    let specs = specs.iter().map(|(_, s)| s);
                    mounted.insert(judge::Mounted::of(specs, &RealHostFs))
                }
            };
            if let Some(path) = all.written_above(&spec, &RealHostFs) {
                plan.items.push(RenderItem {
                    service: Some(o.to_string()),
                    item: Item::Bind {
                        source: path.to_string(),
                        rw: true,
                    },
                    elevated: true,
                    rule: "kube:writable_contains_mount".to_string(),
                    status: ItemStatus::New,
                });
            }
        }
        if let Some(w) = was {
            let pods = then.pointer("/spec/replicas").and_then(Value::as_u64);
            plan.claims
                .extend(judge::claims_lost(w, Some(pods.unwrap_or(1))));
        }
        let mut change = ObjectChange {
            object: o.clone(),
            action: ChangeAction::Create,
            fields: Vec::new(),
            more: 0,
        };
        if let Some(w) = was {
            if o.kind == "Secret" {
                change.fields = secret_fields(w, then);
                if change.fields.is_empty() {
                    plan.unchanged += 1;
                    continue;
                }
            } else {
                (change.fields, change.more) = diff::fields(w, then, &|s| set.scrub_in_place(s));
            }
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
    if prune {
        for v in doomed.values() {
            plan.claims.extend(judge::claims_lost(v, None));
        }
    }
    for i in &mut plan.items {
        i.item.for_each_text(|s| set.scrub_in_place(s));
    }
    let decided = json!({
        "objects": managed.iter().map(|(_, v)| v).collect::<Vec<_>>(),
        "live": live.values().map(steady).collect::<Vec<_>>(),
        "items": plan.items,
        "claims": plan.claims,
        "prune": prune.then(|| doomed.iter().map(|(o, v)| (o, uid(v))).collect::<Vec<_>>()),
    });
    plan.digest = digest(env, &decided)?;
    if matches!(role, KubeRole::Tenant(_)) {
        require_not_read_by_privileged(env, &bound, &plan)?;
    }
    Ok(Planned {
        plan,
        managed,
        recorded,
        uids: doomed.iter().map(|(o, v)| (o.clone(), uid(v))).collect(),
        set,
    })
}

/// # Errors
///
/// `denied` (`kube:read_by_privileged`) when the plan changes what a pod that
/// reaches out of its namespace reads.
fn require_not_read_by_privileged(
    env: &KubeEnv,
    bound: &judge::Bound,
    plan: &KubePlan,
) -> Result<(), HelperError> {
    let read = |o: &ObjectRef| matches!(o.kind.as_str(), "ConfigMap" | "Secret");
    if !plan.changes.iter().any(|c| read(&c.object)) {
        return Ok(());
    }
    let held = read_by_privileged(env, bound, &plan.namespaces)?;
    for c in &plan.changes {
        if let Some(by) = held.get(&c.object) {
            return Err(denied(
                "kube:read_by_privileged",
                &c.object.to_string(),
                format!(
                    "{} is read by {by}, which reaches the host or has an identity in the \
                     cluster: the admin changes it",
                    c.object
                ),
            ));
        }
    }
    Ok(())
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
    require_claims(role, &plan.claims)?;
    require_guards(role, deleted)
}

/// # Errors
///
/// `denied` (`kube:claim_deletion`) for a tenant, when claims go with what it
/// changes.
pub(super) fn require_claims(role: &KubeRole, claims: &[ObjectRef]) -> Result<(), HelperError> {
    match (role, claims.first()) {
        (KubeRole::Tenant(_), Some(o)) => Err(denied(
            "kube:claim_deletion",
            &o.to_string(),
            format!("{o} would be deleted with its data: the admin does that"),
        )),
        _ => Ok(()),
    }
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
        mut plan,
        managed,
        recorded,
        uids,
        set,
    } = planned(env, &api, &p.role, &p.app, p.prune)?;
    plan.standards = None;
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
    let pruned = delete(&api, doomed, &uids)?;
    env.records
        .write(&p.app, &objects.into_iter().chain(kept).collect())?;
    Ok(KubeApplied { plan, pruned })
}

/// The kind never deleted here: its volume's data goes with it.
const CLAIM: &str = "PersistentVolumeClaim";

/// Delete `objects`, what exposes the pods first and what they read last.
/// Returns those that were there.
/// Each is the one that was looked at (`uids`), or it is a `conflict`.
fn delete(
    api: &Api<'_>,
    mut objects: Vec<ObjectRef>,
    uids: &BTreeMap<ObjectRef, String>,
) -> Result<Vec<ObjectRef>, HelperError> {
    objects
        .sort_by_key(|o| std::cmp::Reverse(kinds::MANAGED.iter().position(|m| m.kind == o.kind)));
    let mut gone = Vec::new();
    for o in objects {
        if api.delete(&o, uids.get(&o).map(String::as_str))? {
            gone.push(o);
        }
    }
    Ok(gone)
}

fn remove(env: &KubeEnv, p: &KubeRemoveParams) -> Result<KubeRemoved, HelperError> {
    let api = env.open(&env.deploy)?;
    let set = secrets(&env.rt, &p.role, &[p.app.as_str().to_string()].into()).set()?;
    let recorded = env.records.read(&p.app)?;
    let Rendered {
        managed, unmanaged, ..
    } = match rendered(env, &p.role, &p.app, &recorded, &set) {
        // The manifests went first: what was applied is still known.
        Err(e) if e.kind == ErrorKind::NotFound && !recorded.is_empty() => Rendered::default(),
        r => r?,
    };
    let held: BTreeSet<ObjectRef> = managed.into_iter().map(|(o, _)| o).collect();
    let mut all = held.clone();
    all.extend(recorded);
    for o in env.records.of_others(&p.app)? {
        all.remove(&o);
    }
    require_scope(&p.role, &p.app, all.iter())?;
    let namespaces = namespaces(all.iter());
    let (kept, objects): (Vec<ObjectRef>, Vec<ObjectRef>) =
        all.into_iter().partition(|o| o.kind == CLAIM);
    // What is not there is not listed; nor is what the manifests do not hold
    // and the helper never applied ([`planned`]).
    let mut live = live_of(&api, objects.iter()).map_err(|e| scrubbed(&set, e))?;
    live.retain(|o, v| held.contains(o) || managers(v).any(|m| m == (MANAGER, "Apply")));
    let mut there: Vec<ObjectRef> = live.keys().cloned().collect();
    let claims: Vec<ObjectRef> = live
        .values()
        .flat_map(|v| judge::claims_lost(v, None))
        .collect();
    require_guards(&p.role, &there)?;
    require_claims(&p.role, &claims)?;
    let uids: BTreeMap<ObjectRef, String> = live.iter().map(|(o, v)| (o.clone(), uid(v))).collect();
    let digest = digest(
        env,
        &json!({"objects": uids.iter().collect::<Vec<_>>(), "claims": claims}),
    )?;
    if p.expected_digest.as_ref().is_some_and(|d| *d != digest) {
        return Err(changed("what the application has in the cluster"));
    }
    if !p.dry_run {
        there = delete(&api, there, &uids)?;
        env.records.write(&p.app, &kept.iter().cloned().collect())?;
    }
    Ok(KubeRemoved {
        digest,
        namespaces,
        objects: there,
        claims,
        kept,
        unmanaged,
    })
}
