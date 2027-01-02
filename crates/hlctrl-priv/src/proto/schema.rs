//! The protocol schema snapshot (§4.6), test builds only.
//!
//! [`catalogue`] renders the wire shape of the protocol as one JSON document:
//! the framing (the `jsonrpc` version, the line and stream limits, the
//! `stream.*` notifications), the error object, and for every op in
//! [`Method::ALL`] its params and result schemas, stamped with [`PROTOCOL`].
//! `proto-schema.json` at the crate root is the committed copy.
//!
//! `proto_schema_snapshot` regenerates the catalogue and compares it with the
//! snapshot. [`classify`] sorts each difference into breaking or additive,
//! and the test fails when a breaking change arrives without a `PROTOCOL`
//! bump, and otherwise whenever the snapshot is stale. Regenerate with
//! `UPDATE_PROTO_SCHEMA=1 cargo test -p hlctrl-priv proto_schema_snapshot`.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use schemars::Schema;
use schemars::generate::SchemaSettings;
use schemars::transform::RecursiveTransform;
use serde_json::{Map, Value, json};

use super::frame::limits;
use super::method::Method;
use super::ops::Op;
use super::stream::{STREAM_DATA, STREAM_END, STREAM_ERR, STREAM_IN, STREAM_OUT};
use super::version::PROTOCOL;
use super::wire::JSONRPC_VERSION;
use super::{
    btrfs_ops, docker_ops, fs_ops, host_ops, kube_ops, kube_write, ops, sanoid_ops, storage_ops,
    system_ops, zfs_ops,
};

/// The snapshot, relative to the crate root.
pub(crate) const SNAPSHOT_FILE: &str = "proto-schema.json";

/// The environment variable that makes the snapshot test rewrite the file.
pub(crate) const UPDATE_ENV: &str = "UPDATE_PROTO_SCHEMA";

/// Prose is not shape: a doc comment edit must not change the snapshot.
fn strip_prose(schema: &mut Schema) {
    schema.remove("description");
    schema.remove("title");
    schema.remove("examples");
}

/// `T`'s schema as the reader decodes it, every subschema inlined.
fn schema_of<T: JsonSchema>() -> Value {
    SchemaSettings::draft2020_12()
        .with(|s| {
            s.inline_subschemas = true;
            s.meta_schema = None;
        })
        .with_transform(RecursiveTransform(strip_prose as fn(&mut Schema)))
        .into_generator()
        .into_root_schema_for::<T>()
        .to_value()
}

fn op_entry<O: Op>(m: Method) -> Value
where
    O::Params: JsonSchema,
    O::Result: JsonSchema,
{
    assert_eq!(O::METHOD, m, "op type paired with the wrong method");
    json!({
        "params": schema_of::<O::Params>(),
        "result": schema_of::<O::Result>(),
    })
}

/// Pairs each method with its op type. The match is exhaustive, so a new
/// method without an entry here does not compile.
macro_rules! op_schemas {
    ($m:expr; $($module:ident::$op:ident),* $(,)?) => {
        match $m {
            $(Method::$op => op_entry::<$module::$op>($m),)*
        }
    };
}

fn op_schema(m: Method) -> Value {
    op_schemas! { m;
        ops::MetaHello, ops::MetaPolicyGet, ops::PolicySync, ops::HelperUpdate,
        ops::HelperUpdateStatus, ops::LockSession, ops::LockStatus,
        fs_ops::PathResolve, fs_ops::PathStat, fs_ops::DirList, fs_ops::DirCreate,
        fs_ops::DirRemove, fs_ops::DirRemoveTree, fs_ops::DirRename, fs_ops::FileRead, fs_ops::FileWrite, fs_ops::FileAttrs,
        fs_ops::FileRemove, fs_ops::FileRename, fs_ops::SecretSet, fs_ops::SecretEnvKeys,
        fs_ops::SecretEnvSet, fs_ops::SecretGenerate, fs_ops::SecretCopy, fs_ops::SecretList,
        fs_ops::SecretDelete, fs_ops::SecretScrub, fs_ops::SecretDirEnsure,
        zfs_ops::ZfsPools, zfs_ops::ZfsList, zfs_ops::ZfsSnapshots, zfs_ops::ZfsHolds,
        zfs_ops::ZfsDiff, zfs_ops::ZfsGet, zfs_ops::ZfsResolvePath, zfs_ops::ZfsSnapshot, zfs_ops::ZfsHold,
        zfs_ops::ZfsCreate, zfs_ops::ZfsSet, zfs_ops::ZfsInherit, zfs_ops::ZfsShare,
        zfs_ops::ZfsRollback, zfs_ops::ZfsDestroySnapshot, zfs_ops::ZfsReleaseHold,
        zfs_ops::ZfsRelease, zfs_ops::ZfsUnshare,
        zfs_ops::ZfsUnmount, zfs_ops::ZfsDestroy, zfs_ops::ZfsDestroyKeys,
        zfs_ops::ZfsRename, zfs_ops::ZfsRenameKeys,
        btrfs_ops::BtrfsFilesystems, btrfs_ops::BtrfsUsage, btrfs_ops::BtrfsSubvolumes,
        btrfs_ops::BtrfsSubvolumeShow, btrfs_ops::BtrfsSnapshot, btrfs_ops::BtrfsSnapshots,
        btrfs_ops::BtrfsSubvolumeCreate, btrfs_ops::BtrfsDestroyPreflight,
        btrfs_ops::BtrfsSubvolumeDelete, btrfs_ops::BtrfsSnapshotDelete,
        zfs_ops::ProcMounts, zfs_ops::ProcMountHolders, zfs_ops::NfsdClients,
        zfs_ops::NfsdUnlockFilesystem,
        docker_ops::DockerPs, docker_ops::DockerContainerInspect,
        docker_ops::DockerContainerDetail, docker_ops::DockerImageInspect,
        docker_ops::DockerLogs, docker_ops::DockerExec,
        docker_ops::DockerImagePrune, docker_ops::DockerImageLs, docker_ops::DockerDf,
        docker_ops::DockerNetworks, docker_ops::DockerVolumes, docker_ops::DockerContainerLabels,
        docker_ops::DockerNetworkRemove, docker_ops::DockerVolumeLs, docker_ops::DockerVolumeRemove,
        docker_ops::DockerContainerRemove,
        docker_ops::DockerCopyIn,
        docker_ops::ComposeDiscover, docker_ops::ComposeLocate, docker_ops::ComposeConfig,
        docker_ops::ComposeRun, docker_ops::ComposeBuild, docker_ops::ComposeOneshot,
        docker_ops::ComposeJobStart,
        docker_ops::ComposePs, docker_ops::ComposeBaseline, docker_ops::ComposeBaselineAdd,
        docker_ops::ComposeBaselineSet, docker_ops::ComposeBaselineRemove,
        docker_ops::ComposeBaselineForget,
        docker_ops::ComposeDrift,
        docker_ops::ComposeNetworks,
        sanoid_ops::SanoidGet, sanoid_ops::SanoidSet, sanoid_ops::SanoidRemove,
        host_ops::HostRefScan,
        storage_ops::StorageIdentify,
        system_ops::SystemStats,
        kube_ops::KubeList, kube_ops::KubePod, kube_ops::KubeLogs, kube_ops::KubeStats,
        kube_write::KubeDiff, kube_write::KubeApply, kube_write::KubeRemove, kube_write::KubeScale,
        kube_write::KubeExec, kube_write::KubeCopyIn, kube_write::KubeImage, kube_write::KubePull, kube_write::KubeImageLoad, kube_write::KubeJobStart, kube_write::KubeJobList, kube_write::KubeJobRemove,
        kube_write::KubeCreate, kube_write::KubeSecretList, kube_write::KubeSecretSet, kube_write::KubeSecretGenerate,
        kube_write::KubeSecretCopy, kube_write::KubeSecretDelete,
    }
}

/// The whole protocol as one deterministic document: object keys sorted,
/// and the order-free arrays (`required`, `enum`) sorted.
pub(crate) fn catalogue() -> Value {
    let ops: Map<String, Value> = Method::ALL
        .iter()
        .map(|m| (m.as_str().to_string(), op_schema(*m)))
        .collect();
    let doc = json!({
        "protocol": PROTOCOL,
        "framing": {
            "jsonrpc": JSONRPC_VERSION,
            "limits": {
                "request_line": limits::REQUEST_LINE,
                "client_line": limits::CLIENT_LINE,
                "stream_chunk": limits::STREAM_CHUNK,
                "response_line": limits::RESPONSE_LINE,
                "stream_in_content": limits::STREAM_IN_CONTENT,
                "stream_in_env_value": limits::STREAM_IN_ENV_VALUE,
                "stream_in_exec": limits::STREAM_IN_EXEC,
            },
            "streams": { "in": STREAM_IN, "out": STREAM_OUT, "err": STREAM_ERR },
            "notifications": {
                STREAM_DATA: schema_of::<super::stream::StreamDataParams>(),
                STREAM_END: schema_of::<super::stream::StreamEndParams>(),
            },
        },
        "error": schema_of::<super::error::ErrorObject>(),
        "ops": ops,
    });
    canonical(doc, None)
}

/// Sort object keys, and the members of `required` and `enum` arrays.
fn canonical(v: Value, key: Option<&str>) -> Value {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| {
                    let v = canonical(v, Some(&k));
                    (k, v)
                })
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(items) => {
            let mut items: Vec<Value> = items.into_iter().map(|i| canonical(i, None)).collect();
            if matches!(key, Some("required" | "enum")) {
                items.sort_by_key(|i| i.to_string());
            }
            Value::Array(items)
        }
        other => other,
    }
}

/// The catalogue as the snapshot file holds it.
pub(crate) fn render(doc: &Value) -> String {
    let mut s = serde_json::to_string_pretty(doc).expect("a JSON value serializes");
    s.push('\n');
    s
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

/// The differences between two catalogues, by compatibility.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Diff {
    pub breaking: Vec<String>,
    pub additive: Vec<String>,
}

/// Which side reads a schema decides what a change to it breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    /// The helper reads it: a new optional member or a new enum variant is
    /// additive; a new required member is breaking.
    Params,
    /// The client reads it: a new member is additive; a new enum variant,
    /// or a member that may now be absent, is breaking.
    Result,
}

impl Diff {
    fn breaking(&mut self, path: &str, what: &str) {
        self.breaking.push(format!("{path}: {what}"));
    }
    fn additive(&mut self, path: &str, what: &str) {
        self.additive.push(format!("{path}: {what}"));
    }
    /// A change of `role`'s that is additive for the helper's reader and
    /// breaking for the client's.
    fn reader_dependent(&mut self, role: Role, path: &str, what: &str) {
        match role {
            Role::Params => self.additive(path, what),
            Role::Result => self.breaking(path, what),
        }
    }
}

/// Classify every difference between the `old` and `new` catalogues. The
/// `protocol` stamp is not compared. Anything not recognised as additive is
/// breaking.
pub(crate) fn classify(old: &Value, new: &Value) -> Diff {
    let mut d = Diff::default();
    let empty = Map::new();
    let obj = |v: &'_ Value| v.as_object().cloned().unwrap_or_default();
    let (o, n) = (obj(old), obj(new));
    let keys: BTreeSet<&String> = o.keys().chain(n.keys()).collect();
    for k in keys {
        let (ov, nv) = (o.get(k), n.get(k));
        match k.as_str() {
            "protocol" => {}
            "ops" => {
                let oo = ov.and_then(Value::as_object).unwrap_or(&empty);
                let no = nv.and_then(Value::as_object).unwrap_or(&empty);
                classify_ops(oo, no, &mut d);
            }
            // The error object is read by the client, whose kind decoding
            // falls back to `unrecognized`: a new kind or `data` member is
            // additive, as for params.
            "error" => match (ov, nv) {
                (Some(ov), Some(nv)) => schema_diff(ov, nv, "error", Role::Params, &mut d),
                _ => d.breaking("error", "error object schema added or removed"),
            },
            _ => {
                if ov != nv {
                    d.breaking(k, "framing changed");
                }
            }
        }
    }
    d
}

fn classify_ops(old: &Map<String, Value>, new: &Map<String, Value>, d: &mut Diff) {
    for (name, ov) in old {
        let Some(nv) = new.get(name) else {
            d.breaking(name, "op removed");
            continue;
        };
        for (part, role) in [("params", Role::Params), ("result", Role::Result)] {
            let path = format!("{name} {part}");
            match (ov.get(part), nv.get(part)) {
                (Some(o), Some(n)) => schema_diff(o, n, &path, role, d),
                _ => d.breaking(&path, "schema missing"),
            }
        }
    }
    for name in new.keys().filter(|n| !old.contains_key(*n)) {
        d.additive(name, "op added");
    }
}

/// Keywords [`schema_diff`] understands; every other keyword must be equal.
const STRUCTURAL: &[&str] = &[
    "properties",
    "required",
    "enum",
    "oneOf",
    "anyOf",
    "items",
    "additionalProperties",
];

fn schema_diff(old: &Value, new: &Value, path: &str, role: Role, d: &mut Diff) {
    if old == new {
        return;
    }
    let (Some(o), Some(n)) = (old.as_object(), new.as_object()) else {
        d.breaking(path, "type changed");
        return;
    };
    let keys: BTreeSet<&String> = o.keys().chain(n.keys()).collect();
    for k in keys.iter().filter(|k| !STRUCTURAL.contains(&k.as_str())) {
        if o.get(*k) != n.get(*k) {
            d.breaking(path, &format!("`{k}` changed"));
        }
    }
    properties_diff(o, n, path, role, d);
    enum_diff(o.get("enum"), n.get("enum"), path, role, d);
    for k in ["oneOf", "anyOf"] {
        variants_diff(o.get(k), n.get(k), &format!("{path} {k}"), role, d);
    }
    for k in ["items", "additionalProperties"] {
        match (o.get(k), n.get(k)) {
            (Some(ov), Some(nv)) => schema_diff(ov, nv, &format!("{path}[{k}]"), role, d),
            (None, None) => {}
            _ => d.breaking(path, &format!("`{k}` added or removed")),
        }
    }
}

fn string_set(v: Option<&Value>) -> BTreeSet<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn properties_diff(
    o: &Map<String, Value>,
    n: &Map<String, Value>,
    path: &str,
    role: Role,
    d: &mut Diff,
) {
    let empty = Map::new();
    let op = o
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let np = n
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let or = string_set(o.get("required"));
    let nr = string_set(n.get("required"));
    // A required name with no property schema is not something this
    // classifier models.
    let stray = |p: &Map<String, Value>, r: &BTreeSet<String>| -> BTreeSet<String> {
        r.iter().filter(|x| !p.contains_key(*x)).cloned().collect()
    };
    if stray(op, &or) != stray(np, &nr) {
        d.breaking(path, "required members without a schema changed");
    }
    for (p, os) in op {
        let ppath = format!("{path}.{p}");
        let Some(ns) = np.get(p) else {
            d.breaking(&ppath, "property removed");
            continue;
        };
        schema_diff(os, ns, &ppath, role, d);
        match (or.contains(p), nr.contains(p), role) {
            (false, true, Role::Params) => d.breaking(&ppath, "param became required"),
            (false, true, Role::Result) => d.additive(&ppath, "property became required"),
            (true, false, Role::Params) => d.additive(&ppath, "param became optional"),
            (true, false, Role::Result) => d.breaking(&ppath, "property became optional"),
            _ => {}
        }
    }
    for p in np.keys().filter(|p| !op.contains_key(*p)) {
        let ppath = format!("{path}.{p}");
        match (role, nr.contains(p)) {
            (Role::Params, true) => d.breaking(&ppath, "new required param"),
            (Role::Params, false) => d.additive(&ppath, "new optional param"),
            (Role::Result, _) => d.additive(&ppath, "new property"),
        }
    }
}

fn enum_diff(o: Option<&Value>, n: Option<&Value>, path: &str, role: Role, d: &mut Diff) {
    match (o, n) {
        (None, None) => {}
        (Some(_), Some(_)) => {
            let (os, ns) = (string_set(o), string_set(n));
            for v in os.difference(&ns) {
                d.breaking(path, &format!("enum value `{v}` removed"));
            }
            for v in ns.difference(&os) {
                d.reader_dependent(role, path, &format!("enum value `{v}` added"));
            }
        }
        _ => d.breaking(path, "`enum` added or removed"),
    }
}

/// A key matching a `oneOf`/`anyOf` variant across versions: its constant,
/// its tag property's constant, its single externally-tagged property, or
/// `null`; else its position.
fn variant_key(v: &Value, index: usize) -> String {
    if let Some(c) = v.get("const") {
        return format!("const {c}");
    }
    if let Some(e) = v.get("enum").and_then(Value::as_array)
        && e.len() == 1
    {
        return format!("const {}", e[0]);
    }
    if v.get("type").and_then(Value::as_str) == Some("null") {
        return "null".to_string();
    }
    if let Some(props) = v.get("properties").and_then(Value::as_object) {
        if let Some((p, c)) = props
            .iter()
            .find_map(|(p, s)| s.get("const").map(|c| (p, c)))
        {
            return format!("{p}={c}");
        }
        let req = string_set(v.get("required"));
        if props.len() == 1 && req.len() == 1 && props.contains_key(req.iter().next().unwrap()) {
            return format!("tag {}", req.iter().next().unwrap());
        }
    }
    format!("#{index}")
}

fn keyed(list: &[Value]) -> Option<BTreeMap<String, &Value>> {
    let mut out = BTreeMap::new();
    for (i, v) in list.iter().enumerate() {
        if out.insert(variant_key(v, i), v).is_some() {
            return None;
        }
    }
    Some(out)
}

fn variants_diff(o: Option<&Value>, n: Option<&Value>, path: &str, role: Role, d: &mut Diff) {
    let (ol, nl) = match (o, n) {
        (None, None) => return,
        (Some(Value::Array(ol)), Some(Value::Array(nl))) => (ol, nl),
        _ => {
            d.breaking(path, "variants added or removed");
            return;
        }
    };
    let (Some(ok), Some(nk)) = (keyed(ol), keyed(nl)) else {
        d.breaking(path, "variants changed");
        return;
    };
    for (k, ov) in &ok {
        match nk.get(k) {
            Some(nv) => schema_diff(ov, nv, &format!("{path}[{k}]"), role, d),
            None => d.breaking(path, &format!("variant {k} removed")),
        }
    }
    for k in nk.keys().filter(|k| !ok.contains_key(*k)) {
        d.reader_dependent(role, path, &format!("variant {k} added"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_path() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(SNAPSHOT_FILE)
    }

    /// The snapshot check: see the module docs.
    #[test]
    fn proto_schema_snapshot() {
        let new = catalogue();
        let rendered = render(&new);
        let committed = include_str!("../../proto-schema.json");
        if committed == rendered {
            return;
        }
        let old: Value = serde_json::from_str(committed).expect("the snapshot is JSON");
        let old_protocol = old.get("protocol").and_then(Value::as_u64);
        let diff = classify(&old, &new);
        let regen = format!("{UPDATE_ENV}=1 cargo test -p hlctrl-priv proto_schema_snapshot");
        // Checked before the regeneration too: regenerating is the fix for a
        // stale snapshot, and must not be a way past an unbumped break.
        if !diff.breaking.is_empty() && old_protocol == Some(u64::from(PROTOCOL)) {
            panic!(
                "breaking protocol change(s) at PROTOCOL {PROTOCOL}:\n  - {}\n\
                 Bump PROTOCOL in crates/hlctrl-priv/src/proto/version.rs, then \
                 regenerate the snapshot: {regen}",
                diff.breaking.join("\n  - ")
            );
        }
        if std::env::var_os(UPDATE_ENV).is_some_and(|v| v == "1") {
            // A test fixture write: the committed snapshot is regenerated
            // on request only.
            #[allow(clippy::disallowed_methods)]
            std::fs::write(snapshot_path(), &rendered).expect("write the snapshot");
            return;
        }
        let all: Vec<&String> = diff.breaking.iter().chain(&diff.additive).collect();
        panic!(
            "snapshot out of date: run with {UPDATE_ENV}=1 ({regen}) and commit {SNAPSHOT_FILE}.\n\
             Changes:\n  - {}",
            all.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n  - ")
        );
    }

    /// `Method::takes_role` is exactly the set of ops whose params require
    /// `role`, so a request of any of them without one fails to decode.
    #[test]
    fn role_is_required_exactly_where_takes_role_says() {
        let doc = catalogue();
        for m in Method::ALL {
            let required = doc["ops"][m.as_str()]["params"]["required"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            assert_eq!(
                required.contains(&json!("role")),
                m.takes_role(),
                "{m}: params require role iff takes_role"
            );
        }
    }

    /// A request that names everything but `role` is a `schema` error with
    /// field `role`.
    #[test]
    fn a_missing_role_is_a_schema_error_naming_role() {
        use super::super::error::ErrorKind;
        use super::super::ops::parse_params;
        fn missing<P: serde::de::DeserializeOwned + std::fmt::Debug>(params: Value) {
            let Value::Object(mut map) = params else {
                panic!("params are an object")
            };
            map.insert("role".into(), json!("admin"));
            parse_params::<P>(Some(map.clone())).expect("decodes with a role");
            map.remove("role");
            let e = parse_params::<P>(Some(map)).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Schema);
            assert_eq!(e.data["field"], json!("role"), "{e:?}");
        }
        let path = json!({"root": "data", "rel": "app/compose.yaml"});
        missing::<docker_ops::PsParams>(json!({"project": "app"}));
        missing::<docker_ops::RunParams>(json!({"project": "app", "verb": "up"}));
        missing::<docker_ops::LogsParams>(json!({"container": "app-web-1", "tail": 10}));
        missing::<docker_ops::ContainerParams>(json!({"container": "app-web-1"}));
        missing::<fs_ops::FileReadParams>(json!({"path": path, "max_bytes": 1024}));
        missing::<fs_ops::PathStatParams>(json!({"path": path}));
        missing::<zfs_ops::ZfsSetParams>(
            json!({"dataset": "tank/app", "prop": "compression", "value": "lz4"}),
        );
        missing::<zfs_ops::DatasetParams>(json!({"dataset": "tank/app"}));
        missing::<btrfs_ops::BtrfsSubvolumeParams>(json!({"subvolume": path}));
    }

    /// Every op that takes a role refuses an unknown member beside it.
    #[test]
    fn a_role_does_not_open_the_params_to_unknown_members() {
        let doc = catalogue();
        for m in Method::ALL.iter().filter(|m| m.takes_role()) {
            assert_eq!(
                doc["ops"][m.as_str()]["params"]["additionalProperties"],
                json!(false),
                "{m}"
            );
        }
    }

    #[test]
    fn catalogue_names_every_method() {
        let doc = catalogue();
        let ops = doc["ops"].as_object().unwrap();
        assert_eq!(ops.len(), Method::ALL.len());
        for m in Method::ALL {
            assert!(ops.contains_key(m.as_str()), "{m}");
        }
    }

    fn obj(props: Value, required: &[&str]) -> Value {
        json!({"type": "object", "properties": props, "required": required})
    }

    fn cat(ops: Value) -> Value {
        json!({"protocol": 1, "framing": {"jsonrpc": "2.0"}, "ops": ops})
    }

    fn op(params: Value, result: Value) -> Value {
        json!({"params": params, "result": result})
    }

    fn base() -> Value {
        cat(json!({
            "a.get": op(
                obj(json!({"name": {"type": "string"}}), &["name"]),
                obj(json!({"size": {"type": "integer"}, "kind": {"type": "string", "enum": ["dir", "file"]}}), &["size", "kind"]),
            ),
        }))
    }

    #[test]
    fn identical_is_no_diff() {
        assert_eq!(classify(&base(), &base()), Diff::default());
    }

    #[test]
    fn removed_op_is_breaking() {
        let d = classify(&base(), &cat(json!({})));
        assert_eq!(d.breaking, vec!["a.get: op removed"]);
    }

    #[test]
    fn new_op_is_additive() {
        let mut new = base();
        new["ops"]["b.list"] = op(obj(json!({}), &[]), json!({"type": "array"}));
        let d = classify(&base(), &new);
        assert!(d.breaking.is_empty(), "{d:?}");
        assert_eq!(d.additive, vec!["b.list: op added"]);
    }

    #[test]
    fn removed_result_field_is_breaking() {
        let mut new = base();
        let r = &mut new["ops"]["a.get"]["result"];
        r["properties"].as_object_mut().unwrap().remove("size");
        r["required"] = json!(["kind"]);
        let d = classify(&base(), &new);
        assert_eq!(d.breaking, vec!["a.get result.size: property removed"]);
    }

    #[test]
    fn removed_param_is_breaking() {
        let mut new = base();
        new["ops"]["a.get"]["params"] = obj(json!({}), &[]);
        let d = classify(&base(), &new);
        assert_eq!(d.breaking, vec!["a.get params.name: property removed"]);
    }

    #[test]
    fn new_required_param_is_breaking() {
        let mut new = base();
        new["ops"]["a.get"]["params"] = obj(
            json!({"name": {"type": "string"}, "devs": {"type": "array"}}),
            &["name", "devs"],
        );
        let d = classify(&base(), &new);
        assert_eq!(d.breaking, vec!["a.get params.devs: new required param"]);
    }

    #[test]
    fn new_optional_param_is_additive() {
        let mut new = base();
        new["ops"]["a.get"]["params"] = obj(
            json!({"name": {"type": "string"}, "limit": {"type": "integer"}}),
            &["name"],
        );
        let d = classify(&base(), &new);
        assert!(d.breaking.is_empty(), "{d:?}");
        assert_eq!(d.additive, vec!["a.get params.limit: new optional param"]);
    }

    #[test]
    fn new_result_field_is_additive() {
        let mut new = base();
        new["ops"]["a.get"]["result"]["properties"]["mtime"] = json!({"type": "integer"});
        let d = classify(&base(), &new);
        assert!(d.breaking.is_empty(), "{d:?}");
        assert_eq!(d.additive, vec!["a.get result.mtime: new property"]);
    }

    #[test]
    fn type_change_is_breaking() {
        let mut new = base();
        new["ops"]["a.get"]["result"]["properties"]["size"] = json!({"type": "string"});
        let d = classify(&base(), &new);
        assert_eq!(d.breaking, vec!["a.get result.size: `type` changed"]);
    }

    #[test]
    fn result_field_made_optional_is_breaking() {
        let mut new = base();
        new["ops"]["a.get"]["result"]["required"] = json!(["kind"]);
        let d = classify(&base(), &new);
        assert_eq!(
            d.breaking,
            vec!["a.get result.size: property became optional"]
        );
    }

    #[test]
    fn enum_variants_by_reader() {
        let mut new = base();
        new["ops"]["a.get"]["result"]["properties"]["kind"]["enum"] =
            json!(["dir", "file", "symlink"]);
        let d = classify(&base(), &new);
        assert_eq!(
            d.breaking,
            vec!["a.get result.kind: enum value `symlink` added"]
        );

        let p = |e: Value| {
            cat(json!({"a.get": op(
                obj(json!({"mode": {"type": "string", "enum": e}}), &["mode"]),
                json!({"type": "null"}),
            )}))
        };
        let d = classify(&p(json!(["ex"])), &p(json!(["ex", "sh"])));
        assert!(d.breaking.is_empty(), "{d:?}");
        assert_eq!(d.additive, vec!["a.get params.mode: enum value `sh` added"]);
        let d = classify(&p(json!(["ex", "sh"])), &p(json!(["ex"])));
        assert_eq!(
            d.breaking,
            vec!["a.get params.mode: enum value `sh` removed"]
        );
    }

    #[test]
    fn framing_change_is_breaking() {
        let mut new = base();
        new["framing"]["jsonrpc"] = json!("3.0");
        let d = classify(&base(), &new);
        assert_eq!(d.breaking, vec!["framing: framing changed"]);
    }

    #[test]
    fn unrecognised_keyword_change_is_breaking() {
        let mut new = base();
        new["ops"]["a.get"]["params"]["properties"]["name"]["maxLength"] = json!(8);
        let d = classify(&base(), &new);
        assert_eq!(d.breaking, vec!["a.get params.name: `maxLength` changed"]);
    }
}
