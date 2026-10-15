//! Typed params and results, one [`Op`] per catalogue entry.
//!
//! Each op is a unit type naming its [`Method`] and its params and result
//! types, so a call site cannot pair a method with the wrong shapes. Later
//! segments add an `Op` per catalogue entry as they implement it.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

use super::digest::OpDigest;
use super::error::HelperError;
use super::method::Method;

/// One op: its method and its params and result shapes.
pub trait Op {
    const METHOD: Method;
    type Params: Serialize + DeserializeOwned + Send + Sync;
    type Result: Serialize + DeserializeOwned + Send;

    /// The most an input stream of this op may total (§4.4).
    const INPUT_MAX: u64 = super::frame::limits::STREAM_IN_CONTENT;

    /// The input stream (stream 0) these params declare, if the op takes
    /// one. The helper uses it to consume a stream the handler never read,
    /// so the connection stays in step (§4.2, §4.3).
    fn input_stream(_params: &Self::Params) -> Option<&super::stream::StreamIn> {
        None
    }
}

/// Params of an op that takes none. `params` may be absent or `{}`; any
/// member is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NoParams {}

/// Decode request params into `P`. Absent params decode as `{}`.
///
/// # Errors
///
/// `schema`, with `field` naming the offending member when serde reports one
/// and `params` otherwise.
pub fn parse_params<P: DeserializeOwned>(
    params: Option<Map<String, Value>>,
) -> Result<P, HelperError> {
    serde_json::from_value(Value::Object(params.unwrap_or_default())).map_err(|e| {
        let message = e.to_string();
        let field = field_in(&message).unwrap_or("params").to_string();
        HelperError::schema(&field, message)
    })
}

/// The field a serde message names: the first backquoted word after
/// "field ". Informational only — `message` carries the full text.
fn field_in(message: &str) -> Option<&str> {
    let after = &message[message.find("field `")? + "field `".len()..];
    after.get(..after.find('`')?)
}

/// Encode an op result as the response's `result` value.
///
/// # Errors
///
/// `internal` if the result does not serialize (a helper bug).
pub fn result_value<R: Serialize>(result: &R) -> Result<Value, HelperError> {
    serde_json::to_value(result)
        .map_err(|e| HelperError::internal(format!("result does not serialize: {e}")))
}

// ---------------------------------------------------------------------------
// meta.* (§11.2)
// ---------------------------------------------------------------------------

/// `meta.hello` (§4.6).
pub struct MetaHello;

impl Op for MetaHello {
    const METHOD: Method = Method::MetaHello;
    type Params = NoParams;
    type Result = HelloResult;
}

/// The protocol versions a helper speaks, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ProtocolRange {
    pub min: u32,
    pub max: u32,
}

impl ProtocolRange {
    pub fn contains(&self, v: u32) -> bool {
        self.min <= v && v <= self.max
    }
}

/// The node platform (§6.5): `nixos` when `/etc/NIXOS` exists, otherwise
/// `debian`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Debian,
    Nixos,
}

/// Which node features this helper can serve.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Features {
    pub zfs: bool,
    pub btrfs: bool,
    pub docker: bool,
    pub nfsd_unlock: bool,
}

/// `meta.hello`'s result.
///
/// `ops` is kept as strings, not [`Method`]s, so a client can read the hello
/// of a newer helper that lists ops it does not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct HelloResult {
    pub protocol: ProtocolRange,
    pub helper_version: String,
    pub platform: Platform,
    pub ops: Vec<String>,
    pub features: Features,
    /// `sha256:<hex of the policy file bytes>`.
    pub policy_digest: String,
    pub peer_uid: u32,
    /// The params and result schema digests of every op in `ops`
    /// ([`super::digest`]), by wire name. Empty from a helper that does not
    /// report them.
    #[serde(default)]
    pub op_digests: BTreeMap<String, OpDigest>,
}

impl HelloResult {
    /// Whether the helper lists `m` among its ops.
    pub fn has_op(&self, m: Method) -> bool {
        self.ops.iter().any(|o| o == m.as_str())
    }
}

/// `meta.policy_get`.
pub struct MetaPolicyGet;

impl Op for MetaPolicyGet {
    const METHOD: Method = Method::MetaPolicyGet;
    type Params = NoParams;
    type Result = PolicyGetResult;
}

/// `meta.policy_get`'s result (§11.2): the validated policy as the node
/// read it, plus its digest. The sections are the file's own serde shapes
/// ([`crate::policy::schema`]), so the controller can re-validate them with
/// [`crate::policy::Policy::from_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PolicyGetResult {
    /// `sha256:<hex of the policy file bytes>`.
    pub digest: String,
    pub peer_uid: u32,
    pub exec_into_privileged: bool,
    pub roots: std::collections::BTreeMap<super::types::RootName, crate::policy::schema::RootEntry>,
    pub fs: crate::policy::schema::FsSection,
    pub bind: crate::policy::schema::BindSection,
}

impl PolicyGetResult {
    /// The policy file this result describes, for re-validation.
    pub fn to_file(&self) -> crate::policy::schema::PolicyFile {
        crate::policy::schema::PolicyFile {
            version: crate::policy::POLICY_VERSION,
            peer_uid: self.peer_uid,
            exec_into_privileged: self.exec_into_privileged,
            roots: self.roots.clone(),
            fs: self.fs.clone(),
            bind: self.bind.clone(),
        }
    }
}

/// `policy.sync` (§11.2): bring the node's config clone up to date with its
/// origin and validate the policy file it now holds. Takes no params: the
/// clone, its remote and branch, and the credentials all come from the node.
pub struct PolicySync;

impl Op for PolicySync {
    const METHOD: Method = Method::PolicySync;
    type Params = NoParams;
    type Result = PolicySyncResult;
}

/// `policy.sync`'s result: the digest of the policy file as it reads after
/// the sync. The connection that ran the sync keeps serving the policy it
/// started with; the next connection loads this one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PolicySyncResult {
    /// `sha256:<hex of the policy file bytes>`, the form of
    /// [`PolicyGetResult::digest`].
    pub digest: String,
}

// ---------------------------------------------------------------------------
// lock.* (§11.3) — wire shapes; the helper's `lock` module validates and
// serves them.
// ---------------------------------------------------------------------------

/// `lock.session` (§4.2, §9.4). A successful call turns the connection into a
/// session.
pub struct LockSession;

impl Op for LockSession {
    const METHOD: Method = Method::LockSession;
    type Params = LockSessionParams;
    type Result = LockSessionResult;
}

/// What a lock key names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum LockKind {
    Project,
    Dataset,
}

/// `ex` is `LOCK_EX`, `sh` is `LOCK_SH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum LockMode {
    Ex,
    Sh,
}

/// A lock key (§9.2), as it travels. `name` is a `LockName` (a project
/// directory's name, `proto::types::LockName`) or a `DatasetName` in its one
/// canonical spelling, by `kind`; the helper turns it into a validated
/// `lock::LockTarget` at the handler boundary and refuses any other spelling
/// with `schema`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LockKey {
    pub kind: LockKind,
    pub name: String,
    pub mode: LockMode,
}

/// The surface that holds a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum HolderTool {
    Mcp,
    Cli,
}

/// Who holds a session's locks, for `lock.status` (§9.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Holder {
    pub tool: HolderTool,
    /// `[a-z0-9_.]`, at most 64 bytes.
    pub op: String,
    /// At most 200 bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `lock.session` params: 1..=4096 (`lock::MAX_KEYS`) distinct keys, `wait_ms` in 0..=30000.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LockSessionParams {
    pub keys: Vec<LockKey>,
    pub wait_ms: u32,
    pub holder: Holder,
}

/// `lock.session`'s result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct LockSessionResult {
    pub held: Vec<LockKey>,
    pub since: String,
}

/// `lock.status` (§9.5): every held flock, read from `/proc/locks`. Never
/// takes a lock.
pub struct LockStatus;

impl Op for LockStatus {
    const METHOD: Method = Method::LockStatus;
    type Params = LockStatusParams;
    type Result = Vec<LockHolder>;
}

/// A lock key without its mode: what `lock.status` filters on and reports.
/// `name` is a `LockName` or a `DatasetName` by `kind`, as in [`LockKey`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LockRef {
    pub kind: LockKind,
    pub name: String,
}

/// `lock.status` params: an optional filter of 1..=4096 keys. Absent, every
/// held lock is reported.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LockStatusParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<LockRef>>,
}

/// One held flock (§9.5). Also the shape of a `locked` error's
/// `data.holders`.
///
/// `peer_uid`, `holder` and `since` come from the holder's record and are
/// absent when there is none (the process is not an `hlctrl-priv`, or it is
/// between taking the lock and writing its record). `holder` is also absent
/// for an op that took its own keys outside a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct LockHolder {
    pub key: LockRef,
    pub mode: LockMode,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<Holder>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::error::ErrorKind;

    #[test]
    fn no_params_accepts_absent_and_empty_only() {
        assert!(parse_params::<NoParams>(None).is_ok());
        assert!(parse_params::<NoParams>(Some(Map::new())).is_ok());
        let mut extra = Map::new();
        extra.insert("x".into(), Value::from(1));
        let e = parse_params::<NoParams>(Some(extra)).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Schema);
        assert_eq!(e.data_str("field"), Some("x"));
    }

    #[test]
    fn schema_error_names_a_missing_field() {
        let e = parse_params::<LockSessionParams>(None).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Schema);
        assert_eq!(e.data_str("field"), Some("keys"));
    }

    #[test]
    fn hello_result_reads_unknown_ops() {
        let v = serde_json::json!({
            "protocol": {"min": 1, "max": 2}, "helper_version": "9.9.9",
            "platform": "nixos", "ops": ["meta.hello", "future.op"],
            "features": {"zfs": true, "btrfs": false, "docker": true, "nfsd_unlock": false},
            "policy_digest": "sha256:00", "peer_uid": 991
        });
        let h: HelloResult = serde_json::from_value(v).unwrap();
        assert!(h.has_op(Method::MetaHello));
        assert!(!h.has_op(Method::ZfsPools));
        assert_eq!(h.platform, Platform::Nixos);
        assert!(h.op_digests.is_empty(), "absent digests read as none");
    }
}
