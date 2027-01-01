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
    pub roots: std::collections::BTreeMap<super::types::RootName, crate::policy::schema::RootEntry>,
    pub fs: crate::policy::schema::FsSection,
    /// The node's retention TTL property (`snapshots.ttl_property`, or its
    /// default), which the controller needs to tell a reserved property
    /// from an ordinary one. Absent from a helper that does not report it:
    /// the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_property: Option<super::zfs_ops::TtlProperty>,
}

impl PolicyGetResult {
    /// The policy file this result describes, for re-validation. Of the
    /// `snapshots` section it carries only `ttl_property`.
    pub fn to_file(&self) -> crate::policy::schema::PolicyFile {
        crate::policy::schema::PolicyFile {
            version: crate::policy::POLICY_VERSION,
            peer_uid: self.peer_uid,
            roots: self.roots.clone(),
            fs: self.fs.clone(),
            update: None,
            snapshots: self.ttl_property.as_ref().map(|p| {
                crate::policy::schema::SnapshotsSection {
                    ttl_property: Some(p.to_string()),
                    ..Default::default()
                }
            }),
            sanoid: None,
            kubernetes: None,
            btrfs: None,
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
// helper.* (§11.2): the helper's own binary
// ---------------------------------------------------------------------------

/// A helper release version: a strict numeric `X.Y.Z` (three decimal
/// components, no leading zero unless the component is `0`, at most 9
/// digits each; no pre-release or build suffix). Validated on decode.
/// Ordered numerically, component by component.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct HelperVersion(String);

impl HelperVersion {
    /// Parse a version.
    ///
    /// # Errors
    ///
    /// [`super::types::NameError`] naming the rule the value broke.
    pub fn parse(s: &str) -> Result<Self, super::types::NameError> {
        let refuse = |rule| super::types::NameError {
            what: "helper version",
            value: s.chars().take(128).collect(),
            rule,
        };
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 3 {
            return Err(refuse("must be X.Y.Z"));
        }
        for p in parts {
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(refuse("each component must be 1 to 9 decimal digits"));
            }
            if p.len() > 1 && p.starts_with('0') {
                return Err(refuse("a component must not have a leading zero"));
            }
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The three components.
    fn triple(&self) -> [u32; 3] {
        let mut out = [0; 3];
        for (slot, p) in out.iter_mut().zip(self.0.split('.')) {
            // At most 9 digits, validated on construction.
            *slot = p.parse().unwrap_or(u32::MAX);
        }
        out
    }
}

impl Ord for HelperVersion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.triple().cmp(&other.triple())
    }
}

impl PartialOrd for HelperVersion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl TryFrom<String> for HelperVersion {
    type Error = super::types::NameError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<HelperVersion> for String {
    fn from(v: HelperVersion) -> String {
        v.0
    }
}

impl std::fmt::Display for HelperVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `helper.update` (§11.2): install the signed release `version` of the
/// helper from the policy's `update.releases_url` (Debian), or start the
/// node's `nixos-upgrade.service` (NixOS). The request names only the
/// version: the URL, asset, file and key come from the node.
pub struct HelperUpdate;

impl Op for HelperUpdate {
    const METHOD: Method = Method::HelperUpdate;
    type Params = HelperUpdateParams;
    type Result = HelperUpdateResult;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HelperUpdateParams {
    pub version: HelperVersion,
}

/// What `helper.update` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum UpdateAction {
    /// The release was verified and installed over the binary (Debian).
    Installed,
    /// `nixos-upgrade.service` was started (NixOS).
    Started,
    /// The installed helper already is the requested version.
    Unchanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct HelperUpdateResult {
    pub platform: Platform,
    pub action: UpdateAction,
    /// The version of the helper serving this call.
    pub from: String,
    /// The requested version.
    pub to: String,
}

/// `helper.update_status` (§11.2): whether an update is in progress on the
/// node. Read-only.
pub struct HelperUpdateStatus;

impl Op for HelperUpdateStatus {
    const METHOD: Method = Method::HelperUpdateStatus;
    type Params = NoParams;
    type Result = HelperUpdateStatusResult;
}

/// The node's update state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum UpdateState {
    Idle,
    Running,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct HelperUpdateStatusResult {
    pub platform: Platform,
    pub state: UpdateState,
    /// The version of the helper serving this call.
    pub installed_version: String,
    /// On NixOS, the unit's `ActiveState`, `SubState` and `Result`.
    pub detail: Option<String>,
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
    fn helper_versions_are_strict_numeric_triples() {
        for ok in ["0.0.0", "0.3.22", "1.2.3", "10.0.999999999"] {
            assert_eq!(HelperVersion::parse(ok).unwrap().as_str(), ok);
        }
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.3-rc.1",
            "1.2.3+build",
            "v1.2.3",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1..3",
            " 1.2.3",
            "1.2.3 ",
            "1.2.3\n",
            "-1.2.3",
            "1.2.x",
            "1234567890.0.0",
            "１.2.3",
        ] {
            assert!(HelperVersion::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn helper_versions_order_numerically() {
        let v = |s| HelperVersion::parse(s).unwrap();
        assert!(v("0.3.10") > v("0.3.9"));
        assert!(v("0.10.0") > v("0.9.99"));
        assert!(v("1.0.0") > v("0.999.999"));
        assert_eq!(v("0.3.22").cmp(&v("0.3.22")), std::cmp::Ordering::Equal);
    }

    #[test]
    fn helper_update_params_validate_on_decode() {
        let params = |v: Value| parse_params::<HelperUpdateParams>(v.as_object().cloned());
        assert_eq!(
            params(serde_json::json!({"version": "0.3.23"}))
                .unwrap()
                .version
                .as_str(),
            "0.3.23"
        );
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"version": "0.3"}),
            serde_json::json!({"version": 3}),
            serde_json::json!({"version": "0.3.23", "url": "https://x"}),
        ] {
            let e = params(bad.clone()).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Schema, "{bad}");
        }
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
