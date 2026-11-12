//! Versioning (§4.6).
//!
//! The protocol is one integer. Adding an op or an optional param does not
//! bump it; a breaking change to framing or to an existing op's shape does.
//!
//! The rule is enforced in tests: `proto-schema.json` at the crate root is a
//! snapshot of every op's params and result schema and of the framing,
//! stamped with [`PROTOCOL`]. The `proto_schema_snapshot` unit test (module
//! `proto::schema`) fails on a breaking difference while [`PROTOCOL`] still
//! equals the snapshot's, and on any other difference until the snapshot is
//! regenerated with
//! `UPDATE_PROTO_SCHEMA=1 cargo test -p hlctrl-priv proto_schema_snapshot`.
//!
//! What decides compatibility is whether the helper decodes what this client
//! sends and sends what this client decodes, not whether both were built from
//! the same version. That is derived from the schemas themselves: each build
//! embeds the snapshot it was compiled with, and `meta.hello` carries the
//! helper's per-op params and result digests ([`super::digest`]). Nothing is
//! maintained by hand beyond [`PROTOCOL`]. [`skew`] reports:
//!
//! - **protocol** — the client's protocol is outside the helper's
//!   `[min, max]`. Warned about.
//! - **missing ops** — the helper's `meta.hello` `ops` lacks ops of this
//!   build's catalogue ([`Method::ALL`]). Warned about; a call to one fails
//!   with the helper's typed `unsupported_operation`.
//! - **no digests** — the helper's `meta.hello` carries no `op_digests`, so
//!   no op's schemas can be compared. Warned about; calls proceed unchecked.
//! - **schema mismatch** — for an op both sides know, the helper's params or
//!   result digest differs from this build's. A params difference means the
//!   helper may reject or misread what this client sends, so the op is
//!   **refused**: the client fails the call before sending it. A result
//!   difference alone is refused for a mutating op
//!   ([`Method::is_mutating`]), since a result this client may fail to
//!   decode would arrive after the helper changed the node. For a read-only
//!   op it is refused only when this build's decoder of that result rejects
//!   unknown members somewhere in it ([`result_is_strict`]), since then even
//!   an additive change fails to decode; otherwise it is warned about.
//!   `meta.hello` itself is never refused.
//!
//! Ops whose digests match are unaffected by a mismatch elsewhere. A
//! difference of build version alone is informational: it is reported (both
//! versions are in `meta.hello` and the client's [`BUILD_VERSION`]) but never
//! warned about.

use super::digest::{OpDigest, op_digest, result_is_strict};
use super::method::Method;
use super::ops::{HelloResult, ProtocolRange};

/// The protocol this build speaks.
pub const PROTOCOL: u32 = 10;

/// The range this build's helper advertises in `meta.hello`.
pub const PROTOCOL_RANGE: ProtocolRange = ProtocolRange {
    min: PROTOCOL,
    max: PROTOCOL,
};

/// The workspace version this crate was built from: the helper reports it
/// as `helper_version`, and the client shows it beside its own.
pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");

/// One op whose schemas differ between the client and the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpSchemaMismatch {
    pub op: Method,
    /// The params digests differ (or the helper reports none for this op).
    pub params: bool,
    /// The result digests differ (or the helper reports none for this op).
    pub result: bool,
    /// The client refuses to call `op` on this helper (see the module docs).
    pub refused: bool,
}

impl OpSchemaMismatch {
    /// Which of the op's schemas differ, as text: `params`, `result` or
    /// `params and result`.
    pub fn schema_parts(&self) -> &'static str {
        schema_parts(self.params, self.result)
    }
}

/// Which schemas differ, as text: `params`, `result` or `params and result`.
/// Shared by [`OpSchemaMismatch`] and the client's refusal error.
pub fn schema_parts(params: bool, result: bool) -> &'static str {
    match (params, result) {
        (true, true) => "params and result",
        (true, false) => "params",
        _ => "result",
    }
}

impl std::fmt::Display for OpSchemaMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts = self.schema_parts();
        let verdict = if self.refused { "refused" } else { "warned" };
        write!(f, "{} ({parts}; {verdict})", self.op.as_str())
    }
}

/// An incompatibility between a client and the helper it reached. Only an
/// op of a [`SchemaMismatch`](VersionSkew::SchemaMismatch) marked `refused`
/// stops a call; everything else is warned about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionSkew {
    /// The client's protocol is outside the helper's `[min, max]`.
    Protocol { client: u32, helper: ProtocolRange },
    /// The helper does not list these ops of the client's catalogue, in
    /// catalogue order.
    MissingOps { ops: Vec<Method> },
    /// The helper's `meta.hello` carries no op schema digests.
    NoDigests,
    /// These ops, which both sides know, have differing schemas, in
    /// catalogue order.
    SchemaMismatch { ops: Vec<OpSchemaMismatch> },
}

impl VersionSkew {
    /// The ops whose schemas differ (empty for every other variant).
    pub fn mismatched_ops(&self) -> &[OpSchemaMismatch] {
        match self {
            VersionSkew::SchemaMismatch { ops } => ops,
            _ => &[],
        }
    }

    /// The ops this skew makes the client refuse.
    pub fn refused_ops(&self) -> impl Iterator<Item = &OpSchemaMismatch> {
        self.mismatched_ops().iter().filter(|o| o.refused)
    }
}

impl std::fmt::Display for VersionSkew {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VersionSkew::Protocol { client, helper } => write!(
                f,
                "client protocol {client} is outside the helper's range [{}, {}]",
                helper.min, helper.max
            ),
            VersionSkew::MissingOps { ops } => {
                let names: Vec<&str> = ops.iter().map(|m| m.as_str()).collect();
                write!(f, "the helper does not serve {}", names.join(", "))
            }
            VersionSkew::NoDigests => f.write_str(
                "the helper reports no op schema digests; its op schemas are not checked",
            ),
            VersionSkew::SchemaMismatch { ops } => {
                let list: Vec<String> = ops.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "op schemas differ from the helper's: {}",
                    list.join(", ")
                )
            }
        }
    }
}

/// Every incompatibility between a client (speaking `client_protocol`, using
/// `client_ops`, with this build's schema digests) and the helper that
/// answered `hello`. A differing `helper_version` is not one.
pub fn skew(client_protocol: u32, client_ops: &[Method], hello: &HelloResult) -> Vec<VersionSkew> {
    let mut out = Vec::new();
    if !hello.protocol.contains(client_protocol) {
        out.push(VersionSkew::Protocol {
            client: client_protocol,
            helper: hello.protocol,
        });
    }
    let missing: Vec<Method> = client_ops
        .iter()
        .copied()
        .filter(|m| !hello.has_op(*m))
        .collect();
    if !missing.is_empty() {
        out.push(VersionSkew::MissingOps { ops: missing });
    }
    if hello.op_digests.is_empty() {
        out.push(VersionSkew::NoDigests);
        return out;
    }
    let mismatched: Vec<OpSchemaMismatch> = client_ops
        .iter()
        .copied()
        .filter(|m| hello.has_op(*m))
        .filter_map(|m| op_mismatch(m, hello.op_digests.get(m.as_str())))
        .collect();
    if !mismatched.is_empty() {
        out.push(VersionSkew::SchemaMismatch { ops: mismatched });
    }
    out
}

/// How `m`'s schemas in this build compare with the helper's `theirs`
/// (absent: the helper reported none for an op it serves, so neither side
/// is known to match).
fn op_mismatch(m: Method, theirs: Option<&OpDigest>) -> Option<OpSchemaMismatch> {
    let ours = op_digest(m);
    let differs = |pick: fn(&OpDigest) -> &String| match (ours, theirs) {
        (Some(o), Some(t)) => pick(o) != pick(t),
        _ => true,
    };
    let params = differs(|d| &d.params);
    let result = differs(|d| &d.result);
    if !params && !result {
        return None;
    }
    let refused =
        m != Method::MetaHello && (params || (result && (m.is_mutating() || result_is_strict(m))));
    Some(OpSchemaMismatch {
        op: m,
        params,
        result,
        refused,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::digest::op_digests;
    use crate::proto::ops::{Features, Platform};

    fn hello(min: u32, max: u32, version: &str, ops: &[Method]) -> HelloResult {
        HelloResult {
            protocol: ProtocolRange { min, max },
            helper_version: version.into(),
            platform: Platform::Debian,
            ops: ops.iter().map(|m| m.as_str().to_string()).collect(),
            features: Features::default(),
            policy_digest: String::new(),
            peer_uid: 991,
            op_digests: ops
                .iter()
                .map(|m| (m.as_str().to_string(), op_digests()[m.as_str()].clone()))
                .collect(),
        }
    }

    fn other_digest() -> String {
        "0".repeat(64)
    }

    #[test]
    fn no_skew_when_matching() {
        assert!(skew(1, Method::ALL, &hello(1, 1, "0.2.4", Method::ALL)).is_empty());
        assert!(skew(2, Method::ALL, &hello(1, 3, "0.2.4", Method::ALL)).is_empty());
    }

    /// The same protocol, every op and the same schemas, from a different
    /// build: nothing to warn about.
    #[test]
    fn a_build_difference_alone_is_not_skew() {
        assert!(skew(1, Method::ALL, &hello(1, 1, "0.3.1", Method::ALL)).is_empty());
    }

    #[test]
    fn protocol_outside_range_is_reported() {
        assert_eq!(
            skew(2, Method::ALL, &hello(1, 1, "0.2.4", Method::ALL)),
            vec![VersionSkew::Protocol {
                client: 2,
                helper: ProtocolRange { min: 1, max: 1 }
            }]
        );
    }

    #[test]
    fn a_missing_op_is_reported_by_name() {
        let served: Vec<Method> = Method::ALL
            .iter()
            .copied()
            .filter(|m| !matches!(m, Method::DockerDf | Method::ComposePs))
            .collect();
        let s = skew(1, Method::ALL, &hello(1, 1, "0.3.0", &served));
        assert_eq!(
            s,
            vec![VersionSkew::MissingOps {
                ops: vec![Method::DockerDf, Method::ComposePs]
            }]
        );
        assert_eq!(
            s[0].to_string(),
            "the helper does not serve docker.df, compose.ps"
        );
    }

    /// An op the helper lists that this client does not know is not skew:
    /// a newer helper may serve more.
    #[test]
    fn an_extra_helper_op_is_not_skew() {
        let mut h = hello(1, 1, "9.0.0", Method::ALL);
        h.ops.push("some.future_op".into());
        h.op_digests.insert(
            "some.future_op".into(),
            OpDigest {
                params: other_digest(),
                result: other_digest(),
            },
        );
        assert!(skew(1, Method::ALL, &h).is_empty());
    }

    #[test]
    fn a_hello_without_digests_is_no_digests() {
        let mut h = hello(PROTOCOL, PROTOCOL, "0.3.4", Method::ALL);
        h.op_digests.clear();
        let s = skew(PROTOCOL, Method::ALL, &h);
        assert_eq!(s, vec![VersionSkew::NoDigests]);
        assert_eq!(s[0].refused_ops().count(), 0, "calls proceed unchecked");
    }

    /// A differing params digest refuses that op and only that op.
    #[test]
    fn differing_params_refuse_only_that_op() {
        let mut h = hello(PROTOCOL, PROTOCOL, "0.3.4", Method::ALL);
        h.op_digests.get_mut("nfsd.clients").unwrap().params = other_digest();
        let s = skew(PROTOCOL, Method::ALL, &h);
        let want = OpSchemaMismatch {
            op: Method::NfsdClients,
            params: true,
            result: false,
            refused: true,
        };
        assert_eq!(
            s,
            vec![VersionSkew::SchemaMismatch {
                ops: vec![want.clone()]
            }]
        );
        let refused: Vec<&OpSchemaMismatch> = s[0].refused_ops().collect();
        assert_eq!(refused, vec![&want]);
        assert_eq!(
            s[0].to_string(),
            "op schemas differ from the helper's: nfsd.clients (params; refused)"
        );
    }

    /// A result-only difference on a mutating op is refused even where this
    /// build's result decoder tolerates unknown members: the helper would
    /// have acted before the client failed to decode.
    #[test]
    fn a_result_difference_refuses_a_mutating_op() {
        let m = *Method::ALL
            .iter()
            .find(|m| m.is_mutating() && !result_is_strict(**m))
            .expect("a mutating op with a tolerant result decoder");
        let mut h = hello(PROTOCOL, PROTOCOL, "0.9.0", Method::ALL);
        h.op_digests.get_mut(m.as_str()).unwrap().result = other_digest();
        let s = skew(PROTOCOL, Method::ALL, &h);
        assert_eq!(
            s,
            vec![VersionSkew::SchemaMismatch {
                ops: vec![OpSchemaMismatch {
                    op: m,
                    params: false,
                    result: true,
                    refused: true,
                }]
            }]
        );
    }

    /// For a read-only op, a result-only difference is a warning where this
    /// build's result decoder tolerates unknown members, and a refusal where
    /// it does not.
    #[test]
    fn a_read_only_result_difference_refuses_only_a_strict_decoder() {
        assert!(!Method::DockerPs.is_mutating() && !Method::MetaPolicyGet.is_mutating());
        assert!(!result_is_strict(Method::DockerPs));
        assert!(result_is_strict(Method::MetaPolicyGet));
        let mut h = hello(PROTOCOL, PROTOCOL, "0.9.0", Method::ALL);
        h.op_digests.get_mut("docker.ps").unwrap().result = other_digest();
        h.op_digests.get_mut("meta.policy_get").unwrap().result = other_digest();
        let s = skew(PROTOCOL, Method::ALL, &h);
        let [VersionSkew::SchemaMismatch { ops }] = s.as_slice() else {
            panic!("{s:?}");
        };
        assert_eq!(ops.len(), 2, "{ops:?}");
        let by_op = |m: Method| ops.iter().find(|o| o.op == m).unwrap();
        assert!(!by_op(Method::DockerPs).params);
        assert!(!by_op(Method::DockerPs).refused);
        assert!(by_op(Method::MetaPolicyGet).refused);
        assert_eq!(
            by_op(Method::DockerPs).to_string(),
            "docker.ps (result; warned)"
        );
    }

    /// `meta.hello` is how a client learns all this: never refused.
    #[test]
    fn meta_hello_is_never_refused() {
        let mut h = hello(PROTOCOL, PROTOCOL, "0.9.0", Method::ALL);
        h.op_digests.get_mut("meta.hello").unwrap().params = other_digest();
        let s = skew(PROTOCOL, Method::ALL, &h);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].refused_ops().count(), 0, "{s:?}");
    }

    /// A served op with no digest, from a helper that reports digests, is
    /// not known to match: refused. An op the helper does not serve is only
    /// missing.
    #[test]
    fn a_served_op_without_a_digest_is_refused() {
        let served: Vec<Method> = Method::ALL
            .iter()
            .copied()
            .filter(|m| *m != Method::DockerDf)
            .collect();
        let mut h = hello(PROTOCOL, PROTOCOL, "0.9.0", &served);
        h.op_digests.remove("zfs.list");
        let s = skew(PROTOCOL, Method::ALL, &h);
        assert_eq!(
            s,
            vec![
                VersionSkew::MissingOps {
                    ops: vec![Method::DockerDf]
                },
                VersionSkew::SchemaMismatch {
                    ops: vec![OpSchemaMismatch {
                        op: Method::ZfsList,
                        params: true,
                        result: true,
                        refused: true,
                    }]
                }
            ]
        );
    }
}
