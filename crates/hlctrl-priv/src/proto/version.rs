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
//! What decides compatibility is whether the helper supports what this client
//! needs, not whether both were built from the same version. So the client
//! warns on exactly two things, and proceeds on both:
//!
//! - **protocol** — the client's protocol is outside the helper's
//!   `[min, max]`;
//! - **missing ops** — the helper's `meta.hello` `ops` lacks ops of this
//!   build's catalogue ([`Method::ALL`]), which the client may call.
//!
//! A difference of build version alone is informational: it is reported (both
//! versions are in `meta.hello` and the client's [`BUILD_VERSION`]) but never
//! warned about. Nothing here refuses: the client fails only on a typed
//! `unsupported_operation` from a real call.

use super::method::Method;
use super::ops::{HelloResult, ProtocolRange};

/// The protocol this build speaks.
pub const PROTOCOL: u32 = 2;

/// The range this build's helper advertises in `meta.hello`.
pub const PROTOCOL_RANGE: ProtocolRange = ProtocolRange {
    min: PROTOCOL,
    max: PROTOCOL,
};

/// The workspace version this crate was built from: the helper reports it
/// as `helper_version`, and the client shows it beside its own.
pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");

/// An incompatibility between a client and the helper it reached. Warned
/// about, never a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionSkew {
    /// The client's protocol is outside the helper's `[min, max]`.
    Protocol { client: u32, helper: ProtocolRange },
    /// The helper does not list these ops of the client's catalogue, in
    /// catalogue order.
    MissingOps { ops: Vec<Method> },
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
        }
    }
}

/// Every incompatibility between a client (speaking `client_protocol`, using
/// `client_ops`) and the helper that answered `hello`. A differing
/// `helper_version` is not one.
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
    out
}

#[cfg(test)]
mod tests {
    use super::*;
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
        }
    }

    #[test]
    fn no_skew_when_matching() {
        assert!(skew(1, Method::ALL, &hello(1, 1, "0.2.4", Method::ALL)).is_empty());
        assert!(skew(2, Method::ALL, &hello(1, 3, "0.2.4", Method::ALL)).is_empty());
    }

    /// The same protocol and every op, from a different build: nothing to
    /// warn about.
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
        assert!(skew(1, Method::ALL, &h).is_empty());
    }
}
