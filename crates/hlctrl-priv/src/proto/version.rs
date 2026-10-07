//! Versioning (§4.6).
//!
//! The protocol is one integer. Adding an op or an optional param does not
//! bump it; a breaking change to framing or to an existing op's shape does.
//! The client warns, and proceeds, on any skew; it fails only on a typed
//! `unsupported_operation` from a real call.

use super::ops::{HelloResult, ProtocolRange};

/// The protocol this build speaks.
pub const PROTOCOL: u32 = 1;

/// The range this build's helper advertises in `meta.hello`.
pub const PROTOCOL_RANGE: ProtocolRange = ProtocolRange {
    min: PROTOCOL,
    max: PROTOCOL,
};

/// The workspace version this crate was built from: the helper reports it
/// as `helper_version`, and the client compares against it.
pub const BUILD_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A difference between a client and the helper it reached. Never a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionSkew {
    /// The client's protocol is outside the helper's `[min, max]`.
    Protocol { client: u32, helper: ProtocolRange },
    /// The helper was built from a different workspace version.
    Build { client: String, helper: String },
}

impl std::fmt::Display for VersionSkew {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VersionSkew::Protocol { client, helper } => write!(
                f,
                "client protocol {client} is outside the helper's range [{}, {}]",
                helper.min, helper.max
            ),
            VersionSkew::Build { client, helper } => {
                write!(
                    f,
                    "client version {client} differs from helper version {helper}"
                )
            }
        }
    }
}

/// Every skew between a client (`client_protocol`, `client_version`) and the
/// helper that answered `hello`.
pub fn skew(client_protocol: u32, client_version: &str, hello: &HelloResult) -> Vec<VersionSkew> {
    let mut out = Vec::new();
    if !hello.protocol.contains(client_protocol) {
        out.push(VersionSkew::Protocol {
            client: client_protocol,
            helper: hello.protocol,
        });
    }
    if hello.helper_version != client_version {
        out.push(VersionSkew::Build {
            client: client_version.to_string(),
            helper: hello.helper_version.clone(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ops::{Features, Platform};

    fn hello(min: u32, max: u32, version: &str) -> HelloResult {
        HelloResult {
            protocol: ProtocolRange { min, max },
            helper_version: version.into(),
            platform: Platform::Debian,
            ops: vec![],
            features: Features::default(),
            policy_digest: String::new(),
            peer_uid: 991,
        }
    }

    #[test]
    fn no_skew_when_matching() {
        assert!(skew(1, "0.2.4", &hello(1, 1, "0.2.4")).is_empty());
        assert!(skew(2, "0.2.4", &hello(1, 3, "0.2.4")).is_empty());
    }

    #[test]
    fn protocol_outside_range_is_reported() {
        assert_eq!(
            skew(2, "0.2.4", &hello(1, 1, "0.2.4")),
            vec![VersionSkew::Protocol {
                client: 2,
                helper: ProtocolRange { min: 1, max: 1 }
            }]
        );
    }

    #[test]
    fn version_difference_is_reported() {
        let s = skew(1, "0.2.4", &hello(1, 1, "0.2.5"));
        assert_eq!(s.len(), 1);
        assert!(matches!(&s[0], VersionSkew::Build { helper, .. } if helper == "0.2.5"));
    }
}
