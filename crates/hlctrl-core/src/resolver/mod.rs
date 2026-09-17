//! Resolver: hlctrl-mcp's client to the operator's `secrets-agent` daemon.
//!
//! hlctrl-mcp runs in a container on the MCP host and must resolve
//! `op://vault/item/field` references and TOTP codes without ever holding
//! 1Password credentials at rest. It reaches the operator's `secrets-agent`
//! daemon over a unix socket that the operator's own machine reverse-forwards
//! onto the MCP host; the agent never sees the plaintext, only the reference.
//! See `docs/file-management-design.md` §6 for the full flow (reverse tunnel,
//! single-active-resolver eviction, error taxonomy) and
//! `secrets-agent/docs/DESIGN.md` for the daemon's own cache/TTL and error
//! semantics.
//!
//! - [`proto`] — vendored wire types mirroring `secrets-agent::proto`, and framing.
//! - [`client`] — `fetch()`: dial the forwarded socket, send one request, get one value.
//! - [`registry`] — tracks the single active resolver connection and its tokens.

pub mod client;
pub mod proto;
pub mod registry;

use zeroize::Zeroizing;

use crate::error::{HlError, Result};

// ---------------------------------------------------------------------------
// SecretValue
// ---------------------------------------------------------------------------

/// A secret value fetched through the resolver.
///
/// The plaintext is held in a [`zeroize::Zeroizing`] wrapper so it is
/// scrubbed from memory on drop. This type deliberately does **not**
/// implement [`serde::Serialize`] or [`std::fmt::Display`] — there must be no
/// accidental path from a `SecretValue` into a tool response, a log line, or
/// a changelog entry. [`std::fmt::Debug`] is implemented by hand as a fixed
/// redacted placeholder, never the plaintext.
///
/// The plaintext is reachable only through [`SecretValue::expose`].
pub struct SecretValue(Zeroizing<String>);

impl SecretValue {
    /// Wrap a plaintext value fetched from the resolver.
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Returns the plaintext.
    ///
    /// **May be used only** to stream the value into a write that never
    /// touches argv, a tool response, a log line, or the changelog — e.g.
    /// writing it to an SSH-forwarded child process's stdin (a compose
    /// `.env` value, or a remote command that reads its secret from stdin).
    ///
    /// **Must never** be placed into: an [`HlError`] variant or any other
    /// error text, a `tracing` log line, an MCP tool response, a changelog
    /// entry, or a process argument vector. A caller that needs to hand this
    /// to `std::process::Command` or SSH must do so via a stdin write, never
    /// a command-line argument.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretValue(***)")
    }
}

// ---------------------------------------------------------------------------
// OpRef
// ---------------------------------------------------------------------------

/// The `?attribute=` suffix on an `op://` reference.
///
/// `secrets-agent`'s wire format has no attribute concept of its own, so
/// this crate encodes it into the field string it sends over
/// [`proto::ClientRequest::Get`] (see [`OpRef`]'s use in
/// [`client::fetch`]): `op read op://vault/item/field?attribute=otp` is the
/// documented 1Password CLI syntax for "the current TOTP code" rather than
/// the seed stored in the field.
///
/// **OTP fetches must never be cached.** A code is only valid for its
/// window; callers must not memoize a [`SecretValue`] produced from an
/// `Attribute::Otp` reference, and must always issue a fresh fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribute {
    Otp,
}

/// A parsed `op://vault/item/field` reference, with an optional
/// `?attribute=otp` suffix for fetching a live TOTP code instead of the
/// field's stored value.
///
/// `field` may itself contain `/` — 1Password supports nested sections
/// (`op://vault/item/section/field`), and `secrets-agent`'s own parser
/// tolerates this by joining everything after `item` (see
/// `secrets-agent/src/registry.rs:36-91`); this type does the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpRef {
    pub vault: String,
    pub item: String,
    pub field: String,
    pub attribute: Option<Attribute>,
}

impl OpRef {
    /// Parse `op://vault/item/field` or `op://vault/item/field?attribute=otp`.
    ///
    /// Rejects:
    /// - a missing/wrong `op://` scheme
    /// - fewer than 3 non-empty `/`-separated path segments, or any empty one
    ///   (empty vault, item, or field)
    /// - a `..` substring anywhere in the path (traversal; mirrors
    ///   `secrets-agent`'s own conservative substring check rather than only
    ///   an exact `..` segment — `secrets-agent/src/registry.rs:47-57`)
    /// - any ASCII control byte
    /// - any glob/wildcard character (`* ? [ ]`) in the path — stricter than
    ///   `secrets-agent`'s own parser, which does not check for these;
    ///   belt-and-suspenders since this reference also travels through this
    ///   crate's own handling
    /// - any query string other than exactly `attribute=otp`
    pub fn parse(s: &str) -> Result<Self> {
        let invalid = |message: String| HlError::InvalidInput { message };

        // Split off the optional `?attribute=otp` suffix before any other
        // validation, mirroring how `op read` treats it as a modifier on the
        // reference rather than part of the path. Since this consumes only
        // the *first* `?`, any additional `?` ends up inside `query` and
        // fails the exact-match check below rather than silently truncating.
        let mut halves = s.splitn(2, '?');
        let path = halves.next().unwrap_or("");
        let query = halves.next();

        let attribute = match query {
            None => None,
            Some("attribute=otp") => Some(Attribute::Otp),
            Some(other) => {
                return Err(invalid(format!(
                    "op reference '{s}' has an unsupported query '{other}' \
                     (only '?attribute=otp' is supported)"
                )));
            }
        };

        if path.contains("..") {
            return Err(invalid(format!(
                "op reference '{s}' contains '..', which is not allowed"
            )));
        }
        if path.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(invalid(format!(
                "op reference '{s}' contains a control character"
            )));
        }
        if path.chars().any(|c| matches!(c, '*' | '?' | '[' | ']')) {
            return Err(invalid(format!(
                "op reference '{s}' contains a wildcard character"
            )));
        }

        let rest = path
            .strip_prefix("op://")
            .ok_or_else(|| invalid(format!("op reference '{s}' must start with 'op://'")))?;

        let segments: Vec<&str> = rest.split('/').collect();
        if segments.len() < 3 || segments.iter().any(|seg| seg.is_empty()) {
            return Err(invalid(format!(
                "op reference '{s}' must be of the form op://<vault>/<item>/<field> \
                 (at least 3 non-empty segments)"
            )));
        }

        Ok(OpRef {
            vault: segments[0].to_string(),
            item: segments[1].to_string(),
            field: segments[2..].join("/"),
            attribute,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_valid_ref() {
        let r = OpRef::parse("op://vault/n8n/api_key").expect("should parse");
        assert_eq!(r.vault, "homelab");
        assert_eq!(r.item, "n8n");
        assert_eq!(r.field, "api_key");
        assert_eq!(r.attribute, None);
    }

    #[test]
    fn parses_a_nested_field_path() {
        let r = OpRef::parse("op://vault/postgres/section/password").expect("should parse");
        assert_eq!(r.vault, "homelab");
        assert_eq!(r.item, "postgres");
        assert_eq!(r.field, "section/password");
    }

    #[test]
    fn parses_the_otp_attribute() {
        let r = OpRef::parse("op://vault/n8n/otp?attribute=otp").expect("should parse");
        assert_eq!(r.field, "otp");
        assert_eq!(r.attribute, Some(Attribute::Otp));
    }

    #[test]
    fn rejects_missing_scheme() {
        assert!(OpRef::parse("homelab/n8n/api_key").is_err());
    }

    #[test]
    fn rejects_wrong_scheme() {
        assert!(OpRef::parse("http://homelab/n8n/api_key").is_err());
    }

    #[test]
    fn rejects_too_few_segments() {
        assert!(OpRef::parse("op://vault/n8n").is_err());
    }

    #[test]
    fn rejects_empty_vault() {
        assert!(OpRef::parse("op:///n8n/api_key").is_err());
    }

    #[test]
    fn rejects_empty_item() {
        assert!(OpRef::parse("op://vault//api_key").is_err());
    }

    #[test]
    fn rejects_empty_field() {
        assert!(OpRef::parse("op://vault/n8n/").is_err());
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(OpRef::parse("op://vault/../n8n/api_key").is_err());
        assert!(OpRef::parse("op://vault/n8n/..").is_err());
    }

    #[test]
    fn rejects_control_characters() {
        assert!(OpRef::parse("op://vault/n8n/api\u{0}key").is_err());
    }

    #[test]
    fn rejects_wildcard_characters() {
        assert!(OpRef::parse("op://vault/n8n/api*key").is_err());
        assert!(OpRef::parse("op://vault/n8n/api[0]key").is_err());
    }

    #[test]
    fn rejects_unsupported_query() {
        assert!(OpRef::parse("op://vault/n8n/api_key?attribute=password").is_err());
        assert!(OpRef::parse("op://vault/n8n/api_key?foo=bar").is_err());
    }

    #[test]
    fn secret_value_debug_is_redacted() {
        let v = SecretValue::new("super-secret-value".to_string());
        let debug_str = format!("{v:?}");
        assert!(
            !debug_str.contains("super-secret-value"),
            "got: {debug_str}"
        );
        assert!(debug_str.contains("SecretValue"), "got: {debug_str}");
    }

    #[test]
    fn secret_value_expose_returns_plaintext() {
        let v = SecretValue::new("super-secret-value".to_string());
        assert_eq!(v.expose(), "super-secret-value");
    }
}
