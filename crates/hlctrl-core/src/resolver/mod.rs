//! Resolver: turns an `op://vault/item/field` reference into its value.
//!
//! hlctrl-mcp holds a 1Password **service-account** token scoped to the vaults
//! it may read, and resolves references itself by running the 1Password CLI.
//! The agent supplies a pointer, never a value, and there is no read
//! counterpart — the plaintext lives only in a [`SecretValue`] between the CLI
//! and the node's stdin, and never reaches a response, a log, an error or the
//! changelog. See
//! `docs/decisions/service-account-secrets-and-client-approval.md` §2.
//!
//! - [`OpRef`] — the parsed, validated reference. Rejects traversal, control
//!   bytes, globs and any query string.
//! - [`SecretValue`] — a zeroizing wrapper with no `Display` or `Serialize`.
//! - [`op_cli`] — [`op_cli::OpResolver::fetch`]: run `op read`, get one value.
//! - [`transform`] — derive what is stored from a fetched value (a password
//!   hash) without the plaintext leaving a [`SecretValue`].

pub mod op_cli;
#[cfg(any(test, feature = "test-support"))]
pub mod test_stub;
pub mod transform;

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

/// A parsed `op://vault/item/field` reference.
///
/// `field` may itself contain `/` — 1Password supports nested sections
/// (`op://vault/item/section/field`) — so everything after `item` is joined
/// and handed to `op` as one field path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpRef {
    pub vault: String,
    pub item: String,
    pub field: String,
}

impl OpRef {
    /// Render back to `op://vault/item/field`.
    ///
    /// Lives on the type that validated the parts so the round trip cannot
    /// drift from the parse. The result always begins `op://`, which is what
    /// makes it unreadable as a command-line flag. This is a *value* destined
    /// for an argv slot, never a shell string — see
    /// [`crate::resolver::op_cli`].
    pub fn to_uri(&self) -> String {
        format!("op://{}/{}/{}", self.vault, self.item, self.field)
    }

    /// Parse `op://vault/item/field`.
    ///
    /// Rejects:
    /// - a missing/wrong `op://` scheme
    /// - fewer than 3 non-empty `/`-separated path segments, or any empty one
    ///   (empty vault, item, or field)
    /// - a `..` substring anywhere in the path — a deliberately conservative
    ///   check rather than only an exact `..` segment
    /// - any ASCII control byte
    /// - any glob/wildcard character (`* ? [ ]`) in the path. The MCP boundary
    ///   rules require rejecting wildcards rather than expanding them, and a
    ///   reference is a caller-supplied value that reaches an external
    ///   program's own argument semantics.
    /// - any query string at all — the reference has no attribute concept
    pub fn parse(s: &str) -> Result<Self> {
        let invalid = |message: String| HlError::InvalidInput { message };

        // Split off any `?...` suffix before any other validation so a
        // trailing query string is rejected with a clear message rather than
        // being folded into the path segments below.
        let mut halves = s.splitn(2, '?');
        let path = halves.next().unwrap_or("");
        let query = halves.next();

        if let Some(query) = query {
            return Err(invalid(format!(
                "op reference '{s}' has an unsupported query '{query}' \
                 (no query string is supported)"
            )));
        }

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
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_valid_ref() {
        let r = OpRef::parse("op://vault/item/api_key").expect("should parse");
        assert_eq!(r.vault, "vault");
        assert_eq!(r.item, "item");
        assert_eq!(r.field, "api_key");
    }

    #[test]
    fn parses_a_nested_field_path() {
        let r = OpRef::parse("op://vault/db/section/password").expect("should parse");
        assert_eq!(r.vault, "vault");
        assert_eq!(r.item, "db");
        assert_eq!(r.field, "section/password");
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
        assert!(OpRef::parse("op://vault/item").is_err());
    }

    #[test]
    fn rejects_empty_vault() {
        assert!(OpRef::parse("op:///item/api_key").is_err());
    }

    #[test]
    fn rejects_empty_item() {
        assert!(OpRef::parse("op://vault//api_key").is_err());
    }

    #[test]
    fn rejects_empty_field() {
        assert!(OpRef::parse("op://vault/item/").is_err());
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(OpRef::parse("op://vault/../n8n/api_key").is_err());
        assert!(OpRef::parse("op://vault/item/..").is_err());
    }

    #[test]
    fn rejects_control_characters() {
        assert!(OpRef::parse("op://vault/item/api\u{0}key").is_err());
    }

    #[test]
    fn rejects_wildcard_characters() {
        assert!(OpRef::parse("op://vault/item/api*key").is_err());
        assert!(OpRef::parse("op://vault/item/api[0]key").is_err());
    }

    #[test]
    fn rejects_unsupported_query() {
        assert!(OpRef::parse("op://vault/item/api_key?attribute=otp").is_err());
        assert!(OpRef::parse("op://vault/item/api_key?attribute=password").is_err());
        assert!(OpRef::parse("op://vault/item/api_key?foo=bar").is_err());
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
