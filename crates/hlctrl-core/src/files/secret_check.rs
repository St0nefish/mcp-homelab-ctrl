//! A dry run of a 1Password-backed secret write: resolve an `op://` reference
//! with the server's account and report metadata, writing nothing.
//!
//! [`secret_check`] runs what [`secret_set`](crate::files::secrets::secret_set)
//! runs between fetching the value and writing it (the transform and, for an
//! env-file key, the single-quoted-value rule), so a check that passes means a
//! later set will not fail on the reference, the transform or the key. It
//! reaches no node, takes no lock and writes no changelog entry.
//!
//! The answer is [`SecretCheck`]: whether the reference resolved, the value's
//! length in bytes and whether it is a single line. It never carries the value,
//! a hash or a prefix of it, and no error path here does either: every message
//! comes from the resolver (which never echoes `op`'s stderr) or from
//! [`check_env_value`] (which names the key, never the value).

use serde::Serialize;

use crate::error::Result;
use crate::files::secrets::{EnvKey, check_env_value};
use crate::resolver::OpRef;
use crate::resolver::op_cli::OpResolver;
use crate::resolver::transform::SecretTransform;

/// What [`secret_check`] reports about a reference. Metadata only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretCheck {
    /// The reference resolved. Always `true` in an answer: a reference that
    /// does not resolve is the resolver's error.
    pub resolved: bool,
    /// The value's length in bytes, as 1Password returned it (before any
    /// transform).
    pub length: usize,
    /// The value holds no CR and no LF. An env-file `key` needs this.
    pub single_line: bool,
}

/// Resolve `op_ref` with `resolver` and report its metadata.
///
/// `key` and `transform` are those of the `secret_set` this check precedes:
/// the transform is applied to the value, and with a `key` the stored value
/// must be one a single-quoted env value holds
/// ([`check_env_value`](crate::files::secrets::check_env_value)), the check
/// `secret_set` makes before it writes. The plaintext lives in a
/// [`SecretValue`](crate::resolver::SecretValue) that zeroizes on drop, and
/// leaves this function as a length and a flag only.
///
/// An empty value is refused for a `key`, as `secret_set` refuses it; for a
/// whole secret file `secret_set` writes it, so the check reports `length: 0`.
///
/// # Errors
///
/// The resolver's errors (`secret_backend_unavailable`,
/// `secret_backend_timeout`, `secret_backend_failed`);
/// [`HlError::SecretBackendFailed`](crate::error::HlError) when the transform
/// fails; [`HlError::InvalidInput`](crate::error::HlError) when `key` is given
/// and the stored value cannot be written as `KEY='value'`.
pub async fn secret_check(
    resolver: &OpResolver,
    op_ref: &OpRef,
    key: Option<&EnvKey>,
    transform: SecretTransform,
) -> Result<SecretCheck> {
    let value = resolver.fetch(op_ref).await?;
    let length = value.expose().len();
    let single_line = !value.expose().contains(['\r', '\n']);
    // The same step `secret_set` takes: what would be stored is what is judged.
    let stored = transform.apply(value)?;
    if let Some(key) = key {
        check_env_value(key, stored.expose())?;
    }
    Ok(SecretCheck {
        resolved: true,
        length,
        single_line,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::HlError;

    /// A resolver whose `op` prints `value`, or exits 1 when `None`.
    fn resolver(dir: &std::path::Path, value: Option<&str>) -> OpResolver {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("op-stub");
        let script = match value {
            Some(v) => {
                let file = dir.join("op-value");
                std::fs::write(&file, v).unwrap();
                format!("#!/bin/sh\nexec cat '{}'\n", file.display())
            }
            None => "#!/bin/sh\nexit 1\n".to_string(),
        };
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        OpResolver::new("token".to_string()).with_program(path)
    }

    fn op_ref() -> OpRef {
        OpRef::parse("op://vault/item/field").unwrap()
    }

    fn key() -> EnvKey {
        EnvKey::parse("DB_PASSWORD").unwrap()
    }

    #[tokio::test]
    async fn reports_length_and_line_shape_and_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let r = resolver(dir.path(), Some("CANARY-s3cret"));
        let got = secret_check(&r, &op_ref(), None, SecretTransform::None)
            .await
            .unwrap();
        assert_eq!(
            got,
            SecretCheck {
                resolved: true,
                length: 13,
                single_line: true
            }
        );
        let rendered = serde_json::to_string(&got).unwrap();
        assert!(!rendered.contains("CANARY"), "{rendered}");
    }

    #[tokio::test]
    async fn a_multi_line_value_is_reported_and_a_trailing_newline_counts() {
        let dir = tempfile::tempdir().unwrap();
        let r = resolver(dir.path(), Some("line1\nline2\n"));
        let got = secret_check(&r, &op_ref(), None, SecretTransform::None)
            .await
            .unwrap();
        assert_eq!(got.length, 12);
        assert!(!got.single_line);
    }

    #[tokio::test]
    async fn a_whole_secret_may_be_empty_and_a_key_may_not() {
        let dir = tempfile::tempdir().unwrap();
        let r = resolver(dir.path(), Some(""));
        let got = secret_check(&r, &op_ref(), None, SecretTransform::None)
            .await
            .unwrap();
        assert_eq!(got.length, 0);
        let e = secret_check(&r, &op_ref(), Some(&key()), SecretTransform::None)
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::InvalidInput { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn a_key_refuses_what_secret_set_would_refuse() {
        let dir = tempfile::tempdir().unwrap();
        for bad in ["it's", "a\\b", "two\nlines", "cr\rlf"] {
            let r = resolver(dir.path(), Some(bad));
            let e = secret_check(&r, &op_ref(), Some(&key()), SecretTransform::None)
                .await
                .unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{bad:?}: {e:?}");
            assert!(!e.to_string().contains(bad.trim()), "{e}");
        }
        // The same values are fine for a whole secret file.
        let r = resolver(dir.path(), Some("it's"));
        secret_check(&r, &op_ref(), None, SecretTransform::None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_transform_is_applied_before_the_key_is_judged() {
        // A value an env file cannot hold is a PHC string once hashed, which
        // it can: the check judges what would be stored, like `secret_set`.
        let dir = tempfile::tempdir().unwrap();
        let r = resolver(dir.path(), Some("it's\nmulti"));
        let got = secret_check(&r, &op_ref(), Some(&key()), SecretTransform::Argon2id)
            .await
            .unwrap();
        assert_eq!(got.length, 10);
        assert!(!got.single_line);
    }

    #[tokio::test]
    async fn an_unresolvable_reference_is_the_resolvers_error() {
        let dir = tempfile::tempdir().unwrap();
        let r = resolver(dir.path(), None);
        let e = secret_check(&r, &op_ref(), None, SecretTransform::None)
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::SecretBackendFailed { .. }), "{e:?}");
        assert!(!e.to_string().contains("op://"), "{e}");
    }
}
