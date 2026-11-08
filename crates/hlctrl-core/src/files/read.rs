//! Whole-file reads, with the size cap and the binary check.
//!
//! A file over [`crate::files::model::MAX_FILE_BYTES`], or whose bytes are not
//! valid UTF-8, is refused rather than truncated or lossily converted: either
//! would be written back wrong by a later edit.
//!
//! The read is the helper's `file.read`: it refuses a file over the cap
//! before sending a byte (`limit_exceeded`), and one that grows past it while
//! being read. The content arrives on its own stream, byte for byte — a final
//! newline, `\r\n`, several of them or none are data — so its hash, the CAS a
//! later write presents and an in-place edit all see the same bytes.

use hlctrl_priv::proto::fs_ops::{FileRead, FileReadParams, MaxBytes};

use crate::error::{HlError, Result};
use crate::files::model::{self, MAX_FILE_BYTES, ReadResult};
use crate::files::redact;
use crate::files::target::ResolvedFile;
use crate::priv_client::StreamBuffers;
use crate::ssh::SshRunner;

/// Read `resolved`'s file: its metadata and content.
///
/// Fails closed on every ambiguity the file itself can present: missing,
/// over the size cap, or binary. The guard and the secret-read floor have
/// already been applied by [`crate::files::target::resolve_file`] — this
/// function only reads what was already cleared to read.
pub async fn read_file(runner: &dyn SshRunner, resolved: &ResolvedFile) -> Result<ReadResult> {
    if !resolved.exists {
        return Err(HlError::NotFound {
            data: Default::default(),
            message: format!("no such file: {}", resolved.path),
        });
    }
    let max_bytes = u32::try_from(MAX_FILE_BYTES)
        .ok()
        .and_then(|m| MaxBytes::parse(m).ok())
        .unwrap_or_default();
    let mut out = StreamBuffers::default();
    let read = runner
        .priv_client(&resolved.host, &resolved.user)
        .call_streaming::<FileRead>(
            &FileReadParams {
                role: resolved.role(),
                path: resolved.path_ref.clone(),
                max_bytes,
            },
            None,
            &mut out,
        )
        .await?;

    let content = String::from_utf8(out.out).map_err(|_| HlError::InvalidInput {
        message: format!("{} is a binary file (not valid UTF-8)", resolved.path),
    })?;
    if content.contains('\0') {
        return Err(HlError::InvalidInput {
            message: format!("{} is a binary file (contains a NUL byte)", resolved.path),
        });
    }

    Ok(ReadResult {
        node: resolved.node.clone(),
        path: resolved.path.clone(),
        sha256: model::content_hash(&content),
        size: read.size,
        owner: model::stat_owner(&read.stat),
        group: model::stat_group(&read.stat),
        mode: model::mode_string(read.stat.mode),
        redactions: read.redactions,
        scrub_incomplete: read.scrub_incomplete,
        content,
    })
}

/// The rule id of a write refused because the file's read was scrubbed of
/// a secret value: the content a write would be computed from holds
/// `<redacted>` where the file holds the secret.
pub const SCRUBBED_FILE_RULE: &str = "scrubbed_file";

/// [`read_file`] for a read a write is computed from: the content must be
/// the file's own. A read the helper scrubbed of any secret value
/// (`redactions > 0`) is refused, so an edit, a whole write, a rename's copy
/// or a secret wiring can never write the placeholder over the secret.
///
/// # Errors
///
/// As [`read_file`]; [`HlError::Denied`] with rule [`SCRUBBED_FILE_RULE`].
pub async fn read_write_base(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
) -> Result<ReadResult> {
    let read = read_file(runner, resolved).await?;
    refuse_scrubbed(resolved, &read)?;
    Ok(read)
}

/// `denied` ([`SCRUBBED_FILE_RULE`]) for a read that was scrubbed.
///
/// # Errors
///
/// As above, when `read.redactions > 0`.
pub fn refuse_scrubbed(resolved: &ResolvedFile, read: &ReadResult) -> Result<()> {
    if read.redactions == 0 {
        return Ok(());
    }
    Err(HlError::denied_by(
        SCRUBBED_FILE_RULE,
        format!(
            "{} holds a secret value ({} occurrence(s) scrubbed from its read), so the file tools \
             cannot write it: move the value into the project's secrets/ and deliver it with \
             homelab_secret_wire",
            resolved.path, read.redactions
        ),
    ))
}

/// `result` as it may be shown to a caller of `resolved`.
///
/// For a file with no redaction, `result` unchanged. For a redacted file, the
/// masked content ([`redact::masked`]), the opaque freshness token
/// ([`redact::token`]) in place of the SHA-256, and the masked content's size
/// in place of the real one — both real values would let a caller test a
/// guessed secret. Every surface that shows a file (the MCP server, the CLI)
/// goes through this, so none can serve a redacted file raw.
///
/// # Errors
///
/// As [`redact::masked`]: a redacted file that cannot be masked is refused,
/// never served.
pub fn serve(mut result: ReadResult, resolved: &ResolvedFile) -> Result<ReadResult> {
    if let Some(spec) = &resolved.redaction {
        let masked = redact::masked(&resolved.path, &result.content, spec)?;
        result.sha256 = redact::token::freshness_token(&resolved.path, &result.content)?;
        result.size = masked.len() as u64;
        result.content = masked;
    }
    Ok(result)
}

/// [`read_file`] then [`serve`].
///
/// # Errors
///
/// As either.
pub async fn read_served(runner: &dyn SshRunner, resolved: &ResolvedFile) -> Result<ReadResult> {
    serve(read_file(runner, resolved).await?, resolved)
}

/// The `sha256` and `size` to report for `content` of `resolved` after a
/// write: its hash and length, or for a redacted file its freshness token
/// and masked length (`None` when it cannot be masked).
///
/// # Errors
///
/// As [`redact::token::freshness_token`].
pub fn served_digest(resolved: &ResolvedFile, content: &str) -> Result<(String, Option<u64>)> {
    match &resolved.redaction {
        None => Ok((model::content_hash(content), Some(content.len() as u64))),
        Some(spec) => Ok((
            redact::token::freshness_token(&resolved.path, content)?,
            redact::masked(&resolved.path, content, spec)
                .ok()
                .map(|m| m.len() as u64),
        )),
    }
}

/// Check the caller's read token against `current_content` of `resolved`:
/// the SHA-256 for an ordinary file, the freshness token for a redacted one.
///
/// # Errors
///
/// [`HlError::StaleRead`]; for a redacted file it carries tokens only.
pub fn ensure_fresh_served(
    resolved: &ResolvedFile,
    expected: &str,
    current_content: &str,
) -> Result<()> {
    match resolved.redaction {
        None => crate::files::edit::ensure_fresh(expected, current_content),
        Some(_) => redact::token::ensure_fresh_token(expected, &resolved.path, current_content),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::target::FileSelector;
    use crate::files::testing::{self, APPS, fixture};
    use crate::fs::guard::Operation;
    use hlctrl_priv::proto::ErrorKind;

    async fn redacted(path: &str) -> ResolvedFile {
        ResolvedFile {
            redaction: Some(
                redact::RedactSpec::from_rule(&crate::inventory::RedactRule {
                    path: path.into(),
                    ..Default::default()
                })
                .unwrap(),
            ),
            path: path.into(),
            ..plain().await
        }
    }

    /// A resolution against a canned helper, for the pure functions.
    async fn plain() -> ResolvedFile {
        let h = testing::canned_helper();
        testing::resolve_canned(
            &h,
            &FileSelector::Relative("config.yml".into()),
            Operation::Read,
        )
        .await
        .unwrap()
    }

    fn raw(path: &str, content: &str) -> ReadResult {
        ReadResult {
            node: "nodeA".into(),
            path: path.into(),
            content: content.into(),
            sha256: model::content_hash(content),
            size: content.len() as u64,
            owner: "o".into(),
            group: "g".into(),
            mode: "0644".into(),
            redactions: 0,
            scrub_incomplete: false,
        }
    }

    async fn read_at(
        fx: &crate::priv_client::testing::RuntimeFixture,
        rel: &str,
    ) -> Result<ReadResult> {
        let h = fx.helper();
        let r =
            testing::resolve(&h, fx, &FileSelector::Relative(rel.into()), Operation::Read).await?;
        read_file(&h, &r).await
    }

    /// A redacted file is served masked, with neither its real hash nor its
    /// real size — both would test a guessed secret.
    #[tokio::test]
    async fn serve_masks_a_redacted_file_and_hides_its_hash_and_size() {
        let path = "/pool1/docker/data/web/config.yml";
        let content = "password: CANARY-guess-me\nlevel: info\n";
        let r = redacted(path).await;
        let served = serve(raw(path, content), &r).unwrap();
        assert_eq!(served.content, "password: <redacted>\nlevel: info\n");
        assert!(!served.content.contains("CANARY"));
        assert_ne!(served.sha256, model::content_hash(content));
        assert_eq!(
            served.sha256,
            redact::token::freshness_token(path, content).unwrap()
        );
        assert_eq!(served.size, served.content.len() as u64);
        ensure_fresh_served(&r, &served.sha256, content).expect("fresh");
        let err = ensure_fresh_served(&r, &model::content_hash(content), content).unwrap_err();
        let HlError::StaleRead { actual, .. } = err else {
            panic!("expected StaleRead");
        };
        assert_ne!(actual, model::content_hash(content), "never the real hash");
        let (sha, size) = served_digest(&r, content).unwrap();
        assert_eq!((sha, size), (served.sha256.clone(), Some(served.size)));

        // The token is bound to the file: the same bytes at another path
        // have another token, and one file's token does not pass for the other.
        let other = redacted("/pool1/docker/data/web/other.yml").await;
        let (other_sha, _) = served_digest(&other, content).unwrap();
        assert_ne!(other_sha, served.sha256);
        assert!(ensure_fresh_served(&other, &served.sha256, content).is_err());

        // A file that cannot be masked is refused, not served.
        let err = serve(raw(path, "password: [CANARY\n"), &r).unwrap_err();
        assert!(!err.to_string().contains("CANARY"));

        // An ordinary file is untouched.
        let plain = serve(raw(path, content), &plain().await).unwrap();
        assert_eq!(plain, raw(path, content));
    }

    #[tokio::test]
    async fn successful_read_returns_content_hash_and_metadata() {
        let Some(fx) = fixture(|t| {
            std::fs::write(t.join(APPS).join("myapp/conf/a.yml"), "a: 1\n").unwrap();
        }) else {
            return;
        };
        let result = read_at(&fx, "conf/a.yml").await.expect("read");
        assert_eq!(result.node, "box4");
        assert!(
            result.path.ends_with("/apps/myapp/conf/a.yml"),
            "{}",
            result.path
        );
        assert_eq!(result.content, "a: 1\n");
        assert_eq!(result.size, 5);
        assert_eq!(result.mode.len(), 4, "{}", result.mode);
        assert!(!result.owner.is_empty());
        assert_eq!(result.sha256, model::content_hash("a: 1\n"));
    }

    /// Byte for byte: a final newline, a final `\r\n`, several newlines or
    /// none are data, not a line ending for anything to strip.
    #[tokio::test]
    async fn content_is_byte_exact() {
        let cases = [
            "a: 1\n",
            "a: 1\r\n",
            "a: 1",
            "a: 1\n\n\n",
            "a: 1\r\n\r\n",
            "\n",
            "",
            "a: 1 \t",
        ];
        let Some(fx) = fixture(|t| {
            for (i, c) in cases.iter().enumerate() {
                std::fs::write(t.join(APPS).join(format!("myapp/conf/f{i}")), c).unwrap();
            }
        }) else {
            return;
        };
        for (i, content) in cases.iter().enumerate() {
            let got = read_at(&fx, &format!("conf/f{i}")).await.expect("read");
            assert_eq!(got.content, *content, "{content:?}");
            assert_eq!(got.sha256, model::content_hash(content), "{content:?}");
            assert_eq!(got.size, content.len() as u64, "{content:?}");
        }
    }

    /// A change that only adds a final newline is a change: the read token
    /// of one does not pass for the other.
    #[tokio::test]
    async fn a_newline_only_change_fails_the_read_token() {
        let Some(fx) = fixture(|t| {
            std::fs::write(t.join(APPS).join("myapp/conf/f"), "a: 1\n").unwrap();
        }) else {
            return;
        };
        let token = read_at(&fx, "conf/f").await.expect("read").sha256;
        std::fs::write(fx.path().join(APPS).join("myapp/conf/f"), "a: 1\n\n").unwrap();
        let now = read_at(&fx, "conf/f").await.expect("read");
        let err = ensure_fresh_served(&plain().await, &token, &now.content).unwrap_err();
        assert!(matches!(err, HlError::StaleRead { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn oversize_file_is_refused_by_the_helper() {
        let Some(fx) = fixture(|t| {
            let big = vec![b'a'; usize::try_from(MAX_FILE_BYTES).unwrap() + 1];
            std::fs::write(t.join(APPS).join("myapp/conf/huge"), big).unwrap();
        }) else {
            return;
        };
        let err = read_at(&fx, "conf/huge").await.unwrap_err();
        let HlError::Helper { error, .. } = &err else {
            panic!("expected the helper's limit_exceeded, got {err:?}");
        };
        assert_eq!(error.kind, ErrorKind::LimitExceeded, "{err:?}");
    }

    #[tokio::test]
    async fn binary_content_is_refused() {
        let Some(fx) = fixture(|t| {
            std::fs::write(t.join(APPS).join("myapp/conf/nul"), b"a\0bcd").unwrap();
            std::fs::write(t.join(APPS).join("myapp/conf/latin1"), b"caf\xe9\n").unwrap();
        }) else {
            return;
        };
        for rel in ["conf/nul", "conf/latin1"] {
            let err = read_at(&fx, rel).await.unwrap_err();
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{rel}: {err:?}"
            );
            assert!(err.to_string().contains("binary"), "{err}");
        }
    }

    #[tokio::test]
    async fn missing_file_is_not_found_without_a_read() {
        let Some(fx) = fixture(|_| {}) else { return };
        let err = read_at(&fx, "conf/gone.yaml").await.unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "got: {err:?}");
    }
}
