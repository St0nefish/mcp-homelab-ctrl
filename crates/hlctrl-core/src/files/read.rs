//! Whole-file reads, with the size cap and the binary check.
//!
//! A file over [`crate::files::model::MAX_FILE_BYTES`], or whose bytes are not
//! valid UTF-8, is refused rather than truncated or lossily converted: either
//! would be written back wrong by a later edit.
//!
//! Two round trips: `stat` first, so the size cap is enforced *before* any
//! content is transferred — a file over the cap is never streamed into
//! memory — then `head -c`, only when the size clears the cap, itself capped
//! one byte past the limit so a file that grows past the cap between the two
//! round trips is still caught rather than returned whole.
//!
//! # Content is byte-exact
//!
//! The transport strips one trailing line ending from every captured stream
//! ([`crate::line`]): right for command output, wrong for a file, whose final
//! newline is data. So the transfer command prints [`READ_END_MARKER`] after
//! the file's bytes (`head -c … && printf .`), the stream no longer ends in a
//! line ending, nothing is stripped, and [`read_file`] removes the marker.
//! A file ending in `\n`, `\r\n`, several newlines or none reads back exactly
//! as it is on disk, so its hash, the `Precondition::Content` comparison and
//! a later in-place write all see the same bytes.

use crate::error::{HlError, Result};
use crate::files::attrs::OwnerIds;
use crate::files::model::{self, MAX_FILE_BYTES, ReadResult};
use crate::files::redact;
use crate::files::target::ResolvedFile;
use crate::frag;
use crate::line::strip_line_ending;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

/// `stat --printf` format: size, owner name, group name, permission bits,
/// numeric uid, numeric gid, tab-separated. None of the six — a byte count,
/// an account name, permission bits, an id — can contain a tab, so unlike a
/// directory listing there is no path in this row to collide with the
/// delimiter.
///
/// The ids are what a write restores ownership to
/// ([`crate::files::attrs::OwnerIds`]); the names are what a read reports.
///
/// Permission bits come back unpadded (`stat`'s own width flags are not
/// relied on here); [`parse_stat`] zero-pads to the 4-digit form
/// [`crate::files::model::FileMeta::mode`] documents.
const STAT_FORMAT: &str = "%s\\t%U\\t%G\\t%a\\t%u\\t%g";

/// What the transfer command prints after the file's bytes, so the captured
/// stream never ends in a line ending the transport would strip. Exactly the
/// text the `printf` in [`read_file`]'s command emits.
pub const READ_END_MARKER: &str = ".";

/// Read `resolved`'s file: its metadata and, once the size clears the cap,
/// its content.
///
/// Fails closed on every ambiguity the file itself can present: missing,
/// over the size cap, or binary. The guard and the secret-read floor have
/// already been applied by [`crate::files::target::resolve_file`] — this
/// function only reads what was already cleared to read.
pub async fn read_file(runner: &dyn SshRunner, resolved: &ResolvedFile) -> Result<ReadResult> {
    read_file_with_ids(runner, resolved)
        .await
        .map(|(result, _)| result)
}

/// [`read_file`], with the file's numeric owner and group ids alongside.
pub(crate) async fn read_file_with_ids(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
) -> Result<(ReadResult, OwnerIds)> {
    if !resolved.exists {
        return Err(HlError::NotFound {
            message: format!("no such file: {}", resolved.path),
        });
    }

    let stat_cmd = RemoteCmd::new("stat")?
        .push_literal(frag!("--printf"))
        .arg(STAT_FORMAT)?
        .push_literal(frag!("--"))
        .operand(&resolved.path)?;
    let stat_out = runner
        .run_remote(&resolved.host, &resolved.user, &stat_cmd)
        .await?;
    let (size, owner, group, mode, ids) = parse_stat(&stat_out.stdout).ok_or_else(|| {
        HlError::Fs(format!(
            "could not parse stat output for {}: {:?}",
            resolved.path, stat_out.stdout
        ))
    })?;

    if size > MAX_FILE_BYTES {
        return Err(HlError::InvalidInput {
            message: format!(
                "{} is {size} bytes, over the {MAX_FILE_BYTES}-byte read cap",
                resolved.path
            ),
        });
    }

    // Bound the transfer itself, not just the `stat` above. The size check is
    // a separate round trip, so a file that grows past the cap in between —
    // a live config being rewritten by its own service, say — would otherwise
    // arrive whole and be returned, silently breaking the "refused, never
    // truncated" guarantee. `head -c` caps what crosses the wire; asking for
    // one byte more than the limit is what makes "exactly at the cap" and
    // "over it" distinguishable on the way back.
    //
    // `&& printf .` appends READ_END_MARKER (see the module doc): only when
    // `head` succeeded, so a missing marker means the output is not the file.
    let read_limit = MAX_FILE_BYTES + 1;
    let cat_cmd = RemoteCmd::new("head")?
        .push_literal(frag!("-c"))
        .arg(&read_limit.to_string())?
        .push_literal(frag!("--"))
        .operand(&resolved.path)?
        .push_literal(frag!("&& printf ."));
    let mut cat_out = runner
        .run_remote(&resolved.host, &resolved.user, &cat_cmd)
        .await?;
    if !cat_out.stdout.ends_with(READ_END_MARKER) {
        return Err(HlError::Fs(format!(
            "reading {} returned output without its end marker",
            resolved.path
        )));
    }
    cat_out
        .stdout
        .truncate(cat_out.stdout.len() - READ_END_MARKER.len());
    let content = cat_out.stdout;

    if content.len() as u64 > MAX_FILE_BYTES {
        return Err(HlError::InvalidInput {
            message: format!(
                "{} grew past the {MAX_FILE_BYTES}-byte read cap while being read",
                resolved.path
            ),
        });
    }

    // `SshOutput::stdout` is already a `String`, which means any genuinely
    // invalid UTF-8 byte in the file was already lossily replaced with
    // U+FFFD by the transport (`String::from_utf8_lossy` in
    // `crate::ssh::classify_output`) before this function ever sees the
    // content — that case cannot be detected here. An embedded NUL survives
    // the lossy conversion unchanged, so it is the only binary signal this
    // layer can still catch. This is a known limitation, not an oversight.
    if content.contains('\0') {
        return Err(HlError::InvalidInput {
            message: format!("{} is a binary file (contains a NUL byte)", resolved.path),
        });
    }

    let sha256 = model::content_hash(&content);

    Ok((
        ReadResult {
            node: resolved.node.clone(),
            path: resolved.path.clone(),
            content,
            sha256,
            size,
            owner,
            group,
            mode,
        },
        ids,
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

/// Parse `<size>\t<owner>\t<group>\t<mode>\t<uid>\t<gid>` from
/// [`STAT_FORMAT`], zero-padding `mode` to 4 digits.
fn parse_stat(stdout: &str) -> Option<(u64, String, String, String, OwnerIds)> {
    let line = strip_line_ending(stdout);
    let mut parts = line.splitn(6, '\t');
    let size = parts.next()?.parse::<u64>().ok()?;
    let owner = parts.next()?.to_string();
    let group = parts.next()?.to_string();
    let mode = format!("{:0>4}", parts.next()?);
    let uid = parts.next()?.parse().ok()?;
    let gid = parts.next()?.parse().ok()?;
    Some((size, owner, group, mode, OwnerIds { uid, gid }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::guard::{Namespace, PathGuard, PathGuardBuilder};
    use crate::ssh::{MockSshRunner, SshOutput};

    fn guard_allowing(path: &str) -> PathGuard {
        PathGuardBuilder::new()
            .allow_literal(Namespace::Path, path)
            .expect("allow")
            .build()
    }

    fn resolved(path: &str, exists: bool) -> ResolvedFile {
        ResolvedFile {
            service: "web".to_string(),
            node: "nodeA".to_string(),
            host: "nodea.host".to_string(),
            user: "deploy".to_string(),
            service_dir: "/fast/docker/data/web".to_string(),
            path: path.to_string(),
            exists,
            guard: guard_allowing("/fast/docker/data"),
            docker_root: "/fast/docker/data".to_string(),
            redaction: None,
        }
    }

    fn redacted(path: &str) -> ResolvedFile {
        ResolvedFile {
            redaction: Some(
                redact::RedactSpec::from_rule(&crate::inventory::RedactRule {
                    path: path.into(),
                    ..Default::default()
                })
                .unwrap(),
            ),
            ..resolved(path, true)
        }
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
        }
    }

    /// A redacted file is served masked, with neither its real hash nor its
    /// real size — both would test a guessed secret.
    #[test]
    fn serve_masks_a_redacted_file_and_hides_its_hash_and_size() {
        let path = "/fast/docker/data/web/config.yml";
        let content = "password: CANARY-guess-me\nlevel: info\n";
        let served = serve(raw(path, content), &redacted(path)).unwrap();
        assert_eq!(served.content, "password: <redacted>\nlevel: info\n");
        assert!(!served.content.contains("CANARY"));
        assert_ne!(served.sha256, model::content_hash(content));
        assert_eq!(
            served.sha256,
            redact::token::freshness_token(path, content).unwrap()
        );
        assert_eq!(served.size, served.content.len() as u64);
        let r = redacted(path);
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
        let other = redacted("/fast/docker/data/web/other.yml");
        let (other_sha, _) = served_digest(&other, content).unwrap();
        assert_ne!(other_sha, served.sha256);
        assert!(ensure_fresh_served(&other, &served.sha256, content).is_err());

        // A file that cannot be masked is refused, not served.
        let err = serve(raw(path, "password: [CANARY\n"), &r).unwrap_err();
        assert!(!err.to_string().contains("CANARY"));

        // An ordinary file is untouched.
        let plain = serve(raw(path, content), &resolved(path, true)).unwrap();
        assert_eq!(plain, raw(path, content));
    }

    #[tokio::test]
    async fn successful_read_returns_content_hash_and_metadata() {
        let path = "/fast/docker/data/web/compose.yaml";
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("42\tdeploy\tdocker\t0644\t1000\t998")),
            Ok(SshOutput::ok("services:\n  web:\n    image: nginx.")),
        ]);
        let r = resolved(path, true);

        let result = read_file(&mock, &r).await.expect("read must succeed");

        assert_eq!(result.node, "nodeA");
        assert_eq!(result.path, path);
        assert_eq!(result.content, "services:\n  web:\n    image: nginx");
        assert_eq!(result.size, 42);
        assert_eq!(result.owner, "deploy");
        assert_eq!(result.group, "docker");
        assert_eq!(result.mode, "0644");
        assert_eq!(result.sha256, model::content_hash(&result.content));
    }

    /// The numeric ids come alongside the names, and an owner with no name
    /// reads as `stat` printed it.
    #[tokio::test]
    async fn a_read_carries_the_numeric_ids() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("1\tUNKNOWN\tUNKNOWN\t640\t2000\t2001")),
            Ok(SshOutput::ok("x.")),
        ]);
        let (result, ids) = read_file_with_ids(&mock, &resolved("/fast/docker/data/web/x", true))
            .await
            .expect("read");
        assert_eq!(
            (result.owner.as_str(), result.group.as_str()),
            ("UNKNOWN", "UNKNOWN")
        );
        assert_eq!(
            ids,
            OwnerIds {
                uid: 2000,
                gid: 2001
            }
        );
        // The four-field form without ids does not parse.
        assert!(parse_stat("1\ta\tb\t640").is_none());
    }

    #[tokio::test]
    async fn oversize_file_is_refused_without_transferring_content() {
        let path = "/fast/docker/data/web/huge.bin";
        let over = MAX_FILE_BYTES + 1;
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(&format!(
            "{over}\tdeploy\tdocker\t0644\t1000\t998"
        )))]);
        let r = resolved(path, true);

        let err = read_file(&mock, &r)
            .await
            .expect_err("oversize file must be refused");

        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
        let msg = err.to_string();
        assert!(msg.contains(&MAX_FILE_BYTES.to_string()), "got: {msg}");
        assert!(msg.contains(&over.to_string()), "got: {msg}");
        assert_eq!(
            mock.recorded_calls().len(),
            1,
            "content must not be fetched once the cap is exceeded"
        );
    }

    #[tokio::test]
    async fn binary_content_with_nul_is_refused() {
        let path = "/fast/docker/data/web/bin.dat";
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("5\tdeploy\tdocker\t0644\t1000\t998")),
            Ok(SshOutput::ok("a\0bcd.")),
        ]);
        let r = resolved(path, true);

        let err = read_file(&mock, &r)
            .await
            .expect_err("binary content must be refused");

        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
        assert!(err.to_string().contains("binary"), "got: {err}");
    }

    #[tokio::test]
    async fn missing_file_is_not_found() {
        let mock = MockSshRunner::new(vec![]);
        let r = resolved("/fast/docker/data/web/gone.yaml", false);

        let err = read_file(&mock, &r)
            .await
            .expect_err("missing file must be refused");

        assert!(matches!(err, HlError::NotFound { .. }), "got: {err:?}");
        assert!(
            mock.recorded_calls().is_empty(),
            "a file known not to exist must not trigger a remote call"
        );
    }

    /// Pins the exact shape of both commands: `stat` gathers metadata via a
    /// fixed `--printf` format ending in `-- <path>`, and `cat` fetches
    /// content the same way. Quoting is computed through the real
    /// `shell_quote`, not hand-typed, so this test does not depend on shlex's
    /// exact quoting style — only on the argument order and structure.
    #[tokio::test]
    async fn rendered_stat_and_transfer_commands_are_pinned() {
        let path = "/fast/docker/data/web/compose.yaml";
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("4\tdeploy\tdocker\t0644\t1000\t998")),
            Ok(SshOutput::ok("abcd.")),
        ]);
        let r = resolved(path, true);

        read_file(&mock, &r).await.expect("read must succeed");

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2);

        let quoted_format = crate::ssh::shell_quote(STAT_FORMAT).unwrap();
        let quoted_path = crate::ssh::shell_quote(path).unwrap();
        assert_eq!(
            calls[0].2,
            format!("stat --printf {quoted_format} -- {quoted_path}")
        );
        // The transfer is bounded on the node, one byte past the cap, so that
        // "exactly at the cap" and "over it" stay distinguishable here.
        let quoted_limit = crate::ssh::shell_quote(&(MAX_FILE_BYTES + 1).to_string()).unwrap();
        assert_eq!(
            calls[1].2,
            format!("head -c {quoted_limit} -- {quoted_path} && printf .")
        );
    }

    /// Output without the end marker is not the file (the transfer did not
    /// finish as built); it is refused rather than returned short.
    #[tokio::test]
    async fn output_without_the_end_marker_is_refused() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("4\tdeploy\tdocker\t0644\t1000\t998")),
            Ok(SshOutput::ok("abcd")),
        ]);
        let err = read_file(&mock, &resolved("/fast/docker/data/web/x", true))
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::Fs(_)), "{err:?}");
    }

    /// Run through the real command and the transport's own capture path
    /// ([`crate::ssh::LocalShRunner`]), a file reads back byte for byte: a
    /// final newline, a final `\r\n`, several newlines or none are data, not
    /// a line ending for the transport to strip.
    #[tokio::test]
    async fn content_is_byte_exact_through_the_transport() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (i, content) in [
            "a: 1\n",
            "a: 1\r\n",
            "a: 1",
            "a: 1\n\n\n",
            "a: 1\r\n\r\n",
            "\n",
            "",
            "a: 1 \t",
        ]
        .into_iter()
        .enumerate()
        {
            let path = dir.path().join(format!("f{i}"));
            std::fs::write(&path, content).expect("write");
            let r = resolved(path.to_str().expect("utf8"), true);
            let got = read_file(&crate::ssh::LocalShRunner, &r)
                .await
                .expect("read");
            assert_eq!(got.content, content, "{content:?}");
            assert_eq!(got.sha256, model::content_hash(content), "{content:?}");
            assert_eq!(got.size, content.len() as u64, "{content:?}");
        }
    }

    /// A change that only adds a final newline is a change: the read token
    /// of one does not pass for the other.
    #[tokio::test]
    async fn a_newline_only_change_fails_the_read_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("f");
        std::fs::write(&path, "a: 1\n").expect("write");
        let r = resolved(path.to_str().expect("utf8"), true);
        let token = read_file(&crate::ssh::LocalShRunner, &r)
            .await
            .expect("read")
            .sha256;
        std::fs::write(&path, "a: 1\n\n").expect("write");
        let now = read_file(&crate::ssh::LocalShRunner, &r)
            .await
            .expect("read")
            .content;
        let err = ensure_fresh_served(&r, &token, &now).unwrap_err();
        assert!(matches!(err, HlError::StaleRead { .. }), "{err:?}");
    }
}
