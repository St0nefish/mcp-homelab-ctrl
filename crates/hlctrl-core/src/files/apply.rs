//! Applying an edit to a file on a node: the one write path every content
//! change takes, which keeps the file's ownership and mode by default.
//!
//! Two phases, so a caller can validate, snapshot and lock in between:
//!
//! 1. [`prepare_edit`] reads the file, checks the caller's read token against
//!    it, and applies a [`FileEdit`] in memory. Nothing on the node changes.
//! 2. [`commit`] — normally under the project's deploy lock — confirms the
//!    file is still what the edit was computed from, writes it in place, and
//!    makes its attributes what they should be:
//!    - the path still resolves to the same real path, and still exists (or
//!      still does not, for a create);
//!    - an existing file still holds exactly the content the edit started
//!      from;
//!    - the write truncates and rewrites the existing inode
//!      ([`crate::files::write::write_in_place`]), so inode, owner, group,
//!      mode and ACLs survive it;
//!    - the file is `stat`ed again: an attribute the caller did not ask to
//!      change that differs from before the write is put back, and one the
//!      caller asked to change is set — each only when it is not already
//!      right.
//!
//! [`edit_file`] is both phases back to back, for a caller with nothing to do
//! between them.
//!
//! Explicitly requested attributes are [`AttrRequest`] values, parsed by the
//! caller at its input boundary; restored ones are what `stat` reported — the
//! numeric uid and gid for ownership, the octal mode. No raw string reaches
//! `chown` or `chmod` from here.
//!
//! Any refusal happens before the write: no match, an ambiguous match, a
//! stale read token, a file that changed, appeared, disappeared or now
//! resolves elsewhere since it was read. Each is an error and nothing is
//! written. Once the content is written the commit has succeeded: an
//! attribute step after it that fails is an [`AttrWarning`] on the outcome,
//! not an error.

use serde::Serialize;

use crate::error::{HlError, Result};
use crate::files::attrs::{
    Account, AttrName, AttrRequest, AttrWarning, Attrs, Mode, OwnerIds, reports_name,
};
use crate::files::edit::{Edit, apply_edits_counted, apply_edits_redacted};
use crate::files::model::{EntryKind, FileMeta, MAX_FILE_BYTES};
use crate::files::read::{ensure_fresh_served, read_file, read_file_with_ids, served_digest};
use crate::files::target::{ResolvedFile, real_path};
use crate::files::write::{create_file, set_attrs_after_write, stat_with_ids, write_in_place};
use crate::ssh::SshRunner;

/// What to do to a file's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEdit {
    /// Exact search/replace pairs, applied in order
    /// ([`crate::files::edit::apply_edits`]; for a redacted file,
    /// [`crate::files::edit::apply_edits_redacted`]).
    Replace(Vec<Edit>),
    /// Replace the whole content. Refused for a redacted file: it would have
    /// to carry every secret the caller was never shown.
    Overwrite(String),
}

/// An edit applied in memory, not yet written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedEdit {
    /// The file's content as read: what [`commit`] requires it still holds.
    pub before: String,
    /// The content to write.
    pub after: String,
    /// How many replacements a [`FileEdit::Replace`] made; `None` for an
    /// overwrite.
    pub replacements: Option<usize>,
}

/// Apply `edit` to `before`, the content of `resolved`, in memory.
///
/// # Errors
///
/// As the edit engine (`invalid_input` for no match or an ambiguous one;
/// `denied` for a redacted file's protected values), and
/// [`HlError::Denied`] for an overwrite of a redacted file.
pub fn apply_to(
    resolved: &ResolvedFile,
    before: &str,
    edit: &FileEdit,
) -> Result<(String, Option<usize>)> {
    match (edit, &resolved.redaction) {
        (FileEdit::Replace(edits), None) => {
            apply_edits_counted(before, edits).map(|(after, n)| (after, Some(n)))
        }
        (FileEdit::Replace(edits), Some(spec)) => {
            let after = apply_edits_redacted(&resolved.path, before, edits, spec)?;
            Ok((after, Some(edits.iter().filter(|e| e.old != e.new).count())))
        }
        (FileEdit::Overwrite(_), Some(_)) => Err(overwrite_redacted(resolved)),
        (FileEdit::Overwrite(content), None) => Ok((content.clone(), None)),
    }
}

fn overwrite_redacted(resolved: &ResolvedFile) -> HlError {
    HlError::Denied {
        message: format!(
            "{} is a redacted file and cannot be written whole; change its configuration with \
             homelab_file_edit replacements and its secrets with homelab_file_set_secret or \
             homelab_file_externalize_secret",
            resolved.path
        ),
    }
}

/// Read `resolved` and check `read_sha256` (the token a read served) against
/// it, returning the content: what a write computed from that read must find
/// still there ([`Precondition::Content`]).
///
/// # Errors
///
/// [`HlError::NotFound`] for a file that does not exist; as
/// [`crate::files::read::read_file`]; [`HlError::StaleRead`] for a token that
/// does not match.
pub async fn read_fresh(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    read_sha256: &str,
) -> Result<String> {
    let before = read_file(runner, resolved).await?.content;
    ensure_fresh_served(resolved, read_sha256, &before)?;
    Ok(before)
}

/// [`read_fresh`], then [`apply_to`].
///
/// # Errors
///
/// As either. An overwrite of a redacted file is refused before anything is
/// read.
pub async fn prepare_edit(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    read_sha256: &str,
    edit: &FileEdit,
) -> Result<PreparedEdit> {
    if matches!(edit, FileEdit::Overwrite(_)) && resolved.redaction.is_some() {
        return Err(overwrite_redacted(resolved));
    }
    let before = read_fresh(runner, resolved, read_sha256).await?;
    let (after, replacements) = apply_to(resolved, &before, edit)?;
    Ok(PreparedEdit {
        before,
        after,
        replacements,
    })
}

/// What [`commit`] requires of the file before it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Precondition<'a> {
    /// The file must not exist: it is created.
    Absent,
    /// The file must exist and hold exactly this content.
    Content(&'a str),
    /// The file must exist; its content is replaced without being read (a
    /// secret, which nothing reads back).
    Exists,
}

/// A file's attributes around a write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttrsReport {
    /// As they were before the write; `None` for a file the write created.
    pub before: Option<Attrs>,
    /// As they are after it; `None` when the `stat` after the write failed
    /// (see [`CommitOutcome::warnings`]).
    pub after: Option<Attrs>,
    /// Attributes set because the caller asked for a value the file did not
    /// already have (for a created file, every attribute). An attribute whose
    /// step failed is not listed here but in [`CommitOutcome::warnings`].
    pub applied: Vec<AttrName>,
    /// Attributes the write changed although nobody asked, put back to their
    /// value from before it. An attribute whose restore failed is not listed
    /// here but in [`CommitOutcome::warnings`].
    pub restored: Vec<AttrName>,
}

/// The outcome of a [`commit`]: the content was written.
#[derive(Debug)]
pub struct CommitOutcome {
    /// Whether the file was created rather than rewritten.
    pub created: bool,
    /// Bytes written.
    pub bytes: u64,
    pub attrs: AttrsReport,
    /// The file's metadata after the write, as `stat` reported it; `None`
    /// when that `stat` failed.
    pub meta: Option<FileMeta>,
    /// Attribute steps after the content write that failed: an attribute
    /// that could not be set, restored or verified, each with its typed
    /// cause. Empty when the file's attributes are what they should be.
    pub warnings: Vec<AttrWarning>,
}

/// Write `after` to `resolved` if it still meets `expect`, keeping its
/// ownership and mode unless `request` changes them. See the module doc for
/// the sequence. Elevated commands (`tee`, `install`, `chown`, `chmod`) run
/// through their declared [`crate::privileges`] patterns when `elevate`;
/// reads and `stat`s never elevate.
///
/// For a created file, `request.owner`/`request.group` default to the parent
/// directory's and `request.mode` to `0644`
/// ([`crate::files::write::create_file`]).
///
/// Ownership is restored by numeric id (`stat`'s `%u`/`%g`), so a file owned
/// by an id with no name on the node is restored as well as one with. A
/// requested owner or group is compared by name with what `stat` reports, and
/// always applied to a file whose current id has no name.
///
/// Once the content is written the commit has succeeded: a later step that
/// fails — the `stat` after the write, a mode it reported that does not
/// parse, a `chown` or `chmod` — is an [`AttrWarning`] in
/// [`CommitOutcome::warnings`], never an error. An error there would tell the
/// caller nothing was written, and a retry would then fail its own
/// precondition against the content this call already wrote.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for content over the size cap or an existing
/// target that is not a regular file; [`HlError::StaleRead`] when the file no
/// longer meets `expect` — `expected`/`actual` are the content's served
/// digests, `absent`/`present` for a file that appeared or disappeared, or
/// the two real paths for one that now resolves elsewhere; as the commands
/// up to and including the content write. Nothing is written after a
/// precondition fails.
pub async fn commit(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    expect: Precondition<'_>,
    after: &str,
    request: &AttrRequest,
    elevate: bool,
) -> Result<CommitOutcome> {
    if after.len() as u64 > MAX_FILE_BYTES {
        return Err(HlError::InvalidInput {
            message: format!(
                "content is {} bytes, over the {MAX_FILE_BYTES}-byte limit",
                after.len()
            ),
        });
    }

    let before = check_precondition(runner, resolved, expect).await?;
    let bytes = after.len() as u64;

    let Some((before, was)) = before else {
        let mut warnings = create_file(runner, resolved, after, request, elevate).await?;
        let mut applied = AttrName::ALL.to_vec();
        applied.retain(|a| !warnings.iter().any(|w| w.concerns(*a)));
        let meta = stat_after_write(runner, resolved, &AttrName::ALL, &mut warnings)
            .await
            .map(|(meta, _)| meta);
        return Ok(CommitOutcome {
            created: true,
            bytes,
            attrs: AttrsReport {
                before: None,
                after: meta.as_ref().map(attrs_of),
                applied,
                restored: vec![],
            },
            meta,
            warnings,
        });
    };

    write_in_place(runner, resolved, after, elevate).await?;

    // The content is written. From here on a failure is a warning on a
    // successful commit, never an error: see the doc above.
    let mut warnings = Vec::new();
    let Some((meta, now)) = stat_after_write(runner, resolved, &AttrName::ALL, &mut warnings).await
    else {
        return Ok(CommitOutcome {
            created: false,
            bytes,
            attrs: AttrsReport {
                before: Some(before),
                after: None,
                applied: vec![],
                restored: vec![],
            },
            meta: None,
            warnings,
        });
    };

    let mut fix = AttrRequest::default();
    let mut applied = Vec::new();
    let mut restored = Vec::new();
    let warn = |attr: AttrName, error: HlError| AttrWarning {
        attrs: vec![attr],
        error,
    };

    let mut record = |attr: AttrName, step: Step| match step {
        Step::Apply => applied.push(attr),
        Step::Restore => restored.push(attr),
    };
    fix.owner =
        ownership_fix(request.owner.as_ref(), &meta.owner, now.uid, was.uid).map(|(o, step)| {
            record(AttrName::Owner, step);
            o
        });
    fix.group =
        ownership_fix(request.group.as_ref(), &meta.group, now.gid, was.gid).map(|(g, step)| {
            record(AttrName::Group, step);
            g
        });
    match (Mode::observed(&meta.mode), request.mode) {
        // A requested mode is set even when the reported one does not parse:
        // `chmod` to the requested mode is idempotent, and skipping it would
        // leave a file (a secret, say) at a mode nobody asked for.
        (None, Some(m)) => {
            fix.mode = Some(m);
            applied.push(AttrName::Mode);
        }
        (None, None) => warnings.push(warn(AttrName::Mode, unparsed_mode(resolved, &meta.mode))),
        (Some(now), Some(m)) => {
            if now != m {
                fix.mode = Some(m);
                applied.push(AttrName::Mode);
            }
        }
        (Some(now), None) => match Mode::observed(&before.mode) {
            None => warnings.push(warn(AttrName::Mode, unparsed_mode(resolved, &before.mode))),
            Some(was) if now != was => {
                fix.mode = Some(was);
                restored.push(AttrName::Mode);
            }
            Some(_) => {}
        },
    }

    let mut meta = Some(meta);
    if !fix.is_empty() {
        let touched: Vec<AttrName> = applied.iter().chain(&restored).copied().collect();
        let failed = set_attrs_after_write(runner, resolved, &fix, elevate).await;
        applied.retain(|a| !failed.iter().any(|w| w.concerns(*a)));
        restored.retain(|a| !failed.iter().any(|w| w.concerns(*a)));
        warnings.extend(failed);
        meta = stat_after_write(runner, resolved, &touched, &mut warnings)
            .await
            .map(|(meta, _)| meta);
    }

    Ok(CommitOutcome {
        created: false,
        bytes,
        attrs: AttrsReport {
            before: Some(before),
            after: meta.as_ref().map(attrs_of),
            applied,
            restored,
        },
        meta,
        warnings,
    })
}

/// Why [`commit`] sets an ownership attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The caller asked for a value the file does not have.
    Apply,
    /// The write changed it although nobody asked: put it back.
    Restore,
}

/// What [`commit`] must do about one ownership attribute (owner or group,
/// `A`) once the content is written, and why; `None` when nothing.
///
/// - Requested: compared by name with what `stat` reports now (`now_name`),
///   and set when they differ. An id with no name ([`reports_name`]) always
///   differs, so the requested account is set.
/// - Not requested: compared by numeric id with the file before the write,
///   and put back to that id (`was_id`) when the write changed it. By id
///   rather than name, so an owner the node has no name for is restored too.
fn ownership_fix<A: Account>(
    requested: Option<&A>,
    now_name: &str,
    now_id: u32,
    was_id: u32,
) -> Option<(A, Step)> {
    match requested {
        Some(want) if reports_name(now_name, want.as_str()) => None,
        Some(want) => Some((want.clone(), Step::Apply)),
        None if now_id != was_id => Some((A::from_id(was_id), Step::Restore)),
        None => None,
    }
}

/// `stat` `resolved` after its content was written. A failure is recorded as
/// a warning that `unverified` could not be confirmed, and gives `None`.
async fn stat_after_write(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    unverified: &[AttrName],
    warnings: &mut Vec<AttrWarning>,
) -> Option<(FileMeta, OwnerIds)> {
    match stat_with_ids(runner, &resolved.host, &resolved.user, &resolved.path).await {
        Ok(stat) => Some(stat),
        Err(error) => {
            warnings.push(AttrWarning {
                attrs: unverified.to_vec(),
                error,
            });
            None
        }
    }
}

/// Confirm `resolved` still meets `expect`, returning its attributes and
/// numeric ids before the write (`None` when it is to be created).
async fn check_precondition(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    expect: Precondition<'_>,
) -> Result<Option<(Attrs, OwnerIds)>> {
    let want_exists = !matches!(expect, Precondition::Absent);
    if resolved.exists != want_exists {
        // The caller's own view of the file disagrees with what it asked for.
        return Err(HlError::InvalidInput {
            message: format!(
                "{} {}",
                resolved.path,
                if resolved.exists {
                    "exists; it cannot be created"
                } else {
                    "does not exist"
                }
            ),
        });
    }

    // The same resolution the target went through: the real path must be
    // unchanged, or the guard's verdict was about another file.
    let (path, exists) = real_path(runner, &resolved.host, &resolved.user, &resolved.path).await?;
    let presence = |e: bool| if e { "present" } else { "absent" }.to_string();
    if exists != want_exists {
        return Err(HlError::StaleRead {
            message: format!(
                "{} {} since it was resolved",
                resolved.path,
                if exists { "was created" } else { "was removed" }
            ),
            expected: presence(want_exists),
            actual: presence(exists),
        });
    }
    if path != resolved.path {
        return Err(HlError::StaleRead {
            message: format!("{} now resolves to {path}; resolve it again", resolved.path),
            expected: resolved.path.clone(),
            actual: path,
        });
    }

    match expect {
        Precondition::Absent => Ok(None),
        Precondition::Content(expected) => {
            let (current, ids) = read_file_with_ids(runner, resolved).await?;
            if current.content != expected {
                return Err(HlError::StaleRead {
                    message: format!("{} changed since it was read", resolved.path),
                    expected: served_digest(resolved, expected)?.0,
                    actual: served_digest(resolved, &current.content)?.0,
                });
            }
            let attrs = Attrs {
                owner: current.owner,
                group: current.group,
                mode: current.mode,
            };
            Ok(Some((attrs, ids)))
        }
        Precondition::Exists => {
            let (meta, ids) =
                stat_with_ids(runner, &resolved.host, &resolved.user, &resolved.path).await?;
            if meta.kind != EntryKind::File {
                return Err(HlError::InvalidInput {
                    message: format!("{} is not a regular file", resolved.path),
                });
            }
            Ok(Some((attrs_of(&meta), ids)))
        }
    }
}

fn attrs_of(meta: &FileMeta) -> Attrs {
    Attrs {
        owner: meta.owner.clone(),
        group: meta.group.clone(),
        mode: meta.mode.clone(),
    }
}

fn unparsed_mode(resolved: &ResolvedFile, mode: &str) -> HlError {
    HlError::Fs(format!(
        "could not parse the mode {mode:?} `stat` reported for {}",
        resolved.path
    ))
}

/// The outcome of an [`edit_file`].
#[derive(Debug)]
pub struct EditOutcome {
    pub before: String,
    pub after: String,
    pub replacements: Option<usize>,
    pub commit: CommitOutcome,
}

/// [`prepare_edit`] then [`commit`], with nothing in between.
///
/// For a caller that needs no validation, snapshot or lock around the write;
/// the MCP file tools run the two phases separately so they can.
///
/// # Errors
///
/// As either phase.
pub async fn edit_file(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    read_sha256: &str,
    edit: &FileEdit,
    request: &AttrRequest,
    elevate: bool,
) -> Result<EditOutcome> {
    let prepared = prepare_edit(runner, resolved, read_sha256, edit).await?;
    let commit = commit(
        runner,
        resolved,
        Precondition::Content(&prepared.before),
        &prepared.after,
        request,
        elevate,
    )
    .await?;
    Ok(EditOutcome {
        before: prepared.before,
        after: prepared.after,
        replacements: prepared.replacements,
        commit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SshError;
    use crate::files::model::content_hash;
    use crate::fs::guard::PathGuard;
    use crate::ssh::{MockSshRunner, SshOutput};

    const PATH: &str = "/fast/docker/data/traefik/dynamic.yaml";
    const CONTENT: &str = "a: 1\nb: 1\nc: 2\n";

    fn resolved(exists: bool) -> ResolvedFile {
        ResolvedFile {
            service: "traefik".to_string(),
            node: "charlie".to_string(),
            host: "charlie.lan".to_string(),
            user: "deploy".to_string(),
            service_dir: "/fast/docker/data/traefik".to_string(),
            path: PATH.to_string(),
            exists,
            guard: PathGuard::new(),
            docker_root: "/fast/docker/data".to_string(),
            redaction: None,
        }
    }

    fn ok(s: &str) -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput::ok(s))
    }

    /// `real_path`'s answer for the target.
    fn resolves() -> std::result::Result<SshOutput, SshError> {
        ok(&format!("1 {PATH}"))
    }

    /// The test nodes' passwd and group databases: the id `stat` reports
    /// alongside each name.
    fn id_of(name: &str) -> u32 {
        match name {
            "root" => 0,
            "users" => 100,
            "docker" => 998,
            "app" => 1000,
            "alice" => 1001,
            other => panic!("no test id for {other:?}"),
        }
    }

    /// `read_file`'s two round trips: `stat --printf`, then `head -c`, whose
    /// output carries the end marker after the content.
    fn read(
        content: &str,
        owner: &str,
        group: &str,
        mode: &str,
    ) -> Vec<std::result::Result<SshOutput, SshError>> {
        read_ids(content, owner, id_of(owner), group, id_of(group), mode)
    }

    /// [`read`] with explicit ids, for an owner or group with no name.
    fn read_ids(
        content: &str,
        owner: &str,
        uid: u32,
        group: &str,
        gid: u32,
        mode: &str,
    ) -> Vec<std::result::Result<SshOutput, SshError>> {
        vec![
            ok(&format!(
                "{}\t{owner}\t{group}\t{mode}\t{uid}\t{gid}",
                content.len()
            )),
            ok(&format!("{content}{}", crate::files::read::READ_END_MARKER)),
        ]
    }

    fn refused() -> std::result::Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "charlie.lan".into(),
            code: 1,
            stderr: "Operation not permitted".into(),
        })
    }

    /// `stat_file`'s answer for the target.
    fn stat(owner: &str, group: &str, mode: &str) -> std::result::Result<SshOutput, SshError> {
        stat_ids(owner, id_of(owner), group, id_of(group), mode)
    }

    /// [`stat`] with explicit ids, for an owner or group with no name.
    fn stat_ids(
        owner: &str,
        uid: u32,
        group: &str,
        gid: u32,
        mode: &str,
    ) -> std::result::Result<SshOutput, SshError> {
        ok(&format!(
            "regular file|9|1700000000|{owner}|{group}|{mode}|{uid}|{gid}"
        ))
    }

    fn replace(old: &str, new: &str) -> FileEdit {
        FileEdit::Replace(vec![Edit::unique(old, new)])
    }

    fn commands(mock: &MockSshRunner) -> Vec<String> {
        mock.recorded_calls().into_iter().map(|c| c.2).collect()
    }

    /// The full sequence of a unique replacement whose write changes nothing
    /// but the content: read for the edit, re-resolve, re-read under the
    /// precondition, write in place, stat — and no `chown`/`chmod`.
    #[tokio::test]
    async fn a_unique_replacement_is_written_in_place_and_keeps_its_attrs() {
        let mut script = read(CONTENT, "app", "docker", "640");
        script.push(resolves());
        script.extend(read(CONTENT, "app", "docker", "640"));
        script.push(ok("")); // tee
        script.push(stat("app", "docker", "640"));
        let mock = MockSshRunner::new(script);

        let out = edit_file(
            &mock,
            &resolved(true),
            &content_hash(CONTENT),
            &replace("c: 2", "c: 3"),
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("edit");

        assert_eq!(out.after, "a: 1\nb: 1\nc: 3\n");
        assert_eq!(out.replacements, Some(1));
        let stdin = mock.recorded_stdin_calls();
        assert_eq!(stdin.len(), 1);
        assert_eq!(stdin[0].2, format!("sudo tee -- {PATH} >/dev/null"));
        assert_eq!(stdin[0].3, out.after.as_bytes());

        let cmds = commands(&mock);
        let stat_printf =
            format!("stat --printf \"%s\\\\t%U\\\\t%G\\\\t%a\\\\t%u\\\\t%g\" -- {PATH}");
        let head = format!("head -c 1048577 -- {PATH} && printf .");
        assert_eq!(cmds.len(), 6, "{cmds:?}");
        assert_eq!(cmds[0], stat_printf);
        assert_eq!(cmds[1], head);
        assert!(
            cmds[2].starts_with("sh -c ") && cmds[2].contains("realpath -e"),
            "{}",
            cmds[2]
        );
        assert_eq!(cmds[3], stat_printf);
        assert_eq!(cmds[4], head);
        assert_eq!(
            cmds[5],
            format!("stat -c '%F|%s|%Y|%U|%G|%a|%u|%g' -- {PATH}")
        );
        assert!(
            !cmds
                .iter()
                .any(|c| c.contains("chown") || c.contains("chmod"))
        );

        let attrs = &out.commit.attrs;
        let same = Attrs {
            owner: "app".into(),
            group: "docker".into(),
            mode: "0640".into(),
        };
        assert_eq!(attrs.before.as_ref(), Some(&same));
        assert_eq!(attrs.after, Some(same));
        assert!(attrs.applied.is_empty() && attrs.restored.is_empty());
        assert!(out.commit.warnings.is_empty());
        assert!(!out.commit.created);
        assert_eq!(out.commit.bytes, out.after.len() as u64);
    }

    #[tokio::test]
    async fn an_ambiguous_match_writes_nothing() {
        let mock = MockSshRunner::new(read(CONTENT, "app", "docker", "640"));
        let err = edit_file(
            &mock,
            &resolved(true),
            &content_hash(CONTENT),
            &replace(": 1", ": 9"),
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, HlError::InvalidInput { message } if message.contains("2 times")),
            "{err:?}"
        );
        assert!(mock.recorded_stdin_calls().is_empty());
        assert_eq!(mock.recorded_calls().len(), 2, "only the read");
    }

    #[tokio::test]
    async fn replace_all_takes_every_match() {
        let mut script = read(CONTENT, "app", "docker", "640");
        script.push(resolves());
        script.extend(read(CONTENT, "app", "docker", "640"));
        script.push(ok(""));
        script.push(stat("app", "docker", "640"));
        let mock = MockSshRunner::new(script);
        let edit = FileEdit::Replace(vec![Edit {
            replace_all: true,
            ..Edit::unique(": 1", ": 9")
        }]);
        let out = edit_file(
            &mock,
            &resolved(true),
            &content_hash(CONTENT),
            &edit,
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("edit");
        assert_eq!(out.after, "a: 9\nb: 9\nc: 2\n");
        assert_eq!(out.replacements, Some(2));
    }

    #[tokio::test]
    async fn no_match_writes_nothing() {
        let mock = MockSshRunner::new(read(CONTENT, "app", "docker", "640"));
        let err = edit_file(
            &mock,
            &resolved(true),
            &content_hash(CONTENT),
            &replace("zzz", "y"),
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, HlError::InvalidInput { message } if message.contains("not found")),
            "{err:?}"
        );
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    #[tokio::test]
    async fn a_stale_read_token_writes_nothing() {
        let mock = MockSshRunner::new(read(CONTENT, "app", "docker", "640"));
        let err = edit_file(
            &mock,
            &resolved(true),
            &content_hash("something else"),
            &replace("c: 2", "c: 3"),
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::StaleRead { .. }), "{err:?}");
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    /// The file changes between the edit's read and the write (another
    /// writer, between validation and the lock): refused, nothing written,
    /// and the error carries both content hashes.
    #[tokio::test]
    async fn a_file_changed_between_read_and_write_is_refused() {
        let changed = "a: 1\nb: 1\nc: 2\nd: 4\n";
        let mut script = read(CONTENT, "app", "docker", "640");
        script.push(resolves());
        script.extend(read(changed, "app", "docker", "640"));
        let mock = MockSshRunner::new(script);
        let err = edit_file(
            &mock,
            &resolved(true),
            &content_hash(CONTENT),
            &replace("c: 2", "c: 3"),
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        let HlError::StaleRead {
            expected, actual, ..
        } = err
        else {
            panic!("expected StaleRead, got {err:?}");
        };
        assert_eq!(expected, content_hash(CONTENT));
        assert_eq!(actual, content_hash(changed));
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    /// A trailing whitespace difference is a change: the comparison is on
    /// the bytes, never on trimmed text.
    #[tokio::test]
    async fn a_whitespace_only_change_is_still_a_change() {
        let mut script = vec![resolves()];
        script.extend(read("a: 1 \n", "app", "docker", "640"));
        let mock = MockSshRunner::new(script);
        let err = commit(
            &mock,
            &resolved(true),
            Precondition::Content("a: 1\n"),
            "a: 2\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::StaleRead { .. }), "{err:?}");
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    /// The path now resolves somewhere else (a symlink swapped in): the
    /// guard's verdict was about another file, so nothing is written.
    #[tokio::test]
    async fn a_path_that_now_resolves_elsewhere_is_refused() {
        let mock = MockSshRunner::new(vec![ok("1 /etc/shadow")]);
        let err = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "x",
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        let HlError::StaleRead {
            expected, actual, ..
        } = err
        else {
            panic!("expected StaleRead, got {err:?}");
        };
        assert_eq!((expected.as_str(), actual.as_str()), (PATH, "/etc/shadow"));
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    #[tokio::test]
    async fn a_file_created_since_it_was_resolved_is_not_overwritten() {
        let mock = MockSshRunner::new(vec![resolves()]);
        let err = commit(
            &mock,
            &resolved(false),
            Precondition::Absent,
            "x",
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        let HlError::StaleRead {
            expected, actual, ..
        } = err
        else {
            panic!("expected StaleRead, got {err:?}");
        };
        assert_eq!((expected.as_str(), actual.as_str()), ("absent", "present"));
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    #[tokio::test]
    async fn a_file_removed_since_it_was_resolved_is_not_recreated() {
        let mock = MockSshRunner::new(vec![ok(&format!("0 {PATH}"))]);
        let err = commit(
            &mock,
            &resolved(true),
            Precondition::Exists,
            "x",
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::StaleRead { .. }), "{err:?}");
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    /// The write changed attributes nobody asked to change: each is put
    /// back to its value from before — ownership by numeric id — and
    /// reported as restored.
    #[tokio::test]
    async fn attrs_that_drifted_during_the_write_are_restored() {
        let mut script = vec![resolves()];
        script.extend(read(CONTENT, "app", "docker", "640"));
        script.push(ok("")); // tee
        script.push(stat("root", "docker", "644")); // drifted
        script.push(ok("")); // chown
        script.push(ok("")); // chmod
        script.push(stat("app", "docker", "640"));
        let mock = MockSshRunner::new(script);

        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "a: 2\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("commit");

        let cmds = commands(&mock);
        assert_eq!(cmds[4], format!("sudo chown 1000 -- {PATH}"));
        assert_eq!(cmds[5], format!("sudo chmod 0640 -- {PATH}"));
        assert_eq!(cmds.len(), 7);
        assert_eq!(out.attrs.restored, vec![AttrName::Owner, AttrName::Mode]);
        assert!(out.attrs.applied.is_empty());
        let after = out.attrs.after.as_ref().expect("stat after the write");
        assert_eq!(after.owner, "app");
        assert_eq!(after.mode, "0640");
        assert!(out.warnings.is_empty());
    }

    // ---- failures after the content write: warnings, not errors ----------

    /// The `stat` after the write fails: the content is on the node, so the
    /// commit succeeds with nothing applied or restored, no `after`, and a
    /// warning that every attribute is unverified, carrying the typed cause.
    #[tokio::test]
    async fn a_failed_stat_after_the_write_is_a_warning() {
        let mut script = vec![resolves()];
        script.extend(read(CONTENT, "app", "docker", "640"));
        script.push(ok("")); // tee
        script.push(refused()); // stat
        let mock = MockSshRunner::new(script);
        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "a: 2\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("the content was written");
        assert_eq!(mock.recorded_stdin_calls().len(), 1);
        assert_eq!(out.attrs.after, None);
        assert!(out.meta.is_none());
        assert!(out.attrs.applied.is_empty() && out.attrs.restored.is_empty());
        assert_eq!(out.warnings.len(), 1);
        assert_eq!(out.warnings[0].attrs, AttrName::ALL.to_vec());
        assert!(matches!(
            out.warnings[0].error,
            HlError::Ssh(SshError::RemoteExit { code: 1, .. })
        ));
    }

    /// A file owned by a uid/gid with no passwd or group entry (a container's
    /// `PUID` on a bind mount) that an elevated write left root-owned: GNU
    /// `stat` names the old owner `UNKNOWN`, which `chown` cannot take, so it
    /// is restored by numeric id and the placeholder never reaches a command.
    #[tokio::test]
    async fn an_unnamed_owner_is_restored_by_id() {
        let mut script = vec![resolves()];
        script.extend(read_ids(CONTENT, "UNKNOWN", 2000, "UNKNOWN", 2001, "640"));
        script.push(ok("")); // tee
        script.push(stat("root", "root", "640"));
        script.push(ok("")); // chown
        script.push(stat_ids("UNKNOWN", 2000, "UNKNOWN", 2001, "640"));
        let mock = MockSshRunner::new(script);
        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "a: 2\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("the content was written");
        let cmds = commands(&mock);
        assert_eq!(cmds[4], format!("sudo chown 2000:2001 -- {PATH}"));
        assert_eq!(cmds.len(), 6, "{cmds:?}");
        assert!(!cmds.iter().any(|c| c.contains("UNKNOWN")), "{cmds:?}");
        assert_eq!(out.attrs.restored, vec![AttrName::Owner, AttrName::Group]);
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.attrs.after.as_ref().unwrap().owner, "UNKNOWN");
    }

    /// An unnamed owner the write did not change is left alone: restoring
    /// compares ids, not the placeholder name.
    #[tokio::test]
    async fn an_unchanged_unnamed_owner_is_not_chowned() {
        let mut script = vec![resolves()];
        script.extend(read_ids(CONTENT, "UNKNOWN", 2000, "UNKNOWN", 2001, "640"));
        script.push(ok("")); // tee
        script.push(stat_ids("UNKNOWN", 2000, "UNKNOWN", 2001, "640"));
        let mock = MockSshRunner::new(script);
        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "a: 2\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("commit");
        assert!(!commands(&mock).iter().any(|c| c.contains("chown")));
        assert!(out.attrs.applied.is_empty() && out.attrs.restored.is_empty());
    }

    /// A requested owner is compared by name, and a file whose current owner
    /// has no name never matches: the requested name is applied, even one
    /// literally called `UNKNOWN`.
    #[tokio::test]
    async fn a_requested_owner_is_applied_over_an_unnamed_one() {
        for want in ["app", "UNKNOWN"] {
            let mut script = vec![resolves()];
            script.extend(read_ids(CONTENT, "UNKNOWN", 2000, "docker", 998, "640"));
            script.push(ok("")); // tee
            script.push(stat_ids("UNKNOWN", 2000, "docker", 998, "640"));
            script.push(ok("")); // chown
            script.push(stat("app", "docker", "640"));
            let mock = MockSshRunner::new(script);
            let request = AttrRequest::parse(Some(want), None, None).unwrap();
            let out = commit(
                &mock,
                &resolved(true),
                Precondition::Content(CONTENT),
                "a: 2\n",
                &request,
                true,
            )
            .await
            .expect("commit");
            assert_eq!(
                commands(&mock)[4],
                format!("sudo chown {want} -- {PATH}"),
                "{want}"
            );
            assert_eq!(out.attrs.applied, vec![AttrName::Owner], "{want}");
        }
    }

    /// A requested owner and group the file already has by name are not
    /// re-applied.
    #[tokio::test]
    async fn a_requested_owner_already_in_place_is_not_chowned() {
        let mut script = vec![resolves()];
        script.extend(read(CONTENT, "app", "docker", "640"));
        script.push(ok("")); // tee
        script.push(stat("app", "docker", "640"));
        let mock = MockSshRunner::new(script);
        let request = AttrRequest::parse(Some("app"), Some("docker"), None).unwrap();
        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "a: 2\n",
            &request,
            true,
        )
        .await
        .expect("commit");
        assert!(!commands(&mock).iter().any(|c| c.contains("chown")));
        assert!(out.attrs.applied.is_empty() && out.attrs.restored.is_empty());
    }

    /// A mode `stat` reports that does not parse — after the write, or from
    /// before it — is a warning on the mode; ownership is still handled.
    #[tokio::test]
    async fn an_unparsed_mode_is_a_warning() {
        // After the write.
        let mut script = vec![resolves()];
        script.extend(read(CONTENT, "app", "docker", "640"));
        script.push(ok("")); // tee
        script.push(stat("app", "docker", "rwx"));
        let mock = MockSshRunner::new(script);
        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "a: 2\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("the content was written");
        assert_eq!(out.warnings.len(), 1);
        assert_eq!(out.warnings[0].attrs, vec![AttrName::Mode]);
        assert!(matches!(out.warnings[0].error, HlError::Fs(_)));
        assert!(out.attrs.after.is_some());

        // Before the write: nothing to restore the mode to.
        let mut script = vec![resolves()];
        script.extend(read(CONTENT, "app", "docker", "9z"));
        script.push(ok("")); // tee
        script.push(stat("app", "docker", "644"));
        let mock = MockSshRunner::new(script);
        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "a: 2\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("the content was written");
        assert_eq!(out.warnings.len(), 1);
        assert_eq!(out.warnings[0].attrs, vec![AttrName::Mode]);
        assert!(!commands(&mock).iter().any(|c| c.contains("chmod")));
    }

    /// The restoring `chown` fails: a warning on owner and group keeping the
    /// `SshError`, neither listed as restored, and the `chmod` still runs.
    #[tokio::test]
    async fn a_failed_restore_is_a_warning_and_the_other_step_still_runs() {
        let mut script = vec![resolves()];
        script.extend(read(CONTENT, "app", "docker", "640"));
        script.push(ok("")); // tee
        script.push(stat("root", "root", "644"));
        script.push(refused()); // chown
        script.push(ok("")); // chmod
        script.push(stat("root", "root", "640"));
        let mock = MockSshRunner::new(script);
        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "a: 2\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("the content was written");
        let cmds = commands(&mock);
        assert_eq!(cmds[4], format!("sudo chown 1000:998 -- {PATH}"));
        assert_eq!(cmds[5], format!("sudo chmod 0640 -- {PATH}"));
        assert_eq!(out.attrs.restored, vec![AttrName::Mode]);
        assert_eq!(out.warnings.len(), 1);
        assert_eq!(
            out.warnings[0].attrs,
            vec![AttrName::Owner, AttrName::Group]
        );
        assert!(matches!(
            out.warnings[0].error,
            HlError::Ssh(SshError::RemoteExit { .. })
        ));
        assert_eq!(out.attrs.after.as_ref().unwrap().owner, "root");
    }

    /// The `stat` confirming a fix fails: the fix is reported, `after` is
    /// unknown, and the fixed attributes are named as unverified.
    #[tokio::test]
    async fn a_failed_stat_after_the_fix_is_a_warning() {
        let mut script = vec![resolves()];
        script.extend(read(CONTENT, "app", "docker", "640"));
        script.push(ok("")); // tee
        script.push(stat("app", "docker", "644"));
        script.push(ok("")); // chmod
        script.push(refused()); // stat
        let mock = MockSshRunner::new(script);
        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "a: 2\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("the content was written");
        assert_eq!(out.attrs.restored, vec![AttrName::Mode]);
        assert_eq!(out.attrs.after, None);
        assert_eq!(out.warnings.len(), 1);
        assert_eq!(out.warnings[0].attrs, vec![AttrName::Mode]);
    }

    /// A create whose attribute steps fail still reports the file created,
    /// with only the attributes that were set listed as applied.
    #[tokio::test]
    async fn a_create_with_a_failed_chmod_is_a_warning() {
        let mock = MockSshRunner::new(vec![
            ok(&format!("0 {PATH}")),
            ok(""),                                                   // install && tee
            ok("directory|4096|1700000000|alice|users|755|1001|100"), // parent
            ok(""),                                                   // chown
            refused(),                                                // chmod
            stat("alice", "users", "600"),
        ]);
        let out = commit(
            &mock,
            &resolved(false),
            Precondition::Absent,
            "new\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("the file was created");
        assert!(out.created);
        assert_eq!(out.attrs.applied, vec![AttrName::Owner, AttrName::Group]);
        assert_eq!(out.warnings.len(), 1);
        assert_eq!(out.warnings[0].attrs, vec![AttrName::Mode]);
        assert_eq!(out.attrs.after.as_ref().unwrap().mode, "0600");
    }

    // ---- byte-exact content, end to end ----------------------------------

    /// An edit read and written through the real commands and the
    /// transport's own capture path keeps the file's final line ending: a
    /// trailing `\n`, `\r\n`, several newlines, or none.
    #[tokio::test]
    async fn an_edit_keeps_the_final_line_ending_through_the_transport() {
        let runner = crate::ssh::LocalShRunner;
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical tempdir");
        for (i, content) in ["a: 1\n", "a: 1\r\n", "a: 1", "a: 1\n\n\n", "a: 1\r\n\r\n"]
            .into_iter()
            .enumerate()
        {
            let path = root.join(format!("f{i}"));
            std::fs::write(&path, content).expect("write");
            let mut r = resolved(true);
            r.path = path.to_str().expect("utf8").to_string();
            let out = edit_file(
                &runner,
                &r,
                &content_hash(content),
                &replace("a: 1", "a: 2"),
                &AttrRequest::default(),
                false,
            )
            .await
            .expect("edit");
            let want = content.replace("a: 1", "a: 2");
            assert_eq!(out.after, want, "{content:?}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), want, "{content:?}");
            assert!(out.commit.warnings.is_empty(), "{:?}", out.commit.warnings);
        }
    }

    /// A newline-only difference between what the edit read and what the
    /// file holds at commit time is a change: refused, nothing written.
    #[tokio::test]
    async fn a_newline_only_change_is_refused_at_commit() {
        let runner = crate::ssh::LocalShRunner;
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().canonicalize().expect("canonical tempdir");
        let path = root.join("f");
        std::fs::write(&path, "a: 1\n\n").expect("write");
        let mut r = resolved(true);
        r.path = path.to_str().expect("utf8").to_string();
        let err = commit(
            &runner,
            &r,
            Precondition::Content("a: 1\n"),
            "a: 2\n",
            &AttrRequest::default(),
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::StaleRead { .. }), "{err:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a: 1\n\n");
    }

    /// A setuid bit already on the file is restored as it was: restoring
    /// is not requesting, so the requested-mode ceiling does not apply.
    #[tokio::test]
    async fn an_observed_special_bit_is_restored_not_refused() {
        let mut script = vec![resolves()];
        script.extend(read(CONTENT, "root", "root", "4755"));
        script.push(ok(""));
        script.push(stat("root", "root", "755"));
        script.push(ok("")); // chmod
        script.push(stat("root", "root", "4755"));
        let mock = MockSshRunner::new(script);
        commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "x",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("commit");
        assert_eq!(commands(&mock)[4], format!("sudo chmod 4755 -- {PATH}"));
    }

    /// Explicit attributes are applied only where the file differs, and
    /// reported as applied.
    #[tokio::test]
    async fn requested_attrs_are_applied_where_they_differ() {
        let mut script = vec![resolves()];
        script.extend(read(CONTENT, "app", "docker", "644"));
        script.push(ok(""));
        script.push(stat("app", "docker", "644"));
        script.push(ok("")); // chmod
        script.push(stat("app", "docker", "600"));
        let mock = MockSshRunner::new(script);

        let request = AttrRequest::parse(Some("app"), None, Some("0600")).unwrap();
        let out = commit(
            &mock,
            &resolved(true),
            Precondition::Content(CONTENT),
            "x",
            &request,
            false,
        )
        .await
        .expect("commit");
        let cmds = commands(&mock);
        assert_eq!(cmds[4], format!("chmod 0600 -- {PATH}"));
        assert!(!cmds.iter().any(|c| c.contains("chown")), "{cmds:?}");
        assert_eq!(out.attrs.applied, vec![AttrName::Mode]);
        assert!(out.attrs.restored.is_empty());
    }

    /// A create writes the file private, applies the parent's ownership and
    /// the default mode, and reports every attribute as applied.
    #[tokio::test]
    async fn a_create_takes_the_private_path_and_parent_ownership() {
        let mock = MockSshRunner::new(vec![
            ok(&format!("0 {PATH}")),
            ok(""),                                                   // install && tee
            ok("directory|4096|1700000000|alice|users|755|1001|100"), // parent
            ok(""),                                                   // chown
            ok(""),                                                   // chmod
            stat("alice", "users", "644"),
        ]);
        let out = commit(
            &mock,
            &resolved(false),
            Precondition::Absent,
            "new\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("create");
        assert!(out.created);
        assert_eq!(
            mock.recorded_stdin_calls()[0].2,
            format!("sudo install -T -m 600 -- /dev/null {PATH} && sudo tee -- {PATH} >/dev/null")
        );
        let cmds = commands(&mock);
        assert_eq!(cmds[2], format!("sudo chown 1001:100 -- {PATH}"));
        assert_eq!(cmds[3], format!("sudo chmod 0644 -- {PATH}"));
        assert_eq!(out.attrs.before, None);
        assert_eq!(out.attrs.applied.len(), 3);
    }

    /// A create under a parent owned by ids with no names takes the parent's
    /// ids: GNU `stat`'s `UNKNOWN` placeholder never reaches `chown`.
    #[tokio::test]
    async fn a_create_under_an_unnamed_parent_takes_its_ids() {
        let mock = MockSshRunner::new(vec![
            ok(&format!("0 {PATH}")),
            ok(""),                                                        // install && tee
            ok("directory|4096|1700000000|UNKNOWN|UNKNOWN|755|2000|2001"), // parent
            ok(""),                                                        // chown
            ok(""),                                                        // chmod
            stat_ids("UNKNOWN", 2000, "UNKNOWN", 2001, "644"),
        ]);
        let out = commit(
            &mock,
            &resolved(false),
            Precondition::Absent,
            "new\n",
            &AttrRequest::default(),
            true,
        )
        .await
        .expect("create");
        let cmds = commands(&mock);
        assert_eq!(cmds[2], format!("sudo chown 2000:2001 -- {PATH}"));
        assert!(!cmds.iter().any(|c| c.contains("UNKNOWN")), "{cmds:?}");
        assert_eq!(out.attrs.applied, AttrName::ALL.to_vec());
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    }

    /// A secret is overwritten without being read: only its existence and
    /// path are checked, and it must be a regular file.
    #[tokio::test]
    async fn an_exists_precondition_does_not_read_the_content() {
        let mock = MockSshRunner::new(vec![
            resolves(),
            stat("app", "app", "400"),
            ok(""), // tee
            stat("app", "app", "400"),
        ]);
        let request = AttrRequest {
            mode: Some(Mode::from_bits(0o400)),
            ..AttrRequest::default()
        };
        commit(
            &mock,
            &resolved(true),
            Precondition::Exists,
            "s3cr3t",
            &request,
            true,
        )
        .await
        .expect("commit");
        let cmds = commands(&mock);
        assert!(!cmds.iter().any(|c| c.starts_with("head")), "{cmds:?}");
        assert!(
            !cmds.iter().any(|c| c.contains("chmod")),
            "already 0400: {cmds:?}"
        );

        let mock = MockSshRunner::new(vec![
            resolves(),
            ok("directory|4096|1|app|app|700|1000|1000"),
        ]);
        let err = commit(
            &mock,
            &resolved(true),
            Precondition::Exists,
            "s",
            &request,
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    #[tokio::test]
    async fn content_over_the_cap_is_refused_before_any_command() {
        let mock = MockSshRunner::new(vec![]);
        let big = "x".repeat(MAX_FILE_BYTES as usize + 1);
        let err = commit(
            &mock,
            &resolved(true),
            Precondition::Exists,
            &big,
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        assert!(mock.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn a_precondition_that_contradicts_the_resolution_is_refused() {
        let mock = MockSshRunner::new(vec![]);
        let err = commit(
            &mock,
            &resolved(true),
            Precondition::Absent,
            "x",
            &AttrRequest::default(),
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        assert!(mock.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn overwriting_a_redacted_file_is_refused_before_reading_it() {
        let mut r = resolved(true);
        r.redaction = Some(
            crate::files::redact::RedactSpec::from_rule(&crate::inventory::RedactRule {
                path: PATH.into(),
                ..Default::default()
            })
            .unwrap(),
        );
        let mock = MockSshRunner::new(vec![]);
        let err = prepare_edit(&mock, &r, "t", &FileEdit::Overwrite("x".into()))
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
        assert!(mock.recorded_calls().is_empty());
    }
}
