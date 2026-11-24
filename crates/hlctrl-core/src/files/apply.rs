//! Applying an edit to a file on a node: the one write path every content
//! change takes, which keeps the file's ownership and mode by default.
//!
//! Two phases, so a caller can validate, snapshot and lock in between:
//!
//! 1. [`prepare_edit`] reads the file, checks the caller's read token against
//!    it, and applies a [`FileEdit`] in memory. Nothing on the node changes.
//! 2. [`commit`] — inside the project's lock session — writes it with the
//!    helper's `file.write`, under compare-and-swap: the file must still hold
//!    exactly the content the edit was computed from (its sha256), or still
//!    not exist for a create. The helper rewrites the existing inode in
//!    place, so inode, owner, group, mode and ACLs survive it; an attribute
//!    the caller asked to change is then set with `file.attrs`, only where
//!    the file differs.
//!
//! [`write_file`] is the whole sequence of §11.11 item 1 of
//! `docs/decisions/node-privileged-helper.md`: validation, the session, the
//! pre-write snapshot, validation again under the lock, the write.
//!
//! Any refusal happens before the write: no match, an ambiguous match, a
//! stale read token, a file that changed, appeared or disappeared since it
//! was read. Each is an error and nothing is written. Once the content is
//! written the commit has succeeded: an attribute step after it that fails is
//! an [`AttrWarning`] on the outcome, not an error.

use hlctrl_priv::proto::fs_ops::{
    DirCreate, DirCreateParams, FileAttrs, FileAttrsParams, FileWrite, FileWriteParams,
};
use hlctrl_priv::proto::ops::Holder;
pub use hlctrl_priv::proto::ops::HolderTool;
use hlctrl_priv::proto::stream::{Sha256Hex, StreamIn};
use hlctrl_priv::proto::types::{Expect, FsAbsPath, FsPathRef, PathRef, Stat};
use serde::Serialize;

use crate::error::{HlError, Result};
use crate::files::attrs::{AttrName, AttrRequest, AttrWarning, Attrs, ProtoAttrs};
use crate::files::edit::{Edit, apply_edits_counted, apply_edits_redacted};
use crate::files::model::{self, MAX_FILE_BYTES};
use crate::files::read::{ensure_fresh_served, read_write_base, served_digest};
use crate::files::snapshot::{capture_pre_write, capture_pre_write_at};
use crate::files::target::ResolvedFile;
use crate::files::validate::{validate_compose_in, validate_compose_shared};
use crate::inventory::NodeEntry;
use crate::priv_client::{HelperCall, StreamBuffers};
use crate::ssh::SshRunner;

/// How long a write waits for the project lock before failing `locked`.
pub const WRITE_LOCK_WAIT_MS: u32 = 5_000;

/// The most bytes of a reason a lock holder records (§9.5).
const HOLDER_REASON_MAX: usize = 200;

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
    HlError::denied_by(
        crate::files::redact::REDACTED_RULE,
        format!(
            "{} is a redacted file and cannot be written whole; change its configuration with \
             homelab_file_edit replacements and its secrets with homelab_secret_set",
            resolved.path
        ),
    )
}

/// Read `resolved` and check `read_sha256` (the token a read served) against
/// it, returning the content: what a write computed from that read must find
/// still there ([`Precondition::Content`]).
///
/// # Errors
///
/// [`HlError::NotFound`] for a file that does not exist; as
/// [`crate::files::read::read_write_base`] (a scrubbed read is refused);
/// [`HlError::StaleRead`] for a token that
/// does not match.
pub async fn read_fresh(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    read_sha256: &str,
) -> Result<String> {
    let before = read_write_base(runner, resolved).await?.content;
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
}

/// A file's attributes around a write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttrsReport {
    /// As they were before the write; `None` for a file the write created.
    pub before: Option<Attrs>,
    /// As they are after it.
    pub after: Option<Attrs>,
    /// Attributes the caller asked for and the file did not already have,
    /// now set (for a created file, every attribute the caller gave). An
    /// attribute whose step failed is not listed here but in
    /// [`CommitOutcome::warnings`].
    pub applied: Vec<AttrName>,
}

/// The outcome of a [`commit`]: the content was written.
#[derive(Debug)]
pub struct CommitOutcome {
    /// Whether the file was created rather than rewritten.
    pub created: bool,
    /// Bytes written.
    pub bytes: u64,
    pub attrs: AttrsReport,
    /// Attribute steps after the content write that failed, each with its
    /// typed cause. Empty when the file's attributes are what they should be.
    pub warnings: Vec<AttrWarning>,
}

/// The attributes a node `Stat` reports.
pub(crate) fn attrs_of(st: &Stat) -> Attrs {
    Attrs {
        owner: model::stat_owner(st),
        group: model::stat_group(st),
        mode: model::mode_string(st.mode),
    }
}

/// Write `after` to `resolved` inside `session` if it still meets `expect`,
/// keeping its ownership and mode unless `request` changes them.
///
/// For a created file, `request` is applied at creation; what it leaves
/// unset takes the helper's defaults (§7.3: the parent directory's owner and
/// group, the file mode derived from the parent's), unless an enforcing file
/// rule (`crate::file_rules`) already filled it in before the call.
///
/// # Errors
///
/// [`HlError::Helper`] with kind `limit_exceeded` for content over the size
/// cap, as a read of an oversize file;
/// [`HlError::StaleRead`] when the file no longer meets `expect` —
/// `expected` is the served digest of the content read, `actual` the current
/// one (`changed` for a redacted file, whose current token cannot be known
/// without reading it), or `absent`/the digest for a file that disappeared or
/// appeared; as the helper's `file.write`. Nothing is written after a
/// precondition fails.
pub async fn commit(
    session: &mut impl HelperCall,
    resolved: &ResolvedFile,
    expect: Precondition<'_>,
    after: &str,
    request: &AttrRequest,
) -> Result<CommitOutcome> {
    check_size(&resolved.node, after)?;
    let attrs = request.to_proto()?;
    let bytes = after.len() as u64;
    let mut input = after.as_bytes();

    let (wire_expect, create_attrs) = match expect {
        Precondition::Absent => (Expect::Absent, attrs.clone()),
        Precondition::Content(before) => (
            Expect::Sha256(Sha256Hex::of(before.as_bytes())),
            ProtoAttrs::default(),
        ),
    };
    let written = session
        .call_streaming::<FileWrite>(
            &FileWriteParams {
                role: resolved.role(),
                path: resolved.path_ref.clone(),
                expect: wire_expect,
                owner: create_attrs.owner,
                group: create_attrs.group,
                mode: create_attrs.mode,
                content: StreamIn::for_bytes(after.as_bytes()),
            },
            Some(&mut input),
            &mut StreamBuffers::default(),
        )
        .await
        .map_err(|e| stale_digests(resolved, expect, e))?;

    if written.created {
        return Ok(CommitOutcome {
            created: true,
            bytes,
            attrs: AttrsReport {
                before: None,
                after: written.after.as_ref().map(attrs_of),
                applied: request.names(),
            },
            warnings: vec![],
        });
    }

    // The content is written. From here on a failure is a warning on a
    // successful commit, never an error: an error would tell the caller
    // nothing was written, and a retry would then fail its own precondition.
    let now = written.after.as_ref().or(written.before.as_ref());
    let fix = differing(&attrs, request, now);
    let mut report = AttrsReport {
        before: written.before.as_ref().map(attrs_of),
        after: now.map(attrs_of),
        applied: vec![],
    };
    let mut warnings = Vec::new();
    if !fix.is_empty() {
        let names = fix_names(&fix);
        match session
            .call::<FileAttrs>(&FileAttrsParams {
                role: resolved.role(),
                path: resolved.path_ref.clone(),
                owner: fix.owner,
                group: fix.group,
                mode: fix.mode,
            })
            .await
        {
            Ok(m) => {
                if let Some(st) = &m.after {
                    report.after = Some(attrs_of(st));
                }
                report.applied = names;
            }
            Err(error) => warnings.push(AttrWarning {
                attrs: names,
                error,
            }),
        }
    }

    Ok(CommitOutcome {
        created: false,
        bytes,
        attrs: report,
        warnings,
    })
}

/// Change `resolved`'s owner, group or mode to what `request` gives, and
/// return the attributes it has afterwards.
///
/// The helper's `file.attrs` takes the project lock itself, so no session is
/// opened here.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for an empty `request`; otherwise as the
/// helper's `file.attrs`.
pub async fn set_attrs(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    request: &AttrRequest,
) -> Result<Attrs> {
    let attrs = request.to_proto()?;
    if attrs.is_empty() {
        return Err(HlError::InvalidInput {
            message: "supply at least one of owner, group or mode".to_string(),
        });
    }
    let m = runner
        .priv_client(&resolved.host, &resolved.user)
        .call::<FileAttrs>(&FileAttrsParams {
            role: resolved.role(),
            path: resolved.path_ref.clone(),
            owner: attrs.owner,
            group: attrs.group,
            mode: attrs.mode,
        })
        .await?;
    m.after
        .as_ref()
        .or(m.before.as_ref())
        .map(attrs_of)
        .ok_or_else(|| HlError::NotFound {
            data: Default::default(),
            message: format!("{} does not exist", resolved.path),
        })
}

/// Refuse content over the size cap before anything is sent, as the same
/// `limit_exceeded` a read of an oversize file gets from the helper (`limit:
/// max_bytes`, `max`, `value`), so a caller sees one kind for one cap.
fn check_size(node: &str, content: &str) -> Result<()> {
    let len = content.len() as u64;
    if len > MAX_FILE_BYTES {
        return Err(HlError::Helper {
            node: node.to_string(),
            error: Box::new(hlctrl_priv::proto::HelperError::limit_exceeded(
                "max_bytes",
                MAX_FILE_BYTES,
                len,
            )),
        });
    }
    Ok(())
}

/// The requested attributes `now` does not already have. With no stat to
/// compare against, every requested attribute.
pub(crate) fn differing(
    attrs: &ProtoAttrs,
    request: &AttrRequest,
    now: Option<&Stat>,
) -> ProtoAttrs {
    let Some(st) = now else {
        return attrs.clone();
    };
    ProtoAttrs {
        owner: attrs.owner.clone().filter(|_| {
            !request
                .owner
                .as_ref()
                .is_some_and(|o| o.matches(st.owner.as_deref(), st.uid))
        }),
        group: attrs.group.clone().filter(|_| {
            !request
                .group
                .as_ref()
                .is_some_and(|g| g.matches(st.group.as_deref(), st.gid))
        }),
        mode: attrs.mode.filter(|m| m.bits() != st.mode & 0o7777),
    }
}

pub(crate) fn fix_names(fix: &ProtoAttrs) -> Vec<AttrName> {
    let mut names = Vec::new();
    if fix.owner.is_some() {
        names.push(AttrName::Owner);
    }
    if fix.group.is_some() {
        names.push(AttrName::Group);
    }
    if fix.mode.is_some() {
        names.push(AttrName::Mode);
    }
    names
}

/// The helper's CAS failure in the served terms a caller compares with:
/// the token it presented, and for a redacted file never the real hash of
/// either content.
fn stale_digests(resolved: &ResolvedFile, expect: Precondition<'_>, e: HlError) -> HlError {
    let HlError::StaleRead {
        message, actual, ..
    } = e
    else {
        return e;
    };
    let expected = match expect {
        Precondition::Absent => "absent".to_string(),
        Precondition::Content(before) => match served_digest(resolved, before) {
            Ok((digest, _)) => digest,
            Err(e) => return e,
        },
    };
    let actual = match (&resolved.redaction, actual.as_str()) {
        (_, "absent") => actual,
        (Some(_), _) => match expect {
            Precondition::Absent => "present".to_string(),
            Precondition::Content(_) => "changed".to_string(),
        },
        (None, _) => actual,
    };
    HlError::StaleRead {
        message: format!("{} changed since it was read: {message}", resolved.path),
        expected,
        actual,
    }
}

/// A file write that completed: the snapshot taken before it and the commit.
#[derive(Debug)]
pub struct WriteOutcome {
    /// The pre-write snapshot ids, or `None` when there was nothing to
    /// snapshot ([`capture_pre_write`]).
    pub snapshot: Option<Vec<String>>,
    pub commit: CommitOutcome,
    /// The compose standards verdict on the written compose file's render
    /// ([`crate::approval_gate::WriteGate::standards`]): `None` when the
    /// standards are off or nothing was rendered.
    pub standards: Option<crate::standards::StandardsReport>,
    /// The missing parent directories the write created before the file,
    /// as absolute paths, outermost first; empty when the parent existed.
    pub created_dirs: Vec<String>,
}

/// Who holds a write's lock, for `lock.status`: the surface, the operation,
/// and the caller's reason cut to the 200 bytes a holder records.
pub fn write_holder(tool: HolderTool, op: &str, reason: Option<&str>) -> Holder {
    let reason = reason.map(str::trim).filter(|r| !r.is_empty()).map(|r| {
        let mut end = r.len().min(HOLDER_REASON_MAX);
        while !r.is_char_boundary(end) {
            end -= 1;
        }
        r[..end].to_string()
    });
    Holder {
        tool,
        op: op.to_string(),
        reason,
    }
}

/// Write `after` to `resolved`: §11.11 item 1 of
/// `docs/decisions/node-privileged-helper.md`.
///
/// 1. Outside any lock: the size cap, and for one of the project's compose
///    files `compose.config{candidate}` (`resolved` itself came from
///    `path.resolve`, and `expect` from the caller's `file.read`).
/// 2. A session holding the project lock (EX).
/// 3. The pre-write snapshot ([`capture_pre_write`]): fail-closed.
/// 4. For a compose file, `compose.config{candidate}` again, under the lock.
/// 5. [`commit`].
/// 6. The session closes when this returns; the caller writes the changelog
///    after.
///
/// # Errors
///
/// [`HlError::ValidationFailed`] for a candidate compose cannot render;
/// [`HlError::Locked`] when the project lock is not acquired within
/// [`WRITE_LOCK_WAIT_MS`]; a failed snapshot; as [`commit`]. Nothing is
/// written after any of them.
#[allow(clippy::too_many_arguments)]
pub async fn write_file(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    expect: Precondition<'_>,
    after: &str,
    request: &AttrRequest,
    holder: Holder,
    parents: MissingParents,
) -> Result<WriteOutcome> {
    write_file_gated(
        runner,
        entry,
        resolved,
        expect,
        after,
        request,
        holder,
        crate::approval_gate::ADMIN,
        parents,
    )
    .await
}

/// What a write does when the file's parent directory does not exist
/// ([`ResolvedFile::parent_missing`]). Every caller says which: creating
/// directories is opted into, never inherited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingParents {
    /// Refuse with the parent's `not_found`
    /// ([`ResolvedFile::missing_parent_error`]) before anything is locked,
    /// snapshotted or written.
    Refuse,
    /// Create the missing directories in the write's session, after the
    /// snapshot and before the file. Only the whole-file write tools
    /// (`homelab_file_write`, `hlctrl file-write`) pass it; the MCP edge
    /// holds a restricted principal's created directories to its coverage
    /// first.
    Create,
}

/// [`write_file`], with the compose render of a compose file gated by
/// `gate` ([`crate::approval_gate`]): the out-of-lock render decides the
/// gate (the server asks its human there, before any lock is taken), and the
/// in-lock render must pass it. A file that is not one of the project's
/// compose files is not rendered: its gate is told so
/// ([`crate::approval_gate::WriteGate::decide_unrendered`]), at the same
/// point, before any lock.
///
/// # Errors
///
/// As [`write_file`]; the gate's refusal (`approval_*`, `bind_denied`);
/// [`HlError::NotFound`] naming the parent for a missing parent under
/// [`MissingParents::Refuse`], before anything is locked.
#[allow(clippy::too_many_arguments)]
pub async fn write_file_gated(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    expect: Precondition<'_>,
    after: &str,
    request: &AttrRequest,
    holder: Holder,
    gate: crate::approval_gate::WriteGate<'_>,
    parents: MissingParents,
) -> Result<WriteOutcome> {
    if resolved.parent_missing && parents == MissingParents::Refuse {
        return Err(resolved.missing_parent_error());
    }
    check_size(&resolved.node, after)?;
    let shared = gate.report_shared();
    let change = crate::approval_gate::WriteChange {
        before: match expect {
            Precondition::Absent => None,
            Precondition::Content(before) => Some(before),
        },
        after,
        attrs: request,
    };
    let (content_gate, standards) =
        match validate_compose_shared(runner, resolved, after, shared).await? {
            Some(check) => {
                // A tenant is refused a standards error before anything is
                // asked or locked; an admin's findings travel with the write.
                let standards = gate
                    .standards(runner, resolved, entry.lan_ip, &check)
                    .await?;
                (
                    Some(gate.decide(resolved, change, &check).await?),
                    standards,
                )
            }
            None => {
                gate.decide_unrendered(resolved, change).await?;
                (None, None)
            }
        };

    let mut session = resolved
        .write_conn(runner, WRITE_LOCK_WAIT_MS, holder)
        .await?;
    // A missing parent's directories are created on its nearest existing
    // ancestor, so the snapshot is of that ancestor's dataset, taken before
    // anything is created: a failed snapshot still leaves the node as it was.
    let snapshot = if resolved.parent_missing {
        let anchor = resolved.nearest_existing_ancestor(&mut session).await?;
        capture_pre_write_at(&mut session, entry, resolved, anchor).await?
    } else {
        capture_pre_write(&mut session, entry, resolved).await?
    };
    if let Some(check) = validate_compose_in(&mut session, resolved, after, shared).await? {
        crate::approval_gate::annotated(
            resolved,
            content_gate
                .as_ref()
                .unwrap_or(&crate::approval_gate::ContentGate::Admin)
                .check(&resolved.node, &check),
        )?;
        // The in-lock render is judged again, so what is written passed.
        gate.standards(runner, resolved, entry.lan_ip, &check)
            .await?;
    }
    let created_dirs = if resolved.parent_missing {
        create_parents(&mut session, resolved).await?
    } else {
        Vec::new()
    };
    let commit = commit(&mut session, resolved, expect, after, request)
        .await
        .map_err(|e| left_behind(e, &created_dirs))?;
    drop(session);

    Ok(WriteOutcome {
        snapshot,
        commit,
        standards,
        created_dirs,
    })
}

/// Create `resolved`'s missing parent directories (`dir.create` with
/// `parents`) inside `session`, and return the ones created as absolute
/// paths, outermost first. The helper judges every component it creates by
/// the request's role, policy and floor; each created directory takes its
/// parent's owner, group and default mode.
///
/// # Errors
///
/// As the helper's `dir.create`.
async fn create_parents(
    session: &mut impl HelperCall,
    resolved: &ResolvedFile,
) -> Result<Vec<String>> {
    // The parent as the helper names it: in its root, or (an admin's path
    // outside every root) absolute, beneath the host root.
    let parent = match &resolved.path_ref {
        FsPathRef::Root(_) => resolved.parent_ref().map(FsPathRef::Root),
        FsPathRef::Abs(a) => a
            .rel()
            .parent()
            .and_then(|rel| FsAbsPath::parse(&format!("/{rel}")).ok())
            .map(FsPathRef::Abs),
    }
    .ok_or_else(|| HlError::InvalidInput {
        message: format!("{} has no parent directory to create", resolved.path),
    })?;
    let made = session
        .call::<DirCreate>(&DirCreateParams {
            role: resolved.role(),
            path: parent.clone(),
            owner: None,
            group: None,
            mode: None,
            parents: true,
        })
        .await?;
    made.created
        .into_iter()
        .map(|rel| match &parent {
            FsPathRef::Root(p) => resolved
                .policy
                .abs_path(&PathRef {
                    root: p.root.clone(),
                    rel: rel.clone(),
                })
                .ok_or_else(|| HlError::InvalidInput {
                    message: format!(
                        "created directory {rel} is in root {}, which the node's policy \
                         does not list",
                        p.root
                    ),
                }),
            FsPathRef::Abs(_) => Ok(format!("/{rel}")),
        })
        .collect()
}

/// `e`, a write's failure after `created` directories were made for it, with
/// those directories named where the error carries data (`created_dirs`):
/// they are left in place, empty, and a retry finds them there.
fn left_behind(e: HlError, created: &[String]) -> HlError {
    if created.is_empty() {
        return e;
    }
    let note = |data: &mut crate::error::ErrorData| {
        data.insert("created_dirs".to_string(), serde_json::json!(created));
    };
    match e {
        HlError::NotFound { message, mut data } => {
            note(&mut data);
            HlError::NotFound { message, data }
        }
        HlError::Denied { message, mut data } => {
            note(&mut data);
            HlError::Denied { message, data }
        }
        HlError::Helper { node, mut error } => {
            note(&mut error.data);
            HlError::Helper { node, error }
        }
        e => e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::model::content_hash;
    use crate::files::read::read_file;
    use crate::files::target::FileSelector;
    use crate::files::testing::{self, APPS, fixture};
    use crate::fs::guard::Operation;
    use crate::priv_client::testing::{FakeHelper, RuntimeFixture};
    use hlctrl_priv::proto::docker_ops::{ComposeConfig, ConfigReport};
    use hlctrl_priv::proto::fs_ops::FileWriteResult;
    use hlctrl_priv::proto::types::{Kind, Mutated};
    use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

    const CONTENT: &str = "a: 1\nb: 2\n";

    fn replace(old: &str, new: &str) -> FileEdit {
        FileEdit::Replace(vec![Edit {
            old: old.into(),
            new: new.into(),
            replace_all: false,
        }])
    }

    fn holder() -> Holder {
        write_holder(HolderTool::Mcp, "file.edit", Some("test"))
    }

    fn fx() -> Option<RuntimeFixture> {
        fixture(|t| {
            std::fs::write(t.join(APPS).join("myapp/conf/a.yml"), CONTENT).unwrap();
        })
    }

    async fn at(h: &FakeHelper, fx: &RuntimeFixture, rel: &str) -> ResolvedFile {
        testing::resolve(
            h,
            fx,
            &FileSelector::Relative(rel.into()),
            Operation::Mutate,
        )
        .await
        .unwrap()
    }

    fn on_disk(fx: &RuntimeFixture, rel: &str) -> std::result::Result<String, std::io::Error> {
        std::fs::read_to_string(fx.path().join(APPS).join("myapp").join(rel))
    }

    async fn write(
        h: &FakeHelper,
        r: &ResolvedFile,
        expect: Precondition<'_>,
        after: &str,
        request: &AttrRequest,
    ) -> Result<WriteOutcome> {
        let entry = testing::inventory("/unused", None)
            .get("box4")
            .unwrap()
            .clone();
        write_file(
            h,
            &entry,
            r,
            expect,
            after,
            request,
            holder(),
            MissingParents::Create,
        )
        .await
    }

    // ---- the edit, against the real op ----------------------------------

    #[tokio::test]
    async fn a_unique_replacement_is_written_in_place_and_keeps_its_attrs() {
        let Some(fx) = fx() else { return };
        let path = fx.path().join(APPS).join("myapp/conf/a.yml");
        let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&path).unwrap());
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a.yml").await;
        let prepared = prepare_edit(&h, &r, &content_hash(CONTENT), &replace("b: 2", "b: 3"))
            .await
            .unwrap();
        assert_eq!(prepared.after, "a: 1\nb: 3\n");
        assert_eq!(prepared.replacements, Some(1));
        let out = write(
            &h,
            &r,
            Precondition::Content(&prepared.before),
            &prepared.after,
            &AttrRequest::default(),
        )
        .await
        .unwrap();
        assert!(!out.commit.created);
        assert_eq!(out.commit.bytes, 10);
        assert!(out.commit.warnings.is_empty());
        assert_eq!(out.commit.attrs.before, out.commit.attrs.after);
        assert!(out.commit.attrs.applied.is_empty());
        assert_eq!(out.snapshot, None, "the node has no snapshot backend");
        assert_eq!(on_disk(&fx, "conf/a.yml").unwrap(), "a: 1\nb: 3\n");
        let now = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&path).unwrap());
        assert_eq!(ino, now, "the inode is rewritten, never replaced");
        // The write ran inside a session holding the project lock.
        let sessions = h.sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].params.keys[0].name, "myapp");
        assert_eq!(sessions[0].params.holder.op, "file.edit");
    }

    #[tokio::test]
    async fn ambiguous_and_missing_matches_write_nothing() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a.yml").await;
        for edit in [replace(": ", "="), replace("zzz", "y")] {
            let err = prepare_edit(&h, &r, &content_hash(CONTENT), &edit)
                .await
                .unwrap_err();
            assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        }
        let all = FileEdit::Replace(vec![Edit {
            old: ": ".into(),
            new: "=".into(),
            replace_all: true,
        }]);
        let p = prepare_edit(&h, &r, &content_hash(CONTENT), &all)
            .await
            .unwrap();
        assert_eq!(p.after, "a=1\nb=2\n");
        assert_eq!(on_disk(&fx, "conf/a.yml").unwrap(), CONTENT);
    }

    #[tokio::test]
    async fn a_stale_read_token_writes_nothing() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a.yml").await;
        let err = prepare_edit(&h, &r, &content_hash("other"), &replace("b: 2", "b: 3"))
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::StaleRead { .. }), "{err:?}");
        assert!(h.sessions().is_empty());
    }

    /// The CAS: a file changed after it was read — by one newline — is not
    /// overwritten, and the error carries the digests the caller compares.
    #[tokio::test]
    async fn a_file_changed_between_read_and_write_is_refused() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a.yml").await;
        let p = prepare_edit(&h, &r, &content_hash(CONTENT), &replace("b: 2", "b: 3"))
            .await
            .unwrap();
        let changed = format!("{CONTENT}\n");
        std::fs::write(fx.path().join(APPS).join("myapp/conf/a.yml"), &changed).unwrap();
        let err = write(
            &h,
            &r,
            Precondition::Content(&p.before),
            &p.after,
            &AttrRequest::default(),
        )
        .await
        .unwrap_err();
        let HlError::StaleRead {
            expected, actual, ..
        } = &err
        else {
            panic!("expected stale_read, got {err:?}");
        };
        assert_eq!(expected, &content_hash(CONTENT));
        assert_eq!(actual, &content_hash(&changed));
        assert_eq!(on_disk(&fx, "conf/a.yml").unwrap(), changed);
    }

    #[tokio::test]
    async fn a_file_created_since_it_was_resolved_is_not_overwritten() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/new.yml").await;
        assert!(!r.exists);
        std::fs::write(fx.path().join(APPS).join("myapp/conf/new.yml"), "x: 1\n").unwrap();
        let err = write(
            &h,
            &r,
            Precondition::Absent,
            "y: 2\n",
            &AttrRequest::default(),
        )
        .await
        .unwrap_err();
        let HlError::StaleRead { expected, .. } = &err else {
            panic!("expected stale_read, got {err:?}");
        };
        assert_eq!(expected, "absent");
        assert_eq!(on_disk(&fx, "conf/new.yml").unwrap(), "x: 1\n");
    }

    #[tokio::test]
    async fn a_file_removed_since_it_was_read_is_not_recreated() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a.yml").await;
        std::fs::remove_file(fx.path().join(APPS).join("myapp/conf/a.yml")).unwrap();
        let err = write(
            &h,
            &r,
            Precondition::Content(CONTENT),
            "z\n",
            &AttrRequest::default(),
        )
        .await
        .unwrap_err();
        let HlError::StaleRead { actual, .. } = &err else {
            panic!("expected stale_read, got {err:?}");
        };
        assert_eq!(actual, "absent");
        assert!(on_disk(&fx, "conf/a.yml").is_err());
    }

    /// A create takes the helper's defaults: the parent's owner and group.
    #[tokio::test]
    async fn a_create_writes_the_file_and_reports_its_attrs() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/new.yml").await;
        let req = AttrRequest::parse(None, None, Some("0640")).unwrap();
        let out = write(&h, &r, Precondition::Absent, "n: 1\n", &req)
            .await
            .unwrap();
        assert!(out.commit.created);
        assert_eq!(out.commit.attrs.applied, [AttrName::Mode]);
        assert_eq!(out.commit.attrs.before, None);
        assert_eq!(out.commit.attrs.after.as_ref().unwrap().mode, "0640");
        assert_eq!(on_disk(&fx, "conf/new.yml").unwrap(), "n: 1\n");
        // Its parent existed: nothing else was created.
        assert!(out.created_dirs.is_empty());
    }

    /// A create under missing directories makes them, against the real ops,
    /// and reports them; the requested attrs go to the file only.
    #[tokio::test]
    async fn a_create_under_a_missing_parent_makes_the_directories() {
        let Some(fx) = fx() else { return };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a/b/new.yml").await;
        assert!(r.parent_missing);
        let req = AttrRequest::parse(None, None, Some("0640")).unwrap();
        let out = write(&h, &r, Precondition::Absent, "n: 1\n", &req)
            .await
            .unwrap();
        assert!(out.commit.created);
        assert_eq!(on_disk(&fx, "conf/a/b/new.yml").unwrap(), "n: 1\n");
        let dir = format!("{}/{APPS}/myapp/conf", fx.path().display());
        assert_eq!(out.created_dirs, [format!("{dir}/a"), format!("{dir}/a/b")]);
        let mode = |p: &str| {
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(fx.path().join(APPS).join("myapp").join(p))
                    .unwrap()
                    .permissions(),
            ) & 0o7777
        };
        assert_eq!(mode("conf/a/b/new.yml"), 0o640);
    }

    /// A write that fails after its directories were made names them on the
    /// error: they are left in place, empty.
    #[tokio::test]
    async fn a_write_failing_after_its_directories_names_them() {
        let h = testing::canned_helper();
        h.on::<hlctrl_priv::proto::fs_ops::DirCreate, _>(|p| {
            let rel = p.path.rel().clone();
            Ok(hlctrl_priv::proto::fs_ops::DirCreateResult {
                created: vec![rel],
                before: None,
                after: None,
            })
        });
        h.on::<FileWrite, _>(|_| Err(HelperError::new(ErrorKind::Io, "disk full")));
        let mut r = testing::resolve_canned(
            &h,
            &FileSelector::Relative("new/x.txt".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        r.exists = false;
        r.parent_missing = true;
        let e = write(&h, &r, Precondition::Absent, "x\n", &AttrRequest::default())
            .await
            .unwrap_err();
        let HlError::Helper { error, .. } = &e else {
            panic!("{e:?}");
        };
        assert_eq!(
            error.data["created_dirs"],
            serde_json::json!([format!("{}/myapp/new", testing::CANNED_ROOT)])
        );
    }

    /// A caller that does not opt into creating parents gets the parent's
    /// `not_found` before anything is locked, snapshotted, made or written.
    #[tokio::test]
    async fn a_missing_parent_is_refused_unless_creating_was_asked_for() {
        let h = testing::canned_helper();
        canned_write(&h);
        h.on::<hlctrl_priv::proto::fs_ops::DirCreate, _>(|_| panic!("dir.create ran"));
        let mut r = testing::resolve_canned(
            &h,
            &FileSelector::Relative("new/x.txt".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        r.exists = false;
        r.parent_missing = true;
        let before = h.calls().len();
        let entry = testing::inventory("/unused", None)
            .get("box4")
            .unwrap()
            .clone();
        let e = write_file(
            &h,
            &entry,
            &r,
            Precondition::Absent,
            "x\n",
            &AttrRequest::default(),
            holder(),
            MissingParents::Refuse,
        )
        .await
        .unwrap_err();
        let HlError::NotFound { data, .. } = &e else {
            panic!("{e:?}");
        };
        assert_eq!(
            data["target"],
            format!("{}/myapp/new", testing::CANNED_ROOT)
        );
        assert_eq!(h.calls().len(), before, "{:?}", h.calls());
        assert!(h.sessions().is_empty());
    }

    /// The directories are made in the write's session, before the file, and
    /// only when the parent is missing.
    #[tokio::test]
    async fn the_directories_are_made_in_the_session_before_the_file() {
        for missing in [true, false] {
            let h = testing::canned_helper();
            canned_write(&h);
            h.on::<hlctrl_priv::proto::fs_ops::DirCreate, _>(|p| {
                Ok(hlctrl_priv::proto::fs_ops::DirCreateResult {
                    created: vec![p.path.rel().clone()],
                    before: None,
                    after: None,
                })
            });
            let mut r = testing::resolve_canned(
                &h,
                &FileSelector::Relative("new/x.txt".into()),
                Operation::Mutate,
            )
            .await
            .unwrap();
            r.exists = false;
            r.parent_missing = missing;
            let out = write(&h, &r, Precondition::Absent, "x\n", &AttrRequest::default())
                .await
                .unwrap();
            let calls: Vec<(Method, bool)> = h
                .calls()
                .into_iter()
                .filter(|c| matches!(c.method, Method::DirCreate | Method::FileWrite))
                .map(|c| (c.method, c.in_session))
                .collect();
            if missing {
                assert_eq!(
                    calls,
                    [(Method::DirCreate, true), (Method::FileWrite, true)]
                );
                let d = &h.calls_of(Method::DirCreate)[0];
                assert_eq!(d.params["parents"], true);
                assert_eq!(d.params["path"]["rel"], "myapp/new");
                assert_eq!(
                    out.created_dirs,
                    [format!("{}/myapp/new", testing::CANNED_ROOT)]
                );
            } else {
                assert_eq!(calls, [(Method::FileWrite, true)]);
                assert!(out.created_dirs.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn content_over_the_cap_is_refused_before_any_call() {
        let h = testing::canned_helper();
        let r = testing::resolve_canned(&h, &FileSelector::Compose, Operation::Mutate)
            .await
            .unwrap();
        let big = "a".repeat(usize::try_from(MAX_FILE_BYTES).unwrap() + 1);
        let err = write(
            &h,
            &r,
            Precondition::Content("x"),
            &big,
            &AttrRequest::default(),
        )
        .await
        .unwrap_err();
        // The read's kind, with the limit and the value as data.
        let HlError::Helper { error, .. } = &err else {
            panic!("expected limit_exceeded, got {err:?}");
        };
        assert_eq!(
            error.kind,
            hlctrl_priv::proto::ErrorKind::LimitExceeded,
            "{err:?}"
        );
        assert_eq!(error.data_str("limit"), Some("max_bytes"));
        assert_eq!(error.data["value"], MAX_FILE_BYTES + 1);
        assert!(h.sessions().is_empty());
    }

    /// A read the node scrubbed of a secret value is no base for a write: an
    /// edit or an overwrite would put `<redacted>` over the secret (F14).
    #[tokio::test]
    async fn a_scrubbed_file_cannot_be_written_through_the_file_tools() {
        const SECRET: &str = "a-long-secret-value-1";
        let Some(fx) = fixture(|t| {
            let app = t.join(APPS).join("myapp");
            std::fs::create_dir(app.join("secrets")).unwrap();
            std::fs::write(app.join("secrets/db.env"), format!("PW={SECRET}\n")).unwrap();
            std::fs::write(app.join("conf/a.yml"), format!("pw: {SECRET}\nb: 2\n")).unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let r = at(&h, &fx, "conf/a.yml").await;
        let read = read_file(&h, &r).await.unwrap();
        assert_eq!(read.content, "pw: <redacted>\nb: 2\n");
        assert_eq!(read.redactions, 1);
        for edit in [
            replace("b: 2", "b: 3"),
            FileEdit::Overwrite("pw: <redacted>\nb: 3\n".into()),
        ] {
            let err = prepare_edit(&h, &r, &read.sha256, &edit).await.unwrap_err();
            let HlError::Denied { data, .. } = &err else {
                panic!("{err:?}");
            };
            assert_eq!(
                data.get("rule").and_then(|v| v.as_str()),
                Some(crate::files::read::SCRUBBED_FILE_RULE),
                "{err:?}"
            );
            assert!(err.to_string().contains("homelab_secret_wire"), "{err}");
        }
        assert!(h.sessions().is_empty(), "nothing was written");
        assert_eq!(
            on_disk(&fx, "conf/a.yml").unwrap(),
            format!("pw: {SECRET}\nb: 2\n")
        );
        let hints = crate::hints::hints_for(
            &prepare_edit(&h, &r, &read.sha256, &replace("b", "c"))
                .await
                .unwrap_err(),
        );
        assert!(hints.iter().any(|h| h.rule == "scrubbed_file"), "{hints:?}");
    }

    #[tokio::test]
    async fn overwriting_a_redacted_file_is_refused_before_reading_it() {
        let h = testing::canned_helper();
        let mut r = testing::resolve_canned(&h, &FileSelector::Compose, Operation::Mutate)
            .await
            .unwrap();
        r.redaction = Some(
            crate::files::redact::RedactSpec::from_rule(&crate::inventory::RedactRule {
                path: r.path.clone(),
                ..Default::default()
            })
            .unwrap(),
        );
        let err = prepare_edit(&h, &r, "x", &FileEdit::Overwrite("y".into()))
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
        assert!(h.calls_of(Method::FileRead).is_empty());
    }

    // ---- the sequence and the attribute step, canned ------------------------

    fn stat(owner: &str, mode: u32) -> Stat {
        Stat {
            kind: Kind::File,
            size: 10,
            mtime_ns: 0,
            uid: 1000,
            gid: 998,
            owner: Some(owner.into()),
            group: Some("docker".into()),
            mode,
            nlink: 1,
            dev: 1,
            ino: 1,
        }
    }

    /// A numeric request is compared with the node's uid/gid, a name with
    /// the name it reports, so neither re-applies an attribute already held.
    #[test]
    fn differing_compares_ids_with_ids_and_names_with_names() {
        let st = stat("app", 0o644);
        let same = AttrRequest::parse(Some("1000"), Some("998"), Some("0644")).unwrap();
        let fix = differing(&same.to_proto().unwrap(), &same, Some(&st));
        assert!(fix.is_empty(), "{fix:?}");

        let other = AttrRequest::parse(Some("1001"), Some("999"), None).unwrap();
        let fix = differing(&other.to_proto().unwrap(), &other, Some(&st));
        assert!(fix.owner.is_some() && fix.group.is_some() && fix.mode.is_none());

        let named = AttrRequest::parse(Some("app"), Some("docker"), None).unwrap();
        assert!(differing(&named.to_proto().unwrap(), &named, Some(&st)).is_empty());
    }

    fn canned_write(h: &FakeHelper) {
        h.on::<FileWrite, _>(|p| {
            Ok(FileWriteResult {
                created: false,
                sha256: p.content.sha256,
                before: Some(stat("app", 0o644)),
                after: Some(stat("app", 0o644)),
            })
        });
    }

    /// Validation outside the lock, then the session: snapshot (none here),
    /// validation again, the write — in that order.
    #[tokio::test]
    async fn a_compose_write_validates_outside_and_inside_the_session() {
        let h = testing::canned_helper();
        canned_write(&h);
        h.on::<ComposeConfig, _>(|_| {
            Ok(ConfigReport {
                ok: true,
                error: None,
                ..ConfigReport::default()
            })
        });
        let r = testing::resolve_canned(&h, &FileSelector::Compose, Operation::Mutate)
            .await
            .unwrap();
        write(
            &h,
            &r,
            Precondition::Content("services: {}\n"),
            "services: {}\n# x\n",
            &AttrRequest::default(),
        )
        .await
        .unwrap();
        let calls: Vec<(Method, bool)> = h
            .calls()
            .into_iter()
            .filter(|c| matches!(c.method, Method::ComposeConfig | Method::FileWrite))
            .map(|c| (c.method, c.in_session))
            .collect();
        assert_eq!(
            calls,
            [
                (Method::ComposeConfig, false),
                (Method::ComposeConfig, true),
                (Method::FileWrite, true)
            ]
        );
        let w = &h.calls_of(Method::FileWrite)[0];
        assert_eq!(w.params["expect"]["sha256"], content_hash("services: {}\n"));
    }

    /// A render failure is reported and nothing is written; the session is
    /// never opened.
    #[tokio::test]
    async fn a_candidate_compose_cannot_render_is_not_written() {
        let h = testing::canned_helper();
        canned_write(&h);
        h.on::<ComposeConfig, _>(|_| {
            Ok(ConfigReport {
                ok: false,
                error: Some("services.web.image: field required".into()),
                ..ConfigReport::default()
            })
        });
        let r = testing::resolve_canned(&h, &FileSelector::Compose, Operation::Mutate)
            .await
            .unwrap();
        let err = write(
            &h,
            &r,
            Precondition::Content("a"),
            "b",
            &AttrRequest::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::ValidationFailed { .. }), "{err:?}");
        assert!(h.sessions().is_empty());
        assert!(h.calls_of(Method::FileWrite).is_empty());
    }

    #[tokio::test]
    async fn a_held_lock_fails_locked_and_writes_nothing() {
        let h = testing::canned_helper();
        canned_write(&h);
        h.fail_sessions(HelperError::new(ErrorKind::Locked, "held by deploy"));
        let r = testing::resolve_canned(
            &h,
            &FileSelector::Relative("c.yml".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        let err = write(
            &h,
            &r,
            Precondition::Content("a"),
            "b",
            &AttrRequest::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::Locked { .. }), "{err:?}");
        assert!(h.calls_of(Method::FileWrite).is_empty());
    }

    /// Requested attributes are applied with `file.attrs` only where they
    /// differ; the edit itself never carries them.
    #[tokio::test]
    async fn requested_attrs_are_applied_where_they_differ() {
        let h = testing::canned_helper();
        canned_write(&h);
        h.on::<FileAttrs, _>(|_| {
            Ok(Mutated {
                before: Some(stat("app", 0o644)),
                after: Some(stat("app", 0o600)),
            })
        });
        let r = testing::resolve_canned(
            &h,
            &FileSelector::Relative("c.yml".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        let req = AttrRequest::parse(Some("app"), None, Some("0600")).unwrap();
        let out = write(&h, &r, Precondition::Content("a"), "b", &req)
            .await
            .unwrap();
        let w = &h.calls_of(Method::FileWrite)[0];
        assert!(w.params.get("owner").is_none() && w.params.get("mode").is_none());
        let a = &h.calls_of(Method::FileAttrs)[0];
        assert!(a.in_session);
        assert!(
            a.params.get("owner").is_none(),
            "owner already app: {:?}",
            a.params
        );
        assert_eq!(a.params["mode"], 0o600);
        assert_eq!(out.commit.attrs.applied, [AttrName::Mode]);
        assert_eq!(out.commit.attrs.after.unwrap().mode, "0600");
    }

    /// Once the content is written, a failed attribute step is a warning.
    #[tokio::test]
    async fn a_failed_attrs_step_after_the_write_is_a_warning() {
        let h = testing::canned_helper();
        canned_write(&h);
        h.on::<FileAttrs, _>(|_| Err(HelperError::new(ErrorKind::Denied, "no")));
        let r = testing::resolve_canned(
            &h,
            &FileSelector::Relative("c.yml".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        let req = AttrRequest::parse(None, None, Some("0600")).unwrap();
        let out = write(&h, &r, Precondition::Content("a"), "b", &req)
            .await
            .unwrap();
        assert_eq!(out.commit.warnings.len(), 1);
        assert!(out.commit.warnings[0].concerns(AttrName::Mode));
        assert!(matches!(
            out.commit.warnings[0].error,
            HlError::Denied { .. }
        ));
        assert!(out.commit.attrs.applied.is_empty());
    }

    /// A redacted file's CAS failure never carries a real hash.
    #[tokio::test]
    async fn a_redacted_files_stale_read_carries_tokens_only() {
        let h = testing::canned_helper();
        h.on::<FileWrite, _>(|_| {
            Err(HelperError::new(ErrorKind::StaleRead, "changed")
                .with("expected", content_hash("a"))
                .with("actual", content_hash("CANARY")))
        });
        let mut r = testing::resolve_canned(
            &h,
            &FileSelector::Relative("c.yml".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        r.redaction = Some(
            crate::files::redact::RedactSpec::from_rule(&crate::inventory::RedactRule {
                path: r.path.clone(),
                ..Default::default()
            })
            .unwrap(),
        );
        let err = write(
            &h,
            &r,
            Precondition::Content("a: 1\n"),
            "a: 2\n",
            &AttrRequest::default(),
        )
        .await
        .unwrap_err();
        let HlError::StaleRead {
            expected, actual, ..
        } = &err
        else {
            panic!("expected stale_read, got {err:?}");
        };
        assert_eq!(expected, &served_digest(&r, "a: 1\n").unwrap().0);
        assert_eq!(actual, "changed");
    }

    #[test]
    fn a_long_reason_is_cut_at_a_char_boundary() {
        let h = write_holder(HolderTool::Cli, "file.write", Some(&"é".repeat(150)));
        assert!(h.reason.as_ref().unwrap().len() <= HOLDER_REASON_MAX);
        assert!(
            write_holder(HolderTool::Mcp, "x", Some("  "))
                .reason
                .is_none()
        );
    }
}
