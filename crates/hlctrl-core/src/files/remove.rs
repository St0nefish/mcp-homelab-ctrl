//! Removing, renaming and creating directories under a service's directory:
//! the helper's `file.remove`, `dir.remove`, `dir.remove_tree`, `file.rename`
//! and `dir.create`.
//!
//! Each runs the edit sequence of §11.11 item 3 of
//! `docs/decisions/node-privileged-helper.md`, the one [`write_file`] runs
//! for a write: a session holding the project lock, the pre-write snapshot
//! (fail-closed, [`capture_pre_write`]), then the op, inside that session.
//! The helper refuses what it must: a directory that is not empty, a root, a
//! project directory holding a compose file, a mountpoint, a file with more
//! than one link, a rename onto an existing name. Those refusals reach the
//! caller as the helper's own typed errors. This layer adds two checks: a
//! rename onto a name a write would validate faces the validation that
//! write would ([`validate_destination`]), and every removal reads its path
//! back ([`confirm_gone`]), so a removal the node did not carry out is an
//! error rather than a silent success.
//!
//! [`preflight`] is the same call with `preflight: true`: the reads a removal
//! does first, and none of the removal. It locks nothing, snapshots nothing,
//! asks nothing and logs nothing.
//!
//! [`write_file`]: crate::files::apply::write_file

use hlctrl_priv::proto::fs_ops::{
    DirCreate, DirCreateParams, DirRemove, DirRemoveParams, DirRemoveTree, DirRemoveTreeParams,
    DirRemoveTreeResult, FileRemove, FileRemoveParams, FileRename, FileRenameParams, PathStat,
    PathStatParams,
};
use hlctrl_priv::proto::ops::Holder;
use hlctrl_priv::proto::stream::Sha256Hex;
use hlctrl_priv::proto::types::{Kind, Mutated, RemoveExpect, Stat};
use hlctrl_priv::proto::{ErrorKind, HelperError};
use serde::Serialize;
use serde_json::Value;
use serde_json::json;

use crate::error::{HlError, Result, envelope};
use crate::files::apply::WRITE_LOCK_WAIT_MS;
use crate::files::attrs::AttrRequest;
use crate::files::list::list_dir_filtered;
use crate::files::model::{self, EntryKind};
use crate::files::read::read_file;
use crate::files::snapshot::{capture_pre_write, no_snapshot_warning};
use crate::files::target::ResolvedFile;
use crate::files::validate::{
    ContentKind, kind_for, validate_compose, validate_compose_in, validate_local,
};
use crate::inventory::NodeEntry;
use crate::priv_client::{HelperCall, WriteConn};
use crate::ssh::SshRunner;
use crate::verify::PostState;

/// What a remove or rename found, or left, at a path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Observed {
    pub kind: EntryKind,
    pub size: u64,
    pub owner: String,
    pub group: String,
    /// Four octal digits, special bits included.
    pub mode: String,
}

impl From<&Stat> for Observed {
    fn from(st: &Stat) -> Self {
        Self {
            kind: st.kind.into(),
            size: st.size,
            owner: model::stat_owner(st),
            group: model::stat_group(st),
            mode: model::mode_string(st.mode),
        }
    }
}

/// A remove or rename that completed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// The pre-write snapshot ids, or `None` when there was nothing to
    /// snapshot ([`capture_pre_write`]).
    pub snapshot: Option<Vec<String>>,
    /// The source as it was (for a rename, the file that was moved).
    pub before: Option<Observed>,
    /// The destination as it is; `None` for a remove.
    pub after: Option<Observed>,
    /// What the change left that the caller must know about.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<ChangeWarning>,
    /// What the node said when a removal read the path back. Absent from the
    /// result for a rename or a create, which read nothing back. A target
    /// the node still has never reaches here: it is
    /// [`HlError::VerifyFailed`] instead.
    #[serde(skip_serializing_if = "PostState::is_not_read")]
    pub exists: PostState,
}

impl Change {
    /// The change, with [`ChangeWarning::NoSnapshotBackend`] when `entry`'s
    /// node takes no pre-write snapshot.
    fn new(entry: &NodeEntry, snapshot: Option<Vec<String>>, m: &Mutated) -> Self {
        Self {
            snapshot,
            before: m.before.as_ref().map(Observed::from),
            after: m.after.as_ref().map(Observed::from),
            warnings: no_snapshot_warning(entry).into_iter().collect(),
            exists: PostState::default(),
        }
    }

    /// The `exists` field of the result: the read-back's answer, `null` when
    /// the node could not be asked, and nothing when this change read no
    /// state back. Both ingress edges render it the same way.
    pub fn exists_field(&self) -> Option<serde_json::Value> {
        self.exists.field()
    }
}

/// Something a completed change left behind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "warning", rename_all = "snake_case")]
pub enum ChangeWarning {
    /// A rename moved one of the project's compose files away: the project
    /// has no `file` (relative to its directory) until one is put back, and
    /// compose cannot render or deploy it.
    ComposeFileRemoved { file: String },
    /// The node's declared filesystem takes no pre-write snapshot (a
    /// `directory` node): `snapshot` is null, and there is nothing to roll
    /// this change back to.
    NoSnapshotBackend {
        filesystem: crate::fs::capability::Filesystem,
    },
}

/// What a file removal requires of the file's content.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a `read_sha256` that is not 64 lowercase hex
/// characters.
pub fn remove_expectation(read_sha256: Option<&str>) -> Result<RemoveExpect> {
    match read_sha256 {
        None => Ok(RemoveExpect::Any),
        Some(h) => Sha256Hex::parse(h)
            .map(RemoveExpect::Sha256)
            .map_err(|rule| HlError::InvalidInput {
                message: format!("invalid read_sha256 {h:?}: {rule}"),
            }),
    }
}

fn require_exists(resolved: &ResolvedFile) -> Result<()> {
    if resolved.exists {
        Ok(())
    } else {
        Err(HlError::NotFound {
            data: Default::default(),
            message: format!("{} does not exist", resolved.path),
        })
    }
}

/// The read-back after a removal: stat the path again, on the same connection
/// that still holds the project lock, and record what the node said in
/// `change` as `exists`.
///
/// A path the node still has after a removal that reported success is
/// [`HlError::VerifyFailed`]: the caller must not act as though it were gone.
/// A stat that failed for any other reason is not the removal's failure — the
/// path may well be gone — so it leaves `exists` null and the call succeeds.
/// The read-back changes nothing: it is a `path.stat`.
async fn confirm_gone(
    session: &mut WriteConn,
    resolved: &ResolvedFile,
    change: &mut Change,
) -> Result<()> {
    let there = match session
        .call::<PathStat>(&PathStatParams {
            role: resolved.role(),
            path: resolved.path_ref.clone(),
        })
        .await
    {
        Ok(_) => true,
        Err(HlError::NotFound { .. }) => false,
        Err(_) => {
            change.exists = PostState::Unknown;
            return Ok(());
        }
    };
    change.exists = PostState::There(there);
    if there {
        return Err(HlError::verify_failed(
            "path",
            format!(
                "{} is still there after the removal reported success",
                resolved.path
            ),
            &[("path", json!(resolved.path))],
        ));
    }
    Ok(())
}

/// Remove the regular file `resolved` names, if it still has the content
/// `expect` requires, and read the path back: the change carries `exists`.
///
/// # Errors
///
/// [`HlError::NotFound`] for a path that does not exist; [`HlError::Locked`]
/// when the project lock is not acquired within [`WRITE_LOCK_WAIT_MS`]; a
/// failed snapshot; [`HlError::StaleRead`] for content that is not what
/// `expect` names; as the helper's `file.remove`. Nothing is removed after
/// any of them. A path the node still has after the removal is
/// [`HlError::VerifyFailed`]; a read-back that could not be answered is not
/// an error.
pub async fn remove_file(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    expect: RemoveExpect,
    holder: Holder,
) -> Result<Change> {
    require_exists(resolved)?;
    let mut session = resolved
        .write_conn(runner, WRITE_LOCK_WAIT_MS, holder)
        .await?;
    let snapshot = capture_pre_write(&mut session, entry, resolved).await?;
    let removed = session
        .call::<FileRemove>(&FileRemoveParams {
            role: resolved.role(),
            path: resolved.path_ref.clone(),
            expect,
        })
        .await?;
    let mut change = Change::new(entry, snapshot, &removed);
    confirm_gone(&mut session, resolved, &mut change).await?;
    Ok(change)
}

/// Remove the empty directory `resolved` names, and read the path back: the
/// change carries `exists`.
///
/// # Errors
///
/// As [`remove_file`], with the helper's `dir.remove` refusals: a directory
/// that is not empty is `conflict` (`not_empty`).
pub async fn remove_dir(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    holder: Holder,
) -> Result<Change> {
    require_exists(resolved)?;
    let mut session = resolved
        .write_conn(runner, WRITE_LOCK_WAIT_MS, holder)
        .await?;
    let snapshot = capture_pre_write(&mut session, entry, resolved).await?;
    let removed = session
        .call::<DirRemove>(&DirRemoveParams {
            role: resolved.role(),
            path: resolved.path_ref.clone(),
        })
        .await?;
    let mut change = Change::new(entry, snapshot, &removed);
    confirm_gone(&mut session, resolved, &mut change).await?;
    Ok(change)
}

/// What a recursive removal takes: the entries beneath the directory (the
/// directory itself not counted) and the size of the non-directories among
/// them, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TreeSize {
    pub entries: u64,
    pub bytes: u64,
}

impl From<&DirRemoveTreeResult> for TreeSize {
    fn from(r: &DirRemoveTreeResult) -> Self {
        Self {
            entries: r.entries,
            bytes: r.bytes,
        }
    }
}

/// What removing the directory `resolved` names and everything beneath it
/// would take: the helper's `dir.remove_tree` as a dry run, which judges
/// every entry as the removal would and removes nothing. No lock, no
/// snapshot. What an approval of the removal shows.
///
/// # Errors
///
/// [`HlError::NotFound`] for a path that does not exist; as the helper's
/// `dir.remove_tree` (an entry it refuses, a bound, a tenant's call).
pub async fn preview_dir_tree(runner: &dyn SshRunner, resolved: &ResolvedFile) -> Result<TreeSize> {
    require_exists(resolved)?;
    let r = runner
        .priv_client(&resolved.host, &resolved.user)
        .call::<DirRemoveTree>(&DirRemoveTreeParams {
            role: resolved.role(),
            path: resolved.path_ref.clone(),
            dry_run: true,
        })
        .await?;
    Ok(TreeSize::from(&r))
}

/// Remove the directory `resolved` names and everything beneath it (the
/// admin's `rm -r`), in the one lock session that takes the pre-write
/// snapshot first, as [`remove_dir`] does. The helper judges every entry
/// before it removes any: one it refuses refuses the whole removal and
/// nothing is removed. The path is read back afterwards, as every removal
/// is: the change carries `exists`.
///
/// # Errors
///
/// As [`remove_dir`], with the helper's `dir.remove_tree` refusals (every
/// one of them listed in the error's `data.refusals`).
pub async fn remove_dir_tree(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    holder: Holder,
) -> Result<(Change, TreeSize)> {
    require_exists(resolved)?;
    let mut session = resolved
        .write_conn(runner, WRITE_LOCK_WAIT_MS, holder)
        .await?;
    let snapshot = capture_pre_write(&mut session, entry, resolved).await?;
    let removed = session
        .call::<DirRemoveTree>(&DirRemoveTreeParams {
            role: resolved.role(),
            path: resolved.path_ref.clone(),
            dry_run: false,
        })
        .await?;
    let mutated = Mutated {
        before: removed.before.clone(),
        after: None,
    };
    let mut change = Change::new(entry, snapshot, &mutated);
    confirm_gone(&mut session, resolved, &mut change).await?;
    Ok((change, TreeSize::from(&removed)))
}

// ---------------------------------------------------------------------------
// The preflight: what a removal would do
// ---------------------------------------------------------------------------

/// Whether a removal would find anything to take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Would {
    /// Something is at the path.
    Remove,
    /// Nothing is at the path — the real call's own answer for it is
    /// `not_found`, and it removes nothing.
    Nothing,
}

/// What a removal would do, from the reads the removal itself does first.
///
/// A preflight changes nothing: it takes no project lock, no snapshot, asks
/// the admin nothing and writes no changelog entry. It resolves the path and
/// applies the policy and floor judgement exactly as the removal does, then
/// reads: `path.stat` for every kind, `dir.list` for an empty-directory
/// removal, and `dir.remove_tree` as a dry run for a tree.
///
/// A refusal the removal would answer with is in [`would_refuse`](Self::would_refuse),
/// and the preflight itself is not an error: a preflight reports, it does not
/// fail for the thing it is checking. A failure of the reading itself, or a
/// refusal of the *call* (a malformed request, an op outside a grant, a node
/// that is down), is still an error.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Preflight {
    /// The node the target resolved to. Absent only when the target did not
    /// resolve at all, which is what `would_refuse` says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// The target, as the node names it; the caller's own `path` when the
    /// target did not resolve.
    pub path: String,
    /// The kind the call asked for: `file` or `dir`.
    pub kind: EntryKind,
    /// Whether anything is at the path.
    pub exists: bool,
    /// The path as it is; absent when nothing is there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Observed>,
    /// A directory's entries, as a listing shows them, bounded by the same
    /// cap; [`truncated`](Self::truncated) says the list is cut short.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<String>>,
    /// The node stopped listing at its entry bound: `entries` is not the
    /// whole directory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// The bytes a tree removal would take, and the entries beneath the
    /// directory, from the helper's dry run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_count: Option<u64>,
    /// `remove` when something is at the path, `nothing` when nothing is.
    pub would: Would,
    /// The refusal the real call would answer with, in its own envelope. A
    /// refusal means nothing would be removed, whatever
    /// [`would`](Self::would) says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_refuse: Option<Value>,
}

impl Preflight {
    fn new(node: Option<&str>, path: &str, kind: EntryKind) -> Self {
        Self {
            node: node.map(str::to_string),
            path: path.to_string(),
            kind,
            exists: false,
            before: None,
            entries: None,
            truncated: false,
            bytes: None,
            entry_count: None,
            would: Would::Nothing,
            would_refuse: None,
        }
    }

    /// The preflight of a target that was refused before anything of it could
    /// be read: it names what the caller did, and carries the refusal.
    pub fn refused(node: Option<&str>, path: &str, kind: EntryKind, e: &HlError) -> Self {
        let mut pre = Self::new(node, path, kind);
        pre.would_refuse = Some(envelope(e));
        pre
    }
}

/// The refusals a preflight reports rather than fails on: what the removal
/// itself would answer with, from the node's policy and floor or from the
/// entry it would not touch. Anything else is the preflight's own failure.
///
/// A helper error counts only when the helper *judged* the target. A helper
/// that died, is not reachable, is too old for the op or could not take the
/// lock did not judge anything, and the preflight cannot say what the removal
/// would have done.
pub fn removal_refusal(e: &HlError) -> Option<Value> {
    match e {
        HlError::Denied { .. } => Some(envelope(e)),
        HlError::Helper { error, .. } if helper_judged(error.kind) => Some(envelope(e)),
        _ => None,
    }
}

/// Whether the helper answered this kind about the target itself, rather than
/// failing to serve at all.
fn helper_judged(kind: ErrorKind) -> bool {
    !matches!(
        kind,
        ErrorKind::Internal
            | ErrorKind::Unavailable
            | ErrorKind::HelperUnavailable
            | ErrorKind::Protocol
            | ErrorKind::Schema
            | ErrorKind::UnsupportedOperation
            | ErrorKind::Unrecognized
            | ErrorKind::Locked
            | ErrorKind::CommandFailed
    )
}

/// `Ok(pre)` with `e` recorded as the refusal, when `e` is one; `Err(e)` when
/// it is not, and the preflight cannot say what the removal would do.
fn refused(pre: Preflight, e: HlError) -> Result<Preflight> {
    match removal_refusal(&e) {
        Some(body) => Ok(Preflight {
            would_refuse: Some(body),
            ..pre
        }),
        None => Err(e),
    }
}

async fn stat_of(runner: &dyn SshRunner, resolved: &ResolvedFile) -> Result<Stat> {
    runner
        .priv_client(&resolved.host, &resolved.user)
        .call::<PathStat>(&PathStatParams {
            role: resolved.role(),
            path: resolved.path_ref.clone(),
        })
        .await
}

/// What removing `resolved` would do, as `kind` and `recursive` decide the
/// call: the same reads the removal does first, and nothing else. No lock
/// session is opened, so nothing is locked, snapshotted, asked or logged.
///
/// `recursive` with `kind` other than [`EntryKind::Dir`] is the caller's
/// mistake, refused by both edges before this runs.
///
/// # Errors
///
/// What the reads fail with, when that failure is not a refusal the removal
/// would itself make: a node that is down, a path that cannot be resolved.
/// A refusal the removal would make is in the result's `would_refuse`, and
/// the call is `Ok`.
pub async fn preflight(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    kind: EntryKind,
    recursive: bool,
) -> Result<Preflight> {
    preflight_filtered(runner, resolved, kind, recursive, &|_, _| true).await
}

/// [`preflight`] for a caller that may not see every entry: an entry `keep`
/// (given the entry's absolute path and its path relative to the directory)
/// refuses is not named in the result, and counts as hidden, so the
/// directory still reads as not empty.
pub async fn preflight_filtered(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    kind: EntryKind,
    recursive: bool,
    keep: &(dyn Fn(&str, &str) -> bool + Send + Sync),
) -> Result<Preflight> {
    let mut pre = Preflight::new(Some(&resolved.node), &resolved.path, kind);
    let st = match stat_of(runner, resolved).await {
        Ok(st) => st,
        // Nothing at the path. The removal's own answer for that is
        // `not_found`; the preflight says there is nothing to do.
        Err(HlError::NotFound { .. }) => return Ok(pre),
        Err(e) => return refused(pre, e),
    };
    pre.exists = true;
    pre.would = Would::Remove;
    pre.before = Some(Observed::from(&st));
    // The removal's own refusal for the wrong kind of thing, said before the
    // reads that would only fail the same way. `file.remove` takes a regular
    // file and `dir.remove` takes a directory; the wording is the helper's
    // (`FsOpError::WrongKind`, which lives behind the helper-only `server`
    // feature and so cannot be named here). A preflight that reported
    // `remove` here would promise a removal the real call refuses to make.
    let expected = match (kind, st.kind) {
        (EntryKind::File, Kind::Dir) => Some("regular file"),
        (EntryKind::Dir, Kind::File) => Some("directory"),
        _ => None,
    };
    if let Some(expected) = expected {
        let why = format!("the target is a {:?}, not a {expected}", st.kind);
        return refused(
            pre,
            HlError::Helper {
                node: resolved.node.clone(),
                error: Box::new(HelperError::new(ErrorKind::Conflict, why).with("reason", "kind")),
            },
        );
    }
    if kind != EntryKind::Dir {
        return Ok(pre);
    }
    if recursive {
        return match runner
            .priv_client(&resolved.host, &resolved.user)
            .call::<DirRemoveTree>(&DirRemoveTreeParams {
                role: resolved.role(),
                path: resolved.path_ref.clone(),
                dry_run: true,
            })
            .await
        {
            Ok(r) => {
                pre.entry_count = Some(r.entries);
                pre.bytes = Some(r.bytes);
                Ok(pre)
            }
            Err(e) => refused(pre, e),
        };
    }
    let listed = match list_dir_filtered(runner, resolved, None, keep).await {
        Ok(listed) => listed,
        Err(e) => return refused(pre, e),
    };
    let hidden = listed.hidden_count;
    let truncated = listed.truncated;
    pre.truncated = truncated;
    pre.entries = Some(listed.entries.into_iter().map(|e| e.path).collect());
    // The listing is how the preflight sees what `dir.remove` refuses an
    // entry for. An entry the controller's guard hid is still on the node,
    // and so is one past the listing's bound: either way the directory is
    // not empty, and the removal is the helper's `conflict` / `not_empty`.
    if truncated || hidden > 0 || pre.entries.as_deref().is_some_and(|e| !e.is_empty()) {
        let message = format!("{} is not empty", resolved.path);
        return refused(
            pre,
            HlError::Helper {
                node: resolved.node.clone(),
                error: Box::new(
                    HelperError::new(ErrorKind::Conflict, message).with("reason", "not_empty"),
                ),
            },
        );
    }
    Ok(pre)
}

/// Create the directory `resolved` names, whose parent exists (that is what
/// resolving a path that does not exist yet establishes), with the
/// attributes `attrs` sets and the parent's defaults for the rest.
///
/// Returns the change and whether a directory was created: a directory that
/// already exists is left untouched (no chown, no chmod) and reported with
/// `false`, its stat as `before`. One level per call: `parents` is never
/// sent, and a missing parent is refused before anything is locked.
///
/// # Errors
///
/// [`HlError::NotFound`] naming the parent when it does not exist
/// ([`ResolvedFile::parent_missing`]); [`HlError::InvalidInput`] for an
/// owner, group or mode the helper's rules refuse; as [`remove_file`]
/// otherwise, without the not-found check: the helper refuses an existing
/// path that is not a directory, a secret path and anything outside the
/// node's policy.
pub async fn create_dir(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    attrs: &AttrRequest,
    holder: Holder,
) -> Result<(Change, bool)> {
    // One level per call.
    if resolved.parent_missing {
        return Err(resolved.missing_parent_error());
    }
    let attrs = attrs.to_proto()?;
    let mut session = resolved
        .write_conn(runner, WRITE_LOCK_WAIT_MS, holder)
        .await?;
    // An existing path changes nothing (the helper refuses a non-directory),
    // so there is nothing for a snapshot to roll back.
    let snapshot = if resolved.exists {
        None
    } else {
        capture_pre_write(&mut session, entry, resolved).await?
    };
    let made = session
        .call::<DirCreate>(&DirCreateParams {
            role: resolved.role(),
            path: resolved.path_ref.clone(),
            owner: attrs.owner,
            group: attrs.group,
            mode: attrs.mode,
            parents: false,
        })
        .await?;
    let created = !made.created.is_empty();
    let mutated = Mutated {
        before: made.before,
        after: made.after,
    };
    let mut change = Change::new(entry, snapshot, &mutated);
    if resolved.exists {
        // Nothing changed, so there was nothing to snapshot either way.
        change.warnings.clear();
    }
    Ok((change, created))
}

/// Whether a write to `to` is validated (§11.11): one of the project's
/// compose files, any name Docker Compose loads by itself (`compose.yaml`,
/// `docker-compose.yml`, ...), or an env file (`.env`, `.env.*`, `*.env`).
fn validated_destination(to: &ResolvedFile) -> bool {
    to.compose_file().is_some()
        || matches!(kind_for(&to.path), ContentKind::Compose | ContentKind::Env)
}

/// The validation a write of `content` to `to` faces, for content that
/// arrives there by rename: the format check for `to`'s name and, when `to`
/// is one of the project's compose files, `compose.config` with `content` in
/// its place. For a redacted side, a failure says only that it failed: a
/// parser's message can quote the content.
///
/// # Errors
///
/// [`HlError::ValidationFailed`]; the helper's error as it came.
pub async fn validate_destination(
    runner: &dyn SshRunner,
    from: &ResolvedFile,
    to: &ResolvedFile,
    content: &str,
) -> Result<()> {
    let withhold = |e: HlError| match e {
        HlError::ValidationFailed { .. } if from.redaction.is_some() || to.redaction.is_some() => {
            HlError::ValidationFailed {
                message: format!(
                    "{} would fail validation as {}; details withheld because the file is \
                     redacted",
                    from.path, to.path
                ),
            }
        }
        e => e,
    };
    validate_local(kind_for(&to.path), content).map_err(withhold)?;
    validate_compose(runner, to, content)
        .await
        .map(drop)
        .map_err(withhold)
}

/// Rename the regular file `from` to the not-yet-existing `to`, within the
/// project directory both were resolved against.
///
/// A destination a write would validate (a compose or env file name) gets
/// that validation on the content moved there ([`validate_destination`]),
/// before any lock and again under it, where the content is read once more
/// and must not have changed. Moving one of the project's compose files away
/// is allowed, and reported as [`ChangeWarning::ComposeFileRemoved`].
///
/// # Errors
///
/// As [`remove_file`]; [`HlError::NotFound`] naming the destination's parent
/// when it does not exist ([`ResolvedFile::parent_missing`]), before anything
/// is locked; [`validate_destination`]'s refusal, and
/// [`HlError::StaleRead`] when the content changed while it was validated;
/// the helper refuses a destination that exists (`conflict`, `exists`) and a
/// move to another filesystem (`cross_device`).
pub async fn rename_file(
    runner: &dyn SshRunner,
    entry: &NodeEntry,
    from: &ResolvedFile,
    to: &ResolvedFile,
    holder: Holder,
) -> Result<Change> {
    require_exists(from)?;
    // A rename never creates directories: a missing destination parent is
    // refused before the lock and the snapshot.
    if to.parent_missing {
        return Err(to.missing_parent_error());
    }
    // One directory, so one lock covers both sides: the same project, or
    // outside any project the same top-level directory or root.
    if from.project != to.project || from.dir_ref != to.dir_ref || from.node != to.node {
        return Err(HlError::InvalidInput {
            message: format!(
                "{} and {} are not in the same project directory",
                from.path, to.path
            ),
        });
    }
    let candidate = if validated_destination(to) {
        let content = read_file(runner, from).await?.content;
        validate_destination(runner, from, to, &content).await?;
        Some(content)
    } else {
        None
    };
    let removed_compose = from.compose_file();
    let mut session = from.write_conn(runner, WRITE_LOCK_WAIT_MS, holder).await?;
    let snapshot = capture_pre_write(&mut session, entry, from).await?;
    if let Some(content) = &candidate {
        // Under the lock: the content moved is the content validated.
        let now = read_file(runner, from).await?.content;
        if now != *content {
            return Err(HlError::StaleRead {
                message: format!(
                    "{} changed while it was validated as {}; nothing was renamed",
                    from.path, to.path
                ),
                expected: model::content_hash(content),
                actual: model::content_hash(&now),
            });
        }
        validate_compose_in(&mut session, to, content, None).await?;
    }
    let moved = session
        .call::<FileRename>(&FileRenameParams {
            role: from
                .caller
                .role_for(from.project.iter().chain(to.project.iter())),
            from: from.path_ref.clone(),
            to: to.path_ref.clone(),
        })
        .await?;
    let mut change = Change::new(entry, snapshot, &moved);
    if let Some(file) = removed_compose {
        change.warnings.push(ChangeWarning::ComposeFileRemoved {
            file: file.to_string(),
        });
    }
    Ok(change)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::HlError;
    use crate::files::apply::{HolderTool, write_holder};
    use crate::files::target::FileSelector;
    use crate::files::testing::{CANNED_ROOT, canned_helper, inventory, resolve_canned};
    use crate::fs::guard::Operation;
    use crate::priv_client::testing::FakeHelper;
    use hlctrl_priv::proto::fs_ops::{
        DirCreate, DirCreateResult, DirRemove, DirRemoveTree, FileRemove, FileRename,
    };
    use hlctrl_priv::proto::types::Kind;
    use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

    fn stat(kind: Kind, size: u64) -> Stat {
        Stat {
            kind,
            size,
            mtime_ns: 0,
            uid: 1000,
            gid: 1000,
            owner: Some("app".into()),
            group: None,
            mode: 0o100640,
            nlink: 1,
            dev: 1,
            ino: 2,
        }
    }

    fn holder() -> Holder {
        write_holder(HolderTool::Mcp, "file.remove", Some("test"))
    }

    fn entry() -> NodeEntry {
        inventory(CANNED_ROOT, None).get("box4").unwrap().clone()
    }

    async fn at(h: &FakeHelper, rel: &str) -> ResolvedFile {
        resolve_canned(h, &FileSelector::Relative(rel.into()), Operation::Mutate)
            .await
            .unwrap()
    }

    #[test]
    fn expectation_is_any_without_a_token_and_a_digest_with_one() {
        assert_eq!(remove_expectation(None).unwrap(), RemoveExpect::Any);
        let h = "a".repeat(64);
        assert_eq!(
            remove_expectation(Some(&h)).unwrap(),
            RemoveExpect::Sha256(Sha256Hex::parse(&h).unwrap())
        );
        for bad in ["", "abc", &"A".repeat(64), &"g".repeat(64)] {
            let e = remove_expectation(Some(bad)).unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{bad:?}: {e:?}");
        }
    }

    #[tokio::test]
    async fn remove_file_holds_the_project_lock_and_reports_the_stat() {
        let h = canned_helper();
        h.on::<FileRemove, _>(|p| {
            assert_eq!(p.path.rel().as_str(), "myapp/conf/a.yml");
            assert_eq!(p.expect, RemoveExpect::Any);
            Ok(Mutated {
                before: Some(stat(Kind::File, 7)),
                after: None,
            })
        });
        let r = at(&h, "conf/a.yml").await;
        let c = remove_file(&h, &entry(), &r, RemoveExpect::Any, holder())
            .await
            .unwrap();
        assert_eq!(c.snapshot, None, "the node has no snapshot backend");
        let before = c.before.unwrap();
        assert_eq!(before.size, 7);
        assert_eq!(before.owner, "app");
        assert_eq!(before.mode, "0640");
        assert!(c.after.is_none());
        let sessions = h.sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].params.keys[0].name, "myapp");
        assert_eq!(sessions[0].params.holder.op, "file.remove");
        assert!(h.methods().contains(&Method::FileRemove));
    }

    #[tokio::test]
    async fn remove_file_passes_the_helpers_typed_refusals_through() {
        for (kind, check) in [
            (ErrorKind::Denied, "denied"),
            (ErrorKind::NotFound, "not_found"),
            (ErrorKind::StaleRead, "stale_read"),
        ] {
            let h = canned_helper();
            h.on::<FileRemove, _>(move |_| Err(HelperError::new(kind, "refused")));
            let r = at(&h, "conf/a.yml").await;
            let e = remove_file(&h, &entry(), &r, RemoveExpect::Any, holder())
                .await
                .unwrap_err();
            let tag = match (&e, check) {
                (HlError::Denied { .. }, "denied") => "denied",
                (HlError::NotFound { .. }, "not_found") => "not_found",
                (HlError::StaleRead { .. }, "stale_read") => "stale_read",
                _ => panic!("{check}: got {e:?}"),
            };
            assert_eq!(tag, check);
        }
    }

    #[tokio::test]
    async fn remove_file_locked_is_locked_and_removes_nothing() {
        let h = canned_helper();
        h.fail_sessions(HelperError::new(ErrorKind::Locked, "project is locked"));
        h.on::<FileRemove, _>(|_| panic!("file.remove ran without the lock"));
        let r = at(&h, "conf/a.yml").await;
        let e = remove_file(&h, &entry(), &r, RemoveExpect::Any, holder())
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::Locked { .. }), "{e:?}");
        assert!(h.calls_of(Method::FileRemove).is_empty());
    }

    #[tokio::test]
    async fn a_path_that_does_not_exist_is_not_found_before_any_session() {
        let h = canned_helper();
        h.on::<hlctrl_priv::proto::fs_ops::PathResolve, _>(|p| {
            Ok(hlctrl_priv::proto::fs_ops::PathResolveResult {
                exists: false,
                kind: None,
                abs_path: format!("{CANNED_ROOT}/{}", p.path.rel()),
            })
        });
        let r = at(&h, "conf/missing.yml").await;
        let e = remove_file(&h, &entry(), &r, RemoveExpect::Any, holder())
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        assert!(h.sessions().is_empty());
    }

    #[tokio::test]
    async fn remove_dir_surfaces_a_conflict_whole() {
        let h = canned_helper();
        h.on::<DirRemove, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Conflict, "directory is not empty")
                    .with("reason", "not_empty"),
            )
        });
        let r = at(&h, "conf").await;
        let e = remove_dir(&h, &entry(), &r, holder()).await.unwrap_err();
        match e {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.data_str("reason"), Some("not_empty"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn create_dir_sends_the_attrs_without_parents_in_one_lock_session() {
        let h = canned_helper();
        h.on::<DirCreate, _>(|p| {
            assert_eq!(p.path.rel().as_str(), "myapp/build");
            assert!(!p.parents, "parents is never sent");
            assert_eq!(p.mode.map(|m| m.bits()), Some(0o750));
            assert!(p.owner.is_none() && p.group.is_none());
            Ok(DirCreateResult {
                created: vec![p.path.rel().clone()],
                before: None,
                after: Some(stat(Kind::Dir, 4096)),
            })
        });
        let r = at(&h, "build").await;
        let attrs = AttrRequest::parse(None, None, Some("0750")).unwrap();
        let (c, created) = create_dir(&h, &entry(), &r, &attrs, holder())
            .await
            .unwrap();
        assert!(created);
        assert!(c.before.is_none());
        assert_eq!(c.after.unwrap().owner, "app");
        let sessions = h.sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].params.keys[0].name, "myapp");
        assert!(h.methods().contains(&Method::DirCreate));
    }

    fn tree_result(dry_run: bool) -> DirRemoveTreeResult {
        DirRemoveTreeResult {
            entries: 12,
            bytes: 3456,
            removed: !dry_run,
            before: Some(stat(Kind::Dir, 4096)),
        }
    }

    /// The preview is a dry run outside any lock session.
    #[tokio::test]
    async fn preview_dir_tree_is_a_dry_run_without_a_session() {
        let h = canned_helper();
        h.on::<DirRemoveTree, _>(|p| {
            assert!(p.dry_run);
            assert_eq!(p.path.rel().as_str(), "myapp/conf");
            Ok(tree_result(true))
        });
        let r = at(&h, "conf").await;
        let size = preview_dir_tree(&h, &r).await.unwrap();
        assert_eq!(
            size,
            TreeSize {
                entries: 12,
                bytes: 3456
            }
        );
        assert!(h.sessions().is_empty());
        assert!(!h.calls_of(Method::DirRemoveTree)[0].in_session);
    }

    /// On a node with a snapshot backend, the `pre-` snapshot is taken in the
    /// lock session before the tree is removed.
    #[tokio::test]
    async fn remove_dir_tree_snapshots_first_in_one_lock_session() {
        use hlctrl_priv::proto::zfs_ops::{
            Dataset, SnapshotName, ZfsResolvePath, ZfsResolvePathResult, ZfsSnapshot,
            ZfsSnapshotResult,
        };
        let h = canned_helper();
        h.on::<ZfsResolvePath, _>(|_| {
            Ok(ZfsResolvePathResult {
                dataset: Some(Dataset::parse("pool/app").unwrap()),
                snapshot: None,
                mountpoint: None,
            })
        });
        h.on::<ZfsSnapshot, _>(|_| {
            Ok(ZfsSnapshotResult {
                snapshot: SnapshotName::parse("pool/app@pre-myapp-20260101T000000").unwrap(),
            })
        });
        h.on::<DirRemoveTree, _>(|p| {
            assert!(!p.dry_run);
            Ok(tree_result(false))
        });
        let r = at(&h, "conf").await;
        let zfs = inventory(CANNED_ROOT, Some("zfs"))
            .get("box4")
            .unwrap()
            .clone();
        let (c, size) = remove_dir_tree(&h, &zfs, &r, holder()).await.unwrap();
        assert_eq!(
            c.snapshot.as_deref(),
            Some(&["pool/app@pre-myapp-20260101T000000".to_string()][..])
        );
        assert!(c.warnings.is_empty());
        assert_eq!(size.entries, 12);
        assert_eq!(c.before.unwrap().kind, EntryKind::Dir);
        let methods = h.methods();
        let snap = methods
            .iter()
            .position(|m| *m == Method::ZfsSnapshot)
            .unwrap();
        let rm = methods
            .iter()
            .position(|m| *m == Method::DirRemoveTree)
            .unwrap();
        assert!(snap < rm, "{methods:?}");
        assert!(h.calls_of(Method::DirRemoveTree)[0].in_session);
        assert_eq!(h.sessions().len(), 1);
    }

    /// A directory node takes no snapshot and says so.
    #[tokio::test]
    async fn remove_dir_tree_on_a_directory_node_warns_of_no_undo() {
        let h = canned_helper();
        h.on::<DirRemoveTree, _>(|_| Ok(tree_result(false)));
        let r = at(&h, "conf").await;
        let dir = inventory(CANNED_ROOT, Some("directory"))
            .get("box4")
            .unwrap()
            .clone();
        let (c, _) = remove_dir_tree(&h, &dir, &r, holder()).await.unwrap();
        assert_eq!(c.snapshot, None);
        assert!(matches!(
            c.warnings[..],
            [ChangeWarning::NoSnapshotBackend { .. }]
        ));
    }

    #[tokio::test]
    async fn create_dir_on_an_existing_directory_reports_not_created() {
        let h = canned_helper();
        h.on::<DirCreate, _>(|_| {
            Ok(DirCreateResult {
                created: vec![],
                before: Some(stat(Kind::Dir, 4096)),
                after: Some(stat(Kind::Dir, 4096)),
            })
        });
        let r = at(&h, "build").await;
        let (c, created) = create_dir(&h, &entry(), &r, &AttrRequest::default(), holder())
            .await
            .unwrap();
        assert!(!created);
        assert!(c.before.is_some());
    }

    #[tokio::test]
    async fn create_dir_surfaces_a_missing_parent_whole() {
        let h = canned_helper();
        h.on::<DirCreate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no such parent")));
        let r = at(&h, "a/b").await;
        let e = create_dir(&h, &entry(), &r, &AttrRequest::default(), holder())
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn create_dir_locked_creates_nothing() {
        let h = canned_helper();
        h.fail_sessions(HelperError::new(ErrorKind::Locked, "project is locked"));
        h.on::<DirCreate, _>(|_| panic!("dir.create ran without the lock"));
        let r = at(&h, "build").await;
        let e = create_dir(&h, &entry(), &r, &AttrRequest::default(), holder())
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::Locked { .. }), "{e:?}");
        assert!(h.calls_of(Method::DirCreate).is_empty());
    }

    #[tokio::test]
    async fn rename_sends_both_paths_in_one_session() {
        let h = canned_helper();
        h.on::<FileRename, _>(|p| {
            assert_eq!(p.from.rel().as_str(), "myapp/conf/a.yml");
            assert_eq!(p.to.rel().as_str(), "myapp/conf/b.yml");
            Ok(Mutated {
                before: Some(stat(Kind::File, 3)),
                after: Some(stat(Kind::File, 3)),
            })
        });
        let (from, to) = (at(&h, "conf/a.yml").await, at(&h, "conf/b.yml").await);
        let c = rename_file(&h, &entry(), &from, &to, holder())
            .await
            .unwrap();
        assert!(c.before.is_some() && c.after.is_some());
        // The canned node declares no filesystem: a directory node, so no
        // snapshot was taken, and the change says so.
        assert_eq!(c.snapshot, None);
        assert_eq!(
            serde_json::to_value(&c.warnings).unwrap(),
            serde_json::json!([{"warning": "no_snapshot_backend", "filesystem": "directory"}])
        );
        assert_eq!(h.sessions().len(), 1);
    }

    /// A rename into a directory that does not exist is `not_found` naming
    /// that directory, before any lock, snapshot or helper call.
    #[tokio::test]
    async fn a_rename_into_a_missing_directory_is_refused_before_the_lock() {
        let h = canned_helper();
        let from = at(&h, "conf/a.yml").await;
        let mut to = at(&h, "nodir/b.yml").await;
        to.exists = false;
        to.parent_missing = true;
        let e = rename_file(&h, &entry(), &from, &to, holder())
            .await
            .unwrap_err();
        let HlError::NotFound { data, .. } = &e else {
            panic!("{e:?}");
        };
        assert_eq!(
            data["target"],
            format!("{CANNED_ROOT}/myapp/nodir"),
            "{e:?}"
        );
        assert!(h.sessions().is_empty());
        assert!(h.calls_of(Method::FileRename).is_empty());
    }

    /// On a node that takes snapshots, there is no `no_snapshot_backend`
    /// warning, even when the path is on no dataset.
    #[tokio::test]
    async fn a_zfs_node_gets_no_snapshot_warning() {
        use hlctrl_priv::proto::zfs_ops::{ZfsResolvePath, ZfsResolvePathResult};
        let h = canned_helper();
        h.on::<ZfsResolvePath, _>(|_| {
            Ok(ZfsResolvePathResult {
                dataset: None,
                snapshot: None,
                mountpoint: None,
            })
        });
        h.on::<FileRename, _>(|_| {
            Ok(Mutated {
                before: Some(stat(Kind::File, 3)),
                after: Some(stat(Kind::File, 3)),
            })
        });
        let zfs = inventory(CANNED_ROOT, Some("zfs"))
            .get("box4")
            .unwrap()
            .clone();
        let (from, to) = (at(&h, "conf/a.yml").await, at(&h, "conf/b.yml").await);
        let c = rename_file(&h, &zfs, &from, &to, holder()).await.unwrap();
        assert_eq!(c.snapshot, None);
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    }

    /// Content renamed onto a compose or env file name faces the validation
    /// a write of it there would: content that fails is not moved; content
    /// that passes is.
    #[tokio::test]
    async fn rename_onto_a_validated_name_validates_the_content() {
        use crate::files::testing::{APPS, fixture, resolve};
        let Some(fx) = fixture(|t| {
            let app = t.join(APPS).join("myapp");
            std::fs::write(app.join("conf/a.yml"), "a: [1\n").unwrap();
            std::fs::write(app.join("conf/vars"), "A=1\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let app = fx.path().join(APPS).join("myapp");
        let at = |rel: &'static str| {
            let h = &h;
            let fx = &fx;
            async move {
                resolve(
                    h,
                    fx,
                    &FileSelector::Relative(rel.into()),
                    Operation::Mutate,
                )
                .await
                .unwrap()
            }
        };
        let entry = inventory("/unused", None).get("box4").unwrap().clone();
        let from = at("conf/a.yml").await;
        for dest in [".env", "conf/prod.env", "docker-compose.yml"] {
            let to = at(dest).await;
            match rename_file(&h, &entry, &from, &to, holder()).await {
                Err(HlError::ValidationFailed { .. }) => {}
                other => panic!("{dest}: {other:?}"),
            }
            assert!(!app.join(dest).exists(), "{dest}");
        }
        assert!(app.join("conf/a.yml").exists());
        assert!(h.calls_of(Method::FileRename).is_empty());

        let (from, to) = (at("conf/vars").await, at("conf/prod.env").await);
        rename_file(&h, &entry, &from, &to, holder()).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(app.join("conf/prod.env")).unwrap(),
            "A=1\n"
        );
    }

    /// The destination's compose check, outside the lock and under it, is
    /// judged for the destination's caller, never the source's. A defensive
    /// test of `rename_file`: the server resolves one caller per project and
    /// refuses a rename across projects, so in a real call both sides carry
    /// the same caller; the final `FileRename` role is the source's.
    #[tokio::test]
    async fn a_renamed_compose_file_is_checked_for_the_destinations_caller() {
        use crate::caller::{CallerRole, TenantAllowance};
        use crate::files::testing::{APPS, fixture, resolve};
        use hlctrl_priv::proto::docker_ops::ConfigReport;
        use hlctrl_priv::proto::role::Allowance;
        let Some(fx) = fixture(|t| {
            let app = t.join(APPS).join("myapp");
            std::fs::write(app.join("conf/next.yaml"), "services: {}\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        h.with_config_report(ConfigReport {
            ok: true,
            ..ConfigReport::default()
        });
        let tenant = |network: &str| {
            let allowance: Allowance = serde_json::from_value(serde_json::json!(
                {"entries": [{"fields": {"networks": [network]}}]}
            ))
            .unwrap();
            CallerRole::Tenant(TenantAllowance::new(allowance))
        };
        let at = |rel: &'static str| {
            let h = &h;
            let fx = &fx;
            async move {
                resolve(
                    h,
                    fx,
                    &FileSelector::Relative(rel.into()),
                    Operation::Mutate,
                )
                .await
                .unwrap()
            }
        };
        let mut from = at("conf/next.yaml").await;
        from.caller = tenant("net-from");
        let mut to = at("compose.yaml").await;
        to.caller = tenant("net-to");
        let entry = inventory("/unused", None).get("box4").unwrap().clone();
        // The destination exists, so the helper refuses the move itself;
        // both checks ran before it.
        let _ = rename_file(&h, &entry, &from, &to, holder()).await;
        let checks = h.calls_of(Method::ComposeConfig);
        assert_eq!(checks.len(), 2, "outside the lock and under it");
        for c in &checks {
            assert_eq!(
                c.params["role"]["tenant"]["allowance"]["entries"][0]["fields"]["networks"],
                serde_json::json!(["net-to"]),
                "{}",
                c.params
            );
        }
    }

    /// Moving the project's compose file away is allowed, and said.
    #[tokio::test]
    async fn rename_of_the_compose_file_away_is_reported() {
        let h = canned_helper();
        h.on::<FileRename, _>(|_| {
            Ok(Mutated {
                before: Some(stat(Kind::File, 3)),
                after: Some(stat(Kind::File, 3)),
            })
        });
        let (from, to) = (
            at(&h, "compose.yaml").await,
            at(&h, "compose.yaml.bak").await,
        );
        let c = rename_file(&h, &entry(), &from, &to, holder())
            .await
            .unwrap();
        assert!(
            c.warnings.contains(&ChangeWarning::ComposeFileRemoved {
                file: "compose.yaml".into()
            }),
            "{:?}",
            c.warnings
        );
        assert_eq!(
            serde_json::to_value(&c.warnings).unwrap()[1],
            serde_json::json!({"warning": "compose_file_removed", "file": "compose.yaml"})
        );
        // A rename leaves its path in place: it reads no state back, so the
        // result carries no `exists` field at all.
        assert_eq!(c.exists_field(), None);
    }

    // ---- the read-back after a removal -------------------------------------
    //
    // A removal reports what the node did; the read-back reports whether the
    // thing is gone. Both callers see it, from here: the MCP tool and the
    // `hlctrl` command render the same `exists`.

    /// The node no longer has the path: `exists` is false.
    #[tokio::test]
    async fn remove_file_reads_the_path_back_and_reports_it_gone() {
        let h = canned_helper();
        h.on::<FileRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat(Kind::File, 7)),
                after: None,
            })
        });
        h.on::<PathStat, _>(|p| {
            assert_eq!(p.path.rel().as_str(), "myapp/conf/a.yml");
            Err(HelperError::new(ErrorKind::NotFound, "no such file"))
        });
        let r = at(&h, "conf/a.yml").await;
        let c = remove_file(&h, &entry(), &r, RemoveExpect::Any, holder())
            .await
            .unwrap();
        assert_eq!(c.exists, PostState::There(false));
        assert_eq!(c.exists_field(), Some(json!(false)));
        assert!(h.methods().contains(&Method::PathStat));
    }

    /// The node still has the path after the removal said it succeeded: that is
    /// `verify_failed`, naming what was being removed, and it is raised for
    /// either caller by this shared code.
    #[tokio::test]
    async fn a_path_still_there_after_the_removal_is_verify_failed() {
        let h = canned_helper();
        h.on::<FileRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat(Kind::File, 7)),
                after: None,
            })
        });
        h.on::<PathStat, _>(|_| Ok(stat(Kind::File, 7)));
        let r = at(&h, "conf/a.yml").await;
        let e = remove_file(&h, &entry(), &r, RemoveExpect::Any, holder())
            .await
            .unwrap_err();
        match &e {
            HlError::VerifyFailed { message, data } => {
                assert!(message.contains("conf/a.yml"), "{message}");
                assert_eq!(data.get("what"), Some(&json!("path")));
                assert_eq!(data.get("exists"), Some(&json!(true)));
                assert!(
                    data.get("path")
                        .is_some_and(|p| p.as_str().is_some_and(|p| p.ends_with("conf/a.yml"))),
                    "{data:?}"
                );
            }
            other => panic!("{other:?}"),
        }
        // The code an agent branches on, with the read-back beside it.
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "verify_failed");
        assert_eq!(body["data"]["exists"], true);
        assert_eq!(body["data"]["what"], "path");
    }

    /// A read-back the node could not answer is not the removal's failure: the
    /// call succeeds and `exists` is null.
    #[tokio::test]
    async fn a_read_back_that_cannot_be_answered_leaves_exists_null() {
        let h = canned_helper();
        h.on::<FileRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat(Kind::File, 7)),
                after: None,
            })
        });
        h.on::<PathStat, _>(|_| Err(HelperError::new(ErrorKind::Internal, "helper died")));
        let r = at(&h, "conf/a.yml").await;
        let c = remove_file(&h, &entry(), &r, RemoveExpect::Any, holder())
            .await
            .unwrap();
        assert_eq!(c.exists, PostState::Unknown);
        assert_eq!(c.exists_field(), Some(json!(null)));
    }

    /// A directory removal is read back the same way, and so is a recursive
    /// one: the tree is gone as one path.
    #[tokio::test]
    async fn a_dir_removal_reports_the_path_gone_and_a_still_there_one_fails() {
        for tree in [false, true] {
            let h = canned_helper();
            let gone = |_: PathStatParams| Err(HelperError::new(ErrorKind::NotFound, "gone"));
            h.on::<DirRemove, _>(|_| {
                Ok(Mutated {
                    before: Some(stat(Kind::Dir, 4096)),
                    after: None,
                })
            });
            h.on::<DirRemoveTree, _>(|_| Ok(tree_result(false)));
            h.on::<PathStat, _>(gone);
            let r = at(&h, "conf").await;
            let c = if tree {
                remove_dir_tree(&h, &entry(), &r, holder()).await.unwrap().0
            } else {
                remove_dir(&h, &entry(), &r, holder()).await.unwrap()
            };
            assert_eq!(c.exists, PostState::There(false), "tree={tree}");
        }

        let h = canned_helper();
        h.on::<DirRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat(Kind::Dir, 4096)),
                after: None,
            })
        });
        h.on::<PathStat, _>(|_| Ok(stat(Kind::Dir, 4096)));
        let r = at(&h, "conf").await;
        let e = remove_dir(&h, &entry(), &r, holder()).await.unwrap_err();
        assert!(matches!(e, HlError::VerifyFailed { .. }), "{e:?}");
    }

    // ---- the preflight ------------------------------------------------------
    //
    // The preflight is the removal's reads without the removal. Every test
    // here asserts the same two things about the recorded requests: no
    // `lock.session` was opened, and no write op ran.

    fn dir_entry(rel: &str) -> hlctrl_priv::proto::fs_ops::DirEntry {
        hlctrl_priv::proto::fs_ops::DirEntry {
            rel: rel.into(),
            kind: Kind::File,
            size: 7,
            mtime_ns: 0,
            uid: Some(1000),
            gid: Some(1000),
            owner: Some("app".into()),
            group: None,
            mode: Some(0o640),
            nlink: Some(1),
            symlink_target: None,
        }
    }

    /// Only a refusal the removal itself would answer with is reported; a
    /// malformed request, an op outside a grant or a node that is down stay
    /// the preflight's own errors.
    #[test]
    fn only_the_removals_own_refusals_are_reported() {
        for e in [
            HlError::Denied {
                message: "no".into(),
                data: Default::default(),
            },
            HlError::Helper {
                node: "box4".into(),
                error: Box::new(
                    HelperError::new(ErrorKind::Conflict, "not empty").with("reason", "not_empty"),
                ),
            },
        ] {
            let body = removal_refusal(&e).unwrap_or_else(|| panic!("{e:?}"));
            assert_eq!(body["error"], envelope(&e)["error"]);
        }
        for e in [
            HlError::InvalidInput {
                message: "bad".into(),
            },
            HlError::ForbiddenByGrant {
                op: "file.remove".into(),
            },
            HlError::not_found("gone"),
            HlError::Unreachable {
                node: "box4".into(),
                message: "down".into(),
                outcome_unknown: false,
            },
            // The helper did not judge the path; it failed.
            HlError::Helper {
                node: "box4".into(),
                error: Box::new(HelperError::new(ErrorKind::Internal, "helper died")),
            },
            HlError::Helper {
                node: "box4".into(),
                error: Box::new(HelperError::new(ErrorKind::Locked, "project is locked")),
            },
        ] {
            assert!(removal_refusal(&e).is_none(), "{e:?}");
        }
    }

    /// A file preflight reports the stat and the removal it would make, and
    /// the helper records no write op and no lock session.
    #[tokio::test]
    async fn preflight_of_a_file_reports_the_stat_and_writes_nothing() {
        let h = canned_helper();
        h.on::<PathStat, _>(|p| {
            assert_eq!(p.path.rel().as_str(), "myapp/conf/a.yml");
            Ok(stat(Kind::File, 7))
        });
        let r = at(&h, "conf/a.yml").await;
        let pre = preflight(&h, &r, EntryKind::File, false).await.unwrap();
        assert_eq!(pre.node.as_deref(), Some("box4"));
        assert!(pre.exists);
        assert_eq!(pre.would, Would::Remove);
        assert_eq!(pre.would_refuse, None);
        assert_eq!(pre.before.as_ref().unwrap().size, 7);
        let body = serde_json::to_value(&pre).unwrap();
        assert_eq!(body["kind"], "file");
        assert_eq!(body["would"], "remove");
        assert_eq!(body["exists"], true);
        assert_eq!(body["before"]["size"], 7);
        assert_eq!(body["before"]["mode"], "0640");
        assert!(body.get("would_refuse").is_none(), "{body}");
        assert!(h.sessions().is_empty(), "a preflight takes no lock");
        for m in [
            Method::FileRemove,
            Method::DirRemove,
            Method::DirRemoveTree,
            Method::DirList,
        ] {
            assert!(h.calls_of(m).is_empty(), "{m:?}");
        }
    }

    /// A preflight of the wrong kind of thing says so the way the removal
    /// does, instead of promising a removal the real call refuses to make.
    #[tokio::test]
    async fn preflight_of_the_wrong_kind_reports_the_removals_refusal() {
        // `kind: file` where a directory is.
        let h = canned_helper();
        h.on::<PathStat, _>(|_| Ok(stat(Kind::Dir, 4096)));
        let r = at(&h, "conf").await;
        let pre = preflight(&h, &r, EntryKind::File, false).await.unwrap();
        let body = serde_json::to_value(&pre).unwrap();
        assert_eq!(body["exists"], true);
        assert_eq!(body["before"]["kind"], "dir");
        assert_eq!(body["would_refuse"]["error"], "helper", "{body}");
        assert_eq!(body["would_refuse"]["kind"], "conflict", "{body}");
        assert_eq!(body["would_refuse"]["data"]["reason"], "kind", "{body}");
        assert!(
            body["would_refuse"]["message"]
                .as_str()
                .unwrap()
                .contains("not a regular file"),
            "{body}"
        );
        // The stat answered it; nothing was listed.
        assert!(h.calls_of(Method::DirList).is_empty());

        // `kind: dir` where a regular file is.
        let h = canned_helper();
        h.on::<PathStat, _>(|_| Ok(stat(Kind::File, 7)));
        let r = at(&h, "conf/a.yml").await;
        let pre = preflight(&h, &r, EntryKind::Dir, false).await.unwrap();
        let body = serde_json::to_value(&pre).unwrap();
        assert_eq!(body["would_refuse"]["data"]["reason"], "kind", "{body}");
        assert!(
            body["would_refuse"]["message"]
                .as_str()
                .unwrap()
                .contains("not a directory"),
            "{body}"
        );
        assert!(
            h.calls_of(Method::DirList).is_empty(),
            "no listing was needed"
        );
        assert!(h.sessions().is_empty());
    }

    /// Nothing at the path: the removal's own answer is `not_found`, and the
    /// preflight says there is nothing to do, without refusing.
    #[tokio::test]
    async fn preflight_of_a_missing_path_would_do_nothing() {
        let h = canned_helper();
        h.on::<hlctrl_priv::proto::fs_ops::PathResolve, _>(|p| {
            Ok(hlctrl_priv::proto::fs_ops::PathResolveResult {
                exists: false,
                kind: None,
                abs_path: format!("{CANNED_ROOT}/{}", p.path.rel()),
            })
        });
        h.on::<PathStat, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no such file")));
        let r = at(&h, "conf/missing.yml").await;
        let pre = preflight(&h, &r, EntryKind::File, false).await.unwrap();
        assert!(!pre.exists);
        assert_eq!(pre.would, Would::Nothing);
        assert!(pre.before.is_none());
        assert_eq!(pre.would_refuse, None);
        assert!(h.sessions().is_empty());
        assert!(h.calls_of(Method::FileRemove).is_empty());
    }

    /// A directory with entries is the removal's `conflict` / `not_empty`,
    /// reported rather than raised, and the listing is shown.
    #[tokio::test]
    async fn preflight_of_a_non_empty_directory_reports_the_refusal_and_the_entries() {
        let h = canned_helper();
        h.on::<PathStat, _>(|_| Ok(stat(Kind::Dir, 4096)));
        h.on::<hlctrl_priv::proto::fs_ops::DirList, _>(|_| {
            Ok(hlctrl_priv::proto::fs_ops::DirListResult {
                entries: vec![dir_entry("a.yml")],
                hidden: 0,
                truncated: false,
            })
        });
        let r = at(&h, "conf").await;
        let pre = preflight(&h, &r, EntryKind::Dir, false).await.unwrap();
        assert_eq!(
            pre.entries.as_deref(),
            Some(&[format!("{CANNED_ROOT}/myapp/conf/a.yml")][..])
        );
        let body = serde_json::to_value(&pre).unwrap();
        assert_eq!(body["kind"], "dir");
        assert_eq!(body["would_refuse"]["error"], "helper");
        assert_eq!(body["would_refuse"]["kind"], "conflict");
        assert_eq!(body["would_refuse"]["data"]["reason"], "not_empty");
        assert!(h.sessions().is_empty());
        assert!(h.calls_of(Method::DirRemove).is_empty());
    }

    /// An empty directory is reported as removable, with no entries.
    #[tokio::test]
    async fn preflight_of_an_empty_directory_would_remove_it() {
        let h = canned_helper();
        h.on::<PathStat, _>(|_| Ok(stat(Kind::Dir, 4096)));
        h.on::<hlctrl_priv::proto::fs_ops::DirList, _>(|_| {
            Ok(hlctrl_priv::proto::fs_ops::DirListResult {
                entries: vec![],
                hidden: 0,
                truncated: false,
            })
        });
        let r = at(&h, "conf").await;
        let pre = preflight(&h, &r, EntryKind::Dir, false).await.unwrap();
        assert_eq!(pre.would, Would::Remove);
        assert_eq!(pre.entries.as_deref(), Some(&[][..]));
        assert_eq!(pre.would_refuse, None);
    }

    /// A tree preflight is the helper's dry run: the counts come back, the
    /// real removal never runs, and no lock session is opened for it.
    #[tokio::test]
    async fn preflight_of_a_tree_dry_runs_and_never_removes() {
        let h = canned_helper();
        h.on::<PathStat, _>(|_| Ok(stat(Kind::Dir, 4096)));
        h.on::<DirRemoveTree, _>(|p| {
            assert!(p.dry_run, "only the dry run");
            Ok(tree_result(true))
        });
        let r = at(&h, "conf").await;
        let pre = preflight(&h, &r, EntryKind::Dir, true).await.unwrap();
        assert_eq!(pre.entry_count, Some(12));
        assert_eq!(pre.bytes, Some(3456));
        assert_eq!(pre.would, Would::Remove);
        let body = serde_json::to_value(&pre).unwrap();
        assert_eq!(body["entry_count"], 12);
        assert_eq!(body["bytes"], 3456);
        assert!(body.get("entries").is_none(), "{body}");
        let calls = h.calls_of(Method::DirRemoveTree);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].params["dry_run"], serde_json::json!(true));
        assert!(!calls[0].in_session, "a dry run needs no lock");
        assert!(h.sessions().is_empty());
    }

    /// An entry the dry run refuses is the removal's own refusal, listed as
    /// the helper lists it, and the preflight is still ok.
    #[tokio::test]
    async fn preflight_of_a_tree_with_a_refused_entry_reports_it() {
        let h = canned_helper();
        h.on::<PathStat, _>(|_| Ok(stat(Kind::Dir, 4096)));
        h.on::<DirRemoveTree, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Denied, "a secret is not removed this way")
                    .with("rule", "secret_name"),
            )
        });
        let r = at(&h, "conf").await;
        let pre = preflight(&h, &r, EntryKind::Dir, true).await.unwrap();
        let body = serde_json::to_value(&pre).unwrap();
        assert_eq!(body["would_refuse"]["error"], "denied");
        assert_eq!(body["would_refuse"]["data"]["rule"], "secret_name");
        assert!(h.sessions().is_empty());
        assert!(h.calls_of(Method::DirRemoveTree)[0].params["dry_run"] == json!(true));
    }

    /// A node that cannot be reached is not a refusal the removal would make:
    /// the preflight fails, it does not report a removal.
    #[tokio::test]
    async fn a_node_that_cannot_be_read_fails_the_preflight() {
        let h = canned_helper();
        h.on::<PathStat, _>(|_| Err(HelperError::new(ErrorKind::Internal, "helper died")));
        let r = at(&h, "conf/a.yml").await;
        let e = preflight(&h, &r, EntryKind::File, false).await.unwrap_err();
        assert!(matches!(e, HlError::Helper { .. }), "{e:?}");
    }
}
