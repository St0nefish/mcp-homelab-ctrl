//! Pre-operation snapshots: the rollback point taken immediately before a
//! mutating operation runs.
//!
//! This is the tooling half of the capability — a correct, tested primitive a
//! caller can invoke. Wiring it into individual operations is the caller's
//! job and is deliberately not done here.
//!
//! # Two prefixes, deliberately not unified
//!
//! There are two snapshot prefixes in this system and they are **not** the
//! same concept:
//!
//! - **`deploy-`** ([`crate::fs::spec::SnapshotRetentionConfig`]'s default) —
//!   a deploy's rollback anchor. Long-lived, rotated by count
//!   (`FsSnapshots::cleanup(prefix, keep)`), and load-bearing for
//!   `hlctrl-deploy`'s foreign-prefix rollback guard, which keys on the
//!   prefix. It must never be TTL-reaped.
//! - **`pre-`** ([`PRE_OP_SNAPSHOT_PREFIX`], this module) — a pre-operation
//!   snapshot. Ephemeral: `fs-dredge` reaps it per the owning dataset's
//!   `dredge:ttl` property.
//!
//! Unifying them would make dredge's TTL reap deploy's rollback points and
//! render the foreign-prefix guard inert. They have different lifetimes, so
//! they keep different prefixes.
//!
//! # The naming contract with `fs-dredge`
//!
//! `fs-dredge` anchors its allow-list on the literal prefix `pre-`. It
//! destroys nothing it does not recognise, so a snapshot named outside the
//! convention is never reaped and becomes permanent debris. The name this
//! module produces is therefore fixed:
//!
//! ```text
//! pre-<slug>-<YYYYmmddTHHMMSS>
//! ```
//!
//! which is the existing `{prefix}-{build_id}-{timestamp}` shape the backends
//! already build (`ZfsManager::snapshot` / `BtrfsManager::snapshot`) with
//! `prefix = "pre"` and `build_id = <slug>`. Reusing that shape rather than
//! inventing a second one is what keeps the collision-safety property: the
//! timestamp disambiguates two runs of the same operation.
//!
//! # Skipping is not failing
//!
//! Two outcomes are commonly conflated and must not be:
//!
//! - A backend that **cannot** snapshot — no [`FsBase::as_snapshots`], a
//!   directory backend, a node with `zfs: false`. There is nothing to
//!   snapshot; that is not a failure. The operation proceeds.
//! - A snapshot that was **attempted and failed**. That aborts the operation
//!   immediately. Fail closed: there is no proceed-with-warning, and no
//!   per-operation variation.
//!
//! [`PreOpSnapshot`] encodes the distinction in the type: a skip is a
//! [`PreOpSnapshot::Skipped`] variant carrying *why*, a capture is
//! [`PreOpSnapshot::Captured`] carrying the ids, and a failure is `Err`. There
//! is no accessor that renders a skip as an empty success — [`captured`] hands
//! back an `Option`, so a caller that wants the rollback points has to say
//! what it does when there are none.
//!
//! # `dredge:ttl` is a warning, not a failure
//!
//! `fs-dredge` skips a dataset that neither carries nor inherits `dredge:ttl`,
//! so that dataset's `pre-` snapshots accumulate as debris. This module reads
//! the property after a successful capture and reports its absence through
//! [`FsObserver`] — it does **not** fail the snapshot over it, and it does
//! **not** set the property.
//!
//! The reasoning is a comparison of the two failure modes: debris is
//! recoverable — an operator reaps it later, and the tooling can list it.
//! A missing rollback point is not: the operation it was meant to protect has
//! already run. Refusing to snapshot because retention is unconfigured trades
//! the unrecoverable failure for the recoverable one, in the wrong direction.
//! And setting a retention policy on the operator's behalf is a decision about
//! their data that a tool taking a safety snapshot has no business making
//! silently.
//!
//! # No recursion
//!
//! Nothing here can emit `zfs snapshot -r`. One recursive snapshot at a pool
//! root fanned out over 67 datasets. The prohibition is enforced by the
//! *absence* of a recursive code path — this module never builds a command of
//! its own, it calls [`FsSnapshots::snapshot`], which enumerates the
//! backend's configured targets and names each one explicitly. There is no
//! recursive option here, not even behind a flag.
//!
//! (btrfs's `btrfs subvolume snapshot -r` is unrelated: there `-r` means
//! *read-only*, which is what a rollback point should be.)
//!
//! [`captured`]: PreOpSnapshot::captured
//! [`FsSnapshots::snapshot`]: crate::fs::traits::FsSnapshots::snapshot

use std::fmt;
use std::sync::Arc;

use crate::fs::error::FsError;
use crate::fs::model::{SnapshotId, SnapshotOwner};
use crate::fs::observer::{self, FsObserver};
use crate::fs::path::DatasetName;
use crate::fs::traits::FsBase;

/// The snapshot prefix `fs-dredge`'s allow-list is anchored on.
///
/// Deliberately **not** the deploy prefix; see the module docs. Changing this
/// string silently orphans every snapshot taken under the old one, because
/// dredge will no longer recognise them.
pub const PRE_OP_SNAPSHOT_PREFIX: &str = "pre";

/// The ZFS user property `fs-dredge` reads a dataset's retention TTL from.
///
/// A dataset that neither carries nor inherits it is skipped by dredge. btrfs
/// has no user properties at all (`docs/operation-safety-architecture.md`
/// §9.2), which is why [`RetentionCoverage::Unavailable`] exists.
pub const DREDGE_TTL_PROPERTY: &str = "dredge:ttl";

/// Longest slug accepted, in bytes.
///
/// A ZFS snapshot name may be 255 bytes; `pre-` + slug + `-` + a 15-byte
/// timestamp spends 20 of them. 64 is well inside that and keeps the emitted
/// names readable — this is a bound on what *hlctrl emits*, which §9.3 keeps
/// narrower than what it accepts.
const MAX_SLUG_LEN: usize = 64;

// ---------------------------------------------------------------------------
// PreOpSlug
// ---------------------------------------------------------------------------

/// The operation-identifying middle of a pre-op snapshot name.
///
/// A validated newtype, parsed at the boundary: a raw `String` from a caller
/// must become one of these before it can reach a snapshot name, and from
/// there a command. The accepted set is `[A-Za-z0-9_.-]`, non-empty, no
/// leading `-`, and neither `.` nor `..`.
///
/// It is narrower than the snapshot-name set [`SnapshotId`] accepts — no
/// space, no `:`, no `/` — on purpose. `SnapshotId` has to accept whatever a
/// node's other tooling produced; this type only has to describe what hlctrl
/// itself emits, and a slug that survives a shell, a log line and a `zfs
/// list` row unquoted is easier to operate on. Validation **fails closed**:
/// a bad slug is rejected, never sanitized into a different one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PreOpSlug(String);

impl PreOpSlug {
    /// Parse `raw` as a pre-op slug.
    ///
    /// # Errors
    ///
    /// [`FsError::Denied`] — the same variant [`SnapshotId::parse`] uses for a
    /// name outside the permitted set — when `raw` is empty, over
    /// [`MAX_SLUG_LEN`] bytes, starts with `-`, is `.` or `..`, or holds a
    /// character outside `[A-Za-z0-9_.-]`.
    pub fn parse(raw: &str) -> Result<Self, FsError> {
        let ok = !raw.is_empty()
            && raw.len() <= MAX_SLUG_LEN
            && !raw.starts_with('-')
            && raw != "."
            && raw != ".."
            && raw
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));

        if !ok {
            return Err(FsError::Denied(format!(
                "invalid pre-operation snapshot slug {raw:?}: must match [A-Za-z0-9_.-]+ \
                 (no leading '-', not '.' or '..'), at most {MAX_SLUG_LEN} bytes"
            )));
        }
        Ok(Self(raw.to_string()))
    }

    /// The validated slug.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PreOpSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

// ---------------------------------------------------------------------------
// Outcome types
// ---------------------------------------------------------------------------

/// Why no pre-operation snapshot was taken, in the cases where not taking one
/// is correct.
///
/// Neither variant is a failure. A failure is an `Err` from
/// [`PreOpSnapshotter::capture`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SkipReason {
    /// The backend has no snapshot capability: it does not narrow through
    /// [`FsBase::as_snapshots`]. A directory backend, or a node whose
    /// inventory says `zfs: false`. There is nothing on this node that could
    /// be snapshotted, so there is nothing to fail about.
    NoSnapshotCapability,

    /// The backend can snapshot, but covers no existing target: no datasets or
    /// subvolumes are configured for it, or none of the configured ones exist
    /// on the node. The backend reported zero created snapshots without
    /// failing.
    NoTargets,
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SkipReason::NoSnapshotCapability => "backend has no snapshot capability",
            SkipReason::NoTargets => "backend covers no existing snapshot target",
        })
    }
}

/// Whether the snapshots just taken are covered by a `dredge:ttl` retention
/// policy — i.e. whether `fs-dredge` will ever reap them.
///
/// Advisory in every variant: none of them fails a capture. See the module
/// docs for why.
#[derive(Debug)]
pub enum RetentionCoverage {
    /// Every owner carries or inherits `dredge:ttl`. The snapshots will be
    /// reaped on schedule.
    Covered,

    /// These owners carry no `dredge:ttl`, so dredge skips them and their
    /// `pre-` snapshots accumulate as debris until an operator intervenes.
    Missing(Vec<DatasetName>),

    /// The backend has no user properties to read — btrfs
    /// (`docs/operation-safety-architecture.md` §9.2). `dredge:ttl` is
    /// ZFS-only, so coverage is not a question that can be asked here, let
    /// alone answered.
    Unavailable,

    /// The property read itself failed, so coverage is unverified. The cause
    /// is kept whole rather than flattened to a sentence: a caller that wants
    /// to know whether the node went away mid-check should not have to grep a
    /// message.
    Unknown(Box<FsError>),
}

/// The snapshots a successful capture produced.
#[derive(Debug)]
pub struct CapturedPreOpSnapshots {
    ids: Vec<SnapshotId>,
    retention: RetentionCoverage,
}

impl CapturedPreOpSnapshots {
    /// The rollback points, one per snapshotted dataset/subvolume. Never
    /// empty — a capture with no ids is a [`SkipReason::NoTargets`] skip.
    pub fn ids(&self) -> &[SnapshotId] {
        &self.ids
    }

    /// Whether `fs-dredge` will ever reap these. Advisory; see
    /// [`RetentionCoverage`].
    pub fn retention(&self) -> &RetentionCoverage {
        &self.retention
    }
}

/// The result of asking for a pre-operation snapshot.
///
/// The two non-failure outcomes are separate variants so a caller cannot read
/// "nothing to snapshot" as "snapshotted" or the reverse. The third outcome —
/// a snapshot that was attempted and failed — is not in this type at all: it
/// is the `Err` of [`PreOpSnapshotter::capture`], and it aborts the operation.
#[derive(Debug)]
pub enum PreOpSnapshot {
    /// No snapshot was taken, and that is correct. Proceed with the
    /// operation.
    Skipped(SkipReason),

    /// Snapshots were taken and are rollback points.
    Captured(CapturedPreOpSnapshots),
}

impl PreOpSnapshot {
    /// The capture, or `None` if this was a skip.
    ///
    /// Deliberately an `Option` rather than an `ids() -> &[SnapshotId]` that
    /// answers `&[]` for a skip: that accessor would put the two outcomes back
    /// into one shape, which is exactly what this type exists to prevent.
    pub fn captured(&self) -> Option<&CapturedPreOpSnapshots> {
        match self {
            PreOpSnapshot::Captured(c) => Some(c),
            PreOpSnapshot::Skipped(_) => None,
        }
    }

    /// Why nothing was snapshotted, or `None` if snapshots were taken.
    pub fn skip_reason(&self) -> Option<SkipReason> {
        match self {
            PreOpSnapshot::Skipped(reason) => Some(*reason),
            PreOpSnapshot::Captured(_) => None,
        }
    }
}

// ---------------------------------------------------------------------------
// PreOpSnapshotter
// ---------------------------------------------------------------------------

/// Takes pre-operation snapshots through whatever backend a node has.
///
/// Borrows the backend as `&dyn FsBase` — the widest of the family — because
/// "this backend cannot snapshot" is one of the answers it has to be able to
/// give, and [`FsBase::as_snapshots`] is where that question is asked.
///
/// Every guard evaluation happens inside the backend, before it emits its
/// first mutating command: `ZfsManager::snapshot` and `BtrfsManager::snapshot`
/// each build a [`SnapshotId`] per target (which evaluates the guard for
/// [`Operation::Read`]) and then call
/// [`SnapshotId::token_for`]`(guard, `[`Operation::Snapshot`]`)` before the
/// `zfs snapshot` / `btrfs subvolume snapshot` command exists. A dockerd-owned
/// dataset is refused by [`ALWAYS_BLOCKED`] at the first of those two steps.
/// This module adds no command-building path of its own, so there is no second
/// route that could miss the guard.
///
/// [`Operation::Read`]: crate::fs::guard::Operation::Read
/// [`Operation::Snapshot`]: crate::fs::guard::Operation::Snapshot
/// [`ALWAYS_BLOCKED`]: crate::fs::guard::ALWAYS_BLOCKED
pub struct PreOpSnapshotter<'a> {
    backend: &'a dyn FsBase,
    observer: Option<Arc<dyn FsObserver>>,
}

impl<'a> PreOpSnapshotter<'a> {
    /// A snapshotter over `backend`, narrating to `tracing`.
    pub fn new(backend: &'a dyn FsBase) -> Self {
        Self {
            backend,
            observer: None,
        }
    }

    /// Attach an [`FsObserver`] to receive the narration — in particular the
    /// `dredge:ttl` warnings, which are the whole reason this type has an
    /// observer seam.
    ///
    /// Without one the messages go to `tracing`, never to stdout, which
    /// `hlctrl -o json` owns.
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn FsObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Take a pre-operation snapshot of everything the backend covers, named
    /// `pre-<slug>-<timestamp>`.
    ///
    /// # Errors
    ///
    /// Any failure of the snapshot itself — a guard refusal, a non-zero exit
    /// from `zfs snapshot`, a node that went away. **Fail closed**: the caller
    /// must abort the operation it was about to perform. The error keeps its
    /// structure, so a transport failure still classifies as `unreachable`
    /// upstream.
    ///
    /// A backend that *cannot* snapshot is not one of these errors; it is
    /// `Ok(`[`PreOpSnapshot::Skipped`]`)`.
    pub async fn capture(&self, slug: &PreOpSlug) -> Result<PreOpSnapshot, FsError> {
        let Some(snapshots) = self.backend.as_snapshots() else {
            // Narration only. This path must never warn and must never fail:
            // a node with no snapshot-capable filesystem has nothing to
            // snapshot, which is a property of the node, not a problem with
            // the request.
            self.info(&format!(
                "No snapshot-capable filesystem backend; skipping pre-operation snapshot \
                 ({PRE_OP_SNAPSHOT_PREFIX}-{slug})"
            ));
            return Ok(PreOpSnapshot::Skipped(SkipReason::NoSnapshotCapability));
        };

        // The one mutating call. Its `?` is the fail-closed rule: from here a
        // snapshot that was attempted and failed aborts the caller's
        // operation, with the backend's typed error intact.
        //
        // `PRE_OP_SNAPSHOT_PREFIX` is a `&'static str` and `slug` is a
        // validated newtype, so the name is `pre-<slug>-<timestamp>` by
        // construction. No `-r` reaches this: the backend names every target
        // explicitly and has no recursive code path.
        let ids = snapshots
            .snapshot(PRE_OP_SNAPSHOT_PREFIX, slug.as_str())
            .await?;

        if ids.is_empty() {
            self.info(&format!(
                "No existing snapshot target on this node; skipping pre-operation snapshot \
                 ({PRE_OP_SNAPSHOT_PREFIX}-{slug})"
            ));
            return Ok(PreOpSnapshot::Skipped(SkipReason::NoTargets));
        }

        let retention = self.check_retention(&ids).await;
        Ok(PreOpSnapshot::Captured(CapturedPreOpSnapshots {
            ids,
            retention,
        }))
    }

    /// Read `dredge:ttl` for every dataset just snapshotted and narrate what
    /// is missing.
    ///
    /// Runs *after* the capture on purpose: it is advisory, it costs a round
    /// trip per dataset, and nothing it can discover changes whether the
    /// snapshot should have been taken. Keeping it off the critical path means
    /// a slow or failing property read never delays or endangers the rollback
    /// point.
    ///
    /// Returns rather than fails in every case — including its own errors.
    async fn check_retention(&self, ids: &[SnapshotId]) -> RetentionCoverage {
        let Some(zfs) = self.backend.as_zfs() else {
            self.info(&format!(
                "{DREDGE_TTL_PROPERTY} is a ZFS property; retention coverage of these \
                 {PRE_OP_SNAPSHOT_PREFIX}- snapshots cannot be checked on this backend"
            ));
            return RetentionCoverage::Unavailable;
        };

        let mut owners: Vec<DatasetName> = ids
            .iter()
            .filter_map(|id| match id.owner() {
                SnapshotOwner::Dataset(d) => Some(d.clone()),
                SnapshotOwner::Subvolume(_) => None,
            })
            .collect();
        owners.sort();
        owners.dedup();

        let mut missing: Vec<DatasetName> = Vec::new();
        for owner in owners {
            let target = owner.to_string();
            match zfs.get_properties(&target, &[DREDGE_TTL_PROPERTY]).await {
                Ok(properties) => {
                    // `zfs get` renders an unset property as `-`; an inherited
                    // one renders as the inherited value, so "carries or
                    // inherits" needs no second query.
                    let value = properties
                        .get(DREDGE_TTL_PROPERTY)
                        .map(String::as_str)
                        .unwrap_or("-");
                    if value == "-" || value.is_empty() {
                        self.warn(&format!(
                            "  {target} has no {DREDGE_TTL_PROPERTY}: fs-dredge will not reap its \
                             {PRE_OP_SNAPSHOT_PREFIX}- snapshots, which accumulate until an \
                             operator removes them"
                        ));
                        missing.push(owner);
                    }
                }
                Err(e) => {
                    // Unverified, not absent, and not a failure of the
                    // capture. The cause rides along typed.
                    self.warn(&format!(
                        "  Could not read {DREDGE_TTL_PROPERTY} for {target}: {e}"
                    ));
                    return RetentionCoverage::Unknown(Box::new(e));
                }
            }
        }

        if missing.is_empty() {
            RetentionCoverage::Covered
        } else {
            RetentionCoverage::Missing(missing)
        }
    }

    fn info(&self, message: &str) {
        observer::emit_info(self.observer.as_ref(), message);
    }

    fn warn(&self, message: &str) {
        observer::emit_warn(self.observer.as_ref(), message);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::error::SshError;
    use crate::fs::btrfs::BtrfsManager;
    use crate::fs::guard::{Namespace, PathGuard};
    use crate::fs::spec::{DatasetConfig, SubvolumeConfig};
    use crate::fs::traits::FsSnapshots;
    use crate::fs::zfs::ZfsManager;
    use crate::ssh::{MockSshRunner, SshOutput, SshRunner};

    // ── fixtures ────────────────────────────────────────────────────────────

    fn ok(stdout: &str) -> Result<SshOutput, SshError> {
        Ok(SshOutput::ok(stdout))
    }

    fn fail(code: i32) -> Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "host".into(),
            code,
            stderr: String::new(),
        })
    }

    fn nonzero(code: i32, stderr: &str) -> Result<SshOutput, SshError> {
        Ok(SshOutput {
            stdout: String::new(),
            stderr: stderr.to_string(),
            exit_code: code,
        })
    }

    fn dataset(name: &str, mountpoint: &str) -> DatasetConfig {
        DatasetConfig {
            name: name.into(),
            mountpoint: mountpoint.into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: HashMap::new(),
        }
    }

    fn subvolume(path: &str) -> SubvolumeConfig {
        SubvolumeConfig {
            path: path.into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        }
    }

    /// Allows the fixtures' datasets and paths and nothing else, so
    /// default-deny is still exercised by anything outside them.
    fn test_guard() -> PathGuard {
        PathGuard::builder()
            .allow(Namespace::Dataset, "pool/*")
            .unwrap()
            .allow(Namespace::Path, "/mnt/*")
            .unwrap()
            .build()
    }

    fn zfs(runner: Arc<MockSshRunner>, datasets: Vec<DatasetConfig>) -> ZfsManager {
        ZfsManager::new(
            runner as Arc<dyn SshRunner>,
            "host",
            "deploy",
            datasets,
            None,
        )
        .with_guard(test_guard())
    }

    fn btrfs(runner: Arc<MockSshRunner>, subvolumes: Vec<SubvolumeConfig>) -> BtrfsManager {
        BtrfsManager::new(
            runner as Arc<dyn SshRunner>,
            "host",
            "deploy",
            subvolumes,
            None,
        )
        .with_guard(test_guard())
    }

    fn slug(raw: &str) -> PreOpSlug {
        PreOpSlug::parse(raw).unwrap_or_else(|e| panic!("test slug {raw:?} must parse: {e}"))
    }

    fn recorded(runner: &MockSshRunner) -> Vec<String> {
        runner
            .recorded_calls()
            .into_iter()
            .map(|(_, _, cmd)| cmd)
            .collect()
    }

    /// Replace the trailing `-<YYYYmmddTHHMMSS>` of every token that carries
    /// one with `-<ts>`, so an emitted command compares byte-for-byte against
    /// a literal. Only the timestamp is masked; everything else — the
    /// program, the flags, the quoting, the operand order — is asserted
    /// exactly.
    fn mask_timestamps(command: &str) -> String {
        command
            .split(' ')
            .map(|token| match token.rsplit_once('-') {
                Some((head, tail))
                    if tail.len() == 15
                        && tail.as_bytes()[8] == b'T'
                        && tail
                            .bytes()
                            .enumerate()
                            .all(|(i, b)| i == 8 || b.is_ascii_digit()) =>
                {
                    format!("{head}-<ts>")
                }
                _ => token.to_string(),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Records every message it is handed, tagged with its level.
    #[derive(Default)]
    struct RecordingObserver {
        events: Mutex<Vec<(&'static str, String)>>,
    }

    impl RecordingObserver {
        fn warnings(&self) -> Vec<String> {
            self.events
                .lock()
                .unwrap()
                .iter()
                .filter(|(level, _)| *level == "warn")
                .map(|(_, m)| m.clone())
                .collect()
        }
    }

    impl FsObserver for RecordingObserver {
        fn info(&self, message: &str) {
            self.events.lock().unwrap().push(("info", message.into()));
        }
        fn step(&self, message: &str) {
            self.events.lock().unwrap().push(("step", message.into()));
        }
        fn warn(&self, message: &str) {
            self.events.lock().unwrap().push(("warn", message.into()));
        }
    }

    /// A backend with no snapshot capability at all — the directory-backend /
    /// `zfs: false` shape. Every [`FsBase`] accessor stays at its default
    /// `None`.
    struct NoSnapshotBackend;
    impl FsBase for NoSnapshotBackend {}

    /// A snapshot-capable backend that does no I/O, for the outcome-shape
    /// tests that should not depend on either real backend.
    struct StubBackend {
        result: Mutex<Option<Result<Vec<SnapshotId>, FsError>>>,
    }

    impl StubBackend {
        fn new(result: Result<Vec<SnapshotId>, FsError>) -> Self {
            Self {
                result: Mutex::new(Some(result)),
            }
        }
    }

    impl FsBase for StubBackend {
        fn as_snapshots(&self) -> Option<&dyn FsSnapshots> {
            Some(self)
        }
    }

    #[async_trait]
    impl FsSnapshots for StubBackend {
        async fn prepare(&self) -> Result<(), FsError> {
            Ok(())
        }
        async fn snapshot(
            &self,
            _prefix: &str,
            _build_id: &str,
        ) -> Result<Vec<SnapshotId>, FsError> {
            self.result
                .lock()
                .unwrap()
                .take()
                .expect("stub snapshot called twice")
        }
        async fn rollback(&self, _ids: &[SnapshotId]) -> Result<(), FsError> {
            Ok(())
        }
        async fn cleanup(&self, _prefix: &str, _keep: u32) -> Result<u32, FsError> {
            Ok(0)
        }
        fn snapshot_prefix(&self) -> &str {
            PRE_OP_SNAPSHOT_PREFIX
        }
        async fn list_snapshots_for_prefix(
            &self,
            _prefix: &str,
        ) -> Result<Vec<SnapshotId>, FsError> {
            Ok(Vec::new())
        }
    }

    // ── the prefix contract ─────────────────────────────────────────────────

    /// The two prefixes are different concepts and must stay different
    /// strings. `deploy-` anchors deploy's foreign-prefix rollback guard and
    /// must not be TTL-reaped; `pre-` anchors dredge's allow-list. Unifying
    /// them would make dredge reap deploy's rollback points.
    #[test]
    fn pre_op_prefix_is_not_the_deploy_prefix() {
        use crate::fs::spec::SnapshotRetentionConfig;
        assert_eq!(PRE_OP_SNAPSHOT_PREFIX, "pre");
        assert_eq!(SnapshotRetentionConfig::default().prefix, "deploy");
        assert_ne!(
            PRE_OP_SNAPSHOT_PREFIX,
            SnapshotRetentionConfig::default().prefix
        );
    }

    // ── PreOpSlug ───────────────────────────────────────────────────────────

    #[test]
    fn slug_accepts_the_shapes_callers_actually_pass() {
        for raw in [
            "compose-up",
            "media_stack",
            "hlctrl.compose.restart",
            "a",
            "Deploy2",
            "0",
        ] {
            assert_eq!(PreOpSlug::parse(raw).unwrap().as_str(), raw);
        }
    }

    #[test]
    fn slug_rejects_everything_outside_the_emitted_set() {
        let rejected = [
            "",             // empty
            "-up",          // leading '-' reads as a flag
            ".",            // path traversal operator
            "..",           // path traversal operator
            "compose up",   // space: legal in a name, not in what we emit
            "a/b",          // separator in both namespaces
            "a@b",          // the ZFS snapshot separator
            "a:b",          // legal in a ZFS name, not emitted here
            "up; rm -rf /", // shell metacharacters
            "$(whoami)",    // command substitution
            "a*",           // wildcard
            "a\nb",         // control character
            "héllo",        // non-ASCII
        ];
        for raw in rejected {
            let err = match PreOpSlug::parse(raw) {
                Ok(accepted) => panic!("slug {raw:?} must be refused, got {accepted}"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("invalid pre-operation snapshot slug"), "{err}");
        }
    }

    #[test]
    fn slug_rejects_an_over_long_value_rather_than_truncating_it() {
        let long = "a".repeat(MAX_SLUG_LEN + 1);
        assert!(PreOpSlug::parse(&long).is_err());
        assert!(PreOpSlug::parse(&"a".repeat(MAX_SLUG_LEN)).is_ok());
    }

    // ── skip: the backend cannot snapshot ───────────────────────────────────

    /// Issue #70's hard constraint 3: a non-ZFS/non-btrfs node skips
    /// silently. Not an error, and not a single command emitted.
    #[tokio::test]
    async fn a_backend_without_snapshot_capability_skips_silently() {
        let backend = NoSnapshotBackend;
        let observer = Arc::new(RecordingObserver::default());
        let snapshotter =
            PreOpSnapshotter::new(&backend).with_observer(Arc::clone(&observer) as Arc<_>);

        let outcome = snapshotter.capture(&slug("compose-up")).await.unwrap();

        assert_eq!(
            outcome.skip_reason(),
            Some(SkipReason::NoSnapshotCapability)
        );
        assert!(outcome.captured().is_none());
        assert!(
            observer.warnings().is_empty(),
            "a node with nothing to snapshot must not be warned about"
        );
    }

    /// A snapshot-capable backend that covers nothing is the other legitimate
    /// skip, and it is a *different* reason — a caller auditing why no
    /// rollback point exists can tell "this node cannot" from "this node had
    /// nothing".
    #[tokio::test]
    async fn a_backend_with_no_targets_skips_with_its_own_reason() {
        let backend = StubBackend::new(Ok(Vec::new()));
        let outcome = PreOpSnapshotter::new(&backend)
            .capture(&slug("compose-up"))
            .await
            .unwrap();

        assert_eq!(outcome.skip_reason(), Some(SkipReason::NoTargets));
        assert!(outcome.captured().is_none());
    }

    /// The real ZFS path for the same case: a configured dataset that does
    /// not exist on the node. The existence probe answers exit 1 and no
    /// snapshot command is built.
    #[tokio::test]
    async fn a_missing_dataset_skips_rather_than_failing() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let mgr = zfs(Arc::clone(&runner), vec![dataset("pool/app", "/mnt/app")]);

        let outcome = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .unwrap();

        assert_eq!(outcome.skip_reason(), Some(SkipReason::NoTargets));
        let cmds = recorded(&runner);
        assert_eq!(cmds, ["sudo zfs list -H -o name pool/app 2>/dev/null"]);
    }

    // ── fail: a snapshot was attempted and failed ───────────────────────────

    /// The other half of the distinction. The command ran, the node answered
    /// non-zero, and that aborts the operation — no proceed-with-warning.
    #[tokio::test]
    async fn a_failed_snapshot_command_is_an_error_not_a_skip() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\n"),
            nonzero(1, "dataset is busy"),
        ]));
        let mgr = zfs(Arc::clone(&runner), vec![dataset("pool/app", "/mnt/app")]);

        let err = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .expect_err("a snapshot that was attempted and failed must fail the call");

        assert!(
            matches!(&err, FsError::Zfs(msg) if msg.contains("Failed to create snapshots")),
            "{err:?}"
        );
    }

    /// A node that went away mid-capture fails too, and keeps the typed cause
    /// so it still classifies as `unreachable` upstream rather than as a ZFS
    /// command failure.
    #[tokio::test]
    async fn a_transport_failure_fails_the_capture_and_keeps_its_structure() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Connection {
            node: "host".into(),
            message: "connection refused".into(),
        })]));
        let mgr = zfs(Arc::clone(&runner), vec![dataset("pool/app", "/mnt/app")]);

        let err = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .unwrap_err();

        assert!(
            matches!(err, FsError::Ssh(SshError::Connection { .. })),
            "{err:?}"
        );
        let hl: crate::error::HlError = err.into();
        assert!(
            matches!(hl, crate::error::HlError::Unreachable { .. }),
            "{hl:?}"
        );
    }

    /// The type must not let a caller read a skip as a capture: `captured()`
    /// is an `Option`, so there is no empty-slice success to mistake for one.
    #[test]
    fn a_skip_offers_no_rollback_points() {
        let skipped = PreOpSnapshot::Skipped(SkipReason::NoSnapshotCapability);
        assert!(skipped.captured().is_none());
        assert!(skipped.skip_reason().is_some());
    }

    // ── the emitted command ─────────────────────────────────────────────────

    /// One `zfs snapshot` naming every dataset explicitly — the atomic,
    /// crash-consistent shape — with the `pre-<slug>-<timestamp>` name dredge
    /// recognises.
    #[tokio::test]
    async fn capture_emits_one_explicit_zfs_snapshot_command() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\n"),
            ok("pool/db\n"),
            ok(""),
            ok("dredge:ttl\t14d\n"),
            ok("dredge:ttl\t14d\n"),
        ]));
        let mgr = zfs(
            Arc::clone(&runner),
            vec![
                dataset("pool/app", "/mnt/app"),
                dataset("pool/db", "/mnt/db"),
            ],
        );

        let outcome = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .unwrap();
        assert_eq!(outcome.captured().unwrap().ids().len(), 2);

        let cmds: Vec<String> = recorded(&runner)
            .iter()
            .map(|c| mask_timestamps(c))
            .collect();
        assert_eq!(
            cmds,
            [
                "sudo zfs list -H -o name pool/app 2>/dev/null",
                "sudo zfs list -H -o name pool/db 2>/dev/null",
                "sudo zfs snapshot pool/app@pre-compose-up-<ts> pool/db@pre-compose-up-<ts>",
                "zfs get -Hp -o property,value dredge:ttl pool/app",
                "zfs get -Hp -o property,value dredge:ttl pool/db",
            ]
        );
    }

    /// Hard constraint: no code path emits `zfs snapshot -r`. One recursive
    /// snapshot at a pool root fanned out over 67 datasets. There is no flag
    /// to opt into it, so this asserts the property over every command the
    /// capture emits, for a multi-dataset capture — the case a recursive
    /// shortcut would be tempting.
    #[tokio::test]
    async fn no_emitted_command_carries_a_recursive_flag() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\n"),
            ok("pool/db\n"),
            ok(""),
            ok("dredge:ttl\t14d\n"),
            ok("dredge:ttl\t14d\n"),
        ]));
        let mgr = zfs(
            Arc::clone(&runner),
            vec![
                dataset("pool/app", "/mnt/app"),
                dataset("pool/db", "/mnt/db"),
            ],
        );

        PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .unwrap();

        for cmd in recorded(&runner) {
            assert!(
                !cmd.split(' ')
                    .any(|token| token == "-r" || token == "--recursive"),
                "no pre-op command may be recursive: {cmd}"
            );
        }
    }

    /// The name is the contract with fs-dredge: anything not starting `pre-`
    /// is never reaped and becomes permanent debris.
    #[tokio::test]
    async fn snapshot_names_follow_the_dredge_convention() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\n"),
            ok(""),
            ok("dredge:ttl\t14d\n"),
        ]));
        let mgr = zfs(Arc::clone(&runner), vec![dataset("pool/app", "/mnt/app")]);

        let outcome = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .unwrap();

        let id = &outcome.captured().unwrap().ids()[0];
        assert_eq!(id.owner().to_string(), "pool/app");
        let name = id.name();
        assert!(name.starts_with("pre-"), "{name}");
        let timestamp = name
            .strip_prefix("pre-compose-up-")
            .unwrap_or_else(|| panic!("name must be pre-<slug>-<timestamp>: {name}"));
        assert_eq!(timestamp.len(), 15, "{name}");
        assert_eq!(&timestamp[8..9], "T", "{name}");
    }

    // ── the guard is reached ────────────────────────────────────────────────

    /// `<pool>/docker/system/**` holds dockerd's own datasets, whose numeric
    /// snapshots are live clone origins — 823 of them on charlie. It is in
    /// `ALWAYS_BLOCKED`, and this asserts the pre-op path actually *reaches*
    /// the guard rather than assuming it: the capture fails and no `zfs
    /// snapshot` is emitted.
    #[tokio::test]
    async fn a_dockerd_owned_dataset_is_refused_before_any_snapshot_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/docker/system/9f8e\n")]));
        let mgr = zfs(
            Arc::clone(&runner),
            vec![dataset("pool/docker/system/9f8e", "/mnt/docker")],
        );

        let err = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .expect_err("a dockerd-owned dataset must never be snapshotted");

        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("dockerd-owned")),
            "{err:?}"
        );
        for cmd in recorded(&runner) {
            assert!(!cmd.contains("zfs snapshot"), "{cmd}");
        }
    }

    /// Default-deny: a dataset no allow entry covers is refused for
    /// `Operation::Snapshot`, and the refusal lands before the mutating
    /// command is built.
    #[tokio::test]
    async fn an_unallowed_dataset_is_refused_before_any_snapshot_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("other/app\n")]));
        let mgr = zfs(Arc::clone(&runner), vec![dataset("other/app", "/mnt/app")]);

        let err = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .expect_err("an unallowed dataset must not be snapshotted");

        assert!(matches!(err, FsError::Denied(_)), "{err:?}");
        let cmds = recorded(&runner);
        assert_eq!(cmds.len(), 1, "only the existence probe may run: {cmds:?}");
        assert!(!cmds[0].contains("zfs snapshot"), "{cmds:?}");
    }

    // ── dredge:ttl is advisory ──────────────────────────────────────────────

    #[tokio::test]
    async fn a_dataset_carrying_dredge_ttl_reports_covered() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\n"),
            ok(""),
            ok("dredge:ttl\t14d\n"),
        ]));
        let mgr = zfs(Arc::clone(&runner), vec![dataset("pool/app", "/mnt/app")]);
        let observer = Arc::new(RecordingObserver::default());

        let outcome = PreOpSnapshotter::new(&mgr)
            .with_observer(Arc::clone(&observer) as Arc<_>)
            .capture(&slug("compose-up"))
            .await
            .unwrap();

        assert!(matches!(
            outcome.captured().unwrap().retention(),
            RetentionCoverage::Covered
        ));
        assert!(observer.warnings().is_empty());
    }

    /// The property being absent is a warning through the observer seam and
    /// nothing else: the snapshot still succeeded, and the caller may proceed.
    /// Debris is recoverable; a missing rollback point is not.
    #[tokio::test]
    async fn a_dataset_without_dredge_ttl_warns_but_still_succeeds() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\n"),
            ok(""),
            ok("dredge:ttl\t-\n"),
        ]));
        let mgr = zfs(Arc::clone(&runner), vec![dataset("pool/app", "/mnt/app")]);
        let observer = Arc::new(RecordingObserver::default());

        let outcome = PreOpSnapshotter::new(&mgr)
            .with_observer(Arc::clone(&observer) as Arc<_>)
            .capture(&slug("compose-up"))
            .await
            .expect("a missing retention policy must not fail the snapshot");

        let captured = outcome.captured().expect("the snapshot was taken");
        assert_eq!(captured.ids().len(), 1);
        match captured.retention() {
            RetentionCoverage::Missing(owners) => {
                assert_eq!(
                    owners.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    ["pool/app"]
                );
            }
            other => panic!("expected Missing, got {other:?}"),
        }

        let warnings = observer.warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("dredge:ttl"), "{warnings:?}");
        assert!(warnings[0].contains("pool/app"), "{warnings:?}");
    }

    /// Nothing here sets the property. The absence is reported; the retention
    /// policy stays the operator's decision.
    #[tokio::test]
    async fn a_missing_dredge_ttl_is_never_set_on_the_operators_behalf() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\n"),
            ok(""),
            ok("dredge:ttl\t-\n"),
        ]));
        let mgr = zfs(Arc::clone(&runner), vec![dataset("pool/app", "/mnt/app")]);

        PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .unwrap();

        for cmd in recorded(&runner) {
            assert!(
                !cmd.contains("zfs set"),
                "no property may be written: {cmd}"
            );
        }
    }

    /// A failed property read is unverified coverage, not absent coverage,
    /// and still not a failed capture. The cause is kept whole.
    #[tokio::test]
    async fn a_failed_ttl_read_reports_unknown_and_keeps_the_cause() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\n"),
            ok(""),
            Err(SshError::Timeout {
                node: "host".into(),
            }),
        ]));
        let mgr = zfs(Arc::clone(&runner), vec![dataset("pool/app", "/mnt/app")]);

        let outcome = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .expect("an unreadable property must not fail the snapshot");

        match outcome.captured().unwrap().retention() {
            RetentionCoverage::Unknown(cause) => assert!(
                matches!(**cause, FsError::Ssh(SshError::Timeout { .. })),
                "{cause:?}"
            ),
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    // ── btrfs ───────────────────────────────────────────────────────────────

    /// btrfs snapshots the same way and lands in `.snapshots/pre-<slug>-<ts>`.
    /// Its `-r` is *read-only*, not recursive — an unrelated flag that a
    /// rollback point wants.
    #[tokio::test]
    async fn btrfs_capture_emits_a_read_only_subvolume_snapshot() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("Name: app\n"), ok("")]));
        let mgr = btrfs(Arc::clone(&runner), vec![subvolume("/mnt/app")]);

        let outcome = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .unwrap();

        let captured = outcome.captured().expect("btrfs can snapshot");
        assert_eq!(captured.ids().len(), 1);
        assert!(captured.ids()[0].name().starts_with("pre-compose-up-"));

        let cmds: Vec<String> = recorded(&runner)
            .iter()
            .map(|c| mask_timestamps(c))
            .collect();
        assert_eq!(
            cmds,
            [
                "sudo btrfs subvolume show /mnt/app 2>/dev/null",
                "sudo btrfs subvolume snapshot -r /mnt/app \
                 /mnt/app/.snapshots/pre-compose-up-<ts>",
            ]
        );
    }

    /// btrfs has no user properties, so TTL coverage is not a question that
    /// can be asked there — reported as `Unavailable` rather than guessed, and
    /// no property read is attempted.
    #[tokio::test]
    async fn btrfs_reports_retention_coverage_as_unavailable() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("Name: app\n"), ok("")]));
        let mgr = btrfs(Arc::clone(&runner), vec![subvolume("/mnt/app")]);

        let outcome = PreOpSnapshotter::new(&mgr)
            .capture(&slug("compose-up"))
            .await
            .unwrap();

        assert!(matches!(
            outcome.captured().unwrap().retention(),
            RetentionCoverage::Unavailable
        ));
        assert_eq!(recorded(&runner).len(), 2, "no property read may be issued");
    }
}
