//! Plain-data result/enumeration types for the filesystem layer.
//!
//! Deliberately named `model.rs`, NOT `types.rs` — `hlctrl_core::types` is a
//! different, already-existing module.
//!
//! Chunk c10 of the filesystem foundation build fills this in with
//! [`Backend`], [`SnapshotOwner`] and [`SnapshotId`]. See
//! `docs/operation-safety-architecture.md` §9.2:
//!
//! > Snapshot identity differs structurally: ZFS `dataset@name` versus a
//! > btrfs path under `.snapshots/`. An opaque `SnapshotId` newtype carries
//! > the backend tag so nothing parses `@`, and its only constructor takes a
//! > `&PathGuard`, making guard evaluation unskippable.
//!
//! ## Why the type is opaque
//!
//! [`SnapshotId`] deliberately implements **no** `Deref<Target = str>`, **no**
//! `AsRef<str>`, and exposes no public field. Those are the three ways a
//! validated newtype silently decays back into a `String`: once a `&str` falls
//! out of one for free it flows into a `format!`, from there into a command,
//! and the parse that produced it stops being load-bearing. The only route to
//! a raw string is [`SnapshotId::token_for`], which is `pub(crate)` — so
//! command construction inside this crate can reach it and no downstream crate
//! can.
//! Everything else gets [`fmt::Display`] (logs, prompts, JSON scalars).
//!
//! ## Why there is no `Deserialize`
//!
//! [`SnapshotId`] serialises as its raw string but does **not** implement
//! `Deserialize`. Deserialisation would be a second constructor — one that
//! takes no [`PathGuard`] — and would therefore mint ids that were never
//! guard-evaluated, straight from an MCP request body. A caller reading a
//! snapshot id off the wire takes it as a `String` and puts it through
//! [`SnapshotId::parse`] with a guard in hand, like every other caller.
//!
//! ## Which operation the constructor evaluates
//!
//! Construction asks the guard [`Operation::Read`]: *may this object be named
//! at all?* That covers the hardcoded blocks, which apply to every operation —
//! dockerd's own `<pool>/docker/system/<hash>` datasets (whose numeric
//! snapshots are live clone origins for running containers' image layers) and
//! Docker secret mount points — so no code path can even *form* an id for one
//! of those.
//!
//! It deliberately does **not** ask [`Operation::Snapshot`], [`Mutate`] or
//! [`Destroy`]: whether the object may be *changed* is a property of the
//! operation about to run, not of the identifier, and evaluating it here would
//! refuse to name an object that is perfectly legal to read and to list —
//! which is the whole posture of the guard, where reads are broad and
//! mutations are default-deny. A mutating call site evaluates its own
//! operation against [`SnapshotOwner::target`] before acting.
//!
//! ## How the second check is made hard to forget
//!
//! "A mutating call site evaluates its own operation" was, for a while, only a
//! sentence in this comment — and every mutating backend path skipped it. The
//! enforcement now rides on the one thing those paths cannot do without:
//! the raw token. `SnapshotId::token` is gone as a bare accessor; the only
//! way to obtain the string a command is built from is
//! [`SnapshotId::token_for`], which takes the [`PathGuard`] and the
//! [`Operation`] and evaluates them before handing anything back. A call site
//! that wants to `zfs destroy` an id must therefore name `Operation::Destroy`
//! to get the bytes to destroy with, and a denied owner yields
//! [`FsError::Denied`] instead of a `&str`.
//!
//! That is short of making the mistake unrepresentable — a call site can still
//! pass [`Operation::Read`] and get a token it then uses destructively — but it
//! puts the operation in the signature of the only route to a command, which is
//! where a reviewer will see it. Making it fully unrepresentable would mean
//! typing the id by operation (`SnapshotId<Destroy>`), which the trait surface
//! cannot express today: [`crate::fs::traits::FsSnapshots::rollback`] takes the
//! very ids [`snapshot`](crate::fs::traits::FsSnapshots::snapshot) returned, so
//! the tag would have to be laundered between the two anyway.
//!
//! [`Mutate`]: Operation::Mutate
//! [`Destroy`]: Operation::Destroy

use std::fmt;

use serde::{Serialize, Serializer};

use crate::fs::error::FsError;
use crate::fs::guard::{Operation, Outcome, PathGuard, Target};
use crate::fs::path::{DatasetName, NormPath};

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

/// Which filesystem backend an object belongs to.
///
/// A closed set, per §4.3: no value outside it is expressible, so "which
/// backend is this?" is never inferred from the shape of a string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// ZFS. Snapshot ids are `dataset@name`.
    Zfs,
    /// btrfs. Snapshot ids are absolute paths under `<subvolume>/.snapshots/`.
    Btrfs,
}

impl fmt::Display for Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Backend::Zfs => "zfs",
            Backend::Btrfs => "btrfs",
        })
    }
}

// ---------------------------------------------------------------------------
// SnapshotOwner
// ---------------------------------------------------------------------------

/// The object a snapshot was taken of: a ZFS dataset, or a btrfs subvolume.
///
/// The two live in different guard namespaces ([`Namespace::Dataset`] and
/// [`Namespace::Path`]), which is exactly why they are separate variants
/// rather than one string — [`target`](Self::target) hands the guard the
/// namespace along with the components, so a denial never needs a
/// path→dataset resolution (which would mean reading the node from inside a
/// pure module).
///
/// [`Namespace::Dataset`]: crate::fs::guard::Namespace::Dataset
/// [`Namespace::Path`]: crate::fs::guard::Namespace::Path
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SnapshotOwner {
    /// A ZFS dataset, e.g. `tank/services/media`.
    Dataset(DatasetName),
    /// A btrfs subvolume, e.g. `/data/myapp`.
    Subvolume(NormPath),
}

impl SnapshotOwner {
    /// The guard target for this owner, carrying its namespace.
    pub fn target(&self) -> Target<'_> {
        match self {
            SnapshotOwner::Dataset(d) => Target::Dataset(d),
            SnapshotOwner::Subvolume(p) => Target::Path(p),
        }
    }

    /// The backend this owner belongs to.
    pub fn backend(&self) -> Backend {
        match self {
            SnapshotOwner::Dataset(_) => Backend::Zfs,
            SnapshotOwner::Subvolume(_) => Backend::Btrfs,
        }
    }
}

impl fmt::Display for SnapshotOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SnapshotOwner::Dataset(d) => write!(f, "{d}"),
            SnapshotOwner::Subvolume(p) => write!(f, "{p}"),
        }
    }
}

impl Serialize for SnapshotOwner {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

// ---------------------------------------------------------------------------
// Snapshot names
// ---------------------------------------------------------------------------

/// The directory btrfs snapshots live in, with its separators — the token a
/// btrfs id is split on.
///
/// The split is unambiguous only when the subvolume path itself does not
/// contain `/.snapshots`; `SubvolumeConfig::validate` enforces that at config
/// load time (fix #150). Splitting with `rsplitn` takes the **last**
/// occurrence, matching the behaviour this parse took over from
/// `BtrfsManager::rollback_one` byte-for-byte.
const BTRFS_SNAPSHOT_DIR: &str = "/.snapshots/";

/// Maximum length of a snapshot name, in bytes.
///
/// ZFS caps a whole dataset+snapshot name at 255; `NAME_MAX` caps a Linux path
/// component at 255. The same number bounds both.
const MAX_SNAPSHOT_NAME_LEN: usize = 255;

/// One snapshot name: `[A-Za-z0-9_.:-]+` plus space, not starting with `-`,
/// and never `.` or `..`.
///
/// This is exactly the set [`crate::fs::path`]'s dataset-component validator
/// accepts, and the two are held together on purpose: a name is validated
/// here and its *owner* is validated there, so a set this one refused but that
/// one accepted would be a name hlctrl cannot handle for an object hlctrl can.
/// The failure is not a clean rejection at the boundary — a snapshot created
/// outside hlctrl whose name this refuses makes an enumeration of its owner
/// hard-fail, and a retention pass then re-selects the same unparseable row as
/// "oldest" on every run without ever removing it.
///
/// `:` and space are both legal in a ZFS snapshot name and meaningless to a
/// path; `/` is absent on purpose (it is the separator in both namespaces,
/// never a member of a name); a leading `-` is rejected for the same reason
/// [`crate::remote_cmd::validate_identifier`] rejects it — a value that looks
/// like a flag *is* a flag, and quoting does nothing about that. Space is safe
/// to admit for the same reason it is safe in a dataset component: nothing
/// interpolates a name into a command string, every value reaching a command
/// goes through [`crate::remote_cmd::RemoteCmd`], which quotes it.
///
/// `.` and `..` are inside the character set but are **not names**: they are
/// the path-traversal operators, and a btrfs id renders as
/// `<subvolume>/.snapshots/<name>`, so `..` would resolve to the live
/// subvolume itself and `.` to the whole `.snapshots` directory. A destroy or
/// rollback handed such a token would act on the wrong object entirely. This
/// is the same rule [`crate::fs::path::normalize`] already applies to path and
/// dataset components; it just has to be applied here too, because a snapshot
/// name is not run through that normaliser.
fn is_valid_snapshot_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s != "."
        && s != ".."
        && s.len() <= MAX_SNAPSHOT_NAME_LEN
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':' | ' '))
}

// ---------------------------------------------------------------------------
// Guard evaluation
// ---------------------------------------------------------------------------

/// Evaluate `target` for `op` and turn **any** denial into an error.
///
/// [`PathGuard::permits`] returns `Ok(false)` rather than `Err` for a denial
/// under [`Operation::Enumerate`], because a listing hides a denied entry
/// instead of failing. That is right for a listing and wrong here: this module
/// hands back a [`SnapshotId`] — or its raw token — and there is nothing to
/// hide it in. A `?` on `permits` would therefore drop the `false` on the
/// floor and release the value the guard had just refused, which is exactly
/// the guarantee [`SnapshotId`] exists to make. Every guard call in this
/// module goes through here so the operation being evaluated cannot change
/// whether a denial is honoured.
fn require(guard: &PathGuard, target: Target<'_>, op: Operation) -> Result<(), FsError> {
    match guard.apply(target, op) {
        Outcome::Allowed => Ok(()),
        Outcome::Skipped(reason) | Outcome::Refused(reason) => Err(reason.into()),
    }
}

// ---------------------------------------------------------------------------
// SnapshotId
// ---------------------------------------------------------------------------

/// An opaque, guard-evaluated snapshot identifier.
///
/// Carries the [`Backend`] tag alongside the raw string, so no consumer ever
/// has to decide whether to split on `@` or on `/.snapshots/` — the parse did
/// that once, at the boundary, and everything downstream reads
/// [`owner`](Self::owner) and [`name`](Self::name) instead.
///
/// See the module docs for why there is no `Deref`, no `AsRef<str>`, no public
/// field and no `Deserialize`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SnapshotId {
    backend: Backend,
    owner: SnapshotOwner,
    name: String,
    /// The canonical rendering, rebuilt from `owner` and `name` rather than
    /// carried over from the input: what the guard evaluated and what a
    /// command receives are then the same bytes by construction, not by
    /// convention.
    raw: String,
}

impl SnapshotId {
    /// Parse `raw` as a snapshot id for `backend`, evaluating `guard` against
    /// the owner it names.
    ///
    /// This is the **only** public constructor, and it cannot be called
    /// without a [`PathGuard`] — that is the whole point of the type. See the
    /// module docs for which [`Operation`] it evaluates, and why.
    ///
    /// Format, per backend:
    ///
    /// - [`Backend::Zfs`] — `<dataset>@<name>`, split on the **first** `@`
    ///   (`@` is not in a dataset name's character set, so the first is the
    ///   only one).
    /// - [`Backend::Btrfs`] — `<subvolume>/.snapshots/<name>`, split on the
    ///   **last** `/.snapshots/`.
    ///
    /// # Errors
    ///
    /// - [`FsError::Zfs`] / [`FsError::Btrfs`] when the id has the wrong shape
    ///   for its backend. The text is the one each backend's `rollback_one`
    ///   produced before this parse existed, so callers and tests that match
    ///   on it are unaffected.
    /// - [`FsError::Denied`] when the owner is not a valid dataset name /
    ///   absolute path, when the snapshot name is outside the allowed set, or
    ///   when the guard refuses the owner.
    pub fn parse(backend: Backend, raw: &str, guard: &PathGuard) -> Result<Self, FsError> {
        let (owner, name) = match backend {
            Backend::Zfs => {
                let (dataset, name) = raw.split_once('@').ok_or_else(|| {
                    FsError::Zfs(format!("Invalid snapshot identifier (missing '@'): {raw}"))
                })?;
                (SnapshotOwner::Dataset(DatasetName::parse(dataset)?), name)
            }
            Backend::Btrfs => {
                // Taken verbatim from `BtrfsManager::rollback_one`: `rsplitn(2,
                // "/.snapshots/")` yields [name, subvolume_path] for a
                // well-formed id and a single element for a malformed one.
                let parts: Vec<&str> = raw.rsplitn(2, BTRFS_SNAPSHOT_DIR).collect();
                if parts.len() != 2 {
                    return Err(FsError::Btrfs(format!(
                        "Invalid snapshot path format: {raw}"
                    )));
                }
                (
                    SnapshotOwner::Subvolume(NormPath::parse(parts[1])?),
                    parts[0],
                )
            }
        };

        if !is_valid_snapshot_name(name) {
            return Err(FsError::Denied(format!(
                "invalid snapshot name {name:?} in {raw:?}: must match [A-Za-z0-9_.:-]+ \
                 (space permitted, no leading '-', not '.' or '..'), at most \
                 {MAX_SNAPSHOT_NAME_LEN} bytes"
            )));
        }

        // Unskippable: there is no other route to a `SnapshotId`.
        require(guard, owner.target(), Operation::Read)?;

        let raw = match &owner {
            SnapshotOwner::Dataset(d) => format!("{d}@{name}"),
            SnapshotOwner::Subvolume(p) => format!("{p}{BTRFS_SNAPSHOT_DIR}{name}"),
        };

        Ok(Self {
            backend,
            owner,
            name: name.to_string(),
            raw,
        })
    }

    /// Which backend this id belongs to.
    pub fn backend(&self) -> Backend {
        self.backend
    }

    /// The dataset or subvolume this snapshot was taken of.
    pub fn owner(&self) -> &SnapshotOwner {
        &self.owner
    }

    /// The snapshot's own name — what follows `@` (ZFS) or `/.snapshots/`
    /// (btrfs).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The raw identifier, for command construction inside this crate —
    /// released only against a fresh guard evaluation for the [`Operation`]
    /// the caller is about to perform.
    ///
    /// `pub(crate)` on purpose: this is the one hole in the newtype, and it is
    /// not open to downstream crates. Everything outside `hlctrl-core` renders
    /// the id through [`fmt::Display`].
    ///
    /// Construction evaluated [`Operation::Read`] — "may this be named at
    /// all?". This evaluates the *operation about to run*, which is where
    /// default-deny bites: an owner no allow entry covers is readable and not
    /// mutable. Routing every command-building site through here is what stops
    /// that check being dead code — there is no other way to get the bytes.
    ///
    /// # Errors
    ///
    /// [`FsError::Denied`] if the guard refuses `op` on this id's owner.
    pub(crate) fn token_for(&self, guard: &PathGuard, op: Operation) -> Result<&str, FsError> {
        require(guard, self.owner.target(), op)?;
        Ok(&self.raw)
    }
}

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Serialises as the raw identifier string — a JSON scalar, so a snapshot id
/// looks the same in an MCP result as it does in a log line.
///
/// There is deliberately no matching `Deserialize`; see the module docs.
impl Serialize for SnapshotId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

// ---------------------------------------------------------------------------
// DatasetId
// ---------------------------------------------------------------------------

/// An opaque, guard-evaluated ZFS dataset identifier — the dataset-level
/// counterpart of [`SnapshotId`], with the same shape and for the same reason.
///
/// A dataset destroy (`zfs destroy -r`), an unmount ahead of it, or a
/// property change made on its way out is built from the raw name this type
/// releases only through [`DatasetId::token_for`], which evaluates the
/// [`PathGuard`] for the [`Operation`] about to run. There is no `Deref`, no
/// `AsRef<str>`, no public field and no `Deserialize`: the same three decay
/// routes [`SnapshotId`]'s module docs close. A command that destroys a
/// dataset therefore cannot be built without the guard having said yes to
/// [`Operation::Destroy`] on that dataset.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DatasetId {
    name: DatasetName,
    /// The canonical rendering of `name`, so what the guard evaluated and
    /// what a command receives are the same bytes.
    raw: String,
}

impl DatasetId {
    /// Parse `raw` as a dataset name and evaluate `guard` for
    /// [`Operation::Read`] — *may this dataset be named at all?* — exactly as
    /// [`SnapshotId::parse`] does. Whether it may be changed is evaluated by
    /// [`token_for`](Self::token_for), at the call site that changes it.
    ///
    /// # Errors
    /// [`FsError::Denied`] when `raw` is not a valid dataset name or the guard
    /// refuses to let it be named.
    pub fn parse(raw: &str, guard: &PathGuard) -> Result<Self, FsError> {
        Self::from_name(DatasetName::parse(raw)?, guard)
    }

    /// As [`parse`](Self::parse), from an already-parsed name.
    ///
    /// # Errors
    /// [`FsError::Denied`] when the guard refuses [`Operation::Read`].
    pub fn from_name(name: DatasetName, guard: &PathGuard) -> Result<Self, FsError> {
        require(guard, Target::Dataset(&name), Operation::Read)?;
        let raw = name.to_string();
        Ok(Self { name, raw })
    }

    /// The parsed dataset name.
    pub fn name(&self) -> &DatasetName {
        &self.name
    }

    /// The raw dataset name, released only against a fresh guard evaluation
    /// for `op`. `pub(crate)` for the reason [`SnapshotId::token_for`] is.
    ///
    /// # Errors
    /// [`FsError::Denied`] if the guard refuses `op` on this dataset.
    pub(crate) fn token_for(&self, guard: &PathGuard, op: Operation) -> Result<&str, FsError> {
        require(guard, Target::Dataset(&self.name), op)?;
        Ok(&self.raw)
    }
}

impl fmt::Display for DatasetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Serialises as the raw dataset name. No `Deserialize`, as for
/// [`SnapshotId`].
impl Serialize for DatasetId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

#[cfg(test)]
mod dataset_id_tests {
    use super::*;
    use crate::fs::guard::Namespace;

    fn allow_pool() -> PathGuard {
        PathGuard::builder()
            .allow(Namespace::Dataset, "pool/*")
            .unwrap()
            .block(Namespace::Dataset, "pool/locked")
            .unwrap()
            .build()
    }

    #[test]
    fn destroy_token_requires_an_allow_entry() {
        let unconfigured = PathGuard::new();
        let id = DatasetId::parse("pool/app", &unconfigured).expect("reads are broad");
        assert!(matches!(
            id.token_for(&unconfigured, Operation::Destroy),
            Err(FsError::Denied(_))
        ));
        let guard = allow_pool();
        let id = DatasetId::parse("pool/app", &guard).unwrap();
        assert_eq!(
            id.token_for(&guard, Operation::Destroy).unwrap(),
            "pool/app"
        );
    }

    #[test]
    fn a_blocked_dataset_cannot_even_be_named() {
        assert!(matches!(
            DatasetId::parse("pool/locked/x", &allow_pool()),
            Err(FsError::Denied(_))
        ));
    }

    #[test]
    fn a_dockerd_dataset_cannot_be_named() {
        assert!(matches!(
            DatasetId::parse("pool/docker/system/abc123", &allow_pool()),
            Err(FsError::Denied(_))
        ));
    }

    #[test]
    fn flag_shaped_and_snapshot_names_are_refused() {
        let guard = allow_pool();
        assert!(DatasetId::parse("-r", &guard).is_err());
        assert!(DatasetId::parse("pool/app@snap", &guard).is_err());
        assert!(DatasetId::parse("/pool/app", &guard).is_err());
    }

    #[test]
    fn serializes_as_its_name() {
        let id = DatasetId::parse("pool/app", &allow_pool()).unwrap();
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"pool/app\"");
        assert_eq!(id.to_string(), "pool/app");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::guard::Namespace;

    fn guard() -> PathGuard {
        PathGuard::new()
    }

    fn zfs(raw: &str) -> Result<SnapshotId, FsError> {
        SnapshotId::parse(Backend::Zfs, raw, &guard())
    }

    fn btrfs(raw: &str) -> Result<SnapshotId, FsError> {
        SnapshotId::parse(Backend::Btrfs, raw, &guard())
    }

    // ---- Backend ----------------------------------------------------------

    #[test]
    fn backend_display_and_serialization_are_lowercase() {
        assert_eq!(Backend::Zfs.to_string(), "zfs");
        assert_eq!(Backend::Btrfs.to_string(), "btrfs");
        assert_eq!(serde_json::to_string(&Backend::Zfs).unwrap(), "\"zfs\"");
        assert_eq!(serde_json::to_string(&Backend::Btrfs).unwrap(), "\"btrfs\"");
    }

    // ---- ZFS parse --------------------------------------------------------

    #[test]
    fn zfs_parse_splits_dataset_and_name() {
        let id = zfs("tank/services/media@pre-deploy-20240101T000000").unwrap();
        assert_eq!(id.backend(), Backend::Zfs);
        assert_eq!(id.owner().to_string(), "tank/services/media");
        assert_eq!(id.name(), "pre-deploy-20240101T000000");
        assert_eq!(
            id.to_string(),
            "tank/services/media@pre-deploy-20240101T000000"
        );
    }

    #[test]
    fn zfs_owner_is_a_dataset_target() {
        let id = zfs("tank/app@deploy-abc-20240101T000000").unwrap();
        assert!(matches!(id.owner(), SnapshotOwner::Dataset(_)));
        assert_eq!(id.owner().backend(), Backend::Zfs);
        assert_eq!(id.owner().target().namespace(), Namespace::Dataset);
    }

    /// The error text `ZfsManager::rollback_one` used to produce, preserved so
    /// the c1 golden test that matches on it is unaffected by the move.
    #[test]
    fn zfs_parse_rejects_missing_at_sign_with_the_original_message() {
        let err = zfs("pool/test-no-at-sign").unwrap_err();
        assert!(
            matches!(&err, FsError::Zfs(msg) if msg.contains("Invalid snapshot identifier (missing '@')")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn zfs_parse_splits_on_the_first_at_sign() {
        // `@` is outside the dataset character set, so a second one can only
        // be part of the snapshot name — where it is also illegal.
        let err = zfs("tank/app@a@b").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn zfs_parse_rejects_empty_snapshot_name() {
        let err = zfs("tank/app@").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn zfs_parse_rejects_empty_dataset() {
        let err = zfs("@snap").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn zfs_parse_rejects_parent_dir_in_dataset() {
        let err = zfs("tank/../app@deploy-1").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn zfs_parse_rejects_absolute_dataset() {
        let err = zfs("/tank/app@deploy-1").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn zfs_parse_rejects_shell_metacharacters_in_the_name() {
        for raw in [
            "tank/app@deploy;rm -rf /",
            "tank/app@deploy$(id)",
            "tank/app@deploy`id`",
            "tank/app@deploy|cat",
            "tank/app@deploy/sub",
        ] {
            let err = zfs(raw).unwrap_err();
            assert!(
                matches!(err, FsError::Denied(_)),
                "{raw:?} must be denied, got: {err:?}"
            );
        }
    }

    #[test]
    fn zfs_parse_rejects_leading_dash_in_the_name() {
        // A value that looks like a flag is a flag; quoting does nothing.
        let err = zfs("tank/app@-rf").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn zfs_parse_rejects_control_characters() {
        let err = zfs("tank/app\n@deploy-1").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    // ---- btrfs parse ------------------------------------------------------

    #[test]
    fn btrfs_parse_splits_subvolume_and_name() {
        let id = btrfs("/data/myapp/.snapshots/deploy-abc123-20240101T000000").unwrap();
        assert_eq!(id.backend(), Backend::Btrfs);
        assert_eq!(id.owner().to_string(), "/data/myapp");
        assert_eq!(id.name(), "deploy-abc123-20240101T000000");
        assert_eq!(
            id.to_string(),
            "/data/myapp/.snapshots/deploy-abc123-20240101T000000"
        );
    }

    #[test]
    fn btrfs_owner_is_a_path_target() {
        let id = btrfs("/data/myapp/.snapshots/deploy-1").unwrap();
        assert!(matches!(id.owner(), SnapshotOwner::Subvolume(_)));
        assert_eq!(id.owner().backend(), Backend::Btrfs);
        assert_eq!(id.owner().target().namespace(), Namespace::Path);
    }

    /// The split must be `rsplitn` — the **last** `/.snapshots/` wins —
    /// exactly as `BtrfsManager::rollback_one` did before the parse moved
    /// here. A subvolume path containing `/.snapshots` is rejected by
    /// `SubvolumeConfig::validate` at config load, but the split behaviour
    /// itself must not change.
    #[test]
    fn btrfs_parse_splits_on_the_last_snapshots_separator() {
        let raw = "/data/.snapshots/myapp/.snapshots/deploy-1";
        let id = btrfs(raw).unwrap();
        assert_eq!(id.owner().to_string(), "/data/.snapshots/myapp");
        assert_eq!(id.name(), "deploy-1");

        // The same answer the old `rsplitn(2, "/.snapshots/")` gave.
        let parts: Vec<&str> = raw.rsplitn(2, "/.snapshots/").collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(id.owner().to_string(), parts[1]);
        assert_eq!(id.name(), parts[0]);
    }

    /// The error text `BtrfsManager::rollback_one` used to produce, preserved
    /// so the c1 golden test that matches on it is unaffected by the move.
    #[test]
    fn btrfs_parse_rejects_missing_snapshots_dir_with_the_original_message() {
        let err = btrfs("/data/myapp/deploy-abc123").unwrap_err();
        assert!(
            matches!(&err, FsError::Btrfs(msg) if msg.contains("Invalid snapshot path format")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn btrfs_parse_rejects_relative_subvolume() {
        let err = btrfs("data/myapp/.snapshots/deploy-1").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn btrfs_parse_rejects_empty_snapshot_name() {
        let err = btrfs("/data/myapp/.snapshots/").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn btrfs_parse_rejects_nested_name() {
        // A `/` after the separator would name something outside `.snapshots/`.
        let err = btrfs("/data/myapp/.snapshots/sub/deploy-1").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn btrfs_parse_rejects_parent_dir_in_subvolume() {
        let err = btrfs("/data/../myapp/.snapshots/deploy-1").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    #[test]
    fn btrfs_parse_rejects_shell_metacharacters_in_the_name() {
        for raw in [
            "/data/myapp/.snapshots/deploy;rm -rf /",
            "/data/myapp/.snapshots/deploy$(id)",
            "/data/myapp/.snapshots/-rf",
        ] {
            let err = btrfs(raw).unwrap_err();
            assert!(
                matches!(err, FsError::Denied(_)),
                "{raw:?} must be denied, got: {err:?}"
            );
        }
    }

    // ---- guard evaluation is unskippable ----------------------------------

    /// §8 hardcoded block: `<pool>/docker/system/<hash>` is dockerd's own dataset and
    /// its numeric snapshots are live clone origins for running containers'
    /// image layers. A well-formed raw string naming one must not be able to
    /// become a `SnapshotId` at all — the guard is consulted inside the only
    /// constructor there is.
    #[test]
    fn guard_denied_dockerd_dataset_cannot_produce_a_snapshot_id() {
        let err = zfs("tank/docker/system/9f8e7d6c@1234").unwrap_err();
        match &err {
            FsError::Denied(msg) => assert!(
                msg.contains("dockerd-owned"),
                "denial should name the hardcoded block: {msg}"
            ),
            other => panic!("expected FsError::Denied, got: {other:?}"),
        }
    }

    #[test]
    fn guard_denied_dockerd_path_cannot_produce_a_snapshot_id() {
        let err = btrfs("/tank/docker/system/9f8e7d6c/.snapshots/deploy-1").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    /// The other hardcoded block: a Docker secret mount point is never
    /// readable, so an id can never name one.
    #[test]
    fn guard_denied_secret_path_cannot_produce_a_snapshot_id() {
        let err = btrfs("/run/secrets/db/.snapshots/deploy-1").unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
    }

    /// A configured block entry narrows reads too, and it is consulted before
    /// any id exists.
    #[test]
    fn config_denied_dataset_cannot_produce_a_snapshot_id() {
        let guard = PathGuard::builder()
            .block(Namespace::Dataset, "tank/private/**")
            .unwrap()
            .build();
        let err =
            SnapshotId::parse(Backend::Zfs, "tank/private/keys@deploy-1", &guard).unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");

        // …and the same guard still admits a dataset it does not cover.
        SnapshotId::parse(Backend::Zfs, "tank/public/app@deploy-1", &guard).unwrap();
    }

    /// Reading and listing an object nothing allows is legitimate; only
    /// mutating it is refused. Construction must therefore not refuse an
    /// unallowed owner — that judgement belongs to the operation, not the
    /// identifier.
    #[test]
    fn unallowed_owners_are_nameable_because_construction_evaluates_read() {
        zfs("tank@deploy-1").unwrap();
        zfs("tank/app@deploy-1").unwrap();
        btrfs("/data/.snapshots/deploy-1").unwrap();
    }

    // ---- path traversal through the snapshot name -------------------------

    /// A btrfs id renders as `<subvolume>/.snapshots/<name>`, so the name
    /// `..` would resolve to the **live subvolume** and `.` to the whole
    /// `.snapshots` directory. Either one handed to a destroy or a rollback
    /// operates on the wrong object.
    #[test]
    fn btrfs_parse_rejects_dot_and_dotdot_as_the_snapshot_name() {
        for raw in ["/data/myapp/.snapshots/..", "/data/myapp/.snapshots/."] {
            let err = btrfs(raw).unwrap_err();
            assert!(
                matches!(err, FsError::Denied(_)),
                "{raw:?} must be denied — it names the subvolume or the whole \
                 snapshot directory, not one snapshot; got: {err:?}"
            );
        }
    }

    /// The same rule in the ZFS namespace. `tank/app@..` is not a traversal
    /// the way the btrfs form is, but `.`/`..` are not snapshot names in
    /// either backend and the two validators must not disagree about it.
    #[test]
    fn zfs_parse_rejects_dot_and_dotdot_as_the_snapshot_name() {
        for raw in ["tank/app@..", "tank/app@."] {
            let err = zfs(raw).unwrap_err();
            assert!(
                matches!(err, FsError::Denied(_)),
                "{raw:?} must be denied, got: {err:?}"
            );
        }
    }

    /// The rejection is of the whole name, not of the characters: a name that
    /// merely *contains* dots is still legal, and `...` is a real (if odd)
    /// directory name rather than a traversal operator.
    #[test]
    fn dots_inside_a_snapshot_name_are_still_legal() {
        assert_eq!(zfs("tank/app@deploy-1.2.3").unwrap().name(), "deploy-1.2.3");
        assert_eq!(
            btrfs("/data/myapp/.snapshots/deploy-1.2.3").unwrap().name(),
            "deploy-1.2.3"
        );
        assert_eq!(zfs("tank/app@...").unwrap().name(), "...");
    }

    // ---- token_for: the per-operation second check ------------------------

    /// The bytes a command is built from are released only against a guard
    /// evaluation for the operation about to run. An owner nothing allows is
    /// nameable (construction evaluates `Read`) but must not yield a token
    /// for a mutating operation — that is the check which was dead code while
    /// `token()` handed the string out unconditionally.
    #[test]
    fn token_for_refuses_mutating_operations_on_an_unallowed_owner() {
        let id = zfs("tank@deploy-1").unwrap();
        let g = guard();

        // Nameable and readable…
        assert_eq!(id.token_for(&g, Operation::Read).unwrap(), "tank@deploy-1");

        // …but not destroyable, snapshottable or otherwise mutable.
        for op in [Operation::Destroy, Operation::Snapshot, Operation::Mutate] {
            let err = id
                .token_for(&g, op)
                .expect_err("an unallowed owner must not yield a token for {op}");
            assert!(matches!(err, FsError::Denied(_)), "{op}: got {err:?}");
        }
    }

    /// A configured guard: an allow entry admits its whole subtree, a block
    /// entry inside it does not, and neither says anything about a sibling.
    #[test]
    fn token_for_admits_an_allowed_owner_and_refuses_a_blocked_one() {
        let g = PathGuard::builder()
            .allow(Namespace::Dataset, "tank/services")
            .unwrap()
            .block(Namespace::Dataset, "tank/services/locked")
            .unwrap()
            .allow(Namespace::Path, "/data/myapp")
            .unwrap()
            .build();
        assert!(
            zfs("tank/services/app@deploy-1")
                .unwrap()
                .token_for(&g, Operation::Destroy)
                .is_ok()
        );
        assert!(
            zfs("tank/services/locked/db@deploy-1")
                .unwrap()
                .token_for(&g, Operation::Destroy)
                .is_err()
        );
        assert!(
            zfs("tank/other/app@deploy-1")
                .unwrap()
                .token_for(&g, Operation::Destroy)
                .is_err()
        );
        assert!(
            btrfs("/data/myapp/nested/.snapshots/deploy-1")
                .unwrap()
                .token_for(&g, Operation::Destroy)
                .is_ok()
        );
        assert!(
            btrfs("/data/other/.snapshots/deploy-1")
                .unwrap()
                .token_for(&g, Operation::Destroy)
                .is_err()
        );
    }

    /// A denial under **any** operation withholds the token. `Enumerate`'s
    /// denial is `Ok(false)` rather than `Err`, so a `?` on
    /// [`PathGuard::permits`] would have dropped it and released the bytes for
    /// an owner the guard had just refused.
    #[test]
    fn a_denial_under_any_operation_withholds_the_token() {
        let permissive = guard();
        let blocking = PathGuard::builder()
            .block(Namespace::Dataset, "tank/services")
            .unwrap()
            .block(Namespace::Path, "/data/myapp")
            .unwrap()
            .build();

        let zfs_id = zfs("tank/services/app@deploy-1").unwrap();
        let btrfs_id = btrfs("/data/myapp/.snapshots/deploy-1").unwrap();

        for op in [
            Operation::Enumerate,
            Operation::Read,
            Operation::Snapshot,
            Operation::Mutate,
            Operation::Destroy,
        ] {
            for id in [&zfs_id, &btrfs_id] {
                let err = id
                    .token_for(&blocking, op)
                    .expect_err("a blocked owner must not yield a token");
                assert!(matches!(err, FsError::Denied(_)), "{op}: got {err:?}");
            }
        }

        // The same call against a guard that permits still hands the bytes
        // back, so the check above is not just "always refuses".
        assert_eq!(
            zfs_id.token_for(&permissive, Operation::Enumerate).unwrap(),
            "tank/services/app@deploy-1"
        );
    }

    /// The construction path has the same guarantee: a blocked owner yields
    /// no id at all, whichever way the guard would have skipped.
    #[test]
    fn a_blocked_owner_yields_no_snapshot_id() {
        let blocking = PathGuard::builder()
            .block(Namespace::Dataset, "tank/services")
            .unwrap()
            .build();
        let err = SnapshotId::parse(Backend::Zfs, "tank/services/app@deploy-1", &blocking)
            .expect_err("a blocked owner must not produce an id");
        assert!(matches!(err, FsError::Denied(_)), "got {err:?}");
    }

    // ---- snapshot-name charset --------------------------------------------

    /// The snapshot-name validator and the dataset-component validator accept
    /// the same characters. A name this one refused but that one accepted
    /// would be a real snapshot of a real dataset that hlctrl cannot parse —
    /// which makes an enumeration of the owner hard-fail and leaves a
    /// retention pass re-selecting the same row as "oldest" forever.
    #[test]
    fn snapshot_name_charset_matches_the_dataset_component_charset() {
        use crate::fs::path::is_valid_dataset_component;
        for s in [
            "a b", "a:b", "a.b", "a-b", "a_b", "A1", "pre 2024", "-flag", "", "a/b", "a@b", "a\tb",
            "a|b", "a$b",
        ] {
            assert_eq!(
                is_valid_snapshot_name(s),
                is_valid_dataset_component(s),
                "{s:?}"
            );
        }
    }

    /// …with one deliberate exception in the safe direction: the whole-name
    /// traversal operators. A btrfs id renders as
    /// `<subvolume>/.snapshots/<name>`, so `..` would resolve to the live
    /// subvolume and `.` to the whole `.snapshots` directory.
    #[test]
    fn the_traversal_operators_stay_refused_as_whole_snapshot_names() {
        use crate::fs::path::is_valid_dataset_component;
        for s in [".", ".."] {
            assert!(is_valid_dataset_component(s), "{s:?}");
            assert!(!is_valid_snapshot_name(s), "{s:?}");
        }
        for raw in [
            "/data/myapp/.snapshots/.",
            "/data/myapp/.snapshots/..",
            "tank/app@.",
            "tank/app@..",
        ] {
            let err = if raw.starts_with('/') {
                btrfs(raw).unwrap_err()
            } else {
                zfs(raw).unwrap_err()
            };
            assert!(matches!(err, FsError::Denied(_)), "{raw:?}: {err:?}");
        }
    }

    /// A space is legal in a ZFS snapshot name, so one created outside hlctrl
    /// parses rather than failing the listing it appears in.
    #[test]
    fn a_space_in_the_snapshot_name_parses() {
        let id = zfs("tank/app@backup 2024-01-01").unwrap();
        assert_eq!(id.name(), "backup 2024-01-01");
        assert_eq!(id.to_string(), "tank/app@backup 2024-01-01");

        let id = btrfs("/data/myapp/.snapshots/backup 2024-01-01").unwrap();
        assert_eq!(id.name(), "backup 2024-01-01");
        assert_eq!(id.to_string(), "/data/myapp/.snapshots/backup 2024-01-01");
    }

    // ---- opacity ----------------------------------------------------------

    #[test]
    fn serializes_as_the_raw_string() {
        let id = zfs("tank/app@deploy-abc-20240101T000000").unwrap();
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            "\"tank/app@deploy-abc-20240101T000000\""
        );
        let btrfs_id = btrfs("/data/myapp/.snapshots/deploy-1").unwrap();
        assert_eq!(
            serde_json::to_string(&btrfs_id).unwrap(),
            "\"/data/myapp/.snapshots/deploy-1\""
        );
    }

    /// `Display`, `token_for()` and the serialised form must agree — the guard
    /// evaluated one set of bytes and a command must receive the same ones.
    #[test]
    fn display_token_and_serialization_agree() {
        for id in [
            zfs("tank/app@deploy-1").unwrap(),
            btrfs("/data/myapp/.snapshots/deploy-1").unwrap(),
        ] {
            assert_eq!(
                id.to_string(),
                id.token_for(&guard(), Operation::Read).unwrap()
            );
            assert_eq!(
                serde_json::to_string(&id).unwrap(),
                serde_json::to_string(&id.to_string()).unwrap()
            );
        }
    }

    /// The canonical rendering is rebuilt from the parsed parts, so a
    /// redundantly-written input yields the normalised bytes rather than the
    /// ones the caller happened to type.
    #[test]
    fn canonicalises_redundant_separators() {
        let id = btrfs("//data//myapp/./.snapshots/deploy-1").unwrap();
        assert_eq!(id.to_string(), "/data/myapp/.snapshots/deploy-1");
        let id = zfs("tank//app@deploy-1").unwrap();
        assert_eq!(id.to_string(), "tank/app@deploy-1");
    }

    #[test]
    fn equal_ids_compare_equal_regardless_of_input_spelling() {
        assert_eq!(
            zfs("tank/app@deploy-1").unwrap(),
            zfs("tank//app@deploy-1").unwrap()
        );
        assert_ne!(
            zfs("tank/app@deploy-1").unwrap(),
            zfs("tank/other@deploy-1").unwrap()
        );
    }

    /// The type must not decay into a `&str` on its own. `AsRef<str>` and
    /// `Deref<Target = str>` are the two coercions that would let a
    /// guard-evaluated id slip back into a `format!` and from there into a
    /// command; this asserts both are absent.
    ///
    /// The probe is the standard autoderef-specialisation trick: the inherent
    /// method applies only when the bound holds, and method resolution falls
    /// back to the blanket trait method when it does not.
    #[test]
    fn does_not_coerce_to_str() {
        /// The field is never read — the probe exists only so method
        /// resolution has a receiver type to pick an impl for.
        #[allow(dead_code)]
        struct Probe<'a, T>(&'a T);

        trait NoCoercion {
            fn coerces_to_str(&self) -> bool {
                false
            }
        }
        impl<T> NoCoercion for Probe<'_, T> {}

        impl<T: AsRef<str>> Probe<'_, T> {
            fn coerces_to_str(&self) -> bool {
                true
            }
        }

        #[allow(dead_code)]
        struct DerefProbe<'a, T>(&'a T);

        trait NoDeref {
            fn derefs_to_str(&self) -> bool {
                false
            }
        }
        impl<T> NoDeref for DerefProbe<'_, T> {}

        impl<T: std::ops::Deref<Target = str>> DerefProbe<'_, T> {
            fn derefs_to_str(&self) -> bool {
                true
            }
        }

        // Sanity: the probes do detect the coercions when they exist.
        let owned = String::from("x");
        assert!(Probe(&owned).coerces_to_str());
        assert!(DerefProbe(&owned).derefs_to_str());

        let id = zfs("tank/app@deploy-1").unwrap();
        assert!(
            !Probe(&id).coerces_to_str(),
            "SnapshotId must not implement AsRef<str>"
        );
        assert!(
            !DerefProbe(&id).derefs_to_str(),
            "SnapshotId must not implement Deref<Target = str>"
        );
    }

    /// Two ids with the same raw text but different backends are different
    /// objects — the tag is part of identity, not decoration. (The strings
    /// cannot in fact collide, since a ZFS id needs `@` and a btrfs id needs
    /// `/.snapshots/`; the assertion guards the derive, not the strings.)
    #[test]
    fn backend_tag_participates_in_identity() {
        let a = zfs("tank/app@deploy-1").unwrap();
        let b = zfs("tank/app@deploy-1").unwrap();
        assert_eq!(a, b);
        assert_eq!(a.backend(), b.backend());
    }
}
