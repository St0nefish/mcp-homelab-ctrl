//! ZFS-specific enumeration and property reads.
//!
//! This module implements [`crate::fs::traits::ZfsExtras`] for
//! [`ZfsManager`] — the surface `FsBase::as_zfs()` narrows to.
//!
//! These six methods were inherent `async fn`s here until `ZfsExtras` grew a
//! method surface. Wiring them onto the trait required removing the blanket
//! `impl<T: StorageManager> FsBase for T` from `traits.rs`: while that
//! blanket existed, `ZfsManager`'s `FsBase` impl was fixed by it (always
//! `as_zfs() -> None`) and a second, more specific `impl FsBase for
//! ZfsManager` was a coherence violation (E0119). `ZfsManager` now carries
//! its own `FsBase` impl in `crate::fs::zfs`. Bodies and emitted commands
//! are unchanged.
//!
//! All six methods are **reads**: no method here ever emits `sudo` (see
//! `CLAUDE.md` — reads need no elevated privilege on this project's nodes)
//! and none ever emits `-r` on anything.
//!
//! ## `-p` everywhere
//!
//! Every listing command below carries `-p`: `zfs`/`zpool` then emit exact
//! machine-parseable integers (byte counts, percentages, epoch timestamps)
//! instead of humanised strings like `1.23T`. Every numeric field is parsed
//! with [`str::parse::<u64>`], which simply fails on a humanised value
//! rather than silently truncating it — so a missing `-p` upstream turns into
//! a loud [`FsError::Parse`], never a wrong number.
//!
//! ## The path guard
//!
//! Every enumeration ([`ZfsExtras::list_pools`], [`ZfsExtras::list_datasets`],
//! [`ZfsExtras::list_snapshots`], and the dataset listing inside
//! [`ZfsExtras::resolve_volume_for_path`]) runs each candidate through
//! [`PathGuard::enumeration`], which hides a denied entry and counts it
//! rather than erroring the whole call ([`Operation::Enumerate`] semantics —
//! see `fs::guard`). The two single-target reads,
//! [`ZfsExtras::get_properties`] and [`ZfsExtras::list_holds`], instead
//! evaluate [`Operation::Read`] once up front and propagate a denial as
//! `Err`: the caller named a specific object, so silently returning nothing
//! would be a lie.
//!
//! A guard denial is the *only* reason a row may leave a listing quietly. A
//! row this code cannot **parse** is a different thing entirely and is a hard
//! [`FsError::Parse`]: it means the tool said something this parser does not
//! model, and continuing past it answers the caller from a listing that is
//! silently missing an entry. That mattered most in
//! [`ZfsExtras::resolve_volume_for_path`], where a dropped row does not
//! produce "no match" — it produces the *next-shortest matching ancestor*,
//! i.e. a plausible-looking wrong dataset, which a later destroy would then
//! act on.
//!
//! [`PathGuard::enumeration`]: crate::fs::guard::PathGuard::enumeration
//! [`Operation::Enumerate`]: crate::fs::guard::Operation::Enumerate
//! [`Operation::Read`]: crate::fs::guard::Operation::Read

use std::collections::HashMap;

use async_trait::async_trait;

use crate::error::SshError;
use crate::fs::error::FsError;
use crate::fs::guard::{Operation, Target};
use crate::fs::path::{DatasetName, NormPath};
use crate::fs::traits::ZfsExtras;
use crate::fs::zfs::ZfsManager;
use crate::remote_cmd::RemoteCmd;

// ---------------------------------------------------------------------------
// validate_zfs_name
// ---------------------------------------------------------------------------

/// Character-set validator for a ZFS pool/dataset/snapshot/property-list
/// argument.
///
/// `crate::remote_cmd::validate_identifier` cannot be reused here: it
/// rejects `/`, which every ZFS dataset name below a pool root requires.
/// This ports the charset from `is_valid_zfs_name` in `hlctl-deploy`'s
/// `config.rs` (`[A-Za-z0-9_./-]+`) and extends it with `@` (the snapshot
/// separator, so `pool/ds@name` validates as one value) and `:` (the ZFS
/// user-property namespace separator, e.g. `org.freebsd:swap`) — the
/// original only ever saw bare dataset names, while this validator also
/// covers snapshot ids and generic `zfs get`/`zfs holds` targets.
///
/// This is defense in depth on top of [`RemoteCmd`]: `.arg()`/`.operand()`
/// already shell-quote (closing metacharacter injection) and `.operand()`
/// already rejects a leading `-` (closing flag injection). This additionally
/// enforces the narrower ZFS name charset itself, and rejects a leading `-`
/// up front so a caller gets a clear [`FsError::Denied`] before any command
/// is built at all, matching the CE-4 guard in
/// `crate::remote_cmd::validate_identifier`.
///
/// # Space
///
/// `' '` is admitted, matching
/// [`is_valid_dataset_component`](crate::fs::path::is_valid_dataset_component).
/// The two validators disagreed: `path.rs` was widened to admit it and this
/// one still refused it, so `tank/my data` parsed as a [`DatasetName`] and
/// enumerated through `list_pools`/`list_datasets` and was then refused by
/// `list_snapshots`, `get_properties` and `list_holds` — and, because
/// `fs::report` calls `list_datasets(&pool.name)`, a space-bearing *pool*
/// name turned the whole node into a `NodeVolumesResult::Error`.
///
/// The widening is the correct half to keep: OpenZFS's own `valid_char()`
/// (`zfs_namecheck.c`, used by both `pool_namecheck` and
/// `dataset_namecheck`) is alphanumerics plus `_ - . :` **and space**, so a
/// space-bearing name is a real dataset that exists on real nodes. Refusing
/// it here does not prevent it from existing; it only makes this tool unable
/// to report on the node that has one. The narrowing direction would
/// reintroduce exactly the failure class the `path.rs` widening was written
/// to close — a legal dataset dropping out of an inventory.
///
/// The safety cost is bounded: a space is a word-splitting character, not a
/// metacharacter with its own semantics, and every value validated here
/// reaches the node through [`RemoteCmd::arg`]/[`RemoteCmd::operand`], which
/// single-quote it. The flag-injection guard (leading `-`) is unaffected, and
/// `$`, backtick, `;`, `|`, `&`, newline, `*`, `?` and the rest stay refused.
pub fn validate_zfs_name(kind: &str, value: &str) -> Result<(), FsError> {
    if value.is_empty() {
        return Err(FsError::Denied(format!(
            "invalid {kind}: must not be empty"
        )));
    }
    if value.starts_with('-') {
        return Err(FsError::Denied(format!(
            "invalid {kind} {value:?}: must not start with '-' (flag injection guard)"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-' | '@' | ':' | ' '))
    {
        return Err(FsError::Denied(format!(
            "invalid {kind} {value:?}: only [A-Za-z0-9_./@:-] and space are allowed"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// A dataset's `mountpoint` property.
///
/// `zfs list`/`zfs get` render an unmounted-by-design dataset's mountpoint as
/// the literal string `none` or `legacy`, and a volume's as `-`; none of the
/// three is a path — so this is a closed enum rather than an `Option<String>`
/// that could be mistaken for "not read" versus "not applicable".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mountpoint {
    /// An absolute path, e.g. `/tank/services/media`.
    Path(String),
    /// `mountpoint=none`: the dataset is deliberately never mounted.
    None,
    /// `mountpoint=legacy`: mounted by the traditional `/etc/fstab` path
    /// rather than by ZFS automount.
    Legacy,
    /// `mountpoint=-`: the property does not apply. A zvol reports this.
    ///
    /// Distinct from [`Mountpoint::None`], which is a filesystem that *has*
    /// the property and has it set to "never mount me".
    NotApplicable,
}

/// Parse the `mountpoint` column.
///
/// `-` is the ZFS rendering of "this property does not apply to this object",
/// which is what a zvol reports. Treating it as a path made a zvol look like a
/// filesystem mounted at the literal relative path `-`, and
/// [`resolve_volume_for_path_pure`] would then match any queried path whose
/// first component happened to be `-`. It is not a mountpoint, so it is not a
/// [`Mountpoint::Path`].
fn parse_mountpoint(value: &str) -> Mountpoint {
    match value {
        "none" => Mountpoint::None,
        "legacy" => Mountpoint::Legacy,
        "-" => Mountpoint::NotApplicable,
        other => Mountpoint::Path(other.to_string()),
    }
}

/// One `zpool list -Hp` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolInfo {
    pub name: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    /// Percentage, 0-100. `Option` because a handful of pool states report
    /// `-` here.
    pub capacity: Option<u64>,
    pub health: String,
    /// Percentage, 0-100. `-` (`None`) on pool states where fragmentation is
    /// not tracked.
    pub fragmentation: Option<u64>,
}

/// One `zfs list -Hp -t filesystem` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatasetInfo {
    pub name: String,
    pub used: u64,
    /// `-` (`None`) when not applicable — never parsed as `0`.
    pub avail: Option<u64>,
    pub refer: u64,
    /// `-` (`None`) when not applicable — never parsed as `0`.
    pub usedsnap: Option<u64>,
    pub mountpoint: Mountpoint,
    pub mounted: bool,
}

/// One `zfs list -Hp -t snapshot` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotInfo {
    /// `dataset@name`.
    pub name: String,
    pub used: u64,
    pub refer: u64,
    /// Epoch seconds — `-p` renders `creation` as a raw integer instead of a
    /// formatted date.
    pub creation: u64,
}

/// One `zfs holds -H <snapshot>` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldInfo {
    pub tag: String,
    /// Rendered exactly as `zfs holds` printed it; not parsed into a
    /// timestamp type since the column carries no `-p` numeric form.
    pub timestamp: String,
}

// ---------------------------------------------------------------------------
// Enumeration result wrappers
// ---------------------------------------------------------------------------
//
// `Operation::Enumerate` semantics are "hide the denied entry and **count**
// it" (`docs/operation-safety-architecture.md` §7). Returning a bare `Vec`
// carried the hiding but threw the count away at the end of each method, so a
// guard-blocked pool/dataset/snapshot simply vanished and the listing looked
// complete. These three wrappers are the ZFS counterparts of
// [`crate::fs::btrfs_extras::SubvolumeList`] — deliberately the same
// `{ entries, hidden }` shape, not a second idiom — so every backend reports
// a hidden count the same way and `report.rs` can surface them uniformly.
//
// `hidden` is a count and nothing else: naming what was hidden would leak
// exactly the thing the rule hides.

/// The result of a `zpool list` enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PoolList {
    pub entries: Vec<PoolInfo>,
    /// How many pools the path guard hid from this listing. Never the
    /// identities — see the module docs.
    pub hidden: usize,
}

/// The result of a `zfs list -t filesystem` enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DatasetList {
    pub entries: Vec<DatasetInfo>,
    /// How many datasets the path guard hid from this listing.
    pub hidden: usize,
}

/// The result of a `zfs list -t snapshot` enumeration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotList {
    pub entries: Vec<SnapshotInfo>,
    /// How many snapshots the path guard hid from this listing — a snapshot
    /// is hidden when its *owning dataset* is denied.
    pub hidden: usize,
}

/// The result of resolving a path to its owning dataset.
///
/// Carries the same `hidden` count as the list wrappers above, for the same
/// reason: the resolution runs a full `zfs list` enumeration underneath, and
/// a caller that gets `volume: None` deserves to know whether the listing it
/// was answered from was complete. Unlike the list wrappers, a denied row is
/// still *matched against* (see
/// [`ZfsExtras::resolve_volume_for_path`](crate::fs::traits::ZfsExtras::resolve_volume_for_path)) —
/// `hidden` counts guard denials, it does not describe rows dropped from the
/// match.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VolumeResolution {
    /// The owning dataset's name, or `None` when no mountpoint is a
    /// component-wise prefix of the queried path.
    pub volume: Option<String>,
    /// How many candidate datasets the path guard denied while resolving.
    pub hidden: usize,
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

/// Parse a `-p`-rendered integer column. Fails loudly on anything that isn't
/// a bare integer — in particular, a humanised size like `1.23T` is a parse
/// error here, never a silently-wrong number.
fn parse_u64(field: &str, value: &str) -> Result<u64, FsError> {
    value
        .parse::<u64>()
        .map_err(|e| FsError::Parse(format!("invalid {field} {value:?}: {e}")))
}

/// Strip a line-ending `\r` from a `-H` output row — and *only* that.
///
/// Every tab-delimited loop in this module used to open with `line.trim()`,
/// which also eats whitespace belonging to the row's **last field**. A space
/// is legal in a ZFS name (OpenZFS `valid_char()` permits it, and both
/// validators here now accept it), so the dataset `tank/data ` mounted at
/// `/tank/data ` arrives as `"tank/data \t/tank/data "` and trimmed to
/// `"tank/data \t/tank/data"` — a candidate claiming the mountpoint
/// `/tank/data`, which belongs to `tank`. [`resolve_volume_for_path`] then
/// answered `tank/data ` for `/tank/data/x`, a dataset holding none of that
/// path's data, and a caller snapshotting it held a rollback point covering
/// nothing it cared about. Before names could contain spaces the same row
/// failed `DatasetName::parse` and raised [`FsError::Parse`]; widening the
/// character set turned that loud failure into a silent wrong answer.
///
/// Trailing whitespace inside a numeric column is likewise no longer papered
/// over: it reaches [`parse_u64`] and fails loudly, which is the intent.
///
/// [`resolve_volume_for_path`]: ZfsExtras::resolve_volume_for_path
fn trim_row(line: &str) -> &str {
    line.trim_end_matches('\r')
}

/// As [`parse_u64`], but `-` means "not applicable" and must not become `0`.
fn parse_optional_u64(field: &str, value: &str) -> Result<Option<u64>, FsError> {
    if value == "-" {
        return Ok(None);
    }
    parse_u64(field, value).map(Some)
}

// ---------------------------------------------------------------------------
// resolve_volume_for_path — pure matcher
// ---------------------------------------------------------------------------

/// Split a path-like string into its non-empty components.
fn split_components(s: &str) -> Vec<&str> {
    s.split('/').filter(|c| !c.is_empty()).collect()
}

/// Pure, SSH-free longest-prefix match of `path` against `mountpoints`.
///
/// Matching is component-wise, never string-prefix: `/tank` must not match
/// `/tankX`. Among all mountpoints that are a component-wise prefix of
/// `path` (the root mountpoint `/` — zero components — matches everything),
/// the one with the most components wins, mirroring how the kernel resolves
/// which mount owns a path. A tie keeps whichever candidate was encountered
/// first in `mountpoints`.
///
/// Takes the already-fetched `(dataset name, mountpoint)` list so it needs
/// no guard, no `SshRunner`, and no `ZfsManager` to test.
pub fn resolve_volume_for_path_pure(
    mountpoints: &[(String, Mountpoint)],
    path: &str,
) -> Option<String> {
    let path_parts = split_components(path);
    let mut best: Option<(usize, &str)> = None;

    for (name, mountpoint) in mountpoints {
        let Mountpoint::Path(mountpoint) = mountpoint else {
            continue;
        };
        let mp_parts = split_components(mountpoint);
        if mp_parts.len() > path_parts.len() {
            continue;
        }
        let is_prefix = mp_parts.iter().zip(path_parts.iter()).all(|(a, b)| a == b);
        if !is_prefix {
            continue;
        }
        let len = mp_parts.len();
        match best {
            Some((best_len, _)) if best_len >= len => {}
            _ => best = Some((len, name.as_str())),
        }
    }

    best.map(|(_, name)| name.to_string())
}

// ---------------------------------------------------------------------------
// ZfsExtras for ZfsManager: enumeration and property reads
// ---------------------------------------------------------------------------

/// The ZFS enumeration surface, and what [`FsBase::as_zfs`] narrows to.
///
/// These were inherent methods on [`ZfsManager`] until [`ZfsExtras`] grew a
/// method surface; the bodies and the commands they emit are unchanged.
///
/// [`FsBase::as_zfs`]: crate::fs::traits::FsBase::as_zfs
#[async_trait]
impl ZfsExtras for ZfsManager {
    /// `zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation`.
    ///
    /// No target, so a non-zero exit is always a genuine command failure —
    /// there is no "absent pool" case to special-case. Empty stdout (no
    /// pools) is `Ok(vec![])`, not an error.
    ///
    /// `SshError::Connection`/`Timeout` propagate as `FsError::Ssh`, keeping
    /// their `unreachable` classification; every other failure becomes
    /// `FsError::Zfs`.
    async fn list_pools(&self) -> Result<PoolList, FsError> {
        let cmd = RemoteCmd::new("zpool")?
            .push_literal("list -Hp -o name,size,alloc,free,capacity,health,fragmentation");

        let out = match self
            .runner()
            .run_remote(self.host(), self.user(), &cmd)
            .await
        {
            Ok(out) => out,
            // A node that was never reached keeps its classification, exactly
            // as every other enumeration in this file does: these become
            // `HlError::Unreachable`. This was the one enumeration path the
            // original fix missed — stringifying into `FsError::Zfs` here made
            // a powered-off node report as a ZFS command failure, so an agent
            // branching on `unreachable` to skip a down node never matched.
            // See `list_pools_connection_error_propagates`.
            Err(e @ (SshError::Connection { .. } | SshError::Timeout { .. })) => {
                return Err(FsError::Ssh(e));
            }
            // Everything else — `Signaled`, `Spawn`, `RemoteExit`, `Quote` —
            // keeps its `SshError` too, now that the context can be attached
            // without substituting for the cause.
            Err(e) => return Err(FsError::zfs_op("Failed to list zpools", e)),
        };
        if out.exit_code != 0 {
            return Err(FsError::Zfs(format!(
                "Failed to list zpools: exit {}\nstderr: {}",
                out.exit_code, out.stderr
            )));
        }

        let mut pools = Vec::new();
        let mut filter = self.guard().enumeration();
        for line in out.stdout.lines() {
            // Only the line ending — never the last field's own spaces. See `trim_row`.
            let line = trim_row(line);
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() != 7 {
                return Err(FsError::Parse(format!(
                    "unexpected `zpool list` line {line:?}: expected 7 tab-separated fields, \
                     got {}",
                    fields.len()
                )));
            }
            let name = fields[0];
            let dataset = DatasetName::parse(name).map_err(|e| {
                FsError::Parse(format!("unparseable pool name in `zpool list` row: {e}"))
            })?;
            if !filter.admit(Target::Dataset(&dataset)) {
                continue;
            }

            pools.push(PoolInfo {
                name: name.to_string(),
                size: parse_u64("size", fields[1])?,
                alloc: parse_u64("alloc", fields[2])?,
                free: parse_u64("free", fields[3])?,
                capacity: parse_optional_u64("capacity", fields[4])?,
                health: fields[5].to_string(),
                fragmentation: parse_optional_u64("fragmentation", fields[6])?,
            });
        }
        Ok(PoolList {
            entries: pools,
            hidden: filter.hidden(),
        })
    }

    /// `zfs list -Hp -t filesystem -d <depth> -o
    /// name,used,avail,refer,usedsnap,mountpoint,mounted <root>`.
    ///
    /// Exit code 1 means `root` does not exist — `Ok(vec![])`, matching the
    /// `zfs list`-absence semantics regression-tested for `dataset_exists`
    /// elsewhere in this file. `SshError::Connection`/`Timeout` propagate as
    /// `FsError::Ssh`, keeping their `unreachable` classification; every other
    /// failure becomes `FsError::Zfs`.
    async fn list_datasets(&self, root: &str, depth: u32) -> Result<DatasetList, FsError> {
        validate_zfs_name("dataset", root)?;

        let cmd = RemoteCmd::new("zfs")?
            .push_literal("list -Hp -t filesystem -d")
            .arg(&depth.to_string())?
            .push_literal("-o name,used,avail,refer,usedsnap,mountpoint,mounted")
            .operand(root)?;

        let stdout = match self
            .runner()
            .run_remote(self.host(), self.user(), &cmd)
            .await
        {
            Ok(out) if out.exit_code == 0 => out.stdout,
            Ok(out) => {
                return Err(FsError::Zfs(format!(
                    "Failed to list datasets under {root}: exit {}\nstderr: {}",
                    out.exit_code, out.stderr
                )));
            }
            Err(SshError::RemoteExit { code: 1, .. }) => return Ok(DatasetList::default()),
            // A node that was never reached keeps its classification: these
            // become `HlError::Unreachable`, the `unreachable` code TOOLS.md
            // documents for exactly this case. Stringifying them into
            // `FsError::Zfs` — which is what this arm used to do — made that
            // code unreachable itself, so an agent branching on it to skip a
            // down node never matched. See `error.rs`'s
            // `fs_error_ssh_connection_preserves_unreachable_classification`.
            Err(e @ (SshError::Connection { .. } | SshError::Timeout { .. })) => {
                return Err(FsError::Ssh(e));
            }
            Err(e) => {
                return Err(FsError::zfs_op(
                    format!("Failed to list datasets under {root}"),
                    e,
                ));
            }
        };

        let mut datasets = Vec::new();
        let mut filter = self.guard().enumeration();
        for line in stdout.lines() {
            // Only the line ending — never the last field's own spaces. See `trim_row`.
            let line = trim_row(line);
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() != 7 {
                return Err(FsError::Parse(format!(
                    "unexpected `zfs list` line {line:?}: expected 7 tab-separated fields, got {}",
                    fields.len()
                )));
            }
            let name = fields[0];
            let dataset = DatasetName::parse(name).map_err(|e| {
                FsError::Parse(format!("unparseable dataset name in `zfs list` row: {e}"))
            })?;
            if !filter.admit(Target::Dataset(&dataset)) {
                continue;
            }

            datasets.push(DatasetInfo {
                name: name.to_string(),
                used: parse_u64("used", fields[1])?,
                avail: parse_optional_u64("avail", fields[2])?,
                refer: parse_u64("refer", fields[3])?,
                usedsnap: parse_optional_u64("usedsnap", fields[4])?,
                mountpoint: parse_mountpoint(fields[5]),
                mounted: fields[6] == "yes",
            });
        }
        Ok(DatasetList {
            entries: datasets,
            hidden: filter.hidden(),
        })
    }

    /// `zfs list -Hp -t snapshot -o name,used,refer,creation -s creation
    /// <dataset>`.
    ///
    /// Exit code 1 means `dataset` does not exist (or has no snapshots) —
    /// `Ok(vec![])`. `SshError::Connection`/`Timeout` propagate as
    /// `FsError::Ssh`, keeping their `unreachable` classification.
    async fn list_snapshots(&self, dataset: &str) -> Result<SnapshotList, FsError> {
        validate_zfs_name("dataset", dataset)?;

        let cmd = RemoteCmd::new("zfs")?
            .push_literal("list -Hp -t snapshot -o name,used,refer,creation -s creation")
            .operand(dataset)?;

        let stdout = match self
            .runner()
            .run_remote(self.host(), self.user(), &cmd)
            .await
        {
            Ok(out) if out.exit_code == 0 => out.stdout,
            Ok(out) => {
                return Err(FsError::Zfs(format!(
                    "Failed to list snapshots for {dataset}: exit {}\nstderr: {}",
                    out.exit_code, out.stderr
                )));
            }
            Err(SshError::RemoteExit { code: 1, .. }) => return Ok(SnapshotList::default()),
            // A node that was never reached keeps its classification: these
            // become `HlError::Unreachable`, the `unreachable` code TOOLS.md
            // documents for exactly this case. Stringifying them into
            // `FsError::Zfs` — which is what this arm used to do — made that
            // code unreachable itself, so an agent branching on it to skip a
            // down node never matched. See `error.rs`'s
            // `fs_error_ssh_connection_preserves_unreachable_classification`.
            Err(e @ (SshError::Connection { .. } | SshError::Timeout { .. })) => {
                return Err(FsError::Ssh(e));
            }
            Err(e) => {
                return Err(FsError::zfs_op(
                    format!("Failed to list snapshots for {dataset}"),
                    e,
                ));
            }
        };

        let mut snapshots = Vec::new();
        let mut filter = self.guard().enumeration();
        for line in stdout.lines() {
            // Only the line ending — never the last field's own spaces. See `trim_row`.
            let line = trim_row(line);
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() != 4 {
                return Err(FsError::Parse(format!(
                    "unexpected `zfs list -t snapshot` line {line:?}: expected 4 tab-separated \
                     fields, got {}",
                    fields.len()
                )));
            }
            let name = fields[0];
            let Some((owner, _snap_name)) = name.split_once('@') else {
                return Err(FsError::Parse(format!(
                    "unexpected `zfs list -t snapshot` row {name:?}: no '@' separator"
                )));
            };
            let owner = DatasetName::parse(owner).map_err(|e| {
                FsError::Parse(format!(
                    "unparseable dataset name in `zfs list -t snapshot` row {name:?}: {e}"
                ))
            })?;
            if !filter.admit(Target::Dataset(&owner)) {
                continue;
            }

            snapshots.push(SnapshotInfo {
                name: name.to_string(),
                used: parse_u64("used", fields[1])?,
                refer: parse_u64("refer", fields[2])?,
                creation: parse_u64("creation", fields[3])?,
            });
        }
        Ok(SnapshotList {
            entries: snapshots,
            hidden: filter.hidden(),
        })
    }

    /// `zfs get -Hp -o property,value <csv> <target>`, where `<csv>` is
    /// `keys` joined with `,` (or the literal `all` when `keys` is empty).
    ///
    /// `target` may be a pool, a dataset, or a snapshot (`dataset@name`); the
    /// guard is evaluated once, up front, against the owning dataset, with
    /// [`Operation::Read`] — a denial is `Err`, never a silently-empty map,
    /// because the caller named one specific object. Exit code 1 means
    /// `target` does not exist: [`FsError::NotFound`].
    async fn get_properties(
        &self,
        target: &str,
        keys: &[&str],
    ) -> Result<HashMap<String, String>, FsError> {
        validate_zfs_name("target", target)?;
        if keys.iter().any(|k| k.is_empty()) {
            return Err(FsError::Zfs(format!(
                "empty property key in request for {target}"
            )));
        }
        let csv = if keys.is_empty() {
            "all".to_string()
        } else {
            keys.join(",")
        };

        let owner_str = target.split_once('@').map(|(d, _)| d).unwrap_or(target);
        let owner = DatasetName::parse(owner_str)?;
        self.guard()
            .permits(Target::Dataset(&owner), Operation::Read)?;

        let cmd = RemoteCmd::new("zfs")?
            .push_literal("get -Hp -o property,value")
            .operand(&csv)?
            .operand(target)?;

        let stdout = match self
            .runner()
            .run_remote(self.host(), self.user(), &cmd)
            .await
        {
            Ok(out) if out.exit_code == 0 => out.stdout,
            Ok(out) => {
                return Err(FsError::Zfs(format!(
                    "Failed to get properties for {target}: exit {}\nstderr: {}",
                    out.exit_code, out.stderr
                )));
            }
            Err(SshError::RemoteExit { code: 1, .. }) => {
                return Err(FsError::NotFound(target.to_string()));
            }
            // A node that was never reached keeps its classification: these
            // become `HlError::Unreachable`, the `unreachable` code TOOLS.md
            // documents for exactly this case. Stringifying them into
            // `FsError::Zfs` — which is what this arm used to do — made that
            // code unreachable itself, so an agent branching on it to skip a
            // down node never matched. See `error.rs`'s
            // `fs_error_ssh_connection_preserves_unreachable_classification`.
            Err(e @ (SshError::Connection { .. } | SshError::Timeout { .. })) => {
                return Err(FsError::Ssh(e));
            }
            Err(e) => {
                return Err(FsError::zfs_op(
                    format!("Failed to get properties for {target}"),
                    e,
                ));
            }
        };

        let mut properties = HashMap::new();
        for line in stdout.lines() {
            // Only the line ending — never the last field's own spaces. See `trim_row`.
            let line = trim_row(line);
            if line.is_empty() {
                continue;
            }
            if let Some((prop, value)) = line.split_once('\t') {
                properties.insert(prop.to_string(), value.to_string());
            }
        }
        Ok(properties)
    }

    /// `zfs holds -H <snapshot>`.
    ///
    /// The guard is evaluated once, up front, against the owning dataset,
    /// with [`Operation::Read`]. Exit code 1 means `snapshot` does not
    /// exist: [`FsError::NotFound`] — distinct from empty stdout, which
    /// means "exists, no holds" and is `Ok(vec![])`.
    async fn list_holds(&self, snapshot: &str) -> Result<Vec<HoldInfo>, FsError> {
        validate_zfs_name("snapshot", snapshot)?;
        let Some((owner_str, _)) = snapshot.split_once('@') else {
            return Err(FsError::Zfs(format!(
                "Invalid snapshot identifier (missing '@'): {snapshot}"
            )));
        };
        let owner = DatasetName::parse(owner_str)?;
        self.guard()
            .permits(Target::Dataset(&owner), Operation::Read)?;

        let cmd = RemoteCmd::new("zfs")?
            .push_literal("holds -H")
            .operand(snapshot)?;

        let stdout = match self
            .runner()
            .run_remote(self.host(), self.user(), &cmd)
            .await
        {
            Ok(out) if out.exit_code == 0 => out.stdout,
            Ok(out) => {
                return Err(FsError::Zfs(format!(
                    "Failed to list holds for {snapshot}: exit {}\nstderr: {}",
                    out.exit_code, out.stderr
                )));
            }
            Err(SshError::RemoteExit { code: 1, .. }) => {
                return Err(FsError::NotFound(snapshot.to_string()));
            }
            // A node that was never reached keeps its classification: these
            // become `HlError::Unreachable`, the `unreachable` code TOOLS.md
            // documents for exactly this case. Stringifying them into
            // `FsError::Zfs` — which is what this arm used to do — made that
            // code unreachable itself, so an agent branching on it to skip a
            // down node never matched. See `error.rs`'s
            // `fs_error_ssh_connection_preserves_unreachable_classification`.
            Err(e @ (SshError::Connection { .. } | SshError::Timeout { .. })) => {
                return Err(FsError::Ssh(e));
            }
            Err(e) => {
                return Err(FsError::zfs_op(
                    format!("Failed to list holds for {snapshot}"),
                    e,
                ));
            }
        };

        let mut holds = Vec::new();
        for line in stdout.lines() {
            // Only the line ending — never the last field's own spaces. See `trim_row`.
            let line = trim_row(line);
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() < 2 {
                continue;
            }
            holds.push(HoldInfo {
                tag: fields[1].to_string(),
                timestamp: fields.get(2).map(|s| s.to_string()).unwrap_or_default(),
            });
        }
        Ok(holds)
    }

    /// Resolve which dataset's mountpoint owns `path`, from `zfs list -Hp -o
    /// name,mountpoint`.
    ///
    /// Fetches the name/mountpoint listing for **filesystems only** (zvols and
    /// snapshots have no mountpoint and must not be candidates), then hands it
    /// to the pure [`resolve_volume_for_path_pure`] for the actual
    /// longest-prefix match. `path` is validated with [`NormPath::parse`]
    /// before anything else, so a `..` component or a relative path is refused
    /// before any command runs.
    ///
    /// **No row is dropped before the match.** A row that fails to parse is
    /// [`FsError::Parse`], and a row the guard denies is kept as a candidate
    /// and turned into [`FsError::Denied`] *if it wins*. Both exist for the
    /// same reason: dropping a row does not yield "no match", it yields the
    /// next-shortest matching ancestor — a different dataset that looks like
    /// the right one. With `tank/secret` blocked and a listing of `tank ->
    /// /tank` plus `tank/secret -> /tank/secret`, dropping the denied row
    /// answered `Some("tank")` for `/tank/secret/x`, and a caller that
    /// snapshotted `tank` believing it covered that path got a rollback point
    /// that did not include the blocked child's data.
    ///
    /// The denial names only the queried path, never the dataset that owns it,
    /// so a blocked object is still not disclosed — the caller learns that
    /// this path is out of reach, which is what it has to act on.
    async fn resolve_volume_for_path(&self, path: &str) -> Result<VolumeResolution, FsError> {
        let norm = NormPath::parse(path)?;

        // `-t filesystem`: only a filesystem has a mountpoint, and without the
        // restriction zvols and snapshots are candidates too.
        let cmd = RemoteCmd::new("zfs")?.push_literal("list -Hp -t filesystem -o name,mountpoint");

        let stdout = match self
            .runner()
            .run_remote(self.host(), self.user(), &cmd)
            .await
        {
            Ok(out) if out.exit_code == 0 => out.stdout,
            Ok(out) => {
                return Err(FsError::Zfs(format!(
                    "Failed to list datasets for path resolution: exit {}\nstderr: {}",
                    out.exit_code, out.stderr
                )));
            }
            // A node that was never reached keeps its classification: these
            // become `HlError::Unreachable`, the `unreachable` code TOOLS.md
            // documents for exactly this case. Stringifying them into
            // `FsError::Zfs` — which is what this arm used to do — made that
            // code unreachable itself, so an agent branching on it to skip a
            // down node never matched. See `error.rs`'s
            // `fs_error_ssh_connection_preserves_unreachable_classification`.
            Err(e @ (SshError::Connection { .. } | SshError::Timeout { .. })) => {
                return Err(FsError::Ssh(e));
            }
            Err(e) => {
                return Err(FsError::zfs_op(
                    "Failed to list datasets for path resolution",
                    e,
                ));
            }
        };

        let mut mountpoints = Vec::new();
        let mut denied: Vec<String> = Vec::new();
        let mut filter = self.guard().enumeration();
        for line in stdout.lines() {
            // Only the line ending — never the last field's own spaces. See `trim_row`.
            let line = trim_row(line);
            if line.is_empty() {
                continue;
            }
            let Some((name, mountpoint)) = line.split_once('\t') else {
                return Err(FsError::Parse(format!(
                    "unexpected `zfs list -o name,mountpoint` row {line:?}: \
                     expected 2 tab-separated fields"
                )));
            };
            // A row that does not parse must NOT be skipped here: dropping it
            // does not yield "no match", it yields the next-shortest matching
            // ancestor — a wrong dataset that looks like a right one.
            let dataset = DatasetName::parse(name).map_err(|e| {
                FsError::Parse(format!(
                    "unparseable dataset name {name:?} while resolving a path; refusing to \
                     resolve from an incomplete listing: {e}"
                ))
            })?;
            // A denied row stays in the candidate list, in listing order, so
            // the match below is computed against the *whole* filesystem
            // layout. It is recorded here only so that a denied winner can be
            // told apart from a permitted one afterwards.
            if !filter.admit(Target::Dataset(&dataset)) {
                denied.push(name.to_string());
            }
            mountpoints.push((name.to_string(), parse_mountpoint(mountpoint)));
        }

        let resolved = resolve_volume_for_path_pure(&mountpoints, &norm.to_string());
        if resolved.as_ref().is_some_and(|name| denied.contains(name)) {
            return Err(FsError::Denied(format!(
                "the dataset whose mountpoint owns {} is not reachable under this node's \
                 filesystem rules; resolving would name an ancestor that does not contain \
                 all of that path's data",
                norm
            )));
        }
        Ok(VolumeResolution {
            volume: resolved,
            hidden: filter.hidden(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::error::SshError;
    use crate::fs::guard::{Namespace, PathGuard};
    use crate::ssh::{MockSshRunner, SshOutput, SshRunner};

    fn ok(stdout: &str) -> Result<SshOutput, SshError> {
        Ok(SshOutput::ok(stdout))
    }

    fn fail(code: i32) -> Result<SshOutput, SshError> {
        if code == 255 {
            Err(SshError::Connection {
                node: "host".into(),
                message: "connection refused".into(),
            })
        } else {
            Err(SshError::RemoteExit {
                node: "host".into(),
                code,
                stderr: String::new(),
            })
        }
    }

    fn mgr(runner: Arc<MockSshRunner>) -> ZfsManager {
        ZfsManager::new(runner as Arc<dyn SshRunner>, "host", "deploy", vec![], None)
    }

    fn mgr_with_guard(runner: Arc<MockSshRunner>, guard: PathGuard) -> ZfsManager {
        mgr(runner).with_guard(guard)
    }

    fn commands(runner: &MockSshRunner) -> Vec<String> {
        runner
            .recorded_calls()
            .into_iter()
            .map(|(_, _, cmd)| cmd)
            .collect()
    }

    // ── validate_zfs_name ───────────────────────────────────────────────────

    #[test]
    fn validate_zfs_name_accepts_dataset_names_with_slashes() {
        assert!(validate_zfs_name("dataset", "tank/services/media").is_ok());
        assert!(validate_zfs_name("dataset", "tank").is_ok());
    }

    #[test]
    fn validate_zfs_name_accepts_snapshot_and_property_namespace_chars() {
        assert!(validate_zfs_name("target", "tank/app@deploy-1").is_ok());
        assert!(validate_zfs_name("target", "org.freebsd:swap").is_ok());
    }

    #[test]
    fn validate_zfs_name_rejects_empty() {
        assert!(validate_zfs_name("dataset", "").is_err());
    }

    #[test]
    fn validate_zfs_name_rejects_leading_dash() {
        let err = validate_zfs_name("dataset", "-rf").unwrap_err();
        assert!(matches!(err, FsError::Denied(msg) if msg.contains("flag injection")));
    }

    #[test]
    fn validate_zfs_name_rejects_shell_metacharacters() {
        for bad in [
            "tank/$(id)",
            "tank/a;b",
            "tank/a|b",
            "tank/`id`",
            "tank/a&b",
            "tank/a*b",
            "tank/a\nb",
        ] {
            assert!(
                validate_zfs_name("dataset", bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    /// F3: this validator and
    /// [`crate::fs::path::is_valid_dataset_component`] must admit the same
    /// character set, or a name parses and enumerates through
    /// `list_pools`/`list_datasets` and is then refused by `list_snapshots`,
    /// `get_properties` and `list_holds`. `"tank/a b"` used to be pinned here
    /// as *rejected*; space is legal in OpenZFS's own `valid_char()`, so the
    /// widening in `path.rs` is the half that is right and this is the test
    /// that encoded the losing side.
    #[test]
    fn validate_zfs_name_accepts_space_like_the_dataset_name_parser() {
        assert!(
            validate_zfs_name("dataset", "tank/my data").is_ok(),
            "space is legal in a ZFS dataset name"
        );
        assert!(
            validate_zfs_name("pool", "my pool").is_ok(),
            "space is legal in a ZFS pool name"
        );
        // The other half of the contract: the parser agrees.
        assert!(
            DatasetName::parse("tank/my data").is_ok(),
            "the two validators must not disagree"
        );
    }

    /// The concrete consequence F3 named: `fs::report` calls
    /// `list_datasets(&pool.name)`, so a space-bearing pool name used to fail
    /// this validator and turn the entire node into an error result. It now
    /// reaches the node as a single shell-quoted operand.
    #[tokio::test]
    async fn list_datasets_accepts_a_space_bearing_pool_name() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        m.list_datasets("my pool", 1)
            .await
            .expect("a space-bearing pool name must not fail the node");
        assert!(
            commands(&runner)[0].contains("'my pool'"),
            "the name must reach the node shell-quoted: {:?}",
            commands(&runner)
        );
    }

    // ── list_pools ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_pools_emits_exact_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        m.list_pools().await.unwrap();
        assert_eq!(
            commands(&runner),
            ["zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation"]
        );
    }

    #[tokio::test]
    async fn list_pools_parses_realistic_output() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank\t4000787030016\t1000196757504\t3000590272512\t25\tONLINE\t3\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let pools = m.list_pools().await.unwrap();
        assert_eq!(pools.hidden, 0, "nothing is blocked in this fixture");
        assert_eq!(
            pools.entries,
            [PoolInfo {
                name: "tank".into(),
                size: 4000787030016,
                alloc: 1000196757504,
                free: 3000590272512,
                capacity: Some(25),
                health: "ONLINE".into(),
                fragmentation: Some(3),
            }]
        );
    }

    #[tokio::test]
    async fn list_pools_dash_fragmentation_is_none() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank\t100\t50\t50\t50\tONLINE\t-\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let pools = m.list_pools().await.unwrap();
        assert_eq!(pools.entries[0].fragmentation, None);
    }

    #[tokio::test]
    async fn list_pools_empty_stdout_is_empty_result() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        assert_eq!(m.list_pools().await.unwrap(), PoolList::default());
    }

    #[tokio::test]
    async fn list_pools_rejects_humanised_sizes() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank\t3.64T\t1000196757504\t3000590272512\t25\tONLINE\t3\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_pools().await.unwrap_err();
        assert!(matches!(err, FsError::Parse(_)), "got: {err:?}");
    }

    #[tokio::test]
    async fn list_pools_nonzero_exit_is_error() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        assert!(m.list_pools().await.is_err());
    }

    #[tokio::test]
    async fn list_pools_hides_a_blocked_pool_and_counts_it() {
        // Reads are broad by default, so a block entry is what narrows them;
        // this exercises the enumeration-hides-and-skips path through the only
        // thing that denies a read.
        let guard = PathGuard::builder()
            .block(Namespace::Dataset, "secret")
            .unwrap()
            .build();
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank\t100\t50\t50\t25\tONLINE\t3\nsecret\t100\t50\t50\t25\tONLINE\t3\n",
        )]));
        let m = mgr_with_guard(Arc::clone(&runner), guard);
        let pools = m.list_pools().await.unwrap();
        assert_eq!(pools.entries.len(), 1);
        assert_eq!(pools.entries[0].name, "tank");
        // The point of the whole contract: the blocked pool is gone from the
        // rows *and* the caller is told one row is missing. Counting is what
        // stops a partial listing from reading as a complete one.
        assert_eq!(pools.hidden, 1, "the blocked pool must be counted");
        // ...and the count must never name it.
        assert!(
            !pools.entries.iter().any(|p| p.name == "secret"),
            "the hidden pool's identity must not appear in the result"
        );
    }

    /// The other side of the same contract: with nothing blocked, the count
    /// is zero — so a non-zero count genuinely means something was withheld.
    #[tokio::test]
    async fn list_pools_reports_zero_hidden_when_nothing_is_blocked() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank\t100\t50\t50\t25\tONLINE\t3\nsecret\t100\t50\t50\t25\tONLINE\t3\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let pools = m.list_pools().await.unwrap();
        assert_eq!(pools.entries.len(), 2);
        assert_eq!(pools.hidden, 0);
    }

    // ── list_datasets ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_datasets_emits_exact_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        m.list_datasets("tank", 2).await.unwrap();
        assert_eq!(
            commands(&runner),
            ["zfs list -Hp -t filesystem -d 2 -o \
                 name,used,avail,refer,usedsnap,mountpoint,mounted tank"]
        );
    }

    #[tokio::test]
    async fn list_datasets_parses_realistic_output() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank/services/media\t1073741824\t500000000\t900000000\t50000\t\
             /tank/services/media\tyes\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let datasets = m.list_datasets("tank", 1).await.unwrap();
        assert_eq!(datasets.hidden, 0, "nothing is blocked in this fixture");
        assert_eq!(
            datasets.entries,
            [DatasetInfo {
                name: "tank/services/media".into(),
                used: 1073741824,
                avail: Some(500000000),
                refer: 900000000,
                usedsnap: Some(50000),
                mountpoint: Mountpoint::Path("/tank/services/media".into()),
                mounted: true,
            }]
        );
    }

    #[tokio::test]
    async fn list_datasets_dash_avail_and_usedsnap_are_none() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank/vol\t100\t-\t100\t-\tnone\tno\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let datasets = m.list_datasets("tank", 1).await.unwrap();
        assert_eq!(datasets.entries[0].avail, None);
        assert_eq!(datasets.entries[0].usedsnap, None);
    }

    #[tokio::test]
    async fn list_datasets_mountpoint_none_and_legacy() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank/a\t1\t1\t1\t1\tnone\tno\n",
            "tank/b\t1\t1\t1\t1\tlegacy\tyes\n",
        ))]));
        let m = mgr(Arc::clone(&runner));
        let datasets = m.list_datasets("tank", 1).await.unwrap();
        assert_eq!(datasets.entries[0].mountpoint, Mountpoint::None);
        assert_eq!(datasets.entries[1].mountpoint, Mountpoint::Legacy);
    }

    #[tokio::test]
    async fn list_datasets_empty_stdout_is_empty_result() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        assert_eq!(
            m.list_datasets("tank", 1).await.unwrap(),
            DatasetList::default()
        );
    }

    #[tokio::test]
    async fn list_datasets_exit_1_means_absent() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        assert_eq!(
            m.list_datasets("tank/missing", 1).await.unwrap(),
            DatasetList::default()
        );
    }

    #[tokio::test]
    async fn list_datasets_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        assert!(m.list_datasets("tank", 1).await.is_err());
    }

    #[tokio::test]
    async fn list_datasets_timeout_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        assert!(m.list_datasets("tank", 1).await.is_err());
    }

    #[tokio::test]
    async fn list_datasets_hides_denied_entry_and_keeps_others() {
        let guard = PathGuard::builder()
            .block(Namespace::Dataset, "tank/secret/**")
            .unwrap()
            .build();
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank/public\t1\t1\t1\t1\t/tank/public\tyes\n",
            "tank/secret/keys\t1\t1\t1\t1\t/tank/secret/keys\tyes\n",
        ))]));
        let m = mgr_with_guard(Arc::clone(&runner), guard);
        let datasets = m.list_datasets("tank", 2).await.unwrap();
        assert_eq!(datasets.entries.len(), 1);
        assert_eq!(datasets.entries[0].name, "tank/public");
        assert_eq!(datasets.hidden, 1, "the denied dataset must be counted");
        assert!(
            !datasets.entries.iter().any(|d| d.name.contains("secret")),
            "the hidden dataset's identity must not appear in the result"
        );
    }

    #[tokio::test]
    async fn list_datasets_reports_zero_hidden_when_nothing_is_blocked() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank/public\t1\t1\t1\t1\t/tank/public\tyes\n",
            "tank/secret/keys\t1\t1\t1\t1\t/tank/secret/keys\tyes\n",
        ))]));
        let m = mgr(Arc::clone(&runner));
        let datasets = m.list_datasets("tank", 2).await.unwrap();
        assert_eq!(datasets.entries.len(), 2);
        assert_eq!(datasets.hidden, 0);
    }

    // ── list_snapshots ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_snapshots_emits_exact_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        m.list_snapshots("tank/data").await.unwrap();
        assert_eq!(
            commands(&runner),
            ["zfs list -Hp -t snapshot -o name,used,refer,creation -s creation tank/data"]
        );
    }

    #[tokio::test]
    async fn list_snapshots_parses_realistic_output() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank/data@deploy-abc-1\t1024\t2048\t1700000000\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let snaps = m.list_snapshots("tank/data").await.unwrap();
        assert_eq!(snaps.hidden, 0, "nothing is blocked in this fixture");
        assert_eq!(
            snaps.entries,
            [SnapshotInfo {
                name: "tank/data@deploy-abc-1".into(),
                used: 1024,
                refer: 2048,
                creation: 1700000000,
            }]
        );
    }

    #[tokio::test]
    async fn list_snapshots_empty_stdout_is_empty_result() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        assert_eq!(
            m.list_snapshots("tank/data").await.unwrap(),
            SnapshotList::default()
        );
    }

    #[tokio::test]
    async fn list_snapshots_exit_1_means_absent() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        assert_eq!(
            m.list_snapshots("tank/missing").await.unwrap(),
            SnapshotList::default()
        );
    }

    #[tokio::test]
    async fn list_snapshots_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        assert!(m.list_snapshots("tank/data").await.is_err());
    }

    #[tokio::test]
    async fn list_snapshots_hides_denied_owner_and_counts_it() {
        let guard = PathGuard::builder()
            .block(Namespace::Dataset, "tank/docker/system/**")
            .unwrap()
            .build();
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank/docker/system/abc123@snap-1\t1\t1\t1700000000\n",
        )]));
        let m = mgr_with_guard(Arc::clone(&runner), guard);
        let snaps = m.list_snapshots("tank/docker/system/abc123").await.unwrap();
        assert!(snaps.entries.is_empty());
        assert_eq!(
            snaps.hidden, 1,
            "the snapshot whose owning dataset is denied must be counted, not \
             silently dropped into an indistinguishable empty listing"
        );
    }

    /// A listing with a denied owner must still be distinguishable from a
    /// genuinely empty one: same empty `entries`, different `hidden`. The
    /// owner here is deliberately *not* under `**/docker/system/**`, which the
    /// guard blocks even with no configured rules.
    #[tokio::test]
    async fn list_snapshots_reports_zero_hidden_when_nothing_is_blocked() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank/data@snap-1\t1\t1\t1700000000\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let snaps = m.list_snapshots("tank/data").await.unwrap();
        assert_eq!(snaps.entries.len(), 1);
        assert_eq!(snaps.hidden, 0);
    }

    // ── get_properties ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn get_properties_emits_exact_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        m.get_properties("tank/data", &["mountpoint", "used"])
            .await
            .unwrap();
        assert_eq!(
            commands(&runner),
            // shlex quotes the comma-bearing csv token; the target has no
            // such character and stays bare.
            ["zfs get -Hp -o property,value 'mountpoint,used' tank/data"]
        );
    }

    #[tokio::test]
    async fn get_properties_empty_keys_requests_all() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        m.get_properties("tank/data", &[]).await.unwrap();
        assert_eq!(
            commands(&runner),
            ["zfs get -Hp -o property,value all tank/data"]
        );
    }

    #[tokio::test]
    async fn get_properties_parses_realistic_output() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "mountpoint\t/tank/data\nused\t1073741824\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let props = m
            .get_properties("tank/data", &["mountpoint", "used"])
            .await
            .unwrap();
        assert_eq!(props.get("mountpoint").unwrap(), "/tank/data");
        assert_eq!(props.get("used").unwrap(), "1073741824");
    }

    /// The value is the row's *last* field, so `line.trim()` silently edited
    /// it. A mountpoint that genuinely ends in a space must come back as the
    /// node reported it — a caller comparing this against a path, or feeding
    /// it back as an operand, is otherwise reasoning about a directory that
    /// is not the one the dataset is mounted at.
    #[tokio::test]
    async fn get_properties_preserves_a_trailing_space_in_a_value() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "mountpoint\t/tank/data \nused\t1073741824\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let props = m
            .get_properties("tank/data ", &["mountpoint"])
            .await
            .unwrap();
        assert_eq!(props.get("mountpoint").unwrap(), "/tank/data ");
    }

    #[tokio::test]
    async fn get_properties_snapshot_target_command_and_guard_use_owner_dataset() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("used\t1\n")]));
        let m = mgr(Arc::clone(&runner));
        m.get_properties("tank/data@snap-1", &["used"])
            .await
            .unwrap();
        assert_eq!(
            commands(&runner),
            ["zfs get -Hp -o property,value used tank/data@snap-1"]
        );
    }

    #[tokio::test]
    async fn get_properties_exit_1_is_not_found() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        let err = m
            .get_properties("tank/missing", &["used"])
            .await
            .unwrap_err();
        assert!(matches!(err, FsError::NotFound(_)), "got: {err:?}");
    }

    #[tokio::test]
    async fn get_properties_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        assert!(m.get_properties("tank/data", &["used"]).await.is_err());
    }

    #[tokio::test]
    async fn get_properties_denied_owner_errors_no_command_issued() {
        let guard = PathGuard::builder()
            .block(Namespace::Dataset, "tank/secret/**")
            .unwrap()
            .build();
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr_with_guard(Arc::clone(&runner), guard);
        let err = m
            .get_properties("tank/secret/keys", &["used"])
            .await
            .unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
        assert!(commands(&runner).is_empty(), "no command should be issued");
    }

    // ── list_holds ──────────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_holds_emits_exact_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        m.list_holds("tank/data@snap-1").await.unwrap();
        assert_eq!(commands(&runner), ["zfs holds -H tank/data@snap-1"]);
    }

    #[tokio::test]
    async fn list_holds_parses_realistic_output() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank/data@snap-1\tkeep\tThu Jan  1 00:00:00 2024\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let holds = m.list_holds("tank/data@snap-1").await.unwrap();
        assert_eq!(
            holds,
            [HoldInfo {
                tag: "keep".into(),
                timestamp: "Thu Jan  1 00:00:00 2024".into(),
            }]
        );
    }

    #[tokio::test]
    async fn list_holds_empty_stdout_is_empty_result() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        assert_eq!(m.list_holds("tank/data@snap-1").await.unwrap(), vec![]);
    }

    #[tokio::test]
    async fn list_holds_exit_1_is_not_found() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_holds("tank/data@missing").await.unwrap_err();
        assert!(matches!(err, FsError::NotFound(_)), "got: {err:?}");
    }

    #[tokio::test]
    async fn list_holds_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        assert!(m.list_holds("tank/data@snap-1").await.is_err());
    }

    #[tokio::test]
    async fn list_holds_rejects_missing_at_sign() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_holds("tank/data").await.unwrap_err();
        assert!(matches!(&err, FsError::Zfs(msg) if msg.contains("missing '@'")));
        assert!(commands(&runner).is_empty());
    }

    // ── resolve_volume_for_path (SSH-backed method) ────────────────────────

    /// `-t filesystem`: only a filesystem has a mountpoint. Without it the
    /// listing also carries zvols (whose mountpoint is `-`) and snapshots.
    #[tokio::test]
    async fn resolve_volume_for_path_emits_exact_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        m.resolve_volume_for_path("/tank/x").await.unwrap();
        assert_eq!(
            commands(&runner),
            ["zfs list -Hp -t filesystem -o name,mountpoint"]
        );
    }

    #[tokio::test]
    async fn resolve_volume_for_path_picks_longest_match() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank\t/tank\n",
            "tank/docker\t/tank/docker\n",
        ))]));
        let m = mgr(Arc::clone(&runner));
        let resolved = m
            .resolve_volume_for_path("/tank/docker/vol1")
            .await
            .unwrap();
        assert_eq!(resolved.volume.as_deref(), Some("tank/docker"));
        assert_eq!(resolved.hidden, 0);
    }

    /// A trailing space is legal in a ZFS name, so the last field of a `-H`
    /// row can legitimately end in one. The loop must strip only the line
    /// ending: `line.trim()` turned `tank/data \t/tank/data ` into a
    /// candidate mounted at `/tank/data`, which is `tank`'s directory, and
    /// `/tank/data/x` then resolved to `tank/data ` — a dataset holding none
    /// of that path's data, exactly the wrong-rollback-point failure the
    /// method's doc forbids.
    #[tokio::test]
    async fn resolve_volume_for_path_does_not_steal_a_sibling_via_a_trimmed_mountpoint() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank\t/tank\n",
            "tank/data \t/tank/data \n",
        ))]));
        let m = mgr(Arc::clone(&runner));
        let resolved = m.resolve_volume_for_path("/tank/data/x").await.unwrap();
        assert_eq!(
            resolved.volume.as_deref(),
            Some("tank"),
            "/tank/data/x lives in tank; the dataset mounted at `/tank/data ` \
             is a different directory"
        );
    }

    /// The other direction: the trailing-space dataset still owns its own
    /// subtree. Trimming the row broke this half too — `/tank/data /x` no
    /// longer matched its true owner and fell back to `tank`.
    #[tokio::test]
    async fn resolve_volume_for_path_matches_a_trailing_space_mountpoint_itself() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank\t/tank\n",
            "tank/data \t/tank/data \n",
        ))]));
        let m = mgr(Arc::clone(&runner));
        let resolved = m.resolve_volume_for_path("/tank/data /x").await.unwrap();
        assert_eq!(resolved.volume.as_deref(), Some("tank/data "));
    }

    #[tokio::test]
    async fn resolve_volume_for_path_does_not_match_sibling_prefix() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("tank\t/tank\n")]));
        let m = mgr(Arc::clone(&runner));
        // /tankX must not resolve to the /tank mountpoint.
        let resolved = m.resolve_volume_for_path("/tankX/data").await.unwrap();
        assert_eq!(resolved, VolumeResolution::default());
    }

    #[tokio::test]
    async fn resolve_volume_for_path_rejects_parent_dir_before_any_command() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        assert!(m.resolve_volume_for_path("/tank/../etc").await.is_err());
        assert!(commands(&runner).is_empty());
    }

    /// A denied row used to be dropped before the match, which did not answer
    /// "no match" — it answered the *next-shortest ancestor*. With
    /// `tank/secret` blocked, `/tank/secret/x` resolved to `tank`, and a
    /// caller that snapshotted `tank` believing it covered that path got a
    /// rollback point without the blocked child's data. The same wrong-ancestor
    /// hazard as an unparseable row, so it gets the same answer: refuse.
    #[tokio::test]
    async fn resolve_volume_for_path_refuses_when_a_denied_dataset_owns_the_path() {
        let guard = PathGuard::builder()
            .block(Namespace::Dataset, "tank/secret")
            .unwrap()
            .build();
        // The dataset's *name* differs from its mountpoint, so the message can
        // be checked for disclosure independently of the path the caller
        // already knows it asked about.
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank\t/tank\n",
            "tank/secret\t/tank/vault\n",
        ))]));
        let m = mgr_with_guard(Arc::clone(&runner), guard);
        let err = m
            .resolve_volume_for_path("/tank/vault/x")
            .await
            .expect_err("a denied owner must not degrade to its ancestor");
        assert!(matches!(err, FsError::Denied(_)), "{err:?}");
        assert!(
            !err.to_string().contains("secret"),
            "the denial must not disclose the blocked dataset: {err}"
        );
    }

    /// The denial is scoped to the queried path, not to the listing: a path a
    /// *permitted* dataset owns still resolves even when the listing also
    /// carries a blocked dataset elsewhere.
    #[tokio::test]
    async fn resolve_volume_for_path_still_resolves_a_path_outside_the_denied_subtree() {
        let guard = PathGuard::builder()
            .block(Namespace::Dataset, "tank/secret")
            .unwrap()
            .build();
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank\t/tank\n",
            "tank/secret\t/tank/secret\n",
            "tank/public\t/tank/public\n",
        ))]));
        let m = mgr_with_guard(Arc::clone(&runner), guard);
        let resolved = m.resolve_volume_for_path("/tank/public/x").await.unwrap();
        assert_eq!(resolved.volume.as_deref(), Some("tank/public"));
        // The blocked dataset was denied while resolving, and the caller is
        // told one candidate was withheld — the count, never the name.
        assert_eq!(resolved.hidden, 1);
    }

    /// Same listing, no block rule: `hidden` is zero, so a non-zero count on
    /// this path genuinely means the guard withheld a candidate.
    #[tokio::test]
    async fn resolve_volume_for_path_reports_zero_hidden_when_nothing_is_blocked() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank\t/tank\n",
            "tank/secret\t/tank/secret\n",
            "tank/public\t/tank/public\n",
        ))]));
        let m = mgr(Arc::clone(&runner));
        let resolved = m.resolve_volume_for_path("/tank/public/x").await.unwrap();
        assert_eq!(resolved.volume.as_deref(), Some("tank/public"));
        assert_eq!(resolved.hidden, 0);
    }

    // ── an unreachable node keeps its classification ──────────────────────

    /// `FsError::Ssh` is what `From<FsError> for HlError` re-classifies into
    /// `HlError::Unreachable`, the `unreachable` code TOOLS.md documents for a
    /// node that could not be reached. Stringifying a connection failure into
    /// `FsError::Zfs` made that code unreachable itself.
    #[tokio::test]
    async fn list_datasets_connection_error_stays_classifiable_as_unreachable() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_datasets("tank", 1).await.unwrap_err();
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

    #[tokio::test]
    async fn list_datasets_timeout_stays_classifiable_as_unreachable() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_datasets("tank", 1).await.unwrap_err();
        assert!(
            matches!(err, FsError::Ssh(SshError::Timeout { .. })),
            "{err:?}"
        );
        let hl: crate::error::HlError = err.into();
        assert!(
            matches!(hl, crate::error::HlError::Unreachable { .. }),
            "{hl:?}"
        );
    }

    /// `list_pools` was the enumeration path the classification fix missed:
    /// it stringified every transport failure into `FsError::Zfs`, so the one
    /// call an agent makes first against a node — "what pools are here?" —
    /// was also the one call that could never report the node as unreachable.
    #[tokio::test]
    async fn list_pools_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_pools().await.unwrap_err();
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

    #[tokio::test]
    async fn list_pools_timeout_stays_classifiable_as_unreachable() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_pools().await.unwrap_err();
        assert!(
            matches!(err, FsError::Ssh(SshError::Timeout { .. })),
            "{err:?}"
        );
        let hl: crate::error::HlError = err.into();
        assert!(
            matches!(hl, crate::error::HlError::Unreachable { .. }),
            "{hl:?}"
        );
    }

    /// Every enumeration entry point, not just `list_datasets`: an agent
    /// branching on `unreachable` to skip a down node must match whichever
    /// call it made.
    #[tokio::test]
    async fn every_enumeration_path_preserves_a_connection_failure() {
        async fn assert_unreachable(err: FsError, what: &str) {
            assert!(
                matches!(err, FsError::Ssh(SshError::Connection { .. })),
                "{what}: {err:?}"
            );
        }

        let m = mgr(Arc::new(MockSshRunner::new(vec![fail(255)])));
        assert_unreachable(m.list_pools().await.unwrap_err(), "list_pools").await;

        let m = mgr(Arc::new(MockSshRunner::new(vec![fail(255)])));
        assert_unreachable(
            m.list_snapshots("tank/app").await.unwrap_err(),
            "list_snapshots",
        )
        .await;

        let m = mgr(Arc::new(MockSshRunner::new(vec![fail(255)])));
        assert_unreachable(
            m.get_properties("tank/app", &[]).await.unwrap_err(),
            "get_properties",
        )
        .await;

        let m = mgr(Arc::new(MockSshRunner::new(vec![fail(255)])));
        assert_unreachable(
            m.list_holds("tank/app@snap").await.unwrap_err(),
            "list_holds",
        )
        .await;

        let m = mgr(Arc::new(MockSshRunner::new(vec![fail(255)])));
        assert_unreachable(
            m.resolve_volume_for_path("/tank/x").await.unwrap_err(),
            "resolve_volume_for_path",
        )
        .await;
    }

    // ── a `:` in a dataset name is not a reason to lose the row ────────────

    /// `:` is legal in a ZFS dataset name. It used to fail `DatasetName::parse`
    /// and the row was then dropped with a bare `continue`, so the longest
    /// match fell through to the next-shortest mountpoint — a *wrong* dataset
    /// that looks like a right one, which a later destroy would act on.
    #[tokio::test]
    async fn resolve_volume_for_path_returns_a_colon_named_dataset_not_its_ancestor() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank\t/tank\n",
            "tank/db:primary\t/tank/db\n",
        ))]));
        let m = mgr(Arc::clone(&runner));
        let resolved = m.resolve_volume_for_path("/tank/db/x").await.unwrap();
        assert_eq!(
            resolved.volume.as_deref(),
            Some("tank/db:primary"),
            "a `:`-named dataset must resolve to itself, never to its ancestor"
        );
    }

    #[tokio::test]
    async fn list_datasets_keeps_a_colon_named_row() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank/svc/db:primary\t100\t200\t50\t10\t/tank/db\tyes\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let rows = m.list_datasets("tank", 2).await.unwrap();
        assert_eq!(rows.entries.len(), 1);
        assert_eq!(rows.entries[0].name, "tank/svc/db:primary");
    }

    // ── an unparseable row is surfaced, never skipped ──────────────────────

    /// The dangerous case: a row this parser does not understand must not be
    /// dropped, because dropping it turns a clean miss into a match on a
    /// shorter ancestor. It is a hard error instead.
    #[tokio::test]
    async fn resolve_volume_for_path_errors_on_an_unparseable_row() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(concat!(
            "tank\t/tank\n",
            "tank/../evil\t/tank/db\n",
        ))]));
        let m = mgr(Arc::clone(&runner));
        let err = m
            .resolve_volume_for_path("/tank/db/x")
            .await
            .expect_err("an unparseable row must not be skipped into a wrong answer");
        assert!(matches!(err, FsError::Parse(_)), "{err:?}");
    }

    #[tokio::test]
    async fn resolve_volume_for_path_errors_on_a_row_without_a_tab() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("tank /tank\n")]));
        let m = mgr(Arc::clone(&runner));
        let err = m.resolve_volume_for_path("/tank/x").await.unwrap_err();
        assert!(matches!(err, FsError::Parse(_)), "{err:?}");
    }

    #[tokio::test]
    async fn list_datasets_errors_on_an_unparseable_name() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "tank/../evil\t100\t200\t50\t10\t/tank/db\tyes\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_datasets("tank", 2).await.unwrap_err();
        assert!(matches!(err, FsError::Parse(_)), "{err:?}");
    }

    #[tokio::test]
    async fn list_snapshots_errors_on_a_row_without_an_at_sign() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("tank/svc/app\t1\t2\t3\n")]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_snapshots("tank/svc/app").await.unwrap_err();
        assert!(matches!(err, FsError::Parse(_)), "{err:?}");
    }

    #[tokio::test]
    async fn list_pools_errors_on_an_unparseable_name() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "ta/../nk\t1\t2\t3\t4\tONLINE\t5\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let err = m.list_pools().await.unwrap_err();
        assert!(matches!(err, FsError::Parse(_)), "{err:?}");
    }

    // ── a zvol has no mountpoint ───────────────────────────────────────────

    /// `zfs` renders a zvol's `mountpoint` as `-`. Read as a path it became
    /// `Mountpoint::Path("-")`, and any queried path whose first component was
    /// a literal `-` then matched it.
    #[test]
    fn parse_mountpoint_treats_dash_as_not_applicable() {
        assert_eq!(parse_mountpoint("-"), Mountpoint::NotApplicable);
        assert_eq!(parse_mountpoint("none"), Mountpoint::None);
        assert_eq!(parse_mountpoint("legacy"), Mountpoint::Legacy);
        assert_eq!(
            parse_mountpoint("/tank/x"),
            Mountpoint::Path("/tank/x".into())
        );
    }

    #[test]
    fn a_dash_mountpoint_is_never_a_resolution_candidate() {
        let mountpoints = vec![
            ("tank/vol".to_string(), parse_mountpoint("-")),
            ("tank/off".to_string(), parse_mountpoint("none")),
            ("tank/leg".to_string(), parse_mountpoint("legacy")),
        ];
        assert_eq!(resolve_volume_for_path_pure(&mountpoints, "/-"), None);
        assert_eq!(resolve_volume_for_path_pure(&mountpoints, "/-/data"), None);
    }

    // ── resolve_volume_for_path_pure (table-driven, no SSH) ────────────────

    #[test]
    fn resolve_volume_for_path_pure_table() {
        let mountpoints = vec![
            ("tank".to_string(), Mountpoint::Path("/tank".into())),
            (
                "tank/docker".to_string(),
                Mountpoint::Path("/tank/docker".into()),
            ),
            (
                "tank/other".to_string(),
                Mountpoint::Path("/tank/other".into()),
            ),
        ];

        let cases: &[(&str, Option<&str>)] = &[
            ("/", None),
            ("/tank", Some("tank")),
            ("/tank/docker", Some("tank/docker")),
            ("/tank/docker/vol1", Some("tank/docker")),
            ("/tank/other/x", Some("tank/other")),
            // The exact failure mode this module exists to prevent:
            // /tankX must NOT match the /tank mountpoint.
            ("/tankX", None),
            ("/tankX/y", None),
            ("/unrelated", None),
        ];

        for (path, expected) in cases {
            let got = resolve_volume_for_path_pure(&mountpoints, path);
            assert_eq!(
                got.as_deref(),
                *expected,
                "resolve_volume_for_path_pure({path:?})"
            );
        }
    }

    #[test]
    fn resolve_volume_for_path_pure_root_mountpoint_is_fallback() {
        let mountpoints = vec![
            ("rpool".to_string(), Mountpoint::Path("/".into())),
            ("rpool/tank".to_string(), Mountpoint::Path("/tank".into())),
        ];
        assert_eq!(
            resolve_volume_for_path_pure(&mountpoints, "/tank/x").as_deref(),
            Some("rpool/tank")
        );
        assert_eq!(
            resolve_volume_for_path_pure(&mountpoints, "/other").as_deref(),
            Some("rpool")
        );
    }

    #[test]
    fn resolve_volume_for_path_pure_ignores_non_path_mountpoints() {
        let mountpoints = vec![
            ("tank/none".to_string(), Mountpoint::None),
            ("tank/legacy".to_string(), Mountpoint::Legacy),
            (
                "tank/real".to_string(),
                Mountpoint::Path("/tank/real".into()),
            ),
        ];
        assert_eq!(
            resolve_volume_for_path_pure(&mountpoints, "/tank/real/x").as_deref(),
            Some("tank/real")
        );
        assert_eq!(
            resolve_volume_for_path_pure(&mountpoints, "/tank/none"),
            None
        );
    }
}
