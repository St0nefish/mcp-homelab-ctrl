//! Dataset destroy: a read-only preflight, and a destroy that re-runs it
//! under one lock session and acts only when nothing it found is left
//! unresolved.
//!
//! `zfs destroy -r` on a busy dataset does not fail cleanly. It works through
//! the hierarchy, destroying snapshots as it goes, and fails "dataset is busy"
//! on the filesystem itself — leaving the dataset in place with part of its
//! history gone. Everything here is arranged so that the only failure that can
//! happen after anything is irreversibly gone is one this code cannot see
//! coming (see *Limits*), and that one says so.
//!
//! Every read and every step is a node-helper op (§11.6, §11.8 and §11.11 of
//! `docs/decisions/node-privileged-helper.md`); nothing here builds a command
//! or parses a tool's output.
//!
//! # Preflight ([`ZfsManager::dataset_destroy_preflight`])
//!
//! Read-only, and taken without a lock. It reports, for the dataset and every
//! descendant `-r` would destroy:
//!
//! - the datasets themselves (`zfs.list`, `hierarchy` view), each evaluated by
//!   the path guard for [`Operation::Destroy`] — a denied descendant, or one
//!   the node's policy hides entirely, is a [`Blocker::GuardDenied`]: the set
//!   `-r` destroys is the node's, not the policy-filtered one, so a hidden
//!   child must refuse the destroy rather than silently shrink it. A hidden
//!   name appears nowhere else in the report either: a mount, a dry-run row, a
//!   clone or an origin that would name one is left out or shown as hidden;
//! - a pool's root dataset ([`Blocker::PoolRoot`]): `zfs destroy -r <pool>`
//!   destroys everything under the root and leaves the root itself;
//! - a mounted filesystem with `mountpoint=legacy` ([`Blocker::LegacyMount`]):
//!   `zfs unmount` refuses it;
//! - every snapshot (`zfs.snapshots`), its user holds (`zfs.holds`,
//!   [`Blocker::Hold`]) and its clones — a clone outside the hierarchy, or one
//!   the policy hides, is a [`Blocker::Clone`] (`-R` is never emitted);
//! - the dry run (`zfs.destroy` with `dry_run`; [`Blocker::DryRunFailed`] if
//!   the helper refuses it);
//! - the host's mounts of the hierarchy (`proc.mounts`), and those that are
//!   not a dataset's own ([`Blocker::HostMount`]: a bind mount, a mounted
//!   snapshot — `zfs unmount` removes one mount of a dataset and leaves the
//!   rest);
//! - NFSv4 clients holding state on those devices (`nfsd.clients`,
//!   [`Blocker::NfsDelegationHolder`]), each with everything else it holds
//!   and nfsd's boot-unique `clientid` for it ([`crate::fs::nfsd`]);
//! - a device with NFS state whose every mount has another mount stacked over
//!   it ([`Blocker::MountCovered`]): nfsd's unlock takes a path, and the
//!   kernel resolves it to whatever is mounted on top;
//! - mount namespaces and containers holding the dataset
//!   (`proc.mount_holders`; [`Blocker::ContainerHolder`],
//!   [`Blocker::NamespaceHolder`]; [`crate::fs::holders`]).
//!
//! # Destroy ([`ZfsManager::destroy_dataset`])
//!
//! 1. The guard is asked for [`Operation::Destroy`] on the dataset before
//!    anything runs: a denial costs zero calls, and so does a pool root
//!    ([`DestroyError::PoolRoot`]).
//! 2. The lock set (§9.3) is the helper's own: `zfs.destroy_keys` returns,
//!    without a lock, exactly the keys a real `zfs.destroy` of the dataset
//!    will require its session to hold — EX on the dataset and every
//!    descendant, SH on every ancestor, EX on every project on the tree
//!    ([`lock_keys`]). A projects root on the tree that the helper cannot
//!    list is its `conflict` (`projects_unknown`), and nothing is locked.
//!    One `lock.session` takes the keys; every later read and step runs
//!    inside it, so no other helper operation on the tree or its projects
//!    interleaves with the run.
//! 3. A **fresh** preflight, inside the session. A dataset it lists that the
//!    session does not hold — one created since step 2 — refuses the run as
//!    stale. Every remediation the caller asks for must name something that
//!    preflight found — a hold (`snapshot`, `tag`) or an NFS client id — or
//!    the request is refused as stale. Every blocker must be covered by a
//!    requested remediation ([`DestroyPreflight::unresolved`]), or the destroy
//!    is refused and the unresolved blockers are returned. NFS holders count as
//!    covered **provisionally** by `unshare_nfs` alone: the run finds out in
//!    step 4 whether the unshare and the unlock were enough.
//! 4. `zfs.unshare` the NFS-shared datasets if asked (the helper takes a
//!    dataset an earlier unshare already withdrew as done). Then, when the
//!    caller asked for any NFS remediation and the preflight found NFS state:
//!    `nfsd.unlock_filesystem` on the dataset, which releases the state on
//!    every mounted filesystem of the hierarchy (a node whose nfsd cannot is
//!    recorded as [`CompletedStep::NfsUnlockUnavailable`]), and re-read
//!    nfsd's clients. A named client whose id now belongs to a different
//!    client (another `clientid`, name or address than the preflight saw)
//!    refuses the run as stale. Any client still holding state that the
//!    caller did not name in [`DestroyOptions::expire_nfs_clients`] stops the
//!    run with [`DestroyError::NfsStillHeld`], before anything is expired or
//!    unmounted. Otherwise expire the named clients that still hold state
//!    (`nfsd.expire_client`; a client gone before the expiry counts as
//!    expired) and re-read again. Refuse to go on if any client still holds
//!    state on the dataset.
//! 5. `zfs.unmount` every mounted filesystem of the hierarchy, each named on
//!    its own and **as its own step**, deepest mount point first (ties by
//!    dataset name). The helper takes one an earlier unmount already took
//!    down as done; any other failure stops here with
//!    [`DestroyError::Unmount`]: nothing has been destroyed.
//! 6. Read what is mounted **again**: the host's mounts and the holders.
//!    Anything of the hierarchy still mounted, in the host namespace or
//!    another, stops the run with [`DestroyError::StillMounted`]: nothing has
//!    been destroyed. This is what decides that the unmount worked — not the
//!    preflight's guess about which mounts propagation would remove.
//! 7. Release the named holds (`zfs.release`). They go last of the reversible
//!    steps, so every abort before this leaves them in place.
//! 8. `zfs.destroy`. The helper re-checks, before destroying anything, that
//!    the session holds the tree's keys as computed now, that nothing of the
//!    tree is held or mounted, and that the dry run names exactly the checked
//!    tree; a refusal there is [`DestroyError::Refused`] and nothing was
//!    destroyed. Any other failure is [`DestroyError::Destroy`], whose message
//!    says that snapshots may already be gone.
//! 9. Verify the dataset no longer exists.
//!
//! No pre-operation snapshot is taken: it would be destroyed with the dataset.
//!
//! Each completed step is recorded ([`CompletedStep`]) and carried by every
//! error after the first mutation, so a partial run is reportable. The steps
//! before the destroy are not undone when a later one fails: an unmounted
//! hierarchy stays unmounted, a withdrawn share withdrawn, released nfsd state
//! released, an expired client expired.
//!
//! # Limits
//!
//! - A **volume** held open — a VM disk, an iSCSI LUN, swap, a filesystem
//!   mounted from `/dev/zdN` — is not detected: no ZFS mount and no process
//!   reference names it. `zfs destroy -r` destroys each dataset's snapshots
//!   before it tries the dataset, and carries on past a busy one, so an open
//!   volume costs the hierarchy's snapshots (and the datasets visited after
//!   it) before `zfs` reports it busy. Volumes are listed in `datasets`; stop
//!   whatever uses them first.
//! - Open file descriptors and memory maps are not inspected. A host process
//!   holding one is found by the unmount, after the requested remediations
//!   have run.
//! - A mount namespace kept alive without any process in it — by an nsfs bind
//!   mount, as `unshare --mount=<file>` and snapd's `/run/snapd/ns/*.mnt`
//!   make — is not seen ([`crate::fs::holders`]). If such a namespace holds
//!   its own copy of a dataset's mount, the host's unmount succeeds, the
//!   re-check finds nothing, and `zfs destroy -r` fails busy after it has
//!   destroyed snapshots.
//! - The lock set is read before the session is opened. A dataset or project
//!   that appears on the tree in between is not locked: a dataset is caught
//!   by step 3 (stale), and either is caught by the helper at step 8, which
//!   recomputes the set and refuses a session that does not hold it
//!   (`lock_violation`, `not_held`) — after the remediations, before
//!   anything is destroyed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::Serialize;

use hlctrl_priv::proto::ErrorKind;
use hlctrl_priv::proto::ops::{LockKey, LockKind, LockMode, NoParams, Op};
use hlctrl_priv::proto::zfs_ops::{
    Dataset, DatasetParams, DatasetType, ExpireClientParams, FsTypeFilter, HOLDS_MAX, ListDepth,
    ListView, NfsdClients, NfsdExpireClient, NfsdUnlockFilesystem, ProcMountHolders, ProcMounts,
    ProcMountsParams, SnapshotName, ZfsDepthN, ZfsDestroy, ZfsDestroyKeys, ZfsDestroyParams,
    ZfsHolds, ZfsHoldsParams, ZfsList, ZfsListParams, ZfsRelease, ZfsReleaseParams, ZfsSnapshots,
    ZfsSnapshotsParams, ZfsUnmount, ZfsUnshare,
};

use crate::error::{HlError, SshError, error_chain};
use crate::fs::error::FsError;
use crate::fs::guard::{Operation, Outcome, Target};
use crate::fs::holders::{HolderClass, HolderScan, MountHolder};
use crate::fs::model::DatasetId;
use crate::fs::mountinfo::{DevId, source_within};
use crate::fs::nfsd::{NfsClientHold, NfsClientId, NfsScan, holds_on};
use crate::fs::path::DatasetName;
use crate::fs::zfs::ZfsManager;
use crate::priv_client::{PrivClient, PrivSession};

/// What a name the guard hides is shown as where a report would otherwise echo
/// it (a clone's or an origin's name).
const HIDDEN: &str = "(hidden by the guard)";

/// How long `lock.session` waits for the destroy's keys.
const LOCK_WAIT_MS: u32 = 10_000;

// ---------------------------------------------------------------------------
// Report types
// ---------------------------------------------------------------------------

/// A filesystem or volume `zfs destroy -r` would destroy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubtreeDataset {
    pub name: String,
    /// `filesystem` or `volume`.
    pub kind: String,
    /// The `mountpoint` property as printed (`-` for a volume).
    pub mountpoint: String,
    pub mounted: bool,
    /// The `sharenfs` property as printed (`off`, `-`, or the share options).
    pub sharenfs: String,
    /// The snapshot this dataset was cloned from, if it is a clone. Shown as
    /// hidden when the policy hides the dataset it lives in.
    pub origin: Option<String>,
}

/// A snapshot `zfs destroy -r` would destroy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubtreeSnapshot {
    pub name: String,
    /// Number of user holds.
    pub userrefs: u64,
    /// Datasets cloned from this snapshot. A clone the policy hides is shown
    /// as hidden.
    pub clones: Vec<String>,
}

/// A user hold, named the way [`DestroyOptions::release_holds`] names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HoldRef {
    pub snapshot: String,
    pub tag: String,
}

/// One user hold on a snapshot of the hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotHold {
    pub snapshot: String,
    pub tag: String,
    /// As `zfs holds` printed it.
    pub timestamp: String,
}

/// The `zfs destroy -r -nv` dry run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DryRun {
    /// The dry run ran and succeeded.
    pub ok: bool,
    /// Every `would destroy <name>` row the policy lets the caller see, in
    /// order.
    pub would_destroy: Vec<String>,
    /// The `would reclaim <size>` row's value.
    pub would_reclaim: Option<String>,
    /// Why it did not succeed: the helper's refusal, or why it was not run.
    pub error: Option<String>,
}

/// A host-side mount of the dataset, a descendant, or a snapshot of either.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DatasetMount {
    pub source: String,
    pub mount_point: String,
    pub dev: DevId,
    /// Another mount is stacked over this one — on the same mount point, or
    /// on a directory above it — so the path resolves to that mount, not to
    /// this one. A path given to the kernel (nfsd's unlock) would act on what
    /// covers it.
    pub covered: bool,
}

/// The NFSv4 part of a preflight.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NfsReport {
    /// `false` when nfsd is not running on the node.
    pub available: bool,
    /// Clients holding state on the dataset's devices.
    pub holders: Vec<NfsClientHold>,
}

/// Something that makes `zfs destroy -r` fail or act on more than was asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Blocker {
    /// The guard refuses to destroy a dataset in the hierarchy. `dataset` is
    /// absent for datasets the policy hides from this caller entirely —
    /// `count` says how many, nothing says which.
    GuardDenied {
        #[serde(skip_serializing_if = "Option::is_none")]
        dataset: Option<String>,
        count: usize,
        reason: String,
    },
    /// The target is a pool's root dataset. `zfs destroy -r <pool>` destroys
    /// everything under the root and then leaves the root itself in place; a
    /// pool is destroyed with `zpool destroy`.
    PoolRoot { dataset: String },
    /// A user hold on a snapshot in the hierarchy. Remediable with
    /// [`DestroyOptions::release_holds`].
    Hold { snapshot: String, tag: String },
    /// A snapshot in the hierarchy has a clone outside it, or one the policy
    /// hides.
    Clone { snapshot: String, clone: String },
    /// A mounted filesystem has `mountpoint=legacy`. `zfs unmount` refuses it
    /// ("use umount(8)"), so the unmount step cannot take it down: unmount it
    /// with `umount(8)` and run again.
    LegacyMount { dataset: String },
    /// A ZFS mount of the hierarchy in the host namespace that `zfs unmount`
    /// of the dataset would not remove: a second mount of a dataset (a bind
    /// mount), a snapshot mounted by hand. Reported after the unmount step too,
    /// for any host mount still there. Unmount it with `umount(8)`.
    HostMount { source: String, mount_point: String },
    /// A container holds the dataset (its namespace mounts it, or a process
    /// inside it has a reference). Stop the container first.
    ContainerHolder {
        container: String,
        container_id: String,
        pid: u32,
        comm: String,
        mnt_ns: u64,
        namespace_mount: bool,
        independent_mount: bool,
        open_reference: bool,
    },
    /// A process or a non-container mount namespace holds the dataset.
    NamespaceHolder {
        class: HolderClass,
        pid: u32,
        comm: String,
        mnt_ns: u64,
        namespace_mount: bool,
        independent_mount: bool,
        open_reference: bool,
    },
    /// The node's scan of mount namespaces stopped at its bound, so a
    /// holder may be missing from it: whether the dataset is free cannot be
    /// decided, and the destroy is refused. No remediation covers it.
    HolderScanTruncated,
    /// An NFSv4 client holds state on the dataset. Remediable with
    /// [`DestroyOptions::expire_nfs_clients`], and provisionally with
    /// [`DestroyOptions::unshare_nfs`] (see [`DestroyPreflight::unresolved`]).
    NfsDelegationHolder {
        client_id: NfsClientId,
        name: Option<String>,
        address: Option<String>,
        held: usize,
        other: usize,
    },
    /// A filesystem NFS clients hold state on is mounted here, and so is
    /// something on top of it, and it has no other mount that is not covered.
    /// nfsd's unlock takes a path and would release the state of whatever
    /// covers it instead. Unmount what is stacked over it.
    MountCovered {
        dataset: String,
        mount_point: String,
    },
    /// The dry run failed.
    DryRunFailed { error: String },
}

impl fmt::Display for Blocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Blocker::GuardDenied {
                dataset: Some(d),
                reason,
                ..
            } => write!(f, "guard denies destroy of {d}: {reason}"),
            Blocker::GuardDenied {
                dataset: None,
                count,
                reason,
            } => write!(
                f,
                "{count} descendant dataset(s) hidden by the guard: {reason}"
            ),
            Blocker::PoolRoot { dataset } => write!(
                f,
                "{dataset} is a pool's root dataset; zfs destroy -r would destroy everything \
                 under it and leave the root (a pool is destroyed with `zpool destroy`)"
            ),
            Blocker::Hold { snapshot, tag } => write!(f, "hold {tag:?} on {snapshot}"),
            Blocker::Clone { snapshot, clone } => {
                write!(f, "{snapshot} has the clone {clone} outside the hierarchy")
            }
            Blocker::LegacyMount { dataset } => write!(
                f,
                "{dataset} is mounted with mountpoint=legacy, which `zfs unmount` refuses; \
                 unmount it with umount(8)"
            ),
            Blocker::HostMount {
                source,
                mount_point,
            } => write!(
                f,
                "{source} is mounted at {mount_point} in the host namespace"
            ),
            Blocker::ContainerHolder { container, pid, .. } => {
                write!(f, "container {container} (pid {pid}) holds the dataset")
            }
            Blocker::NamespaceHolder {
                class,
                pid,
                comm,
                mnt_ns,
                ..
            } => write!(
                f,
                "{class} holder pid {pid} ({comm}) in mount namespace {mnt_ns}"
            ),
            Blocker::NfsDelegationHolder {
                client_id,
                name,
                held,
                ..
            } => write!(
                f,
                "NFS client {client_id} ({}) holds {held} state(s) on the dataset",
                name.as_deref().unwrap_or("unnamed")
            ),
            Blocker::MountCovered {
                dataset,
                mount_point,
            } => write!(
                f,
                "{dataset} at {mount_point} has another mount stacked over it, and NFS clients \
                 hold state on it; nfsd's unlock would act on the covering mount: unmount what \
                 covers it"
            ),
            Blocker::DryRunFailed { error } => write!(f, "dry run failed: {error}"),
            Blocker::HolderScanTruncated => write!(
                f,
                "the node's scan of mount namespaces was truncated, so a holder of the \
                 dataset may be missing from it"
            ),
        }
    }
}

/// The preflight report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DestroyPreflight {
    pub dataset: String,
    /// The dataset first, then every descendant the policy lets this caller
    /// see.
    pub datasets: Vec<SubtreeDataset>,
    pub snapshots: Vec<SubtreeSnapshot>,
    pub holds: Vec<SnapshotHold>,
    pub dry_run: DryRun,
    pub mounts: Vec<DatasetMount>,
    pub nfs: NfsReport,
    pub holders: HolderScan,
    pub blockers: Vec<Blocker>,
}

impl DestroyPreflight {
    /// The blockers `opts` leaves in the way: all but the holds it releases
    /// and the NFS clients it expires — or, with
    /// [`DestroyOptions::unshare_nfs`], every NFS client. A destroy with these
    /// options starts exactly when this is empty (given a fresh preflight
    /// that reports the same).
    ///
    /// `unshare_nfs` covers NFS holders **provisionally**: the run unshares,
    /// releases the state with nfsd's unlock and re-reads the clients, and
    /// refuses with [`DestroyError::NfsStillHeld`] — before anything is
    /// unmounted — if a client it was not asked to expire still holds state.
    /// The holders stay in [`DestroyPreflight::blockers`] either way.
    pub fn unresolved(&self, opts: &DestroyOptions) -> Vec<Blocker> {
        let holds: BTreeSet<(&str, &str)> = opts
            .release_holds
            .iter()
            .map(|h| (h.snapshot.as_str(), h.tag.as_str()))
            .collect();
        let clients: BTreeSet<&NfsClientId> = opts.expire_nfs_clients.iter().collect();
        self.blockers
            .iter()
            .filter(|b| match b {
                Blocker::Hold { snapshot, tag } => {
                    !holds.contains(&(snapshot.as_str(), tag.as_str()))
                }
                Blocker::NfsDelegationHolder { client_id, .. } => {
                    !opts.unshare_nfs && !clients.contains(client_id)
                }
                _ => true,
            })
            .cloned()
            .collect()
    }
}
// ---------------------------------------------------------------------------
// Destroy request / outcome / error
// ---------------------------------------------------------------------------

/// Remediations a destroy may perform. Each names something the preflight
/// reported; the destroy re-verifies it against a fresh preflight.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestroyOptions {
    /// Holds to release, exactly as the preflight listed them.
    pub release_holds: Vec<HoldRef>,
    /// Unshare every NFS-shared dataset in the hierarchy first, so a client
    /// cannot re-acquire state before the unmount, then release the NFS state
    /// on the hierarchy with nfsd's unlock. The `sharenfs` property is not
    /// changed.
    ///
    /// On its own this covers the preflight's NFS holders provisionally (see
    /// [`DestroyPreflight::unresolved`]): a client that still holds state after
    /// the unlock, and is not named in [`Self::expire_nfs_clients`], stops the
    /// run with [`DestroyError::NfsStillHeld`] before anything is unmounted.
    pub unshare_nfs: bool,
    /// NFS clients to expire. Expiring drops **all** of a client's state on
    /// the server, not only the part on this dataset — the preflight lists the
    /// rest. A named client is expired only if it still holds state on the
    /// dataset after nfsd's unlock has been tried.
    ///
    /// Naming any client implies [`Self::unshare_nfs`]: the exports are
    /// withdrawn first. Either NFS remediation then makes the destroy try the
    /// unlock when the preflight found NFS state.
    pub expire_nfs_clients: Vec<NfsClientId>,
}

/// A step a destroy run completed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum CompletedStep {
    ReleasedHold {
        snapshot: String,
        tag: String,
    },
    UnsharedNfs {
        dataset: String,
        sharenfs: String,
    },
    /// nfsd released the state it held on the filesystem mounted at
    /// `mount_point`. `source` is what is mounted there.
    UnlockedNfs {
        source: String,
        mount_point: String,
    },
    /// The NFS unlock was skipped: the node's nfsd has no `unlock_filesystem`.
    NfsUnlockUnavailable,
    ExpiredNfsClient {
        client_id: NfsClientId,
    },
    /// `zfs unmount` of the dataset.
    Unmounted {
        dataset: String,
    },
    Destroyed {
        dataset: String,
    },
    VerifiedGone {
        dataset: String,
    },
}

impl fmt::Display for CompletedStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompletedStep::ReleasedHold { snapshot, tag } => {
                write!(f, "released hold {tag:?} on {snapshot}")
            }
            CompletedStep::UnsharedNfs { dataset, sharenfs } => write!(
                f,
                "unshared {dataset} (sharenfs={sharenfs:?}; re-share with `zfs share {dataset}`)"
            ),
            CompletedStep::UnlockedNfs {
                source,
                mount_point,
            } => write!(f, "released nfsd state on {source} (at {mount_point})"),
            CompletedStep::NfsUnlockUnavailable => write!(
                f,
                "skipped the NFS unlock: this node's nfsd has no {NFSD_UNLOCK_FILESYSTEM}"
            ),
            CompletedStep::ExpiredNfsClient { client_id } => {
                write!(f, "expired NFS client {client_id}")
            }
            CompletedStep::Unmounted { dataset } => write!(f, "unmounted {dataset}"),
            CompletedStep::Destroyed { dataset } => write!(f, "destroyed {dataset}"),
            CompletedStep::VerifiedGone { dataset } => write!(f, "verified {dataset} is gone"),
        }
    }
}

/// The nfsd file the unlock writes to, named in messages.
const NFSD_UNLOCK_FILESYSTEM: &str = "/proc/fs/nfsd/unlock_filesystem";

/// Render completed steps for an error message.
fn steps(steps: &[CompletedStep]) -> String {
    if steps.is_empty() {
        return "none".to_string();
    }
    steps
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

fn blockers(list: &[Blocker]) -> String {
    list.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Render NFS client ids for an error message.
fn client_ids(ids: &[NfsClientId]) -> String {
    ids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// What became of nfsd's unlock in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfsUnlock {
    /// The helper released the state on every mounted filesystem of the
    /// hierarchy.
    Ran,
    /// The node's nfsd has no `unlock_filesystem`; nothing was released.
    Unavailable,
}

/// Render an NFS client for an error message: its id, then whatever of its
/// name and address nfsd reported.
fn client_label(h: &NfsClientHold) -> String {
    let who: Vec<&str> = [h.name.as_deref(), h.address.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    if who.is_empty() {
        h.client_id.to_string()
    } else {
        format!("{} ({})", h.client_id, who.join(", "))
    }
}

/// [`DestroyError::NfsStillHeld`]'s message: who still holds state, and
/// exactly which NFS remediations ran.
fn still_held_message(
    dataset: &str,
    clients: &[NfsClientHold],
    unlock: NfsUnlock,
    expired: &[NfsClientId],
    not_named: &[NfsClientId],
    completed: &[CompletedStep],
) -> String {
    let held = clients
        .iter()
        .map(client_label)
        .collect::<Vec<_>>()
        .join(", ");
    let unlock = match unlock {
        NfsUnlock::Ran => "nfsd's unlock_filesystem was written".to_string(),
        NfsUnlock::Unavailable => {
            format!("the unlock was skipped (this node's nfsd has no {NFSD_UNLOCK_FILESYSTEM})")
        }
    };
    let expiry = if expired.is_empty() {
        "no client was expired".to_string()
    } else {
        format!("expired client(s) {}", client_ids(expired))
    };
    let hint = if not_named.is_empty() {
        String::new()
    } else {
        format!(
            "; to expire client(s) {}, name them in expire_nfs_clients (expiring drops all of a \
             client's state on the server)",
            client_ids(not_named)
        )
    };
    format!(
        "NFS clients still hold state on {dataset}: {held}; {unlock}; {expiry}{hint}; nothing \
         was unmounted or destroyed (completed: {})",
        steps(completed)
    )
}

/// A completed destroy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DestroyOutcome {
    pub dataset: String,
    pub steps: Vec<CompletedStep>,
    /// What the dry run said would be destroyed.
    pub destroyed: Vec<String>,
}

/// Why a destroy did not complete.
#[derive(Debug, thiserror::Error)]
pub enum DestroyError {
    /// Nothing was changed: the guard refused, the dataset does not exist,
    /// the preflight could not be read, or the destroy's locks could not be
    /// taken.
    #[error(transparent)]
    Fs(#[from] FsError),

    /// Nothing was changed: the target is a pool's root dataset.
    #[error(
        "refusing to destroy {dataset}: it is a pool's root dataset, and zfs destroy -r would \
         destroy everything under it and leave the root in place; destroy a pool with `zpool \
         destroy`"
    )]
    PoolRoot { dataset: String },

    /// Nothing was changed: the fresh preflight found blockers no requested
    /// remediation covers.
    #[error(
        "refusing to destroy {dataset}: {} unresolved blocker(s): {}",
        unresolved.len(),
        blockers(unresolved)
    )]
    Blocked {
        dataset: String,
        unresolved: Vec<Blocker>,
    },

    /// A requested remediation names something the fresh preflight did not
    /// find, the hierarchy grew a dataset the run's locks do not cover, or an
    /// NFS client id that, re-read during the run, belongs to a different
    /// client than the preflight saw. Nothing was destroyed; the steps before
    /// the refusal (an unshare, an unlock) are in `completed`, empty when the
    /// refusal came before any of them.
    #[error(
        "refusing to destroy {dataset}: {message}; nothing was destroyed (completed: {})",
        steps(completed)
    )]
    StaleRequest {
        dataset: String,
        message: String,
        completed: Vec<CompletedStep>,
    },

    /// A remediation step failed; nothing was destroyed.
    #[error(
        "{step} failed while preparing to destroy {dataset}; nothing was destroyed \
         (completed: {}): {source}",
        steps(completed)
    )]
    Remediation {
        dataset: String,
        step: String,
        completed: Vec<CompletedStep>,
        #[source]
        source: Box<FsError>,
    },

    /// nfsd still reports state on the dataset after the NFS remediations
    /// that ran; nothing was unmounted or destroyed. `unlock` says whether
    /// the unlock ran, `expired` which clients this run expired, and
    /// `not_named` the clients still holding state that the request did not
    /// name in [`DestroyOptions::expire_nfs_clients`] — when there are any,
    /// nothing was expired.
    #[error(
        "{}",
        still_held_message(dataset, clients, *unlock, expired, not_named, completed)
    )]
    NfsStillHeld {
        dataset: String,
        clients: Vec<NfsClientHold>,
        unlock: NfsUnlock,
        expired: Vec<NfsClientId>,
        not_named: Vec<NfsClientId>,
        completed: Vec<CompletedStep>,
    },

    /// `zfs unmount` failed; `zfs destroy` was not run and nothing was
    /// destroyed.
    #[error(
        "zfs unmount {target} failed while destroying {dataset}; zfs destroy was not run and \
         nothing was destroyed (completed: {}): {source}",
        steps(completed)
    )]
    Unmount {
        dataset: String,
        target: String,
        completed: Vec<CompletedStep>,
        #[source]
        source: Box<FsError>,
    },

    /// The unmount step succeeded but part of the hierarchy is still mounted,
    /// in the host namespace or another; `zfs destroy` was not run and nothing
    /// was destroyed. `survivors` says what holds it.
    #[error(
        "{dataset} is still mounted after the unmount step: {}; zfs destroy was not run and \
         nothing was destroyed (completed: {})",
        blockers(survivors),
        steps(completed)
    )]
    StillMounted {
        dataset: String,
        survivors: Vec<Blocker>,
        completed: Vec<CompletedStep>,
    },

    /// The node helper refused `zfs.destroy` on its own pre-destroy checks —
    /// a lock the run's session does not hold, a hold or a mount it still
    /// finds, a hierarchy that changed — before destroying anything.
    #[error(
        "the node refused zfs destroy -r {dataset} before destroying anything; nothing was \
         destroyed (completed: {}): {source}",
        steps(completed)
    )]
    Refused {
        dataset: String,
        completed: Vec<CompletedStep>,
        #[source]
        source: Box<FsError>,
    },

    /// `zfs destroy -r` failed after the pre-destroy checks passed. ZFS
    /// destroys snapshots and descendants before the dataset itself, so some
    /// may already be gone.
    #[error(
        "zfs destroy -r {dataset} failed after the pre-destroy checks passed; snapshots or descendant \
         datasets may already be gone — check `zfs list -t all -r {dataset}` before retrying \
         (completed: {}): {source}",
        steps(completed)
    )]
    Destroy {
        dataset: String,
        completed: Vec<CompletedStep>,
        #[source]
        source: Box<FsError>,
    },

    /// `zfs destroy -r` reported success but the dataset is still listed.
    #[error(
        "{dataset} is still present after zfs destroy -r reported success; check it by hand \
         (completed: {})",
        steps(completed)
    )]
    StillPresent {
        dataset: String,
        completed: Vec<CompletedStep>,
    },

    /// The post-destroy check could not be made.
    #[error(
        "could not verify that {dataset} is gone after zfs destroy -r succeeded (completed: \
         {}): {source}",
        steps(completed)
    )]
    Verify {
        dataset: String,
        completed: Vec<CompletedStep>,
        #[source]
        source: Box<FsError>,
    },
}

/// The node a failure says could not be reached: a transport cause kept as
/// an [`SshError`], or a helper call that classified as
/// [`HlError::Unreachable`].
fn unreachable_node(e: &FsError) -> Option<(&str, bool)> {
    match e {
        FsError::Helper { source, .. } => match source.as_ref() {
            HlError::Unreachable {
                node,
                outcome_unknown,
                ..
            } => Some((node, *outcome_unknown)),
            _ => None,
        },
        other => match other.ssh_source() {
            Some(SshError::Connection { node, .. } | SshError::Timeout { node }) => {
                Some((node, false))
            }
            _ => None,
        },
    }
}

impl DestroyError {
    /// The steps completed before the failure; empty when nothing changed.
    pub fn completed(&self) -> &[CompletedStep] {
        match self {
            DestroyError::Remediation { completed, .. }
            | DestroyError::StaleRequest { completed, .. }
            | DestroyError::NfsStillHeld { completed, .. }
            | DestroyError::Unmount { completed, .. }
            | DestroyError::StillMounted { completed, .. }
            | DestroyError::Refused { completed, .. }
            | DestroyError::Destroy { completed, .. }
            | DestroyError::StillPresent { completed, .. }
            | DestroyError::Verify { completed, .. } => completed,
            _ => &[],
        }
    }

    /// The blockers behind a refusal: the unresolved ones of a
    /// [`DestroyError::Blocked`], what is still mounted after a
    /// [`DestroyError::StillMounted`]; empty for every other failure.
    pub fn blockers(&self) -> &[Blocker] {
        match self {
            DestroyError::Blocked {
                unresolved: blockers,
                ..
            }
            | DestroyError::StillMounted {
                survivors: blockers,
                ..
            } => blockers,
            _ => &[],
        }
    }

    /// The filesystem-layer cause, when there is one.
    fn fs_source(&self) -> Option<&FsError> {
        match self {
            DestroyError::Fs(e) => Some(e),
            DestroyError::Remediation { source: e, .. }
            | DestroyError::Unmount { source: e, .. }
            | DestroyError::Refused { source: e, .. }
            | DestroyError::Destroy { source: e, .. }
            | DestroyError::Verify { source: e, .. } => Some(e),
            _ => None,
        }
    }

    /// The typed transport cause, when there is one.
    pub fn ssh_source(&self) -> Option<&SshError> {
        self.fs_source().and_then(FsError::ssh_source)
    }

    /// The helper call's error a failed step carries, when there is one.
    pub fn helper_cause(&self) -> Option<&HlError> {
        match self.fs_source()? {
            FsError::Helper { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// The edge where a destroy failure becomes an [`HlError`].
///
/// - A failure before anything changed keeps the class of its cause: a guard
///   refusal is [`HlError::Denied`], a missing dataset [`HlError::NotFound`],
///   a lock another holder has [`HlError::Locked`].
/// - A pool root is [`HlError::InvalidInput`].
/// - A node that could not be reached is [`HlError::Unreachable`], with the
///   whole message (including completed steps) and the transport's own reason
///   kept, and its `outcome_unknown`: a connection lost mid-step leaves that
///   step's effect unknown.
/// - Everything else is [`HlError::Destroy`], the [`DestroyError`] kept
///   whole: its steps, its blockers and its step's typed cause.
impl From<DestroyError> for HlError {
    fn from(e: DestroyError) -> Self {
        match e {
            DestroyError::Fs(FsError::Denied(message)) => HlError::denied(message),
            DestroyError::Fs(FsError::NotFound(message)) => HlError::not_found(message),
            DestroyError::Fs(fs) => fs.into(),
            DestroyError::PoolRoot { .. } => HlError::InvalidInput {
                message: e.to_string(),
            },
            other => match other.fs_source().and_then(unreachable_node) {
                Some((node, outcome_unknown)) => HlError::Unreachable {
                    node: node.to_string(),
                    message: error_chain(&other),
                    outcome_unknown,
                },
                None => HlError::Destroy(Box::new(other)),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// The helper connection
// ---------------------------------------------------------------------------

/// Where a destroy's reads and steps go: the node's helper, outside the
/// destroy's lock session (the preflight-only tool, the lock set) or inside
/// it (everything the destroy itself does).
enum Conn {
    Client(PrivClient),
    Session(Box<PrivSession>),
}

impl Conn {
    async fn call<O: Op>(&mut self, params: &O::Params) -> Result<O::Result, HlError> {
        match self {
            Conn::Client(c) => c.call::<O>(params).await,
            Conn::Session(s) => s.call::<O>(params).await,
        }
    }
}

/// Is `e` the helper declining the request — a policy refusal, a conflict it
/// found, a lock it could not take or does not see held, a command that
/// failed — as opposed to a failure to ask it at all?
fn is_refusal(e: &HlError) -> bool {
    match e {
        HlError::Denied { .. } | HlError::Locked { .. } => true,
        HlError::Helper { error, .. } => matches!(
            error.kind,
            ErrorKind::Conflict | ErrorKind::CommandFailed | ErrorKind::LockViolation
        ),
        _ => false,
    }
}

/// Did the helper decline `zfs.destroy` before destroying anything? Its
/// session check, its holds and mounts check and its dry-run tripwire all
/// run before `zfs destroy -r`; a failure of the command itself is
/// `command_failed`, which may come after snapshots are gone.
fn refused_before_destroying(e: &HlError) -> bool {
    match e {
        HlError::Denied { .. } | HlError::NotFound { .. } | HlError::Locked { .. } => true,
        HlError::Helper { error, .. } => {
            matches!(error.kind, ErrorKind::Conflict | ErrorKind::LockViolation)
        }
        _ => false,
    }
}

/// `name` as the helper takes a dataset. Every name this module sends is one
/// the helper itself listed, or the caller's already-parsed target.
fn wire_dataset(name: &str) -> Result<Dataset, FsError> {
    Dataset::parse(name).map_err(|e| FsError::Parse(e.to_string()))
}

// ---------------------------------------------------------------------------
// Pieces shared by the preflight and the destroy
// ---------------------------------------------------------------------------

/// Are two sightings of an nfsd client id the same client? nfsd reuses
/// directory ids, so the id alone does not say; the boot-unique `clientid`,
/// the name and the address together do.
fn same_client(a: &NfsClientHold, b: &NfsClientHold) -> bool {
    a.client_id == b.client_id
        && a.clientid == b.clientid
        && a.name == b.name
        && a.address == b.address
}

/// The mounts of the devices NFS clients hold state on that have no mount
/// point the unlock could be given: every mount of the device has another
/// stacked over it ([`DatasetMount::covered`]), and the kernel resolves the
/// path it is given to what covers it. nfsd releases state by superblock, so
/// one uncovered mount of a device is enough.
fn uncoverable(mounts: &[DatasetMount], holders: &[NfsClientHold]) -> Vec<DatasetMount> {
    let held: BTreeSet<DevId> = holders
        .iter()
        .flat_map(|h| h.held.iter().filter_map(|s| s.dev))
        .collect();
    let reachable: BTreeSet<DevId> = mounts
        .iter()
        .filter(|m| held.contains(&m.dev) && !m.covered)
        .map(|m| m.dev)
        .collect();
    mounts
        .iter()
        .filter(|m| held.contains(&m.dev) && !reachable.contains(&m.dev))
        .cloned()
        .collect()
}

/// The distinct devices of `mounts`, sorted.
fn devices(mounts: &[DatasetMount]) -> Vec<DevId> {
    let mut devs: Vec<DevId> = mounts.iter().map(|m| m.dev).collect();
    devs.sort_unstable();
    devs.dedup();
    devs
}

/// How many components a mount point path has.
fn mount_depth(path: &str) -> usize {
    path.split('/').filter(|c| !c.is_empty()).count()
}

/// The filesystems to hand to `zfs.unmount`, in order: every mounted
/// filesystem of the hierarchy except a `mountpoint=legacy` one (which `zfs
/// unmount` refuses, and the preflight reports as [`Blocker::LegacyMount`]),
/// deepest mount point first, ties broken by dataset name.
///
/// Each is named on its own. `zfs unmount <dataset>` is not relied on to take
/// a mounted descendant down with it — one with a locally set `mountpoint`
/// can stay mounted — so a descendant left to its parent's unmount could
/// survive to the re-check. A descendant an earlier unmount did take down is
/// "not currently mounted" when its turn comes, which the helper takes as
/// done. Deepest mount point first, because a filesystem cannot be unmounted
/// while another is mounted beneath its mount point, and the dataset
/// hierarchy and the mount point hierarchy need not agree.
fn unmount_order(datasets: &[SubtreeDataset]) -> Vec<&SubtreeDataset> {
    let mut mounted: Vec<&SubtreeDataset> = datasets
        .iter()
        .filter(|d| d.kind == "filesystem" && d.mounted && d.mountpoint != "legacy")
        .collect();
    mounted.sort_by(|a, b| {
        mount_depth(&b.mountpoint)
            .cmp(&mount_depth(&a.mountpoint))
            .then_with(|| a.name.cmp(&b.name))
    });
    mounted
}

/// ZFS's own mount of a snapshot, under its filesystem's `.zfs/snapshot/`. ZFS
/// manages it: it expires by itself, and destroying the snapshot unmounts it
/// first. It is not something the operator has to take down.
fn is_snapshot_automount(m: &DatasetMount) -> bool {
    m.source.contains('@') && m.mount_point.contains("/.zfs/snapshot/")
}

/// The host mounts of the hierarchy that are not a dataset's own: a second
/// mount of a dataset, a snapshot mounted by hand. `zfs unmount` removes one
/// mount of a dataset, so these are still there afterwards.
///
/// A mount is a dataset's own when its source is a listed mounted filesystem
/// and its mount point is that filesystem's `mountpoint` (any, for `legacy`,
/// which is a [`Blocker::LegacyMount`] already). A snapshot automount is
/// ZFS's own ([`is_snapshot_automount`]).
fn stray_mounts<'a>(
    datasets: &[SubtreeDataset],
    mounts: &'a [DatasetMount],
) -> Vec<&'a DatasetMount> {
    let mounted: HashMap<&str, &SubtreeDataset> = datasets
        .iter()
        .filter(|d| d.kind == "filesystem" && d.mounted)
        .map(|d| (d.name.as_str(), d))
        .collect();
    mounts
        .iter()
        .filter(|m| {
            let own = mounted
                .get(m.source.as_str())
                .is_some_and(|d| d.mountpoint == "legacy" || d.mountpoint == m.mount_point);
            !own && !is_snapshot_automount(m)
        })
        .collect()
}

fn host_mount_blocker(m: &DatasetMount) -> Blocker {
    Blocker::HostMount {
        source: m.source.clone(),
        mount_point: m.mount_point.clone(),
    }
}

/// The blocker a holder is reported as.
fn holder_blocker(h: &MountHolder) -> Blocker {
    match &h.container {
        Some(c) => Blocker::ContainerHolder {
            container: c.name.clone(),
            container_id: c.id.clone(),
            pid: h.pid,
            comm: h.comm.clone(),
            mnt_ns: h.mnt_ns,
            namespace_mount: h.namespace_mount,
            independent_mount: h.independent_mount,
            open_reference: h.open_reference,
        },
        None => Blocker::NamespaceHolder {
            class: h.class,
            pid: h.pid,
            comm: h.comm.clone(),
            mnt_ns: h.mnt_ns,
            namespace_mount: h.namespace_mount,
            independent_mount: h.independent_mount,
            open_reference: h.open_reference,
        },
    }
}

/// A step before the destroy failed; nothing was destroyed.
fn remediation(
    dataset: &str,
    step: String,
    completed: Vec<CompletedStep>,
    source: FsError,
) -> DestroyError {
    DestroyError::Remediation {
        dataset: dataset.to_string(),
        step,
        completed,
        source: Box::new(source),
    }
}

// ---------------------------------------------------------------------------
// ZfsManager
// ---------------------------------------------------------------------------

impl ZfsManager {
    /// Read-only destroy preflight for `dataset` (see the module docs). It
    /// takes no lock.
    ///
    /// # Errors
    /// - [`FsError::Denied`] if the guard will not let `dataset` be named.
    /// - [`FsError::Helper`] (class kept: `not_found` for a dataset that does
    ///   not exist, `unreachable` for a node that is down) when a read fails.
    /// - [`FsError::Parse`] for a helper answer this code does not model.
    ///
    /// All as [`DestroyError::Fs`], so the preflight and the destroy end in
    /// the same [`HlError`] for the same fault. A guard refusal to *destroy*
    /// is not an error here; it is a [`Blocker::GuardDenied`] in the report.
    pub async fn dataset_destroy_preflight(
        &self,
        dataset: &DatasetName,
    ) -> Result<DestroyPreflight, DestroyError> {
        let root = DatasetId::from_name(dataset.clone(), self.guard())?;
        let mut conn = Conn::Client(self.client());
        Ok(self.preflight(&mut conn, &root).await?)
    }

    /// The host namespace's ZFS mounts of `root`, of a descendant, or of a
    /// snapshot of either, each marked with whether another mount of the
    /// whole table covers it. A mount of a dataset the policy hides is not
    /// reported.
    async fn host_mounts(&self, conn: &mut Conn, root: &str) -> Result<Vec<DatasetMount>, FsError> {
        let r = conn
            .call::<ProcMounts>(&ProcMountsParams {
                fs_type: FsTypeFilter::Zfs,
            })
            .await
            .map_err(|e| FsError::zfs_call("Failed to read the mount table", e))?;
        r.mounts
            .into_iter()
            .filter(|m| m.fs_type == "zfs" && source_within(&m.source, root))
            .filter(|m| self.guard().shows_dataset_name(&m.source))
            .map(|m| {
                Ok(DatasetMount {
                    dev: DevId::parse_decimal(&m.dev)?,
                    source: m.source,
                    mount_point: m.mount_point,
                    covered: m.covered,
                })
            })
            .collect()
    }

    /// nfsd's clients holding state on `devs`.
    async fn nfs_holding(
        &self,
        conn: &mut Conn,
        devs: &[DevId],
    ) -> Result<(bool, BTreeMap<NfsClientId, NfsClientHold>), FsError> {
        let r = conn
            .call::<NfsdClients>(&NoParams {})
            .await
            .map_err(|e| FsError::zfs_call("Failed to read NFSv4 client state", e))?;
        let scan = NfsScan::from_result(r)?;
        Ok((
            scan.available,
            holds_on(&scan.clients, devs)
                .into_iter()
                .map(|h| (h.client_id, h))
                .collect(),
        ))
    }

    /// The mount-namespace holders of `root`.
    async fn holders(&self, conn: &mut Conn, root: &str) -> Result<HolderScan, FsError> {
        let r = conn
            .call::<ProcMountHolders>(&DatasetParams {
                dataset: wire_dataset(root)?,
            })
            .await
            .map_err(|e| FsError::zfs_call(format!("Failed to read the holders of {root}"), e))?;
        Ok(HolderScan::from_result(r))
    }

    async fn preflight(
        &self,
        conn: &mut Conn,
        root: &DatasetId,
    ) -> Result<DestroyPreflight, FsError> {
        let guard = self.guard();
        let root_name = root.token_for(guard, Operation::Read)?.to_string();
        let wire_root = Dataset::from(root.name().clone());
        let mut blockers = Vec::new();
        if root.name().depth() == 1 {
            blockers.push(Blocker::PoolRoot {
                dataset: root_name.clone(),
            });
        }

        // 1. The hierarchy, every member guard-evaluated for Destroy.
        let listed = conn
            .call::<ZfsList>(&ZfsListParams {
                root: wire_root.clone(),
                depth: ListDepth::Recursive,
                view: ListView::Hierarchy,
            })
            .await
            .map_err(|e| FsError::zfs_call(format!("Failed to list {root_name}"), e))?;
        if listed.rows.first().map(|r| r.name.as_str()) != Some(root_name.as_str()) {
            return Err(FsError::Parse(format!(
                "zfs.list of {root_name} did not list {root_name} first"
            )));
        }
        let mut datasets = Vec::new();
        let mut hidden = usize::try_from(listed.hidden).unwrap_or(usize::MAX);
        let mut hidden_reason = (hidden > 0).then(|| "the node's policy hides them".to_string());
        for row in listed.rows {
            if !source_within(&row.name, &root_name) || row.name.contains('@') {
                return Err(FsError::Parse(format!(
                    "zfs.list of {root_name} returned {:?}, which is not in its hierarchy",
                    row.name
                )));
            }
            let name = DatasetName::parse(&row.name).map_err(|e| {
                FsError::Parse(format!("unparseable dataset name {:?}: {e}", row.name))
            })?;
            if let Outcome::Refused(reason) | Outcome::Skipped(reason) =
                guard.apply(Target::Dataset(&name), Operation::Read)
            {
                hidden += 1;
                hidden_reason.get_or_insert_with(|| reason.source.to_string());
                continue;
            }
            if let Outcome::Refused(reason) | Outcome::Skipped(reason) =
                guard.apply(Target::Dataset(&name), Operation::Destroy)
            {
                blockers.push(Blocker::GuardDenied {
                    dataset: Some(row.name.clone()),
                    count: 1,
                    reason: reason.to_string(),
                });
            }
            let origin = if row.origin_hidden
                || row
                    .origin
                    .as_deref()
                    .is_some_and(|origin| !guard.shows_dataset_name(origin))
            {
                Some(HIDDEN.to_string())
            } else {
                row.origin
            };
            let ds = SubtreeDataset {
                kind: match row.kind {
                    Some(DatasetType::Volume) => "volume",
                    _ => "filesystem",
                }
                .to_string(),
                mountpoint: row.mountpoint.unwrap_or_else(|| "-".to_string()),
                mounted: row.mounted.unwrap_or(false),
                sharenfs: row.sharenfs.unwrap_or_else(|| "-".to_string()),
                origin,
                name: row.name,
            };
            if ds.kind == "filesystem" && ds.mounted && ds.mountpoint == "legacy" {
                blockers.push(Blocker::LegacyMount {
                    dataset: ds.name.clone(),
                });
            }
            datasets.push(ds);
        }
        if hidden > 0 {
            blockers.push(Blocker::GuardDenied {
                dataset: None,
                count: hidden,
                reason: format!(
                    "{} — zfs destroy -r would destroy them too",
                    hidden_reason.unwrap_or_default()
                ),
            });
        }

        // 2. Snapshots, with hold counts and clones.
        let listed = conn
            .call::<ZfsSnapshots>(&ZfsSnapshotsParams {
                root: wire_root.clone(),
                recursive: true,
                prefix: None,
            })
            .await
            .map_err(|e| {
                FsError::zfs_call(format!("Failed to list snapshots of {root_name}"), e)
            })?;
        let mut snapshots = Vec::new();
        let mut held: Vec<SnapshotName> = Vec::new();
        for s in listed.snapshots {
            let name = s.name.to_string();
            if !guard.shows_dataset_name(&name) {
                continue;
            }
            let mut clones = Vec::new();
            for clone in s.clones {
                let outside = !source_within(&clone, &root_name);
                let clone = if guard.shows_dataset_name(&clone) {
                    clone
                } else {
                    HIDDEN.to_string()
                };
                if outside {
                    blockers.push(Blocker::Clone {
                        snapshot: name.clone(),
                        clone: clone.clone(),
                    });
                }
                clones.push(clone);
            }
            // A clone the policy hides may be outside the hierarchy; inside
            // it, its dataset is hidden and refuses the destroy already.
            for _ in 0..s.clones_hidden {
                blockers.push(Blocker::Clone {
                    snapshot: name.clone(),
                    clone: HIDDEN.to_string(),
                });
                clones.push(HIDDEN.to_string());
            }
            if s.userrefs > 0 {
                held.push(s.name);
            }
            snapshots.push(SubtreeSnapshot {
                name,
                userrefs: s.userrefs,
                clones,
            });
        }

        // 3. Holds, for the snapshots that have any.
        let mut holds = Vec::new();
        for chunk in held.chunks(HOLDS_MAX) {
            let rows = conn
                .call::<ZfsHolds>(&ZfsHoldsParams {
                    snapshots: chunk.to_vec(),
                })
                .await
                .map_err(|e| {
                    FsError::zfs_call(format!("Failed to list holds under {root_name}"), e)
                })?;
            holds.extend(rows.into_iter().map(|h| SnapshotHold {
                snapshot: h.snapshot.to_string(),
                tag: h.tag,
                timestamp: h.timestamp,
            }));
        }
        for h in &holds {
            blockers.push(Blocker::Hold {
                snapshot: h.snapshot.clone(),
                tag: h.tag.clone(),
            });
        }

        // 4. Dry run, only when the guard would allow the real thing.
        let dry_run = match root.token_for(guard, Operation::Destroy) {
            Err(e) => DryRun {
                ok: false,
                error: Some(format!("not run: {e}")),
                ..DryRun::default()
            },
            Ok(_) => match conn
                .call::<ZfsDestroy>(&ZfsDestroyParams {
                    dataset: wire_root.clone(),
                    dry_run: true,
                })
                .await
            {
                Ok(r) => DryRun {
                    ok: true,
                    would_destroy: r
                        .would_destroy
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|n| guard.shows_dataset_name(n))
                        .collect(),
                    would_reclaim: r.reclaim,
                    error: None,
                },
                Err(e) if is_refusal(&e) => {
                    let error = e.to_string();
                    blockers.push(Blocker::DryRunFailed {
                        error: error.clone(),
                    });
                    DryRun {
                        ok: false,
                        error: Some(error),
                        ..DryRun::default()
                    }
                }
                Err(e) => {
                    return Err(FsError::zfs_call(
                        format!("Failed to dry-run the destroy of {root_name}"),
                        e,
                    ));
                }
            },
        };

        // 5. Host mounts and their devices.
        let mounts = self.host_mounts(conn, &root_name).await?;
        blockers.extend(
            stray_mounts(&datasets, &mounts)
                .into_iter()
                .map(host_mount_blocker),
        );
        let devs = devices(&mounts);

        // 6. NFSv4 state on those devices.
        let (available, holding) = self.nfs_holding(conn, &devs).await?;
        let nfs = NfsReport {
            available,
            holders: holding.into_values().collect(),
        };
        for h in &nfs.holders {
            blockers.push(Blocker::NfsDelegationHolder {
                client_id: h.client_id,
                name: h.name.clone(),
                address: h.address.clone(),
                held: h.held.len(),
                other: h.other.len(),
            });
        }
        blockers.extend(uncoverable(&mounts, &nfs.holders).into_iter().map(|m| {
            Blocker::MountCovered {
                dataset: m.source,
                mount_point: m.mount_point,
            }
        }));

        // 7. Mount-namespace and container holders.
        let holders = self.holders(conn, &root_name).await?;
        blockers.extend(
            holders
                .holders
                .iter()
                .filter(|h| h.blocks_destroy())
                .map(holder_blocker),
        );
        if holders.truncated {
            blockers.push(Blocker::HolderScanTruncated);
        }

        Ok(DestroyPreflight {
            dataset: root_name,
            datasets,
            snapshots,
            holds,
            dry_run,
            mounts,
            nfs,
            holders,
            blockers,
        })
    }

    /// The `lock.session` keys of a destroy of `root` (§9.3): exactly the set
    /// the helper's `zfs.destroy` will require its session to hold, as the
    /// helper computes it now (`zfs.destroy_keys`). Read without a lock; a
    /// dataset or project that appears before the destroy makes the helper's
    /// own re-check refuse it before anything is destroyed.
    async fn lock_keys(&self, root: &DatasetName) -> Result<Vec<LockKey>, FsError> {
        self.client()
            .call::<ZfsDestroyKeys>(&DatasetParams {
                dataset: Dataset::from(root.clone()),
            })
            .await
            .map(|r| r.keys)
            .map_err(|e| FsError::zfs_call(format!("Failed to read the lock set of {root}"), e))
    }

    /// Destroy `dataset` and its hierarchy (`zfs destroy -r`), performing the
    /// remediations in `opts` first (see the module docs for the sequence).
    ///
    /// # Errors
    /// See [`DestroyError`]: every variant says whether anything was changed
    /// and carries the steps that were.
    pub async fn destroy_dataset(
        &self,
        dataset: &DatasetName,
        opts: &DestroyOptions,
    ) -> Result<DestroyOutcome, DestroyError> {
        let guard = self.guard();
        let root = DatasetId::from_name(dataset.clone(), guard)?;
        // Before any call: a refused destroy costs nothing.
        root.token_for(guard, Operation::Destroy)?;
        if root.name().depth() == 1 {
            return Err(DestroyError::PoolRoot {
                dataset: root.name().to_string(),
            });
        }

        // The lock set, then one session holding it for the whole run.
        let client = self.client();
        let keys = self.lock_keys(root.name()).await?;
        let keyed: BTreeSet<String> = keys
            .iter()
            .filter(|k| k.kind == LockKind::Dataset && k.mode == LockMode::Ex)
            .map(|k| k.name.clone())
            .collect();
        self.emit_step(&format!("Locking {dataset} ({} keys)", keys.len()));
        let session = client
            .session(keys, LOCK_WAIT_MS, self.lock_holder().clone())
            .await
            .map_err(|e| {
                FsError::zfs_call(format!("Failed to lock {dataset} for the destroy"), e)
            })?;
        let mut conn = Conn::Session(Box::new(session));

        let pre = self.preflight(&mut conn, &root).await?;
        let name = pre.dataset.clone();

        // Re-verify every requested remediation against the fresh scan.
        let stale = |message: String| DestroyError::StaleRequest {
            dataset: name.clone(),
            message,
            completed: Vec::new(),
        };
        if let Some(d) = pre.datasets.iter().find(|d| !keyed.contains(&d.name)) {
            return Err(stale(format!(
                "{} appeared in the hierarchy after its locks were computed",
                d.name
            )));
        }
        let found_holds: BTreeSet<(&str, &str)> = pre
            .holds
            .iter()
            .map(|h| (h.snapshot.as_str(), h.tag.as_str()))
            .collect();
        for h in &opts.release_holds {
            if !found_holds.contains(&(h.snapshot.as_str(), h.tag.as_str())) {
                return Err(stale(format!(
                    "hold {:?} on {} is not among the holds the preflight just found",
                    h.tag, h.snapshot
                )));
            }
        }
        // The clients as this call's preflight saw them: a later scan that
        // finds one of these ids is checked against this identity.
        let first_seen: BTreeMap<NfsClientId, &NfsClientHold> =
            pre.nfs.holders.iter().map(|h| (h.client_id, h)).collect();
        for id in &opts.expire_nfs_clients {
            if !first_seen.contains_key(id) {
                return Err(stale(format!(
                    "NFS client {id} does not hold state on {name} in the preflight just taken; \
                     client ids are re-read on every run"
                )));
            }
        }
        let wanted_holds: BTreeSet<(&str, &str)> = opts
            .release_holds
            .iter()
            .map(|h| (h.snapshot.as_str(), h.tag.as_str()))
            .collect();
        let expire_ids: BTreeSet<NfsClientId> = opts.expire_nfs_clients.iter().copied().collect();
        let unresolved = pre.unresolved(opts);
        if !unresolved.is_empty() {
            return Err(DestroyError::Blocked {
                dataset: name,
                unresolved,
            });
        }

        // Build every request — and make every guard evaluation — up front.
        // Each value comes from what the preflight enumerated, never from the
        // request: the request only selects among them.
        let mut releases = Vec::new();
        for h in pre
            .holds
            .iter()
            .filter(|h| wanted_holds.contains(&(h.snapshot.as_str(), h.tag.as_str())))
        {
            let snapshot =
                SnapshotName::parse(&h.snapshot).map_err(|e| FsError::Parse(e.to_string()))?;
            guard.permits(Target::Dataset(snapshot.dataset()), Operation::Destroy)?;
            let tag = hlctrl_priv::proto::zfs_ops::HoldTag::parse(&h.tag)
                .map_err(|e| FsError::Parse(e.to_string()))?;
            releases.push((h, ZfsReleaseParams { snapshot, tag }));
        }
        // Naming clients to expire implies the unshare: nfsd releases a
        // delegation on the unlock only once the filesystem is no longer
        // exported, and the unlock is the less disruptive path than expiring
        // the client.
        let unshare_first = opts.unshare_nfs || !opts.expire_nfs_clients.is_empty();
        let mut unshares = Vec::new();
        if unshare_first {
            for ds in pre.datasets.iter().filter(|d| {
                d.kind == "filesystem" && d.mounted && !matches!(d.sharenfs.as_str(), "off" | "-")
            }) {
                let id = DatasetId::parse(&ds.name, guard)?;
                id.token_for(guard, Operation::Destroy)?;
                unshares.push((ds.name.clone(), wire_dataset(&ds.name)?));
            }
        }
        // The unlock comes with any NFS remediation the caller asked for, and
        // only when the preflight found state to release.
        let nfs_remediation = unshare_first && !pre.nfs.holders.is_empty();
        let mut unmounts = Vec::new();
        for ds in unmount_order(&pre.datasets) {
            let id = DatasetId::parse(&ds.name, guard)?;
            id.token_for(guard, Operation::Destroy)?;
            unmounts.push((ds.name.clone(), wire_dataset(&ds.name)?));
        }
        root.token_for(guard, Operation::Destroy)?;
        let wire_root = Dataset::from(root.name().clone());
        let devs = devices(&pre.mounts);

        let mut done: Vec<CompletedStep> = Vec::new();

        // Withdraw the NFS shares.
        for (ds, wire) in unshares {
            self.emit_step(&format!("Unsharing {ds}"));
            match conn
                .call::<ZfsUnshare>(&DatasetParams { dataset: wire })
                .await
            {
                Ok(r) => done.push(CompletedStep::UnsharedNfs {
                    dataset: ds,
                    sharenfs: r.previous_sharenfs,
                }),
                Err(e) => {
                    return Err(remediation(
                        &name,
                        format!("unshare of {ds}"),
                        done,
                        FsError::zfs_call(format!("Failed to unshare {ds}"), e),
                    ));
                }
            }
        }

        // Release the NFS state: first per filesystem (the unlock), then — for
        // the named clients that still hold some — per client (the expiry),
        // re-reading after each; then make sure none still holds state on the
        // dataset.
        if nfs_remediation {
            self.emit_step(&format!("Releasing nfsd state on {name}"));
            let unlock_outcome = match conn
                .call::<NfsdUnlockFilesystem>(&DatasetParams {
                    dataset: wire_root.clone(),
                })
                .await
            {
                Ok(r) => {
                    for mount_point in r.unlocked {
                        let source = pre
                            .mounts
                            .iter()
                            .find(|m| m.mount_point == mount_point)
                            .map_or_else(|| HIDDEN.to_string(), |m| m.source.clone());
                        done.push(CompletedStep::UnlockedNfs {
                            source,
                            mount_point,
                        });
                    }
                    NfsUnlock::Ran
                }
                Err(HlError::Helper { error, .. }) if error.kind == ErrorKind::Unavailable => {
                    self.emit_info(&format!(
                        "  {NFSD_UNLOCK_FILESYSTEM} does not exist on this node; skipping the \
                         NFS unlock"
                    ));
                    done.push(CompletedStep::NfsUnlockUnavailable);
                    NfsUnlock::Unavailable
                }
                Err(e) => {
                    return Err(remediation(
                        &name,
                        format!("NFS unlock of {name}"),
                        done,
                        FsError::zfs_call(format!("Failed to release nfsd state on {name}"), e),
                    ));
                }
            };
            // What the unshare and the unlock left: the expiry decisions are
            // made on this, never on the preflight's reading.
            let mut holding = match self.nfs_holding(&mut conn, &devs).await {
                Ok((_, holding)) => holding,
                Err(source) => {
                    return Err(remediation(
                        &name,
                        "NFS re-scan after unlock".to_string(),
                        done,
                        source,
                    ));
                }
            };
            // A named id must still be the client the preflight showed: nfsd
            // reuses directory ids, and expiring one drops all its state.
            for (id, now) in holding.iter().filter(|(id, _)| expire_ids.contains(id)) {
                if let Some(before) = first_seen.get(id)
                    && !same_client(before, now)
                {
                    return Err(DestroyError::StaleRequest {
                        dataset: name,
                        message: format!(
                            "NFS client id {id} now belongs to {} (clientid {}), not to the \
                             {} (clientid {}) the preflight found; nothing was expired",
                            client_label(now),
                            now.clientid.as_deref().unwrap_or("unknown"),
                            client_label(before),
                            before.clientid.as_deref().unwrap_or("unknown"),
                        ),
                        completed: done,
                    });
                }
            }
            // A client nobody asked to expire is not expired; with one still
            // holding state the run cannot succeed, so it stops before the
            // named clients lose theirs.
            let not_named: Vec<NfsClientId> = holding
                .keys()
                .filter(|id| !expire_ids.contains(id))
                .copied()
                .collect();
            if !not_named.is_empty() {
                return Err(DestroyError::NfsStillHeld {
                    dataset: name,
                    clients: holding.into_values().collect(),
                    unlock: unlock_outcome,
                    expired: Vec::new(),
                    not_named,
                    completed: done,
                });
            }
            if !holding.is_empty() {
                // Every client still holding state is named: expire them.
                let mut expired = Vec::new();
                for id in expire_ids.iter().filter(|id| holding.contains_key(id)) {
                    self.emit_step(&format!("Expiring NFS client {id}"));
                    match conn
                        .call::<NfsdExpireClient>(&ExpireClientParams {
                            client_id: id.get(),
                            dataset: wire_root.clone(),
                        })
                        .await
                    {
                        Ok(_) => {
                            done.push(CompletedStep::ExpiredNfsClient { client_id: *id });
                            expired.push(*id);
                        }
                        // A client whose lease ran out since the re-read is
                        // gone; gone is what the expiry was for.
                        Err(HlError::NotFound { .. }) => {
                            self.emit_info(&format!(
                                "  NFS client {id} is already gone; nothing to expire"
                            ));
                        }
                        Err(e) => {
                            return Err(remediation(
                                &name,
                                format!("expiry of NFS client {id}"),
                                done,
                                FsError::zfs_call(format!("Failed to expire NFS client {id}"), e),
                            ));
                        }
                    }
                }
                holding = match self.nfs_holding(&mut conn, &devs).await {
                    Ok((_, holding)) => holding,
                    Err(source) => {
                        return Err(remediation(
                            &name,
                            "NFS re-scan after expiry".to_string(),
                            done,
                            source,
                        ));
                    }
                };
                if !holding.is_empty() {
                    let not_named = holding
                        .keys()
                        .filter(|id| !expire_ids.contains(id))
                        .copied()
                        .collect();
                    return Err(DestroyError::NfsStillHeld {
                        dataset: name,
                        clients: holding.into_values().collect(),
                        unlock: unlock_outcome,
                        expired,
                        not_named,
                        completed: done,
                    });
                }
            }
        }

        // Unmount, each its own step: a failure here leaves every snapshot.
        for (ds, wire) in unmounts {
            self.emit_step(&format!("Unmounting {ds}"));
            if let Err(e) = conn
                .call::<ZfsUnmount>(&DatasetParams { dataset: wire })
                .await
            {
                return Err(DestroyError::Unmount {
                    dataset: name,
                    target: ds.clone(),
                    completed: done,
                    source: Box::new(FsError::zfs_call(format!("Failed to unmount {ds}"), e)),
                });
            }
            done.push(CompletedStep::Unmounted { dataset: ds });
        }

        // Read what is mounted again. `zfs unmount` removed one mount of each
        // dataset and the kernel decides what else goes with it, so whether the
        // hierarchy is really unmounted is a question for the mount tables, not
        // for the preflight's guess. Anything still there — in the host
        // namespace or another — would make `zfs destroy -r` fail busy after
        // it had destroyed snapshots.
        self.emit_step(&format!("Checking that {name} is no longer mounted"));
        let host = match self.host_mounts(&mut conn, &name).await {
            Ok(host) => host,
            Err(source) => {
                return Err(remediation(
                    &name,
                    "re-check of the host's mounts after the unmount".to_string(),
                    done,
                    source,
                ));
            }
        };
        let scan = match self.holders(&mut conn, &name).await {
            Ok(scan) => scan,
            Err(source) => {
                return Err(remediation(
                    &name,
                    "re-check of the mount namespaces after the unmount".to_string(),
                    done,
                    source,
                ));
            }
        };
        let survivors: Vec<Blocker> = host
            .iter()
            .filter(|m| !is_snapshot_automount(m))
            .map(host_mount_blocker)
            .chain(scan.holders.iter().map(holder_blocker))
            .chain(scan.truncated.then_some(Blocker::HolderScanTruncated))
            .collect();
        if !survivors.is_empty() {
            return Err(DestroyError::StillMounted {
                dataset: name,
                survivors,
                completed: done,
            });
        }

        // Release the named holds: the last step that can still be undone.
        for (h, params) in releases {
            self.emit_step(&format!("Releasing hold {:?} on {}", h.tag, h.snapshot));
            if let Err(e) = conn.call::<ZfsRelease>(&params).await {
                return Err(remediation(
                    &name,
                    format!("release of hold {:?} on {}", h.tag, h.snapshot),
                    done,
                    FsError::zfs_call(
                        format!("Failed to release hold {:?} on {}", h.tag, h.snapshot),
                        e,
                    ),
                ));
            }
            done.push(CompletedStep::ReleasedHold {
                snapshot: h.snapshot.clone(),
                tag: h.tag.clone(),
            });
        }

        // Destroy.
        self.emit_step(&format!("Destroying {name} (zfs destroy -r)"));
        if let Err(e) = conn
            .call::<ZfsDestroy>(&ZfsDestroyParams {
                dataset: wire_root.clone(),
                dry_run: false,
            })
            .await
        {
            let refused = refused_before_destroying(&e);
            let source = Box::new(FsError::zfs_call(format!("Failed to destroy {name}"), e));
            return Err(if refused {
                DestroyError::Refused {
                    dataset: name,
                    completed: done,
                    source,
                }
            } else {
                DestroyError::Destroy {
                    dataset: name,
                    completed: done,
                    source,
                }
            });
        }
        done.push(CompletedStep::Destroyed {
            dataset: name.clone(),
        });

        // Verify.
        match conn
            .call::<ZfsList>(&ZfsListParams {
                root: wire_root,
                depth: ListDepth::Exact(ZfsDepthN::ZERO),
                view: ListView::Names,
            })
            .await
        {
            Err(HlError::NotFound { .. }) => {
                done.push(CompletedStep::VerifiedGone {
                    dataset: name.clone(),
                });
                self.emit_info(&format!("  Destroyed {name}"));
                Ok(DestroyOutcome {
                    dataset: name,
                    steps: done,
                    destroyed: pre.dry_run.would_destroy,
                })
            }
            Ok(_) => Err(DestroyError::StillPresent {
                dataset: name,
                completed: done,
            }),
            Err(e) => Err(DestroyError::Verify {
                completed: done,
                source: Box::new(FsError::zfs_call(format!("Failed to list {name}"), e)),
                dataset: name,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::HelperError;
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::ops::{Holder, HolderTool};
    use hlctrl_priv::proto::zfs_ops::{
        ContainerId, DatasetRow, Empty, HoldRow, HolderClass as WireClass, HolderRef,
        MountHolder as WireHolder, MountHoldersResult, NfsClient as WireClient,
        NfsState as WireState, NfsdClientsResult, ProcMountsResult, SnapshotRow, UnlockResult,
        ZfsDestroyKeysResult, ZfsDestroyResult, ZfsListResult, ZfsSnapshotsResult,
        ZfsUnshareResult,
    };

    use super::*;
    use crate::fs::guard::{Namespace, PathGuard};
    use crate::fs::testing::Hosts;
    use crate::priv_client::testing::{FakeHelper, policy};
    use crate::ssh::SshRunner;
    use hlctrl_priv::proto::zfs_ops::MountRow;

    // ── A fake node ─────────────────────────────────────────────────────────

    /// What the unlock does.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Unlock {
        /// Releases every state on the tree's devices.
        Releases,
        /// Runs and releases nothing.
        Insufficient,
        /// The node's nfsd has no `unlock_filesystem`.
        Unavailable,
        Fails,
    }

    /// A node as the helper sees it. Its handlers change it the way the real
    /// ops would: an unmount removes the dataset's mount, an expiry the
    /// client, a destroy the tree.
    #[derive(Debug, Clone)]
    struct Node {
        datasets: Vec<DatasetRow>,
        hidden: u32,
        /// Datasets `zfs.list`'s `names` view lists beyond `datasets`: a
        /// dataset the lock set saw and the hierarchy does not, or (negative)
        /// the other way round.
        names_extra: Vec<String>,
        names_missing: Vec<String>,
        snapshots: Vec<SnapshotRow>,
        holds: Vec<HoldRow>,
        mounts: Vec<MountRow>,
        clients: Vec<WireClient>,
        holders: Vec<WireHolder>,
        /// The project keys `zfs.destroy_keys` adds to the tree's.
        projects: Vec<&'static str>,
        unlock: Unlock,
        dry_run_error: Option<HelperError>,
        unshare_error: Option<HelperError>,
        unmount_error: Option<(String, HelperError)>,
        expire_error: Option<HelperError>,
        destroy_error: Option<HelperError>,
        verify_error: Option<HelperError>,
        /// Mount points an unmount leaves in place.
        sticky: Vec<String>,
        /// The holders stay after the unmount.
        holders_stay: bool,
        destroyed: bool,
        still_present: bool,
    }

    fn row(name: &str, mountpoint: &str, mounted: bool, sharenfs: &str) -> DatasetRow {
        DatasetRow {
            name: name.into(),
            kind: Some(DatasetType::Filesystem),
            mountpoint: Some(mountpoint.into()),
            mounted: Some(mounted),
            sharenfs: Some(sharenfs.into()),
            ..DatasetRow::default()
        }
    }

    fn snap(name: &str, userrefs: u64, clones: &[&str]) -> SnapshotRow {
        SnapshotRow {
            name: SnapshotName::parse(name).unwrap(),
            userrefs,
            clones: clones.iter().map(ToString::to_string).collect(),
            clones_hidden: 0,
            creation: 1,
            createtxg: 1,
        }
    }

    fn mount(id: u64, dev: &str, mount_point: &str, source: &str) -> MountRow {
        MountRow {
            mount_id: id,
            dev: dev.into(),
            root: "/".into(),
            mount_point: mount_point.into(),
            fs_type: "zfs".into(),
            source: source.into(),
            covered: false,
        }
    }

    fn client(id: u64, name: &str, states: &[(&str, &str)]) -> WireClient {
        WireClient {
            id,
            clientid: Some(format!("0x{id:x}")),
            name: Some(name.into()),
            address: Some("10.0.0.5:0".into()),
            states: states
                .iter()
                .map(|(kind, dev)| WireState {
                    dev: Some(dev.to_string()),
                    kind: Some(kind.to_string()),
                })
                .collect(),
        }
    }

    fn holder(pid: u32, ns: u64, refs: &[HolderRef], container: Option<&str>) -> WireHolder {
        WireHolder {
            pid,
            comm: format!("p{pid}"),
            class: WireClass::NsOnly,
            ns,
            container: container.map(|n| ContainerId {
                id: format!("{n}-id"),
                name: n.into(),
            }),
            refs: refs.to_vec(),
            // No propagation reported: a `mount` counts as independent.
            mounts: Vec::new(),
        }
    }

    /// `pool/app`, mounted at `/pool/app` on device `0:217`, one snapshot, no
    /// holds, nothing else holding it.
    fn app() -> Node {
        Node {
            datasets: vec![row("pool/app", "/pool/app", true, "off")],
            hidden: 0,
            names_extra: vec![],
            names_missing: vec![],
            snapshots: vec![snap("pool/app@s1", 0, &[])],
            holds: vec![],
            mounts: vec![
                mount(40, "0:217", "/pool/app", "pool/app"),
                mount(41, "0:30", "/other", "pool/other"),
            ],
            clients: vec![],
            holders: vec![],
            projects: vec![],
            unlock: Unlock::Releases,
            dry_run_error: None,
            unshare_error: None,
            unmount_error: None,
            expire_error: None,
            destroy_error: None,
            verify_error: None,
            sticky: vec![],
            holders_stay: false,
            destroyed: false,
            still_present: false,
        }
    }

    /// `app()` with a child `pool/app/db` at `/pool/app/db` (device `0:218`).
    fn tree() -> Node {
        let mut n = app();
        n.datasets
            .push(row("pool/app/db", "/pool/app/db", true, "off"));
        n.mounts
            .push(mount(42, "0:218", "/pool/app/db", "pool/app/db"));
        n
    }

    fn fs_section() -> FsSection {
        FsSection {
            allow_datasets: vec!["pool/*".into()],
            block_datasets: vec!["pool/app/locked".into()],
            ..Default::default()
        }
    }

    fn err(kind: ErrorKind, message: &str) -> HelperError {
        HelperError::new(kind, message)
    }

    /// The tree's (non-snapshot) mounts' devices.
    fn tree_devs(n: &Node) -> Vec<String> {
        n.mounts
            .iter()
            .filter(|m| source_within(&m.source, "pool/app") && !m.source.contains('@'))
            .map(|m| m.dev.clone())
            .collect()
    }

    /// A helper serving `node`, its policy rooting the docker projects at
    /// `/pool/docker`.
    fn serve(node: &Arc<Mutex<Node>>) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(&[("docker", "/pool/docker", true)], fs_section()));
        let n = node.clone();
        h.on::<ZfsList, _>(move |p| {
            let n = n.lock().unwrap();
            if n.destroyed && !n.still_present {
                if let Some(e) = &n.verify_error {
                    return Err(e.clone());
                }
                return Err(err(ErrorKind::NotFound, "dataset pool/app does not exist"));
            }
            let mut rows = n.datasets.clone();
            if p.view == ListView::Names {
                rows.retain(|r| !n.names_missing.contains(&r.name));
                rows.extend(n.names_extra.iter().map(|name| DatasetRow {
                    name: name.clone(),
                    ..DatasetRow::default()
                }));
            }
            if p.depth != ListDepth::Recursive {
                rows.truncate(1);
            }
            Ok(ZfsListResult {
                rows,
                hidden: n.hidden,
            })
        });
        let n = node.clone();
        h.on::<ZfsSnapshots, _>(move |p| {
            assert!(p.recursive);
            Ok(ZfsSnapshotsResult {
                snapshots: n.lock().unwrap().snapshots.clone(),
                hidden: 0,
            })
        });
        let n = node.clone();
        h.on::<ZfsHolds, _>(move |p| {
            Ok(n.lock()
                .unwrap()
                .holds
                .iter()
                .filter(|h| p.snapshots.contains(&h.snapshot))
                .cloned()
                .collect())
        });
        let n = node.clone();
        h.on::<ZfsDestroy, _>(move |p| {
            let mut n = n.lock().unwrap();
            if p.dry_run {
                if let Some(e) = &n.dry_run_error {
                    return Err(e.clone());
                }
                let mut would: Vec<String> =
                    n.snapshots.iter().map(|s| s.name.to_string()).collect();
                would.extend(n.datasets.iter().rev().map(|d| d.name.clone()));
                return Ok(ZfsDestroyResult {
                    would_destroy: Some(would),
                    reclaim: Some("4M".into()),
                    hidden: Some(0),
                });
            }
            if let Some(e) = &n.destroy_error {
                return Err(e.clone());
            }
            n.destroyed = true;
            Ok(ZfsDestroyResult::default())
        });
        let n = node.clone();
        h.on::<ProcMounts, _>(move |p| {
            let n = n.lock().unwrap();
            Ok(ProcMountsResult {
                mounts: n
                    .mounts
                    .iter()
                    .filter(|m| p.fs_type != FsTypeFilter::Zfs || m.fs_type == "zfs")
                    .cloned()
                    .collect(),
                hidden: 0,
            })
        });
        let n = node.clone();
        h.on::<NfsdClients, _>(move |_| {
            Ok(NfsdClientsResult {
                available: true,
                clients: n.lock().unwrap().clients.clone(),
            })
        });
        let n = node.clone();
        h.on::<NfsdUnlockFilesystem, _>(move |_| {
            let mut n = n.lock().unwrap();
            match n.unlock {
                Unlock::Unavailable => {
                    return Err(err(
                        ErrorKind::Unavailable,
                        "/proc/fs/nfsd/unlock_filesystem does not exist on this node",
                    ));
                }
                Unlock::Fails => return Err(err(ErrorKind::Io, "write failed")),
                Unlock::Insufficient => {}
                Unlock::Releases => {
                    let devs = tree_devs(&n);
                    for c in &mut n.clients {
                        c.states
                            .retain(|s| !s.dev.as_ref().is_some_and(|d| devs.contains(d)));
                    }
                    n.clients.retain(|c| !c.states.is_empty());
                }
            }
            Ok(UnlockResult {
                unlocked: n
                    .mounts
                    .iter()
                    .filter(|m| source_within(&m.source, "pool/app") && !m.covered)
                    .map(|m| m.mount_point.clone())
                    .collect(),
            })
        });
        let n = node.clone();
        h.on::<NfsdExpireClient, _>(move |p| {
            let mut n = n.lock().unwrap();
            if let Some(e) = &n.expire_error {
                return Err(e.clone());
            }
            let before = n.clients.len();
            n.clients.retain(|c| c.id != p.client_id);
            if n.clients.len() == before {
                return Err(err(ErrorKind::NotFound, "nfsd client went away"));
            }
            Ok(Empty {})
        });
        let n = node.clone();
        h.on::<ProcMountHolders, _>(move |_| {
            Ok(MountHoldersResult {
                holders: n.lock().unwrap().holders.clone(),
                containers_known: true,
                truncated: false,
            })
        });
        let n = node.clone();
        h.on::<ZfsUnshare, _>(move |p| {
            let n = n.lock().unwrap();
            if let Some(e) = &n.unshare_error {
                return Err(e.clone());
            }
            let previous = n
                .datasets
                .iter()
                .find(|d| d.name == p.dataset.to_string())
                .and_then(|d| d.sharenfs.clone())
                .unwrap_or_default();
            Ok(ZfsUnshareResult {
                previous_sharenfs: previous,
            })
        });
        let n = node.clone();
        h.on::<ZfsUnmount, _>(move |p| {
            let mut n = n.lock().unwrap();
            let ds = p.dataset.to_string();
            if let Some((target, e)) = &n.unmount_error
                && *target == ds
            {
                return Err(e.clone());
            }
            let sticky = n.sticky.clone();
            n.mounts
                .retain(|m| m.source != ds || sticky.contains(&m.mount_point));
            if !n.holders_stay {
                n.holders.clear();
            }
            Ok(Empty {})
        });
        let n = node.clone();
        h.on::<ZfsRelease, _>(move |p| {
            n.lock()
                .unwrap()
                .holds
                .retain(|h| !(h.snapshot == p.snapshot && h.tag == p.tag.as_str()));
            Ok(Empty {})
        });
        let n = node.clone();
        h.on::<ZfsDestroyKeys, _>(move |p| {
            let n = n.lock().unwrap();
            if n.destroyed && !n.still_present {
                return Err(err(ErrorKind::NotFound, "dataset pool/app does not exist"));
            }
            let root = p.dataset.to_string();
            let key = |kind, name: &str, mode| LockKey {
                kind,
                name: name.to_string(),
                mode,
            };
            let mut keys: Vec<LockKey> = root
                .match_indices('/')
                .map(|(i, _)| key(LockKind::Dataset, &root[..i], LockMode::Sh))
                .collect();
            keys.extend(
                n.datasets
                    .iter()
                    .map(|d| d.name.clone())
                    .filter(|d| !n.names_missing.contains(d))
                    .chain(n.names_extra.iter().cloned())
                    .map(|d| key(LockKind::Dataset, &d, LockMode::Ex)),
            );
            keys.extend(
                n.projects
                    .iter()
                    .map(|p| key(LockKind::Project, p, LockMode::Ex)),
            );
            Ok(ZfsDestroyKeysResult { keys })
        });
        h
    }

    fn guard() -> PathGuard {
        PathGuard::builder()
            .allow(Namespace::Dataset, "pool/*")
            .unwrap()
            .block(Namespace::Dataset, "pool/app/locked")
            .unwrap()
            .build()
    }

    fn mgr_on(runner: Arc<dyn SshRunner>) -> ZfsManager {
        ZfsManager::new(runner, "charlie", "deployer").with_guard(guard())
    }

    /// A node, its helper and a manager on it.
    fn setup(node: Node) -> (Arc<Mutex<Node>>, FakeHelper, ZfsManager) {
        let node = Arc::new(Mutex::new(node));
        let h = serve(&node);
        let m = mgr_on(Arc::new(h.clone()));
        (node, h, m)
    }

    fn ds(name: &str) -> DatasetName {
        DatasetName::parse(name).unwrap()
    }

    fn nothing() -> DestroyOptions {
        DestroyOptions::default()
    }

    /// The methods called, leaving out the policy read.
    fn methods(h: &FakeHelper) -> Vec<Method> {
        h.methods()
    }

    const PREFLIGHT: [Method; 6] = [
        Method::ZfsList,
        Method::ZfsSnapshots,
        Method::ZfsDestroy,
        Method::ProcMounts,
        Method::NfsdClients,
        Method::ProcMountHolders,
    ];

    /// The lock set's read: the helper's own key set for the destroy.
    const KEYS: [Method; 1] = [Method::ZfsDestroyKeys];

    fn run_of(parts: &[&[Method]]) -> Vec<Method> {
        parts.iter().flat_map(|p| p.iter().copied()).collect()
    }

    /// Whether the destroy of `pool/app` really ran (`zfs.destroy` without
    /// `dry_run`).
    fn destroyed(h: &FakeHelper) -> bool {
        h.calls_of(Method::ZfsDestroy)
            .iter()
            .any(|c| c.params["dry_run"] == false)
    }

    // ── preflight ───────────────────────────────────────────────────────────

    #[tokio::test]
    async fn preflight_reports_mounts_dry_run_and_no_blockers_without_a_lock() {
        let (_n, h, m) = setup(app());
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        assert!(pre.blockers.is_empty(), "{:?}", pre.blockers);
        assert_eq!(pre.datasets.len(), 1);
        assert_eq!(pre.datasets[0].kind, "filesystem");
        assert_eq!(
            pre.mounts,
            vec![DatasetMount {
                source: "pool/app".into(),
                mount_point: "/pool/app".into(),
                dev: DevId {
                    major: 0,
                    minor: 217
                },
                covered: false,
            }]
        );
        assert!(pre.dry_run.ok);
        assert_eq!(pre.dry_run.would_destroy, vec!["pool/app@s1", "pool/app"]);
        assert_eq!(pre.dry_run.would_reclaim.as_deref(), Some("4M"));
        assert_eq!(methods(&h), PREFLIGHT.to_vec());
        assert!(h.sessions().is_empty(), "the preflight takes no lock");
        assert!(h.calls().iter().all(|c| !c.in_session));
        let dry = &h.calls_of(Method::ZfsDestroy)[0];
        assert_eq!(dry.params["dry_run"], true);
        assert_eq!(dry.params["dataset"], "pool/app");
    }

    #[tokio::test]
    async fn golden_destroy_happy_path_runs_in_one_session() {
        let (_n, h, m) = setup(app());
        let out = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap();
        assert_eq!(
            out.steps,
            vec![
                CompletedStep::Unmounted {
                    dataset: "pool/app".into()
                },
                CompletedStep::Destroyed {
                    dataset: "pool/app".into()
                },
                CompletedStep::VerifiedGone {
                    dataset: "pool/app".into()
                },
            ]
        );
        assert_eq!(out.destroyed, vec!["pool/app@s1", "pool/app"]);
        assert_eq!(
            methods(&h),
            run_of(&[
                &KEYS,
                &PREFLIGHT,
                &[
                    Method::ZfsUnmount,
                    Method::ProcMounts,
                    Method::ProcMountHolders,
                    Method::ZfsDestroy,
                    Method::ZfsList,
                ],
            ])
        );
        // One session, holding EX on the tree and SH on its ancestor.
        let sessions = h.sessions();
        assert_eq!(sessions.len(), 1);
        let keys: Vec<(LockKind, &str, LockMode)> = sessions[0]
            .params
            .keys
            .iter()
            .map(|k| (k.kind, k.name.as_str(), k.mode))
            .collect();
        assert_eq!(
            keys,
            vec![
                (LockKind::Dataset, "pool", LockMode::Sh),
                (LockKind::Dataset, "pool/app", LockMode::Ex),
            ]
        );
        assert_eq!(sessions[0].params.holder.op, "dataset_destroy");
        // Everything after the lock set ran inside it.
        let calls = h.calls();
        let first_in = calls.iter().position(|c| c.in_session).unwrap();
        assert!(calls[first_in..].iter().all(|c| c.in_session));
        assert!(calls[..first_in].iter().all(|c| !c.in_session));
    }

    #[tokio::test]
    async fn the_lock_holder_is_the_one_the_caller_names() {
        let (_n, h, m) = setup(app());
        let m = m.with_lock_holder(Holder {
            tool: HolderTool::Mcp,
            op: "dataset_destroy".into(),
            reason: Some("retire app".into()),
        });
        m.destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap();
        let holder = &h.sessions()[0].params.holder;
        assert_eq!(holder.tool, HolderTool::Mcp);
        assert_eq!(holder.reason.as_deref(), Some("retire app"));
    }

    #[tokio::test]
    async fn a_lock_held_elsewhere_refuses_with_nothing_changed() {
        let (_n, h, m) = setup(app());
        h.fail_sessions(err(ErrorKind::Locked, "pool/app is held by hlctrl-mcp"));
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        assert!(e.completed().is_empty());
        assert!(matches!(HlError::from(e), HlError::Locked { .. }));
        assert_eq!(methods(&h), KEYS.to_vec(), "nothing ran past the lock");
    }

    #[tokio::test]
    async fn a_dataset_created_after_the_lock_set_was_read_is_stale() {
        let mut n = tree();
        n.names_missing = vec!["pool/app/db".into()];
        let (_n, h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        let DestroyError::StaleRequest { message, .. } = &e else {
            panic!("expected StaleRequest, got {e:?}");
        };
        assert!(message.contains("pool/app/db"), "{message}");
        assert!(!h.methods().contains(&Method::ZfsUnmount));
    }

    // ── the lock set ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn the_session_takes_exactly_the_keys_the_helper_names() {
        let mut n = tree();
        n.projects = vec!["web", "db"];
        let (_n, h, m) = setup(n);
        m.destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap();
        let asked = h.calls_of(Method::ZfsDestroyKeys);
        assert_eq!(asked.len(), 1);
        assert_eq!(asked[0].params["dataset"], "pool/app");
        assert!(!asked[0].in_session, "the key set is read before the lock");
        let sessions = h.sessions();
        let keys: Vec<(LockKind, &str, LockMode)> = sessions[0]
            .params
            .keys
            .iter()
            .map(|k| (k.kind, k.name.as_str(), k.mode))
            .collect();
        assert_eq!(
            keys,
            vec![
                (LockKind::Dataset, "pool", LockMode::Sh),
                (LockKind::Dataset, "pool/app", LockMode::Ex),
                (LockKind::Dataset, "pool/app/db", LockMode::Ex),
                (LockKind::Project, "web", LockMode::Ex),
                (LockKind::Project, "db", LockMode::Ex),
            ]
        );
    }

    #[tokio::test]
    async fn a_large_tree_is_not_refused_by_the_controller() {
        let mut n = app();
        for i in 0..100 {
            n.datasets
                .push(row(&format!("pool/app/c{i}"), "-", false, "off"));
        }
        let (_n, h, m) = setup(n);
        m.destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap();
        assert_eq!(h.sessions()[0].params.keys.len(), 102);
    }

    #[tokio::test]
    async fn a_failed_key_read_keeps_its_class_and_takes_no_lock() {
        let (_n, h, m) = setup(app());
        h.on::<ZfsDestroyKeys, _>(|_| {
            Err(err(ErrorKind::NotFound, "dataset pool/app does not exist"))
        });
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        assert!(matches!(HlError::from(e), HlError::NotFound { .. }));
        assert!(h.sessions().is_empty());
    }

    // ── unmount, re-check, destroy, verify ──────────────────────────────────

    #[tokio::test]
    async fn unmount_failure_aborts_before_destroy() {
        let mut n = app();
        n.unmount_error = Some((
            "pool/app".into(),
            err(
                ErrorKind::CommandFailed,
                "cannot unmount '/pool/app': pool or dataset is busy",
            ),
        ));
        let (_n, h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        let DestroyError::Unmount { target, .. } = &e else {
            panic!("expected Unmount, got {e:?}");
        };
        assert_eq!(target, "pool/app");
        assert!(e.to_string().contains("nothing was destroyed"), "{e}");
        assert!(e.to_string().contains("busy"), "the cause is kept: {e}");
        assert!(!destroyed(&h));
    }

    #[tokio::test]
    async fn a_failed_destroy_says_snapshots_may_be_gone_and_a_refused_one_that_nothing_was() {
        let mut n = app();
        n.destroy_error = Some(err(ErrorKind::CommandFailed, "dataset is busy"));
        let (_n, _h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        assert!(matches!(e, DestroyError::Destroy { .. }), "{e:?}");
        assert!(e.to_string().contains("may already be gone"), "{e}");
        assert!(!e.completed().is_empty());

        for refusal in [
            err(
                ErrorKind::LockViolation,
                "project web is not held by this session",
            ),
            err(ErrorKind::Conflict, "pool/app@s2 is new: the tree changed"),
        ] {
            let mut n = app();
            n.destroy_error = Some(refusal);
            let (_n, _h, m) = setup(n);
            let e = m
                .destroy_dataset(&ds("pool/app"), &nothing())
                .await
                .unwrap_err();
            assert!(matches!(e, DestroyError::Refused { .. }), "{e:?}");
            assert!(e.to_string().contains("nothing was destroyed"), "{e}");
        }
    }

    #[tokio::test]
    async fn a_verify_that_finds_the_dataset_or_fails_is_not_a_verified_destroy() {
        let mut n = app();
        n.still_present = true;
        let (_n, _h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        assert!(matches!(e, DestroyError::StillPresent { .. }), "{e:?}");

        let mut n = app();
        n.verify_error = Some(err(
            ErrorKind::CommandFailed,
            "pool I/O is currently suspended",
        ));
        let (_n, _h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        assert!(matches!(e, DestroyError::Verify { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn a_snapshot_automount_left_after_the_unmount_does_not_stop_the_run() {
        let mut n = app();
        n.mounts.push(mount(
            44,
            "0:220",
            "/pool/app/.zfs/snapshot/s1",
            "pool/app@s1",
        ));
        let (_n, h, m) = setup(n);
        m.destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap();
        assert!(destroyed(&h));
    }

    #[tokio::test]
    async fn a_mount_that_survives_the_unmount_step_stops_the_run_before_destroy() {
        let mut n = app();
        n.sticky = vec!["/pool/app".into()];
        let (_n, h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        let DestroyError::StillMounted { survivors, .. } = &e else {
            panic!("expected StillMounted, got {e:?}");
        };
        assert_eq!(
            survivors,
            &vec![Blocker::HostMount {
                source: "pool/app".into(),
                mount_point: "/pool/app".into()
            }]
        );
        assert!(!destroyed(&h));
    }

    /// A slave copy (`master:N`) in another namespace, such as a systemd
    /// service's private namespace, does not block the preflight.
    #[tokio::test]
    async fn a_slave_namespace_copy_does_not_block_the_preflight() {
        let mut n = app();
        let mut slave = holder(77, 4026532999, &[HolderRef::Mount], None);
        slave.mounts = vec![hlctrl_priv::proto::zfs_ops::MountPropagation::from_tags([
            "master:1",
        ])];
        n.holders = vec![slave];
        let (_n, _h, m) = setup(n);
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        assert!(
            !pre.blockers.iter().any(|b| matches!(
                b,
                Blocker::NamespaceHolder { pid: 77, .. } | Blocker::ContainerHolder { pid: 77, .. }
            )),
            "{:?}",
            pre.blockers
        );
    }

    /// A mount in another namespace with no `master:N` tag (here: no
    /// propagation reported at all, which fails closed) counts as
    /// independent and blocks the preflight, container or not.
    #[tokio::test]
    async fn a_namespace_mount_blocks_the_preflight_container_or_not() {
        let mut n = app();
        n.holders = vec![holder(77, 4026532999, &[HolderRef::Mount], None)];
        let (_n, h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        let DestroyError::Blocked { unresolved, .. } = &e else {
            panic!("expected Blocked, got {e:?}");
        };
        assert!(matches!(
            unresolved[0],
            Blocker::NamespaceHolder {
                pid: 77,
                namespace_mount: true,
                independent_mount: true,
                open_reference: false,
                ..
            }
        ));
        assert!(!h.methods().contains(&Method::ZfsUnmount));
        assert!(!destroyed(&h));
    }

    /// A truncated holder scan cannot say the dataset is free: the preflight
    /// reports it and the destroy refuses before anything is touched.
    #[tokio::test]
    async fn a_truncated_holder_scan_refuses_the_destroy() {
        let (_n, h, m) = setup(app());
        h.on::<ProcMountHolders, _>(|_| {
            Ok(MountHoldersResult {
                holders: Vec::new(),
                containers_known: true,
                truncated: true,
            })
        });
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        assert!(pre.blockers.contains(&Blocker::HolderScanTruncated));
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        let DestroyError::Blocked { unresolved, .. } = &e else {
            panic!("expected Blocked, got {e:?}");
        };
        assert_eq!(unresolved, &vec![Blocker::HolderScanTruncated]);
        assert!(!h.methods().contains(&Method::ZfsUnmount));
        assert!(!destroyed(&h));
    }

    /// `projects_unknown` from `zfs.destroy_keys` is the helper's typed
    /// conflict: kept whole, and nothing is locked or changed.
    #[tokio::test]
    async fn projects_unknown_from_the_key_read_is_a_typed_conflict() {
        let (_n, h, m) = setup(app());
        h.on::<ZfsDestroyKeys, _>(|_| {
            Err(err(
                ErrorKind::Conflict,
                "a projects root on the tree cannot be listed",
            )
            .with("reason", "projects_unknown")
            .with("dataset", "pool/app")
            .with("root", "docker"))
        });
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        match HlError::from(e) {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.data_str("reason"), Some("projects_unknown"));
                assert_eq!(error.data_str("root"), Some("docker"));
            }
            other => panic!("expected the helper's conflict, got {other:?}"),
        }
        assert!(h.sessions().is_empty());
    }

    #[tokio::test]
    async fn a_container_or_a_reference_blocks_the_preflight() {
        let mut n = app();
        n.holders = vec![
            holder(10, 2, &[HolderRef::Mount], Some("web")),
            holder(20, 3, &[HolderRef::Cwd], None),
            holder(30, 4, &[HolderRef::Mount], None),
        ];
        let (_n, _h, m) = setup(n);
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        assert_eq!(pre.holders.holders.len(), 3);
        let held: Vec<&Blocker> = pre
            .blockers
            .iter()
            .filter(|b| {
                matches!(
                    b,
                    Blocker::ContainerHolder { .. } | Blocker::NamespaceHolder { .. }
                )
            })
            .collect();
        assert_eq!(held.len(), 3, "{held:?}");
        let json = serde_json::to_value(held[0]).unwrap();
        assert_eq!(json["kind"], "container_holder");
        assert_eq!(json["container"], "web");
        assert_eq!(json["comm"], "p10");
        assert_eq!(json["namespace_mount"], true);
    }

    // ── mounts ──────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn a_parent_and_child_are_each_unmounted_deepest_first() {
        let (_n, h, m) = setup(tree());
        m.destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap();
        let unmounted: Vec<String> = h
            .calls_of(Method::ZfsUnmount)
            .iter()
            .map(|c| c.params["dataset"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(unmounted, vec!["pool/app/db", "pool/app"]);
    }

    fn sd(name: &str, kind: &str, mountpoint: &str, mounted: bool) -> SubtreeDataset {
        SubtreeDataset {
            name: name.into(),
            kind: kind.into(),
            mountpoint: mountpoint.into(),
            mounted,
            sharenfs: "off".into(),
            origin: None,
        }
    }

    #[test]
    fn every_mounted_filesystem_is_unmounted_deepest_mount_point_first() {
        let ds = vec![
            sd("pool/app", "filesystem", "/srv/app", true),
            sd("pool/app/a", "filesystem", "/srv/app/x/y", true),
            sd("pool/app/b", "filesystem", "/elsewhere", true),
            sd("pool/app/c", "filesystem", "/srv/app/c", false),
            sd("pool/app/d", "filesystem", "legacy", true),
            sd("pool/app/v", "volume", "-", false),
        ];
        let order: Vec<&str> = unmount_order(&ds).iter().map(|d| d.name.as_str()).collect();
        assert_eq!(order, vec!["pool/app/a", "pool/app", "pool/app/b"]);
    }

    fn dm(source: &str, mount_point: &str, minor: u32, covered: bool) -> DatasetMount {
        DatasetMount {
            source: source.into(),
            mount_point: mount_point.into(),
            dev: DevId { major: 0, minor },
            covered,
        }
    }

    #[test]
    fn stray_mounts_are_those_that_are_not_a_datasets_own() {
        let ds = vec![
            sd("pool/app", "filesystem", "/pool/app", true),
            sd("pool/app/l", "filesystem", "legacy", true),
        ];
        let mounts = vec![
            dm("pool/app", "/pool/app", 1, false),
            dm("pool/app", "/srv/bind", 1, false),
            dm("pool/app/l", "/mnt/l", 2, false),
            dm("pool/app@s", "/pool/app/.zfs/snapshot/s", 3, false),
            dm("pool/app@s", "/mnt/by-hand", 3, false),
        ];
        let stray: Vec<&str> = stray_mounts(&ds, &mounts)
            .iter()
            .map(|m| m.mount_point.as_str())
            .collect();
        assert_eq!(stray, vec!["/srv/bind", "/mnt/by-hand"]);
    }

    #[tokio::test]
    async fn a_second_host_mount_and_a_legacy_mountpoint_are_blockers_before_anything_is_touched() {
        let mut n = app();
        n.mounts.push(mount(45, "0:217", "/srv/bind", "pool/app"));
        n.datasets.push(row("pool/app/l", "legacy", true, "off"));
        let (_n, h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        let unresolved = e.blockers();
        assert!(unresolved.contains(&Blocker::HostMount {
            source: "pool/app".into(),
            mount_point: "/srv/bind".into()
        }));
        assert!(unresolved.contains(&Blocker::LegacyMount {
            dataset: "pool/app/l".into()
        }));
        assert!(!h.methods().contains(&Method::ZfsUnmount));
    }

    // ── guard, pool root, clones, absent ────────────────────────────────────

    #[tokio::test]
    async fn a_pool_root_is_refused_before_any_call_and_reported_by_the_preflight() {
        let mut n = app();
        n.datasets = vec![row("pool", "/pool", true, "off")];
        let (_n, h, m) = setup(n);
        let m = m.with_guard(
            PathGuard::builder()
                .allow(Namespace::Dataset, "pool")
                .unwrap()
                .build(),
        );
        let e = m
            .destroy_dataset(&ds("pool"), &nothing())
            .await
            .unwrap_err();
        assert!(matches!(e, DestroyError::PoolRoot { .. }), "{e:?}");
        assert!(matches!(HlError::from(e), HlError::InvalidInput { .. }));
        assert!(h.logged().is_empty());

        let pre = m.dataset_destroy_preflight(&ds("pool")).await.unwrap();
        assert!(pre.blockers.contains(&Blocker::PoolRoot {
            dataset: "pool".into()
        }));
    }

    #[tokio::test]
    async fn an_unconfigured_guard_refuses_with_zero_calls() {
        let node = Arc::new(Mutex::new(app()));
        let h = serve(&node);
        let m = ZfsManager::new(Arc::new(h.clone()), "charlie", "deployer");
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        assert!(matches!(HlError::from(e), HlError::Denied { .. }));
        assert!(h.logged().is_empty());
    }

    #[tokio::test]
    async fn a_denied_or_hidden_descendant_blocks_instead_of_shrinking_the_set() {
        let mut n = app();
        n.datasets
            .push(row("pool/app/locked", "/pool/app/locked", false, "off"));
        n.hidden = 1;
        n.snapshots.push(snap("pool/app/locked@s", 0, &[]));
        let (_n, _h, m) = setup(n);
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        let hidden: Vec<&Blocker> = pre
            .blockers
            .iter()
            .filter(|b| matches!(b, Blocker::GuardDenied { .. }))
            .collect();
        assert_eq!(
            hidden,
            vec![&Blocker::GuardDenied {
                dataset: None,
                count: 2,
                reason: hidden_reason(&pre),
            }]
        );
        assert_eq!(pre.datasets.len(), 1);
        assert_eq!(
            pre.snapshots.len(),
            1,
            "a hidden dataset's snapshots are not shown"
        );
        let json = serde_json::to_value(&pre.blockers).unwrap();
        let b = json
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["kind"] == "guard_denied")
            .unwrap();
        assert!(b.get("dataset").is_none(), "{b}");
    }

    fn hidden_reason(pre: &DestroyPreflight) -> String {
        pre.blockers
            .iter()
            .find_map(|b| match b {
                Blocker::GuardDenied { reason, .. } => Some(reason.clone()),
                _ => None,
            })
            .unwrap()
    }

    #[tokio::test]
    async fn a_hidden_datasets_name_is_in_no_part_of_the_report() {
        let mut n = app();
        n.datasets
            .push(row("pool/app/locked", "/pool/app/locked", true, "off"));
        n.datasets[0].origin = Some("pool/app/locked@o".into());
        n.snapshots = vec![snap("pool/app@s1", 0, &["pool/app/locked"])];
        n.mounts
            .push(mount(46, "0:219", "/pool/app/locked", "pool/app/locked"));
        let (_n, _h, m) = setup(n);
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        let text = serde_json::to_string(&pre).unwrap();
        assert!(!text.contains("pool/app/locked"), "{text}");
        assert_eq!(pre.datasets[0].origin.as_deref(), Some(HIDDEN));
    }

    #[tokio::test]
    async fn an_outside_or_hidden_clone_is_a_blocker() {
        let mut n = app();
        let mut s = snap("pool/app@s1", 0, &["pool/other"]);
        s.clones_hidden = 1;
        n.snapshots = vec![s];
        let (_n, _h, m) = setup(n);
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        let clones: Vec<&Blocker> = pre
            .blockers
            .iter()
            .filter(|b| matches!(b, Blocker::Clone { .. }))
            .collect();
        assert_eq!(
            clones,
            vec![
                &Blocker::Clone {
                    snapshot: "pool/app@s1".into(),
                    clone: "pool/other".into()
                },
                &Blocker::Clone {
                    snapshot: "pool/app@s1".into(),
                    clone: HIDDEN.into()
                },
            ]
        );
    }

    #[tokio::test]
    async fn a_refused_dry_run_is_a_blocker_and_a_lost_node_is_an_error() {
        let mut n = app();
        n.dry_run_error = Some(err(ErrorKind::Conflict, "pool/app@s1 has a clone outside"));
        let (_n, _h, m) = setup(n);
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        assert!(!pre.dry_run.ok);
        assert!(
            pre.blockers
                .iter()
                .any(|b| matches!(b, Blocker::DryRunFailed { error } if error.contains("clone"))),
            "{:?}",
            pre.blockers
        );
    }

    #[tokio::test]
    async fn a_missing_dataset_is_not_found_from_the_preflight_and_the_destroy() {
        let mut n = app();
        n.destroyed = true;
        let (_n, h, m) = setup(n);
        let e = m
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap_err();
        assert!(matches!(HlError::from(e), HlError::NotFound { .. }));
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        assert!(matches!(HlError::from(e), HlError::NotFound { .. }));
        assert!(h.sessions().is_empty());
    }

    #[tokio::test]
    async fn a_down_node_stays_unreachable() {
        let runner = Hosts::with_down(&FakeHelper::new(), &["charlie"]);
        let m = mgr_on(runner);
        let e = m
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap_err();
        assert!(matches!(HlError::from(e), HlError::Unreachable { .. }));
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        assert!(matches!(HlError::from(e), HlError::Unreachable { .. }));
    }

    /// A step's failure is kept whole, not flattened to `fs` text: the
    /// destroy error with its steps, and the envelope's code is the helper
    /// cause's own.
    #[test]
    fn a_failed_step_keeps_its_structure_and_its_causes_code() {
        let cause = HlError::Helper {
            node: "charlie".into(),
            error: Box::new(err(ErrorKind::CommandFailed, "dataset is busy").with("exit", 1)),
        };
        let e = DestroyError::Destroy {
            dataset: "pool/app".into(),
            completed: vec![CompletedStep::Unmounted {
                dataset: "pool/app".into(),
            }],
            source: Box::new(FsError::zfs_call("Failed to destroy pool/app", cause)),
        };
        let hl = HlError::from(e);
        let HlError::Destroy(d) = &hl else {
            panic!("expected Destroy, got {hl:?}");
        };
        assert_eq!(d.completed().len(), 1);
        assert!(matches!(
            d.helper_cause(),
            Some(HlError::Helper { error, .. }) if error.kind == ErrorKind::CommandFailed
        ));
        let body = crate::error::envelope(&hl);
        assert_eq!(body["error"], "helper", "{body}");
        assert_eq!(body["kind"], "command_failed", "{body}");
        assert_eq!(body["data"]["exit"], 1, "{body}");
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("may already be gone"),
            "{body}"
        );
        // A destroy error with no helper cause is `fs`, still kept whole.
        let still = HlError::from(DestroyError::StillPresent {
            dataset: "pool/app".into(),
            completed: vec![],
        });
        assert!(matches!(still, HlError::Destroy(_)));
        assert_eq!(crate::error::envelope(&still)["error"], "fs");
    }

    #[test]
    fn a_lost_connection_mid_step_keeps_the_outcome_unknown() {
        let lost = HlError::Unreachable {
            node: "charlie".into(),
            message: "the connection to the helper was lost".into(),
            outcome_unknown: true,
        };
        let e = DestroyError::Destroy {
            dataset: "pool/app".into(),
            completed: vec![],
            source: Box::new(FsError::zfs_call("Failed to destroy pool/app", lost)),
        };
        assert!(matches!(
            HlError::from(e),
            HlError::Unreachable {
                outcome_unknown: true,
                ..
            }
        ));
    }

    #[test]
    fn a_failure_after_a_step_on_a_lost_node_is_unreachable_and_keeps_the_steps() {
        let lost = HlError::Unreachable {
            outcome_unknown: false,
            node: "charlie".into(),
            message: "connection reset".into(),
        };
        let e = DestroyError::Unmount {
            dataset: "pool/app".into(),
            target: "pool/app/db".into(),
            completed: vec![CompletedStep::Unmounted {
                dataset: "pool/app/x".into(),
            }],
            source: Box::new(FsError::zfs_call("Failed to unmount pool/app/db", lost)),
        };
        let HlError::Unreachable { node, message, .. } = HlError::from(e) else {
            panic!("expected Unreachable");
        };
        assert_eq!(node, "charlie");
        assert!(
            message.contains("unmounted pool/app/x") && message.contains("connection reset"),
            "{message}"
        );
    }

    // ── holds ───────────────────────────────────────────────────────────────

    fn held() -> Node {
        let mut n = app();
        n.snapshots = vec![snap("pool/app@s1", 2, &[])];
        n.holds = ["syncoid", "keep"]
            .iter()
            .map(|tag| HoldRow {
                snapshot: SnapshotName::parse("pool/app@s1").unwrap(),
                tag: tag.to_string(),
                timestamp: "Mon Jan  1 00:00 2024".into(),
            })
            .collect();
        n
    }

    fn release(tag: &str) -> HoldRef {
        HoldRef {
            snapshot: "pool/app@s1".into(),
            tag: tag.into(),
        }
    }

    #[tokio::test]
    async fn an_unreleased_hold_blocks() {
        let (_n, h, m) = setup(held());
        let opts = DestroyOptions {
            release_holds: vec![release("syncoid")],
            ..nothing()
        };
        let e = m.destroy_dataset(&ds("pool/app"), &opts).await.unwrap_err();
        assert_eq!(
            e.blockers(),
            &[Blocker::Hold {
                snapshot: "pool/app@s1".into(),
                tag: "keep".into()
            }]
        );
        assert!(h.calls_of(Method::ZfsRelease).is_empty());
    }

    #[tokio::test]
    async fn named_holds_are_each_released_last_just_before_destroy() {
        let (_n, h, m) = setup(held());
        let opts = DestroyOptions {
            release_holds: vec![release("syncoid"), release("keep")],
            ..nothing()
        };
        let out = m.destroy_dataset(&ds("pool/app"), &opts).await.unwrap();
        let ms = h.methods();
        let releases: Vec<usize> = ms
            .iter()
            .enumerate()
            .filter(|(_, m)| **m == Method::ZfsRelease)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(releases.len(), 2);
        let unmount = ms.iter().position(|m| *m == Method::ZfsUnmount).unwrap();
        assert!(releases.iter().all(|i| *i > unmount));
        assert_eq!(ms[releases[1] + 1], Method::ZfsDestroy);
        let tags: Vec<&str> = out
            .steps
            .iter()
            .filter_map(|s| match s {
                CompletedStep::ReleasedHold { tag, .. } => Some(tag.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(tags, vec!["syncoid", "keep"]);
        assert_eq!(
            h.calls_of(Method::ZfsHolds)[0].params["snapshots"][0],
            "pool/app@s1"
        );
    }

    #[tokio::test]
    async fn a_hold_stays_in_place_when_the_unmount_aborts_the_run() {
        let mut n = held();
        n.unmount_error = Some(("pool/app".into(), err(ErrorKind::CommandFailed, "busy")));
        let (_n, h, m) = setup(n);
        let opts = DestroyOptions {
            release_holds: vec![release("syncoid"), release("keep")],
            ..nothing()
        };
        m.destroy_dataset(&ds("pool/app"), &opts).await.unwrap_err();
        assert!(h.calls_of(Method::ZfsRelease).is_empty());
    }

    #[tokio::test]
    async fn a_hold_the_preflight_did_not_find_is_stale() {
        let (_n, h, m) = setup(held());
        let opts = DestroyOptions {
            release_holds: vec![release("syncoid"), release("keep"), release("gone")],
            ..nothing()
        };
        let e = m.destroy_dataset(&ds("pool/app"), &opts).await.unwrap_err();
        assert!(matches!(e, DestroyError::StaleRequest { .. }), "{e:?}");
        assert!(!h.methods().contains(&Method::ZfsUnmount));
    }

    // ── NFS ─────────────────────────────────────────────────────────────────

    /// `app()`, shared, with client 5 holding a delegation on it and an open
    /// elsewhere.
    fn nfs() -> Node {
        let mut n = app();
        n.datasets[0].sharenfs = Some("rw=@10.0.0.0/24".into());
        n.clients = vec![client(
            5,
            "Linux NFSv4.2 bravo",
            &[("deleg", "0:217"), ("open", "0:30")],
        )];
        n
    }

    fn expire(ids: &[u64]) -> DestroyOptions {
        DestroyOptions {
            expire_nfs_clients: ids.iter().map(|i| NfsClientId::from(*i)).collect(),
            ..nothing()
        }
    }

    fn unshare() -> DestroyOptions {
        DestroyOptions {
            unshare_nfs: true,
            ..nothing()
        }
    }

    #[tokio::test]
    async fn an_nfs_holder_blocks_without_a_remediation_and_the_preflight_lists_what_else_it_would_lose()
     {
        let (_n, h, m) = setup(nfs());
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        assert_eq!(pre.nfs.holders.len(), 1);
        let c = &pre.nfs.holders[0];
        assert_eq!(c.clientid.as_deref(), Some("0x5"));
        assert_eq!((c.held.len(), c.other.len()), (1, 1));
        assert!(pre.blockers.contains(&Blocker::NfsDelegationHolder {
            client_id: NfsClientId::from(5),
            name: Some("Linux NFSv4.2 bravo".into()),
            address: Some("10.0.0.5:0".into()),
            held: 1,
            other: 1,
        }));
        let e = m
            .destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap_err();
        assert!(matches!(e, DestroyError::Blocked { .. }));
        assert!(!h.methods().contains(&Method::ZfsUnshare));
    }

    #[tokio::test]
    async fn golden_unshare_and_an_unlock_that_releases_the_state() {
        let (_n, h, m) = setup(nfs());
        let out = m
            .destroy_dataset(&ds("pool/app"), &unshare())
            .await
            .unwrap();
        assert_eq!(
            out.steps[..2],
            [
                CompletedStep::UnsharedNfs {
                    dataset: "pool/app".into(),
                    sharenfs: "rw=@10.0.0.0/24".into()
                },
                CompletedStep::UnlockedNfs {
                    source: "pool/app".into(),
                    mount_point: "/pool/app".into()
                },
            ]
        );
        assert!(h.calls_of(Method::NfsdExpireClient).is_empty());
        let ms = h.methods();
        let unlock = ms
            .iter()
            .position(|m| *m == Method::NfsdUnlockFilesystem)
            .unwrap();
        assert_eq!(
            ms[unlock + 1],
            Method::NfsdClients,
            "re-read after the unlock"
        );
        assert!(ms.iter().position(|m| *m == Method::ZfsUnmount).unwrap() > unlock);
    }

    #[tokio::test]
    async fn unshare_alone_stops_before_the_unmount_when_a_client_still_holds_state() {
        let mut n = nfs();
        n.unlock = Unlock::Insufficient;
        let (_n, h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &unshare())
            .await
            .unwrap_err();
        let DestroyError::NfsStillHeld {
            not_named,
            expired,
            unlock,
            ..
        } = &e
        else {
            panic!("expected NfsStillHeld, got {e:?}");
        };
        assert_eq!(not_named, &vec![NfsClientId::from(5)]);
        assert!(expired.is_empty());
        assert_eq!(*unlock, NfsUnlock::Ran);
        assert!(
            e.to_string().contains("name them in expire_nfs_clients"),
            "{e}"
        );
        assert!(!h.methods().contains(&Method::ZfsUnmount));
    }

    #[tokio::test]
    async fn golden_an_insufficient_unlock_is_followed_by_the_expiry() {
        let mut n = nfs();
        n.unlock = Unlock::Insufficient;
        let (_n, h, m) = setup(n);
        let out = m
            .destroy_dataset(&ds("pool/app"), &expire(&[5]))
            .await
            .unwrap();
        assert!(out.steps.contains(&CompletedStep::ExpiredNfsClient {
            client_id: NfsClientId::from(5)
        }));
        let call = &h.calls_of(Method::NfsdExpireClient)[0];
        assert_eq!(call.params["client_id"], 5);
        assert_eq!(call.params["dataset"], "pool/app");
        assert!(call.in_session);
        // Naming a client implies the unshare, before the unlock.
        let ms = h.methods();
        let pos = |m: Method| ms.iter().position(|x| *x == m).unwrap();
        assert!(pos(Method::ZfsUnshare) < pos(Method::NfsdUnlockFilesystem));
        assert!(pos(Method::NfsdExpireClient) < pos(Method::ZfsUnmount));
    }

    #[tokio::test]
    async fn a_missing_unlock_falls_through_to_the_expiry_and_says_so() {
        let mut n = nfs();
        n.unlock = Unlock::Unavailable;
        let (_n, _h, m) = setup(n.clone());
        let out = m
            .destroy_dataset(&ds("pool/app"), &expire(&[5]))
            .await
            .unwrap();
        assert!(out.steps.contains(&CompletedStep::NfsUnlockUnavailable));

        let (_n, _h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &unshare())
            .await
            .unwrap_err();
        assert!(matches!(
            e,
            DestroyError::NfsStillHeld {
                unlock: NfsUnlock::Unavailable,
                ..
            }
        ));
        assert!(e.to_string().contains("the unlock was skipped"), "{e}");
    }

    #[tokio::test]
    async fn an_unlock_that_fails_otherwise_aborts_with_its_cause() {
        let mut n = nfs();
        n.unlock = Unlock::Fails;
        let (_n, h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &expire(&[5]))
            .await
            .unwrap_err();
        assert!(matches!(e, DestroyError::Remediation { .. }), "{e:?}");
        assert!(e.to_string().contains("write failed"), "{e}");
        assert!(h.calls_of(Method::NfsdExpireClient).is_empty());
    }

    #[tokio::test]
    async fn without_nfs_state_no_unlock_is_attempted() {
        let mut n = nfs();
        n.clients.clear();
        let (_n, h, m) = setup(n);
        m.destroy_dataset(&ds("pool/app"), &unshare())
            .await
            .unwrap();
        assert!(h.calls_of(Method::NfsdUnlockFilesystem).is_empty());
        assert_eq!(h.calls_of(Method::ZfsUnshare).len(), 1);
    }

    #[tokio::test]
    async fn an_unshared_dataset_is_not_unshared_again() {
        let mut n = nfs();
        n.datasets[0].sharenfs = Some("off".into());
        n.unlock = Unlock::Insufficient;
        let (_n, h, m) = setup(n);
        m.destroy_dataset(&ds("pool/app"), &expire(&[5]))
            .await
            .unwrap();
        assert!(h.calls_of(Method::ZfsUnshare).is_empty());
    }

    #[tokio::test]
    async fn an_unshare_failure_aborts_before_anything_is_unmounted() {
        let mut n = nfs();
        n.unshare_error = Some(err(ErrorKind::CommandFailed, "permission denied"));
        let (_n, h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &unshare())
            .await
            .unwrap_err();
        assert!(matches!(e, DestroyError::Remediation { .. }), "{e:?}");
        assert!(!h.methods().contains(&Method::ZfsUnmount));
    }

    #[tokio::test]
    async fn an_unnamed_client_still_holding_stops_the_run_before_any_named_one_is_expired() {
        let mut n = nfs();
        n.unlock = Unlock::Insufficient;
        n.clients.push(client(6, "desk", &[("open", "0:217")]));
        let (_n, h, m) = setup(n);
        // `unshare_nfs` covers client 6 provisionally; the unlock leaves it.
        let opts = DestroyOptions {
            unshare_nfs: true,
            ..expire(&[5])
        };
        let e = m.destroy_dataset(&ds("pool/app"), &opts).await.unwrap_err();
        assert!(
            matches!(e, DestroyError::NfsStillHeld { ref not_named, .. } if not_named == &vec![NfsClientId::from(6)]),
            "{e:?}"
        );
        assert!(h.calls_of(Method::NfsdExpireClient).is_empty());
    }

    #[tokio::test]
    async fn a_client_that_vanished_before_its_expiry_counts_as_expired() {
        let mut n = nfs();
        n.unlock = Unlock::Insufficient;
        n.expire_error = Some(err(ErrorKind::NotFound, "nfsd client 5 went away"));
        let node = Arc::new(Mutex::new(n));
        let h = serve(&node);
        // The client goes between the re-read and the expiry: the second
        // re-read finds nothing.
        let calls = Arc::new(Mutex::new(0));
        let n2 = node.clone();
        h.on::<NfsdClients, _>(move |_| {
            let mut c = calls.lock().unwrap();
            *c += 1;
            let clients = if *c <= 2 {
                n2.lock().unwrap().clients.clone()
            } else {
                vec![]
            };
            Ok(NfsdClientsResult {
                available: true,
                clients,
            })
        });
        let m = mgr_on(Arc::new(h.clone()));
        let out = m
            .destroy_dataset(&ds("pool/app"), &expire(&[5]))
            .await
            .unwrap();
        assert!(
            !out.steps
                .iter()
                .any(|s| matches!(s, CompletedStep::ExpiredNfsClient { .. }))
        );
        assert!(destroyed(&h));
    }

    #[tokio::test]
    async fn a_failed_expiry_aborts_with_its_cause() {
        let mut n = nfs();
        n.unlock = Unlock::Insufficient;
        n.expire_error = Some(err(ErrorKind::Io, "EIO"));
        let (_n, h, m) = setup(n);
        let e = m
            .destroy_dataset(&ds("pool/app"), &expire(&[5]))
            .await
            .unwrap_err();
        assert!(matches!(e, DestroyError::Remediation { .. }), "{e:?}");
        assert!(e.to_string().contains("EIO"), "{e}");
        assert!(!h.methods().contains(&Method::ZfsUnmount));
    }

    #[tokio::test]
    async fn an_expiry_for_a_client_the_fresh_scan_did_not_find_is_stale() {
        let (_n, h, m) = setup(nfs());
        let e = m
            .destroy_dataset(&ds("pool/app"), &expire(&[9]))
            .await
            .unwrap_err();
        assert!(matches!(e, DestroyError::StaleRequest { .. }), "{e:?}");
        assert!(e.completed().is_empty());
        assert!(!h.methods().contains(&Method::ZfsUnshare));
    }

    #[tokio::test]
    async fn a_named_id_that_now_belongs_to_another_client_is_stale() {
        let mut n = nfs();
        n.unlock = Unlock::Insufficient;
        let node = Arc::new(Mutex::new(n));
        let h = serve(&node);
        let calls = Arc::new(Mutex::new(0));
        let n2 = node.clone();
        h.on::<NfsdClients, _>(move |_| {
            let mut c = calls.lock().unwrap();
            *c += 1;
            let mut clients = n2.lock().unwrap().clients.clone();
            if *c > 1 {
                clients[0].clientid = Some("0xbeef".into());
            }
            Ok(NfsdClientsResult {
                available: true,
                clients,
            })
        });
        let m = mgr_on(Arc::new(h.clone()));
        let e = m
            .destroy_dataset(&ds("pool/app"), &expire(&[5]))
            .await
            .unwrap_err();
        let DestroyError::StaleRequest {
            message, completed, ..
        } = &e
        else {
            panic!("expected StaleRequest, got {e:?}");
        };
        assert!(message.contains("0xbeef"), "{message}");
        assert!(!completed.is_empty(), "the unshare and the unlock ran");
        assert!(h.calls_of(Method::NfsdExpireClient).is_empty());
    }

    #[tokio::test]
    async fn a_covered_mount_with_nfs_state_is_a_blocker() {
        let mut n = nfs();
        n.mounts[0].covered = true;
        let (_n, h, m) = setup(n);
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        assert!(pre.mounts[0].covered);
        assert!(pre.blockers.contains(&Blocker::MountCovered {
            dataset: "pool/app".into(),
            mount_point: "/pool/app".into()
        }));
        m.destroy_dataset(&ds("pool/app"), &expire(&[5]))
            .await
            .unwrap_err();
        assert!(h.calls_of(Method::NfsdUnlockFilesystem).is_empty());
    }

    #[test]
    fn a_device_with_one_uncovered_mount_is_reachable() {
        let hold = NfsClientHold {
            client_id: NfsClientId::from(5),
            clientid: None,
            name: None,
            address: None,
            held: vec![crate::fs::nfsd::NfsState {
                kind: Some("deleg".into()),
                dev: Some(DevId { major: 0, minor: 1 }),
            }],
            other: vec![],
        };
        let mounts = vec![
            dm("pool/app", "/a", 1, true),
            dm("pool/app", "/b", 1, false),
        ];
        assert!(uncoverable(&mounts, std::slice::from_ref(&hold)).is_empty());
        let mounts = vec![
            dm("pool/app", "/a", 1, true),
            dm("pool/app/x", "/c", 2, true),
        ];
        assert_eq!(
            uncoverable(&mounts, &[hold]),
            vec![dm("pool/app", "/a", 1, true)],
            "a device nobody holds state on is not reported"
        );
    }

    /// Records every narration it is handed, tagged with its level.
    #[derive(Default)]
    struct RecordingObserver {
        events: Mutex<Vec<(&'static str, String)>>,
    }

    impl RecordingObserver {
        fn events(&self) -> Vec<(&'static str, String)> {
            self.events.lock().unwrap().clone()
        }
    }

    impl crate::fs::observer::FsObserver for RecordingObserver {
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

    /// Substrings of the destroy narration that appear nowhere in libtest's
    /// own output.
    const NARRATION_MARKERS: [&str; 2] =
        ["Destroying pool/app (zfs destroy -r)", "Destroyed pool/app"];

    #[tokio::test]
    async fn observer_receives_step_and_info() {
        let recorder = Arc::new(RecordingObserver::default());
        let (_n, _h, m) = setup(app());
        let m = m.with_observer(recorder.clone() as Arc<dyn crate::fs::observer::FsObserver>);
        m.destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap();

        let events = recorder.events();
        assert!(
            events.contains(&("step", "Destroying pool/app (zfs destroy -r)".to_string())),
            "missing destroy step: {events:?}"
        );
        assert_eq!(
            events.last(),
            Some(&("info", "  Destroyed pool/app".to_string())),
            "the verified destroy is narrated last: {events:?}"
        );
    }

    /// A manager with no observer attached must put nothing on stdout;
    /// `hlctrl -o json` owns that stream.
    ///
    /// libtest captures `println!` inside its own process, so this re-runs
    /// the test binary with `--nocapture` on the ignored child below and
    /// inspects the child's real stdout.
    #[test]
    fn manager_without_observer_writes_nothing_to_stdout() {
        let exe = std::env::current_exe().expect("path to this test binary");
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
                "fs::destroy::tests::stdout_probe_child",
            ])
            .output()
            .expect("re-running this test binary for the stdout probe");

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "stdout probe child failed\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
        );
        assert!(
            stdout.contains("1 passed"),
            "stdout probe child did not run the destroy:\n{stdout}"
        );
        for marker in NARRATION_MARKERS {
            assert!(
                !stdout.contains(marker),
                "narration reached stdout with no observer attached: {marker:?} in:\n{stdout}"
            );
        }
        for glyph in ['\u{2139}', '\u{25b6}', '\u{26a0}'] {
            assert!(
                !stdout.contains(glyph),
                "a human-log glyph reached stdout: {glyph:?} in:\n{stdout}"
            );
        }
    }

    /// Child half of [`manager_without_observer_writes_nothing_to_stdout`]:
    /// the same destroy as `observer_receives_step_and_info`, with no
    /// observer, so every emission takes the `tracing` fallback.
    #[tokio::test]
    #[ignore = "child process of manager_without_observer_writes_nothing_to_stdout"]
    async fn stdout_probe_child() {
        let (_n, _h, m) = setup(app());
        m.destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_policy_read_is_cached_and_never_a_step() {
        let (_n, h, m) = setup(app());
        m.destroy_dataset(&ds("pool/app"), &nothing())
            .await
            .unwrap();
        assert!(h.calls_of(Method::MetaPolicyGet).len() <= 1);
    }
}
