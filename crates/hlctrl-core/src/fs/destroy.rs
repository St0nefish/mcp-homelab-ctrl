//! Dataset destroy: a read-only preflight, and a destroy that re-runs it and
//! acts only when nothing it found is left unresolved.
//!
//! `zfs destroy -r` on a busy dataset does not fail cleanly. It works through
//! the hierarchy, destroying snapshots as it goes, and fails "dataset is busy"
//! on the filesystem itself — leaving the dataset in place with part of its
//! history gone. Everything here is arranged so that the only failure that can
//! happen after anything is irreversibly gone is one this code cannot see
//! coming (see *Limits*), and that one says so.
//!
//! # Preflight ([`ZfsManager::dataset_destroy_preflight`])
//!
//! Read-only. It reports, for the dataset and every descendant `-r` would
//! destroy:
//!
//! - the datasets themselves, each evaluated by the path guard for
//!   [`Operation::Destroy`] — a denied descendant, or one the guard hides
//!   entirely, is a [`Blocker::GuardDenied`]: the set `-r` destroys is the
//!   node's, not the guard-filtered one, so a hidden child must refuse the
//!   destroy rather than silently shrink it. A name the guard hides appears
//!   nowhere else in the report either: a mount, a dry-run row, a clone or an
//!   origin that would name one is left out or shown as hidden;
//! - a pool's root dataset ([`Blocker::PoolRoot`]): `zfs destroy -r <pool>`
//!   destroys everything under the root and leaves the root itself;
//! - a mounted filesystem with `mountpoint=legacy` ([`Blocker::LegacyMount`]):
//!   `zfs unmount` refuses it;
//! - every snapshot, its user holds ([`Blocker::Hold`]) and its clones — a
//!   clone outside the hierarchy is a [`Blocker::Clone`] (`-R` is never
//!   emitted);
//! - the `zfs destroy -r -nv` dry run ([`Blocker::DryRunFailed`] if it fails);
//! - the host's mounts of the hierarchy, and those that are not a dataset's
//!   own ([`Blocker::HostMount`]: a bind mount, a mounted snapshot — `zfs
//!   unmount` removes one mount of a dataset and leaves the rest);
//! - NFSv4 clients holding state on those devices
//!   ([`Blocker::NfsDelegationHolder`]), each with everything else it holds
//!   and nfsd's boot-unique `clientid` for it ([`crate::fs::nfsd`]);
//! - a device with NFS state whose every mount has another mount stacked over
//!   it ([`Blocker::MountCovered`]): nfsd's `unlock_filesystem` takes a path,
//!   and the kernel resolves it to whatever is mounted on top;
//! - mount namespaces and containers holding the dataset
//!   ([`Blocker::ContainerHolder`], [`Blocker::NamespaceHolder`];
//!   [`crate::fs::holders`]).
//!
//! # Destroy ([`ZfsManager::destroy_dataset`])
//!
//! 1. The guard is asked for [`Operation::Destroy`] on the dataset before
//!    anything runs: a denial costs zero commands, and so does a pool root
//!    ([`DestroyError::PoolRoot`]).
//! 2. A **fresh** preflight. Every remediation the caller asks for must name
//!    something that preflight found — a hold (`snapshot`, `tag`) or an NFS
//!    client id — or the request is refused as stale. Every blocker must be
//!    covered by a requested remediation ([`DestroyPreflight::unresolved`]),
//!    or the destroy is refused and the unresolved blockers are returned. NFS
//!    holders count as covered **provisionally** by `unshare_nfs` alone: the
//!    run finds out in step 4 whether the unshare and the unlock were enough.
//! 3. Every command the run will issue is built — and every guard evaluation
//!    made — before the first one runs. The values in them are the preflight's
//!    own (an enumerated hold, a listed dataset), never the request's.
//! 4. `zfs unshare` the NFS-shared datasets if asked. A dataset an earlier
//!    unshare already withdrew is not an error — recognised only by `zfs`
//!    exiting 1 with exactly the one line `cannot unshare '<dataset>': not
//!    currently shared`. Then, when the caller asked for any NFS remediation
//!    and the preflight found NFS state: write one mount point of each
//!    filesystem carrying state — one that no other mount covers — to nfsd's
//!    `unlock_filesystem`, which releases the state on that filesystem only (a
//!    node whose nfsd has no such file skips this, recorded as
//!    [`CompletedStep::NfsUnlockUnavailable`]), and re-scan nfsd. A named
//!    client whose id now belongs to a different client (another `clientid`,
//!    name or address than the preflight saw) refuses the run as stale. Any
//!    client still holding state that the caller did not name in
//!    [`DestroyOptions::expire_nfs_clients`] stops the run with
//!    [`DestroyError::NfsStillHeld`], before anything is expired or unmounted.
//!    Otherwise expire the named clients that still hold state (`expire` to
//!    their `ctl`, which drops all of a client's state; a client whose record
//!    vanished before the write counts as expired) and re-scan again. Refuse
//!    to go on if any client still holds state on the dataset.
//! 5. `zfs unmount` every mounted filesystem of the hierarchy, each named on
//!    its own and **as its own step**, deepest mount point first (ties by
//!    dataset name). One that an earlier command already took down is not an
//!    error — recognised only by `zfs` exiting 1 with exactly the one line
//!    `cannot unmount '<dataset or mount point>': not currently mounted`; any
//!    other failure stops here with [`DestroyError::Unmount`]: nothing has
//!    been destroyed.
//! 6. Read what is mounted **again**: the host's mount table and the holder
//!    scan. Anything of the hierarchy still mounted, in the host namespace or
//!    another, stops the run with [`DestroyError::StillMounted`]: nothing has
//!    been destroyed. This is what decides that the unmount worked — not the
//!    preflight's guess about which mounts propagation would remove.
//! 7. Release the named holds. They go last of the reversible steps, so every
//!    abort before this leaves them in place.
//! 8. `zfs destroy -r`. A failure here is [`DestroyError::Destroy`], whose
//!    message says that snapshots may already be gone.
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
//! - The hierarchy is not listed again between the fresh preflight and `zfs
//!   destroy -r`: a dataset or a hold created in that window is destroyed
//!   without having been seen.
//! - A mount namespace kept alive without any process in it — by an nsfs bind
//!   mount, as `unshare --mount=<file>` and snapd's `/run/snapd/ns/*.mnt`
//!   make — is not scanned ([`crate::fs::holders`] finds namespaces through
//!   `/proc/<pid>`). If such a namespace holds its own copy of a dataset's
//!   mount, the host's unmount succeeds, the re-check finds nothing, and `zfs
//!   destroy -r` fails busy after it has destroyed snapshots.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::Serialize;

use crate::error::{HlError, SshError, error_chain};
use crate::frag;
use crate::fs::error::FsError;
use crate::fs::guard::{Operation, Outcome, Target};
use crate::fs::holders::{self, HolderClass, HolderScan, MountHolder};
use crate::fs::model::{Backend, DatasetId, SnapshotId};
use crate::fs::mountinfo::{DevId, MountEntry, parse_mountinfo, source_within};
use crate::fs::nfsd::{self, NfsClientHold, NfsClientId};
use crate::fs::path::DatasetName;
use crate::fs::zfs::{ZFS_DESTROY_RECURSIVE, ZFS_RELEASE, ZFS_UNMOUNT, ZFS_UNSHARE, ZfsManager};
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshOutput;

/// How many snapshots one `zfs holds` names.
const HOLDS_BATCH: usize = 128;

/// What a name the guard hides is shown as where a report would otherwise echo
/// it (a clone's or an origin's name).
const HIDDEN: &str = "(hidden by the guard)";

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
    /// hidden when the guard hides the dataset it lives in.
    pub origin: Option<String>,
}

/// A snapshot `zfs destroy -r` would destroy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubtreeSnapshot {
    pub name: String,
    /// Number of user holds.
    pub userrefs: u64,
    /// Datasets cloned from this snapshot. A clone the guard hides is shown as
    /// hidden.
    pub clones: Vec<String>,
}

/// A user hold, named the way [`DestroyOptions::release_holds`] names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HoldRef {
    pub snapshot: String,
    pub tag: String,
}

/// One `zfs holds -H` row.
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
    /// The dry run ran and exited 0.
    pub ok: bool,
    /// Every `would destroy <name>` row the guard lets the caller see, in
    /// order.
    pub would_destroy: Vec<String>,
    /// The `would reclaim <size>` row's value.
    pub would_reclaim: Option<String>,
    /// Why it did not succeed: `zfs`'s own stderr, or why it was not run.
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
    /// this one. A path given to the kernel (nfsd's `unlock_filesystem`)
    /// would act on what covers it.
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
    /// absent for datasets the guard hides from this caller entirely —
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
    /// A snapshot in the hierarchy has a clone outside it.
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
    /// A container holds the dataset (an independent bind mount, or a
    /// process inside it with a reference). Stop the container first.
    ContainerHolder {
        container: String,
        container_id: String,
        pid: u32,
        mnt_ns: u64,
        independent_mount: bool,
        open_reference: bool,
    },
    /// A process or a non-container mount namespace holds the dataset.
    NamespaceHolder {
        class: HolderClass,
        pid: u32,
        mnt_ns: u64,
        host_namespace: bool,
        independent_mount: bool,
        open_reference: bool,
    },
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
    /// nfsd's `unlock_filesystem` takes a path and would release the state of
    /// whatever covers it instead. Unmount what is stacked over it.
    MountCovered {
        dataset: String,
        mount_point: String,
    },
    /// `zfs destroy -r -nv` failed.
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
                class, pid, mnt_ns, ..
            } => write!(f, "{class} holder pid {pid} in mount namespace {mnt_ns}"),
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
                 hold state on it; nfsd's unlock_filesystem would act on the covering mount: \
                 unmount what covers it"
            ),
            Blocker::DryRunFailed { error } => write!(f, "dry run failed: {error}"),
        }
    }
}

/// The preflight report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DestroyPreflight {
    pub dataset: String,
    /// The dataset first, then every descendant the guard lets this caller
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
    /// releases the state with nfsd's `unlock_filesystem` and re-scans, and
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
    /// `zfs unshare` every NFS-shared dataset in the hierarchy first, so a
    /// client cannot re-acquire state before the unmount, then release the
    /// NFS state on the hierarchy with nfsd's `unlock_filesystem`. The
    /// `sharenfs` property is not changed.
    ///
    /// On its own this covers the preflight's NFS holders provisionally (see
    /// [`DestroyPreflight::unresolved`]): a client that still holds state after
    /// the unlock, and is not named in [`Self::expire_nfs_clients`], stops the
    /// run with [`DestroyError::NfsStillHeld`] before anything is unmounted.
    pub unshare_nfs: bool,
    /// NFS clients to expire. Expiring drops **all** of a client's state on
    /// the server, not only the part on this dataset — the preflight lists the
    /// rest. A named client is expired only if it still holds state on the
    /// dataset after nfsd's `unlock_filesystem` has been tried.
    ///
    /// Naming any client implies [`Self::unshare_nfs`]: the exports are
    /// withdrawn first. Either NFS remediation then makes the destroy try
    /// `unlock_filesystem` on every filesystem of the hierarchy the preflight
    /// found NFS state on.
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
    /// The mount point was written to nfsd's `unlock_filesystem`, releasing
    /// the state nfsd held on that filesystem. `source` is what is mounted
    /// there.
    UnlockedNfs {
        source: String,
        mount_point: String,
    },
    /// The NFS unlock was skipped: the node's nfsd has no `unlock_filesystem`.
    NfsUnlockUnavailable,
    ExpiredNfsClient {
        client_id: NfsClientId,
    },
    /// `zfs unmount` of the dataset. Not recorded for a dataset an earlier
    /// unmount of the run had already taken down.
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
                "skipped the NFS unlock: this node's nfsd has no {}",
                nfsd::NFSD_UNLOCK_FILESYSTEM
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

/// What became of nfsd's `unlock_filesystem` in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfsUnlock {
    /// Every filesystem with NFS state was written to it.
    Ran,
    /// The node's nfsd has no `unlock_filesystem`; nothing was written.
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
        NfsUnlock::Unavailable => format!(
            "the unlock was skipped (this node's nfsd has no {})",
            nfsd::NFSD_UNLOCK_FILESYSTEM
        ),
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
    /// Nothing was changed: the guard refused, the dataset does not exist, or
    /// the preflight could not be read.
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
    /// find, or an NFS client id that, re-read during the run, belongs to a
    /// different client than the preflight saw. Nothing was destroyed; the
    /// steps before the refusal (an unshare, an unlock) are in `completed`,
    /// empty when the refusal came before any of them.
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
    /// `unlock_filesystem` was written, `expired` which clients this run
    /// expired, and `not_named` the clients still holding state that the
    /// request did not name in [`DestroyOptions::expire_nfs_clients`] — when
    /// there are any, nothing was expired.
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

/// A command that could not be built (a value the quoting layer refused)
/// before anything ran. The [`SshError`] is kept, not rendered.
impl From<SshError> for DestroyError {
    fn from(e: SshError) -> Self {
        DestroyError::Fs(FsError::Ssh(e))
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

    /// The typed transport cause, when there is one.
    pub fn ssh_source(&self) -> Option<&SshError> {
        match self {
            DestroyError::Fs(e) => e.ssh_source(),
            DestroyError::Remediation { source: e, .. }
            | DestroyError::Unmount { source: e, .. }
            | DestroyError::Destroy { source: e, .. }
            | DestroyError::Verify { source: e, .. } => e.ssh_source(),
            _ => None,
        }
    }
}

/// The edge where a destroy failure becomes an [`HlError`].
///
/// - A guard refusal is [`HlError::Denied`], a missing dataset
///   [`HlError::NotFound`], and a pool root [`HlError::InvalidInput`].
/// - A `Connection`/`Timeout` cause is [`HlError::Unreachable`], with the
///   whole message (including completed steps) and the transport's own reason
///   kept.
/// - Everything else is [`HlError::Fs`] with the full rendered message.
impl From<DestroyError> for HlError {
    fn from(e: DestroyError) -> Self {
        match e {
            DestroyError::Fs(FsError::Denied(message)) => HlError::Denied { message },
            DestroyError::Fs(FsError::NotFound(message)) => HlError::NotFound { message },
            DestroyError::Fs(fs) => fs.into(),
            DestroyError::PoolRoot { .. } => HlError::InvalidInput {
                message: e.to_string(),
            },
            other => match other.ssh_source() {
                Some(SshError::Connection { node, .. } | SshError::Timeout { node }) => {
                    HlError::Unreachable {
                        node: node.clone(),
                        message: error_chain(&other),
                    }
                }
                _ => HlError::Fs(other.to_string()),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// `-` and the empty string are ZFS's "none".
fn dash_none(v: &str) -> Option<String> {
    (!v.is_empty() && v != "-").then(|| v.to_string())
}

/// Parse `zfs list -H -o name,type,mountpoint,mounted,sharenfs,origin`.
pub(crate) fn parse_subtree(stdout: &str, root: &str) -> Result<Vec<SubtreeDataset>, FsError> {
    let mut out = Vec::new();
    for line in stdout.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 6 {
            return Err(FsError::Parse(format!(
                "unexpected `zfs list` row {line:?}: expected 6 tab-separated fields"
            )));
        }
        if !matches!(f[1], "filesystem" | "volume") {
            return Err(FsError::Parse(format!(
                "unexpected dataset type {:?} in `zfs list` row {line:?}",
                f[1]
            )));
        }
        if !source_within(f[0], root) || f[0].contains('@') {
            return Err(FsError::Parse(format!(
                "`zfs list -r {root}` returned {:?}, which is not in its hierarchy",
                f[0]
            )));
        }
        out.push(SubtreeDataset {
            name: f[0].to_string(),
            kind: f[1].to_string(),
            mountpoint: f[2].to_string(),
            mounted: f[3] == "yes",
            sharenfs: f[4].to_string(),
            origin: dash_none(f[5]),
        });
    }
    if out.first().map(|d| d.name.as_str()) != Some(root) {
        return Err(FsError::Parse(format!(
            "`zfs list -r {root}` did not list {root} first"
        )));
    }
    Ok(out)
}

/// Parse `zfs list -H -o name,userrefs,clones -t snapshot`.
pub(crate) fn parse_snapshots(stdout: &str, root: &str) -> Result<Vec<SubtreeSnapshot>, FsError> {
    let mut out = Vec::new();
    for line in stdout.lines().filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 3 || !f[0].contains('@') || !source_within(f[0], root) {
            return Err(FsError::Parse(format!(
                "unexpected `zfs list -t snapshot` row {line:?}"
            )));
        }
        let userrefs = f[1]
            .parse::<u64>()
            .map_err(|e| FsError::Parse(format!("invalid userrefs in row {line:?}: {e}")))?;
        let clones = match dash_none(f[2]) {
            None => Vec::new(),
            Some(c) => c.split(',').map(str::to_string).collect(),
        };
        out.push(SubtreeSnapshot {
            name: f[0].to_string(),
            userrefs,
            clones,
        });
    }
    Ok(out)
}

/// Parse `zfs holds -H` rows: `snapshot<TAB>tag<TAB>timestamp`.
pub(crate) fn parse_holds(stdout: &str) -> Result<Vec<SnapshotHold>, FsError> {
    stdout
        .lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 3 || f[1].is_empty() {
                return Err(FsError::Parse(format!(
                    "unexpected `zfs holds` row {line:?}"
                )));
            }
            Ok(SnapshotHold {
                snapshot: f[0].to_string(),
                tag: f[1].to_string(),
                timestamp: f[2].to_string(),
            })
        })
        .collect()
}

/// Parse `zfs destroy -nv` output: `would destroy <name>` and `would reclaim
/// <size>` rows (the shape `tests/integration/fs_real_output.rs` pins). Any
/// other row, or a name outside `root`'s hierarchy, is an error.
pub(crate) fn parse_dry_run(stdout: &str, root: &str) -> Result<DryRun, FsError> {
    let mut dry = DryRun {
        ok: true,
        ..DryRun::default()
    };
    for line in stdout.lines().filter(|l| !l.is_empty()) {
        if let Some(name) = line.strip_prefix("would destroy ") {
            if !source_within(name, root) {
                return Err(FsError::Parse(format!(
                    "`zfs destroy -r -nv {root}` would destroy {name:?}, outside its hierarchy"
                )));
            }
            dry.would_destroy.push(name.to_string());
        } else if let Some(size) = line.strip_prefix("would reclaim ") {
            dry.would_reclaim = Some(size.to_string());
        } else {
            return Err(FsError::Parse(format!(
                "unexpected `zfs destroy -nv` row {line:?}"
            )));
        }
    }
    Ok(dry)
}

// ---------------------------------------------------------------------------
// Pieces shared by the preflight and the destroy
// ---------------------------------------------------------------------------

/// Is `result` `zfs list`'s "dataset does not exist" answer?
///
/// `zfs list` exits 1 for every error it reports, so the exit code alone does
/// not say that the dataset is absent — `failed to initialize ZFS library` and
/// `pool I/O is currently suspended` exit 1 too, and would otherwise read as a
/// missing dataset (or, after a destroy, as a verified one).
fn is_absent(result: &Result<SshOutput, SshError>) -> bool {
    match result {
        Ok(SshOutput {
            exit_code: 1,
            stderr,
            ..
        })
        | Err(SshError::RemoteExit {
            code: 1, stderr, ..
        }) => stderr.contains("does not exist"),
        _ => false,
    }
}

/// Did the command exit 1 with exactly one stderr line, and is that line one
/// of `expected`?
///
/// `expected` is built from the preflight's own values. A substring test
/// would not do: a dataset name may contain spaces, so the name in another
/// error ("cannot unshare 'pool/not currently shared': permission denied")
/// could carry the phrase and pass for the benign answer.
fn failed_with_exactly(result: &Result<SshOutput, SshError>, expected: &[&str]) -> bool {
    let stderr = match result {
        Ok(SshOutput {
            exit_code: 1,
            stderr,
            ..
        })
        | Err(SshError::RemoteExit {
            code: 1, stderr, ..
        }) => stderr,
        _ => return false,
    };
    let mut lines = stderr.lines();
    match (lines.next(), lines.next()) {
        (Some(line), None) => expected.contains(&line),
        _ => false,
    }
}

/// The one stderr line `zfs unshare <dataset>` exits 1 with when the dataset
/// is not shared.
fn not_shared_line(dataset: &str) -> String {
    format!("cannot unshare '{dataset}': not currently shared")
}

/// The one stderr line `zfs unmount` exits 1 with when the filesystem is not
/// mounted, naming it as it was named on the command line (`target`).
fn not_mounted_line(target: &str) -> String {
    format!("cannot unmount '{target}': not currently mounted")
}

/// Are two sightings of an nfsd client id the same client? nfsd reuses
/// directory ids, so the id alone does not say; the boot-unique `clientid`,
/// the name and the address together do.
fn same_client(a: &NfsClientHold, b: &NfsClientHold) -> bool {
    a.client_id == b.client_id
        && a.clientid == b.clientid
        && a.name == b.name
        && a.address == b.address
}

/// A command's result as a checked one: a non-zero exit or a transport failure
/// is an error that keeps its typed cause.
fn checked(result: Result<SshOutput, SshError>, context: &str) -> Result<SshOutput, FsError> {
    match result {
        Ok(out) if out.exit_code == 0 => Ok(out),
        Ok(out) => Err(FsError::Zfs(format!(
            "{context}: exit {}\nstderr: {}",
            out.exit_code, out.stderr
        ))),
        Err(e) => Err(FsError::zfs_op(context, e)),
    }
}

/// The [`nfsd::unlock_probe_cmd`] result as an answer: `true` when the node's
/// nfsd offers `unlock_filesystem`, `false` when `test -e` exits 1 without a
/// complaint (the file does not exist). Anything else is an error that keeps
/// its typed cause.
fn unlock_available(result: Result<SshOutput, SshError>) -> Result<bool, FsError> {
    let absent = matches!(
        &result,
        Ok(SshOutput { exit_code: 1, stderr, .. })
            | Err(SshError::RemoteExit { code: 1, stderr, .. })
            if stderr.is_empty()
    );
    if absent {
        return Ok(false);
    }
    checked(
        result,
        &format!("Failed to check for {}", nfsd::NFSD_UNLOCK_FILESYSTEM),
    )
    .map(|_| true)
}

/// The mounts to write to nfsd's `unlock_filesystem`, and the ones that
/// cannot be.
///
/// For each device the preflight found NFS state on: the first of the
/// preflight's mounts of it that no other mount covers
/// ([`DatasetMount::covered`]). nfsd releases state by superblock, so one
/// mount point per device is enough — but the kernel resolves the path it is
/// given, and a covered mount point resolves to what covers it. A device whose
/// every mount is covered has no usable path; its mounts are returned second,
/// for the preflight to report as [`Blocker::MountCovered`].
fn unlock_targets(
    mounts: &[DatasetMount],
    holders: &[NfsClientHold],
) -> (Vec<DatasetMount>, Vec<DatasetMount>) {
    let held: BTreeSet<DevId> = holders
        .iter()
        .flat_map(|h| h.held.iter().filter_map(|s| s.dev))
        .collect();
    let mut targets: Vec<DatasetMount> = Vec::new();
    let mut seen = BTreeSet::new();
    for m in mounts {
        if held.contains(&m.dev) && !m.covered && seen.insert(m.dev) {
            targets.push(m.clone());
        }
    }
    let unusable = mounts
        .iter()
        .filter(|m| held.contains(&m.dev) && !seen.contains(&m.dev))
        .cloned()
        .collect();
    (targets, unusable)
}

/// Is `path` the directory `dir` or below it (component-wise)?
fn path_at_or_below(path: &str, dir: &str) -> bool {
    dir == "/"
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// For each row of a mount table, whether another mount covers it: a mount
/// on the same mount point or on a directory above it that is not one of the
/// row's own ancestors (by parent id). Path lookup of the row's mount point
/// crosses into such a mount and never reaches the row.
///
/// Errs towards "covered": a mount this calls covered is one whose path is
/// not used, never one that is acted on by mistake.
fn covered_flags(entries: &[MountEntry]) -> Vec<bool> {
    let by_id: HashMap<u64, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.mount_id, i))
        .collect();
    (0..entries.len())
        .map(|i| {
            let mut ancestors = BTreeSet::from([i]);
            let mut at = i;
            // A parent id that is not in the table (the namespace root's)
            // ends the walk; the bound stops a malformed cycle.
            for _ in 0..entries.len() {
                match by_id.get(&entries[at].parent_id) {
                    Some(&p) if ancestors.insert(p) => at = p,
                    _ => break,
                }
            }
            let point = &entries[i].mount_point;
            entries
                .iter()
                .enumerate()
                .any(|(j, e)| !ancestors.contains(&j) && path_at_or_below(point, &e.mount_point))
        })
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

/// The filesystems to hand to `zfs unmount`, in order: every mounted
/// filesystem of the hierarchy except a `mountpoint=legacy` one (which `zfs
/// unmount` refuses, and the preflight reports as [`Blocker::LegacyMount`]),
/// deepest mount point first, ties broken by dataset name.
///
/// Each is named on its own. `zfs unmount <dataset>` is not relied on to take
/// a mounted descendant down with it — one with a locally set `mountpoint`
/// can stay mounted — so a descendant left to its parent's unmount could
/// survive to the re-check. A descendant an earlier command did take down is
/// "not currently mounted" when its turn comes, which the destroy accepts.
/// Deepest mount point first, because a filesystem cannot be unmounted while
/// another is mounted beneath its mount point, and the dataset hierarchy and
/// the mount point hierarchy need not agree.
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
            mnt_ns: h.mnt_ns,
            independent_mount: h.independent_mount,
            open_reference: h.open_reference,
        },
        None => Blocker::NamespaceHolder {
            class: h.class,
            pid: h.pid,
            mnt_ns: h.mnt_ns,
            host_namespace: h.host_namespace,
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
    /// Run `cmd`; a non-zero exit or a transport failure is an error that
    /// keeps its typed cause.
    pub(crate) async fn run_checked(
        &self,
        cmd: &RemoteCmd,
        context: &str,
    ) -> Result<SshOutput, FsError> {
        checked(
            self.runner()
                .run_remote(self.host(), self.user(), cmd)
                .await,
            context,
        )
    }

    /// Re-read nfsd's client table: the clients holding state on `devs`.
    async fn nfs_holding(
        &self,
        devs: &[DevId],
    ) -> Result<BTreeMap<NfsClientId, NfsClientHold>, FsError> {
        let scan = nfsd::scan(self).await?;
        Ok(nfsd::holds_on(&scan.clients, devs)
            .into_iter()
            .map(|h| (h.client_id, h))
            .collect())
    }

    /// The host namespace's ZFS mounts of `root`, of a descendant, or of a
    /// snapshot of either, each marked with whether another mount of the
    /// whole table covers it.
    async fn host_mounts(&self, root: &str) -> Result<Vec<DatasetMount>, FsError> {
        let cmd = RemoteCmd::new("cat")?.push_literal(frag!("/proc/self/mountinfo"));
        let out = self
            .run_checked(&cmd, "Failed to read the mount table")
            .await?;
        let table = parse_mountinfo(&out.stdout)?;
        let covered = covered_flags(&table);
        Ok(table
            .into_iter()
            .zip(covered)
            .filter(|(m, _)| m.is_zfs_mount_within(root))
            .map(|(m, covered)| DatasetMount {
                source: m.source,
                mount_point: m.mount_point,
                dev: m.dev,
                covered,
            })
            .collect())
    }

    /// Read-only destroy preflight for `dataset` (see the module docs).
    ///
    /// # Errors
    /// - [`FsError::Denied`] if the guard will not let `dataset` be named.
    /// - [`FsError::NotFound`] if it does not exist.
    /// - [`FsError::ZfsOp`]/[`FsError::Ssh`] (typed cause kept) for a
    ///   transport failure, [`FsError::Parse`] for output that does not parse.
    ///
    /// All as [`DestroyError::Fs`], so the preflight and the destroy end in
    /// the same [`HlError`] for the same fault. A guard refusal to *destroy*
    /// is not an error here; it is a [`Blocker::GuardDenied`] in the report.
    pub async fn dataset_destroy_preflight(
        &self,
        dataset: &DatasetName,
    ) -> Result<DestroyPreflight, DestroyError> {
        let root = DatasetId::from_name(dataset.clone(), self.guard())?;
        Ok(self.preflight(&root).await?)
    }

    async fn preflight(&self, root: &DatasetId) -> Result<DestroyPreflight, FsError> {
        let guard = self.guard();
        let root_name = root.token_for(guard, Operation::Read)?.to_string();
        let mut blockers = Vec::new();
        if root.name().depth() == 1 {
            blockers.push(Blocker::PoolRoot {
                dataset: root_name.clone(),
            });
        }

        // 1. The hierarchy, every member guard-evaluated for Destroy.
        let list = RemoteCmd::new("zfs")?
            .push_literal(frag!(
                "list -H -o name,type,mountpoint,mounted,sharenfs,origin -t filesystem,volume -r"
            ))
            .push_literal(frag!("--"))
            .operand(&root_name)?;
        let result = self
            .runner()
            .run_remote(self.host(), self.user(), &list)
            .await;
        if is_absent(&result) {
            return Err(FsError::NotFound(root_name));
        }
        let listed = checked(result, &format!("Failed to list {root_name}"))?.stdout;
        let mut datasets = Vec::new();
        let mut hidden = 0usize;
        let mut hidden_reason = None;
        for mut ds in parse_subtree(&listed, &root_name)? {
            let name = DatasetName::parse(&ds.name).map_err(|e| {
                FsError::Parse(format!("unparseable dataset name {:?}: {e}", ds.name))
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
                    dataset: Some(ds.name.clone()),
                    count: 1,
                    reason: reason.to_string(),
                });
            }
            if ds
                .origin
                .as_deref()
                .is_some_and(|origin| !guard.shows_dataset_name(origin))
            {
                ds.origin = Some(HIDDEN.to_string());
            }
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
        let snaps_cmd = RemoteCmd::new("zfs")?
            .push_literal(frag!("list -H -o name,userrefs,clones -t snapshot -r"))
            .push_literal(frag!("--"))
            .operand(&root_name)?;
        let snaps_out = self
            .run_checked(
                &snaps_cmd,
                &format!("Failed to list snapshots of {root_name}"),
            )
            .await?;
        let mut snapshots = Vec::new();
        for mut s in parse_snapshots(&snaps_out.stdout, &root_name)? {
            if !guard.shows_dataset_name(&s.name) {
                continue;
            }
            for clone in &mut s.clones {
                let outside = !source_within(clone, &root_name);
                if !guard.shows_dataset_name(clone) {
                    *clone = HIDDEN.to_string();
                }
                if outside {
                    blockers.push(Blocker::Clone {
                        snapshot: s.name.clone(),
                        clone: clone.clone(),
                    });
                }
            }
            snapshots.push(s);
        }

        // 3. Holds, for the snapshots that have any.
        let held: Vec<&str> = snapshots
            .iter()
            .filter(|s| s.userrefs > 0)
            .map(|s| s.name.as_str())
            .collect();
        let mut holds = Vec::new();
        for chunk in held.chunks(HOLDS_BATCH) {
            let mut cmd = RemoteCmd::new("zfs")?.push_literal(frag!("holds -H --"));
            for snap in chunk {
                cmd = cmd.operand(snap)?;
            }
            let out = self
                .run_checked(&cmd, &format!("Failed to list holds under {root_name}"))
                .await?;
            holds.extend(parse_holds(&out.stdout)?);
        }
        for h in &holds {
            blockers.push(Blocker::Hold {
                snapshot: h.snapshot.clone(),
                tag: h.tag.clone(),
            });
        }

        // 4. Dry run, only when the guard would allow the real thing: the
        // command is the destroy grant, and its token is released only for
        // `Operation::Destroy`.
        let dry_run = match root.token_for(guard, Operation::Destroy) {
            Err(e) => DryRun {
                ok: false,
                error: Some(format!("not run: {e}")),
                ..DryRun::default()
            },
            Ok(token) => {
                let cmd = ZFS_DESTROY_RECURSIVE
                    .cmd()
                    .push_literal(frag!("-nv"))
                    .push_literal(frag!("--"))
                    .operand(token)?;
                match self
                    .runner()
                    .run_remote(self.host(), self.user(), &cmd)
                    .await
                {
                    Ok(out) if out.exit_code == 0 => {
                        let mut dry = parse_dry_run(&out.stdout, &root_name)?;
                        dry.would_destroy.retain(|n| guard.shows_dataset_name(n));
                        dry
                    }
                    Ok(SshOutput { stderr, .. }) | Err(SshError::RemoteExit { stderr, .. }) => {
                        blockers.push(Blocker::DryRunFailed {
                            error: stderr.clone(),
                        });
                        DryRun {
                            ok: false,
                            error: Some(stderr),
                            ..DryRun::default()
                        }
                    }
                    Err(e) => {
                        return Err(FsError::zfs_op(
                            format!("Failed to dry-run the destroy of {root_name}"),
                            e,
                        ));
                    }
                }
            }
        };

        // 5. Host mounts and their devices. A mount of a dataset the guard
        // hides is neither reported nor looked for.
        let mounts: Vec<DatasetMount> = self
            .host_mounts(&root_name)
            .await?
            .into_iter()
            .filter(|m| guard.shows_dataset_name(&m.source))
            .collect();
        blockers.extend(
            stray_mounts(&datasets, &mounts)
                .into_iter()
                .map(host_mount_blocker),
        );
        let devs = devices(&mounts);

        // 6. NFSv4 state on those devices.
        let scan = nfsd::scan(self).await?;
        let nfs = NfsReport {
            available: scan.available,
            holders: nfsd::holds_on(&scan.clients, &devs),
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
        // A filesystem with NFS state and no mount point the unlock could be
        // given: every path to it resolves to something stacked over it.
        blockers.extend(
            unlock_targets(&mounts, &nfs.holders)
                .1
                .into_iter()
                .map(|m| Blocker::MountCovered {
                    dataset: m.source,
                    mount_point: m.mount_point,
                }),
        );

        // 7. Mount-namespace and container holders.
        let holders = holders::scan(self, &root_name, &devs).await?;
        blockers.extend(
            holders
                .holders
                .iter()
                .filter(|h| h.blocks_destroy())
                .map(holder_blocker),
        );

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
        // Before any command: a refused destroy costs nothing.
        root.token_for(guard, Operation::Destroy)?;
        if root.name().depth() == 1 {
            return Err(DestroyError::PoolRoot {
                dataset: root.name().to_string(),
            });
        }

        let pre = self.preflight(&root).await?;
        let name = pre.dataset.clone();

        // Re-verify every requested remediation against the fresh scan.
        let stale = |message: String| DestroyError::StaleRequest {
            dataset: name.clone(),
            message,
            completed: Vec::new(),
        };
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

        // Build every command — and make every guard evaluation — up front.
        // Each value comes from what the preflight enumerated, never from the
        // request: the request only selects among them.
        let mut releases = Vec::new();
        for h in pre
            .holds
            .iter()
            .filter(|h| wanted_holds.contains(&(h.snapshot.as_str(), h.tag.as_str())))
        {
            let id = SnapshotId::parse(Backend::Zfs, &h.snapshot, guard)?;
            let cmd = ZFS_RELEASE
                .cmd()
                .push_literal(frag!("--"))
                .arg(&h.tag)?
                .operand(id.token_for(guard, Operation::Destroy)?)?;
            releases.push((h, cmd));
        }
        // Naming clients to expire implies the unshare: nfsd releases a
        // delegation on `unlock_filesystem` only once the filesystem is no
        // longer exported, and the unlock is the less disruptive path than
        // expiring the client.
        let unshare_first = opts.unshare_nfs || !opts.expire_nfs_clients.is_empty();
        let mut unshares = Vec::new();
        if unshare_first {
            for ds in pre.datasets.iter().filter(|d| {
                d.kind == "filesystem" && d.mounted && !matches!(d.sharenfs.as_str(), "off" | "-")
            }) {
                let id = DatasetId::parse(&ds.name, guard)?;
                let cmd = ZFS_UNSHARE
                    .cmd()
                    .push_literal(frag!("--"))
                    .operand(id.token_for(guard, Operation::Destroy)?)?;
                unshares.push((ds.name.clone(), ds.sharenfs.clone(), cmd));
            }
        }
        let mut expiries = Vec::new();
        for &id in &expire_ids {
            expiries.push((id, nfsd::expire_cmd(id).map_err(FsError::from)?));
        }
        // The unlock comes with any NFS remediation the caller asked for, and
        // only when the preflight found state to release. Its mount points are
        // the preflight's own mountinfo rows, each one no other mount covers
        // (a device without one is a `MountCovered` blocker, so the run never
        // gets here with it).
        let nfs_remediation = unshare_first && !pre.nfs.holders.is_empty();
        let unlocks = if nfs_remediation {
            unlock_targets(&pre.mounts, &pre.nfs.holders).0
        } else {
            Vec::new()
        };
        let unlock_probe = nfsd::unlock_probe_cmd().map_err(FsError::from)?;
        let unlock = nfsd::unlock_cmd().map_err(FsError::from)?;
        let mut unmounts = Vec::new();
        for ds in unmount_order(&pre.datasets) {
            let id = DatasetId::parse(&ds.name, guard)?;
            let cmd = ZFS_UNMOUNT
                .cmd()
                .push_literal(frag!("--"))
                .operand(id.token_for(guard, Operation::Destroy)?)?;
            unmounts.push((ds.name.clone(), ds.mountpoint.clone(), cmd));
        }
        let destroy = ZFS_DESTROY_RECURSIVE
            .cmd()
            .push_literal(frag!("--"))
            .operand(root.token_for(guard, Operation::Destroy)?)?;
        let verify = RemoteCmd::new("zfs")?
            .push_literal(frag!("list -H -o name --"))
            .operand(root.token_for(guard, Operation::Read)?)?;
        let devs = devices(&pre.mounts);

        let mut done: Vec<CompletedStep> = Vec::new();

        // Withdraw the NFS shares.
        for (ds, previous, cmd) in unshares {
            self.emit_step(&format!("Unsharing {ds} (sharenfs={previous})"));
            let result = self
                .runner()
                .run_remote(self.host(), self.user(), &cmd)
                .await;
            // `zfs unshare <dataset>` withdraws the shares of the datasets under
            // it as well, so one an earlier unshare already took is "not
            // currently shared" when its turn comes: the state wanted. Only
            // that exact answer, for this dataset, is taken for it.
            if failed_with_exactly(&result, &[not_shared_line(&ds).as_str()]) {
                self.emit_info(&format!("  {ds} is already unshared"));
                continue;
            }
            if let Err(source) = checked(result, &format!("Failed to unshare {ds}")) {
                return Err(remediation(&name, format!("unshare of {ds}"), done, source));
            }
            done.push(CompletedStep::UnsharedNfs {
                dataset: ds,
                sharenfs: previous,
            });
        }

        // Release the NFS state: first per filesystem (`unlock_filesystem`),
        // then — for the named clients that still hold some — per client
        // (`expire`), re-scanning after each; then make sure none still holds
        // state on the dataset.
        if nfs_remediation {
            let probe = self
                .runner()
                .run_remote(self.host(), self.user(), &unlock_probe)
                .await;
            let available = match unlock_available(probe) {
                Ok(available) => available,
                Err(source) => {
                    return Err(remediation(
                        &name,
                        "check for nfsd's unlock_filesystem".to_string(),
                        done,
                        source,
                    ));
                }
            };
            let unlock_outcome = if available {
                for m in unlocks {
                    self.emit_step(&format!(
                        "Releasing nfsd state on {} (at {})",
                        m.source, m.mount_point
                    ));
                    let result = self
                        .runner()
                        .run_remote_with_stdin(
                            self.host(),
                            self.user(),
                            &unlock,
                            &nfsd::unlock_stdin(&m.mount_point),
                        )
                        .await;
                    if let Err(source) = checked(
                        result,
                        &format!("Failed to release nfsd state on {}", m.mount_point),
                    ) {
                        return Err(remediation(
                            &name,
                            format!("NFS unlock of {}", m.mount_point),
                            done,
                            source,
                        ));
                    }
                    done.push(CompletedStep::UnlockedNfs {
                        source: m.source,
                        mount_point: m.mount_point,
                    });
                }
                NfsUnlock::Ran
            } else {
                self.emit_info(&format!(
                    "  {} does not exist on this node; skipping the NFS unlock",
                    nfsd::NFSD_UNLOCK_FILESYSTEM
                ));
                done.push(CompletedStep::NfsUnlockUnavailable);
                NfsUnlock::Unavailable
            };
            // What the unshare and the unlock left: the expiry decisions are
            // made on this, never on the preflight's reading.
            let mut holding = match self.nfs_holding(&devs).await {
                Ok(holding) => holding,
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
                for (id, cmd) in expiries
                    .into_iter()
                    .filter(|(id, _)| holding.contains_key(id))
                {
                    self.emit_step(&format!("Expiring NFS client {id}"));
                    let result = self
                        .runner()
                        .run_remote_with_stdin(self.host(), self.user(), &cmd, nfsd::EXPIRE_STDIN)
                        .await;
                    let Err(source) = checked(result, &format!("Failed to expire NFS client {id}"))
                    else {
                        done.push(CompletedStep::ExpiredNfsClient { client_id: id });
                        expired.push(id);
                        continue;
                    };
                    // A client whose lease ran out since the re-scan has lost
                    // its directory, and the write fails. Gone is what the
                    // expiry was for; any other failure stops the run.
                    match nfsd::scan(self).await {
                        Ok(scan) if !scan.clients.iter().any(|c| c.id == id) => {
                            self.emit_info(&format!(
                                "  NFS client {id} is already gone; nothing to expire"
                            ));
                        }
                        _ => {
                            return Err(remediation(
                                &name,
                                format!("expiry of NFS client {id}"),
                                done,
                                source,
                            ));
                        }
                    }
                }
                holding = match self.nfs_holding(&devs).await {
                    Ok(holding) => holding,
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
        for (ds, mountpoint, cmd) in unmounts {
            self.emit_step(&format!("Unmounting {ds}"));
            let result = self
                .runner()
                .run_remote(self.host(), self.user(), &cmd)
                .await;
            // An earlier unmount of the run may have taken this one down with
            // it; "not currently mounted" is then the state wanted. Only that
            // exact answer, naming this dataset (or its mount point), is taken
            // for it. Whether the hierarchy really is unmounted is the
            // re-check's question.
            let by_name = not_mounted_line(&ds);
            let by_path = not_mounted_line(&mountpoint);
            if failed_with_exactly(&result, &[by_name.as_str(), by_path.as_str()]) {
                self.emit_info(&format!("  {ds} is already unmounted"));
                continue;
            }
            if let Err(source) = checked(result, &format!("Failed to unmount {ds}")) {
                return Err(DestroyError::Unmount {
                    dataset: name,
                    target: ds,
                    completed: done,
                    source: Box::new(source),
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
        let host = match self.host_mounts(&name).await {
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
        let scan = match holders::scan(self, &name, &devs).await {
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
            .map(|m| {
                // A mount of a dataset the guard hides is still a survivor; it
                // is reported without its name.
                if guard.shows_dataset_name(&m.source) {
                    host_mount_blocker(m)
                } else {
                    Blocker::HostMount {
                        source: HIDDEN.to_string(),
                        mount_point: HIDDEN.to_string(),
                    }
                }
            })
            .chain(scan.holders.iter().map(holder_blocker))
            .collect();
        if !survivors.is_empty() {
            return Err(DestroyError::StillMounted {
                dataset: name,
                survivors,
                completed: done,
            });
        }

        // Release the named holds: the last step that can still be undone.
        for (h, cmd) in releases {
            self.emit_step(&format!("Releasing hold {:?} on {}", h.tag, h.snapshot));
            if let Err(source) = self
                .run_checked(
                    &cmd,
                    &format!("Failed to release hold {:?} on {}", h.tag, h.snapshot),
                )
                .await
            {
                return Err(remediation(
                    &name,
                    format!("release of hold {:?} on {}", h.tag, h.snapshot),
                    done,
                    source,
                ));
            }
            done.push(CompletedStep::ReleasedHold {
                snapshot: h.snapshot.clone(),
                tag: h.tag.clone(),
            });
        }

        // Destroy.
        self.emit_step(&format!("Destroying {name} (zfs destroy -r)"));
        if let Err(source) = self
            .run_checked(&destroy, &format!("Failed to destroy {name}"))
            .await
        {
            return Err(DestroyError::Destroy {
                dataset: name,
                completed: done,
                source: Box::new(source),
            });
        }
        done.push(CompletedStep::Destroyed {
            dataset: name.clone(),
        });

        // Verify.
        let result = self
            .runner()
            .run_remote(self.host(), self.user(), &verify)
            .await;
        if is_absent(&result) {
            done.push(CompletedStep::VerifiedGone {
                dataset: name.clone(),
            });
            self.emit_info(&format!("  Destroyed {name}"));
            return Ok(DestroyOutcome {
                dataset: name,
                steps: done,
                destroyed: pre.dry_run.would_destroy,
            });
        }
        match checked(result, &format!("Failed to list {name}")) {
            Ok(_) => Err(DestroyError::StillPresent {
                dataset: name,
                completed: done,
            }),
            Err(source) => Err(DestroyError::Verify {
                dataset: name,
                completed: done,
                source: Box::new(source),
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::fs::guard::{Namespace, PathGuard};
    use crate::fs::mountinfo::DevId;
    use crate::ssh::SshRunner;

    /// Records `run_remote` and `run_remote_with_stdin` calls in **one**
    /// ordered list (stdin calls prefixed `<stdin> `), so a golden sequence
    /// can assert that an expiry happened before the unmount.
    struct OrderedRunner {
        responses: Mutex<VecDeque<Result<SshOutput, SshError>>>,
        calls: Mutex<Vec<String>>,
    }

    impl OrderedRunner {
        fn new(responses: Vec<Result<SshOutput, SshError>>) -> Arc<Self> {
            Arc::new(Self {
                responses: Mutex::new(responses.into()),
                calls: Mutex::new(Vec::new()),
            })
        }
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        /// Responses nobody asked for.
        fn unconsumed(&self) -> usize {
            self.responses.lock().unwrap().len()
        }
        fn record(&self, entry: String) -> Result<SshOutput, SshError> {
            self.calls.lock().unwrap().push(entry);
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| {
                    Err(SshError::Spawn {
                        node: "mock".into(),
                        reason: "OrderedRunner: response queue exhausted".into(),
                    })
                })
        }
    }

    #[async_trait::async_trait]
    impl SshRunner for OrderedRunner {
        async fn run_remote(
            &self,
            _host: &str,
            _user: &str,
            command: &RemoteCmd,
        ) -> Result<SshOutput, SshError> {
            let c = command.to_command_string();
            crate::privileges::assert_registered(&c);
            self.record(c)
        }

        async fn run_remote_with_stdin(
            &self,
            _host: &str,
            _user: &str,
            command: &RemoteCmd,
            stdin: &[u8],
        ) -> Result<SshOutput, SshError> {
            let c = command.to_command_string();
            crate::privileges::assert_registered(&c);
            self.record(format!("<stdin {:?}> {c}", String::from_utf8_lossy(stdin)))
        }
    }

    fn ok(s: &str) -> Result<SshOutput, SshError> {
        Ok(SshOutput::ok(s))
    }

    fn exit(code: i32, stderr: &str) -> Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "charlie".into(),
            code,
            stderr: stderr.into(),
        })
    }

    fn guard() -> PathGuard {
        PathGuard::builder()
            .allow(Namespace::Dataset, "pool/*")
            .unwrap()
            .block(Namespace::Dataset, "pool/app/locked")
            .unwrap()
            .build()
    }

    fn mgr(runner: Arc<OrderedRunner>) -> ZfsManager {
        ZfsManager::new(runner, "charlie", "deployer", Vec::new(), None).with_guard(guard())
    }

    fn ds(name: &str) -> DatasetName {
        DatasetName::parse(name).unwrap()
    }

    const LIST: &str = "zfs list -H -o name,type,mountpoint,mounted,sharenfs,origin -t filesystem,volume -r -- pool/app";
    const SNAPS: &str = "zfs list -H -o name,userrefs,clones -t snapshot -r -- pool/app";
    const DRY: &str = "sudo zfs destroy -r -nv -- pool/app";
    const MOUNTINFO: &str = "cat /proc/self/mountinfo";
    const NFS: &str =
        "sudo grep -r -a -H --include=info --include=states -e '' -- /proc/fs/nfsd/clients";
    const HOLDERS: &str = "grep -l -s -F -e pool/app -- /proc/[0-9]*/mountinfo || true; test -r /proc/1/mountinfo || { echo 'cannot read /proc/1/mountinfo' >&2; exit 3; }";
    const UNMOUNT: &str = "sudo zfs unmount -- pool/app";
    const DESTROY: &str = "sudo zfs destroy -r -- pool/app";
    const VERIFY: &str = "zfs list -H -o name -- pool/app";

    const SUBTREE: &str = "pool/app\tfilesystem\t/pool/app\tyes\toff\t-\n";
    const MI: &str = "40 1 0:217 / /pool/app rw shared:5 - zfs pool/app rw\n\
                      41 1 0:30 / /other rw shared:6 - zfs pool/other rw\n";
    const DRY_OUT: &str = "would destroy pool/app@s1\nwould destroy pool/app\nwould reclaim 4M\n";
    const NFS_HOLD: &str = "/proc/fs/nfsd/clients/5/info:name: \"Linux NFSv4.2 bravo\"\n\
         /proc/fs/nfsd/clients/5/states:- 0x01: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"/.env\" }\n\
         /proc/fs/nfsd/clients/5/states:- 0x02: { type: open, access: rw, superblock: \"00:1e:9\", filename: \"/x\" }\n";

    /// The responses for a clean preflight with an optional NFS dump.
    fn clean_preflight(nfs: Result<SshOutput, SshError>) -> Vec<Result<SshOutput, SshError>> {
        vec![
            ok(SUBTREE),
            ok("pool/app@s1\t0\t-\n"),
            ok(DRY_OUT),
            ok(MI),
            nfs,
            ok(""),
        ]
    }

    fn preflight_cmds() -> Vec<&'static str> {
        vec![LIST, SNAPS, DRY, MOUNTINFO, NFS, HOLDERS]
    }

    /// The commands after the preflight of a destroy with nothing to
    /// remediate: unmount, the re-check, destroy, verify.
    fn tail_cmds() -> Vec<&'static str> {
        vec![UNMOUNT, MOUNTINFO, HOLDERS, DESTROY, VERIFY]
    }

    /// Their responses: everything succeeds, nothing is still mounted, and the
    /// dataset is gone afterwards.
    fn tail_responses() -> Vec<Result<SshOutput, SshError>> {
        vec![
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            exit(1, "dataset does not exist"),
        ]
    }

    #[tokio::test]
    async fn preflight_reports_mounts_dry_run_and_no_blockers() {
        let runner = OrderedRunner::new(clean_preflight(exit(1, "")));
        let pre = mgr(runner.clone())
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap();
        assert_eq!(runner.calls(), preflight_cmds());
        assert!(pre.blockers.is_empty(), "{:?}", pre.blockers);
        assert_eq!(pre.mounts.len(), 1);
        assert_eq!(
            pre.mounts[0].dev,
            DevId {
                major: 0,
                minor: 217
            }
        );
        assert_eq!(pre.dry_run.would_destroy, ["pool/app@s1", "pool/app"]);
        assert_eq!(pre.dry_run.would_reclaim.as_deref(), Some("4M"));
        assert!(pre.nfs.available);
        // The report serialises (it is what the MCP tool returns).
        let json = serde_json::to_value(&pre).unwrap();
        assert_eq!(json["dataset"], "pool/app");
    }

    #[tokio::test]
    async fn golden_destroy_happy_path() {
        let mut responses = clean_preflight(exit(1, ""));
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap();
        let mut expected = preflight_cmds();
        expected.extend(tail_cmds());
        assert_eq!(runner.calls(), expected);
        assert_eq!(runner.unconsumed(), 0);
        assert_eq!(
            outcome.steps,
            [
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
    }

    #[tokio::test]
    async fn unmount_failure_aborts_before_destroy() {
        let mut responses = clean_preflight(exit(1, ""));
        responses.push(exit(
            1,
            "cannot unmount '/pool/app': pool or dataset is busy",
        ));
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        let mut expected = preflight_cmds();
        expected.push(UNMOUNT);
        assert_eq!(runner.calls(), expected, "zfs destroy must never run");
        assert!(matches!(err, DestroyError::Unmount { .. }), "{err:?}");
        assert!(err.to_string().contains("nothing was destroyed"), "{err}");
        assert!(matches!(
            err.ssh_source(),
            Some(SshError::RemoteExit { code: 1, .. })
        ));
    }

    #[tokio::test]
    async fn destroy_failure_after_unmount_says_snapshots_may_be_gone() {
        let mut responses = clean_preflight(exit(1, ""));
        responses.extend([
            ok(""),
            ok(""),
            ok(""),
            exit(1, "cannot destroy 'pool/app': dataset is busy"),
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Destroy { .. }), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("may already be gone"), "{msg}");
        assert!(msg.contains("after the pre-destroy checks passed"), "{msg}");
        assert!(msg.contains("unmounted pool/app"), "{msg}");
        assert_eq!(err.completed().len(), 1);
    }

    #[tokio::test]
    async fn a_list_that_fails_for_another_reason_is_not_a_missing_dataset() {
        // `zfs list` exits 1 for every error; only its message says "absent".
        let runner = OrderedRunner::new(vec![exit(
            1,
            "internal error: failed to initialize ZFS library",
        )]);
        let err = mgr(runner)
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        let hl = HlError::from(err);
        assert!(!matches!(hl, HlError::NotFound { .. }), "{hl:?}");
        assert!(hl.to_string().contains("failed to initialize"), "{hl}");
    }

    #[tokio::test]
    async fn a_verify_that_fails_for_another_reason_is_not_a_verified_destroy() {
        let mut responses = clean_preflight(exit(1, ""));
        responses.extend([
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            exit(1, "internal error: pool I/O is currently suspended"),
        ]);
        let err = mgr(OrderedRunner::new(responses))
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Verify { .. }), "{err:?}");
        assert_eq!(
            err.completed().last(),
            Some(&CompletedStep::Destroyed {
                dataset: "pool/app".into()
            }),
            "the destroy ran; it is reported, but not as verified"
        );
    }

    #[tokio::test]
    async fn a_snapshot_automount_left_after_the_unmount_does_not_stop_the_run() {
        // ZFS mounts `.zfs/snapshot/<snap>` itself and unmounts it when the
        // snapshot is destroyed; it is not a mount the operator has to remove.
        let mut responses = clean_preflight(exit(1, ""));
        responses.extend([
            ok(""),
            ok("43 1 0:300 / /pool/app/.zfs/snapshot/s1 rw - zfs pool/app@s1 rw\n"),
            ok(""),
            ok(""),
            exit(1, "dataset does not exist"),
        ]);
        let outcome = mgr(OrderedRunner::new(responses))
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap();
        assert!(matches!(
            outcome.steps.last(),
            Some(CompletedStep::VerifiedGone { .. })
        ));
    }

    #[tokio::test]
    async fn a_mount_that_survives_the_unmount_step_stops_the_run_before_destroy() {
        // `zfs unmount` succeeded, yet the host's mount table still lists a
        // second mount of the dataset (a bind mount made after the preflight).
        let mut responses = clean_preflight(exit(1, ""));
        responses.extend([
            ok(""),
            ok("42 1 0:217 / /srv/other rw - zfs pool/app rw\n"),
            ok(""), // the holder scan: no candidates
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        let mut expected = preflight_cmds();
        expected.extend([UNMOUNT, MOUNTINFO, HOLDERS]);
        assert_eq!(runner.calls(), expected, "zfs destroy must never run");
        let DestroyError::StillMounted {
            survivors,
            completed,
            ..
        } = &err
        else {
            panic!("expected StillMounted, got {err:?}");
        };
        assert_eq!(
            survivors,
            &[Blocker::HostMount {
                source: "pool/app".into(),
                mount_point: "/srv/other".into()
            }]
        );
        assert_eq!(
            completed,
            &[CompletedStep::Unmounted {
                dataset: "pool/app".into()
            }]
        );
        let msg = err.to_string();
        assert!(
            msg.contains("still mounted") && msg.contains("nothing was destroyed"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn a_re_check_that_cannot_be_made_stops_the_run_before_destroy() {
        // Not knowing whether the hierarchy is unmounted is not knowing that it
        // is: the destroy does not go ahead on a read that failed.
        let mut responses = clean_preflight(exit(1, ""));
        responses.extend([
            ok(""),
            exit(1, "cat: /proc/self/mountinfo: Input/output error"),
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Remediation { .. }), "{err:?}");
        assert!(err.to_string().contains("nothing was destroyed"), "{err}");
        assert!(runner.calls().iter().all(|c| c != DESTROY));
        assert_eq!(
            err.completed(),
            [CompletedStep::Unmounted {
                dataset: "pool/app".into()
            }]
        );
    }

    #[tokio::test]
    async fn a_container_mount_that_survives_the_unmount_stops_the_run() {
        // The container's bind of the dataset carries a `master:` tag, so the
        // preflight takes it for a copy the host's unmount removes. It was not.
        let mut responses = clean_preflight(exit(1, ""));
        responses.extend([
            ok(""),                     // unmount
            ok(""),                     // host mounts: gone
            ok("/proc/20/mountinfo\n"), // holder candidates
            ok(""),                     // docker ps
            ok("/proc/self/ns/mnt\t1\n/proc/20/ns/mnt\t7\n"),
            ok("==> /proc/20/mountinfo <==\n41 2 0:217 / /data rw master:9 - zfs pool/app rw\n"),
            ok(""), // references
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        let DestroyError::StillMounted { survivors, .. } = &err else {
            panic!("expected StillMounted, got {err:?}");
        };
        assert!(
            matches!(
                survivors.as_slice(),
                [Blocker::NamespaceHolder {
                    mnt_ns: 7,
                    independent_mount: false,
                    ..
                }]
            ),
            "{survivors:?}"
        );
        assert!(
            !runner.calls().iter().any(|c| c == DESTROY),
            "zfs destroy must never run"
        );
    }

    #[tokio::test]
    async fn an_nfs_holder_blocks_without_an_expiry_request() {
        let runner = OrderedRunner::new(clean_preflight(ok(NFS_HOLD)));
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert_eq!(
            runner.calls(),
            preflight_cmds(),
            "nothing beyond the preflight"
        );
        let DestroyError::Blocked { unresolved, .. } = &err else {
            panic!("expected Blocked, got {err:?}");
        };
        assert!(matches!(
            unresolved.as_slice(),
            [Blocker::NfsDelegationHolder {
                held: 1,
                other: 1,
                ..
            }]
        ));
        assert_eq!(err.blockers(), unresolved.as_slice());
    }

    #[tokio::test]
    async fn the_preflight_lists_what_else_an_nfs_client_would_lose() {
        // Expiring a client drops all of its state, so the report names the
        // part on the dataset and the part elsewhere.
        let runner = OrderedRunner::new(clean_preflight(ok(NFS_HOLD)));
        let pre = mgr(runner)
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap();
        let client = &pre.nfs.holders[0];
        assert_eq!(client.held[0].filename.as_deref(), Some("/.env"));
        assert_eq!(client.other[0].filename.as_deref(), Some("/x"));
        // The options that cover it resolve the blocker, and only that one.
        let opts = DestroyOptions {
            expire_nfs_clients: vec![NfsClientId::from(5)],
            ..DestroyOptions::default()
        };
        assert_eq!(pre.unresolved(&DestroyOptions::default()), pre.blockers);
        assert!(pre.unresolved(&opts).is_empty());
        // `unshare_nfs` alone covers it provisionally; it stays reported.
        let unshare = DestroyOptions {
            unshare_nfs: true,
            ..DestroyOptions::default()
        };
        assert!(pre.unresolved(&unshare).is_empty());
        assert_eq!(pre.blockers.len(), 1);
    }

    const UNLOCK_PROBE: &str = "test -e /proc/fs/nfsd/unlock_filesystem";
    const UNLOCK_APP: &str =
        "<stdin \"/pool/app\\n\"> sudo tee /proc/fs/nfsd/unlock_filesystem >/dev/null";
    const EXPIRE_5: &str = "<stdin \"expire\\n\"> sudo tee /proc/fs/nfsd/clients/5/ctl >/dev/null";

    fn expire_5() -> DestroyOptions {
        DestroyOptions {
            expire_nfs_clients: vec![NfsClientId::from(5)],
            ..DestroyOptions::default()
        }
    }

    fn unlocked_app() -> CompletedStep {
        CompletedStep::UnlockedNfs {
            source: "pool/app".into(),
            mount_point: "/pool/app".into(),
        }
    }

    /// The preflight's commands, then `middle`, then the clean tail.
    fn sequence(middle: &[&str]) -> Vec<String> {
        preflight_cmds()
            .into_iter()
            .chain(middle.iter().copied())
            .chain(tail_cmds())
            .map(String::from)
            .collect()
    }

    #[tokio::test]
    async fn golden_an_unlock_that_releases_the_state_makes_the_expiry_unnecessary() {
        let mut responses = clean_preflight(ok(NFS_HOLD));
        responses.extend([
            ok(""),      // probe: present
            ok(""),      // unlock /pool/app
            exit(1, ""), // rescan: no clients left
        ]);
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap();
        assert_eq!(runner.calls(), sequence(&[UNLOCK_PROBE, UNLOCK_APP, NFS]));
        assert_eq!(runner.unconsumed(), 0);
        assert_eq!(outcome.steps[0], unlocked_app());
        assert!(
            !outcome
                .steps
                .iter()
                .any(|s| matches!(s, CompletedStep::ExpiredNfsClient { .. })),
            "the named client no longer held anything; it is not expired: {:?}",
            outcome.steps
        );
        let json = serde_json::to_value(&outcome.steps[0]).unwrap();
        assert_eq!(json["step"], "unlocked_nfs");
        assert_eq!(json["mount_point"], "/pool/app");
    }

    #[tokio::test]
    async fn golden_a_missing_unlock_file_falls_through_to_the_expiry() {
        let mut responses = clean_preflight(ok(NFS_HOLD));
        responses.extend([
            exit(1, ""),  // probe: no unlock_filesystem on this node
            ok(NFS_HOLD), // rescan: client 5 still holds state
            ok(""),       // expire
            exit(1, ""),  // rescan: no clients left
        ]);
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap();
        assert_eq!(
            runner.calls(),
            sequence(&[UNLOCK_PROBE, NFS, EXPIRE_5, NFS])
        );
        assert_eq!(runner.unconsumed(), 0);
        assert_eq!(
            outcome.steps[..2],
            [
                CompletedStep::NfsUnlockUnavailable,
                CompletedStep::ExpiredNfsClient {
                    client_id: NfsClientId::from(5)
                },
            ]
        );
        let json = serde_json::to_value(&outcome.steps[0]).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "step": "nfs_unlock_unavailable" })
        );
    }

    #[tokio::test]
    async fn an_unlock_that_fails_otherwise_aborts_with_its_cause() {
        let mut responses = clean_preflight(ok(NFS_HOLD));
        responses.extend([
            ok(""),
            exit(1, "tee: /proc/fs/nfsd/unlock_filesystem: Invalid argument"),
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap_err();
        let mut expected: Vec<String> = preflight_cmds().into_iter().map(String::from).collect();
        expected.extend([UNLOCK_PROBE.to_string(), UNLOCK_APP.to_string()]);
        assert_eq!(runner.calls(), expected, "no expiry, no unmount");
        assert!(matches!(err, DestroyError::Remediation { .. }), "{err:?}");
        assert!(err.completed().is_empty());
        assert!(matches!(
            err.ssh_source(),
            Some(SshError::RemoteExit { code: 1, .. })
        ));
        assert!(err.to_string().contains("nothing was destroyed"), "{err}");
    }

    #[tokio::test]
    async fn a_probe_that_fails_for_another_reason_is_not_a_missing_file() {
        // Only `test -e`'s silent exit 1 means "absent"; a lost node stays a
        // transport failure and stops the run.
        let mut responses = clean_preflight(ok(NFS_HOLD));
        responses.push(Err(SshError::connection("charlie", "refused")));
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Remediation { .. }), "{err:?}");
        assert!(!runner.calls().iter().any(|c| c.contains("ctl")));
        assert!(matches!(HlError::from(err), HlError::Unreachable { .. }));
    }

    #[tokio::test]
    async fn golden_an_insufficient_unlock_is_followed_by_the_expiry() {
        let mut responses = vec![
            ok("pool/app\tfilesystem\t/pool/app\tyes\trw=@10.0.0.0/24\t-\n"),
            ok(""),
            ok(DRY_OUT),
            ok(MI),
            ok(NFS_HOLD),
            ok(""),
        ];
        responses.extend([
            ok(""),       // unshare
            ok(""),       // probe
            ok(""),       // unlock
            ok(NFS_HOLD), // rescan: client 5 still holds the delegation
            ok(""),       // expire
            exit(1, ""),  // rescan: gone
        ]);
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let opts = DestroyOptions {
            unshare_nfs: true,
            ..expire_5()
        };
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &opts)
            .await
            .unwrap();
        assert_eq!(
            runner.calls(),
            sequence(&[
                "sudo zfs unshare -- pool/app",
                UNLOCK_PROBE,
                UNLOCK_APP,
                NFS,
                EXPIRE_5,
                NFS
            ])
        );
        assert_eq!(runner.unconsumed(), 0);
        assert!(matches!(
            outcome.steps[0],
            CompletedStep::UnsharedNfs { .. }
        ));
        assert_eq!(outcome.steps[1], unlocked_app());
        assert_eq!(
            outcome.steps[2],
            CompletedStep::ExpiredNfsClient {
                client_id: NfsClientId::from(5)
            }
        );
    }

    #[tokio::test]
    async fn golden_naming_clients_to_expire_unshares_before_the_unlock() {
        // No `unshare_nfs`: the named client still implies the unshare, so the
        // unlock runs against an unexported filesystem and releases the state;
        // the client is then not expired.
        let mut responses = vec![
            ok("pool/app\tfilesystem\t/pool/app\tyes\trw=@10.0.0.0/24\t-\n"),
            ok(""),
            ok(DRY_OUT),
            ok(MI),
            ok(NFS_HOLD),
            ok(""),
        ];
        responses.extend([
            ok(""),      // unshare
            ok(""),      // probe
            ok(""),      // unlock
            exit(1, ""), // rescan: released
        ]);
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap();
        assert_eq!(
            runner.calls(),
            sequence(&[
                "sudo zfs unshare -- pool/app",
                UNLOCK_PROBE,
                UNLOCK_APP,
                NFS
            ])
        );
        assert_eq!(runner.unconsumed(), 0);
        assert!(matches!(
            outcome.steps[0],
            CompletedStep::UnsharedNfs { .. }
        ));
        assert_eq!(outcome.steps[1], unlocked_app());
    }

    #[tokio::test]
    async fn naming_clients_to_expire_skips_the_unshare_of_an_unshared_dataset() {
        // sharenfs=off: nothing to unshare, so the sequence starts at the probe.
        let mut responses = clean_preflight(ok(NFS_HOLD));
        responses.extend([ok(""), ok(""), exit(1, "")]);
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap();
        let calls = runner.calls();
        assert!(!calls.iter().any(|c| c.contains("unshare")), "{calls:?}");
        assert_eq!(runner.unconsumed(), 0);
    }

    #[tokio::test]
    async fn without_nfs_state_no_unlock_is_attempted() {
        // `unshare_nfs` asked for, but nothing holds NFS state on the dataset.
        let mut responses = vec![
            ok("pool/app\tfilesystem\t/pool/app\tyes\ton\t-\n"),
            ok(""),
            ok(DRY_OUT),
            ok(MI),
            exit(1, ""),
            ok(""),
            ok(""), // unshare
        ];
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let opts = DestroyOptions {
            unshare_nfs: true,
            ..DestroyOptions::default()
        };
        mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &opts)
            .await
            .unwrap();
        assert_eq!(runner.calls(), sequence(&["sudo zfs unshare -- pool/app"]));
        assert_eq!(runner.unconsumed(), 0);
    }

    #[test]
    fn unlock_targets_are_one_mount_per_device_with_nfs_state() {
        let state = |dev: Option<DevId>| nfsd::NfsState {
            stateid: "0x01".into(),
            kind: Some("deleg".into()),
            access: Some("r".into()),
            superblock: None,
            dev,
            filename: None,
        };
        let dev = |minor| DevId { major: 0, minor };
        let mounts = [
            DatasetMount {
                source: "pool/app".into(),
                mount_point: "/pool/app".into(),
                dev: dev(1),
                covered: false,
            },
            DatasetMount {
                source: "pool/app/db".into(),
                mount_point: "/pool/app/db".into(),
                dev: dev(2),
                covered: false,
            },
            DatasetMount {
                source: "pool/app".into(),
                mount_point: "/srv/app".into(),
                dev: dev(1),
                covered: false,
            },
        ];
        let holders = [NfsClientHold {
            client_id: NfsClientId::from(5),
            clientid: None,
            name: None,
            address: None,
            held: vec![state(Some(dev(1))), state(Some(dev(1)))],
            other: vec![state(Some(dev(2)))],
        }];
        let (targets, unusable) = unlock_targets(&mounts, &holders);
        assert_eq!(targets, [mounts[0].clone()]);
        assert!(unusable.is_empty());
        assert!(unlock_targets(&mounts, &[]).0.is_empty());

        // A covered first mount is passed over for one that is not; with
        // every mount of the device covered there is no target, only the
        // mounts to report.
        let mut covered_first = mounts.clone();
        covered_first[0].covered = true;
        let (targets, unusable) = unlock_targets(&covered_first, &holders);
        assert_eq!(targets, [covered_first[2].clone()]);
        assert!(unusable.is_empty());
        let mut all_covered = covered_first;
        all_covered[2].covered = true;
        let (targets, unusable) = unlock_targets(&all_covered, &holders);
        assert!(targets.is_empty());
        assert_eq!(unusable, [all_covered[0].clone(), all_covered[2].clone()]);
    }

    fn mie(id: u64, parent: u64, mount_point: &str) -> MountEntry {
        MountEntry {
            mount_id: id,
            parent_id: parent,
            dev: DevId { major: 0, minor: 1 },
            root: "/".into(),
            mount_point: mount_point.into(),
            optional: Vec::new(),
            fstype: "zfs".into(),
            source: "pool/app".into(),
        }
    }

    #[test]
    fn a_mount_is_covered_by_one_stacked_on_or_above_it_and_not_by_its_parents() {
        let table = [
            mie(1, 0, "/"),
            mie(40, 1, "/pool"),
            mie(41, 40, "/pool/app"),
            mie(42, 41, "/pool/app/db"),
            // Stacked on /pool/app: a child of 41 at the same path.
            mie(43, 41, "/pool/app"),
            // Something mounted over a directory above /srv/x hides it.
            mie(50, 1, "/srv/x"),
            mie(51, 1, "/srv"),
            // A sibling path is no cover: /pool/apple is not above /pool/app.
            mie(60, 40, "/pool/apple"),
        ];
        // 42 hangs off the covered 41: the lookup of /pool/app/db crosses 43
        // at /pool/app and never reaches it.
        assert_eq!(
            covered_flags(&table),
            [false, false, true, true, false, true, false, false]
        );
    }

    const TREE: &str = "pool/app\tfilesystem\t/pool/app\tyes\ton\t-\n\
                        pool/app/db\tfilesystem\t/pool/app/db\tyes\ton\t-\n";
    const TREE_MI: &str = "40 1 0:217 / /pool/app rw shared:5 - zfs pool/app rw\n\
                           41 40 0:218 / /pool/app/db rw shared:6 - zfs pool/app/db rw\n";

    fn tree_preflight() -> Vec<Result<SshOutput, SshError>> {
        vec![
            ok(TREE),
            ok(""),
            ok("would destroy pool/app/db\nwould destroy pool/app\n"),
            ok(TREE_MI),
            exit(1, ""),
            ok(""),
        ]
    }

    #[tokio::test]
    async fn an_unshare_an_ancestor_already_made_is_not_a_failure() {
        // `zfs unshare pool/app` withdraws pool/app/db's inherited share too,
        // so by the time pool/app/db is named it is "not currently shared".
        let mut responses = tree_preflight();
        responses.extend([
            ok(""),
            exit(1, "cannot unshare 'pool/app/db': not currently shared"),
            ok(""), // unmount of pool/app/db; the tail unmounts pool/app
        ]);
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let opts = DestroyOptions {
            unshare_nfs: true,
            ..DestroyOptions::default()
        };
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &opts)
            .await
            .unwrap();
        let calls = runner.calls();
        assert_eq!(
            &calls[6..8],
            [
                "sudo zfs unshare -- pool/app",
                "sudo zfs unshare -- pool/app/db"
            ]
        );
        let unshared: Vec<&CompletedStep> = outcome
            .steps
            .iter()
            .filter(|s| matches!(s, CompletedStep::UnsharedNfs { .. }))
            .collect();
        assert_eq!(
            unshared.len(),
            1,
            "only the share this run withdrew: {unshared:?}"
        );
    }

    #[tokio::test]
    async fn any_other_unshare_failure_aborts_before_anything_is_unmounted() {
        let mut responses = tree_preflight();
        responses.push(exit(1, "cannot unshare 'pool/app': permission denied"));
        let runner = OrderedRunner::new(responses);
        let opts = DestroyOptions {
            unshare_nfs: true,
            ..DestroyOptions::default()
        };
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &opts)
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Remediation { .. }), "{err:?}");
        assert!(!runner.calls().iter().any(|c| c.contains("unmount")));
    }

    const UNMOUNT_DB: &str = "sudo zfs unmount -- pool/app/db";

    #[tokio::test]
    async fn a_parent_and_child_are_each_unmounted_deepest_first() {
        let mut responses = tree_preflight();
        responses.push(ok("")); // pool/app/db
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap();
        let mut expected = preflight_cmds();
        expected.push(UNMOUNT_DB);
        expected.extend(tail_cmds());
        assert_eq!(runner.calls(), expected);
        assert_eq!(runner.unconsumed(), 0);
        assert_eq!(
            outcome.steps[..2],
            [
                CompletedStep::Unmounted {
                    dataset: "pool/app/db".into()
                },
                CompletedStep::Unmounted {
                    dataset: "pool/app".into()
                },
            ]
        );
    }

    /// A parent and a child whose `mountpoint` is set locally, outside the
    /// parent's: unmounting the parent need not take the child down.
    fn local_mountpoint_preflight() -> Vec<Result<SshOutput, SshError>> {
        vec![
            ok("pool/app\tfilesystem\t/pool/app\tyes\toff\t-\n\
                pool/app/db\tfilesystem\t/var/lib/db\tyes\toff\t-\n"),
            ok(""),
            ok("would destroy pool/app/db\nwould destroy pool/app\n"),
            ok("40 1 0:217 / /pool/app rw shared:5 - zfs pool/app rw\n\
                41 1 0:218 / /var/lib/db rw shared:6 - zfs pool/app/db rw\n"),
            exit(1, ""),
            ok(""),
        ]
    }

    #[tokio::test]
    async fn golden_a_child_with_a_local_mountpoint_is_unmounted_by_name() {
        let mut responses = local_mountpoint_preflight();
        responses.push(ok("")); // pool/app/db at /var/lib/db: the deeper one
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap();
        let mut expected = preflight_cmds();
        expected.push(UNMOUNT_DB);
        expected.extend(tail_cmds());
        assert_eq!(runner.calls(), expected);
        assert_eq!(runner.unconsumed(), 0);
        let unmounted: Vec<&CompletedStep> = outcome
            .steps
            .iter()
            .filter(|s| matches!(s, CompletedStep::Unmounted { .. }))
            .collect();
        assert_eq!(
            unmounted,
            [
                &CompletedStep::Unmounted {
                    dataset: "pool/app/db".into()
                },
                &CompletedStep::Unmounted {
                    dataset: "pool/app".into()
                },
            ]
        );
    }

    #[tokio::test]
    async fn an_unmount_an_earlier_one_already_made_is_not_a_failure() {
        let mut responses = tree_preflight();
        responses.extend([
            ok(""), // pool/app/db
            exit(1, "cannot unmount 'pool/app': not currently mounted"),
            ok(""), // re-check: host mounts
            ok(""), // re-check: holders
            ok(""), // destroy
            exit(1, "dataset does not exist"),
        ]);
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap();
        let mut expected = preflight_cmds();
        expected.push(UNMOUNT_DB);
        expected.extend(tail_cmds());
        assert_eq!(runner.calls(), expected);
        assert_eq!(
            outcome.steps,
            [
                CompletedStep::Unmounted {
                    dataset: "pool/app/db".into()
                },
                CompletedStep::Destroyed {
                    dataset: "pool/app".into()
                },
                CompletedStep::VerifiedGone {
                    dataset: "pool/app".into()
                },
            ],
            "only the unmount this run made is recorded"
        );
    }

    #[tokio::test]
    async fn any_other_unmount_failure_in_a_hierarchy_aborts_before_destroy() {
        let mut responses = tree_preflight();
        responses.extend([
            ok(""), // pool/app/db
            exit(1, "cannot unmount '/pool/app': pool or dataset is busy"),
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        let mut expected = preflight_cmds();
        expected.extend([UNMOUNT_DB, UNMOUNT]);
        assert_eq!(runner.calls(), expected, "zfs destroy must never run");
        let DestroyError::Unmount {
            target, completed, ..
        } = &err
        else {
            panic!("expected Unmount, got {err:?}");
        };
        assert_eq!(target, "pool/app");
        assert_eq!(
            completed,
            &[CompletedStep::Unmounted {
                dataset: "pool/app/db".into()
            }]
        );
        assert!(err.to_string().contains("nothing was destroyed"), "{err}");
    }

    fn sd(name: &str, mountpoint: &str, mounted: bool) -> SubtreeDataset {
        SubtreeDataset {
            name: name.into(),
            kind: "filesystem".into(),
            mountpoint: mountpoint.into(),
            mounted,
            sharenfs: "off".into(),
            origin: None,
        }
    }

    #[test]
    fn every_mounted_filesystem_is_unmounted_deepest_mount_point_first() {
        // Order follows the mount points, not the dataset names: pool/app/a
        // goes before its parent's sibling and pool/app/a/b after pool/app/a.
        // Equal depths go by name. Unmounted and legacy datasets are skipped.
        let datasets = [
            sd("pool/app", "/pool/app", false),
            sd("pool/app/x", "/srv", true),
            sd("pool/app/a", "/srv/a/deep", true),
            sd("pool/app/a/b", "/elsewhere", true),
            sd("pool/app/c", "/tie/x", true),
            sd("pool/app/b", "/tie/y", true),
            sd("pool/app/leg", "legacy", true),
            sd("pool/app/gone", "/pool/app/gone", false),
        ];
        let order: Vec<&str> = unmount_order(&datasets)
            .into_iter()
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(
            order,
            [
                "pool/app/a",
                "pool/app/b",
                "pool/app/c",
                "pool/app/a/b",
                "pool/app/x"
            ]
        );
        assert!(unmount_order(&[sd("pool/app", "/pool/app", false)]).is_empty());
    }

    #[test]
    fn a_volume_is_never_unmounted() {
        let mut v = sd("pool/app/vol", "-", true);
        v.kind = "volume".into();
        assert!(unmount_order(&[v]).is_empty());
    }

    fn dm(source: &str, mount_point: &str) -> DatasetMount {
        DatasetMount {
            source: source.into(),
            mount_point: mount_point.into(),
            dev: DevId { major: 0, minor: 1 },
            covered: false,
        }
    }

    #[test]
    fn stray_mounts_are_those_that_are_not_a_datasets_own() {
        let datasets = [
            sd("pool/app", "/pool/app", true),
            sd("pool/app/leg", "legacy", true),
        ];
        let mounts = [
            dm("pool/app", "/pool/app"),
            dm("pool/app/leg", "/mnt/leg"),
            // ZFS's own snapshot automount.
            dm("pool/app@s1", "/pool/app/.zfs/snapshot/s1"),
            // A second mount of the dataset, and a snapshot mounted by hand.
            dm("pool/app", "/srv/nfs/app"),
            dm("pool/app@s1", "/mnt/restore"),
        ];
        let stray: Vec<&str> = stray_mounts(&datasets, &mounts)
            .into_iter()
            .map(|m| m.mount_point.as_str())
            .collect();
        assert_eq!(stray, ["/srv/nfs/app", "/mnt/restore"]);
    }

    #[tokio::test]
    async fn a_second_host_mount_of_a_dataset_is_a_blocker_before_anything_is_touched() {
        let mi = format!("{MI}43 1 0:217 / /srv/nfs/app rw - zfs pool/app rw\n");
        let runner = OrderedRunner::new(vec![
            ok(SUBTREE),
            ok(""),
            ok(DRY_OUT),
            ok(&mi),
            exit(1, ""),
            ok(""),
        ]);
        let pre = mgr(runner)
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap();
        assert_eq!(
            pre.blockers,
            [Blocker::HostMount {
                source: "pool/app".into(),
                mount_point: "/srv/nfs/app".into()
            }]
        );
        assert_eq!(pre.mounts.len(), 2, "both mounts are reported");
    }

    #[tokio::test]
    async fn a_legacy_mountpoint_is_a_blocker() {
        let runner = OrderedRunner::new(vec![
            ok("pool/app\tfilesystem\tlegacy\tyes\toff\t-\n"),
            ok(""),
            ok(DRY_OUT),
            ok("40 1 0:217 / /mnt/app rw - zfs pool/app rw\n"),
            exit(1, ""),
            ok(""),
        ]);
        let pre = mgr(runner)
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap();
        assert_eq!(
            pre.blockers,
            [Blocker::LegacyMount {
                dataset: "pool/app".into()
            }]
        );
    }

    /// A guard that lets the pool itself, and everything under it, be destroyed.
    fn pool_root_guard() -> PathGuard {
        PathGuard::builder()
            .allow(Namespace::Dataset, "pool")
            .unwrap()
            .build()
    }

    #[tokio::test]
    async fn a_pool_root_is_refused_before_any_command() {
        let runner = OrderedRunner::new(vec![]);
        let m = ZfsManager::new(runner.clone(), "charlie", "deployer", Vec::new(), None)
            .with_guard(pool_root_guard());
        let err = m
            .destroy_dataset(&ds("pool"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::PoolRoot { .. }), "{err:?}");
        assert!(runner.calls().is_empty());
        assert!(matches!(HlError::from(err), HlError::InvalidInput { .. }));
    }

    #[tokio::test]
    async fn the_preflight_of_a_pool_root_reports_it_as_a_blocker() {
        let runner = OrderedRunner::new(vec![
            ok("pool\tfilesystem\t/pool\tyes\toff\t-\n"),
            ok(""),
            ok("would destroy pool\n"),
            ok("40 1 0:217 / /pool rw - zfs pool rw\n"),
            exit(1, ""),
            ok(""),
        ]);
        let m = ZfsManager::new(runner, "charlie", "deployer", Vec::new(), None)
            .with_guard(pool_root_guard());
        let pre = m.dataset_destroy_preflight(&ds("pool")).await.unwrap();
        assert_eq!(
            pre.blockers,
            [Blocker::PoolRoot {
                dataset: "pool".into()
            }]
        );
    }

    #[tokio::test]
    async fn a_client_still_holding_after_expiry_aborts_before_unmount() {
        let mut responses = clean_preflight(ok(NFS_HOLD));
        // probe: present; unlock; rescan: still held; expire; rescan: still held
        responses.extend([ok(""), ok(""), ok(NFS_HOLD), ok(""), ok(NFS_HOLD)]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::NfsStillHeld { .. }), "{err:?}");
        assert!(!runner.calls().iter().any(|c| c.contains("unmount")));
        assert_eq!(
            err.completed(),
            [
                unlocked_app(),
                CompletedStep::ExpiredNfsClient {
                    client_id: NfsClientId::from(5)
                }
            ]
        );
        let msg = err.to_string();
        assert!(
            msg.contains("still hold state on pool/app: 5 (Linux NFSv4.2 bravo);")
                && !msg.contains("NfsClientId"),
            "ids are rendered as numbers: {msg}"
        );
        assert!(
            msg.contains("unlock_filesystem was written") && msg.contains("expired client(s) 5"),
            "the message says what ran: {msg}"
        );
        assert!(!msg.contains("name them in"), "{msg}");
    }

    #[tokio::test]
    async fn an_expiry_for_a_client_the_fresh_scan_did_not_find_is_stale() {
        let runner = OrderedRunner::new(clean_preflight(ok(NFS_HOLD)));
        let opts = DestroyOptions {
            expire_nfs_clients: vec![NfsClientId::from(5), NfsClientId::from(77)],
            ..DestroyOptions::default()
        };
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &opts)
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::StaleRequest { .. }), "{err:?}");
        assert_eq!(runner.calls(), preflight_cmds(), "no expiry may run");
    }

    /// A preflight whose one snapshot carries a hold.
    fn held_preflight() -> Vec<Result<SshOutput, SshError>> {
        vec![
            ok(SUBTREE),
            ok("pool/app@s1\t1\t-\n"),
            ok("pool/app@s1\tsyncoid\tThu Oct  2 12:00 2026\n"),
            ok(DRY_OUT),
            ok(MI),
            exit(1, ""),
            ok(""),
        ]
    }

    const HOLDS: &str = "zfs holds -H -- pool/app@s1";
    const RELEASE: &str = "sudo zfs release -- syncoid pool/app@s1";

    fn release_syncoid() -> DestroyOptions {
        DestroyOptions {
            release_holds: vec![HoldRef {
                snapshot: "pool/app@s1".into(),
                tag: "syncoid".into(),
            }],
            ..DestroyOptions::default()
        }
    }

    #[tokio::test]
    async fn an_unreleased_hold_blocks() {
        let runner = OrderedRunner::new(held_preflight());
        let err = mgr(runner)
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Blocked { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn named_holds_are_released_last_just_before_destroy() {
        let mut responses = held_preflight();
        // unmount, re-check x2, release, destroy, verify
        responses.extend([
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            exit(1, "does not exist"),
        ]);
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &release_syncoid())
            .await
            .unwrap();
        assert_eq!(
            runner.calls(),
            [
                LIST, SNAPS, HOLDS, DRY, MOUNTINFO, NFS, HOLDERS, UNMOUNT, MOUNTINFO, HOLDERS,
                RELEASE, DESTROY, VERIFY
            ]
        );
        assert!(matches!(
            outcome.steps[1],
            CompletedStep::ReleasedHold { .. }
        ));
    }

    /// A preflight whose snapshot `s1` carries two holds and `s2` none.
    fn two_tag_preflight() -> Vec<Result<SshOutput, SshError>> {
        vec![
            ok(SUBTREE),
            ok("pool/app@s1\t2\t-\fast/app@s2\t0\t-\n"),
            ok("pool/app@s1\tupgrade-window\tThu Oct  2 12:00 2026\n\
                pool/app@s1\tdecom-keep\tFri Oct  3 09:30 2026\n"),
            ok(DRY_OUT),
            ok(MI),
            exit(1, ""),
            ok(""),
        ]
    }

    fn hold(tag: &str) -> HoldRef {
        HoldRef {
            snapshot: "pool/app@s1".into(),
            tag: tag.into(),
        }
    }

    #[tokio::test]
    async fn two_tags_on_one_snapshot_are_two_holds_each_released_by_name() {
        // `zfs holds` names held snapshots one by one: `zfs holds -r` on a
        // filesystem errors "is not a snapshot".
        let runner = OrderedRunner::new(two_tag_preflight());
        let pre = mgr(runner.clone())
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap();
        let holds_calls: Vec<String> = runner
            .calls()
            .into_iter()
            .filter(|c| c.contains("holds"))
            .collect();
        assert_eq!(holds_calls, [HOLDS], "only the held snapshot, never -r");
        assert_eq!(pre.holds.len(), 2);
        assert_eq!(
            pre.blockers,
            [
                Blocker::Hold {
                    snapshot: "pool/app@s1".into(),
                    tag: "upgrade-window".into()
                },
                Blocker::Hold {
                    snapshot: "pool/app@s1".into(),
                    tag: "decom-keep".into()
                },
            ]
        );

        // Naming one tag leaves the other blocking; nothing is changed.
        let runner = OrderedRunner::new(two_tag_preflight());
        let err = mgr(runner.clone())
            .destroy_dataset(
                &ds("pool/app"),
                &DestroyOptions {
                    release_holds: vec![hold("upgrade-window")],
                    ..DestroyOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.blockers(),
            [Blocker::Hold {
                snapshot: "pool/app@s1".into(),
                tag: "decom-keep".into()
            }]
        );
        assert!(!runner.calls().iter().any(|c| c.contains("release")));

        // Naming both releases both, each by its own command, last.
        let mut responses = two_tag_preflight();
        responses.extend([
            ok(""), // unmount
            ok(""), // re-check: host mounts
            ok(""), // re-check: holders
            ok(""), // release upgrade-window
            ok(""), // release decom-keep
            ok(""), // destroy
            exit(1, "dataset does not exist"),
        ]);
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(
                &ds("pool/app"),
                &DestroyOptions {
                    release_holds: vec![hold("decom-keep"), hold("upgrade-window")],
                    ..DestroyOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            runner.calls(),
            [
                LIST,
                SNAPS,
                HOLDS,
                DRY,
                MOUNTINFO,
                NFS,
                HOLDERS,
                UNMOUNT,
                MOUNTINFO,
                HOLDERS,
                "sudo zfs release -- upgrade-window pool/app@s1",
                "sudo zfs release -- decom-keep pool/app@s1",
                DESTROY,
                VERIFY
            ]
        );
        assert_eq!(runner.unconsumed(), 0);
        let released: Vec<&CompletedStep> = outcome
            .steps
            .iter()
            .filter(|s| matches!(s, CompletedStep::ReleasedHold { .. }))
            .collect();
        assert_eq!(released.len(), 2, "{:?}", outcome.steps);
    }

    #[tokio::test]
    async fn a_hold_stays_in_place_when_the_unmount_aborts_the_run() {
        let mut responses = held_preflight();
        responses.push(exit(
            1,
            "cannot unmount '/pool/app': pool or dataset is busy",
        ));
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &release_syncoid())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Unmount { .. }), "{err:?}");
        assert!(err.completed().is_empty(), "nothing was released");
        assert!(!runner.calls().iter().any(|c| c == RELEASE));
    }

    #[tokio::test]
    async fn a_hold_stays_in_place_when_something_still_holds_the_mount() {
        let mut responses = held_preflight();
        responses.extend([ok(""), ok("42 1 0:217 / /x rw - zfs pool/app rw\n"), ok("")]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &release_syncoid())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::StillMounted { .. }), "{err:?}");
        assert!(!runner.calls().iter().any(|c| c == RELEASE));
    }

    #[tokio::test]
    async fn an_unconfigured_guard_refuses_with_zero_commands() {
        let runner = OrderedRunner::new(vec![]);
        let m = ZfsManager::new(runner.clone(), "charlie", "deployer", Vec::new(), None);
        let err = m
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, DestroyError::Fs(FsError::Denied(_))),
            "{err:?}"
        );
        assert!(runner.calls().is_empty());
        assert!(matches!(HlError::from(err), HlError::Denied { .. }));
    }

    #[tokio::test]
    async fn a_denied_or_hidden_descendant_blocks_instead_of_shrinking_the_set() {
        let subtree = "pool/app\tfilesystem\t/pool/app\tno\toff\t-\n\
                       pool/app/locked\tfilesystem\t/pool/app/locked\tno\toff\t-\n\
                       pool/app/docker/system/abc\tfilesystem\t/x\tno\toff\t-\n";
        let runner = OrderedRunner::new(vec![
            ok(subtree),
            ok("pool/app/locked@s\t0\t-\n"),
            ok(DRY_OUT),
            ok(MI),
            exit(1, ""),
            ok(""),
        ]);
        let pre = mgr(runner)
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap();
        let guard_blockers: Vec<&Blocker> = pre
            .blockers
            .iter()
            .filter(|b| matches!(b, Blocker::GuardDenied { .. }))
            .collect();
        assert_eq!(guard_blockers.len(), 1, "{guard_blockers:?}");
        assert!(
            pre.blockers.iter().any(|b| matches!(
                b,
                Blocker::GuardDenied {
                    dataset: None,
                    count: 2,
                    ..
                }
            )),
            "hidden datasets are counted, not named: {:?}",
            pre.blockers
        );
        assert_eq!(pre.datasets.len(), 1);
        assert!(
            pre.snapshots.is_empty(),
            "a hidden dataset's snapshots are not shown"
        );
        // The count carries no `dataset` key at all.
        let json = serde_json::to_value(&pre.blockers).unwrap();
        let hidden = json
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["kind"] == "guard_denied")
            .unwrap();
        assert!(hidden.get("dataset").is_none(), "{hidden}");
        assert_eq!(hidden["count"], 2);
    }

    #[tokio::test]
    async fn a_hidden_datasets_name_is_in_no_part_of_the_report() {
        let subtree = "pool/app\tfilesystem\t/pool/app\tyes\toff\t-\n\
                       pool/app/locked\tfilesystem\t/pool/app/locked\tyes\toff\t-\n\
                       pool/app/clone\tfilesystem\t/pool/app/clone\tno\toff\scratch/locked-base@o\n";
        let dry = "would destroy pool/app/locked@s\nwould destroy pool/app/locked\n\
                   would destroy pool/app/clone\nwould destroy pool/app\nwould reclaim 1M\n";
        let mi = "40 1 0:217 / /pool/app rw - zfs pool/app rw\n\
                  41 40 0:218 / /pool/app/locked rw - zfs pool/app/locked rw\n";
        let runner = OrderedRunner::new(vec![
            ok(subtree),
            // A snapshot with a clone inside the hierarchy that the guard hides,
            // one outside it that the guard hides, and one outside it that it
            // shows.
            ok("pool/app@s1\t0\scratch/app/locked,pool/hidden-clone,pool/outside\n"),
            ok(dry),
            ok(mi),
            exit(1, ""),
            ok(""),
        ]);
        // `pool/locked-base` and `pool/app/locked` are both blocked.
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "pool/**")
            .unwrap()
            .block(Namespace::Dataset, "pool/app/locked")
            .unwrap()
            .block(Namespace::Dataset, "pool/locked-base")
            .unwrap()
            .block(Namespace::Dataset, "pool/hidden-clone")
            .unwrap()
            .build();
        let m = ZfsManager::new(runner, "charlie", "deployer", Vec::new(), None).with_guard(guard);
        let pre = m.dataset_destroy_preflight(&ds("pool/app")).await.unwrap();
        let json = serde_json::to_string(&pre).unwrap();
        assert!(!json.contains("locked"), "a hidden name leaked: {json}");
        assert_eq!(pre.mounts.len(), 1);
        assert_eq!(
            pre.dry_run.would_destroy,
            ["pool/app/clone", "pool/app"],
            "the dry run keeps only what the guard shows"
        );
        let clone = pre
            .datasets
            .iter()
            .find(|d| d.name == "pool/app/clone")
            .unwrap();
        assert_eq!(clone.origin.as_deref(), Some(HIDDEN));
        assert_eq!(pre.snapshots[0].clones, [HIDDEN, HIDDEN, "pool/outside"]);
        // Only the clones outside the hierarchy block, a hidden one included.
        let clone_blockers: Vec<&Blocker> = pre
            .blockers
            .iter()
            .filter(|b| matches!(b, Blocker::Clone { .. }))
            .collect();
        assert_eq!(
            clone_blockers,
            [
                &Blocker::Clone {
                    snapshot: "pool/app@s1".into(),
                    clone: HIDDEN.into()
                },
                &Blocker::Clone {
                    snapshot: "pool/app@s1".into(),
                    clone: "pool/outside".into()
                },
            ]
        );
    }

    #[tokio::test]
    async fn an_outside_clone_is_a_blocker() {
        let runner = OrderedRunner::new(vec![
            ok(SUBTREE),
            ok("pool/app@s1\t0\scratch/elsewhere,pool/app/inner\n"),
            exit(1, "cannot destroy: filesystem has dependent clones"),
            ok(MI),
            exit(1, ""),
            ok(""),
        ]);
        let pre = mgr(runner)
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap();
        assert!(pre.blockers.contains(&Blocker::Clone {
            snapshot: "pool/app@s1".into(),
            clone: "pool/elsewhere".into()
        }));
        assert!(
            pre.blockers
                .iter()
                .any(|b| matches!(b, Blocker::DryRunFailed { .. }))
        );
        assert_eq!(pre.blockers.len(), 2, "an inside clone is not a blocker");
    }

    #[tokio::test]
    async fn a_missing_dataset_is_not_found() {
        let runner = OrderedRunner::new(vec![exit(1, "dataset does not exist")]);
        let err = mgr(runner)
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(HlError::from(err), HlError::NotFound { .. }));
    }

    #[tokio::test]
    async fn the_preflight_classifies_a_fault_the_way_the_destroy_does() {
        // Missing, denied and unreachable end in the same HlError whichever of
        // the two tools met them.
        let missing = mgr(OrderedRunner::new(vec![exit(1, "does not exist")]))
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap_err();
        assert!(matches!(HlError::from(missing), HlError::NotFound { .. }));

        let denied = mgr(OrderedRunner::new(vec![]))
            .dataset_destroy_preflight(&ds("pool/app/locked"))
            .await
            .unwrap_err();
        assert!(matches!(HlError::from(denied), HlError::Denied { .. }));

        let down = mgr(OrderedRunner::new(vec![Err(SshError::connection(
            "charlie", "refused",
        ))]))
        .dataset_destroy_preflight(&ds("pool/app"))
        .await
        .unwrap_err();
        assert!(matches!(HlError::from(down), HlError::Unreachable { .. }));
    }

    #[tokio::test]
    async fn a_down_node_stays_unreachable() {
        let runner = OrderedRunner::new(vec![Err(SshError::connection("charlie", "refused"))]);
        let err = mgr(runner)
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(
            err.ssh_source(),
            Some(SshError::Connection { .. })
        ));
        assert!(matches!(HlError::from(err), HlError::Unreachable { .. }));
    }

    #[tokio::test]
    async fn a_node_lost_mid_run_is_unreachable_and_keeps_the_transports_reason() {
        let mut responses = clean_preflight(exit(1, ""));
        responses.push(Err(SshError::Connection {
            node: "charlie".into(),
            message: "failed to connect to the remote host".into(),
            source: Some(Box::new(std::io::Error::other(
                "ssh: connect to host charlie port 22: Connection refused",
            ))),
        }));
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner)
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Unmount { .. }), "{err:?}");
        let HlError::Unreachable { node, message } = HlError::from(err) else {
            panic!("a lost node must classify as unreachable");
        };
        assert_eq!(node, "charlie");
        assert!(message.contains("Connection refused"), "{message}");
        assert!(message.contains("zfs unmount"), "{message}");
    }

    #[test]
    fn dry_run_parser_is_strict() {
        assert!(parse_dry_run("would destroy pool/other\n", "pool/app").is_err());
        assert!(parse_dry_run("will destroy pool/app\n", "pool/app").is_err());
        let d = parse_dry_run("would destroy pool/app/x y@s \n", "pool/app").unwrap();
        assert_eq!(
            d.would_destroy,
            ["pool/app/x y@s "],
            "trailing space is data"
        );
    }

    #[test]
    fn subtree_parser_requires_the_root_first_and_rejects_strangers() {
        assert!(parse_subtree("pool/app/c\tfilesystem\t-\tno\toff\t-\n", "pool/app").is_err());
        assert!(parse_subtree("pool/apple\tfilesystem\t-\tno\toff\t-\n", "pool/app").is_err());
        assert!(parse_subtree("pool/app\tsnapshot\t-\t-\t-\t-\n", "pool/app").is_err());
        let v = parse_subtree(
            "pool/app\tfilesystem\t/pool/app\tyes\trw=@10.0.0.0/24\scratch/base@s\n\
             pool/app/vol\tvolume\t-\t-\t-\t-\n",
            "pool/app",
        )
        .unwrap();
        assert_eq!(v[0].origin.as_deref(), Some("pool/base@s"));
        assert_eq!(v[0].sharenfs, "rw=@10.0.0.0/24");
        assert!(!v[1].mounted);
    }

    #[tokio::test]
    async fn a_covered_mount_with_nfs_state_is_a_blocker_and_nothing_is_unlocked() {
        // A tmpfs stacked on /pool/app: the path resolves to it, so writing
        // /pool/app to unlock_filesystem would release the tmpfs's state.
        let mi = "40 1 0:217 / /pool/app rw shared:5 - zfs pool/app rw\n\
                  44 40 0:99 / /pool/app rw - tmpfs tmpfs rw\n";
        let runner = OrderedRunner::new(vec![
            ok(SUBTREE),
            ok("pool/app@s1\t0\t-\n"),
            ok(DRY_OUT),
            ok(mi),
            ok(NFS_HOLD),
            ok(""),
        ]);
        let opts = DestroyOptions {
            unshare_nfs: true,
            ..expire_5()
        };
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &opts)
            .await
            .unwrap_err();
        assert_eq!(runner.calls(), preflight_cmds(), "no unshare, no unlock");
        let DestroyError::Blocked { unresolved, .. } = &err else {
            panic!("expected Blocked, got {err:?}");
        };
        assert_eq!(
            unresolved,
            &[Blocker::MountCovered {
                dataset: "pool/app".into(),
                mount_point: "/pool/app".into()
            }]
        );
        let json = serde_json::to_value(&unresolved[0]).unwrap();
        assert_eq!(json["kind"], "mount_covered");
    }

    #[tokio::test]
    async fn the_preflight_reports_whether_a_mount_is_covered() {
        let mi = "40 1 0:217 / /pool/app rw shared:5 - zfs pool/app rw\n\
                  44 40 0:99 / /pool/app rw - tmpfs tmpfs rw\n";
        let runner = OrderedRunner::new(vec![
            ok(SUBTREE),
            ok(""),
            ok(DRY_OUT),
            ok(mi),
            exit(1, ""),
            ok(""),
        ]);
        let pre = mgr(runner)
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap();
        assert!(pre.mounts[0].covered);
        // No NFS state on it: nothing would be unlocked, so no blocker.
        assert!(pre.blockers.is_empty(), "{:?}", pre.blockers);
        let json = serde_json::to_value(&pre).unwrap();
        assert_eq!(json["mounts"][0]["covered"], true);
    }

    fn unshare_both() -> DestroyOptions {
        DestroyOptions {
            unshare_nfs: true,
            ..DestroyOptions::default()
        }
    }

    #[tokio::test]
    async fn only_the_exact_not_shared_line_for_that_dataset_is_tolerated() {
        // pool/app/db's unshare answers each of these; none is "pool/app/db
        // is already unshared".
        let near_misses = [
            exit(
                1,
                "cannot unshare 'pool/app/db': not currently shared\nand then something",
            ),
            exit(1, "cannot unshare 'pool/app': not currently shared"),
            exit(1, "cannot unshare 'pool/app/db': not currently shared "),
            exit(2, "cannot unshare 'pool/app/db': not currently shared"),
        ];
        for answer in near_misses {
            let want = format!("{answer:?}");
            let mut responses = tree_preflight();
            responses.extend([ok(""), answer]);
            let runner = OrderedRunner::new(responses);
            let err = mgr(runner.clone())
                .destroy_dataset(&ds("pool/app"), &unshare_both())
                .await
                .unwrap_err();
            assert!(
                matches!(err, DestroyError::Remediation { .. }),
                "{want}: {err:?}"
            );
            assert!(
                matches!(err.ssh_source(), Some(SshError::RemoteExit { .. })),
                "{want}: the transport error is kept"
            );
            assert!(
                !runner.calls().iter().any(|c| c.contains("unmount")),
                "{want}"
            );
        }
    }

    #[tokio::test]
    async fn a_dataset_named_after_the_benign_phrase_does_not_mask_a_real_failure() {
        let child = "pool/app/not currently shared";
        let mut responses = vec![
            ok(&format!(
                "pool/app\tfilesystem\t/pool/app\tyes\ton\t-\n\
                 {child}\tfilesystem\t/{child}\tyes\ton\t-\n"
            )),
            ok(""),
            ok(&format!("would destroy {child}\nwould destroy pool/app\n")),
            ok("40 1 0:217 / /pool/app rw - zfs pool/app rw\n\
                41 40 0:218 / /pool/app/not\\040currently\\040shared rw - zfs \
                pool/app/not\\040currently\\040shared rw\n"),
            exit(1, ""),
            ok(""),
        ];
        responses.extend([
            ok(""),
            exit(1, &format!("cannot unshare '{child}': permission denied")),
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &unshare_both())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Remediation { .. }), "{err:?}");
        assert!(err.to_string().contains("permission denied"), "{err}");
        assert!(!runner.calls().iter().any(|c| c.contains("unmount")));
    }

    #[tokio::test]
    async fn the_not_mounted_line_may_name_the_mount_point() {
        let mut responses = tree_preflight();
        responses.extend([
            ok(""), // pool/app/db
            exit(1, "cannot unmount '/pool/app': not currently mounted"),
        ]);
        responses.extend(tail_responses().into_iter().skip(1));
        let outcome = mgr(OrderedRunner::new(responses))
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap();
        assert!(!outcome.steps.contains(&CompletedStep::Unmounted {
            dataset: "pool/app".into()
        }));
    }

    #[tokio::test]
    async fn only_the_exact_not_mounted_line_for_that_dataset_is_tolerated() {
        let near_misses = [
            "cannot unmount 'pool/app': not currently mounted\nwarning: more",
            "cannot unmount 'pool/app/db': not currently mounted",
            "cannot unmount 'pool/app/not currently mounted': permission denied",
            "",
        ];
        for stderr in near_misses {
            for code in [1, 2] {
                if code == 2 && stderr.is_empty() {
                    continue;
                }
                let mut responses = tree_preflight();
                responses.extend([ok(""), exit(code, stderr)]);
                let runner = OrderedRunner::new(responses);
                let err = mgr(runner.clone())
                    .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
                    .await
                    .unwrap_err();
                let DestroyError::Unmount { target, .. } = &err else {
                    panic!("{stderr:?} exit {code}: expected Unmount, got {err:?}");
                };
                assert_eq!(target, "pool/app");
                assert!(
                    matches!(
                        err.ssh_source(),
                        Some(SshError::RemoteExit { stderr: s, .. }) if s == stderr
                    ),
                    "the real stderr is kept: {err:?}"
                );
                assert!(!runner.calls().iter().any(|c| c == DESTROY));
            }
        }
        // Exit 1 with the exact line, named the way it was on the command
        // line, is tolerated (the parent's unmount took it down).
        let mut responses = tree_preflight();
        responses.extend([
            ok(""),
            exit(1, "cannot unmount 'pool/app': not currently mounted"),
        ]);
        responses.extend(tail_responses().into_iter().skip(1));
        mgr(OrderedRunner::new(responses))
            .destroy_dataset(&ds("pool/app"), &DestroyOptions::default())
            .await
            .unwrap();
    }

    /// A preflight of a shared pool/app with client 5 holding a delegation.
    fn shared_held_preflight(nfs: &str) -> Vec<Result<SshOutput, SshError>> {
        vec![
            ok("pool/app\tfilesystem\t/pool/app\tyes\ton\t-\n"),
            ok(""),
            ok(DRY_OUT),
            ok(MI),
            ok(nfs),
            ok(""),
        ]
    }

    const UNSHARE_APP: &str = "sudo zfs unshare -- pool/app";

    #[tokio::test]
    async fn golden_unshare_alone_proceeds_when_the_unlock_releases_the_state() {
        let mut responses = shared_held_preflight(NFS_HOLD);
        responses.extend([
            ok(""),      // unshare
            ok(""),      // probe
            ok(""),      // unlock
            exit(1, ""), // rescan: clean
        ]);
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &unshare_both())
            .await
            .unwrap();
        assert_eq!(
            runner.calls(),
            sequence(&[UNSHARE_APP, UNLOCK_PROBE, UNLOCK_APP, NFS])
        );
        assert_eq!(runner.unconsumed(), 0);
        assert_eq!(outcome.steps[1], unlocked_app());
        assert!(
            !outcome
                .steps
                .iter()
                .any(|s| matches!(s, CompletedStep::ExpiredNfsClient { .. }))
        );
    }

    #[tokio::test]
    async fn unshare_alone_stops_before_the_unmount_when_a_client_still_holds_state() {
        let mut responses = shared_held_preflight(NFS_HOLD);
        responses.extend([
            ok(""),       // unshare
            ok(""),       // probe
            ok(""),       // unlock
            ok(NFS_HOLD), // rescan: client 5 still holds it
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &unshare_both())
            .await
            .unwrap_err();
        let mut expected: Vec<String> = preflight_cmds().into_iter().map(String::from).collect();
        expected.extend([UNSHARE_APP, UNLOCK_PROBE, UNLOCK_APP, NFS].map(String::from));
        assert_eq!(runner.calls(), expected, "no expiry, no unmount");
        assert_eq!(runner.unconsumed(), 0);
        let DestroyError::NfsStillHeld {
            not_named,
            expired,
            unlock,
            clients,
            ..
        } = &err
        else {
            panic!("expected NfsStillHeld, got {err:?}");
        };
        assert_eq!(not_named, &[NfsClientId::from(5)]);
        assert!(expired.is_empty());
        assert_eq!(*unlock, NfsUnlock::Ran);
        assert_eq!(clients[0].client_id, NfsClientId::from(5));
        let msg = err.to_string();
        assert!(
            msg.contains("no client was expired")
                && msg.contains("name them in expire_nfs_clients")
                && msg.contains("nothing was unmounted or destroyed"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn an_unnamed_client_still_holding_stops_the_run_before_any_named_one_is_expired() {
        let both = format!(
            "{NFS_HOLD}/proc/fs/nfsd/clients/9/states:- 0x03: {{ type: deleg, access: r, \
             superblock: \"00:d9:81\", filename: \"/y\" }}\n"
        );
        let mut responses = clean_preflight(ok(&both));
        responses.extend([ok(""), ok(""), ok(&both)]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(
                &ds("pool/app"),
                &DestroyOptions {
                    unshare_nfs: true,
                    ..expire_5()
                },
            )
            .await
            .unwrap_err();
        assert!(!runner.calls().iter().any(|c| c.contains("ctl")));
        let DestroyError::NfsStillHeld { not_named, .. } = &err else {
            panic!("expected NfsStillHeld, got {err:?}");
        };
        assert_eq!(not_named, &[NfsClientId::from(9)]);
    }

    #[tokio::test]
    async fn the_message_says_when_the_unlock_was_skipped() {
        let mut responses = shared_held_preflight(NFS_HOLD);
        responses.extend([ok(""), exit(1, ""), ok(NFS_HOLD)]);
        let err = mgr(OrderedRunner::new(responses))
            .destroy_dataset(&ds("pool/app"), &unshare_both())
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("the unlock was skipped") && !msg.contains("was written"),
            "{msg}"
        );
    }

    const EXPIRE_GONE: &str = "tee: /proc/fs/nfsd/clients/5/ctl: Permission denied";

    #[tokio::test]
    async fn a_client_that_vanished_before_its_expiry_counts_as_expired() {
        let mut responses = clean_preflight(ok(NFS_HOLD));
        responses.extend([
            ok(""),               // probe
            ok(""),               // unlock
            ok(NFS_HOLD),         // rescan: still held
            exit(1, EXPIRE_GONE), // expire: its directory is gone
            exit(1, ""),          // scan: no clients at all
            exit(1, ""),          // rescan: clean
        ]);
        responses.extend(tail_responses());
        let runner = OrderedRunner::new(responses);
        let outcome = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap();
        assert_eq!(
            runner.calls(),
            sequence(&[UNLOCK_PROBE, UNLOCK_APP, NFS, EXPIRE_5, NFS, NFS])
        );
        assert_eq!(runner.unconsumed(), 0);
        assert!(
            !outcome
                .steps
                .iter()
                .any(|s| matches!(s, CompletedStep::ExpiredNfsClient { .. })),
            "this run did not expire it: {:?}",
            outcome.steps
        );
    }

    #[tokio::test]
    async fn a_failed_expiry_of_a_client_still_present_aborts_with_its_cause() {
        let mut responses = clean_preflight(ok(NFS_HOLD));
        responses.extend([
            ok(""),
            ok(""),
            ok(NFS_HOLD),
            exit(1, EXPIRE_GONE),
            ok(NFS_HOLD), // scan: client 5 is still there
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::Remediation { .. }), "{err:?}");
        assert!(matches!(
            err.ssh_source(),
            Some(SshError::RemoteExit { stderr, .. }) if stderr == EXPIRE_GONE
        ));
        assert!(!runner.calls().iter().any(|c| c.contains("unmount")));
    }

    fn with_clientid(clientid: &str) -> String {
        format!("/proc/fs/nfsd/clients/5/info:clientid: {clientid}\n{NFS_HOLD}")
    }

    #[tokio::test]
    async fn a_named_id_that_now_belongs_to_another_client_is_stale() {
        let mut responses = clean_preflight(ok(&with_clientid("0xaaaa")));
        responses.extend([
            ok(""),                       // probe
            ok(""),                       // unlock
            ok(&with_clientid("0xbbbb")), // rescan: id 5 is a new client
        ]);
        let runner = OrderedRunner::new(responses);
        let err = mgr(runner.clone())
            .destroy_dataset(&ds("pool/app"), &expire_5())
            .await
            .unwrap_err();
        assert!(matches!(err, DestroyError::StaleRequest { .. }), "{err:?}");
        assert_eq!(err.completed(), [unlocked_app()]);
        assert!(!runner.calls().iter().any(|c| c.contains("ctl")));
        let msg = err.to_string();
        assert!(msg.contains("0xbbbb") && msg.contains("0xaaaa"), "{msg}");
    }

    #[tokio::test]
    async fn the_preflight_carries_each_clients_boot_unique_clientid() {
        let runner = OrderedRunner::new(clean_preflight(ok(&with_clientid("0xaaaa"))));
        let pre = mgr(runner)
            .dataset_destroy_preflight(&ds("pool/app"))
            .await
            .unwrap();
        assert_eq!(pre.nfs.holders[0].clientid.as_deref(), Some("0xaaaa"));
        let json = serde_json::to_value(&pre).unwrap();
        assert_eq!(json["nfs"]["holders"][0]["clientid"], "0xaaaa");
    }
}
