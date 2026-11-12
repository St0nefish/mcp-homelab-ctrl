//! Filesystem layer: path guard, path/identifier types, and the ZFS/btrfs
//! backend handles that read and destroy through the node's helper (see
//! `docs/operation-safety-architecture.md` for the governing design).
//!
//! - `error` — filesystem-layer error type(s).
//! - `guard` — pure path-guard safety checks: a default-deny allow/block
//!   model that makes anything nobody allow-listed unreachable for mutating
//!   ops.
//! - `path` — path/identifier parsing and validation shared by backends.
//! - `model` — plain-data result/enumeration types (deliberately not
//!   `types.rs` — that name is already `hlctrl_core::types`).
//! - `traits` — the object-safe `FsBase` / `ZfsExtras` / `BtrfsExtras` trait
//!   family.
//! - `capability` — the inventory's declared `Filesystem` (zfs, btrfs,
//!   directory), the `Capability` set derived from it, and the fleet-wide
//!   union that decides which storage tools are served.
//! - `zfs` / `btrfs` — the per-node backend handles.
//! - `btrfs_target` — how a dataset or snapshot tool names a btrfs subvolume
//!   (an absolute path) and which node it is on; `btrfs_mutate` — subvolume
//!   create, destroy and its preflight, snapshot list, take and destroy.
//! - `observer` — event-sink seam so library code never prints to stdout.
//! - `preop` — pre-operation snapshots: the `pre-` rollback point taken
//!   before a mutating operation, and the skip-vs-fail distinction a caller
//!   needs to tell "nothing to snapshot" from "the snapshot failed".
//! - `zfs_extras` / `btrfs_extras` — enumeration and property reads.
//! - `snapshots` — the snapshot listing with holds; `dataset_diff` — what
//!   changed between two snapshots of one dataset (`zfs.diff`).
//! - `sanoid` — the node's `sanoid.conf`: get, set a dataset's section, remove it.
//! - `zfs_mutate` — dataset create, property set/inherit, share, rollback and
//!   snapshot destroy: one helper call each, on parsed request types.
//! - `resolve` — turns node/dataset identifiers into concrete backend handles.
//! - `report` — read-only reporting shapes (CLI/MCP-facing).
//! - `destroy` — dataset destroy: the read-only preflight (blockers, holds,
//!   clones, dry run, NFS and mount-namespace holders) and the destroy flow
//!   that re-verifies it in one helper lock session, unmounts as its own
//!   step, then destroys.
//! - `mountinfo` — dataset device ids as the helper reports them.
//! - `nfsd` — NFSv4 client state, as the helper's `nfsd.clients` reports it.
//! - `holders` — mount-namespace / container holders, folded per namespace
//!   from the helper's `proc.mount_holders`.

pub mod btrfs;
pub mod btrfs_extras;
pub mod btrfs_mutate;
pub mod btrfs_target;
pub mod capability;
pub mod dataset_diff;
pub mod dataset_owner;
pub mod destroy;
pub mod error;
pub mod guard;
pub mod holders;
pub mod model;
pub mod mountinfo;
pub mod nfsd;
pub mod observer;
pub mod path;
pub mod preop;
pub mod report;
pub mod resolve;
pub mod sanoid;
pub mod snapshots;
#[cfg(test)]
pub(crate) mod testing;
pub mod traits;
pub mod zfs;
pub mod zfs_extras;
pub mod zfs_mutate;
