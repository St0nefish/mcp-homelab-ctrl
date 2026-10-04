//! Filesystem foundation: a layered trait family over ZFS/btrfs storage
//! backends, generalised from `hlctrl-deploy`'s deploy-scoped `StorageManager`
//! (see `docs/operation-safety-architecture.md` for the governing design).
//!
//! Every module below is pre-declared up front, most as stubs still owned by
//! later chunks of the build, so those chunks can each own one file without
//! conflicting on this one's `mod` list.
//!
//! - `spec` — plain-data storage specs (dataset/subvolume/retention configs),
//!   relocated from `hlctrl-deploy::config`.
//! - `error` — filesystem-layer error type(s).
//! - `guard` — pure path-guard safety checks: a default-deny allow/block
//!   model that makes anything nobody allow-listed unreachable for mutating
//!   ops.
//! - `path` — path/identifier parsing and validation shared by backends.
//! - `model` — plain-data result/enumeration types (deliberately not
//!   `types.rs` — that name is already `hlctrl_core::types`).
//! - `traits` — the object-safe filesystem manager trait family.
//! - `zfs` / `btrfs` — backend implementations.
//! - `observer` — event-sink seam so library code never prints to stdout.
//! - `preop` — pre-operation snapshots: the `pre-` rollback point taken
//!   before a mutating operation, and the skip-vs-fail distinction a caller
//!   needs to tell "nothing to snapshot" from "the snapshot failed".
//! - `zfs_extras` / `btrfs_extras` — enumeration/property-read extensions
//!   beyond the original deploy-scoped surface.
//! - `resolve` — turns specs/identifiers into concrete backend targets.
//! - `report` — read-only reporting shapes (CLI/MCP-facing).
//! - `destroy` — dataset destroy: the read-only preflight (blockers, holds,
//!   clones, dry run, NFS and mount-namespace holders) and the destroy flow
//!   that re-verifies it, unmounts as its own step, then `zfs destroy -r`.
//! - `mountinfo` — `/proc/<pid>/mountinfo` parsing and dataset device ids.
//! - `nfsd` — NFSv4 client state from `/proc/fs/nfsd/clients`.
//! - `holders` — mount-namespace / container holder scan.

pub mod btrfs;
pub mod btrfs_extras;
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
pub mod spec;
pub mod traits;
pub mod zfs;
pub mod zfs_extras;
