//! Service file management: guard-confined read and edit of the files under a
//! node's `docker_root` — compose files, `.env`, and the config files services
//! expect to be managed by file edits.
//!
//! The governing design is `docs/file-management-design.md`; the safety
//! contract it builds on is `docs/operation-safety-architecture.md`.
//!
//! This module is *service-scoped file access*, distinct from [`crate::fs`],
//! which is the storage-backend layer (datasets, subvolumes, snapshots). The
//! two meet in two places: every path here is evaluated by
//! [`crate::fs::guard::PathGuard`] before a command is built, and a write takes
//! a pre-operation snapshot through [`crate::fs::preop`].
//!
//! Every module below is pre-declared up front so each can be owned by one
//! change without conflicting on this `mod` list.
//!
//! - `model` — plain-data result types shared by the operations and the MCP
//!   surface.
//! - `target` — resolves `(service, node?, path | keyword)` to a concrete node
//!   and real path, guard-evaluated. Everything else goes through it.
//! - `list` — directory enumeration, hiding guard-denied entries and counting
//!   them.
//! - `read` — whole-file read with the size cap and the binary check.
//! - `edit` — the exact search/replace engine and the read-hash staleness
//!   check.
//! - `apply` — the write path every content change takes: read and edit,
//!   then re-check the file under the caller's lock, write it in place, and
//!   keep its ownership and mode unless explicitly changed.
//! - `attrs` — validated owner, group and mode: the only values `chown` and
//!   `chmod` accept.
//! - `write` — in-place writes, file creation, and ownership/mode changes.
//! - `validate` — format checks run against candidate content before it is
//!   written.
//! - `secrets` — the secret storage pattern, listing, write-by-reference, and
//!   the drift lint.
//! - `snapshot` — pre-write snapshots: resolves the ZFS dataset or btrfs
//!   subvolume that owns a file's path (no `deploy.json` needed) and takes a
//!   `pre-` snapshot through `crate::fs::preop` before a write proceeds.

pub mod apply;
pub mod attrs;
pub mod edit;
pub mod list;
pub mod model;
pub mod read;
pub mod redact;
pub mod secrets;
pub mod snapshot;
pub mod target;
pub mod validate;
pub mod write;
