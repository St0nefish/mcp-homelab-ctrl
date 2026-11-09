//! Service file management: guard-confined read and edit of the files under a
//! project directory in one of the node's policy roots — compose files, `.env`, and the config files services
//! expect to be managed by file edits.
//!
//! The governing design is `docs/file-management-design.md`; the safety
//! contract it builds on is `docs/operation-safety-architecture.md`.
//!
//! This module is *service-scoped file access*, distinct from [`crate::fs`],
//! which is the storage-backend layer (datasets, subvolumes, snapshots).
//! Every node operation here is a call to the node's helper (`hlctrl-priv`,
//! `docs/decisions/node-privileged-helper.md`), which re-checks every path
//! against its own policy; [`crate::fs::guard::PathGuard`] evaluates each path
//! on the controller first, for an early error and for redaction.
//!
//! - `model` — plain-data result types shared by the operations and the MCP
//!   surface.
//! - `target` — resolves `(service, node?, path | keyword)` to a concrete node
//!   and path, guard-evaluated. Everything else goes through it.
//! - `list` — directory enumeration, hiding guard-denied entries and counting
//!   them.
//! - `read` — whole-file read with the size cap and the binary check.
//! - `edit` — the exact search/replace engine and the read-hash staleness
//!   check.
//! - `apply` — the write path every content change takes: read and edit,
//!   then, inside the project's lock session, snapshot and write in place
//!   under compare-and-swap, keeping ownership and mode unless explicitly
//!   changed.
//! - `change` — the file tools' shared implementation for the CLI and the MCP
//!   server: argument rules, the validate-write-diff sequence, and the
//!   response bodies.
//! - `attrs` — validated owner, group and mode: the only values a file tool
//!   sends the helper.
//! - `validate` — format checks run against candidate content before it is
//!   written.
//! - `remove` — remove a file or an empty directory, rename a file, or create a
//!   directory, in the write's lock session after its pre-write snapshot.
//! - `secret_check` — the dry run of a write by reference: resolve an `op://`
//!   reference and report its length and shape, writing nothing.
//! - `secrets` — the secret storage pattern, listing, write-by-reference, and
//!   the drift lint.
//! - `snapshot` — pre-write snapshots: the ZFS dataset or btrfs subvolume
//!   that owns a file's path, snapshotted `pre-` inside the write's session.
//! - `wire` — deliver a secret to a compose service by a textual edit of the
//!   compose file (`env_file`, or `secrets:` with a `*_FILE` variable), so no
//!   value is written into it or interpolated.
//! - `yaml_edit` — the textual block-YAML editor the compose edits share:
//!   line analysis, insert/replace/remove changes, and the check that the
//!   result parses to exactly the intended change.

pub mod apply;
pub mod attrs;
pub mod change;
pub mod edit;
pub mod list;
pub mod model;
pub mod read;
pub mod redact;
pub mod remove;
pub mod secret_check;
pub mod secrets;
pub mod snapshot;
pub mod target;
#[cfg(test)]
pub(crate) mod testing;
pub mod validate;
pub mod wire;
pub mod yaml_edit;
