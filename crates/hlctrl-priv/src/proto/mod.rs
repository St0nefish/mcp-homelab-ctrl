//! The hlctrl-priv wire protocol (§4): JSON-RPC 2.0 over NDJSON.
//!
//! - [`frame`] — line splitting and the §4.4 limits.
//! - [`wire`] — request, response and notification encoding and strict
//!   decoding.
//! - [`method`] — the op catalogue as a closed enum.
//! - [`ops`] — the [`Op`](ops::Op) trait and typed params and results.
//! - [`types`] — the validated newtypes params and results are built from.
//! - [`fs_ops`] — the `path.*`, `dir.*`, `file.*` and `secret.*` ops.
//! - [`btrfs_ops`] — the `btrfs.*` ops.
//! - [`stream`] — `stream.data` / `stream.end` and input-stream checking.
//! - [`error`] — the error kinds and codes of §4.5, and [`HelperError`].
//! - [`version`] — the protocol number and skew detection (§4.6).
//! - [`digest`] — the per-op params and result schema digests skew
//!   detection compares (§4.6).
//! - [`zfs_ops`] — the `zfs.*`, `proc.*` and `nfsd.*` ops.
//! - [`docker_ops`] — the `docker.*` and `compose.*` ops.
//! - [`role`] — the caller's role every content op carries.
//! - [`sanoid_ops`] — the `sanoid.*` ops.
//! - [`host_ops`] — the `host.*` ops.
//! - [`storage_ops`] — `storage.identify`, the policy-free storage identity
//!   read.
//! - [`system_ops`] — `system.stats`, live CPU, memory and GPU use.
//! - [`kube_ops`] — the `kube.*` reads of a k3s node.
//! - [`kube_write`] — the `kube.*` ops that change it, and the role of both.
//! - `schema` (tests only) — the protocol schema snapshot and its
//!   breaking-change check (§4.6).

pub mod btrfs_ops;
pub mod digest;
pub mod docker_ops;
pub mod error;
pub mod frame;
pub mod fs_ops;
pub mod host_ops;
pub mod kube_ops;
pub mod kube_write;
pub mod method;
pub mod ops;
pub mod role;
pub mod sanoid_ops;
pub mod storage_ops;
pub mod stream;
pub mod system_ops;
pub mod types;
pub mod version;
pub mod wire;
pub mod zfs_ops;

#[cfg(test)]
mod schema;

#[cfg(test)]
mod result_roundtrip;

pub use error::{ErrorKind, HelperError};
pub use method::Method;
pub use ops::Op;
pub use role::{Allowance, AllowanceFields, ProjectSet, Role, TenantRole};

/// The helper's socket (§3.3): the one fixed path the relay connects to.
/// root:hlctrl 0660, so only root and the `hlctrl` group can connect; the
/// peer check (§3.4) then admits only `peer_uid` and root.
pub const HELPER_SOCKET_PATH: &str = "/run/hlctrl-priv.sock";

/// The relay's exit status when it cannot connect to [`HELPER_SOCKET_PATH`]
/// (§3.2): the helper is not installed or not listening. It has then written
/// nothing to stdout. `EX_UNAVAILABLE` from `sysexits.h`.
pub const RELAY_EXIT_UNAVAILABLE: u8 = 69;

/// The command line the client sends for the relay's session channel. sshd's
/// `ForceCommand` runs the relay whatever is sent (§3.1); this only names the
/// channel in sshd's log.
pub const RELAY_COMMAND: &str = "hlctrl-priv relay";
