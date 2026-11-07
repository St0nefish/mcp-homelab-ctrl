//! `hlctrl-priv`: the root-run node helper, and the protocol library it shares
//! with its controller-side client (`hlctrl_core::priv_client`).
//!
//! The build spec is `docs/decisions/node-privileged-helper.md`. Section
//! numbers (§n) in this crate's docs refer to it.
//!
//! - [`proto`] — the JSON-RPC 2.0 wire protocol (§4): framing, the op
//!   catalogue, typed params and results, streams, the error model and
//!   versioning. Both sides use it.
//! - [`line`] and [`path`] — primitives with exactly one definition in the
//!   workspace; `hlctrl_core` re-exports them at `hlctrl_core::line` and
//!   `hlctrl_core::fs::path`.
//! - `server` (feature `server`, on by default) — the helper's connection
//!   loop: the peer check (§3.4), dispatch, sessions (§4.2) and streams
//!   (§4.3). Dependents that need only the protocol take this crate with
//!   `default-features = false`.
//! - `relay` (feature `server`) — `hlctrl-priv relay`, sshd's `ForceCommand`
//!   for the `hlctrl` login: copies the SSH channel to and from the helper's
//!   socket (§3.2).
//! - `exec` (feature `server`) — the one module that runs child programs
//!   (§6.5): program resolution, the typed argv builder, and the capture,
//!   stream-out and interactive run modes.

pub mod env;
pub mod floor;
pub mod guard;
pub mod line;
pub mod path;
pub mod policy;
pub mod proto;
pub mod yaml_guard;

#[cfg(feature = "server")]
pub mod baseline;
/// Without `server`, the baseline's [`Item`](baseline::item::Item) alone: the
/// `compose.config` and `compose.baseline*` wire types name it, and the
/// protocol builds without the helper.
#[cfg(not(feature = "server"))]
pub mod baseline {
    #[path = "item.rs"]
    pub mod item;
}
#[cfg(feature = "server")]
pub mod compose;
#[cfg(feature = "server")]
pub mod docker;
#[cfg(feature = "server")]
pub mod exec;
#[cfg(feature = "server")]
pub mod fsops;
#[cfg(feature = "server")]
pub mod ops;
#[cfg(feature = "server")]
pub mod sanoid;

#[cfg(feature = "server")]
pub mod lock;
#[cfg(feature = "server")]
pub mod relay;
#[cfg(feature = "server")]
pub mod server;
#[cfg(feature = "server")]
pub mod zfs;

/// The tmpfs temp directory the lock-holding unit-test fixtures use; shared by
/// path with the integration tests (`tests/support/tmpfs.rs`).
#[cfg(all(test, feature = "server"))]
#[path = "../tests/support/tmpfs.rs"]
mod test_tmpfs;

/// How a unit test reports a missing precondition: a skip that fails when
/// `HLCTRL_REQUIRE_FULL_TESTS` is set; shared by path with the integration
/// tests (`tests/support/require.rs`).
#[cfg(all(test, feature = "server"))]
#[path = "../tests/support/require.rs"]
mod test_require;
