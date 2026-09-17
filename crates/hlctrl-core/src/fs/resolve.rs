//! Pool → node resolution.
//!
//! Chunk of the filesystem foundation build (see
//! `docs/operation-safety-architecture.md`) that turns a caller-supplied ZFS
//! pool name into the single inventory node that hosts it. This is the
//! module the read-only `homelab_dataset_list` MCP tool exercises first,
//! deliberately ahead of any destructive dataset tooling — a bug here is
//! much cheaper to find behind a read than behind a `zfs destroy`.
//!
//! ## Why this is ZFS-only
//!
//! "Pool" is a ZFS concept. btrfs has no equivalent — a btrfs filesystem is
//! identified by device/UUID (`btrfs filesystem show`), not by a pool name,
//! and [`crate::fs::traits::BtrfsExtras`] deliberately has no `list_pools`
//! (see that trait's docs). [`resolve_node_for_pool`] therefore only ever
//! considers nodes whose backend resolves to [`Backend::Zfs`]; a btrfs node
//! contributes no candidates and can never be the answer. That is capability
//! honesty, not an oversight — see `docs/operation-safety-architecture.md`
//! §9.2 on not bending btrfs toward a false parity with ZFS.
//!
//! ## The parameter contract (§4.3)
//!
//! Per `docs/operation-safety-architecture.md` §4.3, a caller-supplied pool
//! name is a **lookup key**, never command text: [`resolve_node_for_pool`]
//! matches it against pool names this call itself discovers via `zpool list`
//! on every candidate node, and the node it returns is the one whose
//! *discovered* pool name matched — the caller's string never reaches a
//! remote command directly (the eventual `zfs list -d <depth> <root>` call a
//! caller makes with the resolved node still goes through
//! [`crate::fs::zfs_extras::validate_zfs_name`] and the path guard, same as
//! any other root). A wildcard (`*`, `?`, `[`) is rejected outright, before
//! any SSH call, never expanded — see [`reject_wildcard`].
//!
//! ## No cross-call caching
//!
//! The pool→node index is built fresh inside every [`resolve_node_for_pool`]
//! call and discarded when it returns. Caching it across calls would let a
//! later caller be served topology that was true when the cache was built
//! but may no longer be true — a pool can move (export/import), a node can
//! be added or removed from the inventory, and this resolver's whole job is
//! to answer from current reality.

use std::sync::Arc;

use futures::future::join_all;

use crate::error::HlError;
use crate::fs::error::FsError;
use crate::fs::model::Backend;
use crate::fs::traits::ZfsExtras;
use crate::fs::zfs::ZfsManager;
use crate::inventory::{Inventory, NodeEntry};
use crate::ssh::SshRunner;

// ---------------------------------------------------------------------------
// Wildcard rejection
// ---------------------------------------------------------------------------

/// Characters that turn a lookup key into a wildcard pattern.
///
/// Per §4.3, wildcards are rejected outright and never expanded — there is
/// no glob-matching mode for `pool`/`node` anywhere in this module.
const WILDCARD_CHARS: [char; 3] = ['*', '?', '['];

/// Reject `value` if it contains a wildcard character, before any SSH call
/// is made.
///
/// `kind` names the parameter in the error message (`"pool"`, `"node"`,
/// ...). A hostile or malformed string must fail to match cleanly rather
/// than being expanded or partially quoted — this check runs first, purely
/// in memory, so a wildcard never gets close enough to a command to matter.
///
/// # Errors
/// [`HlError::InvalidInput`] if `value` is empty or contains `*`, `?`, or
/// `[`.
pub fn reject_wildcard(kind: &str, value: &str) -> Result<(), HlError> {
    if value.is_empty() {
        return Err(HlError::InvalidInput {
            message: format!("{kind} must not be empty"),
        });
    }
    if value.chars().any(|c| WILDCARD_CHARS.contains(&c)) {
        return Err(HlError::InvalidInput {
            message: format!(
                "{kind} {value:?} must not contain a wildcard ('*', '?', '['); wildcards are \
                 rejected outright, never expanded"
            ),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Backend detection
// ---------------------------------------------------------------------------

/// Which backend, if any, a node's inventory entry declares.
///
/// [`NodeEntry::filesystem`] (`"zfs"`/`"btrfs"`/anything else) is
/// authoritative when present. The legacy [`NodeEntry::zfs`] boolean is
/// consulted only when `filesystem` is absent, for inventories written
/// before that field existed. A node with neither signal, or an
/// unrecognised `filesystem` string, has no resolvable backend — `None`,
/// never guessed. (This mirrors `fs::report::node_backend`, which this
/// module cannot import — `report` is a sibling module owned separately —
/// so the two-line match is intentionally duplicated rather than shared.)
pub fn backend_for_node(entry: &NodeEntry) -> Option<Backend> {
    match entry.filesystem.as_deref() {
        Some("zfs") => Some(Backend::Zfs),
        Some("btrfs") => Some(Backend::Btrfs),
        Some(_) => None,
        None if entry.zfs => Some(Backend::Zfs),
        None => None,
    }
}

// ---------------------------------------------------------------------------
// resolve_node_for_pool
// ---------------------------------------------------------------------------

/// Resolve a ZFS pool name to the single enabled node that hosts it.
///
/// Enumerates `zpool list` concurrently on every enabled, ZFS-backed node in
/// `inv` (btrfs and unsupported-backend nodes are skipped — see the module
/// docs), and matches `pool` against the pool names each node reports.
///
/// A node whose `list_pools()` call fails — transport failure or a non-zero
/// exit, [`crate::fs::traits::ZfsExtras::list_pools`] does not distinguish
/// the two — is treated as contributing no candidates rather than aborting
/// the whole resolution. A single flaky or briefly-unreachable node must not
/// prevent finding the pool on a healthy one; if it is the only place the
/// pool could have been, the resulting `NotFound` is still the honest
/// answer, not a false `unreachable`.
///
/// # Errors
/// - [`HlError::InvalidInput`] if `pool` is empty or contains a wildcard
///   (checked before any SSH call).
/// - [`HlError::NotFound`] if no enabled ZFS-backed node reports a pool
///   named `pool`.
/// - [`HlError::Ambiguous`] if two or more nodes do — `candidates` names
///   every one of them, per §6's "the operator decides from tool output"
///   requirement.
pub async fn resolve_node_for_pool(
    inv: &Inventory,
    runner: &Arc<dyn SshRunner>,
    user: &str,
    pool: &str,
) -> Result<String, HlError> {
    reject_wildcard("pool", pool)?;

    let candidates: Vec<(&str, &NodeEntry)> = inv
        .enabled_nodes()
        .filter(|(_, entry)| backend_for_node(entry) == Some(Backend::Zfs))
        .collect();

    let futs = candidates.into_iter().map(|(name, entry)| {
        let runner = Arc::clone(runner);
        let host = entry.ssh_host.clone();
        let user = user.to_string();
        let name = name.to_string();
        // The node's own `fs_rules:` entries, so a pool a block entry hides is
        // hidden here too rather than resolving to a node the caller may not
        // touch. A malformed entry becomes this node's error, not a silently
        // unguarded listing.
        let guard = entry.path_guard();
        async move {
            let pools = match guard {
                Ok(guard) => {
                    let mgr =
                        ZfsManager::new(runner, host, user, Vec::new(), None).with_guard(guard);
                    mgr.list_pools().await
                }
                Err(e) => Err(FsError::Denied(e.to_string())),
            };
            (name, pools)
        }
    });

    let results = join_all(futs).await;

    let mut matched_nodes: Vec<String> = Vec::new();
    for (node_name, pools_result) in results {
        // Only the admitted entries are candidates: a pool the node's own
        // `fs_rules` hide must not resolve to that node. `pools.hidden` is
        // deliberately not consulted — a hidden pool is exactly as
        // unresolvable as an absent one, and surfacing the count here would
        // turn "how many were hidden" into a probe for "was *this* one".
        if let Ok(pools) = pools_result
            && pools.entries.iter().any(|p| p.name == pool)
        {
            matched_nodes.push(node_name);
        }
        // A per-node failure contributes no candidates — see doc comment.
    }

    match matched_nodes.len() {
        0 => Err(HlError::NotFound {
            message: format!("no ZFS-backed node reports a pool named {pool:?}"),
        }),
        1 => Ok(matched_nodes.remove(0)),
        n => Err(HlError::Ambiguous {
            message: format!("pool {pool:?} exists on {n} nodes"),
            candidates: matched_nodes
                .into_iter()
                .map(|node| serde_json::json!({ "node": node, "pool": pool }))
                .collect(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SshError;
    use crate::ssh::{MockSshRunner, SshOutput};

    fn ok(stdout: &str) -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput::ok(stdout))
    }

    fn zfs_node(host: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: None,
            zfs: true,
            filesystem: Some("zfs".to_string()),
            roles: vec![],
            enabled: true,
            fs_rules: Default::default(),
        }
    }

    fn btrfs_node(host: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: None,
            zfs: false,
            filesystem: Some("btrfs".to_string()),
            roles: vec![],
            enabled: true,
            fs_rules: Default::default(),
        }
    }

    fn unsupported_node(host: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: None,
            zfs: false,
            filesystem: None,
            roles: vec![],
            enabled: true,
            fs_rules: Default::default(),
        }
    }

    fn inv_with(nodes: Vec<(&str, NodeEntry)>) -> Inventory {
        let mut yaml = String::from("nodes:\n");
        for (name, entry) in &nodes {
            yaml.push_str(&format!("  {name}:\n"));
            yaml.push_str(&format!("    ssh_host: {}\n", entry.ssh_host));
            yaml.push_str(&format!("    ssh_user: {}\n", entry.ssh_user));
            yaml.push_str(&format!("    zfs: {}\n", entry.zfs));
            if let Some(fs) = &entry.filesystem {
                yaml.push_str(&format!("    filesystem: {fs}\n"));
            }
            yaml.push_str(&format!("    enabled: {}\n", entry.enabled));
        }
        Inventory::from_str(&yaml).expect("test inventory must parse")
    }

    // ---- backend_for_node ----

    #[test]
    fn backend_for_node_prefers_filesystem_field() {
        assert_eq!(backend_for_node(&zfs_node("a")), Some(Backend::Zfs));
        assert_eq!(backend_for_node(&btrfs_node("b")), Some(Backend::Btrfs));
    }

    #[test]
    fn backend_for_node_falls_back_to_legacy_zfs_bool() {
        let mut entry = unsupported_node("a");
        entry.zfs = true;
        assert_eq!(backend_for_node(&entry), Some(Backend::Zfs));
    }

    #[test]
    fn backend_for_node_none_for_unsupported() {
        assert_eq!(backend_for_node(&unsupported_node("a")), None);
    }

    // ---- reject_wildcard ----

    #[test]
    fn reject_wildcard_accepts_a_plain_name() {
        assert!(reject_wildcard("pool", "tank").is_ok());
    }

    #[test]
    fn reject_wildcard_rejects_star_question_and_bracket() {
        for bad in ["tan*", "tan?", "tan[0-9]", "*"] {
            let err = reject_wildcard("pool", bad).expect_err("must reject wildcard");
            assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
        }
    }

    #[test]
    fn reject_wildcard_rejects_empty() {
        assert!(reject_wildcard("pool", "").is_err());
    }

    // ---- resolve_node_for_pool: wildcard rejected before any SSH call ----

    #[tokio::test]
    async fn wildcard_pool_is_rejected_without_any_ssh_call() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();

        let err = resolve_node_for_pool(&inv, &runner, "deployer", "tan*")
            .await
            .expect_err("wildcard pool must be rejected");
        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
        assert!(
            mock.recorded_calls().is_empty(),
            "a wildcard must never reach SSH"
        );
    }

    // ---- resolve_node_for_pool: no match -> NotFound ----

    #[tokio::test]
    async fn no_matching_pool_is_not_found() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let zpool_line = "tank\t100\t50\t50\t50\tONLINE\t3\n";
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![ok(zpool_line)]));

        let err = resolve_node_for_pool(&inv, &runner, "deployer", "missing")
            .await
            .expect_err("no node reports this pool");
        assert!(matches!(err, HlError::NotFound { .. }), "got: {err:?}");
    }

    // ---- resolve_node_for_pool: exactly one match -> Ok(node) ----

    #[tokio::test]
    async fn single_match_resolves_to_that_node() {
        let inv = inv_with(vec![
            ("nodeA", zfs_node("hosta")),
            ("nodeB", zfs_node("hostb")),
        ]);
        let tank_line = "tank\t100\t50\t50\t50\tONLINE\t3\n";
        let other_line = "other\t100\t50\t50\t50\tONLINE\t3\n";
        let runner: Arc<dyn SshRunner> =
            Arc::new(MockSshRunner::new(vec![ok(tank_line), ok(other_line)]));

        let node = resolve_node_for_pool(&inv, &runner, "deployer", "tank")
            .await
            .expect("exactly one node reports tank");
        assert_eq!(node, "nodeA");
    }

    // ---- resolve_node_for_pool: two nodes share a pool name -> Ambiguous ----

    #[tokio::test]
    async fn two_nodes_sharing_a_pool_name_is_ambiguous_naming_both() {
        let inv = inv_with(vec![
            ("nodeA", zfs_node("hosta")),
            ("nodeB", zfs_node("hostb")),
        ]);
        let tank_line = "tank\t100\t50\t50\t50\tONLINE\t3\n";
        let runner: Arc<dyn SshRunner> =
            Arc::new(MockSshRunner::new(vec![ok(tank_line), ok(tank_line)]));

        let err = resolve_node_for_pool(&inv, &runner, "deployer", "tank")
            .await
            .expect_err("two nodes share the pool name");
        match err {
            HlError::Ambiguous {
                message,
                candidates,
            } => {
                assert!(message.contains("tank"), "message should name the pool");
                assert_eq!(candidates.len(), 2, "both candidates must be named");
                let nodes: Vec<String> = candidates
                    .iter()
                    .filter_map(|c| c.get("node").and_then(|v| v.as_str()))
                    .map(|s| s.to_string())
                    .collect();
                assert!(nodes.contains(&"nodeA".to_string()));
                assert!(nodes.contains(&"nodeB".to_string()));
            }
            other => panic!("expected Ambiguous, got: {other:?}"),
        }
    }

    // ---- resolve_node_for_pool: btrfs nodes never contribute a candidate ----

    #[tokio::test]
    async fn btrfs_node_is_never_a_candidate_even_with_a_matching_name() {
        // Only a btrfs node and an unsupported node exist; neither is ever
        // asked to `zpool list` because pool resolution is ZFS-only.
        let inv = inv_with(vec![
            ("desk", btrfs_node("desk-host")),
            ("misc", unsupported_node("misc-host")),
        ]);
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();

        let err = resolve_node_for_pool(&inv, &runner, "deployer", "tank")
            .await
            .expect_err("no zfs-backed node exists at all");
        assert!(matches!(err, HlError::NotFound { .. }), "got: {err:?}");
        assert!(
            mock.recorded_calls().is_empty(),
            "no zfs-backed candidate exists, so no SSH call should ever be made"
        );
    }

    // ---- resolve_node_for_pool: a per-node failure doesn't abort resolution ----

    #[tokio::test]
    async fn a_failing_node_does_not_prevent_finding_the_pool_elsewhere() {
        let inv = inv_with(vec![
            ("bad", zfs_node("bad-host")),
            ("good", zfs_node("good-host")),
        ]);
        let tank_line = "tank\t100\t50\t50\t50\tONLINE\t3\n";
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![
            Err(SshError::Connection {
                node: "bad-host".to_string(),
                message: "refused".to_string(),
            }),
            ok(tank_line),
        ]));

        let node = resolve_node_for_pool(&inv, &runner, "deployer", "tank")
            .await
            .expect("the healthy node must still resolve");
        assert_eq!(node, "good");
    }
}
