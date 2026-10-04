//! Pool → node resolution.
//!
//! Turns a caller-supplied ZFS pool name into the single inventory node that
//! hosts it (see `docs/operation-safety-architecture.md`), in two strengths
//! for two kinds of caller:
//!
//! - [`resolve_node_for_pool`] is for **reads**. A node that cannot be asked
//!   contributes no candidates, so one flaky node does not stop a listing from
//!   finding the pool on a healthy one.
//! - [`resolve_pool_on_node`] and [`resolve_destroy_target`] are for
//!   **changes**. Without an explicit node, every enabled ZFS node must
//!   answer: a node that cannot be asked might host the pool too, and a
//!   destroy must not go to whichever node happened to answer. A node that is
//!   named is checked, never trusted.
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
//! name is a **lookup key**, never command text: both resolutions match it
//! against pool names the call itself discovers via `zpool list` on the
//! candidate nodes, and the node returned is the one whose *discovered* pool
//! name matched — the caller's string never reaches a remote command directly
//! (the eventual `zfs list -d <depth> <root>` call a caller makes with the
//! resolved node still goes through
//! [`crate::fs::zfs_extras::validate_zfs_name`] and the path guard, same as
//! any other root). A wildcard (`*`, `?`, `[`) is rejected outright, before
//! any SSH call, never expanded — see [`reject_wildcard`].
//!
//! ## No cross-call caching
//!
//! The pool→node index is built fresh inside every resolution and discarded
//! when it returns. Caching it across calls would let a later caller be served
//! topology that was true when the cache was built but may no longer be true
//! — a pool can move (export/import), a node can be added or removed from the
//! inventory, and this resolver's whole job is to answer from current
//! reality.

use std::sync::Arc;

use futures::future::join_all;

use crate::error::HlError;
use crate::fs::model::Backend;
use crate::fs::path::DatasetName;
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

    let answers = ask_zfs_nodes(inv, runner, user, pool).await;
    // A per-node failure contributes no candidates — see the doc comment.
    unique_node(
        pool,
        answers
            .into_iter()
            .filter_map(|(node, hosted)| matches!(hosted, Ok(true)).then_some(node))
            .collect(),
    )
}

/// The enabled, ZFS-backed nodes of `inv`: the only ones a pool can be on.
fn zfs_nodes(inv: &Inventory) -> impl Iterator<Item = (&str, &NodeEntry)> {
    inv.enabled_nodes()
        .filter(|(_, entry)| backend_for_node(entry) == Some(Backend::Zfs))
}

/// A [`ZfsManager`] for `entry`'s node, carrying the node's own `fs_rules:`
/// entries as its path guard — so what this manager lists, and what it may
/// change, is what the rules let the caller see and touch.
///
/// # Errors
/// [`HlError::Config`], from [`NodeEntry::path_guard`] and unchanged, when an
/// `fs_rules` entry is malformed: a node whose rules cannot be compiled gets
/// no manager rather than an unguarded one.
pub fn zfs_manager_for(
    entry: &NodeEntry,
    runner: &Arc<dyn SshRunner>,
    user: &str,
) -> Result<ZfsManager, HlError> {
    Ok(ZfsManager::new(
        Arc::clone(runner),
        entry.ssh_host.clone(),
        user.to_string(),
        Vec::new(),
        None,
    )
    .with_guard(entry.path_guard()?))
}

/// Does `entry`'s node report a pool named `pool` among those its `fs_rules`
/// let the caller see?
///
/// Only the admitted entries count: a pool the node's own rules hide must not
/// resolve to that node. `pools.hidden` is deliberately not consulted — a
/// hidden pool is exactly as unresolvable as an absent one, and surfacing the
/// count here would turn "how many were hidden" into a probe for "was *this*
/// one".
async fn hosts_pool(
    entry: &NodeEntry,
    runner: &Arc<dyn SshRunner>,
    user: &str,
    pool: &str,
) -> Result<bool, HlError> {
    let pools = zfs_manager_for(entry, runner, user)?.list_pools().await?;
    Ok(pools.entries.iter().any(|p| p.name == pool))
}

/// Ask every enabled ZFS node concurrently whether it hosts `pool`: each
/// node's name and its own answer, in inventory order.
async fn ask_zfs_nodes(
    inv: &Inventory,
    runner: &Arc<dyn SshRunner>,
    user: &str,
    pool: &str,
) -> Vec<(String, Result<bool, HlError>)> {
    join_all(zfs_nodes(inv).map(|(name, entry)| async move {
        (
            name.to_string(),
            hosts_pool(entry, runner, user, pool).await,
        )
    }))
    .await
}

/// The one node of `matched`, or the error that says there is not one.
fn unique_node(pool: &str, mut matched: Vec<String>) -> Result<String, HlError> {
    match matched.len() {
        0 => Err(HlError::NotFound {
            message: format!("no ZFS-backed node reports a pool named {pool:?}"),
        }),
        1 => Ok(matched.remove(0)),
        n => Err(HlError::Ambiguous {
            message: format!("pool {pool:?} exists on {n} nodes"),
            candidates: matched
                .into_iter()
                .map(|node| serde_json::json!({ "node": node, "pool": pool }))
                .collect(),
        }),
    }
}

// ---------------------------------------------------------------------------
// resolve_pool_on_node
// ---------------------------------------------------------------------------

/// Resolve the node a ZFS `pool` lives on, for a caller that is going to
/// change something there.
///
/// - **Without `node`**: the pool must be on exactly one enabled ZFS node,
///   *and every enabled ZFS node must have answered*. Unlike
///   [`resolve_node_for_pool`], a node that cannot be asked is not skipped: it
///   might host a pool of that name too, and the node that did answer is not
///   thereby the one the caller meant. The failure is returned, with the
///   reason; naming the node skips the search.
/// - **With `node`**: the node is not trusted on the caller's word. It must
///   be an enabled, ZFS-backed inventory node, and its own `zpool list` must
///   report `pool` among the pools its `fs_rules` let this caller see (a
///   pool the rules hide counts as absent). Any pool the node reports
///   qualifies — a syncoid replica pool on a node whose `docker_root` lives
///   on another pool is found here; `docker_root` is never consulted. A node
///   that cannot be reached is [`HlError::Unreachable`]: the caller asked
///   about that node specifically, and "not found" would be the wrong answer.
///
/// # Errors
/// - [`HlError::InvalidInput`] for an empty or wildcard `pool`/`node`, a
///   disabled node, or a node that is not ZFS-backed.
/// - [`HlError::UnknownNode`] for a node not in the inventory.
/// - [`HlError::NotFound`] when no (named) node has a visible pool of that
///   name.
/// - [`HlError::Ambiguous`] when two or more nodes do.
/// - [`HlError::Unreachable`] (or the other class of the failure) when a node
///   that had to be asked could not be, naming the node.
/// - [`HlError::Config`] when a node's `fs_rules` are malformed.
pub async fn resolve_pool_on_node(
    inv: &Inventory,
    runner: &Arc<dyn SshRunner>,
    user: &str,
    node: Option<&str>,
    pool: &str,
) -> Result<String, HlError> {
    reject_wildcard("pool", pool)?;
    let Some(node) = node else {
        let mut matched = Vec::new();
        for (name, hosted) in ask_zfs_nodes(inv, runner, user, pool).await {
            if hosted.map_err(|e| unaskable(&name, pool, e))? {
                matched.push(name);
            }
        }
        return unique_node(pool, matched);
    };
    reject_wildcard("node", node)?;
    let entry = inv.get(node).ok_or_else(|| HlError::UnknownNode {
        node: node.to_string(),
    })?;
    if !entry.enabled {
        return Err(HlError::InvalidInput {
            message: format!("node {node:?} is disabled in the inventory"),
        });
    }
    if backend_for_node(entry) != Some(Backend::Zfs) {
        return Err(HlError::InvalidInput {
            message: format!("node {node:?} is not a ZFS node"),
        });
    }
    if hosts_pool(entry, runner, user, pool).await? {
        Ok(node.to_string())
    } else {
        Err(HlError::NotFound {
            message: format!("node {node:?} has no pool named {pool:?}"),
        })
    }
}

/// Why a node that had to be asked about `pool` could not settle the search.
///
/// The failure keeps its variant — the class a caller branches on — and gains
/// the inventory name of the node it came from:
///
/// - an unreachable node also says what the search could not rule out;
/// - a variant that carries a message has the node prepended to it;
/// - an I/O error is kept whole as the `source` of a [`OnNode`];
/// - a variant whose own fields already name the node it ran on (`Ssh`,
///   `Unreadable`, `UnknownNode`), and `ReasonRequired`, are returned as they
///   are.
fn unaskable(node: &str, pool: &str, e: HlError) -> HlError {
    let at = |message: String| format!("node {node:?}: {message}");
    match e {
        HlError::Unreachable {
            node: down,
            message,
        } => HlError::Unreachable {
            node: down,
            message: format!(
                "{message} (cannot rule out that pool {pool:?} is also on node {node:?}; name \
                 the node to skip the search)"
            ),
        },
        HlError::NotFound { message } => HlError::NotFound {
            message: at(message),
        },
        HlError::Ambiguous {
            message,
            candidates,
        } => HlError::Ambiguous {
            message: at(message),
            candidates,
        },
        HlError::Locked { message } => HlError::Locked {
            message: at(message),
        },
        HlError::Schema { field, message } => HlError::Schema {
            field,
            message: at(message),
        },
        HlError::InvalidInput { message } => HlError::InvalidInput {
            message: at(message),
        },
        HlError::Denied { message } => HlError::Denied {
            message: at(message),
        },
        HlError::SelfTarget { message } => HlError::SelfTarget {
            message: at(message),
        },
        HlError::StaleRead {
            message,
            expected,
            actual,
        } => HlError::StaleRead {
            message: at(message),
            expected,
            actual,
        },
        HlError::ValidationFailed { message } => HlError::ValidationFailed {
            message: at(message),
        },
        HlError::SecretBackendUnavailable { message } => HlError::SecretBackendUnavailable {
            message: at(message),
        },
        HlError::SecretBackendTimeout { message } => HlError::SecretBackendTimeout {
            message: at(message),
        },
        HlError::SecretBackendFailed { message } => HlError::SecretBackendFailed {
            message: at(message),
        },
        HlError::Gitea(message) => HlError::Gitea(at(message)),
        HlError::Git(message) => HlError::Git(at(message)),
        HlError::Config(message) => HlError::Config(at(message)),
        HlError::Compose(message) => HlError::Compose(at(message)),
        HlError::Fs(message) => HlError::Fs(at(message)),
        HlError::Io(source) => HlError::Io(std::io::Error::new(
            source.kind(),
            OnNode {
                node: node.to_string(),
                source,
            },
        )),
        other @ (HlError::ReasonRequired
        | HlError::UnknownNode { .. }
        | HlError::Ssh(_)
        | HlError::Unreadable { .. }) => other,
    }
}

/// An I/O failure met while asking `node`, kept whole as the source.
#[derive(Debug, thiserror::Error)]
#[error("node {node:?}: {source}")]
struct OnNode {
    node: String,
    #[source]
    source: std::io::Error,
}

// ---------------------------------------------------------------------------
// resolve_destroy_target
// ---------------------------------------------------------------------------

/// Validate a dataset-destroy target and build the manager that will act on
/// it: the one place the CLI and the MCP server share, so the two cannot
/// differ in what they accept or in which guard they apply.
///
/// - `dataset` and `node` are rejected for wildcards, and `dataset` is parsed
///   into a [`DatasetName`], before anything is sent.
/// - The node is found by [`resolve_pool_on_node`] on the dataset's pool.
/// - The manager carries that node's `fs_rules` as its path guard
///   ([`zfs_manager_for`]).
///
/// Returns the parsed name, the manager and the node's inventory name.
///
/// # Errors
/// As [`resolve_pool_on_node`], plus [`HlError::InvalidInput`] for a `dataset`
/// that is empty, holds a wildcard, or is not a dataset name.
pub async fn resolve_destroy_target(
    inv: &Inventory,
    runner: &Arc<dyn SshRunner>,
    user: &str,
    dataset: &str,
    node: Option<&str>,
) -> Result<(DatasetName, ZfsManager, String), HlError> {
    reject_wildcard("dataset", dataset)?;
    let name = DatasetName::parse(dataset).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let node = resolve_pool_on_node(inv, runner, user, node, name.pool()).await?;
    let entry = inv
        .get(&node)
        .ok_or_else(|| HlError::UnknownNode { node: node.clone() })?;
    let mgr = zfs_manager_for(entry, runner, user)?;
    Ok((name, mgr, node))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SshError;
    use crate::fs::error::FsError;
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

    // ---- resolve_pool_on_node ----

    #[tokio::test]
    async fn named_node_accepts_a_replica_pool_that_is_not_its_docker_root() {
        let mut entry = zfs_node("charlie-host");
        entry.docker_root = Some("/fast/docker".into());
        let inv = inv_with(vec![("charlie", entry)]);
        let mock = Arc::new(MockSshRunner::new(vec![ok(
            "fast\t100\t50\t50\t50\tONLINE\t3\nzpool\t100\t50\t50\t50\tONLINE\t3\n",
        )]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        let node = resolve_pool_on_node(&inv, &runner, "deployer", Some("charlie"), "zpool")
            .await
            .expect("zpool is on charlie");
        assert_eq!(node, "charlie");
        assert_eq!(
            mock.recorded_calls().len(),
            1,
            "only the named node is asked"
        );
    }

    #[tokio::test]
    async fn named_node_without_the_pool_is_not_found() {
        let inv = inv_with(vec![("charlie", zfs_node("charlie-host"))]);
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![ok(
            "fast\t100\t50\t50\t50\tONLINE\t3\n",
        )]));
        let err = resolve_pool_on_node(&inv, &runner, "deployer", Some("charlie"), "zpool")
            .await
            .expect_err("no zpool on charlie");
        match err {
            HlError::NotFound { message } => {
                assert!(
                    message.contains("charlie") && message.contains("zpool"),
                    "{message}"
                )
            }
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn named_node_that_is_down_is_unreachable_not_not_found() {
        let inv = inv_with(vec![("charlie", zfs_node("charlie-host"))]);
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![Err(
            SshError::connection("charlie-host", "refused"),
        )]));
        let err = resolve_pool_on_node(&inv, &runner, "deployer", Some("charlie"), "zpool")
            .await
            .expect_err("down");
        assert!(matches!(err, HlError::Unreachable { .. }), "got: {err:?}");
    }

    #[tokio::test]
    async fn named_node_is_checked_before_any_ssh_call() {
        let inv = inv_with(vec![
            ("charlie", zfs_node("charlie-host")),
            ("desk", btrfs_node("desk-host")),
        ]);
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        for (node, pool) in [
            ("nope", "zpool"),
            ("desk", "zpool"),
            ("at*", "zpool"),
            ("charlie", "z?"),
        ] {
            let err = resolve_pool_on_node(&inv, &runner, "deployer", Some(node), pool)
                .await
                .expect_err("must be refused");
            assert!(
                matches!(
                    err,
                    HlError::UnknownNode { .. } | HlError::InvalidInput { .. }
                ),
                "{node}/{pool}: {err:?}"
            );
        }
        assert!(mock.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn without_a_node_it_resolves_by_pool() {
        let inv = inv_with(vec![("charlie", zfs_node("charlie-host"))]);
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![ok(
            "zpool\t100\t50\t50\t50\tONLINE\t3\n",
        )]));
        let node = resolve_pool_on_node(&inv, &runner, "deployer", None, "zpool")
            .await
            .unwrap();
        assert_eq!(node, "charlie");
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
            Err(SshError::connection("bad-host", "refused")),
            ok(tank_line),
        ]));

        let node = resolve_node_for_pool(&inv, &runner, "deployer", "tank")
            .await
            .expect("the healthy node must still resolve");
        assert_eq!(node, "good");
    }

    // ---- resolve_pool_on_node without a node: every candidate must answer ----

    const TANK: &str = "tank\t100\t50\t50\t50\tONLINE\t3\n";
    const OTHER: &str = "other\t100\t50\t50\t50\tONLINE\t3\n";

    fn two_nodes() -> Inventory {
        inv_with(vec![
            ("bad", zfs_node("bad-host")),
            ("good", zfs_node("good-host")),
        ])
    }

    #[tokio::test]
    async fn without_a_node_a_candidate_that_cannot_answer_is_not_skipped() {
        // `bad` might host `tank` too. Resolving to `good` on the strength of
        // the node that happened to answer would send a destroy to a node the
        // caller may not have meant.
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![
            Err(SshError::connection("bad-host", "refused")),
            ok(TANK),
        ]));
        let err = resolve_pool_on_node(&two_nodes(), &runner, "deployer", None, "tank")
            .await
            .expect_err("the search has no unique answer");
        let HlError::Unreachable { message, .. } = &err else {
            panic!("a down node stays classifiable as unreachable, got: {err:?}");
        };
        assert!(
            message.contains("\"bad\"") && message.contains("\"tank\""),
            "the message names what could not be ruled out: {message}"
        );
    }

    #[tokio::test]
    async fn without_a_node_a_candidate_that_fails_otherwise_keeps_its_class_and_is_named() {
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![
            Err(SshError::RemoteExit {
                node: "bad-host".into(),
                code: 1,
                stderr: "internal error: failed to initialize ZFS library".into(),
            }),
            ok(TANK),
        ]));
        let err = resolve_pool_on_node(&two_nodes(), &runner, "deployer", None, "tank")
            .await
            .expect_err("the search has no unique answer");
        assert!(
            !matches!(err, HlError::Unreachable { .. }),
            "the command ran; the node is not unreachable: {err:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains("node \"bad\"") && text.contains("failed to initialize"),
            "the error names the node and keeps the cause: {text}"
        );
    }

    #[test]
    fn an_unaskable_io_error_keeps_its_kind_and_its_cause() {
        let e = unaskable(
            "bad",
            "tank",
            HlError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied",
            )),
        );
        let HlError::Io(io) = &e else {
            panic!("expected Io, got: {e:?}");
        };
        assert_eq!(io.kind(), std::io::ErrorKind::PermissionDenied);
        let on = io
            .get_ref()
            .and_then(|i| i.downcast_ref::<OnNode>())
            .expect("the node context wraps the cause");
        assert_eq!(on.node, "bad");
        assert_eq!(on.source.to_string(), "denied");
    }

    #[tokio::test]
    async fn the_lenient_resolution_still_skips_that_candidate() {
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![
            Err(SshError::connection("bad-host", "refused")),
            ok(TANK),
        ]));
        let node = resolve_node_for_pool(&two_nodes(), &runner, "deployer", "tank")
            .await
            .expect("a read may skip a node it cannot ask");
        assert_eq!(node, "good");
    }

    #[tokio::test]
    async fn without_a_node_every_node_answering_resolves_the_unique_match() {
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![ok(OTHER), ok(TANK)]));
        let node = resolve_pool_on_node(&two_nodes(), &runner, "deployer", None, "tank")
            .await
            .unwrap();
        assert_eq!(node, "good");
    }

    #[tokio::test]
    async fn without_a_node_two_matches_are_ambiguous_and_no_match_is_not_found() {
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![ok(TANK), ok(TANK)]));
        let err = resolve_pool_on_node(&two_nodes(), &runner, "deployer", None, "tank")
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::Ambiguous { .. }), "got: {err:?}");

        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![ok(OTHER), ok(OTHER)]));
        let err = resolve_pool_on_node(&two_nodes(), &runner, "deployer", None, "tank")
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "got: {err:?}");
    }

    // ---- fs_rules ----

    /// A one-node inventory whose node carries the given `allow_datasets`.
    fn inv_allowing(allow: &str) -> Inventory {
        let yaml = format!(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    zfs: true\n    \
             filesystem: zfs\n    enabled: true\n    fs_rules:\n      allow_datasets: [\"{allow}\"]\n"
        );
        Inventory::from_str(&yaml).expect("test inventory must parse")
    }

    #[tokio::test]
    async fn a_malformed_fs_rules_entry_is_a_config_error_and_nothing_is_sent() {
        let inv = inv_allowing("tank/a*b");
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        for node in [Some("charlie"), None] {
            let err = resolve_pool_on_node(&inv, &runner, "deployer", node, "tank")
                .await
                .expect_err("the node's rules do not compile");
            let HlError::Config(message) = &err else {
                panic!("expected Config, got: {err:?}");
            };
            // `path_guard`'s own message, not re-wrapped ("config: config: .."),
            // naming the node when a search met it.
            let expected = match node {
                Some(_) => "fs_rules:",
                None => "node \"charlie\": fs_rules:",
            };
            assert!(message.starts_with(expected), "{message}");
        }
        assert!(mock.recorded_calls().is_empty());
    }

    // ---- resolve_destroy_target ----

    #[tokio::test]
    async fn a_destroy_target_is_validated_before_any_ssh_call() {
        let inv = inv_allowing("tank");
        let mock = Arc::new(MockSshRunner::new(vec![]));
        let runner: Arc<dyn SshRunner> = mock.clone();
        for (dataset, node) in [
            ("tank/*", None),
            ("tank/a", Some("at*")),
            ("", None),
            ("/tank/a", None),
            ("tank/../x", None),
            ("tank/a@snap", None),
            ("-r", None),
        ] {
            // (`ZfsManager` is not `Debug`, so `expect_err` is not available.)
            let err = resolve_destroy_target(&inv, &runner, "deployer", dataset, node)
                .await
                .err()
                .expect("must be refused");
            // A bad parameter is `invalid_input`, however it is bad.
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{dataset:?} on {node:?}: {err:?}"
            );
        }
        let err = resolve_destroy_target(&inv, &runner, "deployer", "tank/a", Some("nope"))
            .await
            .err()
            .expect("no such node");
        assert!(matches!(err, HlError::UnknownNode { .. }), "{err:?}");
        assert!(mock.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn a_destroy_target_carries_the_resolved_nodes_guard() {
        use crate::fs::guard::Operation;

        let inv = inv_allowing("tank/app");
        let runner: Arc<dyn SshRunner> = Arc::new(MockSshRunner::new(vec![ok(TANK)]));
        let (name, mgr, node) =
            resolve_destroy_target(&inv, &runner, "deployer", "tank/app/db", None)
                .await
                .unwrap();
        assert_eq!(
            (name.to_string(), node.as_str()),
            ("tank/app/db".into(), "charlie")
        );
        let may = |dataset: &str| {
            mgr.guard()
                .permits_dataset(&DatasetName::parse(dataset).unwrap(), Operation::Destroy)
        };
        assert!(may("tank/app/db").unwrap());
        assert!(
            matches!(may("tank/other"), Err(FsError::Denied(_))),
            "the manager is guarded by the node's rules, not left open"
        );
    }
}
