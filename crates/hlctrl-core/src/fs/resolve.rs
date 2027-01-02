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
//! against pool names the call itself discovers via the helper's `zfs.pools`
//! on the candidate nodes, and the node returned is the one whose
//! *discovered* pool name matched — the caller's string never reaches a node
//! directly (the eventual `zfs.list` a caller makes with the resolved node
//! still parses its root as a canonical dataset name and goes through the
//! path guard, same as any other root). A wildcard (`*`, `?`, `[`) is
//! rejected outright, before any call, never expanded — see
//! [`reject_wildcard`].
//!
//! ## No cross-call caching
//!
//! The pool→node index is built fresh inside every resolution and discarded
//! when it returns. Caching it across calls would let a later caller be served
//! topology that was true when the cache was built but may no longer be true
//! — a pool can move (export/import), a node can be added or removed from the
//! inventory, and this resolver's whole job is to answer from current
//! reality.

use crate::caller::CallerRole;
use std::sync::Arc;

use futures::future::join_all;

use crate::error::HlError;
use crate::fs::capability::{Capability, Filesystem};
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

/// The copy-on-write backend of a node's declared filesystem:
/// [`NodeEntry::filesystem`]'s [`Filesystem::backend`], `None` for a
/// `directory` node. The one resolver: the storage report and the pre-write
/// snapshot both ask it.
pub fn backend_for_node(entry: &NodeEntry) -> Option<Backend> {
    entry.filesystem.backend()
}

/// `entry` (inventory name `node`) can serve `capability`, or the
/// [`HlError::Unsupported`] naming both.
///
/// # Errors
/// [`HlError::Unsupported`] when the node's filesystem does not support it.
pub fn require_capability(
    node: &str,
    entry: &NodeEntry,
    capability: Capability,
) -> Result<(), HlError> {
    if entry.filesystem.supports(capability) {
        Ok(())
    } else {
        Err(HlError::unsupported(node, entry.filesystem, capability))
    }
}

/// Some enabled node of `inv` can serve `capability`, or the
/// [`HlError::Unsupported`] that says none can.
///
/// # Errors
/// [`HlError::Unsupported`] (no node) when none can.
pub fn require_fleet_capability(inv: &Inventory, capability: Capability) -> Result<(), HlError> {
    if inv
        .enabled_nodes()
        .any(|(_, e)| e.filesystem.supports(capability))
    {
        Ok(())
    } else {
        Err(HlError::unsupported_anywhere(capability))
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
        .filter(|(_, entry)| entry.filesystem == Filesystem::Zfs)
}

/// A [`ZfsManager`] for `entry`'s node, carrying the node policy's path guard
/// — so what this manager lists, and what it may change, is what the policy
/// lets the caller see and touch.
///
/// # Errors
/// [`HlError::Config`], from the node policy's validation, unchanged when the
/// policy is malformed: a node whose policy cannot be compiled gets
/// no manager rather than an unguarded one.
pub async fn zfs_manager_for(
    entry: &NodeEntry,
    runner: &Arc<dyn SshRunner>,
    user: &str,
    caller: CallerRole,
) -> Result<ZfsManager, HlError> {
    Ok(ZfsManager::new(
        Arc::clone(runner),
        entry.ssh_host.clone(),
        user.to_string(),
        caller,
    )
    .with_guard(
        runner
            .priv_client(&entry.ssh_host, user)
            .policy()
            .await?
            .guard()
            .clone(),
    ))
}

/// Does `entry`'s node report a pool named `pool` among those its node
/// policy lets the caller see?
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
    let client = runner.priv_client(&entry.ssh_host, user);
    let guard = client.policy().await?.guard().clone();
    let pools = crate::fs::zfs_extras::list_pools_with(&client, &guard).await?;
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
            data: Default::default(),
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
///   report `pool` among the pools its node policy lets this caller see (a
///   pool the policy hides counts as absent). Any pool the node reports
///   qualifies — a syncoid replica pool on a node whose `docker_root` lives
///   on another pool is found here; `docker_root` is never consulted. A node
///   that cannot be reached is [`HlError::Unreachable`]: the caller asked
///   about that node specifically, and "not found" would be the wrong answer.
///
/// `need` is the capability the caller's operation requires. It is checked
/// before any node is asked: a named node whose filesystem lacks it, or an
/// inventory where no enabled node has it, is [`HlError::Unsupported`].
///
/// # Errors
/// - [`HlError::InvalidInput`] for an empty or wildcard `pool`/`node`, or a
///   disabled node.
/// - [`HlError::Unsupported`] for a named node that is not ZFS or lacks
///   `need`, or (no node named) when no enabled node has `need`.
/// - [`HlError::UnknownNode`] for a node not in the inventory.
/// - [`HlError::NotFound`] when no (named) node has a visible pool of that
///   name.
/// - [`HlError::Ambiguous`] when two or more nodes do.
/// - [`HlError::Unreachable`] (or the other class of the failure) when a node
///   that had to be asked could not be, naming the node.
/// - [`HlError::Config`] when the node policy is malformed.
pub async fn resolve_pool_on_node(
    inv: &Inventory,
    runner: &Arc<dyn SshRunner>,
    user: &str,
    node: Option<&str>,
    pool: &str,
    need: Capability,
) -> Result<String, HlError> {
    reject_wildcard("pool", pool)?;
    let Some(node) = node else {
        require_fleet_capability(inv, need)?;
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
    require_capability(node, entry, need)?;
    // Pools are ZFS's: a btrfs node serves `need` on subvolumes named by
    // their absolute path (`fs::btrfs_target`), never through a pool.
    if entry.filesystem != Filesystem::Zfs {
        return Err(HlError::InvalidInput {
            message: format!(
                "node {node:?} is declared `filesystem: {}`: it has no ZFS pools; name a \
                 subvolume by its absolute path on the node",
                entry.filesystem
            ),
        });
    }
    if hosts_pool(entry, runner, user, pool).await? {
        Ok(node.to_string())
    } else {
        Err(HlError::NotFound {
            data: Default::default(),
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
///   `Unreadable`, `UnknownNode`, `ForbiddenByGrant`), and `ReasonRequired`,
///   are returned as they are.
fn unaskable(node: &str, pool: &str, e: HlError) -> HlError {
    let at = |message: String| format!("node {node:?}: {message}");
    match e {
        HlError::Unreachable {
            node: down,
            message,
            outcome_unknown,
        } => HlError::Unreachable {
            outcome_unknown,
            node: down,
            message: format!(
                "{message} (cannot rule out that pool {pool:?} is also on node {node:?}; name \
                 the node to skip the search)"
            ),
        },
        HlError::NotFound { message, data } => HlError::NotFound {
            data,
            message: at(message),
        },
        HlError::Ambiguous {
            message,
            candidates,
        } => HlError::Ambiguous {
            message: at(message),
            candidates,
        },
        HlError::Locked {
            message,
            holders,
            data,
        } => HlError::Locked {
            holders,
            data,
            message: at(message),
        },
        HlError::Schema { field, message } => HlError::Schema {
            field,
            message: at(message),
        },
        HlError::InvalidInput { message } => HlError::InvalidInput {
            message: at(message),
        },
        HlError::Denied { message, data } => HlError::Denied {
            data,
            message: at(message),
        },
        HlError::SelfTarget { message } => HlError::SelfTarget {
            message: at(message),
        },
        HlError::SelfNetwork { message, data } => HlError::SelfNetwork {
            data,
            message: at(message),
        },
        HlError::VerifyFailed { message, data } => HlError::VerifyFailed {
            data,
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
        | HlError::ForbiddenByGrant { .. }
        | HlError::UnknownNode { .. }
        | HlError::Ssh(_)
        | HlError::Unreadable { .. }
        | HlError::UnsupportedOperation { .. }
        | HlError::Unsupported { .. }
        | HlError::HelperSchemaMismatch { .. }
        | HlError::Helper { .. }
        | HlError::Busy { .. }
        | HlError::NodePolicy { .. }
        | HlError::InputStream { .. }
        | HlError::Destroy(_)
        | HlError::Lifecycle(_)
        | HlError::WriteRefused(_)
        | HlError::Loki { .. }
        | HlError::LokiUnavailable { .. }
        | HlError::Wiki { .. }
        | HlError::ApprovalRequired { .. }
        | HlError::ApprovalDeclined { .. }
        | HlError::ApprovalExpired { .. }
        | HlError::ApprovalStale { .. }
        | HlError::ApprovalMismatch { .. }
        | HlError::ApprovalUnavailable { .. }
        | HlError::ProposeOnly { .. }
        | HlError::ProposalCaptured
        | HlError::NoMatchingContainers { .. }) => other,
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
/// - The manager carries that node's node policy's path guard
///   ([`zfs_manager_for`]).
///
/// Returns the parsed name, the manager and the node's inventory name.
/// `need` is the capability of the operation about to run on it (the CLI's
/// dataset, snapshot and sanoid commands all resolve through here).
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
    need: Capability,
    caller: CallerRole,
) -> Result<(DatasetName, ZfsManager, String), HlError> {
    if crate::fs::btrfs_target::is_btrfs_name(dataset) {
        // A btrfs path reaching a ZFS-named operation: the operations btrfs
        // serves dispatch before this, so this one is not served there.
        return Err(crate::fs::btrfs_target::refuse_btrfs_name(inv, node, need));
    }
    reject_wildcard("dataset", dataset)?;
    let name = DatasetName::parse(dataset).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let node = resolve_pool_on_node(inv, runner, user, node, name.pool(), need).await?;
    let entry = inv
        .get(&node)
        .ok_or_else(|| HlError::UnknownNode { node: node.clone() })?;
    let mgr = zfs_manager_for(entry, runner, user, caller).await?;
    Ok((name, mgr, node))
}

// ---------------------------------------------------------------------------
// lookup_dataset
// ---------------------------------------------------------------------------

/// Resolve `name` against the datasets `mgr`'s node lists: the node's helper
/// is asked for `name` itself (`zfs.list`, depth 0), and only a row whose name
/// is exactly `name` (in its normalised, canonical spelling) resolves it. A
/// caller then authorizes and acts on a name the node listed, never on a
/// string it was only handed.
///
/// A dataset the node policy hides from listings is not found, like one that
/// does not exist; a volume is not a dataset here.
///
/// # Errors
/// - [`HlError::NotFound`] when the node lists no such dataset; the message
///   names `node`.
/// - The listing's own failure, classified as every [`crate::fs::error::FsError`]
///   is (an unreachable node stays [`HlError::Unreachable`]).
pub async fn lookup_dataset(
    mgr: &ZfsManager,
    node: &str,
    name: &DatasetName,
) -> Result<DatasetName, HlError> {
    let wanted = name.to_string();
    let listed = mgr.list_datasets(&wanted, 0).await?;
    if listed.entries.iter().any(|d| d.name == wanted) {
        // The listed row is byte for byte the canonical spelling of `name`,
        // which `list_datasets` has already parsed.
        Ok(name.clone())
    } else {
        Err(HlError::not_found(format!(
            "dataset {wanted:?} not found on node {node}"
        )))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::zfs_ops::{Pool, PoolsResult, ZfsPools};
    use hlctrl_priv::proto::{ErrorKind, HelperError};

    use super::*;
    use crate::fs::error::FsError;
    use crate::fs::testing::Hosts;
    use crate::priv_client::testing::{FakeHelper, policy};

    fn zfs_node(host: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: None,
            filesystem: Filesystem::Zfs,
            roles: vec![],
            enabled: true,
            helper: true,
            lan_ip: None,
            kubernetes: false,
        }
    }

    fn btrfs_node(host: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: None,
            filesystem: Filesystem::Btrfs,
            roles: vec![],
            enabled: true,
            helper: true,
            lan_ip: None,
            kubernetes: false,
        }
    }

    fn unsupported_node(host: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: None,
            filesystem: Filesystem::Directory,
            roles: vec![],
            enabled: true,
            helper: true,
            lan_ip: None,
            kubernetes: false,
        }
    }

    fn inv_with(nodes: Vec<(&str, NodeEntry)>) -> Inventory {
        let mut yaml = String::from("nodes:\n");
        for (name, entry) in &nodes {
            yaml.push_str(&format!("  {name}:\n"));
            yaml.push_str(&format!("    ssh_host: {}\n", entry.ssh_host));
            yaml.push_str(&format!("    ssh_user: {}\n", entry.ssh_user));
            yaml.push_str(&format!("    filesystem: {}\n", entry.filesystem));
            yaml.push_str(&format!("    enabled: {}\n", entry.enabled));
        }
        Inventory::from_str(&yaml).expect("test inventory must parse")
    }

    /// A node's helper: its policy allows `allow` datasets, and `zfs.pools`
    /// answers `pools`.
    fn node_with(allow: &[&str], pools: &[&str]) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[],
            FsSection {
                allow_datasets: allow.iter().map(ToString::to_string).collect(),
                ..Default::default()
            },
        ));
        let pools: Vec<Pool> = pools
            .iter()
            .map(|name| Pool {
                name: name.to_string(),
                size: 100,
                alloc: 50,
                free: 50,
                capacity: 50,
                health: "ONLINE".into(),
                fragmentation: Some(3),
            })
            .collect();
        h.on::<ZfsPools, _>(move |_| {
            Ok(PoolsResult {
                pools: pools.clone(),
                hidden: 0,
            })
        });
        h
    }

    fn node(pools: &[&str]) -> FakeHelper {
        node_with(&[], pools)
    }

    /// One helper per host, none down.
    fn hosts(helpers: &[(&str, &FakeHelper)]) -> Arc<dyn SshRunner> {
        Hosts::per_host(&FakeHelper::new(), helpers, &[])
    }

    /// No call at all reached any of `helpers`.
    fn untouched(helpers: &[&FakeHelper]) -> bool {
        helpers.iter().all(|h| h.logged().is_empty())
    }

    // ---- backend_for_node ----

    #[test]
    fn backend_for_node_follows_the_declared_filesystem() {
        assert_eq!(backend_for_node(&zfs_node("a")), Some(Backend::Zfs));
        assert_eq!(backend_for_node(&btrfs_node("b")), Some(Backend::Btrfs));
        assert_eq!(backend_for_node(&unsupported_node("a")), None);
    }

    // ---- capability checks ----

    #[test]
    fn require_capability_names_the_node_filesystem_and_capability() {
        assert!(require_capability("a", &zfs_node("a"), Capability::Datasets).is_ok());
        let err = require_capability("host-a", &unsupported_node("a"), Capability::Snapshots)
            .unwrap_err();
        assert!(
            matches!(
                &err,
                HlError::Unsupported {
                    node: Some(n),
                    filesystem: Some(Filesystem::Directory),
                    capability: Capability::Snapshots,
                } if n == "host-a"
            ),
            "{err:?}"
        );
        // btrfs has snapshot tools, but no rollback.
        assert!(require_capability("b", &btrfs_node("b"), Capability::Snapshots).is_ok());
        assert!(require_capability("b", &btrfs_node("b"), Capability::Rollback).is_err());
    }

    /// A pool named on a btrfs node is `invalid_input` that says how btrfs
    /// targets are named; a btrfs path given to a ZFS-only resolution is
    /// `unsupported` on the btrfs node, before any call.
    #[tokio::test]
    async fn a_btrfs_node_has_no_pools_and_a_btrfs_path_is_not_a_dataset() {
        let inv = inv_with(vec![("b", btrfs_node("hostb")), ("z", zfs_node("hostz"))]);
        let (b, z) = (node(&[]), node(&["tank"]));
        let runner = hosts(&[("hostb", &b), ("hostz", &z)]);
        let err = resolve_pool_on_node(
            &inv,
            &runner,
            "deployer",
            Some("b"),
            "tank",
            Capability::Datasets,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, HlError::InvalidInput { message } if message.contains("absolute path")),
            "{err:?}"
        );
        let err = resolve_destroy_target(
            &inv,
            &runner,
            "deployer",
            "/srv/data/web",
            None,
            Capability::Rollback,
            crate::caller::CallerRole::Admin,
        )
        .await
        .err()
        .unwrap();
        assert!(
            matches!(
                &err,
                HlError::Unsupported {
                    node: Some(n),
                    filesystem: Some(Filesystem::Btrfs),
                    capability: Capability::Rollback,
                } if n == "b"
            ),
            "{err:?}"
        );
        assert!(b.methods().is_empty() && z.methods().is_empty());
    }

    #[test]
    fn require_fleet_capability_asks_the_enabled_nodes_only() {
        let mut off = zfs_node("hostz");
        off.enabled = false;
        let inv = inv_with(vec![("dir", unsupported_node("hostd")), ("off", off)]);
        let err = require_fleet_capability(&inv, Capability::Datasets).unwrap_err();
        assert!(
            matches!(err, HlError::Unsupported { node: None, .. }),
            "{err:?}"
        );
        let inv = inv_with(vec![
            ("dir", unsupported_node("hostd")),
            ("zfs", zfs_node("hostz")),
        ]);
        assert!(require_fleet_capability(&inv, Capability::Datasets).is_ok());
    }

    /// A directory node named in a mixed fleet is `unsupported` before any
    /// call; an all-directory fleet is `unsupported` with no node named.
    #[tokio::test]
    async fn a_directory_node_is_unsupported_without_a_call() {
        let inv = inv_with(vec![
            ("dir", unsupported_node("hostd")),
            ("zfs", zfs_node("hostz")),
        ]);
        let (d, z) = (node(&["tank"]), node(&["tank"]));
        let runner = hosts(&[("hostd", &d), ("hostz", &z)]);
        let err = resolve_pool_on_node(
            &inv,
            &runner,
            "deployer",
            Some("dir"),
            "tank",
            Capability::Rollback,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                &err,
                HlError::Unsupported {
                    node: Some(n),
                    filesystem: Some(Filesystem::Directory),
                    capability: Capability::Rollback,
                } if n == "dir"
            ),
            "{err:?}"
        );
        assert!(untouched(&[&d, &z]));

        let only_dir = inv_with(vec![("dir", unsupported_node("hostd"))]);
        let err = resolve_pool_on_node(
            &only_dir,
            &runner,
            "deployer",
            None,
            "tank",
            Capability::Datasets,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, HlError::Unsupported { node: None, .. }),
            "{err:?}"
        );
        assert!(untouched(&[&d, &z]));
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

    // ---- resolve_node_for_pool ----

    #[tokio::test]
    async fn wildcard_pool_is_rejected_without_any_call() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let a = node(&["tank"]);
        let err = resolve_node_for_pool(&inv, &hosts(&[("hosta", &a)]), "deployer", "tan*")
            .await
            .expect_err("wildcard pool must be rejected");
        assert!(matches!(err, HlError::InvalidInput { .. }), "got: {err:?}");
        assert!(untouched(&[&a]), "a wildcard must never reach a node");
    }

    #[tokio::test]
    async fn no_matching_pool_is_not_found() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let a = node(&["tank"]);
        let err = resolve_node_for_pool(&inv, &hosts(&[("hosta", &a)]), "deployer", "missing")
            .await
            .expect_err("no node reports this pool");
        assert!(matches!(err, HlError::NotFound { .. }), "got: {err:?}");
    }

    #[tokio::test]
    async fn single_match_resolves_to_that_node() {
        let inv = inv_with(vec![
            ("nodeA", zfs_node("hosta")),
            ("nodeB", zfs_node("hostb")),
        ]);
        let (a, b) = (node(&["tank"]), node(&["other"]));
        let runner = hosts(&[("hosta", &a), ("hostb", &b)]);
        let node = resolve_node_for_pool(&inv, &runner, "deployer", "tank")
            .await
            .expect("exactly one node reports tank");
        assert_eq!(node, "nodeA");
        assert_eq!(a.methods(), vec![Method::ZfsPools]);
    }

    #[tokio::test]
    async fn two_nodes_sharing_a_pool_name_is_ambiguous_naming_both() {
        let inv = inv_with(vec![
            ("nodeA", zfs_node("hosta")),
            ("nodeB", zfs_node("hostb")),
        ]);
        let (a, b) = (node(&["tank"]), node(&["tank"]));
        let err = resolve_node_for_pool(
            &inv,
            &hosts(&[("hosta", &a), ("hostb", &b)]),
            "deployer",
            "tank",
        )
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

    #[tokio::test]
    async fn btrfs_node_is_never_a_candidate_even_with_a_matching_name() {
        // Only a btrfs node and an unsupported node exist; neither is ever
        // asked for its pools because pool resolution is ZFS-only.
        let inv = inv_with(vec![
            ("desk", btrfs_node("desk-host")),
            ("misc", unsupported_node("misc-host")),
        ]);
        let (d, m) = (node(&["tank"]), node(&["tank"]));
        let err = resolve_node_for_pool(
            &inv,
            &hosts(&[("desk-host", &d), ("misc-host", &m)]),
            "deployer",
            "tank",
        )
        .await
        .expect_err("no zfs-backed node exists at all");
        assert!(matches!(err, HlError::NotFound { .. }), "got: {err:?}");
        assert!(untouched(&[&d, &m]));
    }

    #[tokio::test]
    async fn a_failing_node_does_not_prevent_finding_the_pool_elsewhere() {
        let inv = inv_with(vec![
            ("bad", zfs_node("bad-host")),
            ("good", zfs_node("good-host")),
        ]);
        let good = node(&["tank"]);
        let runner = Hosts::per_host(&FakeHelper::new(), &[("good-host", &good)], &["bad-host"]);
        let node = resolve_node_for_pool(&inv, &runner, "deployer", "tank")
            .await
            .expect("the healthy node must still resolve");
        assert_eq!(node, "good");
    }

    // ---- resolve_pool_on_node ----

    #[tokio::test]
    async fn named_node_accepts_a_replica_pool_that_is_not_its_docker_root() {
        let mut entry = zfs_node("box4-host");
        entry.docker_root = Some("/pool1/docker".into());
        let inv = inv_with(vec![("box4", entry)]);
        let box4 = node(&["pool1", "pool4"]);
        let node = resolve_pool_on_node(
            &inv,
            &hosts(&[("box4-host", &box4)]),
            "deployer",
            Some("box4"),
            "pool4",
            Capability::Datasets,
        )
        .await
        .expect("pool4 is on box4");
        assert_eq!(node, "box4");
        assert_eq!(
            box4.methods(),
            vec![Method::ZfsPools],
            "only the named node is asked"
        );
    }

    #[tokio::test]
    async fn named_node_without_the_pool_is_not_found() {
        let inv = inv_with(vec![("box4", zfs_node("box4-host"))]);
        let box4 = node(&["pool1"]);
        let err = resolve_pool_on_node(
            &inv,
            &hosts(&[("box4-host", &box4)]),
            "deployer",
            Some("box4"),
            "pool4",
            Capability::Datasets,
        )
        .await
        .expect_err("no pool4 on box4");
        match err {
            HlError::NotFound { message, .. } => {
                assert!(
                    message.contains("box4") && message.contains("pool4"),
                    "{message}"
                )
            }
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn named_node_that_is_down_is_unreachable_not_not_found() {
        let inv = inv_with(vec![("box4", zfs_node("box4-host"))]);
        let runner = Hosts::with_down(&FakeHelper::new(), &["box4-host"]);
        let err = resolve_pool_on_node(
            &inv,
            &runner,
            "deployer",
            Some("box4"),
            "pool4",
            Capability::Datasets,
        )
        .await
        .expect_err("down");
        assert!(matches!(err, HlError::Unreachable { .. }), "got: {err:?}");
    }

    #[tokio::test]
    async fn named_node_is_checked_before_any_call() {
        let inv = inv_with(vec![
            ("box4", zfs_node("box4-host")),
            ("desk", btrfs_node("desk-host")),
        ]);
        let (box4, desk) = (node(&["pool4"]), node(&["pool4"]));
        let runner = hosts(&[("box4-host", &box4), ("desk-host", &desk)]);
        for (node, pool) in [
            ("nope", "pool4"),
            ("desk", "pool4"),
            ("bo*", "pool4"),
            ("box4", "z?"),
        ] {
            let err = resolve_pool_on_node(
                &inv,
                &runner,
                "deployer",
                Some(node),
                pool,
                Capability::Datasets,
            )
            .await
            .expect_err("must be refused");
            assert!(
                matches!(
                    err,
                    HlError::UnknownNode { .. }
                        | HlError::InvalidInput { .. }
                        | HlError::Unsupported { .. }
                ),
                "{node}/{pool}: {err:?}"
            );
        }
        assert!(untouched(&[&box4, &desk]));
    }

    #[tokio::test]
    async fn without_a_node_it_resolves_by_pool() {
        let inv = inv_with(vec![("box4", zfs_node("box4-host"))]);
        let box4 = node(&["pool4"]);
        let node = resolve_pool_on_node(
            &inv,
            &hosts(&[("box4-host", &box4)]),
            "deployer",
            None,
            "pool4",
            Capability::Datasets,
        )
        .await
        .unwrap();
        assert_eq!(node, "box4");
    }

    // ---- resolve_pool_on_node without a node: every candidate must answer ----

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
        let good = node(&["tank"]);
        let runner = Hosts::per_host(&FakeHelper::new(), &[("good-host", &good)], &["bad-host"]);
        let err = resolve_pool_on_node(
            &two_nodes(),
            &runner,
            "deployer",
            None,
            "tank",
            Capability::Datasets,
        )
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
        let bad = node_with(&[], &[]);
        bad.on::<ZfsPools, _>(|_| {
            Err(HelperError::new(
                ErrorKind::CommandFailed,
                "internal error: failed to initialize ZFS library",
            ))
        });
        let good = node(&["tank"]);
        let runner = hosts(&[("bad-host", &bad), ("good-host", &good)]);
        let err = resolve_pool_on_node(
            &two_nodes(),
            &runner,
            "deployer",
            None,
            "tank",
            Capability::Datasets,
        )
        .await
        .expect_err("the search has no unique answer");
        assert!(
            !matches!(err, HlError::Unreachable { .. }),
            "the command ran; the node is not unreachable: {err:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains("failed to initialize"),
            "the error keeps the cause: {text}"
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
        let good = node(&["tank"]);
        let runner = Hosts::per_host(&FakeHelper::new(), &[("good-host", &good)], &["bad-host"]);
        let node = resolve_node_for_pool(&two_nodes(), &runner, "deployer", "tank")
            .await
            .expect("a read may skip a node it cannot ask");
        assert_eq!(node, "good");
    }

    #[tokio::test]
    async fn without_a_node_every_node_answering_resolves_the_unique_match() {
        let (bad, good) = (node(&["other"]), node(&["tank"]));
        let runner = hosts(&[("bad-host", &bad), ("good-host", &good)]);
        let node = resolve_pool_on_node(
            &two_nodes(),
            &runner,
            "deployer",
            None,
            "tank",
            Capability::Datasets,
        )
        .await
        .unwrap();
        assert_eq!(node, "good");
    }

    #[tokio::test]
    async fn without_a_node_two_matches_are_ambiguous_and_no_match_is_not_found() {
        let (bad, good) = (node(&["tank"]), node(&["tank"]));
        let runner = hosts(&[("bad-host", &bad), ("good-host", &good)]);
        let err = resolve_pool_on_node(
            &two_nodes(),
            &runner,
            "deployer",
            None,
            "tank",
            Capability::Datasets,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::Ambiguous { .. }), "got: {err:?}");

        let (bad, good) = (node(&["other"]), node(&["other"]));
        let runner = hosts(&[("bad-host", &bad), ("good-host", &good)]);
        let err = resolve_pool_on_node(
            &two_nodes(),
            &runner,
            "deployer",
            None,
            "tank",
            Capability::Datasets,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "got: {err:?}");
    }

    // ---- the node policy ----

    /// A one-node inventory, its node at `box4-host`.
    fn box4() -> Inventory {
        inv_with(vec![("box4", zfs_node("box4-host"))])
    }

    #[tokio::test]
    async fn a_pool_the_node_policy_hides_does_not_resolve_to_that_node() {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[],
            FsSection {
                block_datasets: vec!["tank".into()],
                ..Default::default()
            },
        ));
        h.on::<ZfsPools, _>(|_| {
            Ok(PoolsResult {
                pools: vec![Pool {
                    name: "tank".into(),
                    size: 1,
                    alloc: 1,
                    free: 0,
                    capacity: 100,
                    health: "ONLINE".into(),
                    fragmentation: None,
                }],
                hidden: 0,
            })
        });
        let err = resolve_pool_on_node(
            &box4(),
            &hosts(&[("box4-host", &h)]),
            "d",
            None,
            "tank",
            Capability::Datasets,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn a_node_policy_that_does_not_validate_is_its_error_and_no_op_is_sent() {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[],
            FsSection {
                allow_datasets: vec!["tank/a*b".into()],
                ..Default::default()
            },
        ));
        let runner = hosts(&[("box4-host", &h)]);
        for node in [Some("box4"), None] {
            let err = resolve_pool_on_node(
                &box4(),
                &runner,
                "deployer",
                node,
                "tank",
                Capability::Datasets,
            )
            .await
            .expect_err("the node's policy does not validate");
            assert!(
                matches!(err, HlError::NodePolicy { .. } | HlError::Config(_)),
                "{node:?}: {err:?}"
            );
        }
        assert!(h.methods().is_empty(), "only the policy was read");
    }

    // ---- resolve_destroy_target ----

    #[tokio::test]
    async fn a_destroy_target_is_validated_before_any_call() {
        let h = node_with(&["tank"], &["tank"]);
        let runner = hosts(&[("box4-host", &h)]);
        for (dataset, node) in [
            ("tank/*", None),
            ("tank/a", Some("bo*")),
            ("", None),
            ("/tank/a", None),
            ("tank/../x", None),
            ("tank/a@snap", None),
            ("-r", None),
        ] {
            // (`ZfsManager` is not `Debug`, so `expect_err` is not available.)
            let err = resolve_destroy_target(
                &box4(),
                &runner,
                "deployer",
                dataset,
                node,
                Capability::Datasets,
                crate::caller::CallerRole::Admin,
            )
            .await
            .err()
            .expect("must be refused");
            // A bad parameter is `invalid_input`, however it is bad.
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{dataset:?} on {node:?}: {err:?}"
            );
        }
        let err = resolve_destroy_target(
            &box4(),
            &runner,
            "deployer",
            "tank/a",
            Some("nope"),
            Capability::Datasets,
            crate::caller::CallerRole::Admin,
        )
        .await
        .err()
        .expect("no such node");
        assert!(matches!(err, HlError::UnknownNode { .. }), "{err:?}");
        assert!(untouched(&[&h]));
    }

    #[tokio::test]
    async fn a_destroy_target_carries_the_resolved_nodes_guard() {
        use crate::fs::guard::Operation;

        let h = node_with(&["tank/app"], &["tank"]);
        let runner = hosts(&[("box4-host", &h)]);
        let (name, mgr, node) = resolve_destroy_target(
            &box4(),
            &runner,
            "deployer",
            "tank/app/db",
            None,
            Capability::Datasets,
            crate::caller::CallerRole::Admin,
        )
        .await
        .unwrap();
        assert_eq!(
            (name.to_string(), node.as_str()),
            ("tank/app/db".into(), "box4")
        );
        let may = |dataset: &str| {
            mgr.guard()
                .permits_dataset(&DatasetName::parse(dataset).unwrap(), Operation::Destroy)
        };
        assert!(may("tank/app/db").unwrap());
        assert!(
            matches!(may("tank/other"), Err(FsError::Denied(_))),
            "the manager is guarded by the node's policy, not left open"
        );
    }

    // ---- lookup_dataset ----

    /// Only an exact listed name resolves: a sibling sharing a prefix, a
    /// parent's row or a missing dataset is `not_found`.
    #[tokio::test]
    async fn a_dataset_resolves_only_to_a_row_listed_under_its_exact_name() {
        use hlctrl_priv::proto::zfs_ops::{DatasetRow, DatasetType, ZfsList, ZfsListResult};

        let h = node(&["tank"]);
        let listed = ["tank", "tank/app", "tank/app2", "tank/app/db"];
        h.on::<ZfsList, _>(move |p| {
            let root = p.root.to_string();
            let rows: Vec<DatasetRow> = listed
                .iter()
                .filter(|n| **n == root || n.starts_with(&format!("{root}/")))
                .map(|n| DatasetRow {
                    name: n.to_string(),
                    kind: Some(DatasetType::Filesystem),
                    used: Some(1),
                    refer: Some(1),
                    ..DatasetRow::default()
                })
                .collect();
            if rows.is_empty() {
                return Err(HelperError::new(ErrorKind::NotFound, "no such dataset"));
            }
            Ok(ZfsListResult { rows, hidden: 0 })
        });
        let runner = hosts(&[("box4-host", &h)]);
        let (_, mgr, node) = resolve_destroy_target(
            &box4(),
            &runner,
            "deployer",
            "tank",
            None,
            Capability::Datasets,
            crate::caller::CallerRole::Admin,
        )
        .await
        .unwrap();
        let name = |s: &str| DatasetName::parse(s).unwrap();

        let got = lookup_dataset(&mgr, &node, &name("tank/app"))
            .await
            .unwrap();
        assert_eq!(got.to_string(), "tank/app");
        assert_eq!(
            h.calls_of(Method::ZfsList).last().unwrap().params["depth"],
            serde_json::json!({"exact": 0})
        );
        for missing in ["tank/ap", "tank/gone", "tank/app/db/x"] {
            let err = lookup_dataset(&mgr, &node, &name(missing))
                .await
                .expect_err(missing);
            assert!(
                matches!(err, HlError::NotFound { .. }),
                "{missing}: {err:?}"
            );
        }
    }
}
