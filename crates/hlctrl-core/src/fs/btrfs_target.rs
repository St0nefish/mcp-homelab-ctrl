//! btrfs targets of the dataset and snapshot tools: how they are named, and
//! which node they are on.
//!
//! A dataset or snapshot tool names a ZFS dataset by its name (`pool/a/b`,
//! `pool/a@snap`) and a btrfs subvolume by its absolute path on the node
//! (`/srv/data/web`, `/srv/data/web/.snapshots/pre-web-…`). A ZFS name never
//! starts with `/`, so the leading `/` alone says which backend a name is for
//! ([`is_btrfs_name`]); the node's declared filesystem must then agree.
//!
//! A path means nothing without its node, so there is no search: the node is
//! the one the call names, or the only enabled btrfs node there is
//! ([`resolve_btrfs_node`]). The path is checked and resolved again by the
//! node's helper, beneath its policy roots; what is checked here is only the
//! spelling: absolute, already normalized, no wildcard, and nothing inside a
//! `.snapshots` directory unless it names a snapshot.

use crate::caller::CallerRole;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use crate::error::HlError;
use crate::fs::btrfs::BtrfsManager;
use crate::fs::capability::{Capability, Filesystem};
use crate::fs::path::NormPath;
use crate::fs::resolve::{reject_wildcard, require_capability};
use crate::inventory::{Inventory, NodeEntry};
use crate::ssh::SshRunner;

/// The directory a subvolume keeps its pre-op snapshots in.
pub const SNAPSHOT_DIR: &str = ".snapshots";

/// Whether `name` names a btrfs subvolume or snapshot (an absolute path)
/// rather than a ZFS dataset or snapshot.
pub fn is_btrfs_name(name: &str) -> bool {
    name.starts_with('/')
}

fn invalid(message: impl Into<String>) -> HlError {
    HlError::InvalidInput {
        message: message.into(),
    }
}

/// `s` as a normalized absolute path, refused (never rewritten) when it is
/// not spelled that way.
fn canonical_path(kind: &str, s: &str) -> Result<NormPath, HlError> {
    reject_wildcard(kind, s)?;
    let path = NormPath::parse(s).map_err(|e| invalid(format!("{kind} {s:?}: {e}")))?;
    if path.to_string() != s {
        return Err(invalid(format!(
            "{kind} {s:?} must be an absolute path written in its normalized form (no `//`, \
             `.` or trailing `/`): {path}"
        )));
    }
    Ok(path)
}

/// The absolute path of a btrfs subvolume on its node, as a dataset tool
/// names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubvolumePath(NormPath);

impl SubvolumePath {
    /// Parse a subvolume path: absolute, normalized, at least two components
    /// deep, no wildcard, and no `.snapshots` component (a path in there is a
    /// snapshot, named with [`BtrfsSnapshotPath`]).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`].
    pub fn parse(s: &str) -> Result<Self, HlError> {
        let path = canonical_path("dataset", s)?;
        if path.depth() < 2 {
            return Err(invalid(format!(
                "{s:?} is not a subvolume path: a btrfs subvolume is named by its absolute \
                 path beneath one of the node's policy roots"
            )));
        }
        if path.components().iter().any(|c| c == SNAPSHOT_DIR) {
            return Err(invalid(format!(
                "{s:?} lies in a {SNAPSHOT_DIR} directory: that is a snapshot, not a \
                 subvolume; name the subvolume whose snapshots they are"
            )));
        }
        Ok(Self(path))
    }

    pub fn as_norm(&self) -> &NormPath {
        &self.0
    }

    /// The path of this subvolume's snapshot directory.
    pub fn snapshot_dir(&self) -> String {
        format!("{}/{SNAPSHOT_DIR}", self.0)
    }
}

impl fmt::Display for SubvolumePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A `pre-` snapshot of a btrfs subvolume:
/// `<subvolume>/.snapshots/pre-<slug>-<timestamp>`, the only form the
/// tooling takes and the only one it deletes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsSnapshotPath {
    subvolume: SubvolumePath,
    leaf: String,
    path: NormPath,
}

impl BtrfsSnapshotPath {
    /// Parse a snapshot path.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`]: not a normalized absolute path, not
    /// directly in a `.snapshots` directory, its subvolume not a
    /// [`SubvolumePath`], or a name that is not `pre-*`.
    pub fn parse(s: &str) -> Result<Self, HlError> {
        let path = canonical_path("snapshot", s)?;
        let leaf = path.file_name().unwrap_or_default().to_string();
        let dir = path
            .parent()
            .filter(|d| d.file_name() == Some(SNAPSHOT_DIR))
            .ok_or_else(|| {
                invalid(format!(
                    "{s:?} is not a btrfs snapshot path: <subvolume>/{SNAPSHOT_DIR}/pre-…"
                ))
            })?;
        let subvolume = dir
            .parent()
            .ok_or_else(|| invalid(format!("{s:?} has no subvolume above {SNAPSHOT_DIR}")))
            .and_then(|p| SubvolumePath::parse(&p.to_string()))?;
        if !leaf.starts_with("pre-") {
            return Err(invalid(format!(
                "{s:?} is not a pre-* snapshot: only the snapshots this tooling takes can be \
                 destroyed"
            )));
        }
        Ok(Self {
            subvolume,
            leaf,
            path,
        })
    }

    pub fn subvolume(&self) -> &SubvolumePath {
        &self.subvolume
    }

    /// The snapshot's name in `.snapshots`.
    pub fn leaf(&self) -> &str {
        &self.leaf
    }

    pub fn as_norm(&self) -> &NormPath {
        &self.path
    }
}

impl fmt::Display for BtrfsSnapshotPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.path.fmt(f)
    }
}

/// What a btrfs snapshot take may carry: none of ZFS's extras.
///
/// # Errors
///
/// [`HlError::InvalidInput`] when `hold`, `ttl` or `snapshot` is given:
/// btrfs has no user holds and no user properties (a retention TTL).
pub fn refuse_zfs_snapshot_extras(
    hold: Option<&str>,
    ttl: Option<&str>,
    snapshot: Option<&str>,
) -> Result<(), HlError> {
    for (arg, given) in [
        ("hold", hold.is_some()),
        ("ttl", ttl.is_some()),
        ("snapshot", snapshot.is_some()),
    ] {
        if given {
            return Err(invalid(format!(
                "`{arg}` is ZFS-only: btrfs has no user holds and no user properties, so a \
                 btrfs snapshot can be neither held nor given a ttl"
            )));
        }
    }
    Ok(())
}

/// The node a btrfs target is on, for an operation needing `need`.
///
/// - With `node`: it must be an enabled inventory node declared `filesystem:
///   btrfs` that supports `need`. A ZFS node is `invalid_input` (it names
///   datasets, not paths); a `directory` node is `unsupported`.
/// - Without: the one enabled btrfs node (among `candidates`, a grant's
///   nodes, when given). A path is per node, so with more than one the call
///   is `ambiguous` and must name the node.
///
/// # Errors
///
/// [`HlError::InvalidInput`], [`HlError::UnknownNode`],
/// [`HlError::Unsupported`], [`HlError::Ambiguous`].
pub fn resolve_btrfs_node(
    inv: &Inventory,
    node: Option<&str>,
    need: Capability,
    candidates: Option<&BTreeSet<String>>,
) -> Result<String, HlError> {
    if let Some(node) = node {
        reject_wildcard("node", node)?;
        let entry = inv.get(node).ok_or_else(|| HlError::UnknownNode {
            node: node.to_string(),
        })?;
        if !entry.enabled {
            return Err(invalid(format!(
                "node {node:?} is disabled in the inventory"
            )));
        }
        return match entry.filesystem {
            Filesystem::Btrfs => require_capability(node, entry, need).map(|()| node.to_string()),
            Filesystem::Zfs => Err(invalid(format!(
                "node {node:?} is declared `filesystem: zfs`: name a ZFS dataset (`pool/name`), \
                 not a path"
            ))),
            Filesystem::Directory => Err(HlError::unsupported(node, entry.filesystem, need)),
        };
    }
    let nodes: Vec<&str> = inv
        .enabled_nodes()
        .filter(|(_, e)| e.filesystem == Filesystem::Btrfs)
        .map(|(n, _)| n)
        .filter(|n| candidates.is_none_or(|c| c.contains(*n)))
        .collect();
    if !Filesystem::Btrfs.supports(need) {
        return Err(match nodes.as_slice() {
            [one] => HlError::unsupported(*one, Filesystem::Btrfs, need),
            _ => HlError::Unsupported {
                node: None,
                filesystem: Some(Filesystem::Btrfs),
                capability: need,
            },
        });
    }
    match nodes.as_slice() {
        [] => Err(invalid(
            "an absolute path names a btrfs subvolume, and no enabled node is declared \
             `filesystem: btrfs`"
                .to_string(),
        )),
        [one] => Ok((*one).to_string()),
        many => Err(HlError::Ambiguous {
            message: format!(
                "a btrfs path is per node and {} enabled nodes are btrfs: name the node",
                many.len()
            ),
            candidates: many
                .iter()
                .map(|n| serde_json::json!({ "node": n }))
                .collect(),
        }),
    }
}

/// The refusal of an operation that takes a ZFS name (`need`) when it is
/// given a btrfs path: `unsupported` on the btrfs node, or whatever
/// [`resolve_btrfs_node`] refuses first.
pub fn refuse_btrfs_name(inv: &Inventory, node: Option<&str>, need: Capability) -> HlError {
    match resolve_btrfs_node(inv, node, need, None) {
        Err(e) => e,
        Ok(node) => invalid(format!(
            "internal: {need} on btrfs node {node:?} is served by its btrfs command, not this one"
        )),
    }
}

/// A [`BtrfsManager`] for `entry`'s node, carrying the node policy's path
/// guard, as [`crate::fs::resolve::zfs_manager_for`] builds a ZFS one.
///
/// # Errors
///
/// [`HlError::Config`] when the node policy is malformed, or the transport's
/// failure to read it.
pub async fn btrfs_manager_for(
    entry: &NodeEntry,
    runner: &Arc<dyn SshRunner>,
    user: &str,
    caller: CallerRole,
) -> Result<BtrfsManager, HlError> {
    Ok(BtrfsManager::new(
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

/// The node and the manager of a btrfs target: [`resolve_btrfs_node`], then
/// [`btrfs_manager_for`]. The one place the CLI and the MCP server share.
///
/// # Errors
///
/// As those two.
pub async fn resolve_btrfs_target(
    inv: &Inventory,
    runner: &Arc<dyn SshRunner>,
    user: &str,
    node: Option<&str>,
    need: Capability,
    caller: CallerRole,
) -> Result<(BtrfsManager, String), HlError> {
    let node = resolve_btrfs_node(inv, node, need, None)?;
    let entry = inv
        .get(&node)
        .ok_or_else(|| HlError::UnknownNode { node: node.clone() })?;
    Ok((btrfs_manager_for(entry, runner, user, caller).await?, node))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leading_slash_is_what_makes_a_name_btrfs() {
        assert!(is_btrfs_name("/srv/data/web"));
        assert!(!is_btrfs_name("tank/web"));
        assert!(!is_btrfs_name("tank/web@pre-x"));
    }

    #[test]
    fn subvolume_paths_are_absolute_normalized_and_outside_snapshots() {
        let p = SubvolumePath::parse("/srv/data/my app").unwrap();
        assert_eq!(p.to_string(), "/srv/data/my app");
        assert_eq!(p.snapshot_dir(), "/srv/data/my app/.snapshots");
        for bad in [
            "",
            "/",
            "/srv",
            "srv/data",
            "/srv//data",
            "/srv/data/",
            "/srv/./data",
            "/srv/../data",
            "/srv/da*ta",
            "/srv/data/.snapshots",
            "/srv/data/.snapshots/pre-x",
            "/srv/da\nta",
        ] {
            assert!(SubvolumePath::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn snapshot_paths_are_pre_snapshots_directly_in_snapshots() {
        let s =
            BtrfsSnapshotPath::parse("/srv/data/web/.snapshots/pre-web-20240101T000000").unwrap();
        assert_eq!(s.subvolume().to_string(), "/srv/data/web");
        assert_eq!(s.leaf(), "pre-web-20240101T000000");
        assert_eq!(
            s.to_string(),
            "/srv/data/web/.snapshots/pre-web-20240101T000000"
        );
        for bad in [
            "/srv/data/web/pre-x",
            "/srv/data/web/.snapshots/keep",
            "/srv/data/web/.snapshots/pre-x/inner",
            "/srv/.snapshots/pre-x",
            "/srv/data/.snapshots/.snapshots/pre-x",
            "/srv/data/web/.snapshots/pre-*",
            "/srv/data/web/.snapshots/pre-x/",
        ] {
            assert!(BtrfsSnapshotPath::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn zfs_extras_are_refused_for_a_btrfs_snapshot() {
        assert!(refuse_zfs_snapshot_extras(None, None, None).is_ok());
        for (h, t, s) in [
            (Some("keep"), None, None),
            (None, Some("14d"), None),
            (None, None, Some("/x")),
        ] {
            assert!(matches!(
                refuse_zfs_snapshot_extras(h, t, s),
                Err(HlError::InvalidInput { .. })
            ));
        }
    }

    fn inv(yaml_nodes: &str) -> Inventory {
        Inventory::from_str(&format!("nodes:\n{yaml_nodes}")).unwrap()
    }

    fn node(name: &str, fs: &str) -> String {
        format!("  {name}:\n    ssh_host: {name}\n    ssh_user: u\n    filesystem: {fs}\n")
    }

    #[test]
    fn the_node_of_a_btrfs_path_is_named_or_the_only_btrfs_node() {
        let one = inv(&format!("{}{}", node("a", "zfs"), node("b", "btrfs")));
        assert_eq!(
            resolve_btrfs_node(&one, None, Capability::Datasets, None).unwrap(),
            "b"
        );
        assert_eq!(
            resolve_btrfs_node(&one, Some("b"), Capability::Snapshots, None).unwrap(),
            "b"
        );
        assert!(matches!(
            resolve_btrfs_node(&one, Some("a"), Capability::Datasets, None),
            Err(HlError::InvalidInput { .. })
        ));
        assert!(matches!(
            resolve_btrfs_node(&one, Some("zz"), Capability::Datasets, None),
            Err(HlError::UnknownNode { .. })
        ));

        let two = inv(&format!("{}{}", node("b", "btrfs"), node("c", "btrfs")));
        assert!(matches!(
            resolve_btrfs_node(&two, None, Capability::Datasets, None),
            Err(HlError::Ambiguous { candidates, .. }) if candidates.len() == 2
        ));
        let only_c = BTreeSet::from(["c".to_string()]);
        assert_eq!(
            resolve_btrfs_node(&two, None, Capability::Datasets, Some(&only_c)).unwrap(),
            "c"
        );

        let none = inv(&node("a", "zfs"));
        assert!(matches!(
            resolve_btrfs_node(&none, None, Capability::Datasets, None),
            Err(HlError::InvalidInput { .. })
        ));
        let dir = inv(&node("d", "directory"));
        assert!(matches!(
            resolve_btrfs_node(&dir, Some("d"), Capability::Datasets, None),
            Err(HlError::Unsupported { .. })
        ));
    }

    #[test]
    fn a_zfs_only_operation_on_a_btrfs_path_is_unsupported_on_that_node() {
        let one = inv(&format!("{}{}", node("a", "zfs"), node("b", "btrfs")));
        for need in [
            Capability::Rollback,
            Capability::Diff,
            Capability::Share,
            Capability::Retention,
            Capability::Quotas,
            Capability::Properties,
        ] {
            match refuse_btrfs_name(&one, None, need) {
                HlError::Unsupported {
                    node,
                    filesystem,
                    capability,
                } => {
                    assert_eq!(node.as_deref(), Some("b"));
                    assert_eq!(filesystem, Some(Filesystem::Btrfs));
                    assert_eq!(capability, need);
                }
                other => panic!("{need}: {other:?}"),
            }
        }
    }
}
