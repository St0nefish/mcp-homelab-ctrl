//! Read-only storage reporting: `hlctrl storage`'s per-node fan-out.
//!
//! [`build_storage_report`] mirrors `discovery::status`'s shape (a
//! `futures::future::join_all` fan-out over inventory nodes, tolerating a
//! per-node failure without failing the whole call) but for live
//! pool/dataset (ZFS) or filesystem/subvolume (btrfs) usage instead of
//! `docker ps`.
//!
//! ## Capability filtering
//!
//! A node is a candidate only when [`NodeEntry::filesystem`] names a
//! supported backend (`"zfs"` or `"btrfs"`), falling back to the legacy
//! [`NodeEntry::zfs`] boolean when `filesystem` is unset. Everything else —
//! an absent value, `false`, or an unrecognised `filesystem` string — is
//! filtered out *before* any manager is constructed or any SSH call is
//! made: a non-capable node costs nothing. If every enabled node (or the
//! single `--node` target) fails this filter, the whole call is
//! [`HlError::NotFound`] rather than a silently-empty report.
//!
//! ## btrfs's mount limitation
//!
//! [`crate::fs::traits::BtrfsExtras`] has no whole-node "list every
//! mountpoint" primitive — `filesystem_show` enumerates filesystems by
//! device/UUID, not by mount. The only mount this module knows about is
//! [`NodeEntry::docker_root`], so a btrfs node without one gets only the
//! device-level [`BtrfsFilesystemReport`] list; a node with one additionally
//! gets a [`BtrfsMountReport`] for that single mount. On a node with more
//! than one btrfs filesystem this cannot disambiguate which filesystem the
//! configured mount belongs to — an accepted gap given the trait surface,
//! not a bug to work around here.
//!
//! ## JSON shape, deliberately not `nodes`
//!
//! `hlctrl-cli`'s `format_table_value` dispatches StatusResult rendering off
//! a top-level `nodes` array whose first element has a `reachable` field.
//! [`StorageReport`] is keyed `volumes` instead, specifically so it can
//! never match that branch even if a future refactor of this module ever
//! grows a per-node `reachable`-shaped field by accident — the key itself
//! is the guard, not just the field set.

use std::sync::Arc;

use futures::future::join_all;
use serde::Serialize;

use crate::config::Config;
use crate::error::{HlError, Result};
use crate::fs::btrfs::BtrfsManager;
use crate::fs::model::Backend;
use crate::fs::traits::{BtrfsExtras, ZfsExtras};
use crate::fs::zfs::ZfsManager;
use crate::fs::zfs_extras::Mountpoint;
use crate::inventory::{Inventory, NodeEntry};
use crate::ssh::SshRunner;

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// Top-level result of `hlctrl storage`.
#[derive(Debug, Clone, Serialize)]
pub struct StorageReport {
    pub volumes: Vec<NodeVolumes>,
}

/// One node's storage report.
#[derive(Debug, Clone, Serialize)]
pub struct NodeVolumes {
    pub node: String,
    pub backend: Backend,
    #[serde(flatten)]
    pub result: NodeVolumesResult,
}

/// A node's report body: exactly one backend's data, or a per-node failure.
///
/// A failure here (SSH unreachable, a command exiting non-zero, a parse
/// error) is carried per-node rather than propagated — one bad node must
/// not blank out every other node's report.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum NodeVolumesResult {
    Zfs {
        pools: Vec<ZfsPoolReport>,
        /// How many pools the path guard hid from this node's listing.
        ///
        /// The ZFS counterpart of [`BtrfsMountReport::hidden_subvolumes`]:
        /// `Operation::Enumerate` hides a denied entry and *counts* it, so a
        /// listing that omits something still says so. A count only — naming
        /// what was hidden would leak the thing the rule hides.
        hidden_pools: usize,
    },
    Btrfs {
        filesystems: Vec<BtrfsFilesystemReport>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mount: Option<BtrfsMountReport>,
    },
    Error {
        message: String,
    },
}

/// One `zpool list` pool, with its datasets nested under it.
#[derive(Debug, Clone, Serialize)]
pub struct ZfsPoolReport {
    pub name: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    /// Percentage, 0-100; `None` renders as `-`, never `0`.
    pub capacity: Option<u64>,
    pub health: String,
    pub datasets: Vec<ZfsDatasetReport>,
    /// How many datasets under this pool the path guard hid. See
    /// [`NodeVolumesResult::Zfs::hidden_pools`].
    pub hidden_datasets: usize,
}

/// One `zfs list -t filesystem` row under a pool.
#[derive(Debug, Clone, Serialize)]
pub struct ZfsDatasetReport {
    pub name: String,
    pub used: u64,
    /// `None` renders as `-`, never `0`.
    pub avail: Option<u64>,
    /// Humanised mountpoint: the path, or the literal `none`/`legacy`.
    pub mountpoint: String,
}

/// One `btrfs filesystem show --raw` entry: a device-level filesystem,
/// identified by UUID/label rather than by mount.
#[derive(Debug, Clone, Serialize)]
pub struct BtrfsFilesystemReport {
    pub label: Option<String>,
    pub uuid: String,
    /// `None` (rendered `-`/`null`, never `0`) when `btrfs filesystem show`'s
    /// `Total devices` line could not be read — see
    /// [`crate::fs::btrfs_extras::BtrfsFilesystemEntry::total_devices`].
    pub total_devices: Option<u64>,
    /// `None` (rendered `-`/`null`, never `0`) when the `FS bytes used` value
    /// could not be read.
    pub fs_bytes_used: Option<u64>,
    /// Sum of every device's `size` field — the closest thing to a pool
    /// "size" this command surface offers without a mount.
    ///
    /// `None` (rendered `-`/`null`, never `0`) when that sum is provably
    /// incomplete: a `devid` row `btrfs filesystem show` printed in a shape
    /// the parser does not model is dropped, and summing what survives would
    /// publish a total nothing measured. See
    /// [`BtrfsFilesystemEntry::device_size_total`] for the exact rule and for
    /// why a genuinely empty device list still reports `Some(0)`.
    ///
    /// [`BtrfsFilesystemEntry::device_size_total`]:
    ///     crate::fs::btrfs_extras::BtrfsFilesystemEntry::device_size_total
    pub device_size_total: Option<u64>,
}

/// Whole-filesystem usage plus direct-child subvolumes for the one mount
/// this module knows about (`NodeEntry::docker_root`).
#[derive(Debug, Clone, Serialize)]
pub struct BtrfsMountReport {
    pub mount: String,
    pub device_size: Option<u64>,
    pub used: Option<u64>,
    pub free_estimated: Option<u64>,
    pub subvolumes: Vec<BtrfsSubvolumeReport>,
    /// How many direct-child subvolumes the path guard hid from this list.
    pub hidden_subvolumes: usize,
}

/// One `btrfs subvolume list -o <mount>` direct child.
///
/// `used`/`avail` are always `None` — btrfs cannot report per-subvolume
/// space without qgroups, which this project never auto-enables (see
/// `crate::fs::btrfs_extras` module docs). Render as `-`, never `0`.
#[derive(Debug, Clone, Serialize)]
pub struct BtrfsSubvolumeReport {
    pub id: u64,
    pub path: String,
    pub used: Option<u64>,
    pub avail: Option<u64>,
}

// ---------------------------------------------------------------------------
// Capability filtering
// ---------------------------------------------------------------------------

/// Which backend, if any, `hlctrl storage` should query for this node.
///
/// `filesystem` takes precedence when set; the legacy `zfs` boolean is the
/// fallback for inventory entries that predate the `filesystem` field. An
/// unrecognised `filesystem` string (anything but `"zfs"`/`"btrfs"`) is
/// `None`, same as an entry with neither field set — this command reports
/// capability, it does not guess at it.
fn node_backend(entry: &NodeEntry) -> Option<Backend> {
    match entry.filesystem.as_deref() {
        Some("zfs") => Some(Backend::Zfs),
        Some("btrfs") => Some(Backend::Btrfs),
        Some(_) => None,
        None if entry.zfs => Some(Backend::Zfs),
        None => None,
    }
}

// ---------------------------------------------------------------------------
// Rendering helpers
// ---------------------------------------------------------------------------

fn mountpoint_to_string(m: &Mountpoint) -> String {
    match m {
        Mountpoint::Path(p) => p.clone(),
        Mountpoint::None => "none".to_string(),
        Mountpoint::Legacy => "legacy".to_string(),
        // Rendered exactly as ZFS renders it, so a zvol row reads the same
        // here as it does in `zfs list`.
        Mountpoint::NotApplicable => "-".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Per-backend report builders
// ---------------------------------------------------------------------------

async fn zfs_report(
    mgr: &ZfsManager,
    depth: u32,
) -> std::result::Result<NodeVolumesResult, HlError> {
    let pools = mgr.list_pools().await?;
    let mut pool_reports = Vec::with_capacity(pools.entries.len());
    for pool in pools.entries {
        let datasets = mgr.list_datasets(&pool.name, depth).await?;
        let hidden_datasets = datasets.hidden;
        let dataset_reports = datasets
            .entries
            .into_iter()
            // The pool's own root dataset duplicates the pool row above it
            // (same name, no additional information a `hlctrl storage`
            // reader needs); only genuine children are worth a nested row.
            .filter(|d| d.name != pool.name)
            .map(|d| ZfsDatasetReport {
                name: d.name,
                used: d.used,
                avail: d.avail,
                mountpoint: mountpoint_to_string(&d.mountpoint),
            })
            .collect();
        pool_reports.push(ZfsPoolReport {
            name: pool.name,
            size: pool.size,
            alloc: pool.alloc,
            free: pool.free,
            capacity: pool.capacity,
            health: pool.health,
            datasets: dataset_reports,
            hidden_datasets,
        });
    }
    Ok(NodeVolumesResult::Zfs {
        pools: pool_reports,
        hidden_pools: pools.hidden,
    })
}

async fn btrfs_report(
    mgr: &BtrfsManager,
    docker_root: Option<&str>,
) -> std::result::Result<NodeVolumesResult, HlError> {
    let show = mgr.filesystem_show().await?;
    let filesystems = show
        .filesystems
        .into_iter()
        .map(|fs| BtrfsFilesystemReport {
            // Computed before the field moves out of `fs`, and by the entry's
            // own method rather than a sum here: the "is this total knowable"
            // rule lives next to the parser that drops the rows.
            device_size_total: fs.device_size_total(),
            label: fs.label,
            uuid: fs.uuid,
            total_devices: fs.total_devices,
            fs_bytes_used: fs.fs_bytes_used,
        })
        .collect();

    let mount = match docker_root {
        Some(root) => {
            let usage = mgr.filesystem_usage(root).await?;
            let subvols = mgr.list_subvolumes(root).await?;
            Some(BtrfsMountReport {
                mount: root.to_string(),
                device_size: usage.as_ref().and_then(|u| u.device_size),
                used: usage.as_ref().and_then(|u| u.used),
                free_estimated: usage.as_ref().and_then(|u| u.free_estimated),
                subvolumes: subvols
                    .entries
                    .into_iter()
                    .map(|e| BtrfsSubvolumeReport {
                        id: e.id,
                        path: e.path,
                        used: e.used,
                        avail: e.avail,
                    })
                    .collect(),
                hidden_subvolumes: subvols.hidden,
            })
        }
        None => None,
    };

    Ok(NodeVolumesResult::Btrfs { filesystems, mount })
}

// ---------------------------------------------------------------------------
// build_storage_report
// ---------------------------------------------------------------------------

/// Fan out a live storage report across inventory nodes.
///
/// - `node`: limit to a single node by name; an unknown or disabled name is
///   [`HlError::UnknownNode`], matching `discovery::status`/`which`.
/// - `depth`: passed straight through to `zfs list -d <depth>`; btrfs has no
///   depth-limited enumeration (`list_subvolumes` is direct-children-only),
///   so it is unused on that path.
///
/// Per-node SSH/command failures are captured as [`NodeVolumesResult::Error`]
/// entries and do not fail the overall call; only an empty *candidate* set
/// (no enabled node — or the single `--node` target — has a supported
/// filesystem) is an `Err`.
pub async fn build_storage_report(
    runner: Arc<dyn SshRunner>,
    inv: &Inventory,
    cfg: &Config,
    node: Option<&str>,
    depth: u32,
) -> Result<StorageReport> {
    let candidates: Vec<(&str, &NodeEntry)> = match node {
        Some(name) => match inv.get(name) {
            Some(entry) if entry.enabled => vec![(name, entry)],
            _ => {
                return Err(HlError::UnknownNode {
                    node: name.to_string(),
                });
            }
        },
        None => inv.enabled_nodes().collect(),
    };

    let targets: Vec<(&str, &NodeEntry, Backend)> = candidates
        .into_iter()
        .filter_map(|(name, entry)| node_backend(entry).map(|backend| (name, entry, backend)))
        .collect();

    if targets.is_empty() {
        return Err(HlError::NotFound {
            message: "no enabled nodes with a supported filesystem backend (zfs/btrfs) found \
                      in inventory"
                .to_string(),
        });
    }

    let user = cfg.deploy_user.clone();

    let futs: Vec<_> = targets
        .into_iter()
        .map(|(name, entry, backend)| {
            let runner = Arc::clone(&runner);
            let host = entry.ssh_host.clone();
            let user = user.clone();
            let docker_root = entry.docker_root.clone();
            let name = name.to_string();
            // The node's own `fs_rules:` entries. Reads are broad by default,
            // so what this carries into the report is the node's block list —
            // a blocked subtree is hidden from the listing and counted, not
            // errored. A malformed entry is surfaced as the node's error
            // rather than dropped, which would fail open for exactly the
            // entries whose whole purpose is to hide something.
            let guard = entry.path_guard();
            async move {
                let result = match (guard, backend) {
                    (Err(e), _) => Err(e),
                    (Ok(guard), Backend::Zfs) => {
                        let mgr =
                            ZfsManager::new(runner, host, user, Vec::new(), None).with_guard(guard);
                        zfs_report(&mgr, depth).await
                    }
                    (Ok(guard), Backend::Btrfs) => {
                        let mgr = BtrfsManager::new(runner, host, user, Vec::new(), None)
                            .with_guard(guard);
                        btrfs_report(&mgr, docker_root.as_deref()).await
                    }
                };
                match result {
                    Ok(result) => NodeVolumes {
                        node: name,
                        backend,
                        result,
                    },
                    Err(e) => NodeVolumes {
                        node: name,
                        backend,
                        result: NodeVolumesResult::Error {
                            message: e.to_string(),
                        },
                    },
                }
            }
        })
        .collect();

    let volumes = join_all(futs).await;
    Ok(StorageReport { volumes })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::error::SshError;
    use crate::ssh::{MockSshRunner, SshOutput};

    fn ok(stdout: &str) -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput::ok(stdout))
    }

    fn fail_connection(node: &str) -> std::result::Result<SshOutput, SshError> {
        Err(SshError::Connection {
            node: node.to_string(),
            message: "connection refused".to_string(),
        })
    }

    fn test_cfg() -> Config {
        Config::with_data_root("/data/homelab-admin")
    }

    fn zfs_node(host: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: Some("/tank/docker".to_string()),
            zfs: true,
            filesystem: Some("zfs".to_string()),
            roles: vec![],
            enabled: true,
            fs_rules: Default::default(),
        }
    }

    fn btrfs_node(host: &str, docker_root: Option<&str>) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: host.to_string(),
            ssh_user: "admin".to_string(),
            ssh_aliases: vec![],
            docker_root: docker_root.map(|s| s.to_string()),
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
        // Build via the public YAML loader so we exercise the same parse
        // path `hlctrl` does, rather than a private constructor.
        for (name, entry) in &nodes {
            yaml.push_str(&format!("  {name}:\n"));
            yaml.push_str(&format!("    ssh_host: {}\n", entry.ssh_host));
            yaml.push_str(&format!("    ssh_user: {}\n", entry.ssh_user));
            if let Some(root) = &entry.docker_root {
                yaml.push_str(&format!("    docker_root: {root}\n"));
            }
            yaml.push_str(&format!("    zfs: {}\n", entry.zfs));
            if let Some(fs) = &entry.filesystem {
                yaml.push_str(&format!("    filesystem: {fs}\n"));
            }
            yaml.push_str(&format!("    enabled: {}\n", entry.enabled));
            if !entry.fs_rules.is_empty() {
                yaml.push_str("    fs_rules:\n");
                yaml.push_str(&format!(
                    "      block_datasets: [{}]\n",
                    entry.fs_rules.block_datasets.join(", ")
                ));
            }
        }
        Inventory::from_str(&yaml).expect("test inventory must parse")
    }

    // ---- node_backend ----

    #[test]
    fn node_backend_prefers_filesystem_field() {
        assert_eq!(node_backend(&zfs_node("a")), Some(Backend::Zfs));
        assert_eq!(node_backend(&btrfs_node("b", None)), Some(Backend::Btrfs));
    }

    #[test]
    fn node_backend_falls_back_to_legacy_zfs_bool() {
        let mut entry = unsupported_node("a");
        entry.zfs = true;
        assert_eq!(node_backend(&entry), Some(Backend::Zfs));
    }

    #[test]
    fn node_backend_none_for_unsupported() {
        assert_eq!(node_backend(&unsupported_node("a")), None);
    }

    #[test]
    fn node_backend_none_for_unrecognised_filesystem_string() {
        let mut entry = unsupported_node("a");
        entry.filesystem = Some("xfs".to_string());
        assert_eq!(node_backend(&entry), None);
    }

    // ---- capability filtering: zero SSH calls, empty-set error ----

    #[tokio::test]
    async fn non_capable_node_makes_zero_ssh_calls() {
        let inv = inv_with(vec![("nodeA", unsupported_node("hosta"))]);
        let cfg = test_cfg();
        let runner = Arc::new(MockSshRunner::new(vec![]));

        let result = build_storage_report(runner.clone(), &inv, &cfg, None, 1).await;
        assert!(result.is_err(), "all-non-capable inventory must error");
        assert!(runner.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn all_non_capable_inventory_is_not_found_error() {
        let inv = inv_with(vec![
            ("nodeA", unsupported_node("hosta")),
            ("nodeB", unsupported_node("hostb")),
        ]);
        let cfg = test_cfg();
        let runner = Arc::new(MockSshRunner::new(vec![]));

        let err = build_storage_report(runner, &inv, &cfg, None, 1)
            .await
            .expect_err("must error on empty capable-node set");
        assert!(matches!(err, HlError::NotFound { .. }), "got {err:?}");
    }

    #[tokio::test]
    async fn mixed_inventory_skips_non_capable_and_makes_calls_only_for_capable() {
        // One capable (zfs) node with no pools, one non-capable node.
        let inv = inv_with(vec![
            ("nodeA", zfs_node("hosta")),
            ("nodeB", unsupported_node("hostb")),
        ]);
        let cfg = test_cfg();
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));

        let report = build_storage_report(runner.clone(), &inv, &cfg, None, 1)
            .await
            .expect("must succeed: one capable node");
        assert_eq!(report.volumes.len(), 1);
        assert_eq!(report.volumes[0].node, "nodeA");
        // Exactly one SSH call: `zpool list` for nodeA. nodeB never touched.
        assert_eq!(runner.recorded_calls().len(), 1);
        assert_eq!(runner.recorded_calls()[0].0, "hosta");
    }

    /// A node's `fs_rules:` block list reaches the report: reads are broad by
    /// default, so a block entry is the only thing that narrows an
    /// enumeration, and the report must honour it rather than listing a
    /// dataset the operator has put out of reach.
    #[tokio::test]
    async fn a_node_block_entry_hides_a_dataset_from_the_report() {
        let mut node = zfs_node("hosta");
        node.fs_rules.block_datasets = vec!["tank/secret".to_string()];
        let inv = inv_with(vec![("nodeA", node)]);
        let cfg = test_cfg();

        let zpool_line = "tank\t4000787030016\t1000196757504\t3000590272512\t25\tONLINE\t3\n";
        let datasets = "tank/docker\t1\t1\t1\t1\t/tank/docker\tyes\n\
                        tank/secret\t1\t1\t1\t1\t/tank/secret\tyes\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(zpool_line), ok(datasets)]));

        let report = build_storage_report(runner, &inv, &cfg, None, 1)
            .await
            .expect("must succeed");
        let rendered = serde_json::to_string(&report).expect("must serialise");
        assert!(rendered.contains("tank/docker"), "{rendered}");
        assert!(
            !rendered.contains("tank/secret"),
            "a blocked dataset must not appear: {rendered}"
        );
    }

    // ---- mixed ZFS/btrfs rendering ----

    #[tokio::test]
    async fn mixed_zfs_and_btrfs_inventory_renders_both() {
        let inv = inv_with(vec![
            ("charlie", zfs_node("charlie-host")),
            ("desk", btrfs_node("desk-host", Some("/mnt/data"))),
        ]);
        let cfg = test_cfg();

        // charlie (zfs): 1 pool, then list_datasets for that pool.
        let zpool_line = "tank\t4000787030016\t1000196757504\t3000590272512\t25\tONLINE\t3\n";
        let dataset_line = "tank/docker\t1073741824\t500000000\t900000000\t50000\t\
                             /tank/docker\tyes\n";

        // desk (btrfs): filesystem_show, then filesystem_usage +
        // list_subvolumes for the configured docker_root.
        let fs_show = "\
Label: 'mypool'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal devices 1 FS bytes used 5368709120
\tdevid    1 size 10737418240 used 6442450944 path /dev/sda1
";
        let fs_usage = "\
Overall:
    Device size:\t\t\t  10737418240
    Device allocated:\t\t\t   6442450944
    Device unallocated:\t\t\t  4294967296
    Device missing:\t\t\t\t\t   0
    Used:\t\t\t\t\t5368709120
    Free (estimated):\t\t\t 4294967296      (min: 4294967296)
    Data ratio:\t\t\t\t\t  1.00
    Metadata ratio:\t\t\t\t  2.00
    Global reserve:\t\t\t  16777216      (used: 0)
";
        let subvol_list = "ID 258 gen 42 top level 5 path docker\n";

        let runner = Arc::new(MockSshRunner::new(vec![
            ok(zpool_line),
            ok(dataset_line),
            ok(fs_show),
            ok(fs_usage),
            ok(subvol_list),
        ]));

        let report = build_storage_report(runner, &inv, &cfg, None, 1)
            .await
            .expect("mixed fleet must succeed");
        assert_eq!(report.volumes.len(), 2);

        let charlie = report
            .volumes
            .iter()
            .find(|v| v.node == "charlie")
            .expect("charlie present");
        match &charlie.result {
            NodeVolumesResult::Zfs {
                pools,
                hidden_pools,
            } => {
                assert_eq!(pools.len(), 1);
                assert_eq!(pools[0].name, "tank");
                assert_eq!(pools[0].datasets.len(), 1);
                assert_eq!(pools[0].datasets[0].name, "tank/docker");
                // Nothing is guard-blocked in this fixture, so both counts
                // must be zero rather than merely absent.
                assert_eq!(*hidden_pools, 0);
                assert_eq!(pools[0].hidden_datasets, 0);
            }
            other => panic!("expected Zfs result, got {other:?}"),
        }

        let desk = report
            .volumes
            .iter()
            .find(|v| v.node == "desk")
            .expect("desk present");
        match &desk.result {
            NodeVolumesResult::Btrfs { filesystems, mount } => {
                assert_eq!(filesystems.len(), 1);
                assert_eq!(filesystems[0].uuid, "1a2b3c4d-5678-90ab-cdef-1234567890ab");
                let mount = mount.as_ref().expect("docker_root configured");
                assert_eq!(mount.mount, "/mnt/data");
                assert_eq!(mount.used, Some(5368709120));
                assert_eq!(mount.subvolumes.len(), 1);
                assert_eq!(mount.subvolumes[0].path, "docker");
                // Never faked as 0 — btrfs cannot report this without qgroups.
                assert_eq!(mount.subvolumes[0].used, None);
                assert_eq!(mount.subvolumes[0].avail, None);
            }
            other => panic!("expected Btrfs result, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn btrfs_node_without_docker_root_skips_mount_report() {
        let inv = inv_with(vec![("desk", btrfs_node("desk-host", None))]);
        let cfg = test_cfg();
        let fs_show = "Label: none  uuid: deadbeef-0000-1111-2222-333344445555\n\
                       \tTotal devices 1 FS bytes used 1024\n\
                       \tdevid    1 size 2048 used 1024 path /dev/sdc1\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(fs_show)]));

        let report = build_storage_report(runner.clone(), &inv, &cfg, None, 1)
            .await
            .expect("must succeed");
        match &report.volumes[0].result {
            NodeVolumesResult::Btrfs { filesystems, mount } => {
                assert_eq!(filesystems.len(), 1);
                assert!(mount.is_none(), "no docker_root, no mount report");
            }
            other => panic!("expected Btrfs result, got {other:?}"),
        }
        // Only filesystem_show was called — no mount, no usage/subvolume calls.
        assert_eq!(runner.recorded_calls().len(), 1);
    }

    /// F1: `device_size_total` used to be a bare sum over a device list the
    /// parser silently shortens, so a filesystem whose `devid` rows are all
    /// unreadable reported 5 GiB used on 0 bytes of devices — a fabricated
    /// fact, on the MCP wire. It must serialise `null`, not `0`.
    #[tokio::test]
    async fn btrfs_unreadable_devid_rows_make_device_size_total_null_not_zero() {
        let inv = inv_with(vec![("desk", btrfs_node("desk-host", None))]);
        let cfg = test_cfg();
        // `Total devices 2` and a real `FS bytes used`, with both device rows
        // in a shape this parser does not model.
        let fs_show = "\
Label: 'mypool'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal devices 2 FS bytes used 5368709120
\tdevid    1 sz 10737418240 used 6442450944 dev /dev/sda1
\tdevid    2 sz 10737418240 used 6442450944 dev /dev/sdb1
";
        let runner = Arc::new(MockSshRunner::new(vec![ok(fs_show)]));

        let report = build_storage_report(runner, &inv, &cfg, None, 1)
            .await
            .expect("must succeed");
        match &report.volumes[0].result {
            NodeVolumesResult::Btrfs { filesystems, .. } => {
                assert_eq!(filesystems.len(), 1, "the filesystem must not be dropped");
                assert_eq!(
                    filesystems[0].device_size_total, None,
                    "an unknown device total must be None, never 0"
                );
                assert_eq!(filesystems[0].fs_bytes_used, Some(5368709120));
            }
            other => panic!("expected Btrfs result, got {other:?}"),
        }

        let rendered = serde_json::to_value(&report).expect("must serialise");
        let fs = &rendered["volumes"][0]["filesystems"][0];
        assert!(
            fs["device_size_total"].is_null(),
            "device_size_total must be null on the wire: {fs}"
        );
    }

    /// The complementary case, so `null` above means something: a readable
    /// device list still reports its real total.
    #[tokio::test]
    async fn btrfs_readable_devid_rows_report_the_real_device_size_total() {
        let inv = inv_with(vec![("desk", btrfs_node("desk-host", None))]);
        let cfg = test_cfg();
        let fs_show = "\
Label: 'mypool'  uuid: 1a2b3c4d-5678-90ab-cdef-1234567890ab
\tTotal devices 2 FS bytes used 5368709120
\tdevid    1 size 10737418240 used 6442450944 path /dev/sda1
\tdevid    2 size 10737418240 used 6442450944 path /dev/sdb1
";
        let runner = Arc::new(MockSshRunner::new(vec![ok(fs_show)]));

        let report = build_storage_report(runner, &inv, &cfg, None, 1)
            .await
            .expect("must succeed");
        match &report.volumes[0].result {
            NodeVolumesResult::Btrfs { filesystems, .. } => {
                assert_eq!(filesystems[0].device_size_total, Some(21474836480));
            }
            other => panic!("expected Btrfs result, got {other:?}"),
        }
    }

    // ---- unreachable node: per-node error, run doesn't fail ----

    #[tokio::test]
    async fn unreachable_node_yields_error_entry_without_failing_run() {
        let inv = inv_with(vec![
            ("good", zfs_node("good-host")),
            ("bad", zfs_node("bad-host")),
        ]);
        let cfg = test_cfg();
        let zpool_line = "tank\t100\t50\t50\t50\tONLINE\t3\n";

        // "good" succeeds (list_pools then list_datasets, both empty pools
        // in this case to keep it to two calls); "bad" fails at list_pools.
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(zpool_line),
            ok(""),
            fail_connection("bad-host"),
        ]));

        let report = build_storage_report(runner, &inv, &cfg, None, 1)
            .await
            .expect("one good node must keep the run succeeding");
        assert_eq!(report.volumes.len(), 2);

        let good = report.volumes.iter().find(|v| v.node == "good").unwrap();
        assert!(matches!(good.result, NodeVolumesResult::Zfs { .. }));

        let bad = report.volumes.iter().find(|v| v.node == "bad").unwrap();
        match &bad.result {
            NodeVolumesResult::Error { message } => {
                assert!(
                    message.to_lowercase().contains("unreachable")
                        || message.to_lowercase().contains("connection"),
                    "expected an unreachable/connection error, got: {message}"
                );
            }
            other => panic!("expected Error result for bad node, got {other:?}"),
        }
    }

    // ---- --node targeting ----

    #[tokio::test]
    async fn unknown_node_flag_is_unknown_node_error() {
        let inv = inv_with(vec![("nodeA", zfs_node("hosta"))]);
        let cfg = test_cfg();
        let runner = Arc::new(MockSshRunner::new(vec![]));

        let err = build_storage_report(runner, &inv, &cfg, Some("nope"), 1)
            .await
            .expect_err("unknown --node must error");
        assert!(matches!(err, HlError::UnknownNode { .. }), "got {err:?}");
    }

    #[tokio::test]
    async fn single_non_capable_node_flag_is_not_found() {
        let inv = inv_with(vec![("nodeA", unsupported_node("hosta"))]);
        let cfg = test_cfg();
        let runner = Arc::new(MockSshRunner::new(vec![]));

        let err = build_storage_report(runner, &inv, &cfg, Some("nodeA"), 1)
            .await
            .expect_err("non-capable --node target must error");
        assert!(matches!(err, HlError::NotFound { .. }), "got {err:?}");
    }
}
