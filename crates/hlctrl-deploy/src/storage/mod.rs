//! Storage/snapshot backends (async).
//!
//! Ported from the legacy homelab-deployer `storage/` — sync→async conversion,
//! `SshClient` replaced by `Arc<dyn SshRunner>` + host/user parameters.
//!
//! The ZFS and btrfs backends now live in `hlctrl_core::fs` (see
//! `docs/operation-safety-architecture.md`); they were relocated there so
//! `hlctrl-mcp` and `hlctrl-cli` can reach them without depending on
//! `hlctrl-deploy`. This module keeps the deploy-specific pieces: the
//! directory (no-snapshot) backend, which depends on `SshPush`, and
//! `create_storage_manager`, which selects a backend from a `deploy.json`.
//!
//! Chunk c6 of the filesystem foundation build split the single relocated
//! `StorageManager` trait into the `FsBase`/`FsSnapshots` family (see
//! `hlctrl_core::fs::traits`); `create_storage_manager` now returns `Box<dyn
//! FsSnapshots>`, and every existing `crate::storage::{zfs::ZfsManager,
//! btrfs::BtrfsManager}` path in this crate still resolves exactly as
//! before.
//!
//! Chunk c7 replaced the backends' direct `output::log_*` calls with the
//! `FsObserver` seam (`hlctrl_core::fs::observer`), because those calls print
//! to stdout and `hlctrl-cli`/`hlctrl-mcp` now reach the same backends.
//! [`OutputObserver`] below is the adapter that forwards those events straight
//! back to `output::log_*`, and `create_storage_manager` attaches it to every
//! ZFS and btrfs manager it builds — so `hlctrl-deploy`'s narration is exactly
//! what it was before the seam existed.

pub mod directory;

pub use hlctrl_core::fs::observer::FsObserver;
pub use hlctrl_core::fs::traits::{FsBase, FsSnapshots};
pub use hlctrl_core::fs::{btrfs, zfs};

use std::sync::Arc;

use hlctrl_core::fs::guard::{Namespace, PathGuard};
use hlctrl_core::ssh::SshRunner;

use crate::config::{BtrfsConfig, DirectoriesConfig, ZfsConfig};
use crate::output;
use crate::ssh_push::SshPush;

/// Forwards backend progress narration to this crate's human-facing logger.
///
/// The ZFS and btrfs backends used to call `output::log_*` directly. Now that
/// they live in `hlctrl-core` — where `hlctrl-cli` and `hlctrl-mcp` can also
/// reach them, and where a `println!` would corrupt `hlctrl -o json` — they
/// emit through [`FsObserver`] instead and print nothing by default. This
/// adapter is what puts `hlctrl-deploy`'s narration back on the same three
/// `output::log_*` functions it always used, so its CLI output is unchanged.
///
/// Attached by [`create_storage_manager`]; no other crate installs it.
pub struct OutputObserver;

impl FsObserver for OutputObserver {
    fn info(&self, message: &str) {
        output::log_info(message);
    }

    fn step(&self, message: &str) {
        output::log_step(message);
    }

    fn warn(&self, message: &str) {
        output::log_warn(message);
    }
}

/// The [`PathGuard`] a deploy run's storage operations execute under.
///
/// The guard is default-deny for mutating operations, so a manager built
/// without one refuses every snapshot, rollback and destroy. The allow-list for
/// a deploy run is derived from the project's own `deploy.json`: it already
/// declares exactly which datasets and subvolumes the project owns, so that
/// declaration *is* the allow-list. There is no second place to write it and
/// therefore no way for the two to drift, and everything else on the node stays
/// out of reach for this run.
///
/// **The bound is the declaration, not operator policy.** Because the allow-list
/// is derived from the `deploy.json`, this guard cannot refuse what that file
/// declares: `{"mountpoint": "/etc"}` and `{"path": "/etc"}` each contribute
/// their own `/etc` allow entry and are permitted alike. A deploy run does not
/// read `nodes.yaml`, so a node's operator-authored `fs_rules:` block is **not
/// consulted on this path at all** — the only thing no declaration can lift is
/// [`ALWAYS_BLOCKED`], which is consulted before any configured entry. What this
/// guard therefore closes is the escape-from-declared-scope class: every target
/// a backend *derives* rather than reads off the declaration — the `.snapshots`
/// directory, the parent directory, the rollback swap artifacts — plus those
/// compiled-in blocks.
///
/// [`ALWAYS_BLOCKED`]: hlctrl_core::fs::guard::ALWAYS_BLOCKED
///
/// Every entry is contributed through the builder's **literal** constructors
/// ([`PathGuardBuilder::allow_literal`]), never the pattern ones. That is the
/// load-bearing half of this function. A `deploy.json` field holds a *value* —
/// a dataset name, a mountpoint, a subvolume path — and the component-glob
/// grammar has no escape for a literal `*`, so routing a value through
/// `allow_pattern` turns `{"mountpoint": "/**"}` into an allow over every path
/// on the node, and `{"mountpoint": "/*"}` into one over every top-level
/// directory. Either lifts default-deny wholesale and hands the run
/// `sudo chown root:root /etc` by way of a second, innocuous-looking dataset
/// entry — the exact escalation the mountpoint half of this derivation exists
/// to prevent. Under `allow_literal` those strings are rules about directories
/// actually named `**` and `*`, and nothing else. Subtree inheritance is
/// unaffected: it is a property of the rule, not of the constructor.
///
/// [`PathGuardBuilder::allow_literal`]: hlctrl_core::fs::guard::PathGuardBuilder::allow_literal
///
/// Three details of the derivation:
///
/// - A ZFS dataset contributes both its **name** (dataset namespace) and its
///   **mountpoint** (path namespace), because `prepare` evaluates the
///   mountpoint before `chown`-ing it. Both are taken exactly as declared:
///   they are what the project said it owns, not a scope derived from them, so
///   there is nothing here to widen. A `"mountpoint": "/"` is not a
///   fleet-wide rule by accident — `Pattern::literal` refuses a value that
///   normalises to the filesystem root outright, the entry is skipped, and the
///   mountpoint is then covered by nothing and refused.
/// - A btrfs subvolume contributes **itself and nothing else**.
/// - A declared directory contributes **itself**, in the path namespace. The
///   directory backend takes no snapshots, but it does `mkdir`/`chown`/`chmod`
///   each declared path, and those are mutations like any other. The entry is
///   what makes the directory backend's targets guard-evaluated on the same
///   terms as a ZFS mountpoint — not a narrowing of what a `deploy.json` may
///   declare: `{"path": "/etc"}` and `{"mountpoint": "/etc"}` are both
///   permitted, and both by the entry their own declaration contributes.
///
/// The btrfs entry used to be widened to the subvolume's **parent directory**,
/// because the rollback swap moves the live subvolume aside to `<path>.old`
/// and stages the restore at `<path>.new-<nonce>` — siblings, not descendants,
/// so an allow entry on the subvolume alone does not cover them. That widening
/// is gone. It bought authority over two names by granting every path under
/// the parent, which on a shared filesystem is every other project's subvolume;
/// and it could not be got right anyway, since `NormPath::parent()` answers
/// `None` for a depth-1 subvolume such as `/data` and the fallback then
/// silently used the subvolume itself, which covers neither sibling.
///
/// The two names are derived in `BtrfsManager` instead, from the subvolume the
/// rollback has already been permitted to destroy, and checked component-wise
/// that they really are its `.old` / `.new-<nonce>` siblings — see
/// `hlctrl_core::fs::btrfs`'s `SwapScope`. Code is the only place that
/// derivation *can* live: `<path>.new-<nonce>` is not writable as a guard
/// entry at all, because the pattern language has no partial-wildcard segment.
/// ZFS needs none of this: `zfs rollback` is in place.
///
/// An entry that is not a valid *value* for its namespace — `..`, a relative
/// mountpoint, an out-of-charset dataset component, the filesystem root — is
/// skipped rather than aborting the build. That fails closed: the object it named is then
/// covered by nothing, so the operation on it is refused with the guard's own
/// message instead of silently proceeding.
pub(crate) fn project_guard(
    zfs: Option<&ZfsConfig>,
    btrfs: Option<&BtrfsConfig>,
    dirs: Option<&DirectoriesConfig>,
) -> PathGuard {
    let mut builder = PathGuard::builder();

    if let Some(zfs) = zfs {
        for ds in &zfs.datasets {
            if let Ok(next) = builder.clone().allow_literal(Namespace::Dataset, &ds.name) {
                builder = next;
            }
            if let Ok(next) = builder
                .clone()
                .allow_literal(Namespace::Path, &ds.mountpoint)
            {
                builder = next;
            }
        }
    }

    if let Some(btrfs) = btrfs {
        for sv in &btrfs.subvolumes {
            // The subvolume itself. `Pattern::literal` splits it with
            // `NormPath`, so the entry and the targets it is matched against
            // are segmented by the same rules. Its `.snapshots/` children are
            // descendants and so already covered; its swap siblings are not,
            // and are derived in `BtrfsManager` rather than granted here. See
            // the doc comment.
            if let Ok(next) = builder.clone().allow_literal(Namespace::Path, &sv.path) {
                builder = next;
            }
        }
    }

    if let Some(dirs) = dirs {
        for dir in &dirs.paths {
            if let Ok(next) = builder.clone().allow_literal(Namespace::Path, &dir.path) {
                builder = next;
            }
        }
    }

    builder.build()
}

/// Select and construct the appropriate storage manager for `config`.
///
/// Returns `None` when the config has no storage backend configured.
/// Priority order matches the sync deployer: ZFS > btrfs > directories.
///
/// `ssh_push` is required by `DirectoryStorageManager` for `prepare()`.
/// For ZFS and btrfs, only `runner`, `host`, and `user` are used.
pub fn create_storage_manager(
    zfs: Option<&ZfsConfig>,
    btrfs: Option<&BtrfsConfig>,
    dirs: Option<&DirectoriesConfig>,
    runner: Arc<dyn SshRunner>,
    host: impl Into<String>,
    user: impl Into<String>,
    ssh_push: Option<SshPush>,
) -> Option<Box<dyn FsSnapshots>> {
    let host = host.into();
    let user = user.into();

    if let Some(zfs_config) = zfs
        && !zfs_config.datasets.is_empty()
    {
        return Some(Box::new(
            zfs::ZfsManager::new(
                runner,
                host,
                user,
                zfs_config.datasets.clone(),
                Some(zfs_config.snapshots.clone()),
            )
            .with_guard(project_guard(zfs, btrfs, dirs))
            .with_observer(Arc::new(OutputObserver)),
        ));
    }

    if let Some(btrfs_config) = btrfs
        && !btrfs_config.subvolumes.is_empty()
    {
        return Some(Box::new(
            btrfs::BtrfsManager::new(
                runner,
                host,
                user,
                btrfs_config.subvolumes.clone(),
                Some(btrfs_config.snapshots.clone()),
            )
            .with_guard(project_guard(zfs, btrfs, dirs))
            .with_observer(Arc::new(OutputObserver)),
        ));
    }

    if let Some(dirs_config) = dirs
        && !dirs_config.paths.is_empty()
        && let Some(push) = ssh_push
    {
        return Some(Box::new(
            directory::DirectoryStorageManager::new(push, dirs_config.paths.clone())
                .with_guard(project_guard(zfs, btrfs, dirs)),
        ));
    }

    None
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_core::ssh::MockSshRunner;

    use super::*;
    use crate::config::{
        BtrfsConfig, DatasetConfig, DirectoriesConfig, DirectoryConfig, SnapshotRetentionConfig,
        SubvolumeConfig, ZfsConfig,
    };

    fn ok_runner() -> Arc<MockSshRunner> {
        Arc::new(MockSshRunner::new(vec![]))
    }

    #[test]
    fn create_storage_manager_directory_only_returns_some_no_snapshot() {
        let dirs = DirectoriesConfig {
            paths: vec![DirectoryConfig {
                path: "/opt/test".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
                mode: "755".into(),
            }],
        };
        // build an SshPush around the runner
        let runner = ok_runner();
        let push = SshPush::new(
            Arc::clone(&runner) as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
            None,
            true,
        );
        let mgr = create_storage_manager(
            None,
            None,
            Some(&dirs),
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            Some(push),
        );
        assert!(mgr.is_some());
        let mgr = mgr.unwrap();
        assert!(!mgr.supports_snapshots());
    }

    #[test]
    fn create_storage_manager_zfs_returns_some_supports_snapshots() {
        use std::collections::HashMap;
        let dataset = DatasetConfig {
            name: "pool/test".into(),
            mountpoint: "/pool/test".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: HashMap::new(),
        };
        let zfs = ZfsConfig {
            datasets: vec![dataset],
            snapshots: SnapshotRetentionConfig::default(),
        };
        let runner = ok_runner();
        let mgr = create_storage_manager(
            Some(&zfs),
            None,
            None,
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
        );
        assert!(mgr.is_some());
        assert!(mgr.unwrap().supports_snapshots());
    }

    #[test]
    fn create_storage_manager_zfs_takes_precedence_over_directories() {
        use std::collections::HashMap;
        let dataset = DatasetConfig {
            name: "tank/app".into(),
            mountpoint: "/opt/test".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: HashMap::new(),
        };
        let zfs = ZfsConfig {
            datasets: vec![dataset],
            snapshots: SnapshotRetentionConfig::default(),
        };
        let dirs = DirectoriesConfig {
            paths: vec![DirectoryConfig {
                path: "/opt/test".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
                mode: "755".into(),
            }],
        };
        let runner = ok_runner();
        let push = SshPush::new(
            Arc::new(MockSshRunner::new(vec![])) as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
            None,
            true,
        );
        let mgr = create_storage_manager(
            Some(&zfs),
            None,
            Some(&dirs),
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            Some(push),
        );
        assert!(mgr.is_some());
        // ZFS takes precedence → supports snapshots
        assert!(mgr.unwrap().supports_snapshots());
    }

    #[test]
    fn create_storage_manager_btrfs_returns_some_supports_snapshots() {
        let btrfs = BtrfsConfig {
            subvolumes: vec![SubvolumeConfig {
                path: "/data/myapp".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
            }],
            snapshots: SnapshotRetentionConfig::default(),
        };
        let runner = ok_runner();
        let mgr = create_storage_manager(
            None,
            Some(&btrfs),
            None,
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
        );
        assert!(mgr.is_some());
        assert!(mgr.unwrap().supports_snapshots());
    }

    #[test]
    fn create_storage_manager_none_when_all_empty() {
        let runner = ok_runner();
        let mgr = create_storage_manager(
            None,
            None,
            None,
            runner as Arc<dyn SshRunner>,
            "host",
            "user",
            None,
        );
        assert!(mgr.is_none());
    }

    /// The adapter chunk c7 added so `hlctrl-deploy` keeps narrating through
    /// `output::log_*` after the backends moved to `hlctrl-core` and stopped
    /// calling it themselves.  Its destination is the process's real stdout
    /// and stderr, so as with `output`'s own tests this is a smoke test: it
    /// must be usable as `Arc<dyn FsObserver>` and must not panic.
    #[test]
    fn output_observer_forwards_all_three_levels_without_panicking() {
        let observer: Arc<dyn FsObserver> = Arc::new(OutputObserver);
        observer.info("info from OutputObserver");
        observer.step("step from OutputObserver");
        observer.warn("warn from OutputObserver");
    }

    // --- project_guard -----------------------------------------------------

    use hlctrl_core::fs::guard::{Operation, Target};
    use hlctrl_core::fs::path::{DatasetName, NormPath};

    fn zfs_config(name: &str, mountpoint: &str) -> ZfsConfig {
        use std::collections::HashMap;
        ZfsConfig {
            datasets: vec![DatasetConfig {
                name: name.into(),
                mountpoint: mountpoint.into(),
                owner: "deploy".into(),
                group: "deploy".into(),
                properties: HashMap::new(),
            }],
            snapshots: SnapshotRetentionConfig::default(),
        }
    }

    fn btrfs_config(path: &str) -> BtrfsConfig {
        BtrfsConfig {
            subvolumes: vec![SubvolumeConfig {
                path: path.into(),
                owner: "deploy".into(),
                group: "deploy".into(),
            }],
            snapshots: SnapshotRetentionConfig::default(),
        }
    }

    fn allows_dataset(guard: &hlctrl_core::fs::guard::PathGuard, name: &str) -> bool {
        let d = DatasetName::parse(name).unwrap();
        guard
            .evaluate(Target::Dataset(&d), Operation::Destroy)
            .is_allowed()
    }

    fn allows_path(guard: &hlctrl_core::fs::guard::PathGuard, path: &str) -> bool {
        let p = NormPath::parse(path).unwrap();
        guard
            .evaluate(Target::Path(&p), Operation::Destroy)
            .is_allowed()
    }

    /// A `<pool>/<app>` deploy dataset is the ordinary case and must be
    /// reachable; nothing else on the pool is.
    #[test]
    fn project_guard_allows_the_declared_dataset_and_its_mountpoint() {
        let zfs = zfs_config("testpool/zfs-basic", "/testpool/zfs-basic");
        let guard = project_guard(Some(&zfs), None, None);

        assert!(allows_dataset(&guard, "testpool/zfs-basic"));
        assert!(allows_dataset(&guard, "testpool/zfs-basic/nested"));
        assert!(allows_path(&guard, "/testpool/zfs-basic"));

        assert!(!allows_dataset(&guard, "testpool"));
        assert!(!allows_dataset(&guard, "testpool/other"));
        assert!(!allows_path(&guard, "/testpool/other"));
    }

    /// A declared btrfs subvolume is reachable, together with its `.snapshots/`
    /// children — which are descendants — and **nothing else**.
    ///
    /// The swap artifacts `<path>.old` / `<path>.new-<nonce>` are siblings, so
    /// they are deliberately *not* covered here: this entry used to be widened
    /// to the parent directory to reach them, which granted every path under
    /// the parent (on a shared filesystem, every other project's subvolume).
    /// `BtrfsManager` derives those two names from the subvolume instead — see
    /// its `SwapScope` — so the allow entry stays exactly what the project
    /// declared.
    #[test]
    fn project_guard_allows_the_declared_subvolume_and_not_its_siblings() {
        let btrfs = btrfs_config("/testbtrfs/btrfs-webapp");
        let guard = project_guard(None, Some(&btrfs), None);

        assert!(allows_path(&guard, "/testbtrfs/btrfs-webapp"));
        assert!(allows_path(
            &guard,
            "/testbtrfs/btrfs-webapp/.snapshots/deploy-1"
        ));

        assert!(!allows_path(&guard, "/testbtrfs/btrfs-webapp.old"));
        assert!(!allows_path(
            &guard,
            "/testbtrfs/btrfs-webapp.new-20240101T000000"
        ));
        assert!(
            !allows_path(&guard, "/testbtrfs"),
            "the parent must not be granted"
        );
        assert!(
            !allows_path(&guard, "/testbtrfs/someone-elses-app"),
            "no sibling of the subvolume is reachable"
        );
        assert!(!allows_path(&guard, "/other"));
    }

    /// A depth-1 subvolume. The old derivation walked up to the parent and
    /// fell back to the subvolume itself when `NormPath::parent()` answered
    /// `None` — which covered neither swap sibling, so it failed closed but
    /// was still wrong. With no derivation at all there is no depth to get
    /// wrong: `/data` is allowed, `/` is not, and `/data`'s siblings are not.
    #[test]
    fn project_guard_handles_a_depth_one_subvolume() {
        let btrfs = btrfs_config("/data");
        let guard = project_guard(None, Some(&btrfs), None);

        assert!(allows_path(&guard, "/data"));
        assert!(allows_path(&guard, "/data/.snapshots/deploy-1"));

        assert!(
            !allows_path(&guard, "/"),
            "walking up from a depth-1 path must never grant the filesystem root"
        );
        assert!(
            !allows_path(&guard, "/elsewhere"),
            "granting the root would have made every path on the node reachable"
        );
        assert!(!allows_path(&guard, "/data.old"));
    }

    /// A `"mountpoint": "/"` contributes nothing: `Pattern::literal` refuses a
    /// value that normalises to no components, because every entry covers its
    /// whole subtree and a root entry is therefore *every path on the node*.
    /// The entry is skipped
    /// and the mountpoint is then covered by nothing — refused, not granted.
    /// The dataset name half of the same config is unaffected.
    #[test]
    fn project_guard_refuses_a_root_mountpoint_rather_than_granting_every_path() {
        let zfs = zfs_config("testpool/zfs-basic", "/");
        let guard = project_guard(Some(&zfs), None, None);

        assert!(allows_dataset(&guard, "testpool/zfs-basic"));
        assert!(
            !allows_path(&guard, "/"),
            "a root mountpoint must not become a fleet-wide path rule"
        );
        assert!(!allows_path(&guard, "/etc"));
        assert!(!allows_path(&guard, "/testpool/zfs-basic"));
    }

    /// A bare pool-root dataset name is taken as declared. Unlike the btrfs
    /// entry it is not a *derived* scope — the project said it owns
    /// `testpool`, so `testpool` and its descendants are what it may mutate,
    /// and narrowing that here would refuse a config the deploy pipeline
    /// accepts. The blast radius is therefore whatever the `deploy.json`
    /// declares, which is where it belongs; the manager still only ever acts
    /// on the datasets in that same list.
    #[test]
    fn project_guard_takes_a_pool_root_dataset_name_as_declared() {
        let zfs = zfs_config("testpool", "/testpool");
        let guard = project_guard(Some(&zfs), None, None);

        assert!(allows_dataset(&guard, "testpool"));
        assert!(allows_dataset(&guard, "testpool/anything"));
        assert!(allows_path(&guard, "/testpool/anything"));

        assert!(
            !allows_dataset(&guard, "otherpool"),
            "the declaration is still scoped to the pool it named"
        );
        assert!(!allows_path(&guard, "/etc"));
    }

    /// Nothing declared, nothing reachable — the default posture.
    #[test]
    fn project_guard_with_no_storage_config_allows_no_mutation() {
        let guard = project_guard(None, None, None);
        assert!(!allows_dataset(&guard, "testpool/zfs-basic"));
        assert!(!allows_path(&guard, "/testbtrfs/btrfs-webapp"));
    }

    /// An entry that is not a valid pattern is skipped, which leaves it
    /// covered by nothing — refused, not silently admitted.
    #[test]
    fn project_guard_skips_a_malformed_entry_rather_than_admitting_it() {
        let zfs = zfs_config("testpool/../escape", "/testpool/../escape");
        let guard = project_guard(Some(&zfs), None, None);
        assert!(!allows_dataset(&guard, "testpool/zfs-basic"));
        assert!(!allows_path(&guard, "/testpool/zfs-basic"));
    }

    // --- metacharacters in a declared value are data, not syntax -----------

    /// The escalation this derivation's literal constructors exist to close.
    ///
    /// `ProjectConfig::validate` never inspected the character set of a
    /// mountpoint, so `{"mountpoint": "/**"}` reached `PathGuardBuilder` — and
    /// through the *pattern* constructor it parsed as a component-glob over
    /// every path on the node. A second, entirely ordinary dataset entry then
    /// had its `chown` permitted against anything at all, which is exactly
    /// what the mountpoint check exists to refuse.
    ///
    /// Read literally, `/**` is a rule about a directory named `**`.
    #[test]
    fn project_guard_does_not_let_a_glob_mountpoint_grant_the_whole_node() {
        for mountpoint in ["/**", "/*"] {
            let zfs = ZfsConfig {
                datasets: vec![
                    DatasetConfig {
                        name: "tank/app".into(),
                        mountpoint: mountpoint.into(),
                        owner: "deploy".into(),
                        group: "deploy".into(),
                        properties: std::collections::HashMap::new(),
                    },
                    DatasetConfig {
                        name: "tank/app2".into(),
                        mountpoint: "/etc".into(),
                        owner: "deploy".into(),
                        group: "deploy".into(),
                        properties: std::collections::HashMap::new(),
                    },
                ],
                snapshots: SnapshotRetentionConfig::default(),
            };
            // The second entry declares `/etc` outright, so isolate the
            // question actually under test: does the *first* entry widen?
            let zfs_alone = zfs_config("tank/app", mountpoint);
            let guard = project_guard(Some(&zfs_alone), None, None);
            assert!(
                !allows_path(&guard, "/etc"),
                "{mountpoint:?} must not become a rule over every path on the node"
            );
            assert!(
                !allows_path(&guard, "/testpool/someone-else"),
                "{mountpoint:?} must not become a rule over every path on the node"
            );
            // It is still a real, if odd, entry: the directory it names.
            assert!(allows_path(&guard, mountpoint));

            // And the full two-dataset config from the report: `/etc` is
            // reachable only because it was itself declared, never inherited
            // from the glob sibling.
            let both = project_guard(Some(&zfs), None, None);
            assert!(allows_path(&both, "/etc"));
            assert!(!allows_path(&both, "/var"));
            assert!(!allows_path(&both, "/root"));
        }
    }

    /// The btrfs half of the same shape: `/testbtrfs/*` must cover the
    /// directory literally named `*`, not every project on the filesystem.
    #[test]
    fn project_guard_does_not_let_a_glob_subvolume_grant_its_siblings() {
        let btrfs = btrfs_config("/testbtrfs/*");
        let guard = project_guard(None, Some(&btrfs), None);

        assert!(
            !allows_path(&guard, "/testbtrfs/someone-else"),
            "a '*' in a declared subvolume path must match only itself"
        );
        assert!(!allows_path(&guard, "/testbtrfs"));
        assert!(allows_path(&guard, "/testbtrfs/*"));
        assert!(allows_path(&guard, "/testbtrfs/*/nested"));
    }

    /// A dataset *name* cannot carry a `*` at all — it is outside the ZFS
    /// charset, so `DatasetName::parse` refuses it and the entry is skipped
    /// rather than compiled into a fleet-wide dataset rule.
    #[test]
    fn project_guard_skips_a_glob_dataset_name() {
        let zfs = zfs_config("**", "/testpool/app");
        let guard = project_guard(Some(&zfs), None, None);

        assert!(!allows_dataset(&guard, "testpool/zfs-basic"));
        assert!(!allows_dataset(&guard, "otherpool"));
        // The mountpoint half of the same entry is unaffected.
        assert!(allows_path(&guard, "/testpool/app"));
    }

    // --- directories ------------------------------------------------------

    /// The directory backend mutates every declared path (`mkdir`, `chown`,
    /// `chmod`), so those paths have to be in the allow-list — and nothing
    /// else does.
    #[test]
    fn project_guard_allows_the_declared_directories_and_nothing_else() {
        let dirs = DirectoriesConfig {
            paths: vec![
                DirectoryConfig {
                    path: "/tmp/test-deploy/dir-webapp".into(),
                    owner: "deploy".into(),
                    group: "deploy".into(),
                    mode: "755".into(),
                },
                DirectoryConfig {
                    path: "/root/abort-test-project-a".into(),
                    owner: "root".into(),
                    group: "root".into(),
                    mode: "755".into(),
                },
            ],
        };
        let guard = project_guard(None, None, Some(&dirs));

        assert!(allows_path(&guard, "/tmp/test-deploy/dir-webapp"));
        assert!(allows_path(
            &guard,
            "/tmp/test-deploy/dir-webapp/redis-data"
        ));
        assert!(allows_path(&guard, "/root/abort-test-project-a"));

        assert!(!allows_path(&guard, "/etc"));
        assert!(!allows_path(&guard, "/root"));
        assert!(!allows_path(&guard, "/tmp/test-deploy"));
        assert!(!allows_path(&guard, "/tmp/test-deploy/someone-else"));
    }

    /// F2: the derivation's boundary stated from the other side. Because the
    /// allow-list *is* the declaration, a `deploy.json` that declares `/etc`
    /// is permitted `/etc` — whether it writes it as a directory or as a ZFS
    /// mountpoint. The node's operator-authored `fs_rules:` is not consulted
    /// on this path; `project_guard` takes no inventory argument and there is
    /// nothing here that could refuse a declared value.
    ///
    /// Asserting it keeps the comment above honest, and makes any future
    /// decision to bound the deploy path by operator policy a deliberate,
    /// test-breaking change rather than a silent one.
    #[test]
    fn project_guard_permits_a_declared_path_however_the_config_writes_it() {
        let dirs = DirectoriesConfig {
            paths: vec![DirectoryConfig {
                path: "/etc".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
                mode: "755".into(),
            }],
        };
        assert!(allows_path(&project_guard(None, None, Some(&dirs)), "/etc"));

        let zfs = zfs_config("tank/app", "/etc");
        assert!(allows_path(&project_guard(Some(&zfs), None, None), "/etc"));
    }

    /// The one thing no declaration can lift: `ALWAYS_BLOCKED` is consulted
    /// before any configured entry, so a `deploy.json` declaring a secret
    /// path or dockerd's system subtree still gets nothing.
    #[test]
    fn project_guard_cannot_declare_its_way_past_a_compiled_in_block() {
        let dirs = DirectoriesConfig {
            paths: vec![
                DirectoryConfig {
                    path: "/run/secrets/app".into(),
                    owner: "deploy".into(),
                    group: "deploy".into(),
                    mode: "755".into(),
                },
                DirectoryConfig {
                    path: "/var/lib/docker/system/foo".into(),
                    owner: "deploy".into(),
                    group: "deploy".into(),
                    mode: "755".into(),
                },
            ],
        };
        let guard = project_guard(None, None, Some(&dirs));
        assert!(!allows_path(&guard, "/run/secrets/app"));
        assert!(!allows_path(&guard, "/var/lib/docker/system/foo"));
    }

    /// Every `deploy.json` shipped as an integration fixture must still
    /// resolve against the guard derived from it. The VM-backed suite that
    /// consumes these is `#[ignore]`d in PR CI and only runs in the release
    /// pipeline, so a guard change that refuses a fixture would otherwise stay
    /// invisible until release.
    #[test]
    fn every_integration_fixture_still_resolves_against_its_own_guard() {
        use crate::config::ProjectConfig;

        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration/fixtures");
        let mut checked = 0usize;
        let mut with_storage = 0usize;

        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.file_name().is_some_and(|n| n == "deploy.json") {
                    out.push(path);
                }
            }
        }

        let mut files = Vec::new();
        walk(&root, &mut files);
        files.sort();
        assert!(
            files.len() >= 30,
            "expected the fixture tree to hold at least 30 deploy.json files, found {}",
            files.len()
        );

        for file in &files {
            // Two kinds of file are skipped, neither of which declares
            // storage: the node-level `nodes/<node>/deploy.json` (a node
            // config, not a project one, so `deny_unknown_fields` rejects it
            // here), and `malformed-json`'s deliberately unparseable fixture.
            // 51 files, 35 project configs, 33 of them declaring storage.
            let Ok(config) = ProjectConfig::from_file(file) else {
                continue;
            };
            checked += 1;
            let guard = project_guard(
                config.zfs.as_ref(),
                config.btrfs.as_ref(),
                config.directories.as_ref(),
            );

            let mut declared = 0usize;
            if let Some(zfs) = config.zfs.as_ref() {
                for ds in &zfs.datasets {
                    declared += 1;
                    assert!(
                        allows_dataset(&guard, &ds.name),
                        "{}: dataset {:?} is refused by its own project's guard",
                        file.display(),
                        ds.name
                    );
                    assert!(
                        allows_path(&guard, &ds.mountpoint),
                        "{}: mountpoint {:?} is refused by its own project's guard",
                        file.display(),
                        ds.mountpoint
                    );
                }
            }
            if let Some(btrfs) = config.btrfs.as_ref() {
                for sv in &btrfs.subvolumes {
                    declared += 1;
                    assert!(
                        allows_path(&guard, &sv.path),
                        "{}: subvolume {:?} is refused by its own project's guard",
                        file.display(),
                        sv.path
                    );
                }
            }
            if let Some(dirs) = config.directories.as_ref() {
                for dir in &dirs.paths {
                    declared += 1;
                    assert!(
                        allows_path(&guard, &dir.path),
                        "{}: directory {:?} is refused by its own project's guard",
                        file.display(),
                        dir.path
                    );
                }
            }
            if declared > 0 {
                with_storage += 1;
            }
        }

        assert!(checked >= 30, "only {checked} fixtures parsed");
        assert!(
            with_storage >= 20,
            "only {with_storage} fixtures declared storage; the walk is probably wrong"
        );
    }
}
