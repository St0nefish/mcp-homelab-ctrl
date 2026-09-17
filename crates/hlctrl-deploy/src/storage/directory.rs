//! Directory (no-snapshot) storage backend — async port of
//! the legacy homelab-deployer `storage/directory.rs`.
//!
//! `prepare()` evaluates every declared path against the manager's
//! [`PathGuard`] and then delegates to `SshPush::prepare_directory`.
//! `snapshot`, `cleanup`, and `list_snapshots_for_prefix` are no-ops.
//! `rollback` returns `FsError::NotSupported`.
//! `supports_snapshots` returns `false`.
//!
//! This backend stays in `hlctrl-deploy` (unlike the ZFS and btrfs backends,
//! which moved to `hlctrl_core::fs`) because it is built on `SshPush`, a
//! deploy-crate type. It implements the
//! [`FsBase`](hlctrl_core::fs::traits::FsBase) /
//! [`FsSnapshots`](hlctrl_core::fs::traits::FsSnapshots) trait family
//! directly — legal under Rust's orphan rules since both traits are foreign
//! and `DirectoryStorageManager` is local — so its methods return
//! [`FsError`] instead of `DeployError`; the two carry identical display
//! text for the `NotSupported` variant this file produces, and `From<FsError>
//! for DeployError` converts at the call sites.
//!
//! `FsBase` is implemented with every accessor left at its default (`None`),
//! so `supports_snapshots()` is `false`: this backend has no real
//! snapshot/rollback capability even though it still implements
//! `FsSnapshots` for `prepare()`/`cleanup()`/etc. to be dispatched uniformly
//! alongside the ZFS and btrfs backends.

use async_trait::async_trait;
use hlctrl_core::fs::error::FsError;
use hlctrl_core::fs::guard::{Operation, PathGuard};
use hlctrl_core::fs::model::SnapshotId;
use hlctrl_core::fs::path::NormPath;
use hlctrl_core::fs::traits::{FsBase, FsSnapshots};

use crate::config::DirectoryConfig;
use crate::error::DeployError;
use crate::output;
use crate::ssh_push::SshPush;

/// Convert a `DeployError` raised by `SshPush` into the `FsError` the
/// `FsSnapshots` trait returns.
///
/// Every failure path in `SshPush::prepare_directory` — the `shell_quote`
/// calls, the `stat` probe, and the `mkdir`/`chown`/`chmod` run — produces a
/// `DeployError::Ssh`, so unwrapping the structured `SshError` back out is
/// lossless and keeps the connection-vs-remote-exit classification that
/// callers rely on. No other variant is reachable from there today; the
/// fallback arm preserves the original display text verbatim rather than
/// discarding it, should that ever change.
fn to_fs_error(e: DeployError) -> FsError {
    match e {
        DeployError::Ssh(ssh) => FsError::Ssh(ssh),
        other => FsError::NotSupported(other.to_string()),
    }
}

pub struct DirectoryStorageManager {
    push: SshPush,
    directories: Vec<DirectoryConfig>,
    /// The [`PathGuard`] `prepare()` evaluates every declared path against.
    ///
    /// Default-deny, exactly as [`ZfsManager`](hlctrl_core::fs::zfs::ZfsManager)
    /// and [`BtrfsManager`](hlctrl_core::fs::btrfs::BtrfsManager) are: a manager
    /// built without [`with_guard`](Self::with_guard) refuses every path it was
    /// handed rather than silently mutating them.
    ///
    /// This backend takes no snapshots, but `prepare()` runs `sudo mkdir -p`,
    /// `sudo chown` and `sudo chmod`, and those are mutations like any other:
    /// they go through the same check the ZFS and btrfs backends do.
    ///
    /// **What that check is, precisely.**
    /// [`create_storage_manager`](super::create_storage_manager) builds this
    /// guard with [`project_guard`](super::project_guard) over *the same*
    /// `deploy.json` storage blocks this manager was handed, and
    /// `project_guard` contributes only `allow_literal` entries. So the guard
    /// bounds a run to **the storage its own `deploy.json` declares, plus the
    /// compiled-in blocks**, and nothing narrower. It does **not** constrain
    /// what a `deploy.json` may declare: a `{"path": "/etc", "owner":
    /// "deploy"}` contributes its own `/etc` allow entry, `prepare()` permits
    /// it, and the `chown` runs — exactly as a ZFS `{"mountpoint": "/etc"}`
    /// does. A node's operator-authored `fs_rules:` is **not consulted on the
    /// deploy path at all**; a deploy run never reads the inventory.
    ///
    /// What the guard does close, and what these tests must keep it closing:
    ///
    /// - the compiled-in `ALWAYS_BLOCKED` rules (`/run/secrets/**`,
    ///   `**/docker/system/**`), which no declaration can talk its way past;
    /// - every path a backend *derives* rather than reads off the
    ///   declaration — the `.snapshots` directory, the parent directory, the
    ///   two rollback swap artifacts. That is the escape-from-declared-scope
    ///   class, and it is the one this guard exists for.
    ///
    /// Making the deploy path additionally consult the node's `fs_rules:`
    /// would be a change to the security model, not a bug fix — it is an
    /// architectural decision that has not been made, and
    /// `NodeEntry::path_guard()` has only read-path callers today.
    guard: PathGuard,
}

impl DirectoryStorageManager {
    pub fn new(push: SshPush, directories: Vec<DirectoryConfig>) -> Self {
        Self {
            push,
            directories,
            guard: PathGuard::new(),
        }
    }

    /// Attach the guard this manager's `prepare()` runs under.
    ///
    /// Mirrors `ZfsManager::with_guard` / `BtrfsManager::with_guard`;
    /// [`create_storage_manager`](super::create_storage_manager) attaches the
    /// project's own [`project_guard`](super::project_guard).
    pub fn with_guard(mut self, guard: PathGuard) -> Self {
        self.guard = guard;
        self
    }
}

/// Every narrowing accessor stays at `FsBase`'s default (`None`), so
/// `supports_snapshots()` is `false` — this backend has no real
/// snapshot/rollback capability.
impl FsBase for DirectoryStorageManager {}

#[async_trait]
impl FsSnapshots for DirectoryStorageManager {
    async fn prepare(&self) -> Result<(), FsError> {
        if self.directories.is_empty() {
            return Ok(());
        }

        // Every declared path is checked *before* the first command is built,
        // so a config naming one path this run may touch and one it may not
        // does not get half-applied: the run is refused with nothing done.
        for dir_config in &self.directories {
            let path = NormPath::parse(&dir_config.path).map_err(|e| {
                FsError::Parse(format!(
                    "directories[].path {:?} is not a usable path: {e}",
                    dir_config.path
                ))
            })?;
            self.guard.permits_path(&path, Operation::Mutate)?;
        }

        output::log_step(&format!(
            "Preparing {} directory(s)...",
            self.directories.len()
        ));

        for dir_config in &self.directories {
            self.push
                .prepare_directory(
                    &dir_config.path,
                    &dir_config.owner,
                    &dir_config.group,
                    Some(&dir_config.mode),
                )
                .await
                .map_err(to_fs_error)?;
        }

        Ok(())
    }

    async fn snapshot(&self, _prefix: &str, _build_id: &str) -> Result<Vec<SnapshotId>, FsError> {
        Ok(Vec::new())
    }

    async fn rollback(&self, _snapshot_ids: &[SnapshotId]) -> Result<(), FsError> {
        let paths: Vec<&str> = self.directories.iter().map(|d| d.path.as_str()).collect();
        let path_list = if paths.is_empty() {
            "(no directories configured)".to_string()
        } else {
            paths.join(", ")
        };
        Err(FsError::NotSupported(format!(
            "directory backend has no rollback capability; manual intervention required at: {path_list}"
        )))
    }

    async fn cleanup(&self, _prefix: &str, _keep: u32) -> Result<u32, FsError> {
        Ok(0)
    }

    fn snapshot_prefix(&self) -> &str {
        ""
    }

    async fn list_snapshots_for_prefix(&self, _prefix: &str) -> Result<Vec<SnapshotId>, FsError> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_core::error::SshError;
    use hlctrl_core::fs::model::Backend;
    use hlctrl_core::ssh::{MockSshRunner, SshOutput, SshRunner};

    use super::*;
    use crate::config::{DirectoriesConfig, DirectoryConfig};
    use crate::ssh_push::SshPush;

    /// A snapshot id built through the same guard-evaluating parse production
    /// code uses. The directory backend ignores the ids it is handed — it has
    /// no rollback capability — but the trait now types them, so the tests
    /// have to mint a real one.
    fn sid(raw: &str) -> SnapshotId {
        SnapshotId::parse(Backend::Zfs, raw, &PathGuard::new())
            .unwrap_or_else(|e| panic!("test snapshot id {raw:?} must parse: {e}"))
    }

    /// A manager wired up the way `create_storage_manager` wires one: the
    /// guard derived from the very directories it was handed. Using
    /// `project_guard` here rather than a hand-built allow-list keeps the
    /// tests honest about the *production* derivation — if that stopped
    /// contributing directory paths, every `prepare()` test below would fail.
    fn mgr(push: SshPush, directories: Vec<DirectoryConfig>) -> DirectoryStorageManager {
        let dirs = DirectoriesConfig {
            paths: directories.clone(),
        };
        DirectoryStorageManager::new(push, directories).with_guard(super::super::project_guard(
            None,
            None,
            Some(&dirs),
        ))
    }

    fn dir_config(path: &str) -> DirectoryConfig {
        DirectoryConfig {
            path: path.into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            mode: "755".into(),
        }
    }

    fn make_push(runner: Arc<MockSshRunner>) -> SshPush {
        SshPush::new(
            runner as Arc<dyn SshRunner>,
            "test-host",
            "deploy",
            None,
            None,
            true,
        )
    }

    fn stat_ok() -> Result<SshOutput, SshError> {
        Ok(SshOutput {
            stdout: "deploy\tdeploy\t755".to_string(),
            stderr: String::new(),
            exit_code: 0,
        })
    }

    fn stat_fail() -> Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "test-host".into(),
            code: 1,
            stderr: String::new(),
        })
    }

    fn mkdir_ok() -> Result<SshOutput, SshError> {
        Ok(SshOutput::ok(""))
    }

    // --- prepare ---

    #[tokio::test]
    async fn test_prepare_empty_directories_is_noop() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![]);
        let result = mgr.prepare().await;
        assert!(result.is_ok());
        assert!(runner.recorded_calls().is_empty());
    }

    #[tokio::test]
    async fn test_prepare_single_directory_creates_when_missing() {
        // stat fails → mkdir runs
        let runner = Arc::new(MockSshRunner::new(vec![stat_fail(), mkdir_ok()]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![dir_config("/opt/test")]);
        mgr.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2, "expected stat + mkdir commands");
    }

    #[tokio::test]
    async fn test_prepare_single_directory_skips_when_exists() {
        // stat succeeds → no mkdir
        let runner = Arc::new(MockSshRunner::new(vec![stat_ok()]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![dir_config("/opt/test")]);
        mgr.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 1, "expected only stat command");
    }

    #[tokio::test]
    async fn test_prepare_multiple_directories_calls_prepare_for_each() {
        // Two dirs, both exist: 2 stat calls
        let runner = Arc::new(MockSshRunner::new(vec![stat_ok(), stat_ok()]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![dir_config("/opt/a"), dir_config("/opt/b")]);
        mgr.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2, "expected one stat call per directory");
    }

    #[tokio::test]
    async fn test_prepare_mode_passthrough_to_prepare_directory() {
        // stat fails → mkdir is called; the mkdir command must contain the mode
        let custom_mode = "750";
        let runner = Arc::new(MockSshRunner::new(vec![stat_fail(), mkdir_ok()]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(
            push,
            vec![DirectoryConfig {
                path: "/opt/test".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
                mode: custom_mode.into(),
            }],
        );
        mgr.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2);
        let mkdir_cmd = &recorded[1].2;
        assert!(
            mkdir_cmd.contains(custom_mode),
            "expected mode '{custom_mode}' in mkdir cmd: {mkdir_cmd}"
        );
    }

    // --- guard ---

    /// F2: where the guard's boundary actually lies, under the production
    /// wiring — the *same* `dirs` reaching the manager and `project_guard`,
    /// which is the only wiring `create_storage_manager` produces.
    ///
    /// A declared path is covered by the allow entry that declaration itself
    /// contributes, so `{"path": "/etc"}` is **permitted** and the `chown`
    /// runs. That is not an oversight this test is papering over: the deploy
    /// path never reads the node's `fs_rules:`, so a project's declaration is
    /// its own scope, exactly as a ZFS `{"mountpoint": "/etc"}` is. The
    /// guard bounds a run to what it declared plus the compiled-in blocks —
    /// see [`DirectoryStorageManager::guard`].
    ///
    /// This asserts the permitted half so the boundary is pinned from both
    /// sides: if the deploy path is ever made to consult operator policy,
    /// this test fails and that decision has to be taken deliberately rather
    /// than arrived at.
    #[tokio::test]
    async fn prepare_permits_a_declared_path_because_the_declaration_is_the_allow_list() {
        let runner = Arc::new(MockSshRunner::new(vec![stat_ok()]));
        let push = make_push(Arc::clone(&runner));
        // Production wiring: `mgr` derives the guard from the very
        // directories the manager was handed, as `create_storage_manager`
        // does.
        let manager = mgr(push, vec![dir_config("/etc")]);

        manager
            .prepare()
            .await
            .expect("a declared path is covered by its own allow entry");
        assert_eq!(
            runner.recorded_calls().len(),
            1,
            "the declared path is prepared like any other: {:?}",
            runner.recorded_calls()
        );
    }

    /// The refusal that production *does* produce: a path outside what this
    /// project declared. `project_guard` is default-deny, so a path the
    /// `deploy.json` never named is covered by nothing — which is the
    /// escape-from-declared-scope case the guard exists for. Nothing may be
    /// sent.
    #[tokio::test]
    async fn prepare_refuses_a_path_outside_the_declared_storage() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        // The guard the project's own `deploy.json` derives...
        let declared = DirectoriesConfig {
            paths: vec![dir_config("/opt/myapp")],
        };
        // ...against a path the backend reached for without declaring it.
        // `prepare()` only ever sees declared paths, so this stands in for
        // every *derived* target — the `.snapshots` directory, the parent,
        // the rollback swap artifacts — that a backend computes rather than
        // reads off the declaration.
        let manager = DirectoryStorageManager::new(push, vec![dir_config("/opt/someone-else")])
            .with_guard(super::super::project_guard(None, None, Some(&declared)));

        let err = manager.prepare().await.unwrap_err();
        assert!(
            matches!(err, FsError::Denied(_)),
            "expected FsError::Denied, got: {err:?}"
        );
        assert!(
            runner.recorded_calls().is_empty(),
            "a refused path must not reach the node at all: {:?}",
            runner.recorded_calls()
        );
    }

    /// A manager built without `with_guard` is default-deny, exactly as the
    /// ZFS and btrfs managers are — being snapshot-less is not a reason to
    /// mutate the filesystem unchecked.
    #[tokio::test]
    async fn prepare_without_a_guard_refuses_everything() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let manager = DirectoryStorageManager::new(push, vec![dir_config("/opt/test")]);

        let err = manager.prepare().await.unwrap_err();
        assert!(
            matches!(err, FsError::Denied(_)),
            "expected FsError::Denied, got: {err:?}"
        );
        assert!(runner.recorded_calls().is_empty());
    }

    /// The check runs over *every* declared path before the first command is
    /// built, so a config mixing one permitted and one refused path is
    /// refused whole rather than half-applied.
    ///
    /// Wired as production wires it — one `dirs` for both manager and guard —
    /// so the refusal has to come from something a declaration cannot lift.
    /// `/run/secrets/app` is that: compiled-in, and declared right alongside
    /// the path that would otherwise be prepared.
    #[tokio::test]
    async fn prepare_refuses_the_whole_run_rather_than_half_applying_it() {
        let runner = Arc::new(MockSshRunner::new(vec![stat_ok(), stat_ok()]));
        let push = make_push(Arc::clone(&runner));
        let manager = mgr(
            push,
            vec![dir_config("/opt/myapp"), dir_config("/run/secrets/app")],
        );

        let err = manager.prepare().await.unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
        assert!(
            runner.recorded_calls().is_empty(),
            "the permitted path must not be applied either: {:?}",
            runner.recorded_calls()
        );
    }

    /// The guarantee that survives F2: `/run/secrets` is compiled in as
    /// unreachable, so no `deploy.json` can declare its way to it even though
    /// `project_guard` derives its whole allow-list from that same file.
    ///
    /// Wired exactly as `create_storage_manager` wires it — the same `dirs`
    /// reaching the manager and the guard — so this is the production path,
    /// not a constructed one.
    #[tokio::test]
    async fn prepare_refuses_a_hardcoded_block_even_when_declared() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let manager = mgr(push, vec![dir_config("/run/secrets/app")]);

        let err = manager.prepare().await.unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
        assert!(runner.recorded_calls().is_empty());
    }

    /// The other compiled-in block, on the same terms: dockerd's system
    /// subtree is unreachable however it is declared.
    #[tokio::test]
    async fn prepare_refuses_the_docker_system_block_even_when_declared() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let manager = mgr(push, vec![dir_config("/var/lib/docker/system/foo")]);

        let err = manager.prepare().await.unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "got: {err:?}");
        assert!(runner.recorded_calls().is_empty());
    }

    // --- no-op methods ---

    #[tokio::test]
    async fn test_snapshot_returns_empty_vec() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![]);
        let result = mgr.snapshot("pre", "build-1").await.unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_rollback_returns_err_with_no_directories() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![]);
        let err = mgr.rollback(&[]).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no rollback capability"),
            "expected 'no rollback capability' in: {msg}"
        );
    }

    #[tokio::test]
    async fn test_rollback_returns_err_with_directory_path() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![dir_config("/opt/myapp")]);
        let err = mgr.rollback(&[sid("tank/app@snap-1")]).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("/opt/myapp"),
            "expected path '/opt/myapp' in error message: {msg}"
        );
        assert!(
            msg.contains("no rollback capability"),
            "expected 'no rollback capability' in: {msg}"
        );
    }

    /// rollback must return the NotSupported variant, not Deployment.
    #[tokio::test]
    async fn test_rollback_returns_not_supported_variant() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![dir_config("/opt/myapp")]);
        let err = mgr.rollback(&[]).await.unwrap_err();
        match err {
            FsError::NotSupported(_) => {}
            other => panic!("expected FsError::NotSupported, got: {other:?}"),
        }
    }

    /// The relocated trait returns `FsError`, but callers in `deployment.rs`
    /// and `cli.rs` still surface `DeployError`. The conversion must keep both
    /// the variant and the message the old inherent error carried.
    #[tokio::test]
    async fn test_rollback_error_converts_to_deploy_not_supported_verbatim() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![dir_config("/opt/myapp")]);
        let err = mgr.rollback(&[]).await.unwrap_err();
        let fs_text = err.to_string();
        let converted: DeployError = err.into();
        assert!(
            matches!(converted, DeployError::NotSupported(_)),
            "expected DeployError::NotSupported, got: {converted:?}"
        );
        assert_eq!(converted.to_string(), fs_text);
        assert!(converted.to_string().contains("/opt/myapp"));
    }

    /// `to_fs_error` must unwrap `DeployError::Ssh` back to the structured
    /// `SshError`, so the connection-vs-remote-exit distinction survives.
    #[test]
    fn test_to_fs_error_preserves_ssh_variant() {
        let e = DeployError::Ssh(SshError::Connection {
            node: "test-host".into(),
            message: "refused".into(),
        });
        match to_fs_error(e) {
            FsError::Ssh(SshError::Connection { node, message }) => {
                assert_eq!(node, "test-host");
                assert_eq!(message, "refused");
            }
            other => panic!("expected FsError::Ssh(Connection), got: {other:?}"),
        }

        let e = DeployError::Ssh(SshError::RemoteExit {
            node: "test-host".into(),
            code: 1,
            stderr: "boom".into(),
        });
        assert!(
            matches!(to_fs_error(e), FsError::Ssh(SshError::RemoteExit { .. })),
            "RemoteExit must not be flattened into a message"
        );
    }

    /// A non-SSH `DeployError` is unreachable from `prepare_directory` today,
    /// but if one ever appears its message must not be dropped.
    #[test]
    fn test_to_fs_error_fallback_keeps_original_text() {
        let e = DeployError::Deployment("something odd".into());
        let text = e.to_string();
        let converted = to_fs_error(e);
        assert!(
            converted.to_string().contains(&text),
            "original text lost: {converted}"
        );
    }

    /// A failed `prepare()` must surface the SSH failure, not swallow it.
    #[tokio::test]
    async fn test_prepare_propagates_connection_failure_as_fs_ssh() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Connection {
            node: "test-host".into(),
            message: "refused".into(),
        })]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![dir_config("/opt/test")]);
        let err = mgr.prepare().await.unwrap_err();
        assert!(
            matches!(err, FsError::Ssh(SshError::Connection { .. })),
            "expected FsError::Ssh(Connection), got: {err:?}"
        );
    }

    #[tokio::test]
    async fn test_cleanup_returns_zero() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![]);
        let count = mgr.cleanup("pre", 5).await.unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn test_supports_snapshots_returns_false() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![]);
        assert!(!mgr.supports_snapshots());
    }

    #[tokio::test]
    async fn test_snapshot_prefix_returns_empty_string() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![]);
        assert_eq!(mgr.snapshot_prefix(), "");
    }

    /// The directory backend has no real snapshot capability, so it must not
    /// narrow to `FsSnapshots` via `as_snapshots()` even though it
    /// implements the trait for `prepare()`/`cleanup()`/etc. dispatch —
    /// `supports_snapshots()` relies on this to default to `false`.
    #[test]
    fn test_as_snapshots_returns_none() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![]);
        assert!(mgr.as_snapshots().is_none());
    }

    #[test]
    fn test_as_zfs_and_as_btrfs_return_none() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let push = make_push(Arc::clone(&runner));
        let mgr = mgr(push, vec![]);
        assert!(mgr.as_zfs().is_none());
        assert!(mgr.as_btrfs().is_none());
    }
}
