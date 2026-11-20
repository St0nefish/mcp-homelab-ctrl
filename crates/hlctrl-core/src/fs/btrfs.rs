//! The btrfs backend handle.
//!
//! [`BtrfsManager`] binds one node (a runner, a host and a user) to the
//! [`PathGuard`] every btrfs operation consults. Its one
//! surface is the read-only [`BtrfsExtras`] enumeration, and every method of
//! that is a call to the node's helper; the manager builds no command of its
//! own.

use crate::caller::CallerRole;
use hlctrl_priv::proto::role::Role;
use std::sync::Arc;

use async_trait::async_trait;

use hlctrl_priv::proto::btrfs_ops::{
    BtrfsFilesystems, BtrfsSubvolumeShow, BtrfsSubvolumeShowParams, BtrfsSubvolumes,
    BtrfsSubvolumesParams, BtrfsUsage, BtrfsUsageParams,
};
use hlctrl_priv::proto::ops::NoParams;
use hlctrl_priv::proto::types::PathRef;

use crate::error::HlError;
use crate::fs::btrfs_extras::{FilesystemShow, FilesystemUsage, SubvolumeInfo, SubvolumeList};
use crate::fs::error::FsError;
use crate::fs::guard::{Operation, PathGuard, Target};
use crate::fs::path::NormPath;
use crate::fs::traits::{BtrfsExtras, FsBase};
use crate::priv_client::PrivClient;
use crate::ssh::SshRunner;

pub struct BtrfsManager {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    /// Consulted by every enumeration. [`PathGuard::new()`] — the default — is
    /// unconfigured: reads are broad and every mutating operation is refused.
    guard: PathGuard,
    /// Who this manager's mutations are made for.
    caller: CallerRole,
}

impl BtrfsManager {
    pub fn new(
        runner: Arc<dyn SshRunner>,
        host: impl Into<String>,
        user: impl Into<String>,
        caller: CallerRole,
    ) -> Self {
        Self {
            runner,
            host: host.into(),
            user: user.into(),
            guard: PathGuard::new(),
            caller,
        }
    }

    /// The wire role of this manager's mutations: no subvolume op is
    /// addressed by project, so a tenant is confined to none.
    pub(crate) fn role(&self) -> Role {
        self.caller.role_outside_projects()
    }

    /// Install this manager's [`PathGuard`].
    ///
    /// Without one, the default is default-deny: nothing is allow-listed, so
    /// every mutating operation is refused. The allow/block entries come from
    /// the node policy's `fs` table (`/etc/hlctrl/policy.yaml`).
    #[must_use]
    pub fn with_guard(mut self, guard: PathGuard) -> Self {
        self.guard = guard;
        self
    }
}
/// Read-only enumeration: the [`BtrfsExtras`] half of this backend, and what
/// [`FsBase::as_btrfs`] narrows to.
///
/// Every method is one node-helper op (§11.7 of
/// `docs/decisions/node-privileged-helper.md`): `btrfs.filesystems`,
/// `btrfs.usage`, `btrfs.subvolumes` and `btrfs.subvolume_show`. The helper
/// runs `btrfs` as root and parses its output; nothing here builds a command
/// or reads btrfs text. Paths reach the helper as a `PathRef` (a policy root
/// and a path beneath it), from the node policy's roots.
///
/// The controller's guard still runs first, as an early error under
/// [`Operation::Enumerate`]: for the enumerations (`filesystem_usage`,
/// `list_subvolumes`) a denied mount or path is skipped, never an error, and
/// costs no call. The helper applies the node's own path policy again; a
/// mount or path it refuses (`denied`), or one that lies beneath no policy
/// root, is skipped the same way. `subvolume_show` answers about one path,
/// so for it each of those is an error instead (a skip would read as "not a
/// subvolume"). Every other failure is wrapped with
/// [`FsError::btrfs_call`], which keeps the cause's class — a node that is
/// down is still `unreachable`.
///
/// See [`crate::fs::btrfs_extras`] for the result types and the
/// capability-honesty notes (no per-subvolume space accounting without
/// qgroups, no ZFS-clone-origin reading of `Parent UUID`). The trait is
/// deliberately narrower than `ZfsExtras` — btrfs has no user properties and
/// no holds, so it declares no `get_properties` or `list_holds` rather than
/// stubbing them out with `NotSupported`.
#[async_trait]
impl BtrfsExtras for BtrfsManager {
    /// `btrfs.filesystems` — every btrfs filesystem the node knows about.
    ///
    /// Takes no path argument, so there is nothing here for the path guard
    /// to evaluate; every filesystem the helper reports is returned.
    async fn filesystem_show(&self) -> Result<FilesystemShow, FsError> {
        let filesystems = self
            .helper()
            .call::<BtrfsFilesystems>(&NoParams {})
            .await
            .map_err(|e| FsError::btrfs_call("list btrfs filesystems", e))?;
        Ok(filesystems.into())
    }

    /// `btrfs.usage` — whole-filesystem space accounting for the filesystem
    /// mounted at `mount`. A denied mount is skipped (`Ok(None)`).
    ///
    /// This is filesystem-level usage, a different thing from per-subvolume
    /// usage — see [`crate::fs::btrfs_extras`]'s module docs.
    async fn filesystem_usage(&self, mount: &str) -> Result<Option<FilesystemUsage>, FsError> {
        let mount_norm = NormPath::parse(mount)?;
        if !self.guard.permits_path(&mount_norm, Operation::Enumerate)? {
            return Ok(None);
        }
        let context = format!("filesystem usage for {mount}");
        let client = self.helper();
        let Some(mount) = self.path_ref(&client, &mount_norm, &context).await? else {
            return Ok(None);
        };
        skip_denied(
            client
                .call::<BtrfsUsage>(&BtrfsUsageParams {
                    mount,
                    role: self.role(),
                })
                .await,
        )
        .map(|usage| usage.map(Into::into))
        .map_err(|e| FsError::btrfs_call(context, e))
    }

    /// `btrfs.subvolumes` — every subvolume below `mount`, at any depth,
    /// with paths relative to `mount`.
    ///
    /// `mount` itself is guard-evaluated first; if it is denied, no call is
    /// made and an empty, fully-hidden [`SubvolumeList`] is returned. Each
    /// entry's absolute path is then guard-evaluated under
    /// [`Operation::Enumerate`] — a denied entry is dropped and counted in
    /// [`SubvolumeList::hidden`], together with the rows the node's own
    /// policy dropped. Per-subvolume `used`/`avail` are always `None`; see the
    /// module docs on qgroups.
    async fn list_subvolumes(&self, mount: &str) -> Result<SubvolumeList, FsError> {
        let mount_norm = NormPath::parse(mount)?;
        let mut filter = self.guard.enumeration();
        // A mount the node cannot name, or refuses, is hidden like a mount
        // the controller's guard refuses.
        let hidden_mount = |filter: &crate::fs::guard::EnumerationFilter<'_>| SubvolumeList {
            entries: Vec::new(),
            hidden: filter.hidden() + 1,
        };
        if !filter.admit(Target::Path(&mount_norm)) {
            return Ok(SubvolumeList {
                entries: Vec::new(),
                hidden: filter.hidden(),
            });
        }
        let context = format!("list subvolumes under {mount}");
        let client = self.helper();
        let Some(mount_ref) = self.path_ref(&client, &mount_norm, &context).await? else {
            return Ok(hidden_mount(&filter));
        };
        let Some(listed) = skip_denied(
            client
                .call::<BtrfsSubvolumes>(&BtrfsSubvolumesParams {
                    mount: mount_ref,
                    role: self.role(),
                })
                .await,
        )
        .map_err(|e| FsError::btrfs_call(&context, e))?
        else {
            return Ok(hidden_mount(&filter));
        };

        let mut entries = Vec::new();
        for subvolume in listed.subvolumes {
            let Ok(abs) = NormPath::parse(&format!("{mount_norm}/{}", subvolume.rel_path)) else {
                // Not a guard denial — a path that does not parse — so it is
                // skipped without affecting the hidden count, which is
                // specifically about denied entries.
                continue;
            };
            if filter.admit(Target::Path(&abs)) {
                entries.push(subvolume.into());
            }
        }
        Ok(SubvolumeList {
            entries,
            hidden: filter.hidden() + listed.hidden as usize,
        })
    }

    /// `btrfs.subvolume_show` — the key/value block for one subvolume, or
    /// `None` only when the helper says `path` is not a subvolume. Unlike
    /// the enumerations, a path that cannot be asked about is an error, not
    /// skipped: a denied path (by the controller's guard, no call made, or
    /// by the helper) is [`FsError::Denied`] or the helper's `denied`, and a
    /// path beneath no policy root is [`FsError::Denied`], so `None` never
    /// stands for "could not tell".
    async fn subvolume_show(&self, path: &str) -> Result<Option<SubvolumeInfo>, FsError> {
        let path_norm = NormPath::parse(path)?;
        if !self.guard.permits_path(&path_norm, Operation::Enumerate)? {
            return Err(FsError::Denied(format!(
                "{path_norm} is not reachable under this node's filesystem rules"
            )));
        }
        let context = format!("show subvolume {path}");
        let client = self.helper();
        let Some(path) = self.path_ref(&client, &path_norm, &context).await? else {
            return Err(FsError::Denied(format!(
                "{path_norm} lies beneath none of the node's policy roots"
            )));
        };
        client
            .call::<BtrfsSubvolumeShow>(&BtrfsSubvolumeShowParams {
                path,
                role: self.role(),
            })
            .await
            .map(|info| info.map(Into::into))
            .map_err(|e| FsError::btrfs_call(context, e))
    }
}

impl BtrfsManager {
    /// The node helper's client for this manager's node.
    pub(crate) fn helper(&self) -> PrivClient {
        self.runner.priv_client(&self.host, &self.user)
    }

    /// `path` as the helper names it for a read, from the node policy's
    /// roots: a root itself is `rel: "."` (so a `docker_root` that is a
    /// policy root is still reported); `None` when it lies beneath no root,
    /// where the helper can reach nothing — an enumeration skips it.
    async fn path_ref(
        &self,
        client: &PrivClient,
        path: &NormPath,
        context: &str,
    ) -> Result<Option<PathRef>, FsError> {
        let policy = client
            .policy()
            .await
            .map_err(|e| FsError::btrfs_call(context, e))?;
        skip_denied(policy.path_ref_for_read(path)).map_err(|e| FsError::btrfs_call(context, e))
    }
}

/// An enumeration skips what a path policy refuses: `denied` becomes `None`,
/// every other outcome is kept.
fn skip_denied<T>(result: Result<T, HlError>) -> Result<Option<T>, HlError> {
    match result {
        Ok(v) => Ok(Some(v)),
        Err(HlError::Denied { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Narrowing for [`BtrfsManager`]: it is the [`BtrfsExtras`] backend.
impl FsBase for BtrfsManager {
    fn as_btrfs(&self) -> Option<&dyn BtrfsExtras> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::error::SshError;
    use crate::fs::guard::Namespace;
    use crate::remote_cmd::RemoteCmd;

    /// A guard that allows everything under `/data`, with `/data/blocked`
    /// blocked inside that allow to exercise a block overriding an allowing
    /// ancestor. Everything else is refused simply because nothing allows it.
    fn test_guard() -> PathGuard {
        PathGuard::builder()
            .allow(Namespace::Path, "/data")
            .unwrap()
            .block(Namespace::Path, "/data/blocked")
            .unwrap()
            .build()
    }

    /// Structural guard covering all of this file: no line of code here may
    /// write to stdout, which `hlctrl -o json` owns. Doc and `//` comments are
    /// exempt — they discuss the ban.
    #[test]
    fn source_has_no_stdout_writes_outside_comments() {
        let banned = [
            concat!("print", "ln!("),
            concat!("print", "!("),
            concat!("output::", "log_"),
            concat!("io::", "stdout"),
        ];
        for (n, line) in include_str!("btrfs.rs").lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            for needle in banned {
                assert!(
                    !code.contains(needle),
                    "fs/btrfs.rs:{} writes to stdout ({needle}): {code}",
                    n + 1
                );
            }
        }
    }

    // ── btrfs extras: filesystem_show / filesystem_usage / list_subvolumes /
    //    subvolume_show, over the node helper ─────────────────────────────────

    mod extras {
        use super::*;
        use crate::priv_client::testing::{FakeHelper, policy};
        use crate::priv_client::{HelloCell, PolicyCell, PrivTransport};
        use hlctrl_priv::policy::schema::FsSection;
        use hlctrl_priv::proto::btrfs_ops::{
            BtrfsDevice, BtrfsFilesystem, BtrfsSubvolume, BtrfsSubvolumeInfo,
            BtrfsSubvolumesResult, BtrfsUsageResult,
        };
        use hlctrl_priv::proto::method::Method;
        use hlctrl_priv::proto::{ErrorKind, HelperError};

        /// A helper whose node policy has one root, `data` at `/data`, with
        /// `/data/blocked` blocked — the same shape as [`test_guard`].
        fn helper() -> FakeHelper {
            let h = FakeHelper::new();
            h.with_policy(policy(
                &[("data", "/data", false)],
                FsSection {
                    allow_paths: vec!["/data/**".into()],
                    block_paths: vec!["/data/blocked/**".into()],
                    ..FsSection::default()
                },
            ));
            h
        }

        fn mgr_on(h: &FakeHelper) -> BtrfsManager {
            BtrfsManager::new(
                Arc::new(h.clone()) as Arc<dyn SshRunner>,
                "host",
                "hlctrl",
                crate::caller::CallerRole::Admin,
            )
            .with_guard(test_guard())
        }

        fn denied() -> HelperError {
            HelperError::new(ErrorKind::Denied, "refused by the node policy")
                .with("rule", "block_paths")
        }

        // --- filesystem_show ---

        #[tokio::test]
        async fn filesystem_show_maps_the_helpers_filesystems() {
            let h = helper();
            h.on::<BtrfsFilesystems, _>(|NoParams {}| {
                Ok(vec![BtrfsFilesystem {
                    label: Some("pool".into()),
                    uuid: "uuid-1".into(),
                    total_devices: Some(1),
                    bytes_used: Some(100),
                    devices: vec![BtrfsDevice {
                        devid: 1,
                        size: 200,
                        used: 100,
                        path: "/dev/sda".into(),
                        missing: false,
                    }],
                }])
            });
            let result = mgr_on(&h).filesystem_show().await.unwrap();
            assert_eq!(result.filesystems.len(), 1);
            assert_eq!(result.filesystems[0].uuid, "uuid-1");
            assert_eq!(result.filesystems[0].devices[0].path, "/dev/sda");
            assert_eq!(result.filesystems[0].device_size_total(), Some(200));
            assert_eq!(h.methods(), [Method::BtrfsFilesystems]);
        }

        #[tokio::test]
        async fn filesystem_show_with_no_filesystems_is_empty_not_an_error() {
            let h = helper();
            h.on::<BtrfsFilesystems, _>(|NoParams {}| Ok(vec![]));
            let result = mgr_on(&h).filesystem_show().await.unwrap();
            assert!(result.filesystems.is_empty());
        }

        /// A helper failure keeps its kind and data through `FsError` into
        /// `HlError`, with what was being attempted added to it.
        #[tokio::test]
        async fn filesystem_show_keeps_a_helper_failure_whole() {
            let h = helper();
            h.on::<BtrfsFilesystems, _>(|NoParams {}| {
                Err(HelperError::new(ErrorKind::CommandFailed, "btrfs failed").with("exit_code", 1))
            });
            let err = mgr_on(&h).filesystem_show().await.unwrap_err();
            assert!(
                matches!(err, FsError::Helper { label: "Btrfs", .. }),
                "{err:?}"
            );
            match HlError::from(err) {
                HlError::Helper { node, error } => {
                    assert_eq!(node, "host");
                    assert_eq!(error.kind, ErrorKind::CommandFailed);
                    assert_eq!(error.data.get("exit_code"), Some(&serde_json::json!(1)));
                    assert!(
                        error.message.contains("list btrfs filesystems"),
                        "{}",
                        error.message
                    );
                }
                other => panic!("expected helper, got {other:?}"),
            }
        }

        // --- filesystem_usage ---

        #[tokio::test]
        async fn filesystem_usage_names_the_mount_by_its_policy_root() {
            let h = helper();
            h.on::<BtrfsUsage, _>(|_p: BtrfsUsageParams| {
                Ok(BtrfsUsageResult {
                    device_size: Some(100),
                    used: Some(50),
                    free_estimated: None,
                })
            });
            let usage = mgr_on(&h)
                .filesystem_usage("/data/my app")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(usage.device_size, Some(100));
            assert_eq!(usage.used, Some(50));
            assert_eq!(usage.free_estimated, None);
            let calls = h.calls_of(Method::BtrfsUsage);
            assert_eq!(calls.len(), 1);
            // A value is a typed field, never part of a command line.
            assert_eq!(
                calls[0].params,
                serde_json::json!({"mount": {"root": "data", "rel": "my app"}, "role": "admin"})
            );
        }

        /// A mount that is a policy root itself (`docker_root` equal to a
        /// root) is named `rel: "."`, not skipped.
        #[tokio::test]
        async fn a_mount_that_is_a_policy_root_is_named_by_dot() {
            let h = helper();
            h.on::<BtrfsUsage, _>(|_p: BtrfsUsageParams| Ok(BtrfsUsageResult::default()));
            h.on::<BtrfsSubvolumeShow, _>(|_p: BtrfsSubvolumeShowParams| Ok(None));
            let m = mgr_on(&h);
            assert!(m.filesystem_usage("/data").await.unwrap().is_some());
            assert_eq!(m.subvolume_show("/data").await.unwrap(), None);
            let root = serde_json::json!({"root": "data", "rel": "."});
            assert_eq!(
                h.calls_of(Method::BtrfsUsage)[0].params,
                serde_json::json!({ "mount": root, "role": "admin" })
            );
            assert_eq!(
                h.calls_of(Method::BtrfsSubvolumeShow)[0].params,
                serde_json::json!({ "path": root, "role": "admin" })
            );
        }

        #[tokio::test]
        async fn filesystem_usage_denied_mount_skips_without_a_call() {
            let h = helper();
            // A block entry applies to every operation, Enumerate included.
            let result = mgr_on(&h)
                .filesystem_usage("/data/blocked/x")
                .await
                .unwrap();
            assert!(
                result.is_none(),
                "a denied mount must be skipped, not errored"
            );
            assert!(
                h.methods().is_empty(),
                "a denied mount must never reach the node"
            );
        }

        /// A mount under no root of the node's policy cannot be named to the
        /// helper; an enumeration skips it rather than failing the report.
        #[tokio::test]
        async fn filesystem_usage_of_a_mount_under_no_root_is_skipped() {
            let h = helper();
            let result = mgr_on(&h).filesystem_usage("/srv/x").await.unwrap();
            assert!(result.is_none());
            assert!(h.methods().is_empty());
        }

        #[tokio::test]
        async fn filesystem_usage_refused_by_the_node_is_skipped() {
            let h = helper();
            h.on::<BtrfsUsage, _>(|_p: BtrfsUsageParams| Err(denied()));
            let result = mgr_on(&h).filesystem_usage("/data/app").await.unwrap();
            assert!(result.is_none());
        }

        // --- list_subvolumes ---

        fn subvolume(id: u64, rel_path: &str) -> BtrfsSubvolume {
            BtrfsSubvolume {
                id,
                generation: 42,
                top_level: 5,
                rel_path: rel_path.into(),
            }
        }

        #[tokio::test]
        async fn list_subvolumes_maps_entries_relative_to_the_mount() {
            let h = helper();
            h.on::<BtrfsSubvolumes, _>(|_p: BtrfsSubvolumesParams| {
                Ok(BtrfsSubvolumesResult {
                    subvolumes: vec![subvolume(258, "myapp"), subvolume(259, "otherapp ")],
                    hidden: 0,
                    unreadable: 0,
                })
            });
            let result = mgr_on(&h).list_subvolumes("/data/vol").await.unwrap();
            assert_eq!(result.entries.len(), 2);
            assert_eq!(result.entries[0].id, 258);
            assert_eq!(result.entries[0].path, "myapp");
            // Every byte of a name is data: a trailing space survives.
            assert_eq!(result.entries[1].path, "otherapp ");
            assert_eq!(result.entries[0].used, None);
            assert_eq!(result.entries[0].avail, None);
            assert_eq!(result.hidden, 0);
            assert_eq!(
                h.calls_of(Method::BtrfsSubvolumes)[0].params,
                serde_json::json!({"mount": {"root": "data", "rel": "vol"}, "role": "admin"})
            );
        }

        /// A dockerd-owned subvolume is dropped by the controller's guard and
        /// counted, together with the rows the node's policy hid — never an
        /// error for the whole listing (`Operation::Enumerate`'s skip).
        #[tokio::test]
        async fn list_subvolumes_counts_both_policies_hidden_rows() {
            let h = helper();
            h.on::<BtrfsSubvolumes, _>(|_p: BtrfsSubvolumesParams| {
                Ok(BtrfsSubvolumesResult {
                    subvolumes: vec![
                        subvolume(258, "myapp"),
                        subvolume(259, "docker/system/abcdef"),
                    ],
                    hidden: 2,
                    unreadable: 0,
                })
            });
            let result = mgr_on(&h).list_subvolumes("/data/vol").await.unwrap();
            assert_eq!(
                result.entries.len(),
                1,
                "only the non-dockerd entry survives"
            );
            assert_eq!(result.entries[0].path, "myapp");
            assert_eq!(result.hidden, 3, "one hidden here, two on the node");
        }

        #[tokio::test]
        async fn list_subvolumes_empty_is_empty_not_an_error() {
            let h = helper();
            h.on::<BtrfsSubvolumes, _>(|_p: BtrfsSubvolumesParams| {
                Ok(BtrfsSubvolumesResult::default())
            });
            let result = mgr_on(&h).list_subvolumes("/data/vol").await.unwrap();
            assert!(result.entries.is_empty());
            assert_eq!(result.hidden, 0);
        }

        #[tokio::test]
        async fn list_subvolumes_denied_mount_is_hidden_without_a_call() {
            let h = helper();
            let result = mgr_on(&h).list_subvolumes("/data/blocked/x").await.unwrap();
            assert!(result.entries.is_empty());
            assert_eq!(result.hidden, 1);
            assert!(
                h.methods().is_empty(),
                "a denied mount must never reach the node"
            );
        }

        #[tokio::test]
        async fn list_subvolumes_of_a_mount_the_node_refuses_is_hidden() {
            let h = helper();
            h.on::<BtrfsSubvolumes, _>(|_p: BtrfsSubvolumesParams| Err(denied()));
            let result = mgr_on(&h).list_subvolumes("/data/vol").await.unwrap();
            assert!(result.entries.is_empty());
            assert_eq!(result.hidden, 1);
        }

        // --- subvolume_show ---

        #[tokio::test]
        async fn subvolume_show_maps_and_never_conflates_parent_uuid_with_a_clone_origin() {
            let h = helper();
            h.on::<BtrfsSubvolumeShow, _>(|_p: BtrfsSubvolumeShowParams| {
                Ok(Some(BtrfsSubvolumeInfo {
                    uuid: "snap-uuid".into(),
                    name: Some("deploy-abc-1".into()),
                    parent_uuid: Some("source-subvol-uuid".into()),
                    received_uuid: None,
                    creation_time: None,
                    subvolume_id: Some(300),
                    generation: None,
                    parent_id: None,
                    top_level_id: None,
                    flags: None,
                }))
            });
            let info = mgr_on(&h)
                .subvolume_show("/data/myapp/.snapshots/deploy-abc-1")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(info.uuid.as_deref(), Some("snap-uuid"));
            // The raw `Parent UUID` field, not a ZFS-style clone origin — the
            // type carries no separate "origin" concept, which is the point.
            assert_eq!(info.parent_uuid.as_deref(), Some("source-subvol-uuid"));
            assert_eq!(
                h.calls_of(Method::BtrfsSubvolumeShow)[0].params,
                serde_json::json!({"path": {"root": "data", "rel": "myapp/.snapshots/deploy-abc-1"}, "role": "admin"})
            );
        }

        #[tokio::test]
        async fn subvolume_show_of_a_path_that_is_not_a_subvolume_is_none() {
            let h = helper();
            h.on::<BtrfsSubvolumeShow, _>(|_p: BtrfsSubvolumeShowParams| Ok(None));
            assert_eq!(
                mgr_on(&h).subvolume_show("/data/myapp").await.unwrap(),
                None
            );
        }

        /// A denied path is an error, never `None` ("not a subvolume"), and
        /// never reaches the node.
        #[tokio::test]
        async fn subvolume_show_of_a_denied_path_is_an_error_without_a_call() {
            let h = helper();
            let e = mgr_on(&h)
                .subvolume_show("/data/blocked/x")
                .await
                .unwrap_err();
            assert!(matches!(e, FsError::Denied(_)), "{e:?}");
            assert!(
                h.methods().is_empty(),
                "a denied path must never reach the node"
            );
        }

        /// A path under no policy root cannot be asked about: an error, not
        /// "not a subvolume".
        #[tokio::test]
        async fn subvolume_show_of_a_path_under_no_root_is_an_error() {
            let h = helper();
            let e = mgr_on(&h).subvolume_show("/srv/x").await.unwrap_err();
            assert!(matches!(e, FsError::Denied(_)), "{e:?}");
            assert!(h.methods().is_empty());
        }

        /// The helper's refusal is an error that keeps its class, not `None`.
        #[tokio::test]
        async fn subvolume_show_refused_by_the_node_is_an_error() {
            let h = helper();
            h.on::<BtrfsSubvolumeShow, _>(|_p: BtrfsSubvolumeShowParams| Err(denied()));
            let e = mgr_on(&h).subvolume_show("/data/app").await.unwrap_err();
            assert!(
                matches!(HlError::from(e), HlError::Denied { .. }),
                "a refusal keeps its class"
            );
        }

        // --- capability honesty: reads only ---

        /// The four methods use exactly the four read ops — nothing that could
        /// change the filesystem, and no op that enables qgroups (none exists).
        #[tokio::test]
        async fn the_enumeration_methods_call_only_read_ops() {
            let h = helper();
            h.on::<BtrfsFilesystems, _>(|NoParams {}| Ok(vec![]));
            h.on::<BtrfsUsage, _>(|_p: BtrfsUsageParams| Ok(BtrfsUsageResult::default()));
            h.on::<BtrfsSubvolumes, _>(|_p: BtrfsSubvolumesParams| {
                Ok(BtrfsSubvolumesResult::default())
            });
            h.on::<BtrfsSubvolumeShow, _>(|_p: BtrfsSubvolumeShowParams| Ok(None));
            let m = mgr_on(&h);
            m.filesystem_show().await.unwrap();
            m.filesystem_usage("/data/myapp").await.unwrap();
            m.list_subvolumes("/data/myapp").await.unwrap();
            m.subvolume_show("/data/myapp").await.unwrap();
            assert_eq!(
                h.methods(),
                [
                    Method::BtrfsFilesystems,
                    Method::BtrfsUsage,
                    Method::BtrfsSubvolumes,
                    Method::BtrfsSubvolumeShow,
                ]
            );
        }

        // --- an unreachable node keeps its class ---

        /// A transport that never reaches the node, as a down host's pooled
        /// session would.
        struct Down;

        #[async_trait]
        impl PrivTransport for Down {
            async fn connect(&self) -> Result<crate::priv_client::HelperConn, HlError> {
                Err(SshError::connection("host", "connection refused").into())
            }
            async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError> {
                Err(SshError::connection("host", "connection refused").into())
            }
            async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError> {
                Err(SshError::connection("host", "connection refused").into())
            }
        }

        struct DownRunner;

        #[async_trait]
        impl SshRunner for DownRunner {
            async fn run_remote(
                &self,
                _host: &str,
                _user: &str,
                _command: &RemoteCmd,
            ) -> Result<crate::ssh::SshOutput, SshError> {
                panic!("the btrfs enumeration must not run a shell command")
            }
            fn priv_client(&self, host: &str, _user: &str) -> PrivClient {
                PrivClient::new(host, Arc::new(Down))
            }
        }

        /// `homelab_dataset_list` serves btrfs nodes through these methods,
        /// and `docs/TOOLS.md` documents `unreachable` for them: a node that
        /// is down must stay `unreachable` through `FsError` into `HlError`.
        #[tokio::test]
        async fn every_btrfs_enumeration_path_preserves_an_unreachable_node() {
            fn assert_unreachable(err: FsError, what: &str) {
                assert!(matches!(err, FsError::Helper { .. }), "{what}: {err:?}");
                let hl: HlError = err.into();
                assert!(
                    matches!(&hl, HlError::Unreachable { node, .. } if node == "host"),
                    "{what}: {hl:?}"
                );
            }
            let down = || {
                BtrfsManager::new(
                    Arc::new(DownRunner),
                    "host",
                    "hlctrl",
                    crate::caller::CallerRole::Admin,
                )
                .with_guard(test_guard())
            };
            assert_unreachable(
                down().filesystem_show().await.unwrap_err(),
                "filesystem_show",
            );
            assert_unreachable(
                down().filesystem_usage("/data/x").await.unwrap_err(),
                "filesystem_usage",
            );
            assert_unreachable(
                down().list_subvolumes("/data/x").await.unwrap_err(),
                "list_subvolumes",
            );
            assert_unreachable(
                down().subvolume_show("/data/myapp").await.unwrap_err(),
                "subvolume_show",
            );
        }

        /// The test guard's shape, re-stated so the helper policy above stays
        /// in step with it.
        #[test]
        fn the_fixture_guard_blocks_inside_its_allow() {
            let g = test_guard();
            let blocked = NormPath::parse("/data/blocked/x").unwrap();
            assert!(
                !g.evaluate(Target::Path(&blocked), Operation::Enumerate)
                    .is_allowed()
            );
        }
    }
}
