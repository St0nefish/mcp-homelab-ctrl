//! Pre-write snapshots for the file-write surface.
//!
//! `docs/file-management-design.md` §5 step 6 requires a snapshot before
//! every file write. The node's helper resolves the volume that owns a path
//! and takes the snapshot, inside the write's session (§11.11 of
//! `docs/decisions/node-privileged-helper.md`):
//!
//! - ZFS: `zfs.resolve_path` names the dataset mounted where the file lives
//!   (by device, so a nested dataset is found), then `zfs.snapshot` takes
//!   `<dataset>@pre-<slug>-<timestamp>`, which inherits the dataset's
//!   retention TTL property or, when it has none, the helper stamps with one
//!   from the node policy (see [`crate::fs::preop`]).
//! - btrfs: `btrfs.subvolume_show` on the project directory, then
//!   `btrfs.snapshot` of it. A project directory that is not a subvolume
//!   cannot be snapshotted, and the write is refused.
//!
//! The node's inventory `filesystem` decides which pair is asked. A
//! `directory` node is asked neither: it has no snapshot backend, the write
//! goes ahead with `snapshot: null`, and its response carries the
//! `no_snapshot_backend` warning ([`no_snapshot_warning`]).
//!
//! # Fail-closed, per §5
//!
//! A ZFS path no dataset owns is `Ok(None)`, never an error, but a snapshot
//! that was *attempted* and failed is always `Err` — never silently
//! downgraded to `Ok(None)`. A caller reading `Ok(None)` as "proceed" would
//! otherwise write over a target it believed had a rollback point. On a
//! btrfs node the project directory must be a subvolume: one that is not
//! fails the capture (`fs`), as the snapshot of it would.

use crate::caller::CallerRole;
use hlctrl_priv::proto::btrfs_ops::{
    BtrfsSnapshot, BtrfsSnapshotParams, BtrfsSubvolumeShow, BtrfsSubvolumeShowParams,
};
use hlctrl_priv::proto::types::PathRef;
use hlctrl_priv::proto::zfs_ops::{
    ZfsResolvePath, ZfsResolvePathParams, ZfsSnapshot, ZfsSnapshotParams,
};

use crate::error::{HlError, Result};
use crate::files::remove::ChangeWarning;
use crate::files::target::ResolvedFile;
use crate::fs::capability::Capability;
use crate::fs::model::Backend;
use crate::fs::preop::PreOpSlug;
use crate::fs::resolve::backend_for_node;
use crate::inventory::NodeEntry;
use crate::node_policy::NodePolicy;
use crate::priv_client::HelperCall;

/// Take a pre-operation snapshot of whatever volume owns `resolved`'s path,
/// inside `session`, before it is written.
///
/// # Returns
///
/// - `Ok(Some(ids))` — a snapshot was taken: the ZFS snapshot's name, or the
///   btrfs snapshot's path.
/// - `Ok(None)` — there was genuinely nothing to snapshot: the node has no
///   snapshot-capable backend ([`backend_for_node`] is `None`), or the path
///   is on no ZFS dataset. Not a failure; the write may proceed.
/// - `Err(_)` — a snapshot was attempted and failed (§5: "Reversible
///   requires a snapshot to exist, and a failed snapshot fails the call").
///   The caller must abort the write.
///
/// # Errors
///
/// - `resolved.service` is not a valid [`PreOpSlug`]
///   ([`HlError::InvalidInput`]) — see "Slug handling" below.
/// - The helper refuses or fails the resolution or the snapshot.
///
/// # Slug handling
///
/// The pre-op snapshot name is `pre-<slug>-<timestamp>`, and the slug is
/// derived from `resolved.service`. [`PreOpSlug::parse`] fails closed by
/// design, and this function keeps that contract rather than silently
/// rewriting an unusual service name into something that parses: a
/// rollback point named after a string nobody asked for cannot be connected
/// back to the write it protected.
pub async fn capture_pre_write(
    session: &mut impl HelperCall,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
) -> Result<Option<Vec<String>>> {
    capture_pre_write_at(session, entry, resolved, resolved.snapshot_anchor()).await
}

/// [`capture_pre_write`] resolved from `anchor` (an existing path in
/// `resolved`'s root) rather than [`ResolvedFile::snapshot_anchor`]: for a
/// write whose parent directories are missing, the nearest existing
/// ancestor ([`ResolvedFile::nearest_existing_ancestor`]).
///
/// # Errors
///
/// As [`capture_pre_write`].
pub async fn capture_pre_write_at(
    session: &mut impl HelperCall,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
    anchor: Option<PathRef>,
) -> Result<Option<Vec<String>>> {
    // Outside every root no dataset the policy knows holds the path: there is
    // nothing to snapshot, and the write proceeds with `snapshot: null`.
    let (Some(anchor), Some(dir_ref)) = (anchor, resolved.dir_ref.as_ref()) else {
        return Ok(None);
    };
    capture(
        session,
        entry,
        resolved.caller.clone(),
        &resolved.policy,
        &resolved.service,
        &anchor,
        dir_ref,
    )
    .await
}

/// [`capture_pre_write`] for an explicit `anchor` (what the owning ZFS
/// dataset is resolved from; it must exist) and btrfs `subvolume`.
///
/// # Errors
///
/// As [`capture_pre_write`].
pub(crate) async fn capture(
    session: &mut impl HelperCall,
    entry: &NodeEntry,
    caller: CallerRole,
    policy: &NodePolicy,
    service: &str,
    anchor: &PathRef,
    subvolume: &PathRef,
) -> Result<Option<Vec<String>>> {
    // Checked before any call: a `directory` node has nothing to snapshot.
    let Some(backend) = backend_for_node(entry) else {
        return Ok(None);
    };
    let slug = parse_slug(service)?;
    // A snapshot is a dataset or subvolume op, in no project.
    let role = caller.role_outside_projects();

    match backend {
        Backend::Zfs => {
            let owner = session
                .call::<ZfsResolvePath>(&ZfsResolvePathParams {
                    path: anchor.clone(),
                    role: role.clone(),
                })
                .await?;
            let Some(dataset) = owner.dataset else {
                // Not on ZFS: no dataset to snapshot.
                return Ok(None);
            };
            let taken = session
                .call::<ZfsSnapshot>(&ZfsSnapshotParams {
                    role: role.clone(),
                    dataset,
                    slug,
                    hold: None,
                    ttl: None,
                })
                .await?;
            Ok(Some(vec![taken.snapshot.to_string()]))
        }
        Backend::Btrfs => {
            let shown = session
                .call::<BtrfsSubvolumeShow>(&BtrfsSubvolumeShowParams {
                    path: subvolume.clone(),
                    role: role.clone(),
                })
                .await?;
            if shown.is_none() {
                // Not a subvolume: `btrfs.snapshot` cannot take it, so there
                // is no rollback point, and a write without one is refused
                // (§5) — never a silent skip.
                return Err(HlError::Fs(format!(
                    "Btrfs: {} is not a btrfs subvolume, so no pre-write snapshot can be \
                     taken of it; refusing the write",
                    policy
                        .abs_path(subvolume)
                        .unwrap_or_else(|| subvolume.to_string())
                )));
            }
            let taken = session
                .call::<BtrfsSnapshot>(&BtrfsSnapshotParams {
                    role: role.clone(),
                    subvolume: subvolume.clone(),
                    slug,
                })
                .await?;
            Ok(Some(vec![
                policy
                    .abs_path(&taken.snapshot)
                    .unwrap_or_else(|| taken.snapshot.to_string()),
            ]))
        }
    }
}

/// The warning a write response carries when `entry`'s node takes no
/// pre-write snapshot (its filesystem lacks
/// [`Capability::PreWriteSnapshot`]): `snapshot` is null and the change has
/// no rollback point. `None` on a node that takes one, including a ZFS path
/// that happens to be on no dataset.
pub fn no_snapshot_warning(entry: &NodeEntry) -> Option<ChangeWarning> {
    (!entry.filesystem.supports(Capability::PreWriteSnapshot)).then_some(
        ChangeWarning::NoSnapshotBackend {
            filesystem: entry.filesystem,
        },
    )
}

/// Parse `service` as the helper's slug, per the "Slug handling" contract
/// documented on [`capture_pre_write`]: reject, never sanitize.
fn parse_slug(service: &str) -> Result<hlctrl_priv::proto::types::PreOpSlug> {
    PreOpSlug::parse(service)
        .and_then(|s| s.to_proto())
        .map_err(|e| HlError::InvalidInput {
            message: format!(
                "service name {service:?} is not a valid pre-operation snapshot slug ({e}); \
                 refusing to snapshot under a silently different name than the write it protects"
            ),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::target::FileSelector;
    use crate::files::testing::{self, CANNED_ROOT};
    use crate::fs::guard::Operation;
    use crate::priv_client::testing::FakeHelper;
    use hlctrl_priv::proto::btrfs_ops::{BtrfsSnapshotResult, BtrfsSubvolumeInfo};
    use hlctrl_priv::proto::ops::{Holder, HolderTool};
    use hlctrl_priv::proto::types::{RelPath, RootName};
    use hlctrl_priv::proto::zfs_ops::{Dataset, ZfsResolvePathResult, ZfsSnapshotResult};
    use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

    fn entry(filesystem: Option<&str>) -> NodeEntry {
        testing::inventory(CANNED_ROOT, filesystem)
            .get("box4")
            .unwrap()
            .clone()
    }

    async fn run(h: &FakeHelper, filesystem: Option<&str>) -> Result<Option<Vec<String>>> {
        let r = testing::resolve_canned(
            h,
            &FileSelector::Relative("config.yml".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        let mut session = h
            .client("box4")
            .session(
                vec![r.project_lock().unwrap()],
                0,
                Holder {
                    tool: HolderTool::Mcp,
                    op: "file.edit".into(),
                    reason: None,
                },
            )
            .await
            .unwrap();
        capture_pre_write(&mut session, &entry(filesystem), &r).await
    }

    fn zfs_on(h: &FakeHelper, dataset: Option<&str>) {
        let ds = dataset.map(|d| Dataset::parse(d).unwrap());
        h.on::<ZfsResolvePath, _>(move |_| {
            Ok(ZfsResolvePathResult {
                dataset: ds.clone(),
                snapshot: None,
                mountpoint: None,
            })
        });
    }

    #[tokio::test]
    async fn a_node_with_no_backend_skips_without_a_call() {
        let h = testing::canned_helper();
        assert_eq!(run(&h, None).await.unwrap(), None);
        assert!(h.calls_of(Method::ZfsResolvePath).is_empty());
        assert!(h.calls_of(Method::BtrfsSubvolumeShow).is_empty());
        let h = testing::canned_helper();
        assert_eq!(run(&h, Some("directory")).await.unwrap(), None);
        assert!(h.calls_of(Method::ZfsResolvePath).is_empty());
    }

    /// A directory node's write is warned about; a node that takes
    /// snapshots is not, even when one write happens to take none.
    #[test]
    fn only_a_directory_node_gets_the_no_snapshot_backend_warning() {
        use crate::fs::capability::Filesystem;
        let w = no_snapshot_warning(&entry(None)).expect("directory is warned about");
        assert_eq!(
            serde_json::to_value(&w).unwrap(),
            serde_json::json!({"warning": "no_snapshot_backend", "filesystem": "directory"})
        );
        assert_eq!(
            w,
            ChangeWarning::NoSnapshotBackend {
                filesystem: Filesystem::Directory
            }
        );
        assert!(no_snapshot_warning(&entry(Some("zfs"))).is_none());
        assert!(no_snapshot_warning(&entry(Some("btrfs"))).is_none());
    }

    #[tokio::test]
    async fn zfs_a_path_on_no_dataset_skips_and_takes_no_snapshot() {
        let h = testing::canned_helper();
        zfs_on(&h, None);
        assert_eq!(run(&h, Some("zfs")).await.unwrap(), None);
        assert!(h.calls_of(Method::ZfsSnapshot).is_empty());
    }

    /// Resolve, then snapshot, both inside the session, the snapshot named
    /// for the service. Nothing reads or sets the dataset's TTL property: the
    /// helper stamps the snapshot itself.
    #[tokio::test]
    async fn zfs_resolves_the_path_and_snapshots_the_owning_dataset() {
        let h = testing::canned_helper();
        zfs_on(&h, Some("pool/app"));
        h.on::<ZfsSnapshot, _>(|p| {
            Ok(ZfsSnapshotResult {
                snapshot: hlctrl_priv::proto::zfs_ops::SnapshotName::parse(&format!(
                    "{}@pre-{}-20260101T000000",
                    p.dataset,
                    p.slug.as_str()
                ))
                .unwrap(),
            })
        });
        let ids = run(&h, Some("zfs")).await.unwrap().expect("captured");
        assert_eq!(ids, ["pool/app@pre-myapp-20260101T000000"]);
        assert_eq!(
            h.methods(),
            [
                Method::ComposeLocate,
                Method::PathResolve,
                Method::ZfsResolvePath,
                Method::ZfsSnapshot
            ]
        );
        let resolve = &h.calls_of(Method::ZfsResolvePath)[0];
        assert!(resolve.in_session);
        assert_eq!(resolve.params["path"]["rel"], "myapp/config.yml");
        // Judged as the caller, so an admin's write where no allow entry
        // reaches is resolved as an admin's read.
        assert_eq!(resolve.params["role"], "admin");
        let snap = &h.calls_of(Method::ZfsSnapshot)[0];
        assert!(snap.in_session);
        // The request carries no retention: the TTL is the helper's policy.
        assert_eq!(
            snap.params,
            serde_json::json!({"role": "admin", "dataset": "pool/app", "slug": "myapp"})
        );
    }

    /// A tenant's lookup carries the tenant's role, confined to no project,
    /// so the helper keeps its closed fallthrough for it.
    #[tokio::test]
    async fn zfs_a_tenants_lookup_is_judged_as_the_tenant() {
        let h = testing::canned_helper();
        zfs_on(&h, None);
        let mut r = testing::resolve_canned(
            &h,
            &FileSelector::Relative("config.yml".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        r.caller = CallerRole::Tenant(crate::caller::TenantAllowance::none());
        let mut session = h
            .client("box4")
            .session(
                vec![r.project_lock().unwrap()],
                0,
                Holder {
                    tool: HolderTool::Mcp,
                    op: "file.edit".into(),
                    reason: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            capture_pre_write(&mut session, &entry(Some("zfs")), &r)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            h.calls_of(Method::ZfsResolvePath)[0].params["role"],
            serde_json::json!({"tenant": {"projects": []}})
        );
    }

    #[tokio::test]
    async fn zfs_a_failing_snapshot_is_an_error_not_a_skip() {
        let h = testing::canned_helper();
        zfs_on(&h, Some("pool/app"));
        h.on::<ZfsSnapshot, _>(|_| Err(HelperError::new(ErrorKind::Internal, "dataset is busy")));
        let err = run(&h, Some("zfs")).await.unwrap_err();
        let HlError::Helper { error, .. } = &err else {
            panic!("expected the helper's error kept whole, got {err:?}");
        };
        assert!(error.message.contains("busy"), "{err:?}");
    }

    #[tokio::test]
    async fn btrfs_snapshots_the_project_subvolume() {
        let h = testing::canned_helper();
        h.on::<BtrfsSubvolumeShow, _>(|_| {
            Ok(Some(BtrfsSubvolumeInfo {
                uuid: "u".into(),
                name: Some("myapp".into()),
                parent_uuid: None,
                received_uuid: None,
                creation_time: None,
                subvolume_id: None,
                generation: None,
                parent_id: None,
                top_level_id: None,
                flags: None,
            }))
        });
        h.on::<BtrfsSnapshot, _>(|p| {
            Ok(BtrfsSnapshotResult {
                snapshot: PathRef {
                    root: RootName::parse("apps").unwrap(),
                    rel: RelPath::parse(&format!(
                        "{}/.snapshots/pre-{}-20260101T000000",
                        p.subvolume.rel,
                        p.slug.as_str()
                    ))
                    .unwrap(),
                },
                before: None,
                after: None,
            })
        });
        let ids = run(&h, Some("btrfs")).await.unwrap().expect("captured");
        assert_eq!(
            ids,
            [format!(
                "{CANNED_ROOT}/myapp/.snapshots/pre-myapp-20260101T000000"
            )]
        );
        assert_eq!(
            h.calls_of(Method::BtrfsSubvolumeShow)[0].params["path"]["rel"],
            "myapp"
        );
        assert_eq!(
            h.calls_of(Method::BtrfsSubvolumeShow)[0].params["role"],
            "admin"
        );
    }

    /// Fail-closed: a project directory that is not a subvolume has no
    /// rollback point, so the capture fails and the write does not go ahead.
    #[tokio::test]
    async fn btrfs_a_directory_that_is_no_subvolume_fails_the_capture() {
        let h = testing::canned_helper();
        h.on::<BtrfsSubvolumeShow, _>(|_| Ok(None));
        let err = run(&h, Some("btrfs")).await.unwrap_err();
        match err {
            HlError::Fs(message) => {
                assert!(message.contains("not a btrfs subvolume"), "{message}");
                assert!(
                    message.contains(&format!("{CANNED_ROOT}/myapp")),
                    "{message}"
                );
            }
            other => panic!("expected HlError::Fs, got {other:?}"),
        }
        assert!(h.calls_of(Method::BtrfsSnapshot).is_empty());
    }

    /// The documented decision: an invalid slug is rejected, not sanitized —
    /// and rejected before any snapshot call.
    #[tokio::test]
    async fn an_invalid_service_name_is_rejected_not_sanitized() {
        let h = testing::canned_helper();
        zfs_on(&h, Some("pool/app"));
        let mut r = testing::resolve_canned(
            &h,
            &FileSelector::Relative("config.yml".into()),
            Operation::Mutate,
        )
        .await
        .unwrap();
        r.service = "my service!".into();
        let mut session = h
            .client("box4")
            .session(
                vec![],
                0,
                Holder {
                    tool: HolderTool::Mcp,
                    op: "file.edit".into(),
                    reason: None,
                },
            )
            .await
            .unwrap();
        let err = capture_pre_write(&mut session, &entry(Some("zfs")), &r)
            .await
            .unwrap_err();
        match err {
            HlError::InvalidInput { message } => {
                assert!(message.contains("my service!"), "{message}")
            }
            other => panic!("expected HlError::InvalidInput, got {other:?}"),
        }
        assert!(h.calls_of(Method::ZfsResolvePath).is_empty());
    }
}
