//! The btrfs subvolume and snapshot operations behind the dataset and
//! snapshot tools: subvolume create, destroy preflight and destroy, snapshot
//! list, take and destroy. One node-helper op each (§11.7 of
//! `docs/node-privileged-helper.md`); nothing here builds a
//! command or reads btrfs output, and every check that guards a delete runs
//! in the helper, under the delete's own lock.
//!
//! Paths are absolute on the node ([`SubvolumePath`], [`BtrfsSnapshotPath`])
//! and reach the helper as a `PathRef` beneath one of its policy roots. A
//! path beneath no root is `denied` before any op is sent.

use serde::Serialize;

use hlctrl_priv::proto::btrfs_ops::{
    BtrfsBlocker, BtrfsDestroyPreflight, BtrfsDestroyPreflightParams, BtrfsSnapshot,
    BtrfsSnapshotDelete, BtrfsSnapshotDeleteParams, BtrfsSnapshotParams, BtrfsSnapshots,
    BtrfsSubvolumeCreate, BtrfsSubvolumeDelete, BtrfsSubvolumeDeleteParams, BtrfsSubvolumeParams,
};
use hlctrl_priv::proto::types::{PathRef, PreOpSlug, Stat};

use crate::error::HlError;
use crate::fs::btrfs::BtrfsManager;
use crate::fs::btrfs_target::{BtrfsSnapshotPath, SubvolumePath};
use crate::fs::holders::{UninspectedProcess, require_admin_to_accept};
use crate::fs::path::NormPath;
use crate::priv_client::PrivClient;

type Result<T> = std::result::Result<T, HlError>;

/// A new subvolume (`btrfs.subvolume_create`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubvolumeCreated {
    pub dataset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subvolume_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// The `.snapshots` directory made with it.
    pub snapshot_dir: String,
    pub after: Option<Stat>,
}

/// What stands between a subvolume and its destroy
/// (`btrfs.destroy_preflight`). `blockers` empty means a destroy would
/// proceed, as of this reading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubvolumePreflight {
    pub backend: &'static str,
    pub dataset: String,
    pub subvolume_id: u64,
    pub uuid: String,
    /// The path from the filesystem's top level.
    pub fs_path: String,
    /// The `pre-` snapshots in its `.snapshots` directory, by absolute path:
    /// each is also a `nested_subvolume` blocker.
    pub snapshots: Vec<String>,
    pub containers_known: bool,
    pub blockers: Vec<SubvolumeBlocker>,
}

/// What stands between a subvolume and its destroy: a blocker the helper
/// found, or a process it could not inspect. Both serialize with a `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum SubvolumeBlocker {
    Node(BtrfsBlocker),
    Uninspected(UninspectedBlocker),
}

/// A process the kernel refused the helper to inspect: it may hold the
/// subvolume (`kind: uninspected_process`). The admin can accept it for the
/// controller's own checks; the helper's delete refuses all the same while
/// the process runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename = "uninspected_process")]
pub struct UninspectedBlocker {
    #[serde(flatten)]
    pub process: UninspectedProcess,
}

/// The rule of a btrfs destroy refused for a process that could not be
/// inspected.
pub const UNINSPECTED_RULE: &str = "uninspected_process";

/// A destroyed subvolume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubvolumeDestroyed {
    pub dataset: String,
    pub subvolume_id: u64,
    pub destroyed: bool,
    pub before: Option<Stat>,
}

/// One `pre-` or other read-only snapshot of a subvolume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotEntry {
    /// The snapshot's absolute path.
    pub name: String,
    /// Epoch seconds, from `creation_time`; absent when that did not parse.
    pub creation: Option<i64>,
    /// As `btrfs subvolume show` prints it.
    pub creation_time: Option<String>,
    /// From `creation` to the call, never negative; absent with `creation`.
    pub age_seconds: Option<u64>,
    pub subvolume_id: u64,
    pub uuid: String,
}

/// A subvolume's snapshots (`btrfs.snapshots`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotListing {
    pub backend: &'static str,
    pub dataset: String,
    /// False when the subvolume has no `.snapshots` directory.
    pub snapshot_dir: bool,
    pub snapshots: Vec<SnapshotEntry>,
    /// Entries of `.snapshots` that are not read-only snapshots of it.
    pub other: u32,
    pub hidden: u32,
    pub unreadable: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// `Creation time` as `btrfs subvolume show` prints it
/// (`2024-01-01 12:34:56 +0000`), in epoch seconds.
pub fn parse_creation_time(s: &str) -> Option<i64> {
    jiff::Timestamp::strptime("%Y-%m-%d %H:%M:%S %z", s)
        .ok()
        .map(|t| t.as_second())
}

fn now_secs() -> i64 {
    jiff::Timestamp::now().as_second()
}

impl BtrfsManager {
    /// `path` as the helper names it for a change: strictly beneath one of
    /// the node policy's roots.
    async fn write_ref(&self, client: &PrivClient, path: &NormPath) -> Result<PathRef> {
        client.policy().await?.path_ref(path)
    }

    /// The absolute path of `r` on the node, or `r` itself when its root is
    /// no longer in the policy.
    async fn abs_of(&self, client: &PrivClient, r: &PathRef) -> String {
        match client.policy().await {
            Ok(p) => p.abs_path(r).unwrap_or_else(|| r.to_string()),
            Err(_) => r.to_string(),
        }
    }

    /// Create an empty subvolume at `path` (`btrfs.subvolume_create`, never
    /// `-p`), with its `.snapshots` directory.
    ///
    /// # Errors
    ///
    /// `denied` (beneath no root, the path policy, rule `btrfs_subvolumes`),
    /// `helper` with `kind: conflict` and `data.reason: exists`, `not_found`
    /// for a missing parent, and any transport failure.
    pub async fn create_subvolume(&self, path: &SubvolumePath) -> Result<SubvolumeCreated> {
        let client = self.helper();
        let subvolume = self.write_ref(&client, path.as_norm()).await?;
        let out = client
            .call::<BtrfsSubvolumeCreate>(&BtrfsSubvolumeParams {
                role: self.role(),
                subvolume,
            })
            .await?;
        Ok(SubvolumeCreated {
            dataset: path.to_string(),
            subvolume_id: out.subvolume_id,
            uuid: out.uuid,
            snapshot_dir: self.abs_of(&client, &out.snapshot_dir).await,
            after: out.after,
        })
    }

    /// Everything that would refuse a destroy of `path`
    /// (`btrfs.destroy_preflight`). Read-only.
    ///
    /// # Errors
    ///
    /// `helper` with `kind: conflict` (`not_a_subvolume`, `not_btrfs`),
    /// `denied`, `not_found`, and any transport failure.
    pub async fn destroy_preflight(&self, path: &SubvolumePath) -> Result<SubvolumePreflight> {
        let client = self.helper();
        let subvolume = self.write_ref(&client, path.as_norm()).await?;
        let c = client
            .call::<BtrfsDestroyPreflight>(&BtrfsDestroyPreflightParams {
                role: self.role(),
                subvolume,
                report_uninspected: true,
            })
            .await?;
        Ok(SubvolumePreflight {
            backend: "btrfs",
            dataset: path.to_string(),
            subvolume_id: c.subvolume_id,
            uuid: c.uuid,
            fs_path: c.fs_path,
            snapshots: c
                .snapshots
                .iter()
                .map(|s| format!("{}/{s}", path.snapshot_dir()))
                .collect(),
            containers_known: c.containers_known,
            blockers: c
                .blockers
                .into_iter()
                .map(SubvolumeBlocker::Node)
                .chain(
                    c.uninspected.into_iter().map(|process| {
                        SubvolumeBlocker::Uninspected(UninspectedBlocker { process })
                    }),
                )
                .collect(),
        })
    }

    /// Destroy the subvolume at `path`: the preflight reads its id, and
    /// `btrfs.subvolume_delete` deletes that id after the helper has found,
    /// under its lock, no blocker. Never recursive. IRREVERSIBLE.
    ///
    /// A process that could not be inspected refuses it here unless
    /// `accept_uninspected` (admin only). Accepted, the delete is asked for,
    /// and the helper's own check still refuses it while the process runs.
    ///
    /// # Errors
    ///
    /// `denied`: rule `admin_only` for a tenant's `accept_uninspected`, rule
    /// [`UNINSPECTED_RULE`] (the processes in `data.blockers`) without it.
    /// As [`destroy_preflight`](Self::destroy_preflight), plus `helper` with
    /// `kind: conflict` and `data.reason: blocked` (the blockers in
    /// `data.blockers`) or `changed` (another subvolume is at the path now).
    pub async fn destroy_subvolume(
        &self,
        path: &SubvolumePath,
        accept_uninspected: bool,
    ) -> Result<SubvolumeDestroyed> {
        require_admin_to_accept(accept_uninspected, self.role().kind())?;
        let client = self.helper();
        let subvolume = self.write_ref(&client, path.as_norm()).await?;
        let checked = client
            .call::<BtrfsDestroyPreflight>(&BtrfsDestroyPreflightParams {
                role: self.role(),
                subvolume: subvolume.clone(),
                report_uninspected: true,
            })
            .await?;
        if !accept_uninspected && !checked.uninspected.is_empty() {
            let named: Vec<String> = checked
                .uninspected
                .iter()
                .map(ToString::to_string)
                .collect();
            let blockers: Vec<UninspectedBlocker> = checked
                .uninspected
                .into_iter()
                .map(|process| UninspectedBlocker { process })
                .collect();
            let mut e = HlError::denied_by(
                UNINSPECTED_RULE,
                format!(
                    "{path} may be in use: {}; nothing was deleted",
                    named.join("; ")
                ),
            );
            if let HlError::Denied { data, .. } = &mut e {
                data.insert(
                    "blockers".into(),
                    serde_json::to_value(&blockers).unwrap_or_default(),
                );
            }
            return Err(e);
        }
        let out = client
            .call::<BtrfsSubvolumeDelete>(&BtrfsSubvolumeDeleteParams {
                role: self.role(),
                subvolume,
                subvolume_id: checked.subvolume_id,
            })
            .await?;
        Ok(SubvolumeDestroyed {
            dataset: path.to_string(),
            subvolume_id: out.subvolume_id,
            destroyed: true,
            before: out.before,
        })
    }

    /// The read-only snapshots of `path` in its `.snapshots` directory
    /// (`btrfs.snapshots`), in creation order.
    ///
    /// # Errors
    ///
    /// As [`destroy_preflight`](Self::destroy_preflight).
    pub async fn list_snapshots(&self, path: &SubvolumePath) -> Result<SnapshotListing> {
        let client = self.helper();
        let subvolume = self.write_ref(&client, path.as_norm()).await?;
        let r = client
            .call::<BtrfsSnapshots>(&BtrfsSubvolumeParams {
                role: self.role(),
                subvolume,
            })
            .await?;
        let now = now_secs();
        let dir = path.snapshot_dir();
        Ok(SnapshotListing {
            backend: "btrfs",
            dataset: path.to_string(),
            snapshot_dir: r.snapshot_dir,
            snapshots: r
                .snapshots
                .into_iter()
                .map(|s| {
                    let creation = s.creation_time.as_deref().and_then(parse_creation_time);
                    SnapshotEntry {
                        name: format!("{dir}/{}", s.name),
                        creation,
                        age_seconds: creation
                            .map(|c| u64::try_from(now.saturating_sub(c)).unwrap_or(0)),
                        creation_time: s.creation_time,
                        subvolume_id: s.subvolume_id,
                        uuid: s.uuid,
                    }
                })
                .collect(),
            other: r.other,
            hidden: r.hidden,
            unreadable: r.unreadable,
            truncated: r.truncated,
        })
    }

    /// Take a read-only `pre-<slug>-<UTC timestamp>` snapshot of `path` into
    /// its `.snapshots` directory (`btrfs.snapshot`, the op the pre-write
    /// snapshot uses). Returns the snapshot's absolute path.
    ///
    /// # Errors
    ///
    /// `not_found` when the subvolume has no `.snapshots` directory, `helper`
    /// with `kind: conflict` and `data.reason: exists` for a second snapshot
    /// with the same slug in the same second, `denied`, and any transport
    /// failure.
    pub async fn create_snapshot(&self, path: &SubvolumePath, slug: &PreOpSlug) -> Result<String> {
        let client = self.helper();
        let subvolume = self.write_ref(&client, path.as_norm()).await?;
        let taken = client
            .call::<BtrfsSnapshot>(&BtrfsSnapshotParams {
                role: self.role(),
                subvolume,
                slug: slug.clone(),
            })
            .await?;
        Ok(self.abs_of(&client, &taken.snapshot).await)
    }

    /// Destroy one `pre-` snapshot (`btrfs.snapshot_delete`): the helper
    /// checks that it is a read-only snapshot of its subvolume and that
    /// nothing holds it, under its lock. IRREVERSIBLE.
    ///
    /// # Errors
    ///
    /// `helper` with `kind: conflict` (`not_read_only`, `not_a_snapshot_of`,
    /// `blocked`), `denied`, `not_found`, and any transport failure.
    pub async fn destroy_snapshot(&self, snapshot: &BtrfsSnapshotPath) -> Result<u64> {
        let client = self.helper();
        let snapshot = self.write_ref(&client, snapshot.as_norm()).await?;
        let out = client
            .call::<BtrfsSnapshotDelete>(&BtrfsSnapshotDeleteParams {
                role: self.role(),
                snapshot,
            })
            .await?;
        Ok(out.subvolume_id)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::priv_client::testing::{FakeHelper, policy};
    use crate::ssh::SshRunner;
    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::btrfs_ops::{
        BtrfsDeleteResult, BtrfsDestroyCheck, BtrfsSnapshotResult, BtrfsSnapshotRow,
        BtrfsSnapshotsResult, BtrfsSubvolumeCreateResult,
    };
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::{ErrorKind, HelperError};

    use crate::verify::PostState;

    /// A helper whose node policy has one root, `data` at `/srv/data`.
    fn helper() -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("data", "/srv/data", false)],
            FsSection {
                allow_paths: vec!["/srv/data/**".into()],
                ..FsSection::default()
            },
        ));
        h
    }

    fn mgr(h: &FakeHelper) -> BtrfsManager {
        BtrfsManager::new(
            Arc::new(h.clone()) as Arc<dyn SshRunner>,
            "host",
            "hlctrl",
            crate::caller::CallerRole::Admin,
        )
    }

    fn sv(s: &str) -> SubvolumePath {
        SubvolumePath::parse(s).unwrap()
    }

    fn pref(rel: &str) -> serde_json::Value {
        serde_json::json!({"root": "data", "rel": rel})
    }

    fn check(blockers: Vec<BtrfsBlocker>) -> BtrfsDestroyCheck {
        BtrfsDestroyCheck {
            subvolume_id: 300,
            uuid: "u-300".into(),
            fs_path: "@data/web".into(),
            snapshots: vec!["pre-web-20240101T000000".into()],
            containers_known: true,
            blockers,
            uninspected: Vec::new(),
        }
    }

    #[test]
    fn creation_time_is_read_as_btrfs_prints_it() {
        assert_eq!(
            parse_creation_time("2024-01-01 00:00:00 +0000"),
            Some(1_704_067_200)
        );
        assert_eq!(
            parse_creation_time("2024-01-01 01:00:00 +0100"),
            Some(1_704_067_200)
        );
        assert_eq!(parse_creation_time("yesterday"), None);
    }

    #[tokio::test]
    async fn create_sends_the_path_beneath_its_root_and_reports_absolute_paths() {
        let h = helper();
        h.on::<BtrfsSubvolumeCreate, _>(|p: BtrfsSubvolumeParams| {
            Ok(BtrfsSubvolumeCreateResult {
                snapshot_dir: PathRef {
                    root: p.subvolume.root.clone(),
                    rel: p.subvolume.rel.join(".snapshots").unwrap(),
                },
                subvolume: p.subvolume,
                subvolume_id: Some(310),
                uuid: Some("u-310".into()),
                after: None,
            })
        });
        let out = mgr(&h)
            .create_subvolume(&sv("/srv/data/web"))
            .await
            .unwrap();
        assert_eq!(out.dataset, "/srv/data/web");
        assert_eq!(out.snapshot_dir, "/srv/data/web/.snapshots");
        assert_eq!(out.subvolume_id, Some(310));
        assert_eq!(
            h.calls_of(Method::BtrfsSubvolumeCreate)[0].params,
            serde_json::json!({"role": "admin", "subvolume": pref("web")})
        );
    }

    #[tokio::test]
    async fn a_path_beneath_no_root_is_denied_before_any_op() {
        let h = helper();
        let e = mgr(&h)
            .create_subvolume(&sv("/srv/other/web"))
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");
        assert!(h.methods().is_empty(), "{:?}", h.methods());
    }

    #[tokio::test]
    async fn destroy_deletes_the_id_the_preflight_read() {
        let h = helper();
        h.on::<BtrfsDestroyPreflight, _>(|_p: BtrfsDestroyPreflightParams| Ok(check(vec![])));
        h.on::<BtrfsSubvolumeDelete, _>(|p: BtrfsSubvolumeDeleteParams| {
            Ok(BtrfsDeleteResult {
                deleted: p.subvolume,
                subvolume_id: p.subvolume_id,
                before: None,
            })
        });
        let out = mgr(&h)
            .destroy_subvolume(&sv("/srv/data/web"), false)
            .await
            .unwrap();
        assert!(out.destroyed);
        assert_eq!(out.subvolume_id, 300);
        assert_eq!(
            h.methods(),
            [Method::BtrfsDestroyPreflight, Method::BtrfsSubvolumeDelete]
        );
        assert_eq!(
            h.calls_of(Method::BtrfsSubvolumeDelete)[0].params,
            serde_json::json!({"role": "admin", "subvolume": pref("web"), "subvolume_id": 300})
        );
    }

    /// The helper refuses a blocked delete; its conflict, with the
    /// blockers, reaches the caller whole.
    #[tokio::test]
    async fn a_blocked_destroy_keeps_the_helpers_conflict() {
        let h = helper();
        h.on::<BtrfsDestroyPreflight, _>(|_p: BtrfsDestroyPreflightParams| {
            Ok(check(vec![BtrfsBlocker::DefaultSubvolume]))
        });
        h.on::<BtrfsSubvolumeDelete, _>(|_p: BtrfsSubvolumeDeleteParams| {
            Err(HelperError::new(ErrorKind::Conflict, "blocked")
                .with("reason", "blocked")
                .with(
                    "blockers",
                    serde_json::json!([{"kind": "default_subvolume"}]),
                ))
        });
        let e = mgr(&h)
            .destroy_subvolume(&sv("/srv/data/web"), false)
            .await
            .unwrap_err();
        match e {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.data["reason"], "blocked");
                assert_eq!(error.data["blockers"][0]["kind"], "default_subvolume");
            }
            other => panic!("{other:?}"),
        }
    }

    /// A process the helper could not inspect is a blocker of the preflight
    /// and refuses the delete until accepted; the helper's own refusal then
    /// stands. A tenant cannot accept it.
    #[tokio::test]
    async fn an_uninspected_process_blocks_a_subvolume_until_accepted() {
        let h = helper();
        h.on::<BtrfsDestroyPreflight, _>(|p| {
            assert!(p.report_uninspected);
            Ok(BtrfsDestroyCheck {
                uninspected: vec![UninspectedProcess {
                    pid: 4242,
                    comm: Some("fuse-overlayfs".into()),
                    what: vec!["root".into()],
                    errno: 13,
                }],
                ..check(vec![])
            })
        });
        h.on::<BtrfsSubvolumeDelete, _>(|_p: BtrfsSubvolumeDeleteParams| {
            Err(HelperError::new(ErrorKind::Io, "refused").with("pid", 4242))
        });
        let m = mgr(&h);
        let at = sv("/srv/data/web");
        let pre = m.destroy_preflight(&at).await.unwrap();
        assert_eq!(
            serde_json::to_value(&pre.blockers).unwrap(),
            serde_json::json!([{"kind": "uninspected_process", "pid": 4242,
                "comm": "fuse-overlayfs", "what": ["root"], "errno": 13}])
        );
        match m.destroy_subvolume(&at, false).await.unwrap_err() {
            HlError::Denied { data, message } => {
                assert_eq!(data["rule"], UNINSPECTED_RULE);
                assert_eq!(data["blockers"][0]["pid"], 4242);
                assert!(
                    message.contains("process 4242 (fuse-overlayfs)"),
                    "{message}"
                );
            }
            e => panic!("{e:?}"),
        }
        assert!(h.calls_of(Method::BtrfsSubvolumeDelete).is_empty());
        match m.destroy_subvolume(&at, true).await.unwrap_err() {
            HlError::Helper { error, .. } => assert_eq!(error.data["pid"], 4242),
            e => panic!("{e:?}"),
        }
        assert_eq!(h.calls_of(Method::BtrfsSubvolumeDelete).len(), 1);

        let calls = h.methods().len();
        let tenant = BtrfsManager::new(
            Arc::new(h.clone()) as Arc<dyn SshRunner>,
            "host",
            "hlctrl",
            crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none()),
        );
        match tenant.destroy_subvolume(&at, true).await.unwrap_err() {
            HlError::Denied { data, .. } => assert_eq!(data["rule"], "admin_only"),
            e => panic!("{e:?}"),
        }
        assert_eq!(h.methods().len(), calls, "refused before any call");
    }

    #[tokio::test]
    async fn preflight_names_snapshots_by_absolute_path() {
        let h = helper();
        h.on::<BtrfsDestroyPreflight, _>(|_p: BtrfsDestroyPreflightParams| {
            Ok(check(vec![BtrfsBlocker::NestedSubvolume {
                path: ".snapshots/pre-web-20240101T000000".into(),
                subvolume_id: 301,
            }]))
        });
        let pre = mgr(&h)
            .destroy_preflight(&sv("/srv/data/web"))
            .await
            .unwrap();
        assert_eq!(pre.backend, "btrfs");
        assert_eq!(
            pre.snapshots,
            ["/srv/data/web/.snapshots/pre-web-20240101T000000"]
        );
        let v = serde_json::to_value(&pre).unwrap();
        assert_eq!(v["blockers"][0]["kind"], "nested_subvolume");
    }

    #[tokio::test]
    async fn snapshots_are_listed_with_their_age() {
        let h = helper();
        h.on::<BtrfsSnapshots, _>(|_p: BtrfsSubvolumeParams| {
            Ok(BtrfsSnapshotsResult {
                snapshot_dir: true,
                snapshots: vec![BtrfsSnapshotRow {
                    name: "pre-web-20240101T000000".into(),
                    subvolume_id: 301,
                    uuid: "u-301".into(),
                    creation_time: Some("2024-01-01 00:00:00 +0000".into()),
                }],
                other: 1,
                hidden: 0,
                unreadable: 0,
                truncated: false,
            })
        });
        let l = mgr(&h).list_snapshots(&sv("/srv/data/web")).await.unwrap();
        assert_eq!(
            l.snapshots[0].name,
            "/srv/data/web/.snapshots/pre-web-20240101T000000"
        );
        assert_eq!(l.snapshots[0].creation, Some(1_704_067_200));
        assert!(l.snapshots[0].age_seconds.unwrap() > 0);
        assert_eq!(l.other, 1);
    }

    #[tokio::test]
    async fn a_snapshot_is_taken_and_destroyed_by_path() {
        let h = helper();
        h.on::<BtrfsSnapshot, _>(|p: BtrfsSnapshotParams| {
            Ok(BtrfsSnapshotResult {
                snapshot: PathRef {
                    root: p.subvolume.root.clone(),
                    rel: p
                        .subvolume
                        .rel
                        .join_rel(&format!(".snapshots/pre-{}-20240101T000000", p.slug))
                        .unwrap(),
                },
                before: None,
                after: None,
            })
        });
        h.on::<BtrfsSnapshotDelete, _>(|p: BtrfsSnapshotDeleteParams| {
            Ok(BtrfsDeleteResult {
                deleted: p.snapshot,
                subvolume_id: 301,
                before: None,
            })
        });
        let m = mgr(&h);
        let slug = PreOpSlug::parse("web").unwrap();
        let taken = m
            .create_snapshot(&sv("/srv/data/web"), &slug)
            .await
            .unwrap();
        assert_eq!(taken, "/srv/data/web/.snapshots/pre-web-20240101T000000");
        let id = m
            .destroy_snapshot(&BtrfsSnapshotPath::parse(&taken).unwrap())
            .await
            .unwrap();
        assert_eq!(id, 301);
        assert_eq!(
            h.calls_of(Method::BtrfsSnapshotDelete)[0].params,
            serde_json::json!({"role": "admin", "snapshot": pref("web/.snapshots/pre-web-20240101T000000")})
        );
    }

    // ---- the read-back after a snapshot destroy ----------------------------
    //
    // The destroy says the node ran it; the subvolume's snapshot list after it
    // says whether it is gone. Both callers get the same answer, from here.

    const SNAPSHOT: &str = "/srv/data/web/.snapshots/pre-web-20240101T000000";

    /// A helper that destroys the snapshot and then answers the listing with
    /// `rows`, or fails it when `rows` is `None`.
    fn serve_destroy(h: &FakeHelper, rows: Option<Vec<BtrfsSnapshotRow>>) {
        h.on::<BtrfsSnapshotDelete, _>(|p: BtrfsSnapshotDeleteParams| {
            Ok(BtrfsDeleteResult {
                deleted: p.snapshot,
                subvolume_id: 301,
                before: None,
            })
        });
        match rows {
            None => {
                h.on::<BtrfsSnapshots, _>(|_| Err(HelperError::new(ErrorKind::Internal, "died")));
            }
            Some(rows) => {
                h.on::<BtrfsSnapshots, _>(move |_| {
                    Ok(BtrfsSnapshotsResult {
                        snapshot_dir: true,
                        snapshots: rows.clone(),
                        other: 0,
                        hidden: 0,
                        unreadable: 0,
                        truncated: false,
                    })
                });
            }
        }
    }

    fn row(name: &str) -> BtrfsSnapshotRow {
        BtrfsSnapshotRow {
            name: name.into(),
            subvolume_id: 301,
            uuid: "u-301".into(),
            creation_time: None,
        }
    }

    /// The list no longer shows the snapshot: `exists` is false, beside the
    /// subvolume id the destroy returned.
    #[tokio::test]
    async fn a_destroyed_btrfs_snapshot_the_list_no_longer_shows_is_reported_gone() {
        let h = helper();
        serve_destroy(&h, Some(vec![]));
        let (id, exists) = mgr(&h)
            .destroy_snapshot_and_verify(&BtrfsSnapshotPath::parse(SNAPSHOT).unwrap())
            .await
            .unwrap();
        assert_eq!((id, exists), (301, PostState::There(false)));
    }

    /// The list still shows it after the destroy reported success:
    /// `verify_failed`, naming the snapshot by the path the caller used.
    #[tokio::test]
    async fn a_btrfs_snapshot_still_listed_after_the_destroy_is_verify_failed() {
        let h = helper();
        serve_destroy(&h, Some(vec![row("pre-web-20240101T000000")]));
        let e = mgr(&h)
            .destroy_snapshot_and_verify(&BtrfsSnapshotPath::parse(SNAPSHOT).unwrap())
            .await
            .unwrap_err();
        match &e {
            HlError::VerifyFailed { message, data } => {
                assert!(message.contains(SNAPSHOT), "{message}");
                assert_eq!(data.get("what"), Some(&serde_json::json!("snapshot")));
                assert_eq!(data.get("exists"), Some(&serde_json::json!(true)));
                assert_eq!(data.get("snapshot"), Some(&serde_json::json!(SNAPSHOT)));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(crate::error::envelope(&e)["error"], "verify_failed");
    }

    /// A listing the node could not answer is not the destroy's failure: the
    /// destroy stands, its id is reported, and the read-back is null.
    #[tokio::test]
    async fn a_btrfs_listing_that_cannot_be_read_leaves_the_read_back_null() {
        let h = helper();
        serve_destroy(&h, None);
        let (id, exists) = mgr(&h)
            .destroy_snapshot_and_verify(&BtrfsSnapshotPath::parse(SNAPSHOT).unwrap())
            .await
            .unwrap();
        assert_eq!((id, exists), (301, PostState::Unknown));
    }
}
