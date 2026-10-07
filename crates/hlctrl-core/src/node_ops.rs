//! Node-scoped helper ops that name no service and no dataset: the docker
//! image surface (`docker.image_ls`, `docker.df`, `docker.image_prune`) and
//! `lock.status`.
//!
//! The caller names a node of the inventory; it is a lookup key, never a
//! host. Every value a caller adds becomes the helper's own newtype in this
//! module's `parse_*` functions before anything is sent.

use hlctrl_priv::proto::docker_ops::{
    DfResult, DockerDf, DockerImageLs, DockerImagePrune, ImagePruneParams, ImagePruneResult,
    ImageRow, PruneHours, PruneMode,
};
use hlctrl_priv::proto::ops::{
    LockHolder, LockKind, LockRef, LockStatus, LockStatusParams, NoParams,
};
use hlctrl_priv::proto::types::LockName;
use hlctrl_priv::proto::zfs_ops::Dataset;
use serde::Serialize;

use crate::error::{HlError, Result, holder_age};
use crate::fs::resolve::reject_wildcard;
use crate::inventory::Inventory;
use crate::priv_client::PrivClient;
use crate::ssh::SshRunner;

/// The helper client of the enabled inventory node `node`.
///
/// # Errors
///
/// [`HlError::UnknownNode`] for a name that is not an enabled node.
pub fn node_client(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
) -> Result<PrivClient> {
    let entry = inv
        .get(node)
        .filter(|e| e.enabled)
        .ok_or_else(|| HlError::UnknownNode {
            node: node.to_string(),
        })?;
    Ok(runner.priv_client(&entry.ssh_host, user))
}

/// What `docker.image_prune` removes, from the caller's one optional number:
/// dangling images without it, every unused image older than that many hours
/// with it.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for hours outside the helper's range.
pub fn prune_mode(unused_older_than_hours: Option<u32>) -> Result<PruneMode> {
    match unused_older_than_hours {
        None => Ok(PruneMode::Dangling),
        Some(h) => PruneHours::parse(h)
            .map(PruneMode::UnusedOlderThan)
            .map_err(|e| HlError::InvalidInput {
                message: e.to_string(),
            }),
    }
}

/// The images on a node (`docker.image_ls`).
///
/// # Errors
///
/// [`HlError::UnknownNode`]; the helper's errors (`unreachable`,
/// `helper_unavailable`, ...) as they are.
pub async fn docker_image_ls(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
) -> Result<Vec<ImageRow>> {
    node_client(runner, inv, user, node)?
        .call::<DockerImageLs>(&NoParams {})
        .await
}

/// Docker's disk usage on a node (`docker.df`).
///
/// # Errors
///
/// As [`docker_image_ls`].
pub async fn docker_df(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
) -> Result<DfResult> {
    node_client(runner, inv, user, node)?
        .call::<DockerDf>(&NoParams {})
        .await
}

/// Remove images on a node (`docker.image_prune`). IRREVERSIBLE. Images
/// only: never volumes, containers or networks.
///
/// # Errors
///
/// As [`docker_image_ls`].
pub async fn docker_image_prune(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    mode: PruneMode,
) -> Result<ImagePruneResult> {
    node_client(runner, inv, user, node)?
        .call::<DockerImagePrune>(&ImagePruneParams { mode })
        .await
}

/// A held lock with how long it has been held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeldLock {
    #[serde(flatten)]
    pub lock: LockHolder,
    /// e.g. `3m12s`, when the holder recorded when it took the lock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age: Option<String>,
}

/// The filter of a `lock.status` call: project directory names and dataset
/// names, each at most once. Empty is every lock.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a project that is not a lock name, a dataset
/// that is not a canonical dataset name, or more than 4096 keys.
pub fn lock_filter(projects: &[String], datasets: &[String]) -> Result<Option<Vec<LockRef>>> {
    let invalid = |e: String| HlError::InvalidInput { message: e };
    let mut keys = Vec::new();
    for p in projects {
        reject_wildcard("project", p)?;
        let name = LockName::parse(p).map_err(|e| invalid(e.to_string()))?;
        keys.push(LockRef {
            kind: LockKind::Project,
            // The helper spells project keys lowercased (§9.2).
            name: name.as_str().to_ascii_lowercase(),
        });
    }
    for d in datasets {
        let d = Dataset::parse(d).map_err(|e| invalid(e.to_string()))?;
        keys.push(LockRef {
            kind: LockKind::Dataset,
            name: d.to_string(),
        });
    }
    keys.sort();
    keys.dedup();
    if keys.len() > 4096 {
        return Err(invalid("at most 4096 keys".to_string()));
    }
    Ok((!keys.is_empty()).then_some(keys))
}

/// Every flock the node's helper sees held (`lock.status`), or those on the
/// `filter`'s keys. Read-only: takes no lock.
///
/// # Errors
///
/// As [`docker_image_ls`].
pub async fn lock_status(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: &str,
    filter: Option<Vec<LockRef>>,
) -> Result<Vec<HeldLock>> {
    let held = node_client(runner, inv, user, node)?
        .call::<LockStatus>(&LockStatusParams { keys: filter })
        .await?;
    let now = chrono::Utc::now();
    Ok(held
        .into_iter()
        .map(|lock| HeldLock {
            age: lock.since.as_deref().and_then(|s| holder_age(s, now)),
            lock,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use hlctrl_priv::proto::docker_ops::DfRow;
    use hlctrl_priv::proto::ops::{Holder, HolderTool, LockMode};
    use hlctrl_priv::proto::{ErrorKind, HelperError, Method};

    use super::*;
    use crate::priv_client::testing::FakeHelper;

    fn inv() -> Inventory {
        Inventory::from_str(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    \
             docker_root: /srv\n    zfs: false\n    enabled: true\n  \
             off:\n    ssh_host: off-host\n    ssh_user: admin\n    docker_root: /srv\n    \
             zfs: false\n    enabled: false\n",
        )
        .unwrap()
    }

    fn image(tag: &str) -> ImageRow {
        ImageRow {
            id: "sha256:abc".into(),
            repository: "nginx".into(),
            tag: tag.into(),
            digest: "sha256:def".into(),
            created_at: "2026-01-01 00:00:00 +0000 UTC".into(),
            size: "190MB".into(),
        }
    }

    #[tokio::test]
    async fn image_ls_and_df_return_what_the_helper_says() {
        let h = FakeHelper::new();
        h.on::<DockerImageLs, _>(|_| Ok(vec![image("1.27")]));
        h.on::<DockerDf, _>(|_| {
            Ok(DfResult {
                images: DfRow {
                    total: "4".into(),
                    active: "2".into(),
                    size: "1GB".into(),
                    reclaimable: "500MB".into(),
                },
                ..Default::default()
            })
        });
        let rows = docker_image_ls(&h, &inv(), "hlctrl", "charlie")
            .await
            .unwrap();
        assert_eq!(rows[0].tag, "1.27");
        let df = docker_df(&h, &inv(), "hlctrl", "charlie").await.unwrap();
        assert_eq!(df.images.reclaimable, "500MB");
    }

    #[tokio::test]
    async fn an_unknown_or_disabled_node_is_unknown_node_and_nothing_is_called() {
        let h = FakeHelper::new();
        for node in ["nope", "off", "charlie*"] {
            let e = docker_df(&h, &inv(), "hlctrl", node).await.unwrap_err();
            assert!(matches!(e, HlError::UnknownNode { .. }), "{node}: {e:?}");
        }
        assert!(h.calls().is_empty());
    }

    #[tokio::test]
    async fn image_prune_sends_the_mode_and_keeps_a_helper_refusal_typed() {
        let h = FakeHelper::new();
        h.on::<DockerImagePrune, _>(|p| {
            assert_eq!(
                p.mode,
                PruneMode::UnusedOlderThan(PruneHours::parse(72).unwrap())
            );
            Ok(ImagePruneResult {
                deleted: vec!["sha256:abc".into()],
                untagged: vec![],
                space_reclaimed: "1.2GB".into(),
            })
        });
        let mode = prune_mode(Some(72)).unwrap();
        let out = docker_image_prune(&h, &inv(), "hlctrl", "charlie", mode)
            .await
            .unwrap();
        assert_eq!(out.space_reclaimed, "1.2GB");

        h.on::<DockerImagePrune, _>(|_| Err(HelperError::new(ErrorKind::Denied, "no docker")));
        let e = docker_image_prune(&h, &inv(), "hlctrl", "charlie", PruneMode::Dangling)
            .await
            .unwrap_err();
        assert!(matches!(e, HlError::Denied { .. }), "{e:?}");
    }

    #[test]
    fn prune_mode_is_dangling_or_a_bounded_age() {
        assert_eq!(prune_mode(None).unwrap(), PruneMode::Dangling);
        assert!(prune_mode(Some(1)).is_ok());
        assert!(prune_mode(Some(8760)).is_ok());
        for bad in [0, 8761] {
            assert!(matches!(
                prune_mode(Some(bad)),
                Err(HlError::InvalidInput { .. })
            ));
        }
    }

    #[test]
    fn lock_filter_builds_the_helpers_keys_and_refuses_bad_names() {
        assert_eq!(lock_filter(&[], &[]).unwrap(), None);
        let f = lock_filter(&["MyApp".into()], &["tank/app".into()])
            .unwrap()
            .unwrap();
        assert_eq!(f.len(), 2);
        assert!(
            f.iter()
                .any(|k| k.kind == LockKind::Project && k.name == "myapp")
        );
        assert!(
            f.iter()
                .any(|k| k.kind == LockKind::Dataset && k.name == "tank/app")
        );
        assert!(lock_filter(&["a/b".into()], &[]).is_err());
        assert!(lock_filter(&["*".into()], &[]).is_err());
        assert!(lock_filter(&[], &["tank//app".into()]).is_err());
        assert!(lock_filter(&[], &["tank/*".into()]).is_err());
    }

    #[tokio::test]
    async fn lock_status_reports_holders_with_their_age() {
        let h = FakeHelper::new();
        h.on::<LockStatus, _>(|p| {
            assert_eq!(p.keys.as_ref().map(Vec::len), Some(1));
            Ok(vec![LockHolder {
                key: LockRef {
                    kind: LockKind::Project,
                    name: "myapp".into(),
                },
                mode: LockMode::Ex,
                pid: 412,
                peer_uid: Some(991),
                holder: Some(Holder {
                    tool: HolderTool::Mcp,
                    op: "file.write".into(),
                    reason: Some("edit".into()),
                }),
                since: Some("2020-01-01T00:00:00Z".into()),
            }])
        });
        let filter = lock_filter(&["myapp".into()], &[]).unwrap();
        let held = lock_status(&h, &inv(), "hlctrl", "charlie", filter)
            .await
            .unwrap();
        assert_eq!(held.len(), 1);
        assert!(held[0].age.is_some());
        let v = serde_json::to_value(&held[0]).unwrap();
        assert_eq!(v["key"]["name"], "myapp");
        assert_eq!(v["holder"]["op"], "file.write");
        assert_eq!(v["pid"], 412);
        assert!(v["age"].is_string());
        assert_eq!(h.calls_of(Method::LockStatus).len(), 1);
    }

    #[tokio::test]
    async fn lock_status_with_nothing_held_is_empty() {
        let h = FakeHelper::new();
        h.on::<LockStatus, _>(|p| {
            assert!(p.keys.is_none());
            Ok(vec![])
        });
        assert!(
            lock_status(&h, &inv(), "hlctrl", "charlie", None)
                .await
                .unwrap()
                .is_empty()
        );
    }
}
