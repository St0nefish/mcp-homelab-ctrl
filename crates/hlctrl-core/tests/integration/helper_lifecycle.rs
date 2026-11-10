//! Helper VM suite, the project lifecycle ops: `zfs.rename` in a session
//! over `zfs.rename_keys` and back, a snapshot's `guid`,
//! `docker.network_remove` refusing a network with a container attached,
//! and `host.ref_scan` over a planted unit and the script it runs.
//!
//! Every test is `#[ignore]` + `#[serial]`. Run via:
//!   ./integration/vm-local-test.sh helper_lifecycle

use hlctrl_core::priv_client::proto::host_ops::{Needle, NeedlePath, Needles, RefScope, Scopes};
use hlctrl_core::priv_client::proto::ops::{Holder, HolderTool};
use hlctrl_core::priv_client::proto::role::NetworkName;
use hlctrl_core::priv_client::proto::zfs_ops::{Dataset, ZfsCreate, ZfsSnapshot, ZfsSnapshots};
use serde_json::json;
use serial_test::serial;

use crate::common::helper::{self, expect_kind, guest_root, guest_root_ok};
use crate::helper_util::{call, unique};

fn holder() -> Holder {
    Holder {
        tool: HolderTool::Cli,
        op: "project.rename".to_string(),
        reason: Some("helper VM suite".to_string()),
    }
}

/// The `guid` of the first snapshot under `dataset`.
async fn snapshot_guid(client: &hlctrl_core::priv_client::PrivClient, dataset: &str) -> u64 {
    call::<ZfsSnapshots>(client, json!({"root": dataset}))
        .await
        .expect("snapshots")
        .snapshots
        .first()
        .and_then(|s| s.guid)
        .expect("a guid")
}

/// A dataset renamed inside a session holding exactly the keys
/// `zfs.rename_keys` gave, then back; its snapshot keeps its `guid`.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_lifecycle_rename_and_back_keeps_the_snapshot_guid() {
    let client = helper::client();
    let a = format!("testpool/hl/files/{}", unique("lca"));
    let b = format!("testpool/hl/files/{}", unique("lcb"));
    call::<ZfsCreate>(&client, json!({"dataset": a}))
        .await
        .expect("create");
    call::<ZfsSnapshot>(&client, json!({"dataset": a, "slug": "lc"}))
        .await
        .expect("snapshot");
    let before = snapshot_guid(&client, &a).await;
    let (da, db) = (Dataset::parse(&a).unwrap(), Dataset::parse(&b).unwrap());
    let admin = helper::admin();
    let keys = client
        .zfs_rename_keys(&da, &db, &admin)
        .await
        .expect("rename keys");
    // Outside a session: refused, nothing renamed.
    let e = client
        .call::<hlctrl_core::priv_client::proto::zfs_ops::ZfsRename>(
            &hlctrl_core::priv_client::proto::zfs_ops::ZfsRenameParams {
                from: da.clone(),
                to: db.clone(),
                role: admin.clone(),
            },
        )
        .await
        .unwrap_err();
    expect_kind(&e, "lock_violation");
    let mut s = client.session(keys, 5000, holder()).await.expect("session");
    let r = s.zfs_rename(&da, &db, &admin).await.expect("rename");
    assert_eq!(r.to, b);
    drop(s);
    assert!(guest_root(&format!("zfs list -H -o name {a}")).status != 0);
    guest_root_ok(&format!("zfs list -H -o name {b}"));
    assert_eq!(
        snapshot_guid(&client, &b).await,
        before,
        "a rename keeps the snapshot's guid"
    );
    let keys = client
        .zfs_rename_keys(&db, &da, &admin)
        .await
        .expect("keys back");
    let mut s = client.session(keys, 5000, holder()).await.expect("session");
    s.zfs_rename(&db, &da, &admin).await.expect("rename back");
    drop(s);
    guest_root_ok(&format!("zfs destroy -r {a}"));
}

/// `docker.network_remove` refuses a network with a container attached,
/// naming it, and removes it once it is free.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_lifecycle_network_remove_refuses_endpoints() {
    let client = helper::client();
    let net = unique("net-lc");
    let ctr = unique("lc-holder");
    guest_root_ok(&format!("docker network create --internal {net}"));
    guest_root_ok(&format!(
        "docker run -d --name {ctr} --network {net} busybox sleep 600"
    ));
    let name = NetworkName::parse(&net).unwrap();
    let e = client
        .docker_network_remove(&name, None, &helper::admin())
        .await
        .unwrap_err();
    let data = expect_kind(&e, "conflict");
    assert_eq!(data["reason"], "in_use", "{data:?}");
    guest_root_ok(&format!("docker rm -f {ctr}"));
    client
        .docker_network_remove(&name, None, &helper::admin())
        .await
        .expect("removed once free");
    assert!(guest_root(&format!("docker network inspect {net}")).status != 0);
}

/// `host.ref_scan` finds a planted unit and the script its `ExecStart=`
/// names, and only at path boundaries.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_lifecycle_ref_scan_finds_a_planted_unit() {
    let client = helper::client();
    let tag = unique("lc");
    let unit = format!("/etc/systemd/system/hlctrl-{tag}.service");
    let script = format!("/usr/local/bin/hlctrl-{tag}.sh");
    guest_root_ok(&format!(
        "printf '[Service]\\nExecStart={script}\\n' > {unit} && \
         printf '#!/bin/sh\\ncd /testpool/hl/apps/{tag}\\ncd /testpool/hl/apps/{tag}-tools\\n' > {script} && \
         chmod 755 {script}"
    ));
    let needles = Needles::new(vec![Needle::Path(
        NeedlePath::parse(&format!("/testpool/hl/apps/{tag}")).unwrap(),
    )])
    .unwrap();
    let scopes = Scopes::new(vec![RefScope::SystemdUnits, RefScope::UnitExecTargets]).unwrap();
    let r = client
        .host_ref_scan(needles, scopes, &helper::admin())
        .await
        .expect("ref scan");
    guest_root_ok(&format!("rm -f {unit} {script}"));
    let hits: Vec<(&str, u32)> = r
        .matches
        .iter()
        .map(|m| (m.path.as_str(), m.line))
        .collect();
    assert_eq!(hits, vec![(script.as_str(), 2)], "{r:?}");
}
