//! Helper VM suite, the project lifecycle ops: `zfs.rename` in a session
//! over `zfs.rename_keys` and back, a snapshot's `guid`,
//! `docker.network_remove` refusing a network with a container attached,
//! `host.ref_scan` over a planted unit and the script it runs, `dir.rename`
//! of a plain project directory (`itest`) and of a btrfs subvolume
//! (`lcapps`), and a project subvolume's delete in the teardown's order.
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

/// `dir.rename` of a plain project directory in the `itest` projects root:
/// refused while a process works in it (`held`, naming it), refused onto
/// a name that exists, then renamed with its content and back.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_lifecycle_dir_rename_of_a_plain_project_directory() {
    use hlctrl_core::priv_client::proto::fs_ops::DirRename;
    let client = helper::client();
    let a = unique("lcdir");
    let b = unique("lcdir");
    let base = "/srv/hlctrl-compose-itest";
    guest_root_ok(&format!(
        "install -d {base}/{a}/data {base}/{b}-taken && printf 'x\\n' > {base}/{a}/data/f"
    ));
    let rename = |from: &str, to: &str| {
        call::<DirRename>(
            &client,
            json!({"from": {"root": "itest", "rel": from}, "to": {"root": "itest", "rel": to}}),
        )
    };
    // A process with its cwd in it holds it.
    let pidfile = format!("/tmp/{a}.pid");
    guest_root_ok(&format!(
        "cd {base}/{a}/data && (sleep 60 </dev/null >/dev/null 2>&1 & echo $! > {pidfile}) && sleep 1"
    ));
    let e = rename(&a, &b).await.unwrap_err();
    let data = expect_kind(&e, "conflict");
    assert_eq!(data["reason"], "held", "{data:?}");
    guest_root_ok(&format!("kill $(cat {pidfile}); rm -f {pidfile}; sleep 1"));
    let e = rename(&a, &format!("{b}-taken")).await.unwrap_err();
    assert_eq!(expect_kind(&e, "conflict")["reason"], "exists");
    rename(&a, &b).await.expect("renamed once free");
    assert_eq!(guest_root_ok(&format!("cat {base}/{b}/data/f")), "x\n");
    assert!(guest_root(&format!("test -e {base}/{a}")).status != 0);
    // Deeper than a project directory, or the root itself: refused.
    let e = rename(&format!("{b}/data"), "elsewhere").await.unwrap_err();
    expect_kind(&e, "schema");
    rename(&b, &a).await.expect("renamed back");
    guest_root_ok(&format!("rm -rf {base}/{a} {base}/{b}-taken"));
}

/// A subvolume-backed project in the btrfs projects root `lcapps`: created
/// with `btrfs.subvolume_create`, renamed with `dir.rename` (the same
/// subvolume, UUID unchanged), its delete blocked while it holds a compose
/// file and a `pre-` snapshot, then deleted once both are gone — the
/// teardown's order.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_lifecycle_btrfs_project_subvolume_rename_and_teardown() {
    use hlctrl_core::priv_client::proto::btrfs_ops::{
        BtrfsBlocker, BtrfsDestroyPreflight, BtrfsSnapshot, BtrfsSnapshotDelete,
        BtrfsSubvolumeCreate, BtrfsSubvolumeDelete, BtrfsSubvolumeShow,
    };
    use hlctrl_core::priv_client::proto::fs_ops::DirRename;
    let client = helper::client();
    let a = unique("lcbt");
    let b = unique("lcbt");
    let base = "/testbtrfs/lcapps";
    let at = |n: &str| json!({"root": "lcapps", "rel": n});
    call::<BtrfsSubvolumeCreate>(&client, json!({"subvolume": at(&a)}))
        .await
        .expect("subvolume create");
    let uuid = call::<BtrfsSubvolumeShow>(&client, json!({"path": at(&a)}))
        .await
        .expect("show")
        .expect("a subvolume")
        .uuid;
    guest_root_ok(&format!(
        "printf 'services: {{}}\\n' > {base}/{a}/compose.yaml"
    ));
    call::<DirRename>(&client, json!({"from": at(&a), "to": at(&b)}))
        .await
        .expect("dir.rename of a subvolume");
    let after = call::<BtrfsSubvolumeShow>(&client, json!({"path": at(&b)}))
        .await
        .expect("show")
        .expect("still a subvolume");
    assert_eq!(after.uuid, uuid, "a rename keeps the subvolume");
    let snap = call::<BtrfsSnapshot>(&client, json!({"subvolume": at(&b), "slug": "lc"}))
        .await
        .expect("pre- snapshot");
    let pre = call::<BtrfsDestroyPreflight>(&client, json!({"subvolume": at(&b)}))
        .await
        .expect("preflight");
    assert!(
        pre.blockers
            .iter()
            .any(|x| matches!(x, BtrfsBlocker::ProjectDirectory { .. })),
        "{pre:?}"
    );
    assert!(
        pre.blockers
            .iter()
            .any(|x| matches!(x, BtrfsBlocker::NestedSubvolume { .. })),
        "{pre:?}"
    );
    call::<BtrfsSnapshotDelete>(&client, json!({"snapshot": snap.snapshot}))
        .await
        .expect("snapshot delete");
    guest_root_ok(&format!("rm {base}/{b}/compose.yaml"));
    let pre = call::<BtrfsDestroyPreflight>(&client, json!({"subvolume": at(&b)}))
        .await
        .expect("preflight");
    assert!(pre.blockers.is_empty(), "{pre:?}");
    call::<BtrfsSubvolumeDelete>(
        &client,
        json!({"subvolume": at(&b), "subvolume_id": pre.subvolume_id}),
    )
    .await
    .expect("subvolume delete");
    assert!(guest_root(&format!("test -e {base}/{b}")).status != 0);
}
