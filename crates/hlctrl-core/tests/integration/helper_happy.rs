//! Helper VM suite, happy paths: the real `hlctrl-priv`, through the real
//! client, over real SSH relay channels as `hlctrl`
//! (`docs/decisions/node-privileged-helper.md` §14.4).
//!
//! The guest is provisioned by `integration/scripts/provision-helper.sh`; the
//! roots, datasets and projects named here are the ones
//! `integration/helper/guest-setup.sh` creates and
//! `integration/helper/policy.yaml` admits. Every result is checked against
//! the guest itself (as root, over the login user's SSH), never only against
//! what the helper reported.
//!
//! Every test is `#[ignore]` + `#[serial]`. Run via:
//!   cargo test -p hlctrl-core --test integration helper_ -- --ignored --test-threads=1

use std::sync::Arc;
use std::time::Duration;

use hlctrl_core::fs::destroy::DestroyOptions;
use hlctrl_core::fs::path::DatasetName;
use hlctrl_core::fs::zfs::ZfsManager;
use hlctrl_core::priv_client::StreamBuffers;
use hlctrl_core::priv_client::proto::btrfs_ops::BtrfsSnapshot;
use hlctrl_core::priv_client::proto::docker_ops::{ComposePs, ComposeRun};
use hlctrl_core::priv_client::proto::fs_ops::{
    DirCreate, DirList, FileRemove, SecretEnvKeys, SecretSet,
};
use hlctrl_core::priv_client::proto::ops::{Holder, HolderTool, LockKey, LockKind, LockMode};
use hlctrl_core::priv_client::proto::zfs_ops::{
    ZfsCreate, ZfsDestroyKeys, ZfsHoldPlace, ZfsHoldRelease, ZfsRollback, ZfsShare, ZfsSnapshot,
    ZfsUnshare,
};
use hlctrl_core::ssh::SshRunner;
use serde_json::json;
use serial_test::serial;

use crate::common::helper::{
    self, HLCTRL_UID, expect_kind, guest_exists, guest_root, guest_root_ok, guest_sha256,
    guest_stat,
};
use crate::common::vm::vm_node;
use crate::helper_util::{
    GuestContainer, call, call_with_input, content_decl, exec, read_file, sha256_hex, unique,
    write_file,
};

fn holder(op: &str) -> Holder {
    Holder {
        tool: HolderTool::Cli,
        op: op.to_string(),
        reason: Some("helper VM suite".to_string()),
    }
}

/// `meta.hello` through the relay: the helper sees the `hlctrl` uid, every
/// node feature of the guest, and the digest of the policy file the guest
/// actually holds.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_hello_reports_the_guest() {
    let client = helper::client();
    let info = client.hello().await.expect("meta.hello");
    let h = &info.hello;
    assert_eq!(h.peer_uid, HLCTRL_UID, "{h:?}");
    assert!(
        h.features.zfs && h.features.btrfs && h.features.docker,
        "{h:?}"
    );
    assert!(info.skew.is_empty(), "same build, no skew: {:?}", info.skew);
    let on_disk = guest_sha256("/etc/hlctrl/policy.yaml");
    assert_eq!(h.policy_digest, format!("sha256:{on_disk}"));
}

/// A new file takes its parent's ids and the parent's mode without x
/// (§7.3); explicit numeric and named ids are applied as given (§7.2).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_file_create_ownership() {
    let client = helper::client();

    // Inherited: files/owned is 1234:1234 0750 → the file is 1234:1234 0640.
    let name = unique("inherit");
    let rel = format!("owned/{name}");
    let r = write_file(&client, "files", &rel, b"inherited\n", json!({}))
        .await
        .expect("create with inherited ids");
    assert!(r.created && r.before.is_none(), "{r:?}");
    let after = r.after.expect("after");
    assert_eq!(
        (after.uid, after.gid, after.mode & 0o7777),
        (1234, 1234, 0o640)
    );
    assert_eq!(
        guest_stat(&format!("/testpool/hl/files/{rel}")),
        (1234, 1234, "640".to_string(), 1)
    );

    // Numeric ids and an explicit mode.
    let rel = format!("owned/{}", unique("numeric"));
    write_file(
        &client,
        "files",
        &rel,
        b"numeric\n",
        json!({"owner": 4321, "group": 4322, "mode": 0o604}),
    )
    .await
    .expect("create with numeric ids");
    assert_eq!(
        guest_stat(&format!("/testpool/hl/files/{rel}")),
        (4321, 4322, "604".to_string(), 1)
    );

    // Named ids resolve against the guest's /etc/passwd and /etc/group.
    let rel = format!("owned/{}", unique("named"));
    write_file(
        &client,
        "files",
        &rel,
        b"named\n",
        json!({"owner": "nobody", "group": "nogroup"}),
    )
    .await
    .expect("create with named ids");
    let nobody: u32 = guest_root_ok("id -u nobody").trim().parse().unwrap();
    let nogroup: u32 = guest_root_ok("getent group nogroup | cut -d: -f3")
        .trim()
        .parse()
        .unwrap();
    let (uid, gid, _, _) = guest_stat(&format!("/testpool/hl/files/{rel}"));
    assert_eq!((uid, gid), (nobody, nogroup));

    // An unknown name is invalid_input, and nothing is created.
    let rel = format!("owned/{}", unique("unknown"));
    let e = write_file(
        &client,
        "files",
        &rel,
        b"x",
        json!({"owner": "no-such-account"}),
    )
    .await
    .expect_err("an unknown account name");
    expect_kind(&e, "invalid_input");
    assert!(!guest_exists(&format!("/testpool/hl/files/{rel}")));
}

/// Under a setgid directory (files/sgid, 1234:2345 02775), a new directory
/// inherits the group and the setgid bit, and a new file the group (§7.3).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_setgid_dir_inheritance() {
    let client = helper::client();
    let dir = format!("sgid/{}", unique("d"));
    let r = call::<DirCreate>(
        &client,
        json!({"path": {"root": "files", "rel": dir}, "parents": false}),
    )
    .await
    .expect("dir.create under a setgid dir");
    assert_eq!(r.created.len(), 1, "{r:?}");
    assert_eq!(
        guest_stat(&format!("/testpool/hl/files/{dir}")),
        (1234, 2345, "2775".to_string(), 2)
    );

    let file = format!("{dir}/f.txt");
    write_file(&client, "files", &file, b"g\n", json!({}))
        .await
        .expect("file under the new dir");
    let (uid, gid, mode, _) = guest_stat(&format!("/testpool/hl/files/{file}"));
    assert_eq!((uid, gid, mode.as_str()), (1234, 2345, "664"));
}

/// An edit is in place (§7.6): content changes, inode, ids and mode do not;
/// a stale `expect` is `stale_read` and changes nothing.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_edit_keeps_ownership() {
    let client = helper::client();
    let rel = format!("owned/{}", unique("edit"));
    let path = format!("/testpool/hl/files/{rel}");
    write_file(
        &client,
        "files",
        &rel,
        b"one\n",
        json!({"owner": 4321, "group": 4322, "mode": 0o640}),
    )
    .await
    .expect("create");
    let ino_before = guest_root_ok(&format!("stat -c %i '{path}'"));

    let e = write_file(
        &client,
        "files",
        &rel,
        b"two\n",
        json!({"expect": {"sha256": sha256_hex(b"not the content")}}),
    )
    .await
    .expect_err("a stale expect");
    expect_kind(&e, "stale_read");
    assert_eq!(guest_root_ok(&format!("cat '{path}'")), "one\n");

    let r = write_file(
        &client,
        "files",
        &rel,
        b"two\n",
        json!({"expect": {"sha256": sha256_hex(b"one\n")}}),
    )
    .await
    .expect("edit");
    assert!(!r.created, "{r:?}");
    assert_eq!(guest_root_ok(&format!("cat '{path}'")), "two\n");
    assert_eq!(guest_stat(&path), (4321, 4322, "640".to_string(), 1));
    assert_eq!(guest_root_ok(&format!("stat -c %i '{path}'")), ino_before);

    let (content, _) = read_file(&client, "files", &rel).await.expect("read back");
    assert_eq!(content, b"two\n");
}

/// `secret.set` writes `secrets/<name>` (0600 for `*.env`), `secret.env_keys`
/// lists its keys and never its values, and the value cannot be read back
/// through any op (§8).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_secret_set_and_env_keys() {
    let client = helper::client();
    let name = format!("{}.env", unique("app"));
    let value = b"API_TOKEN=s3cr3t-value\nexport DB_PASS='p w'\n";
    let r = call_with_input::<SecretSet>(
        &client,
        json!({
            "project": "db", "name": name, "expect": {"absent": true},
            "content": content_decl(value),
        }),
        value,
    )
    .await
    .expect("secret.set");
    assert!(r.created, "{r:?}");
    let path = format!("/testpool/hl/apps/db/secrets/{name}");
    let (_, _, mode, _) = guest_stat(&path);
    assert_eq!(mode, "600");
    assert_eq!(guest_sha256(&path), sha256_hex(value));

    let keys = call::<SecretEnvKeys>(&client, json!({"project": "db", "name": name}))
        .await
        .expect("secret.env_keys");
    assert_eq!(keys.keys, vec!["API_TOKEN", "DB_PASS"]);

    let e = read_file(&client, "apps", &format!("db/secrets/{name}"))
        .await
        .expect_err("a secret is never readable");
    helper::expect_denied(&e, "secret_dir");

    // The listing shows the name and size, no ids, mode or link count.
    let listing = call::<DirList>(
        &client,
        json!({"path": {"root": "apps", "rel": "db/secrets"}}),
    )
    .await
    .expect("dir.list of secrets/");
    let entry = listing
        .entries
        .iter()
        .find(|e| e.rel.ends_with(&name))
        .unwrap_or_else(|| panic!("{name} listed: {listing:?}"));
    assert_eq!(entry.size, value.len() as u64);
    assert!(entry.uid.is_none() && entry.mode.is_none() && entry.nlink.is_none());
    let shown = serde_json::to_string(&listing).unwrap();
    assert!(!shown.contains("s3cr3t"), "{shown}");

    call::<FileRemove>(
        &client,
        json!({"path": {"root": "apps", "rel": format!("db/secrets/{name}")}, "expect": {"any": true}}),
    )
    .await
    .expect("file.remove of the secret");
    assert!(!guest_exists(&path));
}

fn compose_containers(project: &str) -> String {
    guest_root_ok(&format!(
        "docker ps -a --filter label=com.docker.compose.project={project} --format '{{{{.Names}}}} {{{{.State}}}}'"
    ))
}

/// `compose.run up` then `down` on project `web`: the container runs with
/// the real project directory in its labels, then is gone.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_compose_up_down() {
    let client = helper::client();
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<ComposeRun>(
            &crate::helper_util::params(json!({"project": "web", "verb": "up"})),
            None,
            &mut sink,
        )
        .await
        .expect("compose.run up");
    assert_eq!(
        r.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&sink.err)
    );
    let ps = call::<ComposePs>(&client, json!({"project": "web"}))
        .await
        .expect("compose.ps");
    assert!(
        ps.iter()
            .any(|c| c.service == "app" && c.state == "running"),
        "{ps:?}"
    );
    assert!(compose_containers("web").contains("running"));
    let wd = guest_root_ok(
        "docker ps --filter label=com.docker.compose.project=web \
         --format '{{.Label \"com.docker.compose.project.working_dir\"}}'",
    );
    assert_eq!(wd.trim(), "/testpool/hl/apps/web");

    // `kill` of the named service: the container is stopped by the signal
    // and kept (nothing is removed); a whole-project kill is refused.
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<ComposeRun>(
            &crate::helper_util::params(
                json!({"project": "web", "verb": {"kill": "KILL"}, "services": ["app"]}),
            ),
            None,
            &mut sink,
        )
        .await
        .expect("compose.run kill");
    assert_eq!(
        r.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&sink.err)
    );
    let ps = call::<ComposePs>(&client, json!({"project": "web"}))
        .await
        .expect("compose.ps after kill");
    assert!(
        ps.iter().any(|c| c.service == "app" && c.state == "exited"),
        "{ps:?}"
    );
    assert!(compose_containers("web").contains("exited"));
    let mut sink = StreamBuffers::default();
    let e = client
        .call_streaming::<ComposeRun>(
            &crate::helper_util::params(json!({"project": "web", "verb": {"kill": "KILL"}})),
            None,
            &mut sink,
        )
        .await
        .expect_err("a whole-project kill");
    expect_kind(&e, "schema");

    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<ComposeRun>(
            &crate::helper_util::params(json!({"project": "web", "verb": "down"})),
            None,
            &mut sink,
        )
        .await
        .expect("compose.run down");
    assert_eq!(
        r.exit_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&sink.err)
    );
    assert_eq!(compose_containers("web").trim(), "");
}

/// ZFS through the helper: create with ids, mode and a property; snapshot,
/// edit, roll back; destroy the tree with the controller's own destroy flow
/// (§11.11).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_zfs_create_snapshot_rollback_destroy() {
    let client = helper::client();
    let leaf = unique("ds");
    let ds = format!("testpool/hl/files/{leaf}");
    let mnt = format!("/testpool/hl/files/{leaf}");

    let r = call::<ZfsCreate>(
        &client,
        json!({"dataset": ds, "owner": 4321, "group": 4322, "mode": 0o750,
               "props": {"compression": "lz4"}}),
    )
    .await
    .expect("zfs.create");
    assert_eq!(r.mountpoint.as_deref(), Some(mnt.as_str()), "{r:?}");
    assert_eq!(
        guest_root_ok(&format!("findmnt -n -o SOURCE '{mnt}'")).trim(),
        ds
    );
    assert_eq!(guest_stat(&mnt), (4321, 4322, "750".to_string(), 2));
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value compression '{ds}'")).trim(),
        "lz4"
    );

    let data = format!("{leaf}/data.txt");
    write_file(&client, "files", &data, b"before\n", json!({}))
        .await
        .expect("write into the new dataset");
    let snap = call::<ZfsSnapshot>(&client, json!({"dataset": ds, "slug": "itest"}))
        .await
        .expect("zfs.snapshot")
        .snapshot;
    assert!(
        snap.to_string().starts_with(&format!("{ds}@pre-itest-")),
        "{snap}"
    );
    // The helper stamps the retention on the snapshot itself; no hold unless asked.
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value dredge:ttl '{snap}'")).trim(),
        "14d"
    );
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value userrefs '{snap}'")).trim(),
        "0"
    );
    write_file(
        &client,
        "files",
        &data,
        b"after\n",
        json!({"expect": {"sha256": sha256_hex(b"before\n")}}),
    )
    .await
    .expect("edit after the snapshot");
    let rb = call::<ZfsRollback>(&client, json!({"snapshot": snap.to_string()}))
        .await
        .expect("zfs.rollback");
    assert!(rb.destroyed.is_empty(), "{rb:?}");
    let (content, _) = read_file(&client, "files", &data).await.expect("read");
    assert_eq!(content, b"before\n", "rollback restored the content");

    // With `hold`, the snapshot also carries the helper's hold. Released
    // here so the tree destroy below is not blocked by it.
    let held = call::<ZfsSnapshot>(
        &client,
        json!({"dataset": ds, "slug": "itest-hold", "hold": true}),
    )
    .await
    .expect("zfs.snapshot with hold")
    .snapshot;
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value dredge:ttl '{held}'")).trim(),
        "14d"
    );
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value userrefs '{held}'")).trim(),
        "1"
    );
    guest_root_ok(&format!("zfs release hlctrl '{held}'"));

    // A caller-chosen ttl is the property's value and is reported back.
    let custom = call::<ZfsSnapshot>(
        &client,
        json!({"dataset": ds, "slug": "itest-ttl", "ttl": "90d"}),
    )
    .await
    .expect("zfs.snapshot with ttl");
    assert_eq!(custom.ttl, "90d");
    assert_eq!(
        guest_root_ok(&format!(
            "zfs get -H -o value dredge:ttl '{}'",
            custom.snapshot
        ))
        .trim(),
        "90d"
    );
    // `never` together with a hold.
    let keep = call::<ZfsSnapshot>(
        &client,
        json!({"dataset": ds, "slug": "itest-never", "ttl": "never", "hold": true}),
    )
    .await
    .expect("zfs.snapshot with ttl never and hold");
    assert_eq!(keep.ttl, "never");
    assert!(keep.held);
    let keep = keep.snapshot;
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value dredge:ttl '{keep}'")).trim(),
        "never"
    );
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value userrefs '{keep}'")).trim(),
        "1"
    );
    guest_root_ok(&format!("zfs release hlctrl '{keep}'"));

    // zfs.hold_place / zfs.hold_release toggle the helper's own hold on an
    // existing snapshot, idempotently, and never touch another tag's hold.
    let target = custom.snapshot.to_string();
    let hold_params = json!({"dataset": ds, "snapshot": target});
    let placed = call::<ZfsHoldPlace>(&client, hold_params.clone())
        .await
        .expect("zfs.hold_place");
    assert!(placed.held && placed.changed, "{placed:?}");
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value userrefs '{target}'")).trim(),
        "1"
    );
    let again = call::<ZfsHoldPlace>(&client, hold_params.clone())
        .await
        .expect("zfs.hold_place again");
    assert!(again.held && !again.changed, "{again:?}");
    guest_root_ok(&format!("zfs hold itest-other '{target}'"));
    let released = call::<ZfsHoldRelease>(&client, hold_params.clone())
        .await
        .expect("zfs.hold_release");
    assert!(!released.held && released.changed, "{released:?}");
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value userrefs '{target}'")).trim(),
        "1",
        "the other tag's hold stays"
    );
    let again = call::<ZfsHoldRelease>(&client, hold_params.clone())
        .await
        .expect("zfs.hold_release again");
    assert!(!again.held && !again.changed, "{again:?}");
    guest_root_ok(&format!("zfs release itest-other '{target}'"));
    assert_eq!(
        guest_root_ok(&format!("zfs get -H -o value userrefs '{target}'")).trim(),
        "0"
    );
    let e = call::<ZfsHoldPlace>(
        &client,
        json!({"dataset": ds, "snapshot": format!("{ds}@itest-missing")}),
    )
    .await
    .expect_err("a snapshot the dataset does not have");
    expect_kind(&e, "not_found");

    // A child, so the destroy is of a tree.
    call::<ZfsCreate>(&client, json!({"dataset": format!("{ds}/child")}))
        .await
        .expect("zfs.create child");

    destroy_with_controller(&client, &ds).await;
    assert!(!guest_exists(&mnt), "the mountpoint went with the dataset");
}

/// `zfs.diff` of a snapshot against the live filesystem and against a later
/// snapshot: each change kind comes back relative to the mountpoint, a
/// floor-named file is withheld and counted, and no snapshot is left behind.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_zfs_diff_reports_changes_since_a_snapshot() {
    use hlctrl_core::priv_client::proto::zfs_ops::{DiffChange, DiffFileType, ZfsDiff};

    let client = helper::client();
    let leaf = unique("diff");
    let ds = format!("testpool/hl/files/{leaf}");
    let mnt = format!("/testpool/hl/files/{leaf}");
    call::<ZfsCreate>(&client, json!({"dataset": ds}))
        .await
        .expect("zfs.create");
    guest_root_ok(&format!(
        "cd '{mnt}' && echo keep > keep.txt && echo old > old.txt && echo mod > mod.txt \
         && echo ren > ren.txt && zfs snapshot '{ds}@golden'"
    ));
    guest_root_ok(&format!(
        "cd '{mnt}' && echo more >> mod.txt && rm old.txt && mv ren.txt 'ren two.txt' \
         && echo new > 'new file' && echo x > .htpasswd"
    ));
    let snapshots = || guest_root_ok(&format!("zfs list -H -t snapshot -o name -d 1 '{ds}'"));
    let before = snapshots();

    let r = call::<ZfsDiff>(
        &client,
        json!({"dataset": ds, "from": format!("{ds}@golden")}),
    )
    .await
    .expect("zfs.diff against the live filesystem");
    assert_eq!(r.mountpoint, mnt);
    assert!(r.to.is_none());
    assert!(!r.truncated);
    assert_eq!(r.withheld, 1, "{r:?}");
    let has = |change: DiffChange, path: &str, new_path: Option<&str>| {
        r.entries.iter().any(|e| {
            e.change == change
                && e.file_type == DiffFileType::File
                && e.path == path
                && e.new_path.as_deref() == new_path
        })
    };
    assert!(has(DiffChange::Added, "new file", None), "{r:?}");
    assert!(has(DiffChange::Removed, "old.txt", None), "{r:?}");
    assert!(has(DiffChange::Modified, "mod.txt", None), "{r:?}");
    assert!(
        has(DiffChange::Renamed, "ren.txt", Some("ren two.txt")),
        "{r:?}"
    );
    assert!(r.entries.iter().all(|e| e.path != "keep.txt"), "{r:?}");
    assert!(r.entries.iter().all(|e| e.path != ".htpasswd"), "{r:?}");
    assert_eq!(
        u64::try_from(r.entries.len()).unwrap() + r.withheld,
        r.total
    );
    // The diff against the live filesystem leaves no snapshot behind.
    assert_eq!(snapshots(), before);

    // Between two snapshots: the same changes; then nothing since `@later`.
    guest_root_ok(&format!("zfs snapshot '{ds}@later'"));
    let r2 = call::<ZfsDiff>(
        &client,
        json!({"dataset": ds, "from": format!("{ds}@golden"), "to": format!("{ds}@later")}),
    )
    .await
    .expect("zfs.diff between snapshots");
    assert_eq!(r2.total, r.total, "{r2:?}");
    let r3 = call::<ZfsDiff>(
        &client,
        json!({"dataset": ds, "from": format!("{ds}@later")}),
    )
    .await
    .expect("zfs.diff with no change");
    assert_eq!((r3.total, r3.withheld), (0, 0), "{r3:?}");
    let e = call::<ZfsDiff>(
        &client,
        json!({"dataset": ds, "from": format!("{ds}@nope")}),
    )
    .await
    .expect_err("an unknown snapshot");
    expect_kind(&e, "not_found");

    guest_root_ok(&format!(
        "zfs destroy '{ds}@later' && zfs destroy '{ds}@golden'"
    ));
    destroy_with_controller(&client, &ds).await;
}

/// The destroy flow of the controller for `ds` (which unshares an NFS-shared
/// hierarchy itself).
async fn destroy_with_controller(client: &hlctrl_core::priv_client::PrivClient, ds: &str) {
    let policy = client.policy().await.expect("meta.policy_get");
    let runner: Arc<dyn SshRunner> = helper::runner();
    let mgr = ZfsManager::new(runner, vm_node().host.clone(), helper::helper_user())
        .with_guard(policy.guard().clone());
    let name = DatasetName::parse(ds).expect("dataset name");
    let outcome = mgr
        .destroy_dataset(&name, &DestroyOptions::default())
        .await
        .unwrap_or_else(|e| panic!("destroy {ds}: {e:?}"));
    assert!(outcome.destroyed.iter().any(|d| d == ds), "{outcome:?}");
    assert!(
        guest_root(&format!("zfs list -H -o name '{ds}'")).status != 0,
        "{ds} is gone"
    );
}

/// Whether `exportfs -v` on the guest lists `mnt`.
fn exported(mnt: &str) -> bool {
    guest_root_ok("exportfs -v")
        .lines()
        .any(|l| l.split_whitespace().next() == Some(mnt))
}

/// NFS share, unshare, and destroy of a shared dataset, all run by the
/// socket-activated `hlctrl-priv@.service` with its `RestrictAddressFamilies` filter
/// (open item §15.4): `zfs share` / `zfs unshare` run `exportfs` as the
/// unit's children, under the unit's address-family filter.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_zfs_nfs_share_unshare_destroy_under_the_unit() {
    // The unit the helper runs in is the packaged one, with the filter.
    let unit = guest_root_ok("systemctl cat hlctrl-priv@probe.service");
    assert!(
        unit.lines()
            .any(|l| l.trim() == "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"),
        "{unit}"
    );
    assert!(
        guest_root("command -v exportfs").status == 0,
        "the guest has no NFS server (exportfs); provision-helper installs nfs-kernel-server"
    );

    let client = helper::client();
    let leaf = unique("nfs");
    let ds = format!("testpool/hl/files/{leaf}");
    let mnt = format!("/testpool/hl/files/{leaf}");
    call::<ZfsCreate>(&client, json!({"dataset": ds}))
        .await
        .expect("zfs.create");
    call::<ZfsCreate>(&client, json!({"dataset": format!("{ds}/child")}))
        .await
        .expect("zfs.create child");

    // sharenfs is the operator's (not a settable prop). Setting it shares at
    // once, so take the export down again as root: the share below must be
    // the helper's own.
    guest_root_ok(&format!("zfs set sharenfs=on '{ds}' && zfs unshare '{ds}'"));
    assert!(!exported(&mnt), "not exported before zfs.share");

    let share = call::<ZfsShare>(&client, json!({"dataset": ds}))
        .await
        .unwrap_or_else(|e| panic!("zfs.share under the unit: {e:?}"));
    assert_eq!(share.sharenfs, "on");
    assert!(exported(&mnt), "exported by zfs.share");

    // zfs.unshare is session-only: a session on the dataset's destroy set.
    let keys = call::<ZfsDestroyKeys>(&client, json!({"dataset": ds}))
        .await
        .expect("zfs.destroy_keys")
        .keys;
    {
        let mut session = client
            .session(keys, 5000, holder("itest_unshare"))
            .await
            .expect("lock.session on the dataset");
        let r = session
            .call::<ZfsUnshare>(&crate::helper_util::params(json!({"dataset": ds})))
            .await
            .unwrap_or_else(|e| panic!("zfs.unshare under the unit: {e:?}"));
        assert_eq!(r.previous_sharenfs, "on");
    }
    assert!(!exported(&mnt), "unexported by zfs.unshare");

    // Shared again, then destroyed while shared: the controller's flow
    // unshares inside its session and destroys the tree.
    call::<ZfsShare>(&client, json!({"dataset": ds}))
        .await
        .unwrap_or_else(|e| panic!("zfs.share again: {e:?}"));
    assert!(exported(&mnt), "exported again");
    destroy_with_controller(&client, &ds).await;
    assert!(!exported(&mnt), "unexported by the destroy");
}

/// `btrfs.snapshot` takes a read-only `pre-<slug>-<ts>` snapshot in the
/// subvolume's `.snapshots`.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_btrfs_snapshot() {
    let client = helper::client();
    let r = call::<BtrfsSnapshot>(
        &client,
        json!({"subvolume": {"root": "bt", "rel": "vol1"}, "slug": "itest"}),
    )
    .await
    .expect("btrfs.snapshot");
    let rel = r.snapshot.rel.to_string();
    assert!(rel.starts_with("vol1/.snapshots/pre-itest-"), "{rel}");
    let abs = format!("/testbtrfs/hl/{rel}");
    let show = guest_root_ok(&format!("btrfs subvolume show '{abs}'"));
    assert!(
        show.lines()
            .any(|l| l.trim_start().starts_with("Flags:") && l.contains("readonly")),
        "{show}"
    );
    assert_eq!(
        guest_root_ok(&format!("cat '{abs}/data.txt'")),
        "btrfs data\n"
    );
    guest_root_ok(&format!("btrfs subvolume delete '{abs}'"));
}

/// Two sessions on one project key: the second waits, fails `locked`
/// naming the first's holder, and gets the key once the first is dropped
/// (§9.4, §9.5).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_lock_contention_between_sessions() {
    let key = || LockKey {
        kind: LockKind::Project,
        name: "db".to_string(),
        mode: LockMode::Ex,
    };
    let a = helper::client()
        .session(vec![key()], 1000, holder("itest_first"))
        .await
        .expect("first session");
    assert_eq!(a.held().held, vec![key()]);

    let b = helper::client();
    let e = b
        .session(vec![key()], 500, holder("itest_second"))
        .await
        .err()
        .expect("the second session is refused while the first holds the key");
    match &e {
        hlctrl_core::HlError::Locked { holders, .. } => {
            assert!(
                holders
                    .iter()
                    .any(|h| h.holder.as_ref().is_some_and(|x| x.op == "itest_first")
                        && h.peer_uid == Some(HLCTRL_UID)),
                "the holder is named: {holders:?}"
            );
        }
        other => panic!("expected locked, got {other:?}"),
    }

    drop(a);
    // The first helper process exits when its connection closes; the kernel
    // then releases the flock.
    let mut last = None;
    for _ in 0..20 {
        match b.session(vec![key()], 1000, holder("itest_second")).await {
            Ok(s) => {
                assert_eq!(s.held().held, vec![key()]);
                return;
            }
            Err(e) => last = Some(e),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("the key was never released: {last:?}");
}

/// `docker.exec` into a running container: the argv runs as given, stdout
/// and stderr come back byte for byte (no trim), and a non-zero exit is a
/// result. A run past its timeout is killed and reported `timed_out`; one
/// whose stdout and stderr together pass the cap is killed and reported
/// `truncated`, with exactly the cap's bytes streamed (§10.5).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_docker_exec_runs_reports_and_bounds() {
    let client = helper::client();
    let c = GuestContainer::start("exec", "");

    let (r, out) = exec(
        &client,
        json!({"container": c.0, "argv": ["sh", "-c",
            r"printf 'out \n\n'; printf 'err\t' >&2; exit 3"]}),
    )
    .await
    .expect("docker.exec");
    assert_eq!(r.exit_code, 3, "{r:?}");
    assert!(!r.timed_out && !r.truncated, "{r:?}");
    assert_eq!(out.out, b"out \n\n");
    assert_eq!(out.err, b"err\t");

    // A user and a working directory reach `docker exec -u` / `-w`.
    let (r, out) = exec(
        &client,
        json!({"container": c.0, "argv": ["sh", "-c", "id -u; pwd"],
               "user": "nobody", "workdir": "/tmp"}),
    )
    .await
    .expect("docker.exec -u -w");
    assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&out.err));
    assert_eq!(out.out, b"65534\n/tmp\n");

    let started = std::time::Instant::now();
    let (r, _) = exec(
        &client,
        json!({"container": c.0, "argv": ["sleep", "60"], "timeout_secs": 1}),
    )
    .await
    .expect("a timed-out exec is a result");
    assert!(r.timed_out && !r.truncated, "{r:?}");
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "killed at its timeout: {:?}",
        started.elapsed()
    );

    // The cap counts stdout and stderr together.
    let (r, out) = exec(
        &client,
        json!({"container": c.0, "argv": ["sh", "-c",
            "head -c 600 /dev/zero; head -c 600 /dev/zero >&2; sleep 60"],
               "max_output_bytes": 1000}),
    )
    .await
    .expect("a truncated exec is a result");
    assert!(r.truncated && !r.timed_out, "{r:?}");
    assert_eq!(out.out.len() + out.err.len(), 1000, "{r:?}");
}

/// A value of an env var the controller names never reaches the output, on
/// either stream and whatever the command that printed it, and the result
/// counts the replacements (§10.5). An unnamed variable is not scrubbed.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_docker_exec_scrubs_named_env_values() {
    let client = helper::client();
    let c = GuestContainer::start(
        "execscrub",
        "-e API_KEY=hunter22secret -e PLAIN=visible-value",
    );

    let (r, out) = exec(
        &client,
        json!({"container": c.0, "scrub_env": ["API_KEY"], "argv": ["sh", "-c",
            r#"echo true && printenv API_KEY; printenv PLAIN; echo "k=$API_KEY" >&2"#]}),
    )
    .await
    .expect("docker.exec");
    assert_eq!(r.exit_code, 0, "{r:?}");
    assert_eq!(r.redactions, 2, "{r:?}");
    assert_eq!(out.out, b"true\n<redacted>\nvisible-value\n");
    assert_eq!(out.err, b"k=<redacted>\n");

    let (r, out) = exec(
        &client,
        json!({"container": c.0, "argv": ["printenv", "API_KEY"]}),
    )
    .await
    .expect("docker.exec without scrub_env");
    assert_eq!(r.redactions, 0, "{r:?}");
    assert_eq!(out.out, b"hunter22secret\n");
}
