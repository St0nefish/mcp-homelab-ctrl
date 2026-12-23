//! Helper VM suite, happy paths: the real `hlctrl-priv`, through the real
//! client, over real SSH relay channels as `hlctrl`
//! (`docs/node-privileged-helper.md` §14.4).
//!
//! The guest is provisioned by `integration/scripts/provision-helper.sh`; the
//! roots, datasets and projects named here are the ones
//! `integration/helper/guest-setup.sh` creates and
//! `integration/helper/policy.yaml` admits. Every result is checked against
//! the guest itself (as root, over the login user's SSH), never only against
//! what the helper reported.
//!
//! Requests that take a role are sent as the admin (`helper_util::as_admin`): the
//! admin is admitted every compose project and exec the node policy does not forbid,
//! with no policy entry or allowance. Tenant cases are in `helper_adversarial`.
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
use hlctrl_core::priv_client::proto::docker_ops::{
    ComposeDrift, ComposePs, ComposeRun, DockerContainerDetail, DriftStatus,
};
use hlctrl_core::priv_client::proto::fs_ops::{
    DirCreate, DirList, FileRemove, SecretCopy, SecretDelete, SecretEnvKeys, SecretGenerate,
    SecretKind, SecretList, SecretSet,
};
use hlctrl_core::priv_client::proto::ops::{Holder, HolderTool, LockKey, LockKind, LockMode};
use hlctrl_core::priv_client::proto::system_ops::SystemStats;
use hlctrl_core::priv_client::proto::zfs_ops::{
    ZfsCreate, ZfsDestroyKeys, ZfsRollback, ZfsShare, ZfsSnapshot, ZfsUnshare,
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
    GuestContainer, call, call_with_input, content_decl, exec, oneshot, read_file, sha256_hex,
    unique, write_file,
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

/// `system.stats` against the guest's own `/proc`: the memory total and CPU
/// count are the guest's, the ARC of its pool is there, and a running
/// container's process carries the container's name. The guest has no GPU.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_system_stats_reports_the_guest() {
    let client = helper::client();
    let c = GuestContainer::start("stats", "");
    let r = call::<SystemStats>(&client, json!({"window_seconds": 2, "top": 50}))
        .await
        .expect("system.stats");
    let kb: u64 = guest_root_ok("awk '/^MemTotal:/ {print $2}' /proc/meminfo")
        .trim()
        .parse()
        .unwrap();
    assert_eq!(r.memory.total, kb * 1024);
    let cpus: u32 = guest_root_ok("nproc --all").trim().parse().unwrap();
    assert_eq!(r.cpu.threads, cpus);
    assert!(r.window_ms >= 2000 && r.samples >= 2, "{r:?}");
    assert!(r.memory.used.peak >= r.memory.used.avg, "{r:?}");
    assert!(r.memory.zfs_arc.is_some_and(|a| a.size > 0), "{r:?}");
    assert!(!r.processes_withheld);
    let p = r.processes.expect("the admin's process list");
    assert!(!p.by_memory.is_empty());
    let pid: u32 = guest_root_ok(&format!(
        "docker inspect --format '{{{{.State.Pid}}}}' {}",
        c.0
    ))
    .trim()
    .parse()
    .unwrap();
    // A small process may fall outside the list on a busy guest.
    if let Some(row) = p.by_memory.iter().find(|row| row.pid == pid) {
        assert_eq!(row.container.as_deref(), Some(c.0.as_str()));
    }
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

/// `secret.generate` writes a random value the result never carries, and
/// `secret.copy` copies it, and one env key, from project `db` to project
/// `web` inside the helper: the guest holds the same bytes on both sides,
/// and nothing the client received holds them.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_secret_generate_and_copy() {
    let client = helper::client();
    let name = unique("gen");
    let r = call::<SecretGenerate>(
        &client,
        json!({"project": "db", "name": name, "bytes": 24, "alphabet": "base64url"}),
    )
    .await
    .expect("secret.generate");
    assert!(r.created && !r.replaced, "{r:?}");
    let src = format!("/testpool/hl/apps/db/secrets/{name}");
    let (_, _, mode, _) = guest_stat(&src);
    assert_eq!(mode, "400");
    let value = guest_root_ok(&format!("cat '{src}'"));
    assert_eq!(value.len(), 32, "{value:?}");
    assert!(!format!("{r:?}").contains(&value));

    let copied = call::<SecretCopy>(
        &client,
        json!({"from": {"project": "db", "name": name}, "to": {"project": "web", "name": name}}),
    )
    .await
    .expect("secret.copy");
    assert!(copied.created, "{copied:?}");
    let dst = format!("/testpool/hl/apps/web/secrets/{name}");
    assert_eq!(guest_sha256(&dst), guest_sha256(&src));
    let (_, _, mode, _) = guest_stat(&dst);
    assert_eq!(mode, "400");
    assert!(!format!("{copied:?}").contains(&value));

    // One env key, generated then copied under another key.
    let env = format!("{}.env", unique("gen"));
    call::<SecretGenerate>(
        &client,
        json!({"project": "db", "name": env, "key": "API_KEY"}),
    )
    .await
    .expect("secret.generate of a key");
    call::<SecretCopy>(
        &client,
        json!({"from": {"project": "db", "name": env, "key": "API_KEY"},
               "to": {"project": "web", "name": env, "key": "DB_API_KEY"}}),
    )
    .await
    .expect("secret.copy of a key");
    let src_text = guest_root_ok(&format!("cat /testpool/hl/apps/db/secrets/{env}"));
    let dst_text = guest_root_ok(&format!("cat /testpool/hl/apps/web/secrets/{env}"));
    assert_eq!(dst_text.replace("DB_API_KEY=", "API_KEY="), src_text);

    guest_root_ok(&format!(
        "rm -f '{src}' '{dst}' /testpool/hl/apps/db/secrets/{env} /testpool/hl/apps/web/secrets/{env}"
    ));
}

/// `secret.list` reports a generated secret's kind, mode and length and an
/// env file's keys with their lengths, never a value; `secret.delete` then
/// removes one key's line and the whole file on the guest.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_secret_list_and_delete() {
    let client = helper::client();
    let name = unique("del");
    let env = format!("{}.env", unique("del"));
    call::<SecretGenerate>(&client, json!({"project": "db", "name": name, "bytes": 16}))
        .await
        .expect("secret.generate");
    for key in ["A", "B"] {
        call::<SecretGenerate>(
            &client,
            json!({"project": "db", "name": env, "key": key, "bytes": 16}),
        )
        .await
        .expect("secret.generate of a key");
    }
    let path = format!("/testpool/hl/apps/db/secrets/{name}");
    let env_path = format!("/testpool/hl/apps/db/secrets/{env}");
    let value = guest_root_ok(&format!("cat '{path}'"));

    let listed = call::<SecretList>(&client, json!({"project": "db"}))
        .await
        .expect("secret.list");
    assert!(!format!("{listed:?}").contains(&value));
    let whole = listed
        .entries
        .iter()
        .find(|e| e.name == name)
        .expect("the generated secret is listed");
    assert_eq!(whole.kind, SecretKind::File);
    assert_eq!(whole.mode & 0o7777, 0o400);
    assert_eq!(whole.value_len, Some(32));
    let listed_env = listed
        .entries
        .iter()
        .find(|e| e.name == env)
        .expect("the env file is listed");
    assert_eq!(listed_env.kind, SecretKind::Env);
    let keys = listed_env.keys.as_ref().expect("keys");
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().all(|k| k.value_len == Some(32)), "{keys:?}");

    let r = call::<SecretDelete>(&client, json!({"project": "db", "name": env, "key": "A"}))
        .await
        .expect("secret.delete of a key");
    assert!(r.after.is_some(), "{r:?}");
    let text = guest_root_ok(&format!("cat '{env_path}'"));
    assert!(text.starts_with("B='") && !text.contains("A="), "{text:?}");
    let r = call::<SecretDelete>(&client, json!({"project": "db", "name": name}))
        .await
        .expect("secret.delete");
    assert!(r.after.is_none(), "{r:?}");
    assert!(!guest_exists(&path));
    guest_root_ok(&format!("rm -f '{env_path}'"));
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
            &crate::helper_util::params_for::<ComposeRun>(json!({"project": "web", "verb": "up"})),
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
            &crate::helper_util::params_for::<ComposeRun>(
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
            &crate::helper_util::params_for::<ComposeRun>(
                json!({"project": "web", "verb": {"kill": "KILL"}}),
            ),
            None,
            &mut sink,
        )
        .await
        .expect_err("a whole-project kill");
    expect_kind(&e, "schema");

    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<ComposeRun>(
            &crate::helper_util::params_for::<ComposeRun>(
                json!({"project": "web", "verb": "down"}),
            ),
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

/// `compose.drift` right after `compose.run up` on project `drifty`: a plain
/// service, one with an `env_file` and one with a `type: image` volume are
/// each `current` (#417). The project is taken down after.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_compose_drift_is_current_after_up() {
    let client = helper::client();
    guest_root_ok("docker image inspect alpine:3.21 >/dev/null || docker pull -q alpine:3.21");
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<ComposeRun>(
            &crate::helper_util::params_for::<ComposeRun>(
                json!({"project": "drifty", "verb": "up"}),
            ),
            None,
            &mut sink,
        )
        .await
        .expect("compose.run up");
    let up_stderr = String::from_utf8_lossy(&sink.err).into_owned();
    // Drift is read and the project taken down before anything is asserted,
    // so a failed `up` leaves no container behind.
    let drift = call::<ComposeDrift>(&client, json!({"project": "drifty"})).await;
    let mut sink = StreamBuffers::default();
    client
        .call_streaming::<ComposeRun>(
            &crate::helper_util::params_for::<ComposeRun>(
                json!({"project": "drifty", "verb": "down"}),
            ),
            None,
            &mut sink,
        )
        .await
        .expect("compose.run down");
    assert_eq!(r.exit_code, 0, "up stderr: {up_stderr}");
    let drift = drift.expect("compose.drift");
    let mut services: Vec<&str> = drift
        .containers
        .iter()
        .map(|c| c.service.as_str())
        .collect();
    services.sort_unstable();
    assert_eq!(services, ["envf", "imgvol", "plain"], "{drift:?}");
    assert!(
        drift
            .containers
            .iter()
            .all(|c| c.status == DriftStatus::Current),
        "{drift:?}"
    );
    assert!(drift.not_created.is_empty(), "{drift:?}");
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

    // A caller's `ttl` is stamped on the snapshot, in the TTL property the
    // suite's policy names (`itest:ttl`), even over one the dataset sets
    // itself (set here as the operator would, with `zfs`).
    guest_root_ok(&format!("zfs set itest:ttl=1d '{ds}'"));
    let ttl_snap = call::<ZfsSnapshot>(
        &client,
        json!({"dataset": ds, "slug": "itest-ttl", "ttl": "3w"}),
    )
    .await
    .expect("zfs.snapshot with ttl")
    .snapshot;
    assert_eq!(
        guest_root_ok(&format!(
            "zfs get -H -o value,source itest:ttl '{ttl_snap}'"
        ))
        .trim(),
        "3w\tlocal",
        "{ttl_snap}"
    );

    // A child, so the destroy is of a tree.
    call::<ZfsCreate>(&client, json!({"dataset": format!("{ds}/child")}))
        .await
        .expect("zfs.create child");

    destroy_with_controller(&client, &ds).await;
    assert!(!guest_exists(&mnt), "the mountpoint went with the dataset");
}

/// The controller's ZFS manager over the suite's helper and policy guard.
async fn zfs_manager(client: &hlctrl_core::priv_client::PrivClient) -> ZfsManager {
    let policy = client.policy().await.expect("meta.policy_get");
    let runner: Arc<dyn SshRunner> = helper::runner();
    ZfsManager::new(
        runner,
        vm_node().host.clone(),
        helper::helper_user(),
        hlctrl_core::caller::CallerRole::Admin,
    )
    .with_guard(policy.guard().clone())
}

/// Destroys the dataset (forcibly, by `zfs`) on drop, so a failed assertion
/// leaves nothing behind. Declare it before any container that holds the
/// dataset: locals drop in reverse order, so the container goes first.
struct DatasetCleanup(String);

impl Drop for DatasetCleanup {
    fn drop(&mut self) {
        let _ = guest_root(&format!("zfs destroy -rf '{}'", self.0));
    }
}

/// A container whose bind of the dataset's *parent* mount is `rshared`, at
/// the same path, receives the dataset's mount as a shared peer of the
/// host's: same mount point, same root, parent in the host parent's peer
/// group. The destroy preflight classifies that copy as following the host
/// (`MountPropagation::follows_host`), so it must not block, and the kernel must then drop the
/// copy when the host unmounts the dataset, or `zfs destroy` would hit a busy
/// dataset (the destroy's post-unmount re-read stops it if the copy survives).
#[tokio::test]
#[ignore]
#[serial]
async fn a_peer_container_mount_follows_the_host_unmount() {
    use hlctrl_core::fs::destroy::Blocker;

    let client = helper::client();
    let leaf = unique("peer");
    let ds = format!("testpool/hl/files/{leaf}");
    let mnt = format!("/testpool/hl/files/{leaf}");
    let parent = "/testpool/hl/files";

    call::<ZfsCreate>(&client, json!({"dataset": ds}))
        .await
        .expect("zfs.create");
    let _cleanup = DatasetCleanup(ds.clone());

    // The bind is of the parent dataset's mount, which must be shared on the
    // host for `rshared` to give a peer.
    let prop = guest_root_ok(&format!("findmnt -n -o PROPAGATION '{parent}'"));
    assert!(
        prop.trim().starts_with("shared"),
        "parent propagation: {prop}"
    );

    let c = GuestContainer::start("peer", &format!("-v {parent}:{parent}:rshared"));
    // Counts the container's own mounts of the dataset. `grep -c` exits 1 with
    // a printed `0` when nothing matches; any other status, or no count printed
    // (a stopped container makes `docker exec` print nothing), fails here.
    let copies_in_container = || -> u64 {
        let out = guest_root(&format!(
            "docker exec {} grep -c ' {mnt} ' /proc/self/mountinfo",
            c.0
        ));
        assert!(
            out.status == 0 || out.status == 1,
            "docker exec in {} failed (exit {}): {}",
            c.0,
            out.status,
            out.stderr
        );
        out.stdout
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("no count from {}: {:?}", c.0, out.stdout))
    };
    assert!(
        copies_in_container() >= 1,
        "the container has its own copy of the dataset mount"
    );

    let mgr = zfs_manager(&client).await;
    let name = DatasetName::parse(&ds).expect("dataset name");
    let pre = mgr
        .dataset_destroy_preflight(&name)
        .await
        .expect("preflight");
    let ours: Vec<_> = pre
        .holders
        .holders
        .iter()
        .filter(|h| h.container.as_ref().is_some_and(|x| x.name == c.0))
        .collect();
    assert!(
        ours.iter()
            .any(|h| h.namespace_mount && !h.independent_mount),
        "the container's mount is seen and judged to follow the host: {:?}",
        pre.holders
    );
    assert!(
        !pre.blockers.iter().any(|b| matches!(
            b,
            Blocker::ContainerHolder { .. } | Blocker::NamespaceHolder { .. }
        )),
        "no holder blocks: {:?}",
        pre.blockers
    );

    destroy_with_controller(&client, &ds).await;
    assert_eq!(
        copies_in_container(),
        0,
        "the kernel dropped the container's copy with the host's unmount"
    );
}

/// Removes a unit file in the guest on drop, so a failed assertion leaves
/// none behind.
struct UnitFileCleanup(String);

impl Drop for UnitFileCleanup {
    fn drop(&mut self) {
        let _ = guest_root(&format!("rm -f '/etc/systemd/system/{}'", self.0));
    }
}

/// A systemd `.mount` unit file declared for a dataset's mount point (what a
/// NixOS `fileSystems` or disko entry becomes) is a blocker of the destroy
/// preflight, named with its unit; the destroy refuses before it unmounts
/// anything, and goes through once the unit file is gone. The helper reads
/// the unit directories only, so the unit need not be loaded or active.
#[tokio::test]
#[ignore]
#[serial]
async fn a_systemd_mount_unit_for_the_dataset_blocks_the_destroy() {
    use hlctrl_core::fs::destroy::{Blocker, DestroyError};

    let client = helper::client();
    let leaf = unique("unit");
    let ds = format!("testpool/hl/files/{leaf}");
    let mnt = format!("/testpool/hl/files/{leaf}");

    call::<ZfsCreate>(&client, json!({"dataset": ds}))
        .await
        .expect("zfs.create");
    let _cleanup = DatasetCleanup(ds.clone());

    // The unit name systemd derives from the mount point, by systemd itself.
    let escaped = guest_root_ok(&format!("systemd-escape --path --suffix=mount '{mnt}'"));
    let unit = hlctrl_core::line::strip_line_ending(&escaped).to_string();
    assert!(unit.ends_with(".mount") && !unit.contains('/'), "{unit}");
    guest_root_ok(&format!(
        "printf '[Mount]\\nWhat={ds}\\nWhere={mnt}\\nType=zfs\\n' > '/etc/systemd/system/{unit}'"
    ));
    let _unit_file = UnitFileCleanup(unit.clone());

    let mgr = zfs_manager(&client).await;
    let name = DatasetName::parse(&ds).expect("dataset name");
    let want = Blocker::SystemdMountUnit {
        dataset: ds.clone(),
        mount_point: mnt.clone(),
        unit: unit.clone(),
    };
    let pre = mgr
        .dataset_destroy_preflight(&name)
        .await
        .expect("preflight");
    assert!(pre.blockers.contains(&want), "{:?}", pre.blockers);
    assert!(
        pre.mounts
            .iter()
            .any(|m| m.mount_point == mnt && m.unit.as_deref() == Some(unit.as_str())),
        "{:?}",
        pre.mounts
    );

    let e = mgr
        .destroy_dataset(&name, &DestroyOptions::default())
        .await
        .expect_err("a held mount is refused");
    assert!(
        matches!(&e, DestroyError::Blocked { unresolved, .. } if unresolved.contains(&want)),
        "{e:?}"
    );
    assert!(
        guest_root(&format!("findmnt -n '{mnt}'")).status == 0,
        "nothing was unmounted"
    );

    // Without the unit file the same destroy goes through.
    guest_root_ok(&format!("rm -f '/etc/systemd/system/{unit}'"));
    destroy_with_controller(&client, &ds).await;
}

/// The destroy flow of the controller for `ds` (which unshares an NFS-shared
/// hierarchy itself).
async fn destroy_with_controller(client: &hlctrl_core::priv_client::PrivClient, ds: &str) {
    let mgr = zfs_manager(client).await;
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
            .call::<ZfsUnshare>(&crate::helper_util::params_for::<ZfsUnshare>(
                json!({"dataset": ds}),
            ))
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

/// The guest's `sanoid.conf` (the policy's `sanoid.config`) and where the
/// original is kept while a test edits it.
const SANOID_CONF: &str = "/etc/sanoid/sanoid.conf";
const SANOID_CONF_KEPT: &str = "/run/hlctrl-sanoid-itest.orig";

/// Keeps the guest's `sanoid.conf` as it was and puts it back (in place, so
/// owner and mode stay) on drop, so a failed assertion leaves it as found.
struct SanoidConfGuard;

impl SanoidConfGuard {
    fn new() -> Self {
        guest_root_ok(&format!("cp -p '{SANOID_CONF}' '{SANOID_CONF_KEPT}'"));
        Self
    }
}

impl Drop for SanoidConfGuard {
    fn drop(&mut self) {
        let _ = guest_root(&format!(
            "cat '{SANOID_CONF_KEPT}' > '{SANOID_CONF}' && rm -f '{SANOID_CONF_KEPT}'"
        ));
    }
}

/// `sanoid.get`, `sanoid.set` and `sanoid.remove` against the guest's real
/// sanoid and `sanoid.conf`: the effective policy, a section written and
/// removed behind the sha256 compare-and-swap and sanoid's own check, and the
/// `recursive = zfs` refusal. A `sanoid.defaults.conf` that is group- or
/// other-writable (or not root's) fails the `notes` assertion loudly; the setup
/// never repairs it.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_sanoid_get_set_remove_and_refusal() {
    use hlctrl_core::HlError;
    use hlctrl_core::fs::sanoid::SetRequest;
    use hlctrl_core::priv_client::proto::ErrorKind;
    use hlctrl_core::priv_client::proto::zfs_ops::Dataset;

    assert!(
        guest_root("command -v sanoid").status == 0,
        "the guest has no sanoid; guest-setup installs it"
    );
    let client = helper::client();
    let mgr = zfs_manager(&client).await;
    let leaf = unique("sanoid");
    let ds = format!("testpool/hl/files/{leaf}");
    let _conf = SanoidConfGuard::new();
    let _ds = DatasetCleanup(ds.clone());
    call::<ZfsCreate>(&client, json!({"dataset": ds}))
        .await
        .expect("zfs.create");
    call::<ZfsCreate>(&client, json!({"dataset": format!("{ds}/child")}))
        .await
        .expect("zfs.create child");
    let dataset = Dataset::parse(&ds).unwrap();
    let child = Dataset::parse(&format!("{ds}/child")).unwrap();

    // get: the file's sha256 and the effective policy of a dataset the file
    // reaches only through its parent.
    let first = mgr.sanoid_get(&dataset).await.expect("sanoid.get");
    assert_eq!(first.sha256.to_string(), guest_sha256(SANOID_CONF));
    let effective = first.effective.expect("effective for the dataset");
    assert!(
        effective.notes.iter().all(|n| !n.contains("was not used")),
        "sanoid.defaults.conf is missing or failed the helper's ownership/mode check: {:?}",
        effective.notes
    );

    // set autosnap=no, autoprune=no: a section of its own, checked by sanoid.
    let req = |d: &Dataset, sha: &str, snap: bool, prune: bool, recursive: Option<&str>| {
        SetRequest::parse(d, sha, None, Some(snap), Some(prune), recursive, None).unwrap()
    };
    let changed = mgr
        .sanoid_set(&req(
            &dataset,
            &first.sha256.to_string(),
            false,
            false,
            None,
        ))
        .await
        .expect("sanoid.set");
    assert!(changed.changed, "{changed:?}");
    assert_eq!(changed.before, "");
    assert!(changed.after.contains("autosnap = no"), "{}", changed.after);
    assert_eq!(changed.sha256_after.to_string(), guest_sha256(SANOID_CONF));
    let on_disk = guest_root_ok(&format!("cat '{SANOID_CONF}'"));
    assert!(on_disk.contains(&format!("[{ds}]")), "{on_disk}");

    // get shows the policy now in force.
    let second = mgr.sanoid_get(&dataset).await.expect("sanoid.get again");
    assert_eq!(second.sha256, changed.sha256_after);
    let effective = second.effective.expect("effective");
    let source = effective.source.expect("a section reaches the dataset");
    assert_eq!(source.section, ds);
    assert!(!source.inherited);
    assert_eq!(
        (effective.autosnap, effective.autoprune),
        (Some(false), Some(false))
    );

    // Refusal: a dataset under a section with `recursive = zfs`.
    let zfs = mgr
        .sanoid_set(&req(
            &dataset,
            &second.sha256.to_string(),
            false,
            false,
            Some("zfs"),
        ))
        .await
        .expect("recursive = zfs on a dataset with no descendant section");
    let before_refusal = guest_sha256(SANOID_CONF);
    let refused = mgr
        .sanoid_set(&req(
            &child,
            &zfs.sha256_after.to_string(),
            false,
            false,
            None,
        ))
        .await
        .expect_err("a section under recursive = zfs is refused");
    match refused {
        HlError::Helper { error, .. } => {
            assert_eq!(error.kind, ErrorKind::Conflict, "{error:?}");
            assert_eq!(error.data_str("reason"), Some("zfs_recursion"), "{error:?}");
        }
        other => panic!("expected the helper's conflict, got {other:?}"),
    }
    assert_eq!(guest_sha256(SANOID_CONF), before_refusal, "file untouched");

    // remove: the section is gone, and a second remove finds none.
    let removed = mgr
        .sanoid_remove(&dataset, &zfs.sha256_after.to_string())
        .await
        .expect("sanoid.remove");
    assert!(removed.changed, "{removed:?}");
    assert!(
        removed.before.contains("recursive = zfs"),
        "{}",
        removed.before
    );
    let on_disk = guest_root_ok(&format!("cat '{SANOID_CONF}'"));
    assert!(!on_disk.contains(&format!("[{ds}]")), "{on_disk}");
    let again = mgr
        .sanoid_remove(&dataset, &removed.sha256_after.to_string())
        .await
        .expect_err("no section left to remove");
    assert!(matches!(again, HlError::NotFound { .. }), "{again:?}");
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

/// A one-shot's stderr without the newlines compose ends it with.
fn own_stderr(err: &[u8]) -> String {
    String::from_utf8_lossy(err)
        .trim_end_matches('\n')
        .to_string()
}

/// `compose.oneshot` in project `oneshot`: the argv runs in a new container
/// of the service, stdout and stderr come back as the command wrote them, and a
/// non-zero exit is a result; `-u` and `-w` reach the container; the value
/// of the service's `secrets/` env file is scrubbed on both streams; a
/// service behind a profile runs; a run past its timeout or its output cap
/// is killed and reported. No container of the project is left: `--rm`
/// removes one that exited, the helper one it killed (§10.5).
#[tokio::test]
#[ignore]
#[serial]
async fn helper_compose_oneshot_runs_reports_and_leaves_no_container() {
    let client = helper::client();
    // `--pull never`: the image must already be on the node.
    guest_root_ok("docker image inspect alpine:3.21 >/dev/null || docker pull -q alpine:3.21");
    let run = |service: &str, extra: serde_json::Value| {
        let mut v = json!({"project": "oneshot", "service": service});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };

    let (r, out) = oneshot(
        &client,
        run(
            "app",
            json!({"argv": ["sh", "-c", r"printf 'out \n\n'; printf 'err\t' >&2; exit 3"]}),
        ),
    )
    .await
    .expect("compose.oneshot");
    assert_eq!(
        r.exit_code,
        3,
        "{r:?} {}",
        String::from_utf8_lossy(&out.err)
    );
    assert!(!r.timed_out && !r.truncated && !r.container_left, "{r:?}");
    assert_eq!(out.out, b"out \n\n");
    // Compose ends the stream with a newline of its own (seen on the suite's
    // docker); apart from it, stderr is the command's and carries none of
    // compose's progress.
    assert_eq!(own_stderr(&out.err), "err\t", "{:?}", out.err);

    let (r, out) = oneshot(
        &client,
        run(
            "app",
            json!({"argv": ["sh", "-c", "id -u; pwd"], "user": "nobody", "workdir": "/tmp"}),
        ),
    )
    .await
    .expect("compose.oneshot -u -w");
    assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&out.err));
    assert_eq!(out.out, b"65534\n/tmp\n");

    let (r, out) = oneshot(
        &client,
        run(
            "app",
            json!({"argv": ["sh", "-c",
                r#"echo true && printenv ONESHOT_TOKEN; echo "k=$ONESHOT_TOKEN" >&2"#]}),
        ),
    )
    .await
    .expect("compose.oneshot scrub");
    assert_eq!(r.exit_code, 0, "{r:?}");
    assert_eq!(r.redactions, 2, "{r:?}");
    assert_eq!(out.out, b"true\n<redacted>\n");
    assert_eq!(own_stderr(&out.err), "k=<redacted>", "{:?}", out.err);

    let (r, out) = oneshot(&client, run("tool", json!({"argv": ["true"]})))
        .await
        .expect("a profiled service");
    assert_eq!(r.exit_code, 0, "{}", String::from_utf8_lossy(&out.err));

    let started = std::time::Instant::now();
    let (r, _) = oneshot(
        &client,
        run("app", json!({"argv": ["sleep", "60"], "timeout_secs": 1})),
    )
    .await
    .expect("a timed-out run is a result");
    assert!(r.timed_out && !r.truncated && !r.container_left, "{r:?}");
    assert!(
        started.elapsed() < Duration::from_secs(45),
        "killed at its timeout: {:?}",
        started.elapsed()
    );

    let (r, out) = oneshot(
        &client,
        run(
            "app",
            json!({"argv": ["sh", "-c",
                "head -c 600 /dev/zero; head -c 600 /dev/zero >&2; sleep 60"],
                   "max_output_bytes": 1000}),
        ),
    )
    .await
    .expect("a truncated run is a result");
    assert!(r.truncated && !r.timed_out && !r.container_left, "{r:?}");
    assert_eq!(out.out.len() + out.err.len(), 1000, "{r:?}");

    assert_eq!(
        compose_containers("oneshot").trim(),
        "",
        "no container left"
    );
}

/// Brings `project` down on drop, so a failed assertion leaves no container.
struct ComposeDown(&'static str);

impl Drop for ComposeDown {
    fn drop(&mut self) {
        let _ = guest_root(&format!(
            "docker compose -f /testpool/hl/apps/{p}/compose.yaml -p {p} down",
            p = self.0
        ));
    }
}

/// `docker.container_detail` against real docker: the parse template works
/// on real `docker inspect` output (no healthcheck means no `health`); a
/// value assigned by a file nested under the project's `secrets/` is
/// withheld and counted while a plain variable stays visible; a container
/// without a compose project label has every value withheld.
#[tokio::test]
#[ignore]
#[serial]
async fn helper_docker_container_detail_withholds_secret_env() {
    let client = helper::client();

    // Compose project `envdetail`: `env_file: ./secrets/sub/app.env`.
    let _down = ComposeDown("envdetail");
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<ComposeRun>(
            &crate::helper_util::params_for::<ComposeRun>(
                json!({"project": "envdetail", "verb": "up"}),
            ),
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
    let name = guest_root_ok(
        "docker ps --filter label=com.docker.compose.project=envdetail --format '{{.Names}}'",
    )
    .trim()
    .to_string();
    assert!(!name.is_empty() && !name.contains('\n'), "{name:?}");

    let d = call::<DockerContainerDetail>(&client, json!({"container": name}))
        .await
        .expect("docker.container_detail");
    assert_eq!(d.name, name, "{d:?}");
    assert_eq!(d.image_ref, "alpine:3.21", "{d:?}");
    assert_eq!(d.state.status, "running", "{d:?}");
    assert!(d.health.is_none(), "no healthcheck, no health: {d:?}");
    assert_eq!(
        d.labels
            .get("com.docker.compose.project")
            .map(String::as_str),
        Some("envdetail"),
        "{d:?}"
    );
    let var = |n: &str| {
        d.env
            .iter()
            .find(|e| e.name == n)
            .unwrap_or_else(|| panic!("{n} in {d:?}"))
    };
    let secret = var("DB_PASS");
    assert!(secret.withheld && secret.value.is_empty(), "{d:?}");
    let plain = var("PLAIN");
    assert!(!plain.withheld && plain.value == "visible-value", "{d:?}");
    assert_eq!(d.env_withheld, 1, "only DB_PASS: {d:?}");
    assert!(
        !format!("{d:?}").contains("nested-secret-value"),
        "the secret value must not appear anywhere in the result"
    );

    // No compose project label: the secret names cannot be established, so
    // no value is known to be safe and all are withheld.
    let c = GuestContainer::start("detailplain", "-e PLAIN=visible-value");
    let d = call::<DockerContainerDetail>(&client, json!({"container": c.0}))
        .await
        .expect("docker.container_detail, no project");
    assert!(d.health.is_none(), "{d:?}");
    assert!(!d.env.is_empty(), "{d:?}");
    assert!(
        d.env.iter().all(|e| e.withheld && e.value.is_empty()),
        "{d:?}"
    );
    assert_eq!(d.env_withheld as usize, d.env.len(), "{d:?}");
}
