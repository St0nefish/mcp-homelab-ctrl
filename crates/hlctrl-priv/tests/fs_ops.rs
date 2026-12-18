//! The §11.2, §11.4 and §11.5 ops, driven through the real server over a
//! `UnixStream::pair()` against roots in a tempdir. The peer is this test
//! process, so the policy's `peer_uid` is the test's own uid.
//!
//! Fixtures are built with plain `std::fs` calls: the §6.4 ban is for the
//! helper's own access, not for a test laying out a directory.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

#[path = "support/role.rs"]
mod role_support;

use std::io::{BufRead, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use base64::Engine as _;
use hlctrl_priv::compose::project::ComposeProjectResolver;
use hlctrl_priv::exec::Programs;
use hlctrl_priv::fsops::accounts::AccountDb;
use hlctrl_priv::fsops::resolve::Roots;
use hlctrl_priv::lock::{LockDirs, Locker};
use hlctrl_priv::ops::{Runtime, RuntimePolicySource, register_all};
use hlctrl_priv::policy::load::parse_policy;
use hlctrl_priv::proto::ops::{Features, Platform};
use hlctrl_priv::proto::stream::{
    STREAM_IN, Sha256Hex, StreamIn, data_notifications, end_notification,
};
use hlctrl_priv::proto::wire::Request;
use hlctrl_priv::server::{Dispatcher, NoLog, Server, StaticHost, peer_cred};
use serde_json::{Value, json};

#[path = "support/require.rs"]
mod require;
#[path = "support/tmpfs.rs"]
mod tmpfs;

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

/// The `peer_uid` the fixture policy names when the test is root: a policy may
/// not name uid 0, and a root peer is served whatever it names.
const ROOT_RUN_PEER_UID: u32 = 65534;

fn own_uid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::DirBuilder::new().mode(mode).create(path).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

struct Fx {
    root: tempfile::TempDir,
    /// The lock directories, which must be on tmpfs; the project roots cannot be
    /// (`/dev/shm`, the fallback tmpfs, lies under the forbidden `/dev`).
    _locks: tempfile::TempDir,
    rt: Arc<Runtime>,
    locker: Locker,
    /// The lock directory is on tmpfs, so project-root mutations can lock.
    locks_ok: bool,
}

impl Fx {
    /// `data/` (plain root, 0755), `apps/` (projects root) holding project
    /// `web/` with a compose file, `other/` (a root with no allow rule), and
    /// `data/blocked/` under a block rule.
    fn new() -> Option<Fx> {
        if own_uid() == 0 {
            require::skip("peer_uid must not be 0: run the test as an unprivileged uid");
            return None;
        }
        Self::build()
    }

    /// As [`Fx::new`], for the tests that only mean something as root. The
    /// policy cannot name uid 0, so it names `nobody`; the helper serves a root
    /// peer whatever the policy's `peer_uid` is. `None` when the test is not
    /// root.
    fn new_as_root() -> Option<Fx> {
        if own_uid() != 0 {
            require::skip_needs_root("the test runs as root");
            return None;
        }
        Self::build()
    }

    fn build() -> Option<Fx> {
        let uid = match own_uid() {
            0 => ROOT_RUN_PEER_UID,
            uid => uid,
        };
        let root = tempfile::tempdir().unwrap();
        let t = root.path();
        mkdir(&t.join("data"), 0o755);
        mkdir(&t.join("data/blocked"), 0o755);
        std::fs::write(t.join("data/blocked/x"), b"x").unwrap();
        mkdir(&t.join("apps"), 0o755);
        mkdir(&t.join("apps/web"), 0o755);
        std::fs::write(t.join("apps/web/compose.yml"), b"services: {}\n").unwrap();
        mkdir(&t.join("other"), 0o755);
        let td = t.display();
        let yaml = format!(
            r#"
version: 1
peer_uid: {uid}
roots:
  data:
    path: "{td}/data"
  apps:
    path: "{td}/apps"
    projects: true
  other:
    path: "{td}/other"
fs:
  allow_paths: ["{td}/data/**", "{td}/apps/**"]
  block_paths: ["{td}/data/blocked/**", "{td}/outside/blocked/**"]
"#
        );
        let policy = parse_policy(&yaml).expect("fixture policy is valid");
        let roots = match Roots::open(&policy) {
            Ok(r) => r,
            Err((name, e)) => {
                require::skip(format!(
                    "root {name} did not open ({e}); is TMPDIR reached through a symlink?"
                ));
                return None;
            }
        };
        let lock_root = tmpfs::tmpfs_tempdir();
        mkdir(&lock_root.path().join("locks"), 0o700);
        mkdir(&lock_root.path().join("holders"), 0o700);
        let dirs = LockDirs::new(
            lock_root.path().join("locks"),
            lock_root.path().join("holders"),
        );
        let locks_ok = match dirs.check() {
            Ok(()) => true,
            Err(e) => {
                require::skip(format!(
                    "project-root tests need the lock directory on tmpfs: {e}"
                ));
                false
            }
        };
        let locker = Locker::new(dirs);
        let rt = Arc::new(Runtime {
            policy,
            digest: format!("sha256:{}", Sha256Hex::of(yaml.as_bytes())),
            policy_path: "/etc/hlctrl/policy.yaml".to_string(),
            roots,
            accounts: AccountDb::system(),
            projects: Box::new(ComposeProjectResolver::new(Arc::new(Programs::none(
                Platform::Debian,
            )))),
            locker: locker.clone(),
            programs: Arc::new(Programs::none(Platform::Debian)),
            baseline: hlctrl_priv::baseline::store::BaselineStore::system(),
        });
        Some(Fx {
            root,
            _locks: lock_root,
            rt,
            locker,
            locks_ok,
        })
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    fn server(&self) -> Server {
        let mut d = Dispatcher::new();
        register_all(&mut d, &self.rt);
        hlctrl_priv::lock::register(&mut d, &self.locker);
        Server::new(
            Box::new(RuntimePolicySource(self.rt.clone())),
            Box::new(StaticHost {
                platform: Platform::Debian,
                features: Features::default(),
            }),
            d,
        )
        .with_log(Box::new(NoLog))
        .with_sessions(Box::new(self.locker.clone()))
    }

    /// One request; the response line.
    fn call(&self, method: &str, params: Value) -> Value {
        let out = exchange(self.server(), &req(1, method, params));
        response(&out)
    }

    /// One request with `payload` on stream 0 under `field`; every line.
    fn call_stream(
        &self,
        method: &str,
        mut params: Value,
        field: &str,
        payload: &[u8],
    ) -> Vec<Value> {
        params[field] = serde_json::to_value(StreamIn::for_bytes(payload)).unwrap();
        let mut input = req(1, method, params);
        for n in data_notifications(1, STREAM_IN, payload) {
            input.extend(n.to_line());
        }
        input.extend(end_notification(1, STREAM_IN).to_line());
        exchange(self.server(), &input)
    }

    fn write(&self, root: &str, rel: &str, content: &[u8], expect: Value) -> Value {
        let out = self.call_stream(
            "file.write",
            json!({"path": {"root": root, "rel": rel}, "expect": expect}),
            "content",
            content,
        );
        response(&out)
    }
}

fn spawn(server: Server) -> (UnixStream, thread::JoinHandle<()>) {
    let (client, srv) = UnixStream::pair().unwrap();
    let handle = thread::spawn(move || {
        let write = srv.try_clone().unwrap();
        server.serve(srv, write);
    });
    (client, handle)
}

fn exchange(server: Server, input: &[u8]) -> Vec<Value> {
    let (mut client, handle) = spawn(server);
    let _ = client.write_all(input);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = client.read_to_end(&mut out);
    handle.join().expect("server thread panicked");
    out.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).expect("server sent a non-JSON line"))
        .collect()
}

fn req(id: u64, method: &str, params: Value) -> Vec<u8> {
    Request {
        id,
        method: method.into(),
        params: role_support::as_admin(method, params).as_object().cloned(),
    }
    .to_line()
}

/// The response line (the one with an `id`).
fn response(lines: &[Value]) -> Value {
    lines
        .iter()
        .find(|l| l.get("id").is_some())
        .cloned()
        .unwrap_or_else(|| panic!("no response in {lines:?}"))
}

fn stream_bytes(lines: &[Value]) -> Vec<u8> {
    lines
        .iter()
        .filter(|l| l["method"] == "stream.data")
        .flat_map(|l| {
            base64::engine::general_purpose::STANDARD
                .decode(l["params"]["data"].as_str().unwrap())
                .unwrap()
        })
        .collect()
}

fn kind(v: &Value) -> &str {
    v["error"]["data"]["kind"].as_str().unwrap_or("<none>")
}

fn data(v: &Value, key: &str) -> Value {
    v["error"]["data"][key].clone()
}

fn result(v: &Value) -> &Value {
    assert!(v.get("result").is_some(), "expected a result: {v}");
    &v["result"]
}

/// `{"path": {"abs": path}}`: the admin's absolute form.
fn aref(path: &Path) -> Value {
    json!({"path": {"abs": path.to_str().unwrap()}})
}

fn pref(root: &str, rel: &str) -> Value {
    json!({"path": {"root": root, "rel": rel}})
}

/// The wire role of a tenant confined to `projects`.
fn tenant(projects: &[&str]) -> Value {
    json!({"tenant": {"projects": projects}})
}

/// `params` with `role` set to a tenant confined to no project.
fn as_tenant(mut params: Value) -> Value {
    params["role"] = tenant(&[]);
    params
}

/// A PEM private key, as a test file's content (`secret_content`).
fn key_pem(label: &str) -> String {
    format!("-----BEGIN {label}-----\nMHcCAQEEIA==\n-----END {label}-----\n")
}

/// A PEM certificate: public material.
const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmg\n-----END CERTIFICATE-----\n";

fn sha(bytes: &[u8]) -> String {
    Sha256Hex::of(bytes).to_string()
}

// ---------------------------------------------------------------------------
// meta.policy_get (§11.2)
// ---------------------------------------------------------------------------

#[test]
fn policy_get_returns_the_parsed_policy_and_digest() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("meta.policy_get", json!({}));
    let r = result(&r);
    assert_eq!(r["digest"], fx.rt.digest);
    assert_eq!(r["peer_uid"], own_uid());
    assert_eq!(r["roots"]["apps"]["projects"], true);
    assert_eq!(r["roots"]["data"]["projects"], false);
    assert_eq!(r["fs"]["block_paths"].as_array().unwrap().len(), 2);
}

// ---------------------------------------------------------------------------
// path.resolve / path.stat (§6, §11.4)
// ---------------------------------------------------------------------------

#[test]
fn resolve_reports_existence_kind_and_abs_path() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/f"), b"hi").unwrap();
    let r = fx.call("path.resolve", pref("data", "f"));
    assert_eq!(result(&r)["exists"], true);
    assert_eq!(result(&r)["kind"], "file");
    assert_eq!(result(&r)["abs_path"], fx.path("data/f").to_str().unwrap());

    let r = fx.call("path.resolve", pref("data", "missing"));
    assert_eq!(result(&r)["exists"], false);
    assert!(result(&r).get("kind").is_none_or(Value::is_null));

    // A missing parent is not_found: resolve answers for the last component only.
    let r = fx.call("path.resolve", pref("data", "no/such"));
    assert_eq!(kind(&r), "not_found");
}

#[test]
fn final_symlink_is_reported_mid_path_symlink_is_denied() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/target"), b"t").unwrap();
    std::os::unix::fs::symlink("target", fx.path("data/link")).unwrap();
    std::os::unix::fs::symlink(fx.path("other"), fx.path("data/escape")).unwrap();

    let r = fx.call("path.resolve", pref("data", "link"));
    assert_eq!(result(&r)["kind"], "symlink");
    let r = fx.call("path.stat", pref("data", "link"));
    assert_eq!(result(&r)["kind"], "symlink");

    // Through the link: refused, never followed.
    let r = fx.call("path.resolve", pref("data", "escape/x"));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "symlink");
    // Reading the link's target file through the link, likewise.
    let r = fx.call(
        "file.read",
        json!({"path": {"root": "data", "rel": "link"}, "max_bytes": 100}),
    );
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "symlink");
}

#[test]
fn rel_path_grammar_is_enforced_at_the_boundary() {
    let Some(fx) = Fx::new() else { return };
    for bad in [
        "../x", "a/../b", "/abs", "a//b", "a/./b", "", "./", "./a", "a/.", "a\u{0}b", "a/", "..",
    ] {
        let r = fx.call("path.resolve", pref("data", bad));
        assert_eq!(kind(&r), "schema", "{bad:?}: {r}");
    }
    let long = "a/".repeat(2100) + "b";
    let r = fx.call("path.resolve", pref("data", &long));
    assert_eq!(kind(&r), "schema");
}

#[test]
fn unknown_root_is_not_found() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("path.resolve", pref("nope", "x"));
    assert_eq!(kind(&r), "not_found");
    assert_eq!(data(&r, "target"), "nope");
}

#[test]
fn policy_block_and_default_deny_name_their_rule() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("path.resolve", as_tenant(pref("data", "blocked/x")));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "block_paths");
    assert_eq!(
        data(&r, "target"),
        fx.path("data/blocked/x").to_str().unwrap()
    );

    // `other` is a root with no allow rule: closed fallthrough (§5.3), for a
    // tenant's read.
    let r = fx.call("path.resolve", as_tenant(pref("other", "x")));
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "allow_paths");
}

/// `path.stat` and `path.resolve` are storage identity lookups: no
/// `fs.block_paths` entry refuses an admin's, in the root form or the
/// absolute form, while a tenant's stays refused and an admin's content read,
/// listing and write under the block stay refused.
#[test]
fn a_block_never_refuses_an_admins_stat_or_resolve() {
    let Some(fx) = Fx::new() else { return };
    let blocked = fx.path("data/blocked/x");
    let outside = fx.path("outside/blocked");
    mkdir(&fx.path("outside"), 0o755);
    mkdir(&outside, 0o755);
    std::fs::write(outside.join("y"), b"y").unwrap();
    for params in [
        pref("data", "blocked/x"),
        aref(&blocked),
        aref(&outside.join("y")),
    ] {
        let r = fx.call("path.stat", params.clone());
        assert_eq!(result(&r)["kind"], "file", "{params}: {r}");
        let r = fx.call("path.resolve", params.clone());
        assert_eq!(result(&r)["exists"], true, "{params}: {r}");
        assert_eq!(result(&r)["kind"], "file", "{params}: {r}");
    }
    let r = fx.call("path.resolve", pref("data", "blocked/x"));
    assert_eq!(result(&r)["abs_path"], blocked.to_str().unwrap());

    // A tenant stays contained.
    for method in ["path.stat", "path.resolve"] {
        let r = fx.call(method, as_tenant(pref("data", "blocked/x")));
        assert_eq!(kind(&r), "denied", "{method}: {r}");
        assert_eq!(data(&r, "rule"), "block_paths", "{method}");
    }

    // Content, listings and writes under the block stay refused to an admin.
    let r = fx.call(
        "file.read",
        json!({"path": {"root": "data", "rel": "blocked/x"}, "max_bytes": 100}),
    );
    assert_eq!(data(&r, "rule"), "block_paths", "{r}");
    let r = fx.call("dir.list", pref("data", "blocked"));
    assert_eq!(data(&r, "rule"), "block_paths", "{r}");
    let mut read_out = aref(&outside.join("y"));
    read_out["max_bytes"] = json!(100);
    let r = fx.call("file.read", read_out);
    assert_eq!(data(&r, "rule"), "block_paths", "{r}");
    let r = fx.write("data", "blocked/z", b"x", json!({"absent": true}));
    assert_eq!(data(&r, "rule"), "block_paths", "{r}");
    let r = fx.call("dir.create", pref("data", "blocked/d"));
    assert_eq!(data(&r, "rule"), "block_paths", "{r}");
}

/// Inside the roots an admin reads and writes without an allow entry (H4.1;
/// the controller asks approval for the write, `write_unlisted_path`); a
/// block still binds it (H4.3), and a tenant still needs an allow entry.
#[test]
fn an_admin_reads_past_the_allow_fallthrough_but_not_a_block() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("other/f"), b"hello").unwrap();
    std::fs::write(fx.path("data/blocked/y"), b"hidden").unwrap();
    let read =
        |root: &str, rel: &str| json!({"path": {"root": root, "rel": rel}, "max_bytes": 100});

    // `other` has no allow entry: an admin reads it, a tenant does not.
    let r = fx.call("file.read", read("other", "f"));
    assert_eq!(result(&r)["size"], 5, "{r}");
    let r = fx.call("path.stat", pref("other", "f"));
    assert!(r.get("result").is_some(), "{r}");
    let r = fx.call("dir.list", json!({"path": {"root": "other", "rel": "."}}));
    assert_eq!(result(&r)["entries"][0]["rel"], "f", "{r}");
    for (method, params) in [
        ("file.read", read("other", "f")),
        ("path.stat", pref("other", "f")),
        ("dir.list", json!({"path": {"root": "other", "rel": "."}})),
    ] {
        let r = fx.call(method, as_tenant(params));
        assert_eq!(kind(&r), "denied", "{method}: {r}");
        assert_eq!(data(&r, "rule"), "allow_paths", "{method}");
    }

    // An admin writes there too; a tenant does not.
    let r = fx.write("other", "g", b"x", json!({"absent": true}));
    assert!(r.get("result").is_some(), "{r}");
    assert_eq!(std::fs::read(fx.path("other/g")).unwrap(), b"x");
    let r = fx.call(
        "dir.create",
        as_tenant(json!({"path": {"root": "other", "rel": "h"}})),
    );
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "allow_paths");
    assert!(!fx.path("other/h").exists());

    // `block_paths` binds an admin's write.
    let r = fx.write("data", "blocked/z", b"x", json!({"absent": true}));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "block_paths");
    assert!(!fx.path("data/blocked/z").exists());

    // `block_paths` binds an admin's read and listing.
    let r = fx.call("file.read", read("data", "blocked/y"));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "block_paths");
    let r = fx.call("dir.list", json!({"path": {"root": "data", "rel": "."}}));
    let rels: Vec<&str> = result(&r)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["rel"].as_str().unwrap())
        .collect();
    assert!(!rels.contains(&"blocked"), "{rels:?}");
    assert_eq!(result(&r)["hidden"], 1, "{r}");
}

/// The calls of an admin's write, edit, remove and rename in a root no
/// `fs.allow_paths` entry covers, as the controller makes them: the
/// pre-op lookup of the owning dataset (`zfs.resolve_path`, judged as the
/// request's role) and the change itself. Each succeeds; the same lookup
/// for a tenant is refused (closed fallthrough) and by a block, while a
/// block never refuses it for an admin (a storage identity lookup). The
/// tempdir is on no ZFS dataset, or (a CI runner on dockerd's ZFS storage
/// driver) on one of dockerd's own, which an admin's lookup names too; the
/// snapshot itself is the `zfs` unit tests'
/// `an_admin_resolves_and_snapshots_a_path_no_allow_entry_covers`.
#[test]
fn an_admin_changes_a_path_no_allow_entry_covers() {
    let Some(fx) = Fx::new() else { return };
    let resolve = |rel: &str| json!({"path": {"root": "other", "rel": rel}});
    // The lookup is refused neither for want of an allow entry nor by a
    // block.
    let answered = |r: &serde_json::Value| r.get("result").is_some();

    let r = fx.call("zfs.resolve_path", as_tenant(resolve(".")));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "allow_paths");
    let blocked = json!({"path": {"root": "data", "rel": "blocked/x"}});
    let r = fx.call("zfs.resolve_path", as_tenant(blocked.clone()));
    assert_eq!(data(&r, "rule"), "block_paths", "{r}");
    let r = fx.call("zfs.resolve_path", blocked);
    assert!(answered(&r), "{r}");

    // Write.
    let r = fx.call("zfs.resolve_path", resolve("."));
    assert!(answered(&r), "{r}");
    let r = fx.write("other", "f", b"one", json!({"absent": true}));
    assert!(r.get("result").is_some(), "{r}");
    // Edit.
    let r = fx.call("zfs.resolve_path", resolve("f"));
    assert!(answered(&r), "{r}");
    let r = fx.write("other", "f", b"two", json!({"sha256": sha(b"one")}));
    assert!(r.get("result").is_some(), "{r}");
    assert_eq!(std::fs::read(fx.path("other/f")).unwrap(), b"two");
    // Rename.
    let r = fx.call(
        "file.rename",
        json!({"from": {"root": "other", "rel": "f"}, "to": {"root": "other", "rel": "g"}}),
    );
    assert!(r.get("result").is_some(), "{r}");
    assert!(fx.path("other/g").exists() && !fx.path("other/f").exists());
    // Remove.
    let r = fx.call("zfs.resolve_path", resolve("g"));
    assert!(answered(&r), "{r}");
    let r = fx.call(
        "file.remove",
        json!({"path": {"root": "other", "rel": "g"}, "expect": {"any": true}}),
    );
    assert!(r.get("result").is_some(), "{r}");
    assert!(!fx.path("other/g").exists());
}

#[test]
fn snapshot_directories_are_refused_to_a_tenant() {
    let Some(fx) = Fx::new() else { return };
    for rel in [".zfs/snapshot/x", "sub/.snapshots", ".snapshots/a/b"] {
        let r = fx.call("path.resolve", as_tenant(pref("data", rel)));
        assert_eq!(kind(&r), "denied", "{rel}: {r}");
        assert_eq!(data(&r, "rule"), "snapshot_dir", "{rel}");
    }
}

/// An admin reads and lists inside a snapshot directory (H4.5) and
/// dockerd's `docker/system` tree (H4.6); no caller writes to either, a
/// tenant reads neither, and a secret inside a snapshot stays floored.
#[test]
fn an_admin_reads_snapshots_and_docker_state_and_writes_neither() {
    let Some(fx) = Fx::new() else { return };
    for dir in [
        "data/.zfs/snapshot/s1",
        "data/docker/system/layer",
        "apps/.zfs/snapshot/s1/web/secrets",
    ] {
        std::fs::create_dir_all(fx.path(dir)).unwrap();
    }
    std::fs::write(fx.path("data/.zfs/snapshot/s1/f"), b"past").unwrap();
    std::fs::write(fx.path("data/docker/system/layer/f"), b"layer").unwrap();
    std::fs::write(fx.path("apps/.zfs/snapshot/s1/web/secrets/pw"), b"CANARY").unwrap();
    let read = |rel: &str| json!({"path": {"root": "data", "rel": rel}, "max_bytes": 100});

    for (rel, rule, size) in [
        (".zfs/snapshot/s1/f", "snapshot_dir", 4),
        ("docker/system/layer/f", "docker_system", 5),
    ] {
        let r = fx.call("file.read", read(rel));
        assert_eq!(result(&r)["size"], size, "{rel}: {r}");
        let r = fx.call("path.stat", pref("data", rel));
        assert!(r.get("result").is_some(), "{rel}: {r}");
        let dir = rel.rsplit_once('/').unwrap().0;
        let r = fx.call("dir.list", json!({"path": {"root": "data", "rel": dir}}));
        assert_eq!(result(&r)["entries"][0]["rel"], "f", "{dir}: {r}");

        // A tenant reads none of it.
        for (method, params) in [
            ("file.read", read(rel)),
            ("path.stat", pref("data", rel)),
            ("dir.list", json!({"path": {"root": "data", "rel": dir}})),
        ] {
            let r = fx.call(method, as_tenant(params));
            assert_eq!(kind(&r), "denied", "{method} {rel}: {r}");
            assert_eq!(data(&r, "rule"), rule, "{method} {rel}");
        }

        // No caller writes there.
        let new = format!("{dir}/new");
        let r = fx.write("data", &new, b"x", json!({"absent": true}));
        assert_eq!(kind(&r), "denied", "{new}: {r}");
        assert_eq!(data(&r, "rule"), rule, "{new}");
        let r = fx.call("dir.create", pref("data", &format!("{dir}/d")));
        assert_eq!(data(&r, "rule"), rule, "dir.create {dir}: {r}");
        let r = fx.call(
            "file.remove",
            json!({"path": {"root": "data", "rel": rel}, "expect": {"any": true}}),
        );
        assert_eq!(data(&r, "rule"), rule, "file.remove {rel}: {r}");
        let r = fx.call(
            "file.attrs",
            json!({"path": {"root": "data", "rel": rel}, "mode": 0o600}),
        );
        assert_eq!(data(&r, "rule"), rule, "file.attrs {rel}: {r}");
        assert!(fx.path(&format!("data/{rel}")).exists());
        assert!(!fx.path(&format!("data/{new}")).exists());
    }

    // The listing of a root shows an admin the snapshot directory and hides
    // it from a tenant.
    let names = |r: &Value| -> Vec<String> {
        result(r)["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["rel"].as_str().unwrap().to_string())
            .collect()
    };
    let r = fx.call("dir.list", json!({"path": {"root": "data", "rel": "."}}));
    assert!(names(&r).iter().any(|n| n == ".zfs"), "{r}");
    assert!(names(&r).iter().any(|n| n == "docker"), "{r}");
    let r = fx.call(
        "dir.list",
        as_tenant(json!({"path": {"root": "data", "rel": "docker"}, "depth": 2})),
    );
    assert!(names(&r).is_empty(), "{r}");
    assert_eq!(result(&r)["hidden"], 1, "{r}");

    // A snapshot copy of a blocked path is blocked for an admin too.
    std::fs::create_dir_all(fx.path("data/.zfs/snapshot/s1/blocked")).unwrap();
    std::fs::write(fx.path("data/.zfs/snapshot/s1/blocked/x"), b"old").unwrap();
    let r = fx.call("file.read", read(".zfs/snapshot/s1/blocked/x"));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "block_paths");
    let r = fx.call(
        "dir.list",
        json!({"path": {"root": "data", "rel": ".zfs/snapshot/s1"}}),
    );
    assert!(!names(&r).iter().any(|n| n == "blocked"), "{r}");

    // A secret inside a snapshot stays floored for an admin: the lifted
    // `snapshot_dir` gives way to `secret_dir`.
    let r = fx.call(
        "file.read",
        json!({"path": {"root": "apps", "rel": ".zfs/snapshot/s1/web/secrets/pw"},
               "max_bytes": 100}),
    );
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_dir");
    assert!(!r.to_string().contains("CANARY"));
}

// ---------------------------------------------------------------------------
// dir.list
// ---------------------------------------------------------------------------

#[test]
fn list_hides_blocked_and_unrepresentable_entries_and_recurses_to_depth() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/a"), b"aaa").unwrap();
    mkdir(&fx.path("data/d"), 0o750);
    std::fs::write(fx.path("data/d/inner"), b"").unwrap();
    mkdir(&fx.path("data/d/deeper"), 0o755);
    std::fs::write(fx.path("data/d/deeper/leaf"), b"").unwrap();
    std::os::unix::fs::symlink("a", fx.path("data/la")).unwrap();
    std::fs::write(
        fx.root
            .path()
            .join("data")
            .join(std::ffi::OsStr::from_bytes(b"\xff\xfe")),
        b"",
    )
    .unwrap();

    // `.` is the root itself (the_root_itself_is_readable_and_never_mutable_by_a_tenant);
    // `./d` is not a RelPath.
    let r = fx.call("dir.list", pref("data", "./d"));
    assert_eq!(kind(&r), "schema");

    let r = fx.call(
        "dir.list",
        json!({"path": {"root": "data", "rel": "d"}, "depth": 2}),
    );
    let r = result(&r);
    let rels: Vec<&str> = r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["rel"].as_str().unwrap())
        .collect();
    assert_eq!(
        rels,
        ["deeper", "deeper/leaf", "inner"]
            .map(String::from)
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
    );
    let r = fx.call(
        "dir.list",
        json!({"path": {"root": "data", "rel": "d"}, "depth": 1}),
    );
    assert_eq!(result(&r)["entries"].as_array().unwrap().len(), 2);
}

#[test]
fn list_root_entries_count_hidden_and_show_symlink_target() {
    let Some(fx) = Fx::new() else { return };
    // Listing the root itself goes through the one-component form of its
    // own name is not a RelPath; list `data` from a parent root instead.
    std::fs::write(fx.path("data/a"), b"aaa").unwrap();
    std::os::unix::fs::symlink("a", fx.path("data/la")).unwrap();
    std::fs::write(
        fx.root
            .path()
            .join("data")
            .join(std::ffi::OsStr::from_bytes(b"\xff\xfe")),
        b"",
    )
    .unwrap();
    mkdir(&fx.path("data/sub"), 0o755);
    std::os::unix::fs::symlink("../a", fx.path("data/sub/up")).unwrap();
    std::fs::write(fx.path("data/sub/f"), b"ff").unwrap();

    let r = fx.call("dir.list", json!({"path": {"root": "data", "rel": "sub"}}));
    let r = result(&r);
    let up = r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["rel"] == "up")
        .unwrap();
    assert_eq!(up["kind"], "symlink");
    assert_eq!(up["symlink_target"], "../a");
    let f = r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["rel"] == "f")
        .unwrap();
    assert_eq!(f["kind"], "file");
    assert_eq!(f["size"], 2);
    assert_eq!(f["uid"], own_uid());
    assert_eq!(f["mode"], 0o644);
    assert_eq!(f["nlink"], 1);
    assert_eq!(r["hidden"], 0);
    assert_eq!(r["truncated"], false);

    let r = fx.call(
        "dir.list",
        json!({"path": {"root": "data", "rel": "sub"}, "only": "files"}),
    );
    let rels: Vec<&str> = result(&r)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["rel"].as_str().unwrap())
        .collect();
    assert_eq!(rels, ["f"]);
}

#[test]
fn list_of_a_project_hides_blocked_and_floors_secrets() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    std::fs::write(fx.path("apps/web/secrets/db_password"), b"hunter2").unwrap();
    mkdir(&fx.path("apps/web/.zfs"), 0o755);
    std::fs::write(
        fx.root
            .path()
            .join("apps/web")
            .join(std::ffi::OsStr::from_bytes(b"\xff")),
        b"",
    )
    .unwrap();

    let r = fx.call(
        "dir.list",
        json!({"path": {"root": "apps", "rel": "web"}, "depth": 2, "role": tenant(&["web"])}),
    );
    let r = result(&r);
    let rels: Vec<&str> = r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["rel"].as_str().unwrap())
        .collect();
    assert_eq!(rels, ["compose.yml", "secrets", "secrets/db_password"]);
    // `.zfs` and the non-UTF-8 name are hidden, counted.
    assert_eq!(r["hidden"], 2);
    let secret = &r["entries"][2];
    assert_eq!(secret["kind"], "file");
    assert_eq!(secret["size"], 7, "size is not content");
    for k in ["uid", "gid", "owner", "group", "mode", "nlink"] {
        assert!(
            secret.get(k).is_none_or(Value::is_null),
            "{k} must be omitted on a floored entry: {secret}"
        );
    }
    let f = &r["entries"][0];
    assert_eq!(f["uid"], own_uid());

    // An admin is shown `.zfs`; the secrets floor still redacts.
    let r = fx.call(
        "dir.list",
        json!({"path": {"root": "apps", "rel": "web"}, "depth": 2}),
    );
    let r = result(&r);
    let rels: Vec<&str> = r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["rel"].as_str().unwrap())
        .collect();
    assert_eq!(
        rels,
        [".zfs", "compose.yml", "secrets", "secrets/db_password"]
    );
    assert_eq!(r["hidden"], 1);
    assert!(r["entries"][3].get("mode").is_none_or(Value::is_null));
}

#[test]
fn list_of_a_file_is_a_kind_conflict() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/a"), b"").unwrap();
    let r = fx.call("dir.list", pref("data", "a"));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "kind");
    let r = fx.call("dir.list", pref("data", "missing"));
    assert_eq!(kind(&r), "not_found");
}

// ---------------------------------------------------------------------------
// dir.create / dir.remove (§7.5)
// ---------------------------------------------------------------------------

#[test]
fn create_dir_defaults_to_parent_mode_and_creates_parents_on_request() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("dir.create", pref("data", "a/b/c"));
    assert_eq!(kind(&r), "not_found", "no parents without `parents`: {r}");

    let r = fx.call(
        "dir.create",
        json!({"path": {"root": "data", "rel": "a/b/c"}, "parents": true}),
    );
    let r = result(&r);
    assert_eq!(r["created"], json!(["a", "a/b", "a/b/c"]));
    assert!(r["before"].is_null());
    assert_eq!(r["after"]["kind"], "dir");
    assert_eq!(r["after"]["mode"], 0o755, "parent 0755 & 02777");
    assert_eq!(r["after"]["uid"], own_uid());
    assert_eq!(mode_of(&fx.path("data/a")), 0o755);

    // Existing: untouched, nothing created, before == after.
    let r = fx.call(
        "dir.create",
        json!({"path": {"root": "data", "rel": "a/b/c"}, "mode": 0o700}),
    );
    let r = result(&r);
    assert_eq!(r["created"], json!([]));
    assert_eq!(r["before"], r["after"]);
    assert_eq!(mode_of(&fx.path("data/a/b/c")), 0o755);

    // Explicit mode on a create; setgid is a directory bit, setuid never.
    let r = fx.call(
        "dir.create",
        json!({"path": {"root": "data", "rel": "g"}, "mode": 0o2775}),
    );
    assert_eq!(result(&r)["after"]["mode"], 0o2775);
    let r = fx.call(
        "dir.create",
        json!({"path": {"root": "data", "rel": "s"}, "mode": 0o4755}),
    );
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "setuid");
    assert!(!fx.path("data/s").exists());
}

#[test]
fn create_dir_over_a_file_or_symlink_is_refused() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/f"), b"").unwrap();
    std::os::unix::fs::symlink("f", fx.path("data/l")).unwrap();
    let r = fx.call("dir.create", pref("data", "f"));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "kind");
    let r = fx.call("dir.create", pref("data", "l"));
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "symlink");
    let r = fx.call(
        "dir.create",
        json!({"path": {"root": "data", "rel": "l/under"}, "parents": true}),
    );
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "symlink");
}

#[test]
fn create_dir_with_unknown_owner_is_invalid_input() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call(
        "dir.create",
        json!({"path": {"root": "data", "rel": "o"}, "owner": "no-such-user-hlctrl"}),
    );
    assert_eq!(kind(&r), "invalid_input", "{r}");
    assert_eq!(data(&r, "field"), "owner");
    assert!(!fx.path("data/o").exists());
}

#[test]
fn remove_dir_takes_only_an_empty_non_project_directory() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("data/empty"), 0o755);
    mkdir(&fx.path("data/full"), 0o755);
    std::fs::write(fx.path("data/full/x"), b"").unwrap();
    mkdir(&fx.path("data/proj"), 0o755);
    std::fs::write(fx.path("data/proj/docker-compose.yaml"), b"").unwrap();
    std::fs::write(fx.path("data/f"), b"").unwrap();

    let r = fx.call("dir.remove", pref("data", "full"));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "not_empty");
    let r = fx.call("dir.remove", pref("data", "proj"));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "project_dir");
    let r = fx.call("dir.remove", pref("data", "f"));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "kind");

    let r = fx.call("dir.remove", pref("data", "empty"));
    let r = result(&r);
    assert_eq!(r["before"]["kind"], "dir");
    assert!(r["after"].is_null());
    assert!(!fx.path("data/empty").exists());
    let r = fx.call("dir.remove", pref("data", "empty"));
    assert_eq!(kind(&r), "not_found");
}

// ---------------------------------------------------------------------------
// dir.remove_tree
// ---------------------------------------------------------------------------

fn tree(path: &str, dry_run: bool) -> Value {
    json!({"path": {"root": "data", "rel": path}, "dry_run": dry_run})
}

/// A dry run counts and removes nothing; the removal then takes every entry,
/// a symlink as the link: what it points at, file or directory, is untouched.
#[test]
fn remove_tree_counts_then_removes_and_unlinks_symlinks_as_links() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("data/keep"), 0o755);
    std::fs::write(fx.path("data/keep/k"), b"kept").unwrap();
    mkdir(&fx.path("data/t"), 0o755);
    mkdir(&fx.path("data/t/a"), 0o755);
    mkdir(&fx.path("data/t/a/b"), 0o755);
    std::fs::write(fx.path("data/t/a/b/f"), b"abc").unwrap();
    std::fs::write(fx.path("data/t/g"), b"de").unwrap();
    std::os::unix::fs::symlink("../keep/k", fx.path("data/t/lf")).unwrap();
    std::os::unix::fs::symlink("../keep", fx.path("data/t/a/ld")).unwrap();
    let links = ("../keep/k".len() + "../keep".len()) as u64;

    let r = fx.call("dir.remove_tree", tree("t", true));
    let r = result(&r);
    assert_eq!(r["entries"], 6, "{r}");
    assert_eq!(r["bytes"], 5 + links, "{r}");
    assert_eq!(r["removed"], false);
    assert_eq!(r["before"]["kind"], "dir");
    assert!(
        fx.path("data/t/a/b/f").exists(),
        "a dry run removes nothing"
    );

    let r = fx.call("dir.remove_tree", tree("t", false));
    let r = result(&r);
    assert_eq!(r["entries"], 6, "{r}");
    assert_eq!(r["removed"], true);
    assert!(!fx.path("data/t").exists());
    assert_eq!(std::fs::read(fx.path("data/keep/k")).unwrap(), b"kept");

    let r = fx.call("dir.remove_tree", tree("t", false));
    assert_eq!(kind(&r), "not_found", "{r}");
}

/// One refused entry anywhere refuses the whole removal before anything is
/// removed, and the refusals are listed.
#[test]
fn remove_tree_with_a_refused_entry_removes_nothing() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("data/t"), 0o755);
    std::fs::write(fx.path("data/t/a"), b"a").unwrap();
    mkdir(&fx.path("data/t/d"), 0o755);
    std::fs::write(fx.path("data/t/d/id_rsa"), b"key").unwrap();
    std::fs::write(fx.path("data/t/h"), b"h").unwrap();
    std::fs::hard_link(fx.path("data/t/h"), fx.path("data/h2")).unwrap();
    for dry_run in [true, false] {
        let r = fx.call("dir.remove_tree", tree("t", dry_run));
        assert_eq!(data(&r, "refused"), 2, "{r}");
        let refusals = data(&r, "refusals");
        let rules: Vec<&str> = refusals
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["rule"].as_str().or_else(|| x["reason"].as_str()).unwrap())
            .collect();
        assert!(rules.contains(&"secret_name"), "{rules:?}");
        assert!(rules.contains(&"hardlinked"), "{rules:?}");
        assert!(fx.path("data/t/a").exists(), "nothing removed: {r}");
        assert!(fx.path("data/t/d/id_rsa").exists());
        assert!(fx.path("data/t/h").exists());
    }
}

/// `fs.block_paths` binds the admin's recursive removal on every entry.
#[test]
fn remove_tree_honours_block_paths_beneath_the_target() {
    let Some(fx) = Fx::new() else { return };
    let o = fx.outside();
    mkdir(&o.join("blocked"), 0o755);
    std::fs::write(o.join("blocked/x"), b"x").unwrap();
    std::fs::write(o.join("y"), b"y").unwrap();
    let r = fx.call("dir.remove_tree", aref(&o));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "block_paths", "{r}");
    assert!(o.join("y").exists() && o.join("blocked/x").exists());
}

/// A policy root is never removed: neither as the target nor inside a tree.
#[test]
fn remove_tree_refuses_a_policy_root_itself_and_one_beneath_it() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("dir.remove_tree", tree(".", false));
    assert_eq!(data(&r, "rule"), "root_itself", "{r}");
    let r = fx.call("dir.remove_tree", aref(&fx.path("data")));
    assert_eq!(data(&r, "rule"), "root_itself", "{r}");
    // The tempdir holds the roots `data`, `apps` and `other`.
    let r = fx.call("dir.remove_tree", aref(fx.root.path()));
    assert_eq!(kind(&r), "denied", "{r}");
    let shown = data(&r, "refusals");
    let roots = shown
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["rule"] == "root_itself")
        .count();
    assert_eq!(roots, 3, "{r}");
    assert!(fx.path("apps/web/compose.yml").exists());
}

/// A directory holding a compose file is a project directory, refused as
/// `dir.remove` refuses it.
#[test]
fn remove_tree_refuses_a_project_directory() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("data/proj"), 0o755);
    std::fs::write(fx.path("data/proj/compose.yaml"), b"").unwrap();
    let r = fx.call("dir.remove_tree", tree("proj", false));
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "project_dir");
    assert!(fx.path("data/proj/compose.yaml").exists());
    if fx.locks_ok {
        let r = fx.call("dir.remove_tree", pref("apps", "web"));
        assert_eq!(data(&r, "reason"), "project_dir", "{r}");
        assert!(fx.path("apps/web/compose.yml").exists());
    }
}

/// The admin's only: a tenant is refused, even inside its own project.
#[test]
fn remove_tree_is_refused_to_a_tenant() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("apps/web/data"), 0o755);
    std::fs::write(fx.path("apps/web/data/x"), b"x").unwrap();
    let mut p = pref("apps", "web/data");
    p["role"] = tenant(&["web"]);
    let r = fx.call("dir.remove_tree", p);
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "admin_only");
    assert!(fx.path("apps/web/data/x").exists());
}

/// A file or a symlink as the target is refused: the op removes a directory.
#[test]
fn remove_tree_refuses_a_target_that_is_not_a_directory() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/f"), b"").unwrap();
    mkdir(&fx.path("data/d"), 0o755);
    std::os::unix::fs::symlink("d", fx.path("data/l")).unwrap();
    let r = fx.call("dir.remove_tree", tree("f", false));
    assert_eq!(data(&r, "reason"), "kind", "{r}");
    let r = fx.call("dir.remove_tree", tree("l", false));
    assert_eq!(data(&r, "rule"), "symlink", "{r}");
    assert!(fx.path("data/d").exists() && fx.path("data/l").exists());
}

/// Past the depth bound the removal is `limit_exceeded` and removes nothing.
#[test]
fn remove_tree_past_the_depth_bound_removes_nothing() {
    let Some(fx) = Fx::new() else { return };
    let mut p = fx.path("data/deep");
    mkdir(&p, 0o755);
    let depth = hlctrl_priv::proto::fs_ops::DIR_REMOVE_TREE_MAX_DEPTH + 1;
    for _ in 0..depth {
        p.push("d");
        mkdir(&p, 0o755);
    }
    std::fs::write(p.join("f"), b"").unwrap();
    let r = fx.call("dir.remove_tree", tree("deep", false));
    assert_eq!(kind(&r), "limit_exceeded", "{r}");
    assert!(p.join("f").exists());
}

/// Past the entry bound the removal is `limit_exceeded` and removes nothing.
#[test]
fn remove_tree_past_the_entry_bound_removes_nothing() {
    let Some(fx) = Fx::new() else { return };
    let max = hlctrl_priv::proto::fs_ops::DIR_REMOVE_TREE_MAX_ENTRIES;
    mkdir(&fx.path("data/many"), 0o755);
    // Spread over subdirectories, so no one directory is huge.
    let per = 1000;
    let mut made = 0u64;
    let mut sub = 0;
    while made <= max {
        let d = fx.path(&format!("data/many/s{sub}"));
        mkdir(&d, 0o755);
        made += 1;
        for i in 0..per {
            if made > max {
                break;
            }
            std::fs::File::create(d.join(i.to_string())).unwrap();
            made += 1;
        }
        sub += 1;
    }
    let r = fx.call("dir.remove_tree", tree("many", false));
    assert_eq!(kind(&r), "limit_exceeded", "{r}");
    assert!(fx.path("data/many/s0/0").exists());
}

/// A mount inside the tree (another filesystem, a dataset, a subvolume, a
/// bind) is refused: the removal never crosses into it.
#[test]
#[ignore = "needs root and the right to mount (CAP_SYS_ADMIN); .github/scripts/cargo-test.sh skips it, run it with sudo"]
fn remove_tree_refuses_a_nested_mount() {
    let Some(fx) = Fx::new_as_root() else { return };
    mkdir(&fx.path("data/t"), 0o755);
    std::fs::write(fx.path("data/t/a"), b"a").unwrap();
    mkdir(&fx.path("data/t/m"), 0o755);
    let m = fx.path("data/t/m");
    let mounted = std::process::Command::new("mount")
        .args(["-t", "tmpfs", "hlctrl-test", m.to_str().unwrap()])
        .status()
        .is_ok_and(|s| s.success());
    if !mounted {
        require::skip("mount -t tmpfs failed");
        return;
    }
    std::fs::write(m.join("inside"), b"i").unwrap();
    let r = fx.call("dir.remove_tree", tree("t", false));
    let _ = std::process::Command::new("umount").arg(&m).status();
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "mountpoint", "{r}");
    assert!(fx.path("data/t/a").exists());

    // A bind mount of the same filesystem: one `st_dev`, another mount.
    mkdir(&fx.path("data/keep"), 0o755);
    std::fs::write(fx.path("data/keep/k"), b"kept").unwrap();
    let bound = std::process::Command::new("mount")
        .args(["--bind", fx.path("data/keep").to_str().unwrap()])
        .arg(&m)
        .status()
        .is_ok_and(|s| s.success());
    if !bound {
        require::skip("mount --bind failed");
        return;
    }
    let r = fx.call("dir.remove_tree", tree("t", false));
    let _ = std::process::Command::new("umount").arg(&m).status();
    assert_eq!(data(&r, "reason"), "mountpoint", "{r}");
    assert!(fx.path("data/keep/k").exists());
    assert!(fx.path("data/t/a").exists());
}

// ---------------------------------------------------------------------------
// file.write / file.read (§7.4, §7.6)
// ---------------------------------------------------------------------------

#[test]
fn write_creates_with_defaults_then_edits_under_cas() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.write("data", "f", b"one", json!({"absent": true}));
    let r = result(&r);
    assert_eq!(r["created"], true);
    assert_eq!(r["sha256"], sha(b"one"));
    assert!(r["before"].is_null());
    assert_eq!(r["after"]["mode"], 0o644, "parent 0755 & 0666");
    assert_eq!(r["after"]["size"], 3);
    assert_eq!(r["after"]["uid"], own_uid());
    assert_eq!(std::fs::read(fx.path("data/f")).unwrap(), b"one");

    // Create again: stale_read with the current hash.
    let r = fx.write("data", "f", b"two", json!({"absent": true}));
    assert_eq!(kind(&r), "stale_read");
    assert_eq!(data(&r, "expected"), "absent");
    assert_eq!(data(&r, "actual"), sha(b"one"));
    assert_eq!(std::fs::read(fx.path("data/f")).unwrap(), b"one");

    // Wrong hash.
    let r = fx.write("data", "f", b"two", json!({"sha256": sha(b"other")}));
    assert_eq!(kind(&r), "stale_read");
    assert_eq!(data(&r, "actual"), sha(b"one"));

    // Right hash: edited in place, inode kept, shorter content truncates.
    let ino = std::fs::metadata(fx.path("data/f")).unwrap().ino();
    std::fs::set_permissions(fx.path("data/f"), std::fs::Permissions::from_mode(0o640)).unwrap();
    let r = fx.write("data", "f", b"2", json!({"sha256": sha(b"one")}));
    let r = result(&r);
    assert_eq!(r["created"], false);
    assert_eq!(r["before"]["size"], 3);
    assert_eq!(r["after"]["size"], 1);
    assert_eq!(r["after"]["ino"], ino);
    assert_eq!(r["after"]["mode"], 0o640, "an edit keeps the mode");
    assert_eq!(std::fs::read(fx.path("data/f")).unwrap(), b"2");

    // Expecting a hash on a missing file is stale_read too.
    let r = fx.write("data", "g", b"x", json!({"sha256": sha(b"one")}));
    assert_eq!(kind(&r), "stale_read");
    assert_eq!(data(&r, "actual"), "absent");
    assert!(!fx.path("data/g").exists());
}

/// `rel: "."` names the root itself, for read-only ops by a tenant: every
/// tenant mutation of it is refused before anything is touched. An admin
/// may change its attributes (H4.4); no op can create, rename or remove it.
#[test]
fn the_root_itself_is_readable_and_never_mutable_by_a_tenant() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/f"), b"x").unwrap();
    let root = json!({"root": "data", "rel": "."});

    let r = fx.call("path.resolve", json!({"path": root}));
    assert_eq!(result(&r)["exists"], true, "{r}");
    assert_eq!(result(&r)["kind"], "dir");
    assert_eq!(
        result(&r)["abs_path"],
        fx.path("data").display().to_string()
    );
    let r = fx.call("path.stat", json!({"path": root}));
    assert!(r.get("result").is_some(), "{r}");
    let r = fx.call("dir.list", json!({"path": root, "depth": 1}));
    let names: Vec<&str> = result(&r)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["rel"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"f"), "{names:?}");

    for (method, params) in [
        ("dir.remove", json!({"path": root})),
        ("dir.create", json!({"path": root})),
        (
            "file.remove",
            json!({"path": root, "expect": {"any": true}}),
        ),
        ("file.attrs", json!({"path": root, "mode": 0o700})),
        (
            "file.rename",
            json!({"from": root, "to": {"root": "data", "rel": "moved"}}),
        ),
        (
            "file.rename",
            json!({"from": {"root": "data", "rel": "f"}, "to": root}),
        ),
    ] {
        let r = fx.call(method, as_tenant(params.clone()));
        assert_eq!(kind(&r), "denied", "{method} {params}: {r}");
        assert_eq!(data(&r, "rule"), "root_itself", "{method}: {r}");

        // An admin passes `root_itself`; only `file.attrs` acts on the root,
        // every other op finds no parent to locate it in.
        if method != "file.attrs" {
            let r = fx.call(method, params.clone());
            assert!(r.get("error").is_some(), "admin {method} {params}: {r}");
            assert_ne!(data(&r, "rule"), "root_itself", "admin {method}: {r}");
        }
    }
    assert!(fx.path("data/f").exists());
    assert!(!fx.path("data/moved").exists());
    assert_eq!(mode_of(&fx.path("data")) & 0o777, 0o755);

    // An admin changes the root's own attributes.
    let r = fx.call("file.attrs", json!({"path": root, "mode": 0o750}));
    assert_eq!(result(&r)["after"]["mode"], 0o750, "{r}");
    assert_eq!(mode_of(&fx.path("data")) & 0o777, 0o750);

    // Only the whole value is the root: `.` as a component stays refused.
    for bad in ["./f", "f/.", "", "/"] {
        let r = fx.call("path.stat", json!({"path": {"root": "data", "rel": bad}}));
        assert_eq!(kind(&r), "schema", "{bad:?}: {r}");
    }
}

/// In a root with no project lock, the compare and the write of a CAS write
/// are held under the file's own lock: a writer that arrives while another
/// holds it waits, then compares against what the first left and reads
/// `stale_read`, instead of overwriting it.
#[test]
fn concurrent_cas_writers_with_one_expected_hash_cannot_both_win() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/f"), b"one").unwrap();
    // The first writer is mid-write: it holds the file's lock.
    let held = std::fs::File::open(fx.path("data/f")).unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let second = {
        let fx = &fx;
        thread::scope(|s| {
            let writer =
                s.spawn(move || fx.write("data", "f", b"second", json!({"sha256": sha(b"one")})));
            thread::sleep(std::time::Duration::from_millis(300));
            assert_eq!(
                std::fs::read(fx.path("data/f")).unwrap(),
                b"one",
                "the second writer wrote while the first held the lock"
            );
            // The first writer finishes its write and releases the lock.
            std::fs::write(fx.path("data/f"), b"first").unwrap();
            drop(held);
            writer.join().unwrap()
        })
    };
    assert_eq!(kind(&second), "stale_read", "{second}");
    assert_eq!(data(&second, "actual"), sha(b"first"));
    assert_eq!(std::fs::read(fx.path("data/f")).unwrap(), b"first");

    // And an unrelated lock holder does not wedge the writer forever: with
    // the hash right and no holder, the write goes through.
    let r = fx.write("data", "f", b"third", json!({"sha256": sha(b"first")}));
    assert_eq!(result(&r)["sha256"], sha(b"third"));
}

/// A write over the size cap is `limit_exceeded`, as a read over it is:
/// whether the new content is too large, or the file it edits is.
#[test]
fn write_over_the_size_cap_is_limit_exceeded() {
    let Some(fx) = Fx::new() else { return };
    let cap = hlctrl_priv::proto::frame::limits::STREAM_IN_CONTENT;
    let big = vec![b'x'; usize::try_from(cap).unwrap() + 1];
    // Declared over the cap: refused before anything is read or written.
    let decl = StreamIn::for_bytes(&big);
    let out = exchange(
        fx.server(),
        &req(
            1,
            "file.write",
            json!({"path": {"root": "data", "rel": "big"}, "expect": {"absent": true}, "content": decl}),
        ),
    );
    let r = response(&out);
    assert_eq!(kind(&r), "limit_exceeded", "{r}");
    assert_eq!(data(&r, "max"), cap);
    assert!(!fx.path("data/big").exists());

    // Editing a file that is itself over the cap.
    std::fs::write(fx.path("data/huge"), &big).unwrap();
    let r = fx.write("data", "huge", b"small", json!({"sha256": sha(&big)}));
    assert_eq!(kind(&r), "limit_exceeded", "{r}");
    assert_eq!(
        std::fs::read(fx.path("data/huge")).unwrap().len(),
        big.len()
    );
}

#[test]
fn write_attrs_apply_to_a_create_only() {
    let Some(fx) = Fx::new() else { return };
    let out = fx.call_stream(
        "file.write",
        json!({"path": {"root": "data", "rel": "m"}, "expect": {"absent": true}, "mode": 0o600, "owner": own_uid()}),
        "content",
        b"x",
    );
    assert_eq!(result(&response(&out))["after"]["mode"], 0o600);
    let out = fx.call_stream(
        "file.write",
        json!({"path": {"root": "data", "rel": "m"}, "expect": {"sha256": sha(b"x")}, "mode": 0o644}),
        "content",
        b"y",
    );
    let r = response(&out);
    assert_eq!(kind(&r), "schema", "{r}");
    assert_eq!(std::fs::read(fx.path("data/m")).unwrap(), b"x");

    // Setuid files are never created; setgid is not a file bit either.
    for mode in [0o4644u32, 0o2644] {
        let out = fx.call_stream(
            "file.write",
            json!({"path": {"root": "data", "rel": "s"}, "expect": {"absent": true}, "mode": mode}),
            "content",
            b"x",
        );
        assert_eq!(kind(&response(&out)), "denied", "{mode:o}");
        assert!(!fx.path("data/s").exists());
    }
}

#[test]
fn write_refuses_symlinks_hardlinks_and_directories() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/t"), b"t").unwrap();
    std::os::unix::fs::symlink("t", fx.path("data/l")).unwrap();
    std::fs::hard_link(fx.path("data/t"), fx.path("data/h")).unwrap();
    mkdir(&fx.path("data/d"), 0o755);

    let r = fx.write("data", "l", b"x", json!({"sha256": sha(b"t")}));
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "symlink");
    let r = fx.write("data", "h", b"x", json!({"sha256": sha(b"t")}));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "hardlinked");
    let r = fx.write("data", "d", b"x", json!({"sha256": sha(b"t")}));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "kind");
    assert_eq!(std::fs::read(fx.path("data/t")).unwrap(), b"t");

    // Creating under a missing parent, or outside the root, is clean.
    let r = fx.write("data", "nope/x", b"x", json!({"absent": true}));
    assert_eq!(kind(&r), "not_found");
    let r = fx.write("data", "blocked/y", b"x", json!({"absent": true}));
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "block_paths");
}

#[test]
fn write_into_a_projects_secrets_dir_is_refused_in_favour_of_secret_set() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    let r = fx.write("apps", "web/secrets/pw", b"x", json!({"absent": true}));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_dir");
    assert!(!fx.path("apps/web/secrets/pw").exists());
    // A `secrets` directory outside a project is ordinary.
    mkdir(&fx.path("data/secrets"), 0o755);
    let r = fx.write("data", "secrets/pw", b"x", json!({"absent": true}));
    assert!(r.get("result").is_some(), "{r}");
}

#[test]
fn read_streams_content_and_bounds_it() {
    let Some(fx) = Fx::new() else { return };
    let payload: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(fx.path("data/big"), &payload).unwrap();
    let out = exchange(
        fx.server(),
        &req(
            1,
            "file.read",
            json!({"path": {"root": "data", "rel": "big"}, "max_bytes": 100_000}),
        ),
    );
    let r = response(&out);
    let r = result(&r);
    assert_eq!(r["size"], payload.len());
    assert_eq!(r["sha256"], sha(&payload));
    assert_eq!(r["stat"]["size"], payload.len());
    assert_eq!(stream_bytes(&out), payload);

    let r = fx.call(
        "file.read",
        json!({"path": {"root": "data", "rel": "big"}, "max_bytes": 1000}),
    );
    assert_eq!(kind(&r), "limit_exceeded", "{r}");
    let r = fx.call(
        "file.read",
        json!({"path": {"root": "data", "rel": "big"}, "max_bytes": 0}),
    );
    assert_eq!(kind(&r), "schema");
    let r = fx.call(
        "file.read",
        json!({"path": {"root": "data", "rel": "nope"}, "max_bytes": 10}),
    );
    assert_eq!(kind(&r), "not_found");
    mkdir(&fx.path("data/d"), 0o755);
    let r = fx.call(
        "file.read",
        json!({"path": {"root": "data", "rel": "d"}, "max_bytes": 10}),
    );
    assert_eq!(kind(&r), "conflict");
}

#[test]
fn secrets_never_leave_through_read_rename_or_hashed_remove() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    std::fs::write(fx.path("apps/web/secrets/pw"), b"hunter2").unwrap();
    std::fs::write(fx.path("apps/web/id_rsa"), key_pem("OPENSSH PRIVATE KEY")).unwrap();
    std::fs::write(fx.path("apps/web/thing.pem"), key_pem("PRIVATE KEY")).unwrap();
    std::fs::write(fx.path("apps/web/acme.json"), b"{}").unwrap();

    for rel in [
        "web/secrets/pw",
        "web/id_rsa",
        "web/thing.pem",
        "web/acme.json",
    ] {
        let r = fx.call(
            "file.read",
            json!({"path": {"root": "apps", "rel": rel}, "max_bytes": 100}),
        );
        assert_eq!(kind(&r), "denied", "{rel}: {r}");
        // Metadata stays readable.
        let r = fx.call("path.stat", pref("apps", rel));
        assert_eq!(result(&r)["kind"], "file", "{rel}");
    }
    if !fx.locks_ok {
        return;
    }
    let r = fx.call("file.rename", json!({"from": {"root": "apps", "rel": "web/secrets/pw"}, "to": {"root": "apps", "rel": "web/plain"}}));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_dir");
    let r = fx.call("file.remove", json!({"path": {"root": "apps", "rel": "web/secrets/pw"}, "expect": {"sha256": sha(b"hunter2")}}));
    assert_eq!(kind(&r), "denied", "{r}");
    assert!(fx.path("apps/web/secrets/pw").exists());
    let r = fx.call(
        "file.remove",
        json!({"path": {"root": "apps", "rel": "web/secrets/pw"}, "expect": {"any": true}}),
    );
    assert!(r.get("result").is_some(), "{r}");
    assert!(!fx.path("apps/web/secrets/pw").exists());
    // A key outside `secrets/`: a hashed remove is a content oracle too, and
    // `any` removes it.
    let key = key_pem("PRIVATE KEY");
    let r = fx.call("file.remove", json!({"path": {"root": "apps", "rel": "web/thing.pem"}, "expect": {"sha256": sha(key.as_bytes())}}));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_content");
    assert!(!r.to_string().contains(&sha(key.as_bytes())), "{r}");
    let r = fx.call(
        "file.remove",
        json!({"path": {"root": "apps", "rel": "web/thing.pem"}, "expect": {"any": true}}),
    );
    assert!(r.get("result").is_some(), "{r}");
}

/// `secret_content`: a private key is judged by its bytes, whatever the file
/// is called; public material is readable under any name.
#[test]
fn private_keys_are_refused_by_content_and_public_material_reads() {
    let Some(fx) = Fx::new() else { return };
    let read = |rel: &str| {
        fx.call(
            "file.read",
            json!({"path": {"root": "apps", "rel": rel}, "max_bytes": 4096}),
        )
    };
    for (i, label) in [
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "DSA PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
    ]
    .into_iter()
    .enumerate()
    {
        // A name that says nothing: the content decides.
        let rel = format!("web/notes-{i}.txt");
        std::fs::write(fx.path("apps").join(&rel), key_pem(label)).unwrap();
        let r = read(&rel);
        assert_eq!(kind(&r), "denied", "{label}: {r}");
        assert_eq!(data(&r, "rule"), "secret_content", "{label}");
        assert!(!r.to_string().contains("MHcCAQEEIA"), "{label}: {r}");
    }
    // A certificate chain with its key appended.
    std::fs::write(
        fx.path("apps/web/bundle.pem"),
        format!("{CERT_PEM}{}", key_pem("EC PRIVATE KEY")),
    )
    .unwrap();
    let r = read("web/bundle.pem");
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_content");

    // The text formats beside PEM, by content.
    for (rel, content) in [
        (
            "web/rfc4716.txt",
            "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nP2/56w==\n---- END SSH2 ENCRYPTED PRIVATE KEY ----\n",
        ),
        (
            "web/putty.txt",
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\nAAAA\n",
        ),
    ] {
        std::fs::write(fx.path("apps").join(rel), content).unwrap();
        let r = read(rel);
        assert_eq!(data(&r, "rule"), "secret_content", "{rel}: {r}");
    }
    // The formats no sniff reads (DER, PKCS#12, Java key stores, PuTTY, an
    // SSH identity in any format), by name.
    for rel in [
        "web/server.key",
        "web/key.ppk",
        "web/trust.jks",
        "web/app.keystore",
        "web/id_ed25519",
        "web/ID_RSA",
    ] {
        std::fs::write(fx.path("apps").join(rel), b"\x30\x82\x01\x0a").unwrap();
        let r = read(rel);
        assert_eq!(data(&r, "rule"), "secret_name", "{rel}: {r}");
    }

    // Public material reads: a cert-only `.pem` and `.crt`, and `.pub` keys.
    let ssh_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI user@host\n";
    let public = [
        ("web/fullchain.pem", format!("{CERT_PEM}{CERT_PEM}")),
        ("web/server.crt", CERT_PEM.to_string()),
        ("web/id_ed25519.pub", ssh_pub.to_string()),
        ("web/ID_RSA.PUB", ssh_pub.to_string()),
    ];
    for (rel, content) in &public {
        std::fs::write(fx.path("apps").join(rel), content).unwrap();
        let r = read(rel);
        assert!(r.get("result").is_some(), "{rel}: {r}");
    }
}

/// A hard link under a plain name to a floored file is not read through:
/// `file.read` refuses any file with a second link, as the other file ops do.
#[test]
fn read_refuses_a_hard_linked_file() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    std::fs::write(fx.path("apps/web/secrets/db"), b"pw").unwrap();
    std::fs::write(fx.path("apps/web/acme.json"), b"{}").unwrap();
    std::fs::hard_link(fx.path("apps/web/secrets/db"), fx.path("apps/web/plain")).unwrap();
    std::fs::hard_link(fx.path("apps/web/acme.json"), fx.path("apps/web/acme.txt")).unwrap();
    for rel in ["web/plain", "web/acme.txt"] {
        let out = exchange(
            fx.server(),
            &req(
                1,
                "file.read",
                json!({"path": {"root": "apps", "rel": rel}, "max_bytes": 100}),
            ),
        );
        let r = response(&out);
        assert_eq!(kind(&r), "conflict", "{rel}: {r}");
        assert_eq!(data(&r, "reason"), "hardlinked", "{rel}");
        assert!(stream_bytes(&out).is_empty(), "{rel}: content left");
    }
}

/// `file.write` on an existing key never compares against it, so no hash of
/// it leaves; a cert is edited as any file.
#[test]
fn write_over_a_private_key_is_refused_without_a_hash() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let key = key_pem("RSA PRIVATE KEY");
    std::fs::write(fx.path("apps/web/server.crt"), &key).unwrap();
    for expect in [
        json!({"sha256": sha(key.as_bytes())}),
        json!({"sha256": sha(b"guess")}),
        json!({"absent": true}),
    ] {
        let r = fx.write("apps", "web/server.crt", b"new", expect);
        assert_eq!(kind(&r), "denied", "{r}");
        assert_eq!(data(&r, "rule"), "secret_content");
        assert!(!r.to_string().contains(&sha(key.as_bytes())), "{r}");
    }
    assert_eq!(
        std::fs::read(fx.path("apps/web/server.crt")).unwrap(),
        key.as_bytes()
    );
    std::fs::write(fx.path("apps/web/ca.pem"), CERT_PEM).unwrap();
    let r = fx.write(
        "apps",
        "web/ca.pem",
        b"x",
        json!({"sha256": sha(CERT_PEM.as_bytes())}),
    );
    assert!(r.get("result").is_some(), "{r}");
}

// ---------------------------------------------------------------------------
// file.attrs / file.remove / file.rename
// ---------------------------------------------------------------------------

#[test]
fn attrs_changes_mode_and_validates_it() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/f"), b"").unwrap();
    mkdir(&fx.path("data/d"), 0o755);
    let r = fx.call("file.attrs", pref("data", "f"));
    assert_eq!(kind(&r), "schema", "nothing to change: {r}");

    let r = fx.call(
        "file.attrs",
        json!({"path": {"root": "data", "rel": "f"}, "mode": 0o600}),
    );
    let r = result(&r);
    assert_eq!(r["before"]["mode"], 0o644);
    assert_eq!(r["after"]["mode"], 0o600);
    assert_eq!(mode_of(&fx.path("data/f")), 0o600);

    let r = fx.call(
        "file.attrs",
        json!({"path": {"root": "data", "rel": "f"}, "mode": 0o2644}),
    );
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "dir_only_bit");
    let r = fx.call(
        "file.attrs",
        json!({"path": {"root": "data", "rel": "d"}, "mode": 0o1777}),
    );
    assert_eq!(result(&r)["after"]["mode"], 0o1777);
    let r = fx.call(
        "file.attrs",
        json!({"path": {"root": "data", "rel": "d"}, "mode": 0o4755}),
    );
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "setuid");
    let r = fx.call(
        "file.attrs",
        json!({"path": {"root": "data", "rel": "f"}, "owner": "no-such-user-hlctrl"}),
    );
    assert_eq!(kind(&r), "invalid_input");
    // Chown to self is a no-op the kernel permits.
    let r = fx.call(
        "file.attrs",
        json!({"path": {"root": "data", "rel": "f"}, "owner": own_uid()}),
    );
    assert_eq!(result(&r)["after"]["uid"], own_uid());

    std::os::unix::fs::symlink("f", fx.path("data/l")).unwrap();
    let r = fx.call(
        "file.attrs",
        json!({"path": {"root": "data", "rel": "l"}, "mode": 0o600}),
    );
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "symlink");
}

#[test]
fn remove_checks_the_hash_and_the_kind() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/f"), b"abc").unwrap();
    mkdir(&fx.path("data/d"), 0o755);
    let r = fx.call(
        "file.remove",
        json!({"path": {"root": "data", "rel": "f"}, "expect": {"sha256": sha(b"zzz")}}),
    );
    assert_eq!(kind(&r), "stale_read");
    assert_eq!(data(&r, "actual"), sha(b"abc"));
    let r = fx.call(
        "file.remove",
        json!({"path": {"root": "data", "rel": "d"}, "expect": {"any": true}}),
    );
    assert_eq!(kind(&r), "conflict");
    let r = fx.call(
        "file.remove",
        json!({"path": {"root": "data", "rel": "f"}, "expect": {"any": false}}),
    );
    assert_eq!(kind(&r), "schema");
    let r = fx.call(
        "file.remove",
        json!({"path": {"root": "data", "rel": "f"}, "expect": {"sha256": sha(b"abc")}}),
    );
    let r = result(&r);
    assert_eq!(r["before"]["size"], 3);
    assert!(r["after"].is_null());
    assert!(!fx.path("data/f").exists());
    let r = fx.call(
        "file.remove",
        json!({"path": {"root": "data", "rel": "f"}, "expect": {"any": true}}),
    );
    assert_eq!(kind(&r), "not_found");
}

#[test]
fn rename_never_replaces_and_stays_within_one_root() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("data/a"), b"a").unwrap();
    std::fs::write(fx.path("data/b"), b"b").unwrap();
    mkdir(&fx.path("data/d"), 0o755);
    let mv = |from: &str, to_root: &str, to: &str| {
        fx.call(
            "file.rename",
            json!({"from": {"root": "data", "rel": from}, "to": {"root": to_root, "rel": to}}),
        )
    };
    let r = mv("a", "data", "b");
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "exists");
    assert_eq!(std::fs::read(fx.path("data/b")).unwrap(), b"b");
    let r = mv("a", "apps", "a");
    assert_eq!(kind(&r), "schema");
    let r = mv("d", "data", "e");
    assert_eq!(kind(&r), "conflict", "directories are not renamed: {r}");
    let r = mv("a", "data", "blocked/a");
    assert_eq!(kind(&r), "denied");
    let r = mv("a", "data", "d/a");
    let r = result(&r);
    assert_eq!(r["before"]["size"], 1);
    assert_eq!(r["after"]["kind"], "file");
    assert!(!fx.path("data/a").exists());
    assert_eq!(std::fs::read(fx.path("data/d/a")).unwrap(), b"a");
}

// ---------------------------------------------------------------------------
// secret.* (§8.1, §11.5)
// ---------------------------------------------------------------------------

#[test]
fn secret_set_creates_the_directory_and_file_with_tight_modes() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let out = fx.call_stream(
        "secret.set",
        json!({"project": "web", "name": "db_password", "expect": {"absent": true}}),
        "content",
        b"hunter2",
    );
    let r = response(&out);
    let r = result(&r);
    assert_eq!(r["created"], true);
    assert_eq!(r["size"], 7);
    assert_eq!(r["after"]["mode"], 0o400);
    assert!(r.get("sha256").is_none(), "secret.set returns no hash: {r}");
    assert_eq!(mode_of(&fx.path("apps/web/secrets")), 0o700);
    assert_eq!(
        std::fs::read(fx.path("apps/web/secrets/db_password")).unwrap(),
        b"hunter2"
    );

    // Replace under CAS; the stale hash is the one disclosure §8.1 allows.
    let out = fx.call_stream(
        "secret.set",
        json!({"project": "web", "name": "db_password", "expect": {"absent": true}}),
        "content",
        b"new",
    );
    let r = response(&out);
    assert_eq!(kind(&r), "stale_read");
    assert_eq!(data(&r, "actual"), sha(b"hunter2"));
    // Editing a 0400 file in place needs CAP_DAC_OVERRIDE (root; see the
    // ignored test below), so the CAS edit is exercised on a 0600 secret.
    let out = fx.call_stream(
        "secret.set",
        json!({"project": "web", "name": "token", "expect": {"absent": true}, "mode": 0o600}),
        "content",
        b"t1",
    );
    assert_eq!(result(&response(&out))["after"]["mode"], 0o600);
    let out = fx.call_stream(
        "secret.set",
        json!({"project": "web", "name": "token", "expect": {"sha256": sha(b"t1")}}),
        "content",
        b"token-two",
    );
    let r = response(&out);
    let r = result(&r);
    assert_eq!(r["created"], false);
    assert_eq!(r["before"]["size"], 2);
    assert_eq!(r["size"], 9);
    assert_eq!(
        std::fs::read(fx.path("apps/web/secrets/token")).unwrap(),
        b"token-two"
    );
    assert_eq!(mode_of(&fx.path("apps/web/secrets/token")), 0o600);

    // An env file defaults to 0600; an unknown project is not_found; a
    // name with a slash is schema.
    let out = fx.call_stream(
        "secret.set",
        json!({"project": "web", "name": "app.env", "expect": {"absent": true}}),
        "content",
        b"A=1\n",
    );
    assert_eq!(result(&response(&out))["after"]["mode"], 0o600);
    let out = fx.call_stream(
        "secret.set",
        json!({"project": "nope", "name": "x", "expect": {"absent": true}}),
        "content",
        b"x",
    );
    assert_eq!(kind(&response(&out)), "not_found");
    let out = fx.call_stream(
        "secret.set",
        json!({"project": "web", "name": "../x", "expect": {"absent": true}}),
        "content",
        b"x",
    );
    assert_eq!(kind(&response(&out)), "schema");
}

/// Root only: the helper runs as uid 0, where an in-place edit of a 0400
/// secret is permitted by CAP_DAC_OVERRIDE. Run as root with `--ignored`
/// (`.github/scripts/cargo-test.sh` does).
#[test]
#[ignore = "needs root: edits a 0400 file in place"]
fn secret_set_edits_a_0400_secret_in_place_as_root() {
    let Some(fx) = Fx::new_as_root() else { return };
    if !fx.locks_ok {
        return;
    }
    let out = fx.call_stream(
        "secret.set",
        json!({"project": "web", "name": "pw", "expect": {"absent": true}}),
        "content",
        b"one",
    );
    assert_eq!(result(&response(&out))["after"]["mode"], 0o400);
    let out = fx.call_stream(
        "secret.set",
        json!({"project": "web", "name": "pw", "expect": {"sha256": sha(b"one")}}),
        "content",
        b"two",
    );
    assert_eq!(result(&response(&out))["created"], false);
    assert_eq!(
        std::fs::read(fx.path("apps/web/secrets/pw")).unwrap(),
        b"two"
    );
    assert_eq!(mode_of(&fx.path("apps/web/secrets/pw")), 0o400);
}

#[test]
fn secret_env_keys_and_env_set_round_trip_without_values() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let r = fx.call(
        "secret.env_keys",
        json!({"project": "web", "name": "app.env"}),
    );
    assert_eq!(kind(&r), "not_found");
    let r = fx.call(
        "secret.env_keys",
        json!({"project": "web", "name": "plain"}),
    );
    assert_eq!(kind(&r), "schema");

    let set = |key: &str, value: &[u8]| {
        let out = fx.call_stream(
            "secret.env_set",
            json!({"project": "web", "name": "app.env", "key": key}),
            "value",
            value,
        );
        response(&out)
    };
    let r = set("DB_PASS", b"s3cret");
    let r = result(&r);
    assert_eq!(r["created"], true);
    assert_eq!(r["replaced"], false);
    assert_eq!(r["after"]["mode"], 0o600);
    assert_eq!(
        std::fs::read(fx.path("apps/web/secrets/app.env")).unwrap(),
        b"DB_PASS='s3cret'\n",
        "values are single-quoted, as the shared parser writes them"
    );

    let r = set("API_KEY", b"with space");
    assert_eq!(result(&r)["replaced"], false);
    let r = set("DB_PASS", b"other");
    assert_eq!(result(&r)["replaced"], true);
    let text = std::fs::read_to_string(fx.path("apps/web/secrets/app.env")).unwrap();
    assert_eq!(text, "DB_PASS='other'\nAPI_KEY='with space'\n");

    let r = fx.call(
        "secret.env_keys",
        json!({"project": "web", "name": "app.env"}),
    );
    assert_eq!(result(&r)["keys"], json!(["DB_PASS", "API_KEY"]));
    let r = fx.call(
        "file.read",
        json!({"path": {"root": "apps", "rel": "web/secrets/app.env"}, "max_bytes": 1000}),
    );
    assert_eq!(kind(&r), "denied");

    let r = set("bad-key", b"x");
    assert_eq!(kind(&r), "schema");
    let r = set("EMPTY", b"");
    assert_eq!(kind(&r), "invalid_input", "{r}");
    let r = set("NL", b"a\nb");
    assert_eq!(kind(&r), "invalid_input", "{r}");

    // A duplicated key in the file is refused rather than guessed at.
    std::fs::write(fx.path("apps/web/secrets/app.env"), b"A=1\nA=2\n").unwrap();
    let r = set("A", b"3");
    assert_eq!(kind(&r), "invalid_input", "{r}");
    assert_eq!(
        std::fs::read(fx.path("apps/web/secrets/app.env")).unwrap(),
        b"A=1\nA=2\n"
    );
}

/// A second project beside `web`.
fn second_project(fx: &Fx, name: &str) {
    mkdir(&fx.path(&format!("apps/{name}")), 0o755);
    std::fs::write(
        fx.path(&format!("apps/{name}/compose.yml")),
        b"services: {}\n",
    )
    .unwrap();
}

/// No line of `out` carries `canary`.
fn assert_no_value(out: &[Value], canary: &str) {
    for line in out {
        assert!(!line.to_string().contains(canary), "value leaked: {line}");
    }
}

#[test]
fn secret_generate_writes_a_fresh_value_that_never_leaves() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let out = exchange(
        fx.server(),
        &req(
            1,
            "secret.generate",
            json!({"project": "web", "name": "api_token", "bytes": 24, "alphabet": "base64url"}),
        ),
    );
    let r = response(&out);
    let r = result(&r);
    assert_eq!(r["created"], true);
    assert_eq!(r["replaced"], false);
    assert_eq!(r["after"]["mode"], 0o400);
    let value = std::fs::read_to_string(fx.path("apps/web/secrets/api_token")).unwrap();
    assert_eq!(value.len(), 32, "24 bytes are 32 base64url characters");
    assert!(
        value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    assert_no_value(&out, &value);

    // An existing value is kept unless replace is passed.
    let r = fx.call(
        "secret.generate",
        json!({"project": "web", "name": "api_token"}),
    );
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "exists");
    assert_no_value(std::slice::from_ref(&r), &value);
    std::fs::set_permissions(
        fx.path("apps/web/secrets/api_token"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let r = fx.call(
        "secret.generate",
        json!({"project": "web", "name": "api_token", "replace": true}),
    );
    assert_eq!(result(&r)["replaced"], true, "{r}");
    let hex = std::fs::read_to_string(fx.path("apps/web/secrets/api_token")).unwrap();
    assert_eq!(hex.len(), 64, "the default is 32 bytes of hex");
    assert_ne!(hex, value);

    // One key of an env file.
    std::fs::write(fx.path("apps/web/secrets/app.env"), b"A='1'\n").unwrap();
    let r = fx.call(
        "secret.generate",
        json!({"project": "web", "name": "app.env", "key": "B", "bytes": 16}),
    );
    let r = result(&r);
    assert_eq!(
        (r["created"].clone(), r["replaced"].clone()),
        (json!(false), json!(false))
    );
    let text = std::fs::read_to_string(fx.path("apps/web/secrets/app.env")).unwrap();
    assert!(text.starts_with("A='1'\nB='"), "{text}");
    let r = fx.call(
        "secret.generate",
        json!({"project": "web", "name": "app.env", "key": "B"}),
    );
    assert_eq!(data(&r, "reason"), "exists", "{r}");

    // Bounds, alphabet and the name/key pairing are refused at the boundary.
    for params in [
        json!({"project": "web", "name": "x", "bytes": 15}),
        json!({"project": "web", "name": "x", "bytes": 65}),
        json!({"project": "web", "name": "x", "alphabet": "base32"}),
        json!({"project": "web", "name": "x", "key": "K"}),
        json!({"project": "web", "name": "x.env"}),
        json!({"project": "web", "name": "x", "value": "v"}),
    ] {
        let r = fx.call("secret.generate", params.clone());
        assert_eq!(kind(&r), "schema", "{params}: {r}");
    }
    assert!(!fx.path("apps/web/secrets/x").exists());
}

#[test]
fn secret_copy_moves_a_value_between_projects_inside_the_helper() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    second_project(&fx, "seerr");
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    std::fs::write(fx.path("apps/web/secrets/api_key"), b"CANARY-whole\n").unwrap();
    std::fs::write(
        fx.path("apps/web/secrets/app.env"),
        b"OTHER=1\nAPI_KEY='CANARY-key'\n",
    )
    .unwrap();
    let copy = |params: Value| {
        let out = exchange(fx.server(), &req(1, "secret.copy", params));
        assert_no_value(&out, "CANARY");
        response(&out)
    };
    let slot = |project: &str, name: &str, key: Option<&str>| {
        let mut v = json!({"project": project, "name": name});
        if let Some(k) = key {
            v["key"] = json!(k);
        }
        v
    };

    // Whole file to whole file: the bytes, trailing newline included.
    let r =
        copy(json!({"from": slot("web", "api_key", None), "to": slot("seerr", "api_key", None)}));
    let res = result(&r);
    assert_eq!(res["created"], true);
    assert_eq!(res["after"]["mode"], 0o400);
    assert_eq!(
        std::fs::read(fx.path("apps/seerr/secrets/api_key")).unwrap(),
        b"CANARY-whole\n"
    );
    assert!(fx.rt.locker.held().is_empty(), "both locks released");

    // Env key to env key, into a new env file and then an existing key.
    let r = copy(json!({"from": slot("web", "app.env", Some("API_KEY")),
                        "to": slot("seerr", "seerr.env", Some("SONARR_API_KEY"))}));
    assert_eq!(result(&r)["created"], true, "{r}");
    assert_eq!(
        std::fs::read_to_string(fx.path("apps/seerr/secrets/seerr.env")).unwrap(),
        "SONARR_API_KEY='CANARY-key'\n"
    );
    let again = json!({"from": slot("web", "app.env", Some("OTHER")),
                       "to": slot("seerr", "seerr.env", Some("SONARR_API_KEY"))});
    let r = copy(again.clone());
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "exists");
    let mut replace = again;
    replace["replace"] = json!(true);
    let r = copy(replace);
    assert_eq!(result(&r)["replaced"], true, "{r}");
    assert_eq!(
        std::fs::read_to_string(fx.path("apps/seerr/secrets/seerr.env")).unwrap(),
        "SONARR_API_KEY='1'\n"
    );

    // An existing whole destination is kept unless replace is passed.
    let r =
        copy(json!({"from": slot("web", "api_key", None), "to": slot("seerr", "api_key", None)}));
    assert_eq!(data(&r, "reason"), "exists", "{r}");

    // Shapes must match; the source must exist; a slot cannot copy onto
    // itself; an env name needs a key.
    for (params, want) in [
        (
            json!({"from": slot("web", "api_key", None), "to": slot("seerr", "x.env", Some("K"))}),
            "schema",
        ),
        (
            json!({"from": slot("web", "app.env", Some("API_KEY")), "to": slot("seerr", "plain", None)}),
            "schema",
        ),
        (
            json!({"from": slot("web", "api_key", None), "to": slot("web", "api_key", None)}),
            "schema",
        ),
        (
            json!({"from": slot("web", "app.env", None), "to": slot("seerr", "y.env", None)}),
            "schema",
        ),
        (
            json!({"from": slot("web", "missing", None), "to": slot("seerr", "m", None)}),
            "not_found",
        ),
        (
            json!({"from": slot("web", "app.env", Some("NOPE")), "to": slot("seerr", "m.env", Some("K"))}),
            "not_found",
        ),
        (
            json!({"from": slot("nope", "a", None), "to": slot("seerr", "m", None)}),
            "not_found",
        ),
    ] {
        let r = copy(params.clone());
        assert_eq!(kind(&r), want, "{params}: {r}");
    }
    assert!(!fx.path("apps/seerr/secrets/m").exists());
    assert!(!fx.path("apps/seerr/secrets/m.env").exists());

    // A source value an env file cannot hold verbatim is refused without
    // echoing it.
    std::fs::write(
        fx.path("apps/web/secrets/app.env"),
        b"API_KEY=CANARY # comment\n",
    )
    .unwrap();
    let r = copy(json!({"from": slot("web", "app.env", Some("API_KEY")),
                        "to": slot("seerr", "z.env", Some("K"))}));
    assert_eq!(kind(&r), "invalid_input", "{r}");
}

/// A session holding both projects covers a copy between them; one that
/// holds only the later project in lock order cannot take the earlier one.
#[test]
fn secret_copy_inside_a_session_needs_both_project_locks() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    second_project(&fx, "alpha");
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    std::fs::write(fx.path("apps/web/secrets/pw"), b"v").unwrap();
    // Requests in a session are strictly sequential: the copy is sent only
    // once the session's own response has been read.
    let run = |keys: Value| {
        let (client, handle) = spawn(fx.server());
        let mut writer = client.try_clone().unwrap();
        let mut reader = std::io::BufReader::new(client);
        let mut call = |id, method, params| {
            writer.write_all(&req(id, method, params)).unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            serde_json::from_str::<Value>(&line).unwrap()
        };
        let session = call(
            1,
            "lock.session",
            json!({"keys": keys, "wait_ms": 0, "holder": {"tool": "cli", "op": "secret.copy"}}),
        );
        assert!(session.get("result").is_some(), "{session}");
        let copy = call(
            2,
            "secret.copy",
            json!({"from": {"project": "web", "name": "pw"},
                   "to": {"project": "alpha", "name": "pw"}}),
        );
        drop(writer);
        drop(reader);
        handle.join().expect("server thread panicked");
        copy
    };
    let r = run(json!([{"kind": "project", "name": "web", "mode": "ex"}]));
    assert_eq!(kind(&r), "lock_violation", "{r}");
    assert!(!fx.path("apps/alpha/secrets/pw").exists());
    let r = run(json!([{"kind": "project", "name": "alpha", "mode": "ex"},
                       {"kind": "project", "name": "web", "mode": "ex"}]));
    assert_eq!(result(&r)["created"], true, "{r}");
    assert_eq!(
        std::fs::read(fx.path("apps/alpha/secrets/pw")).unwrap(),
        b"v"
    );
}

/// A tenant reaches only the secrets of its own projects: every `secret.*`
/// op on another project, and a copy unless it holds both ends, is
/// `denied` with rule `tenant_scope` and touches nothing. An admin is not
/// confined.
#[test]
fn secret_ops_confine_a_tenant_to_its_projects() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    second_project(&fx, "seerr");
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    std::fs::write(fx.path("apps/web/secrets/pw"), b"CANARY").unwrap();
    std::fs::write(fx.path("apps/web/secrets/app.env"), b"K=CANARY\n").unwrap();
    let tenant = |projects: &[&str]| json!({"tenant": {"projects": projects}});
    let denied = |r: &Value, what: &str| {
        assert_eq!(kind(r), "denied", "{what}: {r}");
        assert_eq!(data(r, "rule"), "tenant_scope", "{what}: {r}");
    };

    let outsider = tenant(&["seerr"]);
    let r = response(&fx.call_stream(
        "secret.set",
        json!({"project": "web", "name": "new", "expect": {"absent": true}, "role": outsider}),
        "content",
        b"x",
    ));
    denied(&r, "set");
    let r = fx.call(
        "secret.env_keys",
        json!({"project": "web", "name": "app.env", "role": outsider}),
    );
    denied(&r, "env_keys");
    let r = response(&fx.call_stream(
        "secret.env_set",
        json!({"project": "web", "name": "app.env", "key": "K", "role": outsider}),
        "value",
        b"y",
    ));
    denied(&r, "env_set");
    let r = fx.call(
        "secret.generate",
        json!({"project": "web", "name": "new", "bytes": 24, "alphabet": "base64url", "role": outsider}),
    );
    denied(&r, "generate");
    assert!(!fx.path("apps/web/secrets/new").exists());
    assert_eq!(
        std::fs::read(fx.path("apps/web/secrets/app.env")).unwrap(),
        b"K=CANARY\n"
    );

    // A copy needs both ends: holding either one alone is not enough.
    let copy = |role: Value| {
        let out = exchange(
            fx.server(),
            &req(
                1,
                "secret.copy",
                json!({"from": {"project": "web", "name": "pw"},
                       "to": {"project": "seerr", "name": "pw"}, "role": role}),
            ),
        );
        for line in &out {
            assert!(!line.to_string().contains("CANARY"), "value leaked: {line}");
        }
        response(&out)
    };
    denied(&copy(tenant(&["seerr"])), "copy, source outside");
    denied(&copy(tenant(&["web"])), "copy, destination outside");
    assert!(!fx.path("apps/seerr/secrets/pw").exists());

    // Inside its projects a tenant is served as an admin is.
    let r = fx.call(
        "secret.env_keys",
        json!({"project": "web", "name": "app.env", "role": tenant(&["web"])}),
    );
    assert_eq!(result(&r)["keys"], json!(["K"]), "{r}");
    let r = copy(tenant(&["seerr", "web"]));
    assert_eq!(result(&r)["created"], true, "{r}");
    let r = fx.call(
        "secret.generate",
        json!({"project": "seerr", "name": "tok", "bytes": 24, "alphabet": "base64url"}),
    );
    assert_eq!(result(&r)["created"], true, "admin: {r}");

    // secret.list and secret.delete are confined as the others are.
    let r = fx.call("secret.list", json!({"project": "web", "role": outsider}));
    denied(&r, "list");
    let r = fx.call(
        "secret.delete",
        json!({"project": "web", "name": "pw", "role": outsider}),
    );
    denied(&r, "delete");
    let r = fx.call(
        "secret.delete",
        json!({"project": "web", "name": "app.env", "key": "K", "role": outsider}),
    );
    denied(&r, "delete of a key");
    assert!(fx.path("apps/web/secrets/pw").exists());
    let r = fx.call(
        "secret.list",
        json!({"project": "web", "role": tenant(&["web"])}),
    );
    assert_eq!(result(&r)["entries"].as_array().unwrap().len(), 2, "{r}");
    let r = fx.call(
        "secret.delete",
        json!({"project": "web", "name": "pw", "role": tenant(&["web"])}),
    );
    assert!(result(&r)["after"].is_null(), "{r}");
    assert!(!fx.path("apps/web/secrets/pw").exists());
}

#[test]
fn secret_list_reports_kinds_and_lengths_and_never_a_value() {
    let Some(fx) = Fx::new() else { return };
    let s = fx.path("apps/web/secrets");
    // No secrets directory: an empty listing, not an error.
    let r = fx.call("secret.list", json!({"project": "web"}));
    assert_eq!(result(&r)["entries"], json!([]), "{r}");

    mkdir(&s, 0o700);
    std::fs::write(s.join("db_password"), b"CANARY-pw\n").unwrap();
    std::fs::set_permissions(
        s.join("db_password"),
        std::fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    std::fs::write(
        s.join("app.env"),
        b"# c\nA='CANARY-a'\nB=CANARY-bb\nM='CANARY\nmore'\n",
    )
    .unwrap();
    std::fs::write(s.join("bad.env"), b"not an assignment CANARY\n").unwrap();
    std::fs::write(s.join("tls.key"), key_pem("PRIVATE KEY")).unwrap();
    std::fs::write(s.join("ca.crt"), CERT_PEM).unwrap();
    // A binary store no sniff reads is a key by its name.
    std::fs::write(s.join("tls.p12"), b"\x30\x82CANARY-der").unwrap();
    std::fs::write(s.join("id_ed25519.pub"), b"ssh-ed25519 AAAA CANARY\n").unwrap();
    mkdir(&s.join("nested"), 0o700);
    std::os::unix::fs::symlink("db_password", s.join("link")).unwrap();
    std::fs::write(s.join("one"), b"CANARY-h").unwrap();
    std::fs::hard_link(s.join("one"), fx.path("apps/web/two")).unwrap();

    let out = exchange(
        fx.server(),
        &req(1, "secret.list", json!({"project": "web"})),
    );
    assert_no_value(&out, "CANARY");
    let r = response(&out);
    let entries = result(&r)["entries"].as_array().unwrap().clone();
    let by = |n: &str| {
        entries
            .iter()
            .find(|e| e["name"] == n)
            .unwrap_or_else(|| panic!("{n} missing: {r}"))
            .clone()
    };
    let names: Vec<&str> = entries
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "app.env",
            "bad.env",
            "ca.crt",
            "db_password",
            "id_ed25519.pub",
            "link",
            "nested",
            "one",
            "tls.key",
            "tls.p12"
        ]
    );
    let pw = by("db_password");
    assert_eq!(pw["kind"], "file");
    assert_eq!(pw["size"], 10);
    assert_eq!(
        pw["value_len"], 9,
        "one trailing newline is not the value's"
    );
    assert_eq!(pw["mode"].as_u64().unwrap() & 0o7777, 0o400);
    assert_eq!(pw["uid"], own_uid());
    let env = by("app.env");
    assert_eq!(env["kind"], "env");
    assert_eq!(
        env["keys"],
        json!([
            {"key": "A", "value_len": 8},
            {"key": "B", "value_len": 9},
            {"key": "M"}
        ])
    );
    assert!(env.get("value_len").is_none(), "{env}");
    let bad = by("bad.env");
    assert_eq!(bad["kind"], "env");
    assert!(bad.get("keys").is_none());
    assert!(
        bad["keys_error"].as_str().unwrap().contains("line 1"),
        "{bad}"
    );
    assert_eq!(by("tls.key")["kind"], "private_key");
    assert_eq!(by("ca.crt")["kind"], "file");
    assert_eq!(by("tls.p12")["kind"], "private_key");
    assert_eq!(by("id_ed25519.pub")["kind"], "file");
    for other in ["nested", "link", "one"] {
        let e = by(other);
        assert_eq!(e["kind"], "other", "{e}");
        assert!(e.get("value_len").is_none(), "{e}");
    }
    for e in &entries {
        assert!(e.get("sha256").is_none(), "{e}");
    }
}

#[test]
fn secret_delete_removes_a_file_or_one_key_and_refuses_links() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    let s = fx.path("apps/web/secrets");
    mkdir(&s, 0o700);
    std::fs::write(s.join("pw"), b"CANARY").unwrap();
    std::fs::write(s.join("app.env"), b"A='CANARY-a'\r\nB=CANARY-b\r\nC=3\r\n").unwrap();
    std::fs::set_permissions(s.join("app.env"), std::fs::Permissions::from_mode(0o640)).unwrap();

    // One key: its line goes, the rest of the file and its inode stay.
    let ino = std::fs::metadata(s.join("app.env")).unwrap().ino();
    let out = exchange(
        fx.server(),
        &req(
            1,
            "secret.delete",
            json!({"project": "web", "name": "app.env", "key": "B"}),
        ),
    );
    assert_no_value(&out, "CANARY");
    let r = response(&out);
    assert!(result(&r)["after"]["size"].is_u64(), "{r}");
    assert_eq!(
        std::fs::read(s.join("app.env")).unwrap(),
        b"A='CANARY-a'\r\nC=3\r\n"
    );
    let meta = std::fs::metadata(s.join("app.env")).unwrap();
    assert_eq!((meta.ino(), meta.mode() & 0o7777), (ino, 0o640));
    let r = fx.call(
        "secret.delete",
        json!({"project": "web", "name": "app.env", "key": "B"}),
    );
    assert_eq!(kind(&r), "not_found", "{r}");

    // The whole file.
    let r = fx.call("secret.delete", json!({"project": "web", "name": "pw"}));
    assert!(
        result(&r)["before"]["size"] == 6 && result(&r)["after"].is_null(),
        "{r}"
    );
    assert!(!s.join("pw").exists());
    let r = fx.call("secret.delete", json!({"project": "web", "name": "pw"}));
    assert_eq!(kind(&r), "not_found", "{r}");

    // A key needs an env file name; names stay in `secrets/`.
    for params in [
        json!({"project": "web", "name": "pw", "key": "K"}),
        json!({"project": "web", "name": "../compose.yml"}),
        json!({"project": "web", "name": "app.env", "key": "A-B"}),
    ] {
        let r = fx.call("secret.delete", params.clone());
        assert_eq!(kind(&r), "schema", "{params}: {r}");
    }
    assert!(fx.path("apps/web/compose.yml").exists());

    // A symlink, a directory and a hardlinked file are refused: the unlink
    // never reaches another name's content.
    std::fs::write(fx.path("apps/web/target"), b"keep").unwrap();
    std::os::unix::fs::symlink("../target", s.join("link")).unwrap();
    mkdir(&s.join("dir"), 0o700);
    std::fs::write(s.join("hard"), b"keep").unwrap();
    std::fs::hard_link(s.join("hard"), fx.path("apps/web/other")).unwrap();
    for (name, want) in [
        ("link", "denied"),
        ("dir", "conflict"),
        ("hard", "conflict"),
    ] {
        let r = fx.call("secret.delete", json!({"project": "web", "name": name}));
        assert_eq!(kind(&r), want, "{name}: {r}");
    }
    assert!(s.join("link").exists() && s.join("dir").is_dir() && s.join("hard").exists());
    assert_eq!(std::fs::read(fx.path("apps/web/target")).unwrap(), b"keep");

    // A file that is not an env file is refused, never guessed at.
    std::fs::write(s.join("x.env"), b"A=1\nA=2\n").unwrap();
    let r = fx.call(
        "secret.delete",
        json!({"project": "web", "name": "x.env", "key": "A"}),
    );
    assert_eq!(kind(&r), "invalid_input", "{r}");
    assert_eq!(std::fs::read(s.join("x.env")).unwrap(), b"A=1\nA=2\n");
}

#[test]
fn project_mutations_take_the_project_lock() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    // A session holding `web` EX, then a mutation on `web` inside it: the
    // session's key covers the op. Outside the session the same op would
    // wait for the key; with no other holder it takes it itself.
    let (client, handle) = spawn(fx.server());
    let mut writer = client.try_clone().unwrap();
    let mut reader = std::io::BufReader::new(client);
    fn seq_call(
        writer: &mut UnixStream,
        reader: &mut std::io::BufReader<UnixStream>,
        id: u64,
        method: &str,
        params: Value,
    ) -> Value {
        writer.write_all(&req(id, method, params)).unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
    let mut call = |id, method, params| seq_call(&mut writer, &mut reader, id, method, params);
    let session = call(
        1,
        "lock.session",
        json!({"keys": [{"kind": "project", "name": "web", "mode": "ex"}],
               "wait_ms": 0, "holder": {"tool": "cli", "op": "fs_ops"}}),
    );
    assert!(session.get("result").is_some(), "{session}");
    assert!(!fx.rt.locker.held().is_empty(), "the session holds web");
    let create = call(
        2,
        "dir.create",
        json!({"path": {"root": "apps", "rel": "web/data"}}),
    );
    assert!(create.get("result").is_some(), "{create}");
    assert!(fx.path("apps/web/data").is_dir());
    // A mutation on a project the session does not hold takes and releases
    // that project's key itself when it sorts after the held keys (§9.4),
    // and is a lock_violation when it would break the lock order.
    mkdir(&fx.path("apps/zeta"), 0o755);
    let after = call(3, "dir.create", pref("apps", "zeta/data"));
    assert!(after.get("result").is_some(), "{after}");
    assert!(fx.path("apps/zeta/data").is_dir());
    mkdir(&fx.path("apps/alpha"), 0o755);
    let before = call(4, "dir.create", pref("apps", "alpha/data"));
    assert_eq!(kind(&before), "lock_violation", "{before}");
    assert_eq!(data(&before, "reason"), "order");
    assert!(!fx.path("apps/alpha/data").exists());
    // Closing the connection ends the session.
    drop(writer);
    drop(reader);
    handle.join().unwrap();
    assert!(
        fx.rt.locker.held().is_empty(),
        "closing the session released web"
    );

    let r = fx.call("dir.remove", pref("apps", "web/data"));
    assert!(r.get("result").is_some(), "{r}");
    assert!(
        fx.rt.locker.held().is_empty(),
        "the op released what it took"
    );
}

// ---------------------------------------------------------------------------
// Review regressions
// ---------------------------------------------------------------------------

#[test]
fn rename_never_touches_a_floored_path_on_either_side() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    std::fs::write(fx.path("apps/web/secrets/tls.key"), b"PEM").unwrap();
    std::fs::write(fx.path("apps/web/plain"), b"p").unwrap();
    std::fs::write(fx.path("apps/web/other.pem"), key_pem("PRIVATE KEY")).unwrap();
    mkdir(&fx.path("apps/web/tls"), 0o755);
    std::fs::write(
        fx.path("apps/web/tls/server.key"),
        key_pem("EC PRIVATE KEY"),
    )
    .unwrap();
    std::fs::write(fx.path("apps/web/tls/ca.pem"), CERT_PEM).unwrap();
    let mv = |from: &str, to: &str| {
        fx.call(
            "file.rename",
            json!({"from": {"root": "apps", "rel": from}, "to": {"root": "apps", "rel": to}}),
        )
    };
    // Within the secrets directory: a `.key` renamed to `.env` would make
    // its lines readable as "keys" through secret.env_keys.
    let r = mv("web/secrets/tls.key", "web/secrets/tls.key.env");
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_dir");
    // Into the secrets directory, and onto a secret_name, from a plain file.
    let r = mv("web/plain", "web/secrets/plain");
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_dir");
    let r = mv("web/plain", "web/acme.json");
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_name");
    // A key, by its content, to a readable name: refused, wherever it is.
    let r = mv("web/other.pem", "web/other.txt");
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_content");
    // A `.key` is floored by its name before its content is read.
    let r = mv("web/tls/server.key", "web/server.txt");
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_name");
    for p in [
        "web/secrets/tls.key",
        "web/plain",
        "web/other.pem",
        "web/tls/server.key",
    ] {
        assert!(fx.path("apps").join(p).exists(), "{p} untouched");
    }
    for p in [
        "web/secrets/tls.key.env",
        "web/acme.json",
        "web/other.txt",
        "web/server.txt",
    ] {
        assert!(!fx.path("apps").join(p).exists(), "{p} not created");
    }
    // A certificate is renamed as any file.
    let r = mv("web/tls/ca.pem", "web/tls/ca.crt");
    assert!(r.get("result").is_some(), "{r}");
}

#[test]
fn env_keys_refuses_a_file_that_is_not_an_env_file() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    let env = fx.path("apps/web/secrets/app.env");
    for content in [
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----\n",
        "alice:$apr1$abc$def\nbob:$apr1$ghi\n",
        "A=1\nB: 2\n",
        "A=1\nexport B: 2\n",
        "A=1\njust words\n",
    ] {
        std::fs::write(&env, content).unwrap();
        let r = fx.call(
            "secret.env_keys",
            json!({"project": "web", "name": "app.env"}),
        );
        assert_eq!(kind(&r), "invalid_input", "{content:?}: {r}");
        assert!(r.get("result").is_none(), "no partial key list: {r}");
        let msg = r["error"]["message"].as_str().unwrap();
        assert!(!msg.contains("PRIVATE") && !msg.contains("alice"), "{msg}");
        // env_set on such a file refuses too, and changes nothing.
        let out = fx.call_stream(
            "secret.env_set",
            json!({"project": "web", "name": "app.env", "key": "A"}),
            "value",
            b"new",
        );
        assert_eq!(kind(&response(&out)), "invalid_input", "{content:?}");
        assert_eq!(std::fs::read_to_string(&env).unwrap(), content);
    }
    std::fs::write(&env, "# c\n\nexport A=1\nB='x\ny'\n").unwrap();
    let r = fx.call(
        "secret.env_keys",
        json!({"project": "web", "name": "app.env"}),
    );
    assert_eq!(result(&r)["keys"], json!(["A", "B"]));
}

#[test]
fn rel_path_refuses_control_characters_and_too_many_components() {
    let Some(fx) = Fx::new() else { return };
    for bad in ["a\u{1}b", "a\tb", "a\nb", "a\u{7f}b", "\u{85}"] {
        let r = fx.call("path.resolve", pref("data", bad));
        assert_eq!(kind(&r), "schema", "{bad:?}: {r}");
    }
    let sixty_five = vec!["a"; 65].join("/");
    let r = fx.call("path.resolve", pref("data", &sixty_five));
    assert_eq!(kind(&r), "schema", "{r}");
    // 64 components is within the rel grammar; joined to the root, the
    // total is over PATH_MAX and refused as schema, never a panic.
    let long = vec!["a".repeat(63); 64].join("/");
    assert_eq!(long.len(), 4095);
    let r = fx.call("path.resolve", pref("data", &long));
    assert_eq!(kind(&r), "schema", "{r}");
    assert_eq!(data(&r, "field"), "path");
    // The same inputs through a mutation and through dir.create with parents.
    let r = fx.write("data", &long, b"x", json!({"absent": true}));
    assert_eq!(kind(&r), "schema", "{r}");
    let r = fx.call(
        "dir.create",
        json!({"path": {"root": "data", "rel": long}, "parents": true}),
    );
    assert_eq!(kind(&r), "schema", "{r}");
}

#[test]
fn list_hides_names_the_grammar_refuses_and_paths_over_the_component_cap() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("data/d"), 0o755);
    std::fs::write(fx.path("data/d/x\u{1}"), b"").unwrap();
    std::fs::write(fx.path("data/d/y"), b"").unwrap();
    let r = fx.call("dir.list", pref("data", "d"));
    let r = result(&r);
    assert_eq!(r["hidden"], 1, "{r}");
    assert_eq!(r["entries"].as_array().unwrap().len(), 1);
    assert_eq!(r["entries"][0]["rel"], "y");

    // A chain of directories deep enough that an entry's full path would
    // exceed the component cap: the entry is hidden, nothing panics.
    // `Path::components` counts the leading `/`; NormPath does not.
    let root_components = fx.path("data").components().count() - 1;
    let rel_components = 63 - root_components;
    let mut p = fx.path("data");
    for _ in 0..(rel_components + 3) {
        p = p.join("n");
        mkdir(&p, 0o755);
    }
    let rel = vec!["n"; rel_components].join("/");
    let r = fx.call(
        "dir.list",
        json!({"path": {"root": "data", "rel": rel}, "depth": 3}),
    );
    let r = result(&r);
    assert_eq!(r["entries"].as_array().unwrap().len(), 1, "{r}");
    assert_eq!(r["entries"][0]["rel"], "n");
    assert_eq!(r["hidden"], 1, "the 65th component is hidden: {r}");
}

#[test]
fn list_counts_every_visited_entry_toward_the_work_cap() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("data/many"), 0o755);
    let many = fx.path("data/many");
    for i in 0..=hlctrl_priv::proto::fs_ops::DIR_LIST_WORK_MAX {
        mkdir(&many.join(format!("d{i:06}")), 0o755);
    }
    // Filtered out as non-files, every one of them still costs work.
    let r = fx.call(
        "dir.list",
        json!({"path": {"root": "data", "rel": "many"}, "only": "files"}),
    );
    let r = result(&r);
    assert_eq!(r["entries"].as_array().unwrap().len(), 0);
    assert_eq!(r["truncated"], true, "{}", r["hidden"]);
}

#[test]
fn floors_and_blocks_fold_case() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("apps/web/SECRETS"), 0o700);
    std::fs::write(fx.path("apps/web/SECRETS/pw"), b"x").unwrap();
    let r = fx.call(
        "file.read",
        json!({"path": {"root": "apps", "rel": "web/SECRETS/pw"}, "max_bytes": 10}),
    );
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_dir");
    let r = fx.write("apps", "web/Secrets/new", b"x", json!({"absent": true}));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_dir");

    let r = fx.call("path.resolve", as_tenant(pref("data", ".ZFS/snapshot/x")));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "snapshot_dir");
    let r = fx.call("path.resolve", as_tenant(pref("data", "BLOCKED/x")));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "block_paths");
}

#[test]
fn project_lock_key_is_the_raw_directory_name() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    // `Alpha-Site` is not a ProjectName; it is still a project directory,
    // and a mutation under it takes its EX key. Inside a session holding
    // `web`, that key sorts first and is a lock-order violation, which is
    // only observable because the key exists.
    mkdir(&fx.path("apps/Alpha-Site"), 0o755);
    let (client, handle) = spawn(fx.server());
    let mut writer = client.try_clone().unwrap();
    let mut reader = std::io::BufReader::new(client);
    let mut call = |id: u64, method: &str, params: Value| -> Value {
        writer.write_all(&req(id, method, params)).unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let session = call(
        1,
        "lock.session",
        json!({"keys": [{"kind": "project", "name": "web", "mode": "ex"}],
               "wait_ms": 0, "holder": {"tool": "cli", "op": "fs_ops"}}),
    );
    assert!(session.get("result").is_some(), "{session}");
    let r = call(2, "dir.create", pref("apps", "Alpha-Site/data"));
    assert_eq!(kind(&r), "lock_violation", "{r}");
    assert_eq!(data(&r, "reason"), "order");
    assert_eq!(
        data(&r, "key")["name"],
        "alpha-site",
        "the key is case-folded"
    );
    assert!(!fx.path("apps/Alpha-Site/data").exists());
    drop(writer);
    drop(reader);
    handle.join().unwrap();
    // Outside a session the same mutation takes and releases the key.
    let r = fx.call("dir.create", pref("apps", "Alpha-Site/data"));
    assert!(r.get("result").is_some(), "{r}");
    assert!(fx.rt.locker.held().is_empty());
}

#[test]
fn a_session_can_hold_and_status_can_show_a_project_directory_key() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    mkdir(&fx.path("apps/Alpha-Site"), 0o755);
    let (client, handle) = spawn(fx.server());
    let mut writer = client.try_clone().unwrap();
    let mut reader = std::io::BufReader::new(client);
    /// Send `input` and read one response line.
    fn send(
        writer: &mut UnixStream,
        reader: &mut std::io::BufReader<UnixStream>,
        input: &[u8],
    ) -> Value {
        writer.write_all(input).unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
    let session = send(
        &mut writer,
        &mut reader,
        &req(
            1,
            "lock.session",
            json!({"keys": [{"kind": "project", "name": "Alpha-Site", "mode": "ex"}],
                   "wait_ms": 0, "holder": {"tool": "cli", "op": "fs_ops"}}),
        ),
    );
    assert_eq!(
        result(&session)["held"],
        json!([{"kind": "project", "name": "alpha-site", "mode": "ex"}]),
        "the held key is reported case-folded: {session}"
    );
    // A mutation under the held directory is covered by the session's key.
    let mut params =
        json!({"path": {"root": "apps", "rel": "Alpha-Site/cfg"}, "expect": {"absent": true}});
    let payload = b"v=1\n";
    params["content"] = serde_json::to_value(StreamIn::for_bytes(payload)).unwrap();
    let mut input = req(2, "file.write", params);
    for n in data_notifications(2, STREAM_IN, payload) {
        input.extend(n.to_line());
    }
    input.extend(end_notification(2, STREAM_IN).to_line());
    let written = send(&mut writer, &mut reader, &input);
    assert_eq!(result(&written)["created"], true, "{written}");
    assert_eq!(
        std::fs::read(fx.path("apps/Alpha-Site/cfg")).unwrap(),
        payload
    );

    // lock.status from another connection lists the key and filters on it.
    let all = fx.call("lock.status", json!({}));
    let names: Vec<&str> = result(&all)
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["key"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["alpha-site"], "{all}");
    assert_eq!(result(&all)[0]["key"]["kind"], "project");
    assert_eq!(result(&all)[0]["mode"], "ex");
    let filtered = fx.call(
        "lock.status",
        json!({"keys": [{"kind": "project", "name": "Alpha-Site"}]}),
    );
    assert_eq!(result(&filtered).as_array().unwrap().len(), 1, "{filtered}");
    let other = fx.call(
        "lock.status",
        json!({"keys": [{"kind": "project", "name": "web"}]}),
    );
    assert_eq!(result(&other).as_array().unwrap().len(), 0, "{other}");
    // A name that is not a path component is schema, on both ops.
    let bad = fx.call(
        "lock.status",
        json!({"keys": [{"kind": "project", "name": "a/b"}]}),
    );
    assert_eq!(kind(&bad), "schema", "{bad}");
    let bad = send(
        &mut writer,
        &mut reader,
        &req(
            3,
            "lock.status",
            json!({"keys": [{"kind": "project", "name": ".."}]}),
        ),
    );
    assert_eq!(kind(&bad), "schema", "{bad}");
    drop(writer);
    drop(reader);
    handle.join().unwrap();
    assert!(fx.rt.locker.held().is_empty());
}

#[test]
fn write_on_a_secret_name_path_never_discloses_a_hash() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("apps/web/acme.json"), b"{}").unwrap();
    std::fs::write(fx.path("data/.htpasswd"), b"u:h").unwrap();
    for (root, rel, content) in [
        ("apps", "web/acme.json", b"{}" as &[u8]),
        ("data", ".htpasswd", b"u:h"),
    ] {
        // A sha256 to compare against is a content oracle: refused.
        for h in [sha(content), sha(b"guess")] {
            let r = fx.write(root, rel, b"new", json!({"sha256": h}));
            assert_eq!(kind(&r), "denied", "{r}");
            assert_eq!(data(&r, "rule"), "secret_name");
        }
        // `absent` on an existing file is stale_read, with no hash in it.
        let r = fx.write(root, rel, b"new", json!({"absent": true}));
        assert_eq!(kind(&r), "stale_read", "{r}");
        assert_eq!(data(&r, "actual"), "present");
        let text = r.to_string();
        assert!(!text.contains(&sha(content)), "{text}");
        assert_eq!(std::fs::read(fx.path(root).join(rel)).unwrap(), content);
    }
    // Creating a new secret_name file with `absent` still works, and the
    // result's sha256 is of the content the caller sent.
    let r = fx.write("data", "new.p12", b"k", json!({"absent": true}));
    assert_eq!(result(&r)["created"], true, "{r}");
    assert_eq!(result(&r)["sha256"], sha(b"k"));
}

#[test]
fn lock_names_fold_case_to_one_key() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    mkdir(&fx.path("apps/Alpha-Site"), 0o755);
    let (client, handle) = spawn(fx.server());
    let mut writer = client.try_clone().unwrap();
    let mut reader = std::io::BufReader::new(client);
    writer
        .write_all(&req(
            1,
            "lock.session",
            json!({"keys": [{"kind": "project", "name": "ALPHA-site", "mode": "ex"}],
                   "wait_ms": 0, "holder": {"tool": "cli", "op": "fs_ops"}}),
        ))
        .unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let session: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        result(&session)["held"][0]["name"],
        "alpha-site",
        "{session}"
    );
    // The session's `ALPHA-site` key covers a mutation under `Alpha-Site/`,
    // and status filtered by any spelling finds the one key.
    writer
        .write_all(&req(2, "dir.create", pref("apps", "Alpha-Site/data")))
        .unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let created: Value = serde_json::from_str(&line).unwrap();
    assert!(created.get("result").is_some(), "{created}");
    for spelling in ["Alpha-Site", "alpha-site", "ALPHA-SITE"] {
        let st = fx.call(
            "lock.status",
            json!({"keys": [{"kind": "project", "name": spelling}]}),
        );
        assert_eq!(result(&st).as_array().unwrap().len(), 1, "{spelling}: {st}");
        assert_eq!(result(&st)[0]["key"]["name"], "alpha-site");
    }
    drop(writer);
    drop(reader);
    handle.join().unwrap();
}

#[test]
fn attrs_refuses_special_files() {
    let Some(fx) = Fx::new() else { return };
    let sock = fx.path("data/sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    let r = fx.call(
        "file.attrs",
        json!({"path": {"root": "data", "rel": "sock"}, "mode": 0o600}),
    );
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "kind");
    let r = fx.call("path.stat", pref("data", "sock"));
    assert_eq!(result(&r)["kind"], "other");
}

#[test]
fn a_secrets_dir_of_a_project_below_the_top_level_is_floored() {
    let Some(fx) = Fx::new() else { return };
    // A project can lie at any depth below a projects root, so the secrets
    // floor is not "the second component".
    mkdir(&fx.path("apps/games"), 0o755);
    mkdir(&fx.path("apps/games/valheim"), 0o755);
    mkdir(&fx.path("apps/games/valheim/secrets"), 0o700);
    let r = fx.write(
        "apps",
        "games/valheim/secrets/pw",
        b"x",
        json!({"absent": true}),
    );
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "secret_dir");
    assert!(!fx.path("apps/games/valheim/secrets/pw").exists());
}

// ---------------------------------------------------------------------------
// The absolute path form (admin, outside the roots)
// ---------------------------------------------------------------------------

impl Fx {
    /// `outside/` in the tempdir: beneath no policy root and no allow entry.
    fn outside(&self) -> PathBuf {
        let o = self.path("outside");
        if !o.exists() {
            mkdir(&o, 0o755);
        }
        o
    }

    fn write_abs(&self, path: &Path, content: &[u8], expect: Value) -> Value {
        let mut params = aref(path);
        params["expect"] = expect;
        response(&self.call_stream("file.write", params, "content", content))
    }
}

#[test]
fn an_admin_reads_host_files_outside_the_roots() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call(
        "file.read",
        json!({"path": {"abs": "/etc/passwd"}, "max_bytes": 1_048_576}),
    );
    let out = exchange(
        fx.server(),
        &req(
            1,
            "file.read",
            json!({"path": {"abs": "/etc/passwd"}, "max_bytes": 1_048_576}),
        ),
    );
    assert_eq!(
        result(&r)["sha256"],
        sha(&std::fs::read("/etc/passwd").unwrap())
    );
    assert_eq!(stream_bytes(&out), std::fs::read("/etc/passwd").unwrap());
    let r = fx.call("path.stat", json!({"path": {"abs": "/etc"}}));
    assert_eq!(result(&r)["kind"], "dir");
    let r = fx.call("path.resolve", json!({"path": {"abs": "/etc/passwd"}}));
    assert_eq!(result(&r)["abs_path"], "/etc/passwd");
    let r = fx.call("dir.list", json!({"path": {"abs": "/etc"}}));
    assert!(
        result(&r)["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["rel"] == "passwd"),
        "{r}"
    );
    // `/` itself lists; the pseudo-filesystems under it are hidden.
    let r = fx.call("dir.list", json!({"path": {"abs": "/"}}));
    let names: Vec<&str> = result(&r)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["rel"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"etc"), "{names:?}");
    for hidden in ["proc", "sys", "dev"] {
        assert!(!names.contains(&hidden), "{hidden} listed: {names:?}");
    }
}

#[test]
fn the_absolute_form_is_refused_to_a_tenant_and_needs_a_role() {
    let Some(fx) = Fx::new() else { return };
    let o = fx.outside();
    std::fs::write(o.join("f"), b"x").unwrap();
    let f = o.join("f");
    let inside = fx.path("apps/web/compose.yml");
    for path in [Path::new("/etc/passwd"), f.as_path(), inside.as_path()] {
        for (method, extra) in [
            ("path.stat", json!({})),
            ("path.resolve", json!({})),
            ("dir.list", json!({})),
            ("file.read", json!({"max_bytes": 100})),
            ("file.attrs", json!({"mode": 0o644})),
            ("file.remove", json!({"expect": {"any": true}})),
            ("dir.create", json!({})),
            ("dir.remove", json!({})),
        ] {
            let mut params = aref(path);
            for (k, v) in extra.as_object().unwrap() {
                params[k] = v.clone();
            }
            // A tenant, even one holding the project the path lies in.
            params["role"] = tenant(&["web"]);
            let r = fx.call(method, params.clone());
            assert_eq!(kind(&r), "denied", "{method} {path:?}: {r}");
            assert_eq!(data(&r, "rule"), "abs_path", "{method}");
            // No role at all is a schema error, never a default.
            params["role"] = Value::Null;
            let r = fx.call(method, params);
            assert_eq!(kind(&r), "schema", "{method} {path:?}: {r}");
        }
    }
    let r = fx.call(
        "file.rename",
        json!({"from": {"abs": f.to_str().unwrap()}, "to": {"abs": o.join("g").to_str().unwrap()},
               "role": tenant(&[])}),
    );
    assert_eq!(data(&r, "rule"), "abs_path", "{r}");
    let mut w = aref(&o.join("new"));
    w["expect"] = json!({"absent": true});
    w["role"] = tenant(&[]);
    let r = response(&fx.call_stream("file.write", w, "content", b"x"));
    assert_eq!(data(&r, "rule"), "abs_path", "{r}");
    assert!(!o.join("new").exists());
    assert_eq!(std::fs::read(&f).unwrap(), b"x");
}

/// The helper's own files, by the packaging's paths (`helper_integrity`).
const HELPER_FILES: &[&str] = &[
    "/usr/local/libexec/hlctrl-priv",
    "/usr/local/libexec/hlctrl-priv.new",
    "/etc/hlctrl/policy.yaml",
    "/etc/hlctrl/other.yaml",
    "/var/lib/hlctrl-config/nodes/h1/policy.yaml",
    "/var/lib/hlctrl-priv/baseline/app.json",
    "/run/hlctrl-priv/locks/x",
    "/run/hlctrl-priv.sock",
    "/etc/systemd/system/hlctrl-priv.socket",
    "/etc/systemd/system/hlctrl-priv@.service",
    "/etc/systemd/system/hlctrl-priv@.service.d/10-execstart.conf",
    "/etc/tmpfiles.d/hlctrl-priv.conf",
    "/etc/sysctl.d/60-hlctrl-priv.conf",
    "/etc/ssh/sshd_config.d/50-hlctrl.conf",
    "/etc/ssh/authorized_keys.d/hlctrl",
    "/root/.config/hlctrl/registry-token",
    "/root/.config/git/credentials-hlctrl-config",
];

/// Every mutating op, through the absolute form, on `path`: the rule it is
/// refused by, or `<none>`.
fn helper_integrity_refusals(fx: &Fx, path: &str) -> Vec<String> {
    let rule = |r: &Value| data(r, "rule").as_str().unwrap_or("<none>").to_string();
    let at = || json!({"path": {"abs": path}});
    let mut out = Vec::new();
    let mut w = at();
    w["expect"] = json!({"absent": true});
    out.push(rule(&response(&fx.call_stream(
        "file.write",
        w,
        "content",
        b"x",
    ))));
    let mut remove = at();
    remove["expect"] = json!({"any": true});
    for (method, params) in [
        ("file.remove", remove),
        ("file.attrs", {
            let mut p = at();
            p["mode"] = json!(0o600);
            p
        }),
        ("dir.create", at()),
        ("dir.remove", at()),
        (
            "file.rename",
            json!({"from": {"abs": path}, "to": {"abs": "/srv/hl-integrity-target"}}),
        ),
        (
            "file.rename",
            json!({"from": {"abs": "/srv/hl-integrity-source"}, "to": {"abs": path}}),
        ),
    ] {
        out.push(rule(&fx.call(method, params)));
    }
    out
}

#[test]
fn the_absolute_form_never_changes_the_helpers_own_files() {
    let Some(fx) = Fx::new() else { return };
    for path in HELPER_FILES {
        for (i, rule) in helper_integrity_refusals(&fx, path).iter().enumerate() {
            assert_eq!(rule, "helper_integrity", "{path}: op {i}");
        }
    }
    // The running binary (resolved from /proc/self/exe) and its directory.
    let exe = std::env::current_exe().unwrap();
    let exe = exe.to_str().unwrap();
    let dir = Path::new(exe).parent().unwrap().to_str().unwrap();
    for path in [exe, &format!("{dir}/hlctrl-priv.new"), dir] {
        for (i, rule) in helper_integrity_refusals(&fx, path).iter().enumerate() {
            // A name that does not parse for the helper (a plain-path
            // charset) leaves the binary to the packaged path alone.
            if exe
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
            {
                assert_eq!(rule, "helper_integrity", "{path}: op {i}");
            }
        }
    }
}

#[test]
fn a_directory_above_the_helpers_files_is_not_displaced() {
    let Some(fx) = Fx::new() else { return };
    let rule = |r: &Value| data(r, "rule").as_str().unwrap_or("<none>").to_string();
    for dir in [
        "/etc",
        "/etc/ssh",
        "/etc/ssh/authorized_keys.d",
        "/etc/systemd/system",
        "/usr/local",
        "/usr/local/libexec",
        "/var/lib",
        "/run",
        "/root/.config",
    ] {
        let r = fx.call("file.attrs", {
            let mut p = aref(Path::new(dir));
            p["mode"] = json!(0o777);
            p
        });
        assert_eq!(rule(&r), "helper_integrity", "attrs {dir}: {r}");
        let r = fx.call("dir.remove", aref(Path::new(dir)));
        assert_eq!(rule(&r), "helper_integrity", "remove {dir}: {r}");
        let r = fx.call(
            "file.rename",
            json!({"from": {"abs": dir}, "to": {"abs": "/srv/hl-moved"}}),
        );
        assert_eq!(rule(&r), "helper_integrity", "rename {dir}: {r}");
    }
    // `dir.create` leaves an existing directory alone, so naming one is not
    // a displacement.
    for dir in ["/etc", "/etc/ssh", "/var/lib"] {
        let r = fx.call("dir.create", aref(Path::new(dir)));
        assert_ne!(rule(&r), "helper_integrity", "create {dir}: {r}");
    }
}

#[test]
fn an_admin_reads_the_helpers_own_files_except_credentials() {
    let Some(fx) = Fx::new() else { return };
    let rule = |r: &Value| data(r, "rule").as_str().unwrap_or("<none>").to_string();
    // The policy is readable (it is absent in the test, never denied).
    let mut read = aref(Path::new("/etc/hlctrl/policy.yaml"));
    read["max_bytes"] = json!(100);
    let r = fx.call("file.read", read);
    assert_ne!(kind(&r), "denied", "{r}");
    for p in [
        "/etc/hlctrl",
        "/etc/hlctrl/policy.yaml",
        "/var/lib/hlctrl-priv",
    ] {
        let r = fx.call("path.stat", json!({"path": {"abs": p}}));
        assert_ne!(kind(&r), "denied", "{p}: {r}");
    }
    // The running binary's directory lists and its file stats.
    let exe = std::env::current_exe().unwrap();
    let r = fx.call("path.stat", aref(&exe));
    assert_eq!(result(&r)["kind"], "file", "{r}");
    let r = fx.call("dir.list", aref(exe.parent().unwrap()));
    result(&r);
    // The credentials the helper holds are write-only, as a secret name.
    for p in [
        "/root/.config/hlctrl/registry-token",
        "/root/.config/git/credentials-hlctrl-config",
    ] {
        let mut read = aref(Path::new(p));
        read["max_bytes"] = json!(100);
        let r = fx.call("file.read", read);
        assert_eq!(rule(&r), "secret_name", "{p}: {r}");
    }
}

#[test]
fn an_admin_writes_outside_the_roots_under_cas() {
    let Some(fx) = Fx::new() else { return };
    let o = fx.outside();
    let f = o.join("app.conf");
    let r = fx.write_abs(&f, b"one", json!({"absent": true}));
    assert_eq!(result(&r)["created"], true, "{r}");
    assert_eq!(std::fs::read(&f).unwrap(), b"one");
    // The same CAS as a root write.
    let r = fx.write_abs(&f, b"two", json!({"absent": true}));
    assert_eq!(kind(&r), "stale_read");
    let r = fx.write_abs(&f, b"two", json!({"sha256": sha(b"other")}));
    assert_eq!(kind(&r), "stale_read");
    assert_eq!(data(&r, "actual"), sha(b"one"));
    let r = fx.write_abs(&f, b"two", json!({"sha256": sha(b"one")}));
    assert_eq!(result(&r)["created"], false, "{r}");
    assert_eq!(std::fs::read(&f).unwrap(), b"two");

    // attrs, mkdir (with parents), list, rename, remove, rmdir.
    let r = fx.call("file.attrs", {
        let mut p = aref(&f);
        p["mode"] = json!(0o600);
        p
    });
    result(&r);
    assert_eq!(mode_of(&f), 0o600);
    let r = fx.call("dir.create", {
        let mut p = aref(&o.join("a/b"));
        p["parents"] = json!(true);
        p
    });
    assert_eq!(result(&r)["created"].as_array().unwrap().len(), 2, "{r}");
    assert!(o.join("a/b").is_dir());
    let r = fx.call(
        "file.rename",
        json!({"from": {"abs": f.to_str().unwrap()},
               "to": {"abs": o.join("a/app.conf").to_str().unwrap()}}),
    );
    result(&r);
    assert_eq!(std::fs::read(o.join("a/app.conf")).unwrap(), b"two");
    let r = fx.call("dir.list", {
        let mut p = aref(&o);
        p["depth"] = json!(2);
        p
    });
    let rels: Vec<&str> = result(&r)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["rel"].as_str().unwrap())
        .collect();
    assert_eq!(rels, ["a", "a/app.conf", "a/b"]);
    let r = fx.call("file.remove", {
        let mut p = aref(&o.join("a/app.conf"));
        p["expect"] = json!({"sha256": sha(b"two")});
        p
    });
    result(&r);
    let r = fx.call("dir.remove", aref(&o.join("a/b")));
    result(&r);
    assert!(!o.join("a/b").exists() && !o.join("a/app.conf").exists());
}

#[test]
fn the_absolute_form_meets_every_floor_rule_on_the_real_path() {
    let Some(fx) = Fx::new() else { return };
    let o = fx.outside();
    let read = |p: &Path| {
        let mut params = aref(p);
        params["max_bytes"] = json!(100);
        fx.call("file.read", params)
    };
    let rule = |r: &Value| data(r, "rule").as_str().unwrap_or("<none>").to_string();

    // /proc, /sys and /dev: refused for every op, metadata included.
    for p in [
        "/proc/self/status",
        "/proc",
        "/sys/kernel",
        "/dev/null",
        "/dev",
    ] {
        let r = read(Path::new(p));
        assert_eq!(rule(&r), "pseudo_fs", "{p}: {r}");
        let r = fx.call("path.stat", json!({"path": {"abs": p}}));
        assert_eq!(rule(&r), "pseudo_fs", "{p}: {r}");
        let r = fx.call("path.resolve", json!({"path": {"abs": p}}));
        assert_eq!(rule(&r), "pseudo_fs", "{p}: {r}");
        let r = fx.call("dir.list", json!({"path": {"abs": p}}));
        assert_eq!(rule(&r), "pseudo_fs", "{p}: {r}");
    }
    let r = fx.call(
        "file.attrs",
        json!({"path": {"abs": "/dev/null"}, "mode": 0o666}),
    );
    assert_eq!(rule(&r), "pseudo_fs", "{r}");

    // /run/secrets: refused for every op.
    let r = read(Path::new("/run/secrets/db"));
    assert_eq!(rule(&r), "run_secrets", "{r}");
    for method in ["path.stat", "path.resolve"] {
        let r = fx.call(method, json!({"path": {"abs": "/run/secrets/db"}}));
        assert_eq!(rule(&r), "run_secrets", "{method}: {r}");
    }

    // Snapshot directories: readable, never written.
    mkdir(&o.join(".zfs"), 0o755);
    std::fs::write(o.join(".zfs/f"), b"snap").unwrap();
    assert_eq!(
        stream_bytes(&exchange(
            fx.server(),
            &req(1, "file.read", {
                let mut p = aref(&o.join(".zfs/f"));
                p["max_bytes"] = json!(100);
                p
            })
        )),
        b"snap"
    );
    let r = fx.call("dir.create", aref(&o.join(".zfs/x")));
    assert_eq!(rule(&r), "snapshot_dir", "{r}");
    let r = fx.write_abs(&o.join(".snapshots/new"), b"x", json!({"absent": true}));
    assert_eq!(rule(&r), "snapshot_dir", "{r}");
    let r = fx.call("file.remove", {
        let mut p = aref(&o.join(".zfs/f"));
        p["expect"] = json!({"any": true});
        p
    });
    assert_eq!(rule(&r), "snapshot_dir", "{r}");

    // dockerd's tree: readable, never mutated.
    std::fs::create_dir_all(o.join("docker/system")).unwrap();
    std::fs::write(o.join("docker/system/layer"), b"l").unwrap();
    result(&read(&o.join("docker/system/layer")));
    let r = fx.write_abs(
        &o.join("docker/system/layer"),
        b"x",
        json!({"sha256": sha(b"l")}),
    );
    assert_eq!(rule(&r), "docker_system", "{r}");
    let r = fx.call("file.attrs", {
        let mut p = aref(&o.join("docker/system/layer"));
        p["mode"] = json!(0o600);
        p
    });
    assert_eq!(rule(&r), "docker_system", "{r}");
    assert_eq!(std::fs::read(o.join("docker/system/layer")).unwrap(), b"l");

    // block_paths bind outside the roots, in both directions.
    mkdir(&o.join("blocked"), 0o755);
    std::fs::write(o.join("blocked/x"), b"x").unwrap();
    assert_eq!(rule(&read(&o.join("blocked/x"))), "block_paths");
    let r = fx.write_abs(&o.join("blocked/y"), b"y", json!({"absent": true}));
    assert_eq!(rule(&r), "block_paths", "{r}");

    // Secret names and private keys: content never leaves.
    std::fs::write(o.join("acme.json"), b"{}").unwrap();
    assert_eq!(rule(&read(&o.join("acme.json"))), "secret_name");
    std::fs::write(o.join("tls.pem"), key_pem("PRIVATE KEY")).unwrap();
    assert_eq!(rule(&read(&o.join("tls.pem"))), "secret_content");
    let r = fx.write_abs(
        &o.join("tls.pem"),
        b"x",
        json!({"sha256": sha(key_pem("PRIVATE KEY").as_bytes())}),
    );
    assert_eq!(kind(&r), "denied", "{r}");
    std::fs::write(o.join("cert.pem"), CERT_PEM).unwrap();
    result(&read(&o.join("cert.pem")));

    // A path inside a root is that root's path: its secrets stay floored and
    // its project directory is one, whichever form names it.
    mkdir(&fx.path("apps/web/secrets"), 0o700);
    std::fs::write(fx.path("apps/web/secrets/db"), b"pw").unwrap();
    assert_eq!(rule(&read(&fx.path("apps/web/secrets/db"))), "secret_dir");
    let r = fx.write_abs(
        &fx.path("apps/web/secrets/db"),
        b"x",
        json!({"absent": true}),
    );
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(
        std::fs::read(fx.path("apps/web/secrets/db")).unwrap(),
        b"pw"
    );
    let r = fx.call("dir.remove", aref(&fx.path("apps/web")));
    assert_eq!(kind(&r), "conflict", "{r}");
    // A listing from above the roots floors the project's secrets too.
    let r = fx.call("dir.list", {
        let mut p = aref(fx.root.path());
        p["depth"] = json!(4);
        p
    });
    let entries = result(&r)["entries"].as_array().unwrap();
    let db = entries
        .iter()
        .find(|e| e["rel"] == "apps/web/secrets/db")
        .unwrap_or_else(|| panic!("{r}"));
    assert!(db.get("mode").is_none(), "secret metadata shown: {db}");
    let blocked = entries.iter().any(|e| e["rel"] == "outside/blocked");
    assert!(!blocked, "a blocked entry listed: {r}");
}

/// A snapshot directory above every root holds copies of the roots' files:
/// each copy is held to what its live path is, whichever snapshot layout
/// names it.
#[test]
fn a_snapshot_copy_above_the_roots_keeps_its_live_paths_floor() {
    let Some(fx) = Fx::new() else { return };
    let t = fx.root.path();
    let read = |p: &Path| {
        let mut params = aref(p);
        params["max_bytes"] = json!(100);
        fx.call("file.read", params)
    };
    let rule = |r: &Value| data(r, "rule").as_str().unwrap_or("<none>").to_string();
    for snap in [
        ".zfs/snapshot/s",
        ".snapshots/3/snapshot",
        ".snapshots/pre-x",
    ] {
        let copy = t.join(snap);
        std::fs::create_dir_all(copy.join("apps/web/secrets")).unwrap();
        std::fs::write(copy.join("apps/web/secrets/db"), b"pw").unwrap();
        std::fs::write(copy.join("apps/web/compose.yml"), b"services: {}\n").unwrap();
        std::fs::create_dir_all(copy.join("outside/blocked")).unwrap();
        std::fs::write(copy.join("outside/blocked/x"), b"x").unwrap();

        let r = read(&copy.join("apps/web/secrets/db"));
        assert_eq!(rule(&r), "secret_dir", "{snap}: {r}");
        let r = read(&copy.join("outside/blocked/x"));
        assert_eq!(rule(&r), "block_paths", "{snap}: {r}");
        // What the live path lets out, the copy does too.
        let r = read(&copy.join("apps/web/compose.yml"));
        result(&r);
        // A listing shows the copy's secret as metadata-free, as the live
        // listing does.
        let r = fx.call("dir.list", {
            let mut p = aref(&copy);
            p["depth"] = json!(4);
            p
        });
        let entries = result(&r)["entries"].as_array().unwrap();
        let db = entries
            .iter()
            .find(|e| e["rel"] == "apps/web/secrets/db")
            .unwrap_or_else(|| panic!("{snap}: {r}"));
        assert!(
            db.get("mode").is_none(),
            "{snap}: secret metadata shown: {db}"
        );
    }
}

#[test]
fn the_absolute_form_follows_no_symlink_and_no_hardlink() {
    let Some(fx) = Fx::new() else { return };
    let o = fx.outside();
    std::fs::write(fx.path("data/f"), b"in a root").unwrap();
    std::os::unix::fs::symlink(fx.path("data"), o.join("escape")).unwrap();
    std::os::unix::fs::symlink("/etc", o.join("etc")).unwrap();
    for p in [o.join("escape/f"), o.join("etc/passwd")] {
        let r = fx.call("file.read", {
            let mut v = aref(&p);
            v["max_bytes"] = json!(100);
            v
        });
        assert_eq!(kind(&r), "denied", "{p:?}: {r}");
        assert_eq!(data(&r, "rule"), "symlink", "{p:?}");
        let r = fx.write_abs(&p, b"x", json!({"absent": true}));
        assert_eq!(data(&r, "rule"), "symlink", "{p:?}: {r}");
    }
    assert_eq!(std::fs::read(fx.path("data/f")).unwrap(), b"in a root");
    // A final symlink is the link itself, never its target.
    let r = fx.write_abs(&o.join("escape"), b"x", json!({"absent": true}));
    assert_eq!(kind(&r), "denied", "{r}");
    // A file with a second link is not written through.
    std::fs::write(o.join("one"), b"1").unwrap();
    std::fs::hard_link(o.join("one"), o.join("two")).unwrap();
    let r = fx.write_abs(&o.join("one"), b"x", json!({"sha256": sha(b"1")}));
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "hardlinked");
    assert_eq!(std::fs::read(o.join("two")).unwrap(), b"1");
}

// ---------------------------------------------------------------------------
// dir.rename
// ---------------------------------------------------------------------------

fn dir_rename(fx: &Fx, from: Value, to: Value) -> Value {
    fx.call("dir.rename", json!({"from": from, "to": to}))
}

fn apps(rel: &str) -> Value {
    json!({"root": "apps", "rel": rel})
}

/// A project directory is renamed in its projects root, keeping its
/// contents, and back; nothing is ever replaced.
#[test]
fn dir_rename_moves_a_project_directory_and_never_replaces() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::fs::write(fx.path("apps/web/.env"), b"A=1\n").unwrap();
    let r = dir_rename(&fx, apps("web"), apps("site"));
    let r = result(&r);
    assert_eq!(r["after"]["kind"], "dir");
    assert!(!fx.path("apps/web").exists());
    assert_eq!(std::fs::read(fx.path("apps/site/.env")).unwrap(), b"A=1\n");
    mkdir(&fx.path("apps/web"), 0o755);
    let r = dir_rename(&fx, apps("site"), apps("web"));
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "exists");
    assert!(fx.path("apps/site/.env").exists(), "nothing replaced");
}

/// Only a first-level entry of a projects root, in one root, by the admin:
/// the root itself, a deeper path, `..`, another root, a plain root and a
/// tenant are all refused, nothing renamed.
#[test]
fn dir_rename_refuses_anything_but_a_project_directory() {
    let Some(fx) = Fx::new() else { return };
    mkdir(&fx.path("apps/web/sub"), 0o755);
    mkdir(&fx.path("data/a"), 0o755);
    for (from, to, want) in [
        (apps("."), apps("x"), "schema"),
        (apps("web/sub"), apps("sub"), "schema"),
        (apps("web"), apps("web/sub2"), "schema"),
        (apps("../web"), apps("x"), "schema"),
        (apps("web"), json!({"root": "data", "rel": "web"}), "schema"),
        (
            json!({"root": "data", "rel": "a"}),
            json!({"root": "data", "rel": "b"}),
            "denied",
        ),
        (apps("web"), apps("web"), "schema"),
    ] {
        let r = dir_rename(&fx, from.clone(), to.clone());
        assert_eq!(kind(&r), want, "{from} -> {to}: {r}");
    }
    let r = fx.call(
        "dir.rename",
        as_tenant(json!({"from": apps("web"), "to": apps("x")})),
    );
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "admin_only");
    assert!(fx.path("apps/web/compose.yml").exists());
}

/// A symlink in a project directory's place is never followed: refused,
/// and neither it nor its target moves.
#[test]
fn dir_rename_refuses_a_symlink() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    std::os::unix::fs::symlink(fx.path("apps/web"), fx.path("apps/link")).unwrap();
    let r = dir_rename(&fx, apps("link"), apps("moved"));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "symlink");
    assert!(fx.path("apps/link").symlink_metadata().is_ok());
    assert!(!fx.path("apps/moved").exists());
    assert!(fx.path("apps/web").is_dir());
}

/// A process working in the directory holds it: `conflict`, reason `held`,
/// naming it; once it is gone the rename goes through.
#[test]
fn dir_rename_refuses_a_directory_in_use() {
    let Some(fx) = Fx::new() else { return };
    if !fx.locks_ok {
        return;
    }
    mkdir(&fx.path("apps/web/data"), 0o755);
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .current_dir(fx.path("apps/web/data"))
        .spawn()
        .unwrap();
    let r = dir_rename(&fx, apps("web"), apps("site"));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "held");
    let holders = data(&r, "holders").to_string();
    assert!(holders.contains("cwd"), "{holders}");
    assert!(fx.path("apps/web").is_dir(), "nothing renamed");
    let r = dir_rename(&fx, apps("web"), apps("site"));
    result(&r);
}
