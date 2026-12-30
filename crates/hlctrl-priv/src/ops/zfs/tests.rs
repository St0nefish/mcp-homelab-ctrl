//! The `zfs.*`, `proc.*` and `nfsd.*` ops through the real server, with a
//! fake `zfs` (a `/bin/sh` script that logs its argv and answers from a
//! table) through the `cfg(test)`-only `Programs::for_tests`, a fixture
//! `/proc` in a tempdir, and lock directories on `/dev/shm` (tmpfs).
//!
//! Real ZFS is exercised by the VM suite (S10); its case list is in the
//! spec's §14.4.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use super::{ZfsEnv, register_with};
use crate::compose::project::ComposeProjectResolver;
use crate::exec::{CaptureLimits, Program, Programs};
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::Roots;
use crate::lock::{DatasetTopology, LockDirs, Locker};
use crate::ops::{Runtime, RuntimePolicySource};
use crate::path::DatasetName;
use crate::policy::load::parse_policy;
use crate::proto::ops::{Features, Platform};
use crate::proto::wire::Request;
use crate::proto::zfs_ops::DIFF_HIDDEN_MAX;
use crate::server::{Dispatcher, NoLog, Server, StaticHost, peer_cred};
use crate::zfs::Zfs;
use crate::zfs::holders::{ContainerInit, ContainerLookup, OnRefusal};
use crate::zfs::mountinfo::DevId;
use crate::zfs::procfs::ProcRoot;
use crate::zfs::topology::ZfsTopology;

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

/// One canned answer of the fake `zfs`: when `"$*"` is exactly `argv`.
struct Case {
    argv: String,
    out: String,
    err: String,
    code: i32,
    /// Shell run before answering (e.g. `mkdir` a mountpoint).
    run: String,
}

fn ok(argv: &str, out: &str) -> Case {
    Case {
        argv: argv.to_string(),
        out: out.to_string(),
        err: String::new(),
        code: 0,
        run: String::new(),
    }
}

fn fail(argv: &str, err: &str) -> Case {
    Case {
        argv: argv.to_string(),
        out: String::new(),
        err: format!("{err}\n"),
        code: 1,
        run: String::new(),
    }
}

/// The fake zfs's last cases: the mount properties of any datasets a test
/// did not answer for are `-` (no mountpoint: nothing by property, as for
/// a volume); a tree a test did not answer for is the dataset alone; any
/// other argv is an error.
const FALLBACK_CASES: &str = "get\\ -Hp\\ -o\\ name,property,value\\ --\\ mountpoint,canmount\\ *) shift 6; for d in \"$@\"; do printf '%s\\tmountpoint\\t-\\n%s\\tcanmount\\t-\\n' \"$d\" \"$d\"; done; exit 0;;\nlist\\ -Hp\\ -t\\ filesystem,volume\\ -r\\ -o\\ name\\ --\\ *) shift 8; printf '%s\\n' \"$1\"; exit 0;;\n*) printf 'unexpected argv: %s\\n' \"$*\" >&2; exit 99;;\nesac\n";

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn own_uid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

/// Fixed clock: 2026-10-06T12:34:56Z.
fn fixed_now() -> u64 {
    1_791_290_096
}
const TS: &str = "20261006T123456";

struct Fakes(Option<Vec<ContainerInit>>);
impl ContainerLookup for Fakes {
    fn containers(&self) -> Result<Option<Vec<ContainerInit>>, crate::proto::error::HelperError> {
        Ok(self.0.clone())
    }
}

struct Fx {
    dir: tempfile::TempDir,
    _shm: tempfile::TempDir,
    env: Arc<ZfsEnv>,
    locker: Locker,
    /// The tempdir filesystem's device, as mountinfo prints it.
    dev: DevId,
}

impl Fx {
    /// Roots `apps` (projects; project `web`), `data` and `free` (no
    /// `fs.allow_paths` entry covers it) under a tempdir;
    /// datasets `tank/apps` and `tank/data` allowed, `tank/data/blocked`
    /// blocked; the fake `zfs` answers `cases`.
    fn new(cases: Vec<Case>) -> Option<Fx> {
        Self::with_containers(cases, None)
    }

    fn with_containers(cases: Vec<Case>, containers: Option<Vec<ContainerInit>>) -> Option<Fx> {
        Self::build(cases, containers, "", None)
    }

    /// [`Fx::new`] with `extra` appended to the fixture policy's YAML.
    fn with_policy(cases: Vec<Case>, extra: &str) -> Option<Fx> {
        Self::build(cases, None, extra, None)
    }

    /// [`Fx::new`] with the helper's policy file at `policy_rel` beneath the
    /// fixture directory, so its protected files lie inside a policy root.
    fn with_policy_file(cases: Vec<Case>, policy_rel: &str) -> Option<Fx> {
        Self::build(cases, None, "", Some(policy_rel))
    }

    fn build(
        cases: Vec<Case>,
        containers: Option<Vec<ContainerInit>>,
        extra: &str,
        policy_rel: Option<&str>,
    ) -> Option<Fx> {
        let uid = own_uid();
        if uid == 0 {
            crate::test_require::skip(
                "the fixture policy's peer_uid must not be 0: run the test as an unprivileged uid",
            );
            return None;
        }
        let shm = match tempfile::tempdir_in("/dev/shm") {
            Ok(d) => d,
            Err(e) => {
                crate::test_require::skip(format!("no /dev/shm for the lock directory ({e})"));
                return None;
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let t = dir.path();
        for d in [
            "apps/web",
            "data",
            "free",
            "bin",
            "proc/self/ns",
            "locks",
            "holders",
        ] {
            std::fs::create_dir_all(t.join(d)).unwrap();
        }
        std::fs::create_dir_all(shm.path().join("locks")).unwrap();
        std::fs::create_dir_all(shm.path().join("holders")).unwrap();
        std::fs::set_permissions(t.join("apps"), std::fs::Permissions::from_mode(0o2755)).unwrap();
        std::fs::write(t.join("proc/self/ns/mnt"), b"").unwrap();
        // The host's mount table: the root filesystem alone, until a test
        // writes its own (`Fx::mounts`).
        std::fs::write(
            t.join("proc/self/mountinfo"),
            "1 0 0:1 / / rw shared:1 - ext4 /dev/sda1 rw\n",
        )
        .unwrap();
        let dev = DevId::from_dev_t(std::fs::metadata(t).unwrap().dev());

        // The fake zfs/pool4.
        let log = t.join("argv.log");
        let mut script = format!(
            "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\037' \"$a\" >> {log}; done\nprintf '\\n' >> {log}\ncase \"$*\" in\n",
            log = sq(&log.display().to_string())
        );
        for c in &cases {
            script.push_str(&format!(
                "{}) {}\nprintf '%s' {}\nprintf '%s' {} >&2\nexit {};;\n",
                sq(&c.argv),
                c.run,
                sq(&c.out),
                sq(&c.err),
                c.code
            ));
        }
        script.push_str(FALLBACK_CASES);
        let bin = t.join("bin/zfs");
        // Not `std::fs::write`: see `write_script` (ETXTBSY under parallel tests).
        crate::exec::testing::write_script(&bin, &script);

        let td = t.display();
        let yaml = format!(
            r#"
version: 1
peer_uid: {uid}
roots:
  apps:
    path: "{td}/apps"
    projects: true
  data:
    path: "{td}/data"
  free:
    path: "{td}/free"
fs:
  allow_paths: ["{td}/apps/**", "{td}/data/**"]
  allow_datasets: ["tank/apps", "tank/data"]
  block_datasets: ["tank/data/blocked"]
{extra}"#
        );
        let policy = parse_policy(&yaml).expect("fixture policy is valid");
        let roots = match Roots::open(&policy) {
            Ok(r) => r,
            Err((name, e)) => {
                crate::test_require::skip(format!("root {name} did not open ({e})"));
                return None;
            }
        };
        let dirs = LockDirs::new(shm.path().join("locks"), shm.path().join("holders"));
        if let Err(e) = dirs.check() {
            crate::test_require::skip(&e);
            return None;
        }
        let locker = Locker::new(dirs);
        let bin_s = bin.display().to_string();
        let programs = Programs::for_tests(
            Platform::Debian,
            &[
                (Program::Zfs, bin_s.as_str()),
                (Program::Zpool, bin_s.as_str()),
            ],
        );
        let rt = Arc::new(Runtime {
            policy,
            digest: "sha256:test".to_string(),
            policy_path: policy_rel.map_or_else(
                || "/etc/hlctrl/policy.yaml".to_string(),
                |rel| format!("{td}/{rel}"),
            ),
            roots,
            accounts: AccountDb::system(),
            projects: Box::new(ComposeProjectResolver::new(Arc::new(Programs::none(
                Platform::Debian,
            )))),
            locker: locker.clone(),
            programs: Arc::new(programs),
            baseline: crate::baseline::store::BaselineStore::system(),
        });
        let env = Arc::new(ZfsEnv {
            rt,
            proc_base: t.join("proc").display().to_string(),
            unit_dirs: vec![t.join("units").display().to_string()],
            containers: Arc::new(Fakes(containers)),
            now: fixed_now,
            limits: CaptureLimits {
                timeout: Duration::from_secs(20),
                kill_grace: Duration::from_millis(200),
                drain_grace: Duration::from_millis(200),
                ..CaptureLimits::default()
            },
            project_dirs_max: crate::zfs::topology::PROJECT_DIRS_MAX,
        });
        Some(Fx {
            dir,
            _shm: shm,
            env,
            locker,
            dev,
        })
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn td(&self) -> String {
        self.dir.path().display().to_string()
    }

    /// Write the host mount table: one ZFS row per `(dataset, mountpoint,
    /// dev)`, after a root row.
    fn mounts(&self, rows: &[(&str, &str, DevId)]) {
        let enc = crate::zfs::mountinfo::encode_octal;
        let mut s = String::from("1 0 0:1 / / rw shared:1 - ext4 /dev/sda1 rw\n");
        for (i, (ds, mp, dev)) in rows.iter().enumerate() {
            s.push_str(&format!(
                "{} 1 {dev} / {} rw shared:{} - zfs {} rw,xattr\n",
                i + 10,
                enc(mp),
                i + 10,
                enc(ds)
            ));
        }
        std::fs::write(self.path("proc/self/mountinfo"), s).unwrap();
    }

    fn server(&self) -> Server {
        let mut d = Dispatcher::new();
        register_with(&mut d, &self.env);
        crate::ops::proc::register_with(&mut d, &self.env);
        crate::lock::register(&mut d, &self.locker);
        Server::new(
            Box::new(RuntimePolicySource(self.env.rt.clone())),
            Box::new(StaticHost {
                platform: Platform::Debian,
                features: Features::default(),
            }),
            d,
        )
        .with_log(Box::new(NoLog))
        .with_sessions(Box::new(self.locker.clone()))
    }

    /// One call on its own connection; the response line.
    fn call(&self, method: &str, params: Value) -> Value {
        let (mut client, handle) = spawn(self.server());
        client.write_all(&req(1, method, params)).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).unwrap();
        handle.join().unwrap();
        out.split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice::<Value>(l).unwrap())
            .find(|v| v.get("id").is_some())
            .expect("a response")
    }

    /// A connection that stays open (sessions).
    fn conn(&self) -> Conn {
        let (client, handle) = spawn(self.server());
        Conn {
            reader: BufReader::new(client.try_clone().unwrap()),
            client,
            handle: Some(handle),
            next: 1,
        }
    }

    /// Every argv the fake zfs received, in order.
    fn argvs(&self) -> Vec<Vec<String>> {
        std::fs::read_to_string(self.path("argv.log"))
            .unwrap_or_default()
            .lines()
            .map(|l| {
                l.split('\x1f')
                    .filter(|a| !a.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .collect()
    }

    fn ran(&self, verb: &str) -> bool {
        self.argvs()
            .iter()
            .any(|a| a.first().is_some_and(|v| v == verb))
    }
}

struct Conn {
    client: UnixStream,
    reader: BufReader<UnixStream>,
    handle: Option<thread::JoinHandle<()>>,
    next: u64,
}

impl Conn {
    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        self.client.write_all(&req(id, method, params)).unwrap();
        loop {
            let mut line = String::new();
            assert!(
                self.reader.read_line(&mut line).unwrap() > 0,
                "connection closed"
            );
            let v: Value = serde_json::from_str(&line).unwrap();
            if v.get("id").is_some() {
                return v;
            }
        }
    }

    /// Open a session on `keys`. Tests open sessions one after another on
    /// keys an earlier, joined connection released; a sibling test's fork can
    /// still hold that fd until its exec, so the open waits briefly rather
    /// than `wait_ms: 0` (no test here is about the zero wait).
    fn session(&mut self, keys: &[(&str, &str, &str)]) -> Value {
        let keys: Vec<Value> = keys
            .iter()
            .map(|(k, n, m)| json!({"kind": k, "name": n, "mode": m}))
            .collect();
        self.call(
            "lock.session",
            json!({"keys": keys, "wait_ms": 2000, "holder": {"tool": "mcp", "op": "dataset.destroy"}}),
        )
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = self.client.shutdown(std::net::Shutdown::Both);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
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

fn req(id: u64, method: &str, params: Value) -> Vec<u8> {
    Request {
        id,
        method: method.into(),
        params: crate::proto::role::as_admin(method, params)
            .as_object()
            .cloned(),
    }
    .to_line()
}

/// `params` as a tenant's request: confined to no project.
fn as_tenant(mut params: Value) -> Value {
    params["role"] = json!({"tenant": {"projects": []}});
    params
}

fn kind(v: &Value) -> &str {
    v["error"]["data"]["kind"].as_str().unwrap_or("<none>")
}

fn data<'a>(v: &'a Value, key: &str) -> &'a Value {
    &v["error"]["data"][key]
}

fn result(v: &Value) -> &Value {
    assert!(v.get("result").is_some(), "expected a result: {v}");
    &v["result"]
}

fn ds(s: &str) -> DatasetName {
    DatasetName::parse(s).unwrap()
}

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

const POOLS: &str = "list -Hp -o name,size,alloc,free,capacity,health,fragmentation";

#[test]
fn pools_hide_a_pool_whose_root_is_blocked() {
    let Some(fx) = Fx::new(vec![ok(
        POOLS,
        "tank\t100\t40\t60\t40\tONLINE\t3\nsecret\t1\t0\t1\t0\tONLINE\t-\n",
    )]) else {
        return;
    };
    // Reads are open (§11.1): only a block hides a pool. Add none: both show.
    let r = fx.call("zfs.pools", json!({}));
    assert_eq!(result(&r)["pools"].as_array().unwrap().len(), 2);
    assert_eq!(result(&r)["pools"][0]["fragmentation"], 3);
    assert!(result(&r)["pools"][1].get("fragmentation").is_none());
    assert_eq!(fx.argvs()[0], POOLS.split(' ').collect::<Vec<_>>());
}

#[test]
fn list_counts_hidden_rows_and_maps_a_missing_dataset() {
    let Some(fx) = Fx::new(vec![
        ok(
            "list -Hp -t filesystem,volume -r -o name -- tank/data",
            "tank/data\ntank/data/a b \ntank/data/blocked\ntank/data/blocked/x\n",
        ),
        fail(
            "list -Hp -t filesystem,volume -d 0 -o name -- tank/gone",
            "cannot open 'tank/gone': dataset does not exist",
        ),
    ]) else {
        return;
    };
    let r = fx.call(
        "zfs.list",
        json!({"root": "tank/data", "depth": "recursive", "view": "names"}),
    );
    let rows: Vec<&str> = result(&r)["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(rows, ["tank/data", "tank/data/a b "]);
    assert_eq!(result(&r)["hidden"], 2);

    let r = fx.call(
        "zfs.list",
        json!({"root": "tank/gone", "depth": {"exact": 0}, "view": "names"}),
    );
    assert_eq!(kind(&r), "not_found");

    // Naming a blocked dataset is refused; a non-canonical one is schema.
    let r = fx.call(
        "zfs.list",
        json!({"root": "tank/data/blocked", "depth": "recursive", "view": "names"}),
    );
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "block_datasets");
    let r = fx.call(
        "zfs.list",
        json!({"root": "tank//data", "depth": "recursive", "view": "names"}),
    );
    assert_eq!(kind(&r), "schema");
}

#[test]
fn output_outside_the_asked_tree_fails_closed() {
    let Some(fx) = Fx::new(vec![ok(
        "list -Hp -t filesystem,volume -r -o name -- tank/data",
        "tank/data\ntank/other\n",
    )]) else {
        return;
    };
    let r = fx.call(
        "zfs.list",
        json!({"root": "tank/data", "depth": "recursive", "view": "names"}),
    );
    assert_eq!(kind(&r), "internal");
    assert_eq!(data(&r, "reason"), "unexpected_output");
}

#[test]
fn snapshots_filter_the_pre_prefix_and_hide_blocked_clones() {
    let Some(fx) = Fx::new(vec![ok(
        "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg,guid -s createtxg -d 1 -- tank/data",
        "tank/data@manual\t0\t-\t1\t5\t11\n\
tank/data@pre-a-20260101T000000\t1\ttank/data/c,tank/data/blocked/c\t2\t6\t12\n",
    )]) else {
        return;
    };
    let r = fx.call(
        "zfs.snapshots",
        json!({"root": "tank/data", "prefix": "pre-"}),
    );
    let s = &result(&r)["snapshots"];
    assert_eq!(s.as_array().unwrap().len(), 1);
    assert_eq!(s[0]["name"], "tank/data@pre-a-20260101T000000");
    assert_eq!(s[0]["clones"], json!(["tank/data/c"]));
    assert_eq!(s[0]["clones_hidden"], 1);
    assert_eq!(s[0]["createtxg"], 6);
}

#[test]
fn holds_and_get_validate_their_lists() {
    let Some(fx) = Fx::new(vec![
        ok(
            "holds -H -- tank/data@pre-a",
            "tank/data@pre-a\tkeep\tTue Oct  6 12:00 2026\n",
        ),
        ok(
            "get -Hp -o property,value,source -- used,dredge:ttl tank/data",
            "used\t123\t-\ndredge:ttl\t7d\tlocal\n",
        ),
    ]) else {
        return;
    };
    let r = fx.call("zfs.holds", json!({"snapshots": ["tank/data@pre-a"]}));
    assert_eq!(result(&r)[0]["tag"], "keep");
    let many: Vec<String> = (0..129).map(|i| format!("tank/data@s{i}")).collect();
    assert_eq!(
        kind(&fx.call("zfs.holds", json!({"snapshots": many}))),
        "schema"
    );
    assert_eq!(
        kind(&fx.call("zfs.holds", json!({"snapshots": []}))),
        "schema"
    );

    let r = fx.call(
        "zfs.get",
        json!({"dataset": "tank/data", "props": ["used", "dredge:ttl"]}),
    );
    assert_eq!(
        result(&r)["dredge:ttl"],
        json!({"value": "7d", "source": "local"})
    );
    for props in [json!([]), json!(["used", "used"]), json!(["keylocation"])] {
        let r = fx.call("zfs.get", json!({"dataset": "tank/data", "props": props}));
        assert_eq!(kind(&r), "schema", "{props}");
    }
}

const DIFF_LIST: &str = "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -s createtxg -d 1 -- tank/data";
const DIFF_ARGV: &str = "diff -H -F -- tank/data@golden tank/data@now";

/// `tank/data@golden` (txg 5) and `tank/data@now` (txg 9), and `zfs diff`
/// answering `rows` (`{td}` replaced by the fixture's tempdir).
fn diff_cases(fx: &Fx, rows: &str) -> Vec<Case> {
    vec![
        ok(
            DIFF_LIST,
            "tank/data@golden\t1\t-\t1\t5\ntank/data@now\t0\t-\t2\t9\n",
        ),
        ok(DIFF_ARGV, &rows.replace("{td}", &fx.td())),
    ]
}

#[test]
fn diff_reports_changes_and_hides_what_the_policy_hides() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    rewrite_script(
        &fx,
        &diff_cases(
            &fx,
            "M\t/\t{td}/data/\n\
+\tF\t{td}/data/new\\0040file\n\
-\t@\t{td}/data/link\n\
R\tF\t{td}/data/old\t{td}/data/renamed\n\
M\tF\t{td}/data/hard\t(+1)\n\
M\tF\t{td}/apps/web/secrets/db\n\
+\tF\t/elsewhere/file\n\
R\tF\t{td}/data/x\t{td}/apps/web/secrets/x\n\
+\tF\t{td}/data/\\0377\n",
        ),
    );
    let r = fx.call(
        "zfs.diff",
        json!({"dataset": "tank/data", "from": "tank/data@golden", "to": "tank/data@now"}),
    );
    let res = result(&r);
    let td = fx.td();
    let e = res["entries"].as_array().unwrap();
    let paths: Vec<&str> = e.iter().map(|x| x["path"].as_str().unwrap()).collect();
    assert!(
        paths.contains(&format!("{td}/data/new file").as_str()),
        "{paths:?}"
    );
    let renamed = e.iter().find(|x| x["change"] == "renamed").unwrap();
    assert_eq!(renamed["path"], format!("{td}/data/old"));
    assert_eq!(renamed["new_path"], format!("{td}/data/renamed"));
    assert_eq!(renamed["kind"], "file");
    let link = e.iter().find(|x| x["change"] == "removed").unwrap();
    assert_eq!(link["kind"], "symlink");
    let hard = e
        .iter()
        .find(|x| x["path"] == format!("{td}/data/hard"))
        .unwrap();
    assert_eq!(hard["link_delta"], 1);
    // Hidden: the secret, the path outside every root, the rename into the
    // secrets directory, the non-UTF-8 name (and the root row only if the
    // policy does not show the root itself).
    let root_shown = paths.contains(&format!("{td}/data").as_str());
    assert_eq!(res["hidden"], if root_shown { 4 } else { 5 });
    assert!(
        !paths
            .iter()
            .any(|p| p.contains("secrets") || p.starts_with("/elsewhere"))
    );
    assert_eq!(res["truncated"], false);
    assert_eq!(fx.argvs().last().unwrap().join(" "), DIFF_ARGV);
}

#[test]
fn diff_stops_at_the_limit_and_says_so() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let rows: String = (0..50)
        .map(|i| format!("+\tF\t{{td}}/data/f{i}\n"))
        .collect();
    rewrite_script(&fx, &diff_cases(&fx, &rows));
    let r = fx.call(
        "zfs.diff",
        json!({"dataset": "tank/data", "from": "tank/data@golden", "to": "tank/data@now", "limit": 3}),
    );
    let res = result(&r);
    assert_eq!(res["entries"].as_array().unwrap().len(), 3);
    assert_eq!(res["entries"][2]["path"], format!("{}/data/f2", fx.td()));
    assert_eq!(res["truncated"], true);
    // Exactly the limit: not truncated.
    let r = fx.call(
        "zfs.diff",
        json!({"dataset": "tank/data", "from": "tank/data@golden", "to": "tank/data@now", "limit": 50}),
    );
    assert_eq!(result(&r)["truncated"], false);
    assert_eq!(result(&r)["entries"].as_array().unwrap().len(), 50);
}

#[test]
fn diff_stops_after_too_many_hidden_rows() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    // More hidden rows (outside every root) than the bound, then one the
    // policy shows: the read stops at the bound, before it.
    let over = DIFF_HIDDEN_MAX + 5;
    let mut cases = diff_cases(&fx, "+\tF\t{td}/data/after\n");
    cases[1].run = format!(
        "i=0; while [ $i -lt {over} ]; do printf '+\\tF\\t/elsewhere/f%s\\n' $i; i=$((i+1)); done"
    );
    rewrite_script(&fx, &cases);
    let r = fx.call(
        "zfs.diff",
        json!({"dataset": "tank/data", "from": "tank/data@golden", "to": "tank/data@now"}),
    );
    let res = result(&r);
    assert_eq!(res["truncated"], true, "{r}");
    assert_eq!(res["hidden"], DIFF_HIDDEN_MAX);
    assert_eq!(res["entries"], json!([]));
}

#[test]
fn diff_refusals() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    rewrite_script(&fx, &diff_cases(&fx, "+\tF\t{td}/data/a\n"));
    let call = |p: Value| fx.call("zfs.diff", p);
    // A snapshot the dataset does not list.
    let r = call(json!({"dataset": "tank/data", "from": "tank/data@gone", "to": "tank/data@now"}));
    assert_eq!(kind(&r), "not_found");
    assert_eq!(data(&r, "target"), "tank/data@gone");
    // Newer first.
    let r =
        call(json!({"dataset": "tank/data", "from": "tank/data@now", "to": "tank/data@golden"}));
    assert_eq!(kind(&r), "invalid_input");
    // The same snapshot twice; another dataset's snapshot.
    for p in [
        json!({"dataset": "tank/data", "from": "tank/data@now", "to": "tank/data@now"}),
        json!({"dataset": "tank/data", "from": "tank/apps@golden", "to": "tank/data@now"}),
        json!({"dataset": "tank/data", "from": "tank/data@golden", "to": "tank/data@now", "limit": 0}),
        json!({"dataset": "tank/data", "from": "tank/data@golden", "to": "tank/data@now", "limit": 10_001}),
    ] {
        assert_eq!(kind(&call(p.clone())), "schema", "{p}");
    }
    // Flag-like, wildcard, live (`to` must be a snapshot) and bookmark names
    // never parse.
    for (from, to) in [
        ("tank/data@-r", "tank/data@now"),
        ("tank/data@*", "tank/data@now"),
        ("tank/data@golden", "tank/data"),
        ("tank/data#golden", "tank/data@now"),
        ("-tank/data@golden", "tank/data@now"),
    ] {
        let r = call(json!({"dataset": "tank/data", "from": from, "to": to}));
        assert_eq!(kind(&r), "schema", "{from} {to}");
    }
    // A blocked dataset.
    let r = call(
        json!({"dataset": "tank/data/blocked", "from": "tank/data/blocked@a", "to": "tank/data/blocked@b"}),
    );
    assert_eq!(kind(&r), "denied");
    // None of the refusals ran `zfs diff`.
    assert!(
        !fx.argvs()
            .iter()
            .any(|a| a.first().is_some_and(|v| v == "diff"))
    );
}

#[test]
fn diff_fails_closed_on_an_unknown_row() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    rewrite_script(
        &fx,
        &diff_cases(&fx, "+\tF\t{td}/data/a\nQ\tF\t{td}/data/b\n"),
    );
    let r = fx.call(
        "zfs.diff",
        json!({"dataset": "tank/data", "from": "tank/data@golden", "to": "tank/data@now"}),
    );
    assert_eq!(kind(&r), "internal");
    assert_eq!(data(&r, "reason"), "unexpected_output");
}

#[test]
fn resolve_path_matches_the_device_in_mountinfo() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let mp = format!("{}/data", fx.td());
    fx.mounts(&[("tank/data", &mp, fx.dev)]);
    std::fs::write(fx.path("data/f"), b"x").unwrap();
    let r = fx.call(
        "zfs.resolve_path",
        json!({"path": {"root": "data", "rel": "f"}}),
    );
    assert_eq!(result(&r)["dataset"], "tank/data");
    assert_eq!(result(&r)["mountpoint"], mp);

    // Not on ZFS: both absent.
    fx.mounts(&[(
        "tank/data",
        &mp,
        DevId {
            major: 0,
            minor: 9999,
        },
    )]);
    let r = fx.call(
        "zfs.resolve_path",
        json!({"path": {"root": "data", "rel": "f"}}),
    );
    assert_eq!(result(&r), &json!({}));
}

// ---------------------------------------------------------------------------
// zfs.snapshot
// ---------------------------------------------------------------------------

const TTL_GET: &str = "get -Hp -o property,value,source -- dredge:ttl tank/data";

/// `zfs get dredge:ttl` of `tank/data`: unset.
fn ttl_unset() -> Case {
    ok(TTL_GET, "dredge:ttl\t-\t-\n")
}

/// The argv of [`TTL_GET`], as the fixture logs it.
fn ttl_get_argv() -> Vec<&'static str> {
    TTL_GET.split(' ').collect()
}

#[test]
fn snapshot_composes_the_name_and_respects_policy() {
    let name = format!("tank/data@pre-file.write-{TS}");
    let Some(fx) = Fx::new(vec![
        ttl_unset(),
        ok(&format!("snapshot -o dredge:ttl=14d -- {name}"), ""),
    ]) else {
        return;
    };
    let r = fx.call(
        "zfs.snapshot",
        json!({"dataset": "tank/data", "slug": "file.write"}),
    );
    assert_eq!(result(&r)["snapshot"], name);
    assert_eq!(
        fx.argvs(),
        [
            ttl_get_argv(),
            vec!["snapshot", "-o", "dredge:ttl=14d", "--", name.as_str()]
        ]
    );

    for (dataset, rule) in [
        ("tank/data/blocked", "block_datasets"),
        ("tank/other", "allow_datasets"),
        ("tank/docker/system/x", "docker_system"),
    ] {
        let r = fx.call(
            "zfs.snapshot",
            as_tenant(json!({"dataset": dataset, "slug": "x"})),
        );
        assert_eq!(kind(&r), "denied", "{dataset}");
        assert_eq!(data(&r, "rule"), rule, "{dataset}");
    }
    let r = fx.call(
        "zfs.snapshot",
        json!({"dataset": "tank/data", "slug": "-r"}),
    );
    assert_eq!(kind(&r), "schema");
    assert_eq!(fx.argvs().len(), 2);
}

#[test]
fn snapshot_without_a_ttl_stamps_the_policys() {
    let name = format!("tank/data@pre-x-{TS}");
    let Some(fx) = Fx::with_policy(
        vec![
            ttl_unset(),
            ok(&format!("snapshot -o dredge:ttl=36h -- {name}"), ""),
        ],
        "snapshots:\n  pre_ttl: 36h\n",
    ) else {
        return;
    };
    let r = fx.call("zfs.snapshot", json!({"dataset": "tank/data", "slug": "x"}));
    assert_eq!(result(&r)["snapshot"], name);
    assert_eq!(
        fx.argvs(),
        [
            ttl_get_argv(),
            vec!["snapshot", "-o", "dredge:ttl=36h", "--", name.as_str()]
        ]
    );
}

#[test]
fn snapshot_with_a_ttl_stamps_it_over_the_datasets_and_the_policys() {
    let name = format!("tank/data@pre-x-{TS}");
    let stamped = format!("snapshot -o dredge:ttl=1s -- {name}");
    // The dataset sets its own `dredge:ttl` and the policy has another: the
    // caller's is stamped, and the dataset's is not even read.
    let Some(fx) = Fx::with_policy(
        vec![ok(TTL_GET, "dredge:ttl\t3d\tlocal\n"), ok(&stamped, "")],
        "snapshots:\n  pre_ttl: 36h\n",
    ) else {
        return;
    };
    let r = fx.call(
        "zfs.snapshot",
        json!({"dataset": "tank/data", "slug": "x", "ttl": "1s"}),
    );
    assert_eq!(result(&r)["snapshot"], name, "{r}");
    assert_eq!(
        fx.argvs(),
        [vec!["snapshot", "-o", "dredge:ttl=1s", "--", name.as_str()]]
    );
}

/// A node policy naming its own TTL property (`snapshots.ttl_property`).
const OTHER_TTL_POLICY: &str = "snapshots:\n  ttl_property: org.example:retain\n";

/// A node whose policy names another TTL property reads and stamps that one,
/// never the default.
#[test]
fn snapshot_reads_and_stamps_the_nodes_own_ttl_property() {
    let name = format!("tank/data@pre-x-{TS}");
    let get = "get -Hp -o property,value,source -- org.example:retain tank/data";
    let Some(fx) = Fx::with_policy(
        vec![
            ok(get, "org.example:retain\t-\t-\n"),
            ok(&format!("snapshot -o org.example:retain=14d -- {name}"), ""),
        ],
        OTHER_TTL_POLICY,
    ) else {
        return;
    };
    let r = fx.call("zfs.snapshot", json!({"dataset": "tank/data", "slug": "x"}));
    assert_eq!(result(&r)["snapshot"], name, "{r}");
    assert_eq!(
        fx.argvs(),
        [
            get.split(' ').collect::<Vec<_>>(),
            vec![
                "snapshot",
                "-o",
                "org.example:retain=14d",
                "--",
                name.as_str()
            ]
        ]
    );
    // A dataset that sets the node's property gives the snapshot its own.
    let name = format!("tank/data@pre-y-{TS}");
    let Some(fx) = Fx::with_policy(
        vec![
            ok(get, "org.example:retain\t3d\tlocal\n"),
            ok(&format!("snapshot -- {name}"), ""),
        ],
        OTHER_TTL_POLICY,
    ) else {
        return;
    };
    let r = fx.call("zfs.snapshot", json!({"dataset": "tank/data", "slug": "y"}));
    assert_eq!(result(&r)["snapshot"], name, "{r}");
    assert!(
        !fx.argvs().iter().flatten().any(|a| a.contains("dredge")),
        "{:?}",
        fx.argvs()
    );
}

/// The reserved namespace is the node's TTL property's: a tenant is refused
/// `org.example:` and may set `dredge:` there, and an admin's value of the
/// node's TTL property must be a TTL while the default's is not held to it.
#[test]
fn the_reserved_namespace_follows_the_nodes_ttl_property() {
    let get = |prop: &str, value: &str| {
        ok(
            &format!("get -Hp -o property,value,source -- {prop} tank/data"),
            &format!("{prop}\t{value}\tlocal\n"),
        )
    };
    let Some(fx) = Fx::with_policy(
        vec![
            get("dredge:ttl", "-"),
            get("org.example:retain", "-"),
            ok("set -- dredge:ttl=soon tank/data", ""),
            ok("set -- org.example:retain=30d tank/data", ""),
        ],
        OTHER_TTL_POLICY,
    ) else {
        return;
    };
    for (method, params) in [
        (
            "zfs.set",
            json!({"dataset": "tank/data", "prop": "org.example:retain", "value": "1s"}),
        ),
        (
            "zfs.inherit",
            json!({"dataset": "tank/data", "prop": "org.example:other"}),
        ),
    ] {
        let r = fx.call(method, as_tenant(params));
        assert_eq!(kind(&r), "denied", "{method}: {r}");
        assert_eq!(data(&r, "rule"), "reserved_property");
        assert!(
            r["error"]["message"]
                .as_str()
                .unwrap()
                .contains("`org.example:`"),
            "{r}"
        );
    }
    assert!(fx.argvs().is_empty(), "{:?}", fx.argvs());
    // `dredge:` is an ordinary namespace on this node.
    let r = fx.call(
        "zfs.set",
        as_tenant(json!({"dataset": "tank/data", "prop": "dredge:ttl", "value": "soon"})),
    );
    assert!(r.get("result").is_some(), "{r}");
    // The admin's value of the node's TTL property is a TTL.
    let r = fx.call(
        "zfs.set",
        json!({"dataset": "tank/data", "prop": "org.example:retain", "value": "soon"}),
    );
    assert_eq!(kind(&r), "schema", "{r}");
    let r = fx.call(
        "zfs.set",
        json!({"dataset": "tank/data", "prop": "org.example:retain", "value": "30d"}),
    );
    assert!(r.get("result").is_some(), "{r}");
}

#[test]
fn snapshot_refuses_a_bad_ttl_before_anything_runs() {
    let Some(fx) = Fx::new(vec![ttl_unset()]) else {
        return;
    };
    for bad in ["never", "14", "", "014d", "1234567d", "14x", "-1d", "14d "] {
        let r = fx.call(
            "zfs.snapshot",
            json!({"dataset": "tank/data", "slug": "x", "ttl": bad}),
        );
        assert_eq!(kind(&r), "schema", "{bad:?}: {r}");
    }
    let r = fx.call(
        "zfs.snapshot",
        json!({"dataset": "tank/data", "slug": "x", "ttl": 14}),
    );
    assert_eq!(kind(&r), "schema", "{r}");
    assert!(fx.argvs().is_empty());
}

#[test]
fn snapshot_inherits_a_ttl_the_dataset_sets_or_inherits() {
    let name = format!("tank/data@pre-x-{TS}");
    let bare = format!("snapshot -- {name}");
    for answer in [
        "dredge:ttl\t3d\tlocal\n",
        "dredge:ttl\t30d\tinherited from tank\n",
        "dredge:ttl\t-\treceived\n",
    ] {
        let Some(fx) = Fx::new(vec![ok(TTL_GET, answer), ok(&bare, "")]) else {
            return;
        };
        let r = fx.call("zfs.snapshot", json!({"dataset": "tank/data", "slug": "x"}));
        assert_eq!(result(&r)["snapshot"], name, "{answer:?}");
        assert_eq!(
            fx.argvs(),
            [ttl_get_argv(), vec!["snapshot", "--", name.as_str()]],
            "{answer:?}"
        );
    }
}

#[test]
fn snapshot_whose_ttl_read_fails_still_stamps() {
    let name = format!("tank/data@pre-x-{TS}");
    for get in [
        fail(TTL_GET, "cannot get: I/O error"),
        ok(TTL_GET, "garbage\n"),
    ] {
        let Some(fx) = Fx::new(vec![
            get,
            ok(&format!("snapshot -o dredge:ttl=14d -- {name}"), ""),
        ]) else {
            return;
        };
        let r = fx.call("zfs.snapshot", json!({"dataset": "tank/data", "slug": "x"}));
        assert_eq!(result(&r)["snapshot"], name, "{r}");
        assert_eq!(
            fx.argvs().last().unwrap(),
            &["snapshot", "-o", "dredge:ttl=14d", "--", name.as_str()]
        );
    }
}

#[test]
fn snapshot_in_a_session_holding_the_dataset_sh_reuses_it() {
    let name = format!("tank/data@pre-x-{TS}");
    let Some(fx) = Fx::new(vec![
        ttl_unset(),
        ok(&format!("snapshot -o dredge:ttl=14d -- {name}"), ""),
    ]) else {
        return;
    };
    let mut c = fx.conn();
    let s = c.session(&[("project", "web", "ex")]);
    assert!(s.get("result").is_some(), "{s}");
    // A project session may take dataset keys after it (§9.4).
    let r = c.call("zfs.snapshot", json!({"dataset": "tank/data", "slug": "x"}));
    assert_eq!(result(&r)["snapshot"], name);
}

#[test]
fn snapshot_with_a_hold_holds_the_new_snapshot() {
    let name = format!("tank/data@pre-x-{TS}");
    let Some(fx) = Fx::new(vec![
        ttl_unset(),
        ok(&format!("snapshot -o dredge:ttl=14d -- {name}"), ""),
        ok(&format!("hold -- keep {name}"), ""),
    ]) else {
        return;
    };
    let r = fx.call(
        "zfs.snapshot",
        json!({"dataset": "tank/data", "slug": "x", "hold": "keep"}),
    );
    assert_eq!(result(&r)["snapshot"], name);
    assert_eq!(
        fx.argvs(),
        [
            ttl_get_argv(),
            vec!["snapshot", "-o", "dredge:ttl=14d", "--", name.as_str()],
            vec!["hold", "--", "keep", name.as_str()],
        ]
    );
    // A tag that could be a flag is refused before anything runs.
    let r = fx.call(
        "zfs.snapshot",
        json!({"dataset": "tank/data", "slug": "x", "hold": "-r"}),
    );
    assert_eq!(kind(&r), "schema");
    assert_eq!(fx.argvs().len(), 3);
}

#[test]
fn snapshot_whose_hold_fails_says_the_snapshot_is_unheld() {
    let name = format!("tank/data@pre-x-{TS}");
    let Some(fx) = Fx::new(vec![
        ttl_unset(),
        ok(&format!("snapshot -o dredge:ttl=14d -- {name}"), ""),
        fail(&format!("hold -- keep {name}"), "cannot hold: out of space"),
    ]) else {
        return;
    };
    let r = fx.call(
        "zfs.snapshot",
        json!({"dataset": "tank/data", "slug": "x", "hold": "keep"}),
    );
    assert_eq!(kind(&r), "command_failed", "{r}");
    assert_eq!(data(&r, "snapshot"), name.as_str());
    assert_eq!(data(&r, "unheld"), true);
    let msg = r["error"]["message"].as_str().unwrap();
    assert!(msg.contains("was created but is not held"), "{msg}");
}

// ---------------------------------------------------------------------------
// zfs.hold, zfs.release_hold
// ---------------------------------------------------------------------------

const HELD: &str = "tank/data@daily 1";

#[test]
fn hold_places_a_tag_and_refuses_a_duplicate() {
    let Some(fx) = Fx::new(vec![
        ok(
            &format!("holds -H -- {HELD}"),
            &format!("{HELD}\tother\tt\n"),
        ),
        ok(&format!("hold -- keep {HELD}"), ""),
        fail(
            "holds -H -- tank/data@gone",
            "cannot open 'tank/data@gone': dataset does not exist",
        ),
    ]) else {
        return;
    };
    let r = fx.call("zfs.hold", json!({"snapshot": HELD, "tag": "keep"}));
    assert_eq!(result(&r), &json!({}));
    assert_eq!(fx.argvs().last().unwrap(), &["hold", "--", "keep", HELD]);

    // The tag it already carries: conflict, and no `zfs hold` runs.
    let r = fx.call("zfs.hold", json!({"snapshot": HELD, "tag": "other"}));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "already_held");
    assert_eq!(fx.argvs().iter().filter(|a| a[0] == "hold").count(), 1);

    let r = fx.call(
        "zfs.hold",
        json!({"snapshot": "tank/data@gone", "tag": "keep"}),
    );
    assert_eq!(kind(&r), "not_found");

    // Policy: a hold is a snapshot-class mutation.
    for (snap, rule) in [
        ("tank/data/blocked@x", "block_datasets"),
        ("tank/other@x", "allow_datasets"),
    ] {
        let r = fx.call(
            "zfs.hold",
            as_tenant(json!({"snapshot": snap, "tag": "keep"})),
        );
        assert_eq!(kind(&r), "denied", "{snap}");
        assert_eq!(data(&r, "rule"), rule, "{snap}");
    }
    for (snap, tag) in [
        ("tank/data@a,b", "keep"),
        ("tank/data@a%b", "keep"),
        ("tank/data", "keep"),
        (HELD, "-r"),
        (HELD, ""),
        (HELD, "a\tb"),
    ] {
        let r = fx.call("zfs.hold", json!({"snapshot": snap, "tag": tag}));
        assert_eq!(kind(&r), "schema", "{snap} {tag:?}");
    }
}

#[test]
fn hold_racing_a_duplicate_maps_zfs_answer_to_conflict() {
    let Some(fx) = Fx::new(vec![
        ok(&format!("holds -H -- {HELD}"), ""),
        fail(
            &format!("hold -- keep {HELD}"),
            &format!("cannot hold snapshot '{HELD}': tag already exists on this dataset"),
        ),
    ]) else {
        return;
    };
    let r = fx.call("zfs.hold", json!({"snapshot": HELD, "tag": "keep"}));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "already_held");
}

#[test]
fn release_hold_runs_outside_a_session_and_refuses_an_absent_tag() {
    let Some(fx) = Fx::new(vec![
        ok(
            &format!("holds -H -- {HELD}"),
            &format!("{HELD}\tkeep\tt\n"),
        ),
        ok(&format!("release -- keep {HELD}"), ""),
    ]) else {
        return;
    };
    let r = fx.call(
        "zfs.release_hold",
        json!({"snapshot": HELD, "tag": "other"}),
    );
    assert_eq!(kind(&r), "not_found");
    assert!(!fx.ran("release"));
    let r = fx.call("zfs.release_hold", json!({"snapshot": HELD, "tag": "keep"}));
    assert_eq!(result(&r), &json!({}));
    assert_eq!(fx.argvs().last().unwrap(), &["release", "--", "keep", HELD]);
    // Release is a destroy-class mutation: the policy must allow destroy.
    let r = fx.call(
        "zfs.release_hold",
        json!({"snapshot": "tank/data/blocked@x", "tag": "keep"}),
    );
    assert_eq!(kind(&r), "denied");
}

// ---------------------------------------------------------------------------
// zfs.create
// ---------------------------------------------------------------------------

const PARENT_PROPS: &str = "get -Hp -o property,value,source -- type,mountpoint tank/apps";

#[test]
fn create_sets_the_mountpoint_owner_and_mode_from_the_parent() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    let mp = format!("{td}/apps/new");
    let mut create = ok("create -o compression=lz4 -- tank/apps/new", "");
    create.run = format!("mkdir {}", sq(&mp));
    rewrite_script(
        &fx,
        &[
            ok(
                PARENT_PROPS,
                &format!("type\tfilesystem\t-\nmountpoint\t{td}/apps\tlocal\n"),
            ),
            absent("tank/apps/new"),
            create,
        ],
    );
    fx.mounts(&[("tank/apps/new", &mp, fx.dev)]);
    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/apps/new", "props": {"compression": "lz4"}}),
    );
    let res = result(&r);
    assert_eq!(res["mountpoint"], mp);
    // §7.3: the parent's bits plus setgid (the parent is 2755).
    assert_eq!(res["after"]["mode"], 0o2755);
    assert_eq!(
        std::fs::metadata(&mp).unwrap().permissions().mode() & 0o7777,
        0o2755
    );
    assert!(
        fx.argvs()
            .iter()
            .any(|a| a == &["create", "-o", "compression=lz4", "--", "tank/apps/new"]),
        "{:?}",
        fx.argvs()
    );
    assert!(res.get("warnings").is_none());
}

/// `zfs list -d 0 -o name` of `d`, answering that it does not exist.
fn absent(d: &str) -> Case {
    fail(
        &exists_argv(d),
        &format!("cannot open '{d}': dataset does not exist"),
    )
}

fn exists_argv(d: &str) -> String {
    format!("list -Hp -t filesystem,volume -d 0 -o name -- {d}")
}

/// `zfs list -d 0` of `d`: absent until `marker` exists, then present.
fn appears_with(d: &str, marker: &Path) -> Case {
    let mut c = absent(d);
    c.run = format!(
        "if [ -e {m} ]; then printf '%s\\n' {d}; exit 0; fi",
        m = sq(&marker.display().to_string()),
        d = sq(d)
    );
    c
}

/// Replace the fake zfs's table in place (the program fd sees the new
/// text), for cases that name the fixture's own tempdir.
fn rewrite_script(fx: &Fx, cases: &[Case]) {
    let log = fx.path("argv.log");
    let mut script = format!(
        "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\037' \"$a\" >> {log}; done\nprintf '\\n' >> {log}\ncase \"$*\" in\n",
        log = sq(&log.display().to_string())
    );
    for c in cases {
        script.push_str(&format!(
            "{}) {}\nprintf '%s' {}\nprintf '%s' {} >&2\nexit {};;\n",
            sq(&c.argv),
            c.run,
            sq(&c.out),
            sq(&c.err),
            c.code
        ));
    }
    script.push_str(FALLBACK_CASES);
    // In place (same inode), and not through a write fd in this process:
    // see `write_script`.
    crate::exec::testing::write_script(&fx.path("bin/zfs"), &script);
}

#[test]
fn create_with_an_explicit_mode_and_a_failed_mount_is_undone() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    let mp = format!("{td}/data/vol");
    let mut create = ok(&format!("create -o mountpoint={mp} -- tank/data/vol"), "");
    create.run = format!("mkdir {}", sq(&mp));
    rewrite_script(
        &fx,
        &[
            ok(
                "get -Hp -o property,value,source -- type,mountpoint tank/data",
                &format!("type\tfilesystem\t-\nmountpoint\t{td}/data\tlocal\n"),
            ),
            absent("tank/data/vol"),
            create,
            ok("destroy -- tank/data/vol", ""),
        ],
    );
    // The mount table does not show the new dataset: refused and undone.
    fx.mounts(&[]);
    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/data/vol", "mountpoint": mp, "mode": 0o750}),
    );
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "mountpoint");
    assert_eq!(
        fx.argvs().last().unwrap(),
        &["destroy", "--", "tank/data/vol"]
    );

    // With the mount present the explicit mode wins.
    std::fs::remove_dir(&mp).unwrap();
    fx.mounts(&[("tank/data/vol", &mp, fx.dev)]);
    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/data/vol", "mountpoint": mp, "mode": 0o750}),
    );
    assert_eq!(result(&r)["after"]["mode"], 0o750);
}

#[test]
fn create_refusals() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    std::os::unix::fs::symlink("/etc", fx.path("data/link")).unwrap();
    rewrite_script(
        &fx,
        &[ok(
            "get -Hp -o property,value,source -- type,mountpoint tank/data",
            &format!("type\tfilesystem\t-\nmountpoint\t{td}/data\tlocal\n"),
        )],
    );
    let cases = [
        (json!({"dataset": "tank"}), "denied"),
        // A tenant needs an allow entry; an admin does not (its tool asks),
        // but a block refuses both.
        (as_tenant(json!({"dataset": "tank/other/x"})), "denied"),
        (json!({"dataset": "tank/data/blocked/x"}), "denied"),
        (
            as_tenant(json!({"dataset": "tank/data/blocked/x"})),
            "denied",
        ),
        (
            json!({"dataset": "tank/data/x", "props": {"mountpoint": "/x"}}),
            "schema",
        ),
        (
            json!({"dataset": "tank/data/x", "props": {"compression": "lz5"}}),
            "schema",
        ),
        (
            as_tenant(json!({"dataset": "tank/data/x", "props": {"dredge:ttl": "1s"}})),
            "denied",
        ),
        (
            as_tenant(json!({"dataset": "tank/data/x", "props": {"readonly": "on"}})),
            "schema",
        ),
        (
            json!({"dataset": "tank/data/x", "props": {"mountpoint": "/x"}}),
            "schema",
        ),
        // An admin's create takes the relaxations of `zfs.set`, so a value
        // outside their grammar, and a property no one may set, are refused.
        (
            json!({"dataset": "tank/data/x", "props": {"dredge:ttl": "soon"}}),
            "schema",
        ),
        (
            json!({"dataset": "tank/data/x", "props": {"encryption": "on"}}),
            "schema",
        ),
        (
            json!({"dataset": "tank/data/x", "props": {"sharenfs": "rw=a b"}}),
            "schema",
        ),
        (
            as_tenant(json!({"dataset": "tank/data/x", "props": {"sharenfs": "on"}})),
            "schema",
        ),
        (json!({"dataset": "tank/data/x", "mode": 0o4755}), "denied"),
        (
            json!({"dataset": "tank/data/x", "mountpoint": "/etc/x"}),
            "denied",
        ),
        (
            json!({"dataset": "tank/data/x", "mountpoint": format!("{td}/data/link/x")}),
            "denied",
        ),
        (
            json!({"dataset": "tank/data/x", "mountpoint": format!("{td}/data")}),
            "denied",
        ),
        (
            json!({"dataset": "tank/data/x", "mountpoint": "/a,b"}),
            "schema",
        ),
    ];
    for (params, want) in cases {
        let r = fx.call("zfs.create", params.clone());
        assert_eq!(kind(&r), want, "{params}: {r}");
    }
    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/data/x", "mountpoint": format!("{td}/data/link/x")}),
    );
    assert_eq!(data(&r, "rule"), "symlink");
    assert!(!fx.ran("create"), "{:?}", fx.argvs());
}

/// An admin's create takes the properties a tenant may not (H5.5-H5.7):
/// the reserved retention namespace (`dredge:` by default), the admin-only natives, a wider `sharenfs`. The
/// same request as a tenant is refused before `zfs` runs.
#[test]
fn an_admin_creates_with_the_relaxed_properties() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    let mp = format!("{td}/apps/new");
    let mut create = ok(
        "create -o sharenfs=on -o copies=2 -o dredge:ttl=30d -- tank/apps/new",
        "",
    );
    create.run = format!("mkdir {}", sq(&mp));
    rewrite_script(
        &fx,
        &[
            ok(
                PARENT_PROPS,
                &format!("type\tfilesystem\t-\nmountpoint\t{td}/apps\tlocal\n"),
            ),
            absent("tank/apps/new"),
            create,
        ],
    );
    fx.mounts(&[("tank/apps/new", &mp, fx.dev)]);
    let props = json!({"copies": "2", "sharenfs": "on", "dredge:ttl": "30d"});
    let r = fx.call(
        "zfs.create",
        as_tenant(json!({"dataset": "tank/apps/new", "props": props})),
    );
    assert!(r.get("error").is_some(), "a tenant is refused: {r}");
    assert!(!fx.ran("create"), "{:?}", fx.argvs());
    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/apps/new", "props": props}),
    );
    assert_eq!(result(&r)["mountpoint"], mp, "{r}");
    assert!(
        fx.argvs().iter().any(|a| a
            == &[
                "create",
                "-o",
                "sharenfs=on",
                "-o",
                "copies=2",
                "-o",
                "dredge:ttl=30d",
                "--",
                "tank/apps/new"
            ]),
        "{:?}",
        fx.argvs()
    );
}

/// `readonly=on` is set after the mountpoint directory has its owner and
/// mode, since a read-only mount takes neither; a dataset that is not to be
/// mounted (`canmount=off`) has no directory to finish, and refuses the
/// owner and mode it cannot set.
#[test]
fn a_create_with_readonly_or_canmount_off_finishes_the_mount_as_it_can() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    let mp = format!("{td}/apps/new");
    let mut create = ok("create -- tank/apps/new", "");
    create.run = format!("mkdir {}", sq(&mp));
    rewrite_script(
        &fx,
        &[
            ok(
                PARENT_PROPS,
                &format!("type\tfilesystem\t-\nmountpoint\t{td}/apps\tlocal\n"),
            ),
            absent("tank/apps/new"),
            create,
            ok("set -- readonly=on tank/apps/new", ""),
            ok("create -o canmount=off -- tank/apps/new", ""),
        ],
    );
    fx.mounts(&[("tank/apps/new", &mp, fx.dev)]);
    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/apps/new", "props": {"readonly": "on"}}),
    );
    assert_eq!(result(&r)["mountpoint"], mp, "{r}");
    let argvs = fx.argvs();
    let created = argvs.iter().position(|a| a[0] == "create").unwrap();
    let locked = argvs
        .iter()
        .position(|a| a == &["set", "--", "readonly=on", "tank/apps/new"])
        .unwrap();
    assert!(created < locked, "{argvs:?}");

    let before = fx.argvs().len();
    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/apps/new", "props": {"canmount": "off"}, "mode": 0o750}),
    );
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "not_mounted");
    assert!(
        !fx.argvs()[before..].iter().any(|a| a[0] == "create"),
        "{:?}",
        fx.argvs()
    );
    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/apps/new", "props": {"canmount": "off"}}),
    );
    assert!(result(&r).get("mountpoint").is_none(), "{r}");
    assert!(result(&r).get("after").is_none_or(|a| a.is_null()), "{r}");
}

/// A create whose mountpoint, given or inherited, is where the helper's own
/// files are (its policy file, the directory holding it, a directory above
/// it) is refused for every role, before `zfs` runs.
#[test]
fn a_create_onto_the_helpers_files_is_refused_for_every_role() {
    let Some(fx) = Fx::with_policy_file(vec![], "data/up/helper/policy.yaml") else {
        return;
    };
    let td = fx.td();
    std::fs::create_dir_all(fx.path("data/up/helper/sub")).unwrap();
    std::fs::write(fx.path("data/up/helper/policy.yaml"), b"x").unwrap();
    let parent = |mp: &str| {
        ok(
            "get -Hp -o property,value,source -- type,mountpoint tank/data",
            &format!("type\tfilesystem\t-\nmountpoint\t{mp}\tlocal\n"),
        )
    };
    rewrite_script(&fx, &[parent(&format!("{td}/data"))]);
    for mp in [
        format!("{td}/data/up/helper"),
        format!("{td}/data/up/helper/sub"),
        format!("{td}/data/up"),
    ] {
        for params in [
            json!({"dataset": "tank/data/x", "mountpoint": mp}),
            as_tenant(json!({"dataset": "tank/data/x", "mountpoint": mp})),
        ] {
            let r = fx.call("zfs.create", params.clone());
            assert_eq!(kind(&r), "denied", "{params}: {r}");
            assert_eq!(data(&r, "rule"), "helper_integrity", "{params}: {r}");
        }
    }
    // Inherited from the parent: `tank/data/helper` mounts at the policy
    // file's directory.
    rewrite_script(&fx, &[parent(&format!("{td}/data/up"))]);
    for params in [
        json!({"dataset": "tank/data/helper"}),
        as_tenant(json!({"dataset": "tank/data/helper"})),
    ] {
        let r = fx.call("zfs.create", params.clone());
        assert_eq!(kind(&r), "denied", "{params}: {r}");
        assert_eq!(data(&r, "rule"), "helper_integrity", "{params}: {r}");
    }
    assert!(!fx.ran("create"), "{:?}", fx.argvs());
}

/// A mountpoint that exists must be an empty directory, given or
/// inherited; the create holds the key of the project the mountpoint lies
/// in, so the check holds against that project's writers.
#[test]
fn create_refuses_a_non_empty_mountpoint_and_locks_its_project() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    std::fs::create_dir_all(fx.path("apps/web/full")).unwrap();
    std::fs::write(fx.path("apps/web/full/keep"), b"x").unwrap();
    std::fs::create_dir_all(fx.path("apps/web/empty")).unwrap();
    let full = format!("{td}/apps/web/full");
    let empty = format!("{td}/apps/web/empty");
    rewrite_script(
        &fx,
        &[
            ok(
                PARENT_PROPS,
                &format!("type\tfilesystem\t-\nmountpoint\t{td}/apps\tlocal\n"),
            ),
            absent("tank/apps/x"),
            ok(&format!("create -o mountpoint={empty} -- tank/apps/x"), ""),
        ],
    );
    fx.mounts(&[("tank/apps/x", &empty, fx.dev)]);

    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/apps/x", "mountpoint": full}),
    );
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "mountpoint_not_empty");
    assert_eq!(data(&r, "path"), full.as_str());
    // Inherited: `tank/apps/web` would mount over the project directory.
    let r = fx.call("zfs.create", json!({"dataset": "tank/apps/web"}));
    assert_eq!(data(&r, "reason"), "mountpoint_not_empty", "{r}");
    assert_eq!(data(&r, "path"), format!("{td}/apps/web").as_str());
    assert!(!fx.ran("create"), "{:?}", fx.argvs());

    // Holding only the dataset keys: the project key sorts before them, so
    // the create needs it and cannot take it now (§9.4).
    {
        let mut c = fx.conn();
        let s = c.session(&[
            ("dataset", "tank", "sh"),
            ("dataset", "tank/apps", "sh"),
            ("dataset", "tank/apps/x", "ex"),
        ]);
        assert!(s.get("result").is_some(), "{s}");
        let r = c.call(
            "zfs.create",
            json!({"dataset": "tank/apps/x", "mountpoint": empty}),
        );
        assert_eq!(kind(&r), "lock_violation", "{r}");
        assert_eq!(data(&r, "key")["kind"], "project");
        assert_eq!(data(&r, "key")["name"], "web");
    }
    assert!(!fx.ran("create"));

    // An empty directory is fine.
    let r = fx.call(
        "zfs.create",
        json!({"dataset": "tank/apps/x", "mountpoint": empty}),
    );
    assert_eq!(result(&r)["mountpoint"], empty);
}

// ---------------------------------------------------------------------------
// zfs.set, zfs.inherit, zfs.share
// ---------------------------------------------------------------------------

#[test]
fn set_and_inherit_report_before_and_after() {
    let get = "get -Hp -o property,value,source -- com.example:note tank/data";
    let Some(fx) = Fx::new(vec![
        ok(get, "com.example:note\t-\t-\n"),
        ok("set -- com.example:note=7d tank/data", ""),
        ok("inherit -- com.example:note tank/data", ""),
    ]) else {
        return;
    };
    let r = fx.call(
        "zfs.set",
        json!({"dataset": "tank/data", "prop": "com.example:note", "value": "7d"}),
    );
    assert_eq!(result(&r)["before"]["value"], "-");
    assert!(
        fx.argvs()
            .iter()
            .any(|a| a == &["set", "--", "com.example:note=7d", "tank/data"])
    );
    let r = fx.call(
        "zfs.inherit",
        json!({"dataset": "tank/data", "prop": "com.example:note"}),
    );
    assert!(r.get("result").is_some(), "{r}");
    assert!(
        fx.argvs()
            .iter()
            .any(|a| a == &["inherit", "--", "com.example:note", "tank/data"])
    );
    // The admin-only properties are refused to a tenant, as unsettable.
    for (prop, value) in [
        ("mountpoint", "/x"),
        ("readonly", "on"),
        ("canmount", "off"),
        ("snapdir", "visible"),
        ("copies", "2"),
        ("sync", "disabled"),
        ("primarycache", "metadata"),
        ("volsize", "1048576"),
    ] {
        let r = fx.call(
            "zfs.set",
            as_tenant(json!({"dataset": "tank/data", "prop": prop, "value": value})),
        );
        assert_eq!(kind(&r), "schema", "{prop}: {r}");
        let r = fx.call(
            "zfs.inherit",
            as_tenant(json!({"dataset": "tank/data", "prop": prop})),
        );
        assert_eq!(kind(&r), "schema", "{prop}: {r}");
    }
    // `encryption` is settable by no one.
    let r = fx.call(
        "zfs.set",
        json!({"dataset": "tank/data", "prop": "encryption", "value": "on"}),
    );
    assert_eq!(kind(&r), "schema", "{r}");
    // The default TTL property's namespace, `dredge:`, is reserved to the owner: a tenant neither sets
    // nor inherits it, and `zfs` is never run for it.
    for (method, params) in [
        (
            "zfs.set",
            json!({"dataset": "tank/data", "prop": "dredge:ttl", "value": "1s"}),
        ),
        (
            "zfs.inherit",
            json!({"dataset": "tank/data", "prop": "dredge:ttl"}),
        ),
    ] {
        let r = fx.call(method, as_tenant(params));
        assert_eq!(kind(&r), "denied", "{method}: {r}");
        assert_eq!(data(&r, "rule"), "reserved_property");
        assert_eq!(data(&r, "prop"), "dredge:ttl");
    }
    assert!(
        !fx.argvs().iter().flatten().any(|a| a.contains("dredge")),
        "{:?}",
        fx.argvs()
    );
    let r = fx.call(
        "zfs.set",
        json!({"dataset": "tank/data", "prop": "com.example:note", "value": "-r"}),
    );
    assert_eq!(kind(&r), "schema");
}

#[test]
fn share_refuses_sharenfs_off() {
    let Some(fx) = Fx::new(vec![
        ok(
            "get -Hp -o property,value,source -- sharenfs tank/data",
            "sharenfs\toff\tdefault\n",
        ),
        ok(
            "get -Hp -o property,value,source -- sharenfs tank/apps",
            "sharenfs\trw=@10.0.0.0/8\tlocal\n",
        ),
        ok("share -- tank/apps", ""),
    ]) else {
        return;
    };
    let r = fx.call("zfs.share", json!({"dataset": "tank/data"}));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "sharenfs_off");
    let r = fx.call("zfs.share", json!({"dataset": "tank/apps"}));
    assert_eq!(result(&r)["sharenfs"], "rw=@10.0.0.0/8");
}

// ---------------------------------------------------------------------------
// zfs.rollback, zfs.destroy_snapshot
// ---------------------------------------------------------------------------

const SNAPS_DATA: &str = "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -s createtxg -d 1 -- tank/data";
const A: &str = "tank/data@pre-a-20260101T000000";
const B: &str = "tank/data@pre-b-20260102T000000";

#[test]
fn rollback_requires_exactly_the_later_snapshots() {
    let Some(fx) = Fx::new(vec![
        ok(SNAPS_DATA, &format!("{A}\t0\t-\t1\t10\n{B}\t0\t-\t2\t20\n")),
        ok(
            "list -Hp -t bookmark -o name,createtxg -d 1 -- tank/data",
            "",
        ),
        ok(&format!("rollback -r -- {A}"), ""),
        ok(&format!("rollback -- {B}"), ""),
    ]) else {
        return;
    };
    fx.mounts(&[]);
    // Not listing the later snapshot is refused: never a silent -r.
    let r = fx.call("zfs.rollback", json!({"snapshot": A}));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "later_snapshots");
    assert_eq!(data(&r, "later"), &json!([B]));
    assert!(!fx.ran("rollback"));

    let r = fx.call("zfs.rollback", json!({"snapshot": A, "destroy_later": [B]}));
    assert_eq!(result(&r)["destroyed"], json!([B]));
    assert_eq!(fx.argvs().last().unwrap(), &["rollback", "-r", "--", A]);

    // The newest: no -r.
    let r = fx.call("zfs.rollback", json!({"snapshot": B}));
    assert!(r.get("result").is_some(), "{r}");
    assert_eq!(fx.argvs().last().unwrap(), &["rollback", "--", B]);

    // A tenant names pre-* targets only; destroy_later of another dataset is
    // schema for every caller.
    let r = fx.call(
        "zfs.rollback",
        as_tenant(json!({"snapshot": "tank/data@manual"})),
    );
    assert_eq!(kind(&r), "schema");
    let r = fx.call(
        "zfs.rollback",
        json!({"snapshot": A, "destroy_later": ["tank/apps@pre-x"]}),
    );
    assert_eq!(kind(&r), "schema");
}

#[test]
fn rollback_refuses_held_cloned_foreign_and_bookmarked_later_snapshots() {
    for (later_row, bookmarks, reason) in [
        (format!("{B}\t1\t-\t2\t20\n"), "", "held"),
        (format!("{B}\t0\ttank/data/c\t2\t20\n"), "", "cloned"),
        (
            "tank/data@manual\t0\t-\t2\t20\n".to_string(),
            "",
            "later_not_pre",
        ),
        (
            format!("{B}\t0\t-\t2\t20\n"),
            "tank/data#bm\t30\n",
            "later_bookmarks",
        ),
    ] {
        let later = later_row.split('\t').next().unwrap().to_string();
        let Some(fx) = Fx::new(vec![
            ok(SNAPS_DATA, &format!("{A}\t0\t-\t1\t10\n{later_row}")),
            ok(
                "list -Hp -t bookmark -o name,createtxg -d 1 -- tank/data",
                bookmarks,
            ),
        ]) else {
            return;
        };
        fx.mounts(&[]);
        let r = fx.call(
            "zfs.rollback",
            as_tenant(json!({"snapshot": A, "destroy_later": [later]})),
        );
        assert_eq!(kind(&r), "conflict", "{reason}: {r}");
        assert_eq!(data(&r, "reason"), reason);
        assert!(!fx.ran("rollback"));
    }
}

#[test]
fn destroy_snapshot_prechecks_holds_and_clones() {
    let row = "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg --";
    let Some(fx) = Fx::new(vec![
        ok(&format!("{row} {A}"), &format!("{A}\t0\t-\t1\t10\n")),
        ok(&format!("{row} {B}"), &format!("{B}\t2\t-\t1\t20\n")),
        ok(&format!("destroy -- {A}"), ""),
        fail(
            &format!("{row} tank/data@pre-gone"),
            "cannot open 'tank/data@pre-gone': dataset does not exist",
        ),
    ]) else {
        return;
    };
    let r = fx.call("zfs.destroy_snapshot", json!({"snapshot": A}));
    assert_eq!(result(&r), &json!({}));
    assert_eq!(fx.argvs().last().unwrap(), &["destroy", "--", A]);
    let r = fx.call("zfs.destroy_snapshot", json!({"snapshot": B}));
    assert_eq!(data(&r, "reason"), "held");
    let r = fx.call(
        "zfs.destroy_snapshot",
        json!({"snapshot": "tank/data@pre-gone"}),
    );
    assert_eq!(kind(&r), "not_found");
    let r = fx.call(
        "zfs.destroy_snapshot",
        as_tenant(json!({"snapshot": "tank/data@manual"})),
    );
    assert_eq!(kind(&r), "schema");
    for bad in [
        "tank/data@pre-a%pre-b",
        "tank/data@pre-a,pre-b",
        "tank/data",
    ] {
        let r = fx.call("zfs.destroy_snapshot", json!({"snapshot": bad}));
        assert_eq!(kind(&r), "schema", "{bad}");
    }
}

// ---------------------------------------------------------------------------
// The destroy session
// ---------------------------------------------------------------------------

const TREE_X: &str = "list -Hp -t filesystem,volume -r -o name -- tank/data/x";
const SNAPS_X: &str = "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -s createtxg -r -- tank/data/x";

fn destroy_cases() -> Vec<Case> {
    vec![
        ok(TREE_X, "tank/data/x\ntank/data/x/y\n"),
        ok(SNAPS_X, "tank/data/x@pre-a\t0\t-\t1\t1\n"),
        ok(
            "destroy -r -n -v -- tank/data/x",
            "would destroy tank/data/x@pre-a\nwould destroy tank/data/x/y\nwould destroy tank/data/x\nwould reclaim 12K\n",
        ),
        ok("destroy -r -- tank/data/x", ""),
    ]
}

const DESTROY_KEYS: &[(&str, &str, &str)] = &[
    ("dataset", "tank", "sh"),
    ("dataset", "tank/data", "sh"),
    ("dataset", "tank/data/x", "ex"),
    ("dataset", "tank/data/x/y", "ex"),
];

#[test]
fn destroy_dry_run_and_the_session_only_real_run() {
    let Some(fx) = Fx::new(destroy_cases()) else {
        return;
    };
    fx.mounts(&[]);
    let r = fx.call(
        "zfs.destroy",
        json!({"dataset": "tank/data/x", "dry_run": true}),
    );
    assert_eq!(
        result(&r)["would_destroy"],
        json!(["tank/data/x@pre-a", "tank/data/x/y", "tank/data/x"])
    );
    assert_eq!(result(&r)["reclaim"], "12K");
    assert_eq!(
        fx.argvs().last().unwrap(),
        &["destroy", "-r", "-n", "-v", "--", "tank/data/x"]
    );

    // Outside a session: not_held, and nothing is destroyed.
    let r = fx.call("zfs.destroy", json!({"dataset": "tank/data/x"}));
    assert_eq!(kind(&r), "lock_violation");
    assert_eq!(data(&r, "reason"), "not_held");
    assert!(
        !fx.argvs()
            .iter()
            .any(|a| a == &["destroy", "-r", "--", "tank/data/x"])
    );

    // A session missing a descendant: not_held.
    let mut c = fx.conn();
    assert!(c.session(&DESTROY_KEYS[..3]).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/data/x"}));
    assert_eq!(data(&r, "reason"), "not_held");
    drop(c);

    // The whole destroy set: the real run.
    let mut c = fx.conn();
    assert!(c.session(DESTROY_KEYS).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/data/x"}));
    assert_eq!(result(&r), &json!({}));
    assert_eq!(
        fx.argvs().last().unwrap(),
        &["destroy", "-r", "--", "tank/data/x"]
    );
}

#[test]
fn destroy_holding_the_root_only_in_sh_is_a_mode_violation() {
    let Some(fx) = Fx::new(destroy_cases()) else {
        return;
    };
    fx.mounts(&[]);
    let mut c = fx.conn();
    let keys = [
        ("dataset", "tank", "sh"),
        ("dataset", "tank/data", "sh"),
        ("dataset", "tank/data/x", "sh"),
        ("dataset", "tank/data/x/y", "ex"),
    ];
    assert!(c.session(&keys).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/data/x"}));
    assert_eq!(data(&r, "reason"), "mode");
}

#[test]
fn destroy_refuses_pool_roots_foreign_datasets_and_outside_clones() {
    let Some(fx) = Fx::new(vec![
        ok(
            "list -Hp -t filesystem,volume -r -o name -- tank/data/c",
            "tank/data/c\n",
        ),
        ok(
            "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -s createtxg -r -- tank/data/c",
            "tank/data/c@pre-a\t0\ttank/apps/clone\t1\t1\n",
        ),
    ]) else {
        return;
    };
    fx.mounts(&[]);
    let r = fx.call("zfs.destroy", json!({"dataset": "tank", "dry_run": true}));
    assert_eq!(data(&r, "rule"), "pool_root");
    let r = fx.call(
        "zfs.destroy",
        as_tenant(json!({"dataset": "tank/other", "dry_run": true})),
    );
    assert_eq!(data(&r, "rule"), "allow_datasets");
    let r = fx.call(
        "zfs.destroy",
        json!({"dataset": "tank/data/c", "dry_run": true}),
    );
    assert_eq!(data(&r, "reason"), "clone_outside");
    assert_eq!(data(&r, "clone"), "tank/apps/clone");
    assert!(!fx.ran("destroy"));
}

#[test]
fn destroy_refuses_a_tree_reaching_a_blocked_dataset() {
    let Some(fx) = Fx::new(vec![ok(
        "list -Hp -t filesystem,volume -r -o name -- tank/data",
        "tank/data\ntank/data/blocked\n",
    )]) else {
        return;
    };
    fx.mounts(&[]);
    let r = fx.call(
        "zfs.destroy",
        json!({"dataset": "tank/data", "dry_run": true}),
    );
    assert_eq!(kind(&r), "denied");
    assert_eq!(data(&r, "rule"), "block_datasets");
    assert_eq!(data(&r, "target"), "tank/data/blocked");
}

const REPLICA: &str = "tank/backup/syncoid/app";

/// An admin's dataset mutations need no `fs.allow_datasets` entry: the
/// destroy of a syncoid replica outside every entry dry-runs and, in a
/// session holding its keys, runs. A tenant is refused it (`allow_datasets`),
/// and a block still refuses an admin.
#[test]
fn an_admin_destroys_a_dataset_no_allow_entry_covers() {
    let Some(fx) = Fx::new(vec![
        ok(
            &format!("list -Hp -t filesystem,volume -r -o name -- {REPLICA}"),
            &format!("{REPLICA}\n"),
        ),
        ok(
            &format!(
                "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -s createtxg -r -- {REPLICA}"
            ),
            &format!("{REPLICA}@syncoid_a\t0\t-\t1\t1\n"),
        ),
        ok(
            &format!("destroy -r -n -v -- {REPLICA}"),
            &format!(
                "would destroy {REPLICA}@syncoid_a\nwould destroy {REPLICA}\nwould reclaim 4K\n"
            ),
        ),
        ok(&format!("unmount -- {REPLICA}"), ""),
        ok(&format!("destroy -r -- {REPLICA}"), ""),
    ]) else {
        return;
    };
    fx.mounts(&[]);

    let r = fx.call(
        "zfs.destroy",
        as_tenant(json!({"dataset": REPLICA, "dry_run": true})),
    );
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "allow_datasets");
    let r = fx.call("zfs.destroy_keys", as_tenant(json!({"dataset": REPLICA})));
    assert_eq!(data(&r, "rule"), "allow_datasets");
    assert!(!fx.ran("destroy"));

    let r = fx.call("zfs.destroy", json!({"dataset": REPLICA, "dry_run": true}));
    assert_eq!(
        result(&r)["would_destroy"],
        json!([format!("{REPLICA}@syncoid_a"), REPLICA])
    );
    let r = fx.call("zfs.destroy_keys", json!({"dataset": REPLICA}));
    assert!(r.get("result").is_some(), "{r}");

    let mut c = fx.conn();
    let keys = [
        ("dataset", "tank", "sh"),
        ("dataset", "tank/backup", "sh"),
        ("dataset", "tank/backup/syncoid", "sh"),
        ("dataset", REPLICA, "ex"),
    ];
    assert!(c.session(&keys).get("result").is_some());
    let r = c.call("zfs.unmount", json!({"dataset": REPLICA}));
    assert_eq!(kind(&r), "<none>", "{r}");
    let r = c.call("zfs.destroy", json!({"dataset": REPLICA}));
    assert_eq!(result(&r), &json!({}));
    assert_eq!(
        fx.argvs().last().unwrap(),
        &["destroy", "-r", "--", REPLICA]
    );
    drop(c);

    // A block binds the admin too, and a pool root is never destroyed.
    let r = fx.call(
        "zfs.destroy",
        json!({"dataset": "tank/data/blocked", "dry_run": true}),
    );
    assert_eq!(data(&r, "rule"), "block_datasets");
    let r = fx.call("zfs.destroy", json!({"dataset": "tank", "dry_run": true}));
    assert_eq!(data(&r, "rule"), "pool_root");
}

/// An admin sets and inherits a property of a dataset no allow entry
/// covers, and destroys a non-`pre-` snapshot of it; a tenant is refused
/// all three by `allow_datasets`; `docker/system` refuses both.
#[test]
fn an_admin_changes_a_dataset_no_allow_entry_covers() {
    let get = "get -Hp -o property,value,source -- com.example:note tank/other";
    let Some(fx) = Fx::new(vec![
        ok(get, "com.example:note\t-\t-\n"),
        ok("set -- com.example:note=x tank/other", ""),
        ok("inherit -- com.example:note tank/other", ""),
        ok(
            "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -- tank/other@manual",
            "tank/other@manual\t0\t-\t1\t10\n",
        ),
        ok("destroy -- tank/other@manual", ""),
    ]) else {
        return;
    };
    let set = json!({"dataset": "tank/other", "prop": "com.example:note", "value": "x"});
    let inherit = json!({"dataset": "tank/other", "prop": "com.example:note"});
    for (method, params) in [("zfs.set", &set), ("zfs.inherit", &inherit)] {
        let r = fx.call(method, as_tenant(params.clone()));
        assert_eq!(data(&r, "rule"), "allow_datasets", "{method}: {r}");
    }
    let r = fx.call(
        "zfs.destroy_snapshot",
        as_tenant(json!({"snapshot": "tank/other@pre-x"})),
    );
    assert_eq!(data(&r, "rule"), "allow_datasets", "{r}");
    assert!(!fx.ran("set") && !fx.ran("inherit") && !fx.ran("destroy"));

    let r = fx.call("zfs.set", set);
    assert!(r.get("result").is_some(), "{r}");
    let r = fx.call("zfs.inherit", inherit);
    assert!(r.get("result").is_some(), "{r}");
    let r = fx.call(
        "zfs.destroy_snapshot",
        json!({"snapshot": "tank/other@manual"}),
    );
    assert_eq!(kind(&r), "<none>", "{r}");
    assert!(fx.ran("destroy"), "{:?}", fx.argvs());

    let r = fx.call(
        "zfs.set",
        json!({"dataset": "tank/docker/system/x", "prop": "com.example:note", "value": "x"}),
    );
    assert_eq!(data(&r, "rule"), "docker_system", "{r}");
}

#[test]
fn release_unshare_unmount_run_only_in_the_session() {
    let snap = "tank/data/x@pre-a";
    let Some(fx) = Fx::new(vec![
        ok(
            &format!("holds -H -- {snap}"),
            &format!("{snap}\tkeep\tt\n"),
        ),
        ok(&format!("release -- keep {snap}"), ""),
        ok(
            "get -Hp -o property,value,source -- sharenfs tank/data/x",
            "sharenfs\ton\tlocal\n",
        ),
        fail(
            "unshare -- tank/data/x",
            "cannot unshare 'tank/data/x': not currently shared",
        ),
        ok("unmount -- tank/data/x/y", ""),
    ]) else {
        return;
    };
    for (m, p) in [
        ("zfs.release", json!({"snapshot": snap, "tag": "keep"})),
        ("zfs.unshare", json!({"dataset": "tank/data/x"})),
        ("zfs.unmount", json!({"dataset": "tank/data/x/y"})),
    ] {
        let r = fx.call(m, p);
        assert_eq!(data(&r, "reason"), "not_held", "{m}");
    }
    assert!(fx.argvs().is_empty());

    let mut c = fx.conn();
    assert!(c.session(DESTROY_KEYS).get("result").is_some());
    let r = c.call("zfs.release", json!({"snapshot": snap, "tag": "other"}));
    assert_eq!(kind(&r), "not_found");
    let r = c.call("zfs.release", json!({"snapshot": snap, "tag": "keep"}));
    assert_eq!(result(&r), &json!({}));
    assert_eq!(fx.argvs().last().unwrap(), &["release", "--", "keep", snap]);
    let r = c.call("zfs.unshare", json!({"dataset": "tank/data/x"}));
    assert_eq!(result(&r)["previous_sharenfs"], "on");
    let r = c.call("zfs.unmount", json!({"dataset": "tank/data/x/y"}));
    assert_eq!(result(&r), &json!({}));
    // Outside the session's hierarchy.
    let r = c.call("zfs.unmount", json!({"dataset": "tank/apps"}));
    assert_eq!(data(&r, "reason"), "not_held");
}

// ---------------------------------------------------------------------------
// Topology
// ---------------------------------------------------------------------------

#[test]
fn topology_reports_descendants_and_project_dirs_by_device() {
    let Some(fx) = Fx::new(vec![ok(TREE_X, "tank/data/x\ntank/data/x/y\n")]) else {
        return;
    };
    std::fs::create_dir(fx.path("apps/Alpha Site")).unwrap();
    fx.mounts(&[
        ("tank/apps", &format!("{}/apps", fx.td()), fx.dev),
        (
            "tank/data",
            &format!("{}/data", fx.td()),
            DevId {
                major: 0,
                minor: 4242,
            },
        ),
    ]);
    let proc = ProcRoot::open(&fx.env.proc_base).unwrap();
    let topo = ZfsTopology {
        zfs: Zfs::with_limits(&fx.env.rt.programs, fx.env.limits),
        roots: &fx.env.rt.roots,
        proc: &proc,
        project_dirs_max: fx.env.project_dirs_max,
    };
    assert_eq!(
        topo.descendants(&ds("tank/data/x")).unwrap(),
        [ds("tank/data/x/y")]
    );
    let mut p: Vec<String> = topo
        .projects_on(&[ds("tank/apps")])
        .unwrap()
        .into_iter()
        .map(|l| l.as_str().to_string())
        .collect();
    p.sort();
    assert_eq!(p, ["Alpha Site", "web"]);
    assert!(topo.projects_on(&[ds("tank/data")]).unwrap().is_empty());
    // A descendant's mount does not count for its parent.
    assert!(topo.projects_on(&[ds("tank")]).unwrap().is_empty());
}

#[test]
fn rollback_locks_the_projects_on_the_dataset() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    fx.mounts(&[("tank/apps", &format!("{}/apps", fx.td()), fx.dev)]);
    // A session holding only the dataset keys: the rollback's project key
    // sorts before them, so it is an order violation (§9.3).
    let mut c = fx.conn();
    assert!(
        c.session(&[("dataset", "tank", "sh"), ("dataset", "tank/apps", "ex")])
            .get("result")
            .is_some()
    );
    let r = c.call(
        "zfs.rollback",
        json!({"snapshot": "tank/apps@pre-a-20260101T000000"}),
    );
    assert_eq!(kind(&r), "lock_violation", "{r}");
    assert_eq!(data(&r, "reason"), "order");
    assert_eq!(data(&r, "key")["kind"], "project");
}

// ---------------------------------------------------------------------------
// proc.*
// ---------------------------------------------------------------------------

#[test]
fn proc_mounts_filter_hide_and_mark_covered() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    std::fs::write(
        fx.path("proc/self/mountinfo"),
        "1 0 0:1 / / rw - ext4 /dev/sda1 rw\n\
2 1 0:2 / /tank/a\\040b rw - zfs tank/data/a\\040b rw\n\
3 1 0:3 / /tank/blk rw - zfs tank/data/blocked rw\n\
4 1 0:4 / /tank/a\\040b rw - tmpfs tmpfs rw\n\
5 1 0:5 / /mnt/b rw - btrfs /dev/sdb rw\n",
    )
    .unwrap();
    let r = fx.call("proc.mounts", json!({"fs_type": "zfs"}));
    let m = &result(&r)["mounts"];
    assert_eq!(m.as_array().unwrap().len(), 1);
    assert_eq!(m[0]["mount_point"], "/tank/a b");
    assert_eq!(m[0]["source"], "tank/data/a b");
    assert_eq!(m[0]["dev"], "0:2");
    assert_eq!(m[0]["covered"], true);
    assert_eq!(result(&r)["hidden"], 1);
    let r = fx.call("proc.mounts", json!({}));
    assert_eq!(result(&r)["mounts"].as_array().unwrap().len(), 4);
    let r = fx.call("proc.mounts", json!({"fs_type": "btrfs"}));
    assert_eq!(result(&r)["mounts"][0]["fs_type"], "btrfs");
}

#[test]
fn proc_mounts_reports_the_systemd_unit_of_a_mount_point() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    std::fs::write(
        fx.path("proc/self/mountinfo"),
        "1 0 0:1 / / rw - ext4 /dev/sda1 rw\n\
2 1 0:2 / /tank/data-a rw - zfs tank/data/a rw\n\
3 1 0:3 / /tank/plain rw - zfs tank/data/plain rw\n",
    )
    .unwrap();
    // A unit file for `/tank/data-a` (the `-` is escaped), a symlink as
    // NixOS makes one, and none for `/tank/plain`.
    std::fs::create_dir_all(fx.path("units")).unwrap();
    std::os::unix::fs::symlink(
        "/nix/store/none-unit",
        fx.path("units/tank-data\\x2da.mount"),
    )
    .unwrap();
    let r = fx.call("proc.mounts", json!({"fs_type": "zfs"}));
    let m = &result(&r)["mounts"];
    assert_eq!(m[0]["mount_point"], "/tank/data-a");
    assert_eq!(m[0]["unit"], "tank-data\\x2da.mount");
    assert_eq!(m[1]["mount_point"], "/tank/plain");
    assert!(m[1].get("unit").is_none(), "{m}");
    // No unit directory at all: no unit, no error.
    std::fs::remove_dir_all(fx.path("units")).unwrap();
    let r = fx.call("proc.mounts", json!({"fs_type": "zfs"}));
    assert!(result(&r)["mounts"][0].get("unit").is_none(), "{r}");
}

/// NixOS makes the unit directory itself a symlink (into `/etc/static`) and
/// its unit files symlinks into the store: both are followed, and a masked
/// unit in it is found like any other.
#[test]
fn proc_mounts_follows_a_symlinked_unit_directory() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    std::fs::write(
        fx.path("proc/self/mountinfo"),
        "1 0 0:1 / / rw - ext4 /dev/sda1 rw\n\
2 1 0:2 / /tank/data-a rw - zfs tank/data/a rw\n\
3 1 0:3 / /tank/plain rw - zfs tank/data/plain rw\n\
4 1 0:4 / /tank/masked rw - zfs tank/data/masked rw\n",
    )
    .unwrap();
    std::fs::create_dir_all(fx.path("static/units")).unwrap();
    std::os::unix::fs::symlink(
        "/nix/store/none-unit",
        fx.path("static/units/tank-data\\x2da.mount"),
    )
    .unwrap();
    std::os::unix::fs::symlink("/dev/null", fx.path("static/units/tank-masked.mount")).unwrap();
    // `units` is a relative link to the real directory.
    std::os::unix::fs::symlink("static/units", fx.path("units")).unwrap();
    let r = fx.call("proc.mounts", json!({"fs_type": "zfs"}));
    let m = &result(&r)["mounts"];
    assert_eq!(m[0]["mount_point"], "/tank/data-a");
    assert_eq!(m[0]["unit"], "tank-data\\x2da.mount");
    assert!(m[1].get("unit").is_none(), "{m}");
    assert_eq!(m[2]["unit"], "tank-masked.mount");
}

/// A fake pid: its namespace file (a hardlink to `ns_of`'s, or new), and
/// `cwd`, `root`, `exe` links.
fn fake_pid(fx: &Fx, pid: u32, ns_of: Option<&str>, cwd: &Path, comm: &str) {
    let base = fx.path(&format!("proc/{pid}"));
    std::fs::create_dir_all(base.join("ns")).unwrap();
    match ns_of {
        Some(other) => std::fs::hard_link(fx.path(other), base.join("ns/mnt")).unwrap(),
        None => std::fs::write(base.join("ns/mnt"), b"").unwrap(),
    }
    std::os::unix::fs::symlink(cwd, base.join("cwd")).unwrap();
    std::os::unix::fs::symlink("/proc", base.join("root")).unwrap();
    std::os::unix::fs::symlink("/proc", base.join("exe")).unwrap();
    std::fs::write(base.join("comm"), format!("{comm}\n")).unwrap();
}

/// `zfs list -r` of `tank/data`, which `proc.mount_holders` reads for the
/// tree's mountpoints.
const TREE_DATA: &str = "list -Hp -t filesystem,volume -r -o name -- tank/data";

#[test]
fn mount_holders_walk_proc_and_name_containers() {
    let Some(fx) = Fx::with_containers(
        vec![ok(TREE_DATA, "tank/data\n")],
        Some(vec![ContainerInit {
            id: "a".repeat(64),
            name: "db".to_string(),
            pid: 200,
        }]),
    ) else {
        return;
    };
    fx.mounts(&[("tank/data", &format!("{}/data", fx.td()), fx.dev)]);
    // A host mount of a descendant at a mount point that is not UTF-8
    // (`\377`): it cannot be matched, so it is left out of `host_peers`.
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(fx.path("proc/self/mountinfo"))
            .unwrap();
        f.write_all(b"30 1 0:55 / /bad\\377 rw shared:30 - zfs tank/data/bad rw\n")
            .unwrap();
    }
    // 100: host namespace, cwd on the dataset. 200: its own namespace,
    // which mounts a descendant. 300: host namespace, no reference.
    fake_pid(
        &fx,
        100,
        Some("proc/self/ns/mnt"),
        &fx.path("data"),
        "nginx",
    );
    fake_pid(&fx, 200, None, Path::new("/proc"), "postgres");
    std::fs::write(
        fx.path("proc/200/mountinfo"),
        "1 0 0:77 / / rw shared:7 master:6 - overlay overlay rw\n2 1 0:99 / /var/lib/pg rw shared:9 master:5 propagate_from:3 - zfs tank/data/x rw\n3 1 0:99 / /srv/pg rw unbindable - zfs tank/data/x@s rw\n4 1 0:98 / /other rw master:1 - zfs tank/other rw\n5 99 0:99 /\\377 /orphan rw - zfs tank/data/z rw\n6 1 0:99 /\\377 /bad\\377 rw - zfs tank/data/w rw\n",
    )
    .unwrap();
    fake_pid(
        &fx,
        300,
        Some("proc/self/ns/mnt"),
        Path::new("/proc"),
        "sshd",
    );
    let r = fx.call("proc.mount_holders", json!({"dataset": "tank/data"}));
    let res = result(&r);
    assert_eq!(res["containers_known"], true);
    assert_eq!(res["truncated"], false);
    let h = res["holders"].as_array().unwrap();
    assert_eq!(h.len(), 2, "{res}");
    assert_eq!(h[0]["pid"], 100);
    assert_eq!(h[0]["comm"], "nginx");
    assert_eq!(h[0]["class"], "open_proc");
    assert_eq!(h[0]["refs"], json!(["cwd"]));
    assert_eq!(h[1]["pid"], 200);
    assert_eq!(h[1]["class"], "container");
    assert_eq!(h[1]["container"]["name"], "db");
    assert_eq!(h[1]["refs"], json!(["mount"]));
    // Each mount of the dataset in that namespace, with its propagation;
    // another dataset's mount is not listed.
    assert_eq!(
        h[1]["mounts"],
        json!([
            {"shared": 9, "master": 5, "propagate_from": 3,
             "mount_point": "/var/lib/pg", "root": "/",
             "parent_shared": 7, "parent_master": 6,
             "parent_mount_point": "/", "parent_root": "/"},
            {"unbindable": true, "mount_point": "/srv/pg", "root": "/",
             "parent_shared": 7, "parent_master": 6,
             "parent_mount_point": "/", "parent_root": "/"},
            // The parent id (99) is not in the table: no parent groups.
            // Its root is not UTF-8: no mount point or root either.
            {},
            // Non-UTF-8 mount point and root: still reported (the namespace
            // does mount the dataset), but nothing to match it by.
            {"parent_shared": 7, "parent_master": 6,
             "parent_mount_point": "/", "parent_root": "/"}
        ])
    );
    // A process holding only a reference lists no mounts.
    assert!(h[0].get("mounts").is_none());
    // The host's own mount of the dataset is in peer group 10 (`Fx::mounts`),
    // reported with its mount point and root; the unrelated `shared:1` root
    // mount is not the dataset's.
    assert_eq!(
        res["host_peers"],
        json!([{"shared": 10, "mount_point": format!("{}/data", fx.td()), "root": "/",
                "parent_shared": 1, "parent_mount_point": "/", "parent_root": "/"}])
    );
    // No process names a path of the host, and there is no overlay: the
    // namespace's own root overlay names no directory.
    assert!(!res["holders"].to_string().contains(&fx.td()));
    assert!(res.get("overlays").is_none());
}

/// Overlays whose directories lie on the dataset, by the host's mounts, by
/// a mountpoint property and by a namespace's own mounts; a sibling path is
/// not one, a path that cannot be placed is.
#[test]
fn mount_holders_report_overlays_on_the_dataset_and_who_binds_them() {
    let Some(fx) = Fx::with_containers(
        vec![
            ok(TREE_DATA, "tank/data\ntank/data/x\n"),
            ok(
                "get -Hp -o name,property,value -- mountpoint,canmount tank/data tank/data/x",
                "tank/data\tmountpoint\t/srv/tank-data\ntank/data\tcanmount\ton\n\
                 tank/data/x\tmountpoint\t/mnt/x\ntank/data/x\tcanmount\ton\n",
            ),
        ],
        Some(vec![
            ContainerInit {
                id: "a".repeat(64),
                name: "db".to_string(),
                pid: 200,
            },
            ContainerInit {
                id: "b".repeat(64),
                name: "web".to_string(),
                pid: 400,
            },
        ]),
    ) else {
        return;
    };
    let data = format!("{}/data", fx.td());
    let enc = crate::zfs::mountinfo::encode_octal;
    let mut table = String::from("1 0 0:1 / / rw shared:1 - ext4 /dev/sda1 rw\n");
    table.push_str(&format!(
        "10 1 {} / {} rw shared:10 - zfs tank/data rw,xattr\n",
        fx.dev,
        enc(&data)
    ));
    // A: upper and work on the mounted dataset (a space in the path).
    table.push_str(&format!(
        "20 1 0:91 / /srv/merged rw - overlay overlay rw,lowerdir=/l,upperdir={}/my\\040up,workdir={}/work\n",
        enc(&data),
        enc(&data)
    ));
    // B: a sibling path, not within the dataset.
    table.push_str(&format!(
        "21 1 0:92 / /srv/sib rw - overlay overlay rw,lowerdir=/l,upperdir={}-2/up,workdir={}-2/w\n",
        enc(&data),
        enc(&data)
    ));
    // C: a relative upperdir cannot be placed: it counts.
    table.push_str("22 1 0:93 / /srv/rel rw - overlay overlay rw,lowerdir=/l,upperdir=rel/up\n");
    // D: a lower layer under tank/data/x's mountpoint property (not mounted).
    table.push_str("23 1 0:94 / /srv/prop rw - overlay overlay rw,lowerdir=/l:/mnt/x/layer\n");
    // A bind of A elsewhere on the host: the same overlay, reported once.
    table.push_str(&format!(
        "24 1 0:91 /sub /srv/again rw - overlay overlay rw,lowerdir=/l,upperdir={}/my\\040up,workdir={}/work\n",
        enc(&data),
        enc(&data)
    ));
    std::fs::write(fx.path("proc/self/mountinfo"), table).unwrap();
    // db binds a directory of overlay A.
    fake_pid(&fx, 200, None, Path::new("/proc"), "postgres");
    std::fs::write(
        fx.path("proc/200/mountinfo"),
        "1 0 0:77 / / rw - overlay overlay rw,lowerdir=/var/lib/docker/l\n\
         2 1 0:91 /sub /data rw - overlay overlay rw,lowerdir=/l\n",
    )
    .unwrap();
    // web mounts the dataset at /inner and has its own overlay on it, at a
    // path only its own table places on the dataset.
    fake_pid(&fx, 400, None, Path::new("/proc"), "nginx");
    std::fs::write(
        fx.path("proc/400/mountinfo"),
        "1 0 0:78 / / rw - overlay overlay rw,lowerdir=/var/lib/docker/l2\n\
         2 1 0:99 / /inner rw - zfs tank/data rw\n\
         3 1 0:95 / /merged rw - overlay overlay rw,lowerdir=/inner/lo,upperdir=/elsewhere/up\n",
    )
    .unwrap();

    let r = fx.call("proc.mount_holders", json!({"dataset": "tank/data"}));
    let res = result(&r);
    let o = res["overlays"].as_array().unwrap();
    let points: Vec<&str> = o
        .iter()
        .map(|o| o["mount_point"].as_str().unwrap())
        .collect();
    assert_eq!(
        points,
        ["/srv/merged", "/srv/rel", "/srv/prop", "/merged"],
        "{res}"
    );
    assert_eq!(o[0]["host"], true);
    assert_eq!(
        o[0]["dirs"],
        json!([
            {"option": "upperdir", "path": format!("{data}/my up")},
            {"option": "workdir", "path": format!("{data}/work")},
        ])
    );
    assert_eq!(
        o[0]["containers"],
        json!([{"id": "a".repeat(64), "name": "db"}])
    );
    assert_eq!(
        o[1]["dirs"],
        json!([{"option": "upperdir", "path": "rel/up"}])
    );
    assert!(o[1].get("containers").is_none());
    assert_eq!(
        o[2]["dirs"],
        json!([{"option": "lowerdir", "path": "/mnt/x/layer"}])
    );
    assert_eq!(o[3]["host"], false);
    assert_eq!(
        o[3]["dirs"],
        json!([{"option": "lowerdir", "path": "/inner/lo"}])
    );
    assert_eq!(
        o[3]["containers"],
        json!([{"id": "b".repeat(64), "name": "web"}])
    );
    assert_ne!(o[3]["ns"], o[0]["ns"]);
}

#[test]
fn mount_holders_without_container_knowledge() {
    let Some(fx) = Fx::new(vec![ok(TREE_DATA, "tank/data\n")]) else {
        return;
    };
    fx.mounts(&[("tank/data", &format!("{}/data", fx.td()), fx.dev)]);
    fake_pid(&fx, 200, None, Path::new("/proc"), "x");
    std::fs::write(
        fx.path("proc/200/mountinfo"),
        "2 1 0:99 / /m rw - zfs tank/data rw\n",
    )
    .unwrap();
    let r = fx.call("proc.mount_holders", json!({"dataset": "tank/data"}));
    assert_eq!(result(&r)["containers_known"], false);
    assert_eq!(result(&r)["holders"][0]["class"], "ns_only");
}

/// The entries of a process a scan reads.
const ENTRIES: [&str; 5] = ["ns/mnt", "mountinfo", "cwd", "root", "exe"];

/// Pid 200 in its own namespace with nothing on the dataset, refused
/// `what`; pid 300 after it, with its cwd on the dataset.
fn refused_fx(what: &str) -> Option<Fx> {
    let fx = Fx::new(vec![ok(TREE_DATA, "tank/data\n")])?;
    fx.mounts(&[("tank/data", &format!("{}/data", fx.td()), fx.dev)]);
    fake_pid(&fx, 200, None, Path::new("/proc"), "fuse-overlayfs");
    std::fs::write(
        fx.path("proc/200/mountinfo"),
        "90 1 0:77 / / rw - ext4 /dev/sda1 rw\n",
    )
    .unwrap();
    fake_pid(&fx, 300, Some("proc/self/ns/mnt"), &fx.path("data"), "sh");
    crate::zfs::test_support::refuse(&fx.path("proc/200"), what);
    Some(fx)
}

/// Each entry the kernel refuses fails the scan with an error that names the
/// process and the entry, its kind, errno and syscall kept.
#[test]
fn a_refused_process_fails_the_holder_scan_and_is_named() {
    for what in ENTRIES {
        let Some(fx) = refused_fx(what) else { return };
        let r = fx.call("proc.mount_holders", json!({"dataset": "tank/data"}));
        let e = &r["error"];
        assert_eq!(e["data"]["kind"], "io", "{what}: {r}");
        assert_eq!(e["data"]["errno"], 13, "{what}");
        let syscall = match what {
            "ns/mnt" => "stat(/proc)",
            "mountinfo" => "openat(/proc)",
            _ => "statx(/proc)",
        };
        assert_eq!(e["data"]["syscall"], syscall, "{what}");
        assert_eq!(e["data"]["pid"], 200, "{what}");
        assert_eq!(e["data"]["comm"], "fuse-overlayfs", "{what}");
        assert_eq!(e["data"]["entry"], what);
        let msg = e["message"].as_str().unwrap();
        assert!(
            msg.starts_with(&format!(
                "process 200 (fuse-overlayfs): /proc/200/{what}: {syscall} failed"
            )),
            "{msg}"
        );
    }
}

/// With `report_uninspected` the same process is listed and the scan goes
/// on to the processes after it.
#[test]
fn a_refused_process_is_reported_when_asked_and_the_scan_goes_on() {
    for what in ENTRIES {
        let Some(fx) = refused_fx(what) else { return };
        let r = fx.call(
            "proc.mount_holders",
            json!({"dataset": "tank/data", "report_uninspected": true}),
        );
        let res = result(&r);
        assert_eq!(
            res["uninspected"],
            json!([{"pid": 200, "comm": "fuse-overlayfs", "what": [what], "errno": 13}]),
            "{what}"
        );
        assert_eq!(res["truncated"], false);
        let h = res["holders"].as_array().unwrap();
        assert_eq!(h.len(), 1, "{what}: {res}");
        assert_eq!(h[0]["pid"], 300);
    }
    // Nothing refused: the member is absent.
    let Some(fx) = Fx::new(vec![ok(TREE_DATA, "tank/data\n")]) else {
        return;
    };
    fx.mounts(&[("tank/data", &format!("{}/data", fx.td()), fx.dev)]);
    let r = fx.call(
        "proc.mount_holders",
        json!({"dataset": "tank/data", "report_uninspected": true}),
    );
    assert!(result(&r).get("uninspected").is_none(), "{r}");
}

/// What can be read of a refused process still counts: a cwd on the dataset
/// beside a refused `exe`, and, with the namespace unknown, its cwd and its
/// own table's mounts, unless that table is the host's.
#[test]
fn a_partly_refused_process_is_still_a_holder() {
    let scan = |fx: &Fx| {
        let proc = ProcRoot::open(&fx.env.proc_base).unwrap();
        crate::zfs::holders::scan(&proc, &ds("tank/data"), &[], None, OnRefusal::Report).unwrap()
    };
    let Some(fx) = Fx::new(vec![]) else { return };
    fx.mounts(&[("tank/data", &format!("{}/data", fx.td()), fx.dev)]);
    // 200: cwd on it, exe refused. 300: everything of its namespace refused,
    // cwd on it. 400: namespace unknown, its own table mounts the dataset.
    // 500: namespace unknown, its table is the host's.
    fake_pid(&fx, 200, Some("proc/self/ns/mnt"), &fx.path("data"), "a");
    fake_pid(&fx, 300, None, &fx.path("data"), "b");
    fake_pid(&fx, 400, None, Path::new("/proc"), "c");
    fake_pid(&fx, 500, None, Path::new("/proc"), "d");
    std::fs::write(
        fx.path("proc/400/mountinfo"),
        "991 990 0:99 / /m rw - zfs tank/data rw\n",
    )
    .unwrap();
    std::fs::copy(
        fx.path("proc/self/mountinfo"),
        fx.path("proc/500/mountinfo"),
    )
    .unwrap();
    for (pid, what) in [
        (200, "exe"),
        (300, "ns/mnt"),
        (300, "mountinfo"),
        (400, "ns/mnt"),
        (500, "ns/mnt"),
    ] {
        crate::zfs::test_support::refuse(&fx.path(&format!("proc/{pid}")), what);
    }
    let r = scan(&fx);
    let held: Vec<_> = r
        .holders
        .iter()
        .map(|h| (h.pid, h.refs.clone(), h.ns == 0))
        .collect();
    use crate::proto::zfs_ops::HolderRef;
    assert_eq!(
        held,
        [
            (200, vec![HolderRef::Cwd], false),
            (300, vec![HolderRef::Cwd], true),
            (400, vec![HolderRef::Mount], true),
        ]
    );
    let refused: Vec<_> = r
        .uninspected
        .iter()
        .map(|u| (u.pid, u.what.join(",")))
        .collect();
    assert_eq!(
        refused,
        [
            (200, "exe".to_string()),
            (300, "ns/mnt,mountinfo".to_string()),
            (400, "ns/mnt".to_string()),
            (500, "ns/mnt".to_string()),
        ]
    );
}

/// More refused processes than the list holds is a truncated scan, never a
/// complete-looking list.
#[test]
fn more_uninspected_processes_than_the_bound_is_truncated() {
    use crate::zfs::holders::UNINSPECTED_MAX;
    let Some(fx) = Fx::new(vec![]) else { return };
    fx.mounts(&[("tank/data", &format!("{}/data", fx.td()), fx.dev)]);
    let first = 1000;
    let max = u32::try_from(UNINSPECTED_MAX).unwrap();
    let scan = || {
        let proc = ProcRoot::open(&fx.env.proc_base).unwrap();
        crate::zfs::holders::scan(&proc, &ds("tank/data"), &[], None, OnRefusal::Report).unwrap()
    };
    for pid in first..first + max {
        fake_pid(&fx, pid, Some("proc/self/ns/mnt"), Path::new("/proc"), "w");
        crate::zfs::test_support::refuse(&fx.path(&format!("proc/{pid}")), "exe");
    }
    let r = scan();
    assert_eq!(r.uninspected.len(), UNINSPECTED_MAX);
    assert!(!r.truncated);
    let last = first + max;
    fake_pid(&fx, last, Some("proc/self/ns/mnt"), Path::new("/proc"), "w");
    crate::zfs::test_support::refuse(&fx.path(&format!("proc/{last}")), "exe");
    let r = scan();
    assert_eq!(r.uninspected.len(), UNINSPECTED_MAX);
    assert!(r.truncated);
}

// ---------------------------------------------------------------------------
// nfsd.*
// ---------------------------------------------------------------------------

fn superblock(dev: DevId) -> String {
    format!("{:02x}:{:02x}:34", dev.major, dev.minor)
}

fn fake_client(fx: &Fx, id: u64, dev: DevId) {
    let base = fx.path(&format!("proc/fs/nfsd/clients/{id}"));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(
        base.join("info"),
        "clientid: 0xabc\naddress: \"10.0.0.5:847\"\nname: \"Linux NFSv4.2 bravo\"\n",
    )
    .unwrap();
    std::fs::write(
        base.join("states"),
        format!(
            "- 0x0001: {{ type: deleg, access: r, superblock: \"{}\", filename: \"f\" }}\n",
            superblock(dev)
        ),
    )
    .unwrap();
}

#[test]
fn nfsd_clients_and_absence() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let devs = json!({"devs": [fx.dev.to_string()]});
    let r = fx.call("nfsd.clients", devs.clone());
    assert_eq!(result(&r), &json!({"available": false, "clients": []}));
    fake_client(&fx, 7, fx.dev);
    let other = DevId {
        major: 0,
        minor: 4242,
    };
    fake_client(&fx, 8, other);
    let r = fx.call("nfsd.clients", devs);
    // Only the client holding state on the named device, counted; no rows,
    // no name, no address.
    assert_eq!(
        result(&r),
        &json!({"available": true, "clients": [{"id": 7, "clientid": "0xabc", "held": 1}]})
    );
    let r = fx.call("nfsd.clients", json!({"devs": ["0:1"]}));
    assert_eq!(result(&r)["clients"], json!([]));
}

#[test]
fn nfsd_clients_streams_a_states_file_of_any_size() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let other = DevId {
        major: 0,
        minor: 4242,
    };
    fake_client(&fx, 7, other);
    // ~4 MiB of state on another device, then one row on the dataset's.
    let row = |dev: DevId, n: usize| {
        format!(
            "- 0x{n:032x}: {{ type: deleg, access: r, superblock: \"{}\", filename: \"shadercache/{n}\" }}\n",
            superblock(dev)
        )
    };
    let mut states = String::new();
    let mut n = 0;
    while states.len() < 4 * 1024 * 1024 {
        states.push_str(&row(other, n));
        n += 1;
    }
    states.push_str(&row(fx.dev, n));
    std::fs::write(fx.path("proc/fs/nfsd/clients/7/states"), states).unwrap();
    let r = fx.call("nfsd.clients", json!({"devs": [fx.dev.to_string()]}));
    assert_eq!(
        result(&r)["clients"],
        json!([{"id": 7, "clientid": "0xabc", "held": 1}])
    );
}

#[test]
fn nfsd_clients_fails_closed_on_a_row_it_cannot_read() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    fake_client(&fx, 7, fx.dev);
    let states = fx.path("proc/fs/nfsd/clients/7/states");
    let good = std::fs::read_to_string(&states).unwrap();
    // A row whose kernel head names a superblock in an unknown shape fails the
    // reading, whichever device it is about.
    std::fs::write(
        &states,
        format!("{good}- 0x02: {{ type: deleg, superblock: 00:2c:34 }}\n"),
    )
    .unwrap();
    let r = fx.call("nfsd.clients", json!({"devs": [fx.dev.to_string()]}));
    assert_eq!(kind(&r), "internal");
    assert_eq!(data(&r, "reason"), "unexpected_output");
    // So does a row past the per-row bound.
    std::fs::write(
        &states,
        format!(
            "{good}- 0x02: {{ type: deleg, superblock: \"00:2c:34\", filename: \"{}\" }}\n",
            "a".repeat(64 * 1024)
        ),
    )
    .unwrap();
    let r = fx.call("nfsd.clients", json!({"devs": [fx.dev.to_string()]}));
    assert!(r.get("error").is_some(), "{r}");
}

#[test]
fn nfsd_clients_refuses_bad_devs() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    for bad in [
        json!({}),
        json!({"devs": []}),
        json!({"devs": ["00:d9"]}),
        json!({"devs": ["0:217", "0x1:2"]}),
        json!({"devs": [" 0:217"]}),
        json!({"devs": ["0:217"], "extra": 1}),
        json!({"devs": vec!["0:1"; 1025]}),
    ] {
        let r = fx.call("nfsd.clients", bad.clone());
        assert_eq!(kind(&r), "schema", "{bad}");
    }
}

#[test]
fn unlock_filesystem_writes_the_escaped_mountpoint_in_a_session() {
    let Some(fx) = Fx::new(vec![ok(TREE_X, "tank/data/x\ntank/data/x/y\n")]) else {
        return;
    };
    let mp = "/tank/data x";
    // Not the tempdir's device, so no project dir is on it.
    let dev = DevId {
        major: 0,
        minor: 4242,
    };
    fx.mounts(&[("tank/data/x", mp, dev)]);
    let mut c = fx.conn();
    assert!(c.session(DESTROY_KEYS).get("result").is_some());
    let r = c.call("nfsd.unlock_filesystem", json!({"dataset": "tank/data/x"}));
    assert_eq!(kind(&r), "unavailable");
    assert_eq!(data(&r, "feature"), "nfsd_unlock");
    std::fs::create_dir_all(fx.path("proc/fs/nfsd")).unwrap();
    std::fs::write(fx.path("proc/fs/nfsd/unlock_filesystem"), b"").unwrap();
    let r = c.call("nfsd.unlock_filesystem", json!({"dataset": "tank/data/x"}));
    assert_eq!(result(&r)["unlocked"], json!([mp]));
    assert_eq!(
        std::fs::read(fx.path("proc/fs/nfsd/unlock_filesystem")).unwrap(),
        b"/tank/data\\040x\n"
    );
    drop(c);
    let r = fx.call("nfsd.unlock_filesystem", json!({"dataset": "tank/data/x"}));
    assert_eq!(data(&r, "reason"), "not_held");
}

// ---------------------------------------------------------------------------
// Review fixes: create's exit-1 outcomes, destroy guards, snapshot paths,
// tree unlock, the project-dir bound
// ---------------------------------------------------------------------------

const DATA_PROPS: &str = "get -Hp -o property,value,source -- type,mountpoint tank/data";

fn data_props(td: &str) -> Case {
    ok(
        DATA_PROPS,
        &format!("type\tfilesystem\t-\nmountpoint\t{td}/data\tlocal\n"),
    )
}

#[test]
fn create_but_not_shared_succeeds_with_a_warning() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    let mp = format!("{td}/data/vol");
    let mut create = fail(
        "create -- tank/data/vol",
        // libzfs's error first, then zfs's summary line.
        "cannot share 'tank/data/vol': exportfs failed\nfilesystem successfully created, but not shared",
    );
    create.run = format!("mkdir {}", sq(&mp));
    rewrite_script(&fx, &[data_props(&td), absent("tank/data/vol"), create]);
    fx.mounts(&[("tank/data/vol", &mp, fx.dev)]);
    let r = fx.call("zfs.create", json!({"dataset": "tank/data/vol"}));
    assert_eq!(result(&r)["warnings"], json!(["not_shared"]));
    assert_eq!(result(&r)["mountpoint"], mp);
    assert!(!fx.ran("destroy"));
}

#[test]
fn create_but_not_mounted_mounts_it_or_undoes_it() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    let mp = format!("{td}/data/vol");
    let cases = |mount: Case| {
        let mut create = fail(
            "create -- tank/data/vol",
            &format!(
                "cannot mount '{mp}': directory is not empty\nfilesystem successfully created, but not mounted"
            ),
        );
        create.run = format!("mkdir -p {}", sq(&mp));
        vec![
            data_props(&td),
            absent("tank/data/vol"),
            create,
            mount,
            ok("destroy -- tank/data/vol", ""),
        ]
    };
    // The mount succeeds: created, no undo.
    rewrite_script(&fx, &cases(ok("mount -- tank/data/vol", "")));
    fx.mounts(&[("tank/data/vol", &mp, fx.dev)]);
    let r = fx.call("zfs.create", json!({"dataset": "tank/data/vol"}));
    assert_eq!(result(&r)["mountpoint"], mp, "{r}");
    assert!(fx.ran("mount"));
    assert!(!fx.ran("destroy"));

    // The mount fails: the dataset is undone.
    rewrite_script(
        &fx,
        &cases(fail(
            "mount -- tank/data/vol",
            "cannot mount 'tank/data/vol': directory is not empty",
        )),
    );
    fx.mounts(&[]);
    let r = fx.call("zfs.create", json!({"dataset": "tank/data/vol"}));
    assert_eq!(kind(&r), "command_failed", "{r}");
    assert_eq!(
        fx.argvs().last().unwrap(),
        &["destroy", "--", "tank/data/vol"]
    );
}

#[test]
fn create_failing_after_the_dataset_exists_undoes_only_its_own() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    let marker = fx.path("created");
    // `zfs create` fails after making the dataset: undone.
    let mut create = fail("create -- tank/data/vol", "cannot share: out of memory");
    create.run = format!("touch {}", sq(&marker.display().to_string()));
    rewrite_script(
        &fx,
        &[
            data_props(&td),
            appears_with("tank/data/vol", &marker),
            create,
            ok("destroy -- tank/data/vol", ""),
        ],
    );
    let r = fx.call("zfs.create", json!({"dataset": "tank/data/vol"}));
    assert_eq!(kind(&r), "command_failed", "{r}");
    assert_eq!(
        fx.argvs().last().unwrap(),
        &["destroy", "--", "tank/data/vol"]
    );

    // It fails before making it: nothing to undo.
    std::fs::remove_file(&marker).unwrap();
    std::fs::remove_file(fx.path("argv.log")).unwrap();
    rewrite_script(
        &fx,
        &[
            data_props(&td),
            appears_with("tank/data/vol", &marker),
            fail("create -- tank/data/vol", "cannot create: out of space"),
        ],
    );
    let r = fx.call("zfs.create", json!({"dataset": "tank/data/vol"}));
    assert_eq!(kind(&r), "command_failed", "{r}");
    assert!(!fx.ran("destroy"));

    // It existed before the call: conflict, never created nor destroyed.
    std::fs::write(&marker, b"").unwrap();
    std::fs::remove_file(fx.path("argv.log")).unwrap();
    let r = fx.call("zfs.create", json!({"dataset": "tank/data/vol"}));
    assert_eq!(data(&r, "reason"), "exists", "{r}");
    assert!(!fx.ran("create"));
    assert!(!fx.ran("destroy"));
}

#[test]
fn destroy_refuses_a_held_snapshot_before_destroying_anything() {
    let mut cases = destroy_cases();
    cases[1] = ok(
        SNAPS_X,
        "tank/data/x@pre-a\t0\t-\t1\t1\ntank/data/x/y@keep\t2\t-\t1\t2\n",
    );
    let Some(fx) = Fx::new(cases) else {
        return;
    };
    fx.mounts(&[]);
    let mut c = fx.conn();
    assert!(c.session(DESTROY_KEYS).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/data/x"}));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "held");
    assert_eq!(data(&r, "snapshot"), "tank/data/x/y@keep");
    assert!(!fx.ran("destroy"), "{:?}", fx.argvs());
}

#[test]
fn destroy_refuses_a_still_mounted_child() {
    let Some(fx) = Fx::new(destroy_cases()) else {
        return;
    };
    fx.mounts(&[(
        "tank/data/x/y",
        "/srv/y",
        DevId {
            major: 0,
            minor: 4242,
        },
    )]);
    let mut c = fx.conn();
    assert!(c.session(DESTROY_KEYS).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/data/x"}));
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "mounted");
    assert_eq!(data(&r, "dataset"), "tank/data/x/y");
    assert!(!fx.ran("destroy"), "{:?}", fx.argvs());
}

#[test]
fn destroy_tripwire_refuses_an_unchecked_name() {
    let mut cases = destroy_cases();
    cases[2] = ok(
        "destroy -r -n -v -- tank/data/x",
        "would destroy tank/data/x@pre-a\nwould destroy tank/data/x/late\nwould destroy tank/data/x/y\nwould destroy tank/data/x\n",
    );
    let Some(fx) = Fx::new(cases) else {
        return;
    };
    fx.mounts(&[]);
    let mut c = fx.conn();
    assert!(c.session(DESTROY_KEYS).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/data/x"}));
    assert_eq!(kind(&r), "internal", "{r}");
    assert_eq!(data(&r, "reason"), "tripwire");
    assert_eq!(
        fx.argvs().last().unwrap(),
        &["destroy", "-r", "-n", "-v", "--", "tank/data/x"]
    );
}

#[test]
fn destroy_with_a_snapshot_taken_since_the_check_is_tree_changed() {
    let mut cases = destroy_cases();
    cases[2] = ok(
        "destroy -r -n -v -- tank/data/x",
        "would destroy tank/data/x@pre-a\nwould destroy tank/data/x/y@autosnap_2026-10-06_12:00:00_hourly\nwould destroy tank/data/x/y\nwould destroy tank/data/x\n",
    );
    let Some(fx) = Fx::new(cases) else {
        return;
    };
    fx.mounts(&[]);
    let mut c = fx.conn();
    assert!(c.session(DESTROY_KEYS).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/data/x"}));
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "tree_changed");
    assert_eq!(
        data(&r, "snapshots"),
        &json!(["tank/data/x/y@autosnap_2026-10-06_12:00:00_hourly"])
    );
    assert!(
        !fx.argvs()
            .iter()
            .any(|a| a == &["destroy", "-r", "--", "tank/data/x"])
    );
}

#[test]
fn destroy_dry_run_without_a_reclaim_row() {
    let mut cases = destroy_cases();
    cases[2] = ok(
        "destroy -r -n -v -- tank/data/x",
        "would destroy tank/data/x/y\nwould destroy tank/data/x\n",
    );
    let Some(fx) = Fx::new(cases) else {
        return;
    };
    fx.mounts(&[]);
    let r = fx.call(
        "zfs.destroy",
        json!({"dataset": "tank/data/x", "dry_run": true}),
    );
    let res = result(&r);
    assert_eq!(
        res["would_destroy"],
        json!(["tank/data/x/y", "tank/data/x"])
    );
    assert!(res.get("reclaim").is_none(), "{res}");
}

#[test]
fn resolve_path_on_a_snapshot_mount() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let snapdir = format!("{}/data/.zfs/snapshot/pre-a", fx.td());
    std::fs::create_dir_all(&snapdir).unwrap();
    std::fs::write(format!("{snapdir}/f"), b"x").unwrap();
    std::fs::write(fx.path("data/f"), b"x").unwrap();
    // A tenant's path through `.zfs/snapshot` is refused by the floor
    // before any lookup; an admin may read there, so the lookup runs (on no
    // ZFS mount yet: nothing).
    let through = json!({"path": {"root": "data", "rel": ".zfs/snapshot/pre-a/f"}});
    let r = fx.call("zfs.resolve_path", as_tenant(through.clone()));
    assert_eq!(data(&r, "rule"), "snapshot_dir", "{r}");
    let r = fx.call("zfs.resolve_path", through);
    assert_eq!(result(&r), &json!({}));
    // A path on a snapshot's mount reached another way (a bind of the
    // snapshot directory): the snapshot is named, not `internal`.
    fx.mounts(&[("tank/data@pre-a", &snapdir, fx.dev)]);
    let r = fx.call(
        "zfs.resolve_path",
        json!({"path": {"root": "data", "rel": "f"}}),
    );
    assert_eq!(
        result(&r),
        &json!({"dataset": "tank/data", "snapshot": "tank/data@pre-a", "mountpoint": snapdir})
    );
}

/// `zfs.resolve_path` is a storage identity lookup: an admin's is refused by
/// neither an `fs.block_paths` entry covering the path nor an
/// `fs.block_datasets` entry naming the dataset it is on, while a tenant's
/// stays refused by both, and an admin's listing of the blocked dataset
/// (`zfs.list`) stays refused.
#[test]
fn a_block_never_refuses_an_admins_resolve_path() {
    let Some(fx) = Fx::with_policy(vec![], "  block_paths: [\"/**/data/hidden/**\"]\n") else {
        return;
    };
    std::fs::create_dir_all(fx.path("data/hidden")).unwrap();
    std::fs::write(fx.path("data/hidden/f"), b"x").unwrap();
    std::fs::create_dir_all(fx.path("data/blocked")).unwrap();
    std::fs::write(fx.path("data/blocked/f"), b"x").unwrap();
    let data_mp = format!("{}/data", fx.td());
    let blocked_mp = format!("{}/data/blocked", fx.td());
    let elsewhere = DevId {
        major: 0,
        minor: 9999,
    };

    // A path a `block_paths` entry covers, on `tank/data`.
    fx.mounts(&[("tank/data", &data_mp, fx.dev)]);
    let hidden = json!({"path": {"root": "data", "rel": "hidden/f"}});
    let r = fx.call("zfs.resolve_path", hidden.clone());
    assert_eq!(
        result(&r),
        &json!({"dataset": "tank/data", "mountpoint": data_mp}),
        "{r}"
    );
    let r = fx.call("zfs.resolve_path", as_tenant(hidden));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "block_paths");

    // A path on `tank/data/blocked`, which `block_datasets` names.
    fx.mounts(&[
        ("tank/data", &data_mp, elsewhere),
        ("tank/data/blocked", &blocked_mp, fx.dev),
    ]);
    let on_blocked = json!({"path": {"root": "data", "rel": "blocked/f"}});
    let r = fx.call("zfs.resolve_path", on_blocked.clone());
    assert_eq!(
        result(&r),
        &json!({"dataset": "tank/data/blocked", "mountpoint": blocked_mp}),
        "{r}"
    );
    let r = fx.call("zfs.resolve_path", as_tenant(on_blocked));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "block_datasets");

    // Nothing else is lifted: an admin's listing of the dataset itself is
    // still refused by the block.
    let r = fx.call(
        "zfs.list",
        json!({"root": "tank/data/blocked", "depth": "recursive", "view": "names"}),
    );
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "block_datasets");
}

/// The pre-op snapshot of an admin's write in a root no `fs.allow_paths`
/// entry covers (on a dataset `fs.allow_datasets` lists): the path
/// resolves to its dataset and that dataset is snapshotted. The same resolution for a tenant is refused (closed
/// fallthrough).
#[test]
fn an_admin_resolves_and_snapshots_a_path_no_allow_entry_covers() {
    let name = format!("tank/data@pre-file.write-{TS}");
    let Some(fx) = Fx::new(vec![
        ttl_unset(),
        ok(&format!("snapshot -o dredge:ttl=14d -- {name}"), ""),
    ]) else {
        return;
    };
    let mp = format!("{}/free", fx.td());
    fx.mounts(&[("tank/data", &mp, fx.dev)]);
    std::fs::write(fx.path("free/f"), b"x").unwrap();
    let at = json!({"path": {"root": "free", "rel": "f"}});

    let r = fx.call("zfs.resolve_path", as_tenant(at.clone()));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "allow_paths");

    let r = fx.call("zfs.resolve_path", at);
    assert_eq!(
        result(&r),
        &json!({"dataset": "tank/data", "mountpoint": mp}),
        "{r}"
    );
    let r = fx.call(
        "zfs.snapshot",
        json!({"dataset": "tank/data", "slug": "file.write"}),
    );
    assert_eq!(result(&r)["snapshot"], name, "{r}");
}

/// A mountpoint in a root no `fs.allow_paths` entry covers is planned for
/// an admin's create (its tool asks first); a tenant's is refused before
/// `zfs` runs.
#[test]
fn an_admin_creates_a_dataset_mounted_where_no_allow_entry_covers() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    let mp = format!("{td}/free/vol");
    let mut create = ok(&format!("create -o mountpoint={mp} -- tank/data/vol"), "");
    create.run = format!("mkdir {}", sq(&mp));
    rewrite_script(
        &fx,
        &[
            ok(
                "get -Hp -o property,value,source -- type,mountpoint tank/data",
                &format!("type\tfilesystem\t-\nmountpoint\t{td}/data\tlocal\n"),
            ),
            absent("tank/data/vol"),
            create,
        ],
    );
    fx.mounts(&[("tank/data/vol", &mp, fx.dev)]);
    let params = json!({"dataset": "tank/data/vol", "mountpoint": mp});

    let r = fx.call("zfs.create", as_tenant(params.clone()));
    assert_eq!(kind(&r), "denied", "{r}");
    assert_eq!(data(&r, "rule"), "allow_paths", "{r}");
    assert!(!fx.ran("create"), "{:?}", fx.argvs());

    let r = fx.call("zfs.create", params);
    assert_eq!(result(&r)["mountpoint"], mp, "{r}");
}

/// `zfs.diff` lists a changed path in a root no `fs.allow_paths` entry
/// covers to an admin, and hides it from a tenant.
#[test]
fn diff_shows_an_admin_what_no_allow_entry_covers() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    rewrite_script(&fx, &diff_cases(&fx, "+\tF\t{td}/free/a\n"));
    let params = json!({"dataset": "tank/data", "from": "tank/data@golden", "to": "tank/data@now"});
    let r = fx.call("zfs.diff", params.clone());
    let res = result(&r);
    assert_eq!(res["entries"].as_array().unwrap().len(), 1, "{r}");
    assert_eq!(res["hidden"], 0, "{r}");
    let r = fx.call("zfs.diff", as_tenant(params));
    let res = result(&r);
    assert!(res["entries"].as_array().unwrap().is_empty(), "{r}");
    assert_eq!(res["hidden"], 1, "{r}");
}

#[test]
fn unlock_filesystem_unlocks_every_mounted_dataset_of_the_tree() {
    let Some(fx) = Fx::new(vec![ok(TREE_X, "tank/data/x\ntank/data/x/y\n")]) else {
        return;
    };
    let d1 = DevId {
        major: 0,
        minor: 4242,
    };
    let d2 = DevId {
        major: 0,
        minor: 4243,
    };
    // A snapshot automount and a sibling sharing the prefix are not
    // unlocked. (The fixture's rows are all children of `/`, so a nested
    // mount point would count as covered.)
    fx.mounts(&[
        ("tank/data/x", "/srv/x", d1),
        ("tank/data/x/y", "/srv/y", d2),
        ("tank/data/x@pre-a", "/srv/x/.zfs/snapshot/pre-a", d1),
        ("tank/data/xx", "/srv/xx", d1),
    ]);
    std::fs::create_dir_all(fx.path("proc/fs/nfsd")).unwrap();
    std::fs::write(fx.path("proc/fs/nfsd/unlock_filesystem"), b"").unwrap();
    let mut c = fx.conn();
    assert!(c.session(DESTROY_KEYS).get("result").is_some());
    let r = c.call("nfsd.unlock_filesystem", json!({"dataset": "tank/data/x"}));
    assert_eq!(result(&r)["unlocked"], json!(["/srv/x", "/srv/y"]));
    // The file holds the last line written.
    assert_eq!(
        std::fs::read(fx.path("proc/fs/nfsd/unlock_filesystem")).unwrap(),
        b"/srv/y\n"
    );
    drop(c);

    // A session holding the root but not the whole tree: not_held.
    let mut c = fx.conn();
    assert!(c.session(&DESTROY_KEYS[..3]).get("result").is_some());
    let r = c.call("nfsd.unlock_filesystem", json!({"dataset": "tank/data/x"}));
    assert_eq!(data(&r, "reason"), "not_held", "{r}");
}

#[test]
fn topology_counts_a_bind_mounted_project_dir() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    // `tank/data`'s only mount is a bind of its subdirectory onto a project
    // dir (mountinfo root `/projects/web`): the project is on it.
    let mut s = String::from("1 0 0:1 / / rw shared:1 - ext4 /dev/sda1 rw\n");
    s.push_str(&format!(
        "10 1 {} /projects/web {}/apps/web rw shared:10 - zfs tank/data rw,xattr\n",
        fx.dev,
        fx.td()
    ));
    std::fs::write(fx.path("proc/self/mountinfo"), s).unwrap();
    let proc = ProcRoot::open(&fx.env.proc_base).unwrap();
    let topo = super::topology(&fx.env, &proc);
    let p: Vec<String> = topo
        .projects_on(&[ds("tank/data")])
        .unwrap()
        .into_iter()
        .map(|l| l.as_str().to_string())
        .collect();
    assert!(p.contains(&"web".to_string()), "{p:?}");
}

#[test]
fn project_dirs_over_the_bound_refuse_the_rollback() {
    let Some(mut fx) = Fx::new(vec![]) else {
        return;
    };
    std::fs::create_dir(fx.path("apps/second")).unwrap();
    fx.mounts(&[("tank/apps", &format!("{}/apps", fx.td()), fx.dev)]);
    let e = fx.env.clone();
    fx.env = Arc::new(ZfsEnv {
        rt: e.rt.clone(),
        proc_base: e.proc_base.clone(),
        unit_dirs: e.unit_dirs.clone(),
        containers: e.containers.clone(),
        now: e.now,
        limits: e.limits,
        project_dirs_max: 1,
    });
    let r = fx.call(
        "zfs.rollback",
        json!({"snapshot": "tank/apps@pre-a-20260101T000000"}),
    );
    assert_eq!(kind(&r), "internal", "{r}");
    assert_eq!(data(&r, "reason"), "project_dirs_max");
    assert!(!fx.ran("rollback"), "{:?}", fx.argvs());
}

// ---------------------------------------------------------------------------
// S7 review fixes: irreversible steps, mount-independent project coverage,
// zfs.destroy_keys, holder-scan truncation
// ---------------------------------------------------------------------------

/// `fx` with child runs bounded at `timeout`.
fn with_timeout(fx: &mut Fx, timeout: Duration) {
    let e = fx.env.clone();
    fx.env = Arc::new(ZfsEnv {
        rt: e.rt.clone(),
        proc_base: e.proc_base.clone(),
        unit_dirs: e.unit_dirs.clone(),
        containers: e.containers.clone(),
        now: e.now,
        limits: CaptureLimits {
            timeout,
            ..e.limits
        },
        project_dirs_max: e.project_dirs_max,
    });
}

#[test]
fn irreversible_steps_outlive_the_read_timeout() {
    let mut cases = destroy_cases();
    // The real destroy takes longer than a read may.
    cases[3].run = "sleep 2".to_string();
    let mut snap = ok(&format!("destroy -- {A}"), "");
    snap.run = "sleep 2".to_string();
    cases.push(snap);
    cases.push(ok(
        &format!("list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -- {A}"),
        &format!("{A}\t0\t-\t1\t10\n"),
    ));
    let mut slow_read = ok(
        "list -Hp -t filesystem,volume -r -o name -- tank/apps",
        "tank/apps\n",
    );
    slow_read.run = "sleep 2".to_string();
    cases.push(slow_read);
    let Some(mut fx) = Fx::new(cases) else {
        return;
    };
    with_timeout(&mut fx, Duration::from_millis(500));
    fx.mounts(&[]);

    let mut c = fx.conn();
    assert!(c.session(DESTROY_KEYS).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/data/x"}));
    assert_eq!(result(&r), &json!({}));
    drop(c);

    let r = fx.call("zfs.destroy_snapshot", json!({"snapshot": A}));
    assert_eq!(result(&r), &json!({}));

    // A read under the same bound is killed.
    let r = fx.call(
        "zfs.list",
        json!({"root": "tank/apps", "depth": "recursive", "view": "names"}),
    );
    assert_eq!(kind(&r), "limit_exceeded", "{r}");
    assert_eq!(data(&r, "limit"), "child_timeout_ms");
}

/// `zfs get mountpoint,canmount` of `d` answering `mp` and `canmount`.
fn mount_props_of(d: &str, mp: &str, canmount: &str) -> Case {
    ok(
        &format!("get -Hp -o name,property,value -- mountpoint,canmount {d}"),
        &format!("{d}\tmountpoint\t{mp}\n{d}\tcanmount\t{canmount}\n"),
    )
}

/// `tank/apps/web`, a dataset per project mounted (by property) at the
/// project directory, with no live mount.
fn web_cases(td: &str) -> Vec<Case> {
    vec![
        ok(
            "list -Hp -t filesystem,volume -r -o name -- tank/apps/web",
            "tank/apps/web\n",
        ),
        mount_props_of("tank/apps/web", &format!("{td}/apps/web"), "on"),
        ok(
            "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg -s createtxg -r -- tank/apps/web",
            "",
        ),
        ok(
            "destroy -r -n -v -- tank/apps/web",
            "would destroy tank/apps/web\n",
        ),
        ok("destroy -r -- tank/apps/web", ""),
    ]
}

const WEB_DATASET_KEYS: &[(&str, &str, &str)] = &[
    ("dataset", "tank", "sh"),
    ("dataset", "tank/apps", "sh"),
    ("dataset", "tank/apps/web", "ex"),
];

#[test]
fn an_unmounted_tree_still_requires_its_projects() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    rewrite_script(&fx, &web_cases(&fx.td()));
    // Already unmounted: nothing in the live mount table.
    fx.mounts(&[]);

    // The helper says which keys it will require.
    let r = fx.call("zfs.destroy_keys", json!({"dataset": "tank/apps/web"}));
    assert_eq!(
        result(&r)["keys"],
        json!([
            {"kind": "project", "name": "web", "mode": "ex"},
            {"kind": "dataset", "name": "tank", "mode": "sh"},
            {"kind": "dataset", "name": "tank/apps", "mode": "sh"},
            {"kind": "dataset", "name": "tank/apps/web", "mode": "ex"},
        ])
    );

    // A session without the project: the coverage check fires.
    let mut c = fx.conn();
    assert!(c.session(WEB_DATASET_KEYS).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/apps/web"}));
    assert_eq!(kind(&r), "lock_violation", "{r}");
    assert_eq!(data(&r, "reason"), "not_held");
    assert_eq!(data(&r, "key")["kind"], "project");
    assert_eq!(data(&r, "key")["name"], "web");
    assert!(!fx.ran("destroy"), "{:?}", fx.argvs());
    drop(c);

    // With it: the real run.
    let mut c = fx.conn();
    let mut keys = vec![("project", "web", "ex")];
    keys.extend_from_slice(WEB_DATASET_KEYS);
    assert!(c.session(&keys).get("result").is_some());
    let r = c.call("zfs.destroy", json!({"dataset": "tank/apps/web"}));
    assert_eq!(result(&r), &json!({}));
    assert_eq!(
        fx.argvs().last().unwrap(),
        &["destroy", "-r", "--", "tank/apps/web"]
    );
}

#[test]
fn a_dataset_mounted_inside_a_project_dir_counts_for_it() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    rewrite_script(
        &fx,
        &[
            ok(
                "list -Hp -t filesystem,volume -r -o name -- tank/data/pg",
                "tank/data/pg\n",
            ),
            mount_props_of("tank/data/pg", &format!("{td}/apps/web/db data"), "noauto"),
        ],
    );
    fx.mounts(&[]);
    let r = fx.call("zfs.destroy_keys", json!({"dataset": "tank/data/pg"}));
    assert_eq!(
        result(&r)["keys"][0],
        json!({"kind": "project", "name": "web", "mode": "ex"})
    );
}

#[test]
fn an_unmounted_dataset_holding_a_projects_root_is_projects_unknown() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    let td = fx.td();
    let cases = |mp: &str, canmount: &str| {
        vec![
            ok(
                "list -Hp -t filesystem,volume -r -o name -- tank/apps/all",
                "tank/apps/all\n",
            ),
            mount_props_of("tank/apps/all", mp, canmount),
        ]
    };
    rewrite_script(&fx, &cases(&format!("{td}/apps"), "on"));
    fx.mounts(&[]);
    let r = fx.call("zfs.destroy_keys", json!({"dataset": "tank/apps/all"}));
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "projects_unknown");
    assert_eq!(data(&r, "dataset"), "tank/apps/all");
    assert_eq!(data(&r, "root"), "apps");

    // Mounted above the root, with another filesystem mounted between (at
    // the root itself): the root is not this dataset's.
    rewrite_script(&fx, &cases(&td, "on"));
    let r = fx.call("zfs.destroy_keys", json!({"dataset": "tank/apps/all"}));
    assert_eq!(data(&r, "reason"), "projects_unknown", "{r}");
    fx.mounts(&[(
        "tank/other",
        &format!("{td}/apps"),
        DevId {
            major: 0,
            minor: 4242,
        },
    )]);
    let r = fx.call("zfs.destroy_keys", json!({"dataset": "tank/apps/all"}));
    assert_eq!(result(&r)["keys"].as_array().unwrap().len(), 3, "{r}");

    // canmount=off never mounts anything there.
    rewrite_script(&fx, &cases(&format!("{td}/apps"), "off"));
    fx.mounts(&[]);
    let r = fx.call("zfs.destroy_keys", json!({"dataset": "tank/apps/all"}));
    assert_eq!(result(&r)["keys"].as_array().unwrap().len(), 3, "{r}");

    // A pool root and a blocked dataset are refused as destroy refuses them.
    let r = fx.call("zfs.destroy_keys", json!({"dataset": "tank"}));
    assert_eq!(data(&r, "rule"), "pool_root");
    let r = fx.call("zfs.destroy_keys", json!({"dataset": "tank/data/blocked"}));
    assert_eq!(data(&r, "rule"), "block_datasets");
}

#[test]
fn a_truncated_holder_scan_says_so() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    fx.mounts(&[("tank/data", &format!("{}/data", fx.td()), fx.dev)]);
    for pid in [100, 200, 300] {
        fake_pid(&fx, pid, Some("proc/self/ns/mnt"), &fx.path("data"), "w");
    }
    let proc = ProcRoot::open(&fx.env.proc_base).unwrap();
    let all =
        crate::zfs::holders::scan(&proc, &ds("tank/data"), &[], None, OnRefusal::Fail).unwrap();
    assert!(!all.truncated);
    assert_eq!(all.holders.len(), 3);
    let cut =
        crate::zfs::holders::scan_bounded(&proc, &ds("tank/data"), &[], None, OnRefusal::Fail, 2)
            .unwrap();
    assert!(cut.truncated);
    assert_eq!(cut.holders.len(), 2);
    // The bound is far above a real node's process count.
    const { assert!(crate::zfs::holders::MAX_PIDS >= 1 << 20) };
}

// ---------------------------------------------------------------------------
// helper_integrity on dataset ops, and the admin's relaxations (H5.5-H5.9)
// ---------------------------------------------------------------------------

/// `tank/data/x` mounts at `mp` by its property.
fn mounted_at(mp: &str) -> Case {
    ok(
        "get -Hp -o name,property,value -- mountpoint,canmount tank/data/x",
        &format!("tank/data/x\tmountpoint\t{mp}\ntank/data/x\tcanmount\ton\n"),
    )
}

/// An op that changes what a dataset holds is refused, for every role,
/// when the dataset mounts where the helper's own files are: by its
/// property, or by a live mount (a `legacy` one) in the host's table. A
/// property change is one only for the properties that move or expose the
/// mount (`mountpoint`, `canmount`, `readonly`, `sharenfs`).
#[test]
fn dataset_ops_on_a_mount_of_the_helpers_files_are_refused() {
    let snap = "tank/data/x@pre-a-20260101T000000";
    let ops = || {
        [
            (
                "zfs.set",
                json!({"dataset": "tank/data/x", "prop": "readonly", "value": "on"}),
            ),
            (
                "zfs.set",
                json!({"dataset": "tank/data/x", "prop": "canmount", "value": "off"}),
            ),
            (
                "zfs.set",
                json!({"dataset": "tank/data/x", "prop": "sharenfs",
                       "value": "rw=10.0.0.5"}),
            ),
            (
                "zfs.inherit",
                json!({"dataset": "tank/data/x", "prop": "mountpoint"}),
            ),
            (
                "zfs.inherit",
                json!({"dataset": "tank/data/x", "prop": "readonly"}),
            ),
            ("zfs.rollback", json!({"snapshot": snap})),
            (
                "zfs.destroy",
                json!({"dataset": "tank/data/x", "dry_run": true}),
            ),
        ]
    };
    for mp in ["/var/lib", "/", "/etc/hlctrl", "/var/lib/hlctrl-priv/sub"] {
        let Some(fx) = Fx::new(vec![mounted_at(mp)]) else {
            return;
        };
        for (method, params) in ops() {
            // The admin-only properties are refused to a tenant before the
            // mount is looked at; an admin meets helper_integrity.
            let r = fx.call(method, params.clone());
            assert_eq!(kind(&r), "denied", "{mp} {method} {params}: {r}");
            assert_eq!(data(&r, "rule"), "helper_integrity", "{mp} {method}");
            let tenant = as_tenant(params.clone());
            if params["prop"] == "sharenfs" || params.get("prop").is_none() {
                let r = fx.call(method, tenant.clone());
                assert_eq!(kind(&r), "denied", "{mp} {method} {tenant}: {r}");
                assert_eq!(data(&r, "rule"), "helper_integrity", "{mp} {method}");
            } else {
                let r = fx.call(method, tenant.clone());
                assert!(r.get("error").is_some(), "{mp} {method} {tenant}: {r}");
            }
        }
        for verb in ["set", "inherit", "rollback", "destroy"] {
            assert!(!fx.ran(verb), "{mp}: {verb} ran: {:?}", fx.argvs());
        }
        // An unmount in a destroy session too.
        let mut c = fx.conn();
        assert!(c.session(DESTROY_KEYS).get("result").is_some());
        let r = c.call("zfs.unmount", json!({"dataset": "tank/data/x"}));
        assert_eq!(data(&r, "rule"), "helper_integrity", "{mp}: {r}");
        assert!(!fx.ran("unmount"));
    }
    // A legacy mount, seen in the mount table only.
    let Some(fx) = Fx::new(vec![mounted_at("legacy")]) else {
        return;
    };
    fx.mounts(&[("tank/data/x", "/etc", fx.dev)]);
    for (method, params) in ops() {
        let r = fx.call(method, params);
        assert_eq!(data(&r, "rule"), "helper_integrity", "{method}: {r}");
    }
    // LOW-Z: a tuning property on a tree mounted at the helper's files (a
    // ZFS-on-root `rpool` holding `/`) is not refused, for either role,
    // and the mount is not even looked up.
    for (method, params, argv) in [
        (
            "zfs.set",
            json!({"dataset": "tank/data/x", "prop": "atime", "value": "off"}),
            "set -- atime=off tank/data/x",
        ),
        (
            "zfs.set",
            json!({"dataset": "tank/data/x", "prop": "compression", "value": "zstd"}),
            "set -- compression=zstd tank/data/x",
        ),
        (
            "zfs.inherit",
            json!({"dataset": "tank/data/x", "prop": "atime"}),
            "inherit -- atime tank/data/x",
        ),
    ] {
        let prop = params["prop"].as_str().unwrap();
        let Some(fx) = Fx::new(vec![
            mounted_at("/"),
            ok(argv, ""),
            ok(
                &format!("get -Hp -o property,value,source -- {prop} tank/data/x"),
                &format!("{prop}\ton\tdefault\n"),
            ),
        ]) else {
            return;
        };
        fx.mounts(&[("tank/data/x", "/", fx.dev)]);
        for params in [params.clone(), as_tenant(params.clone())] {
            let r = fx.call(method, params.clone());
            assert!(r.get("result").is_some(), "{method} {params}: {r}");
        }
    }
    // A dataset mounted elsewhere is judged as before.
    let Some(fx) = Fx::new(vec![
        mounted_at("/srv/media"),
        ok("set -- atime=off tank/data/x", ""),
        ok(
            "get -Hp -o property,value,source -- atime tank/data/x",
            "atime\ton\tdefault\n",
        ),
    ]) else {
        return;
    };
    let r = fx.call(
        "zfs.set",
        json!({"dataset": "tank/data/x", "prop": "atime", "value": "off"}),
    );
    assert!(r.get("result").is_some(), "{r}");
}

/// An admin sets the properties a tenant may not, behind the approval its
/// tools ask: the reserved retention namespace (`dredge:` by default), the admin-only natives, a wider
/// `sharenfs`. A mountpoint still lands beneath a policy root, empty.
#[test]
fn an_admin_sets_reserved_and_admin_only_properties() {
    let get = |prop: &str, value: &str| {
        ok(
            &format!("get -Hp -o property,value,source -- {prop} tank/data"),
            &format!("{prop}\t{value}\tlocal\n"),
        )
    };
    let Some(fx) = Fx::new(vec![
        get("dredge:ttl", "-"),
        get("readonly", "off"),
        get("sharenfs", "off"),
        get("snapdir", "hidden"),
        get("mountpoint", "/old"),
        ok("set -- dredge:ttl=30d tank/data", ""),
        ok("inherit -- dredge:ttl tank/data", ""),
        ok("set -- readonly=on tank/data", ""),
        ok("set -- sharenfs=on tank/data", ""),
        ok(
            "set -- sharenfs=rw=*.lan:@fd00::/8,ro=10.0.0.0/0 tank/data",
            "",
        ),
        ok("set -- snapdir=visible tank/data", ""),
    ]) else {
        return;
    };
    let td = fx.td();
    let mp_in_root = format!("{td}/data/new");
    std::fs::create_dir_all(&mp_in_root).unwrap();
    for (prop, value) in [
        ("dredge:ttl", "30d"),
        ("readonly", "on"),
        ("sharenfs", "on"),
        ("sharenfs", "rw=*.lan:@fd00::/8,ro=10.0.0.0/0"),
        ("snapdir", "visible"),
    ] {
        let r = fx.call(
            "zfs.set",
            json!({"dataset": "tank/data", "prop": prop, "value": value}),
        );
        assert!(r.get("result").is_some(), "{prop}={value}: {r}");
        let set = ["set", "--", &format!("{prop}={value}"), "tank/data"];
        assert!(fx.argvs().iter().any(|a| a == &set), "{:?}", fx.argvs());
        // The same value is refused to a tenant.
        let r = fx.call(
            "zfs.set",
            as_tenant(json!({"dataset": "tank/data", "prop": prop, "value": value})),
        );
        assert!(r.get("error").is_some(), "tenant {prop}={value}: {r}");
    }
    let r = fx.call(
        "zfs.inherit",
        json!({"dataset": "tank/data", "prop": "dredge:ttl"}),
    );
    assert!(r.get("result").is_some(), "{r}");
    // A retention that is not a TTL is refused, for an admin too.
    let r = fx.call(
        "zfs.set",
        json!({"dataset": "tank/data", "prop": "dredge:ttl", "value": "1 second"}),
    );
    assert_eq!(kind(&r), "schema", "{r}");
    // A mountpoint beneath a root reaches `zfs set` (the fake has no answer
    // for the tempdir path, so the run itself fails); outside every root it
    // is refused before `zfs` runs.
    fx.call(
        "zfs.set",
        json!({"dataset": "tank/data", "prop": "mountpoint", "value": mp_in_root}),
    );
    assert_eq!(
        fx.argvs().last().unwrap(),
        &[
            "set",
            "--",
            &format!("mountpoint={mp_in_root}"),
            "tank/data"
        ]
    );
    let runs = fx.argvs().len();
    for outside in ["/etc/x", "/x"] {
        let r = fx.call(
            "zfs.set",
            json!({"dataset": "tank/data", "prop": "mountpoint", "value": outside}),
        );
        assert_eq!(kind(&r), "denied", "{outside}: {r}");
    }
    assert!(
        !fx.argvs()[runs..]
            .iter()
            .any(|a| a.first().is_some_and(|v| v == "set")),
        "{:?}",
        fx.argvs()
    );
    // A mountpoint over a non-empty directory hides it: refused.
    std::fs::create_dir_all(fx.path("data/busy")).unwrap();
    std::fs::write(fx.path("data/busy/f"), b"x").unwrap();
    let r = fx.call(
        "zfs.set",
        json!({"dataset": "tank/data", "prop": "mountpoint", "value": format!("{td}/data/busy")}),
    );
    assert_eq!(data(&r, "reason"), "mountpoint_not_empty", "{r}");
    // A sharenfs value outside the option set is refused for an admin too.
    for bad in ["rw=a b", "rw=host,evil=1", "rw=\"x\""] {
        let r = fx.call(
            "zfs.set",
            json!({"dataset": "tank/data", "prop": "sharenfs", "value": bad}),
        );
        assert_eq!(kind(&r), "schema", "{bad}: {r}");
    }
}

/// An admin rolls back to, and destroys, any snapshot; a tenant only a
/// `pre-*` one (H5.8, H5.9).
#[test]
fn an_admin_rolls_back_to_and_destroys_any_snapshot() {
    let manual = "tank/data@manual";
    let row = "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg --";
    let Some(fx) = Fx::new(vec![
        ok(
            SNAPS_DATA,
            &format!("{manual}\t0\t-\t1\t10\ntank/data@daily\t0\t-\t2\t20\n"),
        ),
        ok(
            "list -Hp -t bookmark -o name,createtxg -d 1 -- tank/data",
            "",
        ),
        ok(&format!("rollback -r -- {manual}"), ""),
        ok(
            &format!("{row} {manual}"),
            &format!("{manual}\t0\t-\t1\t10\n"),
        ),
        ok(&format!("destroy -- {manual}"), ""),
    ]) else {
        return;
    };
    fx.mounts(&[]);
    let r = fx.call(
        "zfs.rollback",
        as_tenant(json!({"snapshot": manual, "destroy_later": ["tank/data@daily"]})),
    );
    assert_eq!(kind(&r), "schema", "{r}");
    let r = fx.call(
        "zfs.rollback",
        json!({"snapshot": manual, "destroy_later": ["tank/data@daily"]}),
    );
    assert_eq!(result(&r)["destroyed"], json!(["tank/data@daily"]));
    assert_eq!(
        fx.argvs().last().unwrap(),
        &["rollback", "-r", "--", manual]
    );

    let r = fx.call(
        "zfs.destroy_snapshot",
        as_tenant(json!({"snapshot": manual})),
    );
    assert_eq!(kind(&r), "schema", "{r}");
    let r = fx.call("zfs.destroy_snapshot", json!({"snapshot": manual}));
    assert_eq!(result(&r), &json!({}));
    assert_eq!(fx.argvs().last().unwrap(), &["destroy", "--", manual]);
}

// ---------------------------------------------------------------------------
// zfs.rename / zfs.rename_keys
// ---------------------------------------------------------------------------

/// The fake zfs's answers for a rename of `tank/data/x` to `tank/data/y`,
/// `x` inheriting its mountpoint from `tank/data` at `<td>/data`.
fn rename_cases(td: &str) -> Vec<Case> {
    vec![
        ok(
            "list -Hp -t filesystem,volume -r -o name -- tank/data/x",
            "tank/data/x\n",
        ),
        absent("tank/data/y"),
        ok(&exists_argv("tank/data"), "tank/data\n"),
        ok(&exists_argv("tank/data/z"), "tank/data/z\n"),
        ok(
            "get -Hp -o property,value,source -- mountpoint tank/data/x",
            &format!("mountpoint\t{td}/data/x\tinherited from tank/data\n"),
        ),
        ok(
            "get -Hp -o property,value,source -- type,mountpoint tank/data",
            &format!("type\tfilesystem\t-\nmountpoint\t{td}/data\tlocal\n"),
        ),
        ok("rename -- tank/data/x tank/data/y", ""),
        ok(
            "get -Hp -o property,value,source -- mountpoint tank/data/y",
            &format!("mountpoint\t{td}/data/y\tinherited from tank/data\n"),
        ),
    ]
}

const RENAME_KEYS: &[(&str, &str, &str)] = &[
    ("dataset", "tank", "sh"),
    ("dataset", "tank/data", "sh"),
    ("dataset", "tank/data/x", "ex"),
    ("dataset", "tank/data/y", "ex"),
];

fn renaming(fx: &Fx) {
    rewrite_script(fx, &rename_cases(&fx.td()));
    fx.mounts(&[]);
}

#[test]
fn rename_runs_only_in_a_session_holding_its_keys() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    renaming(&fx);
    let params = json!({"from": "tank/data/x", "to": "tank/data/y"});
    let r = fx.call("zfs.rename_keys", params.clone());
    let keys: Vec<(String, String, String)> = result(&r)["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            (
                k["kind"].as_str().unwrap().to_string(),
                k["name"].as_str().unwrap().to_string(),
                k["mode"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want: Vec<(String, String, String)> = RENAME_KEYS
        .iter()
        .map(|(a, b, c)| ((*a).to_string(), (*b).to_string(), (*c).to_string()))
        .collect();
    assert_eq!(keys, want);

    let r = fx.call("zfs.rename", params.clone());
    assert_eq!(kind(&r), "lock_violation");
    assert_eq!(data(&r, "reason"), "not_held");
    assert!(!fx.ran("rename"));

    // A session missing the new name: not_held.
    let mut c = fx.conn();
    assert!(c.session(&RENAME_KEYS[..3]).get("result").is_some());
    let r = c.call("zfs.rename", params.clone());
    assert_eq!(data(&r, "reason"), "not_held");
    drop(c);

    let mut c = fx.conn();
    assert!(c.session(RENAME_KEYS).get("result").is_some());
    let r = c.call("zfs.rename", params);
    let td = fx.td();
    assert_eq!(
        result(&r),
        &json!({
            "from": "tank/data/x",
            "to": "tank/data/y",
            "mountpoint_before": format!("{td}/data/x"),
            "mountpoint_after": format!("{td}/data/y"),
        })
    );
    assert!(
        fx.argvs()
            .iter()
            .any(|a| a == &["rename", "--", "tank/data/x", "tank/data/y"])
    );
}

#[test]
fn rename_refusals() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    renaming(&fx);
    let call = |from: &str, to: &str| fx.call("zfs.rename_keys", json!({"from": from, "to": to}));
    let rule = |r: &Value| data(r, "rule").as_str().unwrap_or_default().to_string();
    // A tenant is refused before anything is read.
    let r = fx.call(
        "zfs.rename_keys",
        as_tenant(json!({"from": "tank/data/x", "to": "tank/data/y"})),
    );
    assert_eq!(rule(&r), "admin_only");
    let r = fx.call(
        "zfs.rename",
        as_tenant(json!({"from": "tank/data/x", "to": "tank/data/y"})),
    );
    assert_eq!(rule(&r), "admin_only");
    assert_eq!(rule(&call("tank", "tank/data/y")), "pool_root");
    assert_eq!(rule(&call("tank/data/x", "tank")), "pool_root");
    assert_eq!(kind(&call("tank/data/x", "other/data/y")), "invalid_input");
    assert_eq!(kind(&call("tank/data/x", "tank/data/x/y")), "invalid_input");
    assert_eq!(kind(&call("tank/data/x", "tank/data/x")), "invalid_input");
    assert_eq!(
        rule(&call("tank/data/x", "tank/data/blocked/y")),
        "block_datasets"
    );
    // The admin needs no `fs.allow_datasets` entry (the server asks first);
    // a block still binds.
    assert_ne!(rule(&call("tank/data/x", "tank/other/y")), "allow_datasets");
    assert_ne!(rule(&call("tank/other/x", "tank/data/y")), "allow_datasets");
    for bad in ["tank/data/*", "tank/data/y@s", "tank/data/y#b", "-x/y"] {
        assert_eq!(kind(&call("tank/data/x", bad)), "schema", "{bad}");
    }
    let r = call("tank/data/x", "tank/data/z");
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "exists");
    assert!(!fx.ran("rename"));
}

#[test]
fn rename_refuses_a_mountpoint_that_is_not_empty() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    renaming(&fx);
    std::fs::create_dir_all(fx.path("data/y")).unwrap();
    std::fs::write(fx.path("data/y/left"), "x").unwrap();
    let r = fx.call(
        "zfs.rename_keys",
        json!({"from": "tank/data/x", "to": "tank/data/y"}),
    );
    assert_eq!(kind(&r), "conflict");
    assert_eq!(data(&r, "reason"), "mountpoint_not_empty");
}

#[test]
fn rename_refuses_a_tree_another_namespace_holds() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    renaming(&fx);
    fake_pid(&fx, 200, None, Path::new("/proc"), "postgres");
    std::fs::write(
        fx.path("proc/200/mountinfo"),
        "1 0 0:77 / / rw - overlay overlay rw\n2 1 0:99 / /var/lib/pg rw - zfs tank/data/x rw\n",
    )
    .unwrap();
    let mut c = fx.conn();
    assert!(c.session(RENAME_KEYS).get("result").is_some());
    let r = c.call(
        "zfs.rename",
        json!({"from": "tank/data/x", "to": "tank/data/y"}),
    );
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(data(&r, "reason"), "held");
    assert_eq!(data(&r, "pids"), &json!([200]));
    assert!(!fx.ran("rename"));
}

/// A process that cannot be inspected may hold the tree: the rename refuses,
/// naming it, and has no way to accept it.
#[test]
fn rename_refuses_while_a_process_cannot_be_inspected() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    renaming(&fx);
    fake_pid(
        &fx,
        200,
        Some("proc/self/ns/mnt"),
        Path::new("/proc"),
        "fuse-overlayfs",
    );
    crate::zfs::test_support::refuse(&fx.path("proc/200"), "cwd");
    let mut c = fx.conn();
    assert!(c.session(RENAME_KEYS).get("result").is_some());
    let r = c.call(
        "zfs.rename",
        json!({"from": "tank/data/x", "to": "tank/data/y"}),
    );
    assert_eq!(kind(&r), "io", "{r}");
    assert_eq!(data(&r, "pid"), 200);
    assert_eq!(data(&r, "entry"), "cwd");
    assert!(!fx.ran("rename"));
}

/// A namespace that only has a copy of the mount the host's unmount removes
/// (a slave, as every systemd unit with a private namespace has) is not a
/// holder: an idle dataset renames.
#[test]
fn rename_ignores_a_namespace_copy_that_follows_the_host() {
    let Some(fx) = Fx::new(vec![]) else {
        return;
    };
    renaming(&fx);
    for pid in [200, 201] {
        fake_pid(&fx, pid, None, Path::new("/proc"), "systemd-resolve");
        std::fs::write(
            fx.path(&format!("proc/{pid}/mountinfo")),
            "1 0 0:77 / / rw master:1 - ext4 /dev/sda1 rw\n\
             2 1 0:99 / /tank/data/x rw master:5 - zfs tank/data/x rw\n",
        )
        .unwrap();
    }
    let mut c = fx.conn();
    assert!(c.session(RENAME_KEYS).get("result").is_some());
    let r = c.call(
        "zfs.rename",
        json!({"from": "tank/data/x", "to": "tank/data/y"}),
    );
    assert_eq!(result(&r)["to"], "tank/data/y", "{r}");
    assert!(fx.ran("rename"));
}

#[test]
fn snapshots_report_each_guid() {
    let Some(fx) = Fx::new(vec![ok(
        "list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg,guid -s createtxg -d 1 -- tank/data",
        "tank/data@a\t0\t-\t1\t5\t1234567890123456789\n",
    )]) else {
        return;
    };
    let r = fx.call("zfs.snapshots", json!({"root": "tank/data"}));
    assert_eq!(
        result(&r)["snapshots"][0]["guid"],
        json!(1_234_567_890_123_456_789_u64)
    );
}
