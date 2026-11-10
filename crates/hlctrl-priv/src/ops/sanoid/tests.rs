//! The `sanoid.*` ops through the real server, with a fake `sanoid` (a
//! `/bin/sh` script that logs its argv and judges the candidate file) through
//! the `cfg(test)`-only `Programs::for_tests`, and lock directories on
//! `/dev/shm` (tmpfs).

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use serde_json::{Value, json};

use super::{LOCK_NAME, SanoidEnv, register_with};
use crate::compose::project::ComposeProjectResolver;
use crate::exec::{Program, Programs};
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::Roots;
use crate::lock::{LockDirs, Locker};
use crate::ops::{Runtime, RuntimePolicySource};
use crate::policy::load::parse_policy;
use crate::proto::ops::{Features, Platform};
use crate::proto::stream::Sha256Hex;
use crate::proto::wire::Request;
use crate::server::{Dispatcher, NoLog, Server, StaticHost, peer_cred};

const CONF: &str = "\
# box4
[tank/media]
use_template = production
recursive = yes

[tank/media/scratch]
autosnap = no

[template_production]
autosnap = yes
autoprune = yes
hourly = 36
";

const DEFAULTS: &str = "[template_default]\nautosnap = yes\nautoprune = yes\n";

/// The fake sanoid: logs every argv, fails (exit 255, a sanoid-like message
/// on stderr) when the candidate holds a key called `bogus`.
const FAKE: &str = r#"
if [ "$1" = --version ]; then
  if [ -f "@VER@" ]; then cat "@VER@"; else echo "sanoid version 2.3.0"; fi
  exit 0
fi
printf '%s\037' "$@" >> "@LOG@"; printf '\n' >> "@LOG@"
if grep -q '^bogus' "$2/sanoid.conf"; then
  echo "FATAL ERROR: I don't understand the setting bogus you've set in [x] in $2/sanoid.conf." >&2
  exit 255
fi
exit 0
"#;

struct Fx {
    dir: tempfile::TempDir,
    _shm: tempfile::TempDir,
    env: Arc<SanoidEnv>,
    locker: Locker,
}

fn own_uid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

impl Fx {
    fn new() -> Option<Fx> {
        Self::build(true, Platform::Debian)
    }

    fn build(with_policy: bool, platform: Platform) -> Option<Fx> {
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
        std::fs::create_dir_all(t.join("etc/sanoid")).unwrap();
        std::fs::create_dir_all(t.join("bin")).unwrap();
        std::fs::set_permissions(t.join("etc/sanoid"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::write(t.join("etc/sanoid/sanoid.conf"), CONF).unwrap();
        std::fs::set_permissions(
            t.join("etc/sanoid/sanoid.conf"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        std::fs::write(t.join("etc/sanoid/sanoid.defaults.conf"), DEFAULTS).unwrap();
        // The runtime directory beside the lock directories.
        std::fs::create_dir_all(shm.path().join("locks")).unwrap();
        std::fs::create_dir_all(shm.path().join("holders")).unwrap();
        std::fs::set_permissions(shm.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        crate::exec::testing::write_script(
            &t.join("bin/sanoid"),
            &format!(
                "#!/bin/sh\n{}\n",
                FAKE.replace("@LOG@", &t.join("bin/argv.log").display().to_string())
                    .replace("@VER@", &t.join("bin/version").display().to_string())
            ),
        );
        let td = t.display();
        let sanoid = if with_policy {
            format!("sanoid:\n  config: \"{td}/etc/sanoid/sanoid.conf\"\n")
        } else {
            String::new()
        };
        let yaml = format!(
            "version: 1\npeer_uid: {uid}\nfs:\n  allow_datasets: [\"tank/**\"]\n  block_datasets: [\"tank/secret\"]\n{sanoid}"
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
        if dirs.check().is_err() {
            crate::test_require::skip("the lock directories fail the tmpfs check");
            return None;
        }
        let locker = Locker::new(dirs);
        let bin = t.join("bin/sanoid").display().to_string();
        let programs = Programs::for_tests(platform, &[(Program::Sanoid, bin.as_str())]);
        let rt = Arc::new(Runtime {
            policy,
            digest: "sha256:test".to_string(),
            policy_path: "/etc/hlctrl/policy.yaml".to_string(),
            roots,
            accounts: AccountDb::system(),
            projects: Box::new(ComposeProjectResolver::new(Arc::new(Programs::none(
                Platform::Debian,
            )))),
            locker: locker.clone(),
            programs: Arc::new(programs),
            baseline: crate::baseline::store::BaselineStore::system(),
        });
        let env = Arc::new(SanoidEnv {
            rt,
            limits: crate::exec::CaptureLimits {
                timeout: std::time::Duration::from_secs(20),
                kill_grace: std::time::Duration::from_millis(200),
                drain_grace: std::time::Duration::from_millis(200),
                ..crate::exec::CaptureLimits::default()
            },
        });
        Some(Fx {
            dir,
            _shm: shm,
            env,
            locker,
        })
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn conf(&self) -> String {
        std::fs::read_to_string(self.path("etc/sanoid/sanoid.conf")).unwrap()
    }

    fn sha(&self) -> String {
        Sha256Hex::of(self.conf().as_bytes()).to_string()
    }

    fn server(&self) -> Server {
        let mut d = Dispatcher::new();
        register_with(&mut d, &self.env);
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

    fn call(&self, method: &str, params: Value) -> Value {
        let server = self.server();
        let (mut client, srv) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            let write = srv.try_clone().unwrap();
            server.serve(srv, write);
        });
        let line = Request {
            id: 1,
            method: method.into(),
            params: params.as_object().cloned(),
        }
        .to_line();
        client.write_all(&line).unwrap();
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

    fn argvs(&self) -> Vec<Vec<String>> {
        std::fs::read_to_string(self.path("bin/argv.log"))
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
}

fn kind(v: &Value) -> &str {
    v["error"]["data"]["kind"].as_str().unwrap_or("<none>")
}

fn result(v: &Value) -> &Value {
    assert!(v.get("result").is_some(), "expected a result: {v}");
    &v["result"]
}

#[test]
fn get_returns_the_parsed_file_its_sha_and_the_effective_policy() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call("sanoid.get", json!({"dataset": "tank/media/deep"}));
    let r = result(&r);
    assert_eq!(r["sha256"], fx.sha());
    assert_eq!(r["sections"].as_array().unwrap().len(), 2);
    assert_eq!(r["templates"][0]["name"], "production");
    let e = &r["effective"];
    assert_eq!(e["source"]["section"], "tank/media");
    assert_eq!(e["source"]["inherited"], true);
    assert_eq!(e["source"]["recursive"], "yes");
    assert_eq!(e["autosnap"], true);
    assert_eq!(e["template_chain"][0], "production");
    // No dataset: no effective block.
    let r = fx.call("sanoid.get", json!({}));
    assert!(result(&r).get("effective").is_none());
    // A blocked dataset is refused.
    let r = fx.call("sanoid.get", json!({"dataset": "tank/secret"}));
    assert_eq!(kind(&r), "denied");
}

#[test]
fn without_the_policy_section_every_op_is_denied() {
    let Some(fx) = Fx::build(false, Platform::Debian) else {
        return;
    };
    for (m, p) in [
        ("sanoid.get", json!({})),
        (
            "sanoid.set",
            json!({"dataset": "tank/a", "expected_sha256": fx.sha(), "autosnap": false}),
        ),
        (
            "sanoid.remove",
            json!({"dataset": "tank/a", "expected_sha256": fx.sha()}),
        ),
    ] {
        let r = fx.call(m, p);
        assert_eq!(kind(&r), "denied", "{m}: {r}");
        assert_eq!(r["error"]["data"]["rule"], "sanoid_not_configured");
    }
    assert!(fx.argvs().is_empty());
}

#[test]
fn nixos_is_unavailable() {
    let Some(fx) = Fx::build(true, Platform::Nixos) else {
        return;
    };
    let r = fx.call("sanoid.get", json!({}));
    assert_eq!(kind(&r), "unavailable");
    assert_eq!(r["error"]["data"]["reason"], "nixos");
}

#[test]
fn set_adds_a_section_validates_it_with_sanoid_and_keeps_owner_and_mode() {
    let Some(fx) = Fx::new() else { return };
    let before = std::fs::metadata(fx.path("etc/sanoid/sanoid.conf")).unwrap();
    let r = fx.call(
        "sanoid.set",
        json!({
            "dataset": "tank/tdarr/input",
            "expected_sha256": fx.sha(),
            "autosnap": false,
            "autoprune": false,
        }),
    );
    let out = result(&r);
    assert_eq!(out["changed"], true);
    assert_eq!(out["before"], "");
    assert_eq!(
        out["after"],
        "[tank/tdarr/input]\nautosnap = no\nautoprune = no\n"
    );
    assert_eq!(out["sha256_after"], fx.sha());
    assert_eq!(
        fx.conf(),
        format!("{CONF}\n[tank/tdarr/input]\nautosnap = no\nautoprune = no\n")
    );
    let after = std::fs::metadata(fx.path("etc/sanoid/sanoid.conf")).unwrap();
    assert_eq!(after.mode() & 0o7777, 0o640);
    assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
    // No temp file or backup is left in the directory.
    let names: Vec<String> = std::fs::read_dir(fx.path("etc/sanoid"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 2, "{names:?}");
    // sanoid ran once, over a private directory, never as `--cron`.
    let argvs = fx.argvs();
    assert_eq!(argvs.len(), 1);
    assert_eq!(argvs[0][0], "--configdir");
    assert!(argvs[0].contains(&"--readonly".to_string()));
    // Only the configuration is checked: no action, so no snapshot listing.
    assert!(!argvs[0].contains(&"--take-snapshots".to_string()));
    // The helper holds no lock afterwards.
    let r = fx.call("lock.status", json!({}));
    assert_eq!(result(&r).as_array().unwrap().len(), 0, "{r}");
}

#[test]
fn a_stale_sha_is_refused_and_nothing_runs() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call(
        "sanoid.set",
        json!({"dataset": "tank/a", "expected_sha256": "0".repeat(64), "autosnap": false}),
    );
    assert_eq!(kind(&r), "stale_read");
    assert_eq!(r["error"]["data"]["actual"], fx.sha());
    assert_eq!(fx.conf(), CONF);
    assert!(fx.argvs().is_empty());
}

#[test]
fn a_candidate_sanoid_rejects_changes_nothing_and_carries_sanoids_output() {
    let Some(fx) = Fx::new() else { return };
    // The fake rejects a key called `bogus`; a section can get one only by
    // hand, so plant it in a section this op will keep.
    let planted = format!("{CONF}\n[tank/x]\nbogus = 1\n");
    std::fs::write(fx.path("etc/sanoid/sanoid.conf"), &planted).unwrap();
    let r = fx.call(
        "sanoid.set",
        json!({"dataset": "tank/x", "expected_sha256": fx.sha(), "autosnap": false}),
    );
    assert_eq!(kind(&r), "command_failed", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "sanoid_check");
    assert_eq!(r["error"]["data"]["exit_code"], 255);
    assert!(
        r["error"]["data"]["stderr"]
            .as_str()
            .unwrap()
            .contains("bogus")
    );
    assert_eq!(fx.conf(), planted);
    let names = std::fs::read_dir(fx.path("etc/sanoid")).unwrap().count();
    assert_eq!(names, 2);
}

#[test]
fn a_sanoid_older_than_2_1_0_or_unreadable_refuses_a_mutation_and_writes_nothing() {
    for (version, reason) in [
        ("sanoid version 2.0.3\n", "sanoid_too_old"),
        ("garbage\n", "sanoid_version_unknown"),
    ] {
        let Some(fx) = Fx::new() else { return };
        std::fs::write(fx.path("bin/version"), version).unwrap();
        let r = fx.call(
            "sanoid.set",
            json!({"dataset": "tank/a", "expected_sha256": fx.sha(), "autosnap": false}),
        );
        assert_eq!(kind(&r), "unavailable", "{r}");
        assert_eq!(r["error"]["data"]["reason"], reason, "{r}");
        assert_eq!(r["error"]["data"]["minimum"], "2.1.0", "{r}");
        assert!(r["error"]["message"].as_str().unwrap().contains("2.1.0"));
        assert_eq!(fx.conf(), CONF);
        // No check ran: only the version query reached the fake.
        assert!(fx.argvs().is_empty());
    }
}

#[test]
fn an_untrusted_defaults_file_is_named_in_the_effective_note() {
    let Some(fx) = Fx::new() else { return };
    std::fs::set_permissions(
        fx.path("etc/sanoid/sanoid.defaults.conf"),
        std::fs::Permissions::from_mode(0o664),
    )
    .unwrap();
    let r = fx.call("sanoid.get", json!({"dataset": "tank/media"}));
    let notes = result(&r)["effective"]["notes"].to_string();
    assert!(notes.contains("0664"), "{notes}");
    assert!(notes.contains("sanoid.defaults.conf"), "{notes}");
    assert!(!notes.contains("could not be read"), "{notes}");
}

#[test]
fn without_sanoid_installed_set_fails_closed() {
    let Some(mut fx) = Fx::new() else { return };
    let rt = &fx.env.rt;
    let programs = Programs::none(Platform::Debian);
    let rt2 = Arc::new(Runtime {
        policy: rt.policy.clone(),
        digest: rt.digest.clone(),
        policy_path: rt.policy_path.clone(),
        roots: Roots::default(),
        accounts: AccountDb::system(),
        projects: Box::new(ComposeProjectResolver::new(Arc::new(Programs::none(
            Platform::Debian,
        )))),
        locker: fx.locker.clone(),
        programs: Arc::new(programs),
        baseline: crate::baseline::store::BaselineStore::system(),
    });
    fx.env = Arc::new(SanoidEnv {
        rt: rt2,
        limits: crate::exec::CaptureLimits::default(),
    });
    let r = fx.call(
        "sanoid.set",
        json!({"dataset": "tank/a", "expected_sha256": fx.sha(), "autosnap": false}),
    );
    assert_eq!(kind(&r), "unavailable");
    assert_eq!(fx.conf(), CONF);
}

#[test]
fn the_dataset_rules_apply_to_a_mutation() {
    let Some(fx) = Fx::new() else { return };
    for ds in ["tank/secret", "other/pool"] {
        let r = fx.call(
            "sanoid.set",
            json!({"dataset": ds, "expected_sha256": fx.sha(), "autosnap": false}),
        );
        assert_eq!(kind(&r), "denied", "{ds}: {r}");
    }
    assert!(fx.argvs().is_empty());
}

#[test]
fn a_child_of_a_zfs_recursive_section_and_zfs_over_children_are_refused() {
    let Some(fx) = Fx::new() else { return };
    let zfs = format!("{CONF}\n[tank/z]\nrecursive = zfs\nautosnap = yes\n");
    std::fs::write(fx.path("etc/sanoid/sanoid.conf"), &zfs).unwrap();
    let r = fx.call(
        "sanoid.set",
        json!({"dataset": "tank/z/child", "expected_sha256": fx.sha(), "autosnap": false}),
    );
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "zfs_recursion");
    let r = fx.call(
        "sanoid.set",
        json!({"dataset": "tank/media", "expected_sha256": fx.sha(), "recursive": "zfs"}),
    );
    assert_eq!(kind(&r), "conflict", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "zfs_recursion");
    assert_eq!(fx.conf(), zfs);
}

#[test]
fn set_rewrites_a_section_in_place_and_an_unchanged_request_writes_nothing() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call(
        "sanoid.set",
        json!({
            "dataset": "tank/media/scratch",
            "expected_sha256": fx.sha(),
            "use_template": ["production"],
            "autosnap": false,
        }),
    );
    let out = result(&r);
    assert_eq!(out["before"], "[tank/media/scratch]\nautosnap = no\n");
    assert_eq!(
        out["after"],
        "[tank/media/scratch]\nautosnap = no\nuse_template = production\n"
    );
    // The same again: unchanged, no second sanoid run.
    let runs = fx.argvs().len();
    let r = fx.call(
        "sanoid.set",
        json!({
            "dataset": "tank/media/scratch",
            "expected_sha256": fx.sha(),
            "use_template": ["production"],
            "autosnap": false,
        }),
    );
    assert_eq!(result(&r)["changed"], false);
    assert_eq!(fx.argvs().len(), runs);
    // A template that does not exist is a schema refusal.
    let r = fx.call(
        "sanoid.set",
        json!({"dataset": "tank/new", "expected_sha256": fx.sha(), "use_template": ["nope"]}),
    );
    assert_eq!(kind(&r), "schema");
}

#[test]
fn remove_deletes_one_section_and_a_missing_one_is_not_found() {
    let Some(fx) = Fx::new() else { return };
    let r = fx.call(
        "sanoid.remove",
        json!({"dataset": "tank/media/scratch", "expected_sha256": fx.sha()}),
    );
    let out = result(&r);
    assert_eq!(out["changed"], true);
    assert_eq!(out["before"], "[tank/media/scratch]\nautosnap = no\n");
    assert_eq!(out["after"], "");
    assert_eq!(
        fx.conf(),
        CONF.replace("[tank/media/scratch]\nautosnap = no\n", "")
    );
    let r = fx.call(
        "sanoid.remove",
        json!({"dataset": "tank/media/scratch", "expected_sha256": fx.sha()}),
    );
    assert_eq!(kind(&r), "not_found");
}

#[test]
fn the_edit_lock_is_a_project_key_no_project_can_have() {
    assert!(crate::proto::types::ProjectName::parse(LOCK_NAME).is_err());
    assert!(crate::proto::types::LockName::parse(LOCK_NAME).is_ok());
}
