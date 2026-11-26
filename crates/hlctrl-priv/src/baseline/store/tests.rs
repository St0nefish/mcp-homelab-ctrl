//! The store's refusals and its atomic replace, against a temp directory.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::*;
use crate::baseline::item::Item;
use crate::baseline::{Record, ServiceRecord};
use crate::lock::{KeySet, LockDirs, LockScope, Locker, Owner};
use crate::proto::docker_ops::BaselineOrigin;
use crate::proto::ops::LockMode;

struct Fx {
    _t: tempfile::TempDir,
    _locks: tempfile::TempDir,
    root: PathBuf,
    locker: Locker,
}

fn fx() -> Option<Fx> {
    let t = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(t.path()).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let locks = crate::test_tmpfs::tmpfs_tempdir();
    for d in ["locks", "holders"] {
        std::fs::create_dir(locks.path().join(d)).unwrap();
        std::fs::set_permissions(locks.path().join(d), std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }
    let dirs = LockDirs::new(locks.path().join("locks"), locks.path().join("holders"));
    if let Err(e) = dirs.check() {
        crate::test_require::skip(format!("the lock directory is not on tmpfs: {e}"));
        return None;
    }
    Some(Fx {
        _t: t,
        _locks: locks,
        root,
        locker: Locker::new(dirs),
    })
}

impl Fx {
    fn scope(&self, dir: &str, mode: LockMode) -> LockScope {
        let keys = KeySet::project(&LockName::parse(dir).unwrap(), mode);
        self.locker
            .acquire(
                &keys,
                Duration::from_secs(1),
                Owner {
                    peer_uid: 1,
                    holder: None,
                },
            )
            .unwrap()
    }

    fn store(&self) -> BaselineStore {
        BaselineStore::at(self.root.join("state/baseline")).unwrap()
    }
}

fn key(name: &str) -> BaselineKey {
    BaselineKey::new(
        ProjectName::parse(name).unwrap(),
        LockName::parse(name).unwrap(),
    )
}

fn record(project: &str, network: &str) -> Record {
    let mut r =
        crate::baseline::seed_record(project, Default::default(), None, &Default::default());
    r.origin = BaselineOrigin::AdminRun;
    r.updated = "2026-11-07T00:00:00Z".into();
    r.services.insert(
        "web".into(),
        ServiceRecord {
            items: [Item::Network {
                name: network.into(),
            }]
            .into(),
            ..ServiceRecord::default()
        },
    );
    r
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

/// A write creates the directory (and its parent) at 0700 and the record at
/// 0600; a read gets it back; a second write replaces it whole and leaves no
/// temp file.
#[test]
fn a_write_creates_the_directory_and_replaces_the_record_atomically() {
    let Some(fx) = fx() else { return };
    let store = fx.store();
    let scope = fx.scope("app", LockMode::Ex);
    let lock = scope
        .exclusive_project_lock(&LockName::parse("app").unwrap())
        .unwrap();
    assert_eq!(
        store.read(lock.shared(), &key("app")).unwrap(),
        Stored::Missing
    );
    assert!(!fx.root.join("state").exists(), "a read creates nothing");

    store
        .write(&lock, &key("app"), &record("app", "a"))
        .unwrap();
    let dir = fx.root.join("state/baseline");
    assert_eq!(mode(&fx.root.join("state")), 0o700);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("app.json")), 0o600);
    assert_eq!(
        store.read(lock.shared(), &key("app")).unwrap(),
        Stored::Record(record("app", "a"))
    );

    store
        .write(&lock, &key("app"), &record("app", "b"))
        .unwrap();
    assert_eq!(
        store.read_snapshot(&key("app")).unwrap(),
        Stored::Record(record("app", "b"))
    );
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["app.json"]);
}

/// A write needs the project's EX token: a SH scope cannot make one, and a
/// token of another project, or a record of another project, is refused.
#[test]
fn a_write_needs_this_projects_exclusive_lock() {
    let Some(fx) = fx() else { return };
    let store = fx.store();
    let sh = fx.scope("app", LockMode::Sh);
    assert!(
        sh.exclusive_project_lock(&LockName::parse("app").unwrap())
            .is_none()
    );
    assert!(sh.project_lock(&LockName::parse("app").unwrap()).is_some());
    assert!(sh.project_lock(&LockName::parse("db").unwrap()).is_none());
    drop(sh);
    let ex = fx.scope("db", LockMode::Ex);
    let lock = ex
        .exclusive_project_lock(&LockName::parse("db").unwrap())
        .unwrap();
    let e = store
        .write(&lock, &key("app"), &record("app", "a"))
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Internal, "{e:?}");
    let e = store
        .write(&lock, &key("db"), &record("app", "a"))
        .unwrap_err();
    assert_eq!(e.kind, ErrorKind::Internal, "{e:?}");
    let e = store.read(lock.shared(), &key("app")).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Internal, "{e:?}");
}

/// A group- or world-writable directory, a symlink on the way to it, or a
/// file in its place is untrusted: every read and write is refused.
#[test]
fn an_untrusted_directory_is_refused() {
    let Some(fx) = fx() else { return };
    let scope = fx.scope("app", LockMode::Ex);
    let lock = scope
        .exclusive_project_lock(&LockName::parse("app").unwrap())
        .unwrap();
    let rule = |e: HelperError| {
        assert_eq!(e.kind, ErrorKind::Denied, "{e:?}");
        e.data["rule"].as_str().unwrap_or_default().to_string()
    };

    let open = fx.root.join("open");
    std::fs::create_dir(&open).unwrap();
    for m in [0o770, 0o702] {
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(m)).unwrap();
        let store = BaselineStore::at(&open).unwrap();
        assert_eq!(
            rule(store.read(lock.shared(), &key("app")).unwrap_err()),
            "baseline_dir_untrusted"
        );
        assert_eq!(
            rule(
                store
                    .write(&lock, &key("app"), &record("app", "a"))
                    .unwrap_err()
            ),
            "baseline_dir_untrusted"
        );
    }

    let real = fx.root.join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&real, fx.root.join("link")).unwrap();
    for p in [fx.root.join("link"), fx.root.join("link/sub")] {
        let store = BaselineStore::at(&p).unwrap();
        assert_eq!(
            rule(
                store
                    .write(&lock, &key("app"), &record("app", "a"))
                    .unwrap_err()
            ),
            "baseline_dir_untrusted",
            "{p:?}"
        );
    }
    assert!(!real.join("sub").exists());

    std::fs::write(fx.root.join("file"), "x").unwrap();
    let store = BaselineStore::at(fx.root.join("file")).unwrap();
    assert_eq!(
        rule(store.read(lock.shared(), &key("app")).unwrap_err()),
        "baseline_dir_untrusted"
    );
}

/// A record of another version, of another project, that does not parse,
/// that is too large, or that is a symlink is unreadable: a tenant is
/// refused (`baseline_unreadable`), an admin run overwrites it.
#[test]
fn an_unreadable_record_refuses_a_tenant_and_yields_to_an_admin() {
    let Some(fx) = fx() else { return };
    let store = fx.store();
    let scope = fx.scope("app", LockMode::Ex);
    let lock = scope
        .exclusive_project_lock(&LockName::parse("app").unwrap())
        .unwrap();
    store
        .write(&lock, &key("app"), &record("app", "a"))
        .unwrap();
    let file = fx.root.join("state/baseline/app.json");
    let good = std::fs::read_to_string(&file).unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
    v["version"] = 2.into();
    let v2 = v.to_string();
    v["version"] = 1.into();
    v["project"] = "db".into();
    let other = v.to_string();
    let big = format!("{{\"version\":1,\"pad\":\"{}\"}}", "x".repeat(1024 * 1024));
    for (body, why) in [
        (v2.as_str(), "version is 2"),
        (other.as_str(), "names project"),
        ("{\"version\":1,\"project\":\"app\"}", "does not parse"),
        ("not json", "not JSON"),
        ("{}", "no version"),
        (big.as_str(), "over"),
    ] {
        std::fs::write(&file, body).unwrap();
        let got = store.read(lock.shared(), &key("app")).unwrap();
        match &got {
            Stored::Unreadable(w) => assert!(w.contains(why), "{w} / {why}"),
            other => panic!("{why}: {other:?}"),
        }
        let e = got
            .clone()
            .for_tenant(&ProjectName::parse("app").unwrap())
            .unwrap_err();
        assert_eq!(e.kind, ErrorKind::Conflict);
        assert_eq!(e.data["reason"], "baseline_unreadable");
        assert_eq!(got.for_admin(), None);
    }
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(fx.root.join("elsewhere"), &file).unwrap();
    assert!(matches!(
        store.read(lock.shared(), &key("app")).unwrap(),
        Stored::Unreadable(_)
    ));
    // The admin's write replaces whatever was there.
    store
        .write(&lock, &key("app"), &record("app", "c"))
        .unwrap();
    assert_eq!(
        store.read(lock.shared(), &key("app")).unwrap(),
        Stored::Record(record("app", "c"))
    );
}

/// A record over the cap is not written.
#[test]
fn a_record_over_the_cap_is_not_written() {
    let Some(fx) = fx() else { return };
    let store = fx.store();
    let scope = fx.scope("app", LockMode::Ex);
    let lock = scope
        .exclusive_project_lock(&LockName::parse("app").unwrap())
        .unwrap();
    let mut r = record("app", "a");
    for i in 0..40_000 {
        r.services
            .get_mut("web")
            .unwrap()
            .items
            .insert(Item::Network {
                name: format!("network-with-a-long-name-{i}"),
            });
    }
    let e = store.write(&lock, &key("app"), &r).unwrap_err();
    assert_eq!(e.kind, ErrorKind::LimitExceeded, "{e:?}");
    assert_eq!(
        store.read(lock.shared(), &key("app")).unwrap(),
        Stored::Missing
    );
}

/// `remove` deletes the record (readable or not) under the project's EX
/// lock and reports whether there was one; a repeat, and a store whose
/// directory does not exist, find none. Another project's record and the
/// directory stay; another project's lock is refused.
#[test]
fn a_remove_deletes_only_this_projects_record_and_is_idempotent() {
    let Some(fx) = fx() else { return };
    let store = fx.store();
    let scope = fx.scope("app", LockMode::Ex);
    let lock = scope
        .exclusive_project_lock(&LockName::parse("app").unwrap())
        .unwrap();
    assert!(
        !store.remove(&lock, &key("app")).unwrap(),
        "no directory yet: nothing to remove"
    );

    store
        .write(&lock, &key("app"), &record("app", "a"))
        .unwrap();
    // A record under another name, written under its own lock.
    {
        let other = fx.scope("db", LockMode::Ex);
        let l = other
            .exclusive_project_lock(&LockName::parse("db").unwrap())
            .unwrap();
        store.write(&l, &key("db"), &record("db", "a")).unwrap();
    }
    assert!(store.remove(&lock, &key("app")).unwrap());
    assert_eq!(
        store.read(lock.shared(), &key("app")).unwrap(),
        Stored::Missing
    );
    assert!(!store.remove(&lock, &key("app")).unwrap(), "a repeat");
    let dir = fx.root.join("state/baseline");
    assert!(dir.join("db.json").is_file());

    // An unreadable record is removed all the same.
    std::fs::write(dir.join("app.json"), b"not json").unwrap();
    assert!(store.remove(&lock, &key("app")).unwrap());
    assert!(!dir.join("app.json").exists());

    // The lock must be the key's directory.
    let e = store.remove(&lock, &key("db")).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Internal, "{e:?}");
}
