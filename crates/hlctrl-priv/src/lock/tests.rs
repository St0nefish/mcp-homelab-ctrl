//! The process-wide held set (§9.4), re-checking (§9.3), holder records
//! (§9.1, §9.5 step 4) and lock-file safety, against real flocks.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, Mode, OFlags};

use super::file::read_hashed_name;
use super::record::{record_name, self_identity};
use super::*;
use crate::path::DatasetName;
use crate::proto::ops::{HolderTool, LockKind, LockMode, LockStatusParams};
use crate::proto::types::LockName;

struct Fx {
    _root: tempfile::TempDir,
    dirs: LockDirs,
}

impl Fx {
    /// Another process's view: its own held set and its own holder record.
    fn other(&self) -> Locker {
        let holders = self.dirs.holders.with_extension("other");
        // EEXIST when an earlier call made it.
        let _ = rustix::fs::mkdir(&holders, Mode::from_raw_mode(0o700));
        Locker::new(LockDirs::new(self.dirs.locks.clone(), holders))
    }
}

/// A private lock directory, or `None` (with a message) when the temp
/// directory is not on tmpfs, which the lock layer requires (§9.1).
fn fx() -> Option<Fx> {
    let root = crate::test_tmpfs::tmpfs_tempdir();
    let locks = root.path().join("locks");
    let holders = root.path().join("holders");
    for d in [&locks, &holders] {
        rustix::fs::mkdir(d, Mode::from_raw_mode(0o700)).unwrap();
    }
    let dirs = LockDirs::new(locks, holders);
    if let Err(e) = dirs.check() {
        assert_eq!(e.data_str("reason"), Some("locks_not_tmpfs"), "{e}");
        crate::test_require::skip(format!(
            "the temp directory is not on tmpfs ({e}); set TMPDIR to a tmpfs"
        ));
        return None;
    }
    Some(Fx { _root: root, dirs })
}

fn exists(dir: &std::path::Path, name: &str) -> bool {
    let d = file::open_dir(dir).unwrap();
    rustix::fs::statat(&d, name, AtFlags::SYMLINK_NOFOLLOW).is_ok()
}

fn read(dir: &std::path::Path, name: &str) -> Vec<u8> {
    use std::io::Read as _;
    let d = file::open_dir(dir).unwrap();
    let fd = rustix::fs::openat(&d, name, OFlags::RDONLY, Mode::empty()).unwrap();
    let mut buf = Vec::new();
    std::fs::File::from(fd).read_to_end(&mut buf).unwrap();
    buf
}

fn plant(dir: &std::path::Path, name: &str, body: &[u8]) {
    use std::io::Write as _;
    let d = file::open_dir(dir).unwrap();
    let fd = rustix::fs::openat(
        &d,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC,
        Mode::from_raw_mode(0o600),
    )
    .unwrap();
    std::fs::File::from(fd).write_all(body).unwrap();
}

fn project(name: &str) -> LockTarget {
    LockTarget::project(&LockName::parse(name).unwrap())
}

fn dataset(name: &str) -> LockTarget {
    LockTarget::dataset(&DatasetName::parse(name).unwrap())
}

fn one(t: &LockTarget, mode: LockMode) -> KeySet {
    KeySet::new().with(t.clone(), mode)
}

fn owner() -> Owner {
    Owner {
        peer_uid: 991,
        holder: None,
    }
}

fn session_owner() -> Owner {
    Owner {
        peer_uid: 991,
        holder: Some(Holder {
            tool: HolderTool::Cli,
            op: "compose.up".into(),
            reason: Some("why".into()),
        }),
    }
}

/// For a key just released: another test thread's `fork` can hold a copy of
/// the fd until its child execs (`O_CLOEXEC` closes it only at exec), so
/// allow a moment. A real leak (a missing `O_CLOEXEC`) lasts far longer.
fn take_after_release(l: &Locker, keys: &KeySet) -> Result<LockScope, HelperError> {
    l.acquire(keys, Duration::from_secs(2), owner())
}

fn take(l: &Locker, keys: &KeySet) -> Result<LockScope, HelperError> {
    l.acquire(keys, Duration::ZERO, owner())
}

// ---------------------------------------------------------------------------
// The process-wide held set
// ---------------------------------------------------------------------------

#[test]
fn overlapping_scopes_share_one_fd_per_key() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let other = fx.other();
    let web = project("web");

    let a = take(&l, &one(&web, LockMode::Ex)).unwrap();
    // A second open + flock of `web` would conflict with `a`; reuse does not.
    let b = take(
        &l,
        &one(&web, LockMode::Sh).with(dataset("tank"), LockMode::Sh),
    )
    .unwrap();
    assert_eq!(b.acquired(), &one(&dataset("tank"), LockMode::Sh));
    assert_eq!(l.held().len(), 2);

    // `b` still uses `web`, so dropping `a` does not release it.
    drop(a);
    assert_eq!(
        take(&other, &one(&web, LockMode::Sh)).err().unwrap().kind,
        ErrorKind::Locked
    );
    drop(b);
    assert!(l.held().is_empty());
    let _now = take_after_release(&other, &one(&web, LockMode::Ex)).unwrap();
}

/// A scope releases its fd without the registry, so a key can lose its last
/// fd between a scope's reading the held set and its using the key's fd. An
/// acquisition on a key another thread is releasing either reuses the fd or
/// takes the key afresh; it is never an `internal` error.
#[test]
fn acquiring_a_key_another_thread_is_releasing_never_loses_its_fd() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let key = one(&project("media"), LockMode::Ex);
    let failures = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..5_000 {
                    // The wait absorbs a forked child's copy of a just-closed
                    // fd (see `take_after_release`); it cannot hide `internal`.
                    match l.acquire(&key, Duration::from_secs(5), owner()) {
                        Ok(scope) => drop(scope),
                        Err(e) => {
                            eprintln!("{e}");
                            failures.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });
        }
    });
    assert_eq!(failures.load(Ordering::SeqCst), 0);
    assert!(l.held().is_empty());
}

#[test]
fn a_second_scope_out_of_order_is_refused() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let _a = take(&l, &one(&dataset("tank"), LockMode::Sh)).unwrap();
    let e = take(&l, &one(&project("web"), LockMode::Ex)).err().unwrap();
    assert_eq!(e.kind, ErrorKind::LockViolation);
    assert_eq!(e.data_str("reason"), Some("order"));
    // After the held set's last key, it is allowed.
    let _b = take(&l, &one(&dataset("tank/a"), LockMode::Ex)).unwrap();
}

#[test]
fn a_second_scope_cannot_upgrade_sh_to_ex() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let _a = take(&l, &one(&project("web"), LockMode::Sh)).unwrap();
    let e = take(&l, &one(&project("web"), LockMode::Ex)).err().unwrap();
    assert_eq!(e.kind, ErrorKind::LockViolation);
    assert_eq!(e.data_str("reason"), Some("mode"));
}

/// A child started through `exec` while a lock is held does not keep the
/// open file description (and so the flock) alive: lock fds are `O_CLOEXEC`,
/// and `exec` marks every fd it was not told to pass close-on-exec anyway.
#[test]
fn a_child_does_not_inherit_a_lock() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let web = one(&project("web"), LockMode::Ex);
    let scope = take(&l, &web).unwrap();
    let programs = crate::exec::testing::sh_programs();
    let cmd = crate::exec::Cmd::new(programs.get(crate::exec::Program::Zfs).unwrap())
        .lits(&["-c", "sleep 30"]);
    let child = crate::exec::testing::hold(&cmd).unwrap();
    drop(scope);
    let got = take_after_release(&fx.other(), &web);
    drop(child);
    let _scope = got.unwrap();
}

// ---------------------------------------------------------------------------
// Re-checking (§9.3)
// ---------------------------------------------------------------------------

#[test]
fn rechecked_retries_once_then_fails_locked() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let (a, b) = (project("a"), project("b"));
    // The retry re-takes keys the first attempt just released, so it gets
    // `take_after_release`'s wait: a sibling test's fork can hold the
    // released fd until its exec. Nothing else holds these keys.
    let wait = Duration::from_secs(2);

    let calls = AtomicUsize::new(0);
    let mut grows_once = || {
        Ok(if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            one(&a, LockMode::Ex)
        } else {
            one(&a, LockMode::Ex).with(b.clone(), LockMode::Ex)
        })
    };
    let s = l
        .acquire_rechecked(&mut grows_once, wait, &owner())
        .unwrap();
    assert_eq!(s.acquired().len(), 2);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    drop(s);

    let n = AtomicUsize::new(0);
    let mut always = || {
        let i = n.fetch_add(1, Ordering::SeqCst);
        let mut set = KeySet::new();
        for j in 0..=i {
            set.insert(project(&format!("g{j}")), LockMode::Ex);
        }
        Ok(set)
    };
    let e = l
        .acquire_rechecked(&mut always, wait, &owner())
        .err()
        .unwrap();
    assert_eq!(e.kind, ErrorKind::Locked);
    // Locked because the set kept growing, not because a key was busy.
    assert!(e.message.contains("kept growing"), "{e}");
    assert!(l.held().is_empty());
}

/// Both attempts share one deadline (§9.2): the retry gets only what the
/// first attempt left.
#[test]
fn rechecked_attempts_share_one_deadline() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let (a, b) = (project("a"), project("b"));
    // Two other processes.
    let _b_forever = take(&fx.other(), &one(&b, LockMode::Ex)).unwrap();
    let a_briefly = take(&fx.other(), &one(&a, LockMode::Ex)).unwrap();
    // `a` frees at RELEASE, inside the WAIT; `b` never does. One shared
    // deadline ends the call at ~WAIT. A fresh deadline for the retry could
    // not end it before RELEASE + WAIT, since sleeps only overshoot, so the
    // bound sits just under that and load can only push the pass case
    // towards it, never the fail case below it.
    const WAIT: Duration = Duration::from_millis(2000);
    const RELEASE: Duration = Duration::from_millis(1000);
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(RELEASE);
        drop(a_briefly);
    });

    let calls = AtomicUsize::new(0);
    let mut compute = || {
        Ok(if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            one(&a, LockMode::Ex)
        } else {
            one(&a, LockMode::Ex).with(b.clone(), LockMode::Ex)
        })
    };
    let started = Instant::now();
    let e = l
        .acquire_rechecked(&mut compute, WAIT, &owner())
        .err()
        .unwrap();
    let took = started.elapsed();
    releaser.join().unwrap();
    assert_eq!(e.kind, ErrorKind::Locked);
    // The retry ran: the first attempt got `a`, grew, and tried again.
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert!(took >= WAIT, "{took:?}");
    assert!(
        took < RELEASE + WAIT - Duration::from_millis(100),
        "{took:?}"
    );
}

#[test]
fn rechecked_in_a_session_grows_into_order_and_mode() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let session = l
        .acquire(
            &one(&project("m"), LockMode::Ex).with(dataset("tank"), LockMode::Sh),
            Duration::ZERO,
            session_owner(),
        )
        .unwrap();

    let calls = AtomicUsize::new(0);
    let mut into_order = || {
        Ok(if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            one(&project("m"), LockMode::Ex)
        } else {
            one(&project("m"), LockMode::Ex).with(project("a"), LockMode::Ex)
        })
    };
    let e = l
        .acquire_rechecked(&mut into_order, Duration::ZERO, &owner())
        .err()
        .unwrap();
    assert_eq!(e.data_str("reason"), Some("order"), "{e}");

    let calls = AtomicUsize::new(0);
    let mut into_mode = || {
        Ok(if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            one(&dataset("tank"), LockMode::Sh)
        } else {
            one(&dataset("tank"), LockMode::Ex)
        })
    };
    let e = l
        .acquire_rechecked(&mut into_mode, Duration::ZERO, &owner())
        .err()
        .unwrap();
    assert_eq!(e.data_str("reason"), Some("mode"), "{e}");
    assert_eq!(l.held(), session.keys().clone());
}

// ---------------------------------------------------------------------------
// Holder records
// ---------------------------------------------------------------------------

#[test]
fn the_record_follows_the_held_set() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let (pid, st) = self_identity().unwrap();
    let name = record_name(pid, st);

    let session = l
        .acquire(
            &one(&project("web"), LockMode::Ex),
            Duration::ZERO,
            session_owner(),
        )
        .unwrap();
    let rec: HolderRecord = serde_json::from_slice(&read(&fx.dirs.holders, &name)).unwrap();
    assert_eq!((rec.pid, rec.starttime, rec.peer_uid), (pid, st, 991));
    assert_eq!(rec.holder.as_ref().unwrap().op, "compose.up");
    assert_eq!(rec.keys.len(), 1);

    let extra = take(
        &l,
        &KeySet::dataset(&DatasetName::parse("tank").unwrap(), LockMode::Sh),
    )
    .unwrap();
    let rec: HolderRecord = serde_json::from_slice(&read(&fx.dirs.holders, &name)).unwrap();
    assert_eq!(rec.keys.len(), 2);
    assert_eq!(rec.holder.as_ref().unwrap().op, "compose.up");
    drop(extra);
    let rec: HolderRecord = serde_json::from_slice(&read(&fx.dirs.holders, &name)).unwrap();
    assert_eq!(rec.keys.len(), 1);

    drop(session);
    assert!(!exists(&fx.dirs.holders, &name));
    assert!(!exists(&fx.dirs.holders, &format!(".{name}.tmp")));
}

#[test]
fn status_reaps_stale_records_only() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let (pid, st) = self_identity().unwrap();
    // pid_max is at most 2^22, so this pid cannot exist.
    let dead = record_name(4_999_999, 1);
    let reused = record_name(pid, st + 1);
    let dead_tmp = format!(".{}.tmp", record_name(4_999_999, 2));
    let live_garbage = record_name(pid, st);
    for n in [&dead, &reused, &dead_tmp] {
        plant(&fx.dirs.holders, n, b"{}");
    }
    plant(&fx.dirs.holders, &live_garbage, b"not json");
    plant(&fx.dirs.holders, "unrelated", b"x");

    assert!(l.status(&LockStatusParams::default()).unwrap().is_empty());
    for n in [&dead, &reused, &dead_tmp] {
        assert!(!exists(&fx.dirs.holders, n), "{n} was not reaped");
    }
    assert!(exists(&fx.dirs.holders, &live_garbage));
    assert!(exists(&fx.dirs.holders, "unrelated"));
}

// ---------------------------------------------------------------------------
// Lock files
// ---------------------------------------------------------------------------

#[test]
fn a_symlinked_lock_file_is_refused() {
    let Some(fx) = fx() else { return };
    let l = Locker::new(fx.dirs.clone());
    let target = fx.dirs.locks.join("elsewhere");
    let link_name = file_name(&project("web"));
    let d = file::open_dir(&fx.dirs.locks).unwrap();
    rustix::fs::symlinkat(target.as_path(), &d, link_name.as_str()).unwrap();
    let e = take(&l, &one(&project("web"), LockMode::Ex)).err().unwrap();
    assert_eq!(e.kind, ErrorKind::Io);
    assert_eq!(e.data_str("syscall"), Some("openat"));
    assert!(!exists(&fx.dirs.locks, "elsewhere"));
}

#[test]
fn hashed_names_must_round_trip() {
    let Some(fx) = fx() else { return };
    let d = file::open_dir(&fx.dirs.locks).unwrap();
    let long = dataset(&format!("tank/{}", "n".repeat(150)));
    let other_long = dataset(&format!("tank/{}", "m".repeat(150)));
    let f = file_name(&long);
    let sha = f
        .strip_prefix("dataset-sha256-")
        .and_then(|s| s.strip_suffix(".lock"))
        .unwrap()
        .to_string();
    let check = |body: &[u8]| {
        plant(&fx.dirs.locks, &f, body);
        read_hashed_name(&d, &f, LockKind::Dataset, &sha)
    };
    assert_eq!(check(long.name().as_bytes()), Some(long.clone()));
    assert_eq!(check(b""), None);
    assert_eq!(check(other_long.name().as_bytes()), None);

    // A short name never lives in a hashed file, even with a matching
    // digest in the file name.
    let short = "tank/a";
    let fake = format!(
        "dataset-sha256-{}.lock",
        crate::proto::stream::Sha256Hex::of(short.as_bytes())
    );
    plant(&fx.dirs.locks, &fake, short.as_bytes());
    let fake_sha = fake
        .strip_prefix("dataset-sha256-")
        .and_then(|s| s.strip_suffix(".lock"))
        .unwrap();
    assert_eq!(
        read_hashed_name(&d, &fake, LockKind::Dataset, fake_sha),
        None
    );
}
