//! Locks (§9) against real `flock(2)` in a private directory, and
//! `lock.session` end to end through the server over `UnixStream::pair()`.
//!
//! One `Locker` is one process's lock service, so a second `Locker` (with its
//! own holder-record directory) stands in for another process.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures: a child process stands in for another lock holder; the §6.4 and §6.5 bans are for the helper's own code"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use hlctrl_priv::lock::{KeySet, LockDirs, LockTarget, Locker, Owner, require_session};
use hlctrl_priv::path::DatasetName;
use hlctrl_priv::proto::method::Method;
use hlctrl_priv::proto::ops::{
    Features, Holder, HolderTool, LockHolder, LockKey, LockKind, LockMode, LockRef,
    LockSessionParams, LockStatusParams, NoParams, Op, Platform,
};
use hlctrl_priv::proto::stream::Sha256Hex;
use hlctrl_priv::proto::types::LockName;
use hlctrl_priv::proto::{ErrorKind, HelperError};
use hlctrl_priv::server::{Dispatcher, NoLog, Server, StaticHost, StaticPolicy, peer_cred};
use serde_json::{Value, json};
use tempfile::TempDir;

#[path = "support/require.rs"]
mod require;
#[path = "support/tmpfs.rs"]
mod tmpfs;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

struct Fx {
    root: TempDir,
    locks: TempDir,
    dirs: LockDirs,
}

fn dirs_in(root: &Path) -> (TempDir, TempDir) {
    let locks = tempfile::Builder::new()
        .prefix("locks")
        .tempdir_in(root)
        .unwrap();
    let holders = tempfile::Builder::new()
        .prefix("holders")
        .tempdir_in(root)
        .unwrap();
    (locks, holders)
}

impl Fx {
    /// A private lock directory, or `None` (with a message) when the temp
    /// directory is not on tmpfs, which the lock layer requires (§9.1).
    fn new() -> Option<Self> {
        let root = tmpfs::tmpfs_tempdir();
        let (locks, holders) = dirs_in(root.path());
        let dirs = LockDirs::new(locks.path(), holders.keep());
        if let Err(e) = dirs.check() {
            assert_eq!(e.data_str("reason"), Some("locks_not_tmpfs"), "{e}");
            require::skip(format!(
                "the temp directory is not on tmpfs ({e}); set TMPDIR to a tmpfs"
            ));
            return None;
        }
        Some(Self { root, locks, dirs })
    }

    /// A process using the shared lock and holders directories. Each call
    /// is a separate held set; two such processes in this test binary share
    /// a pid, so only one of them may hold keys at a time (they would
    /// overwrite each other's record).
    fn locker(&self) -> Locker {
        Locker::new(self.dirs.clone())
    }

    /// Another process: the same lock files, its own held set and records.
    fn other(&self) -> Locker {
        let holders = tempfile::Builder::new()
            .prefix("holders")
            .tempdir_in(self.root.path())
            .unwrap()
            .keep();
        Locker::new(LockDirs::new(self.locks.path(), holders))
    }
}

fn project(name: &str) -> LockTarget {
    LockTarget::project(&LockName::parse(name).unwrap())
}

fn dataset(name: &str) -> LockTarget {
    LockTarget::dataset(&DatasetName::parse(name).unwrap())
}

fn keys(list: &[(&LockTarget, LockMode)]) -> KeySet {
    let mut set = KeySet::new();
    for (t, m) in list {
        set.insert((*t).clone(), *m);
    }
    set
}

fn op_owner() -> Owner {
    Owner {
        peer_uid: 991,
        holder: None,
    }
}

fn holder(op: &str) -> Holder {
    Holder {
        tool: HolderTool::Mcp,
        op: op.into(),
        reason: None,
    }
}

fn session_params(keys: &[(LockKind, &str, LockMode)], wait_ms: u32) -> LockSessionParams {
    LockSessionParams {
        keys: keys
            .iter()
            .map(|(kind, name, mode)| LockKey {
                kind: *kind,
                name: (*name).into(),
                mode: *mode,
            })
            .collect(),
        wait_ms,
        holder: holder("test.session"),
    }
}

/// For a key just released: another test thread's `fork` can hold a copy of
/// the fd until its child execs (`O_CLOEXEC` closes it only at exec), so
/// allow a moment.
fn take_after_release(l: &Locker, k: &KeySet) -> Result<hlctrl_priv::lock::LockScope, HelperError> {
    l.acquire(k, Duration::from_secs(2), op_owner())
}

/// `lock.status` once every key this process released has been let go: for
/// the same reason as `take_after_release`, a just-released flock can stay
/// in `/proc/locks` for a moment. Returns the first empty status, or the
/// last one read when the deadline passes.
fn status_after_release(l: &Locker) -> Vec<LockHolder> {
    let until = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let s = l.status(&LockStatusParams::default()).unwrap();
        if s.is_empty() || std::time::Instant::now() >= until {
            return s;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn take(l: &Locker, k: &KeySet) -> Result<hlctrl_priv::lock::LockScope, HelperError> {
    l.acquire(k, Duration::ZERO, op_owner())
}

fn holders_of(e: &HelperError) -> Vec<LockHolder> {
    serde_json::from_value(e.data["holders"].clone()).unwrap()
}

fn own_pid() -> u32 {
    std::process::id()
}

// ---------------------------------------------------------------------------
// The tmpfs requirement
// ---------------------------------------------------------------------------

#[test]
fn a_lock_directory_off_tmpfs_is_refused() {
    let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let (locks, holders) = dirs_in(root.path());
    let dirs = LockDirs::new(locks.path(), holders.path());
    let Err(e) = dirs.check() else {
        require::skip(
            "CARGO_TARGET_TMPDIR is itself on tmpfs: build with a target directory on a disk filesystem",
        );
        return;
    };
    assert_eq!(e.kind, ErrorKind::Internal);
    assert_eq!(e.data_str("reason"), Some("locks_not_tmpfs"));
    let e = take(
        &Locker::new(dirs),
        &keys(&[(&project("web"), LockMode::Ex)]),
    )
    .err()
    .unwrap();
    assert_eq!(e.data_str("reason"), Some("locks_not_tmpfs"));
}

// ---------------------------------------------------------------------------
// Modes and conflicts between processes
// ---------------------------------------------------------------------------

#[test]
fn shared_coexist_and_exclusive_conflicts_both_ways() {
    let Some(fx) = Fx::new() else { return };
    let (p1, p2, p3) = (fx.locker(), fx.other(), fx.other());
    let web = project("web");
    let sh = keys(&[(&web, LockMode::Sh)]);
    let ex = keys(&[(&web, LockMode::Ex)]);

    let a = take(&p1, &sh).unwrap();
    let b = take(&p2, &sh).unwrap();
    assert_eq!(take(&p3, &ex).err().unwrap().kind, ErrorKind::Locked);
    drop((a, b));

    let held = take_after_release(&p1, &ex).unwrap();
    for want in [&sh, &ex] {
        assert_eq!(take(&p2, want).err().unwrap().kind, ErrorKind::Locked);
    }
    drop(held);
    // Released on drop.
    let _again = take_after_release(&p2, &ex).unwrap();
}

#[test]
fn wait_times_out_with_typed_locked_and_holders() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.locker();
    let (_r, _session) = l
        .open_session(
            session_params(&[(LockKind::Project, "web", LockMode::Ex)], 0),
            1234,
        )
        .unwrap();

    // Another process sharing the holders directory, as on a node.
    let started = Instant::now();
    let e = fx
        .locker()
        .acquire(
            &keys(&[(&project("web"), LockMode::Ex)]),
            Duration::from_millis(300),
            op_owner(),
        )
        .err()
        .unwrap();
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(300), "{took:?}");
    // Wall clock on a loaded runner can stretch a 300 ms wait by seconds (a CI run
    // measured 5.8 s), so this only proves the wait is the one asked for, not the
    // 30 s ceiling (`MAX_WAIT_MS`).
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert_eq!(e.kind, ErrorKind::Locked);
    assert_eq!(e.code, -32003);
    let hs = holders_of(&e);
    assert_eq!(hs.len(), 1, "{hs:?}");
    assert_eq!(
        hs[0].key,
        LockRef {
            kind: LockKind::Project,
            name: "web".into()
        }
    );
    assert_eq!(hs[0].mode, LockMode::Ex);
    assert_eq!(hs[0].pid, own_pid());
    assert_eq!(hs[0].peer_uid, Some(1234));
    assert_eq!(hs[0].holder, Some(holder("test.session")));
    assert!(hs[0].since.is_some());
    // The busy key, with the mode this acquisition needed.
    assert_eq!(
        e.data["key"],
        serde_json::json!({"kind": "project", "name": "web", "mode": "ex"})
    );
    assert_eq!(e.data["holders_known"], true);
    assert!(e.data.get("holders_error").is_none());
    // The wire shape of one holder.
    let h = &e.data["holders"][0];
    assert_eq!(
        h["key"],
        serde_json::json!({"kind": "project", "name": "web"})
    );
    assert_eq!(h["mode"], "ex");
    assert_eq!(h["pid"], own_pid());
    assert_eq!(h["holder"]["op"], "test.session");
    assert!(h["since"].is_string());
}

#[test]
fn a_timeout_releases_keys_already_taken() {
    let Some(fx) = Fx::new() else { return };
    let (a, b) = (project("a"), project("b"));
    let _hold_b = take(&fx.other(), &keys(&[(&b, LockMode::Ex)])).unwrap();
    let l = fx.locker();
    let e = l
        .acquire(
            &keys(&[(&a, LockMode::Ex), (&b, LockMode::Ex)]),
            Duration::from_millis(60),
            op_owner(),
        )
        .err()
        .unwrap();
    assert_eq!(e.kind, ErrorKind::Locked);
    assert!(l.held().is_empty());
    // `a` was taken first and must have been let go.
    let _a = take_after_release(&fx.other(), &keys(&[(&a, LockMode::Ex)])).unwrap();
}

/// Every thread (a process of its own) asks for the same keys in a
/// different order. Sorted acquisition means none can hold a later key
/// while waiting on an earlier one, so every acquisition succeeds well
/// inside its wait.
#[test]
fn sorted_order_prevents_deadlock_between_processes() {
    let Some(fx) = Fx::new() else { return };
    let targets = [
        dataset("tank/b"),
        project("zeta"),
        dataset("tank"),
        project("alpha"),
        dataset("tank/a b"),
    ];
    let done = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let l = fx.other();
            let targets = targets.clone();
            let done = Arc::clone(&done);
            thread::spawn(move || {
                for round in 0..15 {
                    let mut order: Vec<&LockTarget> = targets.iter().collect();
                    order.rotate_left((i + round) % targets.len());
                    if (i + round) % 2 == 0 {
                        order.reverse();
                    }
                    let mut set = KeySet::new();
                    for t in order {
                        set.insert(t.clone(), LockMode::Ex);
                    }
                    let scope = l
                        .acquire(&set, Duration::from_secs(20), op_owner())
                        .unwrap();
                    thread::sleep(Duration::from_millis(1));
                    drop(scope);
                    done.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(done.load(Ordering::SeqCst), 8 * 15);
}

// ---------------------------------------------------------------------------
// Sessions (§9.4)
// ---------------------------------------------------------------------------

#[test]
fn session_keys_are_reused_not_reopened() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.locker();
    let (_r, _session) = l
        .open_session(
            session_params(
                &[
                    (LockKind::Project, "web", LockMode::Ex),
                    (LockKind::Dataset, "tank", LockMode::Sh),
                ],
                0,
            ),
            991,
        )
        .unwrap();
    // A second open + flock of `web` would conflict with the session's own
    // lock; with wait 0 that is an immediate `locked`. Reuse succeeds.
    for (t, mode) in [
        (project("web"), LockMode::Ex),
        (project("web"), LockMode::Sh),
        (dataset("tank"), LockMode::Sh),
    ] {
        let s = take(&l, &keys(&[(&t, mode)])).unwrap();
        assert!(s.acquired().is_empty());
        assert_eq!(s.keys().len(), 1);
    }
}

#[test]
fn session_extra_keys_must_sort_after_and_are_per_op() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.locker();
    let (_r, _session) = l
        .open_session(
            session_params(&[(LockKind::Project, "web", LockMode::Ex)], 0),
            991,
        )
        .unwrap();

    // `zfs.snapshot` in a project session: dataset keys sort after.
    let snap = KeySet::dataset(&DatasetName::parse("tank/a").unwrap(), LockMode::Sh)
        .with(project("web"), LockMode::Ex);
    let s = take(&l, &snap).unwrap();
    assert_eq!(s.acquired().len(), 2);
    drop(s);
    // Held for that op alone: another process can now take them EX.
    let _outside =
        take_after_release(&fx.other(), &keys(&[(&dataset("tank/a"), LockMode::Ex)])).unwrap();

    // A project sorting before `web` would break the global order.
    let e = take(&l, &keys(&[(&project("aaa"), LockMode::Sh)]))
        .err()
        .unwrap();
    assert_eq!(e.kind, ErrorKind::LockViolation);
    assert_eq!(e.code, -32012);
    assert_eq!(e.data_str("reason"), Some("order"));
    assert_eq!(
        e.data["key"],
        json!({"kind": "project", "name": "aaa", "mode": "sh"})
    );
}

#[test]
fn session_sh_key_cannot_serve_an_ex_need() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.locker();
    let (_r, _session) = l
        .open_session(
            session_params(&[(LockKind::Project, "web", LockMode::Sh)], 0),
            991,
        )
        .unwrap();
    let e = take(&l, &keys(&[(&project("web"), LockMode::Ex)]))
        .err()
        .unwrap();
    assert_eq!(e.kind, ErrorKind::LockViolation);
    assert_eq!(e.data_str("reason"), Some("mode"));
}

#[test]
fn session_only_ops_need_the_session_to_hold_the_key() {
    let root = dataset("tank/a");
    let need = keys(&[(&root, LockMode::Ex)]);
    let e = require_session(None, &need).unwrap_err();
    assert_eq!(e.kind, ErrorKind::LockViolation);
    assert_eq!(e.data_str("reason"), Some("not_held"));

    let other = keys(&[(&dataset("tank/b"), LockMode::Ex)]);
    let e = require_session(Some(&other), &need).unwrap_err();
    assert_eq!(e.data_str("reason"), Some("not_held"));

    let sh = keys(&[(&root, LockMode::Sh)]);
    let e = require_session(Some(&sh), &need).unwrap_err();
    assert_eq!(e.data_str("reason"), Some("mode"));

    require_session(Some(&need), &need).unwrap();
}

/// The descriptor limit a session of `MAX_KEYS` keys needs: one per key, and room
/// for the rest of the process. The service unit sets `LimitNOFILE` to this.
const NOFILE_FOR_MAX_KEYS: u64 = 8192;

/// Raise this process's soft `RLIMIT_NOFILE` to at least `want`, as the service
/// unit's `LimitNOFILE` does for the helper. A CI container's soft limit can be
/// 1024. `false` (with a message) when the hard limit is lower.
fn raise_nofile_limit(want: u64) -> bool {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let now = getrlimit(Resource::Nofile);
    if now.current.is_none_or(|c| c >= want) {
        return true;
    }
    if now.maximum.is_some_and(|m| m < want) {
        require::skip(format!("the hard RLIMIT_NOFILE is below {want}"));
        return false;
    }
    let raised = Rlimit {
        current: Some(want),
        maximum: now.maximum,
    };
    setrlimit(Resource::Nofile, raised).is_ok()
}

#[test]
fn session_params_are_validated() {
    let Some(fx) = Fx::new() else { return };
    // The test holds a session of MAX_KEYS keys: one descriptor each.
    if !raise_nofile_limit(NOFILE_FOR_MAX_KEYS) {
        return;
    }
    let l = fx.locker();
    let one = [(LockKind::Project, "web", LockMode::Ex)];
    let many: Vec<String> = (0..=hlctrl_priv::lock::MAX_KEYS)
        .map(|i| format!("p{i}"))
        .collect();
    let mut cases = vec![
        ("keys", session_params(&[], 0)),
        ("wait_ms", session_params(&one, 30_001)),
        (
            "keys",
            // A project key is a path component: `Web` is fine, `a/b` is not.
            session_params(&[(LockKind::Project, "a/b", LockMode::Ex)], 0),
        ),
        (
            "keys",
            session_params(
                &[
                    (LockKind::Dataset, "tank", LockMode::Ex),
                    (LockKind::Dataset, "tank", LockMode::Sh),
                ],
                0,
            ),
        ),
        (
            "keys",
            session_params(
                &many
                    .iter()
                    .map(|n| (LockKind::Project, n.as_str(), LockMode::Ex))
                    .collect::<Vec<_>>(),
                0,
            ),
        ),
    ];
    let mut bad_op = session_params(&one, 0);
    bad_op.holder.op = "Bad Op".into();
    cases.push(("holder", bad_op));
    let mut long_reason = session_params(&one, 0);
    long_reason.holder.reason = Some("x".repeat(201));
    cases.push(("holder", long_reason));

    for (field, p) in cases {
        let e = l.open_session(p, 991).err().unwrap();
        assert_eq!(e.kind, ErrorKind::Schema);
        assert_eq!(e.data_str("field"), Some(field));
    }
    // The edges are accepted.
    let (_r, _g) = l.open_session(session_params(&one, 30_000), 991).unwrap();
    drop(_g);
    let max: Vec<(LockKind, &str, LockMode)> = many[..hlctrl_priv::lock::MAX_KEYS]
        .iter()
        .map(|n| (LockKind::Project, n.as_str(), LockMode::Ex))
        .collect();
    let (r, _g) = l.open_session(session_params(&max, 0), 991).unwrap();
    assert_eq!(r.held.len(), hlctrl_priv::lock::MAX_KEYS);
}

/// A `lock.session` of `MAX_KEYS` keys with the longest dataset names fits
/// the request line (§4.4).
#[test]
fn the_largest_session_request_fits_the_request_line() {
    let names: Vec<String> = (0..hlctrl_priv::lock::MAX_KEYS)
        .map(|i| format!("{i:04}{}", "d".repeat(251)))
        .collect();
    let keys: Vec<(LockKind, &str, LockMode)> = names
        .iter()
        .map(|n| (LockKind::Dataset, n.as_str(), LockMode::Ex))
        .collect();
    let p = session_params(&keys, 30_000);
    let line = hlctrl_priv::proto::wire::Request {
        id: u64::MAX,
        method: "lock.session".into(),
        params: serde_json::to_value(&p).unwrap().as_object().cloned(),
    }
    .to_line();
    assert!(
        line.len() <= hlctrl_priv::proto::frame::limits::REQUEST_LINE,
        "{} bytes",
        line.len()
    );
}

// ---------------------------------------------------------------------------
// lock.status (§9.5)
// ---------------------------------------------------------------------------

#[test]
fn status_reports_held_locks_in_key_order() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.locker();
    let long = format!("tank/{}", "n".repeat(150));
    let (_r, _session) = l
        .open_session(
            session_params(
                &[
                    (LockKind::Dataset, "tank", LockMode::Sh),
                    (LockKind::Project, "web", LockMode::Ex),
                    (LockKind::Dataset, &long, LockMode::Ex),
                ],
                0,
            ),
            77,
        )
        .unwrap();
    // Another process sharing `tank` (same pid here, so it joins the same
    // record).
    let _other = take(&fx.other(), &keys(&[(&dataset("tank"), LockMode::Sh)])).unwrap();

    // Poll until the expected shape shows, for the same reason as
    // `status_after_release`; the last result is what a failure prints.
    let want = vec![
        (
            LockKind::Project,
            "web".to_string(),
            LockMode::Ex,
            own_pid(),
        ),
        (LockKind::Dataset, "tank".into(), LockMode::Sh, own_pid()),
        (LockKind::Dataset, "tank".into(), LockMode::Sh, own_pid()),
        (LockKind::Dataset, long.clone(), LockMode::Ex, own_pid()),
    ];
    let shape = |all: &[LockHolder]| {
        let got: Vec<_> = all
            .iter()
            .map(|h| (h.key.kind, h.key.name.clone(), h.mode, h.pid))
            .collect();
        got == want
            && all.iter().all(|h| h.peer_uid == Some(77))
            && all.iter().all(|h| h.holder == Some(holder("test.session")))
    };
    let until = std::time::Instant::now() + Duration::from_secs(2);
    let all = loop {
        let s = l.status(&LockStatusParams::default()).unwrap();
        if shape(&s) || std::time::Instant::now() >= until {
            break s;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let got: Vec<_> = all
        .iter()
        .map(|h| (h.key.kind, h.key.name.clone(), h.mode, h.pid))
        .collect();
    assert_eq!(got, want, "last status: {all:#?}");
    assert!(
        all.iter().all(|h| h.peer_uid == Some(77)),
        "peer_uid not 77 on every row; last status: {all:#?}"
    );
    assert!(
        all.iter().all(|h| h.holder == Some(holder("test.session"))),
        "holder not the session's on every row; last status: {all:#?}"
    );

    let filtered = |kind, name: &str| {
        l.status(&LockStatusParams {
            keys: Some(vec![LockRef {
                kind,
                name: name.into(),
            }]),
        })
        .unwrap()
    };
    let only = filtered(LockKind::Project, "web");
    assert_eq!(only.len(), 1, "last status: {only:#?}");
    assert_eq!(only[0].key.name, "web");
    // A hashed lock file, found through the filter.
    let hashed = filtered(LockKind::Dataset, &long);
    assert_eq!(hashed.len(), 1, "last status: {hashed:#?}");
    assert_eq!(hashed[0].key.name, long);
    assert_eq!(hashed[0].mode, LockMode::Ex);
    let idle = filtered(LockKind::Project, "idle");
    assert!(idle.is_empty(), "last status: {idle:#?}");

    for bad in [
        Some(vec![]),
        Some(vec![LockRef {
            kind: LockKind::Dataset,
            name: "tank//x".into(),
        }]),
    ] {
        let e = l.status(&LockStatusParams { keys: bad }).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Schema);
    }
}

/// Background lock traffic for the status stress test: `threads` threads each
/// keep a sliding window of `window` held `flock`s over `files` scratch files
/// (take the next, drop the oldest), so `/proc/locks` stays several pages
/// long and its rows keep shifting.
struct Churn {
    stop: Arc<std::sync::atomic::AtomicBool>,
    handles: Vec<thread::JoinHandle<()>>,
    _dir: TempDir,
}

impl Churn {
    fn start(root: &Path, threads: usize, window: usize, files: usize) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("churn")
            .tempdir_in(root)
            .unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready = Arc::new(AtomicUsize::new(0));
        let handles = (0..threads)
            .map(|t| {
                let opened: Vec<std::fs::File> = (0..files)
                    .map(|i| std::fs::File::create(dir.path().join(format!("t{t}-f{i}"))).unwrap())
                    .collect();
                let (stop, ready) = (Arc::clone(&stop), Arc::clone(&ready));
                thread::spawn(move || {
                    for f in &opened[..window] {
                        f.lock().unwrap();
                    }
                    ready.fetch_add(1, Ordering::SeqCst);
                    let mut next = window;
                    while !stop.load(Ordering::Relaxed) {
                        let oldest = (next + files - window) % files;
                        opened[next % files].lock().unwrap();
                        opened[oldest].unlock().unwrap();
                        next += 1;
                    }
                })
            })
            .collect();
        while ready.load(Ordering::SeqCst) < threads {
            thread::sleep(Duration::from_millis(1));
        }
        Self {
            stop,
            handles,
            _dir: dir,
        }
    }
}

impl Drop for Churn {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

/// `lock.status` is exact while the rest of the system takes and drops locks
/// all the time (#348). `/proc/locks` is a multi-call seq_file, so with more
/// than a page of system-wide locks a concurrent change can skip or repeat a
/// row in one pass. Every single result must equal the held set: no polling
/// and no retry here.
#[test]
fn status_is_exact_under_system_wide_lock_churn() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.locker();
    let long = format!("tank/{}", "n".repeat(150));
    let (_r, _session) = l
        .open_session(
            session_params(
                &[
                    (LockKind::Dataset, "tank", LockMode::Sh),
                    (LockKind::Project, "web", LockMode::Ex),
                    (LockKind::Dataset, &long, LockMode::Ex),
                ],
                0,
            ),
            77,
        )
        .unwrap();
    let _other = take(&fx.other(), &keys(&[(&dataset("tank"), LockMode::Sh)])).unwrap();
    let want = vec![
        (LockKind::Project, "web".to_string(), LockMode::Ex),
        (LockKind::Dataset, "tank".into(), LockMode::Sh),
        (LockKind::Dataset, "tank".into(), LockMode::Sh),
        (LockKind::Dataset, long.clone(), LockMode::Ex),
    ];

    // 4 threads x 40 held rows: well over 4096 bytes of /proc/locks.
    let churn = Churn::start(fx.root.path(), 4, 40, 80);
    let started = Instant::now();
    for n in 0..400 {
        let all = l.status(&LockStatusParams::default()).unwrap();
        let got: Vec<_> = all
            .iter()
            .map(|h| (h.key.kind, h.key.name.clone(), h.mode))
            .collect();
        assert_eq!(
            got,
            want,
            "status call {n} (after {:?}) differs; full status: {all:#?}",
            started.elapsed()
        );
        assert!(
            all.iter().all(|h| h.pid == own_pid()
                && h.peer_uid == Some(77)
                && h.holder == Some(holder("test.session"))),
            "status call {n}: pid, peer_uid or holder wrong; full status: {all:#?}"
        );
    }
    drop(churn);
}

#[test]
fn status_is_empty_when_nothing_is_held() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.locker();
    drop(take(&l, &keys(&[(&project("web"), LockMode::Ex)])).unwrap());
    // The lock file remains (never deleted); nothing holds it.
    assert!(status_after_release(&l).is_empty());
}

// ---------------------------------------------------------------------------
// A holder in another process
// ---------------------------------------------------------------------------

const CHILD_ENV: &str = "HLCTRL_PRIV_LOCK_TEST_CHILD";
const READY: &str = "HLCTRL_PRIV_CHILD_READY";

/// Not a test on its own: the body of the child process that
/// `a_killed_holder_releases_its_lock` starts. Without the environment
/// variable it does nothing.
#[test]
fn child_lock_holder() {
    let Ok(spec) = std::env::var(CHILD_ENV) else {
        return;
    };
    let (locks, holders) = spec.split_once('\n').unwrap();
    let l = Locker::new(LockDirs::new(locks, holders));
    let (_r, _session) = l
        .open_session(
            LockSessionParams {
                keys: vec![LockKey {
                    kind: LockKind::Project,
                    name: "web".into(),
                    mode: LockMode::Ex,
                }],
                wait_ms: 0,
                holder: holder("child.op"),
            },
            4242,
        )
        .unwrap();
    // libtest has already written "test child_lock_holder ... " without a
    // newline, so the marker goes on its own line.
    let mut out = std::io::stdout().lock();
    writeln!(out, "\n{READY}").unwrap();
    out.flush().unwrap();
    drop(out);
    // Bounded, so a parent that dies before killing it cannot leak it.
    thread::sleep(Duration::from_secs(60));
}

/// Kills the child however the test ends.
struct Reap(std::process::Child);

impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_killed_holder_releases_its_lock() {
    let Some(fx) = Fx::new() else { return };
    let l = fx.locker();
    let spec = format!("{}\n{}", fx.dirs.locks.display(), fx.dirs.holders.display());
    let mut child = Reap(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "child_lock_holder",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, spec)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut lines = BufReader::new(child.0.stdout.take().unwrap()).lines();
    // The marker is this test's own token, compared exactly.
    assert!(
        lines.any(|l| l.is_ok_and(|l| l == READY)),
        "the child exited without taking its lock"
    );
    let child_pid = child.0.id();

    let web = keys(&[(&project("web"), LockMode::Ex)]);
    let e = l
        .acquire(&web, Duration::from_millis(100), op_owner())
        .err()
        .unwrap();
    let hs = holders_of(&e);
    assert_eq!(hs.len(), 1, "{hs:?}");
    assert_eq!(hs[0].pid, child_pid);
    assert_eq!(hs[0].peer_uid, Some(4242));
    assert_eq!(hs[0].holder, Some(holder("child.op")));

    child.0.kill().unwrap();
    child.0.wait().unwrap();

    // The kernel released the flock with the process: no TTL, no reclaim.
    let mine = take_after_release(&l, &web).unwrap();
    let status = l.status(&LockStatusParams::default()).unwrap();
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].pid, own_pid());
    // Our record: an op's own keys carry no holder. (The dead child's record
    // was reaped by that status call; the unit test
    // `status_reaps_stale_records_only` asserts that on disk.)
    assert_eq!(status[0].holder, None);
    assert_eq!(status[0].peer_uid, Some(991));
    drop(mine);
}

// ---------------------------------------------------------------------------
// End to end through the server
// ---------------------------------------------------------------------------

/// A test op that needs EX on project `web` (a path mutation in it).
struct NeedsWeb;
impl Op for NeedsWeb {
    const METHOD: Method = Method::FileAttrs;
    type Params = NoParams;
    type Result = Value;
}

/// A test op that needs SH on `tank/a` and its ancestors (`zfs.snapshot`).
struct NeedsDataset;
impl Op for NeedsDataset {
    const METHOD: Method = Method::ZfsSnapshot;
    type Params = NoParams;
    type Result = Value;
}

/// A test op that needs EX on project `aaa`, which sorts before `web`.
struct NeedsEarlier;
impl Op for NeedsEarlier {
    const METHOD: Method = Method::FileRemove;
    type Params = NoParams;
    type Result = Value;
}

/// A session-only op on `tank/a` (`zfs.unmount`).
struct SessionOnly;
impl Op for SessionOnly {
    const METHOD: Method = Method::ZfsUnmount;
    type Params = NoParams;
    type Result = Value;
}

fn server(locker: &Locker) -> Server {
    let (a, _b) = UnixStream::pair().unwrap();
    let uid = peer_cred(&a).unwrap().uid;
    let mut d = Dispatcher::new();
    hlctrl_priv::lock::register(&mut d, locker);
    let run = |set: KeySet| {
        let l = locker.clone();
        move |ctx: &mut hlctrl_priv::server::CallContext<'_>, NoParams {}| {
            let scope = l.scope(ctx, &set)?;
            Ok(json!({"acquired": scope.acquired().len(), "keys": scope.keys().len()}))
        }
    };
    d.register::<NeedsWeb, _>(run(keys(&[(&project("web"), LockMode::Ex)])));
    d.register::<NeedsDataset, _>(run(KeySet::dataset(
        &DatasetName::parse("tank/a").unwrap(),
        LockMode::Sh,
    )));
    d.register::<NeedsEarlier, _>(run(keys(&[(&project("aaa"), LockMode::Ex)])));
    d.register::<SessionOnly, _>(|ctx, NoParams {}| {
        Locker::session_only(ctx, &keys(&[(&dataset("tank/a"), LockMode::Ex)]))?;
        Ok(json!({}))
    });
    Server::new(
        Box::new(StaticPolicy {
            peer_uid: uid,
            digest: format!("sha256:{}", Sha256Hex::of(b"policy")),
        }),
        Box::new(StaticHost {
            platform: Platform::Debian,
            features: Features::default(),
        }),
        d,
    )
    .with_sessions(Box::new(locker.clone()))
    .with_log(Box::new(NoLog))
}

fn spawn(locker: &Locker) -> (UnixStream, thread::JoinHandle<()>) {
    let (client, srv) = UnixStream::pair().unwrap();
    let s = server(locker);
    let read = srv.try_clone().unwrap();
    (client, thread::spawn(move || s.serve(read, srv)))
}

fn call(client: &mut UnixStream, id: u64, method: &str, params: Value) -> Value {
    let mut line = serde_json::to_vec(
        &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
    )
    .unwrap();
    line.push(b'\n');
    client.write_all(&line).unwrap();
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while client.read(&mut byte).unwrap() == 1 {
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    serde_json::from_slice(&buf).unwrap()
}

fn err_kind(v: &Value) -> &str {
    v["error"]["data"]["kind"].as_str().unwrap_or("")
}

#[test]
fn lock_session_end_to_end() {
    let Some(fx) = Fx::new() else { return };
    let locker = fx.locker();
    let (mut client, t) = spawn(&locker);

    let opened = call(
        &mut client,
        1,
        "lock.session",
        json!({"keys": [{"kind": "project", "name": "web", "mode": "ex"}],
               "wait_ms": 0, "holder": {"tool": "cli", "op": "compose.up"}}),
    );
    assert_eq!(
        opened["result"]["held"],
        json!([{"kind": "project", "name": "web", "mode": "ex"}]),
        "{opened}"
    );
    assert!(opened["result"]["since"].as_str().unwrap().ends_with('Z'));

    // Another process's view (sharing the holders directory, as on a node):
    // the session holds `web`.
    let outsider = fx.locker();
    let e = take(&outsider, &keys(&[(&project("web"), LockMode::Sh)]))
        .err()
        .unwrap();
    assert_eq!(e.kind, ErrorKind::Locked);
    assert_eq!(
        holders_of(&e)[0].holder.as_ref().map(|h| h.op.as_str()),
        Some("compose.up")
    );

    // Reuse: no self-deadlock (a re-open would wait OP_WAIT and fail).
    let r = call(&mut client, 2, "file.attrs", json!({}));
    assert_eq!(r["result"], json!({"acquired": 0, "keys": 1}), "{r}");

    // Extra keys after the session's: taken for the op.
    let r = call(&mut client, 3, "zfs.snapshot", json!({}));
    assert_eq!(r["result"], json!({"acquired": 2, "keys": 2}), "{r}");

    // A key before the session's: refused, and the session survives.
    let r = call(&mut client, 4, "file.remove", json!({}));
    assert_eq!(err_kind(&r), "lock_violation", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "order");
    assert!(r["error"]["data"].get("connection").is_none());

    // A session-only op whose key the session does not hold.
    let r = call(&mut client, 5, "zfs.unmount", json!({}));
    assert_eq!(err_kind(&r), "lock_violation", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "not_held");

    let r = call(&mut client, 6, "lock.status", json!({}));
    let st: Vec<LockHolder> = serde_json::from_value(r["result"].clone()).unwrap();
    assert_eq!(st.len(), 1, "{r}");
    assert_eq!(st[0].key.name, "web");
    assert_eq!(st[0].pid, own_pid());

    // Closing the connection ends the session and releases its locks.
    drop(client);
    t.join().unwrap();
    assert!(locker.held().is_empty());
    let _now = take_after_release(&outsider, &keys(&[(&project("web"), LockMode::Ex)])).unwrap();
}

#[test]
fn ops_outside_a_session_take_their_own_keys() {
    let Some(fx) = Fx::new() else { return };
    let locker = fx.locker();
    let (mut client, t) = spawn(&locker);
    let r = call(&mut client, 1, "file.attrs", json!({}));
    t.join().unwrap();
    assert_eq!(r["result"], json!({"acquired": 1, "keys": 1}), "{r}");
    // Released when the op returned.
    assert!(locker.held().is_empty());
    assert!(status_after_release(&locker).is_empty());

    let (mut client, t) = spawn(&locker);
    let r = call(&mut client, 1, "zfs.unmount", json!({}));
    assert_eq!(err_kind(&r), "lock_violation", "{r}");
    assert_eq!(r["error"]["data"]["reason"], "not_held");
    t.join().unwrap();
}

#[test]
fn a_busy_lock_session_fails_locked_and_closes() {
    let Some(fx) = Fx::new() else { return };
    let _held = take(&fx.other(), &keys(&[(&dataset("tank"), LockMode::Ex)])).unwrap();
    let locker = fx.locker();
    let (mut client, t) = spawn(&locker);
    let r = call(
        &mut client,
        1,
        "lock.session",
        json!({"keys": [{"kind": "dataset", "name": "tank", "mode": "sh"}],
               "wait_ms": 120, "holder": {"tool": "mcp", "op": "x"}}),
    );
    assert_eq!(err_kind(&r), "locked", "{r}");
    assert_eq!(r["error"]["code"], -32003);
    assert_eq!(r["error"]["data"]["holders"][0]["pid"], own_pid());
    t.join().unwrap();
}
