//! The exec module against real children: `/bin/sh` fixtures stand in for
//! every [`Program`] through the `cfg(test)`-only `Programs::for_tests`.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};

use super::testing::{TestArg, hold, sh_programs, write_script};
use super::*;
use crate::proto::method::Method;
use crate::proto::ops::{Features, NoParams, Op, Platform};
use crate::proto::stream::{STREAM_IN, Sha256Hex, data_notifications, end_notification};
use crate::proto::wire::Request;
use crate::server::{Dispatcher, NoLog, Server, StaticHost, StaticPolicy, peer_cred};

fn sh<'a>(programs: &'a Programs, script: &'static str) -> Cmd<'a> {
    Cmd::new(programs.get(Program::Zfs).unwrap())
        .lit("-c")
        .lit(script)
        .lit("sh")
}

fn quick() -> CaptureLimits {
    CaptureLimits {
        timeout: Duration::from_secs(20),
        kill_grace: Duration::from_millis(200),
        drain_grace: Duration::from_millis(200),
        ..CaptureLimits::default()
    }
}

fn lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::to_string)
        .collect()
}

// ---------------------------------------------------------------------------
// Capture, environment, fds
// ---------------------------------------------------------------------------

#[test]
fn capture_returns_status_and_both_streams() {
    let p = sh_programs();
    let out = sh(&p, "printf out; printf err >&2; exit 4")
        .capture(&quick())
        .unwrap();
    assert_eq!(out.status(), ChildStatus::Exited(4));
    assert_eq!(out.stdout_bytes(), b"out");
    assert_eq!(out.stderr().text, "err");
    let e = out.success().unwrap_err();
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::CommandFailed);
    assert_eq!(h.data["exit_code"], 4);
    assert_eq!(h.data["stderr"], "err");
    assert_eq!(h.data["program"], "zfs");
    assert_eq!(h.data["argv"][0], "-c");

    let ok = sh(&p, "printf fine").capture(&quick()).unwrap();
    assert_eq!(ok.success().unwrap().stdout_bytes(), b"fine");
}

#[test]
fn a_signal_is_reported_as_one() {
    let p = sh_programs();
    let out = sh(&p, "kill -9 $$").capture(&quick()).unwrap();
    assert_eq!(out.status(), ChildStatus::Signaled(9));
    let h = HelperError::from(out.success().unwrap_err());
    assert_eq!(h.data["signal"], 9);
    assert!(h.data.get("exit_code").is_none());
}

#[test]
fn capture_lines_hands_each_line_over_and_keeps_the_last_unterminated_one() {
    let p = sh_programs();
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let run = sh(&p, r"printf 'a \r\nb\r\r\n\nc'")
        .capture_lines(&quick(), &mut |l| {
            seen.push(l.to_vec());
            LineFlow::More
        })
        .unwrap();
    // One line ending stripped per line, nothing else.
    assert_eq!(
        seen,
        [b"a ".to_vec(), b"b\r".to_vec(), Vec::new(), b"c".to_vec()]
    );
    assert!(!run.stopped());
    assert!(run.success().is_ok());

    let failed = sh(&p, "printf 'x\\n'; printf boom >&2; exit 3")
        .capture_lines(&quick(), &mut |_| LineFlow::More)
        .unwrap();
    assert_eq!(failed.stderr().text, "boom");
    let h = HelperError::from(failed.success().unwrap_err());
    assert_eq!(h.kind, ErrorKind::CommandFailed);
}

#[test]
fn capture_lines_stops_and_reaps_the_child_when_the_consumer_has_enough() {
    let p = sh_programs();
    let mut n = 0;
    let started = Instant::now();
    // Endless output: only the consumer's stop ends it.
    let run = sh(&p, "while :; do echo row; done")
        .capture_lines(&quick(), &mut |l| {
            assert_eq!(l, b"row");
            n += 1;
            if n == 5 {
                LineFlow::Enough
            } else {
                LineFlow::More
            }
        })
        .unwrap();
    assert_eq!(n, 5);
    assert!(run.stopped());
    assert!(!run.status().success());
    assert!(run.success().is_ok(), "a stop is not a failure");
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn capture_lines_bounds_one_line_not_the_whole_output() {
    let p = sh_programs();
    let limits = CaptureLimits {
        stdout_max: 64,
        ..quick()
    };
    // Many short lines, far past the cap in total: fine.
    let mut n = 0;
    sh(
        &p,
        "i=0; while [ $i -lt 100 ]; do echo 0123456789; i=$((i+1)); done",
    )
    .capture_lines(&limits, &mut |_| {
        n += 1;
        LineFlow::More
    })
    .unwrap()
    .success()
    .unwrap();
    assert_eq!(n, 100);
    // One line past it: limit_exceeded.
    let e = sh(&p, "head -c 200 /dev/zero | tr '\\0' x")
        .capture_lines(&limits, &mut |_| LineFlow::More)
        .unwrap_err();
    assert_eq!(HelperError::from(e).kind, ErrorKind::LimitExceeded);
}

/// The child's initial environment (its `/proc/<pid>/environ`), not the
/// shell's variables.
#[test]
fn the_environment_is_cleared_and_fixed() {
    let p = sh_programs();
    let env = |prog: Program| {
        let out = Cmd::new(p.get(prog).unwrap())
            .lit("-c")
            .lit(r"tr '\0' '\n' < /proc/$$/environ")
            .env(EnvExtra::DockerCliHintsOff)
            .capture(&quick())
            .unwrap()
            .success()
            .unwrap();
        let mut got = lines(out.stdout_bytes());
        got.sort();
        got
    };
    assert_eq!(
        env(Program::Zfs),
        [
            "DOCKER_CLI_HINTS=false",
            "HOME=/root",
            "LANG=C.UTF-8",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        ]
    );
    assert_eq!(
        env(Program::Docker),
        [
            "DOCKER_CLI_HINTS=false",
            "DOCKER_CONFIG=/root/.docker",
            "HOME=/root",
            "LANG=C.UTF-8",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
        ]
    );
    assert_eq!(
        cmd::base_env(Program::Zfs, Platform::Nixos)[0],
        ("PATH", "/run/current-system/sw/bin")
    );
}

#[test]
fn stdin_is_dev_null_and_cwd_is_root() {
    let p = sh_programs();
    let out = sh(&p, "readlink /proc/$$/fd/0; pwd; cat")
        .capture(&quick())
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(lines(out.stdout_bytes()), ["/dev/null", "/"]);
}

#[test]
fn cwd_can_be_a_resolved_directory() {
    let dir = tempfile::tempdir().unwrap();
    let fd = rustix::fs::open(
        dir.path(),
        rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let p = sh_programs();
    let out = sh(&p, "pwd -P")
        .cwd(fd.as_fd())
        .capture(&quick())
        .unwrap()
        .success()
        .unwrap();
    let real = std::fs::canonicalize(dir.path()).unwrap();
    assert_eq!(lines(out.stdout_bytes()), [real.to_str().unwrap()]);
    // The cwd fd itself is not inherited.
    let fds = held_fds(&sh(&p, "exec sleep 30").cwd(fd.as_fd()));
    assert_eq!(fds.keys().copied().collect::<Vec<_>>(), [0, 1, 2]);
}

/// Start `cmd` (a fixture that execs `sleep`) and read its fd table from
/// outside, through `/proc/<pid>/fd`: the child's own listing would show
/// the fds of whatever lists them.
fn held_fds(cmd: &Cmd<'_>) -> BTreeMap<i32, PathBuf> {
    let held = hold(cmd).unwrap();
    // The shell itself is running; wait until it has exec'd `sleep` *and*
    // that sleep is asleep, so the table read is the settled one. `comm`
    // alone is not enough: the kernel renames the task before it closes the
    // close-on-exec fds, and `sleep` then opens and closes locale files
    // before it sleeps, so a table read at the rename can show fds that are
    // about to vanish.
    let until = Instant::now() + Duration::from_secs(10);
    while !asleep_in_sleep(held.pid()) {
        assert!(Instant::now() < until, "the fixture never settled in sleep");
        thread::sleep(Duration::from_millis(5));
    }
    let dir = format!("/proc/{}/fd", held.pid());
    let mut fds: BTreeMap<i32, PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let fd: i32 = e.file_name().to_str().unwrap().parse().unwrap();
            (fd, std::fs::read_link(e.path()).unwrap())
        })
        .collect();
    // The program's own O_PATH fd (the exec is by fd) is always inherited;
    // it is reported separately from what the argv asked for.
    let exe = cmd.program.fd().as_raw_fd();
    let exe_target = fds.remove(&exe).expect("the program fd is inherited");
    assert_eq!(
        exe_target,
        std::fs::canonicalize(cmd.program.path()).unwrap()
    );
    fds
}

/// Whether `pid` is `sleep`, blocked in its nanosleep: exec finished and
/// start-up done. `wchan` names the kernel function it waits in; where the
/// kernel does not expose it (`0`, or unreadable), an interruptible sleep
/// (`S`) stands in, since nothing between exec and nanosleep sleeps
/// interruptibly (file I/O and locks show as `D`).
fn asleep_in_sleep(pid: i32) -> bool {
    let read = |f: &str| std::fs::read_to_string(format!("/proc/{pid}/{f}")).unwrap_or_default();
    if read("comm") != "sleep\n" {
        return false;
    }
    let wchan = read("wchan");
    if !wchan.is_empty() && wchan != "0" {
        return wchan.contains("nanosleep");
    }
    read("stat")
        .rsplit(')')
        .next()
        .is_some_and(|rest| rest.trim_start().starts_with('S'))
}

#[test]
fn the_checked_binary_is_the_one_that_runs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("prog");
    // Not `std::fs::write`: see `write_script` (ETXTBSY under parallel tests).
    write_script(&path, "#!/bin/sh\necho checked\n");
    let p = Programs::for_tests(Platform::Debian, &[(Program::Zfs, path.to_str().unwrap())]);
    // Swap the path for another file after resolution.
    let other = dir.path().join("other");
    write_script(&other, "#!/bin/sh\necho swapped\n");
    std::fs::rename(&other, &path).unwrap();
    let out = Cmd::new(p.get(Program::Zfs).unwrap())
        .capture(&quick())
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(out.stdout_bytes(), b"checked\n");
}

#[test]
fn only_the_named_fds_reach_the_child() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f"), b"hello").unwrap();
    let kept = rustix::fs::open(
        dir.path().join("f"),
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    // An fd *without* CLOEXEC, as a careless open would leave it: the
    // close_range in the child must still keep it out.
    let leaky = rustix::io::dup(&kept).unwrap();
    assert!(
        !rustix::io::fcntl_getfd(&leaky)
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC)
    );
    let p = sh_programs();
    // The path the child gets opens the helper's inode.
    let out = sh(&p, r#"cat "$1""#)
        .fd_path(kept.as_fd())
        .unwrap()
        .capture(&quick())
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(out.stdout_bytes(), b"hello");
    // And it holds exactly stdio plus that fd.
    let fds = held_fds(&sh(&p, "exec sleep 30").fd_path(kept.as_fd()).unwrap());
    assert_eq!(
        fds.keys().copied().collect::<Vec<_>>(),
        [0, 1, 2, kept.as_raw_fd()],
        "leaky fd {} must not be inherited",
        leaky.as_raw_fd()
    );
    assert_eq!(fds[&0], Path::new("/dev/null"));
    // The parent's fds are untouched: still open, still CLOEXEC.
    assert!(
        rustix::io::fcntl_getfd(&kept)
            .unwrap()
            .contains(rustix::io::FdFlags::CLOEXEC)
    );
}

#[test]
fn fd_child_names_an_entry_inside_a_resolved_directory() {
    let dir = tempfile::tempdir().unwrap();
    let fd = rustix::fs::open(
        dir.path(),
        rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let p = sh_programs();
    sh(&p, r#"printf x > "$1""#)
        .fd_child(fd.as_fd(), &TestArg("made".into()))
        .unwrap()
        .capture(&quick())
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(std::fs::read(dir.path().join("made")).unwrap(), b"x");
    for bad in ["", ".", "..", "a/b"] {
        let e = sh(&p, "true")
            .fd_child(fd.as_fd(), &TestArg(bad.into()))
            .unwrap_err();
        assert!(matches!(e, ArgvError::NotAComponent { .. }), "{bad:?}");
    }
}

/// The kernel, not the program, bounds what a child writes to a file.
#[test]
fn file_size_limit_stops_a_child_writing_past_it() {
    let dir = tempfile::tempdir().unwrap();
    let fd = rustix::fs::open(
        dir.path(),
        rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let p = sh_programs();
    let script = r#"head -c 5000 /dev/zero > "$1""#;
    // Without a limit the whole body lands.
    sh(&p, script)
        .fd_child(fd.as_fd(), &TestArg("free".into()))
        .unwrap()
        .capture(&quick())
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(
        std::fs::metadata(dir.path().join("free")).unwrap().len(),
        5000
    );
    // With one the child is stopped at the cap and the run fails.
    let out = sh(&p, script)
        .fd_child(fd.as_fd(), &TestArg("capped".into()))
        .unwrap()
        .file_size_limit(1000)
        .capture(&quick())
        .unwrap();
    assert!(!out.status().success(), "{:?}", out.status());
    assert_eq!(
        std::fs::metadata(dir.path().join("capped")).unwrap().len(),
        1000
    );
    // A body within the cap is untouched.
    sh(&p, r#"head -c 1000 /dev/zero > "$1""#)
        .fd_child(fd.as_fd(), &TestArg("fits".into()))
        .unwrap()
        .file_size_limit(1000)
        .capture(&quick())
        .unwrap()
        .success()
        .unwrap();
}

#[test]
fn lock_fds_are_not_inherited() {
    use crate::lock::{KeySet, LockDirs, LockTarget, Locker, Owner};
    use crate::proto::ops::LockMode;
    use crate::proto::types::LockName;

    let root = crate::test_tmpfs::tmpfs_tempdir();
    let locks = root.path().join("locks");
    let holders = root.path().join("holders");
    for d in [&locks, &holders] {
        rustix::fs::mkdir(d, rustix::fs::Mode::from_raw_mode(0o700)).unwrap();
    }
    let dirs = LockDirs::new(locks.clone(), holders);
    if let Err(e) = dirs.check() {
        crate::test_require::skip(format!("{e}; set TMPDIR to a tmpfs"));
        return;
    }
    let locker = Locker::new(dirs);
    let keys = KeySet::new().with(
        LockTarget::project(&LockName::parse("web").unwrap()),
        LockMode::Ex,
    );
    let _scope = locker
        .acquire(
            &keys,
            Duration::ZERO,
            Owner {
                peer_uid: 991,
                holder: None,
            },
        )
        .unwrap();
    let p = sh_programs();
    let fds = held_fds(&sh(&p, "exec sleep 30"));
    assert_eq!(fds.keys().copied().collect::<Vec<_>>(), [0, 1, 2]);
    let real = std::fs::canonicalize(&locks).unwrap();
    for target in fds.values() {
        assert!(
            !target.starts_with(&real),
            "the child holds a lock file: {target:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Timeouts, caps
// ---------------------------------------------------------------------------

fn gone(pid: i32) -> bool {
    let Some(pid) = rustix::process::Pid::from_raw(pid) else {
        return true;
    };
    match rustix::process::test_kill_process(pid) {
        Err(_) => true,
        // A zombie awaiting its (re)parent's reap is dead too, and so is
        // one mid-reap: between the reaper's wait and the pid's release the
        // kernel shows it as `X` (EXIT_DEAD) and `kill(pid, 0)` still
        // succeeds; missing it would read a dead process as alive.
        Ok(()) => std::fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero())).map_or(
            true,
            |s| {
                s.rsplit(')').next().is_some_and(|rest| {
                    matches!(rest.trim_start().chars().next(), Some('Z' | 'X' | 'x'))
                })
            },
        ),
    }
}

#[test]
fn a_timeout_kills_the_whole_group() {
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("pid");
    let p = sh_programs();
    let limits = CaptureLimits {
        timeout: Duration::from_millis(500),
        ..quick()
    };
    let started = Instant::now();
    let e = sh(&p, r#"sleep 30 & echo $! > "$1"; wait"#)
        .arg(&TestArg(pidfile.to_str().unwrap().into()))
        .unwrap()
        .capture(&limits)
        .unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(matches!(e, ExecError::Timeout { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::LimitExceeded);
    assert_eq!(h.data["limit"], "child_timeout_ms");
    let grandchild: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while !gone(grandchild) && Instant::now() < until {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        gone(grandchild),
        "the background sleep survived the timeout"
    );
}

/// A child that exits before the deadline is not timed out because a group
/// member still holds its pipe past it: the drain reads to EOF.
#[test]
fn the_deadline_does_not_cut_the_drain_after_exit() {
    let p = sh_programs();
    let limits = CaptureLimits {
        timeout: Duration::from_millis(300),
        drain_grace: Duration::from_secs(5),
        ..quick()
    };
    let out = sh(&p, "(sleep 1; printf tail) & printf head")
        .capture(&limits)
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(out.stdout_bytes(), b"headtail");
}

#[test]
fn output_over_a_cap_is_limit_exceeded() {
    let p = sh_programs();
    let limits = CaptureLimits {
        stdout_max: 10,
        stderr_max: 4,
        ..quick()
    };
    let at_cap = sh(&p, "printf 0123456789; printf abcd >&2")
        .capture(&limits)
        .unwrap();
    assert_eq!(at_cap.stdout_bytes().len(), 10);

    let e = sh(&p, "printf 0123456789A; sleep 30")
        .capture(&limits)
        .unwrap_err();
    assert!(
        matches!(
            e,
            ExecError::OutputLimit {
                stream: OutStream::Stdout,
                max: 10,
                value: 11,
                ..
            }
        ),
        "{e}"
    );
    let h = HelperError::from(e);
    assert_eq!(h.data["limit"], "child_stdout");
    assert_eq!(h.data["max"], 10);

    let e = sh(&p, "printf abcde >&2").capture(&limits).unwrap_err();
    assert!(
        matches!(
            e,
            ExecError::OutputLimit {
                stream: OutStream::Stderr,
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn a_leftover_group_member_does_not_hold_the_run_open() {
    let p = sh_programs();
    let started = Instant::now();
    // The shell exits at once; its background child keeps stdout open.
    let out = sh(&p, "sleep 30 & printf done")
        .capture(&quick())
        .unwrap()
        .success()
        .unwrap();
    assert_eq!(out.stdout_bytes(), b"done");
    assert!(started.elapsed() < Duration::from_secs(10));
}

// ---------------------------------------------------------------------------
// Argv rules
// ---------------------------------------------------------------------------

#[test]
fn a_leading_dash_is_refused_outside_operands() {
    let p = sh_programs();
    let zfs = p.get(Program::Zfs).unwrap();
    let e = Cmd::new(zfs)
        .lit("list")
        .arg(&TestArg("-r".into()))
        .unwrap_err();
    assert_eq!(
        e,
        ArgvError::LeadingDash {
            program: Program::Zfs,
            index: 1
        }
    );
    let e = Cmd::new(zfs).opt("-o", &TestArg("-x".into())).unwrap_err();
    assert!(matches!(e, ArgvError::LeadingDash { .. }));
    // As an operand after the builder's own `--`, the value is data.
    let c = Cmd::new(zfs)
        .lit("list")
        .end_of_options()
        .arg(&TestArg("-r".into()))
        .unwrap();
    assert_eq!(c.summary().0, ["list", "--", "-r"]);
    // `--` is emitted once.
    let c = c.end_of_options();
    assert_eq!(c.summary().0.len(), 3);

    let h = HelperError::from(ExecError::from(e));
    assert_eq!(h.kind, ErrorKind::Schema);
}

#[test]
fn nul_and_empty_values_are_refused() {
    let p = sh_programs();
    let zfs = p.get(Program::Zfs).unwrap();
    assert!(matches!(
        Cmd::new(zfs).arg(&TestArg("a\0b".into())),
        Err(ArgvError::Nul { .. })
    ));
    assert!(matches!(
        Cmd::new(zfs).arg(&TestArg(String::new())),
        Err(ArgvError::Empty { .. })
    ));
}

#[test]
fn typed_values_become_one_element_each() {
    let p = sh_programs();
    let ds = crate::path::DatasetName::parse("tank/my data").unwrap();
    let c = Cmd::new(p.get(Program::Zfs).unwrap())
        .lits(&["list", "-H"])
        .opt("-d", &1u32)
        .unwrap()
        .end_of_options()
        .arg(&ds)
        .unwrap();
    assert_eq!(
        c.summary().0,
        ["list", "-H", "-d", "1", "--", "tank/my data"]
    );
}

#[test]
fn sensitive_elements_are_redacted_everywhere() {
    let p = sh_programs();
    let secret = "s3cr3t-value";
    let cmd = sh(&p, r#"echo "token=$1 rejected" >&2; exit 3"#)
        .arg_sensitive(&TestArg(secret.into()))
        .unwrap();
    assert!(!format!("{cmd:?}").contains(secret));
    assert_eq!(cmd.summary().0.last().unwrap(), cmd::REDACTED);
    let out = cmd.capture(&quick()).unwrap();
    // The raw capture is the op's to handle; the error never carries it.
    let e = out.success().unwrap_err();
    assert!(!format!("{e:?}").contains(secret));
    let h = HelperError::from(e);
    let wire = serde_json::to_string(&h).unwrap();
    assert!(!wire.contains(secret), "{wire}");
    assert_eq!(h.data["stderr"], "token=<redacted> rejected\n");
}

#[test]
fn stderr_excerpts_keep_the_tail() {
    let big = vec![b'x'; STDERR_EXCERPT_MAX + 10];
    let mut input = big.clone();
    input.extend_from_slice(b"END");
    let ex = StderrExcerpt::of(&input, &[]);
    assert!(ex.truncated);
    assert_eq!(ex.text.len(), STDERR_EXCERPT_MAX);
    assert!(ex.text.ends_with("END"));
}

#[test]
fn an_unavailable_program_is_unavailable_with_its_feature() {
    let p = Programs::none(Platform::Debian);
    let h = HelperError::from(p.get(Program::Zpool).unwrap_err());
    assert_eq!(h.kind, ErrorKind::Unavailable);
    assert_eq!(h.data["feature"], "zfs");
    assert_eq!(h.data["program"], "zpool");
}

/// The fixture override is a compile-time gate: the module that holds the
/// test seams, and `Programs::for_tests`, are `cfg(test)`, so a production
/// build has no way to point a program at a runtime path.
#[test]
fn the_fixture_override_exists_only_in_test_builds() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/exec");
    let mod_rs = std::fs::read_to_string(src.join("mod.rs")).unwrap();
    assert!(
        mod_rs.contains("#[cfg(test)]\npub(crate) mod testing;"),
        "exec::testing must be cfg(test)"
    );
    let program = std::fs::read_to_string(src.join("program.rs")).unwrap();
    let decl = program
        .find("fn for_tests")
        .expect("Programs::for_tests exists");
    let before = &program[..decl];
    let attr = before
        .rfind("#[cfg(test)]")
        .expect("for_tests is cfg(test)");
    // Only its doc comment and visibility lie between the gate and the fn.
    assert!(
        before[attr..].lines().count() <= 2,
        "#[cfg(test)] must sit directly on for_tests"
    );
    // Nothing outside cfg(test) code builds a ResolvedProgram but the
    // resolver and `ResolvedProgram::staged`, which runs the same checks
    // (`check_path`) on the staged helper release.
    assert_eq!(program.matches("Ok(ResolvedProgram {").count(), 3);
    let staged = &program[program.find("pub fn staged(").expect("staged exists")..];
    let staged = &staged[..staged.find("\n    }\n").expect("staged's body ends")];
    assert!(staged.contains("check_path(") && staged.contains("Ok(ResolvedProgram {"));
    assert!(staged.contains("program: Program::StagedHelper"));
}

// ---------------------------------------------------------------------------
// Streaming over the in-process server
// ---------------------------------------------------------------------------

fn own_uid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

fn server(d: Dispatcher) -> Server {
    Server::new(
        Box::new(StaticPolicy {
            peer_uid: own_uid(),
            digest: format!("sha256:{}", Sha256Hex::of(b"p")),
        }),
        Box::new(StaticHost {
            platform: Platform::Debian,
            features: Features::default(),
        }),
        d,
    )
    .with_log(Box::new(NoLog))
}

fn spawn_server(s: Server) -> (UnixStream, thread::JoinHandle<()>) {
    let (client, srv) = UnixStream::pair().unwrap();
    let h = thread::spawn(move || {
        let w = srv.try_clone().unwrap();
        s.serve(srv, w);
    });
    (client, h)
}

/// Reads lines from the client end.
struct Reader {
    sock: UnixStream,
    buf: Vec<u8>,
}

impl Reader {
    fn next(&mut self) -> Option<Value> {
        loop {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=i).collect();
                return Some(serde_json::from_slice(&line[..i]).unwrap());
            }
            let mut chunk = [0u8; 8192];
            match self.sock.read(&mut chunk) {
                Ok(0) | Err(_) => return None,
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
            }
        }
    }
}

/// Stream payloads seen so far, by stream id.
#[derive(Default)]
struct Seen {
    out: Vec<u8>,
    err: Vec<u8>,
}

impl Seen {
    /// Record `v` if it is a stream.data; returns the final response.
    fn take(&mut self, v: Value) -> Option<Value> {
        if v["method"] == "stream.data" {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(v["params"]["data"].as_str().unwrap())
                .unwrap();
            match v["params"]["stream"].as_u64() {
                Some(1) => self.out.extend(bytes),
                Some(2) => self.err.extend(bytes),
                s => panic!("unexpected stream {s:?}"),
            }
            None
        } else {
            Some(v)
        }
    }
}

fn req(id: u64, method: &str) -> Vec<u8> {
    Request {
        id,
        method: method.into(),
        params: Some(serde_json::Map::new()),
    }
    .to_line()
}

struct Logs;
impl Op for Logs {
    const METHOD: Method = Method::DockerLogs;
    type Params = NoParams;
    type Result = Value;
}

struct Exec;
impl Op for Exec {
    const METHOD: Method = Method::DockerExec;
    type Params = NoParams;
    type Result = Value;
}

fn fast() -> RunOptions {
    RunOptions {
        timeout: Some(Duration::from_secs(20)),
        kill_grace: Duration::from_millis(200),
        drain_grace: Duration::from_millis(200),
        stderr_lines: None,
        output_max: None,
        scrub: None,
    }
}

#[test]
fn stream_out_forwards_stdout_and_stderr_live() {
    let programs = std::sync::Arc::new(sh_programs());
    let mut d = Dispatcher::new();
    d.register::<Logs, _>(move |ctx, NoParams {}| {
        let status = Cmd::new(programs.get(Program::Docker)?)
            .lit("-c")
            .lit("printf 'out1\\n'; printf 'err1\\n' >&2; printf out2; exit 7")
            .stream(ctx, &fast())?;
        Ok(json!({ "exit_code": status.exit_code() }))
    });
    let (client, h) = spawn_server(server(d));
    (&client).write_all(&req(1, "docker.logs")).unwrap();
    let mut r = Reader {
        sock: client,
        buf: Vec::new(),
    };
    let mut seen = Seen::default();
    let fin = loop {
        let v = r.next().expect("the server closed before responding");
        if let Some(fin) = seen.take(v) {
            break fin;
        }
    };
    assert_eq!(fin["id"], 1);
    assert_eq!(fin["result"]["exit_code"], 7, "{fin}");
    assert_eq!(seen.out, b"out1\nout2");
    assert_eq!(seen.err, b"err1\n");
    drop(r);
    h.join().unwrap();
}

/// `output_max` counts streams 1 and 2 together: exactly that many bytes
/// are sent, the byte past it kills the group, and the overrun names the
/// stream that crossed it with the reaped status.
#[test]
fn stream_output_over_the_cap_is_cut_and_killed() {
    let programs = std::sync::Arc::new(sh_programs());
    let (tx, rx) = std::sync::mpsc::channel();
    let mut d = Dispatcher::new();
    d.register::<Logs, _>(move |ctx, NoParams {}| {
        let r = Cmd::new(programs.get(Program::Docker)?)
            .lit("-c")
            .lit("printf 0123; sleep 0.2; printf 456 >&2; sleep 30")
            .stream(
                ctx,
                &RunOptions {
                    output_max: Some(5),
                    ..fast()
                },
            );
        let e = r.expect_err("the cap was crossed");
        let _ = tx.send(matches!(
            e,
            ExecError::OutputLimit {
                stream: OutStream::Stderr,
                max: 5,
                value: 7,
                status: Some(_),
                ..
            }
        ));
        Err(e.into())
    });
    let (client, h) = spawn_server(server(d));
    let started = Instant::now();
    (&client).write_all(&req(1, "docker.logs")).unwrap();
    let mut r = Reader {
        sock: client,
        buf: Vec::new(),
    };
    let mut seen = Seen::default();
    let fin = loop {
        let v = r.next().expect("the server closed before responding");
        if let Some(fin) = seen.take(v) {
            break fin;
        }
    };
    assert!(rx.recv().unwrap(), "unexpected error shape");
    assert_eq!(fin["error"]["data"]["limit"], "child_stderr", "{fin}");
    assert_eq!(seen.out, b"0123");
    assert_eq!(seen.err, b"4");
    assert!(started.elapsed() < Duration::from_secs(10));
    drop(r);
    h.join().unwrap();
}

/// `timeout` bounds a streaming child too: it is killed with its group and
/// the run ends in the typed timeout, which reaches the peer as
/// `limit_exceeded` (`child_timeout_ms`).
#[test]
fn a_stream_timeout_kills_the_child_and_is_limit_exceeded() {
    let programs = std::sync::Arc::new(sh_programs());
    let (tx, rx) = std::sync::mpsc::channel();
    let mut d = Dispatcher::new();
    d.register::<Logs, _>(move |ctx, NoParams {}| {
        let r = Cmd::new(programs.get(Program::Docker)?)
            .lit("-c")
            .lit("printf 0123; sleep 30")
            .stream(
                ctx,
                &RunOptions {
                    timeout: Some(Duration::from_millis(400)),
                    ..fast()
                },
            );
        let e = r.expect_err("the timeout passed");
        let _ = tx.send(matches!(e, ExecError::Timeout { .. }));
        Err(e.into())
    });
    let (client, h) = spawn_server(server(d));
    let started = Instant::now();
    (&client).write_all(&req(1, "docker.logs")).unwrap();
    let mut r = Reader {
        sock: client,
        buf: Vec::new(),
    };
    let mut seen = Seen::default();
    let fin = loop {
        let v = r.next().expect("the server closed before responding");
        if let Some(fin) = seen.take(v) {
            break fin;
        }
    };
    assert!(rx.recv().unwrap(), "unexpected error shape");
    assert_eq!(fin["error"]["data"]["limit"], "child_timeout_ms", "{fin}");
    assert_eq!(seen.out, b"0123");
    assert!(started.elapsed() < Duration::from_secs(10));
    drop(r);
    h.join().unwrap();
}
#[test]
fn a_vanished_peer_terminates_a_streaming_child() {
    vanished_peer(false);
}

/// Early client bytes (unread until the response) do not stop the helper
/// noticing the hang-up: a quiet `logs --follow` must end with its client.
#[test]
fn a_vanished_peer_is_noticed_after_early_bytes() {
    vanished_peer(true);
}

fn vanished_peer(early: bool) {
    let programs = std::sync::Arc::new(sh_programs());
    let (tx, rx) = std::sync::mpsc::channel();
    let mut d = Dispatcher::new();
    d.register::<Logs, _>(move |ctx, NoParams {}| {
        let r = Cmd::new(programs.get(Program::Docker)?)
            .lit("-c")
            .lit("sleep 30")
            .stream(
                ctx,
                &RunOptions {
                    timeout: None,
                    ..fast()
                },
            );
        let _ = tx.send(r.as_ref().err().map(ToString::to_string));
        Ok(json!({ "exit_code": r?.exit_code() }))
    });
    let (client, h) = spawn_server(server(d));
    let started = Instant::now();
    (&client).write_all(&req(1, "docker.logs")).unwrap();
    if early {
        thread::sleep(Duration::from_millis(100));
        (&client).write_all(&req(2, "meta.hello")).unwrap();
    }
    thread::sleep(Duration::from_millis(200));
    drop(client);
    let err = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(
        err.as_deref().is_some_and(|e| e.contains("peer went away")),
        "{err:?}"
    );
    h.join().unwrap();
    assert!(started.elapsed() < Duration::from_secs(10));
}

fn send(client: &UnixStream, line: &[u8]) {
    (&*client).write_all(line).unwrap();
}

#[test]
fn interactive_input_and_output_interleave() {
    let programs = std::sync::Arc::new(sh_programs());
    let mut d = Dispatcher::new();
    d.register::<Exec, _>(move |ctx, NoParams {}| {
        let status = Cmd::new(programs.get(Program::Docker)?)
            .lit("-c")
            .lit("cat; echo done >&2")
            .interactive(ctx, &fast(), 1024)?;
        Ok(json!({ "exit_code": status.exit_code() }))
    });
    let (client, h) = spawn_server(server(d));
    send(&client, &req(5, "docker.exec"));
    let data = |b: &[u8]| -> Vec<u8> {
        data_notifications(5, STREAM_IN, b)
            .flat_map(|n| n.to_line())
            .collect()
    };
    send(&client, &data(b"one\n"));
    let mut r = Reader {
        sock: client.try_clone().unwrap(),
        buf: Vec::new(),
    };
    let mut seen = Seen::default();
    // The first line comes back before the second is sent: the input is
    // live, not buffered to the end.
    while seen.out != b"one\n" {
        let v = r.next().expect("closed early");
        assert!(seen.take(v).is_none(), "responded before input ended");
    }
    send(&client, &data(b"two\n"));
    send(&client, &end_notification(5, STREAM_IN).to_line());
    let fin = loop {
        if let Some(f) = seen.take(r.next().expect("closed early")) {
            break f;
        }
    };
    assert_eq!(fin["id"], 5);
    assert_eq!(fin["result"]["exit_code"], 0, "{fin}");
    assert_eq!(seen.out, b"one\ntwo\n");
    assert_eq!(seen.err, b"done\n");
    drop((r, client));
    h.join().unwrap();
}

#[test]
fn interactive_input_over_its_limit_fails_and_closes() {
    let programs = std::sync::Arc::new(sh_programs());
    let mut d = Dispatcher::new();
    d.register::<Exec, _>(move |ctx, NoParams {}| {
        let status = Cmd::new(programs.get(Program::Docker)?)
            .lit("-c")
            .lit("cat >/dev/null")
            .interactive(ctx, &fast(), 4)?;
        Ok(json!({ "exit_code": status.exit_code() }))
    });
    let (client, h) = spawn_server(server(d));
    send(&client, &req(2, "docker.exec"));
    for n in data_notifications(2, STREAM_IN, b"12345") {
        send(&client, &n.to_line());
    }
    let mut r = Reader {
        sock: client.try_clone().unwrap(),
        buf: Vec::new(),
    };
    let fin = r.next().unwrap();
    assert_eq!(fin["error"]["data"]["kind"], "limit_exceeded", "{fin}");
    assert_eq!(fin["error"]["data"]["limit"], "stream_in_total");
    assert_eq!(fin["error"]["data"]["connection"], "closed");
    drop((r, client));
    h.join().unwrap();
}

#[test]
fn a_foreign_line_in_live_input_is_invalid_request() {
    let programs = std::sync::Arc::new(sh_programs());
    let mut d = Dispatcher::new();
    d.register::<Exec, _>(move |ctx, NoParams {}| {
        let status = Cmd::new(programs.get(Program::Docker)?)
            .lit("-c")
            .lit("cat >/dev/null")
            .interactive(ctx, &fast(), 1024)?;
        Ok(json!({ "exit_code": status.exit_code() }))
    });
    let (client, h) = spawn_server(server(d));
    send(&client, &req(3, "docker.exec"));
    // stream 0 of another call.
    for n in data_notifications(9, STREAM_IN, b"x") {
        send(&client, &n.to_line());
    }
    let mut r = Reader {
        sock: client.try_clone().unwrap(),
        buf: Vec::new(),
    };
    let fin = r.next().unwrap();
    assert_eq!(fin["error"]["data"]["kind"], "invalid_request", "{fin}");
    drop((r, client));
    h.join().unwrap();
}

/// A held child lives until dropped, and dropping it kills and reaps it.
#[test]
fn a_held_child_is_reaped_on_drop() {
    let p = sh_programs();
    let held = hold(&sh(&p, "sleep 30")).unwrap();
    drop(held);
}
