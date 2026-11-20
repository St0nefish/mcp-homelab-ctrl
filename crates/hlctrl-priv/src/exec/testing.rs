//! Test-only seams of the exec module. The whole module is `cfg(test)`
//! (see `mod.rs`), so none of it exists in a production build:
//!
//! - fixture programs: `Programs::for_tests` (in `program.rs`, also
//!   `cfg(test)`) maps a [`Program`] to any path, typically `/bin/sh`;
//! - [`TestArg`]: an [`ArgValue`] from any string, for fixture scripts'
//!   operands (a tempdir path, a marker);
//! - [`Held`]: a child kept running while a test does something else.

use std::borrow::Cow;
use std::ffi::OsStr;

use super::cmd::{ArgValue, Cmd, sealed};
use super::spawn::{Running, StdinMode, spawn};
use super::{ExecError, Program, Programs};
use crate::proto::ops::Platform;

/// Any string as one argv element. Test builds only.
#[derive(Debug, Clone)]
pub(crate) struct TestArg(pub String);

impl sealed::Sealed for TestArg {}
impl ArgValue for TestArg {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// `Program::Zfs` (and every other program) as `/bin/sh`.
pub(crate) fn sh_programs() -> Programs {
    Programs::for_tests(Platform::Debian, &Program::ALL.map(|p| (p, "/bin/sh")))
}

/// Write an executable fixture script at `path` without ever holding a
/// writable fd to it in this process.
///
/// Tests run on many threads, and every spawn forks this process: a child
/// forked while a write fd is open keeps a copy of it until its own exec
/// closes it (CLOEXEC does not help before the exec). Exec of a file with a
/// writer anywhere fails with `ETXTBSY`. So the file is written by a
/// short-lived `/bin/sh`, whose fd table no test thread ever copies, and is
/// complete and closed once this returns.
#[allow(
    clippy::disallowed_methods,
    reason = "a test fixture writer, not an operation's child"
)]
pub(crate) fn write_script(path: &std::path::Path, body: &str) {
    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"printf '%s' "$1" > "$2" && chmod 755 "$2""#)
        .arg("sh")
        .arg(body)
        .arg(path)
        .status()
        .expect("spawn the fixture writer");
    assert!(status.success(), "writing {path:?} failed: {status}");
}

/// Run `git <args>` in `dir` to build a test fixture (a temp origin, a
/// clone), with no system or global configuration and a fixed identity;
/// panics with git's stderr on failure. Not an operation's child.
#[allow(
    clippy::disallowed_methods,
    reason = "a test fixture builder, not an operation's child"
)]
pub(crate) fn git_fixture(git: &str, dir: &std::path::Path, args: &[&str]) {
    let out = std::process::Command::new(git)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(["-c", "init.defaultBranch=master"])
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Run `git <args>` in `dir` with `input` on stdin and return its stdout, for
/// a test that inspects a fixture (a commit id, what `git credential` does
/// with a helper). The environment is cleared but for a fixed `PATH`,
/// `HOME=dir`, no system or global configuration and no prompt; panics with
/// git's stderr on failure. Not an operation's child.
#[allow(
    clippy::disallowed_methods,
    reason = "a test fixture probe, not an operation's child"
)]
pub(crate) fn git_fixture_io(
    git: &str,
    dir: &std::path::Path,
    args: &[&str],
    input: &[u8],
) -> Vec<u8> {
    use std::io::Write as _;
    use std::process::Stdio;
    let mut child = std::process::Command::new(git)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run git");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(input)
        .expect("write git's stdin");
    let out = child.wait_with_output().expect("wait for git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Make an unencrypted Ed25519 key pair `<path>` and `<path>.pub` with the
/// `ssh-keygen` at `keygen`, for a test that signs fixture commits; panics
/// with its stderr on failure. Not an operation's child.
#[allow(
    clippy::disallowed_methods,
    reason = "a test fixture builder, not an operation's child"
)]
pub(crate) fn ssh_keygen_fixture(keygen: &str, path: &std::path::Path) {
    let out = std::process::Command::new(keygen)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f"])
        .arg(path)
        .output()
        .expect("run ssh-keygen");
    assert!(
        out.status.success(),
        "ssh-keygen: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A started child the test holds; dropping it kills the group and reaps.
pub(crate) struct Held(Running);

impl Held {
    /// The child's pid, to inspect it from outside (`/proc/<pid>/fd`).
    pub(crate) fn pid(&self) -> i32 {
        self.0.pid_raw()
    }
}

/// Start `cmd` and return without waiting. By the time this returns the
/// child has exec'd (std waits for the exec to succeed or fail).
pub(crate) fn hold(cmd: &Cmd<'_>) -> Result<Held, ExecError> {
    spawn(cmd, StdinMode::Null).map(Held)
}
