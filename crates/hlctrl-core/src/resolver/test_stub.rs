//! Stub `op` programs for tests, shared by every crate's test suite (with the
//! `test-support` feature).
//!
//! A stub is written by a short-lived `/bin/sh`, never by the test's own
//! process. Tests run on many threads and every spawn forks the process: a
//! child forked while a write fd is open keeps a copy of it until its own exec
//! (CLOEXEC does not help before then), and exec of a file with a writer
//! anywhere fails with `ETXTBSY` ("Text file busy"). The shell's fd table is
//! never copied by a test thread, and the file is complete and closed once the
//! writer returns. Do not write a stub with `std::fs::write`.

use std::path::{Path, PathBuf};

use super::op_cli::OpResolver;

/// Writes `contents` verbatim to `path` and makes it executable (mode 755),
/// from a short-lived `/bin/sh` (see the module note). Use it for every test
/// fixture that is written and then executed: a stub, a git hook.
#[allow(
    clippy::disallowed_methods,
    reason = "a test fixture writer, not an operation's child"
)]
pub fn write_executable(path: &Path, contents: &str) {
    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"printf '%s' "$1" > "$2" && chmod 755 "$2""#)
        .arg("sh")
        .arg(contents)
        .arg(path)
        .status()
        .expect("spawn the fixture writer");
    assert!(status.success(), "writing {path:?} failed: {status}");
}

/// Writes an executable `dir/op-stub` that ignores its arguments and runs
/// `body`; returns its path.
pub fn script_stub(dir: &Path, body: &str) -> PathBuf {
    let path = dir.join("op-stub");
    write_executable(&path, &format!("#!/bin/sh\n{body}\n"));
    path
}

/// A resolver whose `op` prints `value`, or fails when `None` (so a test can
/// tell whether the reference was resolved at all). The value is kept in
/// `dir/op-value`, which is data, never executed.
pub fn value_resolver(dir: &Path, value: Option<&str>) -> OpResolver {
    let body = match value {
        Some(v) => {
            let file = dir.join("op-value");
            std::fs::write(&file, v).expect("write the stub's value");
            format!("exec cat '{}'", file.display())
        }
        None => "echo 'resolver must not be called' >&2; exit 1".to_string(),
    };
    OpResolver::new("token".to_string()).with_program(script_stub(dir, &body))
}
