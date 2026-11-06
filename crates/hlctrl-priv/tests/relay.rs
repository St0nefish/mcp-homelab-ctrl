//! `hlctrl-priv relay` as the binary sshd's `ForceCommand` runs (§3.2).
//!
//! The relay's copying is unit-tested in `src/relay.rs` against a socket in a
//! tempdir. Here the binary's own wiring is checked: on a host with no helper
//! listening it writes nothing to stdout and exits with the distinct status
//! the client classifies as `helper_unavailable`.

#![allow(
    clippy::disallowed_methods,
    reason = "the test runs the built binary and checks a fixed path"
)]

use std::process::{Command, Stdio};

use hlctrl_priv::proto::{HELPER_SOCKET_PATH, RELAY_EXIT_UNAVAILABLE};

#[path = "support/require.rs"]
mod require;

fn relay(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_hlctrl-priv"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run hlctrl-priv")
}

#[test]
fn relay_without_a_helper_exits_unavailable_and_writes_nothing() {
    if std::path::Path::new(HELPER_SOCKET_PATH).exists() {
        require::skip(format!("{HELPER_SOCKET_PATH} exists on this host"));
        return;
    }
    let out = relay(&["relay"]);
    assert_eq!(
        out.status.code(),
        Some(i32::from(RELAY_EXIT_UNAVAILABLE)),
        "{out:?}"
    );
    assert!(out.stdout.is_empty(), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(HELPER_SOCKET_PATH), "{stderr}");
}

#[test]
fn relay_takes_no_arguments() {
    let out = relay(&["relay", "/tmp/other.sock"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty(), "{out:?}");
}
