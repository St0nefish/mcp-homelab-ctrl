//! How a test says "this host cannot run me" without a skip passing for a run.
//!
//! The Rust test harness has no skip: a test that cannot run returns early,
//! which reports `ok`. Every such early return goes through [`skip`] (or
//! [`skip_needs_root`]) so that a gated environment, CI, turns it into a failure
//! instead of a green run that checked nothing.
//!
//! - `HLCTRL_REQUIRE_FULL_TESTS` (any value but empty or `0`): a missing
//!   precondition (the test ran as root, the temp directory is not on tmpfs,
//!   `/dev/shm` is absent, ...) panics. `.github/scripts/cargo-test.sh` exports
//!   it for CI. Unset, [`skip`] prints the reason and the test returns.
//! - `HLCTRL_REQUIRE_ROOT_TESTS` (same rule): a test that needs root and runs
//!   unprivileged panics. Only the root pass of `cargo-test.sh` sets it; a test
//!   that needs root is skipped everywhere else.
//!
//! Included by path (`#[path = ".../tests/support/require.rs"] mod ...`) from
//! the library's unit tests and from each integration test that skips, like
//! `tmpfs.rs`. `hlctrl-core`'s `priv_client::testing` carries its own copy of
//! [`skip`], since it cannot reach this file.

use std::fmt::Display;

/// The variable that makes [`skip`] fail.
pub const REQUIRE_FULL_TESTS: &str = "HLCTRL_REQUIRE_FULL_TESTS";
/// The variable that makes [`skip_needs_root`] fail.
pub const REQUIRE_ROOT_TESTS: &str = "HLCTRL_REQUIRE_ROOT_TESTS";

/// Whether a gate variable's value turns it on: anything but unset, empty or `0`.
fn gate_on(value: Option<&str>) -> bool {
    value.is_some_and(|v| !v.is_empty() && v != "0")
}

fn gate(var: &str) -> bool {
    gate_on(std::env::var(var).ok().as_deref())
}

/// A test cannot run here for lack of a precondition: print why and let the
/// caller return, or, when `HLCTRL_REQUIRE_FULL_TESTS` is set, panic.
#[allow(dead_code, reason = "each including test target uses a subset")]
pub fn skip(reason: impl Display) {
    if gate(REQUIRE_FULL_TESTS) {
        panic!(
            "test cannot run: {reason}. {REQUIRE_FULL_TESTS} is set, so a skipped test fails; \
             fix the environment (these tests need an unprivileged uid and a tmpfs temp \
             directory or /dev/shm, see CLAUDE.md)"
        );
    }
    eprintln!("skipping: {reason}");
}

/// A test needs root and this run is not root: print why and let the caller
/// return, or, when `HLCTRL_REQUIRE_ROOT_TESTS` is set, panic.
#[allow(dead_code, reason = "each including test target uses a subset")]
pub fn skip_needs_root(reason: impl Display) {
    if gate(REQUIRE_ROOT_TESTS) {
        panic!("test needs root: {reason}. {REQUIRE_ROOT_TESTS} is set, so this skip fails");
    }
    eprintln!("skipping: {reason}");
}

#[cfg(test)]
mod require_tests {
    use super::gate_on;

    #[test]
    fn a_gate_is_on_for_any_value_but_unset_empty_or_zero() {
        assert!(!gate_on(None));
        assert!(!gate_on(Some("")));
        assert!(!gate_on(Some("0")));
        assert!(gate_on(Some("1")));
        assert!(gate_on(Some("true")));
    }
}
