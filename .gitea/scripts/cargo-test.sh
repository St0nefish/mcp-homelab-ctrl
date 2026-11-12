#!/usr/bin/env bash
# The workspace unit tests, the way CI runs them (ci.yml `rust` and `test`, master.yml
# `test`). Run it from the repository root.
#
# Why not a bare `cargo test --workspace`: the helper's fixtures (hlctrl-priv: file,
# secret, lock, docker, zfs, btrfs and update ops) name the test's own uid as the policy's
# `peer_uid`, and a policy may not name uid 0. Run as root they find nothing to test and
# return early, which the test harness reports as `ok`. So:
#
#   - HLCTRL_REQUIRE_FULL_TESTS=1 is exported: a test that skips for a missing
#     precondition (root, no tmpfs for the lock directories, ...) panics instead.
#   - Not root: one `cargo test --locked --workspace`.
#   - Root: everything but hlctrl-priv runs as before; the hlctrl-priv tests are built as
#     root and run as an unprivileged uid ($HLCTRL_TEST_UID, default 65534) through cargo's
#     target runner; then the few tests that need root (`#[ignore = "needs root"]` and
#     `skip_needs_root`) run as root with HLCTRL_REQUIRE_ROOT_TESTS=1.
#
# Needs for the unprivileged pass: `setpriv` (util-linux); the workspace, the target
# directory and the temp directory reachable (searchable and, for the temp directory and
# `<target>/tmp`, writable) by that uid; a tmpfs temp directory or /dev/shm for the lock
# directories. The script checks these before running and says which one is missing.
#
# Usage: cargo-test.sh
set -euo pipefail
shopt -s inherit_errexit

export HLCTRL_REQUIRE_FULL_TESTS=1

die() {
  echo "::error::cargo-test.sh: $*" >&2
  exit 1
}

if [[ "$(id -u)" -ne 0 ]]; then
  cargo test --locked --workspace
  echo "cargo-test.sh: not root, so the tests that need root did not run" >&2
  exit 0
fi

uid=${HLCTRL_TEST_UID:-65534}
if [[ ! "$uid" =~ ^[1-9][0-9]*$ ]]; then
  die "HLCTRL_TEST_UID='${uid}' is not an unprivileged uid"
fi
command -v setpriv >/dev/null || die "setpriv (util-linux) is needed to run the helper's tests as uid ${uid}"
as_user=(setpriv "--reuid=${uid}" "--regid=${uid}" --clear-groups)

# Everything else, as before.
cargo test --locked --workspace --exclude hlctrl-priv

# The helper's tests: build as root, run as the unprivileged uid.
cargo test --locked -p hlctrl-priv --no-run

target_dir=$(cargo metadata --locked --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
[[ -n "$target_dir" && -d "$target_dir" ]] || die "cannot find the cargo target directory"
# `CARGO_TARGET_TMPDIR`: cargo creates it root-owned, and one test makes a scratch directory in it.
mkdir -p "${target_dir}/tmp"
chmod 1777 "${target_dir}/tmp"
for dir in "$PWD" "$target_dir" "${target_dir}/debug/deps"; do
  "${as_user[@]}" test -d "$dir" -a -x "$dir" ||
    die "uid ${uid} cannot enter ${dir}: make it and its parents searchable (a+x), or set HLCTRL_TEST_UID"
done
"${as_user[@]}" test -r "$PWD/Cargo.toml" -a -r "$PWD/crates/hlctrl-priv/src" ||
  die "uid ${uid} cannot read the sources under ${PWD}"
tmp=${TMPDIR:-/tmp}
"${as_user[@]}" test -d "$tmp" -a -w "$tmp" -a -x "$tmp" ||
  die "uid ${uid} cannot write the temp directory ${tmp}: point TMPDIR at a directory it can"

host=$(rustc -vV | sed -n 's/^host: //p')
[[ -n "$host" ]] || die "cannot read the host triple from rustc -vV"
runner_var="CARGO_TARGET_$(tr 'a-z-' 'A-Z_' <<<"$host")_RUNNER"
env "${runner_var}=${as_user[*]}" cargo test --locked -p hlctrl-priv

# The root-only tests. Each command must run at least one test: a filter that matches
# nothing passes silently, which is the failure this script exists to prevent. Each
# command names one test binary, so the check holds for each binary on its own.
out=$(mktemp)
trap 'rm -f "$out"' EXIT
run_as_root() {
  HLCTRL_REQUIRE_ROOT_TESTS=1 cargo test --locked -p hlctrl-priv "$@" 2>&1 | tee "$out"
  grep -Eq 'test result: ok\. [1-9][0-9]* passed' "$out" || die "no root-only test ran for: $*"
}
run_as_root --lib -- an_ancestor_owned_by_another_uid_is_refused
# `remove_tree_refuses_a_nested_mount` mounts filesystems, which the CI container may not
# do (no CAP_SYS_ADMIN); run it by hand with sudo where mounting is allowed.
run_as_root --test fs_ops -- --ignored --skip remove_tree_refuses_a_nested_mount
run_as_root --test server -- --ignored
