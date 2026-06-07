//! VM integration tests: the remote mkdir mutex (hlctl_core::lock).
//!
//! Every test is `#[ignore]` + `#[serial]` and requires a live QEMU VM.
//! Run via:
//!   cargo test -p hlctl-cli --test integration lock -- --ignored --test-threads=1
//!
//! Lock paths are built under TEST_DOCKER_ROOT so the deploy user can create
//! and remove them without privilege escalation.
//!
//! Each test cleans up its own lock directory so a failed test never strands a
//! lock that would block subsequent tests.  The remote TTL watchdog spawned by
//! `acquire` (sleep 3600; rmdir) is harmless — it will attempt to rmdir an
//! already-gone directory and silently succeed or fail.

use std::time::Duration;

use serial_test::serial;
use tokio::time::sleep;

use crate::common::compose::TEST_DOCKER_ROOT;
use crate::common::ssh::ssh;
use crate::common::vm::{runner, vm_node};

use hlctl_core::error::HlError;
use hlctl_core::lock::{acquire, lock_path};

// ---------------------------------------------------------------------------
// Pure contract test — no SSH required
// ---------------------------------------------------------------------------

/// `lock_path` produces `<docker_root>/<service>/.deploy-lock`.
///
/// This is a pure function; no VM needed.
#[test]
fn test_lock_path_contract() {
    let result = lock_path(TEST_DOCKER_ROOT, "svc");
    let expected = format!("{TEST_DOCKER_ROOT}/svc/.deploy-lock");
    assert_eq!(
        result, expected,
        "lock_path contract mismatch: expected '{expected}', got '{result}'"
    );

    // Trailing slash on docker_root must be trimmed.
    let with_slash = lock_path(&format!("{TEST_DOCKER_ROOT}/"), "svc");
    assert_eq!(
        with_slash, expected,
        "lock_path must trim trailing slash; got '{with_slash}'"
    );
}

// ---------------------------------------------------------------------------
// VM-backed lock tests
// ---------------------------------------------------------------------------

/// Acquiring a lock creates the directory on the VM; releasing it removes it.
#[tokio::test]
#[ignore]
#[serial]
async fn test_acquire_then_release() {
    let vm = vm_node();
    let run = runner(vm);

    // Ensure parent dirs exist.
    ssh(vm, &format!("mkdir -p {TEST_DOCKER_ROOT}/locktest-1"));
    let path = lock_path(TEST_DOCKER_ROOT, "locktest-1");

    // Clean up any leftover lock from a previous failed run.
    ssh(vm, &format!("rmdir {path} 2>/dev/null || true"));

    let guard = acquire(run, &vm.host, &vm.user, &path)
        .await
        .expect("acquire must succeed when lock is not held");

    // Assert the lock directory EXISTS on the VM.
    let check = ssh(vm, &format!("test -d {path} && echo yes"));
    assert_eq!(
        check.stdout.trim(),
        "yes",
        "lock directory must exist after acquire; path={path}"
    );

    // Release and assert the directory is GONE.
    guard.release().await.expect("release must succeed");

    let gone = ssh(vm, &format!("test -d {path} && echo exists || echo gone"));
    assert_eq!(
        gone.stdout.trim(),
        "gone",
        "lock directory must be removed after release; path={path}"
    );

    // Cleanup parent dir.
    ssh(vm, &format!("rm -rf {TEST_DOCKER_ROOT}/locktest-1"));
}

/// A second acquire on a held path must return `Err(HlError::Locked)` whose
/// message contains the lock path.  After releasing the first guard, a third
/// acquire must succeed.
#[tokio::test]
#[ignore]
#[serial]
async fn test_second_acquire_is_blocked() {
    let vm = vm_node();

    // Ensure parent dirs exist.
    ssh(vm, &format!("mkdir -p {TEST_DOCKER_ROOT}/locktest-2"));
    let path = lock_path(TEST_DOCKER_ROOT, "locktest-2");

    // Clean up any leftover lock from a previous failed run.
    ssh(vm, &format!("rmdir {path} 2>/dev/null || true"));

    let run1 = runner(vm);
    let run2 = runner(vm);
    let run3 = runner(vm);

    // First acquire succeeds.
    let guard1 = acquire(run1, &vm.host, &vm.user, &path)
        .await
        .expect("first acquire must succeed");

    // Second acquire on the same path must fail with HlError::Locked.
    let result2 = acquire(run2, &vm.host, &vm.user, &path).await;
    assert!(
        result2.is_err(),
        "second acquire must fail while lock is held"
    );

    match result2.unwrap_err() {
        HlError::Locked { message } => {
            assert!(
                message.contains(&path),
                "Locked message must contain the lock path '{path}'; got: '{message}'"
            );
        }
        other => panic!("expected HlError::Locked; got: {other:?}"),
    }

    // Release the first guard.
    guard1
        .release()
        .await
        .expect("release of first guard must succeed");

    // Third acquire on the now-free path must succeed.
    let guard3 = acquire(run3, &vm.host, &vm.user, &path)
        .await
        .expect("third acquire must succeed after first guard was released");

    // Release and clean up.
    guard3
        .release()
        .await
        .expect("release of third guard must succeed");
    ssh(vm, &format!("rm -rf {TEST_DOCKER_ROOT}/locktest-2"));
}

/// Calling `release()` twice must be idempotent — both calls return Ok and the
/// directory is gone after the first release.
#[tokio::test]
#[ignore]
#[serial]
async fn test_release_is_idempotent() {
    let vm = vm_node();
    let run = runner(vm);

    ssh(vm, &format!("mkdir -p {TEST_DOCKER_ROOT}/locktest-3"));
    let path = lock_path(TEST_DOCKER_ROOT, "locktest-3");
    ssh(vm, &format!("rmdir {path} 2>/dev/null || true"));

    let guard = acquire(run, &vm.host, &vm.user, &path)
        .await
        .expect("acquire must succeed");

    // First release.
    guard.release().await.expect("first release must succeed");

    // Assert directory is gone.
    let gone = ssh(vm, &format!("test -d {path} && echo exists || echo gone"));
    assert_eq!(
        gone.stdout.trim(),
        "gone",
        "lock directory must be gone after first release; path={path}"
    );

    // Second release must be a no-op (not panic, not error).
    guard
        .release()
        .await
        .expect("second release must be a no-op, not an error");

    // Directory must still be gone.
    let still_gone = ssh(vm, &format!("test -d {path} && echo exists || echo gone"));
    assert_eq!(
        still_gone.stdout.trim(),
        "gone",
        "lock directory must still be gone after second release; path={path}"
    );

    // Cleanup.
    ssh(vm, &format!("rm -rf {TEST_DOCKER_ROOT}/locktest-3"));
}

/// Dropping a `LockGuard` without calling `release()` must eventually remove
/// the lock directory via the detached Tokio task spawned in `Drop`.
///
/// Because `Drop` delegates to the same `rmdir_remote` helper as `release()`,
/// this test is primarily verifying the drop path reaches the VM.
/// We keep the runtime alive after drop and poll for a few seconds.
///
/// Note: if the detached spawn proves flaky (e.g. runtime shut down before the
/// task fires), this effectively tests the same rmdir path as release().
/// The remote TTL watchdog (sleep 3600; rmdir) is an independent backstop.
#[tokio::test]
#[ignore]
#[serial]
async fn test_drop_releases_lock() {
    let vm = vm_node();
    let run = runner(vm);

    ssh(vm, &format!("mkdir -p {TEST_DOCKER_ROOT}/locktest-4"));
    let path = lock_path(TEST_DOCKER_ROOT, "locktest-4");
    ssh(vm, &format!("rmdir {path} 2>/dev/null || true"));

    // Acquire in an inner scope without calling release — let Drop fire.
    {
        let _guard = acquire(run, &vm.host, &vm.user, &path)
            .await
            .expect("acquire must succeed");

        // _guard drops here, spawning a detached rmdir task on the tokio runtime.
    }

    // Drop spawned a DETACHED tokio task to run the remote rmdir. Under the
    // default current-thread test runtime that task only makes progress when we
    // hand control back to the runtime — so we must poll with `sleep().await`
    // (which yields) rather than the blocking `poll_until` helper (sync ssh +
    // thread::sleep never yields, starving the detached task forever).
    let mut gone = false;
    for _ in 0..50 {
        sleep(Duration::from_millis(200)).await; // yield → detached rmdir can run
        let out = ssh(vm, &format!("test -d {path} && echo exists || echo gone"));
        if out.stdout.trim() == "gone" {
            gone = true;
            break;
        }
    }

    assert!(
        gone,
        "Drop must have removed the lock directory within ~10s via the detached rmdir task; path={path}"
    );

    // Cleanup.
    ssh(vm, &format!("rm -rf {TEST_DOCKER_ROOT}/locktest-4"));
}
