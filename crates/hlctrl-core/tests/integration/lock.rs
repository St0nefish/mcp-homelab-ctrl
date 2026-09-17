//! VM integration tests: the remote mkdir mutex (hlctrl_core::lock).
//!
//! Every test is `#[ignore]` + `#[serial]` and requires a live QEMU VM.
//! Run via:
//!   cargo test -p hlctrl-cli --test integration lock -- --ignored --test-threads=1
//!
//! Lock paths are built under TEST_DOCKER_ROOT so the deployer user can create
//! and remove them without privilege escalation (via the sudo rules installed
//! in the VM by the test harness).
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

use hlctrl_core::error::HlError;
use hlctrl_core::lock::{LockMeta, acquire, deploy_lock_path};

// ---------------------------------------------------------------------------
// Pure contract test — no SSH required
// ---------------------------------------------------------------------------

/// `deploy_lock_path` produces the canonical path:
///   - `locks_dir` = `<docker_root>/.deployer/locks`
///   - `lock_path` = `<docker_root>/.deployer/locks/<project>.lock`
///
/// This is a pure function; no VM needed.
#[test]
fn test_lock_path_contract() {
    let (locks_dir, lock_path) = deploy_lock_path(TEST_DOCKER_ROOT, "svc");
    let expected_locks_dir = format!("{TEST_DOCKER_ROOT}/.deployer/locks");
    let expected_lock_path = format!("{TEST_DOCKER_ROOT}/.deployer/locks/svc.lock");

    assert_eq!(
        locks_dir, expected_locks_dir,
        "locks_dir contract mismatch: expected '{expected_locks_dir}', got '{locks_dir}'"
    );
    assert_eq!(
        lock_path, expected_lock_path,
        "lock_path contract mismatch: expected '{expected_lock_path}', got '{lock_path}'"
    );

    // Trailing slash on docker_root must be trimmed.
    let (_, with_slash_path) = deploy_lock_path(&format!("{TEST_DOCKER_ROOT}/"), "svc");
    assert_eq!(
        with_slash_path, expected_lock_path,
        "lock_path must trim trailing slash; got '{with_slash_path}'"
    );
}

// ---------------------------------------------------------------------------
// VM-backed lock tests
// ---------------------------------------------------------------------------

/// Acquiring a lock creates the directory on the VM; releasing it removes
/// both the lock directory and the meta.json inside it.
#[tokio::test]
#[ignore]
#[serial]
async fn test_acquire_then_release() {
    let vm = vm_node();
    let run = runner(vm);

    let (_, lock_path) = deploy_lock_path(TEST_DOCKER_ROOT, "locktest-1");

    // Clean up any leftover lock from a previous failed run.
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));

    let meta = LockMeta::new("homelab-ctrl", &vm.host, "locktest-1", 3600, None);
    let guard = acquire(run, &vm.host, &vm.user, &lock_path, Some(meta))
        .await
        .expect("acquire must succeed when lock is not held");

    // Assert the lock directory EXISTS on the VM.
    let check = ssh(vm, &format!("sudo test -d {lock_path} && echo yes"));
    assert_eq!(
        check.stdout.trim(),
        "yes",
        "lock directory must exist after acquire; path={lock_path}"
    );

    // Release and assert the directory AND meta.json are GONE.
    guard.release().await.expect("release must succeed");

    let dir_gone = ssh(
        vm,
        &format!("sudo test -d {lock_path} && echo exists || echo gone"),
    );
    assert_eq!(
        dir_gone.stdout.trim(),
        "gone",
        "lock directory must be removed after release; path={lock_path}"
    );

    let meta_gone = ssh(
        vm,
        &format!("sudo test -f {lock_path}/meta.json && echo exists || echo gone"),
    );
    assert_eq!(
        meta_gone.stdout.trim(),
        "gone",
        "meta.json must be removed after release; path={lock_path}/meta.json"
    );

    // Cleanup locks_dir.
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));
}

/// A second acquire on a held path must return `Err(HlError::Locked)` whose
/// message contains the lock path.  After releasing the first guard, a third
/// acquire must succeed.
#[tokio::test]
#[ignore]
#[serial]
async fn test_second_acquire_is_blocked() {
    let vm = vm_node();

    let (_, lock_path) = deploy_lock_path(TEST_DOCKER_ROOT, "locktest-2");

    // Clean up any leftover lock from a previous failed run.
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));

    let run1 = runner(vm);
    let run2 = runner(vm);
    let run3 = runner(vm);

    // First acquire succeeds.
    let guard1 = acquire(run1, &vm.host, &vm.user, &lock_path, None)
        .await
        .expect("first acquire must succeed");

    // Second acquire on the same path must fail with HlError::Locked.
    let result2 = acquire(run2, &vm.host, &vm.user, &lock_path, None).await;
    assert!(
        result2.is_err(),
        "second acquire must fail while lock is held"
    );

    match result2.unwrap_err() {
        HlError::Locked { message } => {
            assert!(
                message.contains(&lock_path),
                "Locked message must contain the lock path '{lock_path}'; got: '{message}'"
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
    let guard3 = acquire(run3, &vm.host, &vm.user, &lock_path, None)
        .await
        .expect("third acquire must succeed after first guard was released");

    // Release and clean up.
    guard3
        .release()
        .await
        .expect("release of third guard must succeed");
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));
}

/// Calling `release()` twice must be idempotent — both calls return Ok and the
/// directory is gone after the first release.
#[tokio::test]
#[ignore]
#[serial]
async fn test_release_is_idempotent() {
    let vm = vm_node();
    let run = runner(vm);

    let (_, lock_path) = deploy_lock_path(TEST_DOCKER_ROOT, "locktest-3");
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));

    let guard = acquire(run, &vm.host, &vm.user, &lock_path, None)
        .await
        .expect("acquire must succeed");

    // First release.
    guard.release().await.expect("first release must succeed");

    // Assert directory is gone.
    let gone = ssh(
        vm,
        &format!("sudo test -d {lock_path} && echo exists || echo gone"),
    );
    assert_eq!(
        gone.stdout.trim(),
        "gone",
        "lock directory must be gone after first release; path={lock_path}"
    );

    // Second release must be a no-op (not panic, not error).
    guard
        .release()
        .await
        .expect("second release must be a no-op, not an error");

    // Directory must still be gone.
    let still_gone = ssh(
        vm,
        &format!("sudo test -d {lock_path} && echo exists || echo gone"),
    );
    assert_eq!(
        still_gone.stdout.trim(),
        "gone",
        "lock directory must still be gone after second release; path={lock_path}"
    );

    // Cleanup.
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));
}

/// Dropping a `LockGuard` without calling `release()` must eventually remove
/// the lock directory via the detached Tokio task spawned in `Drop`.
#[tokio::test]
#[ignore]
#[serial]
async fn test_drop_releases_lock() {
    let vm = vm_node();
    let run = runner(vm);

    let (_, lock_path) = deploy_lock_path(TEST_DOCKER_ROOT, "locktest-4");
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));

    // Acquire in an inner scope without calling release — let Drop fire.
    {
        let _guard = acquire(run, &vm.host, &vm.user, &lock_path, None)
            .await
            .expect("acquire must succeed");

        // _guard drops here, spawning a detached rmdir task on the tokio runtime.
    }

    // Drop spawned a DETACHED tokio task to run the remote release.  Under the
    // default current-thread test runtime that task only makes progress when we
    // hand control back to the runtime — so we must poll with `sleep().await`
    // (which yields) rather than a blocking approach (sync ssh + thread::sleep
    // never yields, starving the detached task forever).
    let mut gone = false;
    for _ in 0..50 {
        sleep(Duration::from_millis(200)).await; // yield → detached release can run
        let out = ssh(
            vm,
            &format!("sudo test -d {lock_path} && echo exists || echo gone"),
        );
        if out.stdout.trim() == "gone" {
            gone = true;
            break;
        }
    }

    assert!(
        gone,
        "Drop must have removed the lock directory within ~10s via the detached task; path={lock_path}"
    );

    // Cleanup.
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));
}

/// Acquire with a LockMeta writes meta.json to the lock directory.  After
/// release, meta.json must be gone.
#[tokio::test]
#[ignore]
#[serial]
async fn test_lock_meta_written() {
    let vm = vm_node();
    let run = runner(vm);

    let (_, lock_path) = deploy_lock_path(TEST_DOCKER_ROOT, "locktest-5");
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));

    let meta = LockMeta::new("homelab-ctrl", &vm.host, "locktest-5", 3600, None);
    let guard = acquire(run, &vm.host, &vm.user, &lock_path, Some(meta))
        .await
        .expect("acquire with meta must succeed");

    // meta.json must exist.
    let meta_exists = ssh(
        vm,
        &format!("sudo test -f {lock_path}/meta.json && echo yes || echo no"),
    );
    assert_eq!(
        meta_exists.stdout.trim(),
        "yes",
        "meta.json must exist after acquire with meta; path={lock_path}/meta.json"
    );

    // Parse the meta.json and assert holder_tool.
    let meta_contents = ssh(vm, &format!("sudo cat {lock_path}/meta.json"));
    assert!(
        !meta_contents.stdout.is_empty(),
        "meta.json must not be empty"
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&meta_contents.stdout).expect("meta.json must be valid JSON");
    assert_eq!(
        parsed["holder_tool"].as_str(),
        Some("homelab-ctrl"),
        "holder_tool must be 'homelab-ctrl'; got: {}",
        parsed["holder_tool"]
    );

    // Release and assert meta.json is gone.
    guard.release().await.expect("release must succeed");

    let meta_gone = ssh(
        vm,
        &format!("sudo test -f {lock_path}/meta.json && echo exists || echo gone"),
    );
    assert_eq!(
        meta_gone.stdout.trim(),
        "gone",
        "meta.json must be removed after release; path={lock_path}/meta.json"
    );

    // Cleanup.
    ssh(vm, &format!("sudo rm -rf {lock_path} 2>/dev/null || true"));
}
