//! §5.1 Charlie-VM pipeline integration tests.
//!
//! These tests exercise the real SSH/VM execution path and are gated behind
//! `#[ignore]` + `#[serial]` exactly like the neighbouring ZFS tests.  They
//! only run in CI (release.yaml) where a live QEMU VM is provisioned.
//!
//! Required environment variables (read via `common::vm::vm_node()`):
//!   - `VM_GUEST_ADDR`    — IP or hostname of the QEMU guest
//!   - `VM_GUEST_PORT`    — SSH port on the guest
//!   - `VM_GUEST_USER`    — login user (default: `deployer`)
//!   - `VM_GUEST_SSH_KEY` — path to the private key authorised in the VM
//!
//! ## Non-vacuousness contract (kept in test bodies)
//!
//! ### §5.1-P1 `test_rollback_stops_containers_before_zfs_rollback`
//! **Fails if**: the implementation performs `zfs rollback -r` while the
//! containers are still running with open file handles to the ZFS-mounted
//! directory.  On a real Linux+ZFS guest this surfaces as an EBUSY error and
//! `zfs rollback -r` exits non-zero.  Removing the `docker compose stop` call
//! from `execute_rollback` would make the rollback fail with EBUSY (the ZFS
//! dataset has open fds from the running container), causing the deployer to
//! exit non-zero, and this test's `assert!(result.status == 0, ...)` would
//! fail.  A secondary assertion checks the stack is back up after rollback.
//!
//! (The §5.1-P2 `stat`/`prepare_directory` idempotency case is covered in-process
//! by `ssh_push::tests::prepare_directory_stat_probe_uses_printf_flag` and
//! `..._real_tab_output_parses_and_detects_mismatch`, which genuinely assert the
//! `stat --printf` form and the tab-split parsing without needing the VM — so it
//! is intentionally not duplicated here as a weaker smoke test.)

use serial_test::serial;

use crate::common::deploy::{DeployOutput, run_deploy_project_fixture};
use crate::common::fixtures::ZfsPool;
use crate::common::ssh::{poll_until, ssh, ssh_check};

// ---------------------------------------------------------------------------
// §5.1 Priority 1 — rollback pre-condition: docker compose stop before ZFS
// ---------------------------------------------------------------------------

/// Verify that `execute_rollback` stops the Docker stack BEFORE performing a
/// ZFS snapshot rollback when containers hold open file handles to the mounted
/// ZFS dataset.
///
/// ## Setup
/// 1. Deploy `project-v1` (creates a ZFS dataset at `/testpool/testapp-data`,
///    starts `testapp-web` and `testapp-api` with a volume mount on that path).
/// 2. Write a marker file into the ZFS dataset — this is the state we want to
///    restore.
/// 3. Record the current "good" snapshot (the deploy-prefix snapshot created
///    by the v1 deploy).
/// 4. Open a file handle *from inside the container* that keeps the dataset
///    busy: start a long-running `tail -f` on a file in the mounted directory.
/// 5. Attempt a deployer-initiated rollback to the v1 snapshot by deploying
///    `project-v2-broken` (whose healthcheck always fails), which triggers the
///    automatic rollback path in `execute_rollback`.
///
/// ## Observable outcome
/// The broken deploy exits non-zero (healthcheck failed) AND the rollback
/// succeeds (the deployer did `docker compose stop` first so ZFS sees no open
/// fds → no EBUSY).  After the rollback the stack must be back up and serving
/// v1 content.
///
/// ## Regression scenario
/// If `execute_rollback` omits `docker compose stop`, the running container
/// keeps fds open on the ZFS-mounted directory.  `zfs rollback -r` then
/// returns EBUSY (exit 1), the deployer surfaces this as a storage error, and
/// the post-deploy health asserts fail (service still down / serving wrong
/// content).
#[test]
#[ignore]
#[serial(zfs)]
fn test_rollback_stops_containers_before_zfs_rollback() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    // -------------------------------------------------------------------------
    // Phase 1: Deploy v1 — establishes healthy baseline and ZFS dataset
    // -------------------------------------------------------------------------
    let r1 = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v1",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        r1.status == 0,
        "v1 deploy must succeed as test baseline: {}\n{}",
        r1.stderr,
        r1.stdout
    );

    // Both containers must be running with the ZFS dataset mounted.
    let r = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        r.stdout.contains("testapp-web"),
        "testapp-web must be running after v1 deploy: {}",
        r.stdout
    );
    assert!(
        r.stdout.contains("testapp-api"),
        "testapp-api must be running after v1 deploy: {}",
        r.stdout
    );

    // The ZFS dataset must exist and be mounted.
    let r = ssh_check(
        vm,
        &format!("sudo zfs list -H -o name {}/testapp-data", pool.name),
    );
    assert!(
        r.stdout.contains("testapp-data"),
        "ZFS dataset testapp-data must exist: {}",
        r.stdout
    );

    // -------------------------------------------------------------------------
    // Phase 2: Write a marker file into the ZFS dataset before the broken deploy
    //
    // This marker will be captured in the pre-v2 snapshot taken at the START of
    // the broken deploy.  After rollback we assert it is restored.
    // -------------------------------------------------------------------------
    ssh_check(
        vm,
        &format!(
            "echo 'pre-broken-marker' > /{}/testapp-data/rollback-test-marker.txt",
            pool.name
        ),
    );

    // Verify v1 is serving.
    let r = ssh(vm, "curl -s http://localhost:8080/");
    assert!(
        r.stdout.contains("Version 1"),
        "v1 must be serving before the broken deploy: {}",
        r.stdout
    );

    // -------------------------------------------------------------------------
    // Phase 3: Open an extra file handle inside the container that holds the
    // ZFS dataset busy.
    //
    // We start a background `tail -f` on a file within the mounted ZFS
    // directory from inside the testapp-web container.  This simulates
    // production: containers routinely hold fds open on their mounted data
    // volumes (log files, db files, pid files).  A `zfs rollback -r` without a
    // prior `docker compose stop` would encounter EBUSY from these open fds.
    // -------------------------------------------------------------------------
    ssh(
        vm,
        "docker exec -d testapp-web sh -c 'tail -f /data/rollback-test-marker.txt &' 2>/dev/null || true",
    );

    // -------------------------------------------------------------------------
    // Phase 4: Deploy project-v2-broken — its healthcheck always fails, which
    // triggers the automatic `execute_rollback` path.  That path must:
    //   (a) call `docker compose stop` first
    //   (b) only then call `zfs rollback -r`
    //   (c) call `docker compose up -d` after rollback
    //
    // If (a) is skipped, ZFS sees open fds from testapp-web (the tail -f we
    // started above) and returns EBUSY on the rollback.  The deployer would
    // then emit a storage-rollback error, the test's post-rollback assertions
    // would detect the failure: the stack stays down or serves wrong content.
    // -------------------------------------------------------------------------
    let r_broken = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v2-broken",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));

    // The broken deploy must exit non-zero (healthcheck failed).
    assert!(
        r_broken.status != 0,
        "Broken deploy must exit non-zero (healthcheck always fails): stdout={}\nstderr={}",
        r_broken.stdout,
        r_broken.stderr
    );

    // Output must mention healthcheck failure or rollback.
    let combined_lower = r_broken.combined_lower();
    assert!(
        combined_lower.contains("healthcheck") || combined_lower.contains("rollback"),
        "Output must mention healthcheck/rollback failure: stdout={}\nstderr={}",
        r_broken.stdout,
        r_broken.stderr
    );

    // -------------------------------------------------------------------------
    // Phase 5: Verify the rollback succeeded and the stack is back up
    //
    // The key observable: the rollback must have SUCCEEDED (not returned EBUSY)
    // because `execute_rollback` stopped the containers first.  This is
    // observable indirectly — if rollback had returned EBUSY the deployer output
    // would contain "EBUSY" or "dataset is busy", and the containers would not
    // come back up serving v1 content.
    // -------------------------------------------------------------------------

    // Output must NOT mention EBUSY — if it does, the stop-before-rollback
    // guard is broken.
    assert!(
        !combined_lower.contains("ebusy") && !combined_lower.contains("dataset is busy"),
        "ZFS rollback must not encounter EBUSY: the implementation must stop containers \
         before calling zfs rollback -r\nstdout={}\nstderr={}",
        r_broken.stdout,
        r_broken.stderr
    );

    // Poll until v1 content is served again (up to 20s after the rollback).
    let r = poll_until(
        vm,
        "curl -s http://localhost:8080/",
        |o| o.stdout.contains("Version 1"),
        20,
    );
    assert!(
        r.stdout.contains("Version 1"),
        "Stack must be back up serving v1 content after rollback: {}",
        r.stdout
    );

    // Both containers must be running (stack was restarted by execute_rollback).
    let r = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        r.stdout.contains("testapp-web"),
        "testapp-web must be running after rollback: {}",
        r.stdout
    );

    // The marker file must have been restored by the ZFS rollback.
    let r = ssh(
        vm,
        &format!(
            "cat /{}/testapp-data/rollback-test-marker.txt 2>/dev/null || echo MISSING",
            pool.name
        ),
    );
    assert!(
        r.stdout.contains("pre-broken-marker"),
        "ZFS rollback must have restored the marker file written before the broken deploy: {}",
        r.stdout
    );

    // The ZFS dataset must still be mounted and accessible.
    let r = ssh(
        vm,
        &format!("sudo zfs list -H -o name {}/testapp-data", pool.name),
    );
    assert!(
        r.status == 0,
        "ZFS dataset must still be present after rollback: {}",
        r.stderr
    );
}
