//! Full deployment lifecycle tests: fresh deploy → update → rollback.
//!
//! Ported from homelab-deployer/tests/integration/deployment.rs.
//! All tests require a live VM with ZFS and are `#[ignore]`-gated.

use serial_test::serial;

use crate::common::deploy::{DeployOutput, run_deploy_project_fixture};
use crate::common::fixtures::ZfsPool;
use crate::common::ssh::{poll_until, ssh};

/// Full deployment lifecycle test: fresh deploy → update → rollback.
///
/// The three phases must run in order and share state (the ZFS pool and the
/// containers left running by each phase), so they are combined into a single
/// test function rather than three separate ones.
///
/// Ported from test_deployment.py:
///   TestFreshDeployment.test_deploy_fresh_zfs
///   TestUpdateDeployment.test_update_zfs
///   TestRollbackDeployment.test_rollback_zfs
#[test]
#[ignore]
#[serial(zfs)]
fn test_deployment_lifecycle_zfs() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    // -------------------------------------------------------------------------
    // Phase 1: Fresh deploy
    // -------------------------------------------------------------------------
    // Deploy v1 from scratch — no existing dataset or containers.
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v1",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        result.status == 0,
        "Fresh deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // ZFS dataset must have been created by the deployer.
    let r = ssh(vm, &format!("sudo zfs list {}/testapp-data", pool.name));
    assert!(r.status == 0, "ZFS dataset not created");

    // The deployer must set compression=lz4 as specified in the fixture.
    let r = ssh(
        vm,
        &format!(
            "sudo zfs get -H -o value compression {}/testapp-data",
            pool.name
        ),
    );
    assert_eq!(
        r.stdout.trim(),
        "lz4",
        "Compression property not set to lz4"
    );

    // Both application containers must be running.
    let r = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        r.stdout.contains("testapp-web"),
        "testapp-web container not running"
    );
    assert!(
        r.stdout.contains("testapp-api"),
        "testapp-api container not running"
    );

    // Both containers must be healthy (Docker health status).
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' testapp-web",
    );
    assert_eq!(
        r.stdout.trim(),
        "healthy",
        "testapp-web not healthy: {}",
        r.stdout
    );

    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' testapp-api",
    );
    assert_eq!(
        r.stdout.trim(),
        "healthy",
        "testapp-api not healthy: {}",
        r.stdout
    );

    // Deployer must have created a ZFS snapshot prefixed with "deploy-".
    let r = ssh(
        vm,
        &format!(
            "sudo zfs list -t snapshot -H -o name {}/testapp-data",
            pool.name
        ),
    );
    assert!(
        r.stdout.contains("deploy-"),
        "No deploy snapshot created: {}",
        r.stdout
    );

    // The web container must serve "Version 1" on port 8080.
    let r = ssh(vm, "curl -s http://localhost:8080/");
    assert!(
        r.stdout.contains("Version 1"),
        "Wrong content from web: {}",
        r.stdout
    );

    // The API container must report "v1-healthy" on port 8081.
    let r = ssh(vm, "curl -s http://localhost:8081/");
    assert!(
        r.stdout.contains("v1-healthy"),
        "Wrong API response: {}",
        r.stdout
    );

    // -------------------------------------------------------------------------
    // Phase 2: Update deploy
    // -------------------------------------------------------------------------
    // Write a marker file into the ZFS dataset before upgrading.
    // After the update the file must still be present (data preserved).
    ssh(
        vm,
        &format!("echo 'v1-marker' > /{}/testapp-data/marker.txt", pool.name),
    );

    // Count existing snapshots so we can verify a new one is added.
    let r = ssh(
        vm,
        &format!(
            "sudo zfs list -t snapshot -H {}/testapp-data | wc -l",
            pool.name
        ),
    );
    let initial_snapshots: usize = r.stdout.trim().parse().unwrap_or(0);

    // Deploy v2.
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v2",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        result.status == 0,
        "v2 deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Web container must now serve "Version 2".
    let r = ssh(vm, "curl -s http://localhost:8080/");
    assert!(
        r.stdout.contains("Version 2"),
        "Content not updated to v2: {}",
        r.stdout
    );

    // API container must now report "v2-healthy".
    let r = ssh(vm, "curl -s http://localhost:8081/");
    assert!(
        r.stdout.contains("v2-healthy"),
        "API not updated to v2: {}",
        r.stdout
    );

    // A new snapshot must have been created for the v2 deploy.
    let r = ssh(
        vm,
        &format!(
            "sudo zfs list -t snapshot -H {}/testapp-data | wc -l",
            pool.name
        ),
    );
    let new_snapshots: usize = r.stdout.trim().parse().unwrap_or(0);
    assert!(
        new_snapshots > initial_snapshots,
        "No new snapshot created after v2 deploy (had {initial_snapshots}, now {new_snapshots})"
    );

    // Marker file must still exist — data must be preserved across update.
    let r = ssh(vm, &format!("cat /{}/testapp-data/marker.txt", pool.name));
    assert!(
        r.stdout.contains("v1-marker"),
        "Data not preserved during update: {}",
        r.stdout
    );

    // Web container must still be healthy after the update.
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' testapp-web",
    );
    assert_eq!(r.stdout.trim(), "healthy");

    // -------------------------------------------------------------------------
    // Phase 3: Rollback on healthcheck failure
    // -------------------------------------------------------------------------
    // Establish a fresh v1 baseline (v2 is currently running from phase 2).
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v1",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));
    assert!(
        result.status == 0,
        "v1 baseline deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Write a new marker to verify ZFS rollback restores this exact content.
    ssh(
        vm,
        &format!("echo 'pre-broken' > /{}/testapp-data/marker.txt", pool.name),
    );

    // Verify v1 is healthy before attempting the broken deploy.
    let r = ssh(vm, "curl -s http://localhost:8080/");
    assert!(
        r.stdout.contains("Version 1"),
        "v1 baseline not healthy: {}",
        r.stdout
    );

    // Record the Docker image digest used by testapp-web while on v1.
    let r = ssh(vm, "docker inspect --format='{{.Image}}' testapp-web");
    let v1_image = r.stdout.trim().to_string();

    // Deploy the broken v2 (its healthcheck intentionally fails).
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "project-v2-broken",
        vm,
        "vm-node",
        "testapp",
        &[],
    ));

    // The deployer must exit non-zero when a healthcheck fails.
    assert!(
        result.status != 0,
        "Broken deployment should have returned a non-zero exit code"
    );

    // The deployer output must mention either "healthcheck" or "rollback"
    // so operators know why the deploy failed.
    let output_lower = result.combined_lower();
    assert!(
        output_lower.contains("healthcheck") || output_lower.contains("rollback"),
        "Expected healthcheck/rollback message in output: {}",
        result.stdout
    );

    // Poll until the web container serves v1 content (up to 15s).
    // deploy() is synchronous but the ZFS rollback + docker compose up can take
    // a moment before the new container is accepting connections.
    let r = poll_until(
        vm,
        "curl -s http://localhost:8080/",
        |o| o.stdout.contains("Version 1"),
        15,
    );

    // After rollback the web container must serve v1 content again.
    assert!(
        r.stdout.contains("Version 1"),
        "Content not rolled back to v1: {}",
        r.stdout
    );

    // After rollback the API container must report "v1-healthy" again.
    let r = ssh(vm, "curl -s http://localhost:8081/");
    assert!(
        r.stdout.contains("v1-healthy"),
        "API not rolled back to v1: {}",
        r.stdout
    );

    // The ZFS rollback must have restored the marker file written before the
    // broken deploy.
    let r = ssh(vm, &format!("cat /{}/testapp-data/marker.txt", pool.name));
    assert!(
        r.stdout.contains("pre-broken"),
        "ZFS data not rolled back — marker file missing: {}",
        r.stdout
    );

    // The running image digest must match the v1 image recorded earlier.
    let r = ssh(vm, "docker inspect --format='{{.Image}}' testapp-web");
    assert_eq!(
        r.stdout.trim(),
        v1_image,
        "Docker image not rolled back to v1 image"
    );
}
