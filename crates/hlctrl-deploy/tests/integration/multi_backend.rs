//! Multi-backend deployment tests: ZFS, Btrfs, directory backends, env cascade,
//! service filtering, disabled projects, and SSH healthchecks.
//!
//! Ported from homelab-deployer/tests/integration/multi_backend.rs.
//! All tests require a live VM and are `#[ignore]`-gated.

use serial_test::serial;

use crate::common::deploy::{DeployOutput, run_deploy_node_fixture, run_deploy_project_fixture};
use crate::common::fixtures::{BtrfsMount, DirBase, ZfsPool};
use crate::common::ssh::ssh;

// ---------------------------------------------------------------------------
// test_deploy_all_backends
// ---------------------------------------------------------------------------

/// Deploy all enabled projects across ZFS, Btrfs, and directory backends in a
/// single `deploy node` invocation, then verify that every expected container
/// is (or is not) running.
#[test]
#[ignore]
#[serial(zfs)]
fn test_deploy_all_backends() {
    let vm = crate::common::vm::vm_node();
    let _pool = ZfsPool::new(vm, "testpool");
    let _btrfs = BtrfsMount::new(vm, "/testbtrfs");
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    let result =
        DeployOutput::from_output(run_deploy_node_fixture("multi-backend", vm, "vm-node", &[]));
    assert!(
        result.status == 0,
        "Node deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    let r = ssh(vm, "docker ps --format '{{.Names}}'");
    let running = &r.stdout;

    // ZFS containers
    assert!(
        running.contains("zfs-basic-web"),
        "ZFS basic web not running"
    );
    assert!(
        running.contains("zfs-webapp-nginx"),
        "ZFS webapp nginx not running"
    );
    assert!(
        running.contains("zfs-webapp-redis"),
        "ZFS webapp redis not running"
    );

    // Btrfs containers
    assert!(
        running.contains("btrfs-basic-web"),
        "Btrfs basic web not running"
    );
    assert!(
        running.contains("btrfs-webapp-nginx"),
        "Btrfs webapp nginx not running"
    );
    assert!(
        running.contains("btrfs-webapp-redis"),
        "Btrfs webapp redis not running"
    );

    // Directory containers
    assert!(
        running.contains("dir-basic-web"),
        "Dir basic web not running"
    );
    assert!(
        running.contains("dir-webapp-nginx"),
        "Dir webapp nginx not running"
    );
    assert!(
        running.contains("dir-webapp-redis"),
        "Dir webapp redis not running"
    );

    // Service-filter containers — only api and worker should be running, NOT debug.
    assert!(
        running.contains("service-filter-api"),
        "Service filter api not running"
    );
    assert!(
        running.contains("service-filter-worker"),
        "Service filter worker not running"
    );
    assert!(
        !running.contains("service-filter-debug"),
        "Debug service should be filtered out by services array"
    );

    // SSH healthcheck container must be running.
    assert!(
        running.contains("healthcheck-ssh-app"),
        "Healthcheck SSH app not running"
    );

    // Disabled project must NOT have started a container.
    assert!(
        !running.contains("disabled-shouldnt-run"),
        "Disabled container should not be running"
    );
}

// ---------------------------------------------------------------------------
// test_zfs_basic_deployment
// ---------------------------------------------------------------------------

/// Deploy the `zfs-basic` project and verify dataset creation, compression
/// property, container health, and HTTP reachability.
#[test]
#[ignore]
#[serial(zfs)]
fn test_zfs_basic_deployment() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "zfs-basic",
        &[],
    ));
    assert!(
        result.status == 0,
        "Deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // ZFS dataset must have been created.
    let r = ssh(vm, &format!("sudo zfs list {}/zfs-basic", pool.name));
    assert!(r.status == 0, "ZFS dataset not created");

    // Compression must be set to lz4.
    let r = ssh(
        vm,
        &format!(
            "sudo zfs get -H -o value compression {}/zfs-basic",
            pool.name
        ),
    );
    assert_eq!(
        r.stdout.trim(),
        "lz4",
        "Compression not set to lz4: {}",
        r.stdout
    );

    // Container must be healthy.
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' zfs-basic-web",
    );
    assert_eq!(
        r.stdout.trim(),
        "healthy",
        "zfs-basic-web not healthy: {}",
        r.stdout
    );

    // HTTP endpoint on port 8100 must respond successfully.
    let r = ssh(vm, "curl -s http://localhost:8100/");
    assert!(
        r.status == 0,
        "HTTP request to port 8100 failed: {}",
        r.stderr
    );
}

// ---------------------------------------------------------------------------
// test_zfs_webapp_nested_datasets
// ---------------------------------------------------------------------------

/// Deploy the `zfs-webapp` project and verify the nested dataset hierarchy,
/// per-dataset properties, ownership, container health, and served HTML.
#[test]
#[ignore]
#[serial(zfs)]
fn test_zfs_webapp_nested_datasets() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "zfs-webapp",
        &[],
    ));
    assert!(
        result.status == 0,
        "Deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Parent dataset must exist.
    let r = ssh(vm, &format!("sudo zfs list {}/zfs-webapp", pool.name));
    assert!(r.status == 0, "Parent ZFS dataset not created");

    // Child dataset must exist.
    let r = ssh(
        vm,
        &format!("sudo zfs list {}/zfs-webapp/redis-data", pool.name),
    );
    assert!(r.status == 0, "Child ZFS dataset (redis-data) not created");

    // Redis dataset must have recordsize=16K (as declared in the fixture).
    let r = ssh(
        vm,
        &format!(
            "sudo zfs get -H -o value recordsize {}/zfs-webapp/redis-data",
            pool.name
        ),
    );
    assert_eq!(
        r.stdout.trim(),
        "16K",
        "recordsize not 16K on redis-data: {}",
        r.stdout
    );

    // Parent dataset must be owned by deployer:deployer.
    let r = ssh(vm, &format!("stat -c '%U:%G' /{}/zfs-webapp", pool.name));
    assert_eq!(
        r.stdout.trim(),
        "deployer:deployer",
        "Parent dataset ownership incorrect: {}",
        r.stdout
    );

    // Redis dataset must be owned by 999:999 (the Redis container user).
    let r = ssh(
        vm,
        &format!("stat -c '%u:%g' /{}/zfs-webapp/redis-data", pool.name),
    );
    assert_eq!(
        r.stdout.trim(),
        "999:999",
        "Redis data ownership incorrect: {}",
        r.stdout
    );

    // Both containers must be healthy.
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' zfs-webapp-nginx",
    );
    assert_eq!(r.stdout.trim(), "healthy");

    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' zfs-webapp-redis",
    );
    assert_eq!(r.stdout.trim(), "healthy");

    // The nginx container must serve the expected HTML page on port 8110.
    let r = ssh(vm, "curl -s http://localhost:8110/");
    assert!(
        r.stdout.contains("ZFS Multi-Container Deployment"),
        "Wrong HTML content on port 8110: {}",
        r.stdout
    );
}

// ---------------------------------------------------------------------------
// test_zfs_snapshots_created
// ---------------------------------------------------------------------------

/// Verify that the deployer creates a ZFS snapshot (prefixed with "deploy-")
/// when deploying `zfs-webapp`.
#[test]
#[ignore]
#[serial(zfs)]
fn test_zfs_snapshots_created() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "zfs-webapp",
        &[],
    ));
    assert!(result.status == 0, "Deploy failed: {}", result.stderr);

    let r = ssh(
        vm,
        &format!(
            "sudo zfs list -t snapshot -H -o name {}/zfs-webapp",
            pool.name
        ),
    );
    assert!(
        r.stdout.contains("deploy-"),
        "No deploy snapshot created: {}",
        r.stdout
    );
}

// ---------------------------------------------------------------------------
// test_btrfs_basic_deployment
// ---------------------------------------------------------------------------

/// Deploy the `btrfs-basic` project and verify subvolume creation, container
/// health, and HTTP reachability.
#[test]
#[ignore]
#[serial(btrfs)]
fn test_btrfs_basic_deployment() {
    let vm = crate::common::vm::vm_node();
    let btrfs = BtrfsMount::new(vm, "/testbtrfs");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "btrfs-basic",
        &[],
    ));
    assert!(
        result.status == 0,
        "Deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Btrfs subvolume must have been created.
    let r = ssh(
        vm,
        &format!("sudo btrfs subvolume show {}/btrfs-basic", btrfs.path),
    );
    assert!(r.status == 0, "Btrfs subvolume not created");

    // Container must be healthy.
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' btrfs-basic-web",
    );
    assert_eq!(r.stdout.trim(), "healthy");

    // HTTP endpoint on port 8200 must respond successfully.
    let r = ssh(vm, "curl -s http://localhost:8200/");
    assert!(r.status == 0, "HTTP request to port 8200 failed");
}

// ---------------------------------------------------------------------------
// test_btrfs_webapp_nested_subvolumes
// ---------------------------------------------------------------------------

/// Deploy the `btrfs-webapp` project and verify the nested subvolume hierarchy,
/// ownership, container health, and served HTML.
#[test]
#[ignore]
#[serial(btrfs)]
fn test_btrfs_webapp_nested_subvolumes() {
    let vm = crate::common::vm::vm_node();
    let btrfs = BtrfsMount::new(vm, "/testbtrfs");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "btrfs-webapp",
        &[],
    ));
    assert!(
        result.status == 0,
        "Deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Parent subvolume must exist.
    let r = ssh(
        vm,
        &format!("sudo btrfs subvolume show {}/btrfs-webapp", btrfs.path),
    );
    assert!(r.status == 0, "Parent subvolume not created");

    // Child subvolume must exist.
    let r = ssh(
        vm,
        &format!(
            "sudo btrfs subvolume show {}/btrfs-webapp/redis-data",
            btrfs.path
        ),
    );
    assert!(r.status == 0, "Child subvolume (redis-data) not created");

    // Parent must be owned by deployer:deployer.
    let r = ssh(vm, &format!("stat -c '%U:%G' {}/btrfs-webapp", btrfs.path));
    assert_eq!(r.stdout.trim(), "deployer:deployer");

    // Redis subvolume must be owned by 999:999.
    let r = ssh(
        vm,
        &format!("stat -c '%u:%g' {}/btrfs-webapp/redis-data", btrfs.path),
    );
    assert_eq!(r.stdout.trim(), "999:999");

    // Both containers must be healthy.
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' btrfs-webapp-nginx",
    );
    assert_eq!(r.stdout.trim(), "healthy");

    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' btrfs-webapp-redis",
    );
    assert_eq!(r.stdout.trim(), "healthy");

    // Nginx must serve the expected HTML on port 8210.
    let r = ssh(vm, "curl -s http://localhost:8210/");
    assert!(
        r.stdout.contains("Btrfs Multi-Container Deployment"),
        "Wrong HTML content on port 8210: {}",
        r.stdout
    );
}

// ---------------------------------------------------------------------------
// test_dir_basic_deployment
// ---------------------------------------------------------------------------

/// Deploy the `dir-basic` project and verify directory creation, ownership,
/// and container health.
#[test]
#[ignore]
#[serial(dir)]
fn test_dir_basic_deployment() {
    let vm = crate::common::vm::vm_node();
    let dir = DirBase::new(vm, "/tmp/test-deploy");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "dir-basic",
        &[],
    ));
    assert!(
        result.status == 0,
        "Deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Deployment directory must exist.
    let r = ssh(vm, &format!("test -d {}/dir-basic && echo ok", dir.path));
    assert!(r.stdout.contains("ok"), "Directory not created");

    // Directory must be owned by deployer:deployer.
    let r = ssh(vm, &format!("stat -c '%U:%G' {}/dir-basic", dir.path));
    assert_eq!(r.stdout.trim(), "deployer:deployer");

    // Container must be healthy.
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' dir-basic-web",
    );
    assert_eq!(r.stdout.trim(), "healthy");
}

// ---------------------------------------------------------------------------
// test_dir_webapp_nested_directories
// ---------------------------------------------------------------------------

/// Deploy the `dir-webapp` project and verify the nested directory hierarchy,
/// ownership, and container health.
#[test]
#[ignore]
#[serial(dir)]
fn test_dir_webapp_nested_directories() {
    let vm = crate::common::vm::vm_node();
    let dir = DirBase::new(vm, "/tmp/test-deploy");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "dir-webapp",
        &[],
    ));
    assert!(
        result.status == 0,
        "Deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Parent directory must exist.
    let r = ssh(vm, &format!("test -d {}/dir-webapp && echo ok", dir.path));
    assert!(r.stdout.contains("ok"), "Parent directory not created");

    // Child directory must exist.
    let r = ssh(
        vm,
        &format!("test -d {}/dir-webapp/redis-data && echo ok", dir.path),
    );
    assert!(
        r.stdout.contains("ok"),
        "Child directory (redis-data) not created"
    );

    // Redis directory must be owned by 999:999.
    let r = ssh(
        vm,
        &format!("stat -c '%u:%g' {}/dir-webapp/redis-data", dir.path),
    );
    assert_eq!(
        r.stdout.trim(),
        "999:999",
        "Redis data ownership incorrect: {}",
        r.stdout
    );

    // Both containers must be healthy.
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' dir-webapp-nginx",
    );
    assert_eq!(r.stdout.trim(), "healthy");

    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' dir-webapp-redis",
    );
    assert_eq!(r.stdout.trim(), "healthy");
}

// ---------------------------------------------------------------------------
// test_env_cascade_in_container
// ---------------------------------------------------------------------------

/// Verify that environment variables cascade correctly from global → node →
/// project into the running container.
#[test]
#[ignore]
#[serial(zfs)]
fn test_env_cascade_in_container() {
    let vm = crate::common::vm::vm_node();
    let _pool = ZfsPool::new(vm, "testpool");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "zfs-basic",
        &[],
    ));
    assert!(result.status == 0, "Deploy failed: {}", result.stderr);

    // Read the environment of the running container.
    let r = ssh(vm, "docker exec zfs-basic-web env");
    let env_output = &r.stdout;

    // Global-level variable must be present.
    assert!(
        env_output.contains("GLOBAL_VAR=from-global"),
        "GLOBAL_VAR not set correctly: {}",
        env_output
    );

    // Node-level variable must be present.
    assert!(
        env_output.contains("NODE_VAR=from-node"),
        "NODE_VAR not set correctly: {}",
        env_output
    );

    // Project-level variable must be present.
    assert!(
        env_output.contains("PROJECT_VAR=from-zfs-basic"),
        "PROJECT_VAR not set correctly: {}",
        env_output
    );

    // Project-level value must override global and node values for the same key.
    assert!(
        env_output.contains("CASCADE_TEST=project-overrides-all"),
        "CASCADE_TEST has wrong value (project should override): {}",
        env_output
    );
}

// ---------------------------------------------------------------------------
// test_services_array_filters_correctly
// ---------------------------------------------------------------------------

/// Verify that the `services` array in deploy.json restricts which Compose
/// services are started — api and worker should run, debug must not.
#[test]
#[ignore]
#[serial(dir)]
fn test_services_array_filters_correctly() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "service-filter",
        &[],
    ));
    assert!(
        result.status == 0,
        "Deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    let r = ssh(vm, "docker ps --format '{{.Names}}'");
    let running = &r.stdout;

    assert!(
        running.contains("service-filter-api"),
        "service-filter-api not running"
    );
    assert!(
        running.contains("service-filter-worker"),
        "service-filter-worker not running"
    );
    assert!(
        !running.contains("service-filter-debug"),
        "service-filter-debug should be filtered out by services array"
    );
}

// ---------------------------------------------------------------------------
// test_disabled_project_not_deployed
// ---------------------------------------------------------------------------

/// Verify that a project with `"enabled": false` in its deploy.json is
/// skipped gracefully (exit 0) and leaves no containers behind.
#[test]
#[ignore]
#[serial(dir)]
fn test_disabled_project_not_deployed() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-deploy");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "disabled-app",
        &[],
    ));

    // Skipping a disabled project is not an error.
    assert!(
        result.status == 0,
        "Deploy returned non-zero for disabled project: {}\n{}",
        result.stderr,
        result.stdout
    );

    // The output must tell the operator that the project was disabled/skipped.
    let output_lower = result.stdout.to_lowercase();
    assert!(
        output_lower.contains("disabled") || output_lower.contains("skip"),
        "Output should mention disabled/skip: {}",
        result.stdout
    );

    // No container for the disabled project must have been created.
    let r = ssh(vm, "docker ps -a --format '{{.Names}}'");
    assert!(
        !r.stdout.contains("disabled-shouldnt-run"),
        "Disabled container should not exist: {}",
        r.stdout
    );
}

// ---------------------------------------------------------------------------
// test_ssh_healthcheck_success
// ---------------------------------------------------------------------------

/// Verify that a command-host healthcheck passes when the container writes the
/// expected health file.
#[test]
#[ignore]
#[serial(dir)]
fn test_ssh_healthcheck_success() {
    let vm = crate::common::vm::vm_node();
    let dir = DirBase::new(vm, "/tmp/test-deploy");

    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "multi-backend",
        vm,
        "vm-node",
        "healthcheck-ssh",
        &[],
    ));
    assert!(
        result.status == 0,
        "Deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // The container must be running.
    let r = ssh(
        vm,
        "docker ps --format '{{.Names}}' | grep healthcheck-ssh-app",
    );
    assert!(
        r.stdout.contains("healthcheck-ssh-app"),
        "healthcheck-ssh-app container not running: {}",
        r.stdout
    );

    // The container must have written a health file containing "ok".
    let r = ssh(vm, &format!("cat {}/healthcheck-ssh/data/health", dir.path));
    assert!(
        r.stdout.contains("ok"),
        "Health file should contain 'ok': {}",
        r.stdout
    );
}
