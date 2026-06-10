//! Lifecycle tests: git-rollback graceful-skip, btrfs rollback, SSH healthcheck,
//! and priority ordering.
//!
//! Ported from homelab-deployer/tests/integration/lifecycle_tests.rs.
//! All tests require a live VM and are `#[ignore]`-gated.

use serial_test::serial;

use crate::common::deploy::{DeployOutput, run_deploy_node_fixture, run_deploy_project_fixture};
use crate::common::fixtures::{BtrfsMount, DirBase, ZfsPool};
use crate::common::ssh::{poll_until, ssh};

// ---------------------------------------------------------------------------
// test_git_rollback_lifecycle (Directory backend)
// ---------------------------------------------------------------------------

/// End-to-end test for the git-based rollback graceful-skip path exercised
/// when the Directory backend is used (no ZFS/btrfs snapshots available) and
/// no Gitea credentials are configured.
///
/// Flow:
///   1. Deploy v1 to a directory-backed project — must succeed.
///   2. Deploy v2-broken (Docker healthcheck always fails) — deployer must exit
///      non-zero and the combined output must mention both a healthcheck/rollback
///      failure AND the git-rollback skip reason ("Gitea" or "git-based rollback").
#[test]
#[ignore]
#[serial(dir)]
fn test_git_rollback_lifecycle() {
    let vm = crate::common::vm::vm_node();
    let dir = DirBase::new(vm, "/tmp/git-rollback-test");

    // -------------------------------------------------------------------------
    // Phase 1: Deploy v1
    // -------------------------------------------------------------------------
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "git-rollback",
        vm,
        "vm-node",
        "git-rollback-app",
        &[],
    ));
    assert!(
        result.status == 0,
        "v1 deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Deployment directory must have been created.
    let r = ssh(
        vm,
        &format!("test -d {}/git-rollback-app && echo ok", dir.path),
    );
    assert!(
        r.stdout.contains("ok"),
        "Deploy directory not created after v1"
    );

    // Container must be running.
    let r = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        r.stdout.contains("git-rollback-web"),
        "git-rollback-web container not running after v1 deploy"
    );

    // Container must be healthy.
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' git-rollback-web",
    );
    assert_eq!(
        r.stdout.trim(),
        "healthy",
        "git-rollback-web not healthy after v1 deploy: {}",
        r.stdout
    );

    // -------------------------------------------------------------------------
    // Phase 2: Deploy v2-broken — must exit non-zero and mention git skip
    // -------------------------------------------------------------------------
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "git-rollback-broken",
        vm,
        "vm-node",
        "git-rollback-app",
        &[],
    ));

    // Deployer must exit non-zero when healthcheck fails.
    assert!(
        result.status != 0,
        "Broken v2 deploy should have returned a non-zero exit code\nstdout: {}\nstderr: {}",
        result.stdout,
        result.stderr
    );

    // Output must mention both a healthcheck/rollback failure AND the git
    // rollback skip reason.  Without Gitea credentials the deployer emits a
    // message containing "Gitea" (e.g. "Gitea integration not configured").
    let output_lower = result.combined_lower();
    assert!(
        output_lower.contains("healthcheck") || output_lower.contains("rollback"),
        "Expected healthcheck/rollback message in output: {}\n{}",
        result.stdout,
        result.stderr
    );
    assert!(
        output_lower.contains("git-based rollback")
            || output_lower.contains("gitea")
            || output_lower.contains("git rollback"),
        "Expected git rollback skip reason in output: {}\n{}",
        result.stdout,
        result.stderr
    );

    eprintln!("git rollback: no Gitea credentials — graceful-skip path verified");
}

// ---------------------------------------------------------------------------
// test_btrfs_rollback_lifecycle
// ---------------------------------------------------------------------------

/// End-to-end Btrfs rollback test: deploy v1, write a marker file in the
/// deployed subvolume, then deploy a v2 whose Docker healthcheck always fails.
/// The deployer must exit non-zero and the btrfs snapshot rollback must restore
/// the v1 state (marker file present) and serve v1 content.
#[test]
#[ignore]
#[serial(btrfs)]
fn test_btrfs_rollback_lifecycle() {
    let vm = crate::common::vm::vm_node();
    let btrfs = BtrfsMount::new(vm, "/testbtrfs");

    // -------------------------------------------------------------------------
    // Phase 1: Deploy v1
    // -------------------------------------------------------------------------
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "btrfs-rollback",
        vm,
        "vm-node",
        "btrfs-webapp-rollback",
        &[],
    ));
    assert!(
        result.status == 0,
        "v1 deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Btrfs subvolume must have been created.
    let r = ssh(
        vm,
        &format!(
            "sudo btrfs subvolume show {}/btrfs-webapp-rollback",
            btrfs.path
        ),
    );
    assert!(r.status == 0, "Btrfs subvolume not created after v1 deploy");

    // Container must be running.
    let r = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        r.stdout.contains("btrfs-rollback-web"),
        "btrfs-rollback-web container not running after v1 deploy"
    );

    // Container must be healthy.
    let r = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' btrfs-rollback-web",
    );
    assert_eq!(
        r.stdout.trim(),
        "healthy",
        "btrfs-rollback-web not healthy after v1 deploy: {}",
        r.stdout
    );

    // v1 must serve expected HTML.
    let r = ssh(vm, "curl -s http://localhost:8230/");
    assert!(
        r.stdout.contains("Version 1"),
        "Expected 'Version 1' from v1 deploy on port 8230: {}",
        r.stdout
    );

    // A btrfs snapshot prefixed with "deploy-" must have been created.
    let r = ssh(
        vm,
        &format!(
            "ls {}/btrfs-webapp-rollback/.snapshots/ 2>/dev/null",
            btrfs.path
        ),
    );
    assert!(
        r.stdout.contains("deploy-"),
        "No deploy snapshot created after v1: {}",
        r.stdout
    );

    // -------------------------------------------------------------------------
    // Phase 2: Write a marker file and attempt a broken v2 deploy
    // -------------------------------------------------------------------------
    ssh(
        vm,
        &format!(
            "echo 'v1-marker' > {}/btrfs-webapp-rollback/marker.txt",
            btrfs.path
        ),
    );

    // Verify marker is present before deploying v2.
    let r = ssh(
        vm,
        &format!("cat {}/btrfs-webapp-rollback/marker.txt", btrfs.path),
    );
    assert!(
        r.stdout.contains("v1-marker"),
        "Marker file not written before v2 attempt: {}",
        r.stdout
    );

    // Record the v1 image digest to verify rollback later.
    let r = ssh(
        vm,
        "docker inspect --format='{{.Image}}' btrfs-rollback-web",
    );
    let v1_image = r.stdout.trim().to_string();

    // Deploy v2 (broken: healthcheck always fails).
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "btrfs-rollback-broken",
        vm,
        "vm-node",
        "btrfs-webapp-rollback",
        &[],
    ));

    // Deployer must exit non-zero when healthcheck fails.
    assert!(
        result.status != 0,
        "Broken v2 deploy should have returned a non-zero exit code"
    );

    // Output must mention healthcheck or rollback.
    let output_lower = result.combined_lower();
    assert!(
        output_lower.contains("healthcheck") || output_lower.contains("rollback"),
        "Expected healthcheck/rollback message in output: {}",
        result.stdout
    );

    // -------------------------------------------------------------------------
    // Phase 3: Verify v1 state restored
    // -------------------------------------------------------------------------
    let r = poll_until(
        vm,
        &format!("cat {}/btrfs-webapp-rollback/marker.txt", btrfs.path),
        |o| o.stdout.contains("v1-marker"),
        15,
    );

    // Marker file must have been restored to the pre-v2 state.
    assert!(
        r.stdout.contains("v1-marker"),
        "Marker file not restored after rollback: {}",
        r.stdout
    );

    // Container must serve v1 content again.
    let r = poll_until(
        vm,
        "curl -s http://localhost:8230/",
        |o| o.stdout.contains("Version 1"),
        15,
    );
    assert!(
        r.stdout.contains("Version 1"),
        "Content not rolled back to v1: {}",
        r.stdout
    );

    // Image digest must be the v1 image.
    let r = ssh(
        vm,
        "docker inspect --format='{{.Image}}' btrfs-rollback-web",
    );
    assert_eq!(
        r.stdout.trim(),
        v1_image,
        "Docker image not rolled back to v1 image after btrfs rollback"
    );
}

// ---------------------------------------------------------------------------
// test_ssh_healthcheck_failure_triggers_rollback
// ---------------------------------------------------------------------------

/// End-to-end test for the CommandSsh healthcheck failure path:
///
/// 1. Deploy v1 (writes "ok" to the health file) — must succeed.
/// 2. Deploy v2 (writes "unhealthy" to the health file) — must exit non-zero.
/// 3. Assert the deployer rolled back: ZFS snapshot restored, health file
///    contains "ok" again (v1 state).
#[test]
#[ignore]
#[serial(zfs)]
fn test_ssh_healthcheck_failure_triggers_rollback() {
    let vm = crate::common::vm::vm_node();
    let pool = ZfsPool::new(vm, "testpool");

    // -------------------------------------------------------------------------
    // Phase 1: Deploy v1 (healthy)
    // -------------------------------------------------------------------------
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "ssh-hc-rollback",
        vm,
        "vm-node",
        "ssh-hc-app",
        &[],
    ));
    assert!(
        result.status == 0,
        "v1 deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // ZFS dataset must have been created.
    let r = ssh(vm, &format!("sudo zfs list {}/ssh-hc-app-data", pool.name));
    assert!(r.status == 0, "ZFS dataset ssh-hc-app-data not created");

    // Container must be running.
    let r = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        r.stdout.contains("ssh-hc-app"),
        "ssh-hc-app container not running after v1 deploy"
    );

    // Health file must contain "ok".
    let r = ssh(vm, &format!("cat /{}/ssh-hc-app-data/health", pool.name));
    assert!(
        r.stdout.trim() == "ok",
        "Health file should contain 'ok' after v1 deploy: {}",
        r.stdout
    );

    // A deploy snapshot must exist.
    let r = ssh(
        vm,
        &format!(
            "sudo zfs list -t snapshot -H -o name {}/ssh-hc-app-data",
            pool.name
        ),
    );
    assert!(
        r.stdout.contains("deploy-"),
        "No deploy snapshot after v1: {}",
        r.stdout
    );

    // -------------------------------------------------------------------------
    // Phase 2: Deploy v2 (unhealthy — writes "unhealthy" to health file)
    // -------------------------------------------------------------------------
    let result = DeployOutput::from_output(run_deploy_project_fixture(
        "ssh-hc-rollback-broken",
        vm,
        "vm-node",
        "ssh-hc-app",
        &[],
    ));

    // Deployer must exit non-zero when SSH healthcheck fails.
    assert!(
        result.status != 0,
        "Broken v2 deploy should have returned a non-zero exit code\nstdout: {}\nstderr: {}",
        result.stdout,
        result.stderr
    );

    // Output must mention healthcheck or rollback.
    let output_lower = result.combined_lower();
    assert!(
        output_lower.contains("healthcheck") || output_lower.contains("rollback"),
        "Expected healthcheck/rollback message in output: {}",
        result.stdout
    );

    // -------------------------------------------------------------------------
    // Phase 3: Verify v1 state restored via ZFS rollback
    // -------------------------------------------------------------------------
    let r = poll_until(
        vm,
        &format!("cat /{}/ssh-hc-app-data/health", pool.name),
        |o| o.stdout.trim() == "ok",
        15,
    );

    // After ZFS rollback the health file must contain "ok" (v1 state) again.
    assert!(
        r.stdout.trim() == "ok",
        "Health file should contain 'ok' after ZFS rollback, got: {}",
        r.stdout
    );
}

// ---------------------------------------------------------------------------
// test_priority_ordering_respected
// ---------------------------------------------------------------------------

/// Verify that the `priority` field controls deploy order in a multi-project
/// node: lower priority number = higher priority = deploys first.
///
/// Strategy: deploy a node with `high-priority` (priority 1) and `low-priority`
/// (priority 10). Capture the deployer's stdout and verify the text
/// "high-priority" appears before "low-priority".
#[test]
#[ignore]
#[serial(dir)]
fn test_priority_ordering_respected() {
    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/test-priority");

    // Clean up any previous containers
    ssh(
        vm,
        "docker rm -f high-priority-app low-priority-app 2>/dev/null || true",
    );

    let result = DeployOutput::from_output(run_deploy_node_fixture(
        "priority-ordering",
        vm,
        "vm-node",
        &[],
    ));

    assert!(
        result.status == 0,
        "Node deploy failed: {}\n{}",
        result.stderr,
        result.stdout
    );

    // Both containers must be running.
    let r = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        r.stdout.contains("high-priority-app"),
        "high-priority-app not running: {}",
        r.stdout
    );
    assert!(
        r.stdout.contains("low-priority-app"),
        "low-priority-app not running: {}",
        r.stdout
    );

    // Check deploy order from deployer output.
    let combined = format!("{}{}", result.stdout, result.stderr);
    let high_pos = combined.find("high-priority");
    let low_pos = combined.find("low-priority");

    let high_pos = high_pos.expect("'high-priority' not found in deployer output");
    let low_pos = low_pos.expect("'low-priority' not found in deployer output");

    assert!(
        high_pos < low_pos,
        "high-priority (priority 1) should be deployed before low-priority (priority 10).\n\
         high_pos={high_pos}, low_pos={low_pos}\nOutput:\n{combined}"
    );
}

// ---------------------------------------------------------------------------
// test_git_rollback_success_path (Directory backend + wiremock Gitea stub)
// ---------------------------------------------------------------------------

/// End-to-end test for the git-based rollback **SUCCESS** path — the path that
/// actually restores the working tree via `git checkout` and re-deploys the
/// rolled-back files.  The existing `test_git_rollback_lifecycle` only exercises
/// the graceful-skip path (no Gitea credentials → rollback not attempted).
///
/// ## Design
///
/// The test is entirely self-contained:
///
/// 1. A temp directory is initialised as a git repo.  The node/project fixture
///    files (v1 = healthy nginx compose, v2 = broken healthcheck) are committed
///    in two separate commits.  HEAD is left at v2 (broken).
///
/// 2. A wiremock server stands in for the Gitea API.  It responds to the exact
///    HTTP request `find_last_successful_sha_impl` makes:
///
///      `GET /api/v1/repos/test-owner/test-repo/commits/<v1-sha>/status?limit=50&page=1`
///
///    The response body (Gitea API v1 shape):
///    ```json
///    { "statuses": [{ "context": "deploy/vm-node/git-rollback-app",
///                     "state": "success",
///                     "description": "deployed ok",
///                     "target_url": null }] }
///    ```
///    This is the exact JSON shape `get_statuses_impl` parses (field names
///    `statuses`, `context`, `state`, `description`, `target_url`).  A shape
///    mismatch causes `find_last_successful_sha` to silently return `None`,
///    making rollback fall through to RollbackNotConfigured — the mock JSON
///    must be byte-perfect against `gitea_deploy.rs::get_statuses_impl`.
///
/// 3. The deployer subprocess is invoked with `--ci` (enables state tracking),
///    `--base-dir` pointing at the temp git repo, and the Gitea env vars
///    pointing at the wiremock server.  `DEPLOY_PREV_SHA` is set to the v1 SHA
///    so `RunConfig::for_ci` accepts it without falling back to `git rev-parse HEAD^`
///    (which would also work, but this is more explicit).
///
/// 4. The deploy fails (v2 is broken) → rollback is triggered → the deployer
///    calls `execute_git_rollback_with_client` → queries wiremock → gets v1 SHA
///    → `git checkout <v1-sha> -- nodes/vm-node/git-rollback-app/` → re-deploys.
///
/// ## Critical assertion
///
/// The deployer stdout/stderr must contain `"Rolling back to commit"` — the
/// exact `output::log_info` line emitted at `deployment.rs:1487` when the git
/// rollback actually EXECUTES.  This proves the success path ran, not just that
/// the rollback was skipped or failed.
///
/// ## Human review checklist
///
/// - **Wiremock JSON shape**: if `gitea_deploy.rs::get_statuses_impl` changes
///   its parsing (field renames, nesting changes), the mock in this test must be
///   updated to match — a shape mismatch causes a silent `None` return.
/// - **Subprocess ↔ wiremock reachability**: the deployer subprocess and the
///   wiremock server both run on the test-runner host (localhost).  In CI this
///   requires the container to loop back to itself.  If CI firewalls loopback
///   traffic, set `GITEA_URL` to `http://127.0.0.1:<port>` explicitly (the
///   wiremock server binds to 127.0.0.1 by default).
/// - **SHA validation**: `find_last_successful_sha_impl` calls
///   `git_ops::validate_sha` on the parent SHA before querying Gitea.  The
///   parent SHA comes from the real git repo created in the temp dir, so it is
///   always a valid 40-char hex SHA.
#[test]
#[ignore]
#[serial(dir)]
fn test_git_rollback_success_path() {
    use std::fs;
    use std::process::Command;

    use wiremock::matchers::{method, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // -------------------------------------------------------------------------
    // Build the async runtime so we can start the wiremock server.
    // The rest of the test is synchronous (subprocess invocations).
    // -------------------------------------------------------------------------
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");

    let vm = crate::common::vm::vm_node();
    let _dir = DirBase::new(vm, "/tmp/git-rollback-success-test");

    // -------------------------------------------------------------------------
    // Step 1: Create a temp git repo with v1 (healthy) and v2 (broken) commits.
    // -------------------------------------------------------------------------
    let tmp = tempfile::tempdir().expect("create temp dir for git repo");
    let repo = tmp.path();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(repo)
            .output()
            .expect("git command failed to spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    git(&["init"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test Runner"]);

    // Write node deploy.json (shared across v1 and v2).
    let node_dir = repo.join("nodes/vm-node");
    fs::create_dir_all(&node_dir).expect("create node dir");
    fs::write(
        node_dir.join("deploy.json"),
        r#"{"host":"localhost","user":"deploy","port":2222}"#,
    )
    .expect("write node deploy.json");
    fs::write(node_dir.join("node.env"), "NODE_VAR=git-rollback-success\n")
        .expect("write node.env");

    // Write v1 project files: a healthy nginx compose + deploy.json.
    let project_dir = node_dir.join("git-rollback-app");
    fs::create_dir_all(&project_dir).expect("create project dir");
    fs::write(
        project_dir.join("deploy.json"),
        r#"{
  "version": 1,
  "enabled": true,
  "pull": false,
  "path": "/tmp/git-rollback-success-test/git-rollback-app",
  "priority": 1,
  "directories": {
    "paths": [
      {
        "path": "/tmp/git-rollback-success-test/git-rollback-app",
        "owner": "deploy",
        "group": "deploy"
      }
    ]
  },
  "healthcheck": {
    "type": "docker",
    "timeout": 15,
    "interval": 1
  }
}"#,
    )
    .expect("write v1 project deploy.json");

    fs::write(
        project_dir.join("docker-compose.yml"),
        r#"services:
  web:
    image: nginx:1.25-alpine
    container_name: git-rollback-success-web
    restart: unless-stopped
    ports:
      - "8241:80"
    healthcheck:
      test: ["CMD", "wget", "-q", "--spider", "http://localhost/"]
      interval: 3s
      timeout: 2s
      retries: 3
      start_period: 3s
"#,
    )
    .expect("write v1 docker-compose.yml");

    git(&["add", "."]);
    git(&["commit", "-m", "v1: healthy nginx"]);
    let v1_sha = git(&["rev-parse", "HEAD"]);

    // Write v2: broken healthcheck (always fails — nonexistent URL).
    fs::write(
        project_dir.join("docker-compose.yml"),
        r#"services:
  web:
    image: nginx:1.26-alpine
    container_name: git-rollback-success-web
    restart: unless-stopped
    ports:
      - "8241:80"
    healthcheck:
      test: ["CMD", "wget", "-q", "--spider", "http://localhost/nonexistent-broken-v2"]
      interval: 2s
      timeout: 2s
      retries: 2
      start_period: 1s
"#,
    )
    .expect("write v2 docker-compose.yml (broken)");

    git(&["add", "."]);
    git(&["commit", "-m", "v2: broken healthcheck"]);
    let v2_sha = git(&["rev-parse", "HEAD"]);

    // Sanity: v1 is the parent of v2.
    let v2_parent = git(&["rev-parse", "HEAD^"]);
    assert_eq!(
        v2_parent, v1_sha,
        "v1 must be the direct parent of v2 in the temp repo"
    );

    // -------------------------------------------------------------------------
    // Step 2: Start a wiremock server for the Gitea API.
    //
    // `find_last_successful_sha_impl` (gitea_deploy.rs) calls:
    //   GET /api/v1/repos/{owner}/{repo}/commits/{parent_sha}/status?limit=50&page=1
    //
    // It parses the response as:
    //   { "statuses": [{ "context": "...", "state": "...", "description": "...",
    //                    "target_url": ... }] }
    //
    // The context must exactly match `format!("deploy/{node}/{project}")` —
    // i.e. "deploy/vm-node/git-rollback-app" — for the SHA to be returned.
    // -------------------------------------------------------------------------
    let mock_server = rt.block_on(MockServer::start());

    // The expected path: /api/v1/repos/test-owner/test-repo/commits/<v1_sha>/status
    let expected_path = format!("/api/v1/repos/test-owner/test-repo/commits/{v1_sha}/status");

    rt.block_on(async {
        Mock::given(method("GET"))
            .and(wiremock::matchers::path(expected_path.clone()))
            .and(query_param("limit", "50"))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                // Gitea API v1 shape — must match what get_statuses_impl parses.
                // Fields: statuses[].context, statuses[].state, statuses[].description,
                //         statuses[].target_url
                // See: crates/hlctl-deploy/src/gitea_deploy.rs get_statuses_impl()
                "statuses": [{
                    "context": "deploy/vm-node/git-rollback-app",
                    "state": "success",
                    "description": "deployed ok (v1)",
                    "target_url": null
                }]
            })))
            .mount(&mock_server)
            .await;

        // Also mount a catch-all for any other commit-status calls (e.g. for
        // other SHAs that might be probed) — return empty statuses so no false
        // positives leak through.
        Mock::given(method("GET"))
            .and(wiremock::matchers::path_regex(
                r"/api/v1/repos/.+/.+/commits/.+/status",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "statuses": []
            })))
            .mount(&mock_server)
            .await;
    });

    // -------------------------------------------------------------------------
    // Step 3: Deploy v1 first (must succeed — establishes the healthy baseline
    // that the deployer checks before initiating rollback).
    // -------------------------------------------------------------------------

    // Phase 3a: Deploy v1 using the static fixture (not the temp git repo,
    // because we only need the temp repo for the --ci git SHA resolution).
    // We use the static git-rollback fixture which points to the same VM path.
    // However, v1 needs to be deployed from the temp repo so the vm-side files
    // match what the git-based rollback will restore.  Deploy from tmp repo.
    let key = vm.ssh_key_path.to_string_lossy().to_string();
    let port_str = vm.port.to_string();

    let v1_deploy = Command::new(crate::common::deploy::hlctl_deploy_bin())
        .args([
            "deploy",
            "project",
            "vm-node",
            "git-rollback-app",
            "--base-dir",
            repo.to_str().expect("repo path is valid UTF-8"),
            "--host",
            &vm.host,
            "--port",
            &port_str,
            "--ssh-key",
            &key,
            "--no-strict-host-check",
            "--ci",
        ])
        .env("GITEA_URL", mock_server.uri())
        .env("GITEA_OWNER", "test-owner")
        .env("GITEA_REPO", "test-repo")
        .env("GITEA_TOKEN", "dummy-token-for-test")
        .env("DEPLOY_PREV_SHA", &v1_sha) // v1 → v1: prev = v1 itself (a valid SHA)
        .output()
        .expect("failed to spawn hlctl-deploy for v1");

    let v1_out = DeployOutput::from_output(v1_deploy);
    assert!(
        v1_out.status == 0,
        "v1 deploy (from temp git repo) must succeed\nstdout: {}\nstderr: {}",
        v1_out.stdout,
        v1_out.stderr
    );

    // Container must be running after v1.
    let ps = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        ps.stdout.contains("git-rollback-success-web"),
        "git-rollback-success-web must be running after v1 deploy\n{}",
        ps.stdout
    );

    // Container must be healthy (baseline_healthy = Some(true) is needed for
    // the deployer to initiate rollback after v2 deploy fails).
    let health = ssh(
        vm,
        "docker inspect --format='{{.State.Health.Status}}' git-rollback-success-web",
    );
    assert_eq!(
        health.stdout.trim(),
        "healthy",
        "git-rollback-success-web must be healthy after v1 deploy\n{}",
        health.stdout
    );

    // -------------------------------------------------------------------------
    // Step 4: Deploy v2 (broken) — expect non-zero exit + rollback EXECUTED.
    //
    // The deployer subprocess is invoked with:
    //   --ci            → enables state tracking (current_sha = v2_sha from git)
    //   DEPLOY_PREV_SHA = v2_sha  → previous_sha = v2_sha so state_tracking_enabled()
    //                               returns true (both current and previous are set).
    //   GITEA_URL       → wiremock server URI
    //   GITEA_TOKEN     → dummy (wiremock doesn't validate it)
    //   GITEA_OWNER     → "test-owner"
    //   GITEA_REPO      → "test-repo"
    //
    // The deployer will:
    //   1. Run `git rev-parse HEAD` in --base-dir → gets v2_sha (current_sha).
    //   2. state_tracking_enabled() = true → build_gitea_client() succeeds.
    //   3. Deploy v2 → docker healthcheck fails → rollback triggered.
    //   4. execute_git_rollback_with_client → get_current_sha → v2_sha.
    //   5. find_last_successful_sha("deploy/vm-node/git-rollback-app", v2_sha, 50)
    //        → get_parent_sha(v2_sha) → v1_sha
    //        → GET /api/v1/repos/.../commits/<v1_sha>/status → "success" match
    //        → returns v1_sha.
    //   6. log_info("Rolling back to commit <v1_sha[..8]>")  ← CRITICAL assertion
    //   7. git checkout <v1_sha> -- nodes/vm-node/git-rollback-app/
    //   8. Sync v1 files to VM → docker compose up -d.
    // -------------------------------------------------------------------------
    let v2_deploy = Command::new(crate::common::deploy::hlctl_deploy_bin())
        .args([
            "deploy",
            "project",
            "vm-node",
            "git-rollback-app",
            "--base-dir",
            repo.to_str().expect("repo path is valid UTF-8"),
            "--host",
            &vm.host,
            "--port",
            &port_str,
            "--ssh-key",
            &key,
            "--no-strict-host-check",
            "--ci",
        ])
        .env("GITEA_URL", mock_server.uri())
        .env("GITEA_OWNER", "test-owner")
        .env("GITEA_REPO", "test-repo")
        .env("GITEA_TOKEN", "dummy-token-for-test")
        // DEPLOY_PREV_SHA = v2_sha so state_tracking_enabled() = true.
        // (current_sha = HEAD in temp repo = v2_sha; previous_sha = v2_sha here —
        // both being set is all that state_tracking_enabled() requires.)
        .env("DEPLOY_PREV_SHA", &v2_sha)
        .output()
        .expect("failed to spawn hlctl-deploy for v2");

    let v2_out = DeployOutput::from_output(v2_deploy);

    // The deploy must fail (v2 healthcheck is broken).
    assert!(
        v2_out.status != 0,
        "v2 (broken) deploy must exit non-zero\nstdout: {}\nstderr: {}",
        v2_out.stdout,
        v2_out.stderr
    );

    // -------------------------------------------------------------------------
    // CRITICAL ASSERTION: the rollback SUCCESS path must have executed.
    //
    // "Rolling back to commit" is emitted by `deployment.rs` at the line:
    //   output::log_info(&format!("Rolling back to commit {}", &rollback_sha[..8.min(...)]))
    //
    // This line is ONLY reached when find_last_successful_sha returns Some(sha)
    // and execution reaches the git checkout step — it is NOT emitted on the
    // graceful-skip path or on any failure path before checkout.
    // -------------------------------------------------------------------------
    let combined = format!("{}{}", v2_out.stdout, v2_out.stderr);
    let combined_lower = combined.to_lowercase();

    assert!(
        combined_lower.contains("rolling back to commit"),
        "CRITICAL: deployer output must contain 'Rolling back to commit' to prove \
         the git rollback success path was exercised (not just skipped).\n\
         stdout: {}\nstderr: {}",
        v2_out.stdout,
        v2_out.stderr
    );

    // Rollback SHA prefix (first 8 chars of v1_sha) must appear in the output.
    let v1_sha_prefix = &v1_sha[..8];
    assert!(
        combined.contains(v1_sha_prefix),
        "Output must contain the v1 SHA prefix '{v1_sha_prefix}' after rollback.\n\
         stdout: {}\nstderr: {}",
        v2_out.stdout,
        v2_out.stderr
    );

    // The output must also mention "git-based rollback" or "rollback complete"
    // (the completion log line: "Git-based rollback complete").
    assert!(
        combined_lower.contains("git-based rollback")
            || combined_lower.contains("rollback complete"),
        "Output must mention git-based rollback completion.\n\
         stdout: {}\nstderr: {}",
        v2_out.stdout,
        v2_out.stderr
    );

    // -------------------------------------------------------------------------
    // Step 5 (optional): Verify the VM is running the v1 (healthy) container.
    // After a successful git rollback + re-deploy, the container should be back.
    // -------------------------------------------------------------------------
    let ps_after = ssh(vm, "docker ps --format '{{.Names}}'");
    assert!(
        ps_after.stdout.contains("git-rollback-success-web"),
        "After rollback, git-rollback-success-web must still be running\n{}",
        ps_after.stdout
    );

    eprintln!(
        "test_git_rollback_success_path: rollback executed successfully to v1 SHA {}",
        v1_sha_prefix
    );
}
