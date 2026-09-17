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
///    The v1 compose and deploy.json are byte-for-byte copies of the proven
///    `git-rollback` fixture that passes on the VM (same docker_root, same
///    healthcheck, same volume+html structure).  The ONLY difference is the
///    container name and host port, chosen to be distinct from
///    `test_git_rollback_lifecycle` so both tests can run serially in the same
///    `#[serial(dir)]` group without any naming collision.
///
/// 2. A wiremock server stands in for the Gitea API.  It responds to the exact
///    HTTP request `find_last_successful_sha_impl` makes:
///
///      `GET /api/v1/repos/test-owner/test-repo/commits/<v1-sha>/status?limit=50&page=1`
///
///    The response body (Gitea API v1 shape):
///    ```json
///    { "statuses": [{ "context": "deploy/vm-node/git-rollback-success-app",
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
///    → `git checkout <v1-sha> -- nodes/vm-node/git-rollback-success-app/` → re-deploys.
///
/// ## Critical assertion
///
/// The deployer stdout/stderr must contain `"Rolling back to commit"` — the
/// exact `output::log_info` line emitted at `deployment.rs:1487` when the git
/// rollback actually EXECUTES.  This proves the success path ran, not just that
/// the rollback was skipped or failed.
///
/// ## Why this test uses the same infrastructure as `test_git_rollback_lifecycle`
///
/// The proven `git-rollback` fixture that passes on the VM uses:
///   - `docker_root`: `/tmp/git-rollback-test`  (a `DirBase`-managed directory)
///   - `path`:        `/tmp/git-rollback-test/git-rollback-app`
///   - compose:       nginx with `${PROJECT_BASE_PATH}/html` volume + index.html
///   - healthcheck:   `wget -q --spider http://localhost/`
///
/// This test mirrors ALL of those decisions (different sub-path to avoid naming
/// collision: `git-rollback-success-app` instead of `git-rollback-app`), but uses
/// the same healthcheck, same volume+html layout, same DirBase convention.  The
/// only additions are the temp git repo (needed so the deployer can `git checkout`
/// a prior commit) and the wiremock Gitea stub.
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

    // Use a distinct DirBase path so this test does not collide with
    // `test_git_rollback_lifecycle` (which uses /tmp/git-rollback-test).
    // DirBase::drop runs `docker rm -f $(docker ps -aq)` + `rm -rf <path>` so
    // every test starts with a clean slate.
    let _dir = DirBase::new(vm, "/tmp/git-rollback-success-test");

    // -------------------------------------------------------------------------
    // Step 1: Create a temp git repo with v1 (healthy) and v2 (broken) commits.
    //
    // Layout mirrors the proven `git-rollback` fixture exactly:
    //   nodes/vm-node/deploy.json          — node config (host/port)
    //   nodes/vm-node/node.env             — node env
    //   nodes/vm-node/git-rollback-success-app/deploy.json   — project config
    //   nodes/vm-node/git-rollback-success-app/docker-compose.yml
    //   nodes/vm-node/git-rollback-success-app/html/index.html
    //
    // The `html/` subdirectory is required because the compose file mounts
    // `${PROJECT_BASE_PATH}/html` as the nginx document root — without a real
    // html directory nginx cannot start and the Docker HEALTHCHECK returns 404.
    // This mirrors what the proven `git-rollback` fixture does.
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

    // ---- Node files (unchanged across v1 and v2) ----------------------------
    let node_dir = repo.join("nodes/vm-node");
    fs::create_dir_all(&node_dir).expect("create node dir");
    // node deploy.json — matches the proven fixture (host/user/port only)
    fs::write(
        node_dir.join("deploy.json"),
        r#"{"host":"localhost","user":"deployer","port":2222}"#,
    )
    .expect("write node deploy.json");
    fs::write(node_dir.join("node.env"), "NODE_VAR=git-rollback-success\n")
        .expect("write node.env");

    // ---- V1 project files: proven healthy nginx compose ---------------------
    // project name: git-rollback-success-app  (distinct from git-rollback-app
    // used by test_git_rollback_lifecycle, avoids container/lock collisions)
    let project_dir = node_dir.join("git-rollback-success-app");
    fs::create_dir_all(&project_dir).expect("create project dir");

    // deploy.json mirrors the proven git-rollback fixture's project deploy.json
    // verbatim — same structure, same healthcheck type/timeout/interval — the
    // only difference is the `path` (and directories entry) which uses the
    // DirBase path /tmp/git-rollback-success-test/git-rollback-success-app.
    fs::write(
        project_dir.join("deploy.json"),
        r#"{
  "version": 1,
  "enabled": true,
  "pull": false,
  "path": "/tmp/git-rollback-success-test/git-rollback-success-app",
  "priority": 1,
  "directories": {
    "paths": [
      {
        "path": "/tmp/git-rollback-success-test/git-rollback-success-app",
        "owner": "deployer",
        "group": "deployer"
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

    // docker-compose.yml mirrors the proven git-rollback v1 fixture exactly:
    //   - same healthcheck: wget -q --spider http://localhost/
    //   - same volume structure: ${PROJECT_BASE_PATH}/html → nginx document root
    //   - distinct container name (git-rollback-success-web) and host port (8242)
    //     so this test does not conflict with test_git_rollback_lifecycle's
    //     git-rollback-web container on port 8240.
    fs::write(
        project_dir.join("docker-compose.yml"),
        r#"services:
  web:
    image: nginx:1.25-alpine
    container_name: git-rollback-success-web
    restart: unless-stopped
    ports:
      - "8242:80"
    volumes:
      - ${PROJECT_BASE_PATH}/html:/usr/share/nginx/html:ro
    healthcheck:
      test: ["CMD", "wget", "-q", "--spider", "http://localhost/"]
      interval: 3s
      timeout: 2s
      retries: 3
      start_period: 3s
"#,
    )
    .expect("write v1 docker-compose.yml");

    // html/index.html — required for the nginx volume mount to serve a 200.
    // Without this file the mounted directory is empty and nginx returns 404,
    // causing the Docker HEALTHCHECK to fail and the v1 baseline to never
    // become healthy.  Mirrors what the proven git-rollback fixture provides.
    let html_dir = project_dir.join("html");
    fs::create_dir_all(&html_dir).expect("create html dir");
    fs::write(
        html_dir.join("index.html"),
        "<!DOCTYPE html><html><body><h1>Git Rollback Success Test - Version 1</h1></body></html>\n",
    )
    .expect("write v1 index.html");

    git(&["add", "."]);
    git(&["commit", "-m", "v1: healthy nginx"]);
    let v1_sha = git(&["rev-parse", "HEAD"]);

    // ---- V2 project files: broken healthcheck (always fails) ----------------
    // Mirrors the proven git-rollback-broken fixture: same compose structure,
    // same volume, same container name — ONLY the healthcheck URL is broken.
    fs::write(
        project_dir.join("docker-compose.yml"),
        r#"services:
  web:
    image: nginx:1.26-alpine
    container_name: git-rollback-success-web
    restart: unless-stopped
    ports:
      - "8242:80"
    volumes:
      - ${PROJECT_BASE_PATH}/html:/usr/share/nginx/html:ro
    healthcheck:
      # BROKEN: checks a nonexistent path — always fails
      test: ["CMD", "wget", "-q", "--spider", "http://localhost/nonexistent-v2-broken"]
      interval: 2s
      timeout: 2s
      retries: 2
      start_period: 1s
"#,
    )
    .expect("write v2 docker-compose.yml (broken)");

    // Update html/index.html so the v2 commit has a distinct tree object.
    fs::write(
        html_dir.join("index.html"),
        "<!DOCTYPE html><html><body><h1>Git Rollback Success Test - Version 2 (BROKEN)</h1></body></html>\n",
    )
    .expect("write v2 index.html");

    git(&["add", "."]);
    git(&["commit", "-m", "v2: broken healthcheck"]);
    let v2_sha = git(&["rev-parse", "HEAD"]);

    // Sanity: v1 is the direct parent of v2.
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
    // i.e. "deploy/vm-node/git-rollback-success-app" — for the SHA to be
    // returned.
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
                // See: crates/hlctrl-deploy/src/gitea_deploy.rs get_statuses_impl()
                "statuses": [{
                    "context": "deploy/vm-node/git-rollback-success-app",
                    "state": "success",
                    "description": "deployed ok (v1)",
                    "target_url": null
                }]
            })))
            .mount(&mock_server)
            .await;

        // Catch-all for any other commit-status calls (e.g. for other SHAs
        // probed during the walk) — return empty statuses so no false positives
        // leak through.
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
    // Step 3: Deploy v1 (must succeed — establishes the healthy baseline).
    //
    // The deployer is invoked with `--ci` so `RunConfig::for_ci` resolves
    // `current_sha` from `git rev-parse HEAD` inside --base-dir (= v1_sha,
    // because the temp repo is at v1 commit when we run this) and
    // `previous_sha` from `DEPLOY_PREV_SHA=<v1_sha>`.
    //
    // `deploy project` goes through `Deployer::deploy()` directly — it does
    // NOT call `NodeDeployer::should_skip_deploy` — so even though current_sha
    // == previous_sha the deploy is NOT skipped; the full pipeline executes.
    //
    // After v1 completes successfully the VM has:
    //   - /tmp/git-rollback-success-test/git-rollback-success-app/ (synced files)
    //   - git-rollback-success-web container: running and healthy
    //
    // This healthy baseline is what makes `baseline_healthy = Some(true)` during
    // the v2 deploy, enabling rollback when v2's healthcheck fails.
    // -------------------------------------------------------------------------
    let key = vm.ssh_key_path.to_string_lossy().to_string();
    let port_str = vm.port.to_string();

    // Move HEAD to v1 before deploying v1 (HEAD is currently at v2 because we
    // committed v2 above).  Checkout the v1 commit in the temp repo so that
    // `git rev-parse HEAD` inside base-dir resolves to v1_sha.
    git(&["checkout", &v1_sha]);

    let v1_deploy = Command::new(crate::common::deploy::hlctrl_deploy_bin())
        .args([
            "deploy",
            "project",
            "vm-node",
            "git-rollback-success-app",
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
        // DEPLOY_PREV_SHA must be a valid 40-char hex SHA-1.  We use v1_sha
        // itself — current == previous is fine; `Deployer::deploy()` does not
        // skip on identical SHAs (only NodeDeployer does).
        .env("DEPLOY_PREV_SHA", &v1_sha)
        .output()
        .expect("failed to spawn hlctrl-deploy for v1");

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

    // Move HEAD back to v2 so the deployer resolves current_sha = v2_sha.
    git(&["checkout", &v2_sha]);

    // -------------------------------------------------------------------------
    // Step 4: Deploy v2 (broken) — expect non-zero exit + rollback EXECUTED.
    //
    // The deployer subprocess is invoked with:
    //   --ci            → enables state tracking (current_sha = v2_sha from git)
    //   DEPLOY_PREV_SHA = v1_sha  → previous_sha = v1_sha so state_tracking_enabled()
    //                               returns true (both current and previous are set).
    //   GITEA_URL       → wiremock server URI
    //   GITEA_TOKEN     → dummy (wiremock doesn't validate it)
    //   GITEA_OWNER     → "test-owner"
    //   GITEA_REPO      → "test-repo"
    //
    // The deployer will:
    //   1. Run `git rev-parse HEAD` in --base-dir → gets v2_sha (current_sha).
    //   2. state_tracking_enabled() = true → build_gitea_client() succeeds.
    //   3. Baseline healthcheck: container is healthy → baseline_healthy = Some(true).
    //   4. Deploy v2 → docker healthcheck for /nonexistent-v2-broken fails.
    //   5. execute_git_rollback_with_client → get_current_sha → v2_sha.
    //   6. find_last_successful_sha("deploy/vm-node/git-rollback-success-app",
    //        v2_sha, 50)
    //        → get_parent_sha(v2_sha) → v1_sha
    //        → GET /api/v1/repos/.../commits/<v1_sha>/status → "success" match
    //        → returns v1_sha.
    //   7. log_info("Rolling back to commit <v1_sha[..8]>")  ← CRITICAL assertion
    //   8. git checkout <v1_sha> -- nodes/vm-node/git-rollback-success-app/
    //   9. Sync v1 files to VM → docker compose up -d (v1 image + healthcheck).
    // -------------------------------------------------------------------------
    let v2_deploy = Command::new(crate::common::deploy::hlctrl_deploy_bin())
        .args([
            "deploy",
            "project",
            "vm-node",
            "git-rollback-success-app",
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
        // DEPLOY_PREV_SHA = v1_sha: this is the last successfully deployed SHA,
        // which is what CI would normally supply.  current_sha = v2_sha (from HEAD).
        // Both are set → state_tracking_enabled() = true → Gitea client built.
        .env("DEPLOY_PREV_SHA", &v1_sha)
        .output()
        .expect("failed to spawn hlctrl-deploy for v2");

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
    // After a successful git rollback + re-deploy, the container must still be
    // present (rolled back to v1 nginx image).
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
