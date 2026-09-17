//! VM integration tests: discover_projects_on_node against a real `find`.
//!
//! Every test is `#[ignore]` + `#[serial]` and requires a live QEMU VM.
//! Run via:
//!   cargo test -p hlctrl-cli --test integration discovery -- --ignored --test-threads=1
//!
//! Projects are seeded under a unique sub-root (`<TEST_DOCKER_ROOT>/disco`)
//! so each test sees a clean, isolated tree.

use serial_test::serial;

use crate::common::compose::{COMPOSE_SINGLE, ProjectDir, TEST_DOCKER_ROOT};
use crate::common::ssh::{ssh, ssh_check};
use crate::common::vm::{runner, vm_node};

use hlctrl_compose::discovery::discover_projects_on_node;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Root directory used by every discovery test — isolated from other tests.
/// Must track TEST_DOCKER_ROOT: if TEST_DOCKER_ROOT changes, update this too.
const DISCO_ROOT: &str = "/home/deployer/hlctrl-itest/disco";

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Seed 3 projects under the disco root and assert discovery returns all 3
/// with correct project names and compose_path endings.
#[tokio::test]
#[ignore]
#[serial]
async fn test_discovers_multiple_projects() {
    let vm = vm_node();
    let run = runner(vm);

    // Ensure the disco root exists and is clean.
    ssh_check(vm, &format!("rm -rf {DISCO_ROOT} && mkdir -p {DISCO_ROOT}"));

    // Seed three projects.  ProjectDir::new writes docker-compose.yml.
    let _alpha = ProjectDir::new(vm, DISCO_ROOT, "alpha", COMPOSE_SINGLE);
    let _beta = ProjectDir::new(vm, DISCO_ROOT, "beta", COMPOSE_SINGLE);
    let _gamma = ProjectDir::new(vm, DISCO_ROOT, "gamma", COMPOSE_SINGLE);

    let projects = discover_projects_on_node(&*run, &vm.host, &vm.user, DISCO_ROOT)
        .await
        .expect("discover_projects_on_node must not error");

    // Extract project names for readable assertions.
    let names: Vec<&str> = projects.iter().map(|p| p.project.as_str()).collect();

    assert!(
        names.contains(&"alpha"),
        "expected 'alpha' in discovered projects; got: {names:?}"
    );
    assert!(
        names.contains(&"beta"),
        "expected 'beta' in discovered projects; got: {names:?}"
    );
    assert!(
        names.contains(&"gamma"),
        "expected 'gamma' in discovered projects; got: {names:?}"
    );
    assert_eq!(
        projects.len(),
        3,
        "expected exactly 3 projects; got: {projects:?}"
    );

    // Each compose_path must end with the expected filename and live under DISCO_ROOT.
    for p in &projects {
        assert!(
            p.compose_path.ends_with("docker-compose.yml"),
            "compose_path '{}' must end with docker-compose.yml",
            p.compose_path
        );
        assert!(
            p.compose_path.starts_with(DISCO_ROOT),
            "compose_path '{}' must be under DISCO_ROOT ({DISCO_ROOT})",
            p.compose_path
        );
        // compose_path = <DISCO_ROOT>/<project>/docker-compose.yml
        let expected = format!("{DISCO_ROOT}/{}/docker-compose.yml", p.project);
        assert_eq!(
            p.compose_path, expected,
            "compose_path mismatch for project '{}'",
            p.project
        );
    }
}

/// An empty (but existing) root directory must return an empty Vec, not an error.
#[tokio::test]
#[ignore]
#[serial]
async fn test_discovers_zero_in_empty_root() {
    let vm = vm_node();
    let run = runner(vm);

    // Create an empty root — no project subdirs.
    let empty_root = format!("{TEST_DOCKER_ROOT}/disco-empty");
    ssh_check(vm, &format!("rm -rf {empty_root} && mkdir -p {empty_root}"));

    let projects = discover_projects_on_node(&*run, &vm.host, &vm.user, &empty_root)
        .await
        .expect("discover_projects_on_node must not error on an empty root");

    assert!(
        projects.is_empty(),
        "expected empty Vec for empty root; got: {projects:?}"
    );

    // Cleanup.
    ssh(vm, &format!("rm -rf {empty_root}"));
}

/// A chmod-000 subdir must not mask the rest of the node.
///
/// The `find ... 2>/dev/null || true` in `build_find_command` suppresses
/// "Permission denied" noise.  This test verifies that the 2 good projects
/// are still returned even when a sibling directory is untraversable.
#[tokio::test]
#[ignore]
#[serial]
async fn test_permission_denied_subdir_does_not_mask_node() {
    let vm = vm_node();
    let run = runner(vm);

    let root = format!("{TEST_DOCKER_ROOT}/disco-perm");
    ssh_check(vm, &format!("rm -rf {root} && mkdir -p {root}"));

    // Seed two good projects.
    let _svc1 = ProjectDir::new(vm, &root, "svc1", COMPOSE_SINGLE);
    let _svc2 = ProjectDir::new(vm, &root, "svc2", COMPOSE_SINGLE);

    // Create a sibling dir the deployer user cannot traverse.
    ssh_check(
        vm,
        &format!("mkdir -p {root}/secret && chmod 000 {root}/secret"),
    );

    let projects = discover_projects_on_node(&*run, &vm.host, &vm.user, &root)
        .await
        .expect("discover_projects_on_node must not error when a subdir is unreadable");

    // Restore permissions BEFORE assertions so a panic cannot strand a chmod-000 dir
    // that would break the next test run's cleanup.
    ssh(vm, &format!("chmod 755 {root}/secret"));

    let names: Vec<&str> = projects.iter().map(|p| p.project.as_str()).collect();
    assert!(
        names.contains(&"svc1"),
        "expected 'svc1' despite unreadable sibling; got: {names:?}"
    );
    assert!(
        names.contains(&"svc2"),
        "expected 'svc2' despite unreadable sibling; got: {names:?}"
    );
    // The chmod-000 dir itself has no compose file so it must not appear.
    assert!(
        !names.contains(&"secret"),
        "unreadable dir 'secret' must not appear in results; got: {names:?}"
    );
    assert_eq!(
        projects.len(),
        2,
        "expected exactly 2 projects; got: {projects:?}"
    );

    ssh(vm, &format!("rm -rf {root}"));
}

/// A project dir containing both `docker-compose.yml` and `compose.yaml` must
/// resolve to `docker-compose.yml` (highest priority in `COMPOSE_FILENAMES`).
///
/// Discovery.rs implements `COMPOSE_FILENAMES` priority via `parse_find_output`.
/// The `find` command includes all compose filename variants, and `parse_find_output`
/// selects the first match in the priority list.
#[tokio::test]
#[ignore]
#[serial]
async fn test_compose_filename_priority() {
    let vm = vm_node();
    let run = runner(vm);

    let root = format!("{TEST_DOCKER_ROOT}/disco-prio");
    ssh_check(vm, &format!("rm -rf {root} && mkdir -p {root}"));

    // Seed the project with docker-compose.yml (ProjectDir always writes this file).
    let proj = ProjectDir::new(vm, &root, "prio-proj", COMPOSE_SINGLE);

    // Also write a lower-priority compose.yaml to the same directory.
    let compose_yaml_path = format!("{}/compose.yaml", proj.root);
    let yaml_b64 = base64_encode(COMPOSE_SINGLE);
    ssh_check(
        vm,
        &format!("echo {yaml_b64} | base64 -d > {compose_yaml_path}"),
    );

    // Confirm both files exist on the VM.
    let check = ssh(
        vm,
        &format!(
            "ls {}/docker-compose.yml {}/compose.yaml",
            proj.root, proj.root
        ),
    );
    assert_eq!(
        check.status, 0,
        "setup: both compose files must exist; stdout={} stderr={}",
        check.stdout, check.stderr
    );

    let projects = discover_projects_on_node(&*run, &vm.host, &vm.user, &root)
        .await
        .expect("discover_projects_on_node must not error");

    assert_eq!(
        projects.len(),
        1,
        "expected exactly 1 project; got: {projects:?}"
    );
    assert_eq!(projects[0].project, "prio-proj");
    assert!(
        projects[0].compose_path.ends_with("docker-compose.yml"),
        "docker-compose.yml must win over compose.yaml; got compose_path='{}'",
        projects[0].compose_path
    );

    // Cleanup secondary file (ProjectDir Drop handles the rest).
    ssh(vm, &format!("rm -f {compose_yaml_path}"));
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Encode bytes as base64 (same approach used by ProjectDir).
fn base64_encode(s: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}
