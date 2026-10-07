//! VM integration tests: discover_projects_on_node against a real node.
//!
//! Discovery asks the node's helper (`compose.discover`), which lists the
//! projects directly inside the roots of its policy marked `projects = true`
//! (§10.1 of `docs/decisions/node-privileged-helper.md`). These tests seed
//! projects flat under `TEST_DOCKER_ROOT`, the guest policy's `itest` root.
//! The node also holds other projects (the helper suite's fixtures), so every
//! assertion is about this test's own, uniquely named projects only.
//!
//! Every test is `#[ignore]` + `#[serial]` and requires a live QEMU VM.
//! Run via:
//!   cargo test -p hlctrl-compose --test integration discovery -- --ignored --test-threads=1

use serial_test::serial;

use crate::common::compose::{COMPOSE_SINGLE, ProjectDir, TEST_DOCKER_ROOT};
use crate::common::ssh::{ssh, ssh_check};
use crate::common::vm::{runner, vm_node};

use hlctrl_compose::discovery::{discover_on_node, discover_projects_on_node};
use hlctrl_priv::proto::docker_ops::SkipReason;
use hlctrl_test_harness::helper::helper_user;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Seed 3 projects and assert discovery returns each with the correct project
/// name and absolute compose_path.
#[tokio::test]
#[ignore]
#[serial]
async fn test_discovers_multiple_projects() {
    let vm = vm_node();
    let run = runner(vm);

    let _alpha = ProjectDir::new(vm, TEST_DOCKER_ROOT, "disco-alpha", COMPOSE_SINGLE);
    let _beta = ProjectDir::new(vm, TEST_DOCKER_ROOT, "disco-beta", COMPOSE_SINGLE);
    let _gamma = ProjectDir::new(vm, TEST_DOCKER_ROOT, "disco-gamma", COMPOSE_SINGLE);

    let projects = discover_projects_on_node(&*run, &vm.host, &helper_user())
        .await
        .expect("discover_projects_on_node must not error");

    for name in ["disco-alpha", "disco-beta", "disco-gamma"] {
        let found: Vec<_> = projects.iter().filter(|p| p.project == name).collect();
        assert_eq!(
            found.len(),
            1,
            "expected exactly one '{name}' in discovered projects; got: {projects:?}"
        );
        assert_eq!(
            found[0].compose_path,
            format!("{TEST_DOCKER_ROOT}/{name}/docker-compose.yml"),
            "compose_path mismatch for project '{name}'"
        );
    }
}

/// A directory without a compose file is not a project: it is neither listed
/// nor reported as skipped, and does not hide its siblings.
#[tokio::test]
#[ignore]
#[serial]
async fn test_dir_without_compose_file_is_not_a_project() {
    let vm = vm_node();
    let run = runner(vm);

    let _good = ProjectDir::new(vm, TEST_DOCKER_ROOT, "disco-good", COMPOSE_SINGLE);
    let empty = format!("{TEST_DOCKER_ROOT}/disco-nofile");
    ssh_check(vm, &format!("rm -rf {empty} && mkdir -p {empty}"));

    let found = discover_on_node(&*run, &vm.host, &helper_user())
        .await
        .expect("discover_on_node must not error");

    ssh(vm, &format!("rm -rf {empty}"));

    let names: Vec<&str> = found.projects.iter().map(|p| p.project.as_str()).collect();
    assert!(
        names.contains(&"disco-good"),
        "expected 'disco-good' next to a compose-less dir; got: {names:?}"
    );
    assert!(
        !names.contains(&"disco-nofile"),
        "a dir without a compose file must not be a project; got: {names:?}"
    );
    assert!(
        !found.skipped.iter().any(|s| s.name == "disco-nofile"),
        "a dir without a compose file is not reported as skipped; got: {:?}",
        found.skipped
    );
}

/// Hidden directories and the built-in ignored names are not probed: a compose
/// file inside them does not make a project, they are reported as skipped,
/// and the rest of the root is still discovered.
#[tokio::test]
#[ignore]
#[serial]
async fn test_hidden_and_ignored_dirs_are_skipped() {
    let vm = vm_node();
    let run = runner(vm);

    let _good = ProjectDir::new(vm, TEST_DOCKER_ROOT, "disco-visible", COMPOSE_SINGLE);
    // Plain directories (no containers are ever started from them).
    let skipped_dirs = [
        format!("{TEST_DOCKER_ROOT}/.disco-hidden"),
        format!("{TEST_DOCKER_ROOT}/archive"),
    ];
    for d in &skipped_dirs {
        ssh_check(
            vm,
            &format!("rm -rf {d} && mkdir -p {d} && touch {d}/docker-compose.yml"),
        );
    }

    let found = discover_on_node(&*run, &vm.host, &helper_user())
        .await
        .expect("discover_on_node must not error");

    for d in &skipped_dirs {
        ssh(vm, &format!("rm -rf {d}"));
    }

    let names: Vec<&str> = found.projects.iter().map(|p| p.project.as_str()).collect();
    assert!(
        names.contains(&"disco-visible"),
        "expected 'disco-visible'; got: {names:?}"
    );
    assert!(
        !names.contains(&"archive") && !names.iter().any(|n| n.contains("hidden")),
        "hidden/ignored dirs must not be projects; got: {names:?}"
    );
    let reason = |name: &str| {
        found
            .skipped
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.reason)
    };
    assert_eq!(reason(".disco-hidden"), Some(SkipReason::Hidden));
    assert_eq!(reason("archive"), Some(SkipReason::Ignored));
}

/// Discovery connects to the helper as the helper account: the login user has
/// no helper socket access, so it must be refused rather than answered.
#[tokio::test]
#[ignore]
#[serial]
async fn test_discovery_requires_the_helper_account() {
    let vm = vm_node();
    let run = runner(vm);
    if vm.user == helper_user() {
        return;
    }
    let res = discover_projects_on_node(&*run, &vm.host, &vm.user).await;
    assert!(
        res.is_err(),
        "the login user must not reach the helper; got: {res:?}"
    );
}

/// A project dir containing both `docker-compose.yml` and `compose.yaml` must
/// resolve to `docker-compose.yml` (highest priority in `COMPOSE_FILENAMES`).
///
/// The helper picks the first `COMPOSE_FILENAMES` match in the project
/// directory (§10.1).
#[tokio::test]
#[ignore]
#[serial]
async fn test_compose_filename_priority() {
    let vm = vm_node();
    let run = runner(vm);

    // Seed the project with docker-compose.yml (ProjectDir always writes this file).
    let proj = ProjectDir::new(vm, TEST_DOCKER_ROOT, "disco-prio", COMPOSE_SINGLE);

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

    let projects = discover_projects_on_node(&*run, &vm.host, &helper_user())
        .await
        .expect("discover_projects_on_node must not error");

    let mine: Vec<_> = projects
        .iter()
        .filter(|p| p.project == "disco-prio")
        .collect();
    assert_eq!(
        mine.len(),
        1,
        "expected exactly 1 'disco-prio' project; got: {projects:?}"
    );
    assert_eq!(
        mine[0].compose_path,
        format!("{TEST_DOCKER_ROOT}/disco-prio/docker-compose.yml"),
        "docker-compose.yml must win over compose.yaml"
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
