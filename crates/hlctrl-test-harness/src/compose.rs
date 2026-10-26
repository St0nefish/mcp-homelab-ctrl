//! RAII compose-project fixtures for VM integration tests.
//!
//! `ProjectDir` creates a compose project directory on the VM over SSH and
//! tears it down (containers + directory) on `Drop`.  Containers are stopped
//! before the directory is removed.
//!
//! # Writing compose files — base64 approach
//!
//! We base64-encode the YAML on the Rust side and decode it on the VM via
//!   `echo <b64> | base64 -d > <path>`
//! rather than embedding raw YAML in a shell heredoc.  The heredoc approach
//! requires careful quoting (YAML contains colons, brackets, hyphens, and
//! dollar signs) and fails in subtle ways when any character needs escaping.
//! base64 is transparent to all YAML content and is universally available on
//! Ubuntu / Debian.  The `base64` crate (0.22, already in Cargo.lock via a
//! transitive dependency) is used to encode; no extra network download needed.
//!
//! # Projects root
//!
//! Tests write to `TEST_DOCKER_ROOT = /srv/hlctrl-compose-itest`, the `itest`
//! root of the node helper's policy (`integration/helper/policy.toml`,
//! `projects = true`).  Projects are directories directly inside it, which is
//! where the helper discovers them; the login user owns the root, so setup and
//! teardown here are plain SSH without `sudo`.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

use crate::ssh;
use crate::vm::VmNode;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Projects root under which test compose projects are created on the VM: the
/// helper policy's `itest` root.  The login user owns it, so no `sudo` is
/// needed to create or remove projects here.  Project directory names must be
/// valid compose project names (lowercase `[a-z0-9_-]`).
pub const TEST_DOCKER_ROOT: &str = "/srv/hlctrl-compose-itest";

// ---------------------------------------------------------------------------
// Canned compose YAML fragments
// ---------------------------------------------------------------------------

/// A minimal single-service compose file.
///
/// `alpine:latest` is pre-pulled in the base image.  `sleep 600` keeps the
/// container running long enough to assert against `docker ps` output.
pub const COMPOSE_SINGLE: &str = "\
services:
  app:
    image: alpine:latest
    command: [\"sleep\", \"600\"]
    restart: \"no\"
";

/// A two-service compose file.
///
/// Both services use pre-pulled images.  The `sidecar` service is independent
/// (no `depends_on`) so the scheduler can run them concurrently.  Use this
/// when a test needs multi-container assertions.
pub const COMPOSE_MULTI: &str = "\
services:
  app:
    image: alpine:latest
    command: [\"sleep\", \"600\"]
    restart: \"no\"
  sidecar:
    image: busybox:latest
    command: [\"sleep\", \"600\"]
    restart: \"no\"
";

/// Generate a compose YAML string with a single named service using a given image.
///
/// Useful when a test needs a unique service or image name:
/// ```rust,ignore
/// let yaml = compose_yaml("myservice", "nginx:latest");
/// ```
pub fn compose_yaml(service: &str, image: &str) -> String {
    format!(
        "services:\n  {service}:\n    image: {image}\n    command: [\"sleep\", \"600\"]\n    restart: \"no\"\n"
    )
}

// ---------------------------------------------------------------------------
// Unique project name helper
// ---------------------------------------------------------------------------

/// Return a stable project name for the given prefix.
///
/// The name is stable (no suffix), so it is the *test's* job to give each test its own
/// prefix: tests running in parallel (`#[parallel]`) must not share a project name, nor
/// use one that is a substring of another (`ProjectDir` cleans up containers with
/// `docker ps --filter name=<project>`).  The prefix is sanitised (lowercase
/// `[a-z0-9-]`) to match Docker's project-name rules.
pub fn unique_project(prefix: &str) -> String {
    // Sanitise: lowercase, replace non-alphanumeric with '-', strip leading/trailing '-'.
    let sanitised: String = prefix
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    sanitised.trim_matches('-').to_string()
}

// ---------------------------------------------------------------------------
// RAII ProjectDir
// ---------------------------------------------------------------------------

/// RAII guard for a compose project directory on the test VM.
///
/// On construction:
/// 1. Creates `<docker_root>/<project_name>/` on the VM over SSH.
/// 2. Writes `docker-compose.yml` into it via base64-decode (see module docs).
///
/// On `Drop`:
/// 1. Runs `docker compose -f <path> down -v` (best-effort; ignores errors).
/// 2. Removes the project directory with `rm -rf` (best-effort).
/// 3. Force-removes any leftover containers whose names start with the project prefix.
pub struct ProjectDir {
    /// Absolute remote path to the project root directory.
    pub root: String,
    /// Absolute remote path to `docker-compose.yml` inside `root`.
    pub compose_path: String,
    /// Reference to the VM for teardown SSH calls.
    vm: &'static VmNode,
}

impl ProjectDir {
    /// Create a new compose project on the VM.
    ///
    /// - `docker_root` — projects root (e.g. `TEST_DOCKER_ROOT`)
    /// - `project_name` — subdirectory name; also used as Docker project name
    /// - `compose_yaml` — raw YAML content to write as `docker-compose.yml`
    ///
    /// # Panics
    /// Panics if directory creation or file writing fails on the VM.
    pub fn new(
        vm: &'static VmNode,
        docker_root: &str,
        project_name: &str,
        compose_yaml: &str,
    ) -> Self {
        let root = format!("{}/{}", docker_root.trim_end_matches('/'), project_name);
        let compose_path = format!("{root}/docker-compose.yml");

        // Ensure the docker_root exists (idempotent).
        ssh::ssh_check(vm, &format!("mkdir -p {docker_root}"));

        // Remove any leftover directory from a previous failed run, then create fresh.
        ssh::ssh(vm, &format!("rm -rf {root}"));
        ssh::ssh_check(vm, &format!("mkdir -p {root}"));

        // Write the compose file via base64 to avoid shell-quoting issues.
        // YAML contains colons, dollar signs, and brackets that would need
        // careful escaping inside a shell heredoc.  base64 sidesteps all of that.
        let encoded = BASE64.encode(compose_yaml.as_bytes());
        let write_cmd = format!("echo {encoded} | base64 -d > {compose_path}");
        ssh::ssh_check(vm, &write_cmd);

        Self {
            root,
            compose_path,
            vm,
        }
    }

    /// Convenience constructor using `TEST_DOCKER_ROOT` as the docker root.
    pub fn with_default_root(vm: &'static VmNode, project_name: &str, compose_yaml: &str) -> Self {
        Self::new(vm, TEST_DOCKER_ROOT, project_name, compose_yaml)
    }
}

impl Drop for ProjectDir {
    fn drop(&mut self) {
        // Step 1: tear down containers and networks created by compose.
        // `-v` removes anonymous volumes.  Best-effort: ignore errors (project
        // may never have been started, or may have already been torn down).
        ssh::ssh(
            self.vm,
            &format!(
                "docker compose -f {} down -v 2>/dev/null || true",
                self.compose_path
            ),
        );

        // Step 2: force-remove any leftover containers whose name starts with
        // the project prefix (Docker names containers "<project>_<svc>_1").
        // This handles cases where `down` fails but containers remain.
        let project_name = std::path::Path::new(&self.root)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hlctrl-compose-itest");
        ssh::ssh(
            self.vm,
            &format!(
                "docker ps -aq --filter name={project_name} | xargs -r docker rm -f 2>/dev/null || true"
            ),
        );

        // Step 3: remove the project directory.
        ssh::ssh(
            self.vm,
            &format!("rm -rf {} 2>/dev/null || true", self.root),
        );
    }
}
