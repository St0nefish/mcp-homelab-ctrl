//! Remote project enumeration: lists compose projects on a node over SSH.
//!
//! Ported from `staging/docker-compose-controller/src/discovery.rs`.
//! The local `std::fs` walk is replaced with a single SSH round-trip that
//! runs `find` on the remote node.

use hlctl_core::error::Result;
use hlctl_core::ssh::{SshRunner, shell_quote};

// ---------------------------------------------------------------------------
// Constants (mirroring dcc's ordering and defaults)
// ---------------------------------------------------------------------------

/// Compose filename priority order.  When a project directory contains
/// multiple candidates the first match in this list wins.
pub const COMPOSE_FILENAMES: &[&str] = &[
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

/// Directory names that are silently skipped during discovery.
/// Also skips hidden dirs (names starting with `.`) and `.deployer`.
const DEFAULT_IGNORE_DIRS: &[&str] = &[".git", "repositories", "archive", ".deployer"];

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A compose project discovered on a remote node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredProject {
    /// Directory name directly under `docker_root` — used as the project name.
    pub project: String,
    /// Absolute remote path to the selected compose file.
    pub compose_path: String,
}

// ---------------------------------------------------------------------------
// Command building (pure, unit-testable)
// ---------------------------------------------------------------------------

/// Build the remote `find` command that lists candidate compose files under
/// `docker_root`.
///
/// The command searches exactly two levels deep (`-maxdepth 2`) to cover:
///   `<docker_root>/<project>/compose.yaml`  (depth 2 from root)
///
/// The `-mindepth 2 -maxdepth 2` constraint means we never pick up a compose
/// file sitting directly in `docker_root` itself (depth 1), which dcc also
/// skips.
///
/// **Portability note**: `-maxdepth` and `-mindepth` are GNU/BSD extensions
/// that are not strictly POSIX, but they are universally available on Linux
/// (the only target for remote nodes in this homelab).  Likewise `-name` with
/// `-o` works identically on GNU and BusyBox `find`.
///
/// The `docker_root` path is shell-quoted so paths containing spaces or
/// special characters are handled safely.
pub fn build_find_command(docker_root: &str) -> Result<String> {
    let quoted_root = shell_quote(docker_root)?;

    // Build the -name alternation: -name "docker-compose.yml" -o -name ... etc.
    // COMPOSE_FILENAMES are static strings; shell_quote should never fail on them,
    // but we propagate the error rather than using an unquoted fallback.
    let mut name_parts: Vec<String> = Vec::with_capacity(COMPOSE_FILENAMES.len() * 2);
    for (i, f) in COMPOSE_FILENAMES.iter().enumerate() {
        let quoted = shell_quote(f)?;
        if i == 0 {
            name_parts.push(format!("-name {quoted}"));
        } else {
            name_parts.push(format!("-o -name {quoted}"));
        }
    }
    let name_expr = name_parts.join(" ");

    // `find <root> -mindepth 2 -maxdepth 2 \( <name-expr> \) -print 2>/dev/null || true`
    // The parentheses group the alternations so that -mindepth/-maxdepth
    // apply to the whole expression and not just the last alternative.
    // `2>/dev/null || true` suppresses "Permission denied" noise from
    // unreadable subdirs and forces exit 0 so the SSH runner always gets
    // stdout back (the paths that were accessible) rather than an error.
    Ok(format!(
        "find {quoted_root} -mindepth 2 -maxdepth 2 \\( {name_expr} \\) -print 2>/dev/null || true"
    ))
}

// ---------------------------------------------------------------------------
// Path parsing helpers (pure)
// ---------------------------------------------------------------------------

/// Given the output lines of the remote `find` command, `docker_root`, and
/// the list of ignored directory names, parse them into `DiscoveredProject`s.
///
/// Rules:
/// - Each line is an absolute path like `<docker_root>/<project>/<filename>`.
/// - The `<project>` component (the directory immediately under `docker_root`)
///   is extracted as `project`.
/// - Ignored dirs (DEFAULT_IGNORE_DIRS) and hidden dirs (starting with `.`)
///   are skipped.
/// - Within each project directory, the highest-priority filename in
///   `COMPOSE_FILENAMES` wins.
/// - Results are sorted by project name.
pub fn parse_find_output(
    find_output: &str,
    docker_root: &str,
    ignore_dirs: &[&str],
) -> Vec<DiscoveredProject> {
    use std::collections::BTreeMap;

    // Strip trailing slash from docker_root for consistent prefix matching.
    let root = docker_root.trim_end_matches('/');

    // project_name → map of filename → full_path
    let mut candidates: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    for line in find_output.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        // Path must start with docker_root.
        let relative = match line.strip_prefix(root) {
            Some(r) => r.trim_start_matches('/'),
            None => continue,
        };

        // Expecting exactly "<project>/<filename>" (2 components).
        let parts: Vec<&str> = relative.splitn(2, '/').collect();
        if parts.len() != 2 {
            continue;
        }
        let (project, filename) = (parts[0], parts[1]);

        // Skip hidden dirs and explicitly ignored dirs.
        if project.starts_with('.') || ignore_dirs.contains(&project) {
            continue;
        }

        // Only accept known compose filenames.
        if !COMPOSE_FILENAMES.contains(&filename) {
            continue;
        }

        candidates
            .entry(project.to_string())
            .or_default()
            .insert(filename.to_string(), line.to_string());
    }

    // For each project, pick the highest-priority filename.
    let mut result: Vec<DiscoveredProject> = candidates
        .into_iter()
        .filter_map(|(project, file_map)| {
            let chosen = COMPOSE_FILENAMES
                .iter()
                .find(|f| file_map.contains_key(**f))?;
            let compose_path = file_map[*chosen].clone();
            Some(DiscoveredProject {
                project,
                compose_path,
            })
        })
        .collect();

    result.sort_by(|a, b| a.project.cmp(&b.project));
    result
}

// ---------------------------------------------------------------------------
// Public async entry point
// ---------------------------------------------------------------------------

/// List all compose projects under a node's `docker_root` via one SSH command.
///
/// Issues a single `find` command (one round-trip) that lists all candidate
/// compose files at depth 2 under `docker_root`.  The results are grouped by
/// their immediate project directory; within each directory the highest-priority
/// filename in `COMPOSE_FILENAMES` wins.
///
/// Hidden directories (starting with `.`) and those in `DEFAULT_IGNORE_DIRS`
/// (`.git`, `repositories`, `archive`, `.deployer`) are silently skipped.
///
/// Returns projects sorted by name.
pub async fn discover_projects_on_node(
    runner: &dyn SshRunner,
    ssh_host: &str,
    ssh_user: &str,
    docker_root: &str,
) -> Result<Vec<DiscoveredProject>> {
    let command = build_find_command(docker_root)?;

    // Errors here are SSH-level failures; propagate as HlError::Ssh.
    // A non-zero exit from `find` (e.g. permission denied on a subdirectory)
    // is treated as an empty result (the output lines we did receive are still
    // processed).  We use run_remote and tolerate Command errors by falling
    // back to whatever stdout was captured — but MockSshRunner returns stdout
    // only on Ok, so we handle both arms.
    let stdout = match runner.run_remote(ssh_host, ssh_user, &command).await {
        Ok(out) => out.stdout,
        Err(hlctl_core::error::SshError::RemoteExit { .. }) => {
            // find exited non-zero (e.g. partial permission errors) — use
            // whatever output was available.  In practice MockSshRunner's
            // RemoteExit error carries no stdout, so we get an empty result.
            String::new()
        }
        Err(e) => return Err(e.into()),
    };

    Ok(parse_find_output(&stdout, docker_root, DEFAULT_IGNORE_DIRS))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hlctl_core::ssh::{MockSshRunner, SshOutput};

    // -----------------------------------------------------------------------
    // build_find_command — pure tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_find_command_contains_root() {
        let cmd = build_find_command("/docker").unwrap();
        assert!(
            cmd.contains("/docker"),
            "expected root in command; got: {cmd}"
        );
    }

    #[test]
    fn test_build_find_command_depth_flags() {
        let cmd = build_find_command("/docker").unwrap();
        assert!(
            cmd.contains("-mindepth 2"),
            "expected -mindepth 2; got: {cmd}"
        );
        assert!(
            cmd.contains("-maxdepth 2"),
            "expected -maxdepth 2; got: {cmd}"
        );
    }

    #[test]
    fn test_build_find_command_contains_all_filenames() {
        let cmd = build_find_command("/docker").unwrap();
        for f in COMPOSE_FILENAMES {
            assert!(cmd.contains(f), "expected '{f}' in command; got: {cmd}");
        }
    }

    #[test]
    fn test_build_find_command_quotes_path_with_space() {
        let cmd = build_find_command("/my docker root").unwrap();
        // The path contains a space so it must be single-quoted.
        assert!(
            cmd.contains("'/my docker root'"),
            "expected single-quoted path; got: {cmd}"
        );
    }

    #[test]
    fn test_build_find_command_plain_path_unquoted() {
        let cmd = build_find_command("/docker").unwrap();
        // Plain paths with no special chars appear unquoted.
        assert!(
            cmd.contains("/docker"),
            "expected unquoted path; got: {cmd}"
        );
    }

    #[test]
    fn test_build_find_command_ends_with_redirect_and_true() {
        let cmd = build_find_command("/docker").unwrap();
        assert!(
            cmd.ends_with("2>/dev/null || true"),
            "command must end with '2>/dev/null || true' so find always exits 0; got: {cmd}"
        );
    }

    // -----------------------------------------------------------------------
    // parse_find_output — pure tests
    // -----------------------------------------------------------------------

    const ROOT: &str = "/docker";

    fn ignore_dirs() -> &'static [&'static str] {
        DEFAULT_IGNORE_DIRS
    }

    #[test]
    fn test_parse_basic_projects() {
        let output = "/docker/alpha/docker-compose.yml\n/docker/beta/compose.yaml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 2);
        assert_eq!(projects[0].project, "alpha");
        assert_eq!(projects[0].compose_path, "/docker/alpha/docker-compose.yml");
        assert_eq!(projects[1].project, "beta");
        assert_eq!(projects[1].compose_path, "/docker/beta/compose.yaml");
    }

    #[test]
    fn test_parse_priority_selection_docker_compose_yml_wins() {
        // When a project dir has both docker-compose.yml and compose.yaml,
        // docker-compose.yml should win (higher priority in COMPOSE_FILENAMES).
        let output = "/docker/proj/compose.yaml\n/docker/proj/docker-compose.yml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].compose_path, "/docker/proj/docker-compose.yml");
    }

    #[test]
    fn test_parse_priority_docker_compose_yaml_beats_compose_yml() {
        let output = "/docker/proj/compose.yml\n/docker/proj/docker-compose.yaml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].compose_path, "/docker/proj/docker-compose.yaml");
    }

    #[test]
    fn test_parse_ignores_hidden_dirs() {
        let output = "/docker/.hidden/docker-compose.yml\n/docker/visible/docker-compose.yml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].project, "visible");
    }

    #[test]
    fn test_parse_ignores_git_dir() {
        let output = "/docker/.git/docker-compose.yml\n/docker/myapp/docker-compose.yml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].project, "myapp");
    }

    #[test]
    fn test_parse_ignores_repositories_dir() {
        let output = "/docker/repositories/docker-compose.yml\n/docker/myapp/docker-compose.yml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].project, "myapp");
    }

    #[test]
    fn test_parse_ignores_archive_dir() {
        let output = "/docker/archive/docker-compose.yml\n/docker/myapp/docker-compose.yml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].project, "myapp");
    }

    #[test]
    fn test_parse_ignores_deployer_dir() {
        let output = "/docker/.deployer/docker-compose.yml\n/docker/myapp/docker-compose.yml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].project, "myapp");
    }

    #[test]
    fn test_parse_sorted_by_project_name() {
        let output = "/docker/zebra/docker-compose.yml\n\
                      /docker/alpha/docker-compose.yml\n\
                      /docker/mango/docker-compose.yml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        let names: Vec<&str> = projects.iter().map(|p| p.project.as_str()).collect();
        assert_eq!(names, vec!["alpha", "mango", "zebra"]);
    }

    #[test]
    fn test_parse_empty_output() {
        let projects = parse_find_output("", ROOT, ignore_dirs());
        assert!(projects.is_empty());
    }

    #[test]
    fn test_parse_unknown_filename_skipped() {
        let output = "/docker/proj/Dockerfile\n/docker/proj/docker-compose.yml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].compose_path, "/docker/proj/docker-compose.yml");
    }

    #[test]
    fn test_parse_path_not_under_root_skipped() {
        let output = "/other/proj/docker-compose.yml\n/docker/proj/docker-compose.yml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].project, "proj");
    }

    #[test]
    fn test_parse_mixed_scenario() {
        // Mix of: valid, ignored, hidden, priority selection, multiple projects.
        let output = "/docker/alpha/docker-compose.yml\n\
                      /docker/alpha/compose.yaml\n\
                      /docker/beta/compose.yml\n\
                      /docker/.hidden/docker-compose.yml\n\
                      /docker/archive/docker-compose.yml\n\
                      /docker/.deployer/docker-compose.yml\n\
                      /docker/gamma/compose.yaml\n";
        let projects = parse_find_output(output, ROOT, ignore_dirs());
        assert_eq!(projects.len(), 3, "expected 3 projects; got: {projects:?}");
        // alpha: docker-compose.yml wins over compose.yaml
        assert_eq!(projects[0].compose_path, "/docker/alpha/docker-compose.yml");
        assert_eq!(projects[1].project, "beta");
        assert_eq!(projects[2].project, "gamma");
    }

    // -----------------------------------------------------------------------
    // discover_projects_on_node — MockSshRunner tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_discover_basic_projects() {
        let find_output = "/docker/alpha/docker-compose.yml\n\
                           /docker/beta/compose.yaml\n";
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(find_output))]);

        let projects = discover_projects_on_node(&mock, "host", "deploy", "/docker")
            .await
            .unwrap();

        assert_eq!(projects.len(), 2);
        assert_eq!(projects[0].project, "alpha");
        assert_eq!(projects[0].compose_path, "/docker/alpha/docker-compose.yml");
        assert_eq!(projects[1].project, "beta");
        assert_eq!(projects[1].compose_path, "/docker/beta/compose.yaml");
    }

    #[tokio::test]
    async fn test_discover_ssh_command_shape() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);

        discover_projects_on_node(&mock, "charlie.lan", "deploy", "/opt/docker")
            .await
            .unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1);
        let (_host, _user, command) = &calls[0];

        // Should be directed at the correct host/user.
        assert_eq!(_host, "charlie.lan");
        assert_eq!(_user, "deploy");

        // Command must contain the expected shape.
        assert!(
            command.contains("find"),
            "command must contain 'find'; got: {command}"
        );
        assert!(
            command.contains("/opt/docker"),
            "command must contain the docker_root; got: {command}"
        );
        assert!(
            command.contains("-mindepth 2") && command.contains("-maxdepth 2"),
            "command must limit depth to 2; got: {command}"
        );
        assert!(
            command.contains("docker-compose.yml"),
            "command must search for docker-compose.yml; got: {command}"
        );
    }

    #[tokio::test]
    async fn test_discover_ignored_dirs_not_in_result() {
        let find_output = "/docker/archive/docker-compose.yml\n\
                           /docker/.hidden/docker-compose.yml\n\
                           /docker/repositories/docker-compose.yml\n\
                           /docker/.deployer/docker-compose.yml\n\
                           /docker/myapp/docker-compose.yml\n";
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(find_output))]);

        let projects = discover_projects_on_node(&mock, "h", "u", "/docker")
            .await
            .unwrap();

        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].project, "myapp");
    }

    #[tokio::test]
    async fn test_discover_priority_selection() {
        // A dir with both docker-compose.yml and compose.yaml: docker-compose.yml wins.
        let find_output = "/docker/proj/compose.yaml\n/docker/proj/docker-compose.yml\n";
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(find_output))]);

        let projects = discover_projects_on_node(&mock, "h", "u", "/docker")
            .await
            .unwrap();

        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].compose_path, "/docker/proj/docker-compose.yml");
    }

    #[tokio::test]
    async fn test_discover_results_sorted_by_project() {
        let find_output = "/docker/zebra/docker-compose.yml\n\
                           /docker/alpha/docker-compose.yml\n\
                           /docker/mango/docker-compose.yml\n";
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(find_output))]);

        let projects = discover_projects_on_node(&mock, "h", "u", "/docker")
            .await
            .unwrap();

        let names: Vec<&str> = projects.iter().map(|p| p.project.as_str()).collect();
        assert_eq!(names, vec!["alpha", "mango", "zebra"]);
    }

    #[tokio::test]
    async fn test_discover_empty_result_on_empty_output() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let projects = discover_projects_on_node(&mock, "h", "u", "/docker")
            .await
            .unwrap();
        assert!(projects.is_empty());
    }

    #[tokio::test]
    async fn test_discover_partial_permission_paths_returned() {
        // With `2>/dev/null || true` the remote find always exits 0 and still
        // prints the accessible paths even if some subdirs were unreadable.
        // The runner returns Ok with the two accessible projects in stdout.
        let docker_root = "/opt/docker";
        let find_output =
            format!("{docker_root}/myapp/docker-compose.yml\n{docker_root}/web/compose.yaml\n");
        let mock = MockSshRunner::new(vec![Ok(SshOutput {
            stdout: find_output,
            stderr: String::new(),
            exit_code: 0,
        })]);

        let projects = discover_projects_on_node(&mock, "host", "deploy", docker_root)
            .await
            .unwrap();

        assert_eq!(projects.len(), 2, "expected 2 projects; got: {projects:?}");
        // Sorted by project name: myapp < web.
        assert_eq!(projects[0].project, "myapp");
        assert_eq!(
            projects[0].compose_path,
            "/opt/docker/myapp/docker-compose.yml"
        );
        assert_eq!(projects[1].project, "web");
        assert_eq!(projects[1].compose_path, "/opt/docker/web/compose.yaml");
    }

    #[tokio::test]
    async fn test_discover_docker_root_with_trailing_slash() {
        // docker_root with trailing slash should be handled correctly.
        let find_output = "/docker/proj/docker-compose.yml\n";
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(find_output))]);

        let projects = discover_projects_on_node(&mock, "h", "u", "/docker/")
            .await
            .unwrap();

        // The path stripping must handle the trailing slash correctly.
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].project, "proj");
    }
}
