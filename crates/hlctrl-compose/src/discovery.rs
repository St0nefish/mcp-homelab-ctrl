//! Remote project enumeration and compose-file reads, through the node's
//! helper.
//!
//! `compose.discover` (§10.1 of `docs/decisions/node-privileged-helper.md`)
//! lists the projects of the node's project roots — a compose file at depth 2
//! of a `projects = true` root, or the labels of a container — and
//! `compose.locate` names one project's directory and files. Both answer with
//! root-relative paths; the node's policy (`meta.policy_get`) turns them into
//! the absolute paths the controller shows.

use hlctrl_core::caller::CallerRole;
use hlctrl_core::error::{HlError, Result};
use hlctrl_core::node_policy::NodePolicy;
use hlctrl_core::priv_client::StreamBuffers;
use hlctrl_core::ssh::SshRunner;
use hlctrl_priv::proto::docker_ops::{
    ComposeDiscover, ComposeLocate, DiscoverParams, ProjectParams, SkippedDir,
};
use hlctrl_priv::proto::fs_ops::{FileRead, FileReadParams, MaxBytes};
use hlctrl_priv::proto::types::{PathRef, ProjectName, RelPath};

/// The largest compose file [`fetch_compose_yaml`] reads.
const COMPOSE_FILE_MAX_BYTES: u32 = 1_048_576;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A compose project discovered on a remote node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredProject {
    /// The compose project name.
    pub project: String,
    /// The absolute remote paths of the project's compose files, in `-f`
    /// order, comma-joined (the shape of compose's `config_files` label).
    pub compose_path: String,
}

// ---------------------------------------------------------------------------
// Path helpers (pure)
// ---------------------------------------------------------------------------

/// `<dir>/<file>` as one root-relative path.
fn file_ref(dir: &PathRef, file: &RelPath) -> Result<PathRef> {
    let rel =
        RelPath::parse(&format!("{}/{}", dir.rel, file)).map_err(|e| HlError::InvalidInput {
            message: e.to_string(),
        })?;
    Ok(PathRef {
        root: dir.root.clone(),
        rel,
    })
}

/// The absolute, comma-joined compose paths of `files` under `dir`. A file
/// whose root the policy does not name is shown root-relative
/// (`<root>:<rel>`), never dropped.
fn compose_paths(policy: &NodePolicy, dir: &PathRef, files: &[RelPath]) -> Result<String> {
    let mut out = Vec::with_capacity(files.len());
    for f in files {
        let r = file_ref(dir, f)?;
        out.push(policy.abs_path(&r).unwrap_or_else(|| r.to_string()));
    }
    Ok(out.join(","))
}

// ---------------------------------------------------------------------------
// Public async entry points
// ---------------------------------------------------------------------------

/// What `compose.discover` found on a node: the projects, and every
/// directory under a projects root it did not probe, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub projects: Vec<DiscoveredProject>,
    pub skipped: Vec<SkippedDir>,
}

/// List all compose projects of a node's project roots (`compose.discover`).
///
/// Returns projects sorted by name. A directory the helper skipped is
/// logged as a warning; [`discover_on_node`] returns them.
pub async fn discover_projects_on_node(
    runner: &dyn SshRunner,
    ssh_host: &str,
    ssh_user: &str,
) -> Result<Vec<DiscoveredProject>> {
    let found = discover_on_node(runner, ssh_host, ssh_user).await?;
    for s in &found.skipped {
        tracing::warn!(
            node = %ssh_host,
            root = %s.root,
            dir = %s.name,
            reason = ?s.reason,
            "compose discovery skipped a directory under a projects root"
        );
    }
    Ok(found.projects)
}

/// [`discover_projects_on_node`], with the directories the helper skipped.
pub async fn discover_on_node(
    runner: &dyn SshRunner,
    ssh_host: &str,
    ssh_user: &str,
) -> Result<Discovery> {
    let client = runner.priv_client(ssh_host, ssh_user);
    let found = client
        .call::<ComposeDiscover>(&DiscoverParams { root: None })
        .await?;
    // A project directory with no compose file yet exists for the file tools
    // but has nothing to bring up, check or list here.
    let deployable: Vec<_> = found
        .projects
        .into_iter()
        .filter(|p| !p.files.is_empty())
        .collect();
    if deployable.is_empty() {
        return Ok(Discovery {
            projects: Vec::new(),
            skipped: found.skipped,
        });
    }
    let policy = client.policy().await?;
    let mut projects = deployable
        .into_iter()
        .map(|p| {
            Ok(DiscoveredProject {
                compose_path: compose_paths(&policy, &p.dir, &p.files)?,
                project: p.project.as_str().to_string(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    projects.sort_by(|a, b| a.project.cmp(&b.project));
    Ok(Discovery {
        projects,
        skipped: found.skipped,
    })
}

/// The text of a project's primary compose file (the first in `-f` order):
/// `compose.locate`, then `file.read`.
///
/// # Errors
///
/// `HlError::InvalidInput` for a project outside the helper's name grammar
/// (nothing is sent); the helper's error (`not_found` for an unknown
/// project) or `Unreachable` otherwise.
pub async fn fetch_compose_yaml(
    runner: &dyn SshRunner,
    ssh_host: &str,
    ssh_user: &str,
    caller: CallerRole,
    project: &str,
) -> Result<String> {
    let project = ProjectName::parse(project).map_err(|e| HlError::InvalidInput {
        message: format!("project '{project}': {e}"),
    })?;
    let client = runner.priv_client(ssh_host, ssh_user);
    let located = client
        .call::<ComposeLocate>(&ProjectParams {
            project: project.clone(),
        })
        .await?;
    let Some(primary) = located.files.first() else {
        return Ok(String::new());
    };
    let params = FileReadParams {
        role: caller.role_for([&project]),
        path: file_ref(&located.dir, primary)?.into(),
        max_bytes: MaxBytes::parse(COMPOSE_FILE_MAX_BYTES).map_err(|e| HlError::InvalidInput {
            message: e.to_string(),
        })?,
    };
    let mut buf = StreamBuffers::default();
    client
        .call_streaming::<FileRead>(&params, None, &mut buf)
        .await?;
    Ok(String::from_utf8_lossy(&buf.out).into_owned())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::priv_client::testing::{FakeHelper, RuntimeFixture, policy};
    use hlctrl_core::test_nodes::Nodes;
    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::docker_ops::{
        DiscoverResult, DiscoveredProject as Found, LocateResult, ProjectSource, SkipReason,
    };
    use hlctrl_priv::proto::error::{ErrorKind, HelperError};
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::types::RootName;

    fn pref(root: &str, rel: &str) -> PathRef {
        PathRef {
            root: RootName::parse(root).unwrap(),
            rel: RelPath::parse(rel).unwrap(),
        }
    }

    fn found(project: &str, root: &str, dir: &str, files: &[&str]) -> Found {
        Found {
            project: ProjectName::parse(project).unwrap(),
            root: RootName::parse(root).unwrap(),
            dir: pref(root, dir),
            files: files.iter().map(|f| RelPath::parse(f).unwrap()).collect(),
            from: ProjectSource::Probe,
        }
    }

    fn helper(projects: Vec<Found>) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("docker", "/docker", true), ("opt", "/opt/docker", true)],
            FsSection::default(),
        ));
        h.on::<ComposeDiscover, _>(move |_| {
            Ok(DiscoverResult {
                projects: projects.clone(),
                skipped: Vec::new(),
            })
        });
        h
    }

    #[tokio::test]
    async fn skipped_directories_are_returned_not_dropped() {
        let h = FakeHelper::new();
        h.with_policy(policy(&[("docker", "/docker", true)], FsSection::default()));
        let skipped = vec![SkippedDir {
            root: RootName::parse("docker").unwrap(),
            name: ".trash".into(),
            reason: SkipReason::Hidden,
        }];
        let s2 = skipped.clone();
        h.on::<ComposeDiscover, _>(move |_| {
            Ok(DiscoverResult {
                projects: vec![found("web", "docker", "my web", &["compose.yaml"])],
                skipped: s2.clone(),
            })
        });
        let d = discover_on_node(&h, "box4.lan", "deploy").await.unwrap();
        assert_eq!(d.skipped, skipped);
        assert_eq!(d.projects[0].compose_path, "/docker/my web/compose.yaml");
        // The plain listing still lists the projects.
        let p = discover_projects_on_node(&h, "box4.lan", "deploy")
            .await
            .unwrap();
        assert_eq!(p.len(), 1);
    }

    /// A directory with no compose file yet is a project to the file tools,
    /// and not one to list, bring up or check.
    #[tokio::test]
    async fn a_project_with_no_compose_file_yet_is_not_listed() {
        let h = helper(vec![
            found("fresh", "docker", "fresh", &[]),
            found("web", "docker", "web", &["compose.yaml"]),
        ]);
        let projects = discover_projects_on_node(&h, "box4.lan", "deploy")
            .await
            .unwrap();
        let names: Vec<_> = projects.iter().map(|p| p.project.as_str()).collect();
        assert_eq!(names, ["web"]);

        let h = helper(vec![found("fresh", "docker", "fresh", &[])]);
        let d = discover_on_node(&h, "box4.lan", "deploy").await.unwrap();
        assert!(d.projects.is_empty());
    }

    #[tokio::test]
    async fn projects_carry_absolute_compose_paths_sorted_by_name() {
        let h = helper(vec![
            found("web", "opt", "web", &["compose.yaml"]),
            found(
                "beta",
                "docker",
                "beta",
                &["compose.yaml", "compose.override.yaml"],
            ),
            found("alpha", "docker", "alpha", &["docker-compose.yml"]),
        ]);
        let projects = discover_projects_on_node(&h, "box4.lan", "deploy")
            .await
            .unwrap();
        assert_eq!(
            projects,
            [
                DiscoveredProject {
                    project: "alpha".into(),
                    compose_path: "/docker/alpha/docker-compose.yml".into()
                },
                DiscoveredProject {
                    project: "beta".into(),
                    compose_path: "/docker/beta/compose.yaml,/docker/beta/compose.override.yaml"
                        .into()
                },
                DiscoveredProject {
                    project: "web".into(),
                    compose_path: "/opt/docker/web/compose.yaml".into()
                },
            ]
        );
        let calls = h.calls_of(Method::ComposeDiscover);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].host, "box4.lan");
        assert_eq!(calls[0].params, serde_json::json!({}));
    }

    #[tokio::test]
    async fn no_projects_is_empty() {
        let h = helper(vec![]);
        assert!(
            discover_projects_on_node(&h, "box4.lan", "deploy")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_root_missing_from_the_policy_is_shown_root_relative() {
        let h = helper(vec![found("x", "gone", "x", &["compose.yaml"])]);
        let projects = discover_projects_on_node(&h, "box4.lan", "deploy")
            .await
            .unwrap();
        assert_eq!(projects[0].compose_path, "gone:x/compose.yaml");
    }

    #[tokio::test]
    async fn an_unreachable_node_is_unreachable() {
        let nodes = Nodes::new().down("box4.lan", "refused", "cause");
        let err = discover_projects_on_node(&nodes, "box4.lan", "deploy")
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::Unreachable { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn a_helper_error_is_returned_as_it_is() {
        let h = FakeHelper::new();
        h.on::<ComposeDiscover, _>(|_| {
            Err(HelperError::new(ErrorKind::Unavailable, "docker missing"))
        });
        let err = discover_projects_on_node(&h, "box4.lan", "deploy")
            .await
            .unwrap_err();
        assert!(
            matches!(&err, HlError::Helper { error, .. } if error.kind == ErrorKind::Unavailable),
            "{err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // fetch_compose_yaml — a real file.read over a tempdir root
    // -----------------------------------------------------------------------

    const YAML: &str = "services:\n  web:\n    image: nginx \n";

    fn fixture() -> Option<RuntimeFixture> {
        RuntimeFixture::new(
            |t| {
                std::fs::create_dir_all(t.join("apps/web")).unwrap();
                std::fs::write(t.join("apps/web/compose.yaml"), YAML).unwrap();
                std::fs::write(t.join("apps/web/other.yaml"), "x: 1\n").unwrap();
            },
            "roots:\n  apps:\n    path: \"{root}/apps\"\n    projects: true\nfs:\n  allow_paths:\n    - \"{root}/apps/**\"\n",
        )
    }

    #[tokio::test]
    async fn the_primary_compose_file_is_read_whole() {
        let Some(fx) = fixture() else { return };
        let h = fx.helper();
        h.on::<ComposeLocate, _>(|p| {
            assert_eq!(p.project.as_str(), "web");
            Ok(LocateResult {
                dir: pref("apps", "web"),
                files: vec![
                    RelPath::parse("compose.yaml").unwrap(),
                    RelPath::parse("other.yaml").unwrap(),
                ],
                from: ProjectSource::Probe,
            })
        });
        let yaml = fetch_compose_yaml(
            &h,
            "box4.lan",
            "deploy",
            hlctrl_core::caller::CallerRole::Admin,
            "web",
        )
        .await
        .unwrap();
        // Byte for byte, and the first file, not `other.yaml`: the trailing
        // space and newline are the file's.
        assert_eq!(yaml, YAML);
    }

    #[tokio::test]
    async fn an_unknown_project_is_the_helpers_not_found() {
        let h = FakeHelper::new();
        h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no project")));
        let err = fetch_compose_yaml(
            &h,
            "box4.lan",
            "deploy",
            hlctrl_core::caller::CallerRole::Admin,
            "web",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::NotFound { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn a_project_outside_the_grammar_is_refused_before_any_call() {
        let h = FakeHelper::new();
        let err = fetch_compose_yaml(
            &h,
            "box4.lan",
            "deploy",
            hlctrl_core::caller::CallerRole::Admin,
            "My App",
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        assert!(h.calls().is_empty());
    }
}
