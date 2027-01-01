//! `hlctrl which` (with `--detail` and path queries) and `hlctrl describe`:
//! the CLI twins of `homelab_which` and `homelab_describe`, over the same
//! `hlctrl_core::explore` reads. The CLI is the admin.

use std::sync::Arc;

use anyhow::Result;
use clap::{Subcommand, ValueEnum};
use hlctrl_core::caller::CallerRole;
use hlctrl_core::config::Config;
use hlctrl_core::discovery;
use hlctrl_core::display_escape::{escape_line, escape_text};
use hlctrl_core::explore::{
    DescribeKind, DescribeReq, Explore, WhichDetail, WhichReply, default_node, detail_default,
    is_path_query, render_path, render_project,
};
use hlctrl_core::inventory::Inventory;
use hlctrl_core::ssh::SshRunner;
use serde_json::Value;

/// What `hlctrl describe` describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KindArg {
    Project,
    Service,
    Network,
    Volume,
    Dataset,
}

impl From<KindArg> for DescribeKind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Project => DescribeKind::Project,
            KindArg::Service => DescribeKind::Service,
            KindArg::Network => DescribeKind::Network,
            KindArg::Volume => DescribeKind::Volume,
            KindArg::Dataset => DescribeKind::Dataset,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum ExploreCmd {
    /// The full definition of a project, service, docker network, docker
    /// volume or dataset, secrets redacted (the CLI twin of
    /// `homelab_describe`).
    Describe {
        /// What to describe.
        kind: KindArg,
        /// The service, network, volume or dataset name; for `project`, the
        /// project when `--project` is not given.
        name: Option<String>,
        /// The compose project (for `project`, `service` when its name is
        /// not unique, and a project's `network` or `volume`).
        #[arg(long)]
        project: Option<String>,
        /// The node (needed for `network`, `volume` and `dataset` when there
        /// is more than one).
        #[arg(long)]
        node: Option<String>,
    },
}

/// What the explore commands need.
pub struct Env<'a> {
    pub inv: &'a Inventory,
    pub cfg: &'a Config,
    pub runner: Arc<dyn SshRunner>,
    pub json: bool,
}

impl Env<'_> {
    fn explore(&self) -> Explore<'_> {
        Explore {
            runner: Arc::clone(&self.runner),
            inv: self.inv,
            cfg: self.cfg,
            caller: CallerRole::Admin,
            kubernetes: hlctrl_core::kube::Scope::Admin,
        }
    }
}

/// `hlctrl which`: the result, as `-o json` prints it.
///
/// # Errors
///
/// The search's error (a bad name or path, an unknown node, every node
/// unreachable).
pub async fn which_value(
    env: &Env<'_>,
    service: &str,
    node: Option<&str>,
    detail: Option<bool>,
) -> Result<WhichReply> {
    let ex = env.explore();
    if is_path_query(service) {
        let nodes: Vec<(String, Option<_>)> = match node {
            Some(n) => vec![(n.to_string(), None)],
            None => env
                .inv
                .helper_nodes()
                .map(|(n, _)| (n.to_string(), None))
                .collect(),
        };
        return Ok(ex.which_path(service, &nodes).await?);
    }
    let found = hlctrl_core::kube::which(
        env.runner.as_ref(),
        env.inv,
        env.cfg,
        &hlctrl_core::kube::Scope::Admin,
        service,
        node,
    )
    .await?;
    let detail = if detail.unwrap_or_else(|| detail_default(&found.matches)) {
        ex.which_detail(&found.matches).await
    } else {
        WhichDetail::default()
    };
    Ok(WhichReply {
        which: found,
        detail,
    })
}

/// `hlctrl which`, printed.
///
/// # Errors
///
/// As [`which_value`].
pub async fn which(
    env: &Env<'_>,
    service: &str,
    node: Option<&str>,
    detail: Option<bool>,
) -> Result<()> {
    let r = which_value(env, service, node, detail).await?;
    if env.json {
        println!("{}", serde_json::to_string_pretty(&r)?);
        return Ok(());
    }
    for s in &r.which.skipped {
        eprintln!(
            "warning: node {} skipped: {}",
            escape_line(&s.node),
            escape_line(&s.error)
        );
    }
    for n in &r.which.notes {
        eprintln!("warning: {}", escape_line(n));
    }
    if r.detail.paths.is_empty() {
        crate::print_table(&r.which);
    }
    for p in &r.detail.projects {
        print!("{}", escape_text(&render_project(p)));
    }
    for e in &r.detail.detail_errors {
        eprintln!(
            "warning: no detail for {}: {}",
            escape_line(e["project"].as_str().unwrap_or_default()),
            escape_line(&e["error"]["message"].to_string())
        );
    }
    if r.detail.detail_truncated {
        println!("(more projects matched than are detailed; narrow the query)");
    }
    for p in &r.detail.paths {
        print!("{}", escape_text(&render_path(p)));
    }
    Ok(())
}

/// The describe request `cmd` names, its node and project resolved as the
/// MCP tool resolves them.
async fn describe_req(env: &Env<'_>, cmd: &ExploreCmd) -> Result<DescribeReq> {
    let ExploreCmd::Describe {
        kind,
        name,
        project,
        node,
    } = cmd;
    let kind = DescribeKind::from(*kind);
    for (k, v) in [("project", project), ("name", name), ("node", node)] {
        if let Some(v) = v {
            hlctrl_core::fs::resolve::reject_wildcard(k, v)?;
        }
    }
    let by_project = |locator: String| async move {
        let found = discovery::which(
            env.runner.as_ref(),
            env.inv,
            env.cfg,
            &locator,
            node.as_deref(),
        )
        .await?;
        let m = discovery::resolve_target(found.matches, node.as_deref())?;
        Ok::<_, hlctrl_core::HlError>((m.node, Some(m.project)))
    };
    let invalid = |m: String| hlctrl_core::HlError::InvalidInput { message: m };
    let (target_node, target_project) = match kind {
        DescribeKind::Project | DescribeKind::Service => {
            let locator = project.clone().or_else(|| name.clone()).ok_or_else(|| {
                invalid(format!(
                    "describe {} needs a name or --project",
                    kind.as_str()
                ))
            })?;
            by_project(locator).await?
        }
        DescribeKind::Network | DescribeKind::Volume if project.is_some() => {
            by_project(project.clone().unwrap_or_default()).await?
        }
        _ => (
            match node {
                Some(n) => n.clone(),
                None => default_node(env.inv, kind)?,
            },
            None,
        ),
    };
    Ok(DescribeReq {
        kind,
        node: target_node,
        project: target_project,
        name: match kind {
            DescribeKind::Service => name.clone().or_else(|| project.clone()),
            _ => name.clone(),
        },
    })
}

/// `hlctrl describe`: the description, as `-o json` prints it.
///
/// # Errors
///
/// The describe's error (a bad or missing name, not found, an unknown or
/// unreachable node).
pub async fn describe_value(env: &Env<'_>, cmd: &ExploreCmd) -> Result<Value> {
    let req = describe_req(env, cmd).await?;
    Ok(env.explore().describe(&req).await?)
}

/// Run `cmd`, printed. The table form is the description itself, indented.
///
/// # Errors
///
/// As [`describe_value`].
pub async fn run(env: &Env<'_>, cmd: ExploreCmd) -> Result<()> {
    let v = describe_value(env, &cmd).await?;
    let text = serde_json::to_string_pretty(&v)?;
    if env.json {
        println!("{text}");
    } else {
        println!("{}", escape_text(&text));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use hlctrl_core::lifecycle::lab::Lab;

    use super::*;

    const ENV_SECRET: &str = "hunter2-literal-pw";

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        cmd: ExploreCmd,
    }

    struct T {
        lab: Lab,
        inv: Inventory,
        cfg: Config,
    }

    impl T {
        fn new() -> Option<Self> {
            let lab = Lab::new()?;
            std::fs::write(
                lab.apps().join("media/compose.yaml"),
                format!(
                    "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    \
                     environment:\n      - DB_PASSWORD={ENV_SECRET}\n    \
                     volumes:\n      - ./data:/data\n"
                ),
            )
            .unwrap();
            std::fs::create_dir_all(lab.apps().join("media/data")).unwrap();
            Some(Self {
                inv: lab.inventory(),
                cfg: Config::with_state_root("/nonexistent"),
                lab,
            })
        }

        fn env(&self) -> Env<'_> {
            Env {
                inv: &self.inv,
                cfg: &self.cfg,
                runner: Arc::new(self.lab.h.clone()),
                json: true,
            }
        }

        async fn describe(&self, argv: &[&str]) -> Result<Value> {
            let cmd = Cli::try_parse_from(std::iter::once("hlctrl").chain(argv.iter().copied()))
                .expect("the command line parses")
                .cmd;
            describe_value(&self.env(), &cmd).await
        }
    }

    #[tokio::test]
    async fn which_details_one_project_and_classifies_a_path() {
        let Some(t) = T::new() else { return };
        let r = which_value(&t.env(), "media", None, None).await.unwrap();
        assert!(r.detail.detail);
        assert_eq!(r.detail.projects[0].project, "media");
        assert_eq!(r.which.matches[0].container, "media-web");
        let r = which_value(&t.env(), "media", None, Some(false))
            .await
            .unwrap();
        assert!(!r.detail.detail && r.detail.projects.is_empty());
        let path = format!("{}/media/data", t.lab.apps().display());
        let r = which_value(&t.env(), &path, Some("box4"), None)
            .await
            .unwrap();
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["paths"][0]["kind"], "service_dir", "{v}");
        assert_eq!(v["paths"][0]["bindings"][0]["service"], "web");
        assert!(
            which_value(&t.env(), "/a/../b", None, None).await.is_err(),
            "a path with .. is refused"
        );
    }

    #[tokio::test]
    async fn describe_resolves_each_kind_and_carries_no_secret() {
        let Some(t) = T::new() else { return };
        let v = t.describe(&["describe", "service", "web"]).await.unwrap();
        assert_eq!(v["project"], "media", "{v}");
        assert_eq!(v["env_keys"], serde_json::json!(["DB_PASSWORD"]));
        assert!(!v.to_string().contains(ENV_SECRET), "{v}");
        let v = t.describe(&["describe", "project", "media"]).await.unwrap();
        assert_eq!(v["storage"], "dataset", "{v}");
        let v = t
            .describe(&["describe", "network", "net-media"])
            .await
            .unwrap();
        assert_eq!(v["project"], "media", "{v}");
        let v = t
            .describe(&["describe", "dataset", "tank/apps/media"])
            .await
            .unwrap();
        assert_eq!(v["projects"][0]["project"], "media", "{v}");
        // A service description carries the tool's body fields: references,
        // data, temporary and baseline.
        let v = t.describe(&["describe", "service", "web"]).await.unwrap();
        let apps = t.lab.apps().display().to_string();
        assert!(v["references"].is_object(), "{v}");
        let data = v["data"].as_array().unwrap();
        assert_eq!(data[0]["source"], format!("{apps}/media/data"), "{v}");
        assert_eq!(data[0]["relative_path"], "data", "{v}");
        assert_eq!(v["temporary"], false, "{v}");
        // The lab serves no baseline: said so, not an error.
        assert!(v["baseline"].is_null(), "{v}");
        assert!(v["baseline_error"].is_string(), "{v}");
        let e = t
            .describe(&["describe", "volume", "vol-*"])
            .await
            .unwrap_err();
        let e = e.downcast_ref::<hlctrl_core::HlError>().expect("typed");
        assert!(
            matches!(e, hlctrl_core::HlError::InvalidInput { .. }),
            "{e:?}"
        );
    }
}
