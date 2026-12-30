//! The compose verbs of the project lifecycles
//! ([`hlctrl_core::lifecycle::compose_step::ComposeStep`]), run through the
//! same streaming dispatch as `homelab_compose` and `hlctrl compose`.

use std::sync::Arc;

use async_trait::async_trait;
use hlctrl_core::caller::CallerRole;
use hlctrl_core::error::{HlError, Result};
use std::collections::BTreeMap;

use hlctrl_core::inventory::Inventory;
use hlctrl_core::lifecycle::compose_step::ComposeStep;
use hlctrl_core::ssh::SshRunner;
use hlctrl_priv::proto::docker_ops::{ComposeVerb, RMI_WITHOUT_PROFILES};
use hlctrl_priv::proto::ops::HolderTool;
use hlctrl_priv::proto::types::{ProjectName, ServiceName};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::dispatch::run_compose_streaming;
use crate::event::RunEvent;
use crate::model::{BuildOpts, ComposeCmd, ComposeTarget};

/// The dispatch-backed [`ComposeStep`].
pub struct DispatchCompose {
    pub runner: Arc<dyn SshRunner>,
    /// Each enabled node's ssh host.
    pub hosts: BTreeMap<String, String>,
    pub user: String,
    pub tool: HolderTool,
    pub caller: CallerRole,
}

impl DispatchCompose {
    /// Every enabled node's ssh host, from `inv`.
    pub fn hosts_of(inv: &Inventory) -> BTreeMap<String, String> {
        inv.enabled_nodes()
            .map(|(n, e)| (n.to_string(), e.ssh_host.clone()))
            .collect()
    }
}

/// The [`ComposeCmd`] of a lifecycle's verb.
fn cmd_of(verb: &ComposeVerb) -> Result<ComposeCmd> {
    Ok(match verb {
        ComposeVerb::Up => ComposeCmd::Up,
        ComposeVerb::Rebuild => ComposeCmd::Rebuild(BuildOpts::default()),
        ComposeVerb::Start => ComposeCmd::Start,
        ComposeVerb::Stop => ComposeCmd::Stop,
        ComposeVerb::Restart => ComposeCmd::Restart,
        ComposeVerb::Down => ComposeCmd::Down,
        ComposeVerb::Rm => ComposeCmd::Rm,
        ComposeVerb::Rmi => ComposeCmd::Rmi,
        ComposeVerb::Pull => ComposeCmd::Pull,
        ComposeVerb::Kill(s) => ComposeCmd::Kill(*s),
    })
}

#[async_trait]
impl ComposeStep for DispatchCompose {
    async fn run(
        &self,
        node: &str,
        project: &ProjectName,
        verb: ComposeVerb,
        services: &[ServiceName],
    ) -> Result<Value> {
        let host = self.hosts.get(node).ok_or_else(|| HlError::UnknownNode {
            node: node.to_string(),
        })?;
        let target = ComposeTarget::new(
            node,
            project.as_str(),
            host.clone(),
            self.user.clone(),
            String::new(),
            self.caller.clone(),
        )
        .with_holder_tool(self.tool)
        .with_services(services.iter().map(ToString::to_string).collect());
        let (tx, mut rx) = mpsc::channel(256);
        // Of the output, the detail keeps one line: images may be left. The
        // result's tail could have dropped it.
        let drain = tokio::spawn(async move {
            let mut without_profiles = false;
            while let Some(ev) = rx.recv().await {
                without_profiles |=
                    matches!(&ev, RunEvent::Output { line, .. } if line == RMI_WITHOUT_PROFILES);
            }
            without_profiles
        });
        let out = run_compose_streaming(self.runner.as_ref(), &target, cmd_of(&verb)?, tx).await;
        let without_profiles = drain.await.unwrap_or_default();
        let out = out?;
        // A run of named services none of which has a container keeps its
        // typed error: a lifecycle that knows the service from its compose
        // file treats it as nothing to do.
        if !out.success
            && out
                .error
                .as_deref()
                .is_some_and(|e| e["error"] == "no_matching_containers")
        {
            return Err(HlError::NoMatchingContainers {
                services: services.iter().map(ToString::to_string).collect(),
            });
        }
        if !out.success {
            return Err(HlError::Compose(format!(
                "docker compose {} of {project} on {node} exited {}: {}",
                verb.words().join(" "),
                out.exit_code,
                out.stderr.lines().last().unwrap_or("")
            )));
        }
        let mut detail = json!({
            "verb": verb.words().join(" "),
            "services": services.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "duration_ms": out.duration_ms,
        });
        if without_profiles {
            detail["note"] = RMI_WITHOUT_PROFILES.into();
        }
        Ok(detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::priv_client::testing::FakeHelper;
    use hlctrl_priv::proto::docker_ops::{ComposeRun, ExitResult};
    use hlctrl_priv::proto::stream::STREAM_ERR;

    /// The detail of an `rmi` whose helper writes `err` to stream 2.
    async fn rmi_detail(err: String) -> Value {
        let h = FakeHelper::new();
        h.on_ctx::<ComposeRun, _>(move |ctx, _p| {
            ctx.write_output(STREAM_ERR, err.as_bytes())?;
            Ok(ExitResult {
                exit_code: 0,
                redactions: 0,
            })
        });
        let step = DispatchCompose {
            runner: Arc::new(h),
            hosts: [("box4".to_string(), "box4.lan".to_string())].into(),
            user: "deploy".into(),
            tool: HolderTool::Mcp,
            caller: CallerRole::Admin,
        };
        let project = ProjectName::parse("media").unwrap();
        step.run("box4", &project, ComposeVerb::Rmi, &[])
            .await
            .unwrap()
    }

    /// The line that says images may be left reaches the step's detail, past
    /// more output than a result keeps; nothing else of the output does.
    #[tokio::test]
    async fn an_rmi_without_the_profiles_says_so_in_the_detail() {
        let many = "noise\n".repeat(crate::event::OUTPUT_TAIL_LINES + 1);
        let d = rmi_detail(format!("{RMI_WITHOUT_PROFILES}\n{many}")).await;
        assert_eq!(d["note"], RMI_WITHOUT_PROFILES, "{d}");
        assert!(!d.to_string().contains("noise"), "{d}");
        let d = rmi_detail(many).await;
        assert!(d.get("note").is_none(), "{d}");
    }
}
