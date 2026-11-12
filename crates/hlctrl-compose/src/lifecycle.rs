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
use hlctrl_priv::proto::docker_ops::ComposeVerb;
use hlctrl_priv::proto::ops::HolderTool;
use hlctrl_priv::proto::types::{ProjectName, ServiceName};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::dispatch::run_compose_streaming;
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
        let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let out = run_compose_streaming(self.runner.as_ref(), &target, cmd_of(&verb)?, tx).await;
        let _ = drain.await;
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
        Ok(json!({
            "verb": verb.words().join(" "),
            "services": services.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "duration_ms": out.duration_ms,
        }))
    }
}
