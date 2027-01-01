//! MCP prompts that walk an operator through a sandbox grant's life:
//! `sandbox_plan` (work out the minimal grant spec, and review one),
//! `sandbox_launch` (mint the grant and hand its token to the devbox
//! manager) and `sandbox_manage` (inspect, change and end grants).
//!
//! The prompts are served only to operator principals, and only when the
//! state directory is configured; a grant principal, or a server without
//! one, lists none and is told "prompt not found" for each
//! ([`HomelabServer::prompts_visible`], applied by the server's
//! `list_prompts` and `get_prompt`).
//!
//! `sandbox_plan` with a `spec` parses it as a [`GrantSpec`] — a spec that
//! does not validate is the prompt's error — and embeds
//! [`grants::describe`]'s rendering of it, so the summary the operator
//! reviews is the server's reading of the spec and never the model's.

use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{GetPromptResult, PromptMessage, Role};
use rmcp::{ErrorData, prompt, prompt_router, schemars};
use serde::Deserialize;

use crate::admin::MAX_TTL_MINUTES;
use crate::grants::{self, GrantSpec};
use crate::ops::{self, TargetKind};
use crate::principal::{self, Principal};
use crate::{HomelabServer, sessions};

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SandboxPlanArgs {
    /// What the sandboxed agent is meant to do, in a sentence or two.
    pub goal: String,
    /// Optional: a grant spec as JSON text (`{"allow": [...], "approval":
    /// {...}}`). Given, the server validates it and renders what it allows.
    #[serde(default)]
    pub spec: Option<String>,
}

fn user(text: String) -> GetPromptResult {
    GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
}

fn kind_name(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Project => "project",
        TargetKind::Container => "container",
        TargetKind::Path => "path",
        TargetKind::Dataset => "dataset",
        TargetKind::Node => "node",
        TargetKind::Namespace => "namespace",
        TargetKind::Global => "global",
        TargetKind::Mountpoint => "mountpoint",
    }
}

/// One line per grantable tool: its ops and the kind of target it resolves
/// to. Read from `ops::TOOL_OPS`, so the prompt names only ops that exist.
fn grantable_ops() -> String {
    ops::TOOL_OPS
        .iter()
        .filter(|e| e.grantable)
        .map(|e| {
            format!(
                "- `{}`: {} (resolves to: {})",
                e.tool,
                e.grantable_ops()
                    .map(|o| format!("`{o}`"))
                    .collect::<Vec<_>>()
                    .join(", "),
                e.kinds().map(kind_name).collect::<Vec<_>>().join(" and "),
            ) + &per_op_kinds(e)
                + if e.node_rule {
                    ""
                } else {
                    "; never on a node rule"
                }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `; `op` resolves to: ...` for each op of `e` narrowed to fewer kinds than
/// its tool's ([`ops::ToolOps::op_kinds`]); empty when none is.
fn per_op_kinds(e: &ops::ToolOps) -> String {
    e.op_kinds
        .iter()
        .map(|(op, kinds)| {
            format!(
                "; `{op}` resolves to: {}",
                kinds
                    .iter()
                    .map(|k| kind_name(*k))
                    .collect::<Vec<_>>()
                    .join(" and ")
            )
        })
        .collect()
}

const SPEC_SHAPE: &str = r#"A grant spec is JSON:

    {"allow": [{"ops": ["compose.restart", "logs.read"],
                "target": {"type": "project", "node": "box4", "project": "jellyfin"}}],
     "approval": {"homelab_compose": "not_required"}}

Each allow rule pairs op keys with exactly one target:
- {"type": "project", "node": N, "project": P, "root": R (optional)}: the compose project, its containers and the paths inside its directory. With `root`, only the project in policy root R (a `projects: true` root), and the project need not exist yet: the rule also covers R's paths under P's directory name, so the agent can create the project's directory and files before compose knows the project. A project of that name in another root is refused
- {"type": "root", "node": N, "root": R}: every compose project the node's helper reports in policy root R (a `projects: true` root), projects created later included; for each, what a project rule covers. Datasets are not covered
- {"type": "container", "node": N, "container": C}: that container only, never its project or a sibling container
- {"type": "path", "node": N, "path": "/abs/path", "project": P (optional)}: paths at or beneath it
- {"type": "dataset", "node": N, "prefix": "pool/a/b"}: that ZFS dataset and its descendants
- {"type": "node", "node": N}: everything on the node
- {"type": "global"}: what is tied to no node (changelog, infra issues, the grant's own status report)

A rule covers an op only when its target kind can hold what a call performing the op resolves to: a project rule covers project, container and path tools, and so does a root rule; a node rule every tool except global ones, `homelab_docker_exec`, `homelab_docker_copy_in`, `homelab_compose_run`, `homelab_job_start`, `homelab_job_status`, `homelab_job_remove`, `homelab_secret_copy`, `homelab_secret_wire` and `homelab_secret_delete`. `logs.read` (`homelab_logs` naming a `service`) is a container's logs from either source, docker.logs or Loki history, and takes a container, project, root or node rule; `logs.host_read` (`homelab_logs` naming a `node` and optionally a `unit`, no `service`: the node's host journal from Loki) takes a node rule only. `docker.exec` (`homelab_docker_exec`) and `docker.copy_in` (`homelab_docker_copy_in`, one file written into a running container) take a container rule (that container), a project rule (every container of the project) or a root rule (every container of its projects), never a node rule. `compose.oneshot` (`homelab_compose_run`, a command in a new container of one compose service) and `compose.job` (`homelab_job_start`, the same command detached, its container left behind) take a project rule or a root rule only: no container or node rule covers it, and neither do `job.read` (`homelab_job_status`) and `job.remove` (`homelab_job_remove`), which read and remove the container that job left behind. A call's name must denote only what the grant covers: a project's name matches all of its containers, so under container rules `homelab_logs` and `homelab_inspect` name the container itself. `homelab_compose` (up/start/stop/restart/pull/rebuild) takes a project or root rule (the whole project or any of its services) or container rules (only calls naming those containers' services in `services`; for up/start/rebuild, the containers of every service they depend on must be covered too); `compose.down`, `compose.rm` and `compose.rmi` (`homelab_compose_remove`) take a project or root rule only. One tool may perform several ops, picked by its arguments (`homelab_file_read` reads with `file.read` and lists a directory with `file.list`; `homelab_dataset_set` sets with `dataset.set` and inherits with `dataset.inherit`); a rule must list the op the call performs. Names are exact (no wildcards) and must exist when the grant is created. `approval` (optional) maps a tool the grant can call to "required" or "not_required", overriding whether the client asks the user before each call. A rule may carry its own `approval` too, keyed by an op the rule lists or by the tool one of its ops belongs to; the flag is still one per tool, so a tool is flagged when any rule resolves it to "required" (the stricter wins) and an override cannot differ by target. `secret.generate` (`homelab_secret_generate`, a random value drawn on the node) takes a project, root or node rule; `secret.copy` (`homelab_secret_copy`, a value copied from one project's secrets to another's on the same node) needs a project or root rule covering each of the two projects, never a node rule; neither value ever reaches the agent. `secret.delete` (`homelab_secret_delete`, a whole secret file or one env-file key removed, after a `pre-` snapshot) takes a project or root rule, never a node rule; so does `secret.wire` (`homelab_secret_wire`, an edit of the project's compose file that delivers one of its secrets to a service, refused like any compose write that adds what the grant does not allow). `secret.set` (a value from the server's 1Password account), `secret.check` (its dry run), grant and audit administration are never grantable. k3s is apart: only a `namespace` rule (`{"type": "namespace", "node": ..., "namespace": ...}`) reaches it, for the `kube.*` ops of the `homelab_k3s_*` tools and for `service.which`, `service.status`, `container.inspect` and `logs.read` of its pods; an application needs every namespace it has objects in, and a `path` rule beside it to edit its manifests.

Inside a project it covers, the agent may put anything in the compose content. What a service uses outside the agent's projects (another network, a bind of a host path, a named volume of another project, a device, a capability, host networking, ...) is refused unless the grant allows it. A rule on a project, root, container or node target may carry a `compose` allowance for that:

    {"ops": ["compose.up", "file.write"],
     "target": {"type": "project", "node": "box4", "project": "jellyfin"},
     "compose": {"services": ["web"], "networks": ["net-media"],
                 "binds": [{"source": "/mnt/media", "mode": "ro"}],
                 "devices": ["/dev/dri/renderD128"]}}

Its fields: `networks`, `volumes` ({name, mode}), `binds` ({source, mode}: the source and what is beneath it; `rw` covers `ro`), `bind_classes` (gpu, host_metrics, host_logs, docker_state), `devices`, `gpu`, `cap_add` (bare names; `ALL` is refused), `group_add`, `privileged`, `host_network`, `host_namespaces`, `security_opt`, `device_cgroup_rules`, `log_drivers`, `volume_drivers`, `network_drivers`, `annotations`, `oom`, `secret_mounts`; `homelab_grant_schema` lists them (`compose_fields`). No value may hold a wildcard. `services` narrows the fields to those compose services; without it they apply to every service. A container rule's allowance applies to its container's service, and takes no `services`. The allowance applies to the content of every project the rule covers, whatever ops the rule lists. A `binds` source at or above a projects root (where every project's secrets live) is refused unless the allowance also sets `secret_mounts: true`. A node rule's allowance covers every project on the node, and the node rule's own exclusions still apply: tools that refuse a node rule are not reached through it. The server's `shared` set (`server.yaml`, per node, for example the reverse proxy's network) is added to every grant's allowance without being written in the spec.

A rule's `ops` may also name an op class, `"@read"`: every op that changes nothing (listings, status, logs, file reads, the changelog), resolved at each call, so a read op added later reaches the grant too, and never an op a grant may not carry. A class on a target takes effect for the members that target can act on. The spec may also carry `deny`, an array of `{"ops": [...] (optional: every op), "target": T}` rules, each refusing those ops on a node, project, root, container, path or dataset target whatever an allow rule says: a deny always wins, and the refusal is the same `forbidden_by_grant` as any call outside the grant. For example `{"allow": [{"ops": ["@read"], "target": {"type": "node", "node": "box4"}}], "deny": [{"target": {"type": "path", "node": "box4", "path": "/tank/data/secret-app"}}]}` reads everything on box4 except that subtree. A deny refuses a call whose resolved target it covers: the host journal, docker usage, locks and helper status are tied to a node only, so only a `node` deny refuses them; a project's own description, service list and `homelab_which` detail only a `project` deny; a `path` deny drops a dataset mounted beneath it from dataset listings but does not refuse other dataset operations on it (add a `dataset` deny); and no deny refuses a global operation (changelog, infra issues), so withhold those by not granting them. A deny need not name something that exists yet, and is not checked: a misspelt name matches nothing.

A grant's token is a tenant, and these rules bind the tenant only; the operator authoring the grant is not bound by them. A tenant never prompts: what the grant and `shared` do not cover is refused. Outside its projects it also keeps what an admin run already set up for the project (its baseline: that stays usable, an item the tenant removes never comes back, and the tenant can add nothing new), so the allowance is how a grant admits anything beyond that. An allowance applies to its services whatever image they run: no field names an image (an allowance naming `image` is refused as a removed field). No field admits the docker socket either (an allowance naming `socket_proxy` is refused as a removed field): it is root on the node, and a tenant has it only when an admin set it in the project's baseline (`homelab_compose_baseline_set` or an approved `up`), pinned to the service's definition. Each allow rule's allowance stands alone, and a rule's `secret_mounts` widens only that rule's own `binds`.

A rule listing `docker.exec`, `docker.copy_in`, `compose.oneshot` or `compose.job` may set `"exec_privileged": true`: without it those ops never reach a privileged container. It is refused on a rule listing none of them."#;

impl HomelabServer {
    /// Whether `principal` is served the prompts: an operator, on a server
    /// with a state directory (where grants live). An OAuth client the
    /// `principals` section lists is served them when it is `owner`, or
    /// restricted with `admin_tools` (the prompts walk through minting
    /// grants); one it does not list is not.
    pub(crate) fn prompts_visible(&self, principal: &Principal) -> bool {
        use crate::principals::Verdict;
        if self.store.is_none() || !matches!(principal, Principal::Operator { .. }) {
            return false;
        }
        if !principal.is_oauth_operator() {
            return true;
        }
        match self
            .policy
            .current()
            .principals()
            .verdict(principal.client_id())
        {
            Verdict::Unrestricted => true,
            Verdict::Restricted { admin_tools, .. } => admin_tools,
            Verdict::Unlisted => false,
        }
    }
}

#[prompt_router(vis = "pub(crate)")]
impl HomelabServer {
    /// Work out the minimal grant spec for a sandboxed agent, or review one.
    #[prompt(
        name = "sandbox_plan",
        description = "Plan the minimal grant for a sandboxed agent. Without `spec`: look around \
                       with the read tools and propose a spec. With `spec`: the server validates \
                       it and renders, from the spec itself, what it allows."
    )]
    async fn sandbox_plan(
        &self,
        Parameters(args): Parameters<SandboxPlanArgs>,
    ) -> Result<GetPromptResult, ErrorData> {
        let goal = args.goal;
        match args.spec {
            None => Ok(user(format!(
                "Plan a scoped grant for a sandboxed agent whose goal is:\n\n> {goal}\n\n\
                 1. Look around first with the read tools (`homelab_nodes`, `homelab_which`, \
                 `homelab_status`, `homelab_dataset_list`, `homelab_file_read` on a directory) \
                 to find the exact \
                 node, project, container, path and dataset names the goal touches. Do not guess \
                 a name; every name in a spec must exist exactly.\n\
                 2. Propose the smallest spec that lets the agent do the goal: the fewest ops, \
                 each on the narrowest target (a container or path before a project, a project \
                 before a node, a node rule only when nothing narrower works). Leave out every \
                 write the goal does not need.\n\
                 3. Decide the lifetime: `ttl_minutes` (1 to {MAX_TTL_MINUTES}) for a bounded \
                 task, or `no_expiry: true` for a long-lived devbox that is revoked by hand. \
                 Say which and why.\n\
                 4. Decide `approval` overrides only where the default is wrong for this agent, \
                 and say why for each. Add a `compose` allowance only for the out-of-scope \
                 items the agent must add (a network, bind or device outside its projects that \
                 the `shared` set does not already give), and `exec_privileged` only when it \
                 must exec into a privileged container; say why for each.\n\
                 5. Show the spec as JSON, then get this prompt again with the spec as its \
                 `spec` argument: the server validates it and renders what it allows, and that \
                 rendering, not your own summary, is what the operator reviews.\n\n\
                 {SPEC_SHAPE}\n\nGrantable tools and their ops:\n{}",
                grantable_ops()
            ))),
            Some(text) => {
                let spec: GrantSpec = serde_json::from_str(&text).map_err(|e| {
                    ErrorData::invalid_params(format!("spec is not a valid grant spec: {e}"), None)
                })?;
                let canonical = serde_json::to_string_pretty(&spec).map_err(|e| {
                    ErrorData::internal_error(format!("cannot render the spec: {e}"), None)
                })?;
                Ok(user(format!(
                    "Review this grant spec for a sandboxed agent whose goal is:\n\n> {goal}\n\n\
                     The spec is valid. What it allows, rendered by the server from the spec \
                     itself (show this to the operator verbatim; do not paraphrase it):\n\n{}\n\n\
                     The spec as the server read it:\n\n```json\n{canonical}\n```\n\n\
                     Check each line against the goal: anything the goal does not need should be \
                     removed, and anything that grants nothing should be fixed or dropped. Names \
                     are checked against the homelab only when the grant is created. When the \
                     operator approves it, continue with the `sandbox_launch` prompt.",
                    grants::describe(&spec)
                )))
            }
        }
    }

    /// Mint the grant and hand its token to the devbox manager.
    #[prompt(
        name = "sandbox_launch",
        description = "Mint the planned grant with homelab_grant_create and hand its token to \
                       the devbox manager without exposing it."
    )]
    async fn sandbox_launch(&self) -> Result<GetPromptResult, ErrorData> {
        Ok(user(format!(
            "Launch a sandboxed agent on an approved grant spec (from the `sandbox_plan` \
             prompt).\n\n\
             1. Optionally check the draft first with `homelab_grant_validate` (the same \
             `spec`, `label`, `ttl_minutes` / `no_expiry`, no `id`): it runs every check \
             create runs, mints nothing, and answers `ok: false` with the refusal or `ok: \
             true` with the spec as it would be stored. `homelab_grant_schema` describes every \
             target type, op and limit.\n\
             2. Call `homelab_grant_create` with a `label` naming the devbox, the approved \
             `spec`, and either `ttl_minutes` (1 to {MAX_TTL_MINUTES}) or `no_expiry: true`. The \
             answer carries the grant's `id` and its `token`. The token is shown only in that \
             answer and cannot be retrieved again.\n\
             3. Hand the token to the devbox manager on standard input: `devbox create \
             <box-spec.yaml> --grant-token -`, as the agent-sandbox docs describe the command \
             (check `devbox create --help` for its current flags). Feed the token to the \
             command's stdin (a heredoc or here-string); never echo or print it, never write it \
             to a file, never pass it as a command-line argument, and never repeat it in your \
             reply. The box's sidecar presents it to `{}`.\n\
             4. Confirm with `homelab_grant_show` (status `active`) and, once the agent has \
             started, `homelab_audit_list` with `principal` set to the grant's label or id.\n\
             5. Tell the operator the grant id, label and expiry. Not the token.",
            principal::GRANT_PATH
        )))
    }

    /// Inspect, change and end grants.
    #[prompt(
        name = "sandbox_manage",
        description = "Inspect, change and end sandbox grants: list, show, extend, update, \
                       revoke, the audit log and the agents' status reports."
    )]
    async fn sandbox_manage(&self) -> Result<GetPromptResult, ErrorData> {
        Ok(user(format!(
            "Manage sandbox grants with the administration tools.\n\n\
             - `homelab_grant_list` lists active grants (`include_inactive: true` adds expired \
             and revoked ones), each with its latest status report from the agent.\n\
             - `homelab_grant_show` shows one grant: spec, `spec_hash`, expiry, revocation and \
             its recent status reports.\n\
             - `homelab_grant_extend` moves an active grant's expiry later (`by_minutes`; at \
             most {MAX_TTL_MINUTES} minutes from now). A grant with no expiry cannot be \
             extended.\n\
             - `homelab_grant_update` changes an active grant's spec: either `patch` \
             (`add_rules`, `remove_rules`, `add_deny`, `remove_deny`, `set_approval`, \
             `remove_approval`), which the server \
             applies to the stored spec, or a whole `spec` with the `spec_hash` from \
             `homelab_grant_show` as `expected_spec_hash` (optional with a patch, but pass the preview's `base_spec_hash` to bind the update to the previewed result). The update \
             is refused with `spec_changed` if the spec moved since. Preview it with \
             `homelab_grant_validate` (the same `id` and `spec` or `patch`): it shows the spec \
             the update would store and the rules added and removed, writing nothing; review a \
             new whole spec with the `sandbox_plan` prompt. \
             `homelab_grant_schema` describes every target type, op and limit. The change \
             applies to the grant's next request, and \
             each open `subscriptions/listen` request of the grant (up to {} recorded) is sent \
             `notifications/tools/list_changed` so the agent re-lists its tools.\n\
             - `homelab_grant_revoke` ends a grant (optional `reason`). Its subscriptions are \
             notified, and every later request with its token is refused. Destroying a devbox \
             does not revoke its grant; revoke it here.\n\
             - `homelab_audit_list` reads the audit log: filter by `principal` (a grant's label \
             or id), `tool` or `since`, page with `before_id`.\n\n\
             Never ask for or show a grant's token: no tool returns it after \
             `homelab_grant_create`.",
            sessions::MAX_SESSIONS_PER_GRANT
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_router_holds_the_three_prompts() {
        let mut names: Vec<String> = HomelabServer::prompt_router()
            .list_all()
            .into_iter()
            .map(|p| p.name)
            .collect();
        names.sort();
        assert_eq!(names, ["sandbox_launch", "sandbox_manage", "sandbox_plan"]);
    }

    #[test]
    fn sandbox_plan_takes_goal_and_an_optional_spec() {
        let plan = HomelabServer::prompt_router()
            .list_all()
            .into_iter()
            .find(|p| p.name == "sandbox_plan")
            .expect("sandbox_plan");
        let args: Vec<(String, Option<bool>)> = plan
            .arguments
            .expect("arguments")
            .into_iter()
            .map(|a| (a.name, a.required))
            .collect();
        assert!(args.contains(&("goal".into(), Some(true))), "{args:?}");
        assert!(args.contains(&("spec".into(), Some(false))), "{args:?}");
    }

    #[test]
    fn grantable_ops_lists_no_ungrantable_tool() {
        let listed = grantable_ops();
        assert!(listed.contains("`homelab_compose`"), "{listed}");
        assert!(!listed.contains("homelab_secret_set"), "{listed}");
        assert!(!listed.contains("homelab_grant_"), "{listed}");
    }
}
