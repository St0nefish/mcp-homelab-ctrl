//! inspect — one container's state, health, env, mounts and networks, read
//! through the node's helper.
//!
//! Resolves the service to a single node+container as `homelab_logs` does
//! ([`resolve_logs_container`]), then calls the helper op
//! `docker.container_detail` (§11.9 of
//! `docs/decisions/node-privileged-helper.md`) and masks the env it returns
//! ([`inspect_of`]). The two steps are separate so a caller can authorize the
//! resolved container before it is read; [`inspect`] runs both.
//!
//! The helper withholds every value whose name a dotenv file anywhere under
//! the container's project `secrets` tree assigns (all of them when it
//! cannot tell which): those arrive empty and `withheld`, and are counted
//! here as masked. Every other value arrives unmasked and is masked here by
//! a name and value-shape heuristic, because only the controller evaluates
//! `fs.redact`; a secret under an innocuous name with an ordinary-looking
//! value is shown. Health-probe output, which is whatever the probe printed,
//! gets the same tests as free text ([`mask_text`]) under the same rule, for
//! every caller. An env variable has no file of its own,
//! so the rule applied is the node policy's `fs.redact` rule for the
//! project's `.env` in its working directory (the
//! `com.docker.compose.project.working_dir` label), and the built-in tests
//! alone when no rule matches or the container carries no compose project
//! and working-directory labels.

use crate::caller::CallerRole;
use hlctrl_priv::proto::role::Role;
use std::collections::BTreeMap;

use hlctrl_priv::proto::docker_ops::{
    ContainerDetail, ContainerParams, ContainerRef, DETAIL_VALUE_MAX, DockerContainerDetail,
    DockerContainerInspect, EXEC_SCRUB_ENV_MAX, EnvVar, ExecScrubEnvName,
};

use crate::config::Config;
use crate::discovery::NameMatch;
use crate::error::{HlError, Result};
use crate::files::redact::{REDACTION_TOKEN, RedactSpec, mask_env, mask_text};
use crate::fs::path::NormPath;
use crate::inventory::Inventory;
use crate::logs::resolve_logs_container;
use crate::priv_client::PrivClient;
use crate::ssh::SshRunner;
use crate::types::{InspectResult, ServiceMatch};

/// The compose project label.
const PROJECT_LABEL: &str = "com.docker.compose.project";
/// The compose project's working directory: where compose reads `.env`.
const WORKING_DIR_LABEL: &str = "com.docker.compose.project.working_dir";

/// Inspect a service's container.
///
/// # Errors
///
/// Returns `Err` when:
/// - `which` fails or the target is not found / ambiguous.
/// - The resolved node is missing from the inventory (`NotFound`).
/// - The helper call fails (its error, or `Unreachable`).
pub async fn inspect(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    service: &str,
    node: Option<&str>,
) -> Result<InspectResult> {
    let m = resolve_logs_container(runner, inv, cfg, service, node, NameMatch::Fuzzy).await?;
    inspect_of(runner, inv, cfg, caller, m).await
}

/// Read the container `m` (from [`resolve_logs_container`]) and mask its
/// env. The helper is sent the container name discovery enumerated, never
/// the caller's string.
pub async fn inspect_of(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    m: ServiceMatch,
) -> Result<InspectResult> {
    let entry = inv.get(&m.node).ok_or_else(|| HlError::NotFound {
        data: Default::default(),
        message: format!("node '{}' not found in inventory", m.node),
    })?;
    let container = ContainerRef::parse(&m.container).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let client = runner.priv_client(&entry.ssh_host, &cfg.deploy_user);
    let mut detail = client
        .call::<DockerContainerDetail>(&ContainerParams {
            container,
            role: caller.role_for_label(&m.project),
        })
        .await?;
    // Only a shown, whole, non-empty value (or probe output) is judged
    // against a rule: the policy is not fetched when there is none.
    let judged = detail
        .env
        .iter()
        .any(|v| !v.withheld && !v.truncated && !v.value.is_empty())
        || detail
            .health
            .as_ref()
            .is_some_and(|h| h.log.iter().any(|p| !p.truncated && !p.output.is_empty()))
        || !detail.state.error.is_empty();
    let spec = if judged {
        env_spec(&client, &detail.labels).await?
    } else {
        RedactSpec::default()
    };
    let mut env_masked = 0;
    for var in &mut detail.env {
        if var.withheld {
            // The value never left the helper: nothing is shown.
            var.value.clear();
            env_masked += 1;
            continue;
        }
        let shown = shown_env_value(var, &spec);
        if shown != var.value {
            env_masked += 1;
            var.value = shown;
        }
    }
    mask_health_output(&mut detail, &spec);
    // A failed start's message (`State.Error`) is docker's text, but it can
    // quote a path, an image or an env value: the same free-text tests.
    // A message the helper cut (the detail says so, and the text is at the
    // cap, less the up-to-3 bytes a character boundary can back off) may end
    // inside a value, so it is replaced whole, like a cut probe output.
    if !detail.state.error.is_empty() {
        let cut = detail.truncated
            && detail.state.error.len() > hlctrl_priv::proto::docker_ops::DETAIL_VALUE_MAX - 4;
        if cut {
            detail.state.error = REDACTION_TOKEN.to_string();
            detail.redactions = detail.redactions.saturating_add(1);
        } else {
            let (masked, n) = mask_text(&detail.state.error, &spec);
            detail.state.error = masked;
            detail.redactions = detail.redactions.saturating_add(n);
        }
    }
    Ok(InspectResult {
        service: m.service,
        node: m.node,
        detail,
        env_masked,
    })
}

/// Mask what the helper's known-value scrub could not know in the health
/// probes' output: the text is whatever the probe printed, so it gets the
/// free-text tests ([`mask_text`]) under the same `spec` as the env. An
/// output the helper cut is replaced whole, like a cut env value. Every
/// replacement is added to `detail.redactions`.
fn mask_health_output(detail: &mut ContainerDetail, spec: &RedactSpec) {
    let Some(health) = &mut detail.health else {
        return;
    };
    let mut replaced = 0u32;
    for probe in &mut health.log {
        if probe.output.is_empty() {
            continue;
        }
        if probe.truncated {
            probe.output = REDACTION_TOKEN.to_string();
            replaced = replaced.saturating_add(1);
            continue;
        }
        let (masked, n) = mask_text(&probe.output, spec);
        probe.output = masked;
        replaced = replaced.saturating_add(n);
    }
    detail.redactions = detail.redactions.saturating_add(replaced);
}

/// Whether the container `m` (from discovery) is privileged as the node's
/// helper judges it (`docker.container_inspect`'s `privileged`, §10.6:
/// `--privileged`, a root-equivalent capability, a host namespace, a device,
/// or a mount reaching the daemon socket or the host's boot and
/// configuration files). The helper is sent the container name discovery
/// enumerated, never a caller's string. The MCP server's `exec_privileged`
/// approval trigger reads it before an admin's `docker.exec`.
///
/// # Errors
///
/// The node is missing from the inventory (`NotFound`), the name does not
/// parse, or the helper call fails.
pub async fn container_privileged(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: &CallerRole,
    m: &ServiceMatch,
) -> Result<bool> {
    let entry = inv.get(&m.node).ok_or_else(|| HlError::NotFound {
        data: Default::default(),
        message: format!("node '{}' not found in inventory", m.node),
    })?;
    let container = ContainerRef::parse(&m.container).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let client = runner.priv_client(&entry.ssh_host, &cfg.deploy_user);
    let inspected = client
        .call::<DockerContainerInspect>(&ContainerParams {
            container,
            role: caller.role_for_label(&m.project),
        })
        .await?;
    Ok(inspected.privileged)
}

/// What `var` shows once judged against `spec`. A value the helper cut may
/// have lost the part the value test would have recognized: masked whatever
/// it shows.
fn shown_env_value(var: &EnvVar, spec: &RedactSpec) -> String {
    if var.truncated && !var.value.is_empty() {
        REDACTION_TOKEN.to_string()
    } else {
        mask_env(&var.name, &var.value, spec)
    }
}

/// The names of the env vars of the container `container` whose values the
/// same judgement as [`inspect_of`] masks, for `docker.exec` to scrub from its
/// output (`ExecParams::scrub_env`): names only, never a value. A value the
/// helper withheld (its name is assigned by a dotenv file under `secrets/`, or the
/// project could not be established) has no value here to judge, so it is
/// judged by its name alone; the helper reads the real value itself. A name
/// the helper's newtype refuses (empty, over [`DETAIL_VALUE_MAX`] bytes) is
/// left out, as is any name past [`EXEC_SCRUB_ENV_MAX`].
///
/// # Errors
///
/// The helper's, from `docker.container_detail` or the policy fetch.
pub(crate) async fn secret_env_names(
    client: &PrivClient,
    container: &ContainerRef,
    role: &Role,
) -> Result<Vec<ExecScrubEnvName>> {
    let detail = client
        .call::<DockerContainerDetail>(&ContainerParams {
            container: container.clone(),
            role: role.clone(),
        })
        .await?;
    let judged = detail
        .env
        .iter()
        .any(|v| v.withheld || (!v.truncated && !v.value.is_empty()));
    let spec = if judged {
        env_spec(client, &detail.labels).await?
    } else {
        RedactSpec::default()
    };
    Ok(detail
        .env
        .iter()
        .filter(|v| {
            if v.withheld {
                // The name test alone: a plain probe value passes the value test.
                mask_env(&v.name, "x", &spec) != "x"
            } else {
                !v.value.is_empty() && shown_env_value(v, &spec) != v.value
            }
        })
        .filter_map(|v| ExecScrubEnvName::parse(&v.name).ok())
        .take(EXEC_SCRUB_ENV_MAX)
        .collect())
}

/// The redaction rule for a container's env, from its compose `labels`: the
/// node policy's `fs.redact` rule for the project's `.env`, else the
/// built-in tests ([`RedactSpec::default`]).
async fn env_spec(client: &PrivClient, labels: &BTreeMap<String, String>) -> Result<RedactSpec> {
    let Some(env_path) = project_env_path(labels) else {
        return Ok(RedactSpec::default());
    };
    let policy = client.policy().await?;
    Ok(policy
        .guard()
        .redaction_for(&env_path)
        .cloned()
        .unwrap_or_default())
}

/// `<working_dir>/.env`, from the compose labels docker reported; `None`
/// when the container has no compose project label, no working-directory
/// label, or one long enough that the helper may have cut it. Never a path
/// derived from anything else.
fn project_env_path(labels: &BTreeMap<String, String>) -> Option<NormPath> {
    labels.get(PROJECT_LABEL).filter(|p| !p.is_empty())?;
    let dir = labels
        .get(WORKING_DIR_LABEL)
        .filter(|d| d.len() < DETAIL_VALUE_MAX)?;
    let dir = NormPath::parse(dir).ok()?;
    NormPath::parse(&format!("{dir}/.env")).ok()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{InlineSecrets, RedactRule};
    use crate::priv_client::testing::{FakeHelper, policy};
    use crate::test_nodes::Nodes;
    use hlctrl_priv::policy::schema::FsSection;
    use hlctrl_priv::proto::docker_ops::{
        ContainerDetail, ContainerRow, DetailHealth, DetailState, DockerPs, EnvVar, HealthProbe,
        PsFilter,
    };
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::{ErrorKind, HelperError};

    const INV_ONE_NODE: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        enabled: true
"#;

    const INV_TWO_NODES: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        enabled: true
    nodeB:
        ssh_host: nodeb.host
        ssh_user: bob
        docker_root: /srv/docker
        enabled: true
"#;

    fn inv(yaml: &str) -> Inventory {
        Inventory::from_str(yaml).expect("fixture must parse")
    }

    fn test_cfg() -> Config {
        Config::with_state_root("/data/homelab-state")
    }

    fn row(name: &str, project: &str, service: &str) -> ContainerRow {
        ContainerRow {
            id: "0".repeat(64),
            name: name.to_string(),
            state: "running".into(),
            status: "Up 1 day".into(),
            image: "img:latest".into(),
            project: Some(project.into()),
            service: Some(service.into()),
            working_dir: Some(format!("/data/docker/{project}")),
            config_files: Some(vec![format!("/data/docker/{project}/compose.yaml")]),
            ports: vec![],
        }
    }

    fn detail(name: &str, env: &[(&str, &str)]) -> ContainerDetail {
        ContainerDetail {
            env_withheld: 0,
            redactions: 0,
            scrub_incomplete: false,
            id: "0".repeat(64),
            name: name.into(),
            image_ref: "img:latest".into(),
            state: DetailState {
                status: "running".into(),
                exit_code: 0,
                restart_count: 1,
                started_at: "t".into(),
                finished_at: "f".into(),
                oom_killed: false,
                error: String::new(),
            },
            health: None,
            env: env
                .iter()
                .map(|(n, v)| EnvVar {
                    name: (*n).into(),
                    value: (*v).into(),
                    truncated: false,
                    withheld: false,
                })
                .collect(),
            mounts: vec![],
            networks: vec![],
            // As `row` labels it: project = name, under /data/docker.
            labels: [
                (PROJECT_LABEL.to_string(), name.to_string()),
                (
                    WORKING_DIR_LABEL.to_string(),
                    format!("/data/docker/{name}"),
                ),
            ]
            .into(),
            restart_policy: "always".into(),
            truncated: false,
        }
    }

    /// A helper listing `rows` for the project filter `project`, answering
    /// `docker.container_detail` with `env` for whichever container is asked
    /// for, and holding a policy whose `fs.redact` is `redact`.
    fn helper(
        project: &'static str,
        rows: Vec<ContainerRow>,
        env: Vec<(&'static str, &'static str)>,
        redact: Vec<RedactRule>,
    ) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("docker", "/data/docker", true)],
            FsSection {
                allow_paths: vec!["/data/docker/**".into()],
                redact,
                ..Default::default()
            },
        ));
        h.on::<DockerPs, _>(move |p| {
            Ok(match &p.filter {
                PsFilter::Project(n) if n.as_str() == project => rows.clone(),
                _ => vec![],
            })
        });
        h.on::<DockerContainerDetail, _>(move |p| Ok(detail(p.container.as_str(), &env)));
        h
    }

    fn env_of(r: &InspectResult) -> Vec<(&str, &str)> {
        r.detail
            .env
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_str()))
            .collect()
    }

    #[tokio::test]
    async fn secrets_in_env_are_masked_and_the_rest_kept() {
        let h = helper(
            "app",
            vec![row("app", "app", "app")],
            vec![
                ("DB_PASSWORD", "hunter2"),
                ("API_TOKEN", "123"),
                ("DATABASE_URL", "postgres://u:pw@db:5432/app"),
                ("TZ", "Europe/Berlin"),
                ("PUID", "1000"),
                ("EMPTY_SECRET", ""),
                ("LOG_LEVEL", "debug"),
            ],
            vec![],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let r = inspect(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            "app",
            None,
        )
        .await
        .expect("inspect");
        assert_eq!((r.service.as_str(), r.node.as_str()), ("app", "nodeA"));
        assert_eq!(r.detail.name, "app");
        assert_eq!(
            env_of(&r),
            [
                ("DB_PASSWORD", REDACTION_TOKEN),
                ("API_TOKEN", REDACTION_TOKEN),
                ("DATABASE_URL", REDACTION_TOKEN),
                ("TZ", "Europe/Berlin"),
                ("PUID", "1000"),
                ("EMPTY_SECRET", ""),
                ("LOG_LEVEL", "debug"),
            ]
        );
        assert_eq!(r.env_masked, 3);
        let call = &h.calls_of(Method::DockerContainerDetail)[0];
        assert_eq!(call.params["container"], "app");
        // The JSON body is flat: the detail's fields beside service and node.
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["state"]["restart_count"], 1);
        assert_eq!(v["env_masked"], 3);
        assert!(!v.to_string().contains("hunter2"), "{v}");
    }

    /// The `fs.redact` rule for the project's `.env` applies: its
    /// `mask_keys` mask more, its `unmask_keys` lift the name test (never
    /// the value test). A rule for another path does not apply.
    #[tokio::test]
    async fn the_projects_env_redact_rule_applies() {
        let rule = |path: &str| RedactRule {
            path: path.into(),
            mask_keys: vec!["SITE_*".into()],
            mask_paths: vec![],
            unmask_keys: vec!["PUBLIC_KEY".into()],
            unmask_paths: vec![],
            inline_secrets: InlineSecrets::Allow,
        };
        let env = vec![
            ("SITE_NAME", "home"),
            ("PUBLIC_KEY", "ssh-ed25519"),
            ("DB_PASSWORD", "hunter2"),
        ];
        for (path, expect) in [
            (
                "/data/docker/app/.env",
                [REDACTION_TOKEN, "ssh-ed25519", REDACTION_TOKEN],
            ),
            (
                "/data/docker/other/.env",
                ["home", REDACTION_TOKEN, REDACTION_TOKEN],
            ),
        ] {
            let h = helper(
                "app",
                vec![row("app", "app", "app")],
                env.clone(),
                vec![rule(path)],
            );
            let runner = Nodes::new().up("nodea.host", h);
            let r = inspect(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                "app",
                None,
            )
            .await
            .unwrap();
            let shown: Vec<&str> = r.detail.env.iter().map(|e| e.value.as_str()).collect();
            assert_eq!(shown, expect, "{path}");
        }
    }

    /// A value the helper cut is masked whatever it shows.
    #[tokio::test]
    async fn a_truncated_value_is_masked() {
        let h = helper("app", vec![row("app", "app", "app")], vec![], vec![]);
        h.on::<DockerContainerDetail, _>(|p| {
            let mut d = detail(p.container.as_str(), &[("NOTES", "plain words")]);
            d.env[0].truncated = true;
            Ok(d)
        });
        let runner = Nodes::new().up("nodea.host", h);
        let r = inspect(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            "app",
            None,
        )
        .await
        .unwrap();
        assert_eq!(env_of(&r), [("NOTES", REDACTION_TOKEN)]);
        assert!(r.detail.env[0].truncated);
    }

    /// A value the helper withheld is shown as nothing and counted as
    /// masked; with nothing else to judge, the policy is never fetched.
    #[tokio::test]
    async fn a_withheld_value_is_counted_and_needs_no_policy() {
        let h = helper("app", vec![row("app", "app", "app")], vec![], vec![]);
        h.on::<DockerContainerDetail, _>(|p| {
            let mut d = detail(
                p.container.as_str(),
                &[("PW", ""), ("EMPTY", ""), ("NOTES", "cut")],
            );
            d.env[0].withheld = true;
            d.env[2].truncated = true;
            Ok(d)
        });
        let runner = Nodes::new().up("nodea.host", h.clone());
        let r = inspect(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            "app",
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            env_of(&r),
            [("PW", ""), ("EMPTY", ""), ("NOTES", REDACTION_TOKEN)]
        );
        assert!(r.detail.env[0].withheld);
        assert_eq!(r.env_masked, 2);
        assert!(h.calls_of(Method::MetaPolicyGet).is_empty());
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(
            v["env"][0],
            serde_json::json!({"name": "PW", "value": "", "withheld": true})
        );
    }

    /// A container whose health log holds `probes` (output, cut), the helper
    /// having counted `redactions` of its own.
    fn health_helper(
        probes: Vec<(String, bool)>,
        redactions: u32,
        redact: Vec<RedactRule>,
    ) -> FakeHelper {
        let h = helper("app", vec![row("app", "app", "app")], vec![], redact);
        h.on::<DockerContainerDetail, _>(move |p| {
            let mut d = detail(p.container.as_str(), &[]);
            d.redactions = redactions;
            d.health = Some(DetailHealth {
                status: "unhealthy".into(),
                failing_streak: 3,
                log: probes
                    .iter()
                    .map(|(output, truncated)| HealthProbe {
                        start: "2026-11-25T16:00:00Z".into(),
                        end: "2026-11-25T16:00:01Z".into(),
                        exit_code: 1,
                        output: output.clone(),
                        truncated: *truncated,
                    })
                    .collect(),
            });
            Ok(d)
        });
        h
    }

    async fn inspect_as(h: &FakeHelper, caller: CallerRole) -> InspectResult {
        let runner = Nodes::new().up("nodea.host", h.clone());
        inspect(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            caller,
            "app",
            None,
        )
        .await
        .expect("inspect")
    }

    fn outputs(r: &InspectResult) -> Vec<&str> {
        r.detail
            .health
            .as_ref()
            .expect("health")
            .log
            .iter()
            .map(|p| p.output.as_str())
            .collect()
    }

    /// 32 distinct characters: a key no `secrets/` file holds.
    const PROBE_KEY: &str = "kP9xQ2vL7mZ4tR8wB3nD6hJ1cF5sY0aG";

    /// A secret the helper's known-value scrub cannot know (the probe echoes
    /// a key no `secrets/` file holds) is masked for the admin and for a
    /// grant alike; the rest of the probe is kept.
    #[tokio::test]
    async fn a_secret_in_probe_output_is_masked_for_every_caller() {
        let leaky =
            format!(r#"curl: {{"status":"down","apikey":"{PROBE_KEY}"}} via ?apikey={PROBE_KEY}"#);
        for caller in [
            CallerRole::Admin,
            CallerRole::Tenant(crate::caller::TenantAllowance::none()),
        ] {
            let h = health_helper(
                vec![(leaky.clone(), false), ("HTTP/1.1 200 OK".into(), false)],
                1,
                vec![],
            );
            let r = inspect_as(&h, caller).await;
            assert_eq!(
                outputs(&r),
                [
                    r#"curl: {"status":"down","apikey":"<redacted>"} via ?apikey=<redacted>"#,
                    "HTTP/1.1 200 OK",
                ]
            );
            // The helper's count plus the two spans found here.
            assert_eq!(r.detail.redactions, 3);
            let log = &r.detail.health.as_ref().unwrap().log;
            assert_eq!(
                (log[0].exit_code, log[0].start.as_str()),
                (1, "2026-11-25T16:00:00Z")
            );
            let v = serde_json::to_value(&r).unwrap();
            assert!(!v.to_string().contains(PROBE_KEY), "{v}");
        }
    }

    /// A container that failed to start shows docker's `State.Error` to the
    /// admin and to a grant alike, with the rest of the state; a secret the
    /// message quotes is masked and counted.
    #[tokio::test]
    async fn a_start_error_is_shown_and_masked_for_every_caller() {
        for caller in [
            CallerRole::Admin,
            CallerRole::Tenant(crate::caller::TenantAllowance::none()),
        ] {
            let h = helper("app", vec![row("app", "app", "app")], vec![], vec![]);
            h.on::<DockerContainerDetail, _>(|p| {
                let mut d = detail(p.container.as_str(), &[]);
                d.state.status = "exited".into();
                d.state.exit_code = 255;
                d.state.error = format!(
                    "cannot access path /var/lib/docker/zfs/graph/x/bin: no such file; apikey={PROBE_KEY}"
                );
                Ok(d)
            });
            let r = inspect_as(&h, caller).await;
            assert_eq!(
                r.detail.state.error,
                "cannot access path /var/lib/docker/zfs/graph/x/bin: no such file; apikey=<redacted>"
            );
            assert_eq!(r.detail.state.exit_code, 255);
            assert_eq!(r.detail.redactions, 1);
            let v = serde_json::to_value(&r).unwrap();
            assert!(!v.to_string().contains(PROBE_KEY), "{v}");
            assert_eq!(
                v["state"]["error"],
                "cannot access path /var/lib/docker/zfs/graph/x/bin: no such file; apikey=<redacted>"
            );
        }
        // A message the helper cut is replaced whole.
        let h = helper("app", vec![row("app", "app", "app")], vec![], vec![]);
        h.on::<DockerContainerDetail, _>(|p| {
            let mut d = detail(p.container.as_str(), &[]);
            d.state.error = "e".repeat(hlctrl_priv::proto::docker_ops::DETAIL_VALUE_MAX);
            d.truncated = true;
            Ok(d)
        });
        let r = inspect_as(&h, CallerRole::Admin).await;
        assert_eq!(r.detail.state.error, REDACTION_TOKEN);
        assert_eq!(r.detail.redactions, 1);
        // No error: the field is absent from the result.
        let h = helper("app", vec![row("app", "app", "app")], vec![], vec![]);
        let r = inspect_as(&h, CallerRole::Admin).await;
        assert!(
            serde_json::to_value(&r).unwrap()["state"]
                .get("error")
                .is_none()
        );
    }

    /// The project's `.env` rule applies to probe output as to env: its
    /// `mask_keys` mask more and its `unmask_keys` lift the name test. A
    /// cut output is replaced whole.
    #[tokio::test]
    async fn the_projects_env_rule_applies_to_probe_output_and_a_cut_one_is_replaced() {
        let rule = RedactRule {
            path: "/data/docker/app/.env".into(),
            mask_keys: vec!["session_blob".into()],
            mask_paths: vec![],
            unmask_keys: vec!["token".into()],
            unmask_paths: vec![],
            inline_secrets: InlineSecrets::Allow,
        };
        let h = health_helper(
            vec![
                ("session_blob=abc token=xyz password=pw".into(), false),
                ("started ok then a long tail".into(), true),
            ],
            0,
            vec![rule],
        );
        let r = inspect_as(&h, CallerRole::Admin).await;
        assert_eq!(
            outputs(&r),
            [
                "session_blob=<redacted> token=xyz password=<redacted>",
                REDACTION_TOKEN
            ]
        );
        assert_eq!(r.detail.redactions, 3);
    }

    /// Output with nothing to mask is untouched and uncounted; the node's
    /// policy is not fetched when every output is empty or cut.
    #[tokio::test]
    async fn benign_or_empty_probe_output_is_kept_and_needs_no_policy() {
        let h = health_helper(
            vec![("HTTP/1.1 200 OK".into(), false), (String::new(), false)],
            2,
            vec![],
        );
        let r = inspect_as(&h, CallerRole::Admin).await;
        assert_eq!(outputs(&r), ["HTTP/1.1 200 OK", ""]);
        assert_eq!(r.detail.redactions, 2);

        let h = health_helper(
            vec![(String::new(), false), ("cut".into(), true)],
            0,
            vec![],
        );
        let r = inspect_as(&h, CallerRole::Admin).await;
        assert_eq!(outputs(&r), ["", REDACTION_TOKEN]);
        assert!(h.calls_of(Method::MetaPolicyGet).is_empty());
    }

    /// Without compose project and working-directory labels no `.env` path
    /// is invented: the built-in tests alone apply, whatever rule the policy
    /// holds.
    #[tokio::test]
    async fn without_compose_labels_only_the_builtin_tests_apply() {
        let rule = RedactRule {
            path: "/data/docker/app/.env".into(),
            mask_keys: vec!["SITE_*".into()],
            mask_paths: vec![],
            unmask_keys: vec![],
            unmask_paths: vec![],
            inline_secrets: InlineSecrets::Allow,
        };
        let h = helper("app", vec![row("app", "app", "app")], vec![], vec![rule]);
        h.on::<DockerContainerDetail, _>(|p| {
            let mut d = detail(p.container.as_str(), &[("SITE_NAME", "home")]);
            d.labels.clear();
            Ok(d)
        });
        let runner = Nodes::new().up("nodea.host", h);
        let r = inspect(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            "app",
            None,
        )
        .await
        .unwrap();
        assert_eq!(env_of(&r), [("SITE_NAME", "home")]);
    }

    #[tokio::test]
    async fn an_ambiguous_service_is_ambiguous() {
        let mk = || {
            helper(
                "myapp",
                vec![row("myapp", "myapp", "myapp")],
                vec![],
                vec![],
            )
        };
        let runner = Nodes::new().up("nodea.host", mk()).up("nodeb.host", mk());
        let r = inspect(
            &runner,
            &inv(INV_TWO_NODES),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            "myapp",
            None,
        )
        .await;
        assert!(matches!(r, Err(HlError::Ambiguous { .. })), "{r:?}");
    }

    /// A multi-service project picks the container whose service shares the
    /// queried name; resolution alone reads nothing.
    #[tokio::test]
    async fn resolution_picks_the_matching_service_and_reads_nothing() {
        let h = helper(
            "myapp",
            vec![
                row("myapp", "myapp", "myapp"),
                row("myapp-worker", "myapp", "worker"),
            ],
            vec![],
            vec![],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let (inv, cfg) = (inv(INV_ONE_NODE), test_cfg());
        let m = resolve_logs_container(&runner, &inv, &cfg, "myapp", None, NameMatch::Exact)
            .await
            .unwrap();
        assert_eq!(m.container, "myapp");
        assert!(h.calls_of(Method::DockerContainerDetail).is_empty());
        inspect_of(&runner, &inv, &cfg, crate::caller::CallerRole::Admin, m)
            .await
            .unwrap();
        assert_eq!(h.calls_of(Method::DockerContainerDetail).len(), 1);
    }

    #[tokio::test]
    async fn a_helper_error_keeps_its_kind() {
        for kind in [ErrorKind::NotFound, ErrorKind::Denied] {
            let h = helper("app", vec![row("app", "app", "app")], vec![], vec![]);
            h.on::<DockerContainerDetail, _>(move |_| Err(HelperError::new(kind, "refused")));
            let runner = Nodes::new().up("nodea.host", h);
            let err = inspect(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                "app",
                None,
            )
            .await
            .unwrap_err();
            let kept = match kind {
                ErrorKind::NotFound => matches!(err, HlError::NotFound { .. }),
                _ => matches!(err, HlError::Denied { .. }),
            };
            assert!(kept, "{kind:?}: {err:?}");
        }
    }

    #[tokio::test]
    async fn an_unreachable_node_is_unreachable() {
        let runner = Nodes::new().down("nodea.host", "refused", "cause");
        let err = inspect(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            "svc",
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::Unreachable { .. }), "{err:?}");
    }

    #[test]
    fn the_env_path_is_in_the_labelled_working_dir() {
        let p = |labels: &[(&str, &str)]| {
            let labels: BTreeMap<String, String> = labels
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            project_env_path(&labels).map(|p| p.to_string())
        };
        let (proj, wd) = (PROJECT_LABEL, WORKING_DIR_LABEL);
        assert_eq!(
            p(&[(proj, "a"), (wd, "/srv/a")]).as_deref(),
            Some("/srv/a/.env")
        );
        // No project label, no working dir, an empty project, a relative or
        // possibly cut directory: no path.
        assert_eq!(p(&[(wd, "/srv/a")]), None);
        assert_eq!(p(&[(proj, "a")]), None);
        assert_eq!(p(&[(proj, ""), (wd, "/srv/a")]), None);
        assert_eq!(p(&[(proj, "a"), (wd, "srv/a")]), None);
        let long = format!("/{}", "d".repeat(DETAIL_VALUE_MAX));
        assert_eq!(p(&[(proj, "a"), (wd, &long)]), None);
    }
}
