//! What one compose run did to each container, and where each one stands now.
//!
//! Two sources, neither of which another actor on the node can pollute:
//!
//! - **Action**: the progress records of the `docker compose --progress json`
//!   process this run started ([`OutcomeFold`]). Compose names a container as
//!   `Container <name>` in a record's `id`; that prefix is the only
//!   discriminator the record offers, so ids with any other prefix (networks,
//!   volumes, images, pull layers) are ignored.
//! - **State now**: the helper (`docker.ps` for the project, then
//!   `docker.container_detail`), read after the run ([`attach_state`]). The
//!   container name from the progress record is only a key into the helper's
//!   own listing; the helper is sent the name it listed.
//!
//! The action word is compose's wording, not a documented contract, so it maps
//! to a closed enum ([`action_of`]) and anything unrecognised is
//! `ContainerAction::Unknown` with the raw words kept in `reported`.

use hlctrl_core::priv_client::proto::role::Role;
use std::collections::HashMap;

use hlctrl_core::discovery::ps_on_node;
use hlctrl_core::error::{HlError, envelope};
use hlctrl_core::ssh::SshRunner;
use hlctrl_priv::proto::docker_ops::{
    ContainerParams, ContainerRef, ContainerRow, DockerContainerDetail, PsFilter,
};
use hlctrl_priv::proto::types::ProjectName;

use crate::checker::check_project_with;
use crate::event::{
    Completion, ContainerAction, ContainerImageStatus, ContainerOutcome, ContainerState,
    ImageStatus,
};
use crate::model::{ComposeCmd, ComposeTarget};

/// The `id` prefix compose gives a container's progress records.
const CONTAINER_ID_PREFIX: &str = "Container ";

/// The `status` of a finished record, and of a failed one.
const STATUS_DONE: &str = "Done";
const STATUS_ERROR: &str = "Error";

#[derive(Default)]
struct Seen {
    /// Every distinct `text`, in the order reported.
    reported: Vec<String>,
    /// The distinct `text`s of records whose status was `Done`.
    done: Vec<String>,
    last_was_done: bool,
    errored: bool,
}

/// Folds a run's progress records into per-container outcomes.
#[derive(Default)]
pub(crate) struct OutcomeFold {
    order: Vec<String>,
    seen: HashMap<String, Seen>,
}

impl OutcomeFold {
    pub(crate) fn record(&mut self, id: &str, status: &str, text: &str) {
        let Some(name) = id
            .strip_prefix(CONTAINER_ID_PREFIX)
            .filter(|n| !n.is_empty())
        else {
            return;
        };
        if !self.seen.contains_key(name) {
            self.order.push(name.to_string());
        }
        let s = self.seen.entry(name.to_string()).or_default();
        push_distinct(&mut s.reported, text);
        if status == STATUS_DONE {
            push_distinct(&mut s.done, text);
        }
        s.last_was_done = status == STATUS_DONE;
        s.errored |= status == STATUS_ERROR;
    }

    /// The outcomes in the order compose first named each container, with no
    /// state yet.
    pub(crate) fn finish(mut self) -> Vec<ContainerOutcome> {
        self.order
            .into_iter()
            .filter_map(|name| {
                let s = self.seen.remove(&name)?;
                let completion = if s.errored {
                    Completion::Error
                } else if s.last_was_done {
                    Completion::Done
                } else {
                    Completion::Incomplete
                };
                Some(ContainerOutcome {
                    action: action_of(&s.done, &s.reported),
                    completion,
                    reported: s.reported,
                    name,
                    service: None,
                    state: None,
                    state_error: None,
                })
            })
            .collect()
    }
}

fn push_distinct(v: &mut Vec<String>, text: &str) {
    if !v.iter().any(|t| t == text) {
        v.push(text.to_string());
    }
}

/// The action a container's records add up to. `done` holds the words of its
/// finished records, `reported` all of its words: a recreate ends in
/// `Started` and a restart in `Started` too, so the last record cannot say
/// which it was.
pub(crate) fn action_of(done: &[String], reported: &[String]) -> ContainerAction {
    let did = |w: &str| done.iter().any(|t| t == w);
    let said = |w: &str| reported.iter().any(|t| t == w);
    if did("Removed") {
        ContainerAction::Removed
    } else if did("Recreated") {
        ContainerAction::Recreated
    } else if did("Created") {
        ContainerAction::Created
    } else if (said("Restarting") || said("Restarted")) && (did("Started") || did("Restarted")) {
        ContainerAction::Restarted
    } else if did("Started") {
        ContainerAction::Started
    } else if did("Stopped") {
        ContainerAction::Stopped
    } else if did("Killed") {
        ContainerAction::Killed
    } else if did("Running") {
        ContainerAction::Unchanged
    } else {
        ContainerAction::Unknown
    }
}

/// Attach each container's current state, read through the target node's
/// helper. A container the project no longer lists (removed) keeps no state.
/// A failed lookup is recorded on the entry (`state_error`) and never fails
/// the run: the compose operation already happened.
pub(crate) async fn attach_state(
    runner: &dyn SshRunner,
    target: &ComposeTarget,
    outcomes: &mut [ContainerOutcome],
) {
    if outcomes.is_empty() {
        return;
    }
    let Ok(project) = ProjectName::parse(&target.project) else {
        return;
    };
    let rows = match ps_on_node(
        runner,
        &target.ssh_host,
        &target.ssh_user,
        PsFilter::Project(project.clone()),
        true,
    )
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            let env = Box::new(envelope(&e));
            for o in outcomes.iter_mut() {
                o.state_error = Some(env.clone());
            }
            return;
        }
    };

    let client = runner.priv_client(&target.ssh_host, &target.ssh_user);
    let role = &target.caller.role_for([&project]);
    let lookups = outcomes.iter().map(|o| {
        let row = rows.iter().find(|r| r.name == o.name);
        let client = &client;
        async move {
            let row = row?;
            Some((row.service.clone(), state_of(client, role, row).await))
        }
    });
    let results = futures::future::join_all(lookups).await;
    for (o, r) in outcomes.iter_mut().zip(results) {
        match r {
            None => {}
            Some((service, Ok(state))) => {
                o.service = service;
                o.state = Some(state);
            }
            Some((service, Err(e))) => {
                o.service = service;
                o.state_error = Some(Box::new(envelope(&e)));
            }
        }
    }
}

/// A mutating run that named services and reported no container activity
/// is a success only when the project has a container of one of them (a
/// `stop` of services that are already stopped reports nothing). When none of
/// the named services has a container at all, nothing was acted on and the
/// run is [`HlError::NoMatchingContainers`]. Whole-project runs (no services
/// named) and `up`/`rebuild`/`pull`/`down`/`rmi` are never judged. A failed
/// lookup never turns a run into a failure.
pub(crate) async fn require_matching_containers(
    runner: &dyn SshRunner,
    target: &ComposeTarget,
    cmd: ComposeCmd,
    containers: &[ContainerOutcome],
) -> Result<(), HlError> {
    if target.services.is_empty() || !containers.is_empty() || !cmd.acts_on_named_containers() {
        return Ok(());
    }
    let Ok(project) = ProjectName::parse(&target.project) else {
        return Ok(());
    };
    let Ok(rows) = ps_on_node(
        runner,
        &target.ssh_host,
        &target.ssh_user,
        PsFilter::Project(project),
        true,
    )
    .await
    else {
        return Ok(());
    };
    let any = rows.iter().any(|r| {
        r.service
            .as_deref()
            .is_some_and(|s| target.services.iter().any(|n| n == s))
    });
    if any {
        Ok(())
    } else {
        Err(HlError::NoMatchingContainers {
            services: target.services.clone(),
        })
    }
}

async fn state_of(
    client: &hlctrl_core::priv_client::PrivClient,
    role: &Role,
    row: &ContainerRow,
) -> Result<ContainerState, HlError> {
    let container = ContainerRef::parse(&row.name).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })?;
    let d = client
        .call::<DockerContainerDetail>(&ContainerParams {
            container,
            role: role.clone(),
        })
        .await?;
    Ok(ContainerState {
        status: d.state.status,
        health: d.health.map(|h| h.status),
        exit_code: d.state.exit_code,
        restart_count: d.state.restart_count,
        started_at: d.state.started_at,
    })
}

/// For a `pull`: which of the target's running containers `up -d` would now
/// recreate onto a newer local image. It is the state after the pull
/// (`checker::check_project` without the registry step), not a record of what
/// the pull changed. Scoped to the target's `services` when it names some. A
/// failed check never fails the run: it is recorded on the result.
pub(crate) async fn image_status(runner: &dyn SshRunner, target: &ComposeTarget) -> ImageStatus {
    let checked = match check_project_with(runner, target, None).await {
        Ok(c) => c,
        Err(e) => {
            return ImageStatus {
                containers: Vec::new(),
                error: Some(Box::new(envelope(&e))),
            };
        }
    };
    let mut containers: Vec<ContainerImageStatus> = checked
        .checks
        .into_iter()
        .map(|c| ContainerImageStatus {
            name: c.container_name,
            service: c.service,
            stale: Some(c.is_stale),
            error: None,
        })
        .collect();
    containers.extend(checked.errors.into_iter().map(|e| ContainerImageStatus {
        name: e.container,
        service: e.service,
        stale: None,
        error: Some(Box::new(envelope(&e.source))),
    }));
    containers.sort_by(|a, b| a.name.cmp(&b.name));
    ImageStatus {
        containers,
        error: None,
    }
}

/// The body of a successful compose run's changelog entry
/// (`hlctrl_core::changelog::log_compose`), the one both the CLI and the MCP
/// server write: the project and node, the services the run was limited to
/// (`services`, when it was), and a table of what the run did to each
/// container (its closed `action` value, `completion` when not `done`) and
/// the state the node reports for it afterwards.
///
/// Only the closed values and the helper-read state go in: never compose's
/// own words (`reported`), its output, an environment or a secret.
pub fn changelog_body(result: &crate::event::ComposeResult, services: &[String]) -> String {
    let mut body = format!(
        "Project {} on {}.\n",
        code(&result.project),
        code(&result.node)
    );
    if !services.is_empty() {
        let names: Vec<String> = services.iter().map(|s| code(s)).collect();
        body.push_str(&format!("\nServices: {}.\n", names.join(", ")));
    }
    if result.containers.is_empty() {
        body.push_str("\nNo container was reported.\n");
        return body;
    }
    body.push_str("\n| container | service | action | state |\n|---|---|---|---|\n");
    for c in &result.containers {
        let mut action = word(c.action);
        if c.completion != Completion::Done {
            action = format!("{action} ({})", word(c.completion));
        }
        let state = match (&c.state, &c.state_error) {
            (Some(s), _) => state_cell(s),
            (None, Some(_)) => "unknown".to_string(),
            (None, None) => "gone".to_string(),
        };
        body.push_str(&format!(
            "| {} | {} | {action} | {} |\n",
            code(&c.name),
            c.service.as_deref().map(code).unwrap_or_default(),
            cell(&state),
        ));
    }
    body
}

/// A closed enum value's serialized word (`recreated`, `incomplete`).
fn word(v: impl serde::Serialize) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// A container's state after the run: docker's status, its health when it
/// has a healthcheck, and the exit code of one that is not running.
fn state_cell(s: &ContainerState) -> String {
    let mut out = s.status.clone();
    if let Some(h) = &s.health {
        out = format!("{out}, {h}");
    }
    if s.status != "running" {
        out = format!("{out}, exit {}", s.exit_code);
    }
    out
}

/// `s` as text in a table cell: a `|` escaped, a line ending flattened to a
/// space, so a value from the node can neither end the cell nor the row.
fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// `s` as a code span in a table cell or a line; a backtick in it (no name
/// docker or compose accepts has one) is replaced, so the span cannot end
/// early.
fn code(s: &str) -> String {
    format!("`{}`", cell(&s.replace('`', "'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fold(records: &[(&str, &str, &str)]) -> Vec<ContainerOutcome> {
        let mut f = OutcomeFold::default();
        for (id, status, text) in records {
            f.record(id, status, text);
        }
        f.finish()
    }

    fn words(w: &[&str]) -> Vec<String> {
        w.iter().map(|s| s.to_string()).collect()
    }

    fn result_with(containers: Vec<ContainerOutcome>) -> crate::event::ComposeResult {
        crate::event::ComposeResult {
            key: "box4/myapp".into(),
            node: "box4".into(),
            project: "myapp".into(),
            success: true,
            exit_code: 0,
            stdout: "compose said things".into(),
            stderr: String::new(),
            duration_ms: 1,
            containers,
            image_status: None,
            lock_busy: false,
            lock_failed: false,
            stage: None,
            dropped_lines: 0,
            without_profiles: false,
            error: None,
        }
    }

    /// The body names the project, node, narrowed services and each
    /// container's action and state, never compose's own words or output,
    /// and is Markdown the changelog's fixer leaves alone.
    #[test]
    fn the_changelog_body_names_the_project_and_each_containers_outcome() {
        let running = ContainerState {
            status: "running".into(),
            health: Some("healthy".into()),
            exit_code: 0,
            restart_count: 0,
            started_at: "2026-11-22T10:00:00Z".into(),
        };
        let result = result_with(vec![
            ContainerOutcome {
                name: "myapp-web-1".into(),
                service: Some("web".into()),
                action: ContainerAction::Recreated,
                completion: Completion::Done,
                reported: words(&["Recreate", "secret words"]),
                state: Some(running),
                state_error: None,
            },
            ContainerOutcome {
                name: "myapp-db|1".into(),
                service: None,
                action: ContainerAction::Started,
                completion: Completion::Incomplete,
                reported: vec![],
                state: None,
                state_error: Some(Box::new(serde_json::json!({"error": "unreachable"}))),
            },
        ]);
        let body = changelog_body(&result, &words(&["web"]));
        assert_eq!(
            body,
            "Project `myapp` on `box4`.\n\nServices: `web`.\n\n\
             | container | service | action | state |\n|---|---|---|---|\n\
             | `myapp-web-1` | `web` | recreated | running, healthy |\n\
             | `myapp-db\\|1` |  | started (incomplete) | unknown |\n"
        );
        assert!(!body.contains("secret words") && !body.contains("compose said"));
        let entry = format!(
            "---\ndate: 2026-11-22\nsummary: deploy\nnodes: [box4]\ntags: [docker, up]\n---\n\n{body}"
        );
        let fixed = hlctrl_core::changelog::mdfix::fix(&entry).expect("fixes");
        assert!(fixed.rules_applied.is_empty(), "{:?}", fixed.rules_applied);

        let empty = changelog_body(&result_with(vec![]), &[]);
        assert_eq!(
            empty,
            "Project `myapp` on `box4`.\n\nNo container was reported.\n"
        );
    }

    #[test]
    fn action_is_read_from_the_whole_set_of_records_not_the_last_one() {
        // Compose's real wording. A recreate and a plain start both
        // end in `Started`.
        let cases: [(&[&str], &[&str], ContainerAction); 10] = [
            (
                &["Created", "Started"],
                &["Creating", "Created", "Starting", "Started"],
                ContainerAction::Created,
            ),
            (
                &["Recreated", "Started"],
                &["Recreate", "Recreated", "Starting", "Started"],
                ContainerAction::Recreated,
            ),
            (
                &["Started"],
                &["Restarting", "Started"],
                ContainerAction::Restarted,
            ),
            (
                &["Started"],
                &["Starting", "Started"],
                ContainerAction::Started,
            ),
            (
                &["Stopped"],
                &["Stopping", "Stopped"],
                ContainerAction::Stopped,
            ),
            (
                &["Stopped", "Removed"],
                &["Stopping", "Stopped", "Removing", "Removed"],
                ContainerAction::Removed,
            ),
            (
                &["Removed"],
                &["Removing", "Removed"],
                ContainerAction::Removed,
            ),
            (&["Running"], &["Running"], ContainerAction::Unchanged),
            (&["Killed"], &["Killing", "Killed"], ContainerAction::Killed),
            (
                &["Healthy"],
                &["Waiting", "Healthy"],
                ContainerAction::Unknown,
            ),
        ];
        for (done, reported, want) in cases {
            assert_eq!(
                action_of(&words(done), &words(reported)),
                want,
                "{reported:?}"
            );
        }
    }

    #[test]
    fn only_container_ids_are_folded() {
        let out = fold(&[
            ("Network app_default", "Done", "Created"),
            ("Volume app_data", "Done", "Created"),
            ("Image alpine", "Done", "Pulled"),
            ("7b229517ed22", "Done", "Pull complete"),
            ("Container ", "Done", "Started"),
            ("container-1", "Done", "Started"),
        ]);
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn a_start_that_never_finished_is_incomplete() {
        let out = fold(&[
            ("Container app-web-1", "Working", "Creating"),
            ("Container app-web-1", "Done", "Created"),
            ("Container app-web-1", "Working", "Starting"),
        ]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].action, ContainerAction::Created);
        assert_eq!(out[0].completion, Completion::Incomplete);
    }

    #[test]
    fn an_error_record_marks_the_container() {
        let out = fold(&[
            ("Container app-web-1", "Working", "Starting"),
            ("Container app-web-1", "Error", "Error"),
        ]);
        assert_eq!(out[0].completion, Completion::Error);
    }

    #[test]
    fn unrecognised_wording_is_unknown_and_keeps_the_raw_words() {
        let out = fold(&[
            ("Container app-web-1", "Working", "Frobnicating"),
            ("Container app-web-1", "Done", "Frobnicated"),
        ]);
        assert_eq!(out[0].action, ContainerAction::Unknown);
        assert_eq!(out[0].completion, Completion::Done);
        assert_eq!(out[0].reported, ["Frobnicating", "Frobnicated"]);
        assert!(!out[0].action.is_change());
    }

    #[test]
    fn containers_keep_the_order_compose_first_named_them() {
        let out = fold(&[
            ("Container b", "Done", "Running"),
            ("Container a", "Done", "Running"),
            ("Container b", "Done", "Running"),
        ]);
        let names: Vec<_> = out.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["b", "a"]);
        assert_eq!(out[0].reported, ["Running"], "words are distinct");
    }
}
