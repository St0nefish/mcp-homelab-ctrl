//! Project and service lifecycles: create, teardown, rename and route a
//! compose project, add a service to one or take one out ([`service`]), and read a node's
//! drift. Shared by the MCP tools (`homelab_project_*`, `homelab_service_*`,
//! `homelab_drift`) and their `hlctrl` twins.
//!
//! Every lifecycle is plan-then-execute:
//!
//! - **plan** (`plan_*`) does every read and dry run, including every check
//!   that could stop the run. A refusal at plan time changes nothing. The
//!   plan lists its steps ([`PlannedStep`]) for the one approval prompt
//!   ([`judge::LifecycleJudge`]).
//! - **execute** runs the steps in order through a [`Run`], which keeps the
//!   step journal: each step ends `done`, `skipped` (already in place, with
//!   why), `failed` or `not_run`. The run stops at the first failure; a
//!   reversible step undone after it is `compensated`. Every step checks its
//!   own end state first, so re-running the same call finishes a partial
//!   run.
//!
//! A partial run is [`HlError::Lifecycle`]: the whole [`Journal`] with the
//! typed cause of the step that failed, never just a sentence. Its code is
//! `lifecycle_incomplete`.
//!
//! Modules: [`compose_step`] (the compose verbs, which live in
//! `hlctrl-compose`), [`judge`] (the approval), [`scan`] (what depends on a
//! project), [`rp`] (the traefik network edit), and one per lifecycle.

pub mod compose_step;
pub mod create;
pub mod ctx;
pub mod drift;
pub mod judge;
#[cfg(any(test, feature = "test-support"))]
pub mod lab;
#[cfg(test)]
mod lab_tests;
pub mod network_users;
mod orphan;
pub mod rename;
pub mod route;
pub mod rp;
pub mod scaffold;
pub mod scan;
pub mod service;
#[cfg(test)]
mod service_tests;
pub mod service_update;
#[cfg(test)]
mod service_update_tests;
pub mod storage;
pub mod teardown;
#[cfg(test)]
pub(crate) mod testing;

use std::future::Future;

use serde::Serialize;
use serde_json::{Value, json};

use crate::error::{HlError, Result};

/// Which lifecycle a journal is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    Create,
    Teardown,
    Rename,
    Route,
    /// A service added to a project ([`service`]).
    ServiceCreate,
    /// A service taken out of a project ([`service`]).
    ServiceRemove,
    /// A service changed in place ([`service_update`]).
    ServiceUpdate,
}

impl Lifecycle {
    /// Every lifecycle.
    pub const ALL: [Lifecycle; 7] = [
        Lifecycle::Create,
        Lifecycle::Teardown,
        Lifecycle::Rename,
        Lifecycle::Route,
        Lifecycle::ServiceCreate,
        Lifecycle::ServiceRemove,
        Lifecycle::ServiceUpdate,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Lifecycle::Create => "create",
            Lifecycle::Teardown => "teardown",
            Lifecycle::Rename => "rename",
            Lifecycle::Route => "route",
            Lifecycle::ServiceCreate => "service_create",
            Lifecycle::ServiceRemove => "service_remove",
            Lifecycle::ServiceUpdate => "service_update",
        }
    }

    /// The changelog and lock-holder op (`project.create`, ...).
    pub const fn op(self) -> &'static str {
        match self {
            Lifecycle::Create => "project.create",
            Lifecycle::Teardown => "project.teardown",
            Lifecycle::Rename => "project.rename",
            Lifecycle::Route => "project.route",
            Lifecycle::ServiceCreate => service::CREATE_OP,
            Lifecycle::ServiceRemove => service::REMOVE_OP,
            Lifecycle::ServiceUpdate => service_update::UPDATE_OP,
        }
    }
}

/// How a step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Done,
    /// Already in place, or not needed: `detail.why` says which.
    Skipped,
    Failed,
    /// A step after the one that failed, or of a plan that was not run.
    NotRun,
    /// Done, then undone after a later step failed.
    Compensated,
}

/// How a lifecycle call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A preflight: nothing ran.
    Planned,
    Complete,
    /// A step failed: the journal says what ran.
    Partial,
}

/// One step of a plan: its stable id and what it does, in words the
/// approval prompt shows. The words hold only stable names (datasets,
/// networks, paths, services), never counts or sizes, so a replayed
/// approval digests the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedStep {
    pub id: String,
    pub action: String,
}

impl PlannedStep {
    pub fn new(id: &str, action: impl Into<String>) -> Self {
        Self {
            id: id.to_string(),
            action: action.into(),
        }
    }
}

/// One step of a journal.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    pub id: String,
    pub action: String,
    pub status: StepStatus,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub detail: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

/// Something the call could not or would not do, for the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeftItem {
    pub kind: String,
    #[serde(rename = "where")]
    pub where_: String,
    pub what: String,
    pub why: String,
    /// The structured error behind `why` ([`crate::error::envelope`]), when
    /// a failure left the item.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

impl LeftItem {
    pub fn new(kind: &str, where_: impl Into<String>, what: impl Into<String>, why: &str) -> Self {
        Self {
            kind: kind.to_string(),
            where_: where_.into(),
            what: what.into(),
            why: why.to_string(),
            error: None,
        }
    }

    /// The item with the structured error that left it.
    #[must_use]
    pub fn with_error(mut self, error: Value) -> Self {
        self.error = Some(error);
        self
    }
}

/// Something that depends on the project, found by a preflight
/// ([`scan::dependents`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dependent {
    /// `host_reference`, `foreign_attachment`, `external_network_consumer`,
    /// `bind_into_project`, `named_volume`, `policy_entry`,
    /// `sanoid_section`, `replica`.
    pub kind: String,
    #[serde(rename = "where")]
    pub where_: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    pub text: String,
    /// A stable id (`ref-1`, ...): what `fix_references` names.
    pub id: String,
    /// Whether a rename can rewrite it (a literal path in a file the tools
    /// may edit).
    pub fixable: bool,
}

/// One thing a service removal takes, keeps or would take
/// ([`service::remove`]): its kind (`container`, `bind_dir`, `bind_file`,
/// `env_file`, `config_file`, `dataset`, `subvolume`, `volume`, `network`,
/// `env_key`, `secret`, `config`, `fragment`), its name as the project names
/// it, and why it is kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemovalItem {
    pub kind: String,
    pub name: String,
    /// The path, docker name or dataset it is on the node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Its removal cannot be undone (no snapshot holds it).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub irreversible: bool,
    /// Why it is kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// The other services that use it (a kept item).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shared_with: Vec<String>,
}

impl RemovalItem {
    pub fn new(kind: &str, name: impl Into<String>) -> Self {
        Self {
            kind: kind.to_string(),
            name: name.into(),
            detail: None,
            irreversible: false,
            why: None,
            shared_with: Vec::new(),
        }
    }

    pub fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = Some(d.into());
        self
    }

    pub fn irreversible(mut self, yes: bool) -> Self {
        self.irreversible = yes;
        self
    }

    pub fn why(mut self, w: impl Into<String>) -> Self {
        self.why = Some(w.into());
        self
    }

    pub fn shared(mut self, with: Vec<String>) -> Self {
        self.shared_with = with;
        self
    }
}

/// What a lifecycle call did, step by step: the result of every lifecycle
/// tool and command.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Journal {
    pub lifecycle: Lifecycle,
    pub node: String,
    pub project: String,
    pub outcome: Outcome,
    /// [`run_id`]: how the call's changelog entry is found after the
    /// response was lost.
    pub run_id: String,
    pub steps: Vec<Step>,
    pub dependents: Vec<Dependent>,
    pub left_for_you: Vec<LeftItem>,
    pub warnings: Vec<String>,
    /// A service removal's items: what it removes (a preflight: would
    /// remove), and what it keeps and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<RemovalItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub kept: Vec<RemovalItem>,
    /// A preflight's digest of what the call would do (its steps and the
    /// text it would write), for the service lifecycles.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_digest: Option<String>,
    /// What the node holds once the run ended (a service lifecycle's
    /// `verify` step): read back, not assumed.
    #[serde(skip_serializing_if = "Value::is_null")]
    pub post_state: Value,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub changelog: Value,
}

impl Journal {
    /// The journal of a plan that has not run: every step `not_run`.
    pub fn planned(lifecycle: Lifecycle, node: &str, project: &str, steps: &[PlannedStep]) -> Self {
        Self {
            lifecycle,
            node: node.to_string(),
            project: project.to_string(),
            outcome: Outcome::Planned,
            run_id: run_id(),
            steps: steps
                .iter()
                .map(|s| Step {
                    id: s.id.clone(),
                    action: s.action.clone(),
                    status: StepStatus::NotRun,
                    detail: Value::Null,
                    error: None,
                })
                .collect(),
            dependents: Vec::new(),
            left_for_you: Vec::new(),
            warnings: Vec::new(),
            removed: Vec::new(),
            kept: Vec::new(),
            plan_digest: None,
            post_state: Value::Null,
            changelog: Value::Null,
        }
    }

    /// The journal as the tool's result.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// The step `id`.
    pub fn step(&self, id: &str) -> Option<&Step> {
        self.steps.iter().find(|s| s.id == id)
    }

    fn step_mut(&mut self, id: &str) -> Option<&mut Step> {
        self.steps.iter_mut().find(|s| s.id == id)
    }

    /// The journal on lines, for a terminal: one per step, then what is
    /// left.
    pub fn render(&self) -> String {
        let mut out = format!(
            "{} {} on {}: {:?} (run {})\n",
            self.lifecycle.as_str(),
            self.project,
            self.node,
            self.outcome,
            self.run_id
        )
        .to_lowercase();
        for (i, s) in self.steps.iter().enumerate() {
            let status = serde_json::to_value(s.status)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            out.push_str(&format!("{:>3}. [{status}] {}", i + 1, s.action));
            if let Some(why) = s.detail.get("why").and_then(Value::as_str) {
                out.push_str(&format!(" ({why})"));
            }
            // What the run found that the step's own text does not say.
            if let Some(note) = s.detail.get("note").and_then(Value::as_str)
                && !s.action.contains(note)
            {
                out.push_str(&format!("\n       note: {note}"));
            }
            if let Some(e) = &s.error {
                out.push_str(&format!(
                    "\n       error: {}",
                    e.get("message").and_then(Value::as_str).unwrap_or("")
                ));
            }
            out.push('\n');
        }
        if !self.dependents.is_empty() {
            out.push_str("dependents:\n");
            for d in &self.dependents {
                let line = d.line.map(|l| format!(":{l}")).unwrap_or_default();
                out.push_str(&format!(
                    "  [{}] {} {}{line}: {}\n",
                    d.id, d.kind, d.where_, d.text
                ));
            }
        }
        for (title, items) in [("removes", &self.removed), ("kept", &self.kept)] {
            if items.is_empty() {
                continue;
            }
            out.push_str(&format!("{title}:\n"));
            for i in items {
                let detail = i
                    .detail
                    .as_ref()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default();
                let mut tail = String::new();
                if i.irreversible {
                    tail.push_str(" [irreversible]");
                }
                if !i.shared_with.is_empty() {
                    tail.push_str(&format!(" shared with {}", i.shared_with.join(", ")));
                }
                if let Some(w) = &i.why {
                    tail.push_str(&format!(" — {w}"));
                }
                out.push_str(&format!("  - {} {}{detail}{tail}\n", i.kind, i.name));
            }
        }
        if !self.left_for_you.is_empty() {
            out.push_str("left for you:\n");
            for l in &self.left_for_you {
                out.push_str(&format!(
                    "  - {} ({}): {} — {}\n",
                    l.kind, l.where_, l.what, l.why
                ));
            }
        }
        for w in &self.warnings {
            out.push_str(&format!("warning: {w}\n"));
        }
        out
    }
}

/// `lc-YYYYMMDD-HHMMSS-xxxx`: findable in the changelog when a client lost
/// the response (a traefik restart on the server's own node cuts it). The
/// call's changelog entry opens its body with [`run_line`], and
/// `changelog_show` (`homelab_changelog_list` with `id`, `hlctrl changelog
/// show`) finds the entry, and with it the journal's steps, errors, warnings
/// and what was removed, kept and left, by this id. No entry exists for a call
/// that wrote none (`changelog: false`, or a policy that suppresses it) and
/// for a preflight.
pub fn run_id() -> String {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    format!(
        "lc-{}-{:02x}{:02x}",
        jiff::Timestamp::now().strftime("%Y%m%d-%H%M%S"),
        b[0],
        b[1]
    )
}

/// Whether `s` is exactly the shape [`run_id`] makes: `lc-`, eight digits,
/// `-`, six digits, `-`, four lowercase hex digits. Nothing else is read as a
/// run id (and nothing is ever used as a pattern).
pub fn is_run_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 23
        && s.starts_with("lc-")
        && b[3..11].iter().all(u8::is_ascii_digit)
        && b[11] == b'-'
        && b[12..18].iter().all(u8::is_ascii_digit)
        && b[18] == b'-'
        && b[19..]
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// The first line of a lifecycle changelog entry's body, naming the run
/// `run_id`. The one place its text is decided: the entry is written with it
/// and found by it.
pub fn run_line(run_id: &str) -> String {
    format!("Run `{run_id}`.")
}

/// How a step ended, as the step's future returns it.
#[derive(Debug, Clone, PartialEq)]
pub enum StepEnd {
    Done(Value),
    /// Already in place, or not needed.
    Skipped(String),
    /// Not done, because a failure that the call reports instead of raising
    /// stopped it: `why` in words, `error` the failure's
    /// [`crate::error::envelope`], both in the step's detail.
    SkippedByError {
        why: String,
        error: Value,
    },
}

impl StepEnd {
    pub fn done() -> Self {
        StepEnd::Done(Value::Null)
    }
}

/// A run of a plan's steps into its journal: [`step`](Self::step) runs one
/// unless an earlier one failed, [`finish`](Self::finish) ends the call.
pub struct Run {
    journal: Journal,
    cause: Option<HlError>,
}

impl Run {
    pub fn new(mut journal: Journal) -> Self {
        journal.outcome = Outcome::Complete;
        Self {
            journal,
            cause: None,
        }
    }

    /// Whether a step failed.
    pub fn failed(&self) -> bool {
        self.cause.is_some()
    }

    pub fn journal_mut(&mut self) -> &mut Journal {
        &mut self.journal
    }

    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    /// Run step `id` (one of the plan's), unless a step failed before: the
    /// future is then never polled, so it changes nothing.
    pub async fn step(&mut self, id: &str, fut: impl Future<Output = Result<StepEnd>>) {
        if self.cause.is_some() {
            return;
        }
        let ended = fut.await;
        let Some(step) = self.journal.step_mut(id) else {
            return;
        };
        match ended {
            Ok(StepEnd::Done(detail)) => {
                step.status = StepStatus::Done;
                step.detail = detail;
            }
            Ok(StepEnd::Skipped(why)) => {
                step.status = StepStatus::Skipped;
                step.detail = json!({ "why": why });
            }
            Ok(StepEnd::SkippedByError { why, error }) => {
                step.status = StepStatus::Skipped;
                step.detail = json!({ "why": why, "error": error });
            }
            Err(e) => {
                step.status = StepStatus::Failed;
                step.error = Some(crate::error::envelope(&e));
                self.journal.outcome = Outcome::Partial;
                self.cause = Some(e);
            }
        }
    }

    /// Mark step `id`, done earlier, as undone.
    pub fn compensated(&mut self, id: &str, detail: Value) {
        if let Some(s) = self.journal.step_mut(id) {
            s.status = StepStatus::Compensated;
            if !detail.is_null() {
                s.detail = detail;
            }
        }
    }

    pub fn left(&mut self, item: LeftItem) {
        self.journal.left_for_you.push(item);
    }

    pub fn warn(&mut self, w: impl Into<String>) {
        self.journal.warnings.push(w.into());
    }

    /// The journal, or [`HlError::Lifecycle`] when a step failed.
    ///
    /// # Errors
    ///
    /// [`HlError::Lifecycle`], holding the journal and the failed step's
    /// cause.
    pub fn finish(self) -> Result<Journal> {
        match self.cause {
            None => Ok(self.journal),
            Some(source) => Err(HlError::Lifecycle(Box::new(LifecycleError {
                journal: self.journal,
                source,
            }))),
        }
    }
}

/// A lifecycle that stopped at a failed step: the journal (what ran, what
/// did not, what is left), and the step's typed cause.
#[derive(Debug, thiserror::Error)]
#[error(
    "{} of {} on {} stopped at a failed step ({source}); the journal says what ran and what is left. Re-run the same call to finish it",
    journal.lifecycle.as_str(), journal.project, journal.node
)]
pub struct LifecycleError {
    pub journal: Journal,
    #[source]
    pub source: HlError,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Vec<PlannedStep> {
        vec![
            PlannedStep::new("a", "first"),
            PlannedStep::new("b", "second"),
            PlannedStep::new("c", "third"),
        ]
    }

    #[tokio::test]
    async fn a_failed_step_stops_the_run_and_keeps_the_journal() {
        let mut run = Run::new(Journal::planned(Lifecycle::Teardown, "n", "p", &plan()));
        let mut polled = false;
        run.step("a", async { Ok(StepEnd::Skipped("there".into())) })
            .await;
        run.step("b", async {
            Err(HlError::InvalidInput {
                message: "boom".into(),
            })
        })
        .await;
        run.step("c", async {
            polled = true;
            Ok(StepEnd::done())
        })
        .await;
        assert!(!polled, "a step after a failure is never polled");
        let err = run.finish().unwrap_err();
        let HlError::Lifecycle(l) = &err else {
            panic!("{err:?}")
        };
        let st: Vec<StepStatus> = l.journal.steps.iter().map(|s| s.status).collect();
        assert_eq!(
            st,
            [StepStatus::Skipped, StepStatus::Failed, StepStatus::NotRun]
        );
        assert_eq!(l.journal.outcome, Outcome::Partial);
        let body = crate::error::envelope(&err);
        assert_eq!(body["error"], "lifecycle_incomplete");
        assert_eq!(body["data"]["steps"][1]["error"]["error"], "invalid_input");
        assert_eq!(body["cause"]["error"], "invalid_input");
    }

    #[tokio::test]
    async fn a_complete_run_is_its_journal() {
        let mut run = Run::new(Journal::planned(Lifecycle::Create, "n", "p", &plan()));
        for id in ["a", "b", "c"] {
            run.step(id, async { Ok(StepEnd::Done(json!({"x": 1}))) })
                .await;
        }
        run.compensated("a", Value::Null);
        let j = run.finish().unwrap();
        assert_eq!(j.outcome, Outcome::Complete);
        assert_eq!(j.steps[0].status, StepStatus::Compensated);
        let v = j.to_value();
        assert_eq!(v["lifecycle"], "create");
        assert!(v["run_id"].as_str().unwrap().starts_with("lc-"));
        assert!(j.render().contains("[done] second"));
    }
}
