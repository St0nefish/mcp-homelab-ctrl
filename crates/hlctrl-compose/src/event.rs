//! The streaming protocol between the compose engine and its consumers
//! (TUI, headless printer, JSON output). This is the canonical seam.

use serde::{Deserialize, Serialize};

/// Terminal result of one compose operation against one target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ComposeResult {
    /// Stable target identity: "<node>/<project>".
    pub key: String,
    pub node: String,
    pub project: String,
    pub success: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    /// The containers compose reported on during this run, each with what the
    /// run did to it and its state afterwards. Empty when compose reported no
    /// container activity (`rm` of nothing, `pull`).
    #[serde(default)]
    pub containers: Vec<ContainerOutcome>,
    /// For `pull` only: which containers `up -d` would now recreate onto a
    /// newer local image. `None` for every other verb.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_status: Option<ImageStatus>,
    /// True when the deploy mutex was held by another operation at acquire time.
    /// Distinct from any other SSH/infrastructure error during lock acquisition.
    #[serde(default)]
    pub lock_busy: bool,
    /// True when the helper could not take the project lock for a reason
    /// other than another holder (`lock_violation`). Mutually exclusive with
    /// `lock_busy`: that one means "someone else holds it", this one means
    /// "the lock could not be taken". Nothing else sets it: a node that was
    /// not reached, a helper that is not there, a refused or unknown project
    /// is a call failure with its own code in `error`.
    #[serde(default)]
    pub lock_failed: bool,
    /// Set when the `compose.run` call failed before compose produced an
    /// exit status: the call's error in the standard error envelope
    /// (`hlctrl_core::error::envelope`) — `{"error": "<code>", "message",
    /// ...}` with the code (`unreachable`, `locked`, `denied`, `not_found`,
    /// `helper` with its `kind`, ...) and the error's own fields. `stderr`
    /// then holds the same failure as text, and is hlctrl's own diagnostic,
    /// never compose output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Box<serde_json::Value>>,
    /// Which step of a two-step run this result is about: `build` when the
    /// run's separate `docker compose build` was the step that failed (the
    /// `up` never ran), `up` when the build succeeded and the result is the
    /// `up`'s. Absent for a run that has no separate build, which is every
    /// run but a `rebuild` with build options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<ComposeStage>,
    /// How many lines of output were dropped from `stdout` and `stderr`
    /// together: each keeps only its last [`OUTPUT_TAIL_LINES`] lines. Zero
    /// when nothing was dropped.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dropped_lines: u64,
    /// An `rmi` ran without every profile, so it may have left containers and
    /// images behind (the helper said `RMI_WITHOUT_PROFILES`). Kept whatever
    /// the tail dropped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub without_profiles: bool,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// How many lines of each of stdout and stderr a [`ComposeResult`] retains
/// (the last ones; the live `RunEvent` stream carries every line).
pub const OUTPUT_TAIL_LINES: usize = 2000;

/// The step of a two-step compose run ([`ComposeResult::stage`]).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ComposeStage {
    /// `docker compose build`.
    Build,
    /// The verb itself (`up -d --build` for a `rebuild`).
    Up,
}

impl ComposeStage {
    pub fn as_str(self) -> &'static str {
        match self {
            ComposeStage::Build => "build",
            ComposeStage::Up => "up",
        }
    }
}

impl ComposeResult {
    /// How many containers the run changed: created, recreated, started,
    /// restarted, stopped or removed. Containers it left running, and ones
    /// whose action compose did not say, are not counted.
    pub fn containers_changed(&self) -> usize {
        self.containers
            .iter()
            .filter(|c| c.action.is_change())
            .count()
    }
}

/// The running containers of a project (or the named services of it) and
/// whether each is behind the local image for the reference it was created
/// with: the answer to "if I `up -d` now, which containers would end up on a
/// new image?". It is the state *now*, not
/// what a pull changed: a container already behind before the pull is stale
/// too. A container that is not running is not listed (`up` would start it on
/// the local image), and only image-driven recreation is covered, not
/// recreation for a config change.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ImageStatus {
    pub containers: Vec<ContainerImageStatus>,
    /// Set when the project's containers could not be listed at all (the
    /// call's error in the standard envelope); `containers` is then empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Box<serde_json::Value>>,
}

/// One running container's image state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerImageStatus {
    pub name: String,
    pub service: String,
    /// `true`: it runs an older image than the local one, and `up -d` would
    /// recreate it. `false`: current. Absent when its check failed (`error`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
    /// The failed check in the standard error envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Box<serde_json::Value>>,
}

/// What a compose run did to one container, derived from the set of progress
/// records compose reported for it (`outcome::action_of`). `Unknown` means
/// compose's wording was not recognised; `ContainerOutcome::reported` then
/// holds the raw words.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerAction {
    Created,
    Recreated,
    Restarted,
    Started,
    Stopped,
    Removed,
    /// Sent a signal by `kill`. Whether it still runs (a signal it handles,
    /// `STOP`, `CONT`) is the outcome's `state`.
    Killed,
    /// Already running; compose left it alone.
    Unchanged,
    Unknown,
}

impl ContainerAction {
    pub fn is_change(self) -> bool {
        !matches!(self, Self::Unchanged | Self::Unknown)
    }
}

/// Whether compose finished what it began on a container.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    /// The container's last record was `Done`.
    Done,
    /// Compose began a step it never finished (a start that failed).
    Incomplete,
    /// Compose marked a record for it `Error`.
    Error,
}

/// A container's state after the run, from the helper (`docker.container_detail`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerState {
    /// `running`, `exited`, `restarting`, ... as docker reports it.
    pub status: String,
    /// `starting`, `healthy` or `unhealthy`; absent without a healthcheck.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
    pub exit_code: i64,
    /// Docker's restart-policy counter, not compose restarts.
    pub restart_count: u64,
    /// RFC 3339, as docker reports it.
    pub started_at: String,
}

/// One container compose reported on during a run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerOutcome {
    pub name: String,
    /// The compose service, from the container's label; absent when the
    /// container no longer exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub action: ContainerAction,
    pub completion: Completion,
    /// Compose's own words for this container (progress `text`), distinct and
    /// in the order reported. Evidence for `action`, and the only record of
    /// it when it is `unknown`.
    pub reported: Vec<String>,
    /// Absent when the container no longer exists (removed) or the lookup
    /// failed (`state_error`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<ContainerState>,
    /// The failed state lookup in the standard error envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_error: Option<Box<serde_json::Value>>,
}

/// Live events emitted as the engine runs. Consumers match work by `key`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RunEvent {
    /// Work began; `slot` is a presentation hint for TUI panel routing.
    Started {
        key: String,
        node: String,
        project: String,
        slot: usize,
    },
    /// Blocked on dependencies, not yet started.
    Waiting { key: String },
    /// Skipped (e.g. a dependency failed); `reason` is human-readable.
    Skipped { key: String, reason: String },
    /// One line of raw output.
    Output {
        key: String,
        line: String,
        is_stderr: bool,
    },
    /// Parsed `docker compose --progress json` progress record.
    Progress {
        key: String,
        id: String,
        parent_id: Option<String>,
        status: String,
        text: String,
        current: Option<u64>,
        total: Option<u64>,
        percent: Option<u8>,
    },
    /// Work finished.
    Completed { result: ComposeResult },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_result(key: &str) -> ComposeResult {
        ComposeResult {
            key: key.to_string(),
            node: "box4".to_string(),
            project: "myapp".to_string(),
            success: true,
            exit_code: 0,
            stdout: "done\n".to_string(),
            stderr: String::new(),
            duration_ms: 1234,
            containers: Vec::new(),
            image_status: None,
            lock_busy: false,
            lock_failed: false,
            stage: None,
            dropped_lines: 0,
            without_profiles: false,
            error: None,
        }
    }

    #[test]
    fn run_event_completed_serde_round_trip() {
        let ev = RunEvent::Completed {
            result: make_result("box4/myapp"),
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        let back: RunEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(ev, back);
    }

    #[test]
    fn run_event_completed_has_event_tag() {
        let ev = RunEvent::Completed {
            result: make_result("box4/myapp"),
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        // The #[serde(tag = "event")] shape must produce {"event":"completed",...}
        assert!(
            json.contains(r#""event":"completed""#),
            "expected event:completed tag; got: {json}"
        );
    }

    #[test]
    fn run_event_progress_serde_round_trip() {
        let ev = RunEvent::Progress {
            key: "box4/myapp".to_string(),
            id: "sha256:abc".to_string(),
            parent_id: Some("sha256:parent".to_string()),
            status: "Pulling".to_string(),
            text: "Pulling layer".to_string(),
            current: Some(512),
            total: Some(1024),
            percent: Some(50),
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        let back: RunEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(ev, back);
    }

    #[test]
    fn run_event_progress_has_event_tag() {
        let ev = RunEvent::Progress {
            key: "n/p".to_string(),
            id: "id".to_string(),
            parent_id: None,
            status: "Done".to_string(),
            text: "".to_string(),
            current: None,
            total: None,
            percent: None,
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(
            json.contains(r#""event":"progress""#),
            "expected event:progress tag; got: {json}"
        );
    }

    #[test]
    fn run_event_started_has_event_tag() {
        let ev = RunEvent::Started {
            key: "n/p".to_string(),
            node: "n".to_string(),
            project: "p".to_string(),
            slot: 0,
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(
            json.contains(r#""event":"started""#),
            "expected event:started tag; got: {json}"
        );
    }

    #[test]
    fn run_event_waiting_has_event_tag() {
        let ev = RunEvent::Waiting {
            key: "n/p".to_string(),
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(
            json.contains(r#""event":"waiting""#),
            "expected event:waiting tag; got: {json}"
        );
    }

    #[test]
    fn run_event_skipped_has_event_tag() {
        let ev = RunEvent::Skipped {
            key: "n/p".to_string(),
            reason: "dep failed".to_string(),
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(
            json.contains(r#""event":"skipped""#),
            "expected event:skipped tag; got: {json}"
        );
    }

    #[test]
    fn run_event_output_has_event_tag() {
        let ev = RunEvent::Output {
            key: "n/p".to_string(),
            line: "hello".to_string(),
            is_stderr: false,
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(
            json.contains(r#""event":"output""#),
            "expected event:output tag; got: {json}"
        );
    }
}
