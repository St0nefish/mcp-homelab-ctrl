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
    pub containers_affected: usize,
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
            node: "charlie".to_string(),
            project: "myapp".to_string(),
            success: true,
            exit_code: 0,
            stdout: "done\n".to_string(),
            stderr: String::new(),
            duration_ms: 1234,
            containers_affected: 2,
            lock_busy: false,
            lock_failed: false,
            error: None,
        }
    }

    #[test]
    fn run_event_completed_serde_round_trip() {
        let ev = RunEvent::Completed {
            result: make_result("charlie/myapp"),
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        let back: RunEvent = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(ev, back);
    }

    #[test]
    fn run_event_completed_has_event_tag() {
        let ev = RunEvent::Completed {
            result: make_result("charlie/myapp"),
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
            key: "charlie/myapp".to_string(),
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
