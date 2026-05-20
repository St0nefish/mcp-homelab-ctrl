//! Serializable output types and builder functions for `--json` mode.
//!
//! These mirror the internal types (`ComposeResult`, `ContainerCheck`,
//! `DepsResult`, `RunEvent`, …) into shapes that derive `Serialize`. Keeping
//! them separate isolates `Duration` serialization (emitted as `duration_ms`)
//! and lets the internal types stay free of presentation concerns.

use crate::checker::ContainerCheck;
use crate::config::Project;
use crate::deps::{DepsResult, ProjectGraph, ResourceKind};
use crate::docker::{ComposeCmd, ComposeResult};
use crate::runner::RunEvent;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

// ─── list ──────────────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct ListEntry {
    pub key: String,
    pub path: String,
    pub compose_name: String,
    pub excluded: bool,
}

pub fn build_list(filtered: &[(&String, &Project)]) -> Vec<ListEntry> {
    filtered
        .iter()
        .map(|(key, project)| ListEntry {
            key: (*key).clone(),
            path: project.path.clone(),
            compose_name: project.compose_name.clone(),
            excluded: project.exclude,
        })
        .collect()
}

// ─── check ─────────────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct CheckFinding {
    pub project: String,
    pub service: String,
    pub container: String,
    pub image: String,
    pub running_digest: String,
    pub current_digest: String,
    pub is_stale: bool,
    pub update_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_error: Option<String>,
}

pub fn build_check(checks: &[ContainerCheck]) -> Vec<CheckFinding> {
    checks
        .iter()
        .map(|c| CheckFinding {
            project: c.project_key.clone(),
            service: c.service.clone(),
            container: c.container_name.clone(),
            image: c.image.clone(),
            running_digest: c.container_digest.clone(),
            current_digest: c.local_digest.clone(),
            is_stale: c.is_stale,
            update_available: c.update_available,
            registry_digest: c.registry_digest.clone(),
            registry_error: c.registry_error.clone(),
        })
        .collect()
}

// ─── deps ──────────────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct ServiceDepsJson {
    pub name: String,
    pub depends_on: Vec<String>,
}

#[derive(Serialize)]
pub struct ProjectDepsJson {
    pub key: String,
    pub services: Vec<ServiceDepsJson>,
}

#[derive(Serialize)]
pub struct SharedResourceJson {
    pub kind: &'static str,
    pub name: String,
    pub projects: Vec<String>,
}

#[derive(Serialize)]
pub struct DepsJson {
    pub projects: Vec<ProjectDepsJson>,
    pub shared_resources: Vec<SharedResourceJson>,
    /// Adjacency map: project → projects it must wait for.
    pub graph: BTreeMap<String, Vec<String>>,
}

pub fn build_deps(result: &DepsResult, graph: &ProjectGraph) -> DepsJson {
    let projects = result
        .project_deps
        .iter()
        .map(|p| ProjectDepsJson {
            key: p.key.clone(),
            services: p
                .services
                .iter()
                .map(|s| ServiceDepsJson {
                    name: s.name.clone(),
                    depends_on: s.depends_on.clone(),
                })
                .collect(),
        })
        .collect();

    let shared_resources = result
        .shared_resources
        .iter()
        .map(|r| SharedResourceJson {
            kind: match r.kind {
                ResourceKind::Network => "network",
                ResourceKind::Volume => "volume",
            },
            name: r.name.clone(),
            projects: r.projects.clone(),
        })
        .collect();

    let graph = graph
        .deps
        .iter()
        .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
        .collect();

    DepsJson {
        projects,
        shared_resources,
        graph,
    }
}

// ─── action commands ─────────────────────────────────────────────────────────

#[derive(Serialize)]
pub struct ResultEntry {
    pub project: String,
    pub status: &'static str,
    pub exit_code: i32,
    pub containers_affected: usize,
    pub duration_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

#[derive(Serialize)]
pub struct Totals {
    pub ok: usize,
    pub failed: usize,
    pub skipped: usize,
    pub containers_affected: usize,
    pub duration_ms: u128,
}

#[derive(Serialize)]
pub struct ActionSummary {
    pub command: String,
    pub results: Vec<ResultEntry>,
    pub totals: Totals,
}

/// Classify a result into `ok` / `failed` / `skipped`.
///
/// Both runner paths mark dependency-skipped projects with `exit_code == -1`
/// and a `stderr` starting with `"skipped"` (see `runner.rs`). A genuine spawn
/// error also uses `-1` but a different `stderr`, so it falls through to
/// `failed`, which is correct.
fn classify(result: &ComposeResult) -> (&'static str, Option<&'static str>) {
    if result.success {
        ("ok", None)
    } else if result.exit_code == -1 && result.stderr.starts_with("skipped") {
        ("skipped", Some("dependency_failed"))
    } else {
        ("failed", None)
    }
}

fn result_entry(result: &ComposeResult) -> ResultEntry {
    let (status, reason) = classify(result);
    ResultEntry {
        project: result.project_key.clone(),
        status,
        exit_code: result.exit_code,
        containers_affected: result.containers_affected,
        duration_ms: result.duration.as_millis(),
        reason,
    }
}

pub fn build_summary(cmd: &ComposeCmd, results: &[ComposeResult]) -> ActionSummary {
    let entries: Vec<ResultEntry> = results.iter().map(result_entry).collect();

    let ok = entries.iter().filter(|e| e.status == "ok").count();
    let failed = entries.iter().filter(|e| e.status == "failed").count();
    let skipped = entries.iter().filter(|e| e.status == "skipped").count();
    let containers_affected: usize = results.iter().map(|r| r.containers_affected).sum();
    // Wall-clock proxy: longest single project, matching `print_summary_to`.
    let duration_ms = results
        .iter()
        .map(|r| r.duration.as_millis())
        .max()
        .unwrap_or(0);

    ActionSummary {
        command: cmd.label().to_string(),
        results: entries,
        totals: Totals {
            ok,
            failed,
            skipped,
            containers_affected,
            duration_ms,
        },
    }
}

// ─── NDJSON event stream ─────────────────────────────────────────────────────

/// Map a single `RunEvent` to one tagged JSON object for NDJSON streaming.
pub fn event_to_value(event: &RunEvent) -> Value {
    match event {
        RunEvent::Started {
            project_key,
            worker_slot,
        } => json!({"type": "started", "project": project_key, "worker_slot": worker_slot}),
        RunEvent::Waiting { project_key } => {
            json!({"type": "waiting", "project": project_key})
        }
        RunEvent::Skipped { project_key } => {
            json!({"type": "skipped", "project": project_key, "reason": "dependency_failed"})
        }
        RunEvent::Output {
            project_key,
            line,
            is_stderr,
        } => json!({
            "type": "output",
            "project": project_key,
            "line": line,
            "stream": if *is_stderr { "stderr" } else { "stdout" },
        }),
        RunEvent::Progress {
            project_key,
            id,
            status,
            current,
            total,
            percent,
            ..
        } => json!({
            "type": "progress",
            "project": project_key,
            "id": id,
            "status": status,
            "current": current,
            "total": total,
            "percent": percent,
        }),
        RunEvent::Completed { result } => {
            let entry = result_entry(result);
            json!({
                "type": "completed",
                "project": entry.project,
                "status": entry.status,
                "exit_code": entry.exit_code,
                "containers_affected": entry.containers_affected,
                "duration_ms": entry.duration_ms,
                "reason": entry.reason,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn result(
        key: &str,
        success: bool,
        exit_code: i32,
        stderr: &str,
        dur_ms: u64,
    ) -> ComposeResult {
        ComposeResult {
            project_key: key.to_string(),
            success,
            exit_code,
            stdout: String::new(),
            stderr: stderr.to_string(),
            duration: Duration::from_millis(dur_ms),
            containers_affected: if success { 2 } else { 0 },
        }
    }

    #[test]
    fn summary_classifies_ok_failed_skipped() {
        let results = vec![
            result("a", true, 0, "", 1000),
            result("b", false, 1, "boom", 500),
            result("c", false, -1, "skipped: dependency \"a\" failed", 0),
        ];
        let summary = build_summary(&ComposeCmd::Up, &results);

        assert_eq!(summary.command, "up");
        assert_eq!(summary.results[0].status, "ok");
        assert_eq!(summary.results[1].status, "failed");
        assert_eq!(summary.results[2].status, "skipped");
        assert_eq!(summary.results[2].reason, Some("dependency_failed"));

        assert_eq!(summary.totals.ok, 1);
        assert_eq!(summary.totals.failed, 1);
        assert_eq!(summary.totals.skipped, 1);
        assert_eq!(summary.totals.containers_affected, 2);
        // Wall-clock proxy is the longest single project.
        assert_eq!(summary.totals.duration_ms, 1000);
    }

    #[test]
    fn spawn_error_is_failed_not_skipped() {
        // exit_code -1 but stderr is not a "skipped" message → failed.
        let results = vec![result("a", false, -1, "error: docker not found", 0)];
        let summary = build_summary(&ComposeCmd::Pull, &results);
        assert_eq!(summary.results[0].status, "failed");
        assert_eq!(summary.results[0].reason, None);
        assert_eq!(summary.totals.failed, 1);
        assert_eq!(summary.totals.skipped, 0);
    }

    #[test]
    fn summary_serializes_as_object() {
        let results = vec![result("a", true, 0, "", 1200)];
        let summary = build_summary(&ComposeCmd::Down, &results);
        let v: Value = serde_json::from_str(&serde_json::to_string(&summary).unwrap()).unwrap();
        assert_eq!(v["command"], "down");
        assert_eq!(v["results"][0]["project"], "a");
        assert_eq!(v["results"][0]["duration_ms"], 1200);
        // `reason` is omitted for non-skipped entries.
        assert!(v["results"][0].get("reason").is_none());
        assert_eq!(v["totals"]["ok"], 1);
    }

    #[test]
    fn list_entry_fields() {
        let project = Project {
            path: "web/app".to_string(),
            compose_name: "docker-compose.yml".to_string(),
            exclude: true,
        };
        let key = "web-app".to_string();
        let entries = build_list(&[(&key, &project)]);
        let v: Value = serde_json::from_str(&serde_json::to_string(&entries).unwrap()).unwrap();
        assert_eq!(v[0]["key"], "web-app");
        assert_eq!(v[0]["path"], "web/app");
        assert_eq!(v[0]["compose_name"], "docker-compose.yml");
        assert_eq!(v[0]["excluded"], true);
    }

    #[test]
    fn check_finding_maps_digests() {
        let check = ContainerCheck {
            project_key: "p".to_string(),
            service: "web".to_string(),
            container_name: "p-web-1".to_string(),
            container_digest: "sha256:running".to_string(),
            local_digest: "sha256:current".to_string(),
            is_stale: true,
            container_version: None,
            image_version: None,
            image: "nginx:latest".to_string(),
            registry_digest: None,
            registry_error: None,
            update_available: false,
        };
        let findings = build_check(&[check]);
        let v: Value = serde_json::from_str(&serde_json::to_string(&findings).unwrap()).unwrap();
        assert_eq!(v[0]["running_digest"], "sha256:running");
        assert_eq!(v[0]["current_digest"], "sha256:current");
        assert_eq!(v[0]["is_stale"], true);
        // Optional fields omitted when None.
        assert!(v[0].get("registry_digest").is_none());
    }

    #[test]
    fn event_completed_embeds_status() {
        let ev = RunEvent::Completed {
            result: result("a", true, 0, "", 300),
        };
        let v = event_to_value(&ev);
        assert_eq!(v["type"], "completed");
        assert_eq!(v["project"], "a");
        assert_eq!(v["status"], "ok");
        assert_eq!(v["duration_ms"], 300);
    }

    #[test]
    fn event_output_tags_stream() {
        let ev = RunEvent::Output {
            project_key: "a".to_string(),
            line: "pulling".to_string(),
            is_stderr: true,
        };
        let v = event_to_value(&ev);
        assert_eq!(v["type"], "output");
        assert_eq!(v["stream"], "stderr");
        assert_eq!(v["line"], "pulling");
    }
}
