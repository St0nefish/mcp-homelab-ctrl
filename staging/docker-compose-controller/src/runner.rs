use crate::deps::ProjectGraph;
use crate::docker::{ComposeCmd, ComposeResult, run_compose, run_compose_streaming};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, watch};

#[derive(Debug, Clone)]
pub enum RunEvent {
    Started {
        project_key: String,
        worker_slot: usize,
    },
    Waiting {
        project_key: String,
    },
    Skipped {
        project_key: String,
    },
    Output {
        project_key: String,
        line: String,
        is_stderr: bool,
    },
    Progress {
        project_key: String,
        id: String,
        parent_id: Option<String>,
        status: String,
        text: String,
        current: Option<u64>,
        total: Option<u64>,
        percent: Option<u8>,
    },
    Completed {
        result: ComposeResult,
    },
}

pub struct Runner {
    pub concurrency: usize,
}

impl Runner {
    pub fn new(concurrency: usize) -> Self {
        Self { concurrency }
    }

    pub async fn run(
        &self,
        projects: Vec<(String, PathBuf)>,
        cmd: ComposeCmd,
        event_tx: mpsc::Sender<RunEvent>,
        graph: Option<&ProjectGraph>,
        docker_context: Option<String>,
    ) -> Vec<ComposeResult> {
        let semaphore = Arc::new(Semaphore::new(self.concurrency));
        let slot_counter = Arc::new(AtomicUsize::new(0));
        let concurrency = self.concurrency;

        // Create watch channels for dep coordination: None = pending, Some(true) = success, Some(false) = failed
        let mut status_senders: BTreeMap<String, watch::Sender<Option<bool>>> = BTreeMap::new();
        let mut status_receivers: BTreeMap<String, watch::Receiver<Option<bool>>> = BTreeMap::new();

        for (key, _) in &projects {
            let (tx, rx) = watch::channel(None);
            status_senders.insert(key.clone(), tx);
            status_receivers.insert(key.clone(), rx);
        }

        let status_senders = Arc::new(status_senders);
        let mut handles = Vec::new();

        for (key, compose_file) in projects {
            let sem = semaphore.clone();
            let slot_ctr = slot_counter.clone();
            let tx = event_tx.clone();
            let cmd = cmd.clone();
            let senders = status_senders.clone();
            let ctx = docker_context.clone();

            // Collect dependency receivers for this project
            let dep_receivers: Vec<(String, watch::Receiver<Option<bool>>)> = graph
                .and_then(|g| g.deps.get(&key))
                .map(|deps| {
                    deps.iter()
                        .filter_map(|dep_key| {
                            status_receivers
                                .get(dep_key)
                                .map(|rx| (dep_key.clone(), rx.clone()))
                        })
                        .collect()
                })
                .unwrap_or_default();

            let has_deps = !dep_receivers.is_empty();

            let handle = tokio::spawn(async move {
                // Wait for dependencies if any
                if has_deps {
                    let _ = tx
                        .send(RunEvent::Waiting {
                            project_key: key.clone(),
                        })
                        .await;

                    for (dep_key, mut rx) in dep_receivers {
                        // Wait until the dependency has a result
                        loop {
                            let val = *rx.borrow_and_update();
                            match val {
                                Some(true) => break, // dep succeeded
                                Some(false) => {
                                    // dep failed — skip this project
                                    let _ = tx
                                        .send(RunEvent::Skipped {
                                            project_key: key.clone(),
                                        })
                                        .await;
                                    // Signal failure to dependents
                                    if let Some(sender) = senders.get(&key) {
                                        let _ = sender.send(Some(false));
                                    }
                                    return ComposeResult {
                                        project_key: key,
                                        success: false,
                                        exit_code: -1,
                                        stdout: String::new(),
                                        stderr: format!(
                                            "skipped: dependency \"{}\" failed",
                                            dep_key
                                        ),
                                        duration: Duration::ZERO,
                                        containers_affected: 0,
                                    };
                                }
                                None => {
                                    // Still running, wait for change
                                    if rx.changed().await.is_err() {
                                        // Sender dropped — treat as failure
                                        let _ = tx
                                            .send(RunEvent::Skipped {
                                                project_key: key.clone(),
                                            })
                                            .await;
                                        if let Some(sender) = senders.get(&key) {
                                            let _ = sender.send(Some(false));
                                        }
                                        return ComposeResult {
                                            project_key: key,
                                            success: false,
                                            exit_code: -1,
                                            stdout: String::new(),
                                            stderr: format!(
                                                "skipped: dependency \"{}\" dropped",
                                                dep_key
                                            ),
                                            duration: Duration::ZERO,
                                            containers_affected: 0,
                                        };
                                    }
                                }
                            }
                        }
                    }
                }

                let _permit = sem.acquire().await.unwrap();
                let slot = slot_ctr.fetch_add(1, Ordering::Relaxed) % concurrency;

                let _ = tx
                    .send(RunEvent::Started {
                        project_key: key.clone(),
                        worker_slot: slot,
                    })
                    .await;

                let result = match run_compose_streaming(
                    &key,
                    &compose_file,
                    &cmd,
                    ctx.as_deref(),
                    tx.clone(),
                )
                .await
                {
                    Ok(result) => result,
                    Err(e) => ComposeResult {
                        project_key: key.clone(),
                        success: false,
                        exit_code: -1,
                        stdout: String::new(),
                        stderr: e.to_string(),
                        duration: Duration::ZERO,
                        containers_affected: 0,
                    },
                };

                // Broadcast success/failure to dependents
                if let Some(sender) = senders.get(&key) {
                    let _ = sender.send(Some(result.success));
                }

                let _ = tx
                    .send(RunEvent::Completed {
                        result: result.clone(),
                    })
                    .await;

                result
            });

            handles.push(handle);
        }

        let mut results = Vec::new();
        for handle in handles {
            if let Ok(result) = handle.await {
                results.push(result);
            }
        }
        results
    }
}

pub async fn run_sequential(
    projects: Vec<(String, PathBuf)>,
    cmd: ComposeCmd,
    quiet: bool,
    graph: Option<&ProjectGraph>,
    docker_context: Option<&str>,
) -> Vec<ComposeResult> {
    use std::collections::BTreeSet;

    let mut results = Vec::new();
    let mut failed_keys: BTreeSet<String> = BTreeSet::new();

    for (key, compose_file) in &projects {
        // Check if any dependency failed
        let dep_failed = graph
            .and_then(|g| g.deps.get(key))
            .map(|deps| deps.iter().any(|d| failed_keys.contains(d)))
            .unwrap_or(false);

        if dep_failed {
            if !quiet {
                println!(
                    "==> {} ({}) — skipped (dependency failed)",
                    key,
                    cmd.label()
                );
            }
            failed_keys.insert(key.clone());
            results.push(ComposeResult {
                project_key: key.clone(),
                success: false,
                exit_code: -1,
                stdout: String::new(),
                stderr: "skipped: dependency failed".to_string(),
                duration: Duration::ZERO,
                containers_affected: 0,
            });
            continue;
        }

        if !quiet {
            println!("==> {} ({})", key, cmd.label());
        }

        match run_compose(key, compose_file, &cmd, docker_context).await {
            Ok(result) => {
                if !quiet {
                    if result.success {
                        println!(
                            "    \u{2713} {} containers affected ({:.1}s)",
                            result.containers_affected,
                            result.duration.as_secs_f64()
                        );
                        if !result.stdout.is_empty() {
                            for line in result.stdout.lines() {
                                println!("      {}", line);
                            }
                        }
                    } else {
                        println!("    \u{2717} failed (exit {})", result.exit_code);
                        if !result.stdout.is_empty() {
                            for line in result.stdout.lines() {
                                println!("      {}", line);
                            }
                        }
                        if !result.stderr.is_empty() {
                            for line in result.stderr.lines() {
                                println!("      {}", line);
                            }
                        }
                    }
                }
                if !result.success {
                    failed_keys.insert(key.clone());
                }
                results.push(result);
            }
            Err(e) => {
                if !quiet {
                    println!("    \u{2717} error: {}", e);
                }
                failed_keys.insert(key.clone());
                results.push(ComposeResult {
                    project_key: key.clone(),
                    success: false,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: e.to_string(),
                    duration: Duration::ZERO,
                    containers_affected: 0,
                });
            }
        }
    }

    results
}

pub fn print_summary(results: &[ComposeResult], cmd: &ComposeCmd) {
    print_summary_to(results, cmd, &mut std::io::stdout()).unwrap();
}

fn print_summary_to(
    results: &[ComposeResult],
    cmd: &ComposeCmd,
    w: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    let succeeded = results.iter().filter(|r| r.success).count();
    let total = results.len();
    let total_containers: usize = results.iter().map(|r| r.containers_affected).sum();
    let total_duration = results
        .iter()
        .map(|r| r.duration)
        .max()
        .unwrap_or(Duration::ZERO);

    writeln!(
        w,
        "\u{2500}\u{2500}\u{2500} Summary \u{2500}\u{2500}\u{2500}"
    )?;
    writeln!(
        w,
        "{}: {}/{} projects succeeded",
        cmd.label(),
        succeeded,
        total
    )?;

    let failed: Vec<&ComposeResult> = results.iter().filter(|r| !r.success).collect();
    if !failed.is_empty() {
        writeln!(w, "Failed:")?;
        for r in &failed {
            writeln!(w, "  \u{2717} {} (exit {})", r.project_key, r.exit_code)?;
            if !r.stdout.is_empty() {
                for line in r.stdout.lines() {
                    writeln!(w, "    {}", line)?;
                }
            }
            if !r.stderr.is_empty() {
                for line in r.stderr.lines() {
                    writeln!(w, "    {}", line)?;
                }
            }
        }
    }

    writeln!(w, "Containers affected: {}", total_containers)?;
    writeln!(w, "Total time: {:.1}s", total_duration.as_secs_f64())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_runner_new() {
        let runner = Runner::new(3);
        assert_eq!(runner.concurrency, 3);
    }

    fn make_result(key: &str, success: bool, exit_code: i32, containers: usize) -> ComposeResult {
        ComposeResult {
            project_key: key.to_string(),
            success,
            exit_code,
            stdout: String::new(),
            stderr: if success {
                String::new()
            } else {
                "error".to_string()
            },
            duration: Duration::from_secs(1),
            containers_affected: containers,
        }
    }

    fn summary_string(results: &[ComposeResult], cmd: &ComposeCmd) -> String {
        let mut buf = Vec::new();
        print_summary_to(results, cmd, &mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn test_print_summary_all_success() {
        let results = vec![
            make_result("web", true, 0, 3),
            make_result("db", true, 0, 1),
        ];
        let output = summary_string(&results, &ComposeCmd::Pull);
        assert!(output.contains("2/2 projects succeeded"));
        assert!(!output.contains("Failed:"));
    }

    #[test]
    fn test_print_summary_with_failures() {
        let results = vec![
            make_result("web", true, 0, 3),
            make_result("db", false, 1, 0),
        ];
        let output = summary_string(&results, &ComposeCmd::Up);
        assert!(output.contains("1/2 projects succeeded"));
        assert!(output.contains("Failed:"));
        assert!(output.contains("db"));
    }

    #[test]
    fn test_print_summary_empty() {
        let output = summary_string(&[], &ComposeCmd::Stop);
        assert!(output.contains("0/0 projects succeeded"));
    }

    #[test]
    fn test_print_summary_with_stdout_on_failure() {
        let results = vec![ComposeResult {
            project_key: "web".to_string(),
            success: false,
            exit_code: 1,
            stdout: "container output line 1\ncontainer output line 2".to_string(),
            stderr: "error detail".to_string(),
            duration: Duration::from_secs(1),
            containers_affected: 0,
        }];
        // Should not panic; stdout and stderr both printed for failed projects
        print_summary(&results, &ComposeCmd::Up);
    }

    #[test]
    fn test_print_summary_with_stdout_only_on_failure() {
        let results = vec![ComposeResult {
            project_key: "api".to_string(),
            success: false,
            exit_code: 2,
            stdout: "some output".to_string(),
            stderr: String::new(),
            duration: Duration::from_secs(1),
            containers_affected: 0,
        }];
        // Should not panic; stdout printed even when stderr is empty
        print_summary(&results, &ComposeCmd::Pull);
    }

    // --- Dependency-aware execution tests ---

    use std::collections::{BTreeMap, BTreeSet};

    fn make_graph(edges: &[(&str, &[&str])]) -> ProjectGraph {
        let mut deps = BTreeMap::new();
        for (project, dep_list) in edges {
            deps.insert(
                project.to_string(),
                dep_list
                    .iter()
                    .map(|d| d.to_string())
                    .collect::<BTreeSet<_>>(),
            );
        }
        ProjectGraph { deps }
    }

    #[tokio::test]
    async fn test_run_sequential_no_graph() {
        // With no graph (None), run_sequential should still work —
        // all projects will fail because the compose files don't exist,
        // but none should be skipped.
        let projects = vec![
            (
                "a".to_string(),
                PathBuf::from("/nonexistent/a/docker-compose.yml"),
            ),
            (
                "b".to_string(),
                PathBuf::from("/nonexistent/b/docker-compose.yml"),
            ),
        ];
        let results = run_sequential(projects, ComposeCmd::Pull, true, None, None).await;
        assert_eq!(results.len(), 2);
        // Both attempted (not skipped) — they failed because docker can't find the files
        for r in &results {
            assert!(!r.success);
            // Skipped results have "skipped:" in stderr; these should NOT be skipped
            assert!(
                !r.stderr.contains("skipped"),
                "project {} should not be skipped: {}",
                r.project_key,
                r.stderr
            );
        }
    }

    #[tokio::test]
    async fn test_run_sequential_with_graph_skips_dependents() {
        // Graph: b depends on a. a will fail (nonexistent), b should be skipped.
        let graph = make_graph(&[("a", &[]), ("b", &["a"])]);
        let projects = vec![
            (
                "a".to_string(),
                PathBuf::from("/nonexistent/a/docker-compose.yml"),
            ),
            (
                "b".to_string(),
                PathBuf::from("/nonexistent/b/docker-compose.yml"),
            ),
        ];
        let results = run_sequential(projects, ComposeCmd::Up, true, Some(&graph), None).await;
        assert_eq!(results.len(), 2);
        // a should have been attempted (failed because docker not found)
        assert!(!results[0].success);
        assert!(!results[0].stderr.contains("skipped"));
        // b should have been skipped
        assert!(!results[1].success);
        assert!(
            results[1].stderr.contains("skipped"),
            "b should be skipped: {}",
            results[1].stderr
        );
    }

    #[tokio::test]
    async fn test_run_sequential_transitive_skip() {
        // Graph: c depends on b, b depends on a. a fails → b skipped → c skipped.
        let graph = make_graph(&[("a", &[]), ("b", &["a"]), ("c", &["b"])]);
        let projects = vec![
            (
                "a".to_string(),
                PathBuf::from("/nonexistent/a/docker-compose.yml"),
            ),
            (
                "b".to_string(),
                PathBuf::from("/nonexistent/b/docker-compose.yml"),
            ),
            (
                "c".to_string(),
                PathBuf::from("/nonexistent/c/docker-compose.yml"),
            ),
        ];
        let results = run_sequential(projects, ComposeCmd::Up, true, Some(&graph), None).await;
        assert_eq!(results.len(), 3);
        assert!(!results[0].stderr.contains("skipped")); // a attempted
        assert!(results[1].stderr.contains("skipped")); // b skipped
        assert!(results[2].stderr.contains("skipped")); // c skipped (b failed/skipped)
    }

    #[tokio::test]
    async fn test_run_sequential_independent_not_skipped() {
        // Graph: b depends on a, c is independent. a fails → b skipped, c still attempted.
        let graph = make_graph(&[("a", &[]), ("b", &["a"]), ("c", &[])]);
        let projects = vec![
            (
                "a".to_string(),
                PathBuf::from("/nonexistent/a/docker-compose.yml"),
            ),
            (
                "b".to_string(),
                PathBuf::from("/nonexistent/b/docker-compose.yml"),
            ),
            (
                "c".to_string(),
                PathBuf::from("/nonexistent/c/docker-compose.yml"),
            ),
        ];
        let results = run_sequential(projects, ComposeCmd::Up, true, Some(&graph), None).await;
        assert_eq!(results.len(), 3);
        assert!(!results[0].stderr.contains("skipped")); // a attempted
        assert!(results[1].stderr.contains("skipped")); // b skipped
        assert!(!results[2].stderr.contains("skipped")); // c attempted (independent)
    }

    #[tokio::test]
    async fn test_run_sequential_empty_graph_no_skips() {
        // Graph with no edges — everything should be attempted
        let graph = make_graph(&[("a", &[]), ("b", &[])]);
        let projects = vec![
            (
                "a".to_string(),
                PathBuf::from("/nonexistent/a/docker-compose.yml"),
            ),
            (
                "b".to_string(),
                PathBuf::from("/nonexistent/b/docker-compose.yml"),
            ),
        ];
        let results = run_sequential(projects, ComposeCmd::Up, true, Some(&graph), None).await;
        assert_eq!(results.len(), 2);
        for r in &results {
            assert!(
                !r.stderr.contains("skipped"),
                "{} should not be skipped",
                r.project_key
            );
        }
    }

    #[tokio::test]
    async fn test_runner_run_no_graph() {
        // Runner::run with graph=None — all projects attempted (will fail)
        let runner = Runner::new(4);
        let (tx, mut rx) = mpsc::channel(256);
        let projects = vec![
            (
                "a".to_string(),
                PathBuf::from("/nonexistent/a/docker-compose.yml"),
            ),
            (
                "b".to_string(),
                PathBuf::from("/nonexistent/b/docker-compose.yml"),
            ),
        ];
        let results = runner.run(projects, ComposeCmd::Pull, tx, None, None).await;
        assert_eq!(results.len(), 2);
        // Both should have been attempted (Started event sent)
        let mut started = Vec::new();
        while let Ok(event) = rx.try_recv() {
            if let RunEvent::Started { project_key, .. } = event {
                started.push(project_key);
            }
        }
        assert_eq!(started.len(), 2);
    }

    #[tokio::test]
    async fn test_runner_run_with_graph_skips_on_dep_failure() {
        // b depends on a. Both use nonexistent paths so a will fail.
        // b should be skipped (Waiting → Skipped).
        let runner = Runner::new(4);
        let (tx, mut rx) = mpsc::channel(256);
        let graph = make_graph(&[("a", &[]), ("b", &["a"])]);
        let projects = vec![
            (
                "a".to_string(),
                PathBuf::from("/nonexistent/a/docker-compose.yml"),
            ),
            (
                "b".to_string(),
                PathBuf::from("/nonexistent/b/docker-compose.yml"),
            ),
        ];
        let results = runner
            .run(projects, ComposeCmd::Up, tx, Some(&graph), None)
            .await;
        assert_eq!(results.len(), 2);

        // Collect events
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }

        // a should have Started (no deps)
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Started { project_key, .. } if project_key == "a")),
            "a should have Started"
        );
        // b should have Waiting then Skipped
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Waiting { project_key } if project_key == "b")),
            "b should have Waiting"
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, RunEvent::Skipped { project_key } if project_key == "b")),
            "b should have Skipped"
        );
        // b should NOT have Started
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, RunEvent::Started { project_key, .. } if project_key == "b")),
            "b should not have Started"
        );
    }

    #[tokio::test]
    async fn test_runner_run_with_empty_graph() {
        // Empty graph (no edges) — all projects attempted normally
        let runner = Runner::new(4);
        let (tx, mut rx) = mpsc::channel(256);
        let graph = make_graph(&[("a", &[]), ("b", &[])]);
        let projects = vec![
            (
                "a".to_string(),
                PathBuf::from("/nonexistent/a/docker-compose.yml"),
            ),
            (
                "b".to_string(),
                PathBuf::from("/nonexistent/b/docker-compose.yml"),
            ),
        ];
        let results = runner
            .run(projects, ComposeCmd::Pull, tx, Some(&graph), None)
            .await;
        assert_eq!(results.len(), 2);

        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        // No Waiting events since no deps
        assert!(
            !events.iter().any(|e| matches!(e, RunEvent::Waiting { .. })),
            "no projects should be Waiting"
        );
        // Both should have Started
        let started: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, RunEvent::Started { .. }))
            .collect();
        assert_eq!(started.len(), 2);
    }
}
