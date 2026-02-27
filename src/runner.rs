use crate::docker::{run_compose, run_compose_streaming, ComposeCmd, ComposeResult};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc};

#[derive(Debug, Clone)]
pub enum RunEvent {
    Started { project_key: String },
    Output { project_key: String, line: String, is_stderr: bool },
    Completed { result: ComposeResult },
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
    ) -> Vec<ComposeResult> {
        let semaphore = Arc::new(Semaphore::new(self.concurrency));
        let mut handles = Vec::new();

        for (key, compose_file) in projects {
            let sem = semaphore.clone();
            let tx = event_tx.clone();
            let cmd = cmd.clone();

            let handle = tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();

                let _ = tx.send(RunEvent::Started {
                    project_key: key.clone(),
                }).await;

                let result = match run_compose_streaming(&key, &compose_file, &cmd, tx.clone()).await {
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

                let _ = tx.send(RunEvent::Completed {
                    result: result.clone(),
                }).await;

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

/// Default concurrency: number of projects capped at 4
pub fn default_concurrency(project_count: usize) -> usize {
    project_count.min(4)
}

pub async fn run_sequential(
    projects: Vec<(String, PathBuf)>,
    cmd: ComposeCmd,
    quiet: bool,
) -> Vec<ComposeResult> {
    let mut results = Vec::new();

    for (key, compose_file) in projects {
        if !quiet {
            println!("==> {} ({})", key, cmd.label());
        }

        match run_compose(&key, &compose_file, &cmd).await {
            Ok(result) => {
                if !quiet {
                    if result.success {
                        println!("    \u{2713} {} containers affected ({:.1}s)",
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
                results.push(result);
            }
            Err(e) => {
                if !quiet {
                    println!("    \u{2717} error: {}", e);
                }
                results.push(ComposeResult {
                    project_key: key,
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
    let succeeded = results.iter().filter(|r| r.success).count();
    let total = results.len();
    let total_containers: usize = results.iter().map(|r| r.containers_affected).sum();
    let total_duration = results.iter().map(|r| r.duration).max().unwrap_or(Duration::ZERO);

    println!("\u{2500}\u{2500}\u{2500} Summary \u{2500}\u{2500}\u{2500}");
    println!("{}: {}/{} projects succeeded", cmd.label(), succeeded, total);

    let failed: Vec<&ComposeResult> = results.iter().filter(|r| !r.success).collect();
    if !failed.is_empty() {
        println!("Failed:");
        for r in &failed {
            println!("  \u{2717} {} (exit {})", r.project_key, r.exit_code);
            if !r.stdout.is_empty() {
                for line in r.stdout.lines() {
                    println!("    {}", line);
                }
            }
            if !r.stderr.is_empty() {
                for line in r.stderr.lines() {
                    println!("    {}", line);
                }
            }
        }
    }

    println!("Containers affected: {}", total_containers);
    println!("Total time: {:.1}s", total_duration.as_secs_f64());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_concurrency_small() {
        assert_eq!(default_concurrency(1), 1);
        assert_eq!(default_concurrency(2), 2);
        assert_eq!(default_concurrency(3), 3);
    }

    #[test]
    fn test_default_concurrency_capped_at_4() {
        assert_eq!(default_concurrency(4), 4);
        assert_eq!(default_concurrency(5), 4);
        assert_eq!(default_concurrency(100), 4);
    }

    #[test]
    fn test_default_concurrency_zero() {
        assert_eq!(default_concurrency(0), 0);
    }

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
            stderr: if success { String::new() } else { "error".to_string() },
            duration: Duration::from_secs(1),
            containers_affected: containers,
        }
    }

    #[test]
    fn test_print_summary_all_success() {
        // Just verify it doesn't panic — output goes to stdout
        let results = vec![
            make_result("web", true, 0, 3),
            make_result("db", true, 0, 1),
        ];
        print_summary(&results, &ComposeCmd::Pull);
    }

    #[test]
    fn test_print_summary_with_failures() {
        let results = vec![
            make_result("web", true, 0, 3),
            make_result("db", false, 1, 0),
        ];
        print_summary(&results, &ComposeCmd::Up);
    }

    #[test]
    fn test_print_summary_empty() {
        print_summary(&[], &ComposeCmd::Stop);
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
}
