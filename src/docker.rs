use anyhow::Result;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

#[derive(serde::Deserialize)]
struct DockerProgress {
    id: String,
    #[serde(default)]
    parent_id: Option<String>,
    status: String,
    text: String,
    #[serde(default)]
    current: Option<u64>,
    #[serde(default)]
    total: Option<u64>,
    #[serde(default)]
    percent: Option<u8>,
}

#[derive(serde::Deserialize)]
struct DockerWarning {
    #[allow(dead_code)]
    level: String,
    msg: String,
}

#[derive(Debug, Clone)]
pub enum ComposeCmd {
    Pull,
    Up,
    Rebuild,
    Stop,
    Down,
    Restart,
    Rm,
    Rmi,
}

impl ComposeCmd {
    pub fn args(&self) -> Vec<&str> {
        match self {
            ComposeCmd::Pull => vec!["pull"],
            ComposeCmd::Up => vec!["up", "-d"],
            ComposeCmd::Rebuild => vec!["up", "-d", "--build"],
            ComposeCmd::Stop => vec!["stop"],
            ComposeCmd::Down => vec!["down"],
            ComposeCmd::Restart => vec!["restart"],
            ComposeCmd::Rm => vec!["rm", "-f"],
            ComposeCmd::Rmi => vec!["down", "--rmi", "all"],
        }
    }

    /// Commands that need forward dependency ordering (start owner before consumers).
    pub fn needs_forward_deps(&self) -> bool {
        matches!(
            self,
            ComposeCmd::Up | ComposeCmd::Rebuild | ComposeCmd::Restart
        )
    }

    /// Commands that need reverse dependency ordering (stop consumers before owner).
    pub fn needs_reverse_deps(&self) -> bool {
        matches!(self, ComposeCmd::Stop | ComposeCmd::Down)
    }

    pub fn label(&self) -> &str {
        match self {
            ComposeCmd::Pull => "pull",
            ComposeCmd::Up => "up",
            ComposeCmd::Rebuild => "rebuild",
            ComposeCmd::Stop => "stop",
            ComposeCmd::Down => "down",
            ComposeCmd::Restart => "restart",
            ComposeCmd::Rm => "rm",
            ComposeCmd::Rmi => "rmi",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ComposeResult {
    pub project_key: String,
    pub success: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration: Duration,
    pub containers_affected: usize,
}

/// Apply the `--context <name>` global flag to a `Command` builder when set.
pub(crate) fn apply_context(cmd: &mut Command, ctx: Option<&str>) {
    if let Some(name) = ctx {
        cmd.args(["--context", name]);
    }
}

/// Pure twin of `apply_context` returning the argv prefix as a vec — used only
/// by the unit tests below to assert the shape of the injected args.
#[cfg(test)]
fn context_prefix(ctx: Option<&str>) -> Vec<&str> {
    match ctx {
        Some(name) => vec!["--context", name],
        None => vec![],
    }
}

/// Run a compose command, capturing all output at once.
pub async fn run_compose(
    project_key: &str,
    compose_file: &Path,
    cmd: &ComposeCmd,
    docker_context: Option<&str>,
) -> Result<ComposeResult> {
    let start = Instant::now();
    let work_dir = compose_file.parent().unwrap();
    let filename = compose_file
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    let mut builder = Command::new("docker");
    apply_context(&mut builder, docker_context);
    let output = builder
        .args(["compose", "-f", &filename])
        .args(cmd.args())
        .current_dir(work_dir)
        .env("COMPOSE_PROGRESS", "plain")
        .env("COMPOSE_ANSI", "never")
        .output()
        .await?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let exit_code = output.status.code().unwrap_or(-1);
    let containers = parse_affected_containers(&stdout, &stderr, cmd);

    Ok(ComposeResult {
        project_key: project_key.to_string(),
        success: output.status.success(),
        exit_code,
        stdout,
        stderr,
        duration: start.elapsed(),
        containers_affected: containers,
    })
}

/// Run a compose command with streaming line-by-line output via mpsc sender.
pub async fn run_compose_streaming(
    project_key: &str,
    compose_file: &Path,
    cmd: &ComposeCmd,
    docker_context: Option<&str>,
    tx: mpsc::Sender<super::runner::RunEvent>,
) -> Result<ComposeResult> {
    let start = Instant::now();
    let work_dir = compose_file.parent().unwrap();
    let filename = compose_file
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    let mut builder = Command::new("docker");
    apply_context(&mut builder, docker_context);
    let mut child = builder
        .args(["compose", "--progress", "json", "-f", &filename])
        .args(cmd.args())
        .current_dir(work_dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let key = project_key.to_string();
    let tx2 = tx.clone();

    let stdout_handle = tokio::spawn({
        let key = key.clone();
        async move {
            let mut lines = Vec::new();
            if let Some(stdout) = stdout {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(raw_line)) = reader.next_line().await {
                    let line = raw_line.trim_end_matches('\r').to_string();
                    send_parsed_line(&tx2, &key, &line, false).await;
                    lines.push(line);
                }
            }
            lines
        }
    });

    let stderr_handle = tokio::spawn({
        let key = key.clone();
        async move {
            let mut lines = Vec::new();
            if let Some(stderr) = stderr {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(raw_line)) = reader.next_line().await {
                    let line = raw_line.trim_end_matches('\r').to_string();
                    send_parsed_line(&tx, &key, &line, true).await;
                    lines.push(line);
                }
            }
            lines
        }
    });

    let status = child.wait().await?;
    let stdout_lines = stdout_handle.await?;
    let stderr_lines = stderr_handle.await?;

    let stdout_str = stdout_lines.join("\n");
    let stderr_str = stderr_lines.join("\n");
    let containers = parse_affected_containers_json(&stdout_str, &stderr_str, cmd);

    Ok(ComposeResult {
        project_key: project_key.to_string(),
        success: status.success(),
        exit_code: status.code().unwrap_or(-1),
        stdout: stdout_str,
        stderr: stderr_str,
        duration: start.elapsed(),
        containers_affected: containers,
    })
}

/// Parse a single line from docker compose output and send as the appropriate RunEvent.
async fn send_parsed_line(
    tx: &mpsc::Sender<super::runner::RunEvent>,
    project_key: &str,
    line: &str,
    is_stderr: bool,
) {
    if let Ok(progress) = serde_json::from_str::<DockerProgress>(line) {
        let _ = tx
            .send(super::runner::RunEvent::Progress {
                project_key: project_key.to_string(),
                id: progress.id,
                parent_id: progress.parent_id,
                status: progress.status,
                text: progress.text,
                current: progress.current,
                total: progress.total,
                percent: progress.percent,
            })
            .await;
    } else if let Ok(warning) = serde_json::from_str::<DockerWarning>(line) {
        let _ = tx
            .send(super::runner::RunEvent::Output {
                project_key: project_key.to_string(),
                line: warning.msg,
                is_stderr,
            })
            .await;
    } else if !line.is_empty() {
        let _ = tx
            .send(super::runner::RunEvent::Output {
                project_key: project_key.to_string(),
                line: line.to_string(),
                is_stderr,
            })
            .await;
    }
}

/// Parse affected containers from JSON progress output (used by streaming/TUI mode).
fn parse_affected_containers_json(stdout: &str, stderr: &str, cmd: &ComposeCmd) -> usize {
    let terminal_texts: &[&str] = match cmd {
        ComposeCmd::Pull => &["Pulled"],
        ComposeCmd::Up | ComposeCmd::Rebuild => &["Started", "Created"],
        ComposeCmd::Stop => &["Stopped"],
        ComposeCmd::Down => &["Stopped", "Removed"],
        ComposeCmd::Restart => &["Started"],
        ComposeCmd::Rm => &["Removed"],
        ComposeCmd::Rmi => &["Removed"],
    };

    let mut count = 0;
    for line in stdout.lines().chain(stderr.lines()) {
        if let Ok(progress) = serde_json::from_str::<DockerProgress>(line)
            && progress.status == "Done"
            && progress.parent_id.is_none()
            && terminal_texts.contains(&progress.text.as_str())
        {
            count += 1;
        }
    }
    count
}

/// Parse affected containers from plain-text output (used by sequential/non-TUI mode).
fn parse_affected_containers(stdout: &str, stderr: &str, cmd: &ComposeCmd) -> usize {
    let combined = format!("{}\n{}", stdout, stderr);
    match cmd {
        ComposeCmd::Pull => {
            combined.matches("Pull complete").count() + combined.matches("Pulled").count()
        }
        ComposeCmd::Up | ComposeCmd::Rebuild => {
            combined.matches("Started").count() + combined.matches("Created").count()
        }
        ComposeCmd::Stop => combined.matches("Stopped").count(),
        ComposeCmd::Down => {
            combined.matches("Stopped").count() + combined.matches("Removed").count()
        }
        ComposeCmd::Restart => combined.matches("Started").count(),
        ComposeCmd::Rm => combined.matches("Removed").count(),
        ComposeCmd::Rmi => combined.matches("Removed").count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_context_prefix_with_value() {
        assert_eq!(context_prefix(Some("node1")), vec!["--context", "node1"]);
    }

    #[test]
    fn test_context_prefix_none() {
        assert!(context_prefix(None).is_empty());
    }

    #[test]
    fn test_compose_cmd_args() {
        assert_eq!(ComposeCmd::Pull.args(), vec!["pull"]);
        assert_eq!(ComposeCmd::Up.args(), vec!["up", "-d"]);
        assert_eq!(ComposeCmd::Rebuild.args(), vec!["up", "-d", "--build"]);
        assert_eq!(ComposeCmd::Stop.args(), vec!["stop"]);
        assert_eq!(ComposeCmd::Down.args(), vec!["down"]);
        assert_eq!(ComposeCmd::Restart.args(), vec!["restart"]);
        assert_eq!(ComposeCmd::Rm.args(), vec!["rm", "-f"]);
        assert_eq!(ComposeCmd::Rmi.args(), vec!["down", "--rmi", "all"]);
    }

    #[test]
    fn test_needs_forward_deps() {
        assert!(!ComposeCmd::Pull.needs_forward_deps());
        assert!(ComposeCmd::Up.needs_forward_deps());
        assert!(ComposeCmd::Rebuild.needs_forward_deps());
        assert!(!ComposeCmd::Stop.needs_forward_deps());
        assert!(!ComposeCmd::Down.needs_forward_deps());
        assert!(ComposeCmd::Restart.needs_forward_deps());
        assert!(!ComposeCmd::Rm.needs_forward_deps());
        assert!(!ComposeCmd::Rmi.needs_forward_deps());
    }

    #[test]
    fn test_needs_reverse_deps() {
        assert!(!ComposeCmd::Pull.needs_reverse_deps());
        assert!(!ComposeCmd::Up.needs_reverse_deps());
        assert!(!ComposeCmd::Rebuild.needs_reverse_deps());
        assert!(ComposeCmd::Stop.needs_reverse_deps());
        assert!(ComposeCmd::Down.needs_reverse_deps());
        assert!(!ComposeCmd::Restart.needs_reverse_deps());
        assert!(!ComposeCmd::Rm.needs_reverse_deps());
        assert!(!ComposeCmd::Rmi.needs_reverse_deps());
    }

    #[test]
    fn test_compose_cmd_label_all_variants() {
        assert_eq!(ComposeCmd::Pull.label(), "pull");
        assert_eq!(ComposeCmd::Up.label(), "up");
        assert_eq!(ComposeCmd::Rebuild.label(), "rebuild");
        assert_eq!(ComposeCmd::Stop.label(), "stop");
        assert_eq!(ComposeCmd::Down.label(), "down");
        assert_eq!(ComposeCmd::Restart.label(), "restart");
        assert_eq!(ComposeCmd::Rm.label(), "rm");
        assert_eq!(ComposeCmd::Rmi.label(), "rmi");
    }

    #[test]
    fn test_parse_affected_containers_pull() {
        let stdout = "Pulling service1 ... done\nPull complete\nPull complete\n";
        assert_eq!(parse_affected_containers(stdout, "", &ComposeCmd::Pull), 2);
    }

    #[test]
    fn test_parse_affected_containers_pull_new_format() {
        let stderr = "service1 Pulled\nservice2 Pulled\n";
        assert_eq!(parse_affected_containers("", stderr, &ComposeCmd::Pull), 2);
    }

    #[test]
    fn test_parse_affected_containers_up() {
        let stderr = "Container app-1  Started\nContainer db-1  Created\n";
        assert_eq!(parse_affected_containers("", stderr, &ComposeCmd::Up), 2);
    }

    #[test]
    fn test_parse_affected_containers_rebuild() {
        let stderr = "Container app-1  Started\nContainer app-1  Created\n";
        assert_eq!(
            parse_affected_containers("", stderr, &ComposeCmd::Rebuild),
            2
        );
    }

    #[test]
    fn test_parse_affected_containers_stop() {
        let stderr = "Container app-1  Stopped\nContainer db-1  Stopped\n";
        assert_eq!(parse_affected_containers("", stderr, &ComposeCmd::Stop), 2);
    }

    #[test]
    fn test_parse_affected_containers_down() {
        let stderr = "Container app-1  Stopped\nContainer app-1  Removed\n";
        assert_eq!(parse_affected_containers("", stderr, &ComposeCmd::Down), 2);
    }

    #[test]
    fn test_parse_affected_containers_restart() {
        let stderr = "Container app-1  Started\n";
        assert_eq!(
            parse_affected_containers("", stderr, &ComposeCmd::Restart),
            1
        );
    }

    #[test]
    fn test_parse_affected_containers_rm() {
        let stderr = "Container app-1  Removed\nContainer db-1  Removed\n";
        assert_eq!(parse_affected_containers("", stderr, &ComposeCmd::Rm), 2);
    }

    #[test]
    fn test_parse_affected_containers_rmi() {
        let stderr = "Container app-1  Removed\n";
        assert_eq!(parse_affected_containers("", stderr, &ComposeCmd::Rmi), 1);
    }

    #[test]
    fn test_parse_affected_containers_empty_output() {
        assert_eq!(parse_affected_containers("", "", &ComposeCmd::Pull), 0);
        assert_eq!(parse_affected_containers("", "", &ComposeCmd::Up), 0);
        assert_eq!(parse_affected_containers("", "", &ComposeCmd::Stop), 0);
    }
}
