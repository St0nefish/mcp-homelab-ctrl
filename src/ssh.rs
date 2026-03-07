use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::error::{DeployerError, SshError};
use crate::output;

/// (path, owner, group, mode) for file permission configs
pub type FilePermConfig = (String, Option<String>, Option<String>, Option<String>);

pub trait CommandRunner: Send + Sync {
    fn run(&self, cmd: &mut Command) -> Result<Output, std::io::Error>;
    fn run_with_stdin(&self, cmd: &mut Command, stdin_data: &str)
        -> Result<Output, std::io::Error>;
}

pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, cmd: &mut Command) -> Result<Output, std::io::Error> {
        cmd.output()
    }

    fn run_with_stdin(
        &self,
        cmd: &mut Command,
        stdin_data: &str,
    ) -> Result<Output, std::io::Error> {
        use std::io::Write;
        use std::process::Stdio;

        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(ref mut stdin) = child.stdin {
            stdin.write_all(stdin_data.as_bytes())?;
        }
        drop(child.stdin.take());

        child.wait_with_output()
    }
}

#[allow(dead_code)]
pub struct SshClient {
    host: String,
    user: String,
    port: u16,
    target: String,
    control_path: PathBuf,
    ssh_opts: Vec<String>,
    runner: Box<dyn CommandRunner>,
}

impl SshClient {
    pub fn new(
        host: &str,
        user: &str,
        port: u16,
        identity_file: Option<&Path>,
        strict_host_checking: bool,
    ) -> Self {
        Self::with_runner(
            host,
            user,
            port,
            identity_file,
            strict_host_checking,
            Box::new(SystemCommandRunner),
        )
    }

    pub fn with_runner(
        host: &str,
        user: &str,
        port: u16,
        identity_file: Option<&Path>,
        strict_host_checking: bool,
        runner: Box<dyn CommandRunner>,
    ) -> Self {
        let control_dir = PathBuf::from("/tmp/homelab-deployer-ssh");
        let _ = std::fs::create_dir_all(&control_dir);
        let control_path =
            control_dir.join(format!("cm-{user}@{host}:{port}-{}", std::process::id()));

        let mut ssh_opts = vec![
            "-o".to_string(),
            "ControlMaster=auto".to_string(),
            "-o".to_string(),
            format!("ControlPath={}", control_path.display()),
            "-o".to_string(),
            "ControlPersist=60".to_string(),
        ];

        if let Some(key) = identity_file {
            ssh_opts.push("-i".to_string());
            ssh_opts.push(key.display().to_string());
        }

        if !strict_host_checking {
            ssh_opts.push("-o".to_string());
            ssh_opts.push("StrictHostKeyChecking=no".to_string());
            ssh_opts.push("-o".to_string());
            ssh_opts.push("UserKnownHostsFile=/dev/null".to_string());
        }

        Self {
            host: host.to_string(),
            user: user.to_string(),
            port,
            target: format!("{user}@{host}"),
            control_path,
            ssh_opts,
            runner,
        }
    }

    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn run_remote(
        &self,
        command: &str,
        hide_output: bool,
        check: bool,
    ) -> Result<String, DeployerError> {
        let mut cmd = Command::new("ssh");
        for opt in &self.ssh_opts {
            cmd.arg(opt);
        }
        cmd.arg("-p").arg(self.port.to_string());
        cmd.arg(&self.target);
        cmd.arg(command);

        let output = self.runner.run(&mut cmd).map_err(|e| {
            DeployerError::Ssh(SshError::General(format!("Failed to execute ssh: {e}")))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let code = output.status.code().unwrap_or(1);

            if !check {
                return Err(DeployerError::Ssh(SshError::Command {
                    message: format!(
                        "Remote command failed on {}\nCommand: {command}\nExit code: {code}\nStderr: {stderr}",
                        self.target
                    ),
                    returncode: code,
                    stderr,
                }));
            }

            let err = if code == 255 {
                SshError::Connection {
                    message: format!(
                        "Remote command failed on {}\nCommand: {command}\nExit code: {code}\nStderr: {stderr}",
                        self.target
                    ),
                    returncode: code,
                    stderr,
                }
            } else {
                SshError::Command {
                    message: format!(
                        "Remote command failed on {}\nCommand: {command}\nExit code: {code}\nStderr: {stderr}",
                        self.target
                    ),
                    returncode: code,
                    stderr,
                }
            };

            output::log_error(&err.to_string());
            return Err(DeployerError::Ssh(err));
        }

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if !hide_output && !stdout.is_empty() {
            print!("{stdout}");
        }
        Ok(stdout.trim().to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn rsync(
        &self,
        source: &Path,
        destination: &Path,
        exclude: &[&str],
        dir_mode: &str,
        file_mode: &str,
        owner: Option<&str>,
        group: Option<&str>,
    ) -> Result<(), DeployerError> {
        output::log_step(&format!(
            "Syncing files to {}:{}",
            self.target,
            destination.display()
        ));

        let ssh_opts_str = self.ssh_opts.join(" ");

        let mut cmd = Command::new("rsync");
        cmd.arg("-rl")
            .arg("--checksum")
            .arg(format!("--chmod=D{dir_mode},F{file_mode}"))
            .arg("-e")
            .arg(format!("ssh {ssh_opts_str} -p {}", self.port));

        if owner.is_some() || group.is_some() {
            cmd.arg("--rsync-path=sudo rsync");
            let ownership = format!("{}:{}", owner.unwrap_or(""), group.unwrap_or(""));
            cmd.arg(format!("--chown={ownership}"));
        }

        for pattern in exclude {
            cmd.arg("--exclude").arg(pattern);
        }

        cmd.arg(format!("{}/", source.display()));
        cmd.arg(format!("{}:{}/", self.target, destination.display()));

        let output = self.runner.run(&mut cmd).map_err(|e| {
            DeployerError::Ssh(SshError::General(format!("Failed to execute rsync: {e}")))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let code = output.status.code().unwrap_or(1);
            output::log_error(&format!(
                "rsync failed\nExit code: {code}\nStderr: {stderr}"
            ));
            return Err(DeployerError::Ssh(SshError::General(format!(
                "rsync failed with exit code {code}: {stderr}"
            ))));
        }

        output::log_info("Files synced successfully");
        Ok(())
    }

    pub fn apply_ownership(
        &self,
        path: &str,
        owner: &str,
        group: &str,
        recursive: bool,
    ) -> Result<(), DeployerError> {
        let path_quoted = shell_quote(path);
        let owner_quoted = shell_quote(owner);
        let group_quoted = shell_quote(group);
        let r_flag = if recursive { "-R " } else { "" };
        let cmd = format!("sudo chown {r_flag}{owner_quoted}:{group_quoted} {path_quoted}");
        self.run_remote(&cmd, true, true)?;
        Ok(())
    }

    pub fn apply_file_permissions(
        &self,
        base_path: &str,
        file_configs: &[FilePermConfig],
    ) -> Result<(), DeployerError> {
        for (rel_path, owner, group, mode) in file_configs {
            let full_path = format!("{base_path}/{rel_path}");
            let path_quoted = shell_quote(&full_path);

            if owner.is_some() || group.is_some() {
                let owner_str = owner.as_deref().unwrap_or("");
                let group_str = group.as_deref().unwrap_or("");
                if !owner_str.is_empty() || !group_str.is_empty() {
                    let ownership = if group_str.is_empty() {
                        owner_str.to_string()
                    } else {
                        format!("{owner_str}:{group_str}")
                    };
                    let cmd = format!("sudo chown {} {path_quoted}", shell_quote(&ownership));
                    self.run_remote(&cmd, true, true)?;
                }
            }

            if let Some(m) = mode {
                let cmd = format!("sudo chmod {} {path_quoted}", shell_quote(m));
                self.run_remote(&cmd, true, true)?;
            }
        }
        Ok(())
    }

    pub fn write_remote_file(
        &self,
        content: &str,
        remote_path: &str,
        mode: u32,
    ) -> Result<(), DeployerError> {
        output::log_step(&format!("Writing {remote_path} on {}", self.target));

        let path_quoted = shell_quote(remote_path);
        let mode_str = format!("{mode:o}");
        let remote_cmd = format!("cat > {path_quoted} && chmod {mode_str} {path_quoted}");

        let mut cmd = Command::new("ssh");
        for opt in &self.ssh_opts {
            cmd.arg(opt);
        }
        cmd.arg("-p").arg(self.port.to_string());
        cmd.arg(&self.target);
        cmd.arg(&remote_cmd);

        let output = self.runner.run_with_stdin(&mut cmd, content).map_err(|e| {
            DeployerError::Ssh(SshError::General(format!(
                "Failed to write {remote_path}: {e}"
            )))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let code = output.status.code().unwrap_or(1);
            output::log_error(&format!(
                "Failed to write {remote_path} on {}\nExit code: {code}\nStderr: {stderr}",
                self.target
            ));
            return Err(DeployerError::Ssh(SshError::General(format!(
                "Failed to write {remote_path}: {stderr}"
            ))));
        }

        output::log_info(&format!("Written {remote_path} on {}", self.target));
        Ok(())
    }

    pub fn prepare_directory(
        &self,
        path: &str,
        owner: &str,
        group: &str,
        mode: Option<&str>,
    ) -> Result<bool, DeployerError> {
        let path_quoted = shell_quote(path);

        // Check if directory exists and get current state
        let check_cmd = format!("stat -c '%U\\t%G\\t%a' {path_quoted} 2>/dev/null");
        match self.run_remote(&check_cmd, true, false) {
            Ok(stat_output) => {
                let parts: Vec<&str> = stat_output.trim().split('\t').collect();
                if parts.len() == 3 {
                    let (current_owner, current_group, current_mode) =
                        (parts[0], parts[1], parts[2]);

                    if current_owner != owner {
                        output::log_warn(&format!(
                            "  Directory {path} owner mismatch: {current_owner} (config: {owner})"
                        ));
                    }
                    if current_group != group {
                        output::log_warn(&format!(
                            "  Directory {path} group mismatch: {current_group} (config: {group})"
                        ));
                    }
                    if let Some(m) = mode {
                        if current_mode != m {
                            output::log_warn(&format!(
                                "  Directory {path} mode mismatch: {current_mode} (config: {m})"
                            ));
                        }
                    }

                    output::log_info(&format!(
                        "Directory exists: {path} ({current_owner}:{current_group})"
                    ));
                    return Ok(false);
                }
            }
            Err(_) => {
                // Directory doesn't exist - fall through to create
            }
        }

        // Create directory
        output::log_step(&format!("Creating directory {path} on {}", self.target));
        let owner_quoted = shell_quote(owner);
        let group_quoted = shell_quote(group);
        let mut mkdir_cmd = format!(
            "sudo mkdir -p {path_quoted} && sudo chown {owner_quoted}:{group_quoted} {path_quoted}"
        );

        if let Some(m) = mode {
            let mode_quoted = shell_quote(m);
            mkdir_cmd.push_str(&format!(" && sudo chmod {mode_quoted} {path_quoted}"));
        }

        self.run_remote(&mkdir_cmd, true, true)?;

        let mode_str = mode.map(|m| format!(", mode {m}")).unwrap_or_default();
        output::log_info(&format!(
            "Directory created: {path} ({owner}:{group}{mode_str})"
        ));
        Ok(true)
    }

    pub fn close(&self) {
        if self.control_path.exists() {
            let mut cmd = Command::new("ssh");
            cmd.arg("-O")
                .arg("exit")
                .arg("-o")
                .arg(format!("ControlPath={}", self.control_path.display()))
                .arg(&self.target);

            let _ = self.runner.run(&mut cmd);
            let _ = std::fs::remove_file(&self.control_path);
        }
    }
}

impl Drop for SshClient {
    fn drop(&mut self) {
        self.close();
    }
}

fn shell_quote(s: &str) -> String {
    shlex::try_quote(s)
        .unwrap_or(std::borrow::Cow::Borrowed(s))
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{mock_ssh_client, MockCommandRunner, MockResponse};

    #[test]
    fn test_ssh_client_creation() {
        let mock = MockCommandRunner::new(vec![]);
        let client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));
        assert_eq!(client.target(), "deploy@test-host");
    }

    #[test]
    fn test_run_remote_success() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: "hello world\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        let result = client.run_remote("echo hello", true, true).unwrap();
        assert_eq!(result, "hello world");

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].contains(&"echo hello".to_string()));
    }

    #[test]
    fn test_run_remote_failure() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "command not found".to_string(),
            exit_code: 127,
        }]);

        let result = client.run_remote("bad-command", true, true);
        assert!(result.is_err());
    }

    #[test]
    fn test_ssh_opts_with_identity_file() {
        let mock = MockCommandRunner::new(vec![]);
        let client = SshClient::with_runner(
            "test-host",
            "deploy",
            22,
            Some(Path::new("/path/to/key")),
            true,
            Box::new(mock),
        );
        assert!(client.ssh_opts.contains(&"-i".to_string()));
        assert!(client.ssh_opts.contains(&"/path/to/key".to_string()));
    }

    #[test]
    fn test_ssh_opts_no_strict_host_check() {
        let mock = MockCommandRunner::new(vec![]);
        let client = SshClient::with_runner("test-host", "deploy", 22, None, false, Box::new(mock));
        assert!(client
            .ssh_opts
            .contains(&"StrictHostKeyChecking=no".to_string()));
        assert!(client
            .ssh_opts
            .contains(&"UserKnownHostsFile=/dev/null".to_string()));
    }

    // --- run_remote ---

    #[test]
    fn test_run_remote_exit255_check_true_gives_connection_error() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "Connection refused".to_string(),
            exit_code: 255,
        }]);

        let result = client.run_remote("echo hi", true, true);
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Connection { .. }) => {}
            other => panic!("expected SshError::Connection, got {other:?}"),
        }
    }

    #[test]
    fn test_run_remote_non255_check_true_gives_command_error() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "not found".to_string(),
            exit_code: 127,
        }]);

        let result = client.run_remote("bad-cmd", true, true);
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Command { .. }) => {}
            other => panic!("expected SshError::Command, got {other:?}"),
        }
    }

    #[test]
    fn test_run_remote_check_false_exit255_gives_command_error_not_connection() {
        // When check=false, even exit 255 should give SshError::Command (no Connection check).
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "Connection refused".to_string(),
            exit_code: 255,
        }]);

        let result = client.run_remote("echo hi", true, false);
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Command { .. }) => {}
            other => panic!("expected SshError::Command, got {other:?}"),
        }
    }

    #[test]
    fn test_run_remote_empty_stdout_returns_empty_string() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        let result = client.run_remote("true", true, true).unwrap();
        assert_eq!(result, "");
    }

    // --- rsync ---

    #[test]
    fn test_rsync_basic_args() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        client
            .rsync(
                Path::new("/src"),
                Path::new("/dst"),
                &[],
                "755",
                "644",
                None,
                None,
            )
            .unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let args = &recorded[0];
        // program is rsync
        assert_eq!(args[0], "rsync");
        // must contain -rl
        assert!(args.contains(&"-rl".to_string()), "missing -rl in {args:?}");
        // must contain --checksum
        assert!(
            args.contains(&"--checksum".to_string()),
            "missing --checksum in {args:?}"
        );
        // must contain -e
        assert!(args.contains(&"-e".to_string()), "missing -e in {args:?}");
    }

    #[test]
    fn test_rsync_custom_port_in_ssh_arg() {
        let mock = MockCommandRunner::new(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);
        let calls = mock.calls.clone();
        let client =
            SshClient::with_runner("test-host", "deploy", 2222, None, true, Box::new(mock));

        client
            .rsync(
                Path::new("/src"),
                Path::new("/dst"),
                &[],
                "755",
                "644",
                None,
                None,
            )
            .unwrap();

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        // Find the value after -e and check it contains -p 2222
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            ssh_arg.contains("-p 2222"),
            "-p 2222 not found in ssh arg: {ssh_arg}"
        );
    }

    #[test]
    fn test_rsync_owner_and_group_adds_sudo_rsync_and_chown() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        client
            .rsync(
                Path::new("/src"),
                Path::new("/dst"),
                &[],
                "755",
                "644",
                Some("myuser"),
                Some("mygroup"),
            )
            .unwrap();

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        assert!(
            args.contains(&"--rsync-path=sudo rsync".to_string()),
            "--rsync-path=sudo rsync not in {args:?}"
        );
        let chown_arg = args.iter().find(|a| a.starts_with("--chown="));
        assert!(chown_arg.is_some(), "--chown= not in {args:?}");
        let chown_val = chown_arg.unwrap();
        assert!(
            chown_val.contains("myuser") && chown_val.contains("mygroup"),
            "unexpected chown value: {chown_val}"
        );
    }

    #[test]
    fn test_rsync_owner_only_no_group_chown_has_trailing_colon() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        client
            .rsync(
                Path::new("/src"),
                Path::new("/dst"),
                &[],
                "755",
                "644",
                Some("myuser"),
                None,
            )
            .unwrap();

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        let chown_arg = args
            .iter()
            .find(|a| a.starts_with("--chown="))
            .expect("--chown= not found");
        // owner only: format is "owner:" (group defaults to "")
        assert!(
            chown_arg.contains("myuser:"),
            "expected 'myuser:' in {chown_arg}"
        );
    }

    #[test]
    fn test_rsync_no_ownership_no_rsync_path() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        client
            .rsync(
                Path::new("/src"),
                Path::new("/dst"),
                &[],
                "755",
                "644",
                None,
                None,
            )
            .unwrap();

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        assert!(
            !args.iter().any(|a| a.starts_with("--rsync-path")),
            "--rsync-path should not appear when owner and group are None: {args:?}"
        );
    }

    #[test]
    fn test_rsync_excludes_appear_in_args() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        client
            .rsync(
                Path::new("/src"),
                Path::new("/dst"),
                &["*.log", ".git"],
                "755",
                "644",
                None,
                None,
            )
            .unwrap();

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        let exclude_positions: Vec<usize> = args
            .iter()
            .enumerate()
            .filter_map(|(i, a)| if a == "--exclude" { Some(i) } else { None })
            .collect();
        assert_eq!(
            exclude_positions.len(),
            2,
            "expected 2 --exclude flags, got {}: {args:?}",
            exclude_positions.len()
        );
        assert_eq!(args[exclude_positions[0] + 1], "*.log");
        assert_eq!(args[exclude_positions[1] + 1], ".git");
    }

    #[test]
    fn test_rsync_failure_propagates_error() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "rsync error".to_string(),
            exit_code: 23,
        }]);

        let result = client.rsync(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
        );
        assert!(result.is_err());
    }

    // --- write_remote_file ---

    #[test]
    fn test_write_remote_file_command_structure() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        client
            .write_remote_file("content", "/etc/myfile", 0o600)
            .unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let args = &recorded[0];
        // The last arg is the remote command string
        let remote_cmd = args.last().expect("no args");
        assert!(
            remote_cmd.contains("cat >"),
            "expected 'cat >' in: {remote_cmd}"
        );
        assert!(
            remote_cmd.contains("chmod"),
            "expected 'chmod' in: {remote_cmd}"
        );
    }

    #[test]
    fn test_write_remote_file_default_mode_600() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        client
            .write_remote_file("data", "/tmp/testfile", 0o600)
            .unwrap();

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        let remote_cmd = args.last().unwrap();
        // 0o600 formatted as octal is "600"
        assert!(
            remote_cmd.contains("600"),
            "expected '600' mode in: {remote_cmd}"
        );
    }

    #[test]
    fn test_write_remote_file_failure_returns_error() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "permission denied".to_string(),
            exit_code: 1,
        }]);

        let result = client.write_remote_file("data", "/etc/protected", 0o600);
        assert!(result.is_err());
    }

    // --- prepare_directory ---

    #[test]
    fn test_prepare_directory_creates_when_stat_fails() {
        // First response: stat fails (dir doesn't exist) → run_remote returns Err → falls through
        // Second response: mkdir succeeds
        let (client, _) = mock_ssh_client(vec![
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1, // stat failure
            },
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0, // mkdir success
            },
        ]);

        let result = client
            .prepare_directory("/srv/app", "deploy", "deploy", None)
            .unwrap();
        // returns true when it creates
        assert!(result);
    }

    #[test]
    fn test_prepare_directory_skips_existing_when_stat_succeeds() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: "deploy\tdeploy\t755".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        let result = client
            .prepare_directory("/srv/app", "deploy", "deploy", None)
            .unwrap();
        // returns false when it skips
        assert!(!result);
    }

    #[test]
    fn test_prepare_directory_warns_on_owner_mismatch_returns_false() {
        // stat returns different owner
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: "root\tdeploy\t755".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        let result = client
            .prepare_directory("/srv/app", "deploy", "deploy", None)
            .unwrap();
        assert!(!result);
    }

    #[test]
    fn test_prepare_directory_warns_on_group_mismatch_returns_false() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: "deploy\troot\t755".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        let result = client
            .prepare_directory("/srv/app", "deploy", "deploy", None)
            .unwrap();
        assert!(!result);
    }

    #[test]
    fn test_prepare_directory_warns_on_mode_mismatch_returns_false() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: "deploy\tdeploy\t700".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        let result = client
            .prepare_directory("/srv/app", "deploy", "deploy", Some("755"))
            .unwrap();
        assert!(!result);
    }

    #[test]
    fn test_prepare_directory_creates_with_mode_param() {
        // stat fails → create with mode
        let (client, calls) = mock_ssh_client(vec![
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1,
            },
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
        ]);

        let result = client
            .prepare_directory("/srv/app", "deploy", "deploy", Some("750"))
            .unwrap();
        assert!(result);

        // The mkdir command (second call) should include chmod with mode 750
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let mkdir_args = &recorded[1];
        let mkdir_cmd = mkdir_args.last().unwrap();
        assert!(
            mkdir_cmd.contains("750"),
            "expected mode '750' in mkdir cmd: {mkdir_cmd}"
        );
    }

    #[test]
    fn test_prepare_directory_mkdir_failure_propagates_error() {
        // stat fails → mkdir also fails → should propagate error
        let (client, _) = mock_ssh_client(vec![
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1, // stat failure
            },
            MockResponse {
                stdout: String::new(),
                stderr: "permission denied".to_string(),
                exit_code: 1, // mkdir failure
            },
        ]);

        let result = client.prepare_directory("/srv/app", "deploy", "deploy", None);
        assert!(result.is_err());
    }

    // --- apply_ownership ---

    #[test]
    fn test_apply_ownership_recursive_flag_present() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        client
            .apply_ownership("/srv/app", "deploy", "deploy", true)
            .unwrap();

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        let cmd = args.last().unwrap();
        assert!(
            cmd.contains("-R"),
            "expected '-R' flag in recursive chown: {cmd}"
        );
    }

    #[test]
    fn test_apply_ownership_non_recursive_no_r_flag() {
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        client
            .apply_ownership("/srv/app", "deploy", "deploy", false)
            .unwrap();

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        let cmd = args.last().unwrap();
        assert!(
            !cmd.contains("-R"),
            "expected no '-R' flag in non-recursive chown: {cmd}"
        );
    }

    // --- apply_file_permissions ---

    #[test]
    fn test_apply_file_permissions_empty_list_no_calls() {
        let (client, calls) = mock_ssh_client(vec![]);

        client.apply_file_permissions("/srv/app", &[]).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 0);
    }

    #[test]
    fn test_apply_file_permissions_owner_group_mode_issues_chown_and_chmod() {
        // Expects 2 calls: chown then chmod
        let (client, calls) = mock_ssh_client(vec![
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
        ]);

        let configs: &[FilePermConfig] = &[(
            "config.yml".to_string(),
            Some("deploy".to_string()),
            Some("deploy".to_string()),
            Some("640".to_string()),
        )];
        client.apply_file_permissions("/srv/app", configs).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 2, "expected chown + chmod calls");
        let chown_cmd = recorded[0].last().unwrap();
        assert!(
            chown_cmd.contains("chown"),
            "first call should be chown: {chown_cmd}"
        );
        let chmod_cmd = recorded[1].last().unwrap();
        assert!(
            chmod_cmd.contains("chmod"),
            "second call should be chmod: {chmod_cmd}"
        );
    }

    #[test]
    fn test_apply_file_permissions_mode_only_no_chown() {
        // Only mode, no owner or group → only chmod call
        let (client, calls) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        let configs: &[FilePermConfig] = &[(
            "secret.key".to_string(),
            None,
            None,
            Some("600".to_string()),
        )];
        client.apply_file_permissions("/srv/app", configs).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1, "expected only chmod call");
        let cmd = recorded[0].last().unwrap();
        assert!(cmd.contains("chmod"), "only call should be chmod: {cmd}");
        assert!(!cmd.contains("chown"), "should not contain chown: {cmd}");
    }

    #[test]
    fn test_apply_file_permissions_multiple_files() {
        // Two files each with owner+group+mode → 4 calls total (2 chown + 2 chmod)
        let (client, calls) = mock_ssh_client(vec![
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            },
        ]);

        let configs: &[FilePermConfig] = &[
            (
                "file1.txt".to_string(),
                Some("deploy".to_string()),
                Some("deploy".to_string()),
                Some("644".to_string()),
            ),
            (
                "file2.txt".to_string(),
                Some("deploy".to_string()),
                Some("deploy".to_string()),
                Some("600".to_string()),
            ),
        ];
        client.apply_file_permissions("/srv/app", configs).unwrap();

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 4, "expected 4 calls (chown+chmod per file)");
    }
}
