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
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    pub struct MockCommandRunner {
        pub responses: Arc<Mutex<Vec<MockResponse>>>,
        pub calls: Arc<Mutex<Vec<Vec<String>>>>,
    }

    pub struct MockResponse {
        pub stdout: String,
        pub stderr: String,
        pub exit_code: i32,
    }

    impl MockCommandRunner {
        pub fn new(responses: Vec<MockResponse>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses)),
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn make_output(resp: &MockResponse) -> Output {
            use std::os::unix::process::ExitStatusExt;
            Output {
                status: std::process::ExitStatus::from_raw(resp.exit_code << 8),
                stdout: resp.stdout.as_bytes().to_vec(),
                stderr: resp.stderr.as_bytes().to_vec(),
            }
        }
    }

    impl CommandRunner for MockCommandRunner {
        fn run(&self, cmd: &mut Command) -> Result<Output, std::io::Error> {
            let args: Vec<String> =
                std::iter::once(cmd.get_program().to_string_lossy().into_owned())
                    .chain(cmd.get_args().map(|a| a.to_string_lossy().into_owned()))
                    .collect();
            self.calls.lock().unwrap().push(args);

            let mut responses = self.responses.lock().unwrap();
            if responses.is_empty() {
                use std::os::unix::process::ExitStatusExt;
                return Ok(Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                });
            }
            let resp = responses.remove(0);
            Ok(Self::make_output(&resp))
        }

        fn run_with_stdin(
            &self,
            cmd: &mut Command,
            _stdin_data: &str,
        ) -> Result<Output, std::io::Error> {
            self.run(cmd)
        }
    }

    #[test]
    fn test_ssh_client_creation() {
        let mock = MockCommandRunner::new(vec![]);
        let client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));
        assert_eq!(client.target(), "deploy@test-host");
    }

    #[test]
    fn test_run_remote_success() {
        let mock = MockCommandRunner::new(vec![MockResponse {
            stdout: "hello world\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }]);
        let calls = mock.calls.clone();
        let client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));

        let result = client.run_remote("echo hello", true, true).unwrap();
        assert_eq!(result, "hello world");

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].contains(&"echo hello".to_string()));
    }

    #[test]
    fn test_run_remote_failure() {
        let mock = MockCommandRunner::new(vec![MockResponse {
            stdout: String::new(),
            stderr: "command not found".to_string(),
            exit_code: 127,
        }]);
        let client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));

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
}
