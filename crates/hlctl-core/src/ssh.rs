//! Async SSH runner for homelab-ctl.
//!
//! Mirrors the option set from homelab-deployer's sync `SshClient` but uses
//! `tokio::process` and the `SshRunner` trait so callers are testable offline
//! via `MockSshRunner`.

use std::collections::VecDeque;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use crate::error::SshError;

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// Configuration knobs forwarded to the `ssh` binary.
#[derive(Debug, Clone)]
pub struct SshOpts {
    /// Optional path to an identity file (`-i`).
    pub identity_file: Option<PathBuf>,
    /// `ConnectTimeout` in seconds (default 30).
    pub connect_timeout: u32,
    /// `ServerAliveInterval` in seconds (default 15).
    pub server_alive_interval: u32,
    /// `ServerAliveCountMax` (default 3).
    pub server_alive_count_max: u32,
    /// `ControlPersist` in seconds (default 60).
    pub control_persist: u32,
    /// When `false`, adds `-o StrictHostKeyChecking=accept-new` (default true).
    pub strict_host_checking: bool,
}

impl Default for SshOpts {
    fn default() -> Self {
        Self {
            identity_file: None,
            connect_timeout: 30,
            server_alive_interval: 15,
            server_alive_count_max: 3,
            control_persist: 60,
            strict_host_checking: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// Captured output from a remote SSH command.
#[derive(Debug, Clone)]
pub struct SshOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

impl SshOutput {
    /// Convenience constructor for terse test setup.
    pub fn ok(stdout: &str) -> Self {
        Self {
            stdout: stdout.to_owned(),
            stderr: String::new(),
            exit_code: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Trait
// ---------------------------------------------------------------------------

#[async_trait::async_trait]
pub trait SshRunner: Send + Sync {
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &str,
    ) -> std::result::Result<SshOutput, SshError>;
}

// ---------------------------------------------------------------------------
// ControlPath helpers
// ---------------------------------------------------------------------------

/// Return the first 16 hex chars of `SHA-256("{user}@{host}:22")`.
fn control_path_hash(user: &str, host: &str) -> String {
    let key = format!("{user}@{host}:22");
    let digest = Sha256::digest(key.as_bytes());
    let hex = format!("{digest:x}");
    hex[..16].to_string()
}

/// Ensure `/tmp/homelab-ctl-ssh-<pid>` exists with mode 0700.
/// Tolerates `AlreadyExists`; corrects permissions in that case.
fn ensure_control_dir(pid: u32) -> PathBuf {
    let dir = PathBuf::from(format!("/tmp/homelab-ctl-ssh-{pid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Correct permissions defensively (TOCTOU mitigation).
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Err(_) => {
            // Cannot create; ssh will fail later when it tries to use ControlPath.
        }
    }
    dir
}

// ---------------------------------------------------------------------------
// SystemSshRunner
// ---------------------------------------------------------------------------

/// Runs SSH commands using the system `ssh` binary via `tokio::process`.
pub struct SystemSshRunner {
    opts: SshOpts,
}

impl SystemSshRunner {
    pub fn new(opts: SshOpts) -> Self {
        Self { opts }
    }

    /// Build the argument list for `ssh`.
    ///
    /// Argument order (mirrors homelab-deployer exactly):
    /// 1. `-o ControlMaster=auto`
    /// 2. `-o ControlPath=<path>`
    /// 3. `-o ControlPersist=<n>`
    /// 4. `-o ConnectTimeout=<n>`
    /// 5. `-o ServerAliveInterval=<n>`
    /// 6. `-o ServerAliveCountMax=<n>`
    /// 7. `-i <identity>` (only when set)
    /// 8. `-o StrictHostKeyChecking=accept-new` (only when `!strict_host_checking`)
    /// 9. `<user>@<host>`
    /// 10. `<command>`
    pub fn build_args(&self, host: &str, user: &str, command: &str) -> Vec<String> {
        let pid = std::process::id();
        let control_dir = ensure_control_dir(pid);
        let hash = control_path_hash(user, host);
        let control_path = control_dir.join(format!("cm-{hash}-{pid}"));

        let mut args = vec![
            "-o".to_string(),
            "ControlMaster=auto".to_string(),
            "-o".to_string(),
            format!("ControlPath={}", control_path.display()),
            "-o".to_string(),
            format!("ControlPersist={}", self.opts.control_persist),
            "-o".to_string(),
            format!("ConnectTimeout={}", self.opts.connect_timeout),
            "-o".to_string(),
            format!("ServerAliveInterval={}", self.opts.server_alive_interval),
            "-o".to_string(),
            format!("ServerAliveCountMax={}", self.opts.server_alive_count_max),
        ];

        if let Some(ref key) = self.opts.identity_file {
            args.push("-i".to_string());
            args.push(key.display().to_string());
        }

        if !self.opts.strict_host_checking {
            args.push("-o".to_string());
            args.push("StrictHostKeyChecking=accept-new".to_string());
        }

        args.push(format!("{user}@{host}"));
        args.push(command.to_string());

        args
    }
}

#[async_trait::async_trait]
impl SshRunner for SystemSshRunner {
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &str,
    ) -> std::result::Result<SshOutput, SshError> {
        let args = self.build_args(host, user, command);

        let output = tokio::process::Command::new("ssh")
            .args(&args)
            .output()
            .await
            .map_err(|e| SshError::Command {
                message: format!("failed to execute ssh: {e}"),
                returncode: -1,
                stderr: String::new(),
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_string();
        let stderr = String::from_utf8_lossy(&output.stderr)
            .trim_end()
            .to_string();

        match output.status.code() {
            Some(0) => Ok(SshOutput {
                stdout,
                stderr,
                exit_code: 0,
            }),
            Some(255) => Err(SshError::Connection {
                node: host.to_string(),
                message: stderr,
            }),
            Some(n) => Err(SshError::Command {
                message: format!("ssh command exited {n}"),
                returncode: n,
                stderr,
            }),
            None => Err(SshError::Command {
                message: "killed by signal".to_string(),
                returncode: -1,
                stderr,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// shell_quote
// ---------------------------------------------------------------------------

/// Shell-quote `s` for safe inclusion in a shell command string.
///
/// Returns `Err(SshError::Quote)` if `s` cannot be safely quoted (e.g. it
/// contains a null byte).
pub fn shell_quote(s: &str) -> std::result::Result<String, SshError> {
    shlex::try_quote(s)
        .map(|cow| cow.into_owned())
        .map_err(|_| SshError::Quote(format!("cannot quote: {s:?}")))
}

// ---------------------------------------------------------------------------
// MockSshRunner
// ---------------------------------------------------------------------------

/// A canned-response SSH runner for offline unit tests.
///
/// Responses are popped in order from the front of the queue.  If the queue
/// is exhausted a `Command` error is returned (instead of panicking) so that
/// tests remain deterministic even when an unexpected call is made.
pub struct MockSshRunner {
    responses: Mutex<VecDeque<std::result::Result<SshOutput, SshError>>>,
    calls: Mutex<Vec<(String, String, String)>>,
}

impl MockSshRunner {
    pub fn new(responses: Vec<std::result::Result<SshOutput, SshError>>) -> Self {
        Self {
            responses: Mutex::new(VecDeque::from(responses)),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Return all recorded `(host, user, command)` tuples in call order.
    pub fn recorded_calls(&self) -> Vec<(String, String, String)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl SshRunner for MockSshRunner {
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &str,
    ) -> std::result::Result<SshOutput, SshError> {
        self.calls
            .lock()
            .unwrap()
            .push((host.to_string(), user.to_string(), command.to_string()));

        let mut queue = self.responses.lock().unwrap();
        queue.pop_front().unwrap_or_else(|| {
            Err(SshError::Command {
                message: "MockSshRunner: response queue exhausted".to_string(),
                returncode: -1,
                stderr: String::new(),
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn default_runner() -> SystemSshRunner {
        SystemSshRunner::new(SshOpts::default())
    }

    // --- build_args ---

    #[test]
    fn build_args_contains_control_master() {
        let args = default_runner().build_args("host", "user", "uptime");
        let joined = args.join(" ");
        assert!(
            joined.contains("ControlMaster=auto"),
            "expected ControlMaster=auto; got: {joined}"
        );
    }

    #[test]
    fn build_args_contains_connect_timeout() {
        let args = default_runner().build_args("host", "user", "uptime");
        let joined = args.join(" ");
        assert!(
            joined.contains("ConnectTimeout=30"),
            "expected ConnectTimeout=30; got: {joined}"
        );
    }

    #[test]
    fn build_args_contains_server_alive_interval() {
        let args = default_runner().build_args("host", "user", "uptime");
        let joined = args.join(" ");
        assert!(
            joined.contains("ServerAliveInterval=15"),
            "expected ServerAliveInterval=15; got: {joined}"
        );
    }

    #[test]
    fn build_args_contains_server_alive_count_max() {
        let args = default_runner().build_args("host", "user", "uptime");
        let joined = args.join(" ");
        assert!(
            joined.contains("ServerAliveCountMax=3"),
            "expected ServerAliveCountMax=3; got: {joined}"
        );
    }

    #[test]
    fn build_args_ends_with_target_then_command() {
        let args = default_runner().build_args("myhost", "myuser", "echo hello");
        let n = args.len();
        assert!(n >= 2, "args too short: {args:?}");
        assert_eq!(args[n - 2], "myuser@myhost");
        assert_eq!(args[n - 1], "echo hello");
    }

    #[test]
    fn build_args_no_identity_by_default() {
        let args = default_runner().build_args("host", "user", "true");
        assert!(
            !args.contains(&"-i".to_string()),
            "expected no -i flag by default; got: {args:?}"
        );
    }

    #[test]
    fn build_args_with_identity_file() {
        let runner = SystemSshRunner::new(SshOpts {
            identity_file: Some(PathBuf::from("/home/user/.ssh/id_ed25519")),
            ..Default::default()
        });
        let args = runner.build_args("host", "user", "true");
        let i_pos = args.iter().position(|a| a == "-i").expect("-i not found");
        assert_eq!(args[i_pos + 1], "/home/user/.ssh/id_ed25519");
    }

    #[test]
    fn build_args_strict_host_check_no_accept_new() {
        // When strict_host_checking=true (default), accept-new must NOT appear.
        let args = default_runner().build_args("host", "user", "true");
        let joined = args.join(" ");
        assert!(
            !joined.contains("StrictHostKeyChecking"),
            "strict mode should not add StrictHostKeyChecking; got: {joined}"
        );
    }

    #[test]
    fn build_args_lax_strict_adds_accept_new() {
        let runner = SystemSshRunner::new(SshOpts {
            strict_host_checking: false,
            ..Default::default()
        });
        let args = runner.build_args("host", "user", "true");
        let joined = args.join(" ");
        assert!(
            joined.contains("StrictHostKeyChecking=accept-new"),
            "expected StrictHostKeyChecking=accept-new; got: {joined}"
        );
    }

    // --- ControlPath hash ---

    #[test]
    fn control_path_hash_is_deterministic() {
        let h1 = control_path_hash("deploy", "charlie");
        let h2 = control_path_hash("deploy", "charlie");
        assert_eq!(h1, h2);
    }

    #[test]
    fn control_path_hash_is_16_hex_chars() {
        let h = control_path_hash("root", "my.host.example.com");
        assert_eq!(h.len(), 16, "hash must be 16 chars; got len={}", h.len());
        assert!(
            h.chars().all(|c| c.is_ascii_hexdigit()),
            "hash must be hex only; got: {h}"
        );
    }

    #[test]
    fn control_path_hash_differs_for_different_inputs() {
        let h1 = control_path_hash("deploy", "host-a");
        let h2 = control_path_hash("root", "host-b");
        assert_ne!(h1, h2);
    }

    #[test]
    fn build_args_control_path_filename_format() {
        let args = default_runner().build_args("myhost", "me", "true");
        let cp_val = args
            .windows(2)
            .find(|w| w[0] == "-o" && w[1].starts_with("ControlPath="))
            .map(|w| w[1].strip_prefix("ControlPath=").unwrap())
            .expect("ControlPath not found");
        let filename = std::path::Path::new(cp_val)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            filename.starts_with("cm-"),
            "filename must start with cm-; got: {filename}"
        );
        assert!(
            !filename.contains('@'),
            "filename must not contain '@'; got: {filename}"
        );
        assert!(
            !filename.contains(':'),
            "filename must not contain ':'; got: {filename}"
        );
    }

    // --- shell_quote ---

    #[test]
    fn shell_quote_string_with_space() {
        let result = shell_quote("a b").expect("should succeed");
        assert_eq!(result, "'a b'");
    }

    #[test]
    fn shell_quote_plain_string() {
        let result = shell_quote("plain").expect("should succeed");
        assert_eq!(result, "plain");
    }

    #[test]
    fn shell_quote_null_byte_returns_err() {
        let result = shell_quote("value\0null");
        assert!(
            result.is_err(),
            "null byte must produce Err; got: {result:?}"
        );
    }

    // --- MockSshRunner ---

    #[tokio::test]
    async fn mock_pops_responses_in_order() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("first")),
            Ok(SshOutput::ok("second")),
            Err(SshError::Command {
                message: "oops".into(),
                returncode: 1,
                stderr: "bad".into(),
            }),
        ]);

        let r1 = mock.run_remote("h", "u", "cmd1").await.unwrap();
        assert_eq!(r1.stdout, "first");

        let r2 = mock.run_remote("h", "u", "cmd2").await.unwrap();
        assert_eq!(r2.stdout, "second");

        let r3 = mock.run_remote("h", "u", "cmd3").await;
        assert!(r3.is_err());
    }

    #[tokio::test]
    async fn mock_records_calls() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok("ok")), Ok(SshOutput::ok("ok"))]);

        mock.run_remote("host1", "alice", "echo 1").await.unwrap();
        mock.run_remote("host2", "bob", "echo 2").await.unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], ("host1".into(), "alice".into(), "echo 1".into()));
        assert_eq!(calls[1], ("host2".into(), "bob".into(), "echo 2".into()));
    }

    #[tokio::test]
    async fn mock_exhausted_returns_command_error() {
        let mock = MockSshRunner::new(vec![]);
        let result = mock.run_remote("h", "u", "cmd").await;
        assert!(
            result.is_err(),
            "exhausted mock must return Err; got: {result:?}"
        );
        match result.unwrap_err() {
            SshError::Command { returncode, .. } => {
                assert_eq!(returncode, -1);
            }
            other => panic!("expected Command error; got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn mock_via_trait_object() {
        // Verify the trait can be used as a dyn reference (object safety).
        let mock: Box<dyn SshRunner> = Box::new(MockSshRunner::new(vec![Ok(SshOutput::ok("hi"))]));
        let out = mock.run_remote("host", "user", "echo hi").await.unwrap();
        assert_eq!(out.stdout, "hi");
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn ssh_output_ok_helper() {
        let o = SshOutput::ok("hello");
        assert_eq!(o.stdout, "hello");
        assert_eq!(o.stderr, "");
        assert_eq!(o.exit_code, 0);
    }
}
