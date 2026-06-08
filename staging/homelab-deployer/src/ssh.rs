use std::io::{BufRead, BufReader};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output, Stdio};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::error::{DeployerError, SshError};
use crate::output;
use crate::progress::HeartbeatGuard;

/// (path, owner, group, mode) for file permission configs
pub type FilePermConfig = (String, Option<String>, Option<String>, Option<String>);

pub trait CommandRunner: Send + Sync {
    fn run(&self, cmd: &mut Command) -> Result<Output, std::io::Error>;
    fn run_with_stdin(&self, cmd: &mut Command, stdin_data: &str)
        -> Result<Output, std::io::Error>;
    /// Stream stdout and stderr of `cmd` to the terminal in real time, line
    /// by line, writing each line with the given `stderr_prefix` on stderr.
    /// Returns the final captured stdout as bytes (for error reporting) and
    /// the exit status as a synthesised `Output`.
    ///
    /// The default implementation falls back to [`Self::run`] so that
    /// mock runners in tests continue to work unmodified.
    fn run_streaming(&self, cmd: &mut Command) -> Result<Output, std::io::Error> {
        self.run(cmd)
    }
}

pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, cmd: &mut Command) -> Result<Output, std::io::Error> {
        cmd.output()
    }

    /// Stream both stdout and stderr to the terminal in real time.
    ///
    /// stdout lines are written to stdout; stderr lines are written to
    /// stderr.  Both streams are also captured and returned in the
    /// `Output` so that callers can include them in error messages.
    fn run_streaming(&self, cmd: &mut Command) -> Result<Output, std::io::Error> {
        use std::io::Write;

        let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;

        let child_stdout = child.stdout.take().expect("stdout piped");
        let child_stderr = child.stderr.take().expect("stderr piped");

        // Captured bytes for the returned Output.
        let captured_stdout = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let captured_stderr = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));

        let cap_stdout = std::sync::Arc::clone(&captured_stdout);
        let cap_stderr_clone = std::sync::Arc::clone(&captured_stderr);

        // Thread to drain stdout and echo to terminal.
        let stdout_thread = std::thread::spawn(move || {
            let reader = BufReader::new(child_stdout);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        let mut bytes = cap_stdout.lock().unwrap();
                        bytes.extend_from_slice(l.as_bytes());
                        bytes.push(b'\n');
                        drop(bytes);
                        println!("{l}");
                    }
                    Err(_) => break,
                }
            }
        });

        // Thread to drain stderr and echo to terminal.
        let stderr_thread = std::thread::spawn(move || {
            let reader = BufReader::new(child_stderr);
            let stderr_out = std::io::stderr();
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        let mut bytes = cap_stderr_clone.lock().unwrap();
                        bytes.extend_from_slice(l.as_bytes());
                        bytes.push(b'\n');
                        drop(bytes);
                        let mut handle = stderr_out.lock();
                        let _ = writeln!(handle, "{l}");
                    }
                    Err(_) => break,
                }
            }
        });

        let status = child.wait()?;
        let _ = stdout_thread.join();
        let _ = stderr_thread.join();

        let stdout = captured_stdout.lock().unwrap().clone();
        let stderr = captured_stderr.lock().unwrap().clone();

        Ok(Output {
            status,
            stdout,
            stderr,
        })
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

        // Spawn a thread to write stdin concurrently with wait_with_output's
        // stdout/stderr drain.  Writing all data synchronously before calling
        // wait_with_output can deadlock when the stdin pipe buffer fills before
        // the reader threads start (issue #262).
        let mut stdin = child.stdin.take().expect("stdin pipe");
        let data_clone = stdin_data.as_bytes().to_vec();
        let writer = std::thread::spawn(move || {
            // stdin handle is dropped at end of closure, signalling EOF to the child
            stdin.write_all(&data_clone)
        });

        let output = child.wait_with_output()?;

        writer
            .join()
            .map_err(|_| std::io::Error::other("stdin writer thread panicked"))??;

        Ok(output)
    }
}

/// Compute a 16-hex-char fingerprint of `{user}@{host}:{port}` using SHA-256.
/// Used to produce safe, collision-resistant ControlPath filenames.
fn control_path_hash(user: &str, host: &str, port: u16) -> String {
    let key = format!("{user}@{host}:{port}");
    let digest = Sha256::digest(key.as_bytes());
    // hex-encode and take first 16 characters (64 bits of SHA-256)
    let hex = format!("{digest:x}");
    hex[..16].to_string()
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
        // Per-process path: attacker cannot predict the directory name before the
        // process starts, so pre-creation is not feasible.
        let pid = process::id();
        let control_dir = PathBuf::from(format!("/tmp/homelab-deployer-ssh-{pid}"));

        // Atomically create the directory with mode 0o700 via mkdir(2).
        // DirBuilder::create (without create_all) fails if the directory already
        // exists (EEXIST), closing the TOCTOU window on the happy path.
        match std::fs::DirBuilder::new().mode(0o700).create(&control_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Race: directory already exists (e.g. attacker or previous run).
                // Verify and correct permissions, then warn.
                let _ =
                    std::fs::set_permissions(&control_dir, std::fs::Permissions::from_mode(0o700));
                output::log_verbose(
                    1,
                    &format!(
                        "ControlMaster dir already existed (TOCTOU risk): {}",
                        control_dir.display()
                    ),
                );
            }
            Err(_) => {
                // Cannot create directory; control multiplexing will simply fail
                // later when ssh tries to use the ControlPath.
            }
        }

        // Fix 3: hash user@host:port to avoid special chars and ambiguous filenames.
        let hash = control_path_hash(user, host, port);
        let control_path = control_dir.join(format!("cm-{hash}-{pid}"));

        let mut ssh_opts = vec![
            "-o".to_string(),
            "ControlMaster=auto".to_string(),
            "-o".to_string(),
            format!("ControlPath={}", control_path.display()),
            "-o".to_string(),
            "ControlPersist=60".to_string(),
            // #88: bound the initial TCP handshake so packet-dropping firewalls do not
            // stall the deploy process forever.
            "-o".to_string(),
            "ConnectTimeout=30".to_string(),
            // #88: detect a silently-dropped connection mid-session via keepalives.
            // After 3 missed responses (3 × 15 s = 45 s) the client exits with code 255.
            "-o".to_string(),
            "ServerAliveInterval=15".to_string(),
            "-o".to_string(),
            "ServerAliveCountMax=3".to_string(),
        ];

        if let Some(key) = identity_file {
            ssh_opts.push("-i".to_string());
            ssh_opts.push(key.display().to_string());
        }

        // Fix 1: when strict checking is disabled, use accept-new so that new hosts are
        // added to ~/.ssh/known_hosts on first connect but changed fingerprints are still
        // rejected.  We deliberately do NOT set UserKnownHostsFile=/dev/null — doing so
        // would silently discard all learned fingerprints and leave every connection open
        // to MITM with no warning.
        if !strict_host_checking {
            ssh_opts.push("-o".to_string());
            ssh_opts.push("StrictHostKeyChecking=accept-new".to_string());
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

    /// Run a remote command over SSH and return its stdout, trimmed of leading/trailing whitespace.
    ///
    /// Almost every caller treats the return value as a single identifier, line list, or
    /// tab-separated token — all of which benefit from stripping the trailing newline that SSH
    /// always appends.  Callers that need the exact bytes (binary data, content preservation)
    /// should use [`Self::run_remote_raw`] instead.
    ///
    /// # Parameters
    ///
    /// - `command`: the shell command to execute on the remote host.
    /// - `hide_output`: when `true`, stdout is not printed to the local terminal.
    /// - `classify_error`: controls how a non-zero exit is handled:
    ///   - `false` — "probe" mode.  Returns [`SshError::Command`] for **any** non-zero
    ///     exit (including exit 255).  No log output is emitted and the verbose
    ///     command log is suppressed.  Use this when failure is expected (e.g. `stat`
    ///     probes, existence checks).
    ///   - `true` — "strict" mode.  Exit 255 is classified as [`SshError::Connection`]
    ///     (unreachable host) and any other non-zero exit as [`SshError::Command`].
    ///     The error is returned to the caller; top-level `main()` renders it once.
    ///     Use this for every command where failure is unexpected.
    pub fn run_remote(
        &self,
        command: &str,
        hide_output: bool,
        classify_error: bool,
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

        // #176 — Verbose logging audit.
        //
        // This site logs the full remote command string at verbosity level 1 (-v).
        // Audit policy: NO caller may pass a command string that contains a secret
        // value (passwords, tokens, env-file contents, git-crypt key bytes, etc.).
        // Secrets must be delivered via stdin (see `write_remote_file`, which uses
        // `run_with_stdin`) or redacted before the command string is constructed.
        //
        // Audit result (2026-05-02, issue #176): all call sites examined — CLEAN.
        //
        //   deployment.rs      mkdir/rmdir with validated identifier paths
        //   docker.rs          docker compose/inspect/ps — container IDs and paths only
        //   healthcheck/       docker ps/inspect + operator-configured `command` field
        //                      (deploy.json literal, never a runtime secret)
        //   node_deployment.rs docker ps / docker compose ps — paths and names only
        //   ssh.rs (internal)  mkdir / chown / chmod / stat — paths and identifiers only
        //   storage/zfs.rs     zfs create/get/list/snapshot/rollback/destroy —
        //                      validated identifiers and property keys only
        //   storage/btrfs.rs   btrfs subvol / mv / mkdir — quoted paths only
        //
        // If you add a new call site, verify the command string contains no secret
        // content; if it must, send the secret via stdin or redact it before logging.
        //
        // #234 — Log on success too, not just failure, so -v shows every command sent.
        // Probe mode (classify_error=false) still suppresses the log intentionally.
        if classify_error {
            output::log_verbose(1, &format!("remote command on {}: {command}", self.target));
        }

        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let code = output.status.code().unwrap_or(1);

            if !classify_error {
                // Probe mode: return a plain Command error, no log, no verbose noise.
                return Err(DeployerError::Ssh(SshError::Command {
                    message: format!(
                        "Remote command failed on {}\nExit code: {code}\nStderr: {stderr}",
                        self.target
                    ),
                    returncode: code,
                    stdout,
                    stderr,
                }));
            }

            let err = if code == 255 {
                SshError::Connection {
                    message: format!(
                        "Remote command failed on {}\nExit code: {code}\nStderr: {stderr}",
                        self.target
                    ),
                    returncode: code,
                    stdout,
                    stderr,
                }
            } else {
                SshError::Command {
                    message: format!(
                        "Remote command failed on {}\nExit code: {code}\nStderr: {stderr}",
                        self.target
                    ),
                    returncode: code,
                    stdout,
                    stderr,
                }
            };

            return Err(DeployerError::Ssh(err));
        }

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if !hide_output && !stdout.is_empty() {
            print!("{stdout}");
        }
        Ok(stdout.trim().to_string())
    }

    /// Like [`Self::run_remote`] but returns the raw, untrimmed stdout bytes.
    ///
    /// Use this when the exact output matters (e.g. content that may have meaningful
    /// leading/trailing whitespace, or binary-adjacent payloads).
    pub fn run_remote_raw(
        &self,
        command: &str,
        hide_output: bool,
        classify_error: bool,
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

        // See audit comment in run_remote.  Same policy applies here.
        // #234 — Log on success too; probe mode (classify_error=false) still suppressed.
        if classify_error {
            output::log_verbose(1, &format!("remote command on {}: {command}", self.target));
        }

        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let code = output.status.code().unwrap_or(1);

            if !classify_error {
                return Err(DeployerError::Ssh(SshError::Command {
                    message: format!(
                        "Remote command failed on {}\nExit code: {code}\nStderr: {stderr}",
                        self.target
                    ),
                    returncode: code,
                    stdout,
                    stderr,
                }));
            }

            let err = if code == 255 {
                SshError::Connection {
                    message: format!(
                        "Remote command failed on {}\nExit code: {code}\nStderr: {stderr}",
                        self.target
                    ),
                    returncode: code,
                    stdout,
                    stderr,
                }
            } else {
                SshError::Command {
                    message: format!(
                        "Remote command failed on {}\nExit code: {code}\nStderr: {stderr}",
                        self.target
                    ),
                    returncode: code,
                    stdout,
                    stderr,
                }
            };

            return Err(DeployerError::Ssh(err));
        }

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if !hide_output && !stdout.is_empty() {
            print!("{stdout}");
        }
        // Return bytes exactly as received — no trimming.
        Ok(stdout)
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

        // Fix 4 / #90: individually shell-quote each SSH option so that values containing
        // spaces (e.g. a ControlPath with spaces) do not break rsync's -e parsing.
        // Use ? propagation instead of unwrap_or_else so that a pathological value
        // (e.g. a null byte in an identity-file path) produces a hard error rather than
        // silently injecting raw content into the shell string rsync passes to /bin/sh.
        let ssh_opts_str = self
            .ssh_opts
            .iter()
            .map(|opt| shell_quote(opt))
            .collect::<Result<Vec<_>, _>>()?
            .join(" ");

        let mut cmd = Command::new("rsync");
        // self.port is u16 (1..=65535), so port_str is always 1–5 ASCII digits —
        // no shell metacharacters possible, no quoting needed.
        let port_str = self.port.to_string();
        cmd.arg("-rl")
            .arg("--checksum")
            .arg(format!("--chmod=D{dir_mode},F{file_mode}"))
            .arg("-e")
            .arg(format!("ssh {ssh_opts_str} -p {port_str}"));

        // #253: at verbosity >= 1 (-v flag), add rsync's incremental progress so
        // operators see real-time transfer stats instead of silence.
        // `--info=progress2` emits a single updating line with bytes, speed, and
        // ETA — all to stderr — without per-file verbosity noise.
        let verbose = output::is_verbose(1);
        if verbose {
            cmd.arg("--info=progress2");
        }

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

        // #234 — Log the full rsync invocation at -v so operators can see what was synced.
        // argv only; no file contents are logged.
        output::log_verbose(
            1,
            &format!(
                "rsync invocation: {}",
                std::iter::once(std::ffi::OsStr::new("rsync"))
                    .chain(cmd.get_args())
                    .map(|a| a.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        );

        // #253: keep the terminal alive during long syncs.
        //
        // • verbose mode  → rsync's own --info=progress2 output is streamed in
        //   real time via run_streaming(), so no separate heartbeat is needed.
        //
        // • default verbosity → we print a periodic "Still syncing..." line every
        //   30 s so operators know the process hasn't hung.
        let _heartbeat: Option<HeartbeatGuard> = if verbose {
            None
        } else {
            Some(HeartbeatGuard::start(
                "syncing files",
                Duration::from_secs(30),
            ))
        };

        // Use streaming execution in verbose mode so rsync's progress output
        // (written to stderr) appears in real time.  In quiet mode, buffered
        // execution is fine; the heartbeat covers the silence.
        let output = if verbose {
            self.runner.run_streaming(&mut cmd)
        } else {
            self.runner.run(&mut cmd)
        }
        .map_err(|e| {
            DeployerError::Ssh(SshError::General(format!("Failed to execute rsync: {e}")))
        })?;

        // _heartbeat is dropped here — this stops the background thread cleanly
        // before the success/failure message is printed.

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
        let path_quoted = shell_quote(path)?;
        let owner_quoted = shell_quote(owner)?;
        let group_quoted = shell_quote(group)?;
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
            let path_quoted = shell_quote(&full_path)?;

            if owner.is_some() || group.is_some() {
                let owner_str = owner.as_deref().unwrap_or("");
                let group_str = group.as_deref().unwrap_or("");
                if !owner_str.is_empty() || !group_str.is_empty() {
                    let ownership = if group_str.is_empty() {
                        owner_str.to_string()
                    } else {
                        format!("{owner_str}:{group_str}")
                    };
                    let cmd = format!("sudo chown {} {path_quoted}", shell_quote(&ownership)?);
                    self.run_remote(&cmd, true, true)?;
                }
            }

            if let Some(m) = mode {
                let cmd = format!("sudo chmod {} {path_quoted}", shell_quote(m)?);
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

        let path_quoted = shell_quote(remote_path)?;
        let mode_str = format!("{mode:o}");
        // Defense-in-depth: `mode` is u32 so mode_str cannot contain shell metacharacters
        // today, but validate before shell interpolation to make the invariant explicit.
        debug_assert!(
            mode_str.bytes().all(|b| b.is_ascii_digit() && b < b'8'),
            "mode_str must be octal digits only, got: {mode_str}"
        );
        if !mode_str.bytes().all(|b| b.is_ascii_digit() && b < b'8') {
            return Err(DeployerError::Ssh(SshError::General(format!(
                "write_remote_file: invalid octal mode string: {mode_str}"
            ))));
        }
        // #72: use `install -m <mode> /dev/stdin <path>` so the file is created with the
        // target permissions in a single atomic operation.  The old two-step
        //   cat > path && chmod mode path
        // left a race window where the file existed with the SSH user's umask permissions
        // (typically 0644) before chmod ran, briefly exposing secret content to local users
        // on the remote host.  `install` creates the file and sets the mode atomically via
        // open(O_CREAT) + fchmod, closing the window entirely.
        let remote_cmd = format!("install -m {mode_str} /dev/stdin {path_quoted}");

        let mut cmd = Command::new("ssh");
        for opt in &self.ssh_opts {
            cmd.arg(opt);
        }
        cmd.arg("-p").arg(self.port.to_string());
        cmd.arg(&self.target);
        cmd.arg(&remote_cmd);

        let output = self.runner.run_with_stdin(&mut cmd, content).map_err(|e| {
            // Full path is logged at -v only; the returned error omits it so it
            // does not leak into aggregate logs where the path may be sensitive.
            output::log_verbose(
                1,
                &format!(
                    "remote write failed for {remote_path} on {}: {e}",
                    self.target
                ),
            );
            DeployerError::Ssh(SshError::General(
                "remote file write failed: ssh spawn error".to_string(),
            ))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            let code = output.status.code().unwrap_or(1);
            output::log_verbose(
                1,
                &format!(
                    "remote write failed for {remote_path} on {}\nExit code: {code}\nStderr: {stderr}",
                    self.target
                ),
            );
            output::log_error(&format!(
                "Failed to write remote file on {}\nExit code: {code}\nStderr: {stderr}",
                self.target
            ));
            return Err(DeployerError::Ssh(SshError::General(format!(
                "remote file write failed on {}: exit {code}",
                self.target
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
        let path_quoted = shell_quote(path)?;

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
            Err(e) => {
                // Probe ran with classify_error=false, so exit 255 (unreachable host) comes
                // back as SshError::Command { returncode: 255 }.  Re-classify it to
                // SshError::Connection so callers see a diagnostic error instead of silently
                // falling through to an equally confusing "mkdir failed" message.
                if let DeployerError::Ssh(SshError::Command {
                    returncode: 255,
                    ref message,
                    ref stdout,
                    ref stderr,
                }) = e
                {
                    return Err(DeployerError::Ssh(SshError::Connection {
                        message: message.clone(),
                        returncode: 255,
                        stdout: stdout.clone(),
                        stderr: stderr.clone(),
                    }));
                }
                // Any other non-zero exit: directory doesn't exist — fall through to create.
            }
        }

        // Create directory
        output::log_step(&format!("Creating directory {path} on {}", self.target));
        let owner_quoted = shell_quote(owner)?;
        let group_quoted = shell_quote(group)?;
        let mut mkdir_cmd = format!(
            "sudo mkdir -p {path_quoted} && sudo chown {owner_quoted}:{group_quoted} {path_quoted}"
        );

        if let Some(m) = mode {
            let mode_quoted = shell_quote(m)?;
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
        // #112: remove the per-process control directory after removing the socket.
        // remove_dir only succeeds if the directory is empty, so we call it
        // unconditionally; a non-empty directory (e.g. multiple simultaneous clients
        // for different hosts sharing one PID) simply returns ENOTEMPTY and we ignore it.
        if let Some(control_dir) = self.control_path.parent() {
            let _ = std::fs::remove_dir(control_dir);
        }
    }
}

impl Drop for SshClient {
    fn drop(&mut self) {
        self.close();
    }
}

/// Shell-quote `s` for safe inclusion in a shell command.
///
/// Returns `Err(SshError::General)` if `s` contains a null byte or any other
/// value that `shlex` refuses to quote — instead of silently falling back to
/// the unquoted input (which could cause injection or misbehaviour).
pub(crate) fn shell_quote(s: &str) -> Result<String, DeployerError> {
    shlex::try_quote(s)
        .map(|cow| cow.into_owned())
        .map_err(|e| {
            DeployerError::Ssh(SshError::General(format!(
                "shell_quote: cannot safely quote value: {e}"
            )))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{mock_ssh_client, MockCommandRunner, MockResponse};

    // Serializes tests that touch the per-PID control directory so they don't
    // race each other when `cargo test` runs them in parallel.
    static CONTROL_DIR_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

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

    // #88: SSH options must include ConnectTimeout, ServerAliveInterval, ServerAliveCountMax.
    #[test]
    fn test_ssh_opts_contain_timeout_and_keepalive() {
        let mock = MockCommandRunner::new(vec![]);
        let client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));

        let opts_str = client.ssh_opts.join(" ");
        assert!(
            opts_str.contains("ConnectTimeout=30"),
            "ssh_opts must contain ConnectTimeout=30; got: {opts_str}"
        );
        assert!(
            opts_str.contains("ServerAliveInterval=15"),
            "ssh_opts must contain ServerAliveInterval=15; got: {opts_str}"
        );
        assert!(
            opts_str.contains("ServerAliveCountMax=3"),
            "ssh_opts must contain ServerAliveCountMax=3; got: {opts_str}"
        );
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

    // Fix 1 test: lax mode must NOT include /dev/null, must use accept-new.
    #[test]
    fn test_ssh_opts_no_strict_host_check_no_dev_null() {
        let mock = MockCommandRunner::new(vec![]);
        let client = SshClient::with_runner("test-host", "deploy", 22, None, false, Box::new(mock));
        // Must set accept-new, not the old "no"
        assert!(
            client
                .ssh_opts
                .contains(&"StrictHostKeyChecking=accept-new".to_string()),
            "expected StrictHostKeyChecking=accept-new in opts: {:?}",
            client.ssh_opts
        );
        // Must NOT disable the known_hosts file
        assert!(
            !client.ssh_opts.iter().any(|o| o.contains("/dev/null")),
            "opts must not contain /dev/null: {:?}",
            client.ssh_opts
        );
    }

    // Fix 1 test: strict mode must also not include /dev/null.
    #[test]
    fn test_ssh_opts_strict_host_check_no_dev_null() {
        let mock = MockCommandRunner::new(vec![]);
        let client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));
        assert!(
            !client.ssh_opts.iter().any(|o| o.contains("/dev/null")),
            "strict mode opts must not contain /dev/null: {:?}",
            client.ssh_opts
        );
    }

    // #112: close() must remove the per-process control directory, not just the socket file.
    #[test]
    fn test_close_removes_control_dir() {
        use std::fs;

        let _guard = CONTROL_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        let control_dir =
            std::path::PathBuf::from(format!("/tmp/homelab-deployer-ssh-{}", process::id()));

        // Clean up any pre-existing dir from a previous test run.
        let _ = fs::remove_dir_all(&control_dir);

        let mock = MockCommandRunner::new(vec![]);
        let client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));

        // The control dir was created during with_runner.
        if !control_dir.exists() {
            // /tmp is not writable in this environment; skip gracefully.
            return;
        }

        // Call close(); the socket file won't exist (no real SSH was run), but
        // close() must still attempt to remove the directory.
        client.close();

        assert!(
            !control_dir.exists(),
            "#112: control_dir must be removed after close(); still exists: {}",
            control_dir.display()
        );
    }

    // Fix 2 / #45 test: control dir is created with mode 0o700 via atomic mkdir.
    #[test]
    fn test_control_dir_permissions() {
        let _guard = CONTROL_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        let mock = MockCommandRunner::new(vec![]);
        let _client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));

        // The control dir path is /tmp/homelab-deployer-ssh-<pid>.
        let control_dir =
            std::path::PathBuf::from(format!("/tmp/homelab-deployer-ssh-{}", process::id()));
        if control_dir.exists() {
            let meta = std::fs::metadata(&control_dir).expect("metadata");
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o700,
                "control dir must have mode 0o700, got {mode:o}"
            );
        }
        // If the dir doesn't exist (e.g. /tmp is read-only in CI), we skip.
    }

    // #45 test: when an attacker pre-creates the per-PID control dir with lax
    // permissions, the client corrects them to 0o700 before using it.
    #[test]
    fn test_control_dir_preexisting_wrong_perms_corrected() {
        use std::fs;

        let _guard = CONTROL_DIR_MUTEX.lock().unwrap_or_else(|e| e.into_inner());

        // Construct the path that with_runner will use for this process.
        let control_dir =
            std::path::PathBuf::from(format!("/tmp/homelab-deployer-ssh-{}", process::id()));

        // Pre-create with loose permissions (simulating attacker or stale run).
        let _ = fs::create_dir_all(&control_dir);
        let _ = fs::set_permissions(&control_dir, fs::Permissions::from_mode(0o755));

        // Constructing the client should detect AlreadyExists and correct permissions.
        let mock = MockCommandRunner::new(vec![]);
        let _client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));

        if control_dir.exists() {
            let mode = fs::metadata(&control_dir)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o700,
                "control dir permissions must be corrected to 0o700, got {mode:o}"
            );
        }
    }

    // Fix 3 test: ControlPath filename contains no @, :, or other special chars,
    // and two different (user, host) tuples produce different hashes.
    #[test]
    fn test_control_path_hash_no_special_chars() {
        let h1 = control_path_hash("deploy", "host-a", 22);
        let h2 = control_path_hash("root", "host-b", 2222);

        // Different inputs → different hashes.
        assert_ne!(h1, h2, "different inputs must produce different hashes");

        // No special characters in either hash.
        for h in &[&h1, &h2] {
            assert!(
                h.chars().all(|c| c.is_ascii_hexdigit()),
                "hash must be hex only, got: {h}"
            );
            assert_eq!(h.len(), 16, "hash must be 16 chars, got len={}", h.len());
        }
    }

    #[test]
    fn test_control_path_filename_no_special_chars() {
        let mock = MockCommandRunner::new(vec![]);
        // user with @ in name and host with : would be pathological — hash removes them.
        let client = SshClient::with_runner(
            "my.host.example.com",
            "deploy-user",
            2222,
            None,
            true,
            Box::new(mock),
        );
        let filename = client
            .control_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        // filename must not contain @, :, spaces
        assert!(
            !filename.contains('@'),
            "filename must not contain '@': {filename}"
        );
        assert!(
            !filename.contains(':'),
            "filename must not contain ':': {filename}"
        );
        assert!(
            !filename.contains(' '),
            "filename must not contain spaces: {filename}"
        );
        // Must start with cm-
        assert!(
            filename.starts_with("cm-"),
            "filename must start with cm-: {filename}"
        );
    }

    // Fix 4 test: rsync -e arg is correctly shell-quoted even with a space in an opt.
    #[test]
    fn test_rsync_ssh_opts_with_space_are_quoted() {
        // Build a client whose ssh_opts contain an option with a space in the value.
        let mock = MockCommandRunner::new(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);
        let calls = mock.calls.clone();
        // Manually craft a client that has a space-containing opt so we can test quoting.
        // We use with_runner and then inspect the -e arg after injecting a known control path.
        let mut client =
            SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));
        // Inject a synthetic ssh opt with a space to simulate a ControlPath like "/tmp/path with spaces/..."
        client.ssh_opts.push("-o".to_string());
        client
            .ssh_opts
            .push("ControlPath=/tmp/path with spaces/cm".to_string());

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
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        // The space-containing value must be quoted (single-quoted by shlex)
        assert!(
            ssh_arg.contains("'ControlPath=/tmp/path with spaces/cm'"),
            "space-containing opt should be quoted in -e arg; got: {ssh_arg}"
        );
    }

    // #90: if an ssh_opt contains a null byte, rsync() must return Err instead of
    // silently injecting the unquoted value into the -e shell string.
    #[test]
    fn test_rsync_null_byte_in_ssh_opt_returns_err() {
        let mock = MockCommandRunner::new(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        }]);
        let mut client =
            SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));
        // Inject a pathological SSH option with a null byte (e.g. a corrupt identity-file path).
        client.ssh_opts.push("-i".to_string());
        client.ssh_opts.push("path/with\x00null".to_string());

        let result = client.rsync(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
        );
        assert!(
            result.is_err(),
            "#90: rsync must return Err when an ssh_opt contains a null byte"
        );
    }

    // Fix 5 test: shell_quote with a null byte must return Err, not silently pass through.
    #[test]
    fn test_shell_quote_null_byte_returns_err() {
        let s = "value\0with_null";
        let result = shell_quote(s);
        assert!(
            result.is_err(),
            "shell_quote must return Err for null-byte input, got: {result:?}"
        );
    }

    // Fix 5 test: shell_quote with a normal value succeeds.
    #[test]
    fn test_shell_quote_normal_value_succeeds() {
        let result = shell_quote("/srv/app").expect("shell_quote should succeed");
        // /srv/app contains no shell-special chars — shlex returns it as-is.
        assert_eq!(result, "/srv/app");
    }

    // Fix 6 test: error message from run_remote must NOT contain the raw command string.
    #[test]
    fn test_run_remote_error_does_not_contain_raw_command() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "some error".to_string(),
            exit_code: 1,
        }]);

        let secret_cmd = "echo SECRET_TOKEN=abc123";
        let result = client.run_remote(secret_cmd, true, false);
        assert!(result.is_err());

        let err_msg = result.unwrap_err().to_string();
        assert!(
            !err_msg.contains("SECRET_TOKEN"),
            "error message must not contain raw command; got: {err_msg}"
        );
        assert!(
            !err_msg.contains(secret_cmd),
            "error message must not contain raw command; got: {err_msg}"
        );
    }

    // --- run_remote ---

    // #89: probe mode (classify_error=false) must never emit verbose log even on failure.
    // We can't directly observe the verbose call, but we can confirm the result type is
    // SshError::Command (not Connection) and that the call returns Err.
    #[test]
    fn test_run_remote_probe_mode_returns_command_error_no_classification() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "no such file".to_string(),
            exit_code: 1,
        }]);

        // classify_error=false → SshError::Command regardless of exit code
        let result = client.run_remote("stat /nonexistent", true, false);
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Command {
                returncode,
                ..
            }) => {
                assert_eq!(returncode, 1);
            }
            other => panic!("expected SshError::Command in probe mode, got {other:?}"),
        }
    }

    // #113: probe mode (classify_error=false) must not produce verbose log noise.
    // We verify that even a stat-style probe that exits non-zero doesn't classify
    // the error as Connection (which would only happen on the classify_error=true path).
    // The absence of verbose output is enforced structurally: log_verbose is only
    // called inside the classify_error=true branch.
    #[test]
    fn test_run_remote_probe_does_not_produce_connection_classification() {
        // Simulate the stat probe used by prepare_directory: exits 1 when dir absent.
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 1,
        }]);

        let result = client.run_remote(
            "stat -c '%U\\t%G\\t%a' /nonexistent 2>/dev/null",
            true,
            false,
        );
        assert!(result.is_err(), "probe must return Err on non-zero exit");
        // Must be SshError::Command, never SshError::Connection (no classification in probe mode)
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Command { .. }) => {}
            other => panic!("#113: probe mode must return Command not Connection; got {other:?}"),
        }
    }

    // #89: strict mode (classify_error=true) must classify exit 255 as Connection.
    #[test]
    fn test_run_remote_strict_mode_exit255_classified_as_connection() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "ssh: connect to host test-host port 22: Connection refused".to_string(),
            exit_code: 255,
        }]);

        let result = client.run_remote("uptime", true, true);
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Connection {
                returncode,
                ..
            }) => {
                assert_eq!(returncode, 255);
            }
            other => panic!("expected SshError::Connection in strict mode, got {other:?}"),
        }
    }

    #[test]
    fn test_run_remote_exit255_classify_error_true_gives_connection_error() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "Connection refused".to_string(),
            exit_code: 255,
        }]);

        // classify_error=true (strict mode): exit 255 → SshError::Connection
        let result = client.run_remote("echo hi", true, true);
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Connection { .. }) => {}
            other => panic!("expected SshError::Connection, got {other:?}"),
        }
    }

    #[test]
    fn test_run_remote_non255_classify_error_true_gives_command_error() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "not found".to_string(),
            exit_code: 127,
        }]);

        // classify_error=true (strict mode): non-255 → SshError::Command
        let result = client.run_remote("bad-cmd", true, true);
        assert!(result.is_err());
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Command { .. }) => {}
            other => panic!("expected SshError::Command, got {other:?}"),
        }
    }

    #[test]
    fn test_run_remote_classify_error_false_exit255_gives_command_error_not_connection() {
        // classify_error=false (probe mode): even exit 255 returns SshError::Command (no classification).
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

    // #157 R3#5: run_remote trims; run_remote_raw preserves exact bytes.
    #[test]
    fn test_run_remote_raw_preserves_leading_trailing_whitespace() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            // Payload with a leading space, embedded newline, and trailing newline —
            // a binary-ish payload that run_remote would corrupt.
            stdout: " hello\nworld\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        let result = client.run_remote_raw("cat payload", true, true).unwrap();
        assert_eq!(
            result, " hello\nworld\n",
            "run_remote_raw must return bytes exactly as received; got: {result:?}"
        );
    }

    // Contrast: run_remote strips that same payload.
    #[test]
    fn test_run_remote_trims_whitespace() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: " hello\nworld\n".to_string(),
            stderr: String::new(),
            exit_code: 0,
        }]);

        let result = client.run_remote("cat payload", true, true).unwrap();
        assert_eq!(
            result, "hello\nworld",
            "run_remote must trim leading/trailing whitespace; got: {result:?}"
        );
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

    // --- #253: rsync --info=progress2 at verbose >= 1 ---

    // Serializes tests that mutate the global VERBOSITY so they don't race
    // each other when `cargo test` runs them in parallel.
    static VERBOSITY_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// At default verbosity (0), rsync must NOT include --info=progress2.
    #[test]
    fn test_rsync_no_progress2_at_default_verbosity() {
        use crate::output;
        let _vlock = VERBOSITY_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let orig = output::verbosity();
        output::set_verbosity(0);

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
        output::set_verbosity(orig);

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        assert!(
            !args.iter().any(|a| a.contains("progress2")),
            "#253: --info=progress2 must NOT appear at default verbosity; args: {args:?}"
        );
    }

    /// At verbosity 1 (-v), rsync must include --info=progress2.
    #[test]
    fn test_rsync_progress2_at_verbosity_1() {
        use crate::output;
        let _vlock = VERBOSITY_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let orig = output::verbosity();
        output::set_verbosity(1);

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
        output::set_verbosity(orig);

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        assert!(
            args.iter().any(|a| a.contains("progress2")),
            "#253: --info=progress2 must appear at verbosity 1; args: {args:?}"
        );
    }

    /// At verbosity 2 (-vv), rsync must also include --info=progress2.
    #[test]
    fn test_rsync_progress2_at_verbosity_2() {
        use crate::output;
        let _vlock = VERBOSITY_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let orig = output::verbosity();
        output::set_verbosity(2);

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
        output::set_verbosity(orig);

        let recorded = calls.lock().unwrap();
        let args = &recorded[0];
        assert!(
            args.iter().any(|a| a.contains("progress2")),
            "#253: --info=progress2 must appear at verbosity 2; args: {args:?}"
        );
    }

    // --- write_remote_file ---

    // #72: write_remote_file must use `install` for atomic creation, NOT `cat > && chmod`.
    #[test]
    fn test_write_remote_file_uses_install_not_cat_chmod() {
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
        // Must use install for atomic create-with-mode
        assert!(
            remote_cmd.contains("install"),
            "#72: must use 'install' for atomic create-with-mode; got: {remote_cmd}"
        );
        assert!(
            remote_cmd.contains("/dev/stdin"),
            "#72: must pipe from /dev/stdin via install; got: {remote_cmd}"
        );
        // Must NOT use the racy two-step pattern
        assert!(
            !remote_cmd.contains("cat >"),
            "#72: must not use 'cat >' (racy); got: {remote_cmd}"
        );
        assert!(
            !remote_cmd.contains("chmod"),
            "#72: must not use separate chmod (racy); got: {remote_cmd}"
        );
    }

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
            remote_cmd.contains("install"),
            "expected 'install' in: {remote_cmd}"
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

    // #157 R3#2: mode_str must be all octal digits; valid u32 modes always pass.
    #[test]
    fn test_write_remote_file_valid_modes_succeed() {
        for &mode in &[0o600u32, 0o644, 0o755, 0o700, 0o777] {
            let (client, _) = mock_ssh_client(vec![MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            }]);
            client
                .write_remote_file("content", "/tmp/testfile", mode)
                .unwrap_or_else(|e| panic!("mode {mode:o} should succeed, got: {e}"));
        }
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

    // #91: stat probe returning exit 255 must surface as SshError::Connection,
    // not fall through to a confusing "mkdir failed" error.
    #[test]
    fn test_prepare_directory_connection_failure_propagates_as_connection_error() {
        // The stat probe exits 255 (simulating an unreachable host).
        // With classify_error=false, run_remote returns SshError::Command { returncode: 255 }.
        // prepare_directory must detect this and re-raise as SshError::Connection.
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "ssh: connect to host test-host port 22: Connection refused".to_string(),
            exit_code: 255,
        }]);

        let result = client.prepare_directory("/srv/app", "deploy", "deploy", None);
        assert!(
            result.is_err(),
            "connection failure must propagate as error"
        );
        match result.unwrap_err() {
            crate::error::DeployerError::Ssh(crate::error::SshError::Connection {
                returncode,
                ..
            }) => {
                assert_eq!(returncode, 255, "returncode must be 255");
            }
            other => {
                panic!("#91: stat exit-255 must surface as SshError::Connection, got {other:?}")
            }
        }
    }

    // #91: non-255 stat failure (dir absent) must still fall through to create.
    #[test]
    fn test_prepare_directory_stat_non255_failure_falls_through_to_create() {
        let (client, _) = mock_ssh_client(vec![
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 1, // stat: no such file (non-255)
            },
            MockResponse {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0, // mkdir succeeds
            },
        ]);

        let result = client.prepare_directory("/srv/app", "deploy", "deploy", None);
        assert!(
            result.is_ok(),
            "non-255 stat failure must fall through to mkdir"
        );
        assert!(result.unwrap(), "should return true (created)");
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

    // --- #43: log_verbose migration ---

    // Verify that a failed run_remote does not embed the raw command in the
    // returned error value (secrets in commands must not appear in default logs).
    #[test]
    fn test_run_remote_failure_error_excludes_raw_command() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "permission denied".to_string(),
            exit_code: 1,
        }]);

        let secret_cmd = "docker run -e DB_PASSWORD=s3cr3t myimage";
        let result = client.run_remote(secret_cmd, true, false);
        assert!(result.is_err());

        let err_msg = result.unwrap_err().to_string();
        assert!(
            !err_msg.contains("s3cr3t"),
            "#43: error must not contain secret from command; got: {err_msg}"
        );
        assert!(
            !err_msg.contains("DB_PASSWORD"),
            "#43: error must not contain env var name from command; got: {err_msg}"
        );
    }

    // --- #44: path leakage in write_remote_file errors ---

    // Verify that a write_remote_file failure does not embed the remote path
    // in the returned error value (path may contain sensitive directory names).
    #[test]
    fn test_write_remote_file_error_does_not_leak_path() {
        let (client, _) = mock_ssh_client(vec![MockResponse {
            stdout: String::new(),
            stderr: "permission denied".to_string(),
            exit_code: 1,
        }]);

        // Path with a secret-ish substring.
        let secret_path = "/etc/customer-id-ABC123/private.key";
        let result = client.write_remote_file("content", secret_path, 0o600);
        assert!(result.is_err());

        let err_msg = result.unwrap_err().to_string();
        assert!(
            !err_msg.contains("ABC123"),
            "#44: error must not contain secret path substring; got: {err_msg}"
        );
        assert!(
            !err_msg.contains(secret_path),
            "#44: error must not contain full remote path; got: {err_msg}"
        );
    }

    // Issue #262: run_with_stdin must not deadlock when stdin data exceeds the
    // pipe buffer.  Write 1 MB through a slow consumer to exercise concurrent
    // drain of stdout/stderr and the stdin writer thread.
    #[test]
    #[cfg(unix)]
    fn test_run_with_stdin_large_payload_no_deadlock() {
        let runner = SystemCommandRunner;
        let payload = "A".repeat(1024 * 1024); // 1 MB

        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "sleep 0.1; cat > /dev/null"]);

        let result = runner.run_with_stdin(&mut cmd, &payload);
        assert!(
            result.is_ok(),
            "run_with_stdin deadlocked or errored on large payload: {:?}",
            result.err()
        );
        let output = result.unwrap();
        assert!(
            output.status.success(),
            "child process exited non-zero: {:?}",
            output.status
        );
    }
}

#[cfg(test)]
mod prop_tests {
    use super::shell_quote;
    use proptest::prelude::*;

    // Strategy: arbitrary Unicode strings that contain no null byte.
    // Null bytes are the only class shlex::try_quote cannot handle; they are
    // intentionally excluded here because they are invalid in POSIX paths and
    // env values — a separate test covers that rejection.
    fn no_null_strategy() -> impl Strategy<Value = String> {
        // Any Unicode scalar that is not NUL (\x00).
        proptest::string::string_regex("[^\x00]{0,64}").unwrap()
    }

    // Strategy biased toward shell metacharacters to stress-test quoting.
    fn shell_meta_strategy() -> impl Strategy<Value = String> {
        proptest::string::string_regex(
            "[a-zA-Z0-9 \\t!@#$%^&*()\\-_+=\\[\\]{}|;:',.<>?/~`\\\\\"]{0,64}",
        )
        .unwrap()
    }

    proptest! {
        // shell_quote succeeds for every string that contains no null byte.
        #[test]
        fn prop_shell_quote_succeeds_without_null(s in no_null_strategy()) {
            let result = shell_quote(&s);
            prop_assert!(
                result.is_ok(),
                "shell_quote must succeed for null-free input {:?}, got {:?}",
                s, result
            );
        }

        // Round-trip: shell_quote(s) → shlex::split → single token == s.
        // This verifies no injection: the quoted value parses back to exactly one
        // token that equals the original string.
        #[test]
        fn prop_shell_quote_round_trips(s in no_null_strategy()) {
            let Ok(quoted) = shell_quote(&s) else { return Ok(()); };
            let tokens = shlex::split(&quoted);
            prop_assert!(
                tokens.is_some(),
                "shlex::split must succeed on shell_quote output for input; got None"
            );
            let tokens = tokens.unwrap();
            let n = tokens.len();
            prop_assert!(
                n == 1,
                "shell_quote must produce exactly one token; got {} tokens",
                n
            );
            let got = tokens.into_iter().next().unwrap();
            prop_assert!(
                got == s,
                "round-tripped token must equal original"
            );
        }

        // When embedded as the second argument of a two-word command, the quoted
        // string splits into exactly ["cmd", original_value] — no injection.
        #[test]
        fn prop_shell_quote_no_injection(s in shell_meta_strategy()) {
            let Ok(quoted) = shell_quote(&s) else { return Ok(()); };
            let cmd = format!("cmd {quoted}");
            let tokens = shlex::split(&cmd);
            prop_assert!(
                tokens.is_some(),
                "shlex::split must succeed on constructed command"
            );
            let tokens = tokens.unwrap();
            prop_assert!(
                !tokens.is_empty(),
                "constructed command must parse to at least one token"
            );
            prop_assert!(
                tokens[0] == "cmd",
                "first token must be 'cmd'"
            );
            if tokens.len() > 1 {
                let got = tokens[1].clone();
                prop_assert!(
                    got == s,
                    "second token must equal original"
                );
            }
        }

        // shell_quote always returns Err for strings containing a null byte.
        // Null bytes: excluded in no_null_strategy above, explicitly tested here.
        #[test]
        fn prop_shell_quote_rejects_null_byte(
            prefix in "[a-z]{0,16}",
            suffix in "[a-z]{0,16}"
        ) {
            let s = format!("{prefix}\x00{suffix}");
            let result = shell_quote(&s);
            prop_assert!(
                result.is_err(),
                "shell_quote must return Err for null-byte input {:?}",
                s
            );
        }
    }
}
