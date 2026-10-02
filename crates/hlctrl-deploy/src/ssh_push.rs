//! SshPush: async file-push layer wrapping `hlctrl_core::ssh::SshRunner`.
//!
//! Provides rsync-based directory sync, atomic remote file writes, directory
//! preparation, ownership application, and per-file permission application.
//!
//! Ported from the legacy homelab-deployer `ssh.rs` (the file-push half,
//! approximately lines 469–798).  The sync deployer's `CommandRunner` is
//! replaced by the async `SshRunner` trait from `hlctrl-core`.

use hlctrl_core::frag;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hlctrl_core::privileges::{CHMOD, CHOWN, MKDIR, RSYNC};
use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::{SshRunner, shell_quote};

use crate::config::FilePermissionConfig;
use crate::error::DeployError;

// ---------------------------------------------------------------------------
// SshPush
// ---------------------------------------------------------------------------

/// Async file-push helper that wraps an `Arc<dyn SshRunner>`.
///
/// The `runner` is used for all remote commands (`run_remote` / `run_remote_with_stdin`).
/// The connection parameters (`host`, `user`, `port`, `identity_file`,
/// `strict_host_checking`) are stored separately so that the rsync subprocess
/// can construct its own `-e ssh` transport string — rsync is a LOCAL process
/// that needs these params to set up the SSH tunnel itself.
pub struct SshPush {
    pub runner: Arc<dyn SshRunner>,
    pub host: String,
    pub user: String,
    pub port: Option<u16>,
    pub identity_file: Option<PathBuf>,
    pub strict_host_checking: bool,
    /// Path to the `known_hosts` file for the standalone rsync transport.
    /// `None` leaves OpenSSH's `~/.ssh/known_hosts` default in place.
    pub known_hosts_file: Option<PathBuf>,
}

impl SshPush {
    pub fn new(
        runner: Arc<dyn SshRunner>,
        host: impl Into<String>,
        user: impl Into<String>,
        port: Option<u16>,
        identity_file: Option<PathBuf>,
        strict_host_checking: bool,
    ) -> Self {
        Self {
            runner,
            host: host.into(),
            user: user.into(),
            port,
            identity_file,
            strict_host_checking,
            known_hosts_file: None,
        }
    }

    /// Pin the `known_hosts` file used by the standalone rsync transport.
    ///
    /// Kept separate from [`SshPush::new`] so the call sites that do not care
    /// (chiefly test helpers) keep their existing signature.
    #[must_use]
    pub fn with_known_hosts_file(mut self, known_hosts_file: Option<PathBuf>) -> Self {
        self.known_hosts_file = known_hosts_file;
        self
    }

    // -------------------------------------------------------------------------
    // rsync
    // -------------------------------------------------------------------------

    /// Rsync `src` to `dst` on the remote host.
    ///
    /// Spawns a local `rsync` process.  When the runner has an active
    /// ControlMaster socket for this `(user, host)`, rsync reuses it via
    /// `-o ControlMaster=no -o ControlPath=<socket>` (no fresh TCP connection).
    /// When no socket is available (mock runner, or no session established yet),
    /// falls back to the standalone `-e ssh` transport with its own keepalive
    /// options.
    ///
    /// Heartbeat progress is applied by the caller (deployment.rs), not inside `rsync`.
    #[allow(clippy::too_many_arguments)]
    pub async fn rsync(
        &self,
        src: &Path,
        dst: &Path,
        exclude: &[&str],
        dir_mode: &str,
        file_mode: &str,
        owner: Option<&str>,
        group: Option<&str>,
    ) -> Result<(), DeployError> {
        tracing::info!(
            host = %self.host,
            src = %src.display(),
            dst = %dst.display(),
            "rsync: syncing files"
        );

        // Fetch the ControlMaster socket if the runner has one for this target.
        let socket = self.runner.control_socket_for(&self.user, &self.host);

        let args = build_rsync_args(
            src,
            dst,
            exclude,
            dir_mode,
            file_mode,
            owner,
            group,
            &self.host,
            &self.user,
            self.port,
            self.identity_file.as_deref(),
            self.strict_host_checking,
            socket.as_deref(),
            self.known_hosts_file.as_deref(),
        )?;

        let output = tokio::process::Command::new("rsync")
            .args(&args[1..]) // args[0] is "rsync" (program name placeholder)
            .output()
            .await
            .map_err(|e| hlctrl_core::error::SshError::Spawn {
                node: self.host.clone(),
                reason: format!("failed to spawn rsync: {e}"),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            let code = output.status.code().unwrap_or(1);
            return Err(hlctrl_core::error::SshError::RemoteExit {
                node: self.host.clone(),
                code,
                stderr: format!("rsync failed with exit code {code}: {stderr}"),
            }
            .into());
        }

        tracing::info!(host = %self.host, "rsync: files synced successfully");
        Ok(())
    }

    // -------------------------------------------------------------------------
    // write_remote_file
    // -------------------------------------------------------------------------

    /// Atomically write `content` to `remote_path` on the remote host with the
    /// given octal `mode`.
    ///
    /// Uses `sudo install -m <mode> /dev/stdin <path>` so the file is created
    /// with the target permissions in a single atomic operation (no TOCTOU race
    /// between write and chmod).  Mirrors deployer's ssh.rs:636 pattern (#72).
    pub async fn write_remote_file(
        &self,
        content: &[u8],
        remote_path: &str,
        mode: u32,
    ) -> Result<(), DeployError> {
        let mode_str = format!("{mode:o}");

        // Validate that mode_str is octal-only (defense-in-depth; mode is u32
        // so this is essentially always true, but makes the invariant explicit).
        if !mode_str.bytes().all(|b| b.is_ascii_digit() && b < b'8') {
            return Err(hlctrl_core::error::SshError::Spawn {
                node: self.host.clone(),
                reason: format!("write_remote_file: invalid octal mode string: {mode_str}"),
            }
            .into());
        }

        // #72: atomic create-with-mode via `install`, avoiding the TOCTOU
        // window of the old `cat > path && chmod mode path` two-step.
        // Targets are deploy-user-owned (prepare_directory chowns them);
        // no sudo — sudo would root-own .env/override and break reads.
        // The root-owned lock meta.json is written separately in hlctrl-core::lock.
        let remote_cmd = RemoteCmd::new("install")?
            .push_literal(frag!("-m"))
            .arg(&mode_str)?
            .push_literal(frag!("/dev/stdin"))
            .arg(remote_path)?;

        tracing::debug!(
            host = %self.host,
            remote_path,
            mode = mode_str,
            "write_remote_file"
        );

        let out = self
            .runner
            .run_remote_with_stdin(&self.host, &self.user, &remote_cmd, content)
            .await?;

        if out.exit_code != 0 {
            return Err(hlctrl_core::error::SshError::RemoteExit {
                node: self.host.clone(),
                code: out.exit_code,
                stderr: format!(
                    "remote file write failed on {}: exit {}\nstderr: {}",
                    self.host, out.exit_code, out.stderr
                ),
            }
            .into());
        }

        Ok(())
    }

    // -------------------------------------------------------------------------
    // prepare_directory
    // -------------------------------------------------------------------------

    /// Ensure `path` exists on the remote with `owner:group` and optional `mode`.
    ///
    /// If the directory already exists, logs any ownership/mode mismatches and
    /// returns `Ok(false)`.  If it does not exist, creates it with `sudo mkdir -p`
    /// and sets ownership/mode, returning `Ok(true)`.
    ///
    /// Exit code 255 from the stat probe is reclassified as a connection error so
    /// callers see a diagnostic error instead of silently falling through to a
    /// confusing "mkdir failed" message.  Mirrors deployer's ssh.rs:713.
    pub async fn prepare_directory(
        &self,
        path: &str,
        owner: &str,
        group: &str,
        mode: Option<&str>,
    ) -> Result<bool, DeployError> {
        // Use `--printf` so GNU stat interprets `\t` as a real tab character.
        // `stat -c` does NOT expand `\t` (only `--printf` does), so the old
        // `-c '%U\t%G\t%a'` form produced literal backslash-t in the output,
        // making `split('\t')` yield one element and silently deadening the
        // ownership/mode mismatch checks.  `--printf` emits no trailing
        // newline, so stdout is exactly the three tab-separated fields: it is
        // split verbatim, and the mismatch checks compare the account names
        // the node reported rather than a normalized copy of them.
        let check_cmd = RemoteCmd::new("stat")?
            .push_literal(frag!("--printf '%U\\t%G\\t%a'"))
            .arg(path)?
            .push_literal(frag!("2>/dev/null"));

        match self
            .runner
            .run_remote(&self.host, &self.user, &check_cmd)
            .await
        {
            Ok(stat_out) => {
                let parts: Vec<&str> = stat_out.stdout.split('\t').collect();
                if parts.len() == 3 {
                    let (current_owner, current_group, current_mode) =
                        (parts[0], parts[1], parts[2]);

                    if current_owner != owner {
                        tracing::warn!(
                            path,
                            current_owner,
                            configured_owner = owner,
                            "prepare_directory: owner mismatch"
                        );
                    }
                    if current_group != group {
                        tracing::warn!(
                            path,
                            current_group,
                            configured_group = group,
                            "prepare_directory: group mismatch"
                        );
                    }
                    if let Some(m) = mode
                        && current_mode != m
                    {
                        tracing::warn!(
                            path,
                            current_mode,
                            configured_mode = m,
                            "prepare_directory: mode mismatch"
                        );
                    }

                    tracing::info!(
                        path,
                        owner = current_owner,
                        group = current_group,
                        "prepare_directory: directory already exists"
                    );
                    return Ok(false);
                }
                // stat output not parseable — fall through to create
            }
            Err(e @ hlctrl_core::error::SshError::Connection { .. }) => {
                // Exit 255 from a probe run: propagate as a structured connection error.
                return Err(e.into());
            }
            // DS-4: genuine infrastructure errors (Signaled, Timeout, Spawn) must
            // propagate rather than falling through to mkdir on a broken host.
            // Only RemoteExit (non-zero exit) means "directory absent" and should
            // fall through to the creation path.
            Err(e @ hlctrl_core::error::SshError::Signaled { .. })
            | Err(e @ hlctrl_core::error::SshError::Timeout { .. })
            | Err(e @ hlctrl_core::error::SshError::Spawn { .. }) => {
                return Err(e.into());
            }
            Err(hlctrl_core::error::SshError::RemoteExit { .. }) => {
                // Non-zero exit means the directory does not exist (stat failed):
                // fall through to create it.
            }
            Err(_e) => {
                // Any other error variant: fall through to attempt creation.
                // (e.g. Quote errors — these should never occur for a path that
                // already passed shell_quote above, but be defensive.)
            }
        }

        // Create directory
        tracing::info!(path, host = %self.host, "prepare_directory: creating directory");

        let mut mkdir_cmd = MKDIR
            .cmd()
            .push_literal(frag!("-p"))
            .arg(path)?
            .push_literal(frag!("&&"))
            .append(CHOWN.cmd())
            .arg(&format!("{owner}:{group}"))?
            .arg(path)?;

        if let Some(m) = mode {
            mkdir_cmd = mkdir_cmd
                .push_literal(frag!("&&"))
                .append(CHMOD.cmd())
                .arg(m)?
                .arg(path)?;
        }

        let out = self
            .runner
            .run_remote(&self.host, &self.user, &mkdir_cmd)
            .await?;

        if out.exit_code != 0 {
            return Err(hlctrl_core::error::SshError::RemoteExit {
                node: self.host.clone(),
                code: out.exit_code,
                stderr: format!(
                    "prepare_directory: mkdir failed on {}: exit {}\nstderr: {}",
                    self.host, out.exit_code, out.stderr
                ),
            }
            .into());
        }

        let mode_str = mode.map(|m| format!(", mode {m}")).unwrap_or_default();
        tracing::info!(path, owner, group, "prepare_directory: created{mode_str}");
        Ok(true)
    }

    // -------------------------------------------------------------------------
    // apply_ownership
    // -------------------------------------------------------------------------

    /// Apply `owner:group` ownership to `path` on the remote.
    ///
    /// When `recursive` is `true`, passes `-R` to `chown`.
    /// Mirrors deployer's ssh.rs:589.
    pub async fn apply_ownership(
        &self,
        path: &str,
        owner: &str,
        group: &str,
        recursive: bool,
    ) -> Result<(), DeployError> {
        let mut cmd = CHOWN.cmd();
        if recursive {
            cmd = cmd.push_literal(frag!("-R"));
        }
        let cmd = cmd.arg(&format!("{owner}:{group}"))?.arg(path)?;

        let out = self.runner.run_remote(&self.host, &self.user, &cmd).await?;

        if out.exit_code != 0 {
            return Err(hlctrl_core::error::SshError::RemoteExit {
                node: self.host.clone(),
                code: out.exit_code,
                stderr: format!(
                    "apply_ownership: chown failed on {}: exit {}\nstderr: {}",
                    self.host, out.exit_code, out.stderr
                ),
            }
            .into());
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // apply_file_permissions
    // -------------------------------------------------------------------------

    /// Apply per-file ownership and mode overrides under `base_path`.
    ///
    /// Iterates `file_configs` and issues `sudo chown` / `sudo chmod` for each
    /// entry that specifies an owner/group or mode.
    /// Mirrors deployer's ssh.rs:605.
    pub async fn apply_file_permissions(
        &self,
        base_path: &str,
        file_configs: &[FilePermissionConfig],
    ) -> Result<(), DeployError> {
        for fc in file_configs {
            let full_path = format!("{base_path}/{}", fc.path);

            // chown if owner or group specified
            let owner_str = fc.owner.as_deref().unwrap_or("");
            let group_str = fc.group.as_deref().unwrap_or("");
            if !owner_str.is_empty() || !group_str.is_empty() {
                let ownership = if group_str.is_empty() {
                    owner_str.to_string()
                } else {
                    format!("{owner_str}:{group_str}")
                };
                let cmd = CHOWN.cmd().arg(&ownership)?.arg(&full_path)?;
                let out = self.runner.run_remote(&self.host, &self.user, &cmd).await?;
                if out.exit_code != 0 {
                    return Err(hlctrl_core::error::SshError::RemoteExit {
                        node: self.host.clone(),
                        code: out.exit_code,
                        stderr: format!(
                            "apply_file_permissions: chown failed on {}: exit {}\nstderr: {}",
                            self.host, out.exit_code, out.stderr
                        ),
                    }
                    .into());
                }
            }

            // chmod if mode specified
            if let Some(ref m) = fc.mode {
                let cmd = CHMOD.cmd().arg(m)?.arg(&full_path)?;
                let out = self.runner.run_remote(&self.host, &self.user, &cmd).await?;
                if out.exit_code != 0 {
                    return Err(hlctrl_core::error::SshError::RemoteExit {
                        node: self.host.clone(),
                        code: out.exit_code,
                        stderr: format!(
                            "apply_file_permissions: chmod failed on {}: exit {}\nstderr: {}",
                            self.host, out.exit_code, out.stderr
                        ),
                    }
                    .into());
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// build_rsync_args — private, testable
// ---------------------------------------------------------------------------

/// Build the rsync argument vector (including the program name at index 0).
///
/// This is factored out so unit tests can assert argument construction without
/// spawning an actual rsync process.
///
/// **ControlMaster socket reuse** (`control_socket = Some(path)`):
/// When a live multiplexed session exists for this `(user, host)`, the socket
/// path is passed here.  rsync's `-e` string then uses
/// `-o ControlMaster=no -o ControlPath=<socket>`, piggy-backing on the existing
/// TCP connection.  The keepalive options (ConnectTimeout / ServerAliveInterval /
/// ServerAliveCountMax) are omitted in this case — they belong to the master,
/// not the slave.
///
/// **Standalone transport** (`control_socket = None`):
/// Falls back to a fresh ssh connection with the full set of keepalive options
/// so rsync never hangs against an unresponsive host.
///
/// Shell-quoting: each SSH option value is individually shell-quoted via `shlex`
/// so that values with spaces (e.g. a ControlPath with spaces, an identity file
/// path with spaces) do not break rsync's `-e` parsing.  A null byte in any
/// value causes the function to return `Err`.  Port is a `u16` (1–5 ASCII
/// digits only) and is NOT separately quoted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_rsync_args(
    src: &Path,
    dst: &Path,
    exclude: &[&str],
    dir_mode: &str,
    file_mode: &str,
    owner: Option<&str>,
    group: Option<&str>,
    host: &str,
    user: &str,
    port: Option<u16>,
    identity_file: Option<&Path>,
    strict_host_checking: bool,
    control_socket: Option<&Path>,
    known_hosts_file: Option<&Path>,
) -> Result<Vec<String>, DeployError> {
    // Build the -e ssh transport string.
    let mut ssh_parts: Vec<String> = Vec::new();

    if let Some(socket) = control_socket {
        // Reuse the existing ControlMaster socket — slave mode.
        // ControlMaster=no prevents rsync's ssh from trying to become a master.
        // ControlPath points at the live mux socket.
        // Keepalive flags are omitted (they belong to the master connection).
        let socket_str = socket.to_str().ok_or_else(|| {
            DeployError::Validation("control_socket path is not valid UTF-8".to_string())
        })?;
        ssh_parts.push("-o".to_string());
        ssh_parts.push(shell_quote("ControlMaster=no")?);
        ssh_parts.push("-o".to_string());
        ssh_parts.push(shell_quote(&format!("ControlPath={socket_str}"))?);
    } else {
        // Standalone transport: include port, identity, strict-host, and keepalive.
        if let Some(p) = port {
            ssh_parts.push("-p".to_string());
            ssh_parts.push(p.to_string()); // u16 — no shell metacharacters possible
        }

        if let Some(key) = identity_file {
            ssh_parts.push("-i".to_string());
            let key_str = key.to_str().ok_or_else(|| {
                DeployError::Validation("identity_file path is not valid UTF-8".to_string())
            })?;
            ssh_parts.push(shell_quote(key_str)?);
        }

        if !strict_host_checking {
            ssh_parts.push("-o".to_string());
            ssh_parts.push(shell_quote("StrictHostKeyChecking=accept-new")?);
        }

        // Pin the trust store when configured.  Unset, ssh resolves
        // $HOME/.ssh/known_hosts, which is ephemeral container state in the
        // release images (DESIGN §6.6).  Deliberately not emitted on the
        // ControlMaster path above: that rides a master connection which has
        // already done its own host-key check.
        if let Some(known_hosts) = known_hosts_file {
            let known_hosts_str = known_hosts.to_str().ok_or_else(|| {
                DeployError::Validation("known_hosts_file path is not valid UTF-8".to_string())
            })?;
            ssh_parts.push("-o".to_string());
            ssh_parts.push(shell_quote(&format!(
                "UserKnownHostsFile={known_hosts_str}"
            ))?);
        }

        // Match the defaults from hlctrl-core::SshOpts (Default impl):
        //   connect_timeout = 30, server_alive_interval = 15, server_alive_count_max = 3
        // Without these, rsync to an unresponsive host hangs forever.
        // BatchMode=yes prevents rsync from hanging on an interactive password
        // prompt when key-based auth is not configured — fail fast instead.
        ssh_parts.push("-o".to_string());
        ssh_parts.push(shell_quote("BatchMode=yes")?);
        ssh_parts.push("-o".to_string());
        ssh_parts.push(shell_quote("ConnectTimeout=30")?);
        ssh_parts.push("-o".to_string());
        ssh_parts.push(shell_quote("ServerAliveInterval=15")?);
        ssh_parts.push("-o".to_string());
        ssh_parts.push(shell_quote("ServerAliveCountMax=3")?);
    }

    let ssh_opts_str = if ssh_parts.is_empty() {
        String::new()
    } else {
        format!(" {}", ssh_parts.join(" "))
    };

    let e_arg = format!("ssh{ssh_opts_str}");

    let target = format!("{user}@{host}");

    // Start building the arg list.  Index 0 is the program name placeholder.
    let mut args: Vec<String> = vec!["rsync".to_string()];

    args.push("-rl".to_string());
    args.push("--checksum".to_string());
    args.push(format!("--chmod=D{dir_mode},F{file_mode}"));
    args.push("-e".to_string());
    args.push(e_arg);

    if owner.is_some() || group.is_some() {
        args.push(format!("--rsync-path={}", RSYNC.cmd()));
        let ownership = format!("{}:{}", owner.unwrap_or(""), group.unwrap_or(""));
        args.push(format!("--chown={ownership}"));
    }

    // No `--delete`, deliberately: a remote project directory holds runtime
    // state that git never tracked (databases, uploads, generated files), so
    // pruning to match the source tree would destroy service data. Deploy only
    // adds and updates; removing stale files is a manual operation.
    for pattern in exclude {
        args.push("--exclude".to_string());
        args.push(pattern.to_string());
    }

    args.push(format!("{}/", src.display()));
    args.push(format!("{target}:{}/", dst.display()));

    Ok(args)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_core::ssh::{MockSshRunner, SshOutput};

    use super::*;
    use crate::config::FilePermissionConfig;

    fn make_push(runner: Arc<MockSshRunner>) -> SshPush {
        SshPush::new(
            runner,
            "test-host",
            "deploy",
            Some(2222),
            Some(PathBuf::from("/home/deploy/.ssh/id_ed25519")),
            false, // strict_host_checking=false → adds StrictHostKeyChecking=accept-new
        )
    }

    fn ok() -> std::result::Result<SshOutput, hlctrl_core::error::SshError> {
        Ok(SshOutput::ok(""))
    }

    // ── build_rsync_args ──────────────────────────────────────────────────────

    #[test]
    fn rsync_args_contains_program_name() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        assert_eq!(args[0], "rsync");
    }

    #[test]
    fn rsync_args_basic_flags() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        assert!(args.contains(&"-rl".to_string()), "missing -rl: {args:?}");
        assert!(
            args.contains(&"--checksum".to_string()),
            "missing --checksum: {args:?}"
        );
        assert!(args.contains(&"-e".to_string()), "missing -e: {args:?}");
        assert!(
            args.iter().any(|a| a.starts_with("--chmod=D755,F644")),
            "missing --chmod: {args:?}"
        );
    }

    /// The remote project directory holds untracked runtime state, so the sync
    /// must never prune. Adding `--delete` (or a variant) here needs a
    /// conscious decision, not a drive-by.
    #[test]
    fn rsync_args_never_delete() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &["project.env", "deploy.json"],
            "755",
            "644",
            Some("owner"),
            Some("group"),
            "host",
            "user",
            None,
            None,
            true,
            None,
            None,
        )
        .unwrap();
        assert!(
            !args.iter().any(|a| a.starts_with("--delete")),
            "rsync must not prune the remote: {args:?}"
        );
    }

    #[test]
    fn rsync_args_port_in_e_ssh() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            Some(2222),
            None,
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            ssh_arg.contains("-p") && ssh_arg.contains("2222"),
            "-p 2222 not in ssh arg: {ssh_arg}"
        );
    }

    #[test]
    fn rsync_args_identity_file_in_e_ssh() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            Some(Path::new("/home/deploy/.ssh/id_ed25519")),
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            ssh_arg.contains("id_ed25519"),
            "identity file not in ssh arg: {ssh_arg}"
        );
    }

    #[test]
    fn rsync_args_accept_new_when_not_strict() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            false, // not strict
            None,  // no control socket
            None,
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            ssh_arg.contains("accept-new"),
            "StrictHostKeyChecking=accept-new not in ssh arg: {ssh_arg}"
        );
    }

    #[test]
    fn rsync_args_pin_known_hosts_when_configured() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            false,
            None, // no control socket -> standalone transport
            Some(Path::new("/var/lib/hlctrl/known_hosts")),
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            ssh_arg.contains("UserKnownHostsFile=/var/lib/hlctrl/known_hosts"),
            "UserKnownHostsFile not in ssh arg: {ssh_arg}"
        );
    }

    #[test]
    fn rsync_args_omit_known_hosts_when_unset() {
        // Unset must leave ssh's own ~/.ssh/known_hosts resolution untouched
        // rather than emitting a bare `-o UserKnownHostsFile=`.
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            false,
            None,
            None,
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        assert!(
            !args[e_pos + 1].contains("UserKnownHostsFile"),
            "UserKnownHostsFile must be absent when unconfigured"
        );
    }

    #[test]
    fn rsync_args_omit_known_hosts_on_control_master_path() {
        // Regression guard for a deliberate asymmetry: the ControlMaster path
        // rides a master connection that already did its own host-key check, so
        // pinning the trust store there would be inert.  If someone later moves
        // the emission out of the standalone branch, this fails.
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            false,
            Some(Path::new("/tmp/homelab-ctrl-mux-1/socket")),
            Some(Path::new("/var/lib/hlctrl/known_hosts")),
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            !ssh_arg.contains("UserKnownHostsFile"),
            "UserKnownHostsFile must not be emitted on the ControlMaster path: {ssh_arg}"
        );
        assert!(
            ssh_arg.contains("ControlPath="),
            "expected the ControlMaster transport: {ssh_arg}"
        );
    }

    #[test]
    fn rsync_args_ssh_keepalive_options_present() {
        // ConnectTimeout / ServerAliveInterval / ServerAliveCountMax must always
        // appear in the -e ssh transport string so rsync does not hang forever
        // when the remote host becomes unresponsive.  Values match the defaults
        // from hlctrl-core::SshOpts: connect_timeout=30, server_alive_interval=15,
        // server_alive_count_max=3.
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            ssh_arg.contains("ConnectTimeout=30"),
            "ConnectTimeout=30 not in ssh arg: {ssh_arg}"
        );
        assert!(
            ssh_arg.contains("ServerAliveInterval=15"),
            "ServerAliveInterval=15 not in ssh arg: {ssh_arg}"
        );
        assert!(
            ssh_arg.contains("ServerAliveCountMax=3"),
            "ServerAliveCountMax=3 not in ssh arg: {ssh_arg}"
        );
    }

    #[test]
    fn rsync_args_batch_mode_in_standalone_transport() {
        // BatchMode=yes must be present in the standalone -e ssh transport string
        // so that rsync fails fast instead of hanging on an interactive password
        // prompt when key-based auth is not configured.
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            true,
            None, // no control socket — standalone transport path
            None,
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            ssh_arg.contains("BatchMode=yes"),
            "BatchMode=yes not in ssh arg: {ssh_arg}"
        );
    }

    #[test]
    fn rsync_args_owner_group_adds_sudo_rsync_and_chown() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            Some("myuser"),
            Some("mygroup"),
            "host",
            "user",
            None,
            None,
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        assert!(
            args.contains(&"--rsync-path=sudo rsync".to_string()),
            "--rsync-path=sudo rsync not found: {args:?}"
        );
        let chown = args
            .iter()
            .find(|a| a.starts_with("--chown="))
            .expect("--chown= not found");
        assert!(
            chown.contains("myuser") && chown.contains("mygroup"),
            "unexpected chown: {chown}"
        );
    }

    #[test]
    fn rsync_args_owner_only_chown_format() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            Some("myuser"),
            None,
            "host",
            "user",
            None,
            None,
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        let chown = args
            .iter()
            .find(|a| a.starts_with("--chown="))
            .expect("--chown= not found");
        assert!(chown.contains("myuser:"), "expected 'myuser:' in {chown}");
    }

    #[test]
    fn rsync_args_no_owner_no_sudo_rsync_path() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        assert!(
            !args.iter().any(|a| a.starts_with("--rsync-path")),
            "--rsync-path must not appear: {args:?}"
        );
    }

    #[test]
    fn rsync_args_excludes() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &["*.log", ".git"],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        let excl: Vec<usize> = args
            .iter()
            .enumerate()
            .filter_map(|(i, a)| if a == "--exclude" { Some(i) } else { None })
            .collect();
        assert_eq!(excl.len(), 2, "expected 2 --exclude flags: {args:?}");
        assert_eq!(args[excl[0] + 1], "*.log");
        assert_eq!(args[excl[1] + 1], ".git");
    }

    #[test]
    fn rsync_args_src_dst_format() {
        let args = build_rsync_args(
            Path::new("/srv/app"),
            Path::new("/opt/app"),
            &[],
            "755",
            "644",
            None,
            None,
            "myhost",
            "deploy",
            None,
            None,
            true,
            None, // no control socket
            None,
        )
        .unwrap();
        // Second-to-last arg: src trailing slash
        let n = args.len();
        assert_eq!(args[n - 2], "/srv/app/");
        // Last arg: user@host:dst/
        assert!(
            args[n - 1].contains("myhost") && args[n - 1].ends_with("/opt/app/"),
            "unexpected dst arg: {}",
            args[n - 1]
        );
    }

    // ── control socket path ───────────────────────────────────────────────────

    /// When a control socket is provided, the -e ssh string uses ControlMaster=no
    /// and ControlPath=<socket> instead of the standalone keepalive options.
    #[test]
    fn rsync_args_with_control_socket_uses_mux_slave() {
        let socket = Path::new("/tmp/homelab-ctrl-mux-1234/abc.sock");
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            true,
            Some(socket),
            None,
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            ssh_arg.contains("ControlMaster=no"),
            "ControlMaster=no not in ssh arg: {ssh_arg}"
        );
        assert!(
            ssh_arg.contains("ControlPath="),
            "ControlPath= not in ssh arg: {ssh_arg}"
        );
        assert!(
            ssh_arg.contains("abc.sock"),
            "socket filename not in ssh arg: {ssh_arg}"
        );
        // Keepalive options must NOT be present when using a control socket.
        assert!(
            !ssh_arg.contains("ConnectTimeout"),
            "ConnectTimeout must not appear with control socket: {ssh_arg}"
        );
        assert!(
            !ssh_arg.contains("ServerAliveInterval"),
            "ServerAliveInterval must not appear with control socket: {ssh_arg}"
        );
    }

    /// Without a control socket, keepalive options are still present (existing behaviour).
    #[test]
    fn rsync_args_without_control_socket_has_keepalive() {
        let args = build_rsync_args(
            Path::new("/src"),
            Path::new("/dst"),
            &[],
            "755",
            "644",
            None,
            None,
            "host",
            "user",
            None,
            None,
            true,
            None,
            None,
        )
        .unwrap();
        let e_pos = args.iter().position(|a| a == "-e").expect("-e not found");
        let ssh_arg = &args[e_pos + 1];
        assert!(
            ssh_arg.contains("ConnectTimeout=30"),
            "ConnectTimeout=30 must be present without control socket: {ssh_arg}"
        );
        assert!(
            !ssh_arg.contains("ControlMaster=no"),
            "ControlMaster=no must not appear without a control socket: {ssh_arg}"
        );
    }

    // ── write_remote_file ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn write_remote_file_issues_install_command() {
        let mock = Arc::new(MockSshRunner::new(vec![ok()]));
        let push = make_push(Arc::clone(&mock));

        push.write_remote_file(b"hello", "/etc/app/config.toml", 0o600)
            .await
            .unwrap();

        let stdin_calls = mock.recorded_stdin_calls();
        assert_eq!(
            stdin_calls.len(),
            1,
            "expected 1 stdin call, got {}",
            stdin_calls.len()
        );
        let (host, user, cmd, stdin) = &stdin_calls[0];
        assert_eq!(host, "test-host");
        assert_eq!(user, "deploy");
        assert!(
            cmd.contains("install -m 600") && !cmd.contains("sudo install"),
            "command must contain 'install -m 600' without sudo: {cmd}"
        );
        assert!(
            cmd.contains("/dev/stdin"),
            "command must contain '/dev/stdin': {cmd}"
        );
        assert!(
            cmd.contains("/etc/app/config.toml"),
            "command must contain the target path: {cmd}"
        );
        assert_eq!(
            stdin, b"hello",
            "stdin must carry the file content: {stdin:?}"
        );
    }

    #[tokio::test]
    async fn write_remote_file_passes_content_as_stdin() {
        let mock = Arc::new(MockSshRunner::new(vec![ok()]));
        let push = make_push(Arc::clone(&mock));

        let content = b"some content\nline2\n";
        push.write_remote_file(content, "/tmp/file.txt", 0o644)
            .await
            .unwrap();

        let stdin_calls = mock.recorded_stdin_calls();
        let (_, _, _, stdin) = &stdin_calls[0];
        assert_eq!(stdin.as_slice(), content);
    }

    // ── prepare_directory ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn prepare_directory_existing_returns_false() {
        // stat returns "deploy\tdeploy\t755"
        let mock = Arc::new(MockSshRunner::new(vec![Ok(SshOutput {
            stdout: "deploy\tdeploy\t755".to_string(),
            stderr: String::new(),
            exit_code: 0,
        })]));
        let push = make_push(Arc::clone(&mock));

        let created = push
            .prepare_directory("/srv/app", "deploy", "deploy", Some("755"))
            .await
            .unwrap();
        assert!(
            !created,
            "should return false when directory already exists"
        );

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1, "expected 1 call (stat probe)");
        let (_, _, cmd) = &calls[0];
        assert!(
            cmd.contains("stat"),
            "first call must be a stat probe: {cmd}"
        );
    }

    #[tokio::test]
    async fn prepare_directory_missing_creates_and_returns_true() {
        // stat fails (non-zero) → directory absent → mkdir/chown/chmod
        let mock = Arc::new(MockSshRunner::new(vec![
            // stat probe fails
            Err(hlctrl_core::error::SshError::RemoteExit {
                node: "test-host".into(),
                code: 1,
                stderr: String::new(),
            }),
            // mkdir + chown + chmod succeeds
            ok(),
        ]));
        let push = make_push(Arc::clone(&mock));

        let created = push
            .prepare_directory("/srv/newdir", "root", "root", Some("750"))
            .await
            .unwrap();
        assert!(created, "should return true when directory is created");

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2, "expected 2 calls (stat + mkdir)");
        let (_, _, mkdir_cmd) = &calls[1];
        assert!(
            mkdir_cmd.contains("mkdir -p"),
            "second call must contain mkdir -p: {mkdir_cmd}"
        );
        assert!(
            mkdir_cmd.contains("chown"),
            "second call must contain chown: {mkdir_cmd}"
        );
        assert!(
            mkdir_cmd.contains("chmod"),
            "second call must contain chmod (mode was specified): {mkdir_cmd}"
        );
    }

    #[tokio::test]
    async fn prepare_directory_connection_error_propagates() {
        let mock = Arc::new(MockSshRunner::new(vec![Err(
            hlctrl_core::error::SshError::connection("test-host", "refused"),
        )]));
        let push = make_push(Arc::clone(&mock));

        let result = push
            .prepare_directory("/srv/app", "deploy", "deploy", None)
            .await;
        assert!(
            result.is_err(),
            "connection error on stat probe must propagate"
        );
        match result.unwrap_err() {
            DeployError::Ssh(e) => {
                assert!(
                    e.to_string().contains("connection failed"),
                    "error must mention connection failure: {e}"
                );
            }
            other => panic!("expected DeployError::Ssh, got {other:?}"),
        }
    }

    /// The stat probe must use `--printf` (not `-c`) so that GNU stat expands
    /// `\t` into a real tab.  This test locks the exact flag name.
    #[tokio::test]
    async fn prepare_directory_stat_probe_uses_printf_flag() {
        // Respond with a well-formed real-tab-separated line so the function
        // takes the "already exists" branch (returns false).
        let mock = Arc::new(MockSshRunner::new(vec![Ok(SshOutput {
            stdout: "deploy\tdeploy\t755".to_string(),
            stderr: String::new(),
            exit_code: 0,
        })]));
        let push = make_push(Arc::clone(&mock));

        push.prepare_directory("/srv/app", "deploy", "deploy", Some("755"))
            .await
            .unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1, "expected exactly 1 call (stat probe)");
        let (_, _, cmd) = &calls[0];
        assert!(
            cmd.contains("--printf"),
            "stat probe must use --printf (not -c): {cmd}"
        );
        assert!(
            !cmd.contains("stat -c"),
            "stat probe must NOT use -c format: {cmd}"
        );
    }

    /// When the stat probe returns real-tab-separated output the ownership and
    /// mode checks become reachable.  Supply a mismatched owner so the warn path
    /// is exercised; the function must still return `Ok(false)` (already exists).
    #[tokio::test]
    async fn prepare_directory_real_tab_output_parses_and_detects_mismatch() {
        // Real tabs in the mock stdout — simulates what `stat --printf '%U\t%G\t%a'`
        // actually writes.  The owner is "nobody" but we will ask for "deploy",
        // so the owner-mismatch warning branch is reached.
        let mock = Arc::new(MockSshRunner::new(vec![Ok(SshOutput {
            stdout: "nobody\tdeploy\t755".to_string(), // owner mismatch
            stderr: String::new(),
            exit_code: 0,
        })]));
        let push = make_push(Arc::clone(&mock));

        // With the old `stat -c '%U\t%G\t%a'` form the shell emits literal
        // backslash-t in the output (not a real tab), so `split('\t')` yields
        // ONE part, `parts.len() == 3` is false, and the ownership/mode
        // validation branch is never entered — the check is silently dead.
        // This test demonstrates that WITH the `--printf` fix real tabs are
        // emitted, `split('\t')` yields THREE parts, and the mismatch-warn
        // branch is now reachable.  (The sibling test
        // `prepare_directory_backslash_t_output_falls_through_to_create`
        // exercises the old broken 1-part shape.)
        let result = push
            .prepare_directory("/srv/app", "deploy", "deploy", Some("755"))
            .await;

        // The function should return Ok(false) — directory exists, mismatch only
        // triggers a warning, not an error.
        assert!(
            result.is_ok(),
            "unexpected error: {:?}",
            result.unwrap_err()
        );
        assert!(
            !result.unwrap(),
            "should return false (directory already exists)"
        );
    }

    /// Confirm that a backslash-t response (what `stat -c` would have produced
    /// before the fix) is NOT treated as a valid 3-part parse.  This ensures the
    /// test suite would catch a regression back to `-c`.
    #[tokio::test]
    async fn prepare_directory_backslash_t_output_falls_through_to_create() {
        // Backslash-t separated, NOT real tabs — this is what the broken `stat -c`
        // form emitted.  The parser must NOT split this into 3 parts; instead it
        // falls through to the mkdir branch.
        let mock = Arc::new(MockSshRunner::new(vec![
            // First call: stat probe returns backslash-t "separated" data.
            Ok(SshOutput {
                stdout: r"deploy\tdeploy\t755".to_string(),
                stderr: String::new(),
                exit_code: 0,
            }),
            // Second call: mkdir/chown succeeds (reached because parse failed).
            ok(),
        ]));
        let push = make_push(Arc::clone(&mock));

        let created = push
            .prepare_directory("/srv/newdir", "deploy", "deploy", Some("755"))
            .await
            .unwrap();

        // Falls through to create because backslash-t doesn't split into 3 parts.
        assert!(
            created,
            "backslash-t output must not be parsed as 3 parts; directory creation expected"
        );
    }

    // ── apply_ownership ───────────────────────────────────────────────────────

    #[tokio::test]
    async fn apply_ownership_issues_chown_command() {
        let mock = Arc::new(MockSshRunner::new(vec![ok()]));
        let push = make_push(Arc::clone(&mock));

        push.apply_ownership("/srv/app", "deploy", "docker", false)
            .await
            .unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1);
        let (_, _, cmd) = &calls[0];
        assert!(cmd.contains("sudo chown"), "must contain sudo chown: {cmd}");
        assert!(
            cmd.contains("deploy:docker"),
            "must contain owner:group: {cmd}"
        );
        assert!(
            !cmd.contains("-R"),
            "must NOT contain -R for non-recursive: {cmd}"
        );
    }

    #[tokio::test]
    async fn apply_ownership_recursive_adds_r_flag() {
        let mock = Arc::new(MockSshRunner::new(vec![ok()]));
        let push = make_push(Arc::clone(&mock));

        push.apply_ownership("/srv/app", "deploy", "docker", true)
            .await
            .unwrap();

        let calls = mock.recorded_calls();
        let (_, _, cmd) = &calls[0];
        assert!(cmd.contains("-R"), "recursive chown must contain -R: {cmd}");
    }

    // ── apply_file_permissions ────────────────────────────────────────────────

    #[tokio::test]
    async fn apply_file_permissions_issues_chown_and_chmod() {
        let mock = Arc::new(MockSshRunner::new(vec![ok(), ok()]));
        let push = make_push(Arc::clone(&mock));

        let configs = vec![FilePermissionConfig {
            path: "secrets/app.env".to_string(),
            owner: Some("root".to_string()),
            group: Some("docker".to_string()),
            mode: Some("600".to_string()),
        }];

        push.apply_file_permissions("/srv/app", &configs)
            .await
            .unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2, "expected chown + chmod calls: {calls:?}");
        let (_, _, chown_cmd) = &calls[0];
        assert!(
            chown_cmd.contains("chown"),
            "first call must be chown: {chown_cmd}"
        );
        let (_, _, chmod_cmd) = &calls[1];
        assert!(
            chmod_cmd.contains("chmod"),
            "second call must be chmod: {chmod_cmd}"
        );
        assert!(
            chmod_cmd.contains("600"),
            "chmod must include the mode: {chmod_cmd}"
        );
    }

    #[tokio::test]
    async fn apply_file_permissions_no_mode_skips_chmod() {
        let mock = Arc::new(MockSshRunner::new(vec![ok()]));
        let push = make_push(Arc::clone(&mock));

        let configs = vec![FilePermissionConfig {
            path: "app.conf".to_string(),
            owner: Some("deploy".to_string()),
            group: None,
            mode: None,
        }];

        push.apply_file_permissions("/srv/app", &configs)
            .await
            .unwrap();

        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            1,
            "only chown expected when no mode specified: {calls:?}"
        );
    }

    // ── DS-4 regression: Signaled/Timeout during stat probe must propagate ────

    /// DS-4 regression: `Signaled` during the stat probe must propagate as
    /// `Err`, not fall through to mkdir on a possibly-broken host.
    #[tokio::test]
    async fn prepare_directory_signaled_during_stat_propagates_err() {
        let mock = Arc::new(MockSshRunner::new(vec![Err(
            hlctrl_core::error::SshError::Signaled {
                node: "test-host".into(),
            },
        )]));
        let push = make_push(Arc::clone(&mock));

        let result = push
            .prepare_directory("/srv/app", "deploy", "deploy", None)
            .await;
        assert!(
            result.is_err(),
            "DS-4: Signaled stat probe must propagate as Err, not fall through to mkdir"
        );
        // Only 1 call (the stat probe) — no mkdir attempt.
        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            1,
            "DS-4: only the stat probe call expected, no mkdir on Signaled: {calls:?}"
        );
    }

    /// DS-4 regression: `Timeout` during the stat probe must propagate as
    /// `Err`, not fall through to mkdir on a possibly-broken host.
    #[tokio::test]
    async fn prepare_directory_timeout_during_stat_propagates_err() {
        let mock = Arc::new(MockSshRunner::new(vec![Err(
            hlctrl_core::error::SshError::Timeout {
                node: "test-host".into(),
            },
        )]));
        let push = make_push(Arc::clone(&mock));

        let result = push
            .prepare_directory("/srv/app", "deploy", "deploy", None)
            .await;
        assert!(
            result.is_err(),
            "DS-4: Timeout stat probe must propagate as Err, not fall through to mkdir"
        );
        let calls = mock.recorded_calls();
        assert_eq!(
            calls.len(),
            1,
            "DS-4: only the stat probe call expected, no mkdir on Timeout: {calls:?}"
        );
    }
}
