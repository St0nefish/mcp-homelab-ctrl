//! CLI subcommands (clap parse → async run()).
//!
//! Wave 8: full clap tree + per-subcommand dispatch into the ported async modules.

use hlctrl_core::frag;
use hlctrl_core::remote_cmd::Frag;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use clap::{ArgAction, Parser, Subcommand};
use hlctrl_core::fs::error::FsError;
use hlctrl_core::fs::guard::PathGuard;
use hlctrl_core::fs::model::{Backend, SnapshotId};
use hlctrl_core::lock::{LockMeta, deploy_lock_path};
use hlctrl_core::privileges::{CAT, RM, RMDIR, TEST};
use hlctrl_core::remote_cmd::RemoteCmd;
use hlctrl_core::ssh::{OpenSshRunner, SshOpts};
use hlctrl_core::ssh_pool::SessionPool;

use crate::deployment::{Deployer, validate_identifier};
use crate::error::DeployError;
use crate::node_deployment::NodeDeployer;
use crate::output;
use crate::run_config::RunConfig;

// ---------------------------------------------------------------------------
// Top-level CLI
// ---------------------------------------------------------------------------

#[derive(Parser)]
#[command(
    name = "hlctrl-deploy",
    about = "Deploy Docker Compose stacks to remote nodes over SSH (ZFS/Btrfs snapshots, rollback, healthchecks)"
)]
pub struct Cli {
    /// Increase output verbosity (-v = debug, -vv = trace).
    #[arg(short = 'v', long = "verbose", action = ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Disable colored output (also honoured via NO_COLOR env var).
    #[arg(long = "no-color", global = true, default_value_t = false)]
    pub no_color: bool,

    #[command(subcommand)]
    pub command: Commands,
}

// ---------------------------------------------------------------------------
// Top-level subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum Commands {
    /// Deployment commands
    Deploy {
        #[command(subcommand)]
        command: DeployCommands,
    },
    /// Validate docker-compose.yml and deploy.json config files for a project
    Validate {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Treat missing env-var warnings as errors (exit non-zero)
        #[arg(long)]
        strict: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
    },
    /// Unlock git-crypt encrypted secrets.
    ///
    /// The key must be supplied via the GIT_CRYPT_KEY environment variable
    /// (base64-encoded). A CLI --key flag is intentionally absent to prevent
    /// the key from appearing in `ps aux` output.
    #[command(name = "unlock-secrets")]
    UnlockSecrets,
    /// Configure SSH for CI/CD deployment
    #[command(name = "setup-ssh")]
    SetupSsh {
        /// Node names
        #[arg(required = true)]
        nodes: Vec<String>,
        /// SSH private key (or set SSH_KEY env var).
        /// After the key is read the env var is cleared to avoid leaking it.
        #[arg(long, env = "SSH_KEY")]
        key: Option<String>,
        /// Overwrite an existing ~/.ssh/id_rsa without prompting
        #[arg(long)]
        force: bool,
        /// Expected SSH host key fingerprint (SHA256 format, e.g. SHA256:abc...).
        #[arg(long = "expected-fingerprint", value_name = "FINGERPRINT")]
        expected_fingerprint: Option<String>,
        /// SSH directory (defaults to ~/.ssh).  The private key is always written
        /// here; the known_hosts path can be moved independently by setting
        /// SSH_KNOWN_HOSTS_FILE, which takes precedence over this directory.
        #[arg(long)]
        ssh_dir: Option<PathBuf>,
        /// Base directory containing nodes/ (used to locate deploy.json files)
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// Roll back a project to its previous snapshot
    Rollback {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Roll back to a specific snapshot (default: most recent)
        #[arg(long, value_name = "SNAPSHOT")]
        to: Option<String>,
        /// List available snapshots without rolling back (newest first)
        #[arg(long)]
        list: bool,
        /// Show what would be done without making changes
        #[arg(long)]
        dry_run: bool,
        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// Show deployment status (container health) for a project or all projects on a node
    Status {
        /// Node name
        node: String,
        /// Project name (omit to show all projects on the node)
        project: Option<String>,
        /// Emit JSON output suitable for CI/scripts
        #[arg(long)]
        json: bool,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// List deployment snapshots for a project (newest first)
    #[command(name = "list-deployments")]
    ListDeployments {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Maximum number of entries to show (default: all)
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// Remove a stranded remote deploy lock left behind when a previous deploy
    /// was SIGKILL'd or OOM-killed (RAII Drop never ran).
    ///
    /// By default the lock's JSON metadata is inspected and the lock is cleared
    /// only if it is validated as orphaned. Use `--force` to clear
    /// unconditionally.
    #[command(name = "clear-lock")]
    ClearLock {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Clear the lock without validating its metadata (blind force)
        #[arg(long)]
        force: bool,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
}

// ---------------------------------------------------------------------------
// Deploy sub-subcommands
// ---------------------------------------------------------------------------

#[derive(Subcommand)]
pub enum DeployCommands {
    /// Deploy a single project
    Project {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Pull latest images before deploying
        #[arg(long)]
        pull: bool,
        /// Don't pull latest images
        #[arg(long, conflicts_with = "pull")]
        no_pull: bool,
        /// Show what would be deployed without making changes
        #[arg(long)]
        dry_run: bool,
        /// When combined with --dry-run, also print env var values (may expose secrets)
        #[arg(long, requires = "dry_run")]
        show_env_values: bool,
        /// Enable CI mode: auto-detect git SHAs for state tracking
        #[arg(long)]
        ci: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Directory to write deploy reports (JSON + HTML)
        #[arg(long, value_name = "DIR")]
        report_dir: Option<PathBuf>,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// Deploy all enabled projects on a node
    Node {
        /// Node name
        node: String,
        /// Pull latest images before deploying
        #[arg(long)]
        pull: bool,
        /// Don't pull latest images
        #[arg(long, conflicts_with = "pull")]
        no_pull: bool,
        /// Show what would be deployed without making changes
        #[arg(long)]
        dry_run: bool,
        /// When combined with --dry-run, also print env var values (may expose secrets)
        #[arg(long, requires = "dry_run")]
        show_env_values: bool,
        /// Enable CI mode: auto-detect git SHAs for state tracking
        #[arg(long)]
        ci: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Directory to write deploy reports (JSON + HTML)
        #[arg(long, value_name = "DIR")]
        report_dir: Option<PathBuf>,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn resolve_pull(pull: bool, no_pull: bool) -> Option<bool> {
    if pull {
        Some(true)
    } else if no_pull {
        Some(false)
    } else {
        None
    }
}

/// Resolve where `setup-ssh` should write `known_hosts`.
///
/// `SSH_KNOWN_HOSTS_FILE` wins when set, so provisioning lands in the same
/// trust store the runtime SSH paths read.  Otherwise it falls back to
/// `<ssh_dir>/known_hosts`.  Note the knob names a *file* while `ssh_dir` is a
/// *directory* that also holds the private key, so only the known_hosts path
/// moves — never the key.
fn resolve_known_hosts_path(ssh_dir: &std::path::Path, env_override: Option<&str>) -> PathBuf {
    match env_override.map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => ssh_dir.join("known_hosts"),
    }
}

fn dirs_or_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/root"))
}

fn discover_projects(root: &std::path::Path, node: &str) -> Vec<String> {
    let node_dir = root.join(format!("nodes/{node}"));
    let mut projects = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&node_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir()
                && path.join("deploy.json").exists()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
            {
                projects.push(name.to_string());
            }
        }
    }
    projects.sort();
    projects
}

/// Build an `OpenSshRunner` from SSH connection parameters.
///
/// `host` and `user` are not stored in `SshOpts`; they are passed to
/// `runner.run_remote` at call time.  Only the transport-level options
/// (port, identity file, strict host checking) live in `SshOpts`.
fn build_runner(
    _host: &str,
    _user: &str,
    port: Option<u16>,
    identity_file: Option<PathBuf>,
    strict_host_checking: bool,
) -> Arc<OpenSshRunner> {
    let pool = SessionPool::new(SshOpts {
        port,
        identity_file,
        strict_host_checking,
        ..Default::default()
    });
    Arc::new(OpenSshRunner::new(pool))
}

/// Load node + project configs and build a runner.
fn load_node_project(
    node: &str,
    project: &str,
    base_dir: Option<&std::path::Path>,
    ssh_key: Option<&std::path::Path>,
    strict_host_checking: bool,
    host_override: Option<&str>,
    port_override: Option<u16>,
) -> Result<
    (
        Arc<OpenSshRunner>,
        String,
        String,
        crate::config::NodeConfig,
        crate::config::ProjectConfig,
    ),
    DeployError,
> {
    validate_identifier(node, "node")?;
    validate_identifier(project, "project")?;

    let root = base_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
    if !node_config_path.exists() {
        return Err(DeployError::Deployment(format!(
            "Node config not found: {}",
            node_config_path.display()
        )));
    }
    let project_config_path = root.join(format!("nodes/{node}/{project}/deploy.json"));
    if !project_config_path.exists() {
        return Err(DeployError::Deployment(format!(
            "Project config not found: {}",
            project_config_path.display()
        )));
    }

    let node_config = crate::config::NodeConfig::from_file(&node_config_path)?;
    let project_config = crate::config::ProjectConfig::from_file(&project_config_path)?;

    let ssh_host = host_override
        .unwrap_or(node_config.host.as_str())
        .to_string();
    let ssh_port = port_override.unwrap_or(node_config.port);
    let runner = build_runner(
        &ssh_host,
        &node_config.user,
        Some(ssh_port),
        ssh_key.map(|p| p.to_path_buf()),
        strict_host_checking,
    );
    Ok((
        runner,
        ssh_host,
        node_config.user.clone(),
        node_config,
        project_config,
    ))
}

// ---------------------------------------------------------------------------
// Snapshot helper utilities (ported from deployer's cli.rs)
// ---------------------------------------------------------------------------

fn snapshot_timestamp_key(snapshot: &str) -> &str {
    let name_part = snapshot.split('@').next_back().unwrap_or(snapshot);
    let candidate = name_part.split('-').next_back().unwrap_or("");
    if candidate.len() == 15 { candidate } else { "" }
}

fn sort_snapshots_newest_first(snapshots: &mut [String]) {
    snapshots.sort_by(|a, b| {
        let ts_a = snapshot_timestamp_key(a);
        let ts_b = snapshot_timestamp_key(b);
        ts_b.cmp(ts_a).then_with(|| a.cmp(b))
    });
}

fn parse_snapshot_timestamp(snapshot_id: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let name_part = snapshot_id.split('@').next_back().unwrap_or(snapshot_id);
    let raw = name_part.split('-').next_back()?;
    if raw.len() != 15 {
        return None;
    }
    chrono::NaiveDateTime::parse_from_str(raw, "%Y%m%dT%H%M%S")
        .ok()
        .map(|ndt| chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(ndt, chrono::Utc))
}

fn format_age(secs: i64) -> String {
    if secs < 0 {
        return "just now".to_string();
    }
    let s = secs as u64;
    if s < 60 {
        return format!("{s}s");
    }
    let m = s / 60;
    if m < 60 {
        return format!("{m}m");
    }
    let h = m / 60;
    let rem_m = m % 60;
    if h < 24 {
        if rem_m > 0 {
            return format!("{h}h {rem_m}m");
        }
        return format!("{h}h");
    }
    let d = h / 24;
    let rem_h = h % 24;
    if rem_h > 0 {
        return format!("{d}d {rem_h}h");
    }
    format!("{d}d")
}

fn format_rollback_context(
    snapshots_newest_first: &[String],
    target: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(snapshots_newest_first.len() + 1);
    lines.push("Available snapshots (newest first):".to_string());
    for (i, snap) in snapshots_newest_first.iter().enumerate() {
        let rank = i + 1;
        let age_str = parse_snapshot_timestamp(snap)
            .map(|ts| {
                let secs = (now - ts).num_seconds();
                format_age(secs)
            })
            .unwrap_or_else(|| "?".to_string());
        let marker = if snap == target { "→" } else { " " };
        let target_note = if snap == target { " (target)" } else { "" };
        lines.push(format!(
            "  {marker} {snap}   ({rank} deploy{} ago, {age_str}{target_note})",
            if rank == 1 { "" } else { "s" },
        ));
    }
    lines.join("\n")
}

/// Fan a chosen rollback target out to the sibling snapshots taken in the
/// same pass, so a multi-dataset project is rolled back as a unit.
///
/// ZFS ids share a `@<suffix>` across every dataset snapshotted together, so
/// the fan-out rebuilds one id per configured dataset — each through the
/// guard-evaluating parse, so a dataset the guard refuses cannot be reached
/// by way of a sibling that it admits.
///
/// What that check is worth depends entirely on which guard is passed in, and
/// the caller in `run()` used to pass `PathGuard::new()` — an *unconfigured*
/// guard, which refuses nothing a configured one would. It now receives the
/// run's own [`project_guard`](crate::storage::project_guard), the same
/// derivation the storage manager is built with, so the sentence above
/// describes what is actually in force. Be precise about how much that is:
/// `SnapshotId::parse` evaluates [`Operation::Read`], whose fallthrough is
/// *permit*, so what bites here is [`ALWAYS_BLOCKED`] and any block entry —
/// not the allow-list. The destroy-side enforcement that makes a rollback
/// safe is the backend's own `Operation::Destroy` check, not this one; this
/// is the earlier, cheaper refusal that keeps a dockerd-owned dataset out of
/// the fan-out in the first place.
///
/// [`Operation::Read`]: hlctrl_core::fs::guard::Operation::Read
/// [`ALWAYS_BLOCKED`]: hlctrl_core::fs::guard::ALWAYS_BLOCKED
///
/// A btrfs id carries no such shared suffix (each subvolume's snapshots live
/// under its own `.snapshots/`), and the string-based version this replaced
/// returned the target alone for one — its `split_once('@')` never matched a
/// btrfs path. That behaviour is preserved.
fn build_all_snapshot_ids(
    target: &SnapshotId,
    project_config: &crate::config::ProjectConfig,
    guard: &PathGuard,
) -> Result<Vec<SnapshotId>, FsError> {
    let datasets = match (target.backend(), project_config.zfs.as_ref()) {
        (Backend::Zfs, Some(zfs)) if !zfs.datasets.is_empty() => &zfs.datasets,
        _ => return Ok(vec![target.clone()]),
    };
    let suffix = target.name();
    datasets
        .iter()
        .map(|ds| SnapshotId::parse(Backend::Zfs, &format!("{}@{suffix}", ds.name), guard))
        .collect()
}

// ---------------------------------------------------------------------------
// SSH known_hosts helper (setup-ssh)
// ---------------------------------------------------------------------------

/// Validate that a successful `ssh-keyscan` run actually returned host keys.
///
/// ssh-keyscan can exit 0 with empty stdout when the host is unreachable or
/// offers no keys.  Silently writing nothing to known_hosts would leave the
/// host unconfigured while falsely reporting success.  This helper is called
/// on the TOFU path (no --expected-fingerprint) only.
fn validate_keyscan_stdout(stdout: &[u8], host: &str) -> Result<(), DeployError> {
    let text = String::from_utf8_lossy(stdout);
    // A predicate, not a strip: the caller writes `stdout` to known_hosts
    // byte-for-byte, and `.trim()` here only asks whether the run produced
    // anything but whitespace. No byte of a host key is discarded.
    if text.trim().is_empty() {
        return Err(DeployError::Deployment(format!(
            "ssh-keyscan succeeded but returned no host keys for {host}"
        )));
    }
    Ok(())
}

fn dedupe_known_hosts(path: &std::path::Path, host: &str, port: u16) -> Result<(), DeployError> {
    if !path.exists() {
        return Ok(());
    }
    let keygen_host = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    let _ = Command::new("ssh-keygen")
        .args(["-R", &keygen_host, "-f"])
        .arg(path)
        .output()
        .map_err(|e| DeployError::Deployment(format!("ssh-keygen -R failed: {e}")))?;
    Ok(())
}

fn is_git_crypt_already_unlocked() -> bool {
    let Ok(output) = Command::new("git-crypt").arg("status").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    !stdout
        .lines()
        .any(|l| l.to_lowercase().contains("not decrypted"))
}

// ---------------------------------------------------------------------------
// clear-lock orphan decision
// ---------------------------------------------------------------------------

/// Decide whether a held lock is orphaned and safe to clear.
///
/// 1. If the lock records a CI run (with owner/repo) and a Gitea client is
///    available, query the forge: a live run → NOT orphaned; finished/absent →
///    orphaned; API error falls through to (2).
/// 2. Otherwise fall back to TTL staleness: older than `ttl_secs` → orphaned.
///
/// Separated into its own async fn so it can be unit-tested without SSH.
pub async fn lock_is_orphaned(
    meta: &LockMeta,
    gitea: Option<&dyn crate::gitea_deploy::DeployGiteaClient>,
) -> bool {
    if let (Some(ci), Some(client)) = (meta.ci.as_ref(), gitea)
        && let (Some(run_number), Some(owner), Some(repo)) =
            (ci.run_number, ci.owner.as_deref(), ci.repo.as_deref())
    {
        match client.actions_run_status(owner, repo, run_number).await {
            Ok(Some(status)) => {
                if status.is_active() {
                    output::log_info(&format!(
                        "CI run #{run_number} is still active ({}) — lock is live",
                        status.status
                    ));
                    return false;
                }
                output::log_info(&format!(
                    "CI run #{run_number} has finished ({}) — lock is orphaned",
                    status.status
                ));
                return true;
            }
            Ok(None) => {
                output::log_info(&format!(
                    "CI run #{run_number} not found on the forge — treating lock as orphaned"
                ));
                return true;
            }
            Err(e) => {
                output::log_warn(&format!(
                    "Could not check CI run #{run_number} status ({e}); \
                     falling back to lock-age check"
                ));
            }
        }
    }
    meta.is_stale()
}

/// Remove the lock directory (and its metadata file) via SSH.
async fn remove_lock_dir(
    runner: Arc<dyn hlctrl_core::ssh::SshRunner>,
    host: &str,
    user: &str,
    lock_path: &str,
) -> Result<(), DeployError> {
    let meta_path = format!("{lock_path}/meta.json");
    let cmd = RM
        .cmd()
        .push_literal(frag!("-f --"))
        .arg(&meta_path)
        .and_then(|c| {
            c.push_literal(frag!("2>/dev/null;"))
                .append(RMDIR.cmd())
                .push_literal(frag!("--"))
                .arg(lock_path)
        })
        .map_err(|_| {
            DeployError::Deployment(format!(
                "lock path cannot be safely shell-quoted: {lock_path}"
            ))
        })?;
    match runner.run_remote(host, user, &cmd).await {
        Ok(_) => {
            output::log_success(&format!(
                "Deploy lock cleared: {lock_path} has been removed"
            ));
            Ok(())
        }
        Err(e) => {
            let s = e.to_string();
            if s.contains("No such file or directory") {
                output::log_info(&format!(
                    "No lock present at {lock_path} — nothing to clear"
                ));
                Ok(())
            } else if s.contains("Device or resource busy") {
                output::log_warn(&format!(
                    "Lock at {lock_path} could not be removed (device or resource busy). \
                     The original deploy process may still be running."
                ));
                Err(DeployError::Deployment(format!(
                    "Failed to clear lock {lock_path}: lock may still be in use"
                )))
            } else {
                output::log_error(&format!("Failed to remove lock {lock_path}: {s}"));
                Err(DeployError::Deployment(format!(
                    "failed to remove lock dir: {s}"
                )))
            }
        }
    }
}

/// Metadata-aware clear of a remote deploy lock at `lock_path`.
async fn clear_remote_lock(
    runner: Arc<dyn hlctrl_core::ssh::SshRunner>,
    host: &str,
    user: &str,
    lock_path: &str,
    force: bool,
    gitea: Option<&dyn crate::gitea_deploy::DeployGiteaClient>,
) -> Result<(), DeployError> {
    let meta_path = format!("{lock_path}/meta.json");

    // The `printf` fragments must be whole `&'static str` literals so that
    // every byte of shell structure reaches `push_literal` — a
    // `format!`-interpolated sentinel would not compile there, which is the
    // point of that bound.
    //
    // That would ordinarily mean spelling each sentinel twice, once alone and
    // once inside its `printf`, with nothing tying the two together: if they
    // drifted the probe would still run and still parse, it would simply never
    // match, and every lock would read as present.  Declaring each sentinel as
    // a macro expanding to a literal removes the second spelling — `concat!`
    // builds the fragment from the same token at compile time, so the two
    // cannot disagree and both remain literals.
    macro_rules! no_meta {
        () => {
            "__NO_META__"
        };
    }
    macro_rules! no_lock {
        () => {
            "__NO_LOCK__"
        };
    }
    const NO_META: &str = no_meta!();
    const NO_LOCK: &str = no_lock!();
    const PRINTF_NO_META: Frag = frag!(concat!("printf '", no_meta!(), "';"));
    const PRINTF_NO_LOCK: Frag = frag!(concat!("printf '", no_lock!(), "';"));
    let probe = RemoteCmd::literal(frag!("if"))
        .append(TEST.cmd())
        .push_literal(frag!("-f"))
        .arg_glued(frag!(""), &meta_path, frag!(";"))
        .and_then(|c| {
            c.push_literal(frag!("then"))
                .append(CAT.cmd())
                .arg(&meta_path)?
                .push_literal(frag!("2>/dev/null ||"))
                .push_literal(PRINTF_NO_META)
                .push_literal(frag!("elif"))
                .append(TEST.cmd())
                .push_literal(frag!("-d"))
                .arg_glued(frag!(""), lock_path, frag!(";"))
        })
        .map_err(|_| {
            DeployError::Deployment(format!(
                "lock path cannot be safely shell-quoted: {lock_path}"
            ))
        })?
        .push_literal(frag!("then"))
        .push_literal(PRINTF_NO_META)
        .push_literal(frag!("else"))
        .push_literal(PRINTF_NO_LOCK)
        .push_literal(frag!("fi"));
    let probe_out = runner.run_remote(host, user, &probe).await?;
    // The sentinels are `printf`ed without a newline and the metadata branch
    // is a `cat` of the lock's JSON, whose one trailing line ending the
    // transport already removed. Nothing further is stripped: `state` is
    // either a sentinel compared byte-for-byte, or JSON handed to serde.
    let state = probe_out.stdout;

    if state == NO_LOCK {
        output::log_info(&format!(
            "No lock present at {lock_path} — nothing to clear"
        ));
        return Ok(());
    }

    if state == NO_META {
        if force {
            output::log_warn(&format!(
                "Lock at {lock_path} has no metadata; forcibly clearing (--force)"
            ));
            return remove_lock_dir(runner, host, user, lock_path).await;
        }
        return Err(DeployError::Deployment(format!(
            "Lock at {lock_path} has no metadata, so it cannot be validated as orphaned. \
             Re-run with --force to clear it anyway."
        )));
    }

    // `state` is the metadata JSON.
    let meta = match serde_json::from_str::<LockMeta>(&state) {
        Ok(m) => m,
        Err(e) => {
            if force {
                output::log_warn(&format!(
                    "Lock metadata at {lock_path} is unparseable ({e}); forcibly clearing (--force)"
                ));
                return remove_lock_dir(runner, host, user, lock_path).await;
            }
            return Err(DeployError::Deployment(format!(
                "Lock at {lock_path} has unreadable metadata ({e}), so it cannot be validated \
                 as orphaned. Re-run with --force to clear it anyway."
            )));
        }
    };

    if force {
        output::log_warn(&format!(
            "Forcibly clearing lock at {lock_path} (held by {} since {}, --force)",
            meta.holder_tool, meta.acquired_at
        ));
        return remove_lock_dir(runner, host, user, lock_path).await;
    }

    if lock_is_orphaned(&meta, gitea).await {
        output::log_info(&format!(
            "Lock at {lock_path} validated as orphaned — clearing"
        ));
        remove_lock_dir(runner, host, user, lock_path).await
    } else {
        let ci_note = meta
            .ci
            .as_ref()
            .and_then(|c| c.run_number)
            .map(|n| format!(" (CI run #{n})"))
            .unwrap_or_default();
        Err(DeployError::Deployment(format!(
            "Lock at {lock_path} appears active: held by {} since {}{ci_note}. Not cleared. \
             If you are certain it is stale, re-run with --force.",
            meta.holder_tool, meta.acquired_at
        )))
    }
}

// ---------------------------------------------------------------------------
// Per-container health types (for status)
// ---------------------------------------------------------------------------

#[derive(Clone, serde::Serialize)]
struct ContainerHealthEntry {
    name: String,
    running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    health_status: Option<String>,
}

#[derive(serde::Serialize)]
struct StatusRow {
    node: String,
    project: String,
    health: String,
    running: usize,
    total: usize,
    containers: Vec<ContainerHealthEntry>,
}

fn compute_status_health(containers: &[ContainerHealthEntry]) -> String {
    if containers.is_empty() {
        return "no containers".to_string();
    }
    let total = containers.len();
    let running = containers.iter().filter(|c| c.running).count();
    let any_hc_unhealthy = containers.iter().any(|c| {
        c.health_status
            .as_deref()
            .map(|s| s == "unhealthy")
            .unwrap_or(false)
    });
    let any_hc_not_healthy = containers.iter().any(|c| {
        c.health_status
            .as_deref()
            .map(|s| s != "healthy")
            .unwrap_or(false)
    });
    if running < total || any_hc_unhealthy {
        "unhealthy".to_string()
    } else if any_hc_not_healthy {
        "degraded".to_string()
    } else {
        "healthy".to_string()
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Parse argv and dispatch to the appropriate async handler.
pub async fn run() -> Result<(), DeployError> {
    let no_color_from_env = std::env::var("NO_COLOR")
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    let cli = Cli::parse();

    output::set_verbosity(cli.verbose);
    output::init_color(cli.no_color || no_color_from_env);

    match cli.command {
        // ------------------------------------------------------------------
        // deploy project / deploy node
        // ------------------------------------------------------------------
        Commands::Deploy { command } => match command {
            DeployCommands::Project {
                node,
                project,
                pull,
                no_pull,
                dry_run,
                show_env_values,
                ci,
                base_dir,
                report_dir,
                ssh_key,
                no_strict_host_check,
                host,
                port,
            } => {
                let mut config = if ci {
                    let mut ci_config = RunConfig::for_ci(&node, base_dir.clone(), dry_run)?;
                    ci_config.project = Some(project);
                    ci_config.pull_override = resolve_pull(pull, no_pull);
                    ci_config.show_env_values = show_env_values;
                    ci_config.ssh_identity_file = ssh_key;
                    ci_config.ssh_strict_host_checking = !no_strict_host_check;
                    ci_config.ssh_host = host;
                    ci_config.ssh_port = port;
                    ci_config.report_dir = report_dir;
                    ci_config
                } else {
                    RunConfig {
                        node: Some(node),
                        project: Some(project),
                        base_dir,
                        dry_run,
                        show_env_values,
                        pull_override: resolve_pull(pull, no_pull),
                        ssh_identity_file: ssh_key,
                        ssh_strict_host_checking: !no_strict_host_check,
                        ssh_host: host,
                        ssh_port: port,
                        report_dir,
                        ..Default::default()
                    }
                };
                config.build_gitea_client();
                let deployer = Deployer::new(config)?;
                deployer.deploy().await?;
                Ok(())
            }
            DeployCommands::Node {
                node,
                pull,
                no_pull,
                dry_run,
                show_env_values,
                ci,
                base_dir,
                report_dir,
                ssh_key,
                no_strict_host_check,
                host,
                port,
            } => {
                let mut config = if ci {
                    let mut ci_config = RunConfig::for_ci(&node, base_dir.clone(), dry_run)?;
                    ci_config.pull_override = resolve_pull(pull, no_pull);
                    ci_config.show_env_values = show_env_values;
                    ci_config.ssh_identity_file = ssh_key;
                    ci_config.ssh_strict_host_checking = !no_strict_host_check;
                    ci_config.ssh_host = host;
                    ci_config.ssh_port = port;
                    ci_config.report_dir = report_dir;
                    if !ci_config.state_tracking_enabled() {
                        output::log_warn(
                            "--ci mode: state tracking is disabled because the current SHA \
                             could not be resolved. Gitea deployment-status reporting will be \
                             skipped. To enable it, either run inside a git working tree or \
                             set the CURRENT_SHA environment variable.",
                        );
                    }
                    ci_config
                } else {
                    RunConfig {
                        node: Some(node),
                        base_dir,
                        dry_run,
                        show_env_values,
                        pull_override: resolve_pull(pull, no_pull),
                        ssh_identity_file: ssh_key,
                        ssh_strict_host_checking: !no_strict_host_check,
                        ssh_host: host,
                        ssh_port: port,
                        report_dir,
                        ..Default::default()
                    }
                };
                config.build_gitea_client();
                let deployer = NodeDeployer::new(config)?;
                deployer.deploy_all().await?;
                Ok(())
            }
        },

        // ------------------------------------------------------------------
        // validate
        // ------------------------------------------------------------------
        Commands::Validate {
            node,
            project,
            strict,
            base_dir,
        } => {
            validate_identifier(&node, "node")?;
            validate_identifier(&project, "project")?;

            let root = base_dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

            let compose_file = root.join(format!("nodes/{node}/{project}/docker-compose.yml"));
            let compose_result = crate::validation::validate_compose(&compose_file, strict).await;

            let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
            let node_result = if node_config_path.exists() {
                output::log_step(&format!("Validating {}", node_config_path.display()));
                match crate::config::NodeConfig::from_file(&node_config_path) {
                    Ok(_) => {
                        output::log_success("Node config validation passed");
                        Ok(())
                    }
                    Err(e) => {
                        output::log_error(&format!("Node config validation failed: {e}"));
                        Err(e)
                    }
                }
            } else {
                output::log_warn(&format!(
                    "Node deploy.json not found (skipping): {}",
                    node_config_path.display()
                ));
                Ok(())
            };

            let project_config_path = root.join(format!("nodes/{node}/{project}/deploy.json"));
            let project_result = if project_config_path.exists() {
                output::log_step(&format!("Validating {}", project_config_path.display()));
                match crate::config::ProjectConfig::from_file(&project_config_path) {
                    Ok(_) => {
                        output::log_success("Project config validation passed");
                        Ok(())
                    }
                    Err(e) => {
                        output::log_error(&format!("Project config validation failed: {e}"));
                        Err(e)
                    }
                }
            } else {
                output::log_warn(&format!(
                    "Project deploy.json not found (skipping): {}",
                    project_config_path.display()
                ));
                Ok(())
            };

            compose_result?;
            node_result?;
            project_result?;
            Ok(())
        }

        // ------------------------------------------------------------------
        // unlock-secrets
        // ------------------------------------------------------------------
        Commands::UnlockSecrets => {
            output::log_step("Unlocking git-crypt secrets...");

            let key = std::env::var("GIT_CRYPT_KEY").map_err(|_| {
                DeployError::Deployment(
                    "GIT_CRYPT_KEY environment variable is not set. \
                     Provide the base64-encoded git-crypt key via this env var."
                        .to_string(),
                )
            })?;

            unsafe { std::env::remove_var("GIT_CRYPT_KEY") };

            // Decode the base64 key into raw bytes; zero the base64 string
            // immediately after decoding so the text form of the key does not
            // linger in freed heap memory.
            let mut key_bytes = {
                use zeroize::Zeroize as _;
                let mut key_mut = key;
                let decoded = match base64::Engine::decode(
                    &base64::engine::general_purpose::STANDARD,
                    &key_mut,
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        // Zero the base64 text on the error path too, so the key
                        // form does not linger in freed heap memory.
                        key_mut.zeroize();
                        return Err(DeployError::Deployment(format!(
                            "Failed to decode base64 key from GIT_CRYPT_KEY: {e}"
                        )));
                    }
                };
                key_mut.zeroize();
                decoded
            };

            if is_git_crypt_already_unlocked() {
                use zeroize::Zeroize as _;
                key_bytes.zeroize();
                output::log_info("git-crypt: repository is already unlocked, skipping unlock step");
                return Ok(());
            }

            let key_file = tempfile::NamedTempFile::new().map_err(DeployError::Io)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(key_file.path(), std::fs::Permissions::from_mode(0o600))?;
            }
            std::fs::write(key_file.path(), &key_bytes)?;
            // Zero the key bytes from heap memory as soon as they are written
            // to the temp file; the file itself is deleted when `key_file`
            // drops at the end of this arm.
            {
                use zeroize::Zeroize as _;
                key_bytes.zeroize();
            }

            let result = Command::new("git-crypt")
                .args(["unlock", &key_file.path().to_string_lossy()])
                .output()
                .map_err(|e| DeployError::Deployment(format!("Failed to run git-crypt: {e}")))?;

            if !result.status.success() {
                let stderr = String::from_utf8_lossy(&result.stderr);
                output::log_error(&format!("git-crypt unlock failed: {stderr}"));
                return Err(DeployError::Deployment(format!(
                    "git-crypt unlock failed: {stderr}"
                )));
            }

            output::log_success("Secrets unlocked");

            if let Ok(status_result) = Command::new("git-crypt").arg("status").output() {
                let stdout = String::from_utf8_lossy(&status_result.stdout);
                let decrypted: Vec<&str> = stdout
                    .lines()
                    .filter(|l| {
                        l.contains("secrets/") && !l.to_lowercase().contains("not encrypted")
                    })
                    .collect();
                if !decrypted.is_empty() {
                    output::log_info(&format!("Decrypted {} secret file(s)", decrypted.len()));
                }
            }
            Ok(())
        }

        // ------------------------------------------------------------------
        // setup-ssh
        // ------------------------------------------------------------------
        Commands::SetupSsh {
            nodes,
            key,
            force,
            expected_fingerprint,
            ssh_dir,
            base_dir,
            host: host_override,
            port: port_override,
        } => {
            output::log_step("Configuring SSH...");

            let ssh_dir = ssh_dir.unwrap_or_else(|| dirs_or_home().join(".ssh"));
            std::fs::create_dir_all(&ssh_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700))?;
            }

            if let Some(ref key_content) = key {
                unsafe { std::env::remove_var("SSH_KEY") };

                let key_path = ssh_dir.join("id_rsa");
                if key_path.exists() && !force {
                    output::log_info(&format!(
                        "SSH key already exists at {} — skipping (pass --force to overwrite)",
                        key_path.display()
                    ));
                } else {
                    let mut content = key_content.clone();
                    if !content.ends_with('\n') {
                        content.push('\n');
                    }
                    std::fs::write(&key_path, &content)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(
                            &key_path,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                    }
                    output::log_info(&format!("SSH key written to {}", key_path.display()));
                }
            } else {
                output::log_info("Using SSH agent for authentication");
            }

            let root = base_dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

            for node in &nodes {
                let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
                if !node_config_path.exists() {
                    output::log_error(&format!(
                        "Node deploy.json not found: {}",
                        node_config_path.display()
                    ));
                    return Err(DeployError::Deployment(format!(
                        "Node deploy.json not found: {}",
                        node_config_path.display()
                    )));
                }

                let node_config = crate::config::NodeConfig::from_file(&node_config_path)?;
                let host = host_override
                    .as_deref()
                    .unwrap_or(&node_config.host)
                    .to_string();
                let port = port_override.unwrap_or(node_config.port);

                output::log_info(&format!("Adding host key for {node} ({host})..."));

                let mut keyscan_args = vec!["-T", "10", "-H"];
                let port_str;
                if port != 22 {
                    port_str = port.to_string();
                    keyscan_args.extend(["-p", &port_str]);
                }
                keyscan_args.push(&host);
                let scan_result = Command::new("ssh-keyscan")
                    .args(&keyscan_args)
                    .output()
                    .map_err(|e| DeployError::Deployment(format!("ssh-keyscan failed: {e}")))?;

                if !scan_result.status.success() {
                    let stderr = String::from_utf8_lossy(&scan_result.stderr);
                    output::log_error(&format!("ssh-keyscan failed for {host}: {stderr}"));
                    return Err(DeployError::Deployment(format!(
                        "ssh-keyscan failed for {host}"
                    )));
                }

                if let Some(ref expected_fp) = expected_fingerprint {
                    let fp_result = Command::new("ssh-keygen")
                        .args(["-lf", "-"])
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .spawn()
                        .and_then(|mut child| {
                            use std::io::Write as _;
                            if let Some(stdin) = child.stdin.as_mut() {
                                stdin.write_all(&scan_result.stdout)?;
                            }
                            child.wait_with_output()
                        })
                        .map_err(|e| {
                            DeployError::Deployment(format!(
                                "ssh-keygen fingerprint check failed: {e}"
                            ))
                        })?;

                    let fp_output = String::from_utf8_lossy(&fp_result.stdout);
                    let actual_fp = fp_output
                        .split_whitespace()
                        .find(|s| s.starts_with("SHA256:"))
                        .unwrap_or("")
                        .to_string();

                    if actual_fp.is_empty() {
                        return Err(DeployError::Deployment(format!(
                            "Could not parse fingerprint from ssh-keygen output for {host}: {fp_output}"
                        )));
                    }

                    if actual_fp != *expected_fp {
                        output::log_error(&format!(
                            "Fingerprint mismatch for {host}!\n  expected: {expected_fp}\n  actual:   {actual_fp}"
                        ));
                        return Err(DeployError::Deployment(format!(
                            "SSH host key fingerprint mismatch for {host}: expected {expected_fp}, got {actual_fp}"
                        )));
                    }

                    output::log_success(&format!(
                        "Fingerprint verified for {node} ({host}): {actual_fp}"
                    ));
                } else {
                    // TOFU path: no fingerprint to verify against.
                    // Guard against ssh-keyscan exiting 0 with empty stdout
                    // (host unreachable or returned no keys).  Writing nothing
                    // to known_hosts would falsely report success.
                    validate_keyscan_stdout(&scan_result.stdout, &host)?;

                    output::log_warn(&format!(
                        "TOFU: no --expected-fingerprint provided for {node} ({host}). \
                         The host key has been accepted without verification."
                    ));
                }

                let known_hosts = resolve_known_hosts_path(
                    &ssh_dir,
                    std::env::var("SSH_KNOWN_HOSTS_FILE").ok().as_deref(),
                );
                dedupe_known_hosts(&known_hosts, &host, port)?;
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&known_hosts)?;
                f.write_all(&scan_result.stdout)?;

                output::log_success(&format!("SSH configured for: {node} ({host})"));
            }

            output::log_success(&format!("SSH setup complete for {} node(s)", nodes.len()));
            Ok(())
        }

        // ------------------------------------------------------------------
        // rollback
        // ------------------------------------------------------------------
        Commands::Rollback {
            node,
            project,
            to,
            list,
            dry_run,
            yes,
            ssh_key,
            no_strict_host_check,
            base_dir,
            host,
            port,
        } => {
            // VM-side execution required (actual snapshot operations over SSH).
            // Clap parsing is wired; handler is marked #[ignore] in tests.
            let (runner, ssh_host, ssh_user, _node_config, project_config) = load_node_project(
                &node,
                &project,
                base_dir.as_deref(),
                ssh_key.as_deref(),
                !no_strict_host_check,
                host.as_deref(),
                port,
            )?;

            let storage = crate::storage::create_storage_manager(
                project_config.zfs.as_ref(),
                project_config.btrfs.as_ref(),
                project_config.directories.as_ref(),
                runner.clone() as Arc<dyn hlctrl_core::ssh::SshRunner>,
                ssh_host.clone(),
                ssh_user.clone(),
                None,
            );

            let prefix = storage
                .as_ref()
                .map(|s| s.snapshot_prefix().to_string())
                .unwrap_or_else(|| "deploy".to_string());

            if list {
                // `list_snapshots_for_prefix` returns typed, guard-evaluated
                // `SnapshotId`s. Render them once here: the ordering helper
                // and the listing below are both text-keyed, and nothing on
                // this path issues a command.
                let mut snapshots: Vec<String> = if let Some(ref sm) = storage {
                    sm.list_snapshots_for_prefix(&prefix)
                        .await?
                        .iter()
                        .map(ToString::to_string)
                        .collect()
                } else {
                    Vec::new()
                };
                sort_snapshots_newest_first(&mut snapshots);
                if snapshots.is_empty() {
                    output::log_info(&format!("No snapshots found for {node}/{project}"));
                } else {
                    println!("# newest first");
                    for snap in &snapshots {
                        println!("{snap}");
                    }
                }
                return Ok(());
            }

            let snapshots = if let Some(ref sm) = storage {
                sm.list_snapshots_for_prefix(&prefix).await?
            } else {
                Vec::new()
            };

            // The typed ids drive `rollback`; this rendering drives the
            // ordering, the `--to` lookup and every line the operator reads.
            // A `--to` value is a *lookup key*, never a command argument
            // (§4.3): the id that reaches the backend is always one this
            // codebase discovered, matched by text.
            let rendered: Vec<String> = snapshots.iter().map(ToString::to_string).collect();

            // Sort all snapshots newest-first *before* picking the default.
            // `list_snapshots_for_prefix` may return snapshots from multiple
            // datasets in an unspecified order; picking `.last()` on the raw
            // list would give a snapshot from whichever dataset happened to be
            // iterated last rather than the globally newest one.
            let mut snapshots_newest_first = rendered.clone();
            sort_snapshots_newest_first(&mut snapshots_newest_first);

            let snapshot_id = if let Some(id) = to {
                if !rendered.contains(&id) {
                    let available = if snapshots_newest_first.is_empty() {
                        "  (none)".to_string()
                    } else {
                        snapshots_newest_first
                            .iter()
                            .map(|s| format!("  {s}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    return Err(DeployError::Deployment(format!(
                        "Snapshot not found: {id}\nAvailable snapshots for {node}/{project}:\n{available}"
                    )));
                }
                id
            } else {
                match snapshots_newest_first.first() {
                    Some(s) => s.clone(),
                    None => {
                        return Err(DeployError::Deployment(format!(
                            "No snapshots found for {node}/{project} (prefix: {prefix})"
                        )));
                    }
                }
            };
            let context_block =
                format_rollback_context(&snapshots_newest_first, &snapshot_id, chrono::Utc::now());
            eprintln!("{context_block}");

            if dry_run {
                output::log_info(&format!(
                    "[DRY RUN] Would roll back {node}/{project} to snapshot: {snapshot_id}"
                ));
                return Ok(());
            }

            if !yes {
                eprint!("Roll back {}/{} to {}? [y/N] ", node, project, snapshot_id);
                let mut input = String::new();
                std::io::stdin()
                    .read_line(&mut input)
                    .map_err(DeployError::Io)?;
                if !input.trim().eq_ignore_ascii_case("y") {
                    eprintln!("Rollback cancelled");
                    return Ok(());
                }
            }

            output::log_step(&format!(
                "Rolling back {node}/{project} to {snapshot_id}..."
            ));

            // Construct DockerOps so we can stop before touching the filesystem
            // and restart after, regardless of rollback outcome.
            let docker = crate::docker_ops::DockerOps::new(
                runner as Arc<dyn hlctrl_core::ssh::SshRunner>,
                ssh_host,
                ssh_user,
                &project_config.path,
            );

            let rollback_result = if let Some(sm) = storage {
                // Stop containers before snapshot rollback.  ZFS `rollback -r`
                // returns EBUSY on a mounted live dataset; btrfs rename leaves
                // stale fds that cause silent split-view corruption.  Best-effort:
                // if stop fails we log a warning and continue with the rollback.
                // The matching `up -d` below restarts the stack on every path.
                if let Err(e) = docker.stop().await {
                    output::log_warn(&format!(
                        "Could not stop containers before snapshot rollback (proceeding anyway): {e}"
                    ));
                }
                // Resolve the operator's choice back to the discovered id
                // rather than re-parsing their text.
                //
                // Every failure below folds into `rollback_result` rather than
                // returning: the containers were just stopped, and the `up -d`
                // after this block is what brings them back. An early return
                // here would leave the stack down.
                match snapshots.iter().find(|s| s.to_string() == snapshot_id) {
                    Some(target) => {
                        // The run's own guard, derived from the same
                        // `deploy.json` the storage manager above was built
                        // from. `PathGuard::new()` used to be passed here,
                        // which refuses nothing a configured guard would —
                        // making `build_all_snapshot_ids`'s doc comment
                        // describe a check that was not in force. The
                        // manager's guard is not reachable through `dyn
                        // FsSnapshots`, so it is re-derived rather than
                        // borrowed; `project_guard` is a pure function of the
                        // config, so the two cannot disagree.
                        let guard = crate::storage::project_guard(
                            project_config.zfs.as_ref(),
                            project_config.btrfs.as_ref(),
                            project_config.directories.as_ref(),
                        );
                        match build_all_snapshot_ids(target, &project_config, &guard) {
                            Ok(all_ids) => sm.rollback(&all_ids).await,
                            Err(e) => Err(e),
                        }
                    }
                    None => Err(FsError::NotFound(format!(
                        "Snapshot not found: {snapshot_id}"
                    ))),
                }
            } else {
                // No storage backend configured: nothing was stopped and there is
                // nothing to roll back, so there is no stack to restart.  Return
                // before the unconditional restart below.
                return Err(DeployError::Deployment(format!(
                    "No snapshot storage configured for {node}/{project}"
                )));
            };

            // Restart containers after rollback — always, even if rollback
            // failed, so the node is never left with the stack down.
            let up_cmd = RemoteCmd::new("docker")?
                .push_literal(frag!("compose up -d"))
                .in_dir(&project_config.path)?;
            let up_result = docker
                .runner
                .run_remote(&docker.host, &docker.user, &up_cmd)
                .await;

            // Now surface the rollback error (if any) before the up error.
            if let Err(rb_err) = rollback_result {
                output::log_error(&format!("Storage rollback failed: {rb_err}"));
                // Containers may have been partially restored; flag degraded state.
                return Err(DeployError::Deployment(format!(
                    "Rollback failed for one or more storage backends. \
                    Containers were restarted with potentially inconsistent filesystem state. \
                    Manual verification is required:\n  \
                      1. Inspect current container and storage state.\n  \
                      2. Run `hlctrl-deploy rollback <node> <project>` again if needed.\n  \
                      3. Once filesystem state is consistent, \
                    run `hlctrl-deploy deploy project ...` to redeploy.\n\
                    Underlying error: {rb_err}"
                )));
            }

            match up_result {
                Ok(_) => {
                    output::log_success(&format!(
                        "Rollback complete: {node}/{project} is now at {snapshot_id}"
                    ));
                    Ok(())
                }
                Err(e) => {
                    output::log_error(&format!(
                        "Snapshot {snapshot_id} was applied for {node}/{project}, \
                         but containers failed to come back up: {e}. \
                         The filesystem rollback succeeded — node is in a degraded state."
                    ));
                    Err(DeployError::Deployment(format!(
                        "Rollback filesystem applied ({snapshot_id}) but containers failed to \
                         restart: {e}"
                    )))
                }
            }
        }

        // ------------------------------------------------------------------
        // status
        // ------------------------------------------------------------------
        Commands::Status {
            node,
            project,
            json,
            ssh_key,
            no_strict_host_check,
            base_dir,
            host,
            port,
        } => {
            validate_identifier(&node, "node")?;

            let root = base_dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

            let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
            if !node_config_path.exists() {
                return Err(DeployError::Deployment(format!(
                    "Node config not found: {}",
                    node_config_path.display()
                )));
            }
            let node_config = crate::config::NodeConfig::from_file(&node_config_path)?;
            let ssh_host = host
                .as_deref()
                .unwrap_or(node_config.host.as_str())
                .to_string();
            let ssh_port = port.unwrap_or(node_config.port);
            let runner = build_runner(
                &ssh_host,
                &node_config.user,
                Some(ssh_port),
                ssh_key,
                !no_strict_host_check,
            );

            let projects_to_query: Vec<String> = if let Some(ref p) = project {
                vec![p.clone()]
            } else {
                discover_projects(&root, &node)
            };

            let mut rows: Vec<StatusRow> = Vec::new();

            for proj in &projects_to_query {
                let project_config_path = root.join(format!("nodes/{node}/{proj}/deploy.json"));
                let deploy_path = if project_config_path.exists() {
                    match crate::config::ProjectConfig::from_file(&project_config_path) {
                        Ok(c) => c.path,
                        Err(e) => {
                            if json {
                                output::log_error(&format!(
                                    "Failed to parse {}: {e}",
                                    project_config_path.display()
                                ));
                            } else {
                                output::log_info(&format!(
                                    "Failed to parse {}: {e} (using default path)",
                                    project_config_path.display()
                                ));
                            }
                            format!("/srv/{proj}")
                        }
                    }
                } else {
                    format!("/srv/{proj}")
                };

                let docker = crate::docker_ops::DockerOps::new(
                    runner.clone() as Arc<dyn hlctrl_core::ssh::SshRunner>,
                    ssh_host.clone(),
                    node_config.user.clone(),
                    deploy_path,
                );
                let health_infos = docker.get_container_health_infos().await;

                let containers: Vec<ContainerHealthEntry> = if health_infos.is_empty() {
                    let states = docker.get_container_states().await;
                    states
                        .values()
                        .map(|c| ContainerHealthEntry {
                            name: c.name.clone(),
                            running: c.state == "running",
                            health_status: None,
                        })
                        .collect()
                } else {
                    health_infos
                        .iter()
                        .map(|h| ContainerHealthEntry {
                            name: h.name.clone(),
                            running: h.running,
                            health_status: h.health_status.clone(),
                        })
                        .collect()
                };

                let total = containers.len();
                let running = containers.iter().filter(|c| c.running).count();
                let health = compute_status_health(&containers);

                rows.push(StatusRow {
                    node: node.clone(),
                    project: proj.clone(),
                    health,
                    running,
                    total,
                    containers,
                });
            }

            if json {
                let json_val = serde_json::to_string_pretty(&rows).map_err(|e| {
                    DeployError::Deployment(format!("JSON serialization failed: {e}"))
                })?;
                println!("{json_val}");
            } else {
                println!("node: {node}");
                for row in &rows {
                    println!(
                        "  {:<20} {:<10} {}/{}",
                        row.project, row.health, row.running, row.total
                    );
                    let has_any_hc = row.containers.iter().any(|c| c.health_status.is_some());
                    if has_any_hc {
                        let mut sorted = row.containers.clone();
                        sorted.sort_by(|a, b| a.name.cmp(&b.name));
                        for c in &sorted {
                            let hc_str = c.health_status.as_deref().unwrap_or("-");
                            let running_str = if c.running { "running" } else { "stopped" };
                            println!("    {:<30} {:<10} hc: {}", c.name, running_str, hc_str);
                        }
                    }
                }
            }
            Ok(())
        }

        // ------------------------------------------------------------------
        // list-deployments
        // ------------------------------------------------------------------
        Commands::ListDeployments {
            node,
            project,
            limit,
            ssh_key,
            no_strict_host_check,
            base_dir,
            host,
            port,
        } => {
            let (runner, ssh_host, ssh_user, _node_config, project_config) = load_node_project(
                &node,
                &project,
                base_dir.as_deref(),
                ssh_key.as_deref(),
                !no_strict_host_check,
                host.as_deref(),
                port,
            )?;

            let storage = crate::storage::create_storage_manager(
                project_config.zfs.as_ref(),
                project_config.btrfs.as_ref(),
                project_config.directories.as_ref(),
                runner as Arc<dyn hlctrl_core::ssh::SshRunner>,
                ssh_host,
                ssh_user,
                None,
            );
            let prefix = storage
                .as_ref()
                .map(|s| s.snapshot_prefix().to_string())
                .unwrap_or_else(|| "deploy".to_string());

            let mut snapshots: Vec<String> = if let Some(ref sm) = storage {
                sm.list_snapshots_for_prefix(&prefix)
                    .await?
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            } else {
                Vec::new()
            };

            sort_snapshots_newest_first(&mut snapshots);

            if let Some(n) = limit {
                snapshots.truncate(n);
            }

            if snapshots.is_empty() {
                output::log_info(&format!(
                    "No deployments found for {node}/{project} (prefix: {prefix})"
                ));
            } else {
                println!("# newest first");
                for snap in &snapshots {
                    println!("{snap}");
                }
            }
            Ok(())
        }

        // ------------------------------------------------------------------
        // clear-lock
        // ------------------------------------------------------------------
        Commands::ClearLock {
            node,
            project,
            force,
            ssh_key,
            no_strict_host_check,
            base_dir,
            host,
            port,
        } => {
            validate_identifier(&node, "node")?;
            validate_identifier(&project, "project")?;

            let root = base_dir
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

            let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
            if !node_config_path.exists() {
                return Err(DeployError::Deployment(format!(
                    "Node config not found: {}",
                    node_config_path.display()
                )));
            }
            let project_config_path = root.join(format!("nodes/{node}/{project}/deploy.json"));
            if !project_config_path.exists() {
                return Err(DeployError::Deployment(format!(
                    "Project config not found: {}",
                    project_config_path.display()
                )));
            }

            let node_config = crate::config::NodeConfig::from_file(&node_config_path)?;
            let project_config = crate::config::ProjectConfig::from_file(&project_config_path)?;

            let ssh_host = host.as_deref().unwrap_or(&node_config.host).to_string();
            let ssh_port = port.unwrap_or(node_config.port);
            let runner = build_runner(
                &ssh_host,
                &node_config.user,
                Some(ssh_port),
                ssh_key,
                !no_strict_host_check,
            );

            // Lock path: <docker_root>/.deployer/locks/<project>.lock
            // docker_root = parent of project deploy path.
            let docker_root = std::path::Path::new(&project_config.path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| project_config.path.clone());
            let (_locks_dir, lock_path) = deploy_lock_path(&docker_root, &project);

            // Best-effort Gitea client for CI-liveness check.
            let gitea_client: Option<Box<dyn crate::gitea_deploy::DeployGiteaClient>> =
                match (std::env::var("GITEA_URL"), std::env::var("GITEA_TOKEN")) {
                    (Ok(url), Ok(token)) if !url.trim().is_empty() && !token.trim().is_empty() => {
                        crate::gitea_deploy::HttpDeployGiteaClient::new(
                            crate::gitea_deploy::GiteaConfig {
                                base_url: url.trim().trim_end_matches('/').to_string(),
                                owner: String::new(),
                                repo: String::new(),
                                token,
                            },
                        )
                        .ok()
                        .map(|c| Box::new(c) as Box<dyn crate::gitea_deploy::DeployGiteaClient>)
                    }
                    _ => None,
                };
            let gitea_ref = gitea_client
                .as_deref()
                .map(|c| c as &dyn crate::gitea_deploy::DeployGiteaClient);

            clear_remote_lock(
                runner as Arc<dyn hlctrl_core::ssh::SshRunner>,
                &ssh_host,
                &node_config.user,
                &lock_path,
                force,
                gitea_ref,
            )
            .await
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // ── resolve_known_hosts_path ─────────────────────────────────────────────

    #[test]
    fn known_hosts_path_falls_back_to_ssh_dir() {
        let path = super::resolve_known_hosts_path(std::path::Path::new("/root/.ssh"), None);
        assert_eq!(path, std::path::PathBuf::from("/root/.ssh/known_hosts"));
    }

    #[test]
    fn known_hosts_path_env_override_wins() {
        // setup-ssh must provision into the same trust store the runtime SSH
        // paths read, otherwise the pin lands somewhere nothing consults.
        let path = super::resolve_known_hosts_path(
            std::path::Path::new("/root/.ssh"),
            Some("/var/lib/hlctrl/known_hosts"),
        );
        assert_eq!(
            path,
            std::path::PathBuf::from("/var/lib/hlctrl/known_hosts")
        );
    }

    #[test]
    fn known_hosts_path_blank_env_falls_back() {
        // An empty or whitespace-only value is treated as absent so the key
        // directory stays authoritative rather than resolving to "".
        for blank in ["", "   "] {
            let path =
                super::resolve_known_hosts_path(std::path::Path::new("/root/.ssh"), Some(blank));
            assert_eq!(
                path,
                std::path::PathBuf::from("/root/.ssh/known_hosts"),
                "blank SSH_KNOWN_HOSTS_FILE ({blank:?}) must fall back"
            );
        }
    }

    use super::*;
    use hlctrl_core::lock::{CiLockInfo, LockMeta};

    // ---- clap parsing -------------------------------------------------------

    /// Verify `deploy project` parses all key flags used by Wave 9 integration
    /// tests.
    #[test]
    fn test_parse_deploy_project() {
        let args = [
            "hlctrl-deploy",
            "deploy",
            "project",
            "charlie",
            "media",
            "--base-dir",
            "/repo",
            "--host",
            "10.0.0.1",
            "--port",
            "22",
            "--ssh-key",
            "/key",
            "--dry-run",
        ];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::Deploy {
                command:
                    DeployCommands::Project {
                        node,
                        project,
                        dry_run,
                        host,
                        port,
                        base_dir,
                        ssh_key,
                        ..
                    },
            } => {
                assert_eq!(node, "charlie");
                assert_eq!(project, "media");
                assert!(dry_run);
                assert_eq!(host.as_deref(), Some("10.0.0.1"));
                assert_eq!(port, Some(22));
                assert_eq!(base_dir, Some(PathBuf::from("/repo")));
                assert_eq!(ssh_key, Some(PathBuf::from("/key")));
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `deploy project` with `--no-strict-host-check`, `--ci`, `--no-pull` parses
    /// with the correct polarity on each flag.
    #[test]
    fn test_parse_deploy_project_extra_flags() {
        // --no-pull and --pull conflict; verify --no-pull sets no_pull=true, pull=false.
        let args = [
            "hlctrl-deploy",
            "deploy",
            "project",
            "charlie",
            "media",
            "--no-strict-host-check",
            "--ci",
            "--no-pull",
        ];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::Deploy {
                command:
                    DeployCommands::Project {
                        no_strict_host_check,
                        ci,
                        pull,
                        no_pull,
                        ..
                    },
            } => {
                assert!(no_strict_host_check, "no_strict_host_check should be true");
                assert!(ci, "ci should be true");
                assert!(!pull, "pull should be false when --no-pull given");
                assert!(no_pull, "no_pull should be true");
            }
            _ => panic!("wrong variant"),
        }

        // --pull is also accepted and sets pull=true, no_pull=false.
        let args_pull = [
            "hlctrl-deploy",
            "deploy",
            "project",
            "charlie",
            "media",
            "--pull",
        ];
        let cli2 = Cli::try_parse_from(args_pull).expect("parse failed with --pull");
        match cli2.command {
            Commands::Deploy {
                command: DeployCommands::Project { pull, no_pull, .. },
            } => {
                assert!(pull, "pull should be true");
                assert!(!no_pull, "no_pull should be false");
            }
            _ => panic!("wrong variant"),
        }

        // --pull and --no-pull together must be rejected by clap.
        let args_conflict = [
            "hlctrl-deploy",
            "deploy",
            "project",
            "charlie",
            "media",
            "--pull",
            "--no-pull",
        ];
        assert!(
            Cli::try_parse_from(args_conflict).is_err(),
            "--pull and --no-pull must conflict"
        );
    }

    /// `deploy node` parses.
    #[test]
    fn test_parse_deploy_node() {
        let args = ["hlctrl-deploy", "deploy", "node", "charlie", "--pull"];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::Deploy {
                command: DeployCommands::Node { node, pull, .. },
            } => {
                assert_eq!(node, "charlie");
                assert!(pull);
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `validate` parses.
    #[test]
    fn test_parse_validate() {
        let args = [
            "hlctrl-deploy",
            "validate",
            "charlie",
            "media",
            "--strict",
            "--base-dir",
            "/repo",
        ];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::Validate {
                node,
                project,
                strict,
                base_dir,
            } => {
                assert_eq!(node, "charlie");
                assert_eq!(project, "media");
                assert!(strict);
                assert_eq!(base_dir, Some(PathBuf::from("/repo")));
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `setup-ssh` parses with --expected-fingerprint.
    #[test]
    fn test_parse_setup_ssh() {
        let args = [
            "hlctrl-deploy",
            "setup-ssh",
            "charlie",
            "--expected-fingerprint",
            "SHA256:abc",
        ];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::SetupSsh {
                nodes,
                expected_fingerprint,
                ..
            } => {
                assert_eq!(nodes, vec!["charlie"]);
                assert_eq!(expected_fingerprint.as_deref(), Some("SHA256:abc"));
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `rollback` with all flags parses.
    #[test]
    fn test_parse_rollback() {
        let args = [
            "hlctrl-deploy",
            "rollback",
            "charlie",
            "media",
            "--to",
            "snap1",
            "--dry-run",
            "--yes",
            "--no-strict-host-check",
        ];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::Rollback {
                node,
                project,
                to,
                dry_run,
                yes,
                no_strict_host_check,
                ..
            } => {
                assert_eq!(node, "charlie");
                assert_eq!(project, "media");
                assert_eq!(to.as_deref(), Some("snap1"));
                assert!(dry_run);
                assert!(yes);
                assert!(no_strict_host_check);
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `status` with --json parses.
    #[test]
    fn test_parse_status() {
        let args = ["hlctrl-deploy", "status", "charlie", "--json"];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::Status {
                node,
                project,
                json,
                ..
            } => {
                assert_eq!(node, "charlie");
                assert!(project.is_none());
                assert!(json);
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `list-deployments` parses.
    #[test]
    fn test_parse_list_deployments() {
        let args = [
            "hlctrl-deploy",
            "list-deployments",
            "charlie",
            "media",
            "--limit",
            "5",
        ];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::ListDeployments {
                node,
                project,
                limit,
                ..
            } => {
                assert_eq!(node, "charlie");
                assert_eq!(project, "media");
                assert_eq!(limit, Some(5));
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `clear-lock` parses with --force.
    #[test]
    fn test_parse_clear_lock() {
        let args = [
            "hlctrl-deploy",
            "clear-lock",
            "charlie",
            "media",
            "--force",
            "--no-strict-host-check",
        ];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::ClearLock {
                node,
                project,
                force,
                no_strict_host_check,
                ..
            } => {
                assert_eq!(node, "charlie");
                assert_eq!(project, "media");
                assert!(force);
                assert!(no_strict_host_check);
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `clear-lock` accepts --host and --port overrides (C3).
    #[test]
    fn test_parse_clear_lock_host_port() {
        let args = [
            "hlctrl-deploy",
            "clear-lock",
            "charlie",
            "media",
            "--host",
            "127.0.0.1",
            "--port",
            "2222",
        ];
        let cli = Cli::try_parse_from(args).expect("parse failed");
        match cli.command {
            Commands::ClearLock {
                node,
                project,
                host,
                port,
                ..
            } => {
                assert_eq!(node, "charlie");
                assert_eq!(project, "media");
                assert_eq!(host.as_deref(), Some("127.0.0.1"));
                assert_eq!(port, Some(2222));
            }
            _ => panic!("wrong variant"),
        }
    }

    /// `unlock-secrets` parses.
    #[test]
    fn test_parse_unlock_secrets() {
        let cli = Cli::try_parse_from(["hlctrl-deploy", "unlock-secrets"]).expect("parse");
        assert!(matches!(cli.command, Commands::UnlockSecrets));
    }

    // ---- clear-lock orphan-decision logic -----------------------------------

    /// Helper: build a LockMeta for tests.
    fn make_meta(acquired_at: &str, ttl_secs: u64, ci: Option<CiLockInfo>) -> LockMeta {
        LockMeta {
            schema_version: 1,
            holder_tool: "hlctrl-deploy".into(),
            node: "charlie".into(),
            project: "media".into(),
            host: "charlie".into(),
            pid: 1234,
            acquired_at: acquired_at.to_string(),
            nonce: None,
            ttl_secs,
            ci,
        }
    }

    // ---- clear-lock probe: stdout is consumed as the transport left it ------

    /// The `__NO_LOCK__` sentinel is `printf`ed without a newline, so it
    /// arrives byte-for-byte and must compare equal with nothing stripped.
    #[tokio::test]
    async fn clear_remote_lock_matches_sentinel_without_trimming() {
        use hlctrl_core::ssh::{MockSshRunner, SshOutput};
        let mock = std::sync::Arc::new(MockSshRunner::new(vec![Ok(SshOutput {
            stdout: "__NO_LOCK__".to_string(),
            stderr: String::new(),
            exit_code: 0,
        })]));
        super::clear_remote_lock(mock.clone(), "charlie", "deploy", "/srv/x.lock", false, None)
            .await
            .expect("no lock present is not an error");
        assert_eq!(
            mock.recorded_calls().len(),
            1,
            "sentinel must short-circuit before any removal"
        );
    }

    /// The metadata branch is a `cat` of `meta.json`. The transport removes
    /// one line ending; a file that ends in a blank line therefore still
    /// arrives with a newline, and serde must be handed it unmodified rather
    /// than a pre-trimmed copy.
    #[tokio::test]
    async fn clear_remote_lock_parses_metadata_with_residual_newline() {
        use hlctrl_core::ssh::{MockSshRunner, SshOutput};
        let meta = make_meta("2000-01-01T00:00:00Z", 3600, None);
        let json = format!("{}\n", serde_json::to_string(&meta).unwrap());
        let mock = std::sync::Arc::new(MockSshRunner::new(vec![
            Ok(SshOutput {
                stdout: json,
                stderr: String::new(),
                exit_code: 0,
            }),
            // The lock is stale, so the probe is followed by the removal.
            Ok(SshOutput {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
            }),
        ]));
        super::clear_remote_lock(mock.clone(), "charlie", "deploy", "/srv/x.lock", false, None)
            .await
            .expect("stale lock metadata must parse and clear");
        assert_eq!(
            mock.recorded_calls().len(),
            2,
            "expected probe + removal, so the JSON parsed"
        );
    }

    /// A very old lock with no CI info is stale → orphaned.
    #[tokio::test]
    async fn test_lock_orphaned_stale_no_ci() {
        let meta = make_meta("2000-01-01T00:00:00Z", 3600, None);
        assert!(lock_is_orphaned(&meta, None).await);
    }

    /// A fresh lock with no CI info is NOT stale → not orphaned.
    #[tokio::test]
    async fn test_lock_not_orphaned_fresh_no_ci() {
        let meta = make_meta(
            &chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            3600,
            None,
        );
        assert!(!lock_is_orphaned(&meta, None).await);
    }

    // Mock Gitea client for offline CI-liveness tests.
    struct MockGiteaClient {
        run_active: bool,
    }

    #[async_trait::async_trait]
    impl crate::gitea_deploy::DeployGiteaClient for MockGiteaClient {
        async fn get_statuses(
            &self,
            _sha: &str,
        ) -> Result<std::collections::HashMap<String, crate::gitea_deploy::CommitStatus>, DeployError>
        {
            Ok(Default::default())
        }
        async fn set_status(
            &self,
            _sha: &str,
            _context: &str,
            _state: crate::gitea_deploy::StatusState,
            _description: &str,
            _target_url: Option<&str>,
        ) -> Result<(), DeployError> {
            Ok(())
        }
        async fn set_aggregate_status(
            &self,
            _sha: &str,
            _node: &str,
            _project_statuses: &std::collections::HashMap<
                String,
                crate::gitea_deploy::CommitStatus,
            >,
        ) -> Result<(), DeployError> {
            Ok(())
        }
        async fn find_last_successful_sha(
            &self,
            _context: &str,
            _starting_sha: &str,
            _max_commits: u32,
            _cwd: Option<&std::path::Path>,
        ) -> Result<Option<String>, DeployError> {
            Ok(None)
        }
        async fn actions_run_status(
            &self,
            _owner: &str,
            _repo: &str,
            _run_number: u64,
        ) -> Result<Option<crate::gitea_deploy::ActionsRunStatus>, DeployError> {
            if self.run_active {
                Ok(Some(crate::gitea_deploy::ActionsRunStatus {
                    status: "in_progress".to_string(),
                    conclusion: None,
                }))
            } else {
                Ok(Some(crate::gitea_deploy::ActionsRunStatus {
                    status: "completed".to_string(),
                    conclusion: Some("success".to_string()),
                }))
            }
        }
    }

    /// CI run is still active → lock is live (not orphaned), even if stale by
    /// time.
    #[tokio::test]
    async fn test_lock_not_orphaned_ci_run_still_active() {
        let ci = CiLockInfo {
            run_id: Some(1),
            run_number: Some(42),
            owner: Some("owner".into()),
            repo: Some("repo".into()),
        };
        // Make lock very old so TTL would fire — but CI check takes precedence.
        let meta = make_meta("2000-01-01T00:00:00Z", 3600, Some(ci));
        let client = MockGiteaClient { run_active: true };
        assert!(!lock_is_orphaned(&meta, Some(&client)).await);
    }

    /// CI run has finished → lock is orphaned.
    #[tokio::test]
    async fn test_lock_orphaned_ci_run_finished() {
        let ci = CiLockInfo {
            run_id: Some(2),
            run_number: Some(99),
            owner: Some("owner".into()),
            repo: Some("repo".into()),
        };
        let meta = make_meta(
            &chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            3600,
            Some(ci),
        );
        let client = MockGiteaClient { run_active: false };
        assert!(lock_is_orphaned(&meta, Some(&client)).await);
    }

    // Mock that always returns an API error from actions_run_status.
    struct MockGiteaClientApiError;

    #[async_trait::async_trait]
    impl crate::gitea_deploy::DeployGiteaClient for MockGiteaClientApiError {
        async fn get_statuses(
            &self,
            _sha: &str,
        ) -> Result<std::collections::HashMap<String, crate::gitea_deploy::CommitStatus>, DeployError>
        {
            Ok(Default::default())
        }
        async fn set_status(
            &self,
            _sha: &str,
            _context: &str,
            _state: crate::gitea_deploy::StatusState,
            _description: &str,
            _target_url: Option<&str>,
        ) -> Result<(), DeployError> {
            Ok(())
        }
        async fn set_aggregate_status(
            &self,
            _sha: &str,
            _node: &str,
            _project_statuses: &std::collections::HashMap<
                String,
                crate::gitea_deploy::CommitStatus,
            >,
        ) -> Result<(), DeployError> {
            Ok(())
        }
        async fn find_last_successful_sha(
            &self,
            _context: &str,
            _starting_sha: &str,
            _max_commits: u32,
            _cwd: Option<&std::path::Path>,
        ) -> Result<Option<String>, DeployError> {
            Ok(None)
        }
        async fn actions_run_status(
            &self,
            _owner: &str,
            _repo: &str,
            _run_number: u64,
        ) -> Result<Option<crate::gitea_deploy::ActionsRunStatus>, DeployError> {
            Err(DeployError::Deployment(
                "simulated Gitea API unreachable".to_string(),
            ))
        }
    }

    /// API error + FRESH lock → NOT orphaned (TTL not yet expired).
    /// Safety: Gitea unreachable must not cause clearing a maybe-active lock.
    #[tokio::test]
    async fn test_lock_not_orphaned_api_error_fresh_lock() {
        let ci = CiLockInfo {
            run_id: Some(10),
            run_number: Some(10),
            owner: Some("owner".into()),
            repo: Some("repo".into()),
        };
        // Fresh lock — TTL not expired, so fallback says not stale.
        let meta = make_meta(
            &chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            3600,
            Some(ci),
        );
        let client = MockGiteaClientApiError;
        // API error → falls back to staleness check → fresh → NOT orphaned.
        assert!(!lock_is_orphaned(&meta, Some(&client)).await);
    }

    /// API error + STALE lock → orphaned (safe to clear via TTL fallback).
    #[tokio::test]
    async fn test_lock_orphaned_api_error_stale_lock() {
        let ci = CiLockInfo {
            run_id: Some(11),
            run_number: Some(11),
            owner: Some("owner".into()),
            repo: Some("repo".into()),
        };
        // Very old lock — TTL long expired.
        let meta = make_meta("2000-01-01T00:00:00Z", 3600, Some(ci));
        let client = MockGiteaClientApiError;
        // API error → falls back to staleness check → stale → orphaned.
        assert!(lock_is_orphaned(&meta, Some(&client)).await);
    }

    /// CI info present but run_number missing → falls back to TTL. Stale lock
    /// should be orphaned.
    #[tokio::test]
    async fn test_lock_orphaned_ci_no_run_number_falls_back_to_ttl() {
        let ci = CiLockInfo {
            run_id: None,
            run_number: None, // no run_number → can't query
            owner: Some("owner".into()),
            repo: Some("repo".into()),
        };
        let meta = make_meta("2000-01-01T00:00:00Z", 3600, Some(ci));
        let client = MockGiteaClient { run_active: true }; // would say live, but won't be called
        assert!(lock_is_orphaned(&meta, Some(&client)).await);
    }

    // ---- snapshot helpers ---------------------------------------------------

    #[test]
    fn test_sort_snapshots_newest_first() {
        let mut snaps = vec![
            "pool/app@deploy-abc-20230101T120000".to_string(),
            "pool/app@deploy-def-20230201T120000".to_string(),
            "pool/app@deploy-ghi-20230103T120000".to_string(),
        ];
        sort_snapshots_newest_first(&mut snaps);
        assert_eq!(snaps[0], "pool/app@deploy-def-20230201T120000");
        assert_eq!(snaps[1], "pool/app@deploy-ghi-20230103T120000");
        assert_eq!(snaps[2], "pool/app@deploy-abc-20230101T120000");
    }

    // ---- build_all_snapshot_ids ---------------------------------------------

    fn sid(backend: Backend, raw: &str) -> SnapshotId {
        SnapshotId::parse(backend, raw, &PathGuard::new())
            .unwrap_or_else(|e| panic!("test snapshot id {raw:?} must parse: {e}"))
    }

    fn project_config_json(json: &str) -> crate::config::ProjectConfig {
        serde_json::from_str(json).expect("test project config must deserialize")
    }

    /// A ZFS deploy snapshots every configured dataset under one shared
    /// suffix, so a rollback has to name all of them or the datasets end up at
    /// different points in time.
    #[test]
    fn build_all_snapshot_ids_fans_a_zfs_target_out_to_every_dataset() {
        let cfg = project_config_json(
            r#"{
                "path": "/srv/app",
                "zfs": {
                    "datasets": [
                        {"name": "tank/app/data", "mountpoint": "/srv/app/data",
                         "owner": "deploy", "group": "deploy"},
                        {"name": "tank/app/db", "mountpoint": "/srv/app/db",
                         "owner": "deploy", "group": "deploy"}
                    ]
                }
            }"#,
        );
        let target = sid(Backend::Zfs, "tank/app/data@deploy-abc-20240101T000000");
        let ids = build_all_snapshot_ids(&target, &cfg, &PathGuard::new()).unwrap();
        let rendered: Vec<String> = ids.iter().map(ToString::to_string).collect();
        assert_eq!(
            rendered,
            vec![
                "tank/app/data@deploy-abc-20240101T000000",
                "tank/app/db@deploy-abc-20240101T000000",
            ]
        );
    }

    #[test]
    fn build_all_snapshot_ids_returns_the_target_alone_without_zfs_config() {
        let cfg = project_config_json(r#"{"path": "/srv/app"}"#);
        let target = sid(Backend::Zfs, "tank/app/data@deploy-abc-20240101T000000");
        let ids = build_all_snapshot_ids(&target, &cfg, &PathGuard::new()).unwrap();
        assert_eq!(ids, vec![target]);
    }

    /// btrfs ids carry no shared suffix across subvolumes, so a btrfs target
    /// fans out to nothing — the behaviour the string-based version had, where
    /// `split_once('@')` never matched a btrfs path.
    #[test]
    fn build_all_snapshot_ids_returns_a_btrfs_target_alone() {
        let cfg = project_config_json(
            r#"{
                "path": "/srv/app",
                "btrfs": {
                    "subvolumes": [
                        {"path": "/data/myapp", "owner": "deploy", "group": "deploy"},
                        {"path": "/data/otherapp", "owner": "deploy", "group": "deploy"}
                    ]
                }
            }"#,
        );
        let target = sid(
            Backend::Btrfs,
            "/data/myapp/.snapshots/deploy-abc-20240101T000000",
        );
        let ids = build_all_snapshot_ids(&target, &cfg, &PathGuard::new()).unwrap();
        assert_eq!(ids, vec![target]);
    }

    /// The fan-out mints new ids, so each one goes through the guard. A
    /// dockerd-owned dataset must not become reachable just because a sibling
    /// dataset in the same project is legitimate.
    ///
    /// Note precisely what does the refusing here. `SnapshotId::parse`
    /// evaluates `Operation::Read`, whose fallthrough is *permit*, so the
    /// allow-list is not what bites — `ALWAYS_BLOCKED` is, and it applies under
    /// every guard including an unconfigured one. That is why this case is
    /// stated with `PathGuard::new()`: it isolates the compiled-in rule.
    /// `build_all_snapshot_ids_refuses_under_the_projects_own_guard` below
    /// covers the same shape with the guard the caller in `run()` actually
    /// passes.
    #[test]
    fn build_all_snapshot_ids_propagates_a_guard_denial() {
        let cfg = project_config_json(
            r#"{
                "path": "/srv/app",
                "zfs": {
                    "datasets": [
                        {"name": "tank/app/data", "mountpoint": "/srv/app/data",
                         "owner": "deploy", "group": "deploy"},
                        {"name": "tank/docker/system/9f8e7d6c", "mountpoint": "/none",
                         "owner": "deploy", "group": "deploy"}
                    ]
                }
            }"#,
        );
        let target = sid(Backend::Zfs, "tank/app/data@deploy-abc-20240101T000000");
        let err = build_all_snapshot_ids(&target, &cfg, &PathGuard::new())
            .expect_err("a dockerd-owned dataset must not be reachable via fan-out");
        assert!(
            err.to_string().contains("dockerd-owned"),
            "denial should name the hardcoded block: {err}"
        );
    }

    /// The guard `run()` passes is the run's own `project_guard`, not
    /// `PathGuard::new()`. Declaring a dockerd-owned dataset in the very
    /// `deploy.json` the allow-list is derived from must still not make it
    /// reachable — the compiled-in table is consulted before any configured
    /// entry, so a project cannot declare its way past it.
    #[test]
    fn build_all_snapshot_ids_refuses_under_the_projects_own_guard() {
        let cfg = project_config_json(
            r#"{
                "path": "/srv/app",
                "zfs": {
                    "datasets": [
                        {"name": "tank/app/data", "mountpoint": "/srv/app/data",
                         "owner": "deploy", "group": "deploy"},
                        {"name": "tank/docker/system/9f8e7d6c", "mountpoint": "/srv/app/sys",
                         "owner": "deploy", "group": "deploy"}
                    ]
                }
            }"#,
        );
        let guard = crate::storage::project_guard(
            cfg.zfs.as_ref(),
            cfg.btrfs.as_ref(),
            cfg.directories.as_ref(),
        );
        let target = sid(Backend::Zfs, "tank/app/data@deploy-abc-20240101T000000");
        let err = build_all_snapshot_ids(&target, &cfg, &guard)
            .expect_err("a declared dockerd-owned dataset is still unreachable");
        assert!(
            err.to_string().contains("dockerd-owned"),
            "denial should name the hardcoded block: {err}"
        );
    }

    /// The ordinary case under the same guard: a project's own datasets fan
    /// out intact, one id per declared dataset, all sharing the target's
    /// suffix.
    #[test]
    fn build_all_snapshot_ids_fans_out_under_the_projects_own_guard() {
        let cfg = project_config_json(
            r#"{
                "path": "/srv/app",
                "zfs": {
                    "datasets": [
                        {"name": "testpool/testapp", "mountpoint": "/testpool/testapp",
                         "owner": "deploy", "group": "deploy"},
                        {"name": "testpool/testapp-data", "mountpoint": "/testpool/testapp-data",
                         "owner": "deploy", "group": "deploy"}
                    ]
                }
            }"#,
        );
        let guard = crate::storage::project_guard(
            cfg.zfs.as_ref(),
            cfg.btrfs.as_ref(),
            cfg.directories.as_ref(),
        );
        let target = sid(Backend::Zfs, "testpool/testapp@deploy-abc-20240101T000000");
        let ids = build_all_snapshot_ids(&target, &cfg, &guard).unwrap();
        let rendered: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
        assert_eq!(
            rendered,
            vec![
                "testpool/testapp@deploy-abc-20240101T000000".to_string(),
                "testpool/testapp-data@deploy-abc-20240101T000000".to_string(),
            ]
        );
    }

    #[test]
    fn test_resolve_pull_true() {
        assert_eq!(resolve_pull(true, false), Some(true));
    }

    #[test]
    fn test_resolve_pull_no_pull() {
        assert_eq!(resolve_pull(false, true), Some(false));
    }

    #[test]
    fn test_resolve_pull_neither() {
        assert_eq!(resolve_pull(false, false), None);
    }

    #[test]
    fn test_format_age_seconds() {
        assert_eq!(format_age(45), "45s");
    }

    #[test]
    fn test_format_age_minutes() {
        assert_eq!(format_age(90), "1m");
    }

    #[test]
    fn test_format_age_hours_with_minutes() {
        assert_eq!(format_age(3690), "1h 1m");
    }

    #[test]
    fn test_format_age_days() {
        assert_eq!(format_age(86400), "1d");
    }

    /// Handlers that require a live VM must be `#[ignore]`d.
    /// This test documents the pattern.
    #[tokio::test]
    #[ignore = "requires live VM — Wave 9"]
    async fn test_deploy_project_vm() {
        // Wave 9 integration tests will drive deploy project against the test VM.
    }

    #[tokio::test]
    #[ignore = "requires live VM — Wave 9"]
    async fn test_deploy_node_vm() {}

    #[tokio::test]
    #[ignore = "requires live VM — Wave 9"]
    async fn test_status_vm() {}

    /// Regression: a malicious project path (containing shell metacharacters)
    /// passed to the ZFS rollback "compose up -d" command must be quoted so it
    /// cannot break out of the `cd` argument and execute arbitrary commands.
    #[test]
    fn rollback_compose_up_quotes_malicious_path() {
        let malicious_path = "/srv/app; touch /tmp/pwned";
        let cmd = RemoteCmd::new("docker")
            .unwrap()
            .push_literal(frag!("compose up -d"))
            .in_dir(malicious_path)
            .unwrap()
            .build();
        assert!(
            cmd.contains("'/srv/app; touch /tmp/pwned'"),
            "malicious path must be single-quoted in cd arg; got: {cmd:?}"
        );
        // The unquoted form would be `cd /srv/app; touch ...` — i.e. the path
        // appears without surrounding single quotes directly after `cd `.
        assert!(
            !cmd.contains("cd /srv/app;"),
            "bare (unquoted) semicolon from path must not appear after cd; got: {cmd:?}"
        );
    }

    #[tokio::test]
    #[ignore = "requires live VM — Wave 9"]
    async fn test_rollback_vm() {}

    #[tokio::test]
    #[ignore = "requires live VM — Wave 9"]
    async fn test_list_deployments_vm() {}

    #[tokio::test]
    #[ignore = "requires live VM — Wave 9"]
    async fn test_clear_lock_vm() {}

    // ---- rollback default snapshot selection --------------------------------

    /// Multi-dataset snapshot lists arrive in unordered order from the storage
    /// backend.  Without a sort, `.last()` would pick an arbitrary entry.
    /// After the fix, the default target must be the globally newest snapshot
    /// across all datasets.
    #[test]
    fn rollback_default_picks_newest_across_datasets() {
        // Simulate two ZFS datasets whose snapshots are interleaved in an
        // arbitrary (non-chronological) order, as they would be returned by a
        // multi-dataset list command.
        let snapshots = vec![
            // dataset B — older timestamp
            "tank/data@deploy-abc-20230101T120000".to_string(),
            // dataset A — newest timestamp (should be selected)
            "tank/app@deploy-xyz-20230202T090000".to_string(),
            // dataset B — middle timestamp
            "tank/data@deploy-def-20230115T080000".to_string(),
        ];

        let mut sorted = snapshots.clone();
        sort_snapshots_newest_first(&mut sorted);

        // The first entry after sorting (i.e. `.first()` which the fixed code
        // uses) must be the globally newest snapshot.
        assert_eq!(
            sorted.first().map(String::as_str),
            Some("tank/app@deploy-xyz-20230202T090000"),
            "expected the globally newest snapshot to be selected as the default rollback target"
        );

        // Verify the old `.last()` on the unsorted list would have given the
        // wrong answer (dataset B middle entry), confirming the bug was real.
        assert_ne!(
            snapshots.last().map(String::as_str),
            Some("tank/app@deploy-xyz-20230202T090000"),
            "unsorted .last() should NOT have returned the newest snapshot (regression guard)"
        );
    }

    // ── git-crypt key zeroing ─────────────────────────────────────────────────
    //
    // The production fix ensures the base64 key string is zeroized on BOTH the
    // success path and the decode-error path (see `run_unlock_secrets`).
    // Unit-testing zeroization of the real key bytes requires a live `git-crypt`
    // binary; the zeroization itself is exercised end-to-end via the
    // `unlock-secrets` integration flow.
    //
    // Replacing the previous test (`key_bytes_can_be_zeroized`) which tested the
    // `zeroize` crate's own behaviour rather than any production code path.

    // ── setup-ssh TOFU empty-keyscan guard ────────────────────────────────────

    /// ssh-keyscan exits 0 with empty stdout when the host is unreachable or
    /// returns no keys.  The TOFU path must reject this instead of writing
    /// nothing (or whitespace) to known_hosts and falsely reporting success.
    #[test]
    fn setup_ssh_tofu_empty_keyscan_stdout_returns_error() {
        // Completely empty output.
        let err = validate_keyscan_stdout(b"", "test-host").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no host keys"),
            "error should mention missing host keys; got: {msg}"
        );
        assert!(
            msg.contains("test-host"),
            "error should include hostname; got: {msg}"
        );
    }

    #[test]
    fn setup_ssh_tofu_whitespace_only_keyscan_stdout_returns_error() {
        // Whitespace/newlines only — still no actual key data.
        let err = validate_keyscan_stdout(b"  \n  \t  \n", "test-host").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("no host keys"),
            "whitespace-only output should be treated as empty; got: {msg}"
        );
    }

    #[test]
    fn setup_ssh_tofu_valid_keyscan_stdout_succeeds() {
        // A real keyscan line must pass validation without error.
        let keyscan_line = b"test-host ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...\n";
        assert!(
            validate_keyscan_stdout(keyscan_line, "test-host").is_ok(),
            "valid keyscan output should pass validation"
        );
    }
}
