//! Runtime configuration for the homelab-ctl control plane.
//!
//! [`Config`] holds a **data-root pointer** (path to a `homelab-admin`
//! working tree), SSH connection settings, and optional Gitea coordinates for
//! changelog landing.  It stores pointers and policy, never homelab data
//! itself.
//!
//! # Environment variables
//!
//! | Variable | Default | Notes |
//! |---|---|---|
//! | `HL_DATA_REPO` | `$HOME/homelab-admin` | Path to `homelab-admin` clone |
//! | `HL_SSH_USER` | `deploy` | SSH login user (DESIGN §3.1) |
//! | `SSH_IDENTITY_FILE` | _(none)_ | Optional `-i` key path |
//! | `LOG_TAIL_MAX` | `500` | Hard cap for `homelab_logs` |
//! | `SSH_CONNECT_TIMEOUT` | `30` | `ConnectTimeout` (seconds) |
//! | `SSH_ALIVE_INTERVAL` | `15` | `ServerAliveInterval` (seconds) |
//! | `SSH_ALIVE_COUNT` | `3` | `ServerAliveCountMax` |
//! | `SSH_CONTROL_PERSIST` | `60` | `ControlPersist` (seconds) |
//! | `SSH_MAX_CHANNELS_PER_HOST` | `8` | Max concurrent channels per host (stay below sshd `MaxSessions`) |
//! | `SSH_STRICT_HOST_CHECKING` | `false` | `true` → strict; `false` → accept-new (DESIGN §9) |
//! | `SSH_PORT` | _(none)_ | Global SSH port override; absent → ssh default (22) |
//! | `GITEA_URL` | _(none)_ | All four must be set or none |
//! | `GITEA_OWNER` | _(none)_ | |
//! | `GITEA_REPO` | _(none)_ | |
//! | `GITEA_TOKEN` | _(none)_ | |
//! | `GITEA_CHANGELOG_BRANCH` | `master` | Only used when Gitea vars are set |

use std::path::PathBuf;

use crate::error::{HlError, Result};
use crate::gitea::GiteaConfig;
use crate::ssh::SshOpts;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Runtime configuration for the homelab-ctl control plane.
#[derive(Debug, Clone)]
pub struct Config {
    /// Path to the `homelab-admin` clone / checkout.
    pub data_root: PathBuf,
    /// SSH login user (default `"deploy"`).  Set via `HL_SSH_USER` (DESIGN §3.1).
    pub deploy_user: String,
    /// Optional path to an SSH identity file.
    pub identity_file: Option<PathBuf>,
    /// Hard cap for `homelab_logs` results (default 500).
    pub log_tail_max: u32,
    /// `ConnectTimeout` in seconds (default 30).
    pub connect_timeout: u32,
    /// `ServerAliveInterval` in seconds (default 15).
    pub server_alive_interval: u32,
    /// `ServerAliveCountMax` (default 3).
    pub server_alive_count_max: u32,
    /// `ControlPersist` in seconds (default 60).
    pub control_persist: u32,
    /// Maximum concurrent SSH channels per host (default 8).  Keeps the tool
    /// below the remote sshd's `MaxSessions` (stock 10) so a busy deploy never
    /// trips channel-open failures without per-node sshd tuning.  Set via
    /// `SSH_MAX_CHANNELS_PER_HOST`.
    pub max_channels_per_host: usize,
    /// When `true`, enforce strict host-key checking; when `false` (default,
    /// DESIGN §9), use `StrictHostKeyChecking=accept-new`.
    pub strict_host_checking: bool,
    /// Global SSH port override (`SSH_PORT`).  `None` uses the ssh default (22).
    /// Applies to ALL nodes — there is no per-node port today.
    pub ssh_port: Option<u16>,
    /// Gitea coordinates for changelog PR landing.  `None` when `GITEA_*`
    /// environment variables are absent (read-only CLI use).
    pub gitea: Option<GiteaConfig>,
}

impl Config {
    // ── Constructors ──────────────────────────────────────────────────────────

    /// Create a [`Config`] pointing at `data_root` with all other fields at
    /// their defaults.  Primary constructor for tests and read-only CLI paths.
    pub fn with_data_root(data_root: impl Into<PathBuf>) -> Self {
        Self {
            data_root: data_root.into(),
            deploy_user: "deploy".to_string(),
            identity_file: None,
            log_tail_max: 500,
            connect_timeout: 30,
            server_alive_interval: 15,
            server_alive_count_max: 3,
            control_persist: 60,
            max_channels_per_host: crate::ssh::DEFAULT_MAX_CHANNELS_PER_HOST,
            // DESIGN §9: accept-new by default.
            strict_host_checking: false,
            ssh_port: None,
            gitea: None,
        }
    }

    /// Build a [`Config`] from environment variables.
    ///
    /// See the module-level documentation for the full variable list.
    pub fn from_env() -> Result<Self> {
        Self::from_getter(|k| std::env::var(k).ok())
    }

    /// Internal constructor parameterised over an env-getter closure so that
    /// tests can inject a [`HashMap`]-backed lookup without mutating the real
    /// process environment.
    ///
    /// [`HashMap`]: std::collections::HashMap
    fn from_getter(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        // ── data_root ─────────────────────────────────────────────────────────
        let data_root = match get("HL_DATA_REPO") {
            Some(p) => PathBuf::from(p),
            None => {
                let home = get("HOME").ok_or_else(|| {
                    HlError::Config("HL_DATA_REPO unset and HOME unavailable".to_string())
                })?;
                PathBuf::from(home).join("homelab-admin")
            }
        };

        // ── deploy_user ───────────────────────────────────────────────────────
        // DESIGN §3.1: the container sets HL_SSH_USER.
        let deploy_user = get("HL_SSH_USER").unwrap_or_else(|| "deploy".to_string());

        // ── identity_file ─────────────────────────────────────────────────────
        // An empty string is treated the same as an absent variable: both
        // resolve to `None`.  This prevents a silent `-i ""` being passed to
        // SSH on the first connection.
        let identity_file = get("SSH_IDENTITY_FILE")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        // ── log_tail_max ──────────────────────────────────────────────────────
        let log_tail_max = parse_u32_opt(get("LOG_TAIL_MAX"), "LOG_TAIL_MAX", 500)?;

        // ── SSH timers ────────────────────────────────────────────────────────
        let connect_timeout = parse_u32_opt(get("SSH_CONNECT_TIMEOUT"), "SSH_CONNECT_TIMEOUT", 30)?;
        let server_alive_interval =
            parse_u32_opt(get("SSH_ALIVE_INTERVAL"), "SSH_ALIVE_INTERVAL", 15)?;
        let server_alive_count_max = parse_u32_opt(get("SSH_ALIVE_COUNT"), "SSH_ALIVE_COUNT", 3)?;
        let control_persist = parse_u32_opt(get("SSH_CONTROL_PERSIST"), "SSH_CONTROL_PERSIST", 60)?;
        let max_channels_per_host = parse_u32_opt(
            get("SSH_MAX_CHANNELS_PER_HOST"),
            "SSH_MAX_CHANNELS_PER_HOST",
            crate::ssh::DEFAULT_MAX_CHANNELS_PER_HOST as u32,
        )? as usize;

        // ── strict_host_checking ──────────────────────────────────────────────
        // DESIGN §9: default is false (accept-new).  Set SSH_STRICT_HOST_CHECKING=true
        // to enforce strict checking.
        let strict_host_checking = get("SSH_STRICT_HOST_CHECKING")
            .as_deref()
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        // ── ssh_port ──────────────────────────────────────────────────────────
        let ssh_port = parse_u16_opt(get("SSH_PORT"), "SSH_PORT")?;

        // ── Gitea ─────────────────────────────────────────────────────────────
        let gitea = build_gitea_config(&get)?;

        Ok(Self {
            data_root,
            deploy_user,
            identity_file,
            log_tail_max,
            connect_timeout,
            server_alive_interval,
            server_alive_count_max,
            control_persist,
            max_channels_per_host,
            strict_host_checking,
            ssh_port,
            gitea,
        })
    }

    // ── Derived paths ─────────────────────────────────────────────────────────

    /// Path to the inventory node list: `<data_root>/inventory/nodes.yaml`.
    pub fn inventory_path(&self) -> PathBuf {
        self.data_root.join("inventory").join("nodes.yaml")
    }

    /// Path to the changes directory: `<data_root>/changes`.
    pub fn changes_dir(&self) -> PathBuf {
        self.data_root.join("changes")
    }

    // ── SSH helpers ───────────────────────────────────────────────────────────

    /// Build an [`SshOpts`] from this config's SSH fields.
    ///
    /// `strict_host_checking` mirrors `Config::strict_host_checking`; the
    /// default is `false` so deploy connections use `StrictHostKeyChecking=accept-new`
    /// (DESIGN §9).  Override via `SSH_STRICT_HOST_CHECKING=true`.
    pub fn ssh_opts(&self) -> SshOpts {
        SshOpts {
            port: self.ssh_port,
            identity_file: self.identity_file.clone(),
            connect_timeout: self.connect_timeout,
            server_alive_interval: self.server_alive_interval,
            server_alive_count_max: self.server_alive_count_max,
            control_persist: self.control_persist,
            strict_host_checking: self.strict_host_checking,
            command_timeout: None, // uses DEFAULT_COMMAND_TIMEOUT (5 minutes)
            max_channels_per_host: self.max_channels_per_host,
        }
    }

    // ── Gitea helpers ─────────────────────────────────────────────────────────

    /// Return a reference to the [`GiteaConfig`] or an error if Gitea
    /// coordinates were not provided.
    ///
    /// Used by the changelog write path to enforce that `GITEA_*` variables
    /// are set before attempting to land a PR.
    pub fn require_gitea(&self) -> Result<&GiteaConfig> {
        self.gitea.as_ref().ok_or_else(|| {
            HlError::Config("changelog landing requires GITEA_* configuration".to_string())
        })
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Parse an optional `u32` from an `Option<String>`, returning `default` when
/// `None` and an [`HlError::Config`] on a parse failure.
fn parse_u32_opt(value: Option<String>, name: &str, default: u32) -> Result<u32> {
    match value {
        None => Ok(default),
        Some(s) => s.parse::<u32>().map_err(|_| {
            HlError::Config(format!(
                "invalid value for {name}: {s:?} (expected a non-negative integer)"
            ))
        }),
    }
}

/// Parse an optional `u16` from an `Option<String>`, returning `None` when
/// absent and an [`HlError::Config`] on a parse failure.
fn parse_u16_opt(value: Option<String>, name: &str) -> Result<Option<u16>> {
    match value {
        None => Ok(None),
        Some(s) => s.parse::<u16>().map(Some).map_err(|_| {
            HlError::Config(format!(
                "invalid value for {name}: {s:?} (expected a port number 1–65535)"
            ))
        }),
    }
}

/// Construct the optional [`GiteaConfig`] from the env getter.
///
/// Returns:
/// - `Ok(None)` — none of the four required vars are set.
/// - `Ok(Some(_))` — all four are set.
/// - `Err(HlError::Config)` — some but not all of the four required vars are
///   set.
fn build_gitea_config(get: &impl Fn(&str) -> Option<String>) -> Result<Option<GiteaConfig>> {
    let url = get("GITEA_URL");
    let owner = get("GITEA_OWNER");
    let repo = get("GITEA_REPO");
    let token = get("GITEA_TOKEN");

    let present_count = [&url, &owner, &repo, &token]
        .iter()
        .filter(|v| v.is_some())
        .count();

    match present_count {
        0 => Ok(None),
        4 => {
            let changelog_branch =
                get("GITEA_CHANGELOG_BRANCH").unwrap_or_else(|| "master".to_string());
            Ok(Some(GiteaConfig {
                base_url: url.unwrap(),
                owner: owner.unwrap(),
                repo: repo.unwrap(),
                token: token.unwrap(),
                changelog_branch,
            }))
        }
        _ => Err(HlError::Config(
            "partial GITEA_* config: set all of GITEA_URL/OWNER/REPO/TOKEN or none".to_string(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// Build a getter closure from a `HashMap<&str, &str>`.
    fn map_getter(map: HashMap<&str, &str>) -> impl Fn(&str) -> Option<String> {
        // Collect into owned strings so the closure owns its data.
        let owned: HashMap<String, String> = map
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |key: &str| owned.get(key).cloned()
    }

    // ── with_data_root defaults ───────────────────────────────────────────────

    #[test]
    fn with_data_root_deploy_user_default() {
        let cfg = Config::with_data_root("/srv/homelab-admin");
        assert_eq!(cfg.deploy_user, "deploy");
    }

    #[test]
    fn with_data_root_log_tail_max_default() {
        let cfg = Config::with_data_root("/srv/homelab-admin");
        assert_eq!(cfg.log_tail_max, 500);
    }

    #[test]
    fn with_data_root_gitea_is_none() {
        let cfg = Config::with_data_root("/srv/homelab-admin");
        assert!(cfg.gitea.is_none());
    }

    #[test]
    fn with_data_root_ssh_opts_timers() {
        let cfg = Config::with_data_root("/srv/homelab-admin");
        let opts = cfg.ssh_opts();
        assert_eq!(opts.connect_timeout, 30);
        assert_eq!(opts.server_alive_interval, 15);
        assert_eq!(opts.server_alive_count_max, 3);
        assert_eq!(opts.control_persist, 60);
        // DESIGN §9: default is accept-new (false), not strict.
        assert!(!opts.strict_host_checking);
        assert!(opts.identity_file.is_none());
    }

    #[test]
    fn with_data_root_inventory_path() {
        let cfg = Config::with_data_root("/srv/homelab-admin");
        assert_eq!(
            cfg.inventory_path(),
            PathBuf::from("/srv/homelab-admin/inventory/nodes.yaml")
        );
    }

    #[test]
    fn with_data_root_changes_dir() {
        let cfg = Config::with_data_root("/srv/homelab-admin");
        assert_eq!(
            cfg.changes_dir(),
            PathBuf::from("/srv/homelab-admin/changes")
        );
    }

    // ── from_getter — only HL_DATA_REPO set ───────────────────────────────────

    #[test]
    fn from_getter_only_data_repo_applies_defaults() {
        let map = HashMap::from([("HL_DATA_REPO", "/data/homelab-admin")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");

        assert_eq!(cfg.data_root, PathBuf::from("/data/homelab-admin"));
        assert_eq!(cfg.deploy_user, "deploy");
        assert!(cfg.identity_file.is_none());
        assert_eq!(cfg.log_tail_max, 500);
        assert_eq!(cfg.connect_timeout, 30);
        assert_eq!(cfg.server_alive_interval, 15);
        assert_eq!(cfg.server_alive_count_max, 3);
        assert_eq!(cfg.control_persist, 60);
        assert!(cfg.gitea.is_none());
    }

    // ── from_getter — all GITEA_* set ────────────────────────────────────────

    #[test]
    fn from_getter_all_gitea_some() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("GITEA_URL", "https://git.example.com"),
            ("GITEA_OWNER", "stonefish"),
            ("GITEA_REPO", "homelab-admin"),
            ("GITEA_TOKEN", "tok123"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(cfg.gitea.is_some());
    }

    #[test]
    fn from_getter_gitea_changelog_branch_default_master() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("GITEA_URL", "https://git.example.com"),
            ("GITEA_OWNER", "stonefish"),
            ("GITEA_REPO", "homelab-admin"),
            ("GITEA_TOKEN", "tok123"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.gitea.unwrap().changelog_branch, "master");
    }

    #[test]
    fn from_getter_gitea_changelog_branch_honored_when_set() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("GITEA_URL", "https://git.example.com"),
            ("GITEA_OWNER", "stonefish"),
            ("GITEA_REPO", "homelab-admin"),
            ("GITEA_TOKEN", "tok123"),
            ("GITEA_CHANGELOG_BRANCH", "production"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.gitea.unwrap().changelog_branch, "production");
    }

    // ── from_getter — partial GITEA_* ─────────────────────────────────────────

    #[test]
    fn from_getter_partial_gitea_returns_err() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("GITEA_URL", "https://git.example.com"),
            // GITEA_OWNER, GITEA_REPO, GITEA_TOKEN intentionally absent
        ]);
        let err = Config::from_getter(map_getter(map)).expect_err("should fail");
        match err {
            HlError::Config(msg) => {
                assert!(msg.contains("partial GITEA_*"), "unexpected message: {msg}")
            }
            other => panic!("expected HlError::Config, got {other:?}"),
        }
    }

    // ── from_getter — no HL_DATA_REPO but HOME set ────────────────────────────

    #[test]
    fn from_getter_no_data_repo_falls_back_to_home() {
        let map = HashMap::from([("HOME", "/home/user")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(
            cfg.data_root,
            PathBuf::from("/home/user/homelab-admin")
        );
    }

    // ── from_getter — neither HL_DATA_REPO nor HOME set ──────────────────────

    #[test]
    fn from_getter_no_data_repo_no_home_returns_err() {
        let map = HashMap::new();
        let err = Config::from_getter(map_getter(map)).expect_err("should fail");
        match err {
            HlError::Config(msg) => assert!(
                msg.contains("HL_DATA_REPO unset and HOME unavailable"),
                "unexpected message: {msg}"
            ),
            other => panic!("expected HlError::Config, got {other:?}"),
        }
    }

    // ── from_getter — invalid u32 ─────────────────────────────────────────────

    #[test]
    fn from_getter_bad_log_tail_max_returns_err() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("LOG_TAIL_MAX", "not-a-number"),
        ]);
        let err = Config::from_getter(map_getter(map)).expect_err("should fail");
        match err {
            HlError::Config(msg) => {
                assert!(msg.contains("LOG_TAIL_MAX"), "unexpected message: {msg}")
            }
            other => panic!("expected HlError::Config, got {other:?}"),
        }
    }

    // ── require_gitea ─────────────────────────────────────────────────────────

    #[test]
    fn require_gitea_ok_when_set() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("GITEA_URL", "https://git.example.com"),
            ("GITEA_OWNER", "stonefish"),
            ("GITEA_REPO", "homelab-admin"),
            ("GITEA_TOKEN", "tok123"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(cfg.require_gitea().is_ok());
    }

    #[test]
    fn require_gitea_err_when_absent() {
        let cfg = Config::with_data_root("/data/homelab-admin");
        let err = cfg.require_gitea().expect_err("should fail");
        match err {
            HlError::Config(msg) => assert!(
                msg.contains("changelog landing requires GITEA_*"),
                "unexpected message: {msg}"
            ),
            other => panic!("expected HlError::Config, got {other:?}"),
        }
    }

    // ── ssh_opts reflects custom identity_file ────────────────────────────────

    #[test]
    fn from_getter_identity_file_propagated_to_ssh_opts() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("SSH_IDENTITY_FILE", "/home/user/.ssh/id_ed25519"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        let opts = cfg.ssh_opts();
        assert_eq!(
            opts.identity_file,
            Some(PathBuf::from("/home/user/.ssh/id_ed25519"))
        );
    }

    #[test]
    fn from_getter_empty_identity_file_treated_as_none() {
        // SSH_IDENTITY_FILE="" must be treated identically to the variable
        // being absent — an empty path would silently pass `-i ""` to ssh.
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("SSH_IDENTITY_FILE", ""),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(
            cfg.identity_file.is_none(),
            "empty SSH_IDENTITY_FILE must be treated as None"
        );
        assert!(
            cfg.ssh_opts().identity_file.is_none(),
            "ssh_opts must also see None for empty SSH_IDENTITY_FILE"
        );
    }

    // ── ssh_opts: default is accept-new (false), override via env ────────────

    #[test]
    fn ssh_opts_strict_host_checking_default_false() {
        let cfg = Config::with_data_root("/srv/homelab-admin");
        // DESIGN §9: default is accept-new.
        assert!(!cfg.ssh_opts().strict_host_checking);
    }

    #[test]
    fn from_getter_strict_host_checking_override_true() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("SSH_STRICT_HOST_CHECKING", "true"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(cfg.ssh_opts().strict_host_checking);
    }

    #[test]
    fn from_getter_strict_host_checking_override_false_explicit() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("SSH_STRICT_HOST_CHECKING", "false"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(!cfg.ssh_opts().strict_host_checking);
    }

    #[test]
    fn from_getter_hl_ssh_user_overrides_default() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("HL_SSH_USER", "admin"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.deploy_user, "admin");
    }

    // ── SSH_PORT ──────────────────────────────────────────────────────────────

    #[test]
    fn ssh_opts_port_none_by_default() {
        let cfg = Config::with_data_root("/srv/homelab-admin");
        assert!(cfg.ssh_opts().port.is_none());
    }

    #[test]
    fn ssh_opts_port_propagated_from_field() {
        let mut cfg = Config::with_data_root("/srv/homelab-admin");
        cfg.ssh_port = Some(2222);
        assert_eq!(cfg.ssh_opts().port, Some(2222));
    }

    #[test]
    fn from_getter_ssh_port_honored() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("SSH_PORT", "2222"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.ssh_opts().port, Some(2222));
    }

    #[test]
    fn from_getter_bad_ssh_port_returns_err() {
        let map = HashMap::from([
            ("HL_DATA_REPO", "/data/homelab-admin"),
            ("SSH_PORT", "not-a-port"),
        ]);
        let err = Config::from_getter(map_getter(map)).expect_err("should fail");
        match err {
            HlError::Config(msg) => {
                assert!(msg.contains("SSH_PORT"), "unexpected message: {msg}")
            }
            other => panic!("expected HlError::Config, got {other:?}"),
        }
    }
}
