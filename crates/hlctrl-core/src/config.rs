//! Runtime configuration for the homelab-ctrl control plane.
//!
//! [`Config`] holds two clone pointers — the **state root** (a
//! `homelab-state` working tree: the changelog, the one repo the tools write)
//! and the **config root** (a `homelab-ctrl-config` working tree: inventory,
//! server policy, node policy; read-only to every tool) — plus SSH connection
//! settings and the changelog branch.  It stores pointers and policy, never
//! homelab data itself.
//!
//! # Environment variables
//!
//! | Variable | Default | Notes |
//! |---|---|---|
//! | `HL_STATE_REPO` | `$XDG_DATA_HOME/hlctrl/homelab-state` (else `$HOME/.local/share/hlctrl/homelab-state`) | Path to the `homelab-state` clone (changelog) |
//! | `HL_STATE_URL` | _(none)_ | Git remote of the state repo (e.g. `ssh://git@git.example.org/acme/homelab-state.git`). Required only when the CLI has to clone the path because it is missing; an existing clone pulls from its own `origin` |
//! | `HL_STATE_SYNC` | `auto` for the default path, `off` when `HL_STATE_REPO` is set | `auto`/`off` forces the CLI to clone/pull the state repo or not (the server ignores it) |
//! | `HL_CONFIG_REPO` | `$XDG_DATA_HOME/hlctrl/homelab-ctrl-config` (else `$HOME/.local/share/hlctrl/homelab-ctrl-config`) | Path to the `homelab-ctrl-config` clone (inventory, `server.yaml`, `nodes/<host>/policy.yaml`) |
//! | `HL_CONFIG_URL` | _(none)_ | Git remote of the config repo (e.g. `ssh://git@git.example.org/acme/homelab-ctrl-config.git`). Required only when the CLI has to clone the path because it is missing, as for `HL_STATE_URL` |
//! | `HL_CONFIG_SYNC` | `auto` for the default path, `off` when `HL_CONFIG_REPO` is set | As `HL_STATE_SYNC`, for the config clone |
//! | `HL_CONFIG_BRANCH` | `master` | Branch of the config repo that is cloned and applied |
//! | `HL_SSH_USER` | `hlctrl` | SSH login user (DESIGN §3.1) |
//! | `SSH_IDENTITY_FILE` | _(none)_ | Optional `-i` key path |
//! | `LOG_TAIL_MAX` | `500` | Hard cap for `homelab_logs` |
//! | `SSH_CONNECT_TIMEOUT` | `30` | `ConnectTimeout` (seconds) |
//! | `SSH_ALIVE_INTERVAL` | `15` | `ServerAliveInterval` (seconds) |
//! | `SSH_ALIVE_COUNT` | `3` | `ServerAliveCountMax` |
//! | `SSH_CONTROL_PERSIST` | `60` | `ControlPersist` (seconds) |
//! | `SSH_MAX_CHANNELS_PER_HOST` | `8` | Max concurrent channels per host (stay below sshd `MaxSessions`) |
//! | `SSH_CHANNEL_WAIT_SECS` | `60` | Seconds a node-helper call waits for a free channel before `channels_exhausted` |
//! | `SSH_STRICT_HOST_CHECKING` | `false` | `true` → strict; `false` → accept-new (DESIGN §6.6 SSH host-key trust) |
//! | `SSH_KNOWN_HOSTS_FILE` | _(none)_ | `UserKnownHostsFile` path; absent → `~/.ssh/known_hosts` (DESIGN §6.6) |
//! | `SSH_PORT` | _(none)_ | Global SSH port override; absent → ssh default (22) |
//! | `HL_CHANGELOG_BRANCH` | `master` | Base branch for direct-push changelog landing |
//! | `LOKI_TOKEN` / `LOKI_TOKEN_FILE` | _(none)_ | Optional bearer token sent to Loki; setting both is an error. A token without `loki.url` in `server.yaml` enables nothing |
//! | `LOKI_TIMEOUT_SECS` | `20` | Whole-request timeout of a Loki query (seconds, at least 1) |
//! | `LOKI_MAX_RANGE_HOURS` | `168` | Widest `since`..`until` window a Loki query may span (hours, at least 1) |
//!
//! Loki is optional. Its URL is not an environment variable: it is `loki.url`
//! in `server.yaml` ([`crate::loki::LokiSection`]); a `LOKI_URL` that is set
//! only draws a warning. The token is read by
//! [`crate::loki::LokiToken::from_env`], not held here, so it never sits in a
//! `Debug`-printable struct.

use std::path::PathBuf;

use crate::error::{HlError, Result};
use crate::ssh::SshOpts;

/// Where the server's policy lives, relative to the config clone. YAML is the
/// only format; no other file name is read.
pub const SERVER_CONFIG_FILE: &str = "server.yaml";

/// The directory of the node policies in the config repo; a node's file is
/// `<NODES_DIR>/<host>/<NODE_POLICY_FILE>`.
pub const NODES_DIR: &str = "nodes";

/// A node's policy file name within its directory.
pub const NODE_POLICY_FILE: &str = "policy.yaml";

/// Default of [`Config::loki_timeout_secs`] (`LOKI_TIMEOUT_SECS`).
pub const DEFAULT_LOKI_TIMEOUT_SECS: u32 = 20;

/// Default of [`Config::loki_max_range_hours`] (`LOKI_MAX_RANGE_HOURS`).
pub const DEFAULT_LOKI_MAX_RANGE_HOURS: u32 = 168;

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

/// Runtime configuration for the homelab-ctrl control plane.
#[derive(Debug, Clone)]
pub struct Config {
    /// Path to the `homelab-state` clone / checkout: the changelog. The only
    /// clone a tool writes to (by pushing changelog entries).
    pub state_root: PathBuf,
    /// Path to the `homelab-ctrl-config` clone / checkout: the inventory,
    /// `server.yaml` and `nodes/<host>/policy.yaml`. Read-only to every tool:
    /// nothing in this codebase commits or pushes to it.
    pub config_root: PathBuf,
    /// Remote the standalone CLI clones `config_root` from when it does not
    /// exist (`HL_CONFIG_URL`; `None` when unset or empty, and then a missing
    /// clone is a config error). As for `state_url`, the server reads the
    /// variable itself.
    pub config_url: Option<String>,
    /// Whether the standalone CLI keeps `config_root` current, with the
    /// semantics of [`state_sync`](Self::state_sync) (`HL_CONFIG_SYNC`,
    /// `HL_CONFIG_REPO`).
    pub config_sync: bool,
    /// Branch of the config repo that is cloned and applied (default
    /// `"master"`). Set via `HL_CONFIG_BRANCH`.
    pub config_branch: String,
    /// Remote the standalone CLI clones `state_root` from when it does not
    /// exist (`HL_STATE_URL`; `None` when unset or empty, and then a missing
    /// clone is a config error). An existing clone pulls from its own
    /// `origin` and needs no URL. The server does not read this field: it
    /// clones only when `HL_STATE_URL` itself is set.
    pub state_url: Option<String>,
    /// Whether the standalone CLI keeps `state_root` current — cloning it when
    /// missing and pulling before commands (default `true` only for the managed
    /// default path; an explicit `HL_STATE_REPO` needs `HL_STATE_SYNC=auto`;
    /// `HL_STATE_SYNC=off`
    /// disables).  The server ignores it: it clones a missing clone at
    /// startup and the push webhook updates it.
    pub state_sync: bool,
    /// SSH login user (default `"hlctrl"`).  Set via `HL_SSH_USER` (DESIGN §3.1).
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
    /// Seconds a node-helper call waits for a free channel before failing
    /// with `channels_exhausted` (default 60).  Set via
    /// `SSH_CHANNEL_WAIT_SECS`.
    pub channel_wait_secs: u32,
    /// When `true`, enforce strict host-key checking; when `false` (default,
    /// DESIGN §9), use `StrictHostKeyChecking=accept-new`.
    pub strict_host_checking: bool,
    /// Path to the `known_hosts` file (`SSH_KNOWN_HOSTS_FILE`).  `None` uses
    /// OpenSSH's default (`~/.ssh/known_hosts`).
    ///
    /// The release images declare `/home/hlctrl-mcp/.ssh` a volume, so an unset knob
    /// keeps the pins there: they survive an image update only while that
    /// volume does (a bind mount or named volume), and are lost with an
    /// anonymous one, after which every node is trusted again on first
    /// contact.  See [`Config::host_key_trust_warning`] and DESIGN §6.6.
    pub known_hosts_file: Option<PathBuf>,
    /// Global SSH port override (`SSH_PORT`).  `None` uses the ssh default (22).
    /// Applies to ALL nodes — there is no per-node port today.
    pub ssh_port: Option<u16>,
    /// Base branch for direct-push changelog landing (default `"master"`).
    /// Set via `HL_CHANGELOG_BRANCH`.
    pub changelog_branch: String,
    /// Whole-request timeout of a Loki query, in seconds (default 20).  Set
    /// via `LOKI_TIMEOUT_SECS`.
    pub loki_timeout_secs: u32,
    /// Widest window a Loki query may span, in hours (default 168, one
    /// week).  Set via `LOKI_MAX_RANGE_HOURS`.
    pub loki_max_range_hours: u32,
}

impl Config {
    // ── Constructors ──────────────────────────────────────────────────────────

    /// Create a [`Config`] whose state root **and** config root are both
    /// `state_root`, with all other fields at their defaults: a fixture
    /// directory holding the changelog and the inventory side by side.
    /// Primary constructor for tests; [`with_roots`](Self::with_roots) keeps
    /// the two apart.
    pub fn with_state_root(state_root: impl Into<PathBuf>) -> Self {
        let root = state_root.into();
        Self::with_roots(root.clone(), root)
    }

    /// Create a [`Config`] with the given state and config roots and every
    /// other field at its default.
    pub fn with_roots(state_root: impl Into<PathBuf>, config_root: impl Into<PathBuf>) -> Self {
        Self {
            state_root: state_root.into(),
            state_url: None,
            // An explicit path is used as given: tests and read-only callers
            // never want a network clone or pull behind their back.
            state_sync: false,
            config_root: config_root.into(),
            config_url: None,
            config_sync: false,
            config_branch: "master".to_string(),
            deploy_user: "hlctrl".to_string(),
            identity_file: None,
            log_tail_max: 500,
            connect_timeout: 30,
            server_alive_interval: 15,
            server_alive_count_max: 3,
            control_persist: 60,
            max_channels_per_host: crate::ssh::DEFAULT_MAX_CHANNELS_PER_HOST,
            channel_wait_secs: crate::ssh::DEFAULT_CHANNEL_WAIT.as_secs() as u32,
            // DESIGN §9: accept-new by default.
            strict_host_checking: false,
            known_hosts_file: None,
            ssh_port: None,
            changelog_branch: "master".to_string(),
            loki_timeout_secs: DEFAULT_LOKI_TIMEOUT_SECS,
            loki_max_range_hours: DEFAULT_LOKI_MAX_RANGE_HOURS,
        }
    }

    /// Build a [`Config`] from environment variables.
    ///
    /// See the module-level documentation for the full variable list.
    pub fn from_env() -> Result<Self> {
        Self::from_getter(|k| std::env::var(k).ok())
    }

    /// The [`deploy_user`](Self::deploy_user) [`from_env`](Self::from_env)
    /// would resolve — `HL_SSH_USER`, else `hlctrl` — without reading or
    /// validating anything else, for a command that needs only the user.
    pub fn deploy_user_from_env() -> String {
        deploy_user_from(&|k: &str| std::env::var(k).ok())
    }

    /// Internal constructor parameterised over an env-getter closure so that
    /// tests can inject a [`HashMap`]-backed lookup without mutating the real
    /// process environment.
    ///
    /// [`HashMap`]: std::collections::HashMap
    fn from_getter(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        // ── state_root / config_root, their URLs and sync modes ──────────────
        // The defaults live under the XDG data dir, outside any project
        // checkout, so nothing edits the files by hand: the tools own them.
        let state = clone_settings(&get, "HL_STATE", "homelab-state")?;
        let config = clone_settings(&get, "HL_CONFIG", "homelab-ctrl-config")?;
        let config_branch = get("HL_CONFIG_BRANCH")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "master".to_string());

        // ── deploy_user ───────────────────────────────────────────────────────
        let deploy_user = deploy_user_from(&get);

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
        let channel_wait_secs = parse_u32_opt(
            get("SSH_CHANNEL_WAIT_SECS"),
            "SSH_CHANNEL_WAIT_SECS",
            crate::ssh::DEFAULT_CHANNEL_WAIT.as_secs() as u32,
        )?;

        // ── strict_host_checking ──────────────────────────────────────────────
        // DESIGN §9: default is false (accept-new).  Set SSH_STRICT_HOST_CHECKING=true
        // to enforce strict checking.
        let strict_host_checking = get("SSH_STRICT_HOST_CHECKING")
            .as_deref()
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        // ── known_hosts_file ─────────────────────────────────────────────────
        // Empty string is treated as absent, exactly as SSH_IDENTITY_FILE is:
        // it keeps a bare `-o UserKnownHostsFile=` off the ssh command line.
        let known_hosts_file = get("SSH_KNOWN_HOSTS_FILE")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        // ── ssh_port ──────────────────────────────────────────────────────────
        let ssh_port = parse_u16_opt(get("SSH_PORT"), "SSH_PORT")?;

        // ── changelog_branch ──────────────────────────────────────────────────
        let changelog_branch = get("HL_CHANGELOG_BRANCH")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "master".to_string());

        // ── Loki ──────────────────────────────────────────────────────────────
        let loki_timeout_secs = parse_positive_u32_opt(
            get("LOKI_TIMEOUT_SECS"),
            "LOKI_TIMEOUT_SECS",
            DEFAULT_LOKI_TIMEOUT_SECS,
        )?;
        let loki_max_range_hours = parse_positive_u32_opt(
            get("LOKI_MAX_RANGE_HOURS"),
            "LOKI_MAX_RANGE_HOURS",
            DEFAULT_LOKI_MAX_RANGE_HOURS,
        )?;

        Ok(Self {
            state_root: state.root,
            state_url: state.url,
            state_sync: state.sync,
            config_root: config.root,
            config_url: config.url,
            config_sync: config.sync,
            config_branch,
            deploy_user,
            identity_file,
            log_tail_max,
            connect_timeout,
            server_alive_interval,
            server_alive_count_max,
            control_persist,
            max_channels_per_host,
            channel_wait_secs,
            strict_host_checking,
            known_hosts_file,
            ssh_port,
            changelog_branch,
            loki_timeout_secs,
            loki_max_range_hours,
        })
    }

    // ── Derived paths ─────────────────────────────────────────────────────────

    /// Path to the inventory node list: `<config_root>/inventory/nodes.yaml`.
    pub fn inventory_path(&self) -> PathBuf {
        self.config_root.join("inventory").join("nodes.yaml")
    }

    /// Path to the server policy: `<config_root>/server.yaml`.
    pub fn server_config_path(&self) -> PathBuf {
        self.config_root.join(SERVER_CONFIG_FILE)
    }

    /// Path to the changes directory: `<state_root>/changes`.
    pub fn changes_dir(&self) -> PathBuf {
        self.state_root.join("changes")
    }

    // ── SSH helpers ───────────────────────────────────────────────────────────

    /// A warning for the startup log when node host keys are trusted on first
    /// contact (`StrictHostKeyChecking=accept-new`) and no
    /// `SSH_KNOWN_HOSTS_FILE` says where the pins are kept; `None` otherwise.
    ///
    /// With no file configured the pins go to the OpenSSH default, which in
    /// the release image is `/home/hlctrl-mcp/.ssh`, a declared volume: they
    /// are lost with that volume, and every node is then trusted again on
    /// first contact.
    pub fn host_key_trust_warning(&self) -> Option<&'static str> {
        if self.strict_host_checking || self.known_hosts_file.is_some() {
            return None;
        }
        Some(
            "SSH host keys are trusted on first contact (SSH_STRICT_HOST_CHECKING is off) and \
             SSH_KNOWN_HOSTS_FILE is unset: the pins live in the image's \
             /home/hlctrl-mcp/.ssh volume and are lost with it (an anonymous volume does not \
             survive `docker rm -v` or a prune), after which every node is trusted again on first contact. Mount a \
             persistent path there, or set SSH_KNOWN_HOSTS_FILE to one (docs/setup.md).",
        )
    }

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
            known_hosts_file: self.known_hosts_file.clone(),
            command_timeout: None, // uses DEFAULT_COMMAND_TIMEOUT (5 minutes)
            max_channels_per_host: self.max_channels_per_host,
            channel_wait: std::time::Duration::from_secs(u64::from(self.channel_wait_secs)),
        }
    }
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// One clone's path, remote and sync mode, from `<PREFIX>_REPO`,
/// `<PREFIX>_URL` and `<PREFIX>_SYNC`.
struct CloneSettings {
    root: PathBuf,
    url: Option<String>,
    sync: bool,
}

/// Read the [`CloneSettings`] of the clone whose variables start with
/// `prefix` (`HL_STATE`, `HL_CONFIG`). The default path is
/// `<data home>/hlctrl/<dir_name>`; the URL has no default.
fn clone_settings(
    get: &impl Fn(&str) -> Option<String>,
    prefix: &str,
    dir_name: &str,
) -> Result<CloneSettings> {
    let repo_var = format!("{prefix}_REPO");
    let root = match get(&repo_var) {
        Some(p) => PathBuf::from(p),
        None => {
            let data_home = match get("XDG_DATA_HOME").filter(|s| !s.is_empty()) {
                Some(x) => PathBuf::from(x),
                None => {
                    let home = get("HOME").ok_or_else(|| {
                        HlError::Config(format!("{repo_var} unset and HOME unavailable"))
                    })?;
                    PathBuf::from(home).join(".local").join("share")
                }
            };
            data_home.join("hlctrl").join(dir_name)
        }
    };
    let url = get(&format!("{prefix}_URL")).filter(|s| !s.is_empty());
    let sync_var = format!("{prefix}_SYNC");
    let sync = match get(&sync_var).map(|v| v.to_ascii_lowercase()).as_deref() {
        // A path given explicitly is used as is (fixtures, the server's
        // clone, which the webhook updates); only the managed default path
        // syncs unless `<PREFIX>_SYNC=auto` asks for it.
        None | Some("") => get(&repo_var).is_none(),
        Some("auto") => true,
        Some("off") => false,
        Some(other) => {
            return Err(HlError::Config(format!(
                "{sync_var} must be `auto` or `off`, got `{other}`"
            )));
        }
    };
    Ok(CloneSettings { root, url, sync })
}

/// The SSH login user: `HL_SSH_USER` (DESIGN §3.1: the container sets it),
/// else `hlctrl`. The one place that default is decided.
fn deploy_user_from(get: &impl Fn(&str) -> Option<String>) -> String {
    get("HL_SSH_USER").unwrap_or_else(|| "hlctrl".to_string())
}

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

/// [`parse_u32_opt`], refusing `0`: for a timeout or a bound, where zero
/// would make every request fail.
fn parse_positive_u32_opt(value: Option<String>, name: &str, default: u32) -> Result<u32> {
    match parse_u32_opt(value, name, default)? {
        0 => Err(HlError::Config(format!(
            "invalid value for {name}: 0 (expected a positive integer)"
        ))),
        v => Ok(v),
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// Build a getter closure from a `HashMap<&str, &str>`. When the map
    /// sets `HL_STATE_REPO` but neither `HL_CONFIG_REPO` nor `HOME`,
    /// `HL_CONFIG_REPO` is `/data/homelab-ctrl-config`, so a test about
    /// another variable need not name the config clone; [`raw_getter`] adds
    /// nothing.
    fn map_getter(map: HashMap<&str, &str>) -> impl Fn(&str) -> Option<String> {
        let mut map = map;
        if map.contains_key("HL_STATE_REPO")
            && !map.contains_key("HL_CONFIG_REPO")
            && !map.contains_key("HOME")
        {
            map.insert("HL_CONFIG_REPO", "/data/homelab-ctrl-config");
        }
        raw_getter(map)
    }

    /// Build a getter closure from exactly the entries of `map`.
    fn raw_getter(map: HashMap<&str, &str>) -> impl Fn(&str) -> Option<String> {
        // Collect into owned strings so the closure owns its data.
        let owned: HashMap<String, String> = map
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |key: &str| owned.get(key).cloned()
    }

    // ── config clone settings ─────────────────────────────────────────────────

    #[test]
    fn config_root_defaults_beside_the_state_root_and_syncs() {
        let map = HashMap::from([("XDG_DATA_HOME", "/x/data")]);
        let cfg = Config::from_getter(raw_getter(map)).expect("should succeed");
        assert_eq!(
            cfg.state_root,
            PathBuf::from("/x/data/hlctrl/homelab-state")
        );
        assert_eq!(
            cfg.config_root,
            PathBuf::from("/x/data/hlctrl/homelab-ctrl-config")
        );
        assert!(cfg.config_sync, "managed default path syncs");
        assert_eq!(cfg.config_url, None, "the URL has no default");
        assert_eq!(cfg.config_branch, "master");
    }

    #[test]
    fn config_settings_are_independent_of_the_state_settings() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/s"),
            ("HL_STATE_URL", "ssh://example/state.git"),
            ("HL_CONFIG_REPO", "/c"),
            ("HL_CONFIG_URL", "ssh://example/config.git"),
            ("HL_CONFIG_SYNC", "auto"),
            ("HL_CONFIG_BRANCH", "main"),
        ]);
        let cfg = Config::from_getter(raw_getter(map)).expect("should succeed");
        assert_eq!(cfg.state_root, PathBuf::from("/s"));
        assert!(!cfg.state_sync, "an explicit HL_STATE_REPO does not sync");
        assert_eq!(cfg.config_root, PathBuf::from("/c"));
        assert_eq!(cfg.config_url.as_deref(), Some("ssh://example/config.git"));
        assert!(cfg.config_sync);
        assert_eq!(cfg.config_branch, "main");
    }

    #[test]
    fn the_inventory_and_server_config_are_read_from_the_config_root() {
        let cfg = Config::with_roots("/s", "/c");
        assert_eq!(
            cfg.inventory_path(),
            PathBuf::from("/c/inventory/nodes.yaml")
        );
        assert_eq!(cfg.server_config_path(), PathBuf::from("/c/server.yaml"));
        assert_eq!(cfg.changes_dir(), PathBuf::from("/s/changes"));
    }

    #[test]
    fn a_bad_config_sync_names_its_variable() {
        let map = HashMap::from([("HOME", "/h"), ("HL_CONFIG_SYNC", "maybe")]);
        let err = Config::from_getter(raw_getter(map)).expect_err("should fail");
        assert!(
            matches!(&err, HlError::Config(m) if m.contains("HL_CONFIG_SYNC") && m.contains("maybe")),
            "{err:?}"
        );
    }

    #[test]
    fn an_explicit_config_repo_without_home_is_enough() {
        let map = HashMap::from([("HL_STATE_REPO", "/s"), ("HL_CONFIG_REPO", "/c")]);
        assert!(Config::from_getter(raw_getter(map)).is_ok());
        let map = HashMap::from([("HL_STATE_REPO", "/s")]);
        let err = Config::from_getter(raw_getter(map)).expect_err("should fail");
        assert!(
            matches!(&err, HlError::Config(m) if m.contains("HL_CONFIG_REPO unset and HOME unavailable")),
            "{err:?}"
        );
    }

    // ── with_state_root defaults ───────────────────────────────────────────────

    #[test]
    fn with_state_root_deploy_user_default() {
        let cfg = Config::with_state_root("/srv/homelab-state");
        assert_eq!(cfg.deploy_user, "hlctrl");
    }

    #[test]
    fn deploy_user_from_reads_hl_ssh_user_else_hlctrl() {
        assert_eq!(deploy_user_from(&|_: &str| None), "hlctrl");
        assert_eq!(
            deploy_user_from(&|k: &str| (k == "HL_SSH_USER").then(|| "admin".to_string())),
            "admin"
        );
    }

    #[test]
    fn with_state_root_log_tail_max_default() {
        let cfg = Config::with_state_root("/srv/homelab-state");
        assert_eq!(cfg.log_tail_max, 500);
    }

    #[test]
    fn with_state_root_changelog_branch_default_master() {
        let cfg = Config::with_state_root("/srv/homelab-state");
        assert_eq!(cfg.changelog_branch, "master");
    }

    #[test]
    fn with_state_root_ssh_opts_timers() {
        let cfg = Config::with_state_root("/srv/homelab-state");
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
    fn with_state_root_inventory_path() {
        let cfg = Config::with_state_root("/srv/homelab-state");
        assert_eq!(
            cfg.inventory_path(),
            PathBuf::from("/srv/homelab-state/inventory/nodes.yaml")
        );
    }

    #[test]
    fn with_state_root_changes_dir() {
        let cfg = Config::with_state_root("/srv/homelab-state");
        assert_eq!(
            cfg.changes_dir(),
            PathBuf::from("/srv/homelab-state/changes")
        );
    }

    // ── from_getter — only HL_STATE_REPO set ───────────────────────────────────

    #[test]
    fn from_getter_only_state_repo_applies_defaults() {
        let map = HashMap::from([("HL_STATE_REPO", "/data/homelab-state")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");

        assert_eq!(cfg.state_root, PathBuf::from("/data/homelab-state"));
        assert_eq!(cfg.deploy_user, "hlctrl");
        assert!(cfg.identity_file.is_none());
        assert_eq!(cfg.log_tail_max, 500);
        assert_eq!(cfg.connect_timeout, 30);
        assert_eq!(cfg.server_alive_interval, 15);
        assert_eq!(cfg.server_alive_count_max, 3);
        assert_eq!(cfg.control_persist, 60);
        assert_eq!(cfg.changelog_branch, "master");
    }

    #[test]
    fn channel_wait_defaults_to_sixty_seconds_and_is_configurable() {
        let map = HashMap::from([("HL_STATE_REPO", "/data/homelab-state")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(
            cfg.ssh_opts().channel_wait,
            std::time::Duration::from_secs(60)
        );

        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("SSH_CHANNEL_WAIT_SECS", "5"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(
            cfg.ssh_opts().channel_wait,
            std::time::Duration::from_secs(5)
        );
    }

    // ── HL_CHANGELOG_BRANCH ───────────────────────────────────────────────────

    #[test]
    fn from_getter_hl_changelog_branch_default_master() {
        let map = HashMap::from([("HL_STATE_REPO", "/data/homelab-state")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(
            cfg.changelog_branch, "master",
            "HL_CHANGELOG_BRANCH must default to 'master'"
        );
    }

    #[test]
    fn from_getter_hl_changelog_branch_honored_when_set() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("HL_CHANGELOG_BRANCH", "production"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.changelog_branch, "production");
    }

    #[test]
    fn from_getter_hl_changelog_branch_empty_is_default() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("HL_CHANGELOG_BRANCH", ""),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.changelog_branch, "master");
    }

    // ── from_getter — no HL_STATE_REPO but HOME set ────────────────────────────

    #[test]
    fn from_getter_no_state_repo_falls_back_to_home() {
        let map = HashMap::from([("HOME", "/home/user")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(
            cfg.state_root,
            PathBuf::from("/home/user/.local/share/hlctrl/homelab-state")
        );
        assert!(cfg.state_sync, "managed default path syncs");
        assert_eq!(cfg.state_url, None, "the URL has no default");
    }

    #[test]
    fn from_getter_no_state_repo_prefers_xdg_data_home() {
        let map = HashMap::from([("HOME", "/home/user"), ("XDG_DATA_HOME", "/x/data")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(
            cfg.state_root,
            PathBuf::from("/x/data/hlctrl/homelab-state")
        );
    }

    #[test]
    fn from_getter_state_sync_and_url_overrides() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("HL_STATE_SYNC", "OFF"),
            ("HL_STATE_URL", "ssh://example/state.git"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(!cfg.state_sync);
        assert_eq!(cfg.state_url.as_deref(), Some("ssh://example/state.git"));
    }

    #[test]
    fn from_getter_explicit_state_repo_does_not_sync_unless_asked() {
        let explicit = HashMap::from([("HL_STATE_REPO", "/data/homelab-state")]);
        let cfg = Config::from_getter(map_getter(explicit)).expect("should succeed");
        assert!(!cfg.state_sync);

        let asked = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("HL_STATE_SYNC", "auto"),
        ]);
        let cfg = Config::from_getter(map_getter(asked)).expect("should succeed");
        assert!(cfg.state_sync);
    }

    #[test]
    fn from_getter_state_url_is_unset_unless_given() {
        // Unset is not an error here: only a clone that must be made needs
        // the URL, and `state::sync` reports that.
        let unset = HashMap::from([("HL_STATE_REPO", "/d")]);
        let cfg = Config::from_getter(map_getter(unset)).expect("should succeed");
        assert_eq!(cfg.state_url, None);

        // An empty value is absent, as for the other path/URL variables.
        let empty = HashMap::from([("HL_STATE_REPO", "/d"), ("HL_STATE_URL", "")]);
        let cfg = Config::from_getter(map_getter(empty)).expect("should succeed");
        assert_eq!(cfg.state_url, None);

        let set = HashMap::from([("HL_STATE_REPO", "/d"), ("HL_STATE_URL", "/srv/origin.git")]);
        let cfg = Config::from_getter(map_getter(set)).expect("should succeed");
        assert_eq!(cfg.state_url.as_deref(), Some("/srv/origin.git"));
    }

    #[test]
    fn from_getter_state_sync_unset_follows_whether_the_path_is_explicit() {
        let managed = HashMap::from([("HOME", "/h")]);
        let cfg = Config::from_getter(map_getter(managed)).expect("should succeed");
        assert!(cfg.state_sync);

        let explicit = HashMap::from([("HL_STATE_REPO", "/d")]);
        let cfg = Config::from_getter(map_getter(explicit)).expect("should succeed");
        assert!(!cfg.state_sync);

        // An empty HL_STATE_SYNC is the same as unset.
        let empty_managed = HashMap::from([("HOME", "/h"), ("HL_STATE_SYNC", "")]);
        let cfg = Config::from_getter(map_getter(empty_managed)).expect("should succeed");
        assert!(cfg.state_sync);
        let empty_explicit = HashMap::from([("HL_STATE_REPO", "/d"), ("HL_STATE_SYNC", "")]);
        let cfg = Config::from_getter(map_getter(empty_explicit)).expect("should succeed");
        assert!(!cfg.state_sync);
    }

    #[test]
    fn from_getter_state_sync_off_wins_on_the_managed_path() {
        let map = HashMap::from([("HOME", "/h"), ("HL_STATE_SYNC", "off")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(!cfg.state_sync);
    }

    #[test]
    fn from_getter_state_sync_auto_is_case_insensitive_and_needs_no_explicit_path() {
        for v in ["auto", "AUTO", "Auto"] {
            let map = HashMap::from([("HOME", "/h"), ("HL_STATE_SYNC", v)]);
            let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
            assert!(cfg.state_sync, "{v}");
        }
    }

    #[test]
    fn from_getter_bad_state_sync_names_the_value() {
        for v in ["on", "true", "0", " off"] {
            let map = HashMap::from([("HOME", "/h"), ("HL_STATE_SYNC", v)]);
            let err = Config::from_getter(map_getter(map)).expect_err("should fail");
            assert!(
                matches!(&err, HlError::Config(m) if m.contains("HL_STATE_SYNC") && m.contains(v.to_ascii_lowercase().as_str())),
                "{v}: {err:?}"
            );
        }
    }

    #[test]
    fn from_getter_bad_state_sync_returns_err() {
        let map = HashMap::from([("HL_STATE_REPO", "/d"), ("HL_STATE_SYNC", "maybe")]);
        let err = Config::from_getter(map_getter(map)).expect_err("should fail");
        assert!(matches!(err, HlError::Config(m) if m.contains("HL_STATE_SYNC")));
    }

    // ── from_getter — neither HL_STATE_REPO nor HOME set ──────────────────────

    #[test]
    fn from_getter_no_state_repo_no_home_returns_err() {
        let map = HashMap::new();
        let err = Config::from_getter(map_getter(map)).expect_err("should fail");
        match err {
            HlError::Config(msg) => assert!(
                msg.contains("HL_STATE_REPO unset and HOME unavailable"),
                "unexpected message: {msg}"
            ),
            other => panic!("expected HlError::Config, got {other:?}"),
        }
    }

    // ── from_getter — invalid u32 ─────────────────────────────────────────────

    #[test]
    fn from_getter_bad_log_tail_max_returns_err() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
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

    // ── LOKI_TIMEOUT_SECS / LOKI_MAX_RANGE_HOURS ─────────────────────────────

    #[test]
    fn loki_settings_default() {
        let map = HashMap::from([("HL_STATE_REPO", "/data/homelab-state")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.loki_timeout_secs, 20);
        assert_eq!(cfg.loki_max_range_hours, 168);
        let cfg = Config::with_state_root("/srv/homelab-state");
        assert_eq!(cfg.loki_timeout_secs, 20);
        assert_eq!(cfg.loki_max_range_hours, 168);
    }

    #[test]
    fn loki_settings_honored_when_set() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("LOKI_TIMEOUT_SECS", "5"),
            ("LOKI_MAX_RANGE_HOURS", "24"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.loki_timeout_secs, 5);
        assert_eq!(cfg.loki_max_range_hours, 24);
    }

    #[test]
    fn bad_loki_settings_return_err_naming_the_variable() {
        for (var, value) in [
            ("LOKI_TIMEOUT_SECS", "soon"),
            ("LOKI_TIMEOUT_SECS", "0"),
            ("LOKI_TIMEOUT_SECS", "-1"),
            ("LOKI_MAX_RANGE_HOURS", "1w"),
            ("LOKI_MAX_RANGE_HOURS", "0"),
        ] {
            let map = HashMap::from([("HL_STATE_REPO", "/data/homelab-state"), (var, value)]);
            let err = Config::from_getter(map_getter(map)).expect_err("should fail");
            assert!(
                matches!(&err, HlError::Config(m) if m.contains(var)),
                "{var}={value}: {err:?}"
            );
        }
    }

    // ── ssh_opts reflects custom identity_file ────────────────────────────────

    #[test]
    fn from_getter_identity_file_propagated_to_ssh_opts() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("SSH_IDENTITY_FILE", "/home/user/.ssh/id_ed25519"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        let opts = cfg.ssh_opts();
        assert_eq!(
            opts.identity_file,
            Some(PathBuf::from("/home/user/.ssh/id_ed25519"))
        );
    }

    // ── known_hosts_file (SSH_KNOWN_HOSTS_FILE) ───────────────────────────────

    #[test]
    fn known_hosts_file_defaults_to_none() {
        // Absent knob must leave OpenSSH's own ~/.ssh/known_hosts resolution
        // alone rather than pinning a path of our choosing.
        let map = HashMap::from([("HL_STATE_REPO", "/data/homelab-state")]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(cfg.known_hosts_file.is_none());
        assert!(cfg.ssh_opts().known_hosts_file.is_none());
    }

    #[test]
    fn host_key_trust_warning_only_for_accept_new_without_a_pin_file() {
        let base = HashMap::from([("HL_STATE_REPO", "/data/homelab-state")]);
        let cfg = Config::from_getter(map_getter(base.clone())).expect("should succeed");
        let warning = cfg.host_key_trust_warning().expect("warns by default");
        assert!(
            warning.contains("/home/hlctrl-mcp/.ssh") && warning.contains("SSH_KNOWN_HOSTS_FILE")
        );

        let mut with_file = base.clone();
        with_file.insert("SSH_KNOWN_HOSTS_FILE", "/var/lib/hlctrl/known_hosts");
        let cfg = Config::from_getter(map_getter(with_file)).expect("should succeed");
        assert!(cfg.host_key_trust_warning().is_none());

        let mut strict = base;
        strict.insert("SSH_STRICT_HOST_CHECKING", "true");
        let cfg = Config::from_getter(map_getter(strict)).expect("should succeed");
        assert!(cfg.host_key_trust_warning().is_none());
    }

    #[test]
    fn known_hosts_file_propagated_to_ssh_opts() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("SSH_KNOWN_HOSTS_FILE", "/var/lib/hlctrl/known_hosts"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(
            cfg.ssh_opts().known_hosts_file,
            Some(PathBuf::from("/var/lib/hlctrl/known_hosts")),
            "SSH_KNOWN_HOSTS_FILE must reach SshOpts, which is what ssh_pool reads"
        );
    }

    #[test]
    fn empty_known_hosts_file_treated_as_none() {
        // Mirrors SSH_IDENTITY_FILE: an empty value would otherwise become a
        // bare `-o UserKnownHostsFile=` on the ssh command line.
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("SSH_KNOWN_HOSTS_FILE", ""),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(
            cfg.known_hosts_file.is_none(),
            "empty SSH_KNOWN_HOSTS_FILE must be treated as None"
        );
        assert!(cfg.ssh_opts().known_hosts_file.is_none());
    }

    #[test]
    fn from_getter_empty_identity_file_treated_as_none() {
        // SSH_IDENTITY_FILE="" must be treated identically to the variable
        // being absent — an empty path would silently pass `-i ""` to ssh.
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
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
        let cfg = Config::with_state_root("/srv/homelab-state");
        // DESIGN §9: default is accept-new.
        assert!(!cfg.ssh_opts().strict_host_checking);
    }

    #[test]
    fn from_getter_strict_host_checking_override_true() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("SSH_STRICT_HOST_CHECKING", "true"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(cfg.ssh_opts().strict_host_checking);
    }

    #[test]
    fn from_getter_strict_host_checking_override_false_explicit() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("SSH_STRICT_HOST_CHECKING", "false"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert!(!cfg.ssh_opts().strict_host_checking);
    }

    #[test]
    fn from_getter_hl_ssh_user_overrides_default() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("HL_SSH_USER", "admin"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.deploy_user, "admin");
    }

    // ── SSH_PORT ──────────────────────────────────────────────────────────────

    #[test]
    fn ssh_opts_port_none_by_default() {
        let cfg = Config::with_state_root("/srv/homelab-state");
        assert!(cfg.ssh_opts().port.is_none());
    }

    #[test]
    fn ssh_opts_port_propagated_from_field() {
        let mut cfg = Config::with_state_root("/srv/homelab-state");
        cfg.ssh_port = Some(2222);
        assert_eq!(cfg.ssh_opts().port, Some(2222));
    }

    #[test]
    fn from_getter_ssh_port_honored() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
            ("SSH_PORT", "2222"),
        ]);
        let cfg = Config::from_getter(map_getter(map)).expect("should succeed");
        assert_eq!(cfg.ssh_opts().port, Some(2222));
    }

    #[test]
    fn from_getter_bad_ssh_port_returns_err() {
        let map = HashMap::from([
            ("HL_STATE_REPO", "/data/homelab-state"),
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
