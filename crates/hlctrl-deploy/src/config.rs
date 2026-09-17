use std::path::Path;

use serde::Deserialize;

use crate::error::{ConfigError, DeployError};

// `DatasetConfig`, `SubvolumeConfig`, `SnapshotRetentionConfig` and
// `ZfsProperties` used to be defined here. They moved to
// `hlctrl_core::fs::spec` (identical field names, same JSON shape) as part of
// the filesystem foundation build so the rest of `hlctrl-core`'s filesystem
// layer can share the same vocabulary. Re-exported below so every existing
// `crate::config::DatasetConfig`-style path in this crate keeps working.
//
// Their `validate()` methods could not move with them: validation here
// returns `DeployError`, which is deploy-crate-specific. The `ValidateSpec`
// trait further down restores `.validate()` method-call syntax on the
// relocated (now foreign) types via free functions that preserve every
// error message string verbatim.
pub use hlctrl_core::fs::spec::{
    DatasetConfig, SnapshotRetentionConfig, SubvolumeConfig, ZfsProperties,
};

/// Maximum schema version this binary understands.  Configs with a higher
/// `version` field were written for a future binary and must be rejected so
/// the operator knows they need to upgrade.
const MAX_SUPPORTED_VERSION: u32 = 1;

// Compile-time regex literals for config field validation.
// Using a hand-rolled check instead of pulling in a `regex` crate so we stay
// dependency-light.  The patterns are simple enough to validate by hand.

/// Whether `s` is a usable ZFS dataset name.
///
/// Checked **component-wise**, not as one flat character-set test, because the
/// flat test admits shapes that are not names at all: `-rf` (a leading `-`,
/// which `zfs` would read as a flag), `/tank/app` (a leading separator), and
/// `tank/app/` / `tank//app` (empty components).
///
/// `-rf`, `tank/-rf`, `/tank/app` and `""` are refused later by
/// [`DatasetName::parse`](hlctrl_core::fs::path::DatasetName::parse) too, so for
/// those this is purely diagnostics: the flat test never let anything unsafe
/// through, it just deferred the complaint to deploy time where the operator
/// saw an `FsError::Parse` mentioning neither the file nor the field.
///
/// The empty-component shapes are a small tightening rather than pure
/// diagnostics, and worth being explicit about. `DatasetName::parse`
/// *normalises* `tank/app/` and `tank//app` to `tank/app`, so the guard check
/// passes — but `ZfsManager` hands the raw config string to `zfs create` /
/// `zfs snapshot`, where neither is a valid name. Such a config never
/// deployed; it failed at the node instead of at load. It is refused here so
/// the error names the field.
///
/// The character set is `[A-Za-z0-9_.-]` per component, unchanged, and
/// deliberately a little tighter than `DatasetName`'s (which also admits `:`
/// and space): erring narrow at config-load time fails closed.
fn is_valid_zfs_name(s: &str) -> bool {
    // `"".split('/')` yields one empty component, so the empty name is
    // rejected by the component rule rather than needing its own check.
    s.split('/').all(|component| {
        !component.is_empty()
            && !component.starts_with('-')
            && component
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    })
}

/// The first glob metacharacter in `s`, or `None` if it holds none.
///
/// Applied to `datasets[].mountpoint`, `subvolumes[].path` and
/// `directories[].path` — the three `deploy.json` fields that become
/// [`PathGuard`](hlctrl_core::fs::guard::PathGuard) allow entries *and* get
/// interpolated into `sudo` command lines.
///
/// Those entries are built with `allow_literal`, so a `*` here is already
/// harmless to the guard: it matches a directory actually named `*` and
/// widens nothing. This check is defence in depth on top of that, and it buys
/// two things. It turns a silent semantic surprise into a config error naming
/// the field — an operator who wrote `"mountpoint": "/**"` meant a wildcard,
/// and under literal semantics would otherwise get a guard entry for a
/// directory named `**` and a deploy-time denial that never mentions why. And
/// it keeps these values shell-metacharacter-free at the source rather than
/// relying on every present and future call site quoting them correctly.
///
/// The cost is refusing a genuinely-named path containing `*`, `?` or `[`.
/// That is a legal Linux filename and an implausible deploy target; the
/// tradeoff is taken knowingly.
fn glob_metacharacter(s: &str) -> Option<char> {
    s.chars().find(|c| matches!(c, '*' | '?' | '['))
}

/// ZFS property names must match `^[a-zA-Z0-9][a-zA-Z0-9:._-]*$`.
///
/// The first character is restricted to `[a-zA-Z0-9]` so that a key cannot
/// begin with `-` or `:`.  A leading `-` would be interpreted as a flag by
/// `zfs get` when the key is interpolated into the command line; a leading `:`
/// has no valid meaning in the ZFS property namespace.
///
/// Subsequent characters allow `:` (namespace separator, e.g. `org.freebsd:swap`),
/// `.` (domain component separator, e.g. `com.sun:auto-snapshot`), `_`, and `-`.
fn is_valid_zfs_property_key(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        None => false,
        Some(first) => {
            first.is_ascii_alphanumeric()
                && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
        }
    }
}

fn is_valid_snapshot_prefix(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn is_valid_octal_mode(s: &str) -> bool {
    let bytes = s.as_bytes();
    (bytes.len() == 3 || bytes.len() == 4) && bytes.iter().all(|&b| (b'0'..=b'7').contains(&b))
}

/// Validate a Unix username or group name.
///
/// Accepts the POSIX portable character set for user names (`[A-Za-z0-9._-]`)
/// plus a maximum length of 32 characters (the Linux `useradd` default limit).
///
/// Leading dots are rejected because `useradd` refuses them and they would
/// create hidden-file-like entries in `/home`.  Colons are explicitly excluded
/// so that `"root:backdoor"` is caught before being interpolated into `chown`.
fn is_valid_unix_username(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    if s.starts_with('.') {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Validate an SSH target host (hostname, FQDN, or IPv4/IPv6 address literal).
///
/// Allowed characters: ASCII alphanumerics, `.`, `-`, `_`, `:` (for IPv6), `[`, `]`
/// (for bracketed IPv6 literals like `[::1]`).
///
/// The first character must NOT be `-`, which would be interpreted by `ssh` as a
/// command-line option.  Whitespace and shell metacharacters (`;`, `$`, `&`, `|`,
/// `>`, `<`, `` ` ``, `!`, `(`, `)`, `{`, `}`, `\`) are also rejected to prevent
/// SSH option-injection via crafted hostnames.
fn is_valid_ssh_host(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    // A leading `-` would be interpreted by ssh(1) as a flag.
    if s.starts_with('-') {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
}

/// Returns `true` if the path contains any `..` (`Component::ParentDir`) components.
///
/// Used by every absolute-path validator to block traversal attacks such as
/// `/opt/app/../../etc/cron.d`, which could otherwise escape the project root
/// under `sudo`-elevated remote operations.
fn has_parent_dir_component(path: &str) -> bool {
    Path::new(path)
        .components()
        .any(|c| c == std::path::Component::ParentDir)
}

/// Annotate a validation `DeployError` with a file path without double-wrapping.
///
/// `validate()` returns `DeployError::Config(ConfigError::Validation(msg))`.
/// If `from_file` naively formats `"{} (in {})", e, path`, the `Display` of
/// `e` already starts with "Config: Config validation error: …", producing a
/// doubled prefix.  This helper instead peels the inner message out of the
/// `Config(Validation(_))` variant and re-wraps it with the path appended,
/// yielding exactly one "Config validation error: … (in …)" in the output.
/// Non-`Config(Validation(_))` errors (should not arise from `validate()`)
/// are returned unchanged so no information is lost.
fn annotate_validation_error(e: DeployError, path: &Path) -> DeployError {
    if let DeployError::Config(ConfigError::Validation(msg)) = e {
        DeployError::Config(ConfigError::Validation(format!(
            "{} (in {})",
            msg,
            path.display()
        )))
    } else {
        e
    }
}

/// Extension trait restoring `.validate()` method-call syntax on the
/// storage-spec structs now defined in `hlctrl_core::fs::spec`.
///
/// Their original inherent `validate()` methods returned `DeployError`,
/// which is deploy-crate-specific and could not move with the structs into
/// `hlctrl-core`. Implementing a local trait for the (now foreign) types is
/// allowed under Rust's orphan rules and keeps every existing call site
/// (`ds.validate()`, `sv.validate()`, `snapshots.validate()`) compiling
/// unchanged. The actual logic lives in the free functions below
/// (`validate_snapshot_retention`, `validate_dataset`, `validate_subvolume`),
/// which preserve every error message string verbatim from before the move.
trait ValidateSpec {
    fn validate(&self) -> Result<(), DeployError>;
}

impl ValidateSpec for SnapshotRetentionConfig {
    fn validate(&self) -> Result<(), DeployError> {
        validate_snapshot_retention(self)
    }
}

fn validate_snapshot_retention(config: &SnapshotRetentionConfig) -> Result<(), DeployError> {
    if config.keep < 1 {
        return Err(ConfigError::Validation(
            "snapshots.keep must be >= 1 (zero would delete all snapshots; be explicit)".into(),
        )
        .into());
    }
    if !is_valid_snapshot_prefix(&config.prefix) {
        return Err(ConfigError::Validation(format!(
            "snapshots.prefix {:?} is invalid: must match [A-Za-z0-9_.-]+",
            config.prefix
        ))
        .into());
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct GlobalConfig {
    pub snapshots: Option<SnapshotRetentionConfig>,
}

impl GlobalConfig {
    pub fn from_file(path: &Path) -> Result<Self, DeployError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::NotFound(format!("{}: {e}", path.display())))?;
        let config: Self = serde_json::from_str(&content)
            .map_err(|e| ConfigError::Parse(format!("{} (in {})", e, path.display())))?;
        config
            .validate()
            .map_err(|e| annotate_validation_error(e, path))?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), DeployError> {
        if let Some(ref snap) = self.snapshots {
            snap.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub host: String,
    pub user: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub snapshots: Option<SnapshotRetentionConfig>,
}

fn default_true() -> bool {
    true
}
fn default_port() -> u16 {
    22
}

impl NodeConfig {
    pub fn from_file(path: &Path) -> Result<Self, DeployError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::NotFound(format!("{}: {e}", path.display())))?;
        let config: Self = serde_json::from_str(&content)
            .map_err(|e| ConfigError::Parse(format!("{} (in {})", e, path.display())))?;
        config
            .validate()
            .map_err(|e| annotate_validation_error(e, path))?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), DeployError> {
        if self.host.is_empty() {
            return Err(ConfigError::Validation("host must not be empty".into()).into());
        }
        // Validate the SSH target host to prevent option-injection and shell
        // metacharacter attacks (e.g. a host starting with `-` is interpreted
        // as an ssh flag; whitespace or `;` would enable command injection).
        if !is_valid_ssh_host(&self.host) {
            return Err(ConfigError::Validation(format!(
                "host {:?} is invalid: must match [A-Za-z0-9.\\-_:\\[\\]]+ \
                 with no leading `-`, whitespace, or shell metacharacters",
                self.host
            ))
            .into());
        }
        if self.user.is_empty() {
            return Err(ConfigError::Validation("user must not be empty".into()).into());
        }
        // Validate the SSH login user against the POSIX portable character set.
        // Colons, spaces, and similar characters would corrupt `chown`/`sudo -u`
        // invocations at runtime; catch them early at config load.
        if !is_valid_unix_username(&self.user) {
            return Err(ConfigError::Validation(format!(
                "user {:?} is invalid: must match [A-Za-z0-9._-]+ (max 32 chars, no leading dot)",
                self.user
            ))
            .into());
        }
        // port is u16 so 0..=65535 by type; reject 0 explicitly.
        if self.port == 0 {
            return Err(ConfigError::Validation("port must be in 1..=65535".into()).into());
        }
        if let Some(ref snap) = self.snapshots {
            snap.validate()?;
        }
        Ok(())
    }
}

// `DatasetConfig` and `SubvolumeConfig` moved to `hlctrl_core::fs::spec` (see
// the re-export and `ValidateSpec` note at the top of this file); their
// owner/group default still needs a local `default_root` because
// `DirectoryConfig` below also uses it and did not move.
fn default_root() -> String {
    "root".to_string()
}

impl ValidateSpec for DatasetConfig {
    fn validate(&self) -> Result<(), DeployError> {
        validate_dataset(self)
    }
}

fn validate_dataset(dataset: &DatasetConfig) -> Result<(), DeployError> {
    if !is_valid_zfs_name(&dataset.name) {
        return Err(ConfigError::Validation(format!(
            "datasets[].name {:?} is invalid: '/'-separated components matching \
             [A-Za-z0-9_.-]+, none empty and none starting with '-'",
            dataset.name
        ))
        .into());
    }
    if dataset.mountpoint.is_empty() {
        return Err(
            ConfigError::Validation("datasets[].mountpoint must not be empty".into()).into(),
        );
    }
    if !dataset.mountpoint.starts_with('/') {
        return Err(ConfigError::Validation(format!(
            "datasets[].mountpoint {:?} must be an absolute path (start with /)",
            dataset.mountpoint
        ))
        .into());
    }
    // Fix #229: reject `..` to prevent path traversal under sudo operations.
    if has_parent_dir_component(&dataset.mountpoint) {
        return Err(ConfigError::Validation(format!(
            "datasets[].mountpoint {:?} must not contain '..' components",
            dataset.mountpoint
        ))
        .into());
    }
    // This value becomes a path-guard allow entry and a `sudo` argument; see
    // `glob_metacharacter`.
    if let Some(c) = glob_metacharacter(&dataset.mountpoint) {
        return Err(ConfigError::Validation(format!(
            "datasets[].mountpoint {:?} must not contain the glob metacharacter {c:?} \
             (it is taken literally as a path-guard allow entry, so it would name a \
             directory actually called that, not a wildcard)",
            dataset.mountpoint
        ))
        .into());
    }
    // Fix #245: owner/group must match the POSIX portable user-name character
    // set.  This catches "root:backdoor", unicode homoglyphs, and other inputs
    // that would either produce a misleading chown error at runtime or silently
    // target the wrong account.
    if !is_valid_unix_username(&dataset.owner) {
        return Err(ConfigError::Validation(format!(
            "datasets[].owner {:?} is invalid: must match [A-Za-z0-9._-]+ \
             (max 32 chars, no leading dot)",
            dataset.owner
        ))
        .into());
    }
    if !is_valid_unix_username(&dataset.group) {
        return Err(ConfigError::Validation(format!(
            "datasets[].group {:?} is invalid: must match [A-Za-z0-9._-]+ \
             (max 32 chars, no leading dot)",
            dataset.group
        ))
        .into());
    }
    // #137: validate property keys — they are interpolated into shell commands at
    // runtime, so restrict to the set ZFS accepts: [a-zA-Z0-9:_-]+.
    for key in dataset.properties.keys() {
        if !is_valid_zfs_property_key(key) {
            return Err(ConfigError::Validation(format!(
                "datasets[].properties key {:?} is invalid: must match [a-zA-Z0-9:_-]+",
                key
            ))
            .into());
        }
    }
    Ok(())
}

impl ValidateSpec for SubvolumeConfig {
    fn validate(&self) -> Result<(), DeployError> {
        validate_subvolume(self)
    }
}

fn validate_subvolume(subvolume: &SubvolumeConfig) -> Result<(), DeployError> {
    if subvolume.path.is_empty() {
        return Err(ConfigError::Validation("subvolumes[].path must not be empty".into()).into());
    }
    if !subvolume.path.starts_with('/') {
        return Err(ConfigError::Validation(format!(
            "subvolumes[].path {:?} must be an absolute path (start with /)",
            subvolume.path
        ))
        .into());
    }
    // Fix #229: reject `..` to prevent path traversal under sudo operations.
    if has_parent_dir_component(&subvolume.path) {
        return Err(ConfigError::Validation(format!(
            "subvolumes[].path {:?} must not contain '..' components",
            subvolume.path
        ))
        .into());
    }
    // This value becomes a path-guard allow entry and a `sudo` argument; see
    // `glob_metacharacter`.
    if let Some(c) = glob_metacharacter(&subvolume.path) {
        return Err(ConfigError::Validation(format!(
            "subvolumes[].path {:?} must not contain the glob metacharacter {c:?} \
             (it is taken literally as a path-guard allow entry, so it would name a \
             directory actually called that, not a wildcard)",
            subvolume.path
        ))
        .into());
    }
    // Fix #150: subvolume paths must not contain "/.snapshots" as a substring.
    //
    // The rollback parser uses `rsplitn(2, "/.snapshots/")` to extract the subvolume
    // path from a snapshot ID.  If the subvolume path itself contains "/.snapshots",
    // that split becomes ambiguous and the wrong prefix is returned.  Rejecting such
    // paths at config load time prevents the parse from ever being reached with
    // ambiguous input.
    if subvolume.path.contains("/.snapshots") {
        return Err(ConfigError::Validation(format!(
            "subvolumes[].path {:?} must not contain '/.snapshots' \
             (reserved for snapshot storage; choose a different path)",
            subvolume.path
        ))
        .into());
    }
    // Fix #245: owner/group character-class validation.
    if !is_valid_unix_username(&subvolume.owner) {
        return Err(ConfigError::Validation(format!(
            "subvolumes[].owner {:?} is invalid: must match [A-Za-z0-9._-]+ \
             (max 32 chars, no leading dot)",
            subvolume.owner
        ))
        .into());
    }
    if !is_valid_unix_username(&subvolume.group) {
        return Err(ConfigError::Validation(format!(
            "subvolumes[].group {:?} is invalid: must match [A-Za-z0-9._-]+ \
             (max 32 chars, no leading dot)",
            subvolume.group
        ))
        .into());
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryConfig {
    pub path: String,
    #[serde(default = "default_root")]
    pub owner: String,
    #[serde(default = "default_root")]
    pub group: String,
    #[serde(default = "default_mode")]
    pub mode: String,
}

fn default_mode() -> String {
    "755".to_string()
}

impl DirectoryConfig {
    pub fn validate(&self) -> Result<(), DeployError> {
        if self.path.is_empty() {
            return Err(
                ConfigError::Validation("directories[].path must not be empty".into()).into(),
            );
        }
        if !self.path.starts_with('/') {
            return Err(ConfigError::Validation(format!(
                "directories[].path {:?} must be an absolute path (start with /)",
                self.path
            ))
            .into());
        }
        // Fix #229: reject `..` to prevent path traversal under sudo operations.
        if has_parent_dir_component(&self.path) {
            return Err(ConfigError::Validation(format!(
                "directories[].path {:?} must not contain '..' components",
                self.path
            ))
            .into());
        }
        // This value becomes a path-guard allow entry and a `sudo` argument;
        // see `glob_metacharacter`.
        if let Some(c) = glob_metacharacter(&self.path) {
            return Err(ConfigError::Validation(format!(
                "directories[].path {:?} must not contain the glob metacharacter {c:?} \
                 (it is taken literally as a path-guard allow entry, so it would name a \
                 directory actually called that, not a wildcard)",
                self.path
            ))
            .into());
        }
        if !is_valid_octal_mode(&self.mode) {
            return Err(ConfigError::Validation(format!(
                "directories[].mode {:?} is invalid: must match ^[0-7]{{3,4}}$",
                self.mode
            ))
            .into());
        }
        // Fix #245: owner/group character-class validation.
        if !is_valid_unix_username(&self.owner) {
            return Err(ConfigError::Validation(format!(
                "directories[].owner {:?} is invalid: must match [A-Za-z0-9._-]+ \
                 (max 32 chars, no leading dot)",
                self.owner
            ))
            .into());
        }
        if !is_valid_unix_username(&self.group) {
            return Err(ConfigError::Validation(format!(
                "directories[].group {:?} is invalid: must match [A-Za-z0-9._-]+ \
                 (max 32 chars, no leading dot)",
                self.group
            ))
            .into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePermissionConfig {
    pub path: String,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub mode: Option<String>,
}

impl FilePermissionConfig {
    pub fn validate(&self) -> Result<(), DeployError> {
        if self.path.is_empty() {
            return Err(ConfigError::Validation("files[].path must not be empty".into()).into());
        }
        if self.path.starts_with('/') {
            return Err(ConfigError::Validation(format!(
                "files[].path {:?} must be relative (must not start with /)",
                self.path
            ))
            .into());
        }
        if Path::new(&self.path)
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            return Err(ConfigError::Validation(format!(
                "files[].path {:?} must not contain '..' components",
                self.path
            ))
            .into());
        }
        if let Some(ref mode) = self.mode
            && !is_valid_octal_mode(mode)
        {
            return Err(ConfigError::Validation(format!(
                "files[].mode {:?} is invalid: must match ^[0-7]{{3,4}}$",
                mode
            ))
            .into());
        }
        // Fix #245: owner/group must match the POSIX portable user-name character
        // set.  A colon or space would silently corrupt `chown owner:group` commands.
        if let Some(ref owner) = self.owner
            && !is_valid_unix_username(owner)
        {
            return Err(ConfigError::Validation(format!(
                "files[].owner {:?} is invalid: must match [A-Za-z0-9._-]+ \
                 (max 32 chars, no leading dot)",
                owner
            ))
            .into());
        }
        if let Some(ref group) = self.group
            && !is_valid_unix_username(group)
        {
            return Err(ConfigError::Validation(format!(
                "files[].group {:?} is invalid: must match [A-Za-z0-9._-]+ \
                 (max 32 chars, no leading dot)",
                group
            ))
            .into());
        }
        Ok(())
    }
}

// Healthcheck config types

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerHealthcheck {
    #[serde(default = "default_timeout_60")]
    pub timeout: u64,
    #[serde(default = "default_interval_2")]
    pub interval: u64,
    #[serde(default)]
    pub service: Option<String>,
}

fn default_timeout_60() -> u64 {
    60
}
fn default_interval_2() -> u64 {
    2
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarHealthcheck {
    pub image: String,
    pub command: String,
    pub network: Option<String>,
    #[serde(default = "default_timeout_30")]
    pub timeout: u64,
    #[serde(default = "default_retries_1")]
    pub retries: u32,
    #[serde(default = "default_interval_2")]
    pub interval: u64,
    #[serde(default)]
    pub start_period: u64,
    #[serde(default)]
    pub service: Option<String>,
}

fn default_timeout_30() -> u64 {
    30
}
fn default_retries_1() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandHostHealthcheck {
    pub command: String,
    #[serde(default = "default_timeout_30")]
    pub timeout: u64,
    #[serde(default = "default_retries_1")]
    pub retries: u32,
    #[serde(default = "default_interval_2")]
    pub interval: u64,
    #[serde(default)]
    pub start_period: u64,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandContainerHealthcheck {
    pub command: String,
    #[serde(default = "default_timeout_30")]
    pub timeout: u64,
    #[serde(default = "default_retries_1")]
    pub retries: u32,
    #[serde(default = "default_interval_2")]
    pub interval: u64,
    #[serde(default)]
    pub start_period: u64,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum HealthcheckConfig {
    Docker(DockerHealthcheck),
    Sidecar(SidecarHealthcheck),
    CommandHost(CommandHostHealthcheck),
    CommandContainer(CommandContainerHealthcheck),
}

impl HealthcheckConfig {
    /// Return the per-entry `service` field, if set.
    pub fn service(&self) -> Option<&str> {
        match self {
            HealthcheckConfig::Docker(hc) => hc.service.as_deref(),
            HealthcheckConfig::Sidecar(hc) => hc.service.as_deref(),
            HealthcheckConfig::CommandHost(hc) => hc.service.as_deref(),
            HealthcheckConfig::CommandContainer(hc) => hc.service.as_deref(),
        }
    }

    /// Validate that timing fields are at least 1 (zero values cause busy-poll or instant-fail).
    pub fn validate(&self) -> Result<(), DeployError> {
        match self {
            HealthcheckConfig::Docker(hc) => {
                if hc.interval < 1 {
                    return Err(ConfigError::Validation(
                        "healthcheck.interval must be >= 1".into(),
                    )
                    .into());
                }
                if hc.timeout < 1 {
                    return Err(
                        ConfigError::Validation("healthcheck.timeout must be >= 1".into()).into(),
                    );
                }
            }
            HealthcheckConfig::Sidecar(hc) => {
                if hc.interval < 1 {
                    return Err(ConfigError::Validation(
                        "healthcheck.interval must be >= 1".into(),
                    )
                    .into());
                }
                if hc.timeout < 1 {
                    return Err(
                        ConfigError::Validation("healthcheck.timeout must be >= 1".into()).into(),
                    );
                }
                if hc.retries < 1 {
                    return Err(
                        ConfigError::Validation("healthcheck.retries must be >= 1".into()).into(),
                    );
                }
                // #232: start_period must be strictly less than timeout; otherwise the
                // deadline expires before the first probe can run.
                if hc.start_period >= hc.timeout {
                    return Err(ConfigError::Validation(format!(
                        "healthcheck start_period ({}s) must be less than timeout ({}s) \
                         — otherwise the deadline expires before the first probe.",
                        hc.start_period, hc.timeout
                    ))
                    .into());
                }
            }
            HealthcheckConfig::CommandHost(hc) => {
                if hc.interval < 1 {
                    return Err(ConfigError::Validation(
                        "healthcheck.interval must be >= 1".into(),
                    )
                    .into());
                }
                if hc.timeout < 1 {
                    return Err(
                        ConfigError::Validation("healthcheck.timeout must be >= 1".into()).into(),
                    );
                }
                if hc.retries < 1 {
                    return Err(
                        ConfigError::Validation("healthcheck.retries must be >= 1".into()).into(),
                    );
                }
                // #232: start_period must be strictly less than timeout; otherwise the
                // deadline expires before the first probe can run.
                if hc.start_period >= hc.timeout {
                    return Err(ConfigError::Validation(format!(
                        "healthcheck start_period ({}s) must be less than timeout ({}s) \
                         — otherwise the deadline expires before the first probe.",
                        hc.start_period, hc.timeout
                    ))
                    .into());
                }
            }
            HealthcheckConfig::CommandContainer(hc) => {
                if hc.interval < 1 {
                    return Err(ConfigError::Validation(
                        "healthcheck.interval must be >= 1".into(),
                    )
                    .into());
                }
                if hc.timeout < 1 {
                    return Err(
                        ConfigError::Validation("healthcheck.timeout must be >= 1".into()).into(),
                    );
                }
                if hc.retries < 1 {
                    return Err(
                        ConfigError::Validation("healthcheck.retries must be >= 1".into()).into(),
                    );
                }
                // #232: start_period must be strictly less than timeout; otherwise the
                // deadline expires before the first probe can run.
                if hc.start_period >= hc.timeout {
                    return Err(ConfigError::Validation(format!(
                        "healthcheck start_period ({}s) must be less than timeout ({}s) \
                         — otherwise the deadline expires before the first probe.",
                        hc.start_period, hc.timeout
                    ))
                    .into());
                }
                // command-container always requires a service (it must exec into one).
                if hc.service.is_none() {
                    return Err(ConfigError::Validation(
                        "healthcheck type 'command-container' requires a 'service' field \
                         (the compose service to exec the command in)"
                            .into(),
                    )
                    .into());
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZfsConfig {
    #[serde(default)]
    pub datasets: Vec<DatasetConfig>,
    #[serde(default)]
    pub snapshots: SnapshotRetentionConfig,
}

impl ZfsConfig {
    pub fn validate(&self) -> Result<(), DeployError> {
        for ds in &self.datasets {
            ds.validate()?;
        }
        self.snapshots.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BtrfsConfig {
    #[serde(default)]
    pub subvolumes: Vec<SubvolumeConfig>,
    #[serde(default)]
    pub snapshots: SnapshotRetentionConfig,
}

impl BtrfsConfig {
    pub fn validate(&self) -> Result<(), DeployError> {
        for sv in &self.subvolumes {
            sv.validate()?;
        }
        self.snapshots.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoriesConfig {
    #[serde(default)]
    pub paths: Vec<DirectoryConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub sync_only: bool,
    #[serde(default = "default_true")]
    pub pull: bool,
    pub path: String,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub services: Vec<String>,
    pub zfs: Option<ZfsConfig>,
    pub btrfs: Option<BtrfsConfig>,
    pub directories: Option<DirectoriesConfig>,
    #[serde(default)]
    pub files: Vec<FilePermissionConfig>,
    pub healthcheck: Option<HealthcheckConfig>,
    #[serde(default)]
    pub healthchecks: Option<Vec<HealthcheckConfig>>,
    /// Schema version for forward compatibility.  When `None`, a deprecation
    /// warning is emitted; when present must be `1` (future versions may add
    /// stricter checks).
    pub version: Option<u32>,
}

fn default_priority() -> i32 {
    1
}

impl ProjectConfig {
    pub fn from_file(path: &Path) -> Result<Self, DeployError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::NotFound(format!("{}: {e}", path.display())))?;
        let config: Self = serde_json::from_str(&content)
            .map_err(|e| ConfigError::Parse(format!("{} (in {})", e, path.display())))?;
        config
            .validate()
            .map_err(|e| annotate_validation_error(e, path))?;
        Ok(config)
    }

    /// Returns `true` when validation emits a deprecation warning (version absent).
    /// Callers may surface this to the user; `from_file` logs it to stderr.
    pub fn validate(&self) -> Result<(), DeployError> {
        // --- version ---
        match self.version {
            None => {
                crate::output::log_warn(
                    "deploy.json has no \"version\" field; consider adding \"version\": 1",
                );
            }
            Some(v) if v > MAX_SUPPORTED_VERSION => {
                return Err(ConfigError::Validation(format!(
                    "unsupported config version {v}: this binary supports up to version \
                     {MAX_SUPPORTED_VERSION}; upgrade homelab-deploy to use this config"
                ))
                .into());
            }
            Some(_) => {}
        }

        // --- priority ---
        if self.priority < 0 {
            return Err(ConfigError::Validation("priority must be non-negative".into()).into());
        }

        // --- path ---
        if self.path.is_empty() {
            return Err(ConfigError::Validation("path must not be empty".into()).into());
        }
        if !self.path.starts_with('/') {
            return Err(ConfigError::Validation(format!(
                "path {:?} must be an absolute path on the remote host (start with /)",
                self.path
            ))
            .into());
        }
        // Fix #229: reject `..` to prevent path traversal under sudo operations.
        if has_parent_dir_component(&self.path) {
            return Err(ConfigError::Validation(format!(
                "path {:?} must not contain '..' components",
                self.path
            ))
            .into());
        }

        // --- mutual exclusion of storage backends ---
        let backend_count = self.zfs.is_some() as u8
            + self.btrfs.is_some() as u8
            + self.directories.is_some() as u8;
        if backend_count > 1 {
            return Err(ConfigError::Validation(
                "specify only one of zfs/btrfs/directory storage backends".into(),
            )
            .into());
        }

        // --- zfs ---
        if let Some(ref zfs) = self.zfs {
            zfs.validate()?;
        }

        // --- btrfs ---
        if let Some(ref btrfs) = self.btrfs {
            btrfs.validate()?;
        }

        // --- directories ---
        if let Some(ref dirs) = self.directories {
            for d in &dirs.paths {
                d.validate()?;
            }
        }

        // --- files ---
        for f in &self.files {
            f.validate()?;
        }

        // --- healthcheck / healthchecks ---
        if self.healthcheck.is_some() && self.healthchecks.is_some() {
            return Err(ConfigError::Validation(
                "'healthcheck' and 'healthchecks' are mutually exclusive; use one or the other"
                    .into(),
            )
            .into());
        }
        if let Some(ref hc) = self.healthcheck {
            hc.validate()?;
        }
        if let Some(ref hcs) = self.healthchecks {
            for (i, hc) in hcs.iter().enumerate() {
                if hc.service().is_none() {
                    return Err(ConfigError::Validation(format!(
                        "healthchecks[{i}] must have a 'service' field when using the list form"
                    ))
                    .into());
                }
                hc.validate()?;
            }
        }

        Ok(())
    }

    pub fn get_default_ownership(&self) -> Result<(&str, &str), DeployError> {
        if let Some(ref zfs) = self.zfs
            && let Some(ds) = zfs.datasets.first()
        {
            return Ok((&ds.owner, &ds.group));
        }
        if let Some(ref btrfs) = self.btrfs
            && let Some(sv) = btrfs.subvolumes.first()
        {
            return Ok((&sv.owner, &sv.group));
        }
        if let Some(ref dirs) = self.directories
            && let Some(d) = dirs.paths.first()
        {
            return Ok((&d.owner, &d.group));
        }
        Err(ConfigError::Validation(
            "No storage configuration found. Configure zfs.datasets, btrfs.subvolumes, or directories.paths to specify ownership.".into()
        ).into())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn test_parse_basic_project_config() {
        let json = r#"{
            "enabled": true,
            "path": "/opt/homelab/deployments/test-app-basic",
            "directories": {
                "paths": [
                    { "path": "/opt/homelab/deployments/test-app-basic", "owner": "deploy", "group": "deploy" }
                ]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.enabled);
        assert_eq!(config.path, "/opt/homelab/deployments/test-app-basic");
        assert!(config.zfs.is_none());
        assert!(config.btrfs.is_none());
        assert!(config.directories.is_some());
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "deploy");
        assert_eq!(group, "deploy");
    }

    #[test]
    fn test_parse_docker_healthcheck() {
        let json = r#"{
            "enabled": true,
            "path": "/opt/test",
            "directories": { "paths": [{ "path": "/opt/test", "owner": "root", "group": "root" }] },
            "healthcheck": {
                "type": "docker",
                "timeout": 30,
                "interval": 2
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Docker(hc) => {
                assert_eq!(hc.timeout, 30);
                assert_eq!(hc.interval, 2);
            }
            _ => panic!("Expected Docker healthcheck"),
        }
    }

    #[test]
    fn test_parse_sidecar_healthcheck() {
        let json = r#"{
            "enabled": true,
            "path": "/tmp/test",
            "directories": { "paths": [{ "path": "/tmp/test", "owner": "deploy", "group": "deploy" }] },
            "healthcheck": {
                "type": "sidecar",
                "image": "curlimages/curl:8.11.0",
                "command": "curl -sf http://app:8080/health",
                "network": "app_default",
                "timeout": 30,
                "retries": 3,
                "interval": 2,
                "start_period": 5
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Sidecar(hc) => {
                assert_eq!(hc.image, "curlimages/curl:8.11.0");
                assert_eq!(hc.retries, 3);
                assert_eq!(hc.start_period, 5);
                assert_eq!(hc.network.as_deref(), Some("app_default"));
            }
            _ => panic!("Expected Sidecar healthcheck"),
        }
    }

    #[test]
    fn test_parse_command_host_healthcheck() {
        let json = r#"{
            "enabled": true,
            "path": "/opt/test",
            "directories": { "paths": [{ "path": "/opt/test", "owner": "deploy", "group": "deploy" }] },
            "healthcheck": {
                "type": "command-host",
                "command": "curl -sf http://localhost:8082/",
                "timeout": 30
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::CommandHost(hc) => {
                assert_eq!(hc.command, "curl -sf http://localhost:8082/");
                assert_eq!(hc.timeout, 30);
                assert_eq!(hc.retries, 1); // default
            }
            _ => panic!("Expected CommandHost healthcheck"),
        }
    }

    #[test]
    fn test_parse_zfs_config() {
        let json = r#"{
            "enabled": true,
            "pull": false,
            "path": "/testpool/zfs-webapp",
            "priority": 1,
            "zfs": {
                "datasets": [
                    {
                        "name": "testpool/zfs-webapp",
                        "mountpoint": "/testpool/zfs-webapp",
                        "owner": "deploy",
                        "group": "deploy",
                        "properties": { "compression": "lz4" }
                    },
                    {
                        "name": "testpool/zfs-webapp/redis-data",
                        "mountpoint": "/testpool/zfs-webapp/redis-data",
                        "owner": "999",
                        "group": "999",
                        "properties": { "compression": "lz4", "recordsize": "16K" }
                    }
                ],
                "snapshots": { "keep": 3, "prefix": "deploy" }
            },
            "healthcheck": { "type": "docker", "timeout": 15, "interval": 1 }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let zfs = config.zfs.as_ref().unwrap();
        assert_eq!(zfs.datasets.len(), 2);
        assert_eq!(zfs.datasets[0].name, "testpool/zfs-webapp");
        assert_eq!(zfs.datasets[1].properties["recordsize"], "16K");
        assert_eq!(zfs.snapshots.keep, 3);
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "deploy");
        assert_eq!(group, "deploy");
    }

    #[test]
    fn test_parse_btrfs_config() {
        let json = r#"{
            "enabled": true,
            "pull": false,
            "path": "/testbtrfs/btrfs-webapp",
            "btrfs": {
                "subvolumes": [
                    { "path": "/testbtrfs/btrfs-webapp", "owner": "deploy", "group": "deploy" },
                    { "path": "/testbtrfs/btrfs-webapp/redis-data", "owner": "999", "group": "999" }
                ],
                "snapshots": { "keep": 3, "prefix": "deploy" }
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let btrfs = config.btrfs.as_ref().unwrap();
        assert_eq!(btrfs.subvolumes.len(), 2);
        assert_eq!(btrfs.snapshots.keep, 3);
    }

    #[test]
    fn test_parse_node_config() {
        let json = r#"{ "host": "test-node", "user": "deploy", "port": 22 }"#;
        let config: NodeConfig = serde_json::from_str(json).unwrap();
        assert!(config.enabled);
        assert_eq!(config.host, "test-node");
        assert_eq!(config.user, "deploy");
        assert_eq!(config.port, 22);
    }

    #[test]
    fn test_parse_disabled_project() {
        let json = r#"{
            "enabled": false,
            "path": "/opt/homelab/deployments/test-app-disabled",
            "directories": {
                "paths": [{ "path": "/opt/homelab/deployments/test-app-disabled", "owner": "deploy", "group": "deploy" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(!config.enabled);
    }

    #[test]
    fn test_default_snapshot_config() {
        let config = SnapshotRetentionConfig::default();
        assert_eq!(config.keep, 5);
        assert_eq!(config.prefix, "deploy");
    }

    #[test]
    fn test_global_config_default() {
        let json = r#"{}"#;
        let config: GlobalConfig = serde_json::from_str(json).unwrap();
        assert!(config.snapshots.is_none());
    }

    #[test]
    fn test_global_config_with_snapshots() {
        let json = r#"{ "snapshots": { "keep": 10, "prefix": "auto" } }"#;
        let config: GlobalConfig = serde_json::from_str(json).unwrap();
        let snap = config.snapshots.unwrap();
        assert_eq!(snap.keep, 10);
        assert_eq!(snap.prefix, "auto");
    }

    #[test]
    fn test_parse_fixture_files() {
        // Parse real fixture files to verify compatibility
        let fixtures = [
            "tests/fixtures/nodes/test-node/test-app-basic/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-broken/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-disabled/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-healthcheck-ssh/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-healthcheck/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-priority/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-with-env/deploy.json",
        ];

        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for fixture in &fixtures {
            let path = base.join(fixture);
            if path.exists() {
                let content = std::fs::read_to_string(&path).unwrap();
                let _config: ProjectConfig = serde_json::from_str(&content)
                    .unwrap_or_else(|e| panic!("Failed to parse {fixture}: {e}"));
            }
        }
    }

    #[test]
    fn test_parse_node_fixture() {
        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let path = base.join("tests/fixtures/nodes/test-node/deploy.json");
        if path.exists() {
            let content = std::fs::read_to_string(&path).unwrap();
            let _config: NodeConfig = serde_json::from_str(&content).unwrap();
        }
    }

    #[test]
    fn test_file_permission_config() {
        let json = r#"{
            "enabled": true,
            "path": "/opt/test",
            "directories": { "paths": [{ "path": "/opt/test", "owner": "root", "group": "root" }] },
            "files": [
                { "path": "docker-compose.yml", "mode": "644" },
                { "path": "secrets/db.env", "owner": "app", "group": "app", "mode": "600" }
            ]
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.files.len(), 2);
        assert_eq!(config.files[0].path, "docker-compose.yml");
        assert_eq!(config.files[0].mode.as_deref(), Some("644"));
        assert!(config.files[0].owner.is_none());
        assert_eq!(config.files[1].owner.as_deref(), Some("app"));
    }

    #[test]
    fn test_project_config_defaults() {
        let json = r#"{
            "path": "/opt/test",
            "directories": { "paths": [{ "path": "/opt/test", "owner": "root", "group": "root" }] }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.enabled);
        assert!(!config.sync_only);
        assert!(config.pull);
        assert_eq!(config.priority, 1);
        assert!(config.services.is_empty());
        assert!(config.files.is_empty());
        assert!(config.healthcheck.is_none());
        assert!(config.healthchecks.is_none());
    }

    // --- Priority validation ---

    #[test]
    fn test_priority_zero_is_valid() {
        let json = r#"{ "path": "/opt/test", "priority": 0 }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_priority_negative_is_invalid() {
        let json = r#"{ "path": "/opt/test", "priority": -1 }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_priority_large_positive_is_valid() {
        let json = r#"{ "path": "/opt/test", "priority": 1000 }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_ok());
    }

    // --- get_default_ownership ---

    #[test]
    fn test_ownership_from_zfs() {
        let json = r#"{
            "path": "/pool/app",
            "zfs": {
                "datasets": [{ "name": "pool/app", "mountpoint": "/pool/app", "owner": "zfsuser", "group": "zfsgrp" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "zfsuser");
        assert_eq!(group, "zfsgrp");
    }

    #[test]
    fn test_ownership_from_btrfs() {
        let json = r#"{
            "path": "/btrfs/app",
            "btrfs": {
                "subvolumes": [{ "path": "/btrfs/app", "owner": "btrfsuser", "group": "btrfsgrp" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "btrfsuser");
        assert_eq!(group, "btrfsgrp");
    }

    #[test]
    fn test_ownership_from_directories() {
        let json = r#"{
            "path": "/opt/app",
            "directories": {
                "paths": [{ "path": "/opt/app", "owner": "diruser", "group": "dirgrp" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "diruser");
        assert_eq!(group, "dirgrp");
    }

    #[test]
    fn test_ownership_no_storage_returns_err() {
        let json = r#"{ "path": "/opt/app" }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.get_default_ownership().is_err());
    }

    #[test]
    fn test_ownership_zfs_takes_precedence_over_btrfs() {
        let json = r#"{
            "path": "/pool/app",
            "zfs": {
                "datasets": [{ "name": "pool/app", "mountpoint": "/pool/app", "owner": "zfsuser", "group": "zfsgrp" }]
            },
            "btrfs": {
                "subvolumes": [{ "path": "/btrfs/app", "owner": "btrfsuser", "group": "btrfsgrp" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let (owner, group) = config.get_default_ownership().unwrap();
        assert_eq!(owner, "zfsuser");
        assert_eq!(group, "zfsgrp");
    }

    // --- SnapshotRetentionConfig validation ---

    #[test]
    fn test_snapshot_keep_zero_fails_validation() {
        let config = SnapshotRetentionConfig {
            keep: 0,
            prefix: "deploy".to_string(),
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_snapshot_keep_one_passes_validation() {
        let config = SnapshotRetentionConfig {
            keep: 1,
            prefix: "deploy".to_string(),
        };
        assert!(config.validate().is_ok());
    }

    // --- Healthcheck discriminator ---

    #[test]
    fn test_healthcheck_discriminator_docker() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "docker", "timeout": 10, "interval": 1 }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Docker(hc) => {
                assert_eq!(hc.timeout, 10);
                assert_eq!(hc.interval, 1);
            }
            _ => panic!("Expected Docker variant"),
        }
    }

    #[test]
    fn test_healthcheck_discriminator_sidecar() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": {
                "type": "sidecar",
                "image": "alpine:latest",
                "command": "wget -q http://localhost/health"
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::Sidecar(hc) => {
                assert_eq!(hc.image, "alpine:latest");
                assert_eq!(hc.command, "wget -q http://localhost/health");
            }
            _ => panic!("Expected Sidecar variant"),
        }
    }

    #[test]
    fn test_healthcheck_discriminator_command_host() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "command-host", "command": "systemctl is-active myapp" }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::CommandHost(hc) => {
                assert_eq!(hc.command, "systemctl is-active myapp");
            }
            _ => panic!("Expected CommandHost variant"),
        }
    }

    #[test]
    fn test_healthcheck_discriminator_command_container() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "command-container", "command": "wget -q http://localhost/health", "service": "app" }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::CommandContainer(hc) => {
                assert_eq!(hc.command, "wget -q http://localhost/health");
                assert_eq!(hc.service.as_deref(), Some("app"));
            }
            _ => panic!("Expected CommandContainer variant"),
        }
    }

    // --- NodeConfig ---

    #[test]
    fn test_node_config_default_port() {
        let json = r#"{ "host": "myhost", "user": "admin" }"#;
        let config: NodeConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.port, 22);
    }

    #[test]
    fn test_node_config_disabled() {
        let json = r#"{ "host": "myhost", "user": "admin", "enabled": false }"#;
        let config: NodeConfig = serde_json::from_str(json).unwrap();
        assert!(!config.enabled);
    }

    #[test]
    fn test_node_config_with_snapshots() {
        let json = r#"{
            "host": "myhost",
            "user": "admin",
            "snapshots": { "keep": 7, "prefix": "weekly" }
        }"#;
        let config: NodeConfig = serde_json::from_str(json).unwrap();
        let snap = config.snapshots.as_ref().unwrap();
        assert_eq!(snap.keep, 7);
        assert_eq!(snap.prefix, "weekly");
    }

    // --- ProjectConfig ---

    #[test]
    fn test_project_config_services_list() {
        let json = r#"{
            "path": "/opt/test",
            "services": ["web", "worker"]
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.services, vec!["web", "worker"]);
    }

    #[test]
    fn test_project_config_sync_only() {
        let json = r#"{ "path": "/opt/test", "sync_only": true }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.sync_only);
    }

    #[test]
    fn test_project_config_pull_false() {
        let json = r#"{ "path": "/opt/test", "pull": false }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(!config.pull);
    }

    #[test]
    fn test_command_container_healthcheck_defaults() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "command-container", "command": "ping", "service": "app" }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        match config.healthcheck.as_ref().unwrap() {
            HealthcheckConfig::CommandContainer(hc) => {
                assert_eq!(hc.retries, 1);
                assert_eq!(hc.interval, 2);
                assert_eq!(hc.start_period, 0);
                assert_eq!(hc.service.as_deref(), Some("app"));
            }
            _ => panic!("Expected CommandContainer variant"),
        }
    }

    // =====================================================================
    // Fix: config validation enforcement
    // =====================================================================

    // --- NodeConfig::validate ---

    #[test]
    fn test_node_validate_empty_host_is_invalid() {
        let config: NodeConfig = serde_json::from_str(r#"{"host":"","user":"deploy"}"#).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("host"), "error should mention 'host': {err}");
    }

    #[test]
    fn test_node_validate_empty_user_is_invalid() {
        let config: NodeConfig = serde_json::from_str(r#"{"host":"myhost","user":""}"#).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("user"), "error should mention 'user': {err}");
    }

    #[test]
    fn test_node_validate_port_zero_is_invalid() {
        let config: NodeConfig =
            serde_json::from_str(r#"{"host":"myhost","user":"deploy","port":0}"#).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("port"), "error should mention 'port': {err}");
    }

    #[test]
    fn test_node_validate_valid_config_passes() {
        let config: NodeConfig =
            serde_json::from_str(r#"{"host":"myhost","user":"deploy","port":22}"#).unwrap();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_node_validate_invalid_snapshot_prefix_propagates() {
        let config: NodeConfig = serde_json::from_str(
            r#"{"host":"myhost","user":"deploy","snapshots":{"keep":3,"prefix":"bad prefix!"}}"#,
        )
        .unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("prefix"),
            "error should mention 'prefix': {err}"
        );
    }

    // --- ProjectConfig::validate – path ---

    #[test]
    fn test_project_validate_empty_path_is_invalid() {
        let config: ProjectConfig = serde_json::from_str(r#"{"path":""}"#).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
    }

    #[test]
    fn test_project_validate_relative_path_is_invalid() {
        let config: ProjectConfig = serde_json::from_str(r#"{"path":"opt/test"}"#).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
    }

    #[test]
    fn test_project_validate_absolute_path_is_valid() {
        let config: ProjectConfig = serde_json::from_str(r#"{"path":"/opt/test"}"#).unwrap();
        assert!(config.validate().is_ok());
    }

    // --- ProjectConfig::validate – dual-backend rejection ---

    #[test]
    fn test_project_validate_zfs_and_btrfs_is_invalid() {
        let json = r#"{
            "path": "/pool/app",
            "zfs": { "datasets": [{ "name": "pool/app", "mountpoint": "/pool/app" }] },
            "btrfs": { "subvolumes": [{ "path": "/btrfs/app" }] }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("zfs") || err.contains("btrfs") || err.contains("backend"),
            "error should mention storage backends: {err}"
        );
    }

    #[test]
    fn test_project_validate_zfs_and_directories_is_invalid() {
        let json = r#"{
            "path": "/pool/app",
            "zfs": { "datasets": [{ "name": "pool/app", "mountpoint": "/pool/app" }] },
            "directories": { "paths": [{ "path": "/opt/app" }] }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("backend") || err.contains("zfs") || err.contains("directories"),
            "error should mention storage backends: {err}"
        );
    }

    // --- DatasetConfig::validate ---

    #[test]
    fn test_dataset_validate_empty_name_is_invalid() {
        let ds = DatasetConfig {
            name: String::new(),
            mountpoint: "/pool/app".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(err.contains("name"), "error should mention 'name': {err}");
    }

    #[test]
    fn test_dataset_validate_name_with_special_chars_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app with spaces".into(),
            mountpoint: "/pool/app".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(err.contains("name"), "error should mention 'name': {err}");
    }

    #[test]
    fn test_dataset_validate_valid_name_passes() {
        let ds = DatasetConfig {
            name: "testpool/my-app_data.01".into(),
            mountpoint: "/testpool/my-app_data.01".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        assert!(ds.validate().is_ok());
    }

    // --- is_valid_zfs_name: component-wise, not a flat charset test --------

    /// F4, the pure-diagnostics half. Each of these passed the old flat
    /// character-set test and then died at deploy time in `DatasetName::parse`
    /// with an `FsError::Parse` naming neither the file nor the field. They
    /// fail closed either way — all that changes is which error the operator
    /// sees, which the second assertion pins down.
    #[test]
    fn test_dataset_name_shapes_that_die_later_are_refused_at_config_time() {
        for name in [
            "-rf",       // a leading '-' reads as a flag to `zfs`
            "tank/-rf",  // ...at any depth
            "/tank/app", // a leading separator: a `DatasetName` is relative
            "",          // empty
        ] {
            let ds = DatasetConfig {
                name: name.into(),
                mountpoint: "/tank/app".into(),
                owner: "root".into(),
                group: "root".into(),
                properties: Default::default(),
            };
            let err = ds.validate().unwrap_err().to_string();
            assert!(
                err.contains("datasets[].name"),
                "{name:?} must be refused by a message naming the field, got: {err}"
            );
            assert!(
                hlctrl_core::fs::path::DatasetName::parse(name).is_err(),
                "{name:?} is supposed to be a diagnostics-only case: the later parse \
                 must refuse it too"
            );
        }
    }

    /// The other half of F4, and the honest place to say so: these two shapes
    /// are a small *behaviour* change, not just a better message.
    ///
    /// `DatasetName::parse` normalises empty components away, so it accepts
    /// `tank/app/` and `tank//app` as `tank/app` and the guard check passes —
    /// contrary to the report, they do *not* fail closed there. But the guard
    /// is not what the command carries: `ZfsManager` passes the raw
    /// `datasets[].name` string to `zfs create` / `zfs snapshot`, where
    /// neither shape is a valid name. So such a config never deployed; it
    /// failed at the node with a `zfs` error rather than at load with a config
    /// one. Refusing it here is a deliberate tightening. No fixture uses
    /// either shape.
    #[test]
    fn test_dataset_names_with_empty_components_are_now_refused_at_config_time() {
        for name in ["tank/app/", "tank//app"] {
            let ds = DatasetConfig {
                name: name.into(),
                mountpoint: "/tank/app".into(),
                owner: "root".into(),
                group: "root".into(),
                properties: Default::default(),
            };
            let err = ds.validate().unwrap_err().to_string();
            assert!(
                err.contains("datasets[].name"),
                "{name:?} must be refused by a message naming the field, got: {err}"
            );
            // Documenting the asymmetry that makes this a tightening rather
            // than a diagnostics change.
            assert!(
                hlctrl_core::fs::path::DatasetName::parse(name).is_ok(),
                "{name:?} is expected to normalise cleanly — that is exactly why the \
                 config check has to catch it"
            );
        }
    }

    /// The shapes that were already fine must stay fine — the check got
    /// structural, not narrower in character set.
    #[test]
    fn test_ordinary_dataset_names_still_pass() {
        for name in [
            "testpool",
            "testpool/zfs-basic",
            "testpool/testapp-data",
            "fast/docker/data/hl-ctrl",
            "tank/my-app_data.01",
        ] {
            let ds = DatasetConfig {
                name: name.into(),
                mountpoint: "/tank/app".into(),
                owner: "root".into(),
                group: "root".into(),
                properties: Default::default(),
            };
            assert!(ds.validate().is_ok(), "{name:?} should validate");
        }
    }

    // --- glob metacharacters in path-shaped fields ------------------------

    /// F1, defence in depth. `project_guard` reads these values literally, so
    /// a `*` no longer widens anything — but an operator who wrote one meant a
    /// wildcard, and without this they would get a guard entry for a directory
    /// named `**` plus a deploy-time denial that never says why.
    #[test]
    fn test_glob_metacharacters_are_refused_in_path_shaped_fields() {
        for value in ["/**", "/*", "/tank/*", "/tank/a?b", "/tank/[ab]"] {
            let ds = DatasetConfig {
                name: "tank/app".into(),
                mountpoint: value.into(),
                owner: "root".into(),
                group: "root".into(),
                properties: Default::default(),
            };
            let err = ds.validate().unwrap_err().to_string();
            assert!(
                err.contains("datasets[].mountpoint") && err.contains("glob metacharacter"),
                "mountpoint {value:?}: {err}"
            );

            let sv = SubvolumeConfig {
                path: value.into(),
                owner: "root".into(),
                group: "root".into(),
            };
            let err = sv.validate().unwrap_err().to_string();
            assert!(
                err.contains("subvolumes[].path") && err.contains("glob metacharacter"),
                "subvolume {value:?}: {err}"
            );

            let dir = DirectoryConfig {
                path: value.into(),
                owner: "root".into(),
                group: "root".into(),
                mode: "755".into(),
            };
            let err = dir.validate().unwrap_err().to_string();
            assert!(
                err.contains("directories[].path") && err.contains("glob metacharacter"),
                "directory {value:?}: {err}"
            );
        }
    }

    /// The two-dataset `deploy.json` from the escalation report. It used to
    /// pass `validate()` and then hand the run `sudo chown 'root:root' '/etc'`
    /// by way of the `/**` sibling. It is now refused at load, naming the
    /// field that is wrong.
    #[test]
    fn test_the_glob_mountpoint_escalation_config_no_longer_loads() {
        let json = r#"{
            "path": "/srv/app",
            "zfs": {"datasets": [
              {"name": "tank/app",  "mountpoint": "/**",  "owner": "root", "group": "root"},
              {"name": "tank/app2", "mountpoint": "/etc", "owner": "root", "group": "root"}]}
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).expect("shape is valid JSON");
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("datasets[].mountpoint") && err.contains("\"/**\""),
            "the error must name the offending field and value: {err}"
        );
    }

    /// Ordinary paths — including every shape the integration fixtures use —
    /// are untouched.
    #[test]
    fn test_ordinary_paths_are_unaffected_by_the_metacharacter_check() {
        for value in [
            "/testpool/zfs-basic",
            "/tmp/test-deploy/dir-webapp",
            "/root/abort-test-project-a",
            "/testbtrfs/btrfs-webapp/redis-data",
            "/opt/my-app_1.0",
        ] {
            let dir = DirectoryConfig {
                path: value.into(),
                owner: "root".into(),
                group: "root".into(),
                mode: "755".into(),
            };
            assert!(dir.validate().is_ok(), "{value:?} should validate");
        }
    }

    #[test]
    fn test_dataset_validate_empty_mountpoint_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: String::new(),
            owner: "root".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(
            err.contains("mountpoint"),
            "error should mention 'mountpoint': {err}"
        );
    }

    #[test]
    fn test_dataset_validate_relative_mountpoint_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "pool/app".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(
            err.contains("mountpoint"),
            "error should mention 'mountpoint': {err}"
        );
    }

    // --- SnapshotRetentionConfig::validate – prefix ---

    #[test]
    fn test_snapshot_prefix_with_spaces_is_invalid() {
        let config = SnapshotRetentionConfig {
            keep: 5,
            prefix: "bad prefix".to_string(),
        };
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("prefix"),
            "error should mention 'prefix': {err}"
        );
    }

    #[test]
    fn test_snapshot_prefix_with_slash_is_invalid() {
        let config = SnapshotRetentionConfig {
            keep: 5,
            prefix: "bad/prefix".to_string(),
        };
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("prefix"),
            "error should mention 'prefix': {err}"
        );
    }

    #[test]
    fn test_snapshot_prefix_valid_chars_pass() {
        let config = SnapshotRetentionConfig {
            keep: 5,
            prefix: "weekly-auto_2024.12".to_string(),
        };
        assert!(config.validate().is_ok());
    }

    // --- DirectoryConfig::validate ---

    #[test]
    fn test_directory_validate_bad_mode_is_invalid() {
        let d = DirectoryConfig {
            path: "/opt/app".into(),
            owner: "root".into(),
            group: "root".into(),
            mode: "999".into(), // 9 is not octal
        };
        let err = d.validate().unwrap_err().to_string();
        assert!(err.contains("mode"), "error should mention 'mode': {err}");
    }

    #[test]
    fn test_directory_validate_mode_too_short_is_invalid() {
        let d = DirectoryConfig {
            path: "/opt/app".into(),
            owner: "root".into(),
            group: "root".into(),
            mode: "75".into(),
        };
        let err = d.validate().unwrap_err().to_string();
        assert!(err.contains("mode"), "error should mention 'mode': {err}");
    }

    #[test]
    fn test_directory_validate_valid_mode_passes() {
        let d = DirectoryConfig {
            path: "/opt/app".into(),
            owner: "root".into(),
            group: "root".into(),
            mode: "0755".into(),
        };
        assert!(d.validate().is_ok());
    }

    // --- FilePermissionConfig::validate ---

    #[test]
    fn test_file_permission_absolute_path_is_invalid() {
        let f = FilePermissionConfig {
            path: "/absolute/path".into(),
            owner: None,
            group: None,
            mode: None,
        };
        let err = f.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
    }

    #[test]
    fn test_file_permission_relative_path_is_valid() {
        let f = FilePermissionConfig {
            path: "docker-compose.yml".into(),
            owner: None,
            group: None,
            mode: None,
        };
        assert!(f.validate().is_ok());
    }

    #[test]
    fn test_file_permission_bad_mode_is_invalid() {
        let f = FilePermissionConfig {
            path: "config.yml".into(),
            owner: None,
            group: None,
            mode: Some("8xx".into()),
        };
        let err = f.validate().unwrap_err().to_string();
        assert!(err.contains("mode"), "error should mention 'mode': {err}");
    }

    #[test]
    fn test_file_permission_valid_mode_passes() {
        let f = FilePermissionConfig {
            path: "secrets/db.env".into(),
            owner: None,
            group: None,
            mode: Some("600".into()),
        };
        assert!(f.validate().is_ok());
    }

    // #81 — empty path in FilePermissionConfig must be rejected
    #[test]
    fn test_file_permission_empty_path_is_invalid() {
        let f = FilePermissionConfig {
            path: String::new(),
            owner: None,
            group: None,
            mode: None,
        };
        let err = f.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
    }

    #[test]
    fn test_file_permission_empty_path_rejected_via_project_validate() {
        let json = r#"{
            "path": "/opt/test",
            "directories": { "paths": [{ "path": "/opt/test", "owner": "root", "group": "root" }] },
            "files": [{ "path": "" }]
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("path"),
            "empty files[].path should be rejected with path mention: {err}"
        );
    }

    // #171 — dot-dot path traversal in FilePermissionConfig must be rejected
    #[test]
    fn test_file_permission_leading_dotdot_is_invalid() {
        let f = FilePermissionConfig {
            path: "../foo".into(),
            owner: None,
            group: None,
            mode: None,
        };
        let err = f.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
        assert!(err.contains(".."), "error should mention '..': {err}");
    }

    #[test]
    fn test_file_permission_mid_dotdot_is_invalid() {
        let f = FilePermissionConfig {
            path: "a/../../etc/passwd".into(),
            owner: None,
            group: None,
            mode: None,
        };
        let err = f.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
        assert!(err.contains(".."), "error should mention '..': {err}");
    }

    #[test]
    fn test_file_permission_trailing_dotdot_is_invalid() {
        let f = FilePermissionConfig {
            path: "./..".into(),
            owner: None,
            group: None,
            mode: None,
        };
        let err = f.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
        assert!(err.contains(".."), "error should mention '..': {err}");
    }

    #[test]
    fn test_file_permission_valid_nested_path_passes() {
        let f = FilePermissionConfig {
            path: "a/b/c.txt".into(),
            owner: None,
            group: None,
            mode: None,
        };
        assert!(f.validate().is_ok());
    }

    #[test]
    fn test_file_permission_etc_relative_path_passes() {
        let f = FilePermissionConfig {
            path: "etc/myapp.conf".into(),
            owner: None,
            group: None,
            mode: None,
        };
        assert!(f.validate().is_ok());
    }

    // --- version field ---

    #[test]
    fn test_project_version_1_parses_and_validates() {
        let json = r#"{ "path": "/opt/test", "version": 1 }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.version, Some(1));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_project_version_absent_still_validates_ok() {
        // version is optional; absence is a deprecation warning, not an error
        let json = r#"{ "path": "/opt/test" }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.version.is_none());
        assert!(config.validate().is_ok());
    }

    // #82 — future/unknown version must be rejected
    #[test]
    fn test_project_version_99_is_rejected() {
        let json = r#"{ "path": "/opt/test", "version": 99 }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("unsupported") || err.contains("version"),
            "error should mention unsupported version: {err}"
        );
        assert!(
            err.contains("99"),
            "error should mention the bad version number 99: {err}"
        );
    }

    #[test]
    fn test_project_version_2_is_rejected() {
        let config: ProjectConfig =
            serde_json::from_str(r#"{"path": "/opt/test", "version": 2}"#).unwrap();
        assert!(
            config.validate().is_err(),
            "version 2 should be rejected when MAX_SUPPORTED_VERSION is 1"
        );
    }

    #[test]
    fn test_project_version_99_rejected_via_from_file() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"{{"path": "/opt/test", "version": 99}}"#).unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("unsupported") || err.contains("version"),
            "from_file error should mention unsupported version: {err}"
        );
        assert!(
            err.contains("99"),
            "from_file error should mention the bad version number: {err}"
        );
    }

    // --- validate() called from from_file includes file path in error ---

    #[test]
    fn test_project_from_file_error_contains_path() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"{{"path":"relative/no-slash"}}"#).unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "error should contain file path: {err}"
        );
    }

    #[test]
    fn test_node_from_file_error_contains_path() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"{{"host":"","user":"deploy"}}"#).unwrap();
        let err = NodeConfig::from_file(tmp.path()).unwrap_err().to_string();
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "error should contain file path: {err}"
        );
    }

    // --- validate fixture files via validate() (not from_file) ---

    #[test]
    fn test_validate_fixture_project_configs() {
        let fixtures = [
            "tests/fixtures/nodes/test-node/test-app-basic/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-broken/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-disabled/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-healthcheck-ssh/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-healthcheck/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-priority/deploy.json",
            "tests/fixtures/nodes/test-node/test-app-with-env/deploy.json",
        ];

        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        for fixture in &fixtures {
            let path = base.join(fixture);
            if path.exists() {
                let config = ProjectConfig::from_file(&path)
                    .unwrap_or_else(|e| panic!("Fixture {fixture} failed validation: {e}"));
                let _ = config;
            }
        }
    }

    #[test]
    fn test_validate_fixture_node_config() {
        let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let path = base.join("tests/fixtures/nodes/test-node/deploy.json");
        if path.exists() {
            NodeConfig::from_file(&path)
                .unwrap_or_else(|e| panic!("Node fixture failed validation: {e}"));
        }
    }

    // =====================================================================
    // Unit-test gap closure: config validation and env merging (#30, #37)
    // =====================================================================

    // 1. Missing required `path` field produces a clear error naming "path" and the file path.
    #[test]
    fn test_project_missing_required_path_field_clear_error() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        // `path` is a required (non-optional) String field; omitting it yields
        // a serde parse error that must name the missing field.
        write!(tmp, r#"{{"enabled": true}}"#).unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.to_lowercase().contains("path"),
            "error should name the missing 'path' field: {err}"
        );
        assert!(
            err.to_lowercase().contains("parse") || err.to_lowercase().contains("missing"),
            "error should indicate a parse/missing-field problem: {err}"
        );
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "parse error should contain file path (#54): {err}"
        );
    }

    // 2. ZFS datasets[0] missing `name` field → parse error that names the field
    #[test]
    fn test_project_zfs_missing_pool_clear_error() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"{{
                "path": "/pool/app",
                "zfs": {{
                    "datasets": [{{ "mountpoint": "/pool/app" }}]
                }}
            }}"#
        )
        .unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.to_lowercase().contains("name"),
            "error should name the missing 'name' field: {err}"
        );
    }

    // 3. NodeConfig with empty `host` via from_file → validation error names "host"
    #[test]
    fn test_node_missing_host_clear_error() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"{{"host": "", "user": "deploy"}}"#).unwrap();
        let err = NodeConfig::from_file(tmp.path()).unwrap_err().to_string();
        assert!(
            err.to_lowercase().contains("host"),
            "error should name the 'host' field: {err}"
        );
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "error should include the file path: {err}"
        );
    }

    // 4. Dataset names with spaces and glob characters fail with helpful messages
    #[test]
    fn test_dataset_invalid_name_chars() {
        let space_ds = DatasetConfig {
            name: "pool/with spaces".into(),
            mountpoint: "/pool/app".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = space_ds.validate().unwrap_err().to_string();
        assert!(
            err.to_lowercase().contains("name"),
            "space error should mention 'name': {err}"
        );
        assert!(
            err.contains("pool/with spaces"),
            "space error should quote the invalid value: {err}"
        );

        let glob_ds = DatasetConfig {
            name: "pool/with*glob".into(),
            mountpoint: "/pool/app".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = glob_ds.validate().unwrap_err().to_string();
        assert!(
            err.to_lowercase().contains("name"),
            "glob error should mention 'name': {err}"
        );
        assert!(
            err.contains("pool/with*glob"),
            "glob error should quote the invalid value: {err}"
        );
    }

    // 5. keep: 0 is rejected both via direct validate() and via from_file
    #[test]
    fn test_snapshot_keep_zero_rejected() {
        // via direct validate()
        let config = SnapshotRetentionConfig {
            keep: 0,
            prefix: "deploy".to_string(),
        };
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("keep") || err.contains("0"),
            "error should mention keep=0: {err}"
        );

        // via from_file – embedded in a ZFS project config
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"{{
                "path": "/pool/app",
                "zfs": {{
                    "datasets": [{{"name": "pool/app", "mountpoint": "/pool/app"}}],
                    "snapshots": {{"keep": 0, "prefix": "deploy"}}
                }}
            }}"#
        )
        .unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("keep") || err.contains("0"),
            "from_file error should mention keep=0: {err}"
        );
    }

    // 6. DirectoryConfig mode validation: invalid values fail, valid values pass
    #[test]
    fn test_directory_invalid_mode_rejected() {
        let invalid_modes = ["rwx", "9999", "abc"];
        for bad in &invalid_modes {
            let d = DirectoryConfig {
                path: "/opt/app".into(),
                owner: "root".into(),
                group: "root".into(),
                mode: (*bad).into(),
            };
            let result = d.validate();
            assert!(
                result.is_err(),
                "mode {bad:?} should fail validation but passed"
            );
            let err = result.unwrap_err().to_string();
            assert!(
                err.to_lowercase().contains("mode"),
                "error for {bad:?} should mention 'mode': {err}"
            );
        }

        let valid_modes = ["755", "0644"];
        for good in &valid_modes {
            let d = DirectoryConfig {
                path: "/opt/app".into(),
                owner: "root".into(),
                group: "root".into(),
                mode: (*good).into(),
            };
            assert!(d.validate().is_ok(), "mode {good:?} should be valid");
        }
    }

    // 7. Config with both `zfs` and `btrfs` blocks is rejected with conflict error
    #[test]
    fn test_project_both_zfs_and_btrfs_rejected() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"{{
                "path": "/pool/app",
                "version": 1,
                "zfs": {{
                    "datasets": [{{"name": "pool/app", "mountpoint": "/pool/app"}}]
                }},
                "btrfs": {{
                    "subvolumes": [{{"path": "/btrfs/app"}}]
                }}
            }}"#
        )
        .unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        // The conflict-detection error from #30 says "specify only one of zfs/btrfs/directory"
        assert!(
            err.contains("one of")
                || err.contains("backend")
                || err.contains("zfs")
                || err.contains("btrfs"),
            "error should name the conflicting backends: {err}"
        );
    }

    // 8. `version` field: absent → warning emitted but no error; present → no warning
    //
    // Stderr capture is not reliable in parallel unit tests.  We instead verify
    // the observable contract: validate() returns Ok in both cases, and the
    // `version` field is correctly deserialized as Some(1) / None.
    #[test]
    fn test_project_version_field_optional_with_warning() {
        // Without version: parses fine, version is None, validate() succeeds
        let no_ver: ProjectConfig = serde_json::from_str(r#"{"path": "/opt/test"}"#).unwrap();
        assert!(
            no_ver.version.is_none(),
            "version should be None when absent"
        );
        assert!(
            no_ver.validate().is_ok(),
            "missing version should not cause an error"
        );

        // With version: 1 — parses fine, version is Some(1), validate() succeeds
        let with_ver: ProjectConfig =
            serde_json::from_str(r#"{"path": "/opt/test", "version": 1}"#).unwrap();
        assert_eq!(
            with_ver.version,
            Some(1),
            "version should be Some(1) when present"
        );
        assert!(
            with_ver.validate().is_ok(),
            "version: 1 should not cause an error"
        );
    }

    // =====================================================================
    // #52 — GlobalConfig::from_file calls validate()
    // =====================================================================

    #[test]
    fn test_global_config_validate_keep_zero_fails() {
        // snapshots.keep = 0 must fail at load time now that from_file calls validate()
        let config = GlobalConfig {
            snapshots: Some(SnapshotRetentionConfig {
                keep: 0,
                prefix: "deploy".to_string(),
            }),
        };
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("keep") || err.contains("0"),
            "error should mention keep=0: {err}"
        );
    }

    #[test]
    fn test_global_from_file_invalid_keep_zero_fails_at_load() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"{{"snapshots": {{"keep": 0, "prefix": "deploy"}}}}"#).unwrap();
        let err = GlobalConfig::from_file(tmp.path()).unwrap_err().to_string();
        assert!(
            err.contains("keep") || err.contains("0"),
            "from_file error should mention keep=0: {err}"
        );
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "from_file validation error should contain file path: {err}"
        );
    }

    #[test]
    fn test_global_from_file_valid_config_loads() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"{{"snapshots": {{"keep": 3, "prefix": "deploy"}}}}"#).unwrap();
        let config = GlobalConfig::from_file(tmp.path()).unwrap();
        let snap = config.snapshots.unwrap();
        assert_eq!(snap.keep, 3);
    }

    #[test]
    fn test_global_from_file_parse_error_contains_path() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"not json at all"#).unwrap();
        let err = GlobalConfig::from_file(tmp.path()).unwrap_err().to_string();
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "parse error should contain file path (#54): {err}"
        );
    }

    // =====================================================================
    // #53 — BtrfsConfig subvolume path constraints
    // =====================================================================

    #[test]
    fn test_subvolume_empty_path_is_invalid() {
        let sv = SubvolumeConfig {
            path: String::new(),
            owner: "root".into(),
            group: "root".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
    }

    #[test]
    fn test_subvolume_relative_path_is_invalid() {
        let sv = SubvolumeConfig {
            path: "relative/path".into(),
            owner: "root".into(),
            group: "root".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
        assert!(
            err.contains("absolute"),
            "error should mention 'absolute': {err}"
        );
    }

    #[test]
    fn test_subvolume_dotdot_path_is_invalid() {
        // paths containing ".." are caught by the absolute-path check because
        // they would still start with "/" — the real danger is a relative dotdot
        // like "../escape" which the non-slash-prefix check catches
        let sv = SubvolumeConfig {
            path: "../escape".into(),
            owner: "root".into(),
            group: "root".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(
            err.contains("path"),
            "relative dotdot path should be rejected: {err}"
        );
    }

    #[test]
    fn test_subvolume_whitespace_only_path_is_invalid() {
        let sv = SubvolumeConfig {
            path: "   ".into(),
            owner: "root".into(),
            group: "root".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(
            err.contains("path"),
            "whitespace-only path should be rejected: {err}"
        );
    }

    #[test]
    fn test_subvolume_empty_owner_is_invalid() {
        let sv = SubvolumeConfig {
            path: "/btrfs/app".into(),
            owner: String::new(),
            group: "root".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(err.contains("owner"), "error should mention 'owner': {err}");
    }

    #[test]
    fn test_subvolume_empty_group_is_invalid() {
        let sv = SubvolumeConfig {
            path: "/btrfs/app".into(),
            owner: "root".into(),
            group: String::new(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(err.contains("group"), "error should mention 'group': {err}");
    }

    #[test]
    fn test_subvolume_valid_absolute_path_passes() {
        let sv = SubvolumeConfig {
            path: "/btrfs/app".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        };
        assert!(sv.validate().is_ok());
    }

    /// Fix #150: a subvolume path that contains "/.snapshots" is invalid because the
    /// rollback parser uses rsplitn(2, "/.snapshots/") to extract the subvolume path from
    /// a snapshot ID — if the subvolume path itself contains the delimiter, the split
    /// becomes ambiguous.
    #[test]
    fn test_subvolume_path_containing_snapshots_is_invalid() {
        let sv = SubvolumeConfig {
            path: "/data/foo/.snapshots".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(
            err.contains("/.snapshots"),
            "error should mention the offending component: {err}"
        );
    }

    /// Fix #150: a subvolume path with "/.snapshots" in a deeper component is also invalid.
    #[test]
    fn test_subvolume_path_with_nested_snapshots_component_is_invalid() {
        let sv = SubvolumeConfig {
            path: "/data/foo/.snapshots/bar".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        };
        assert!(sv.validate().is_err());
    }

    #[test]
    fn test_btrfs_validate_propagates_subvolume_errors() {
        let cfg = BtrfsConfig {
            subvolumes: vec![SubvolumeConfig {
                path: "relative/bad".into(),
                owner: "root".into(),
                group: "root".into(),
            }],
            snapshots: SnapshotRetentionConfig::default(),
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("path"),
            "BtrfsConfig::validate should propagate subvolume path error: {err}"
        );
    }

    #[test]
    fn test_project_btrfs_relative_subvolume_path_rejected_via_from_file() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"{{
                "path": "/btrfs/app",
                "version": 1,
                "btrfs": {{
                    "subvolumes": [{{"path": "relative/bad"}}]
                }}
            }}"#
        )
        .unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("path"),
            "relative subvolume path should be rejected: {err}"
        );
    }

    #[test]
    fn test_project_btrfs_empty_subvolume_path_rejected_via_from_file() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"{{
                "path": "/btrfs/app",
                "version": 1,
                "btrfs": {{
                    "subvolumes": [{{"path": ""}}]
                }}
            }}"#
        )
        .unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("path"),
            "empty subvolume path should be rejected: {err}"
        );
    }

    // =====================================================================
    // #54 — parse errors include file path
    // =====================================================================

    #[test]
    fn test_node_parse_error_contains_path() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        // `host` and `user` are required fields; omitting them yields a parse error
        write!(tmp, r#"{{"port": 22}}"#).unwrap();
        let err = NodeConfig::from_file(tmp.path()).unwrap_err().to_string();
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "NodeConfig parse error should contain file path: {err}"
        );
    }

    #[test]
    fn test_project_parse_error_contains_path() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"{{totally: invalid json}}"#).unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "ProjectConfig parse error should contain file path: {err}"
        );
    }

    // =====================================================================
    // #104 — ZfsConfig::validate() isolates dataset and snapshot validation
    // =====================================================================

    #[test]
    fn test_zfs_config_keep_zero_fails_own_validate() {
        let cfg = ZfsConfig {
            datasets: vec![DatasetConfig {
                name: "pool/app".into(),
                mountpoint: "/pool/app".into(),
                owner: "root".into(),
                group: "root".into(),
                properties: Default::default(),
            }],
            snapshots: SnapshotRetentionConfig {
                keep: 0,
                prefix: "deploy".to_string(),
            },
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("keep") || err.contains("0"),
            "ZfsConfig::validate should reject keep=0: {err}"
        );
    }

    #[test]
    fn test_zfs_config_invalid_dataset_name_fails_own_validate() {
        let cfg = ZfsConfig {
            datasets: vec![DatasetConfig {
                name: "pool/with spaces".into(),
                mountpoint: "/pool/app".into(),
                owner: "root".into(),
                group: "root".into(),
                properties: Default::default(),
            }],
            snapshots: SnapshotRetentionConfig::default(),
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("name"),
            "ZfsConfig::validate should propagate dataset name error: {err}"
        );
    }

    #[test]
    fn test_zfs_config_valid_passes_own_validate() {
        let cfg = ZfsConfig {
            datasets: vec![DatasetConfig {
                name: "pool/app".into(),
                mountpoint: "/pool/app".into(),
                owner: "root".into(),
                group: "root".into(),
                properties: Default::default(),
            }],
            snapshots: SnapshotRetentionConfig::default(),
        };
        assert!(cfg.validate().is_ok());
    }

    // =====================================================================
    // #111 — DirectoryConfig requires absolute path
    // =====================================================================

    #[test]
    fn test_directory_relative_path_is_invalid() {
        let d = DirectoryConfig {
            path: "relative/path".into(),
            owner: "root".into(),
            group: "root".into(),
            mode: "755".into(),
        };
        let err = d.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
        assert!(
            err.contains("absolute"),
            "error should mention 'absolute': {err}"
        );
    }

    #[test]
    fn test_directory_empty_path_is_invalid() {
        let d = DirectoryConfig {
            path: String::new(),
            owner: "root".into(),
            group: "root".into(),
            mode: "755".into(),
        };
        let err = d.validate().unwrap_err().to_string();
        assert!(err.contains("path"), "error should mention 'path': {err}");
    }

    #[test]
    fn test_directory_absolute_path_passes() {
        let d = DirectoryConfig {
            path: "/opt/myapp".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            mode: "755".into(),
        };
        assert!(d.validate().is_ok());
    }

    #[test]
    fn test_directory_relative_path_rejected_via_project_validate() {
        let json = r#"{
            "path": "/opt/test",
            "directories": {
                "paths": [{ "path": "data/myapp", "owner": "root", "group": "root" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("path"),
            "relative directory path should be rejected with path mention: {err}"
        );
    }

    // ── #137: ZFS property key validation ────────────────────────────────────

    #[test]
    fn test_dataset_property_key_with_space_is_invalid() {
        let mut props = HashMap::new();
        props.insert("foo bar".to_string(), "val".to_string());
        let ds = DatasetConfig {
            name: "tank/app".into(),
            mountpoint: "/app".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: props,
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(
            err.contains("foo bar") || err.contains("properties key"),
            "error should mention the bad key: {err}"
        );
    }

    #[test]
    fn test_dataset_property_key_with_semicolon_is_invalid() {
        let mut props = HashMap::new();
        props.insert("foo;rm".to_string(), "val".to_string());
        let ds = DatasetConfig {
            name: "tank/app".into(),
            mountpoint: "/app".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: props,
        };
        let result = ds.validate();
        assert!(
            result.is_err(),
            "semicolon in property key must produce a validation error"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("foo;rm") || err.contains("properties key"),
            "error should mention the bad key: {err}"
        );
    }

    #[test]
    fn test_dataset_property_key_valid_with_colon_and_hyphen() {
        // ZFS user-defined property namespacing uses colons; hyphens and underscores
        // are also valid.
        let mut props = HashMap::new();
        props.insert("org.freebsd:swap".to_string(), "off".to_string());
        props.insert("recordsize-hint".to_string(), "4K".to_string());
        let ds = DatasetConfig {
            name: "tank/app".into(),
            mountpoint: "/app".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: props,
        };
        assert!(
            ds.validate().is_ok(),
            "valid property keys (colon/hyphen) must pass validation"
        );
    }

    #[test]
    fn test_dataset_property_key_validation_propagates_through_project_validate() {
        // Property key with a shell metacharacter must be rejected when validating a
        // full ProjectConfig (via DatasetConfig::validate → ZfsConfig::validate →
        // ProjectConfig::validate).
        let json = r#"{
            "path": "/opt/app",
            "zfs": {
                "datasets": [{
                    "name": "tank/app",
                    "mountpoint": "/opt/app",
                    "properties": { "key with space": "val" }
                }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("properties key") || err.contains("key with space"),
            "project validate should surface bad property key: {err}"
        );
    }

    // --- #142: HealthcheckConfig::validate — zero values are rejected --------

    #[test]
    fn test_healthcheck_docker_interval_zero_is_invalid() {
        let hc = HealthcheckConfig::Docker(DockerHealthcheck {
            timeout: 60,
            interval: 0,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("interval"),
            "error should mention 'interval': {err}"
        );
    }

    #[test]
    fn test_healthcheck_docker_timeout_zero_is_invalid() {
        let hc = HealthcheckConfig::Docker(DockerHealthcheck {
            timeout: 0,
            interval: 2,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("timeout"),
            "error should mention 'timeout': {err}"
        );
    }

    #[test]
    fn test_healthcheck_sidecar_interval_zero_is_invalid() {
        let hc = HealthcheckConfig::Sidecar(SidecarHealthcheck {
            image: "alpine".to_string(),
            command: "true".to_string(),
            network: None,
            timeout: 30,
            retries: 1,
            interval: 0,
            start_period: 0,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("interval"),
            "error should mention 'interval': {err}"
        );
    }

    #[test]
    fn test_healthcheck_sidecar_timeout_zero_is_invalid() {
        let hc = HealthcheckConfig::Sidecar(SidecarHealthcheck {
            image: "alpine".to_string(),
            command: "true".to_string(),
            network: None,
            timeout: 0,
            retries: 1,
            interval: 2,
            start_period: 0,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("timeout"),
            "error should mention 'timeout': {err}"
        );
    }

    #[test]
    fn test_healthcheck_sidecar_retries_zero_is_invalid() {
        let hc = HealthcheckConfig::Sidecar(SidecarHealthcheck {
            image: "alpine".to_string(),
            command: "true".to_string(),
            network: None,
            timeout: 30,
            retries: 0,
            interval: 2,
            start_period: 0,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("retries"),
            "error should mention 'retries': {err}"
        );
    }

    #[test]
    fn test_healthcheck_command_host_interval_zero_is_invalid() {
        let hc = HealthcheckConfig::CommandHost(CommandHostHealthcheck {
            command: "true".to_string(),
            timeout: 30,
            retries: 1,
            interval: 0,
            start_period: 0,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("interval"),
            "error should mention 'interval': {err}"
        );
    }

    #[test]
    fn test_healthcheck_command_host_timeout_zero_is_invalid() {
        let hc = HealthcheckConfig::CommandHost(CommandHostHealthcheck {
            command: "true".to_string(),
            timeout: 0,
            retries: 1,
            interval: 2,
            start_period: 0,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("timeout"),
            "error should mention 'timeout': {err}"
        );
    }

    #[test]
    fn test_healthcheck_command_host_retries_zero_is_invalid() {
        let hc = HealthcheckConfig::CommandHost(CommandHostHealthcheck {
            command: "true".to_string(),
            timeout: 30,
            retries: 0,
            interval: 2,
            start_period: 0,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("retries"),
            "error should mention 'retries': {err}"
        );
    }

    #[test]
    fn test_healthcheck_command_container_interval_zero_is_invalid() {
        let hc = HealthcheckConfig::CommandContainer(CommandContainerHealthcheck {
            command: "true".to_string(),
            timeout: 30,
            retries: 1,
            interval: 0,
            start_period: 0,
            service: Some("app".to_string()),
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("interval"),
            "error should mention 'interval': {err}"
        );
    }

    #[test]
    fn test_healthcheck_command_container_timeout_zero_is_invalid() {
        let hc = HealthcheckConfig::CommandContainer(CommandContainerHealthcheck {
            command: "true".to_string(),
            timeout: 0,
            retries: 1,
            interval: 2,
            start_period: 0,
            service: Some("app".to_string()),
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("timeout"),
            "error should mention 'timeout': {err}"
        );
    }

    #[test]
    fn test_healthcheck_command_container_retries_zero_is_invalid() {
        let hc = HealthcheckConfig::CommandContainer(CommandContainerHealthcheck {
            command: "true".to_string(),
            timeout: 30,
            retries: 0,
            interval: 2,
            start_period: 0,
            service: Some("app".to_string()),
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("retries"),
            "error should mention 'retries': {err}"
        );
    }

    #[test]
    fn test_healthcheck_command_container_service_required() {
        let hc = HealthcheckConfig::CommandContainer(CommandContainerHealthcheck {
            command: "true".to_string(),
            timeout: 30,
            retries: 1,
            interval: 2,
            start_period: 0,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("service"),
            "error should mention 'service': {err}"
        );
    }

    #[test]
    fn test_healthcheck_validation_propagates_through_project_validate() {
        // interval=0 in a docker healthcheck must be caught by ProjectConfig::validate.
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "docker", "timeout": 60, "interval": 0 }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("interval"),
            "project validate should surface healthcheck interval=0: {err}"
        );
    }

    // =====================================================================
    // #152 — deny_unknown_fields: typo'd keys are rejected
    // =====================================================================

    /// A deploy.json with a typo'd top-level key ("healtcheck") must fail to
    /// parse and the error message must name the unknown field.
    #[test]
    fn test_project_config_unknown_field_healtcheck_rejected() {
        let json = r#"{
            "path": "/opt/test",
            "healtcheck": { "type": "docker", "timeout": 30, "interval": 2 }
        }"#;
        let err = serde_json::from_str::<ProjectConfig>(json)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("unknown field") || err.contains("healtcheck"),
            "typo'd key 'healtcheck' should produce 'unknown field' error: {err}"
        );
    }

    /// A deploy.json with a typo'd key inside the `directories` block is also rejected.
    #[test]
    fn test_directory_config_unknown_field_rejected() {
        let json = r#"{
            "path": "/opt/test",
            "directories": {
                "paths": [{ "path": "/opt/test", "owner": "root", "grup": "root" }]
            }
        }"#;
        let err = serde_json::from_str::<ProjectConfig>(json)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("unknown field") || err.contains("grup"),
            "typo'd key 'grup' in DirectoryConfig should be rejected: {err}"
        );
    }

    /// A SnapshotRetentionConfig with a typo'd key ("keeps") is rejected.
    #[test]
    fn test_snapshot_retention_config_unknown_field_rejected() {
        let json = r#"{ "keeps": 5, "prefix": "deploy" }"#;
        let err = serde_json::from_str::<SnapshotRetentionConfig>(json)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("unknown field") || err.contains("keeps"),
            "typo'd key 'keeps' in SnapshotRetentionConfig should be rejected: {err}"
        );
    }

    /// A SubvolumeConfig with an unknown field is rejected.
    #[test]
    fn test_subvolume_config_unknown_field_rejected() {
        let json = r#"{ "path": "/btrfs/app", "owner": "deploy", "group": "deploy", "snapshots_enabled": true }"#;
        let err = serde_json::from_str::<SubvolumeConfig>(json)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("unknown field") || err.contains("snapshots_enabled"),
            "unknown field in SubvolumeConfig should be rejected: {err}"
        );
    }

    // =====================================================================
    // #157 R5#4 — DatasetConfig::validate owner/group emptiness
    // =====================================================================

    #[test]
    fn test_dataset_validate_empty_owner_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app".into(),
            owner: String::new(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(err.contains("owner"), "error should mention 'owner': {err}");
    }

    #[test]
    fn test_dataset_validate_empty_group_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app".into(),
            owner: "root".into(),
            group: String::new(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(err.contains("group"), "error should mention 'group': {err}");
    }

    #[test]
    fn test_dataset_validate_non_empty_owner_and_group_passes() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: Default::default(),
        };
        assert!(ds.validate().is_ok());
    }

    // --- Fix #229: path traversal rejection tests ---

    #[test]
    fn test_project_config_rejects_parent_dir_component() {
        let json = r#"{
            "enabled": true,
            "path": "/opt/app/../../etc/cron.d",
            "directories": { "paths": [{ "path": "/opt/app", "owner": "root", "group": "root" }] }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains(".."), "error should mention '..': {err}");
    }

    #[test]
    fn test_dataset_mountpoint_rejects_parent_dir_component() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app/../../etc/passwd".into(),
            owner: "root".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(err.contains(".."), "error should mention '..': {err}");
    }

    #[test]
    fn test_subvolume_path_rejects_parent_dir_component() {
        let sv = SubvolumeConfig {
            path: "/data/app/../../etc/cron.d".into(),
            owner: "root".into(),
            group: "root".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(err.contains(".."), "error should mention '..': {err}");
    }

    #[test]
    fn test_directory_path_rejects_parent_dir_component() {
        let dir = DirectoryConfig {
            path: "/opt/app/../../etc/sudoers.d".into(),
            owner: "root".into(),
            group: "root".into(),
            mode: "755".into(),
        };
        let err = dir.validate().unwrap_err().to_string();
        assert!(err.contains(".."), "error should mention '..': {err}");
    }

    // --- #232: start_period must be < timeout for non-Docker healthchecks ----

    #[test]
    fn test_command_host_hc_start_period_equal_timeout_is_invalid() {
        let hc = HealthcheckConfig::CommandHost(CommandHostHealthcheck {
            command: "true".into(),
            timeout: 30,
            retries: 1,
            interval: 1,
            start_period: 30,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("start_period"),
            "error should mention 'start_period': {err}"
        );
        assert!(
            err.contains("timeout"),
            "error should mention 'timeout': {err}"
        );
    }

    #[test]
    fn test_command_host_hc_start_period_greater_than_timeout_is_invalid() {
        let hc = HealthcheckConfig::CommandHost(CommandHostHealthcheck {
            command: "true".into(),
            timeout: 30,
            retries: 1,
            interval: 1,
            start_period: 60,
            service: None,
        });
        assert!(hc.validate().is_err());
    }

    #[test]
    fn test_command_host_hc_start_period_less_than_timeout_is_valid() {
        let hc = HealthcheckConfig::CommandHost(CommandHostHealthcheck {
            command: "true".into(),
            timeout: 30,
            retries: 1,
            interval: 1,
            start_period: 5,
            service: None,
        });
        assert!(hc.validate().is_ok());
    }

    #[test]
    fn test_command_host_hc_start_period_zero_is_valid() {
        let hc = HealthcheckConfig::CommandHost(CommandHostHealthcheck {
            command: "true".into(),
            timeout: 30,
            retries: 1,
            interval: 1,
            start_period: 0,
            service: None,
        });
        assert!(hc.validate().is_ok());
    }

    #[test]
    fn test_sidecar_hc_start_period_equal_timeout_is_invalid() {
        let hc = HealthcheckConfig::Sidecar(SidecarHealthcheck {
            image: "alpine".into(),
            command: "true".into(),
            network: None,
            timeout: 30,
            retries: 1,
            interval: 1,
            start_period: 30,
            service: None,
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("start_period"),
            "error should mention 'start_period': {err}"
        );
    }

    #[test]
    fn test_command_container_hc_start_period_equal_timeout_is_invalid() {
        let hc = HealthcheckConfig::CommandContainer(CommandContainerHealthcheck {
            command: "true".into(),
            timeout: 30,
            retries: 1,
            interval: 1,
            start_period: 30,
            service: Some("app".into()),
        });
        let err = hc.validate().unwrap_err().to_string();
        assert!(
            err.contains("start_period"),
            "error should mention 'start_period': {err}"
        );
    }

    #[test]
    fn test_healthcheck_and_healthchecks_mutually_exclusive() {
        let json = r#"{
            "path": "/opt/test",
            "healthcheck": { "type": "docker" },
            "healthchecks": [{ "type": "docker", "service": "app" }]
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("mutually exclusive") || err.contains("healthcheck"),
            "error should mention mutual exclusion: {err}"
        );
    }

    #[test]
    fn test_healthchecks_list_requires_service_on_each_entry() {
        let json = r#"{
            "path": "/opt/test",
            "healthchecks": [
                { "type": "docker", "service": "app" },
                { "type": "docker" }
            ]
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("service"),
            "error should mention 'service' requirement: {err}"
        );
    }

    #[test]
    fn test_healthchecks_list_valid_passes() {
        let json = r#"{
            "path": "/opt/test",
            "healthchecks": [
                { "type": "docker", "service": "web" },
                { "type": "command-host", "command": "true", "service": "worker" }
            ]
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        assert!(config.validate().is_ok());
    }

    // --- is_valid_zfs_property_key ---

    #[test]
    fn test_zfs_property_key_empty_is_rejected() {
        assert!(!is_valid_zfs_property_key(""));
    }

    #[test]
    fn test_zfs_property_key_leading_dash_is_rejected() {
        assert!(!is_valid_zfs_property_key("-H"));
        assert!(!is_valid_zfs_property_key("-mountpoint"));
        assert!(!is_valid_zfs_property_key("-"));
    }

    #[test]
    fn test_zfs_property_key_leading_colon_is_rejected() {
        assert!(!is_valid_zfs_property_key(":custom"));
        assert!(!is_valid_zfs_property_key(":org.example:prop"));
    }

    #[test]
    fn test_zfs_property_key_valid_builtin() {
        assert!(is_valid_zfs_property_key("mountpoint"));
        assert!(is_valid_zfs_property_key("compression"));
        assert!(is_valid_zfs_property_key("quota"));
    }

    #[test]
    fn test_zfs_property_key_valid_with_dash_suffix() {
        assert!(is_valid_zfs_property_key("mountpoint-suffix"));
        assert!(is_valid_zfs_property_key("com.sun:auto-snapshot"));
    }

    #[test]
    fn test_zfs_property_key_valid_user_namespace() {
        assert!(is_valid_zfs_property_key("org.freebsd:swap"));
        assert!(is_valid_zfs_property_key("org.example:my_prop"));
    }

    #[test]
    fn leading_dot_is_rejected() {
        assert!(!is_valid_zfs_property_key(".prop"));
    }

    #[test]
    fn single_alphanumeric_is_accepted() {
        assert!(is_valid_zfs_property_key("a"));
        assert!(is_valid_zfs_property_key("7"));
    }

    // =====================================================================
    // #245 — owner/group character-class validation
    // =====================================================================

    // --- is_valid_unix_username unit tests ---

    #[test]
    fn test_unix_username_simple_name_is_valid() {
        assert!(is_valid_unix_username("deploy"));
    }

    #[test]
    fn test_unix_username_alphanumeric_underscore_dot_is_valid() {
        assert!(is_valid_unix_username("dep_loy.123"));
    }

    #[test]
    fn test_unix_username_numeric_uid_is_valid() {
        // Numeric UIDs like "999" are common for container service accounts.
        assert!(is_valid_unix_username("999"));
    }

    #[test]
    fn test_unix_username_root_is_valid() {
        assert!(is_valid_unix_username("root"));
    }

    #[test]
    fn test_unix_username_hyphen_is_valid() {
        assert!(is_valid_unix_username("www-data"));
    }

    #[test]
    fn test_unix_username_empty_is_invalid() {
        assert!(!is_valid_unix_username(""));
    }

    #[test]
    fn test_unix_username_colon_injection_is_invalid() {
        // "root:backdoor" must be rejected — colon is the chown group separator.
        assert!(!is_valid_unix_username("root:backdoor"));
    }

    #[test]
    fn test_unix_username_space_is_invalid() {
        assert!(!is_valid_unix_username("bad user"));
    }

    #[test]
    fn test_unix_username_leading_dot_is_invalid() {
        // useradd rejects leading dots; we do the same.
        assert!(!is_valid_unix_username(".hidden"));
    }

    #[test]
    fn test_unix_username_unicode_homoglyph_is_invalid() {
        // Cyrillic 'а' (U+0430) looks like ASCII 'a' but is not ASCII-alphanumeric.
        assert!(!is_valid_unix_username("rоot")); // contains U+043E (Cyrillic о)
    }

    #[test]
    fn test_unix_username_oversized_is_invalid() {
        // 33-char name exceeds the 32-char Linux limit.
        let long = "a".repeat(33);
        assert!(!is_valid_unix_username(&long));
    }

    #[test]
    fn test_unix_username_max_length_is_valid() {
        let exactly_32 = "a".repeat(32);
        assert!(is_valid_unix_username(&exactly_32));
    }

    // --- DatasetConfig owner/group charset validation ---

    #[test]
    fn test_dataset_owner_colon_injection_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app".into(),
            owner: "root:backdoor".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(err.contains("owner"), "error should mention 'owner': {err}");
        assert!(
            err.contains("root:backdoor"),
            "error should quote the bad value: {err}"
        );
    }

    #[test]
    fn test_dataset_group_colon_injection_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app".into(),
            owner: "root".into(),
            group: "root:backdoor".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(err.contains("group"), "error should mention 'group': {err}");
    }

    #[test]
    fn test_dataset_owner_unicode_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app".into(),
            owner: "rоot".into(), // Cyrillic о
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "unicode homoglyph in owner should be rejected: {err}"
        );
    }

    #[test]
    fn test_dataset_owner_leading_dot_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app".into(),
            owner: ".hidden".into(),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "leading-dot owner should be rejected: {err}"
        );
    }

    #[test]
    fn test_dataset_owner_oversized_is_invalid() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app".into(),
            owner: "a".repeat(33),
            group: "root".into(),
            properties: Default::default(),
        };
        let err = ds.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "oversized owner should be rejected: {err}"
        );
    }

    #[test]
    fn test_dataset_valid_owner_and_group_pass() {
        let ds = DatasetConfig {
            name: "pool/app".into(),
            mountpoint: "/pool/app".into(),
            owner: "dep_loy.123".into(),
            group: "www-data".into(),
            properties: Default::default(),
        };
        assert!(ds.validate().is_ok());
    }

    // --- SubvolumeConfig owner/group charset validation ---

    #[test]
    fn test_subvolume_owner_colon_injection_is_invalid() {
        let sv = SubvolumeConfig {
            path: "/btrfs/app".into(),
            owner: "root:backdoor".into(),
            group: "root".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(err.contains("owner"), "error should mention 'owner': {err}");
    }

    #[test]
    fn test_subvolume_group_colon_injection_is_invalid() {
        let sv = SubvolumeConfig {
            path: "/btrfs/app".into(),
            owner: "root".into(),
            group: "root:backdoor".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(err.contains("group"), "error should mention 'group': {err}");
    }

    #[test]
    fn test_subvolume_owner_unicode_is_invalid() {
        let sv = SubvolumeConfig {
            path: "/btrfs/app".into(),
            owner: "rоot".into(), // Cyrillic о
            group: "root".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "unicode homoglyph in subvolume owner should be rejected: {err}"
        );
    }

    #[test]
    fn test_subvolume_owner_oversized_is_invalid() {
        let sv = SubvolumeConfig {
            path: "/btrfs/app".into(),
            owner: "a".repeat(33),
            group: "root".into(),
        };
        let err = sv.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "oversized subvolume owner should be rejected: {err}"
        );
    }

    #[test]
    fn test_subvolume_valid_owner_and_group_pass() {
        let sv = SubvolumeConfig {
            path: "/btrfs/app".into(),
            owner: "dep_loy.123".into(),
            group: "www-data".into(),
        };
        assert!(sv.validate().is_ok());
    }

    // --- DirectoryConfig owner/group charset validation ---

    #[test]
    fn test_directory_owner_colon_injection_is_invalid() {
        let d = DirectoryConfig {
            path: "/opt/app".into(),
            owner: "root:backdoor".into(),
            group: "root".into(),
            mode: "755".into(),
        };
        let err = d.validate().unwrap_err().to_string();
        assert!(err.contains("owner"), "error should mention 'owner': {err}");
    }

    #[test]
    fn test_directory_group_colon_injection_is_invalid() {
        let d = DirectoryConfig {
            path: "/opt/app".into(),
            owner: "root".into(),
            group: "root:backdoor".into(),
            mode: "755".into(),
        };
        let err = d.validate().unwrap_err().to_string();
        assert!(err.contains("group"), "error should mention 'group': {err}");
    }

    #[test]
    fn test_directory_owner_unicode_is_invalid() {
        let d = DirectoryConfig {
            path: "/opt/app".into(),
            owner: "rоot".into(), // Cyrillic о
            group: "root".into(),
            mode: "755".into(),
        };
        let err = d.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "unicode homoglyph in directory owner should be rejected: {err}"
        );
    }

    #[test]
    fn test_directory_owner_leading_dot_is_invalid() {
        let d = DirectoryConfig {
            path: "/opt/app".into(),
            owner: ".hidden".into(),
            group: "root".into(),
            mode: "755".into(),
        };
        let err = d.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "leading-dot directory owner should be rejected: {err}"
        );
    }

    #[test]
    fn test_directory_owner_oversized_is_invalid() {
        let d = DirectoryConfig {
            path: "/opt/app".into(),
            owner: "a".repeat(33),
            group: "root".into(),
            mode: "755".into(),
        };
        let err = d.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "oversized directory owner should be rejected: {err}"
        );
    }

    #[test]
    fn test_directory_valid_owner_and_group_pass() {
        let d = DirectoryConfig {
            path: "/opt/app".into(),
            owner: "dep_loy.123".into(),
            group: "www-data".into(),
            mode: "755".into(),
        };
        assert!(d.validate().is_ok());
    }

    // --- propagation through ProjectConfig::validate ---

    #[test]
    fn test_project_validate_rejects_dataset_owner_with_colon() {
        let json = r#"{
            "path": "/pool/app",
            "zfs": {
                "datasets": [{
                    "name": "pool/app",
                    "mountpoint": "/pool/app",
                    "owner": "root:backdoor",
                    "group": "root"
                }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "project validate should surface dataset owner error: {err}"
        );
    }

    #[test]
    fn test_project_validate_rejects_subvolume_group_with_colon() {
        let json = r#"{
            "path": "/btrfs/app",
            "btrfs": {
                "subvolumes": [{
                    "path": "/btrfs/app",
                    "owner": "root",
                    "group": "root:backdoor"
                }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("group"),
            "project validate should surface subvolume group error: {err}"
        );
    }

    #[test]
    fn test_project_validate_rejects_directory_owner_with_colon() {
        let json = r#"{
            "path": "/opt/app",
            "directories": {
                "paths": [{ "path": "/opt/app", "owner": "root:backdoor", "group": "root" }]
            }
        }"#;
        let config: ProjectConfig = serde_json::from_str(json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "project validate should surface directory owner error: {err}"
        );
    }

    // ---- FilePermissionConfig owner/group validation ---------------------------

    #[test]
    fn test_file_permission_owner_colon_injection_is_rejected() {
        // Regression: "root:backdoor" must be rejected — colon is not allowed.
        let cfg = FilePermissionConfig {
            path: "config/app.conf".to_string(),
            owner: Some("root:backdoor".to_string()),
            group: None,
            mode: None,
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("owner"),
            "validate should name 'owner' in error; got: {err}"
        );
    }

    #[test]
    fn test_file_permission_group_colon_injection_is_rejected() {
        let cfg = FilePermissionConfig {
            path: "config/app.conf".to_string(),
            owner: None,
            group: Some("bad:group".to_string()),
            mode: None,
        };
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("group"),
            "validate should name 'group' in error; got: {err}"
        );
    }

    #[test]
    fn test_file_permission_valid_owner_and_group_passes() {
        let cfg = FilePermissionConfig {
            path: "config/app.conf".to_string(),
            owner: Some("deploy".to_string()),
            group: Some("deploy".to_string()),
            mode: Some("644".to_string()),
        };
        assert!(cfg.validate().is_ok(), "valid config must pass validation");
    }

    #[test]
    fn test_file_permission_none_owner_group_passes() {
        // owner/group are optional; None must not trigger a validation error.
        let cfg = FilePermissionConfig {
            path: "config/app.conf".to_string(),
            owner: None,
            group: None,
            mode: None,
        };
        assert!(
            cfg.validate().is_ok(),
            "no owner/group must pass validation"
        );
    }

    // =====================================================================
    // Fix: from_file validation error double-wrap (#cfg_error_1)
    // =====================================================================

    /// `from_file` must not double-wrap the validation prefix.
    ///
    /// Before the fix, `validate()` produced "Config: Config validation error: …"
    /// and `from_file` wrapped it again, yielding
    /// "Config: Config validation error: Config: Config validation error: … (in …)".
    /// After the fix the prefix appears exactly once.
    #[test]
    fn test_from_file_validation_error_not_doubled_project() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        // path must be relative (not absolute) — that triggers a validation error.
        write!(tmp, r#"{{"path": "relative/no-slash"}}"#).unwrap();
        let err = ProjectConfig::from_file(tmp.path())
            .unwrap_err()
            .to_string();
        // "Config validation error:" should appear at most once.
        let occurrences = err.matches("Config validation error:").count();
        assert_eq!(
            occurrences, 1,
            "validation prefix must appear exactly once (was doubled); full error: {err}"
        );
        // The file path must still appear (annotation not dropped).
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "error must include the file path: {err}"
        );
    }

    #[test]
    fn test_from_file_validation_error_not_doubled_node() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"{{"host": "", "user": "deploy"}}"#).unwrap();
        let err = NodeConfig::from_file(tmp.path()).unwrap_err().to_string();
        let occurrences = err.matches("Config validation error:").count();
        assert_eq!(
            occurrences, 1,
            "NodeConfig validation prefix must appear exactly once; full error: {err}"
        );
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "error must include the file path: {err}"
        );
    }

    #[test]
    fn test_from_file_validation_error_not_doubled_global() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(tmp, r#"{{"snapshots": {{"keep": 0, "prefix": "deploy"}}}}"#).unwrap();
        let err = GlobalConfig::from_file(tmp.path()).unwrap_err().to_string();
        let occurrences = err.matches("Config validation error:").count();
        assert_eq!(
            occurrences, 1,
            "GlobalConfig validation prefix must appear exactly once; full error: {err}"
        );
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "error must include the file path: {err}"
        );
    }

    // =====================================================================
    // Fix: NodeConfig.user unix-username charset validation (#cfg_error_2)
    // =====================================================================

    #[test]
    fn test_node_user_with_colon_injection_is_rejected() {
        // "root:backdoor" would corrupt `sudo -u root:backdoor` or `chown` at runtime.
        let config: NodeConfig =
            serde_json::from_str(r#"{"host":"myhost","user":"root:backdoor"}"#).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("user"),
            "validation error should mention 'user'; got: {err}"
        );
    }

    #[test]
    fn test_node_user_with_space_is_rejected() {
        let config: NodeConfig =
            serde_json::from_str(r#"{"host":"myhost","user":"bad user"}"#).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("user"),
            "user with space should be rejected; got: {err}"
        );
    }

    #[test]
    fn test_node_user_leading_dot_is_rejected() {
        // Leading dot is rejected by useradd and would create a hidden home directory.
        let config: NodeConfig =
            serde_json::from_str(r#"{"host":"myhost","user":".hidden"}"#).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("user"),
            "user with leading dot should be rejected; got: {err}"
        );
    }

    #[test]
    fn test_node_user_too_long_is_rejected() {
        // Linux useradd enforces a 32-char limit on usernames.
        let long_user = "a".repeat(33);
        let json = format!(r#"{{"host":"myhost","user":"{long_user}"}}"#);
        let config: NodeConfig = serde_json::from_str(&json).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(
            err.contains("user"),
            "user longer than 32 chars should be rejected; got: {err}"
        );
    }

    #[test]
    fn test_node_user_valid_names_pass() {
        let valid_users = ["deploy", "root", "ci_bot", "user.name", "user-99"];
        for user in &valid_users {
            let json = format!(r#"{{"host":"myhost","user":"{user}"}}"#);
            let config: NodeConfig = serde_json::from_str(&json).unwrap();
            assert!(
                config.validate().is_ok(),
                "user {user:?} should pass validation"
            );
        }
    }

    #[test]
    fn test_node_user_with_colon_rejected_via_from_file() {
        use std::io::Write;
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        write!(
            tmp,
            r#"{{"host":"myhost","user":"root:backdoor","port":22}}"#
        )
        .unwrap();
        let err = NodeConfig::from_file(tmp.path()).unwrap_err().to_string();
        assert!(
            err.contains("user"),
            "from_file should surface user charset error; got: {err}"
        );
        assert!(
            err.contains(tmp.path().to_str().unwrap()),
            "from_file error must include the file path: {err}"
        );
    }

    // =====================================================================
    // DC-5 — NodeConfig.host SSH option-injection validation
    // =====================================================================

    fn make_node_config(host: &str) -> NodeConfig {
        NodeConfig {
            enabled: true,
            host: host.to_string(),
            user: "deploy".to_string(),
            port: 22,
            snapshots: None,
        }
    }

    // --- is_valid_ssh_host unit tests ---

    #[test]
    fn dc5_host_valid_simple_hostname() {
        assert!(make_node_config("myhost").validate().is_ok());
    }

    #[test]
    fn dc5_host_valid_fqdn() {
        assert!(make_node_config("myhost.example.com").validate().is_ok());
    }

    #[test]
    fn dc5_host_valid_ipv4() {
        assert!(make_node_config("192.168.1.100").validate().is_ok());
    }

    #[test]
    fn dc5_host_valid_ipv6_bracketed() {
        assert!(make_node_config("[::1]").validate().is_ok());
    }

    #[test]
    fn dc5_host_valid_hyphen_in_name() {
        assert!(make_node_config("my-host-01").validate().is_ok());
    }

    /// DC-5 regression: a hostname starting with `-` would be interpreted by
    /// ssh(1) as a command-line option (e.g. `-oProxyCommand=...`).
    #[test]
    fn dc5_host_leading_dash_rejected() {
        let err = make_node_config("-oProxyCommand=evil")
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("host"),
            "DC-5: leading-dash host should be rejected with 'host' in error: {err}"
        );
    }

    /// DC-5 regression: whitespace in hostname enables SSH option injection.
    #[test]
    fn dc5_host_space_rejected() {
        let err = make_node_config("a b").validate().unwrap_err().to_string();
        assert!(
            err.contains("host"),
            "DC-5: space in host should be rejected: {err}"
        );
    }

    /// DC-5 regression: semicolon in hostname enables shell injection.
    #[test]
    fn dc5_host_semicolon_rejected() {
        let err = make_node_config("a;b").validate().unwrap_err().to_string();
        assert!(
            err.contains("host"),
            "DC-5: semicolon in host should be rejected: {err}"
        );
    }

    /// DC-5 regression: newline in hostname enables SSH option injection.
    #[test]
    fn dc5_host_newline_rejected() {
        let err = make_node_config("host\nevil=1")
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("host"),
            "DC-5: newline in host should be rejected: {err}"
        );
    }

    /// DC-5 regression: dollar-sign in hostname could enable shell expansion.
    #[test]
    fn dc5_host_dollar_sign_rejected() {
        let err = make_node_config("$(id)")
            .validate()
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("host"),
            "DC-5: shell metachar in host should be rejected: {err}"
        );
    }
}
