//! `helper.update` and `helper.update_status` (§11.2): the helper updates its
//! own binary.
//!
//! The request names one value, the version (a [`HelperVersion`]). Nothing
//! else comes from it: the registry, the package, the file name, the key and
//! the binary path are the node's. The op is `unavailable` (feature `update`,
//! reason `not_configured`) unless the policy has an `update` section
//! ([`crate::policy::Update`]).
//!
//! Both platforms first compare the request with the version of the helper
//! serving the call ([`BUILD_VERSION`]): the same version is `unchanged`,
//! and an older one is refused (`validation_failed`, reason `downgrade`).
//!
//! # Debian
//!
//! 1. the host must be [`SUPPORTED_ARCH`]: the one release target is
//!    [`RELEASE_TARGET`];
//! 2. the installed binary is the running helper's own (`/proc/self/exe`,
//!    read when the process started). Its directory must be owned by root and
//!    not group- or other-writable (`denied`, rule `update_dir`), and the file
//!    at that path must still be the running inode (`conflict`, reason
//!    `binary_replaced`, when another connection already replaced it);
//! 3. an exclusive `flock` on that directory, not waited for: a second update
//!    is `locked`, reason `helper_update`;
//! 4. `<binary>.new` and `<binary>.new.sig` are created in the directory
//!    (`O_EXCL`, mode 0700 and 0600; one left by an interrupted update is
//!    removed first, under the lock), and `curl` fills them from the release
//!    asset `{releases_url}/v{version}/hlctrl-priv-x86_64-unknown-linux-musl`
//!    and the same URL plus `.sig` ([`release_url`]; on GitHub, `releases_url`
//!    is `https://github.com/<owner>/<repo>/releases/download`). Each curl run
//!    is `https` only, follows no redirect itself, has a size cap and a
//!    timeout, `--globoff` so no URL character is a pattern, and `--disable`
//!    so no `.curlrc` is read. The answer must be HTTP 200, with one
//!    exception, [`redirect_hosts`]: when `releases_url` is on `github.com`,
//!    a redirect answer (GitHub sends every release asset to its storage
//!    host) is followed once, by the helper and not by curl, and only to an
//!    `https://` URL on one of [`GITHUB_ASSET_HOSTS`] ([`check_redirect`];
//!    `denied`, rule `update_redirect`, otherwise). That second request must
//!    answer 200 itself. The download token, when the root-only file
//!    [`REGISTRY_TOKEN_PATH`] exists, reaches curl as a config file on a
//!    pipe, never in argv, and only on the request to `releases_url`, never
//!    on the redirected one; without the file the download is anonymous,
//!    which is all a public GitHub release needs;
//! 5. the signature file must be exactly 64 bytes, the raw Ed25519
//!    (RFC 8032, PureEdDSA) signature over the exact downloaded bytes, under
//!    the policy's `update.public_key` (`validation_failed`, reason
//!    `signature`). Nothing downloaded runs before this passes;
//! 6. the staged file becomes 0755 and runs, through the same trust checks
//!    as any program ([`ResolvedProgram::staged`]), as `--version` (which
//!    must print `hlctrl-priv <version>`) and `check-policy <policy path>`
//!    (the file this process loaded);
//! 7. the installed binary is copied to `<binary>.prev` (its owner, mode
//!    0755), then the staged file is `rename(2)`d over the binary.
//!
//! Any failure removes both staged files and leaves the installed binary as
//! it was. The connection that ran the update keeps running the old binary;
//! the next connection runs the new one.
//!
//! # NixOS
//!
//! `nixos-upgrade.service` must be loaded (otherwise `unavailable`, feature
//! `nixos_upgrade_unit`); `systemctl start --no-block` starts it and the
//! result is `started`. The requested version reaches no command: it is only
//! echoed as `to`. `helper.update_status` reads the unit's `ActiveState`,
//! `SubState` and `Result`; on Debian it is always `idle`.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;

use super::Runtime;
use super::policy::{
    DirLockError, Problem, SecretFileError, check_secret_file, is_plain_path, lock_dir,
    open_problem, trusted,
};
use crate::exec::cmd::sealed;
use crate::exec::program::CandidateRefusal;
use crate::exec::{
    ArgValue, CaptureLimits, Cmd, ExecError, Program, Programs, ResolvedProgram, StagingTrust,
};
use crate::fsops::fixed;
use crate::fsops::stat::kind_of;
use crate::policy::Update;
use crate::policy::schema::UpdateChannel;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::{
    HelperUpdate, HelperUpdateParams, HelperUpdateResult, HelperUpdateStatus,
    HelperUpdateStatusResult, HelperVersion, NoParams, Platform, UpdateAction, UpdateState,
};
use crate::proto::types::Kind;
use crate::proto::version::BUILD_VERSION;
use crate::server::Dispatcher;

/// The download token `helper.update` sends to `releases_url`, when it
/// exists: a root-owned file with no group or other permission bit, one
/// token (one trailing line ending allowed). Compiled in: no policy,
/// environment or request names another. A public GitHub release needs none.
pub const REGISTRY_TOKEN_PATH: &str = "/root/.config/hlctrl/registry-token";

/// The release asset's name prefix, and what a release's `--version` names.
pub const PACKAGE: &str = "hlctrl-priv";

/// The one `releases_url` host whose redirects are followed.
pub const GITHUB_HOST: &str = "github.com";

/// The hosts GitHub redirects a release asset download to; a redirect from
/// [`GITHUB_HOST`] is followed to these and nowhere else.
pub const GITHUB_ASSET_HOSTS: &[&str] = &[
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

/// The longest redirect target followed (GitHub's are signed URLs of about
/// a kilobyte).
pub const REDIRECT_URL_MAX: usize = 4096;

/// The one release target: the file name is `hlctrl-priv-<target>`.
pub const RELEASE_TARGET: &str = "x86_64-unknown-linux-musl";

/// The architecture [`RELEASE_TARGET`] runs on, as
/// [`std::env::consts::ARCH`] names it.
pub const SUPPORTED_ARCH: &str = "x86_64";

/// The largest release binary downloaded.
pub const BINARY_MAX: u64 = 64 * 1024 * 1024;

/// The signature file's cap; a valid one is exactly [`SIGNATURE_LEN`].
pub const SIGNATURE_MAX: u64 = 1024;

/// A raw Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

/// The largest registry token file read.
pub const TOKEN_MAX: u64 = 4096;

/// The NixOS unit `helper.update` starts.
pub const NIXOS_UPGRADE_UNIT: &str = "nixos-upgrade.service";

/// curl's connect timeout, seconds.
const CONNECT_TIMEOUT_SECS: u64 = 30;
/// curl's whole-transfer timeout, seconds.
const TRANSFER_TIMEOUT_SECS: u64 = 600;
/// The staged release's own runs (`--version`, `check-policy`).
const STAGED_RUN_TIMEOUT: Duration = Duration::from_secs(60);

/// The installed helper binary: the running process's own, split into its
/// directory and file name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledBinary {
    /// Absolute, `[A-Za-z0-9._/-]` only.
    pub dir: String,
    /// One component, `[A-Za-z0-9._-]` only.
    pub name: String,
    /// The running binary's (`st_dev`, `st_ino`): the file at
    /// `dir/name` must still be it.
    pub inode: (u64, u64),
}

impl InstalledBinary {
    /// The running helper's binary, from `/proc/self/exe`.
    ///
    /// # Errors
    ///
    /// Why it cannot be named: the syscall, a deleted binary, a path that is
    /// not absolute `[A-Za-z0-9._/-]`.
    pub fn running() -> Result<Self, String> {
        let fd = fixed::open_program_candidate("/proc/self/exe")
            .map_err(|e| format!("open /proc/self/exe: {e}"))?;
        let st = rustix::fs::fstat(&fd).map_err(|e| format!("fstat /proc/self/exe: {e}"))?;
        let path = fixed::fd_real_path(&fd)
            .map_err(|e| format!("readlink /proc/self/exe: {e}"))?
            .into_string()
            .map_err(|_| "the binary's path is not UTF-8".to_string())?;
        Self::at(&path, (st.st_dev, st.st_ino))
    }

    /// `path`, split.
    ///
    /// # Errors
    ///
    /// When `path` is not an absolute `[A-Za-z0-9._/-]` path with a file
    /// name (a deleted binary, `/x (deleted)`, is refused by the charset).
    pub fn at(path: &str, inode: (u64, u64)) -> Result<Self, String> {
        if !is_plain_path(path) {
            return Err(format!(
                "the binary's path {path:?} is not an absolute path of [A-Za-z0-9._/-] only"
            ));
        }
        let (dir, name) = path
            .rsplit_once('/')
            .ok_or_else(|| format!("{path:?} has no directory"))?;
        if name.is_empty() || name == "." || name == ".." {
            return Err(format!("{path:?} has no file name"));
        }
        Ok(Self {
            dir: if dir.is_empty() { "/" } else { dir }.to_string(),
            name: name.to_string(),
            inode,
        })
    }

    pub(crate) fn path(&self) -> String {
        self.join(&self.name)
    }

    fn join(&self, name: &str) -> String {
        if self.dir == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", self.dir)
        }
    }
}

/// What `helper.update` needs, built once per process.
pub struct UpdateConfig {
    pub programs: Arc<Programs>,
    /// The policy's `update` section.
    pub update: Option<Update>,
    /// The version of the running helper: [`BUILD_VERSION`].
    pub installed_version: String,
    /// This build's architecture: [`std::env::consts::ARCH`].
    pub arch: &'static str,
    /// The running binary, or why it cannot be named.
    pub binary: Result<InstalledBinary, String>,
    /// The policy file the staged release's `check-policy` validates.
    pub policy_path: String,
    /// [`REGISTRY_TOKEN_PATH`] in production.
    pub token_path: String,
    /// The topmost directory checked when the token file is a symlink: `/`
    /// in production.
    token_anchor: String,
    /// How long `install` waits for the binary directory's lock before
    /// refusing as busy: zero in production.
    pub lock_wait: Duration,
    /// Who may own the binary's directory, the staged files and the
    /// directories above them: root in production.
    trust: StagingTrust,
}

impl UpdateConfig {
    /// The production configuration of a helper serving `rt`.
    pub fn new(rt: &Runtime) -> Self {
        Self {
            programs: rt.programs.clone(),
            update: rt.policy.update().cloned(),
            installed_version: BUILD_VERSION.to_string(),
            arch: std::env::consts::ARCH,
            binary: InstalledBinary::running(),
            policy_path: rt.policy_path.clone(),
            token_path: REGISTRY_TOKEN_PATH.to_string(),
            token_anchor: "/".to_string(),
            lock_wait: Duration::ZERO,
            trust: StagingTrust::root(),
        }
    }
}

/// Register `helper.update` and `helper.update_status`.
pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let cfg = Arc::new(UpdateConfig::new(rt));
    let c = cfg.clone();
    d.register::<HelperUpdate, _>(move |_ctx, p: HelperUpdateParams| {
        update(&c, &p.version).map_err(HelperError::from)
    });
    d.register::<HelperUpdateStatus, _>(move |_ctx, NoParams {}| {
        status(&cfg).map_err(HelperError::from)
    });
}

/// Why `helper.update` or `helper.update_status` failed. The structure is
/// kept to the wire boundary ([`From<UpdateError> for HelperError`]).
#[derive(Debug, thiserror::Error)]
pub enum UpdateError {
    /// The policy has no `update` section.
    #[error("helper.update is not configured: the node's policy has no update section")]
    NotConfigured,
    /// The running helper's version is not `X.Y.Z`.
    #[error("the installed helper version {version:?} is not X.Y.Z")]
    InstalledVersion { version: String },
    #[error(
        "helper version {requested} is older than the installed {installed}; a downgrade is installed by hand"
    )]
    Downgrade {
        installed: HelperVersion,
        requested: HelperVersion,
    },
    #[error("releases are built for {SUPPORTED_ARCH}; this host is {arch}")]
    Arch { arch: &'static str },
    #[error("the installed helper binary cannot be named: {reason}")]
    BinaryPath { reason: String },
    /// The binary's directory, or a file in it, fails the ownership rules.
    #[error("{path} {problem}")]
    Unsafe { path: String, problem: Problem },
    /// The file at the binary's path is not the running helper.
    #[error(
        "{path} is no longer the running helper (another update replaced it); retry on a new connection"
    )]
    BinaryReplaced { path: String },
    #[error("{path}: another helper.update is running")]
    Busy { path: String },
    #[error("{syscall} {path} failed: {errno}")]
    Io {
        path: String,
        syscall: &'static str,
        errno: Errno,
    },
    /// A filesystem step through `fsops` failed on `path`.
    #[error("{path}: {source}")]
    Fs {
        path: String,
        #[source]
        source: crate::fsops::FsOpError,
    },
    #[error("the registry token is refused: {source}")]
    Token {
        path: String,
        #[source]
        source: SecretFileError,
    },
    #[error("the registry token {path} {rule}")]
    TokenInvalid { path: String, rule: &'static str },
    /// The release server answered with something other than the file.
    #[error("downloading {url} answered HTTP {status}, not 200")]
    Download { url: String, status: String },
    /// The release server redirected somewhere this op does not follow.
    #[error("downloading {url} redirected to {location:?}, which is not followed: {reason}")]
    Redirect {
        url: String,
        location: String,
        reason: &'static str,
    },
    #[error("{what} {path} is {size} bytes, more than {max}")]
    TooLarge {
        what: &'static str,
        path: String,
        size: u64,
        max: u64,
    },
    /// The policy's public key is not a valid Ed25519 point.
    #[error("update.public_key is not a valid Ed25519 public key")]
    PublicKey,
    #[error("the release signature of {url} {reason}")]
    Signature { url: String, reason: &'static str },
    /// The staged release failed the program trust checks.
    #[error("the staged release {path} is refused: {refusal}")]
    Staged {
        path: String,
        #[source]
        refusal: CandidateRefusal,
    },
    #[error("the staged release reports {found:?}, not {expected:?}")]
    VersionMismatch { expected: String, found: String },
    #[error("the staged release refuses the policy {path} ({status}): {stderr}")]
    PolicyRefused {
        path: String,
        status: crate::exec::ChildStatus,
        stderr: String,
    },
    #[error("{NIXOS_UPGRADE_UNIT} is not loaded (LoadState={load_state})")]
    NixosUnitMissing { load_state: String },
    /// `systemctl show` printed something this op does not read.
    #[error("systemctl show {NIXOS_UPGRADE_UNIT} printed {reason}")]
    UnitState { reason: String },
    #[error(transparent)]
    Exec(#[from] ExecError),
}

impl From<UpdateError> for HelperError {
    /// The one conversion of an update failure to the wire envelope (§4.5).
    fn from(e: UpdateError) -> Self {
        let message = e.to_string();
        let io = |path: String, syscall: &str, errno: Errno| {
            HelperError::new(ErrorKind::Io, message.clone())
                .with("errno", errno.raw_os_error())
                .with("syscall", syscall)
                .with("target", path)
        };
        let unavailable = |feature: &str| {
            HelperError::new(ErrorKind::Unavailable, message.clone()).with("feature", feature)
        };
        let invalid = |reason: &str| {
            HelperError::new(ErrorKind::ValidationFailed, message.clone()).with("reason", reason)
        };
        match e {
            UpdateError::NotConfigured => unavailable("update").with("reason", "not_configured"),
            UpdateError::InstalledVersion { .. } => HelperError::internal(message),
            UpdateError::Downgrade {
                installed,
                requested,
            } => invalid("downgrade")
                .with("installed", installed.as_str())
                .with("requested", requested.as_str()),
            UpdateError::Arch { arch } => unavailable("update").with("arch", arch),
            UpdateError::BinaryPath { .. } => unavailable("update"),
            UpdateError::Unsafe {
                path,
                problem: Problem::Syscall { syscall, errno },
            } => io(path, syscall, errno),
            UpdateError::Unsafe { path, .. } => super::denied("update_dir", &path, message),
            UpdateError::BinaryReplaced { path } => HelperError::new(ErrorKind::Conflict, message)
                .with("reason", "binary_replaced")
                .with("target", path),
            UpdateError::Busy { path } => HelperError::new(ErrorKind::Locked, message)
                .with("reason", "helper_update")
                .with("target", path),
            UpdateError::Io {
                path,
                syscall,
                errno,
            } => io(path, syscall, errno),
            UpdateError::Fs { path, source } => super::helper_error(source, &path),
            UpdateError::Token {
                source:
                    SecretFileError::Unsafe {
                        path,
                        problem: Problem::Syscall { syscall, errno },
                    }
                    | SecretFileError::TargetUnsafe {
                        target: path,
                        problem: Problem::Syscall { syscall, errno },
                        ..
                    },
                ..
            } => io(path, syscall, errno),
            UpdateError::Token { path, .. } => super::denied("registry_token", &path, message),
            UpdateError::TokenInvalid { path, .. } => {
                invalid("registry_token").with("target", path)
            }
            UpdateError::Download { url, status } => {
                HelperError::new(ErrorKind::CommandFailed, message)
                    .with("reason", "download")
                    .with("target", url)
                    .with("http_status", status)
            }
            UpdateError::Redirect { url, .. } => super::denied("update_redirect", &url, message),
            UpdateError::TooLarge {
                what, size, max, ..
            } => HelperError::limit_exceeded(what, max, size),
            UpdateError::PublicKey => invalid("public_key"),
            UpdateError::Signature { url, .. } => invalid("signature").with("target", url),
            UpdateError::Staged {
                path,
                refusal: CandidateRefusal::Syscall { syscall, errno },
            } => io(path, syscall, errno),
            UpdateError::Staged { path, .. } => super::denied("update_staged", &path, message),
            UpdateError::VersionMismatch { expected, found } => invalid("version")
                .with("expected", expected)
                .with("found", found),
            UpdateError::PolicyRefused { path, stderr, .. } => invalid("policy")
                .with("target", path)
                .with("stderr", stderr),
            UpdateError::NixosUnitMissing { load_state } => {
                unavailable("nixos_upgrade_unit").with("load_state", load_state)
            }
            UpdateError::UnitState { .. } => {
                HelperError::new(ErrorKind::CommandFailed, message).with("reason", "unit_state")
            }
            UpdateError::Exec(e) => e.into(),
        }
    }
}

/// Run `helper.update` for `version`.
///
/// # Errors
///
/// [`UpdateError`]; see the module docs for the order.
pub fn update(
    cfg: &UpdateConfig,
    version: &HelperVersion,
) -> Result<HelperUpdateResult, UpdateError> {
    let section = cfg.update.as_ref().ok_or(UpdateError::NotConfigured)?;
    let installed = HelperVersion::parse(&cfg.installed_version).map_err(|_| {
        UpdateError::InstalledVersion {
            version: cfg.installed_version.clone(),
        }
    })?;
    let platform = cfg.programs.platform();
    let result = |action| HelperUpdateResult {
        platform,
        action,
        from: installed.to_string(),
        to: version.to_string(),
    };
    if *version == installed {
        return Ok(result(UpdateAction::Unchanged));
    }
    if *version < installed {
        return Err(UpdateError::Downgrade {
            installed,
            requested: version.clone(),
        });
    }
    match platform {
        Platform::Nixos => {
            start_nixos_upgrade(&cfg.programs)?;
            Ok(result(UpdateAction::Started))
        }
        Platform::Debian => {
            install(cfg, section, version)?;
            Ok(result(UpdateAction::Installed))
        }
    }
}

/// Run `helper.update_status`.
///
/// # Errors
///
/// On NixOS, the `systemctl` failure or an output it cannot read.
pub fn status(cfg: &UpdateConfig) -> Result<HelperUpdateStatusResult, UpdateError> {
    let platform = cfg.programs.platform();
    let (state, detail) = match platform {
        Platform::Debian => (UpdateState::Idle, None),
        Platform::Nixos => {
            let systemctl = cfg.programs.get(Program::Systemctl)?;
            let out = Cmd::new(systemctl)
                .lits(&[
                    "show",
                    "-p",
                    "ActiveState",
                    "-p",
                    "SubState",
                    "-p",
                    "Result",
                    NIXOS_UPGRADE_UNIT,
                ])
                .capture(&CaptureLimits::default())?
                .success()?;
            let text =
                std::str::from_utf8(out.stdout_bytes()).map_err(|_| UpdateError::UnitState {
                    reason: "output that is not UTF-8".into(),
                })?;
            let (state, detail) = unit_state(text)?;
            (state, Some(detail))
        }
    };
    Ok(HelperUpdateStatusResult {
        platform,
        state,
        installed_version: cfg.installed_version.clone(),
        detail,
    })
}

/// The update state from `systemctl show -p ActiveState -p SubState -p
/// Result`'s `KEY=value` lines: `running` while the unit is activating or
/// active, `failed` when its last `Result` is not `success`, otherwise
/// `idle`. The detail names all three.
fn unit_state(text: &str) -> Result<(UpdateState, String), UpdateError> {
    let props: BTreeMap<&str, &str> = text.lines().filter_map(|l| l.split_once('=')).collect();
    let get = |key: &'static str| {
        props
            .get(key)
            .copied()
            .ok_or_else(|| UpdateError::UnitState {
                reason: format!("no {key}"),
            })
    };
    let (active, sub, result) = (get("ActiveState")?, get("SubState")?, get("Result")?);
    let state = if matches!(active, "activating" | "active") {
        UpdateState::Running
    } else if result != "success" {
        UpdateState::Failed
    } else {
        UpdateState::Idle
    };
    Ok((
        state,
        format!("ActiveState={active} SubState={sub} Result={result}"),
    ))
}

/// `systemctl reset-failed` then `systemctl start --no-block
/// nixos-upgrade.service`, once the unit is known to be loaded. Fixed argvs: no request value reaches it.
fn start_nixos_upgrade(programs: &Programs) -> Result<(), UpdateError> {
    let systemctl = programs.get(Program::Systemctl)?;
    let out = Cmd::new(systemctl)
        .lits(&["show", "-p", "LoadState", "--value", NIXOS_UPGRADE_UNIT])
        .capture(&CaptureLimits::default())?
        .success()?;
    let load_state = std::str::from_utf8(out.stdout_bytes())
        .map(crate::line::strip_line_ending)
        .unwrap_or("<not UTF-8>");
    if load_state != "loaded" {
        return Err(UpdateError::NixosUnitMissing {
            load_state: load_state.chars().take(64).collect(),
        });
    }
    // A failed state left by an earlier run must not be read as this run's.
    Cmd::new(systemctl)
        .lits(&["reset-failed", NIXOS_UPGRADE_UNIT])
        .capture(&CaptureLimits::default())?
        .success()?;
    Cmd::new(systemctl)
        .lits(&["start", "--no-block", NIXOS_UPGRADE_UNIT])
        .capture(&CaptureLimits::default())?
        .success()?;
    Ok(())
}

/// The release binary's URL for `version` on `channel`: the asset of the
/// release tagged `v<version>`, built from the validated `releases_url` and
/// the version, nothing else.
pub fn release_url(releases_url: &str, channel: UpdateChannel, version: &HelperVersion) -> String {
    match channel {
        UpdateChannel::Release => {
            format!("{releases_url}/v{version}/{PACKAGE}-{RELEASE_TARGET}")
        }
    }
}

/// The hosts a redirect from `releases_url` may lead to: [`GITHUB_ASSET_HOSTS`]
/// when its host is exactly [`GITHUB_HOST`] (no port), otherwise none.
pub fn redirect_hosts(releases_url: &str) -> &'static [&'static str] {
    let authority = releases_url
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next());
    if authority == Some(GITHUB_HOST) {
        GITHUB_ASSET_HOSTS
    } else {
        &[]
    }
}

/// Whether `location`, a redirect's target, may be followed: at most
/// [`REDIRECT_URL_MAX`] bytes, `https://` followed by exactly one of `hosts`
/// and then `/` (so no userinfo, port or other host), and then
/// `[A-Za-z0-9-._~/?&=%+,;:]` only: no fragment (`#`), curl pattern
/// (`[]{}`), quote, space or control byte.
pub fn check_redirect(location: &str, hosts: &[&str]) -> Result<(), &'static str> {
    if hosts.is_empty() {
        return Err("redirects are followed only from github.com");
    }
    if location.len() > REDIRECT_URL_MAX {
        return Err("it is too long");
    }
    let rest = location
        .strip_prefix("https://")
        .ok_or("it is not an https:// URL")?;
    if !hosts.iter().any(|host| {
        rest.strip_prefix(host)
            .is_some_and(|path| path.starts_with('/'))
    }) {
        return Err("its host is not a GitHub release asset host");
    }
    if !rest.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'/'
                    | b'?'
                    | b'&'
                    | b'='
                    | b'%'
                    | b'+'
                    | b','
                    | b';'
                    | b':'
            )
    }) {
        return Err("it has a character outside [A-Za-z0-9-._~/?&=%+,;:]");
    }
    Ok(())
}

/// A download URL: `https://`, built by [`release_url`] from validated
/// parts, or a redirect target [`check_redirect`] accepted. One argv
/// element, after `--`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DownloadUrl(String);

impl sealed::Sealed for DownloadUrl {}
impl ArgValue for DownloadUrl {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// A file name in the binary's directory (`<binary>.new`, …), derived from
/// the binary's own validated name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StagedName(String);

impl sealed::Sealed for StagedName {}
impl ArgValue for StagedName {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// The policy path the staged release's `check-policy` reads: the file this
/// process loaded (absolute, so never a flag).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyPathArg(String);

impl sealed::Sealed for PolicyPathArg {}
impl ArgValue for PolicyPathArg {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// The registry token: `[A-Za-z0-9._~+/=-]`, 1 to 4096 bytes. Its `Debug`
/// never shows it.
struct RegistryToken(String);

impl std::fmt::Debug for RegistryToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RegistryToken(<redacted>)")
    }
}

impl RegistryToken {
    fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8")?;
        // The file's one trailing line ending is not the token's; every other
        // byte is.
        let token = crate::line::strip_line_ending(text);
        if token.is_empty() {
            return Err("is empty");
        }
        if !token.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
        }) {
            return Err("has a character outside [A-Za-z0-9._~+/=-] (one token, nothing else)");
        }
        Ok(Self(token.to_string()))
    }

    /// A curl config file setting the `Authorization` header, on a pipe whose
    /// write end is closed: what `--config /proc/self/fd/N` reads.
    fn config_pipe(&self) -> Result<std::io::PipeReader, Errno> {
        let as_errno = |e: std::io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
        let (reader, mut writer) = std::io::pipe().map_err(as_errno)?;
        // A few hundred bytes at most: within the pipe buffer, so the write
        // does not block with no reader yet.
        writer
            .write_all(format!("header = \"Authorization: Bearer {}\"\n", self.0).as_bytes())
            .map_err(as_errno)?;
        drop(writer);
        Ok(reader)
    }
}

/// The token from `cfg.token_path`: `None` when the file does not exist.
fn read_token(cfg: &UpdateConfig) -> Result<Option<RegistryToken>, UpdateError> {
    let path = &cfg.token_path;
    let fd = match check_secret_file(path, cfg.trust.owner(), &cfg.token_anchor) {
        Ok((_, fd)) => fd,
        Err(SecretFileError::Missing { .. }) => return Ok(None),
        Err(source) => {
            return Err(UpdateError::Token {
                path: path.clone(),
                source,
            });
        }
    };
    let bytes = read_capped(fd, TOKEN_MAX, "registry_token", path)?;
    RegistryToken::parse(&bytes)
        .map(Some)
        .map_err(|rule| UpdateError::TokenInvalid {
            path: path.clone(),
            rule,
        })
}

/// Read `fd` whole, refusing more than `max` bytes.
fn read_capped(
    fd: OwnedFd,
    max: u64,
    what: &'static str,
    path: &str,
) -> Result<Vec<u8>, UpdateError> {
    let mut bytes = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| UpdateError::Io {
            path: path.to_string(),
            syscall: "read",
            errno: Errno::from_io_error(&e).unwrap_or(Errno::IO),
        })?;
    if bytes.len() as u64 > max {
        return Err(UpdateError::TooLarge {
            what,
            path: path.to_string(),
            size: bytes.len() as u64,
            max,
        });
    }
    Ok(bytes)
}

/// The staged files in the binary's directory. Dropping this removes them;
/// after a successful install `<binary>.new` was renamed away, and only the
/// signature remains to remove.
struct Staging<'d> {
    dir: BorrowedFd<'d>,
    binary: StagedName,
    signature: StagedName,
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        for name in [&self.binary, &self.signature] {
            // Best effort: ENOENT after the rename, and nothing else to do
            // about any other failure on a path already failing.
            let _ = rustix::fs::unlinkat(self.dir, name.0.as_str(), AtFlags::empty());
        }
    }
}

impl<'d> Staging<'d> {
    /// Create `<binary>.new` (0700) and `<binary>.new.sig` (0600) in `dir`,
    /// exclusively, after removing any left by an interrupted update (the
    /// caller holds the update lock, so none is in use).
    fn create(dir: BorrowedFd<'d>, bin: &InstalledBinary) -> Result<Self, UpdateError> {
        let staging = Self {
            dir,
            binary: StagedName(format!("{}.new", bin.name)),
            signature: StagedName(format!("{}.new.sig", bin.name)),
        };
        for (name, mode) in [(&staging.binary, 0o700), (&staging.signature, 0o600)] {
            match rustix::fs::unlinkat(dir, name.0.as_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(errno) => {
                    return Err(UpdateError::Io {
                        path: bin.join(&name.0),
                        syscall: "unlinkat",
                        errno,
                    });
                }
            }
            // Closed at once: curl writes the file, and no writable fd to a
            // file that is about to run stays open in this process.
            rustix::fs::openat(
                dir,
                name.0.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(mode),
            )
            .map_err(|errno| UpdateError::Io {
                path: bin.join(&name.0),
                syscall: "openat",
                errno,
            })?;
        }
        Ok(staging)
    }
}

/// Open the binary's directory and check it: a directory owned by `owner`,
/// not group- or other-writable.
fn open_dir(path: &str, owner: u32) -> Result<OwnedFd, UpdateError> {
    fixed::open_nofollow(path, OFlags::RDONLY | OFlags::DIRECTORY)
        .map_err(|e| open_problem(e, "directory"))
        .and_then(|fd| trusted(fd, Kind::Dir, owner, 0o022))
        .map_err(|problem| UpdateError::Unsafe {
            path: path.to_string(),
            problem,
        })
}

/// Install `version` (Debian): see the module docs.
fn install(
    cfg: &UpdateConfig,
    section: &Update,
    version: &HelperVersion,
) -> Result<(), UpdateError> {
    if cfg.arch != SUPPORTED_ARCH {
        return Err(UpdateError::Arch { arch: cfg.arch });
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(section.public_key())
        .map_err(|_| UpdateError::PublicKey)?;
    let curl = cfg.programs.get(Program::Curl)?;
    let bin = cfg
        .binary
        .as_ref()
        .map_err(|reason| UpdateError::BinaryPath {
            reason: reason.clone(),
        })?;
    let owner = cfg.trust.owner();
    let dir = open_dir(&bin.dir, owner)?;
    // The lock is a second open of the directory, so that the fd curl is
    // given for its output does not carry the lock into the child.
    let lock = open_dir(&bin.dir, owner)?;
    lock_dir(&lock, cfg.lock_wait).map_err(|e| match e {
        DirLockError::Busy => UpdateError::Busy {
            path: bin.dir.clone(),
        },
        DirLockError::Flock(errno) => UpdateError::Io {
            path: bin.dir.clone(),
            syscall: "flock",
            errno,
        },
    })?;
    check_running(dir.as_fd(), bin)?;
    let token = read_token(cfg)?;

    let url = release_url(section.releases_url(), section.channel(), version);
    let sig_url = format!("{url}.sig");
    let hosts = redirect_hosts(section.releases_url());
    let staging = Staging::create(dir.as_fd(), bin)?;
    download(
        curl,
        dir.as_fd(),
        &staging.binary,
        &url,
        BINARY_MAX,
        token.as_ref(),
        hosts,
    )?;
    download(
        curl,
        dir.as_fd(),
        &staging.signature,
        &sig_url,
        SIGNATURE_MAX,
        token.as_ref(),
        hosts,
    )?;

    // Nothing downloaded runs before this passes.
    let staged_path = bin.join(&staging.binary.0);
    let fs_at = |path: &str| {
        let path = path.to_string();
        move |source| UpdateError::Fs { path, source }
    };
    let (staged, inode) = open_staged(dir.as_fd(), bin, &staging.binary, owner)?;
    let bytes = read_capped(
        fixed::reopen(&staged, OFlags::RDONLY).map_err(fs_at(&staged_path))?,
        BINARY_MAX,
        "release_binary",
        &url,
    )?;
    let (sig_fd, _) = open_staged(dir.as_fd(), bin, &staging.signature, owner)?;
    let sig = read_capped(
        fixed::reopen(&sig_fd, OFlags::RDONLY).map_err(fs_at(&bin.join(&staging.signature.0)))?,
        SIGNATURE_MAX,
        "release_signature",
        &sig_url,
    )?;
    verify(&key, &bytes, &sig).map_err(|reason| UpdateError::Signature {
        url: url.clone(),
        reason,
    })?;
    drop(bytes);

    fixed::chmod_via_proc(&staged, 0o755).map_err(fs_at(&staged_path))?;
    let program = ResolvedProgram::staged(&staged_path, Platform::Debian, inode, &cfg.trust)
        .map_err(|refusal| UpdateError::Staged {
            path: staged_path.clone(),
            refusal,
        })?;
    check_version(&program, version)?;
    check_policy(&program, &cfg.policy_path)?;

    keep_previous(dir.as_fd(), bin)?;
    // The staged bytes reach disk before the rename makes them the helper.
    // `staged` is an O_PATH fd, which cannot be synced: sync a read-only open.
    let synced = fixed::reopen(&staged, OFlags::RDONLY).map_err(fs_at(&staged_path))?;
    rustix::fs::fsync(&synced).map_err(|errno| UpdateError::Io {
        path: staged_path.clone(),
        syscall: "fsync",
        errno,
    })?;
    drop(synced);
    rustix::fs::renameat(
        dir.as_fd(),
        staging.binary.0.as_str(),
        dir.as_fd(),
        bin.name.as_str(),
    )
    .map_err(|errno| UpdateError::Io {
        path: bin.path(),
        syscall: "renameat",
        errno,
    })?;
    rustix::fs::fsync(&dir).map_err(|errno| UpdateError::Io {
        path: bin.dir.clone(),
        syscall: "fsync",
        errno,
    })?;
    Ok(())
}

/// The file at the binary's path must still be the running helper.
fn check_running(dir: BorrowedFd<'_>, bin: &InstalledBinary) -> Result<(), UpdateError> {
    let st =
        rustix::fs::statat(dir, bin.name.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| {
            UpdateError::Io {
                path: bin.path(),
                syscall: "fstatat",
                errno,
            }
        })?;
    if (st.st_dev, st.st_ino) != bin.inode || kind_of(st.st_mode) != Kind::File {
        return Err(UpdateError::BinaryReplaced { path: bin.path() });
    }
    Ok(())
}

/// A staged file, `O_PATH`, without following a symlink: a regular file
/// owned by `owner` with one link. Returns it and its (`st_dev`, `st_ino`).
fn open_staged(
    dir: BorrowedFd<'_>,
    bin: &InstalledBinary,
    name: &StagedName,
    owner: u32,
) -> Result<(OwnedFd, (u64, u64)), UpdateError> {
    let path = bin.join(&name.0);
    let unsafe_file = |problem| UpdateError::Unsafe {
        path: path.clone(),
        problem,
    };
    let fd = rustix::fs::openat(
        dir,
        name.0.as_str(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| UpdateError::Io {
        path: path.clone(),
        syscall: "openat",
        errno,
    })?;
    let st = rustix::fs::fstat(&fd).map_err(|errno| UpdateError::Io {
        path: path.clone(),
        syscall: "fstat",
        errno,
    })?;
    let found = kind_of(st.st_mode);
    if found != Kind::File {
        return Err(unsafe_file(Problem::WrongKind {
            expected: "regular file",
            found,
        }));
    }
    if st.st_uid != owner {
        return Err(unsafe_file(Problem::WrongOwner {
            uid: st.st_uid,
            expected: owner,
        }));
    }
    if st.st_nlink != 1 {
        return Err(UpdateError::Fs {
            path,
            source: crate::fsops::FsOpError::Hardlinked { nlink: st.st_nlink },
        });
    }
    Ok((fd, (st.st_dev, st.st_ino)))
}

/// Verify `sig` (the signature file's whole content) over `bytes`: exactly
/// [`SIGNATURE_LEN`] bytes, a strict RFC 8032 Ed25519 signature.
fn verify(key: &ed25519_dalek::VerifyingKey, bytes: &[u8], sig: &[u8]) -> Result<(), &'static str> {
    let raw: [u8; SIGNATURE_LEN] = sig
        .try_into()
        .map_err(|_| "is not exactly 64 bytes (a raw Ed25519 signature)")?;
    key.verify_strict(bytes, &ed25519_dalek::Signature::from_bytes(&raw))
        .map_err(|_| "does not verify under update.public_key")
}

/// Download `url` into `name` in `dir`, `max` bytes at most. The answer
/// must be HTTP 200, or, when `hosts` is not empty, a redirect to a URL
/// [`check_redirect`] accepts against `hosts`, fetched once more (without
/// the token, following nothing) and answering 200 itself.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is a distinct, already-validated part of one download"
)]
fn download(
    curl: &ResolvedProgram,
    dir: BorrowedFd<'_>,
    name: &StagedName,
    url: &str,
    max: u64,
    token: Option<&RegistryToken>,
    hosts: &[&str],
) -> Result<(), UpdateError> {
    let (status, location) = fetch(curl, dir, name, url, max, token)?;
    if status == "200" {
        return Ok(());
    }
    let redirect = matches!(status.as_str(), "301" | "302" | "303" | "307" | "308");
    if !redirect || hosts.is_empty() {
        return Err(UpdateError::Download {
            url: url.to_string(),
            status: status.chars().take(16).collect(),
        });
    }
    check_redirect(&location, hosts).map_err(|reason| UpdateError::Redirect {
        url: url.to_string(),
        location: location.chars().take(256).collect(),
        reason,
    })?;
    let (status, _) = fetch(curl, dir, name, &location, max, None)?;
    if status != "200" {
        return Err(UpdateError::Download {
            url: url.to_string(),
            status: status.chars().take(16).collect(),
        });
    }
    Ok(())
}

/// One `curl` run: `url` into `name` in `dir`, https only, no redirect
/// followed, no URL pattern expanded, `max` bytes at most. Returns the HTTP
/// status and the redirect target (empty unless the answer redirects).
fn fetch(
    curl: &ResolvedProgram,
    dir: BorrowedFd<'_>,
    name: &StagedName,
    url: &str,
    max: u64,
    token: Option<&RegistryToken>,
) -> Result<(String, String), UpdateError> {
    let config = token
        .map(RegistryToken::config_pipe)
        .transpose()
        .map_err(|errno| UpdateError::Io {
            path: "pipe".into(),
            syscall: "pipe",
            errno,
        })?;
    let url_arg = DownloadUrl(url.to_string());
    let mut cmd = Cmd::new(curl)
        // First, or curl has already read a .curlrc.
        .lit("--disable")
        .lits(&[
            "--silent",
            "--show-error",
            "--fail",
            "--proto",
            "=https",
            "--globoff",
            "--max-redirs",
            "0",
            "--write-out",
            "%{http_code} %{redirect_url}",
        ])
        .opt("--connect-timeout", &CONNECT_TIMEOUT_SECS)
        .and_then(|c| c.opt("--max-time", &TRANSFER_TIMEOUT_SECS))
        .and_then(|c| c.opt("--max-filesize", &max))
        .and_then(|c| c.lit("--output").fd_child(dir, name))
        .map_err(ExecError::from)?
        // The cap curl enforces itself only when it knows the size up front;
        // the kernel's file-size limit holds for any body, on any curl.
        .file_size_limit(max);
    if let Some(reader) = &config {
        cmd = cmd
            .lit("--config")
            .fd_path(reader.as_fd())
            .map_err(ExecError::from)?;
    }
    let out = cmd
        .end_of_options()
        .arg(&url_arg)
        .map_err(ExecError::from)?
        .capture(&CaptureLimits {
            stdout_max: 2 * REDIRECT_URL_MAX,
            timeout: Duration::from_secs(TRANSFER_TIMEOUT_SECS + CONNECT_TIMEOUT_SECS),
            ..CaptureLimits::default()
        })?
        .success()?;
    // `<status> <redirect target>`: the target, a URL, has no space.
    let written = String::from_utf8_lossy(out.stdout_bytes());
    let (status, location) = written.split_once(' ').unwrap_or((&written, ""));
    Ok((status.to_string(), location.to_string()))
}

/// The staged release's `--version` must print `hlctrl-priv <version>`.
fn check_version(program: &ResolvedProgram, version: &HelperVersion) -> Result<(), UpdateError> {
    let out = Cmd::new(program)
        .lit("--version")
        .capture(&CaptureLimits {
            timeout: STAGED_RUN_TIMEOUT,
            ..CaptureLimits::default()
        })?
        .success()?;
    let expected = format!("{PACKAGE} {version}");
    let found = String::from_utf8_lossy(out.stdout_bytes());
    if crate::line::strip_line_ending(&found) != expected {
        return Err(UpdateError::VersionMismatch {
            expected,
            found: found.chars().take(128).collect(),
        });
    }
    Ok(())
}

/// The staged release's `check-policy <policy path>` must accept the
/// policy this helper loaded.
fn check_policy(program: &ResolvedProgram, policy_path: &str) -> Result<(), UpdateError> {
    let out = Cmd::new(program)
        .lit("check-policy")
        .arg(&PolicyPathArg(policy_path.to_string()))
        .map_err(ExecError::from)?
        .capture(&CaptureLimits {
            timeout: STAGED_RUN_TIMEOUT,
            ..CaptureLimits::default()
        })?;
    if !out.status().success() {
        return Err(UpdateError::PolicyRefused {
            path: policy_path.to_string(),
            status: out.status(),
            stderr: out.stderr().text.clone(),
        });
    }
    Ok(())
}

/// Copy the installed binary to `<binary>.prev`, with the installed file's
/// owner and group, mode 0755. An existing `.prev` is replaced.
fn keep_previous(dir: BorrowedFd<'_>, bin: &InstalledBinary) -> Result<(), UpdateError> {
    let prev = format!("{}.prev", bin.name);
    let prev_path = bin.join(&prev);
    let io = |path: &str, syscall| {
        let path = path.to_string();
        move |errno| UpdateError::Io {
            path,
            syscall,
            errno,
        }
    };
    let src = rustix::fs::openat(
        dir,
        bin.name.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io(&bin.path(), "openat"))?;
    let st = rustix::fs::fstat(&src).map_err(io(&bin.path(), "fstat"))?;
    match rustix::fs::unlinkat(dir, prev.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(errno) => return Err(io(&prev_path, "unlinkat")(errno)),
    }
    let dst = rustix::fs::openat(
        dir,
        prev.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o700),
    )
    .map_err(io(&prev_path, "openat"))?;
    let copied = (|| {
        let mut from = std::fs::File::from(src);
        let mut to = std::fs::File::from(
            dst.try_clone()
                .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?,
        );
        std::io::copy(&mut from, &mut to)
            .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?;
        rustix::fs::fchown(
            &dst,
            Some(rustix::fs::Uid::from_raw(st.st_uid)),
            Some(rustix::fs::Gid::from_raw(st.st_gid)),
        )?;
        rustix::fs::fchmod(&dst, Mode::from_raw_mode(0o755))?;
        rustix::fs::fsync(&dst)
    })();
    if let Err(errno) = copied {
        let _ = rustix::fs::unlinkat(dir, prev.as_str(), AtFlags::empty());
        return Err(io(&prev_path, "copy")(errno));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
