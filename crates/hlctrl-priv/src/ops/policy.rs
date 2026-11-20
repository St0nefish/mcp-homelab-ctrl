//! `policy.sync` (§11.2): bring the node's config clone up to date with its
//! origin, then validate the policy file it now holds.
//!
//! Nothing comes from the request: the op takes no params. The clone is the
//! git work tree that contains the configured policy file
//! ([`POLICY_PATH_ENV`](crate::policy::load::POLICY_PATH_ENV)); the remote is
//! the clone's own `origin`; the branch is the one the clone has checked out;
//! the credentials are the root-owned file at [`CONFIG_CREDENTIALS_PATH`],
//! read by a get-only credential helper passed to each git command as
//! `-c credential.helper=…` and never written into the clone's
//! configuration. git never writes the credentials file: a `401` (which
//! makes git ask its helpers to erase the credential) and a successful
//! fetch (which makes it ask them to store it) both leave it as it was.
//!
//! The steps:
//!
//! 1. find the clone: the nearest ancestor directory of the policy file that
//!    holds `.git`; the work tree, `.git` and `.git/config` must be owned by
//!    the policy's owner (root) and not group- or other-writable, because git
//!    acts on what that configuration says;
//! 2. the credentials file must be a regular file owned by root, with no
//!    group or other permission bits. It may be a symlink (agenix installs
//!    secrets that way) only if the path it resolves to passes the same
//!    checks and every directory above that target is owned by root and not
//!    group- or other-writable; git is then given the resolved path;
//! 3. take an exclusive `flock` on `.git`, held until the sync returns: one
//!    sync of a clone at a time, across every `serve` process. A sync that
//!    cannot take it within [`SYNC_LOCK_WAIT`] fails as `locked`;
//! 4. `git symbolic-ref --quiet --short HEAD`: the current branch, a
//!    validated [`BranchName`]; a git lock file left in `.git`
//!    ([`GIT_LOCK_FILES`], or the branch's ref lock) fails the sync as
//!    `conflict`, reason `clone_locked`, before git runs again;
//! 5. `git rev-parse --verify HEAD^{commit}`: the installed commit;
//! 6. `git fetch -- origin <branch>` (no `--depth`: in a shallow clone this
//!    brings the commits from the installed one to the new tip, which the
//!    ancestry check needs), then `git rev-parse --verify FETCH_HEAD^{commit}`
//!    once: the fetched commit's [`ObjectId`], which every later step names
//!    instead of `FETCH_HEAD`;
//! 7. unless it is the installed commit, `git merge-base --is-ancestor
//!    <installed> <fetched>`: a fetched commit that does not descend from the
//!    installed one (a rewound or force-pushed branch) is refused
//!    (`conflict`, reason `not_fast_forward`);
//! 8. when the node pins policy signers ([`CONFIG_SIGNERS_PATH`], loaded and
//!    checked with `ssh-keygen` resolved before step 3; see `signers`): the
//!    directory of the policy file in the fetched commit must be the one the
//!    installed commit has, or the one a non-merge commit in
//!    `installed..fetched` touching it has and that commit must carry a valid
//!    SSH signature, namespace `git`, from a pinned key. Otherwise the sync
//!    is refused (`validation_failed`, reason `commit_signature`) with the
//!    clone and the live policy as they were. An unsafe or empty signers file,
//!    or one below an unsafe directory, is `denied`, rule `config_signers`;
//! 9. the policy file of the fetched commit is the configured policy path
//!    (a `.yaml` or `.yml` file, [`require_yaml_path`]), which
//!    `git ls-tree <fetched> -- <that path relative to the clone>` must list
//!    as a regular file: listed as anything else (a symlink, a directory, a
//!    submodule) it is refused; not listed is a refusal too. Its blob
//!    (`git cat-file blob <fetched>:<that path>`; in a blob-less clone git
//!    fetches just that blob, with the same credentials) is validated as YAML
//!    as `hlctrl-priv check-policy` validates a file ([`check_bytes`]), and
//!    its `peer_uid` must be the one the connection's policy names
//!    ([`SyncError::PeerUidChanged`]), so that a synced policy cannot lock
//!    the controller out;
//! 10. only if it passed, `git reset --hard <fetched> --`; then the live file
//!     is read again as the loader reads it ([`check`]). If that read fails,
//!     names another file than the validated one, or its digest is not the
//!     validated blob's (a `.gitattributes` conversion rewrote it on
//!     checkout), the clone is
//!     reset back to the installed commit and the sync fails
//!     ([`SyncError::CheckoutDiffers`]). The returned digest is that of the
//!     file as read back.
//!
//! A refused policy is an error (`validation_failed`), never a success, and
//! the work tree and the live policy file are left as they were. This op is
//! also served when the policy did not load
//! ([`Server::with_recovery`](crate::server::Server::with_recovery)), so that
//! sync can repair it.
//!
//! The connection that ran the sync keeps the policy it loaded at start; the
//! next connection (a new `hlctrl-priv serve` process) loads the new one.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use crate::exec::cmd::sealed;
use crate::exec::{
    ArgValue, CaptureLimits, ChildStatus, Cmd, ExecError, Program, Programs, ResolvedProgram,
};
use crate::fsops::fixed;
use crate::fsops::stat::{kind_of, mode_bits};
use crate::policy::load::{
    CheckOpts, LoadConfig, LoadError, check, check_bytes, policy_ancestors, require_yaml_path,
};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::{NoParams, PolicySync, PolicySyncResult};
use crate::proto::types::Kind;
use crate::server::Dispatcher;

mod bootstrap;
mod signers;
pub use bootstrap::{
    Bootstrap, CONFIG_DIR_ENV, CONFIG_URL_ENV, DEFAULT_CONFIG_DIR, NodeName, RepoUrl,
};
pub use signers::{CONFIG_SIGNERS_PATH, SignatureRefusal, SignersProblem};

/// The git credentials file `policy.sync` fetches with. Compiled in: no
/// policy, environment or request names another.
pub const CONFIG_CREDENTIALS_PATH: &str = "/root/.config/git/credentials-hlctrl-config";

/// The account the controller's relay runs as (sshd's `Match User`, the
/// socket's group). When the policy did not load there is no `peer_uid`; this
/// account's uid, looked up in the passwd file, is then the one non-root peer
/// the recovery ops ([`register`]) are served to.
pub const RECOVERY_PEER_ACCOUNT: &str = "hlctrl";

/// How long a sync waits for another sync of the same clone to finish.
pub const SYNC_LOCK_WAIT: Duration = Duration::from_secs(10);

/// How often a waiting sync retries the clone's lock.
const SYNC_LOCK_POLL: Duration = Duration::from_millis(50);

/// The lock files in `.git` that git creates for an update and removes when
/// it ends. With the sync's own lock held, one that exists was left by a git
/// command that was killed (or by a git run by hand in the clone).
pub const GIT_LOCK_FILES: [&str; 5] = [
    "index.lock",
    "shallow.lock",
    "HEAD.lock",
    "packed-refs.lock",
    "config.lock",
];

/// What `policy.sync` needs, built once per process. It does not depend on a
/// loaded policy.
pub struct SyncConfig {
    /// Where the policy file is and who must own it: the configuration
    /// `serve` loads with.
    pub load: LoadConfig,
    /// What the synced file must pass: [`CheckOpts::default`] in production,
    /// the checks of `hlctrl-priv check-policy` without flags.
    pub check: CheckOpts,
    /// The credentials file: [`CONFIG_CREDENTIALS_PATH`] in production.
    pub credentials: String,
    /// The topmost directory whose ownership and mode are checked when
    /// `credentials` is a symlink, and above `signers` (always): `/` in
    /// production, so every directory above the resolved target and above
    /// the signers file is checked. Only this module's tests move it.
    credentials_anchor: String,
    /// The pinned policy signers: [`CONFIG_SIGNERS_PATH`] in production.
    /// Absent, fetched commits are installed unsigned.
    pub signers: String,
    /// The first-time clone, when the unit names a repository
    /// ([`CONFIG_URL_ENV`]): `Err` holds why that configuration is unusable.
    /// `None` leaves a missing clone a [`SyncError::NotAClone`].
    pub bootstrap: Option<Result<Bootstrap, String>>,
    pub programs: Arc<Programs>,
    /// How long to wait for another sync of the clone: [`SYNC_LOCK_WAIT`].
    pub lock_wait: Duration,
}

impl SyncConfig {
    /// The production configuration for a helper that loads with `load`.
    pub fn new(load: LoadConfig, programs: Arc<Programs>) -> Self {
        Self {
            load,
            check: CheckOpts::default(),
            credentials: CONFIG_CREDENTIALS_PATH.to_string(),
            credentials_anchor: "/".to_string(),
            signers: CONFIG_SIGNERS_PATH.to_string(),
            bootstrap: None,
            programs,
            lock_wait: SYNC_LOCK_WAIT,
        }
    }

    /// This configuration with the bootstrap named by the unit's
    /// [`CONFIG_DIR_ENV`] and [`CONFIG_URL_ENV`] values (see
    /// [`Bootstrap::from_env`]).
    #[must_use]
    pub fn with_bootstrap_env(mut self, dir: Option<&OsStr>, url: Option<&OsStr>) -> Self {
        self.bootstrap = Bootstrap::from_env(dir, url, &self.load.policy_path);
        self
    }
}

/// Whether `path` is absolute and of `[A-Za-z0-9._/-]` only: safe to place
/// in a credential helper, which git runs through the shell.
pub(crate) fn is_plain_path(path: &str) -> bool {
    path.starts_with('/')
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

/// The `-c` value `credential.helper=!f() { … }; f`: a get-only helper that
/// answers `get` with git's own `credential-store` reading the credentials
/// file, and ignores `store` and `erase`, so git never rewrites or empties
/// the file. git runs a helper through the shell, so both the git path and
/// the credentials path are limited to `[A-Za-z0-9._/-]`, absolute.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CredentialHelper(String);

impl CredentialHelper {
    /// The helper for the credentials file at `path`, run by the git at
    /// `git` (a resolved, root-owned program path).
    fn for_file(git: &str, path: &str) -> Result<Self, Problem> {
        if !is_plain_path(git) || !is_plain_path(path) {
            return Err(Problem::NotAPlainPath);
        }
        Ok(Self(format!(
            "credential.helper=!f() {{ if test \"$1\" = get; then exec {git} credential-store --file={path} get; fi; }}; f"
        )))
    }
}

impl sealed::Sealed for CredentialHelper {}
impl ArgValue for CredentialHelper {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// Register `policy.sync`. The synced policy must name the `peer_uid` of the
/// connection's policy (the recovery uid when the policy did not load).
pub fn register(d: &mut Dispatcher, cfg: &Arc<SyncConfig>) {
    let cfg = cfg.clone();
    d.register::<PolicySync, _>(move |ctx, NoParams {}| {
        sync(&cfg, ctx.policy().peer_uid()).map_err(HelperError::from)
    });
}

/// The branch the clone has checked out, as git's `--short` names it: a
/// value read from the clone, never from a request. `[A-Za-z0-9._/-]`, at
/// most 255 bytes, no leading `-`, no empty, `.`-led or `..` component, not
/// ending in `.lock` or `/`. It reaches git as one argv element, after `--`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchName(String);

impl BranchName {
    /// # Errors
    ///
    /// Why `s` is not a branch name this op fetches.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        if s.is_empty() {
            return Err("is empty");
        }
        if s.len() > 255 {
            return Err("is longer than 255 bytes");
        }
        if s.starts_with('-') {
            return Err("starts with `-`");
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
        {
            return Err("has a character outside [A-Za-z0-9._/-]");
        }
        if s.split('/').any(|c| c.is_empty() || c.starts_with('.')) {
            return Err("has an empty or `.`-led component");
        }
        if s.contains("..") || s.ends_with(".lock") {
            return Err("contains `..` or ends in `.lock`");
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl sealed::Sealed for BranchName {}
impl ArgValue for BranchName {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// A commit id as `git rev-parse` prints it: 40 (SHA-1) or 64 (SHA-256)
/// lowercase hex digits. Read from the clone, never from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectId(String);

impl ObjectId {
    /// # Errors
    ///
    /// Why `s` is not an object id.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        if s.len() != 40 && s.len() != 64 {
            return Err("is not 40 or 64 characters long");
        }
        if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err("has a character outside [0-9a-f]");
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ObjectId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl sealed::Sealed for ObjectId {}
impl ArgValue for ObjectId {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// What is wrong with a path `policy.sync` trusts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    Symlink,
    WrongKind {
        expected: &'static str,
        found: Kind,
    },
    WrongOwner {
        uid: u32,
        expected: u32,
    },
    /// Group- or other-writable.
    Writable {
        mode: u32,
    },
    /// Any group or other permission bit, on the credentials.
    Accessible {
        mode: u32,
    },
    Syscall {
        syscall: &'static str,
        errno: Errno,
    },
    /// The credentials path, or the git that reads them, is not absolute or
    /// has a character outside `[A-Za-z0-9._/-]` (git runs the credential
    /// helper through a shell).
    NotAPlainPath,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Problem::Symlink => f.write_str("is a symlink"),
            Problem::WrongKind { expected, found } => {
                write!(f, "is a {found:?}, not a {expected}")
            }
            Problem::WrongOwner { uid, expected } => {
                write!(f, "is owned by uid {uid}, not {expected}")
            }
            Problem::Writable { mode } => {
                write!(f, "has mode {mode:#o}: group- or other-writable")
            }
            Problem::Accessible { mode } => write!(
                f,
                "has mode {mode:#o}: it must grant nothing to group or other"
            ),
            Problem::Syscall { syscall, errno } => write!(f, "{syscall} failed: {errno}"),
            Problem::NotAPlainPath => {
                f.write_str("is not an absolute path of [A-Za-z0-9._/-] only")
            }
        }
    }
}

/// Why `policy.sync` failed. The structure is kept to the wire boundary
/// ([`From<SyncError> for HelperError`]).
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// No ancestor directory of the policy file holds `.git`.
    #[error("policy file {policy} is not inside a git work tree")]
    NotAClone { policy: String },
    /// The work tree, `.git` or `.git/config` fails the ownership rules.
    #[error("config clone {path} {problem}")]
    CloneUnsafe { path: String, problem: Problem },
    #[error("config clone credentials {path} do not exist")]
    CredentialsMissing { path: String },
    #[error("config clone credentials {path} {problem}")]
    CredentialsUnsafe { path: String, problem: Problem },
    /// The credentials are a symlink and `target`, what it resolves to or a
    /// directory above it, fails the checks.
    #[error("config clone credentials {path} resolve to {target}, which {problem}")]
    CredentialsTargetUnsafe {
        path: String,
        target: String,
        problem: Problem,
    },
    /// The bootstrap configuration ([`CONFIG_URL_ENV`], [`CONFIG_DIR_ENV`],
    /// the policy path) is unusable, and a clone is missing.
    #[error("config clone bootstrap is misconfigured: {reason}")]
    BootstrapConfig { reason: String },
    /// A bootstrap is configured for `expected`, but the clone found for the
    /// policy file is `found`.
    #[error("config clone {found} is not the configured clone directory {expected}")]
    BootstrapDirMismatch { found: String, expected: String },
    /// `path`, where the bootstrap makes the clone or its staging
    /// directory, exists and is not an empty directory; the helper removes
    /// only an empty one.
    #[error("config clone bootstrap: {path} exists and is not an empty directory")]
    BootstrapBlocked { path: String },
    /// Another sync of the clone held its lock for the whole wait.
    #[error("config clone {path}: another policy.sync is running")]
    Busy { path: String },
    /// A git lock file exists in the clone: a git command was interrupted
    /// there, or is running outside the helper.
    #[error(
        "config clone lock file {lock} exists: a git command in the clone was interrupted or is still running; remove the file once no git runs there"
    )]
    CloneLocked { path: String, lock: String },
    /// `HEAD` is detached or unborn: there is no branch to fetch.
    #[error("config clone {path} has no branch checked out")]
    NoBranch { path: String },
    #[error("config clone {path}: the checked-out branch {reason}")]
    BadBranch { path: String, reason: &'static str },
    /// `git rev-parse` printed something that is not an object id.
    #[error("config clone {path}: the {what} commit id git printed {reason}")]
    BadObjectId {
        path: String,
        what: &'static str,
        reason: &'static str,
    },
    /// The fetched commit does not descend from the installed one.
    #[error(
        "config clone {path}: the fetched commit {fetched} does not descend from the installed commit {installed}; the branch was rewound or force-pushed"
    )]
    NotFastForward {
        path: String,
        installed: ObjectId,
        fetched: ObjectId,
    },
    /// The pinned signers file ([`CONFIG_SIGNERS_PATH`]) exists but is
    /// unsafe, unreadable or holds no key: nothing is fetched or installed.
    #[error("policy signers file {path} {problem}")]
    Signers {
        path: String,
        problem: SignersProblem,
    },
    /// No signature from a pinned key endorses the node's directory in the
    /// fetched commit; the work tree and the live policy were not touched.
    #[error(
        "the fetched commit {fetched} changes {dir} without a valid signature from a key in the node's allowed signers: {refusal}{}",
        commit.as_ref().map(|c| format!(" (commit {c})")).unwrap_or_default()
    )]
    Signature {
        /// The policy file.
        path: String,
        /// The node's directory in the clone.
        dir: String,
        /// The installed commit; `None` at a first clone.
        installed: Option<ObjectId>,
        fetched: ObjectId,
        /// The newest commit whose node directory is the fetched one, when
        /// there is one.
        commit: Option<ObjectId>,
        refusal: SignatureRefusal,
    },
    /// The scratch memfd that hands a signature to `ssh-keygen` could not be
    /// made.
    #[error("policy signature check: {syscall} failed: {errno}")]
    SignatureScratch { syscall: &'static str, errno: Errno },
    /// A git command failed.
    #[error(transparent)]
    Exec(#[from] ExecError),
    /// The fetched policy file was refused; the work tree was not updated.
    #[error("the fetched policy file is refused: {source}")]
    Policy {
        path: String,
        #[source]
        source: Box<LoadError>,
    },
    /// The fetched policy is valid but names another `peer_uid` than the
    /// connection's policy: applying it would refuse the controller.
    #[error(
        "the fetched policy file {path} names peer_uid {synced}, not the current {current}; a peer_uid change is installed by hand"
    )]
    PeerUidChanged {
        path: String,
        current: u32,
        synced: u32,
    },
    /// After the checkout the live file did not read back as the validated
    /// blob, or the loader read another file; the clone was reset to the
    /// installed commit.
    #[error(
        "the checked-out policy file {path} is not the validated blob {validated} (read back: {} from {}); the clone was reset to {installed}",
        found.as_deref().unwrap_or("unreadable"),
        found_path.as_deref().unwrap_or(path)
    )]
    CheckoutDiffers {
        /// The validated file.
        path: String,
        validated: String,
        /// The digest read back, when the file read and validated at all.
        found: Option<String>,
        /// The file read back, when it read and validated at all.
        found_path: Option<Box<str>>,
        installed: ObjectId,
        /// Why the read-back failed, when it did.
        #[source]
        source: Option<Box<LoadError>>,
    },
    /// Resetting the clone back to the installed commit failed after the
    /// checkout was refused: the live file may be the refused one.
    #[error(
        "config clone {path}: resetting to the installed commit {installed} after a refused checkout failed: {source}"
    )]
    RollbackFailed {
        path: String,
        installed: ObjectId,
        #[source]
        source: Box<ExecError>,
    },
}

impl From<SyncError> for HelperError {
    /// The one conversion of a sync failure to the wire envelope (§4.5).
    fn from(e: SyncError) -> Self {
        let message = e.to_string();
        let syscall = |syscall: &str, errno: Errno| {
            HelperError::new(ErrorKind::Io, message.clone())
                .with("errno", errno.raw_os_error())
                .with("syscall", syscall)
        };
        match e {
            SyncError::NotAClone { policy } => HelperError::new(ErrorKind::Unavailable, message)
                .with("feature", "config_clone")
                .with("target", policy),
            SyncError::CloneUnsafe {
                problem: Problem::Syscall { syscall: s, errno },
                path,
            } => syscall(s, errno).with("target", path),
            SyncError::CloneUnsafe { path, .. } => super::denied("config_clone", &path, message),
            SyncError::BootstrapConfig { .. } => HelperError::new(ErrorKind::Unavailable, message)
                .with("feature", "config_bootstrap"),
            SyncError::BootstrapDirMismatch { found: path, .. }
            | SyncError::BootstrapBlocked { path } => super::denied("config_clone", &path, message),
            SyncError::CredentialsMissing { path } => {
                HelperError::new(ErrorKind::Unavailable, message)
                    .with("feature", "config_credentials")
                    .with("target", path)
            }
            SyncError::CredentialsUnsafe {
                problem: Problem::Syscall { syscall: s, errno },
                path,
            }
            | SyncError::CredentialsTargetUnsafe {
                problem: Problem::Syscall { syscall: s, errno },
                target: path,
                ..
            } => syscall(s, errno).with("target", path),
            SyncError::CredentialsUnsafe { path, .. }
            | SyncError::CredentialsTargetUnsafe { target: path, .. } => {
                super::denied("config_credentials", &path, message)
            }
            SyncError::Busy { path } => HelperError::new(ErrorKind::Locked, message)
                .with("reason", "policy_sync")
                .with("target", path),
            SyncError::CloneLocked { lock, .. } => HelperError::new(ErrorKind::Conflict, message)
                .with("reason", "clone_locked")
                .with("target", lock),
            SyncError::NoBranch { path } | SyncError::BadBranch { path, .. } => {
                HelperError::new(ErrorKind::Conflict, message)
                    .with("reason", "branch")
                    .with("target", path)
            }
            SyncError::BadObjectId { path, .. } => {
                HelperError::new(ErrorKind::CommandFailed, message)
                    .with("reason", "object_id")
                    .with("target", path)
            }
            SyncError::NotFastForward {
                path,
                installed,
                fetched,
            } => HelperError::new(ErrorKind::Conflict, message)
                .with("reason", "not_fast_forward")
                .with("target", path)
                .with("installed", installed.as_str())
                .with("fetched", fetched.as_str()),
            SyncError::Signers { path, .. } => super::denied("config_signers", &path, message),
            SyncError::Signature {
                path,
                dir,
                installed,
                fetched,
                commit,
                refusal,
            } => {
                let mut h = HelperError::new(ErrorKind::ValidationFailed, message)
                    .with("reason", "commit_signature")
                    .with("target", path)
                    .with("dir", dir)
                    .with("fetched", fetched.as_str())
                    .with("signature", refusal.as_str());
                if let Some(installed) = installed {
                    h = h.with("installed", installed.as_str());
                }
                if let Some(commit) = commit {
                    h = h.with("commit", commit.as_str());
                }
                h
            }
            SyncError::SignatureScratch { syscall: s, errno } => syscall(s, errno),
            SyncError::Exec(e) => e.into(),
            SyncError::Policy { path, .. } => {
                HelperError::new(ErrorKind::ValidationFailed, message)
                    .with("reason", "policy")
                    .with("target", path)
            }
            SyncError::PeerUidChanged {
                path,
                current,
                synced,
            } => HelperError::new(ErrorKind::ValidationFailed, message)
                .with("reason", "peer_uid")
                .with("target", path)
                .with("current", current)
                .with("synced", synced),
            SyncError::CheckoutDiffers { path, .. } => {
                HelperError::new(ErrorKind::ValidationFailed, message)
                    .with("reason", "checkout_differs")
                    .with("target", path)
            }
            SyncError::RollbackFailed { path, source, .. } => {
                let mut h = HelperError::from(*source)
                    .with("reason", "rollback_failed")
                    .with("target", path);
                h.message = message;
                h
            }
        }
    }
}

/// Run `policy.sync`. `current_peer_uid` is the `peer_uid` of the policy the
/// connection is served under; the synced policy must name the same one.
/// `0` (recovery with no [`RECOVERY_PEER_ACCOUNT`] on the node: only root is
/// served, and no policy may name uid 0) imposes nothing.
///
/// # Errors
///
/// [`SyncError`]; see the module docs for the order.
pub fn sync(cfg: &SyncConfig, current_peer_uid: u32) -> Result<PolicySyncResult, SyncError> {
    let owner = cfg.load.expected_owner;
    let clone_path = match (find_clone(&cfg.load.policy_path), &cfg.bootstrap) {
        // A configured bootstrap names the one directory the clone lives in.
        (Ok(found), Some(Ok(b))) => b.expect_dir(found)?,
        (Ok(found), _) => found,
        (Err(SyncError::NotAClone { .. }), Some(Ok(b))) => bootstrap::bootstrap_clone(cfg, b)?,
        (Err(SyncError::NotAClone { .. }), Some(Err(reason))) => {
            return Err(SyncError::BootstrapConfig {
                reason: reason.clone(),
            });
        }
        (Err(e), _) => return Err(e),
    };
    let clone = open_clone(&clone_path, owner)?;
    let git = cfg.programs.get(Program::Git)?;
    let mut helper =
        check_credentials(&cfg.credentials, git.path(), owner, &cfg.credentials_anchor)?;
    // The pinned signers, before anything is fetched: an unsafe file, or a
    // node without `ssh-keygen`, refuses the sync outright.
    let signers = signers::load(&cfg.signers, owner, &cfg.credentials_anchor)?;
    let keygen = match &signers {
        Some(_) => Some(cfg.programs.get(Program::SshKeygen)?),
        None => None,
    };

    // Held until this function returns: one sync of the clone at a time.
    lock_clone(&clone, &clone_path, cfg.lock_wait)?;
    let tree = clone.tree.as_fd();

    let branch = current_branch(git, tree, &clone_path)?;
    check_no_git_locks(&clone, &clone_path, &branch)?;
    let installed = rev_parse(git, tree, &clone_path, "HEAD^{commit}", "installed")?;

    with_current_credentials(cfg, git.path(), &mut helper, |helper| {
        fetch_cmd(git, tree, helper)?
            .end_of_options()
            .lit("origin")
            .arg(&branch)
            .map_err(ExecError::from)?
            .capture(&CaptureLimits::default())?
            .success()?;
        Ok(())
    })?;
    // The one read of FETCH_HEAD: every later step names this commit.
    let fetched = rev_parse(git, tree, &clone_path, "FETCH_HEAD^{commit}", "fetched")?;
    if fetched != installed && !is_ancestor(git, tree, &installed, &fetched)? {
        return Err(SyncError::NotFastForward {
            path: clone_path,
            installed,
            fetched,
        });
    }
    // With pinned signers, the node's directory in the fetched commit must
    // be endorsed by a signature before anything else is read from it.
    if let (Some(signers), Some(keygen)) = (&signers, keygen) {
        signers::Verifier {
            git,
            keygen,
            tree,
            helper: &helper,
            signers,
            dir: &signers::NodeDir::of_policy(&cfg.load.policy_path, &clone_path)?,
            policy_path: &cfg.load.policy_path,
        }
        .verify(Some(&installed), &fetched)?;
    }

    // Validate the fetched policy before the work tree is touched: a refused
    // file leaves the live one as it was. The file is the configured policy
    // path in the fetched commit.
    let (policy_file, blob) = fetched_policy(
        git,
        tree,
        &helper,
        &fetched,
        &cfg.load.policy_path,
        &clone_path,
    )?;
    let out = with_credentials(git, tree, &helper)?
        .lits(&["cat-file", "blob"])
        .arg(&blob)
        .map_err(ExecError::from)?
        .capture(&CaptureLimits::default())?
        .success()?;
    let checked =
        check_bytes(&cfg.load, cfg.check, &policy_file, out.stdout_bytes()).map_err(|source| {
            SyncError::Policy {
                path: policy_file.clone(),
                source: Box::new(source),
            }
        })?;
    let synced = checked.policy.peer_uid();
    if current_peer_uid != 0 && synced != current_peer_uid {
        return Err(SyncError::PeerUidChanged {
            path: policy_file,
            current: current_peer_uid,
            synced,
        });
    }

    reset_cmd(git, tree, &helper, &fetched)?
        .capture(&CaptureLimits::default())?
        .success()?;

    // The file as the loader will read it: a checkout conversion must not
    // install bytes that were never validated, and the file the loader reads
    // must be the validated one.
    let read_back = check(&cfg.load, cfg.check);
    match read_back {
        Ok(on_disk) if on_disk.digest == checked.digest && on_disk.path == checked.path => {
            Ok(PolicySyncResult {
                digest: on_disk.digest,
            })
        }
        other => {
            let (found, found_path, source) = match other {
                Ok(on_disk) => (
                    Some(on_disk.digest),
                    Some(on_disk.path.into_boxed_str()),
                    None,
                ),
                Err(e) => (None, None, Some(Box::new(e))),
            };
            reset_cmd(git, tree, &helper, &installed)?
                .capture(&CaptureLimits::default())
                .and_then(|c| c.success())
                .map_err(|source| SyncError::RollbackFailed {
                    path: clone_path.clone(),
                    installed: installed.clone(),
                    source: Box::new(source),
                })?;
            Err(SyncError::CheckoutDiffers {
                path: checked.path,
                validated: checked.digest,
                found,
                found_path,
                installed,
                source,
            })
        }
    }
}

/// A path relative to the clone, for `git ls-tree`: derived from the
/// configured policy path, never from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TreePath(String);

impl sealed::Sealed for TreePath {}
impl ArgValue for TreePath {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// The policy file of the fetched commit: the configured `policy_path`, which
/// must be a regular-file entry of the commit's tree (`git ls-tree`, which
/// needs no blob). Returns its path in the work tree and its blob. An entry
/// that is not a regular file (a symlink, a directory, a submodule) is
/// refused, as the loader refuses it; no entry is a refusal too.
fn fetched_policy(
    git: &ResolvedProgram,
    tree: BorrowedFd<'_>,
    helper: &CredentialHelper,
    fetched: &ObjectId,
    policy_path: &str,
    clone_path: &str,
) -> Result<(String, FetchedBlob), SyncError> {
    let refused = |source: LoadError| SyncError::Policy {
        path: policy_path.to_string(),
        source: Box::new(source),
    };
    require_yaml_path(policy_path).map_err(refused)?;
    let rel = TreePath(
        relative_to(policy_path, clone_path)
            .ok_or_else(|| SyncError::NotAClone {
                policy: policy_path.to_string(),
            })?
            .to_string(),
    );
    let out = with_credentials(git, tree, helper)?
        .lits(&["--literal-pathspecs", "ls-tree", "-z", "--full-tree"])
        .arg(fetched)
        .map_err(ExecError::from)?
        .end_of_options()
        .arg(&rel)
        .map_err(ExecError::from)?
        .capture(&CaptureLimits::default())?
        .success()?;
    // `<mode> SP <type> SP <object> TAB <path> NUL` per entry, unquoted.
    let mode = out
        .stdout_bytes()
        .split(|b| *b == 0)
        .filter(|e| !e.is_empty())
        .filter_map(|e| {
            let tab = e.iter().position(|b| *b == b'\t')?;
            let mode = e[..tab].split(|b| *b == b' ').next()?;
            Some((mode, &e[tab + 1..]))
        })
        .find(|(_, p)| *p == rel.0.as_bytes())
        .map(|(mode, _)| mode);
    let file_error = |source| {
        refused(LoadError::PolicyFile {
            path: policy_path.to_string(),
            source,
        })
    };
    let wrong = |found| {
        file_error(crate::fsops::FsOpError::WrongKind {
            what: "the policy file",
            expected: "regular file",
            found,
        })
    };
    match mode {
        Some(b"100644" | b"100755") => Ok((
            policy_path.to_string(),
            FetchedBlob::for_policy(fetched, policy_path, clone_path)?,
        )),
        Some(b"120000") => Err(file_error(crate::fsops::FsOpError::Symlink)),
        Some(b"040000") => Err(wrong(Kind::Dir)),
        Some(_) => Err(wrong(Kind::Other)),
        None => Err(file_error(crate::fsops::FsOpError::NotFound {
            what: "the policy file",
        })),
    }
}

/// `path` relative to the clone at `clone_path`; `None` when it is not
/// beneath it.
fn relative_to<'p>(path: &'p str, clone_path: &str) -> Option<&'p str> {
    let rel = if clone_path == "/" {
        path.strip_prefix('/')
    } else {
        path.strip_prefix(clone_path)
            .and_then(|r| r.strip_prefix('/'))
    };
    rel.filter(|r| !r.is_empty())
}

/// `<commit>:<path>`: the one blob `policy.sync` reads from the fetched
/// commit, the policy file's path relative to the clone. The path derives
/// from the configured, normalized policy path, never from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FetchedBlob(String);

impl FetchedBlob {
    fn for_policy(
        commit: &ObjectId,
        policy_path: &str,
        clone_path: &str,
    ) -> Result<Self, SyncError> {
        match relative_to(policy_path, clone_path) {
            Some(rel) => Ok(Self(format!("{commit}:{rel}"))),
            None => Err(SyncError::NotAClone {
                policy: policy_path.to_string(),
            }),
        }
    }
}

impl sealed::Sealed for FetchedBlob {}
impl ArgValue for FetchedBlob {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// The nearest ancestor directory of `policy_path` that holds a `.git`
/// entry (of any kind: [`open_clone`] checks it).
fn find_clone(policy_path: &str) -> Result<String, SyncError> {
    let not_a_clone = || SyncError::NotAClone {
        policy: policy_path.to_string(),
    };
    for dir in policy_ancestors(policy_path).map_err(|_| not_a_clone())? {
        let git = if dir == "/" {
            "/.git".to_string()
        } else {
            format!("{dir}/.git")
        };
        match fixed::lstat(&git) {
            Ok(_) => return Ok(dir),
            Err(Errno::NOENT | Errno::NOTDIR) => {}
            Err(errno) => {
                return Err(SyncError::CloneUnsafe {
                    path: git,
                    problem: Problem::Syscall {
                        syscall: "lstat",
                        errno,
                    },
                });
            }
        }
    }
    Err(not_a_clone())
}

/// The opened clone: the work tree (the children's cwd) and its `.git`
/// directory (the sync's lock).
struct ConfigClone {
    tree: OwnedFd,
    git: OwnedFd,
}

/// Open the work tree, and check it, `.git` and `.git/config`: no symlink,
/// the expected kind, owned by `owner`, not group- or other-writable.
fn open_clone(path: &str, owner: u32) -> Result<ConfigClone, SyncError> {
    let unsafe_at = |p: String| move |problem| SyncError::CloneUnsafe { path: p, problem };
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY;
    let tree = fixed::open_nofollow(path, dir_flags)
        .map_err(|e| open_problem(e, "directory"))
        .and_then(|fd| trusted(fd, Kind::Dir, owner, 0o022))
        .map_err(unsafe_at(path.to_string()))?;
    let git_path = format!("{path}/.git");
    let git = open_beneath(tree.as_fd(), ".git", dir_flags)
        .map_err(|e| open_problem(e, "directory"))
        .and_then(|fd| trusted(fd, Kind::Dir, owner, 0o022))
        .map_err(unsafe_at(git_path.clone()))?;
    open_beneath(git.as_fd(), "config", OFlags::RDONLY)
        .map_err(|e| open_problem(e, "regular file"))
        .and_then(|fd| trusted(fd, Kind::File, owner, 0o022))
        .map_err(unsafe_at(format!("{git_path}/config")))?;
    Ok(ConfigClone { tree, git })
}

/// An exclusive `flock` on the clone's `.git`, retried until `wait` has
/// passed. Released when `clone` is dropped (its fds are `O_CLOEXEC`, so no
/// git child holds it).
fn lock_clone(clone: &ConfigClone, clone_path: &str, wait: Duration) -> Result<(), SyncError> {
    lock_dir(&clone.git, wait).map_err(|e| match e {
        DirLockError::Busy => SyncError::Busy {
            path: clone_path.to_string(),
        },
        DirLockError::Flock(errno) => SyncError::CloneUnsafe {
            path: format!("{clone_path}/.git"),
            problem: Problem::Syscall {
                syscall: "flock",
                errno,
            },
        },
    })
}

/// Why [`lock_dir`] did not take its lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirLockError {
    /// Another holder kept it for the whole wait.
    Busy,
    /// `flock` itself failed.
    Flock(Errno),
}

/// An exclusive `flock` on the directory `dir`, retried until `wait` has
/// passed (one attempt when `wait` is zero). Released when `dir` is closed.
pub(crate) fn lock_dir(dir: &impl AsFd, wait: Duration) -> Result<(), DirLockError> {
    let deadline = Instant::now() + wait;
    loop {
        match rustix::fs::flock(dir, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(()),
            Err(Errno::INTR) => {}
            Err(Errno::WOULDBLOCK) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(DirLockError::Busy);
                }
                std::thread::sleep(left.min(SYNC_LOCK_POLL));
            }
            Err(errno) => return Err(DirLockError::Flock(errno)),
        }
    }
}

/// Refuse to run git in a clone that holds one of [`GIT_LOCK_FILES`] or the
/// branch's ref lock: it was left by an interrupted git command.
fn check_no_git_locks(
    clone: &ConfigClone,
    clone_path: &str,
    branch: &BranchName,
) -> Result<(), SyncError> {
    let branch_lock = format!("refs/heads/{}.lock", branch.as_str());
    for name in GIT_LOCK_FILES
        .iter()
        .copied()
        .chain(std::iter::once(branch_lock.as_str()))
    {
        match rustix::fs::statat(&clone.git, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {
                return Err(SyncError::CloneLocked {
                    path: clone_path.to_string(),
                    lock: format!("{clone_path}/.git/{name}"),
                });
            }
            Err(Errno::NOENT | Errno::NOTDIR) => {}
            Err(errno) => {
                return Err(SyncError::CloneUnsafe {
                    path: format!("{clone_path}/.git/{name}"),
                    problem: Problem::Syscall {
                        syscall: "fstatat",
                        errno,
                    },
                });
            }
        }
    }
    Ok(())
}

/// The credentials: a plain absolute path to a regular file owned by
/// `owner`, with no group or other permission bit. If `path` is a symlink it
/// is resolved first ([`resolve_credentials_link`]) and the checks apply to
/// what it resolves to; the returned get-only helper, which reads the file
/// with the git at `git`, names that resolved path, never the link.
fn check_credentials(
    path: &str,
    git: &str,
    owner: u32,
    anchor: &str,
) -> Result<CredentialHelper, SyncError> {
    let (target, _fd) = check_secret_file(path, owner, anchor).map_err(SyncError::from)?;
    CredentialHelper::for_file(git, &target).map_err(|problem| SyncError::CredentialsUnsafe {
        path: git.to_string(),
        problem,
    })
}

/// Why a root-only secret file ([`check_secret_file`]) is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretFileError {
    /// Neither the file nor, for a symlink, its target exists.
    #[error("{path} does not exist")]
    Missing { path: String },
    /// The file at `path` (not a symlink) fails the checks.
    #[error("{path} {problem}")]
    Unsafe { path: String, problem: Problem },
    /// `path` is a symlink, and `target` (what it resolves to, or a directory
    /// above that) fails the checks.
    #[error("{path} resolves to {target}, which {problem}")]
    TargetUnsafe {
        path: String,
        target: String,
        problem: Problem,
    },
}

impl From<SecretFileError> for SyncError {
    fn from(e: SecretFileError) -> Self {
        match e {
            SecretFileError::Missing { path } => SyncError::CredentialsMissing { path },
            SecretFileError::Unsafe { path, problem } => {
                SyncError::CredentialsUnsafe { path, problem }
            }
            SecretFileError::TargetUnsafe {
                path,
                target,
                problem,
            } => SyncError::CredentialsTargetUnsafe {
                path,
                target,
                problem,
            },
        }
    }
}

/// A root-only secret file: a plain absolute path to a regular file owned
/// by `owner`, with no group or other permission bit. If `path` is a
/// symlink it is resolved first ([`resolve_credentials_link`]) and the
/// checks apply to what it resolves to. Returns the resolved path and the
/// file, opened for reading. `policy.sync`'s credentials and
/// `helper.update`'s registry token are both read this way.
pub(crate) fn check_secret_file(
    path: &str,
    owner: u32,
    anchor: &str,
) -> Result<(String, OwnedFd), SecretFileError> {
    if !is_plain_path(path) {
        return Err(SecretFileError::Unsafe {
            path: path.to_string(),
            problem: Problem::NotAPlainPath,
        });
    }
    let resolved = match fixed::lstat(path) {
        Ok(st) if kind_of(st.st_mode) == Kind::Symlink => {
            resolve_credentials_link(path, owner, anchor)?
        }
        // Absent or unreadable: the open below reports it.
        _ => path.to_string(),
    };
    let target = resolved.as_str();
    // A problem with the file itself, named by its link when there is one.
    let refuse = |problem| {
        if target == path {
            SecretFileError::Unsafe {
                path: path.to_string(),
                problem,
            }
        } else {
            SecretFileError::TargetUnsafe {
                path: path.to_string(),
                target: target.to_string(),
                problem,
            }
        }
    };
    let fd = match fixed::open_nofollow(target, OFlags::RDONLY) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => {
            return Err(SecretFileError::Missing {
                path: path.to_string(),
            });
        }
        Err(e) => return Err(refuse(open_problem(e, "regular file"))),
    };
    let fd = trusted(fd, Kind::File, owner, 0o077).map_err(refuse)?;
    Ok((resolved, fd))
}

/// Run `op` with `helper`. If it fails and the credentials now resolve
/// elsewhere (a secrets manager switched generations and removed the one
/// `helper` names), run it once more with the new helper, which then stays in
/// `helper` for the rest of the sync. If the credentials no longer pass the
/// checks, that error replaces the failure, which was a symptom of it.
fn with_current_credentials<T>(
    cfg: &SyncConfig,
    git: &str,
    helper: &mut CredentialHelper,
    op: impl Fn(&CredentialHelper) -> Result<T, SyncError>,
) -> Result<T, SyncError> {
    let first = match op(helper) {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    let owner = cfg.load.expected_owner;
    let current = check_credentials(&cfg.credentials, git, owner, &cfg.credentials_anchor)?;
    if current == *helper {
        return Err(first);
    }
    *helper = current;
    op(helper)
}

/// What the symlink `path` resolves to, if the target and every directory
/// above it at or below `anchor` is owned by `owner` and not group- or
/// other-writable: nobody but `owner` can then swap the target or a
/// directory on the way to it. The kernel's own resolution names the
/// result, so it has no symlink component left and the open that follows
/// needs no further walk. The target file's own kind, owner and mode are
/// checked by the caller on the fd it opens.
fn resolve_credentials_link(
    path: &str,
    owner: u32,
    anchor: &str,
) -> Result<String, SecretFileError> {
    let unsafe_at = |target: &str, problem| SecretFileError::TargetUnsafe {
        path: path.to_string(),
        target: target.to_string(),
        problem,
    };
    let fd = match fixed::open_program_candidate(path) {
        Ok(fd) => fd,
        // A dangling link.
        Err(Errno::NOENT) => {
            return Err(SecretFileError::Missing {
                path: path.to_string(),
            });
        }
        Err(errno) => {
            return Err(SecretFileError::Unsafe {
                path: path.to_string(),
                problem: Problem::Syscall {
                    syscall: "open",
                    errno,
                },
            });
        }
    };
    let real = fixed::fd_real_path(&fd).map_err(|errno| SecretFileError::Unsafe {
        path: path.to_string(),
        problem: Problem::Syscall {
            syscall: "readlink",
            errno,
        },
    })?;
    let real = real
        .into_string()
        .map_err(|raw| unsafe_at(&raw.to_string_lossy(), Problem::NotAPlainPath))?;
    if !is_plain_path(&real) {
        return Err(unsafe_at(&real, Problem::NotAPlainPath));
    }
    let dirs = policy_ancestors(&real).map_err(|_| unsafe_at(&real, Problem::NotAPlainPath))?;
    for dir in dirs.iter().filter(|d| within(d, anchor)) {
        fixed::open_nofollow(dir, OFlags::RDONLY | OFlags::DIRECTORY)
            .map_err(|e| open_problem(e, "directory"))
            .and_then(|fd| trusted(fd, Kind::Dir, owner, 0o022))
            .map_err(|problem| unsafe_at(dir, problem))?;
    }
    Ok(real)
}

/// Whether the normalized absolute `dir` is `anchor` or below it.
fn within(dir: &str, anchor: &str) -> bool {
    anchor == "/"
        || dir == anchor
        || dir
            .strip_prefix(anchor)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// `name` directly in `dir`, without following a symlink.
fn open_beneath(dir: BorrowedFd<'_>, name: &str, flags: OFlags) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(
        dir,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
}

pub(crate) fn open_problem(errno: Errno, expected: &'static str) -> Problem {
    match errno {
        Errno::LOOP => Problem::Symlink,
        Errno::NOTDIR => Problem::WrongKind {
            expected,
            found: Kind::Other,
        },
        errno => Problem::Syscall {
            syscall: "open",
            errno,
        },
    }
}

/// `fd` if it is a `kind`, owned by `owner`, with none of `forbidden` set.
pub(crate) fn trusted(
    fd: OwnedFd,
    kind: Kind,
    owner: u32,
    forbidden: u32,
) -> Result<OwnedFd, Problem> {
    let st = rustix::fs::fstat(&fd).map_err(|errno| Problem::Syscall {
        syscall: "fstat",
        errno,
    })?;
    let found = kind_of(st.st_mode);
    if found != kind {
        return Err(Problem::WrongKind {
            expected: if kind == Kind::Dir {
                "directory"
            } else {
                "regular file"
            },
            found,
        });
    }
    if st.st_uid != owner {
        return Err(Problem::WrongOwner {
            uid: st.st_uid,
            expected: owner,
        });
    }
    let mode = mode_bits(st.st_mode);
    if mode & forbidden != 0 {
        return Err(if forbidden == 0o022 {
            Problem::Writable { mode }
        } else {
            Problem::Accessible { mode }
        });
    }
    Ok(fd)
}

/// `git` in the clone, with hooks and the filesystem monitor off whatever the
/// repository configures.
fn git_cmd<'a>(git: &'a ResolvedProgram, clone: BorrowedFd<'a>) -> Cmd<'a> {
    Cmd::new(git).cwd(clone).lits(&[
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
    ])
}

/// [`git_cmd`] with the credentials helper reset and then pointed at the
/// credentials file, for this command only.
fn with_credentials<'a>(
    git: &'a ResolvedProgram,
    clone: BorrowedFd<'a>,
    helper: &CredentialHelper,
) -> Result<Cmd<'a>, ExecError> {
    Ok(git_cmd(git, clone)
        .lits(&["-c", "credential.helper="])
        .opt("-c", helper)?)
}

/// `git fetch` of one branch, up to `--`. No `--depth`: in a shallow clone
/// git then brings every commit from the installed one to the new tip, so
/// the ancestry check can see that one descends from the other.
fn fetch_cmd<'a>(
    git: &'a ResolvedProgram,
    clone: BorrowedFd<'a>,
    helper: &CredentialHelper,
) -> Result<Cmd<'a>, ExecError> {
    Ok(with_credentials(git, clone, helper)?.lits(&[
        "fetch",
        "--quiet",
        "--no-tags",
        "--no-recurse-submodules",
    ]))
}

/// `git reset --hard <commit> --`.
fn reset_cmd<'a>(
    git: &'a ResolvedProgram,
    clone: BorrowedFd<'a>,
    helper: &CredentialHelper,
    commit: &ObjectId,
) -> Result<Cmd<'a>, ExecError> {
    Ok(with_credentials(git, clone, helper)?
        .lits(&["reset", "--hard", "--quiet", "--no-recurse-submodules"])
        .arg(commit)?
        .lit("--"))
}

/// `git rev-parse --verify --quiet <spec>`, whose one line of output (one
/// line ending stripped, nothing else) must be an [`ObjectId`].
fn rev_parse(
    git: &ResolvedProgram,
    clone: BorrowedFd<'_>,
    clone_path: &str,
    spec: &'static str,
    what: &'static str,
) -> Result<ObjectId, SyncError> {
    let out = git_cmd(git, clone)
        .lits(&["rev-parse", "--verify", "--quiet", spec])
        .capture(&CaptureLimits::default())?
        .success()?;
    let bad = |reason| SyncError::BadObjectId {
        path: clone_path.to_string(),
        what,
        reason,
    };
    let text = std::str::from_utf8(out.stdout_bytes()).map_err(|_| bad("is not UTF-8"))?;
    ObjectId::parse(crate::line::strip_line_ending(text)).map_err(bad)
}

/// `git merge-base --is-ancestor <installed> <fetched>`: exit 0 when it is,
/// 1 when it is not; anything else is a failure.
fn is_ancestor(
    git: &ResolvedProgram,
    clone: BorrowedFd<'_>,
    installed: &ObjectId,
    fetched: &ObjectId,
) -> Result<bool, SyncError> {
    let out = git_cmd(git, clone)
        .lits(&["merge-base", "--is-ancestor"])
        .arg(installed)
        .and_then(|c| c.arg(fetched))
        .map_err(ExecError::from)?
        .capture(&CaptureLimits::default())?;
    if out.status() == ChildStatus::Exited(1) {
        return Ok(false);
    }
    out.success()?;
    Ok(true)
}

/// The checked-out branch: `git symbolic-ref --quiet --short HEAD`, whose
/// one line of output (one line ending stripped, nothing else) must be a
/// [`BranchName`].
fn current_branch(
    git: &ResolvedProgram,
    clone: BorrowedFd<'_>,
    clone_path: &str,
) -> Result<BranchName, SyncError> {
    let out = git_cmd(git, clone)
        .lits(&["symbolic-ref", "--quiet", "--short", "HEAD"])
        .capture(&CaptureLimits::default())?;
    // `--quiet`: exit 1, silently, when HEAD is not a symbolic ref.
    if out.status() == ChildStatus::Exited(1) {
        return Err(SyncError::NoBranch {
            path: clone_path.to_string(),
        });
    }
    let out = out.success()?;
    let bad = |reason| SyncError::BadBranch {
        path: clone_path.to_string(),
        reason,
    };
    let text = std::str::from_utf8(out.stdout_bytes()).map_err(|_| bad("is not UTF-8"))?;
    BranchName::parse(crate::line::strip_line_ending(text)).map_err(bad)
}

#[cfg(test)]
mod tests;
