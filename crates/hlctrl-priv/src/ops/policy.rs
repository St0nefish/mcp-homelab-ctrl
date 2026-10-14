//! `policy.sync` (§11.2): bring the node's state clone up to date with its
//! origin, then validate the policy file it now holds.
//!
//! Nothing comes from the request: the op takes no params. The clone is the
//! git work tree that contains the configured policy file
//! ([`POLICY_PATH_ENV`](crate::policy::load::POLICY_PATH_ENV)); the remote is
//! the clone's own `origin`; the branch is the one the clone has checked out;
//! the credentials are the root-owned file at [`STATE_CREDENTIALS_PATH`],
//! passed to each git command as `-c credential.helper=…` and never written
//! into the clone's configuration.
//!
//! The steps:
//!
//! 1. find the clone: the nearest ancestor directory of the policy file that
//!    holds `.git`; the work tree, `.git` and `.git/config` must be owned by
//!    the policy's owner (root) and not group- or other-writable, because git
//!    acts on what that configuration says;
//! 2. the credentials file must be a regular file owned by root, with no
//!    group or other permission bits;
//! 3. `git symbolic-ref --quiet --short HEAD`: the current branch, a
//!    validated [`BranchName`];
//! 4. `git fetch --depth=1 -- origin <branch>`;
//! 5. the policy file's blob in the fetched tree
//!    (`git cat-file blob FETCH_HEAD:<policy path relative to the clone>`; in
//!    a blob-less clone git fetches just that blob, with the same
//!    credentials) is validated as `hlctrl-priv check-policy` validates a
//!    file ([`check_bytes`]);
//! 6. only if it passed, `git reset --hard FETCH_HEAD --`, and the digest of
//!    the bytes that passed is returned.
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

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::exec::cmd::sealed;
use crate::exec::{ArgValue, CaptureLimits, ChildStatus, Cmd, ExecError, Program, Programs};
use crate::fsops::fixed;
use crate::fsops::stat::{kind_of, mode_bits};
use crate::policy::load::{CheckOpts, LoadConfig, LoadError, check_bytes, policy_ancestors};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::{NoParams, PolicySync, PolicySyncResult};
use crate::proto::types::Kind;
use crate::server::Dispatcher;

/// The git credentials file `policy.sync` fetches with. Compiled in: no
/// policy, environment or request names another.
pub const STATE_CREDENTIALS_PATH: &str = "/root/.config/git/credentials-hlctrl-state";

/// The account the controller's relay runs as (sshd's `Match User`, the
/// socket's group). When the policy did not load there is no `peer_uid`; this
/// account's uid, looked up in the passwd file, is then the one non-root peer
/// the recovery ops ([`register`]) are served to.
pub const RECOVERY_PEER_ACCOUNT: &str = "hlctrl";

/// What `policy.sync` needs, built once per process. It does not depend on a
/// loaded policy.
pub struct SyncConfig {
    /// Where the policy file is and who must own it: the configuration
    /// `serve` loads with.
    pub load: LoadConfig,
    /// What the synced file must pass: [`CheckOpts::default`] in production,
    /// the checks of `hlctrl-priv check-policy` without flags.
    pub check: CheckOpts,
    /// The credentials file: [`STATE_CREDENTIALS_PATH`] in production.
    pub credentials: String,
    pub programs: Arc<Programs>,
}

impl SyncConfig {
    /// The production configuration for a helper that loads with `load`.
    pub fn new(load: LoadConfig, programs: Arc<Programs>) -> Self {
        Self {
            load,
            check: CheckOpts::default(),
            credentials: STATE_CREDENTIALS_PATH.to_string(),
            programs,
        }
    }
}

/// The `-c` value `credential.helper=store --file=<path>`: git's `store`
/// helper reading the credentials file, for one command. git runs a helper
/// through the shell, so the path is limited to `[A-Za-z0-9._/-]`, absolute.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CredentialHelper(String);

impl CredentialHelper {
    fn for_file(path: &str) -> Result<Self, Problem> {
        let plain = path.starts_with('/')
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'));
        if !plain {
            return Err(Problem::NotAPlainPath);
        }
        Ok(Self(format!("credential.helper=store --file={path}")))
    }
}

impl sealed::Sealed for CredentialHelper {}
impl ArgValue for CredentialHelper {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// Register `policy.sync`.
pub fn register(d: &mut Dispatcher, cfg: &Arc<SyncConfig>) {
    let cfg = cfg.clone();
    d.register::<PolicySync, _>(move |_ctx, NoParams {}| sync(&cfg).map_err(HelperError::from));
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
    /// The credentials path is not absolute or has a character outside
    /// `[A-Za-z0-9._/-]` (git runs the credential helper through a shell).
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
    #[error("state clone {path} {problem}")]
    CloneUnsafe { path: String, problem: Problem },
    #[error("state clone credentials {path} do not exist")]
    CredentialsMissing { path: String },
    #[error("state clone credentials {path} {problem}")]
    CredentialsUnsafe { path: String, problem: Problem },
    /// `HEAD` is detached or unborn: there is no branch to fetch.
    #[error("state clone {path} has no branch checked out")]
    NoBranch { path: String },
    #[error("state clone {path}: the checked-out branch {reason}")]
    BadBranch { path: String, reason: &'static str },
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
                .with("feature", "state_clone")
                .with("target", policy),
            SyncError::CloneUnsafe {
                problem: Problem::Syscall { syscall: s, errno },
                path,
            } => syscall(s, errno).with("target", path),
            SyncError::CloneUnsafe { path, .. } => super::denied("state_clone", &path, message),
            SyncError::CredentialsMissing { path } => {
                HelperError::new(ErrorKind::Unavailable, message)
                    .with("feature", "state_credentials")
                    .with("target", path)
            }
            SyncError::CredentialsUnsafe {
                problem: Problem::Syscall { syscall: s, errno },
                path,
            } => syscall(s, errno).with("target", path),
            SyncError::CredentialsUnsafe { path, .. } => {
                super::denied("state_credentials", &path, message)
            }
            SyncError::NoBranch { path } | SyncError::BadBranch { path, .. } => {
                HelperError::new(ErrorKind::Conflict, message)
                    .with("reason", "branch")
                    .with("target", path)
            }
            SyncError::Exec(e) => e.into(),
            SyncError::Policy { path, .. } => {
                HelperError::new(ErrorKind::ValidationFailed, message)
                    .with("reason", "policy")
                    .with("target", path)
            }
        }
    }
}

/// Run `policy.sync`.
///
/// # Errors
///
/// [`SyncError`]; see the module docs for the order.
pub fn sync(cfg: &SyncConfig) -> Result<PolicySyncResult, SyncError> {
    let owner = cfg.load.expected_owner;
    let clone_path = find_clone(&cfg.load.policy_path)?;
    let clone = open_clone(&clone_path, owner)?;
    let helper = check_credentials(&cfg.credentials, owner)?;
    let git = cfg.programs.get(Program::Git)?;

    let branch = current_branch(git, clone.as_fd(), &clone_path)?;
    fetch_cmd(git, clone.as_fd(), &helper)?
        .end_of_options()
        .lit("origin")
        .arg(&branch)
        .map_err(ExecError::from)?
        .capture(&CaptureLimits::default())?
        .success()?;

    // Validate the fetched policy before the work tree is touched: a refused
    // file leaves the live one as it was.
    let blob = FetchedBlob::for_policy(&cfg.load.policy_path, &clone_path)?;
    let out = with_credentials(git, clone.as_fd(), &helper)?
        .lits(&["cat-file", "blob"])
        .arg(&blob)
        .map_err(ExecError::from)?
        .capture(&CaptureLimits::default())?
        .success()?;
    let checked = check_bytes(&cfg.load, cfg.check, out.stdout_bytes()).map_err(|source| {
        SyncError::Policy {
            path: cfg.load.policy_path.clone(),
            source: Box::new(source),
        }
    })?;

    with_credentials(git, clone.as_fd(), &helper)?
        .lits(&[
            "reset",
            "--hard",
            "--quiet",
            "--no-recurse-submodules",
            "FETCH_HEAD",
            "--",
        ])
        .capture(&CaptureLimits::default())?
        .success()?;
    Ok(PolicySyncResult {
        digest: checked.digest,
    })
}

/// `FETCH_HEAD:<path>`: the one blob `policy.sync` reads from the fetched
/// tree, the policy file's path relative to the clone. The path derives from
/// the configured, normalized policy path, never from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FetchedBlob(String);

impl FetchedBlob {
    fn for_policy(policy_path: &str, clone_path: &str) -> Result<Self, SyncError> {
        let rel = if clone_path == "/" {
            policy_path.strip_prefix('/')
        } else {
            policy_path
                .strip_prefix(clone_path)
                .and_then(|r| r.strip_prefix('/'))
        };
        match rel {
            Some(rel) if !rel.is_empty() => Ok(Self(format!("FETCH_HEAD:{rel}"))),
            _ => Err(SyncError::NotAClone {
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

/// Open the work tree, and check it, `.git` and `.git/config`: no symlink,
/// the expected kind, owned by `owner`, not group- or other-writable.
/// Returns the work tree's fd, the children's cwd.
fn open_clone(path: &str, owner: u32) -> Result<OwnedFd, SyncError> {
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
    Ok(tree)
}

/// The credentials: a plain absolute path to a regular file, no symlink,
/// owned by `owner`, with no group or other permission bit. Returns the
/// helper value naming it.
fn check_credentials(path: &str, owner: u32) -> Result<CredentialHelper, SyncError> {
    let refuse = |problem| SyncError::CredentialsUnsafe {
        path: path.to_string(),
        problem,
    };
    let helper = CredentialHelper::for_file(path).map_err(refuse)?;
    let fd = match fixed::open_nofollow(path, OFlags::RDONLY) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => {
            return Err(SyncError::CredentialsMissing {
                path: path.to_string(),
            });
        }
        Err(e) => return Err(refuse(open_problem(e, "regular file"))),
    };
    trusted(fd, Kind::File, owner, 0o077).map_err(refuse)?;
    Ok(helper)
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

fn open_problem(errno: Errno, expected: &'static str) -> Problem {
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
fn trusted(fd: OwnedFd, kind: Kind, owner: u32, forbidden: u32) -> Result<OwnedFd, Problem> {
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
fn git_cmd<'a>(git: &'a crate::exec::ResolvedProgram, clone: BorrowedFd<'a>) -> Cmd<'a> {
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
    git: &'a crate::exec::ResolvedProgram,
    clone: BorrowedFd<'a>,
    helper: &CredentialHelper,
) -> Result<Cmd<'a>, ExecError> {
    Ok(git_cmd(git, clone)
        .lits(&["-c", "credential.helper="])
        .opt("-c", helper)?)
}

/// `git fetch` of one branch at depth 1, up to `--`.
fn fetch_cmd<'a>(
    git: &'a crate::exec::ResolvedProgram,
    clone: BorrowedFd<'a>,
    helper: &CredentialHelper,
) -> Result<Cmd<'a>, ExecError> {
    Ok(with_credentials(git, clone, helper)?.lits(&[
        "fetch",
        "--depth=1",
        "--quiet",
        "--no-tags",
        "--no-recurse-submodules",
    ]))
}

/// The checked-out branch: `git symbolic-ref --quiet --short HEAD`, whose
/// one line of output (one line ending stripped, nothing else) must be a
/// [`BranchName`].
fn current_branch(
    git: &crate::exec::ResolvedProgram,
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
