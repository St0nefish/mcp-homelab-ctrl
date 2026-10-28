//! Loading the policy at process start, with the §5.4 startup refusals.
//!
//! Every path and expectation is injectable ([`LoadConfig`]) so the loader is
//! testable without root: a test points it at a tempdir and declares its own
//! uid as the expected owner. [`LoadConfig::production`] is the real thing,
//! which requires uid 0; [`LoadConfig::from_env_value`] moves its policy file
//! to the path named by [`POLICY_PATH_ENV`].

use std::ffi::OsStr;
use std::fmt;
use std::os::fd::AsFd;

use rustix::io::Errno;

use super::{Policy, PolicyError, is_at_or_beneath};
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::Roots;
use crate::fsops::stat::{kind_of, mode_bits};
use crate::fsops::{FsOpError, fixed};
use crate::lock::LockDirs;
use crate::path::NormPath;
use crate::proto::error::HelperError;
use crate::proto::stream::Sha256Hex;
use crate::proto::types::{Kind, RootName};
use crate::server::{PeerPolicy, PolicyLoadError, PolicySource, StaticPolicy};
use crate::yaml_guard::{AnchorAt, find_anchor_or_alias};

/// The policy file's size limit (§5.4 item 1).
pub const POLICY_MAX_BYTES: u64 = 1024 * 1024;

/// The policy file when [`POLICY_PATH_ENV`] is unset (§5.1).
pub const DEFAULT_POLICY_PATH: &str = "/etc/hlctrl/policy.yaml";

/// The environment variable `serve` reads the policy file's path from (§5.1).
pub const POLICY_PATH_ENV: &str = "HLCTRL_POLICY_PATH";

/// The file names that make a configured policy path a pair of candidates
/// ([`policy_candidates`]): the `.yaml` one first.
const POLICY_PAIR: [&str; 2] = ["policy.yaml", "policy.toml"];

/// How a policy file is written, chosen by its extension, never by its
/// content (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyFormat {
    /// `.yaml` or `.yml`: the node policy's format.
    Yaml,
    /// `.toml`: read when no `.yaml` file exists; deprecated.
    Toml,
}

impl PolicyFormat {
    /// The format of the file at `path`, by its extension.
    ///
    /// # Errors
    ///
    /// [`LoadError::PolicyPath`] when the extension is none of `.yaml`,
    /// `.yml` and `.toml`.
    pub fn of_path(path: &str) -> Result<Self, LoadError> {
        let name = path.rsplit('/').next().unwrap_or(path);
        match name.rsplit_once('.') {
            Some((stem, "yaml" | "yml")) if !stem.is_empty() => Ok(Self::Yaml),
            Some((stem, "toml")) if !stem.is_empty() => Ok(Self::Toml),
            _ => Err(LoadError::PolicyPath {
                path: path.to_string(),
                reason: "has no .yaml, .yml or .toml extension",
            }),
        }
    }
}

impl fmt::Display for PolicyFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Yaml => "YAML",
            Self::Toml => "TOML",
        })
    }
}

/// The files the configured policy path `path` names, in the order they are
/// tried; the first that exists is the policy (§5.1). A path whose file name
/// is `policy.yaml` or `policy.toml` names both siblings, `policy.yaml`
/// first; any other path names itself only. Each candidate's format is its
/// extension ([`PolicyFormat::of_path`]).
///
/// # Errors
///
/// [`LoadError::PolicyPath`] when `path` has no file name or its extension
/// is not a policy format.
pub fn policy_candidates(path: &str) -> Result<Vec<String>, LoadError> {
    // The directory part, with its trailing `/`, and the file name.
    let (dir, name) = path.split_at(path.rfind('/').map_or(0, |i| i + 1));
    if POLICY_PAIR.contains(&name) {
        return Ok(POLICY_PAIR.iter().map(|n| format!("{dir}{n}")).collect());
    }
    PolicyFormat::of_path(path)?;
    Ok(vec![path.to_string()])
}

/// Where the policy and its guards live, and who must own them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadConfig {
    /// [`DEFAULT_POLICY_PATH`] unless moved by [`POLICY_PATH_ENV`]: the
    /// configured path, which names the file or the pair of files read
    /// ([`policy_candidates`]).
    pub policy_path: String,
    /// The uid the policy file and directories must be owned by: 0 in
    /// production, the test's own uid in tests.
    pub expected_owner: u32,
    /// Directories that must be owned by `expected_owner`, not group- or
    /// other-writable, and not symlinks (§5.4 item 2).
    pub policy_dirs: Vec<String>,
    /// `/proc/sys/fs/protected_hardlinks`, which must read `1`; `None` skips
    /// the check (tests on a tmpfs root).
    pub protected_hardlinks: Option<String>,
    /// `/run/hlctrl-priv/locks` and `/run/hlctrl-priv/holders`, which must
    /// exist, be owned by `expected_owner` at mode 0700, not be symlinks, and
    /// (the lock directory) be on tmpfs (§5.4 item 6, §9.1). `None` skips
    /// the check.
    pub lock_dirs: Option<LockDirs>,
    /// Where `peer_uid` must exist.
    pub accounts: AccountDb,
}

impl LoadConfig {
    /// The node's real configuration (§5.1, §5.4).
    pub fn production() -> Self {
        Self {
            policy_path: DEFAULT_POLICY_PATH.to_string(),
            expected_owner: 0,
            policy_dirs: vec!["/etc/hlctrl".to_string(), "/etc".to_string()],
            protected_hardlinks: Some("/proc/sys/fs/protected_hardlinks".to_string()),
            lock_dirs: Some(LockDirs::system()),
            accounts: AccountDb::system(),
        }
    }

    /// [`production`](Self::production), with the policy file at the value of
    /// [`POLICY_PATH_ENV`] when it is set.
    ///
    /// # Errors
    ///
    /// [`LoadError::PolicyPath`] when the value is not an absolute, normalized
    /// UTF-8 path to a file.
    pub fn from_env_value(value: Option<&OsStr>) -> Result<Self, LoadError> {
        match value {
            None => Ok(Self::production()),
            Some(raw) => {
                let path = raw.to_str().ok_or_else(|| LoadError::PolicyPath {
                    path: raw.to_string_lossy().into_owned(),
                    reason: "is not UTF-8",
                })?;
                Self::production().with_policy_path(path)
            }
        }
    }

    /// This configuration with the policy file at `path` and the guarded
    /// directories set to every ancestor of it, nearest first, up to and
    /// including `/` (§5.4 item 2).
    ///
    /// # Errors
    ///
    /// [`LoadError::PolicyPath`] when `path` is not an absolute, normalized
    /// path below `/`, or names no policy format ([`policy_candidates`]).
    pub fn with_policy_path(mut self, path: &str) -> Result<Self, LoadError> {
        self.policy_dirs = policy_ancestors(path)?;
        policy_candidates(path)?;
        self.policy_path = path.to_string();
        Ok(self)
    }
}

/// Every ancestor directory of the policy file at `path`, nearest first,
/// ending with `/`.
///
/// # Errors
///
/// [`LoadError::PolicyPath`] when `path` is relative, is `/`, or is not
/// normalized (a `.`, `..`, empty or trailing component).
pub fn policy_ancestors(path: &str) -> Result<Vec<String>, LoadError> {
    let refuse = |reason| LoadError::PolicyPath {
        path: path.to_string(),
        reason,
    };
    if !path.starts_with('/') {
        return Err(refuse("must be absolute"));
    }
    let norm = NormPath::parse(path).map_err(|_| refuse("must be a valid path without `..`"))?;
    if norm.to_string() != path {
        return Err(refuse("must be normalized (no `.`, `//`, or trailing `/`)"));
    }
    let components = norm.components();
    if components.is_empty() {
        return Err(refuse("must name a file"));
    }
    Ok((0..components.len())
        .rev()
        .map(|n| format!("/{}", components[..n].join("/")))
        .collect())
}

/// Why the helper refuses to serve (§5.4). Logged in full; the peer learns
/// only `internal` / `policy` (root) or `unauthorized` (anyone else).
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum LoadError {
    #[error("policy file {path}: {source}")]
    PolicyFile {
        path: String,
        #[source]
        source: FsOpError,
    },
    #[error("policy file {path} is owned by uid {uid}, not {expected}")]
    PolicyOwner {
        path: String,
        uid: u32,
        expected: u32,
    },
    #[error("policy file {path} has mode {mode:#o}; it must not be group- or other-writable")]
    PolicyMode { path: String, mode: u32 },
    #[error("policy path {path:?} {reason}")]
    PolicyPath { path: String, reason: &'static str },
    #[error("policy directory {path}: {reason}")]
    PolicyDir { path: String, reason: DirProblem },
    #[error("fs.protected_hardlinks is {value:?}, not 1")]
    ProtectedHardlinks { value: String },
    #[error("cannot read protected_hardlinks: {source}")]
    ProtectedHardlinksRead {
        #[source]
        source: FsOpError,
    },
    #[error("runtime directory {path}: {reason}")]
    RuntimeDir { path: String, reason: DirProblem },
    #[error("lock directory: {source}")]
    LockDir {
        #[source]
        source: HelperError,
    },
    #[error("policy file does not parse as {format}: {message}")]
    Parse {
        format: PolicyFormat,
        message: String,
    },
    /// A YAML anchor or alias, refused before the YAML is parsed.
    #[error("policy file is refused: {at}")]
    Anchor { at: AnchorAt },
    #[error("policy is invalid: {source}")]
    Policy {
        #[source]
        source: PolicyError,
    },
    #[error("peer_uid {uid} does not exist in the passwd file")]
    PeerUidUnknown { uid: u32 },
    #[error("cannot check peer_uid: {source}")]
    PeerUidLookup {
        #[source]
        source: FsOpError,
    },
    #[error("root {name} ({path}) contains the policy file {policy}")]
    RootReachesPolicy {
        name: RootName,
        path: String,
        policy: String,
    },
    #[error("root {name} ({path}): {source}")]
    Root {
        name: RootName,
        path: String,
        #[source]
        source: FsOpError,
    },
}

/// What is wrong with a guarded directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirProblem {
    Missing,
    Symlink,
    NotADirectory,
    WrongOwner { uid: u32, expected: u32 },
    Writable { mode: u32 },
    NotMode0700 { mode: u32 },
    Stat(Errno),
}

impl fmt::Display for DirProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DirProblem::Missing => f.write_str("missing"),
            DirProblem::Symlink => f.write_str("is a symlink"),
            DirProblem::NotADirectory => f.write_str("is not a directory"),
            DirProblem::WrongOwner { uid, expected } => {
                write!(f, "owned by uid {uid}, not {expected}")
            }
            DirProblem::Writable { mode } => {
                write!(f, "mode {mode:#o} is group- or other-writable")
            }
            DirProblem::NotMode0700 { mode } => write!(f, "mode {mode:#o} is not 0700"),
            DirProblem::Stat(e) => write!(f, "cannot stat: {e}"),
        }
    }
}

/// What a successful load produces: the policy, its digest and its opened
/// roots.
#[derive(Debug)]
pub struct Loaded {
    pub policy: Policy,
    /// `sha256:<hex of the policy file bytes>`.
    pub digest: String,
    /// The file that was read: the candidate of [`policy_candidates`] that
    /// existed.
    pub path: String,
    pub roots: Roots,
}

impl Loaded {
    /// The connection loop's view of this policy.
    pub fn peer_policy(&self) -> StaticPolicy {
        StaticPolicy {
            peer_uid: self.policy.peer_uid(),
            digest: self.digest.clone(),
        }
    }
}

/// Check a directory per §5.4 (items 2 and 6).
fn check_dir(path: &str, expected_owner: u32, exact_0700: bool) -> Result<(), DirProblem> {
    let st = match fixed::lstat(path) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Err(DirProblem::Missing),
        Err(e) => return Err(DirProblem::Stat(e)),
    };
    match kind_of(st.st_mode) {
        Kind::Dir => {}
        Kind::Symlink => return Err(DirProblem::Symlink),
        _ => return Err(DirProblem::NotADirectory),
    }
    if st.st_uid != expected_owner {
        return Err(DirProblem::WrongOwner {
            uid: st.st_uid,
            expected: expected_owner,
        });
    }
    let mode = mode_bits(st.st_mode);
    if exact_0700 && mode != 0o700 {
        return Err(DirProblem::NotMode0700 { mode });
    }
    if mode & 0o022 != 0 {
        return Err(DirProblem::Writable { mode });
    }
    Ok(())
}

/// Parse a YAML node policy into a validated [`Policy`]. An anchor or alias
/// anywhere in the text is refused before it is parsed.
///
/// # Errors
///
/// [`LoadError::Anchor`], [`LoadError::Parse`] or [`LoadError::Policy`].
pub fn parse_policy(text: &str) -> Result<Policy, LoadError> {
    if let Some(at) = find_anchor_or_alias(text) {
        return Err(LoadError::Anchor { at });
    }
    let parse_error = |message: String| LoadError::Parse {
        format: PolicyFormat::Yaml,
        message,
    };
    // A typed parse lets a duplicate key in a map (`roots`, `bind.grants`)
    // replace the earlier entry; the untyped pre-pass refuses any duplicate
    // key (scalar types compared as text), as TOML does. The controller's
    // `PolicyConfig::from_yaml` runs the same check. The typed parse then
    // reports positions.
    crate::yaml_guard::check_duplicate_keys(text).map_err(|e| parse_error(e.to_string()))?;
    let file: super::schema::PolicyFile =
        serde_yaml_ng::from_str(text).map_err(|e| parse_error(e.to_string()))?;
    Policy::from_file(file).map_err(|source| LoadError::Policy { source })
}

/// Parse a TOML node policy (deprecated: read only when no `.yaml` file
/// exists) into a validated [`Policy`].
///
/// # Errors
///
/// [`LoadError::Parse`] or [`LoadError::Policy`].
pub fn parse_policy_toml(text: &str) -> Result<Policy, LoadError> {
    let file: super::schema::PolicyFile = toml::from_str(text).map_err(|e| LoadError::Parse {
        format: PolicyFormat::Toml,
        message: e.to_string(),
    })?;
    Policy::from_file(file).map_err(|source| LoadError::Policy { source })
}

/// Step 1 of [`load`]: the first of [`policy_candidates`] that exists, opened
/// without following a symlink, with kind, owner (unless `skip_owner`), mode
/// and size checked; the checked fd is read. Returns the file's path and
/// bytes. Only a candidate that does not exist is passed over: one that
/// exists and fails a check (a symlink, say) is refused.
fn read_checked(cfg: &LoadConfig, skip_owner: bool) -> Result<(String, Vec<u8>), LoadError> {
    let candidates = policy_candidates(&cfg.policy_path)?;
    let mut opened = None;
    for path in &candidates {
        match fixed::open_nofollow(path, rustix::fs::OFlags::RDONLY) {
            Ok(fd) => {
                opened = Some((path.clone(), fd));
                break;
            }
            Err(Errno::NOENT) => {}
            Err(e) => {
                return Err(LoadError::PolicyFile {
                    path: path.clone(),
                    source: match e {
                        Errno::LOOP => FsOpError::Symlink,
                        other => FsOpError::syscall("open", other),
                    },
                });
            }
        }
    }
    let Some((path, fd)) = opened else {
        return Err(LoadError::PolicyFile {
            path: candidates[0].clone(),
            source: FsOpError::NotFound {
                what: "the policy file",
            },
        });
    };
    let bytes = read_fd_checked(cfg, skip_owner, &path, fd)?;
    Ok((path, bytes))
}

/// [`read_checked`] for the opened candidate `path`.
fn read_fd_checked(
    cfg: &LoadConfig,
    skip_owner: bool,
    path: &str,
    fd: std::os::fd::OwnedFd,
) -> Result<Vec<u8>, LoadError> {
    // 1. The policy file: regular (O_NOFOLLOW), owned, not writable, bounded.
    let st = rustix::fs::fstat(&fd).map_err(|e| LoadError::PolicyFile {
        path: path.to_string(),
        source: FsOpError::syscall("fstat", e),
    })?;
    let kind = kind_of(st.st_mode);
    if kind != Kind::File {
        return Err(LoadError::PolicyFile {
            path: path.to_string(),
            source: FsOpError::WrongKind {
                what: "the policy file",
                expected: "regular file",
                found: kind,
            },
        });
    }
    if !skip_owner && st.st_uid != cfg.expected_owner {
        return Err(LoadError::PolicyOwner {
            path: path.to_string(),
            uid: st.st_uid,
            expected: cfg.expected_owner,
        });
    }
    let mode = mode_bits(st.st_mode);
    if mode & 0o022 != 0 {
        return Err(LoadError::PolicyMode {
            path: path.to_string(),
            mode,
        });
    }
    let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if size > POLICY_MAX_BYTES {
        return Err(LoadError::PolicyFile {
            path: path.to_string(),
            source: FsOpError::TooLarge {
                what: "the policy file",
                size,
                max: POLICY_MAX_BYTES,
            },
        });
    }
    // Read the fd that was checked, never the name again: up to the bound
    // plus one byte, so growth past it is refused rather than truncated.
    let bytes = crate::fsops::edit::read_bounded(fd.as_fd(), "the policy file", POLICY_MAX_BYTES)
        .map_err(|source| LoadError::PolicyFile {
        path: path.to_string(),
        source,
    })?;
    drop(fd);
    Ok(bytes)
}

/// What `hlctrl-priv check-policy` leaves out of the startup checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckOpts {
    /// Do not require the file to be owned by `expected_owner` (a file that has
    /// not been installed yet is owned by whoever wrote it).
    pub skip_owner: bool,
    /// Do not look at the host: `peer_uid` need not exist in the passwd file
    /// and the roots need not exist.
    pub skip_host: bool,
}

/// Validate the policy file `cfg.policy_path` names ([`policy_candidates`]:
/// the first that exists) with the startup checks of
/// [`load`] that concern the file and its content (§5.4 items 1, 4, 5, 7), and
/// the host checks unless `opts.skip_host`. Directories, runtime directories
/// and `protected_hardlinks` are about the installed location and the running
/// node, and are left to [`load`].
///
/// Returns the policy with the digest of the bytes that were checked: the
/// file is read once, so the digest is of the content that passed.
///
/// # Errors
///
/// The first [`LoadError`] found.
pub fn check(cfg: &LoadConfig, opts: CheckOpts) -> Result<CheckedPolicy, LoadError> {
    let (path, bytes) = read_checked(cfg, opts.skip_owner)?;
    check_bytes(cfg, opts, &path, &bytes)
}

/// [`check`] for policy bytes that are not (yet) a file on disk: the size
/// bound, the content checks and the host checks of [`check`], without
/// reading or statting any file. `path` is the file the bytes are for, one of
/// the [`policy_candidates`] of `cfg.policy_path`; its extension is their
/// format. The digest is of `bytes`.
///
/// # Errors
///
/// The first [`LoadError`] found; [`LoadError::PolicyPath`] when `path` is
/// not a candidate of `cfg.policy_path`.
pub fn check_bytes(
    cfg: &LoadConfig,
    opts: CheckOpts,
    path: &str,
    bytes: &[u8],
) -> Result<CheckedPolicy, LoadError> {
    if !policy_candidates(&cfg.policy_path)?
        .iter()
        .any(|c| c == path)
    {
        return Err(LoadError::PolicyPath {
            path: path.to_string(),
            reason: "is not a file the configured policy path names",
        });
    }
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > POLICY_MAX_BYTES {
        return Err(LoadError::PolicyFile {
            path: path.to_string(),
            source: FsOpError::TooLarge {
                what: "the policy file",
                size,
                max: POLICY_MAX_BYTES,
            },
        });
    }
    let policy = policy_from_bytes(PolicyFormat::of_path(path)?, bytes)?;
    check_unreachable(path, &policy)?;
    if !opts.skip_host {
        check_host(cfg, &policy)?;
    }
    Ok(CheckedPolicy {
        policy,
        digest: digest_of(bytes),
        path: path.to_string(),
    })
}

/// What [`check`] produces: the policy and the digest of the checked bytes.
#[derive(Debug)]
pub struct CheckedPolicy {
    pub policy: Policy,
    /// `sha256:<hex of the policy file bytes>`, as [`Loaded::digest`].
    pub digest: String,
    /// The file checked, as [`Loaded::path`].
    pub path: String,
}

/// `sha256:<hex>` of a policy file's bytes.
fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", Sha256Hex::of(bytes))
}

/// Parse the checked file's bytes in `format` (§5.4 items 7, 4, 5).
fn policy_from_bytes(format: PolicyFormat, bytes: &[u8]) -> Result<Policy, LoadError> {
    let text = std::str::from_utf8(bytes).map_err(|_| LoadError::Parse {
        format,
        message: "the file is not UTF-8".to_string(),
    })?;
    match format {
        PolicyFormat::Yaml => parse_policy(text),
        PolicyFormat::Toml => parse_policy_toml(text),
    }
}

/// No root may contain the directory of the policy file at `path` (§5.4 item
/// 4): a root at or above it would let the controller write the policy.
/// Under the default path the forbidden `/etc` already ensures this.
fn check_unreachable(path: &str, policy: &Policy) -> Result<(), LoadError> {
    let Some(dir) = NormPath::parse(path).ok().and_then(|p| p.parent()) else {
        return Ok(());
    };
    match policy
        .roots()
        .iter()
        .find(|(_, root)| is_at_or_beneath(&dir, &root.path))
    {
        Some((name, root)) => Err(LoadError::RootReachesPolicy {
            name: name.clone(),
            path: root.path.to_string(),
            policy: path.to_string(),
        }),
        None => Ok(()),
    }
}

/// The checks that look at the host: `peer_uid` exists in the passwd file, and
/// each root is an existing directory reached without a symlink. Returns the
/// opened roots.
fn check_host(cfg: &LoadConfig, policy: &Policy) -> Result<Roots, LoadError> {
    match cfg.accounts.uid_exists(policy.peer_uid()) {
        Ok(true) => {}
        Ok(false) => {
            return Err(LoadError::PeerUidUnknown {
                uid: policy.peer_uid(),
            });
        }
        Err(source) => return Err(LoadError::PeerUidLookup { source }),
    }
    Roots::open(policy).map_err(|(name, source)| LoadError::Root {
        path: policy
            .root(&name)
            .map(|r| r.path.to_string())
            .unwrap_or_default(),
        name,
        source,
    })
}

/// Load and validate the policy, refusing per §5.4.
///
/// # Errors
///
/// The first [`LoadError`] found, in the order of §5.4.
pub fn load(cfg: &LoadConfig) -> Result<Loaded, LoadError> {
    let (path, bytes) = read_checked(cfg, false)?;

    // 2. The directories above it.
    for dir in &cfg.policy_dirs {
        check_dir(dir, cfg.expected_owner, false).map_err(|reason| LoadError::PolicyDir {
            path: dir.clone(),
            reason,
        })?;
    }

    // 3. Hardlink protection.
    if let Some(path) = &cfg.protected_hardlinks {
        let raw = fixed::read_regular(path, "protected_hardlinks", 64)
            .map_err(|source| LoadError::ProtectedHardlinksRead { source })?;
        let value = String::from_utf8_lossy(&raw);
        if crate::line::strip_line_ending(&value) != "1" {
            return Err(LoadError::ProtectedHardlinks {
                value: value.into_owned(),
            });
        }
    }

    // 6. Runtime directories: owned, 0700, no symlink; the lock directory on
    // tmpfs (§9.1).
    if let Some(dirs) = &cfg.lock_dirs {
        for dir in [&dirs.locks, &dirs.holders] {
            let path = dir.to_string_lossy().into_owned();
            check_dir(&path, cfg.expected_owner, true)
                .map_err(|reason| LoadError::RuntimeDir { path, reason })?;
        }
        dirs.check()
            .map_err(|source| LoadError::LockDir { source })?;
    }

    // 7, 4, 5. The policy itself.
    let policy = policy_from_bytes(PolicyFormat::of_path(&path)?, &bytes)?;
    check_unreachable(&path, &policy)?;
    let digest = digest_of(&bytes);

    // 4, 5. The host: peer_uid exists, each root opens.
    let roots = check_host(cfg, &policy)?;

    Ok(Loaded {
        policy,
        digest,
        path,
        roots,
    })
}

/// A [`PolicySource`] that failed at start: every connection is refused with
/// the same cause.
#[derive(Debug, Clone)]
pub struct FailedPolicySource(pub LoadError);

impl PolicySource for FailedPolicySource {
    fn load(&self) -> Result<Box<dyn PeerPolicy>, PolicyLoadError> {
        Err(PolicyLoadError::Invalid(Box::new(self.0.clone())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_owned_system_directories_pass_the_directory_check() {
        // `/` is 0755 on any normal host; `/tmp` (01777) is the counterexample.
        for dir in ["/", "/usr", "/var", "/var/lib"] {
            match fixed::lstat(dir) {
                Ok(st) if st.st_uid == 0 && kind_of(st.st_mode) == Kind::Dir => {
                    assert_eq!(check_dir(dir, 0, false), Ok(()), "{dir}");
                }
                _ => eprintln!("skipping {dir}: not a root-owned directory here"),
            }
        }
        if let Ok(st) = fixed::lstat("/tmp")
            && st.st_uid == 0
            && mode_bits(st.st_mode) & 0o002 != 0
        {
            assert!(matches!(
                check_dir("/tmp", 0, false),
                Err(DirProblem::Writable { .. })
            ));
        }
    }
}
