//! First-time bootstrap of the node's config clone (`policy.sync` when no
//! clone exists).
//!
//! Nothing comes from the request. The repository is the one named by
//! [`CONFIG_URL_ENV`], the directory is [`CONFIG_DIR_ENV`] (default
//! [`DEFAULT_CONFIG_DIR`]), and the node's directory in the repository is
//! taken from the configured policy path, which must be
//! `<dir>/nodes/<host>/policy.yaml`; the machine's own hostname is not used.
//! Both variables come from the unit's environment, which only root writes.
//!
//! The clone has the shape the Ansible role produces: shallow
//! (`--depth 1`), partial (`--filter=blob:none`), sparse down to
//! `/nodes/<host>/`, root-owned, mode 0755. It is made in a sibling
//! `<dir>.bootstrap` and renamed into place without replacing anything, so
//! `policy.sync` never sees a half clone at `<dir>`. A clone that already
//! exists (any `.git` above the policy file) is never bootstrapped over.
//!
//! The steps, after the credentials file checks of `policy.sync`:
//!
//! 1. the directory above `<dir>` must be owned by root and not group- or
//!    other-writable; an exclusive `flock` on it serialises bootstraps
//!    (`.git` does not exist yet to carry the lock);
//! 2. `<dir>` itself is absent or an empty directory, and `<dir>.bootstrap`
//!    is absent, empty, or a clone an earlier bootstrap made and did not
//!    finish (a trusted directory with a trusted `.git`, which is then not
//!    cloned again): anything else is refused, because the helper removes
//!    nothing but an empty directory;
//! 3. `git clone` and `git sparse-checkout set --no-cone`, with the same
//!    get-only credential helper `policy.sync` fetches with;
//! 4. only when the node pins policy signers
//!    ([`CONFIG_SIGNERS_PATH`](super::CONFIG_SIGNERS_PATH), checked with
//!    `ssh-keygen` resolved before anything is cloned): `git fetch` of the
//!    branch, with `--unshallow` while the staging clone is shallow, then the
//!    signature check of the fetched tip with no installed commit (see
//!    `signers`), then `git reset --hard` of the staging clone to that tip. A
//!    refusal leaves the staging clone unrenamed, as a failure after step 3
//!    does; the next bootstrap fetches again;
//! 5. `fchmod` 0755, then `renameat2(RENAME_NOREPLACE)` onto `<dir>`.
//!
//! `policy.sync` continues in the new clone: its fetch, validation and
//! checkout are the ones every later sync runs. A policy that fails
//! validation is reported and the clone stays, so the next sync repairs it.

use super::*;

/// The directory the policy repo is cloned into, unless
/// [`CONFIG_DIR_ENV`] names another.
pub const DEFAULT_CONFIG_DIR: &str = "/var/lib/hlctrl-config";

/// Names the config clone's directory.
pub const CONFIG_DIR_ENV: &str = "HLCTRL_CONFIG_DIR";

/// Names the policy repository (homelab-state) to clone. Bootstrap is on only when it is
/// set.
pub const CONFIG_URL_ENV: &str = "HLCTRL_CONFIG_URL";

/// The suffix of the directory the clone is made in before it is renamed.
const STAGING_SUFFIX: &str = ".bootstrap";

/// A repository URL for `git clone`: `https://`, `ssh://` or `file://`,
/// printable ASCII only (no space or control character), not starting with
/// `-`. Taken from the unit's environment, never from a request; it reaches
/// git as one argv element after `--`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoUrl(String);

impl RepoUrl {
    /// # Errors
    ///
    /// Why `s` is not a URL this op clones from.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        if s.is_empty() {
            return Err("is empty");
        }
        if s.len() > 2048 {
            return Err("is longer than 2048 bytes");
        }
        if s.starts_with('-') {
            return Err("starts with `-`");
        }
        if !s.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("has a space, control or non-ASCII character");
        }
        let rest = ["https://", "ssh://", "file://"]
            .iter()
            .find_map(|scheme| s.strip_prefix(scheme))
            .ok_or("is not an https://, ssh:// or file:// URL")?;
        if rest.is_empty() {
            return Err("names no host or path");
        }
        Ok(Self(s.to_string()))
    }
}

impl sealed::Sealed for RepoUrl {}
impl ArgValue for RepoUrl {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// The node's name in the policy repo, the `<host>` of
/// `nodes/<host>/policy.yaml`: `[A-Za-z0-9._-]`, at most 253 bytes, starting
/// with a letter or digit, no `..`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeName(String);

impl NodeName {
    /// # Errors
    ///
    /// Why `s` is not a node name.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        if s.is_empty() {
            return Err("is empty");
        }
        if s.len() > 253 {
            return Err("is longer than 253 bytes");
        }
        if !s.starts_with(|c: char| c.is_ascii_alphanumeric()) {
            return Err("does not start with a letter or digit");
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err("has a character outside [A-Za-z0-9._-]");
        }
        if s.contains("..") {
            return Err("contains `..`");
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `/nodes/<host>/`: the one sparse pattern, built from a [`NodeName`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct SparsePattern(String);

impl SparsePattern {
    fn for_host(host: &NodeName) -> Self {
        Self(format!("/nodes/{}/", host.as_str()))
    }
}

impl sealed::Sealed for SparsePattern {}
impl ArgValue for SparsePattern {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// The name of the staging directory beside the clone.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StagingName(String);

impl sealed::Sealed for StagingName {}
impl ArgValue for StagingName {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// What bootstrap needs, validated once from the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bootstrap {
    /// The clone's directory: a plain, normalized, absolute path.
    pub dir: String,
    pub url: RepoUrl,
    pub host: NodeName,
}

impl Bootstrap {
    /// The bootstrap configuration for the unit's `dir` and `url`
    /// variables and the configured `policy_path`. `None` when `url` is
    /// unset: bootstrap is then off. A value that is set but unusable is
    /// kept as the reason, reported when a bootstrap is needed (a bad value
    /// never stops a sync of an existing clone).
    pub fn from_env(
        dir: Option<&OsStr>,
        url: Option<&OsStr>,
        policy_path: &str,
    ) -> Option<Result<Self, String>> {
        url.map(|url| Self::parse(dir, url, policy_path))
    }

    fn parse(dir: Option<&OsStr>, url: &OsStr, policy_path: &str) -> Result<Self, String> {
        let url = url
            .to_str()
            .ok_or_else(|| format!("{CONFIG_URL_ENV} is not UTF-8"))?;
        let url = RepoUrl::parse(url).map_err(|why| format!("{CONFIG_URL_ENV} {why}"))?;
        let dir = match dir {
            None => DEFAULT_CONFIG_DIR.to_string(),
            Some(dir) => dir
                .to_str()
                .ok_or_else(|| format!("{CONFIG_DIR_ENV} is not UTF-8"))?
                .to_string(),
        };
        let normalized = is_plain_path(&dir)
            && dir != "/"
            && !dir.ends_with('/')
            && dir
                .split('/')
                .skip(1)
                .all(|c| !matches!(c, "" | "." | ".."));
        if !normalized {
            return Err(format!(
                "{CONFIG_DIR_ENV} {dir:?} is not a normalized absolute path of [A-Za-z0-9._/-] only"
            ));
        }
        let host = policy_path
            .strip_prefix(&dir)
            .and_then(|rest| rest.strip_prefix("/nodes/"))
            .and_then(|rest| rest.strip_suffix("/policy.yaml"))
            .ok_or_else(|| {
                format!("the policy path {policy_path} is not {dir}/nodes/<host>/policy.yaml")
            })?;
        let host = NodeName::parse(host)
            .map_err(|why| format!("the node name {host:?} in the policy path {why}"))?;
        Ok(Self { dir, url, host })
    }

    /// `found`, the clone `find_clone` located, if it is the configured
    /// directory. A `.git` further up (in `/var/lib`, say) is not adopted
    /// as the node's clone.
    pub(super) fn expect_dir(&self, found: String) -> Result<String, SyncError> {
        if found == self.dir {
            Ok(found)
        } else {
            Err(SyncError::BootstrapDirMismatch {
                found,
                expected: self.dir.clone(),
            })
        }
    }

    /// The directory above the clone, and the clone's own name in it.
    pub(super) fn split(&self) -> (&str, &str) {
        match self.dir.rsplit_once('/') {
            Some(("", name)) => ("/", name),
            Some((parent, name)) => (parent, name),
            None => ("/", self.dir.as_str()),
        }
    }
}

/// Make the config clone for `b`, which `find_clone` found absent, and
/// return its path.
///
/// # Errors
///
/// [`SyncError`]; see the module docs for the order.
pub(super) fn bootstrap_clone(cfg: &SyncConfig, b: &Bootstrap) -> Result<String, SyncError> {
    let owner = cfg.load.expected_owner;
    let git = cfg.programs.get(Program::Git)?;
    let helper = check_credentials(&cfg.credentials, git.path(), owner, &cfg.credentials_anchor)?;
    let signers = signers::load(&cfg.signers, owner, &cfg.credentials_anchor)?;
    let keygen = match &signers {
        Some(_) => Some(cfg.programs.get(Program::SshKeygen)?),
        None => None,
    };

    let (parent_path, name) = b.split();
    let staging_name = format!("{name}{STAGING_SUFFIX}");
    let unsafe_at = |path: &str| {
        let path = path.to_string();
        move |problem| SyncError::CloneUnsafe { path, problem }
    };
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY;
    let parent = fixed::open_nofollow(parent_path, dir_flags)
        .map_err(|e| open_problem(e, "directory"))
        .and_then(|fd| trusted(fd, Kind::Dir, owner, 0o022))
        .map_err(unsafe_at(parent_path))?;
    // Held until this function returns, with the parent fd.
    lock_dir(&parent, cfg.lock_wait).map_err(|e| match e {
        DirLockError::Busy => SyncError::Busy {
            path: b.dir.clone(),
        },
        DirLockError::Flock(errno) => SyncError::CloneUnsafe {
            path: parent_path.to_string(),
            problem: Problem::Syscall {
                syscall: "flock",
                errno,
            },
        },
    })?;

    // Another bootstrap may have finished while this one waited.
    if let Ok(found) = find_clone(&cfg.load.policy_path) {
        return b.expect_dir(found);
    }

    let syscall = |syscall, errno| Problem::Syscall { syscall, errno };
    match open_beneath(parent.as_fd(), name, dir_flags) {
        Err(Errno::NOENT) => {}
        Err(e) => return Err(unsafe_at(&b.dir)(open_problem(e, "directory"))),
        Ok(fd) => {
            // Something is at the clone's path but holds no `.git`: only an
            // empty directory (a tmpfiles rule, say) is taken over.
            let fd = trusted(fd, Kind::Dir, owner, 0o022).map_err(unsafe_at(&b.dir))?;
            let empty = rustix::fs::Dir::read_from(&fd)
                .map_err(|e| unsafe_at(&b.dir)(syscall("getdents64", e)))?
                .filter_map(Result::ok)
                .all(|e| matches!(e.file_name().to_bytes(), b"." | b".."));
            drop(fd);
            if !empty {
                return Err(SyncError::BootstrapBlocked {
                    path: b.dir.clone(),
                });
            }
            remove_empty(&parent, name, &b.dir)?;
        }
    }
    let staging_path = format!("{parent_path}/{staging_name}");
    // A staging clone left by a bootstrap that failed after its `git clone`
    // (the sparse set fetches blobs, so the network can fail there) is
    // finished, not cloned again.
    if !staging_holds_clone(&parent, &staging_name, &staging_path, owner)? {
        with_credentials(git, parent.as_fd(), &helper)?
            .lits(&[
                "clone",
                "--quiet",
                "--depth",
                "1",
                "--filter=blob:none",
                "--sparse",
            ])
            .end_of_options()
            .arg(&b.url)
            .map_err(ExecError::from)?
            .arg(&StagingName(staging_name.clone()))
            .map_err(ExecError::from)?
            .capture(&CaptureLimits::default())?
            .success()?;
    }

    let staging = open_beneath(parent.as_fd(), &staging_name, dir_flags)
        .map_err(|e| open_problem(e, "directory"))
        .and_then(|fd| trusted(fd, Kind::Dir, owner, 0o022))
        .map_err(unsafe_at(&staging_path))?;
    with_credentials(git, staging.as_fd(), &helper)?
        .lits(&["sparse-checkout", "set", "--no-cone"])
        .end_of_options()
        .arg(&SparsePattern::for_host(&b.host))
        .map_err(ExecError::from)?
        .capture(&CaptureLimits::default())?
        .success()?;
    if let (Some(signers), Some(keygen)) = (&signers, keygen) {
        endorse_staging(
            cfg,
            b,
            git,
            keygen,
            &helper,
            signers,
            &staging,
            &staging_path,
        )?;
    }
    rustix::fs::fchmod(&staging, Mode::from_raw_mode(0o755))
        .map_err(|e| unsafe_at(&staging_path)(syscall("fchmod", e)))?;
    drop(staging);

    rustix::fs::renameat_with(
        &parent,
        staging_name.as_str(),
        &parent,
        name,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(|e| unsafe_at(&b.dir)(syscall("renameat2", e)))?;
    Ok(b.dir.clone())
}

/// With pinned signers: bring the staging clone's branch up to date with
/// its origin and make it whole (`git fetch --unshallow` while it is
/// shallow; blob-less, so only commits and trees come), verify the fetched
/// tip with no installed commit (a signed non-merge commit touching the
/// node's directory must have the tip's directory tree), and only then reset
/// the staging work tree to it. A refusal leaves the staging clone where it
/// is, unrenamed, as any bootstrap that fails after its `git clone` does;
/// the next bootstrap fetches again, so a signed fix pushed meanwhile is
/// seen.
#[allow(
    clippy::too_many_arguments,
    reason = "the bootstrap's own state, passed down once"
)]
fn endorse_staging(
    cfg: &SyncConfig,
    b: &Bootstrap,
    git: &ResolvedProgram,
    keygen: &ResolvedProgram,
    helper: &CredentialHelper,
    signers: &signers::Signers,
    staging: &OwnedFd,
    staging_path: &str,
) -> Result<(), SyncError> {
    let tree = staging.as_fd();
    let branch = current_branch(git, tree, staging_path)?;
    let git_dir = open_beneath(tree, ".git", OFlags::RDONLY | OFlags::DIRECTORY).map_err(|e| {
        SyncError::CloneUnsafe {
            path: format!("{staging_path}/.git"),
            problem: open_problem(e, "directory"),
        }
    })?;
    let shallow = match rustix::fs::statat(&git_dir, "shallow", AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => true,
        Err(Errno::NOENT) => false,
        Err(errno) => {
            return Err(SyncError::CloneUnsafe {
                path: format!("{staging_path}/.git/shallow"),
                problem: Problem::Syscall {
                    syscall: "fstatat",
                    errno,
                },
            });
        }
    };
    let fetch = fetch_cmd(git, tree, helper)?;
    let fetch = if shallow {
        fetch.lit("--unshallow")
    } else {
        fetch
    };
    fetch
        .end_of_options()
        .lit("origin")
        .arg(&branch)
        .map_err(ExecError::from)?
        .capture(&CaptureLimits::default())?
        .success()?;
    let fetched = rev_parse(git, tree, staging_path, "FETCH_HEAD^{commit}", "fetched")?;
    signers::Verifier {
        git,
        keygen,
        tree,
        helper,
        signers,
        dir: &signers::NodeDir::of_policy(&cfg.load.policy_path, &b.dir)?,
        policy_path: &cfg.load.policy_path,
    }
    .verify(None, &fetched)?;
    reset_cmd(git, tree, helper, &fetched)?
        .capture(&CaptureLimits::default())?
        .success()?;
    Ok(())
}

/// Whether the staging directory `name` in `parent` already holds a clone
/// (a trusted directory with a trusted `.git`): a bootstrap that failed
/// after its `git clone` made it, and the next one finishes it. Absent or
/// empty is `false` (an empty one is removed); anything else is
/// [`SyncError::BootstrapBlocked`].
fn staging_holds_clone(
    parent: &OwnedFd,
    name: &str,
    path: &str,
    owner: u32,
) -> Result<bool, SyncError> {
    let unsafe_at = |path: &str, problem| SyncError::CloneUnsafe {
        path: path.to_string(),
        problem,
    };
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY;
    let dir = match open_beneath(parent.as_fd(), name, dir_flags) {
        Err(Errno::NOENT) => return Ok(false),
        // Not a directory (or a symlink): nothing the helper makes.
        Err(Errno::NOTDIR | Errno::LOOP) => {
            return Err(SyncError::BootstrapBlocked {
                path: path.to_string(),
            });
        }
        Err(e) => return Err(unsafe_at(path, open_problem(e, "directory"))),
        Ok(fd) => trusted(fd, Kind::Dir, owner, 0o022).map_err(|p| unsafe_at(path, p))?,
    };
    match open_beneath(dir.as_fd(), ".git", dir_flags) {
        Ok(git) => {
            let git_path = format!("{path}/.git");
            trusted(git, Kind::Dir, owner, 0o022).map_err(|p| unsafe_at(&git_path, p))?;
            Ok(true)
        }
        Err(Errno::NOENT) => {
            drop(dir);
            remove_empty(parent, name, path)?;
            Ok(false)
        }
        Err(e) => Err(unsafe_at(path, open_problem(e, "directory"))),
    }
}

/// Remove the directory `name` in `parent` if it is there and empty. Nothing
/// else is ever removed: a non-empty one, or a non-directory, is
/// [`SyncError::BootstrapBlocked`] for `path`.
fn remove_empty(parent: &OwnedFd, name: &str, path: &str) -> Result<(), SyncError> {
    match rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(Errno::NOTEMPTY | Errno::EXIST | Errno::NOTDIR) => Err(SyncError::BootstrapBlocked {
            path: path.to_string(),
        }),
        Err(errno) => Err(SyncError::CloneUnsafe {
            path: path.to_string(),
            problem: Problem::Syscall {
                syscall: "unlinkat",
                errno,
            },
        }),
    }
}
