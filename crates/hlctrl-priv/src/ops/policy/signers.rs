//! Signed node policy: `policy.sync` installs a fetched commit only when the
//! node's directory in it is endorsed by an SSH signature from a key the
//! node pins.
//!
//! The pin is [`CONFIG_SIGNERS_PATH`], an `allowed_signers` file in the
//! format `ssh-keygen -Y verify` reads (`ssh-keygen(1)`, "ALLOWED SIGNERS"),
//! outside the synced repository and outside the policy, so neither the
//! repository nor `policy.sync` can change it. It binds every caller: it is
//! part of the helper-integrity floor, not a per-role rule.
//!
//! Every directory above the file (`/`, `/etc`, `/etc/hlctrl`), checked from
//! the root down before the file is opened, must be a directory (not a
//! symlink) owned by the policy's owner (root) and not group- or
//! other-writable; otherwise the sync is refused ([`SyncError::Signers`],
//! `denied` rule `config_signers`). Nobody but root can then delete, rename
//! or replace the file to switch verification off or swap the keys.
//!
//! - Absent (the file, or a directory above it, does not exist, and every
//!   directory above that exists passes the check): verification is off, and
//!   `policy.sync` installs what fast-forwards, as it did before the pin
//!   existed.
//! - Present: it must be a regular file (not a symlink) owned by the
//!   policy's owner (root), not group- or other-writable, and hold at least
//!   one line that is neither blank nor a `#` comment; otherwise the sync is
//!   refused ([`SyncError::Signers`], `denied` rule `config_signers`) before
//!   anything is fetched. `ssh-keygen` must then resolve
//!   ([`Program::SshKeygen`]); without it the sync is `unavailable`.
//!
//! The node's directory is the directory of the configured policy file in
//! the clone (`nodes/<host>` in the state repo's layout; the whole tree when
//! the policy file sits at the clone's root). With `installed` the commit
//! the clone has checked out and `fetched` the commit the sync would install,
//! the fetched commit is accepted when either:
//!
//! 1. the node's directory has the same tree id in `fetched` as in
//!    `installed`: nothing the node reads changed, whatever else did (the
//!    controller's unsigned `changes/`, `baseline/` and `proposals/` commits pass); or
//! 2. some commit `rev-list --no-merges --full-history installed..fetched --
//!    <dir>/` lists (with no `installed`, at a first clone: every ancestor of
//!    `fetched`) has the node directory's tree id of `fetched`, and carries a
//!    valid SSH signature, namespace `git`, from a key in the file. The order
//!    of the commits does not matter.
//!
//! A merge is never the endorsing commit: an unsigned merge that rewrites the
//! node's directory produces a tree no signed commit has, and is refused. A
//! signature endorses the whole directory as that commit has it, so a signed
//! commit on top of an unsigned change to the directory endorses that change
//! too; and a fetched commit that brings the directory back to the content of
//! a signed commit inside the range is accepted. The endorsing commit need
//! not be on the first-parent line of `fetched` (a pull request merged
//! without squash carries its signed commits on the merge's second parent),
//! so an unsigned merge that brings in a signed commit that was never merged
//! can install that commit's directory: only a state the admin signed can be
//! installed, never one they did not.
//!
//! The signature is read by the helper itself from `git cat-file commit`,
//! as git splits it (the `gpgsig` header in a SHA-1 repository,
//! `gpgsig-sha256` in a SHA-256 one; every `gpgsig*` header is left out of
//! the signed payload). Only an armored SSH signature counts; a PGP or X.509
//! signature is no signature here. It is checked with `ssh-keygen -Y
//! find-principals` and then `ssh-keygen -Y verify -n git -I <principal>`,
//! run through [`Cmd`] like every child: never `git verify-commit` or
//! `%G?`, with which git would run whichever `ssh-keygen` its `PATH` finds
//! instead of the resolved, trust-checked one.

use std::io::Read as _;

use rustix::fs::{MemfdFlags, SealFlags};

use super::*;

/// The `allowed_signers` file that pins the keys whose signatures endorse a
/// node's policy. Compiled in: no policy, environment or request names
/// another.
pub const CONFIG_SIGNERS_PATH: &str = "/etc/hlctrl/allowed_signers";

/// The signers file is read whole, up to this size.
const SIGNERS_MAX: u64 = 256 * 1024;

/// The armor every SSH signature starts with.
const SSH_ARMOR: &[u8] = b"-----BEGIN SSH SIGNATURE-----";

/// Principals tried per signature: a key listed under more than this many
/// principals is checked against the first ones only.
const PRINCIPALS_MAX: usize = 64;

/// What is wrong with the signers file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignersProblem {
    /// The file fails the ownership, kind or mode checks, or could not be
    /// opened.
    File(Problem),
    /// `dir`, a directory above the file, fails the ownership, kind or mode
    /// checks, or could not be opened.
    Directory { dir: String, problem: Problem },
    /// It holds no key line: only blank lines and comments.
    Empty,
    /// It is larger than the helper reads.
    TooLarge { max: u64 },
    /// Reading it failed.
    Read { errno: Errno },
}

impl std::fmt::Display for SignersProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignersProblem::File(problem) => problem.fmt(f),
            SignersProblem::Directory { dir, problem } => {
                write!(f, "is beneath {dir}, which {problem}")
            }
            SignersProblem::Empty => f.write_str("holds no key: only blank lines and comments"),
            SignersProblem::TooLarge { max } => write!(f, "is larger than {max} bytes"),
            SignersProblem::Read { errno } => write!(f, "could not be read: {errno}"),
        }
    }
}

/// Why no commit endorses the fetched node directory. When several
/// candidates failed, the newest one's reason is the one reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureRefusal {
    /// No non-merge commit in the range that touches the node's directory
    /// has the fetched content: it came from a merge, or from outside the
    /// fetched history.
    NoEndorsingCommit,
    /// The endorsing commit has no signature.
    Unsigned,
    /// The endorsing commit's signature is not an SSH signature (PGP,
    /// X.509): nothing this check verifies.
    NotSsh,
    /// The signing key is not in the signers file.
    UnknownKey,
    /// The key is listed, but the signature does not verify for namespace
    /// `git` over the commit.
    BadSignature,
}

impl SignatureRefusal {
    /// The `data.signature` value of the wire error.
    pub const fn as_str(self) -> &'static str {
        match self {
            SignatureRefusal::NoEndorsingCommit => "no_endorsing_commit",
            SignatureRefusal::Unsigned => "unsigned",
            SignatureRefusal::NotSsh => "not_ssh",
            SignatureRefusal::UnknownKey => "unknown_key",
            SignatureRefusal::BadSignature => "bad_signature",
        }
    }
}

impl std::fmt::Display for SignatureRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SignatureRefusal::NoEndorsingCommit => {
                "no non-merge commit in the fetched range that changes it has its fetched content"
            }
            SignatureRefusal::Unsigned => "the commit that has its fetched content is not signed",
            SignatureRefusal::NotSsh => {
                "the commit that has its fetched content carries a signature that is not an SSH signature"
            }
            SignatureRefusal::UnknownKey => {
                "the commit that has its fetched content is signed by a key the node does not pin"
            }
            SignatureRefusal::BadSignature => {
                "the signature of the commit that has its fetched content does not verify"
            }
        })
    }
}

/// The node's pinned signers: the trust-checked file, kept open so that
/// `ssh-keygen` reads the very inode that was checked.
#[derive(Debug)]
pub(super) struct Signers {
    fd: OwnedFd,
}

/// The signers file at `path`, or `None` when it does not exist (verification
/// off). Every directory above it at or below `anchor` (`/` in production:
/// all of them) is checked first, from the root down: each must be a
/// directory owned by `owner`, not group- or other-writable, and not a
/// symlink. A directory that does not exist means the file does not either
/// (`None`); one that exists and fails the check refuses the sync. The file
/// must be a regular file owned by `owner`, not group- or other-writable,
/// with at least one key line.
///
/// # Errors
///
/// [`SyncError::Signers`].
pub(super) fn load(path: &str, owner: u32, anchor: &str) -> Result<Option<Signers>, SyncError> {
    let refused = |problem| SyncError::Signers {
        path: path.to_string(),
        problem,
    };
    let dirs = policy_ancestors(path)
        .map_err(|_| refused(SignersProblem::File(Problem::NotAPlainPath)))?;
    // Top down: an untrusted directory is refused before anything below it
    // can read as absent.
    for dir in dirs.iter().rev().filter(|d| within(d, anchor)) {
        let checked = match fixed::open_nofollow(dir, OFlags::RDONLY | OFlags::DIRECTORY) {
            Ok(fd) => trusted(fd, Kind::Dir, owner, 0o022).map(drop),
            Err(Errno::NOENT) => return Ok(None),
            // `O_NOFOLLOW | O_DIRECTORY` fails a symlink with ENOTDIR: name
            // what is there.
            Err(Errno::NOTDIR) => Err(match fixed::lstat(dir) {
                Ok(st) if kind_of(st.st_mode) == Kind::Symlink => Problem::Symlink,
                Ok(st) => Problem::WrongKind {
                    expected: "directory",
                    found: kind_of(st.st_mode),
                },
                Err(e) => open_problem(e, "directory"),
            }),
            Err(e) => Err(open_problem(e, "directory")),
        };
        checked.map_err(|problem| {
            refused(SignersProblem::Directory {
                dir: dir.clone(),
                problem,
            })
        })?;
    }
    // `O_NONBLOCK`: a FIFO at the path must not stall the open; the kind
    // check refuses it right after.
    let fd = match fixed::open_nofollow(path, OFlags::RDONLY | OFlags::NONBLOCK) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(refused(SignersProblem::File(open_problem(
                e,
                "regular file",
            ))));
        }
    };
    let fd = trusted(fd, Kind::File, owner, 0o022)
        .map_err(|problem| refused(SignersProblem::File(problem)))?;
    let reader = fd.try_clone().map_err(|e| {
        refused(SignersProblem::Read {
            errno: Errno::from_io_error(&e).unwrap_or(Errno::IO),
        })
    })?;
    let mut text = Vec::new();
    std::fs::File::from(reader)
        .take(SIGNERS_MAX + 1)
        .read_to_end(&mut text)
        .map_err(|e| {
            refused(SignersProblem::Read {
                errno: Errno::from_io_error(&e).unwrap_or(Errno::IO),
            })
        })?;
    if text.len() as u64 > SIGNERS_MAX {
        return Err(refused(SignersProblem::TooLarge { max: SIGNERS_MAX }));
    }
    if !has_key_line(&text) {
        return Err(refused(SignersProblem::Empty));
    }
    Ok(Some(Signers { fd }))
}

/// Whether `text` has a line that is neither blank nor a comment (its first
/// non-whitespace byte `#`), as `ssh-keygen` skips them.
pub(super) fn has_key_line(text: &[u8]) -> bool {
    text.split(|b| *b == b'\n').any(|line| {
        line.iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| *b != b'#')
    })
}

/// The node's directory in the clone: the directory of the configured
/// policy file, relative to the clone (`None`: the clone's root).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NodeDir(Option<String>);

impl NodeDir {
    /// The directory of `policy_path` in the clone at `clone_path`.
    ///
    /// # Errors
    ///
    /// [`SyncError::NotAClone`] when the policy file is not beneath the
    /// clone, or its relative path has an empty, `.` or `..` component.
    pub(super) fn of_policy(policy_path: &str, clone_path: &str) -> Result<Self, SyncError> {
        let not_a_clone = || SyncError::NotAClone {
            policy: policy_path.to_string(),
        };
        let rel = relative_to(policy_path, clone_path).ok_or_else(not_a_clone)?;
        if rel.split('/').any(|c| matches!(c, "" | "." | "..")) {
            return Err(not_a_clone());
        }
        Ok(Self(rel.rsplit_once('/').map(|(dir, _)| dir.to_string())))
    }

    /// The directory as error data names it: `.` for the clone's root.
    pub(super) fn display(&self) -> &str {
        self.0.as_deref().unwrap_or(".")
    }
}

/// A revision or pathspec this module builds for git from object ids it
/// read and the [`NodeDir`]: `<commit>:<dir>` (or `<commit>^{tree}`),
/// `<installed>..<fetched>`, `<dir>/`. Never from a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct GitSpec(String);

impl GitSpec {
    /// The node directory's tree in `commit`.
    fn tree_of(commit: &ObjectId, dir: &NodeDir) -> Self {
        match &dir.0 {
            Some(dir) => Self(format!("{commit}:{dir}")),
            None => Self(format!("{commit}^{{tree}}")),
        }
    }

    /// The commits reachable from `fetched` and not from `installed`.
    fn range(installed: Option<&ObjectId>, fetched: &ObjectId) -> Self {
        match installed {
            Some(installed) => Self(format!("{installed}..{fetched}")),
            None => Self(fetched.to_string()),
        }
    }

    /// The pathspec of the node's directory, `None` for the clone's root.
    fn pathspec(dir: &NodeDir) -> Option<Self> {
        dir.0.as_ref().map(|dir| Self(format!("{dir}/")))
    }
}

impl sealed::Sealed for GitSpec {}
impl ArgValue for GitSpec {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// A principal `ssh-keygen -Y find-principals` printed for a signature: one
/// name of a comma-separated principals field, printable ASCII without a
/// space, not starting with `-`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Principal(String);

impl Principal {
    fn parse(s: &str) -> Option<Self> {
        let ok = !s.is_empty()
            && s.len() <= 1024
            && !s.starts_with('-')
            && s.bytes().all(|b| b.is_ascii_graphic());
        ok.then(|| Self(s.to_string()))
    }
}

impl sealed::Sealed for Principal {}
impl ArgValue for Principal {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Borrowed(OsStr::new(&self.0))
    }
}

/// A commit split as git splits a signed one: the signature (the header's
/// value, continuation lines joined) and the payload it signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SignedCommit {
    pub(super) signature: Vec<u8>,
    pub(super) payload: Vec<u8>,
}

/// The signature header of a commit whose id is `commit`: `gpgsig` in a
/// SHA-1 repository (40-digit ids), `gpgsig-sha256` in a SHA-256 one.
fn signature_header(commit: &ObjectId) -> &'static [u8] {
    if commit.as_str().len() == 64 {
        b"gpgsig-sha256"
    } else {
        b"gpgsig"
    }
}

/// Split the raw commit object `raw` as git's `parse_buffer_signed_by_header`
/// does: the value of `header` (its first line after `<header> ` and every
/// following line that starts with a space, without that space) is the
/// signature; the payload is the object without it and without any other
/// `gpgsig*` header and its continuation lines. Only the header section is
/// scanned: from the first empty line on, everything is payload. `None`
/// when the commit carries no `header`.
pub(super) fn split_signed(raw: &[u8], header: &[u8]) -> Option<SignedCommit> {
    let mut signature = Vec::new();
    let mut payload = Vec::with_capacity(raw.len());
    let (mut in_signature, mut other_signature, mut saw) = (false, false, false);
    let mut rest = raw;
    while !rest.is_empty() {
        let end = rest
            .iter()
            .position(|b| *b == b'\n')
            .map_or(rest.len(), |i| i + 1);
        let line = &rest[..end];
        let sig = if in_signature && line.first() == Some(&b' ') {
            Some(&line[1..])
        } else if let Some(value) = line.strip_prefix(header).and_then(|r| r.strip_prefix(b" ")) {
            other_signature = false;
            Some(value)
        } else {
            if line.starts_with(b"gpgsig") {
                other_signature = true;
            } else if other_signature && line.first() != Some(&b' ') {
                other_signature = false;
            }
            None
        };
        if let Some(sig) = sig {
            signature.extend_from_slice(sig);
            saw = true;
            in_signature = true;
            rest = &rest[end..];
        } else if line == b"\n" {
            // The message: the whole remainder is payload.
            payload.extend_from_slice(rest);
            break;
        } else {
            if !other_signature {
                payload.extend_from_slice(line);
            }
            in_signature = false;
            rest = &rest[end..];
        }
    }
    saw.then_some(SignedCommit { signature, payload })
}

/// What [`Verifier::verify`] runs and where.
pub(super) struct Verifier<'a> {
    pub(super) git: &'a ResolvedProgram,
    pub(super) keygen: &'a ResolvedProgram,
    /// The work tree the git children run in.
    pub(super) tree: BorrowedFd<'a>,
    pub(super) helper: &'a CredentialHelper,
    pub(super) signers: &'a Signers,
    pub(super) dir: &'a NodeDir,
    /// The policy file, as the error's `target`.
    pub(super) policy_path: &'a str,
}

impl Verifier<'_> {
    /// Accept `fetched` if its node directory is the one `installed` has, or
    /// a signed non-merge commit in `installed..fetched` (every ancestor of
    /// `fetched` with no `installed`) that touches the directory has the
    /// same directory tree (see the module docs).
    ///
    /// # Errors
    ///
    /// [`SyncError::Signature`] when nothing endorses it; [`SyncError::Exec`]
    /// when git or `ssh-keygen` fails rather than answers.
    pub(super) fn verify(
        &self,
        installed: Option<&ObjectId>,
        fetched: &ObjectId,
    ) -> Result<(), SyncError> {
        let target = self.tree_id(fetched)?;
        if let Some(installed) = installed
            && self.tree_id(installed)? == target
        {
            return Ok(());
        }
        let mut first = None;
        for commit in self.candidates(installed, fetched)? {
            if self.tree_id(&commit)? != target {
                continue;
            }
            match self.endorses(&commit)? {
                Ok(()) => return Ok(()),
                Err(refusal) => {
                    first.get_or_insert((commit, refusal));
                }
            }
        }
        let (commit, refusal) = match first {
            Some((commit, refusal)) => (Some(commit), refusal),
            None => (None, SignatureRefusal::NoEndorsingCommit),
        };
        Err(SyncError::Signature {
            path: self.policy_path.to_string(),
            dir: self.dir.display().to_string(),
            installed: installed.cloned(),
            fetched: fetched.clone(),
            commit,
            refusal,
        })
    }

    /// The node directory's tree id in `commit`; `None` when the commit has
    /// no such directory.
    fn tree_id(&self, commit: &ObjectId) -> Result<Option<ObjectId>, SyncError> {
        let out = tree_id_cmd(self.git, self.tree, self.helper, commit, self.dir)?
            .capture(&CaptureLimits::default())?;
        // `--verify --quiet`: exit 1, silently, when the path is absent.
        if out.status() == ChildStatus::Exited(1) {
            return Ok(None);
        }
        let out = out.success()?;
        Ok(Some(self.object_id(out.stdout_bytes(), "tree")?))
    }

    fn object_id(&self, line: &[u8], what: &'static str) -> Result<ObjectId, SyncError> {
        let bad = |reason| SyncError::BadObjectId {
            path: self.policy_path.to_string(),
            what,
            reason,
        };
        let text = std::str::from_utf8(line).map_err(|_| bad("is not UTF-8"))?;
        ObjectId::parse(crate::line::strip_line_ending(text)).map_err(bad)
    }

    /// The non-merge commits in the range that touch the node's directory,
    /// newest first.
    fn candidates(
        &self,
        installed: Option<&ObjectId>,
        fetched: &ObjectId,
    ) -> Result<Vec<ObjectId>, SyncError> {
        let out = rev_list_cmd(
            self.git,
            self.tree,
            self.helper,
            installed,
            fetched,
            self.dir,
        )?
        .capture(&CaptureLimits::default())?
        .success()?;
        let text = std::str::from_utf8(out.stdout_bytes()).map_err(|_| SyncError::BadObjectId {
            path: self.policy_path.to_string(),
            what: "candidate",
            reason: "is not UTF-8",
        })?;
        text.lines()
            .map(|line| self.object_id(line.as_bytes(), "candidate"))
            .collect()
    }

    /// Whether `commit` carries a valid signature from a pinned key. The
    /// outer error is a failure to check; the inner one the refusal.
    fn endorses(&self, commit: &ObjectId) -> Result<Result<(), SignatureRefusal>, SyncError> {
        let out = cat_commit_cmd(self.git, self.tree, self.helper, commit)?
            .capture(&CaptureLimits::default())?
            .success()?;
        let Some(signed) = split_signed(out.stdout_bytes(), signature_header(commit)) else {
            return Ok(Err(SignatureRefusal::Unsigned));
        };
        if !signed.signature.starts_with(SSH_ARMOR) {
            return Ok(Err(SignatureRefusal::NotSsh));
        }
        let signature = sealed_memfd(&signed.signature)?;
        let found = find_principals_cmd(self.keygen, self.signers.fd.as_fd(), signature.as_fd())?
            .capture(&CaptureLimits::default())?;
        if !exited(&found)? {
            return Ok(Err(SignatureRefusal::UnknownKey));
        }
        let text = String::from_utf8_lossy(found.stdout_bytes());
        let principals = text
            .lines()
            .flat_map(|line| line.split(','))
            .filter_map(Principal::parse)
            .take(PRINCIPALS_MAX);
        for principal in principals {
            let verified = verify_cmd(
                self.keygen,
                self.signers.fd.as_fd(),
                signature.as_fd(),
                &principal,
            )?
            .capture_stdin(&CaptureLimits::default(), &signed.payload)?;
            if exited(&verified)? {
                return Ok(Ok(()));
            }
        }
        Ok(Err(SignatureRefusal::BadSignature))
    }
}

/// `true` for exit status 0, `false` for any other exit status (an answer:
/// not found, does not verify); a child killed by a signal is a failure.
fn exited(out: &crate::exec::Captured) -> Result<bool, SyncError> {
    match out.status() {
        ChildStatus::Exited(0) => Ok(true),
        ChildStatus::Exited(_) => Ok(false),
        ChildStatus::Signaled(_) => match out.failure() {
            Some(e) => Err(e.clone().into()),
            None => Ok(false),
        },
    }
}

/// The signature in a sealed, close-on-exec memfd, handed to `ssh-keygen` as
/// `/proc/self/fd/N` ([`Cmd::fd_path`]). `ssh-keygen -Y` reads the signature
/// only from a file path; a memfd gives it one with nothing written to a
/// filesystem: no temp directory to create, protect or clean up, no name
/// another process could swap, and nothing left behind if the helper dies.
/// The seals make the content fixed once written.
fn sealed_memfd(bytes: &[u8]) -> Result<OwnedFd, SyncError> {
    let io = |syscall, errno| SyncError::SignatureScratch { syscall, errno };
    let fd = rustix::fs::memfd_create(
        "hlctrl-signature",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )
    .map_err(|e| io("memfd_create", e))?;
    let mut rest = bytes;
    while !rest.is_empty() {
        match rustix::io::write(&fd, rest) {
            Ok(0) => return Err(io("write", Errno::IO)),
            Ok(n) => rest = &rest[n..],
            Err(Errno::INTR) => {}
            Err(e) => return Err(io("write", e)),
        }
    }
    rustix::fs::fcntl_add_seals(
        &fd,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )
    .map_err(|e| io("fcntl(F_ADD_SEALS)", e))?;
    Ok(fd)
}

/// `git rev-parse --verify --quiet <commit>:<dir>`.
pub(super) fn tree_id_cmd<'a>(
    git: &'a ResolvedProgram,
    clone: BorrowedFd<'a>,
    helper: &CredentialHelper,
    commit: &ObjectId,
    dir: &NodeDir,
) -> Result<Cmd<'a>, ExecError> {
    Ok(with_credentials(git, clone, helper)?
        .lits(&["rev-parse", "--verify", "--quiet"])
        .arg(&GitSpec::tree_of(commit, dir))?)
}

/// `git --literal-pathspecs rev-list --no-merges --full-history <range> --
/// <dir>/`. `--full-history`: no commit on a side branch is simplified away.
pub(super) fn rev_list_cmd<'a>(
    git: &'a ResolvedProgram,
    clone: BorrowedFd<'a>,
    helper: &CredentialHelper,
    installed: Option<&ObjectId>,
    fetched: &ObjectId,
    dir: &NodeDir,
) -> Result<Cmd<'a>, ExecError> {
    let cmd = with_credentials(git, clone, helper)?
        .lits(&[
            "--literal-pathspecs",
            "rev-list",
            "--no-merges",
            "--full-history",
        ])
        .arg(&GitSpec::range(installed, fetched))?
        .end_of_options();
    Ok(match GitSpec::pathspec(dir) {
        Some(spec) => cmd.arg(&spec)?,
        None => cmd,
    })
}

/// `git cat-file commit <commit>`: the raw object, signature header included.
pub(super) fn cat_commit_cmd<'a>(
    git: &'a ResolvedProgram,
    clone: BorrowedFd<'a>,
    helper: &CredentialHelper,
    commit: &ObjectId,
) -> Result<Cmd<'a>, ExecError> {
    Ok(with_credentials(git, clone, helper)?
        .lits(&["cat-file", "commit"])
        .arg(commit)?)
}

/// `ssh-keygen -Y find-principals -f <signers> -s <signature>`: the
/// principals the signing key is listed under, one line each; a non-zero
/// exit when it is listed under none.
pub(super) fn find_principals_cmd<'a>(
    keygen: &'a ResolvedProgram,
    signers: BorrowedFd<'a>,
    signature: BorrowedFd<'a>,
) -> Result<Cmd<'a>, ExecError> {
    Ok(Cmd::new(keygen)
        .lits(&["-Y", "find-principals", "-f"])
        .fd_path(signers)?
        .lit("-s")
        .fd_path(signature)?)
}

/// `ssh-keygen -Y verify -f <signers> -I <principal> -n git -s <signature>`,
/// the signed payload on stdin: exit 0 when the signature is valid over it,
/// for namespace `git`, by a key listed for `principal`.
pub(super) fn verify_cmd<'a>(
    keygen: &'a ResolvedProgram,
    signers: BorrowedFd<'a>,
    signature: BorrowedFd<'a>,
    principal: &Principal,
) -> Result<Cmd<'a>, ExecError> {
    Ok(Cmd::new(keygen)
        .lits(&["-Y", "verify", "-f"])
        .fd_path(signers)?
        .opt("-I", principal)?
        .lits(&["-n", "git", "-s"])
        .fd_path(signature)?)
}

#[cfg(test)]
impl Principal {
    pub(super) fn for_test(s: &str) -> Self {
        Self::parse(s).expect("a valid principal")
    }
}

#[cfg(test)]
impl NodeDir {
    pub(super) fn for_test(dir: Option<&str>) -> Self {
        Self(dir.map(str::to_string))
    }
}
