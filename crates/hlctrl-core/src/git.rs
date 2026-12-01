//! Local git operations on the `homelab-state` clone.
//!
//! All operations shell out to the system `git` binary via `tokio::process::Command`
//! using `git -C <dir> ...` so the struct can be constructed for any directory
//! without changing the process working directory.
//!
//! The one way this codebase writes to a repository is
//! [`GitRepo::land_tool_commit`]: an out-of-tree commit built on the freshly
//! fetched tip, whose diff the write guard ([`judge_diff`]) must accept before
//! the commit object is made — every changed path a regular file inside a
//! tool-owned [`ToolArea`] (`changes/`, `baseline/`, `proposals/`).
//! Configuration in the same repository (`inventory/`, `server.yaml`, `nodes/`) is never written.

use std::path::PathBuf;

use crate::error::{HlError, Result};
use crate::line::strip_line_ending;

// ---------------------------------------------------------------------------
// Push failure classification
// ---------------------------------------------------------------------------

/// Classification of a git push failure for the direct-push changelog landing.
#[derive(Debug, PartialEq, Eq)]
pub enum PushFailureKind {
    /// The remote rejected the push via a pre-receive hook.  This is a
    /// **permanent** server-side decision (e.g. markdown schema validation) —
    /// do NOT retry.
    HookRejected,
    /// The remote moved on before this push could land (a concurrent push got
    /// there first).  **Retryable** by rebuilding the commit against the new
    /// tip and pushing again.
    NonFastForward,
    /// Some other push error (network failure, auth, etc.).
    Other,
}

/// Classify the stderr produced by a failing `git push` into a
/// [`PushFailureKind`].
///
/// # Pattern rationale
/// - **Hook rejection**: git appends `(pre-receive hook declined)` to the
///   `[remote rejected]` line, and sometimes prints the hook's own output
///   under a `remote:` prefix.  Both substrings are matched.
/// - **Non-fast-forward**: git prints `[rejected]` (not `[remote rejected]`)
///   with `(fetch first)` or `(non-fast-forward)` when the remote simply has
///   newer commits.  Hint text also mentions "updates were rejected".
pub fn classify_push_stderr(stderr: &str) -> PushFailureKind {
    let lower = stderr.to_ascii_lowercase();

    // Pre-receive hook — permanent.  Checked first: "pre-receive hook declined"
    // is unambiguous regardless of the "[remote rejected]" prefix.
    if lower.contains("pre-receive hook declined") || lower.contains("pre-receive hook") {
        return PushFailureKind::HookRejected;
    }

    // A lost push race, reported by the *server*.  Checked BEFORE the generic
    // "[remote rejected]" rule below, which it would otherwise match.
    //
    // git sends the old value it saw in the ref advertisement along with the
    // update.  If another push lands in between, receive-pack refuses to move
    // the ref and reports:
    //
    //   remote: error: cannot lock ref 'refs/heads/master':
    //           is at 7247dd5 but expected fe6f223
    //   ! [remote rejected] <sha> -> master (incorrect old value provided)
    //
    // The client-side "(fetch first)" form below only covers a writer that
    // already knew it was behind.  A writer that was up to date at
    // advertisement time and lost the race arrives here instead — which is
    // precisely the concurrent-writer case the retry exists for.  Calling it a
    // hook rejection would report a concurrent write as a permanent schema
    // failure and skip the retry that resolves it.
    if lower.contains("incorrect old value")
        || lower.contains("cannot lock ref")
        || lower.contains("stale info")
    {
        return PushFailureKind::NonFastForward;
    }

    // "[remote rejected]" without NFF indicators = server policy / hook.
    // Note: "[rejected]" (without "remote") is the NFF form; "[remote rejected]"
    // is the hook/policy form.
    if lower.contains("[remote rejected]") {
        return PushFailureKind::HookRejected;
    }

    // Non-fast-forward, reported client-side — retryable.
    if lower.contains("fetch first")
        || lower.contains("non-fast-forward")
        || lower.contains("updates were rejected")
    {
        return PushFailureKind::NonFastForward;
    }

    PushFailureKind::Other
}

// ---------------------------------------------------------------------------
// Pull failure classification
// ---------------------------------------------------------------------------

/// Why a `git pull --ff-only` ([`GitRepo::pull`]) failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullFailureKind {
    /// The remote could not be reached (DNS, TCP, TLS, SSH transport, a
    /// connection dropped mid-transfer): the next pull may succeed.
    Unreachable,
    /// The local branch and the remote have diverged (non-fast-forward).
    /// Retrying never fixes it: the clone needs a manual reset.
    Diverged,
    /// git found one of its lock files (`*.lock`) already present in the
    /// clone: another git is running there, or one was killed and left it
    /// behind. Retrying fails the same way until the stale file is removed.
    Locked,
    /// Any other git failure (corrupt objects, a missing remote, …).
    Other,
}

impl PullFailureKind {
    /// The kind's error code: `unreachable`, `diverged`, `locked`, or `git`
    /// for any other failure.
    pub fn code(self) -> &'static str {
        match self {
            PullFailureKind::Unreachable => "unreachable",
            PullFailureKind::Diverged => "diverged",
            PullFailureKind::Locked => "locked",
            PullFailureKind::Other => "git",
        }
    }
}

/// A failed [`GitRepo::pull`]: what kind of failure it was, classified from
/// git's own stderr where it was captured, and the git error itself.
#[derive(Debug, thiserror::Error)]
#[error("git pull failed ({})", .kind.code())]
pub struct PullError {
    pub kind: PullFailureKind,
    /// Boxed only to keep the `Result` small (`clippy::result_large_err`).
    #[source]
    pub error: Box<HlError>,
}

/// Classify the stderr of a failing `git pull --ff-only` into a
/// [`PullFailureKind`]. The patterns are matched case-insensitively.
///
/// # Pattern rationale
/// - **Lock file**: git prints `Unable to create '<path>.lock': File exists.`
///   for the index and for refs alike. Checked first: the message can also
///   mention a ref, which says nothing about divergence.
/// - **Diverged**: `Not possible to fast-forward, aborting`, a fetch-side
///   `(non-fast-forward)`, or `have diverged`. A bare "rejected" is
///   deliberately not matched: "remote rejected" is a server-side refusal,
///   not a divergence.
/// - **Unreachable**: "Could not resolve host", "Connection refused",
///   "unable to access", "ssh: connect", "Network is unreachable", "The
///   remote end hung up unexpectedly", any "timed out", "No route to host".
pub fn classify_pull_stderr(stderr: &str) -> PullFailureKind {
    let lower = stderr.to_ascii_lowercase();

    if lower.contains(".lock") && lower.contains("file exists") {
        return PullFailureKind::Locked;
    }

    if lower.contains("not possible to fast-forward")
        || lower.contains("non-fast-forward")
        || lower.contains("diverged")
    {
        return PullFailureKind::Diverged;
    }

    if lower.contains("could not resolve host")
        || lower.contains("connection refused")
        || lower.contains("unable to connect")
        || lower.contains("unable to access")
        || lower.contains("network is unreachable")
        || lower.contains("ssh: connect")
        || lower.contains("the remote end hung up unexpectedly")
        || lower.contains("timed out")
        || lower.contains("connection reset")
        || lower.contains("connection closed")
        || lower.contains("no route to host")
    {
        return PullFailureKind::Unreachable;
    }

    PullFailureKind::Other
}

// ---------------------------------------------------------------------------
// CE-4: Git argument injection guard
// ---------------------------------------------------------------------------

/// Validate a git ref/branch name or pathspec against flag injection.
///
/// git interprets exec arguments that start with `-` as option flags, not
/// refs.  A config-supplied branch name like `--force` would silently alter
/// the git command's behaviour (e.g. `git checkout --force`).
///
/// Rules enforced:
/// - Must not be empty.
/// - Must not start with `-` (would be parsed as a git option flag).
/// - Must not contain `..` (ambiguous range / path traversal in refs).
///
/// Returns `Err(HlError::InvalidInput)` on violation so callers can surface
/// a clear message instead of silently running an unintended git operation.
pub fn validate_git_ref(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(HlError::InvalidInput {
            message: "git ref/branch name must not be empty".into(),
        });
    }
    if name.starts_with('-') {
        return Err(HlError::InvalidInput {
            message: format!(
                "git ref/branch name {name:?} starts with '-' and would be \
                 interpreted as a git option flag (CE-4 flag injection guard)"
            ),
        });
    }
    if name.contains("..") {
        return Err(HlError::InvalidInput {
            message: format!(
                "git ref/branch name {name:?} contains '..' which is ambiguous \
                 in git ref syntax and may enable path traversal"
            ),
        });
    }
    Ok(())
}

/// Validate a git object id — a hex SHA-1/SHA-256 digest.
///
/// Object ids reach this codebase as the *stdout of a plumbing command* and are
/// then spliced into a later argument (a `--cacheinfo` triple, a push refspec).
/// Checking the shape stops a surprising value — an empty string from a command
/// that printed nothing, or anything that could read as an option — from being
/// carried forward into a command where it would mean something else.
///
/// Returns `Err(HlError::InvalidInput)` on violation.
pub fn validate_object_id(oid: &str) -> Result<()> {
    if oid.is_empty() || !oid.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(HlError::InvalidInput {
            message: format!("expected a hex git object id, got {oid:?}"),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/// The user name sent with a token in [`GitAuth`]'s Basic header. Gitea
/// authenticates a Basic credential whose password is an access token by the
/// token alone and ignores the user name, so it is fixed.
const TOKEN_BASIC_USER: &str = "hlctrl";

/// An HTTP credential for a clone's remote, passed to each git
/// command through the environment and never anywhere else.
///
/// git reads `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>`
/// as configuration for that one process, so the credential becomes an
/// `http.extraHeader` without appearing in argv (visible to every user in
/// `/proc`), in `.git/config` (where every later command, and anyone who can
/// read the clone, would find it), or in the remote URL (which git prints in
/// its own messages). `Debug` shows nothing of it.
#[derive(Clone)]
pub struct GitAuth {
    /// The whole header: `Authorization: Basic <base64(user:token)>`.
    header: std::sync::Arc<zeroize::Zeroizing<String>>,
    /// The token itself, so an error can be scrubbed of it.
    token: std::sync::Arc<zeroize::Zeroizing<String>>,
}

impl std::fmt::Debug for GitAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GitAuth(<redacted>)")
    }
}

impl GitAuth {
    /// A Gitea access token, sent as the password of a Basic credential.
    pub fn token(token: &str) -> Self {
        use base64::Engine as _;
        let basic =
            base64::engine::general_purpose::STANDARD.encode(format!("{TOKEN_BASIC_USER}:{token}"));
        Self {
            header: std::sync::Arc::new(zeroize::Zeroizing::new(format!(
                "Authorization: Basic {basic}"
            ))),
            token: std::sync::Arc::new(zeroize::Zeroizing::new(token.to_string())),
        }
    }

    /// Set the credential on `cmd`'s environment.
    fn apply(&self, cmd: &mut tokio::process::Command) {
        cmd.env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.extraHeader")
            .env("GIT_CONFIG_VALUE_0", self.header.as_str());
    }

    /// `text` with every occurrence of the token replaced.
    fn scrub(&self, text: &str) -> String {
        if self.token.is_empty() {
            return text.to_string();
        }
        text.replace(self.token.as_str(), "<redacted>")
    }
}

/// `url` without the user information of its authority
/// (`https://user:secret@host/p` -> `https://host/p`), for an error message.
/// A URL without a scheme (`git@host:path`, a local path) is returned as it
/// is: its user part names an account, never a secret.
pub fn redact_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let rest = &url[scheme_end + 3..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    match rest[..authority_end].rfind('@') {
        Some(at) => format!("{}{}", &url[..scheme_end + 3], &rest[at + 1..]),
        None => url.to_string(),
    }
}

/// A handle to a local git repository rooted at `dir`.
#[derive(Debug, Clone)]
pub struct GitRepo {
    dir: PathBuf,
    /// The credential every command against the remote carries.
    auth: Option<GitAuth>,
}

impl GitRepo {
    /// Create a new `GitRepo` pointing at `dir`.  The directory is not
    /// validated here — errors surface on the first git operation.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            auth: None,
        }
    }

    /// The directory this handle runs git in.
    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }

    /// This handle, with every command carrying `auth` (see [`GitAuth`]);
    /// `None` leaves the remote's own authentication.
    #[must_use]
    pub fn with_auth(mut self, auth: Option<GitAuth>) -> Self {
        self.auth = auth;
        self
    }

    /// Run `git -C <dir> <args...>`, returning stdout on success with its
    /// trailing line ending removed.
    ///
    /// On non-zero exit, returns `HlError::Git` with stderr, its trailing line
    /// ending likewise removed.
    ///
    /// This is a local subprocess, not the SSH transport, so nothing upstream
    /// has stripped its output yet — `git`'s stdout gets the same one-line-ending
    /// minimum via [`strip_line_ending`] that `classify_output` applies to a
    /// remote command, rather than a `.trim()` that would eat whitespace `git`
    /// meant to print (e.g. inside a commit message echoed back in an error).
    ///
    /// `kill_on_drop(true)` ensures that if the owning future is cancelled (e.g.
    /// a webhook pull wrapped in a `tokio::time::timeout`), the child git process
    /// is sent SIGKILL rather than being orphaned.  Without this flag, a dropped
    /// future detaches the child from the async runtime and the process
    /// accumulates silently, eventually exhausting process-table slots under
    /// sustained webhook load.
    async fn run_git(&self, args: &[&str]) -> Result<String> {
        self.run_git_env(&[], args).await
    }

    /// [`run_git`](Self::run_git) with extra environment variables set on the
    /// child process.
    ///
    /// The changelog's out-of-tree commit path uses this to point
    /// `GIT_INDEX_FILE` at a scratch index outside the repository, so staging a
    /// blob never opens `.git/index` and therefore cannot disturb a change the
    /// operator has staged but not yet committed.
    async fn run_git_env(&self, env: &[(&str, &std::path::Path)], args: &[&str]) -> Result<String> {
        self.exec_git(env, args)
            .await?
            .map_err(|stderr| HlError::Git(format!("git {args:?} failed: {stderr}")))
    }

    /// Run git as [`run_git_env`](Self::run_git_env) does: `Ok(Ok(stdout))`
    /// on success, `Ok(Err(stderr))` on a non-zero exit (its trailing line
    /// ending removed, the credential scrubbed), `Err` when git could not be
    /// spawned. A caller that classifies a failure reads git's own stderr
    /// here rather than an error's message.
    async fn exec_git(
        &self,
        env: &[(&str, &std::path::Path)],
        args: &[&str],
    ) -> Result<std::result::Result<String, String>> {
        let mut cmd = tokio::process::Command::new("git");
        // Never wait on a credential prompt: this runs unattended (webhook
        // pulls, the standalone CLI's background sync), where a prompt would
        // hang until the caller's timeout instead of failing.
        cmd.kill_on_drop(true)
            .env("GIT_TERMINAL_PROMPT", "0")
            .arg("-C")
            .arg(&self.dir)
            .args(args);
        for (key, value) in env {
            cmd.env(key, value);
        }
        if let Some(auth) = &self.auth {
            auth.apply(&mut cmd);
        }

        let output = cmd
            .output()
            .await
            .map_err(|e| HlError::Git(format!("failed to spawn git: {e}")))?;

        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            Ok(Ok(strip_line_ending(&stdout).to_string()))
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stderr = strip_line_ending(&stderr);
            let stderr = match &self.auth {
                Some(auth) => auth.scrub(stderr),
                None => stderr.to_string(),
            };
            Ok(Err(stderr))
        }
    }

    /// `git clone --branch <branch> -- <url> <dir>`, returning a handle to the
    /// new clone.
    ///
    /// `url` comes from operator configuration, never from a caller, and is
    /// passed after `--` so it cannot be read as an option; `branch` is
    /// validated by [`validate_git_ref`].  The parent of `dir` must exist.
    pub async fn clone_from(url: &str, branch: &str, dir: &std::path::Path) -> Result<Self> {
        Self::clone_with_auth(url, branch, dir, None).await
    }

    /// [`clone_from`](Self::clone_from) with `auth` carried by the clone and
    /// by the returned handle (see [`GitAuth`]): the credential reaches git
    /// through the environment only, so the clone's `.git/config` and its
    /// remote URL hold none of it. A failure names the URL without its user
    /// information ([`redact_url`]) and without the token.
    pub async fn clone_with_auth(
        url: &str,
        branch: &str,
        dir: &std::path::Path,
        auth: Option<GitAuth>,
    ) -> Result<Self> {
        validate_git_ref(branch)?;
        let mut cmd = tokio::process::Command::new("git");
        cmd.kill_on_drop(true)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["clone", "--branch", branch, "--", url])
            .arg(dir);
        if let Some(auth) = &auth {
            auth.apply(&mut cmd);
        }
        let output = cmd
            .output()
            .await
            .map_err(|e| HlError::Git(format!("failed to spawn git: {e}")))?;
        if output.status.success() {
            Ok(Self::new(dir).with_auth(auth))
        } else {
            let shown = redact_url(url);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let mut stderr = strip_line_ending(&stderr).replace(url, &shown);
            if let Some(auth) = &auth {
                stderr = auth.scrub(&stderr);
            }
            Err(HlError::Git(format!(
                "git clone of {shown} failed: {stderr}"
            )))
        }
    }

    /// `git pull --ff-only` — fast-forward the current branch from remote.
    /// A failure carries its [`PullFailureKind`], classified from git's
    /// stderr ([`classify_pull_stderr`]); git that could not be spawned is
    /// [`PullFailureKind::Other`].
    pub async fn pull(&self) -> std::result::Result<(), PullError> {
        const ARGS: &[&str] = &["pull", "--ff-only"];
        match self.exec_git(&[], ARGS).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(stderr)) => Err(PullError {
                kind: classify_pull_stderr(&stderr),
                error: Box::new(HlError::Git(format!("git {ARGS:?} failed: {stderr}"))),
            }),
            Err(error) => Err(PullError {
                kind: PullFailureKind::Other,
                error: Box::new(error),
            }),
        }
    }

    /// `git rev-parse HEAD` — the commit checked out.
    pub async fn head(&self) -> Result<String> {
        self.rev_parse("HEAD").await
    }

    /// `git diff --name-only -z --no-renames <old> <new> --` — every path that
    /// differs between two commits, as it is named in either.
    ///
    /// `--no-renames` reports a rename as the deletion of the old path and the
    /// addition of the new one, so both sides are seen: moving a node's
    /// policy file away changes that node as much as editing it. `-z` gives
    /// NUL-separated, unquoted records; this is the one split, and nothing
    /// downstream trims a record, so a path keeps every byte git printed.
    pub async fn diff_names(&self, old: &str, new: &str) -> Result<Vec<String>> {
        validate_object_id(old)?;
        validate_object_id(new)?;
        let out = self
            .run_git(&["diff", "--name-only", "-z", "--no-renames", old, new, "--"])
            .await?;
        Ok(out
            .split('\0')
            .filter(|record| !record.is_empty())
            .map(str::to_string)
            .collect())
    }

    /// `git fetch origin <branch>` — update `origin/<branch>` and `FETCH_HEAD`
    /// from the remote.
    ///
    /// `branch` is validated by [`validate_git_ref`] to reject flag injection.
    /// This touches only refs and the object database — never HEAD, the index,
    /// or the working tree.
    pub async fn fetch(&self, branch: &str) -> Result<()> {
        validate_git_ref(branch)?;
        self.run_git(&["fetch", "origin", branch]).await?;
        Ok(())
    }

    /// `git rev-parse <rev>` — resolve a revision to its object id.
    pub async fn rev_parse(&self, rev: &str) -> Result<String> {
        validate_git_ref(rev)?;
        let oid = self.run_git(&["rev-parse", rev]).await?;
        validate_object_id(&oid)?;
        Ok(oid)
    }

    // -----------------------------------------------------------------------
    // Plumbing: build a commit without a working tree
    //
    // These primitives exist so a commit can be composed entirely from
    // objects and a scratch index, against a revision the caller names, and
    // pushed — without HEAD, `.git/index`, or a single working-tree file being
    // read or written.  That is what lets the tools land a change into a
    // repository whose working tree belongs to somebody else.
    //
    // The ones that stage, commit and push are private: the only public way
    // to write is `land_tool_commit`, which passes every commit through the
    // write guard (`judge_diff`), and the push accepts only the
    // `GuardedCommit` that guard produces. There is no working-tree `add`,
    // `commit` or `push`.
    // -----------------------------------------------------------------------

    /// `git ls-tree -z --name-only <rev> -- <dir>/` — list the entries of
    /// `dir` **as they exist in `rev`**, returning basenames.
    ///
    /// The working tree is not consulted, so this answers "what does the remote
    /// have?" rather than "what has been checked out here?".  A `dir` absent
    /// from `rev` is not an error: git exits 0 printing nothing and this
    /// returns an empty vector.
    ///
    /// `-z` is required for correctness, not brevity.  Without it git applies
    /// `core.quotePath` escaping to unusual bytes in a name, so the caller
    /// would be parsing git's C-style quoting instead of the name itself.  With
    /// `-z` the records are NUL-separated and each one is the exact path —
    /// which is why the split happens here, once, and nothing downstream
    /// re-trims the result.
    pub async fn ls_tree_names(&self, rev: &str, dir: &str) -> Result<Vec<String>> {
        validate_git_ref(rev)?;
        validate_git_ref(dir)?;
        // A trailing slash makes git list the directory's *contents* rather
        // than the directory entry itself.
        let pathspec = format!("{dir}/");
        let out = self
            .run_git(&["ls-tree", "-z", "--name-only", rev, "--", &pathspec])
            .await?;

        Ok(out
            .split('\0')
            .filter(|record| !record.is_empty())
            .map(|path| path.strip_prefix(&pathspec).unwrap_or(path).to_string())
            .collect())
    }

    /// `git ls-tree -z <rev> -- <dir>/` — the regular files directly in `dir`
    /// **as they exist in `rev`**, each as `(name, object id)` (the name
    /// without `dir/`). Answers from the tree, one call for the whole
    /// directory: it lets a caller compare many files with
    /// [`hash_object`](Self::hash_object) without a `blob_id_at` for each.
    /// Only a regular file (mode 100644 or 100755) is listed: a subdirectory,
    /// a submodule or a symlink is not. `-z` for the reason
    /// [`ls_tree_names`](Self::ls_tree_names) gives.
    pub async fn ls_tree_blobs(&self, rev: &str, dir: &str) -> Result<Vec<(String, String)>> {
        validate_git_ref(rev)?;
        validate_git_ref(dir)?;
        let pathspec = format!("{dir}/");
        let out = self
            .run_git(&["ls-tree", "-z", rev, "--", &pathspec])
            .await?;
        let mut files = Vec::new();
        for record in out.split('\0').filter(|r| !r.is_empty()) {
            // `<mode> SP <type> SP <oid> TAB <path>`
            let (meta, path) = record
                .split_once('\t')
                .ok_or_else(|| HlError::Git(format!("unrecognised ls-tree record in {dir}")))?;
            let fields: Vec<&str> = meta.split(' ').collect();
            let [mode, kind, oid] = fields.as_slice() else {
                return Err(HlError::Git(format!(
                    "unrecognised ls-tree record in {dir}"
                )));
            };
            // A regular file only: a symlink is a blob too (mode 120000), but
            // its content is a path, not a file's.
            if *kind != "blob" || !matches!(*mode, "100644" | "100755") {
                continue;
            }
            validate_object_id(oid)?;
            let name = path.strip_prefix(&pathspec).unwrap_or(path);
            files.push((name.to_string(), (*oid).to_string()));
        }
        Ok(files)
    }

    /// `git ls-tree -z <rev> -- <path>` — the object id of the regular file
    /// `path` **as it exists in `rev`**, or `None` when `rev` has nothing
    /// there. The working tree is not consulted.
    ///
    /// A read only: it lets a caller tell "the remote already holds exactly
    /// these bytes" (compare with [`hash_object`](Self::hash_object)) before it
    /// stages a commit that would change nothing. A tree or a submodule at
    /// `path` is an error, not an id.
    pub async fn blob_id_at(&self, rev: &str, path: &str) -> Result<Option<String>> {
        validate_git_ref(rev)?;
        validate_git_ref(path)?;
        let out = self.run_git(&["ls-tree", "-z", rev, "--", path]).await?;
        let Some(record) = out.split('\0').find(|r| !r.is_empty()) else {
            return Ok(None);
        };
        // `<mode> SP <type> SP <oid> TAB <path>`
        let (meta, _) = record
            .split_once('\t')
            .ok_or_else(|| HlError::Git(format!("unrecognised ls-tree record for {path}")))?;
        let fields: Vec<&str> = meta.split(' ').collect();
        let [_mode, kind, oid] = fields.as_slice() else {
            return Err(HlError::Git(format!(
                "unrecognised ls-tree record for {path}"
            )));
        };
        if *kind != "blob" {
            return Err(HlError::Git(format!(
                "{path} is a {kind} in {rev}, not a file"
            )));
        }
        validate_object_id(oid)?;
        Ok(Some((*oid).to_string()))
    }

    /// `git cat-file blob <oid>` — the text of a blob. A read only. The one
    /// trailing line ending the git wrapper removes from any output is gone
    /// from the returned text.
    pub async fn read_blob(&self, oid: &str) -> Result<String> {
        validate_object_id(oid)?;
        self.run_git(&["cat-file", "blob", oid]).await
    }

    /// `git hash-object -w --no-filters -- <path>` — write the bytes of `path`
    /// into the object database as a blob and return its object id.
    ///
    /// `--no-filters` is a correctness requirement, not an optimisation: the
    /// changelog's filename embeds a hash of the entry's bytes, so the stored
    /// blob must be exactly those bytes and not a clean-filter's or an `eol=`
    /// conversion's rendering of them.
    ///
    /// The blob is written to the object database but nothing references it.
    /// An unreferenced object is inert and is reaped by `git gc`.
    pub async fn hash_object(&self, path: &std::path::Path) -> Result<String> {
        let path_str = path
            .to_str()
            .ok_or_else(|| HlError::Git(format!("path is not valid UTF-8: {path:?}")))?;
        let oid = self
            .run_git(&["hash-object", "-w", "--no-filters", "--", path_str])
            .await?;
        validate_object_id(&oid)?;
        Ok(oid)
    }

    /// `GIT_INDEX_FILE=<index> git read-tree <rev>` — fill a scratch index with
    /// the contents of `rev`, replacing whatever that index held.
    ///
    /// `index` must be a path outside the repository; the repository's own
    /// `.git/index` is never opened.
    async fn read_tree_into(&self, index: &std::path::Path, rev: &str) -> Result<()> {
        validate_git_ref(rev)?;
        self.run_git_env(&[("GIT_INDEX_FILE", index)], &["read-tree", rev])
            .await?;
        Ok(())
    }

    /// `GIT_INDEX_FILE=<index> git update-index --add --cacheinfo
    /// 100644,<blob>,<path>` — add or replace one regular-file entry in a
    /// scratch index.
    async fn update_index_cacheinfo(
        &self,
        index: &std::path::Path,
        blob: &str,
        path: &str,
    ) -> Result<()> {
        validate_object_id(blob)?;
        validate_git_ref(path)?;
        let cacheinfo = format!("100644,{blob},{path}");
        self.run_git_env(
            &[("GIT_INDEX_FILE", index)],
            &["update-index", "--add", "--cacheinfo", &cacheinfo],
        )
        .await?;
        Ok(())
    }

    /// `GIT_INDEX_FILE=<index> git update-index --force-remove -- <path>` —
    /// drop one entry from a scratch index.
    async fn update_index_remove(&self, index: &std::path::Path, path: &str) -> Result<()> {
        validate_git_ref(path)?;
        self.run_git_env(
            &[("GIT_INDEX_FILE", index)],
            &["update-index", "--force-remove", "--", path],
        )
        .await?;
        Ok(())
    }

    /// `GIT_INDEX_FILE=<index> git write-tree` — write a scratch index out as a
    /// tree object and return its object id.
    async fn write_tree_from(&self, index: &std::path::Path) -> Result<String> {
        let oid = self
            .run_git_env(&[("GIT_INDEX_FILE", index)], &["write-tree"])
            .await?;
        validate_object_id(&oid)?;
        Ok(oid)
    }

    /// `git commit-tree <tree> -p <parent> -m <message>` — create a commit
    /// object and return its object id.
    ///
    /// `commit-tree` does not move HEAD, write a ref, or touch the index or
    /// working tree.  Nothing points at the returned commit until a caller
    /// pushes it.
    async fn commit_tree(&self, tree: &str, parent: &str, message: &str) -> Result<String> {
        validate_object_id(tree)?;
        validate_object_id(parent)?;
        let oid = self
            .run_git(&["commit-tree", tree, "-p", parent, "-m", message])
            .await?;
        validate_object_id(&oid)?;
        Ok(oid)
    }

    /// `git push origin <commit>:refs/heads/<branch>` — push a commit object
    /// onto `branch` without it ever having been checked out or referenced by a
    /// local branch.
    ///
    /// Deliberately not forced: the remote applies its usual fast-forward rule,
    /// so a concurrent push that landed first is *rejected* rather than
    /// overwritten.  That rejection is the signal to rebuild against the new
    /// tip and try again.
    ///
    /// Takes a [`GuardedCommit`] only: a commit the write guard has judged.
    async fn push_commit_to_branch(&self, commit: &GuardedCommit, branch: &str) -> Result<()> {
        validate_object_id(&commit.0)?;
        validate_git_ref(branch)?;
        let refspec = format!("{}:refs/heads/{branch}", commit.0);
        self.run_git(&["push", "origin", &refspec]).await?;
        Ok(())
    }

    /// `git diff-tree -r -z --raw --no-renames --no-abbrev <parent> <tree> --`
    /// — every entry of `tree` that differs from `parent`'s tree, with its
    /// old and new mode, as NUL-separated records ([`judge_diff`] reads them).
    ///
    /// `--no-renames` reports a rename as the deletion of the old path and
    /// the addition of the new one, so both sides are judged.
    async fn diff_tree_raw(&self, parent: &str, tree: &str) -> Result<String> {
        validate_object_id(parent)?;
        validate_object_id(tree)?;
        self.run_git(&[
            "diff-tree",
            "-r",
            "-z",
            "--raw",
            "--no-renames",
            "--no-abbrev",
            parent,
            tree,
            "--",
        ])
        .await
    }

    /// Write `index` out as a tree, judge that tree's diff against `parent`
    /// with [`judge_diff`] under `allow`, and only then make the commit
    /// object. The one constructor of a [`GuardedCommit`].
    ///
    /// The judged diff is the diff of the very tree the commit records, not
    /// of a working tree or of `.git/index`, so nothing can change between
    /// the check and the commit.
    async fn commit_guarded(
        &self,
        index: &std::path::Path,
        parent: &str,
        message: &str,
        allow: &[ToolArea],
    ) -> Result<GuardedCommit> {
        let tree = self.write_tree_from(index).await?;
        let raw = self.diff_tree_raw(parent, &tree).await?;
        judge_diff(&raw, allow).map_err(|e| HlError::WriteRefused(Box::new(e)))?;
        let oid = self.commit_tree(&tree, parent, message).await?;
        Ok(GuardedCommit(oid))
    }

    /// Land one tool commit on `branch` of the remote: the only way this
    /// codebase writes to a repository.
    ///
    /// Each attempt fetches `origin/<branch>`, fills a scratch index (outside
    /// the repository) with that tip's tree, asks `plan` for its changes —
    /// given the tip ([`TipView`]: its id, and the names in `list_dir` as
    /// the tip has them) — and stages them ([`StagedChange`]: a regular file
    /// put, or a path removed), then judges the resulting tree's diff against the tip under
    /// `allow` ([`judge_diff`]: every changed path must be a regular file
    /// strictly inside one of the [`ToolArea`]s named) and pushes the commit,
    /// whose only parent is the tip. A refused diff is
    /// [`HlError::WriteRefused`] and nothing is pushed.
    ///
    /// Building on the freshly fetched tip is the rebase: a commit a human
    /// pushed since (a config edit included) is the new commit's parent, kept
    /// as it is. The push is never forced; a non-fast-forward rejection (a
    /// concurrent push landed first) re-runs the attempt against the new tip,
    /// `plan` included, up to `max_attempts` in all. A rejection by the
    /// remote's pre-receive hook is permanent: [`HlError::Schema`] (field
    /// `pre-receive`), no retry.
    ///
    /// HEAD, `.git/index` and the working tree are never read or written;
    /// the only local state that changes is the object database (unreferenced
    /// objects, reaped by `git gc`) and the remote-tracking ref the fetch
    /// moves. Returns what the successful attempt's `plan` returned beside
    /// its changes.
    pub async fn land_tool_commit<T>(
        &self,
        branch: &str,
        allow: &[ToolArea],
        message: &str,
        max_attempts: u32,
        list_dir: Option<&str>,
        mut plan: impl FnMut(&TipView) -> Result<(Vec<StagedChange>, T)>,
    ) -> Result<T> {
        validate_git_ref(branch)?;
        let scratch = tempfile::Builder::new()
            .prefix("hlctrl-commit-")
            .tempdir()?;
        let index = scratch.path().join("index");
        let mut last_err: Option<HlError> = None;

        for attempt in 0..max_attempts.max(1) {
            self.fetch(branch).await?;
            let tip = self.rev_parse(&format!("origin/{branch}")).await?;
            self.read_tree_into(&index, &tip).await?;
            let listing = match list_dir {
                Some(dir) => self.ls_tree_names(&tip, dir).await?,
                None => Vec::new(),
            };
            let (changes, staged) = plan(&TipView {
                tip: &tip,
                listing: &listing,
            })?;
            for change in &changes {
                match change {
                    StagedChange::Put { path, blob } => {
                        self.update_index_cacheinfo(&index, blob, path).await?;
                    }
                    StagedChange::Remove { path } => self.update_index_remove(&index, path).await?,
                }
            }
            let commit = self.commit_guarded(&index, &tip, message, allow).await?;

            match self.push_commit_to_branch(&commit, branch).await {
                Ok(()) => return Ok(staged),
                Err(HlError::Git(msg)) => match classify_push_stderr(&msg) {
                    PushFailureKind::HookRejected => {
                        return Err(HlError::Schema {
                            field: "pre-receive".to_string(),
                            message: format!("server pre-receive hook rejected the push: {msg}"),
                        });
                    }
                    PushFailureKind::NonFastForward if attempt + 1 < max_attempts => {
                        last_err = Some(HlError::Git(msg));
                    }
                    _ => {
                        last_err = Some(HlError::Git(msg));
                        break;
                    }
                },
                Err(other) => {
                    last_err = Some(other);
                    break;
                }
            }
        }

        Err(last_err.unwrap_or_else(|| HlError::Git("push failed (unknown reason)".to_string())))
    }
}

// ---------------------------------------------------------------------------
// The tool write guard
// ---------------------------------------------------------------------------

/// The one lock of every tool commit this process makes to the state clone
/// outside the changelog (the baseline history, the proposal index), held
/// across a commit's fetch and push so two writers in one process never
/// race in one clone. Another process (the CLI beside the server) is
/// handled by [`GitRepo::land_tool_commit`]'s non-fast-forward retry.
pub static TOOL_COMMIT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A directory of the state repo that the tools own: the only places a
/// commit made by this codebase may change. Everything else in the repo
/// (`inventory/`, `server.yaml`, `nodes/`, anything added later) is the human
/// admin's and is read-only to every tool. A closed set, so no caller can
/// name another directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolArea {
    /// `changes/`: the changelog.
    Changelog,
    /// `baseline/`: reserved for compose baselines (`baseline/<node>/<project>.json`).
    Baseline,
    /// `proposals/`: the proposal index (`proposals/<id>.md`, one document per
    /// proposal that reached a final state), which the wiki indexes for
    /// `homelab_proposal_search`.
    Proposals,
}

impl ToolArea {
    /// Every tool-owned area.
    pub const ALL: [ToolArea; 3] = [ToolArea::Changelog, ToolArea::Baseline, ToolArea::Proposals];

    /// The area's directory, relative to the repository root.
    pub const fn dir(self) -> &'static str {
        match self {
            ToolArea::Changelog => "changes",
            ToolArea::Baseline => "baseline",
            ToolArea::Proposals => "proposals",
        }
    }

    /// Whether `path` (repository-relative, as git names it) lies strictly
    /// inside this area: `changes/a.md`, never `changes` itself nor
    /// `changes-old/a.md`. Components are not checked here; [`judge_diff`]
    /// checks them first.
    pub fn holds(self, path: &str) -> bool {
        path.strip_prefix(self.dir())
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|rest| !rest.is_empty())
    }
}

/// Whether `path` lies inside any [`ToolArea`]: a path a tool commit may
/// have changed. The webhook uses it to tell a push that only the tools
/// could have made from one that changes configuration.
pub fn tool_owned(path: &str) -> bool {
    ToolArea::ALL.iter().any(|a| a.holds(path))
}

/// Why [`judge_diff`] refused a path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WriteRefusal {
    /// The path is outside every area the commit may write.
    #[error("outside the paths this commit may write ({allowed})")]
    OutsideAllowlist {
        /// The allowed areas, as `changes/, baseline/`.
        allowed: String,
    },
    /// The new entry is not a regular, non-executable file (a symlink, a
    /// submodule, an executable or a directory entry).
    #[error("not a regular file (mode {mode})")]
    NotARegularFile { mode: String },
    /// The path is absolute or has an empty, `.`, `..` or `.git` component.
    #[error("not a plain repository path")]
    MalformedPath,
    /// A record git printed that this guard does not understand (a rename or
    /// copy record included); refused rather than guessed at.
    #[error("unrecognised diff record")]
    MalformedDiff,
}

impl WriteRefusal {
    /// The refusal's code, for the error envelope's `reason`.
    pub fn code(&self) -> &'static str {
        match self {
            WriteRefusal::OutsideAllowlist { .. } => "outside_allowlist",
            WriteRefusal::NotARegularFile { .. } => "not_regular_file",
            WriteRefusal::MalformedPath => "malformed_path",
            WriteRefusal::MalformedDiff => "malformed_diff",
        }
    }
}

/// A tool commit refused before it was made, let alone pushed: `path` is
/// the first changed path the guard refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {reason}")]
pub struct WriteRefused {
    pub path: String,
    pub reason: WriteRefusal,
}

/// A commit object whose diff against its parent [`judge_diff`] accepted.
/// Only [`GitRepo::commit_guarded`] makes one, and the push takes nothing
/// else, so no commit reaches a remote without the guard.
#[derive(Debug)]
pub struct GuardedCommit(String);

/// What one attempt of [`GitRepo::land_tool_commit`] builds on: the fetched
/// tip, and the names in the directory the caller asked to list, as the tip
/// has them, so a new file's name can be chosen against what the remote holds.
pub struct TipView<'a> {
    pub tip: &'a str,
    pub listing: &'a [String],
}

/// One change a tool commit stages. A put is always a regular,
/// non-executable file: nothing else is representable. Whether the commit
/// may make the change is judged when the attempt's tree is complete
/// ([`judge_diff`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedChange {
    /// `blob` (from [`GitRepo::hash_object`]) at `path`, replacing what the
    /// tip has there.
    Put { path: String, blob: String },
    /// `path` removed.
    Remove { path: String },
}

/// Judge the raw diff `git diff-tree -r -z --raw --no-renames` printed
/// ([`GitRepo::diff_tree_raw`]) against `allow`: every changed path, on
/// both sides of an add, a modification, a type change or a deletion, must
/// be a plain repository path strictly inside one of the areas, and every
/// path that is not deleted must now be a regular non-executable file
/// (mode `100644`). The first path that fails is the error.
///
/// Pure, so the rules are tested without git: a `..` or `.git` component
/// git itself would never print is refused all the same.
pub fn judge_diff(raw: &str, allow: &[ToolArea]) -> std::result::Result<(), WriteRefused> {
    let mut records = raw.split('\0').filter(|r| !r.is_empty());
    while let Some(meta) = records.next() {
        let refuse = |path: &str, reason| WriteRefused {
            path: path.to_string(),
            reason,
        };
        let fields: Vec<&str> = meta
            .strip_prefix(':')
            .map(|m| m.split(' ').collect())
            .unwrap_or_default();
        let Some(path) = records.next() else {
            return Err(refuse(meta, WriteRefusal::MalformedDiff));
        };
        let [_src_mode, dst_mode, _src, _dst, status] = fields.as_slice() else {
            return Err(refuse(path, WriteRefusal::MalformedDiff));
        };
        if !matches!(*status, "A" | "M" | "D" | "T") {
            return Err(refuse(path, WriteRefusal::MalformedDiff));
        }
        let plain = !path.starts_with('/')
            && path
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != ".." && !c.eq_ignore_ascii_case(".git"));
        if !plain {
            return Err(refuse(path, WriteRefusal::MalformedPath));
        }
        if !allow.iter().any(|a| a.holds(path)) {
            let allowed = allow
                .iter()
                .map(|a| format!("{}/", a.dir()))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(refuse(path, WriteRefusal::OutsideAllowlist { allowed }));
        }
        let deleted = *status == "D";
        if !deleted && *dst_mode != "100644" {
            return Err(refuse(
                path,
                WriteRefusal::NotARegularFile {
                    mode: (*dst_mode).to_string(),
                },
            ));
        }
    }
    Ok(())
}

/// A view of a clone that only reads and fast-forwards it: what the server's
/// push apply (`propagate.rs`) holds of the `homelab-state` clone. It offers
/// the commands the apply needs — [`clone_with_auth`](Self::clone_with_auth),
/// [`pull`](Self::pull), [`head`](Self::head),
/// [`diff_names`](Self::diff_names) — and no way to commit or push: there is
/// no method that writes to its remote, and the wrapped [`GitRepo`] is
/// private. The clone's token can push, but only through
/// [`GitRepo::land_tool_commit`] and its write guard; the apply has no write
/// path at all.
#[derive(Debug, Clone)]
pub struct ReadOnlyClone(GitRepo);

impl ReadOnlyClone {
    /// A handle to the clone at `dir`, carrying `auth` on every command.
    pub fn new(dir: impl Into<PathBuf>, auth: Option<GitAuth>) -> Self {
        Self(GitRepo::new(dir).with_auth(auth))
    }

    /// [`GitRepo::clone_with_auth`], returning a read-only handle.
    pub async fn clone_with_auth(
        url: &str,
        branch: &str,
        dir: &std::path::Path,
        auth: Option<GitAuth>,
    ) -> Result<Self> {
        GitRepo::clone_with_auth(url, branch, dir, auth)
            .await
            .map(Self)
    }

    /// [`GitRepo::pull`]: fast-forward only.
    pub async fn pull(&self) -> std::result::Result<(), PullError> {
        self.0.pull().await
    }

    /// [`GitRepo::head`].
    pub async fn head(&self) -> Result<String> {
        self.0.head().await
    }

    /// [`GitRepo::diff_names`].
    pub async fn diff_names(&self, old: &str, new: &str) -> Result<Vec<String>> {
        self.0.diff_names(old, new).await
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: run a bare `std::process::Command` inside a temp dir.
    fn git_sync(dir: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git command failed to spawn");
        assert!(status.success(), "git {args:?} exited non-zero");
    }

    /// Helper: run a git command in `dir` and return its stdout verbatim.
    fn git_stdout(dir: &std::path::Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git command failed to spawn");
        assert!(out.status.success(), "git {args:?} exited non-zero");
        String::from_utf8(out.stdout).expect("git output must be utf-8")
    }

    /// Initialize a minimal git repo with one commit so that operations like
    /// `head` have something to return.
    fn init_repo(dir: &std::path::Path) {
        git_sync(dir, &["init"]);
        git_sync(dir, &["config", "user.email", "test@example.com"]);
        git_sync(dir, &["config", "user.name", "Test User"]);
        // Create an initial commit so HEAD points to a real branch.
        std::fs::write(dir.join("README.md"), "hello").expect("write failed");
        git_sync(dir, &["add", "README.md"]);
        git_sync(dir, &["commit", "-m", "init"]);
    }

    #[test]
    fn construction_does_not_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let _repo = GitRepo::new(tmp.path());
    }
    /// `run_git` is a local subprocess, not the SSH transport — nothing
    /// upstream has stripped its output, so it must apply the same
    /// one-line-ending minimum itself rather than `.trim()`'s full sweep.
    /// A git config value is stored verbatim (unlike a commit message, which
    /// git's own cleanup would strip), so a trailing space here is real data
    /// that a `.trim()` would have silently eaten.
    #[tokio::test]
    async fn run_git_stdout_keeps_trailing_space_strips_only_line_ending() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        git_sync(tmp.path(), &["config", "test.value", "foo "]);

        let value = repo
            .run_git(&["config", "--get", "test.value"])
            .await
            .expect("git config --get should succeed");
        assert_eq!(
            value, "foo ",
            "trailing space in a config value is data, not a line-ending artifact"
        );
    }

    #[tokio::test]
    async fn run_git_returns_error_on_bad_dir() {
        let repo = GitRepo::new("/tmp/nonexistent-hlctrl-core-test-dir-xyz");
        let result = repo.head().await;
        assert!(result.is_err(), "should fail on non-git directory");
        if let Err(HlError::Git(msg)) = result {
            assert!(!msg.is_empty(), "error message should not be empty: {msg}");
        } else {
            panic!("expected HlError::Git");
        }
    }

    // -----------------------------------------------------------------------
    // CE-4 regression: git flag injection guard (validate_git_ref)
    //
    // These tests confirm that branch/pathspec arguments starting with '-'
    // are rejected BEFORE they reach the git binary.  Passed verbatim,
    // a name like "--force" would alter git's behaviour silently.
    // -----------------------------------------------------------------------

    /// `validate_git_ref` must reject names starting with `-`.
    #[test]
    fn validate_git_ref_rejects_flag_like_names() {
        let bad_names = ["--force", "-f", "--delete", "--all", "--detach", "-b", "--"];
        for name in bad_names {
            let result = validate_git_ref(name);
            assert!(
                result.is_err(),
                "validate_git_ref must reject {name:?} (starts with '-'); got Ok"
            );
            match result.unwrap_err() {
                HlError::InvalidInput { message } => {
                    assert!(
                        message.contains("CE-4") || message.contains("flag"),
                        "error message should mention injection guard; got: {message}"
                    );
                }
                other => panic!("expected InvalidInput for {name:?}; got: {other:?}"),
            }
        }
    }

    /// `validate_git_ref` must reject names containing `..`.
    #[test]
    fn validate_git_ref_rejects_dotdot() {
        let bad_names = ["main..feature", "a..b", "../etc", "foo/.."];
        for name in bad_names {
            let result = validate_git_ref(name);
            assert!(
                result.is_err(),
                "validate_git_ref must reject {name:?} (contains '..'); got Ok"
            );
        }
    }

    /// `validate_git_ref` must reject empty strings.
    #[test]
    fn validate_git_ref_rejects_empty() {
        let result = validate_git_ref("");
        assert!(
            result.is_err(),
            "validate_git_ref must reject empty string; got Ok"
        );
    }

    /// `validate_git_ref` must accept valid branch names.
    #[test]
    fn validate_git_ref_accepts_valid_refs() {
        let good_names = [
            "main",
            "master",
            "feature/my-branch",
            "release-1.0",
            "v2.3.4",
            "changelog/2026-06",
            "HEAD",
            "origin/main",
        ];
        for name in good_names {
            let result = validate_git_ref(name);
            assert!(
                result.is_ok(),
                "validate_git_ref must accept {name:?}; got: {result:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // classify_push_stderr tests
    // -----------------------------------------------------------------------

    #[test]
    fn classify_push_pre_receive_hook_declined() {
        let stderr = "To file:///repo.git\n ! [remote rejected] master -> master (pre-receive hook declined)\nerror: failed to push some refs";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::HookRejected,
            "should classify pre-receive hook as HookRejected"
        );
    }

    #[test]
    fn classify_push_remote_rejected_without_nff() {
        let stderr = "To file:///repo.git\n ! [remote rejected] master -> master (deny push)\nerror: failed to push some refs";
        assert_eq!(classify_push_stderr(stderr), PushFailureKind::HookRejected);
    }

    #[test]
    fn classify_push_non_fast_forward_fetch_first() {
        let stderr = "To file:///repo.git\n ! [rejected]        master -> master (fetch first)\nerror: failed to push some refs\nhint: Updates were rejected";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::NonFastForward,
            "should classify fetch-first as NonFastForward"
        );
    }

    #[test]
    fn classify_push_non_fast_forward_explicit() {
        let stderr = "To file:///repo.git\n ! [rejected]        master -> master (non-fast-forward)\nerror: failed to push some refs";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::NonFastForward
        );
    }

    #[test]
    fn classify_push_updates_were_rejected() {
        let stderr = "error: failed to push some refs\nhint: Updates were rejected because the remote contains work";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::NonFastForward
        );
    }

    #[test]
    fn classify_push_other_error() {
        let stderr = "fatal: unable to access 'https://git.example.com/': Could not resolve host: git.example.com";
        // Network error — classified as Other (not retried via rebase).
        assert_eq!(classify_push_stderr(stderr), PushFailureKind::Other);
    }

    #[test]
    fn classify_push_case_insensitive() {
        // Classification should be case-insensitive.
        let stderr = "REMOTE REJECTED: PRE-RECEIVE HOOK DECLINED";
        assert_eq!(classify_push_stderr(stderr), PushFailureKind::HookRejected);
    }

    /// A genuinely concurrent writer loses the race *at the server*: git sends
    /// the old value it saw in the ref advertisement, another push lands first,
    /// and receive-pack refuses to move the ref.
    ///
    /// This arrives wearing a `[remote rejected]` prefix, so it has to be
    /// matched before the hook rule — otherwise the one case the retry loop
    /// exists for gets reported as a permanent schema failure and is never
    /// retried.
    #[test]
    fn classify_push_lost_race_is_non_fast_forward_despite_remote_rejected() {
        let stderr = "remote: error: cannot lock ref 'refs/heads/master': \
                      is at 7247dd55 but expected fe6f223e\nTo /tmp/bare.git\n \
                      ! [remote rejected] d56489ae -> master (incorrect old value provided)\n\
                      error: failed to push some refs";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::NonFastForward,
            "a lost push race must stay retryable, not become a hook rejection"
        );
    }

    /// A real hook rejection still wins even if the text also mentions
    /// locking: the pre-receive check runs first.
    #[test]
    fn classify_push_pre_receive_wins_over_lock_wording() {
        let stderr = " ! [remote rejected] master -> master (pre-receive hook declined)\n\
                       remote: cannot lock ref";
        assert_eq!(classify_push_stderr(stderr), PushFailureKind::HookRejected);
    }

    /// `--force-with-lease`'s "stale info" is the same lost-race situation.
    #[test]
    fn classify_push_stale_info_is_retryable() {
        let stderr = " ! [rejected]        master -> master (stale info)";
        assert_eq!(
            classify_push_stderr(stderr),
            PushFailureKind::NonFastForward
        );
    }

    #[tokio::test]
    async fn fetch_updates_remote_tracking_ref() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare.git");
        let work = tmp.path().join("work");
        let other = tmp.path().join("other");

        std::fs::create_dir_all(&bare).unwrap();
        git_sync(&bare, &["init", "--bare"]);
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "work"]);
        git_sync(&work, &["config", "user.email", "test@example.com"]);
        git_sync(&work, &["config", "user.name", "Test User"]);
        std::fs::write(work.join("README.md"), "hello").unwrap();
        git_sync(&work, &["add", "README.md"]);
        git_sync(&work, &["commit", "-m", "init"]);
        git_sync(&work, &["push", "-u", "origin", "master"]);

        // A second clone pushes a new commit.
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "other"]);
        git_sync(&other, &["config", "user.email", "other@example.com"]);
        git_sync(&other, &["config", "user.name", "Other"]);
        std::fs::write(other.join("new.txt"), "new").unwrap();
        git_sync(&other, &["add", "new.txt"]);
        git_sync(&other, &["commit", "-m", "other: add new.txt"]);
        git_sync(&other, &["push", "origin", "master"]);

        // work's remote-tracking ref is stale; fetch should update it.
        let repo = GitRepo::new(&work);
        repo.fetch("master").await.expect("fetch should succeed");

        // After fetch, origin/master in work should include the new commit.
        let log = std::process::Command::new("git")
            .args([
                "-C",
                work.to_str().unwrap(),
                "log",
                "--oneline",
                "origin/master",
            ])
            .output()
            .unwrap();
        let log_str = String::from_utf8_lossy(&log.stdout);
        assert!(
            log_str.contains("other: add new.txt"),
            "origin/master should include the new commit after fetch: {log_str}"
        );
    }

    #[tokio::test]
    async fn fetch_rejects_flag_injection() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let result = repo.fetch("--all").await;
        assert!(
            result.is_err(),
            "fetch(\"--all\") must reject flag injection"
        );
        match result.unwrap_err() {
            HlError::InvalidInput { .. } => {}
            other => panic!("expected InvalidInput, got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Out-of-tree commit plumbing
    // -----------------------------------------------------------------------

    #[test]
    fn validate_object_id_accepts_hex_rejects_everything_else() {
        assert!(validate_object_id("da39a3ee5e6b4b0d3255bfef95601890afd80709").is_ok());
        assert!(
            validate_object_id("DA39A3EE").is_ok(),
            "hex digits are case-insensitive"
        );
        for bad in ["", "--force", "not-hex", "abc def", "refs/heads/master"] {
            assert!(
                validate_object_id(bad).is_err(),
                "validate_object_id must reject {bad:?}"
            );
        }
    }

    /// `ls_tree_names` answers from the *tree*, never the working directory:
    /// a file that exists only on disk is invisible to it, and it returns
    /// basenames rather than the `<dir>/`-prefixed paths git prints.
    #[tokio::test]
    async fn ls_tree_names_reads_the_tree_not_the_working_dir() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let changes = tmp.path().join("changes");
        std::fs::create_dir_all(&changes).unwrap();
        std::fs::write(changes.join("committed.md"), "in the tree").unwrap();
        git_sync(tmp.path(), &["add", "changes/committed.md"]);
        git_sync(tmp.path(), &["commit", "-m", "add entry"]);

        // On disk only — never committed.
        std::fs::write(changes.join("untracked.md"), "not in the tree").unwrap();

        let names = repo
            .ls_tree_names("HEAD", "changes")
            .await
            .expect("ls_tree_names should succeed");
        assert_eq!(
            names,
            vec!["committed.md".to_string()],
            "must list the tree's entries as basenames, and only those"
        );
    }

    /// `ls_tree_blobs` lists the regular files of a directory in the tree, with
    /// their blob ids, and nothing else: a symlink (a blob of mode 120000), a
    /// subdirectory and a submodule are skipped.
    #[tokio::test]
    async fn ls_tree_blobs_lists_regular_files_only() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let dir = tmp.path().join("baseline");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("plain.json"), "{}").unwrap();
        std::fs::write(dir.join("run.json"), "{}").unwrap();
        std::fs::set_permissions(dir.join("run.json"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::write(dir.join("sub").join("deep.json"), "{}").unwrap();
        symlink("plain.json", dir.join("link.json")).unwrap();
        symlink("/etc/passwd", dir.join("escape.json")).unwrap();
        git_sync(tmp.path(), &["add", "-A"]);
        // A submodule entry (mode 160000, type commit).
        git_sync(
            tmp.path(),
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "160000,da39a3ee5e6b4b0d3255bfef95601890afd80709,baseline/mod.json",
            ],
        );
        git_sync(tmp.path(), &["commit", "-m", "mixed entries"]);
        let modes = git_stdout(tmp.path(), &["ls-tree", "HEAD", "baseline/"]);
        assert!(
            modes.contains("120000 blob"),
            "fixture has no symlink: {modes}"
        );

        let mut got: Vec<String> = repo
            .ls_tree_blobs("HEAD", "baseline")
            .await
            .unwrap()
            .into_iter()
            .map(|(name, oid)| {
                assert!(validate_object_id(&oid).is_ok());
                name
            })
            .collect();
        got.sort();
        assert_eq!(got, vec!["plain.json".to_string(), "run.json".to_string()]);
    }

    #[tokio::test]
    async fn ls_tree_names_missing_directory_is_empty_not_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let names = repo
            .ls_tree_names("HEAD", "changes")
            .await
            .expect("a directory absent from the tree must not be an error");
        assert!(names.is_empty(), "expected no entries, got {names:?}");
    }

    /// `-z` output is unquoted, and nothing downstream re-trims a record, so a
    /// name containing a space survives the round trip intact.
    #[tokio::test]
    async fn ls_tree_names_preserves_a_space_in_a_filename() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());

        let changes = tmp.path().join("changes");
        std::fs::create_dir_all(&changes).unwrap();
        std::fs::write(changes.join("two words.md"), "x").unwrap();
        git_sync(tmp.path(), &["add", "-A"]);
        git_sync(tmp.path(), &["commit", "-m", "spaced name"]);

        let names = repo.ls_tree_names("HEAD", "changes").await.unwrap();
        assert_eq!(names, vec!["two words.md".to_string()]);
    }

    /// The whole plumbing sequence end to end: a commit that adds a file is
    /// built and pushed while HEAD, the index and the working tree stay exactly
    /// as they were — with an uncommitted edit, a staged change and an
    /// untracked file all in flight.
    #[tokio::test]
    async fn out_of_tree_commit_leaves_head_index_and_worktree_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let bare = tmp.path().join("bare.git");
        let work = tmp.path().join("work");

        std::fs::create_dir_all(&bare).unwrap();
        git_sync(&bare, &["init", "--bare"]);
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "work"]);
        git_sync(&work, &["config", "user.email", "test@example.com"]);
        git_sync(&work, &["config", "user.name", "Test User"]);
        std::fs::write(work.join("README.md"), "original\n").unwrap();
        std::fs::write(work.join("staged.txt"), "original\n").unwrap();
        git_sync(&work, &["add", "-A"]);
        git_sync(&work, &["commit", "-m", "init"]);
        git_sync(&work, &["push", "-u", "origin", "master"]);

        // Uncommitted work of three kinds.
        std::fs::write(work.join("README.md"), "UNCOMMITTED EDIT\n").unwrap();
        std::fs::write(work.join("staged.txt"), "STAGED EDIT\n").unwrap();
        git_sync(&work, &["add", "staged.txt"]);
        std::fs::write(work.join("untracked.txt"), "UNTRACKED\n").unwrap();

        let repo = GitRepo::new(&work);
        let head_before = repo.rev_parse("HEAD").await.unwrap();
        let status_before = git_stdout(&work, &["status", "--porcelain"]);

        // Build and push a commit adding `changes/new.md`, entirely out of tree.
        let scratch = tempfile::tempdir().unwrap();
        let body = scratch.path().join("body");
        std::fs::write(&body, "brand new file\n").unwrap();
        let blob = repo.hash_object(&body).await.unwrap();
        repo.land_tool_commit(
            "master",
            &[ToolArea::Changelog],
            "add new.md",
            1,
            None,
            |_| Ok((vec![put("changes/new.md", &blob)], ())),
        )
        .await
        .unwrap();

        // The remote has the new file.
        let remote_listing = git_stdout(&bare, &["ls-tree", "-r", "--name-only", "master"]);
        assert!(
            remote_listing.contains("changes/new.md"),
            "remote should carry the pushed file: {remote_listing}"
        );

        // Nothing local moved.
        assert_eq!(
            head_before,
            repo.rev_parse("HEAD").await.unwrap(),
            "HEAD must not move"
        );
        assert_eq!(
            status_before,
            git_stdout(&work, &["status", "--porcelain"]),
            "index and working-tree status must be unchanged"
        );
        assert_eq!(
            std::fs::read_to_string(work.join("README.md")).unwrap(),
            "UNCOMMITTED EDIT\n",
            "an uncommitted edit must survive"
        );
        assert_eq!(
            std::fs::read_to_string(work.join("untracked.txt")).unwrap(),
            "UNTRACKED\n",
            "an untracked file must survive"
        );
        assert!(
            !work.join("changes/new.md").exists(),
            "the pushed file must NOT appear in the local working tree"
        );
    }

    // -----------------------------------------------------------------------
    // head, diff_names, authenticated clone
    // -----------------------------------------------------------------------

    /// Commit everything in `dir` with `message`.
    fn commit_all(dir: &std::path::Path, message: &str) {
        git_sync(dir, &["add", "-A"]);
        git_sync(dir, &["commit", "-q", "-m", message]);
    }

    #[tokio::test]
    async fn diff_names_lists_added_changed_deleted_and_both_sides_of_a_rename() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let t = tmp.path();
        std::fs::create_dir_all(t.join("nodes/box4")).unwrap();
        std::fs::write(t.join("nodes/box4/policy.yaml"), "a").unwrap();
        std::fs::write(t.join("gone.txt"), "x").unwrap();
        commit_all(t, "base");
        let repo = GitRepo::new(t);
        let old = repo.head().await.unwrap();

        std::fs::write(t.join("README.md"), "changed").unwrap();
        std::fs::remove_file(t.join("gone.txt")).unwrap();
        std::fs::create_dir_all(t.join("nodes/vega")).unwrap();
        std::fs::rename(
            t.join("nodes/box4/policy.yaml"),
            t.join("nodes/vega/policy.yaml"),
        )
        .unwrap();
        std::fs::write(t.join("two words.md"), "y").unwrap();
        commit_all(t, "change");
        let new = repo.head().await.unwrap();
        assert_ne!(old, new);

        let mut names = repo.diff_names(&old, &new).await.unwrap();
        names.sort();
        assert_eq!(
            names,
            [
                "README.md",
                "gone.txt",
                "nodes/box4/policy.yaml",
                "nodes/vega/policy.yaml",
                "two words.md",
            ]
        );
        assert!(repo.diff_names(&new, &new).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn diff_names_rejects_anything_but_object_ids() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());
        let head = repo.head().await.unwrap();
        assert!(repo.diff_names("--output=/tmp/x", &head).await.is_err());
        assert!(repo.diff_names(&head, "HEAD").await.is_err());
    }

    #[test]
    fn redact_url_strips_user_information_only() {
        assert_eq!(
            redact_url("https://user:s3cret@git.example.com/o/r.git"),
            "https://git.example.com/o/r.git"
        );
        assert_eq!(
            redact_url("https://tok@git.example.com:3000/o/r.git"),
            "https://git.example.com:3000/o/r.git"
        );
        assert_eq!(
            redact_url("https://git.example.com/o/a@b.git"),
            "https://git.example.com/o/a@b.git",
            "an @ in the path is not user information"
        );
        assert_eq!(redact_url("git@host:o/r.git"), "git@host:o/r.git");
        assert_eq!(redact_url("/srv/state"), "/srv/state");
    }

    #[test]
    fn git_auth_debug_shows_nothing() {
        let auth = GitAuth::token("s3cret-token");
        let shown = format!("{auth:?}");
        assert!(!shown.contains("s3cret"), "{shown}");
        assert!(!auth.header.contains("s3cret"), "the header carries base64");
    }

    /// The credential reaches git as configuration of the one process: a
    /// clone carrying it answers `http.extraHeader` with the header, while
    /// the clone's own `.git/config` never holds it.
    #[tokio::test]
    async fn authenticated_clone_keeps_the_token_out_of_the_clone_config() {
        let tmp = tempfile::tempdir().unwrap();
        let origin = tmp.path().join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        git_sync(&origin, &["init", "-q", "-b", "master"]);
        git_sync(&origin, &["config", "user.email", "t@example.com"]);
        git_sync(&origin, &["config", "user.name", "T"]);
        std::fs::write(origin.join("a"), "1").unwrap();
        commit_all(&origin, "one");

        let token = "tok-0123456789";
        let dir = tmp.path().join("clone");
        let repo = GitRepo::clone_with_auth(
            origin.to_str().unwrap(),
            "master",
            &dir,
            Some(GitAuth::token(token)),
        )
        .await
        .expect("clone");

        let config = std::fs::read_to_string(dir.join(".git/config")).unwrap();
        assert!(!config.contains(token), "{config}");
        assert!(
            !config.to_ascii_lowercase().contains("extraheader"),
            "{config}"
        );
        let basic = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(format!("hlctrl:{token}"))
        };
        assert!(!config.contains(&basic), "{config}");

        // Every command of the handle carries it.
        let header = repo
            .run_git(&["config", "--get", "http.extraHeader"])
            .await
            .unwrap();
        assert_eq!(header, format!("Authorization: Basic {basic}"));
        // A plain handle on the same clone does not.
        assert!(
            GitRepo::new(&dir)
                .run_git(&["config", "--get", "http.extraHeader"])
                .await
                .is_err()
        );
        repo.pull().await.expect("pull with the credential");
    }

    #[tokio::test]
    async fn a_failed_clone_names_the_url_without_its_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let url = "file://user:pa55word@/nonexistent/hlctrl-test-origin";
        let err = GitRepo::clone_with_auth(
            url,
            "master",
            &tmp.path().join("c"),
            Some(GitAuth::token("pa55word")),
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, HlError::Git(_)), "{err:?}");
        assert!(!msg.contains("pa55word"), "{msg}");
        assert!(
            msg.contains("file:///nonexistent/hlctrl-test-origin"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn plumbing_rejects_flag_and_non_hex_injection() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        let repo = GitRepo::new(tmp.path());
        let scratch = tempfile::tempdir().unwrap();
        let index = scratch.path().join("index");

        // A branch or ref that would read as an option.
        assert!(repo.ls_tree_names("--all", "changes").await.is_err());
        assert!(repo.ls_tree_names("HEAD", "--all").await.is_err());
        assert!(repo.read_tree_into(&index, "--hard").await.is_err());
        assert!(repo.rev_parse("--all").await.is_err());

        // Object-id positions reject anything that is not a hex digest.
        let good_oid = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        assert!(
            repo.update_index_cacheinfo(&index, "--force", "changes/x.md")
                .await
                .is_err()
        );
        assert!(
            repo.update_index_cacheinfo(&index, good_oid, "--force")
                .await
                .is_err()
        );
        assert!(repo.update_index_remove(&index, "--force").await.is_err());
        assert!(repo.commit_tree("--force", good_oid, "m").await.is_err());
        assert!(repo.commit_tree(good_oid, "--force", "m").await.is_err());
        assert!(
            repo.push_commit_to_branch(&GuardedCommit("--force".into()), "master")
                .await
                .is_err()
        );
        assert!(
            repo.push_commit_to_branch(&GuardedCommit(good_oid.into()), "--force")
                .await
                .is_err()
        );
        assert!(
            repo.land_tool_commit("--force", &ToolArea::ALL, "m", 1, None, |_| Ok((
                vec![],
                ()
            )))
            .await
            .is_err()
        );
    }

    // -----------------------------------------------------------------------
    // classify_pull_stderr
    // -----------------------------------------------------------------------

    #[test]
    fn classify_pull_stderr_table() {
        use PullFailureKind::*;
        let cases: &[(&str, PullFailureKind)] = &[
            ("fatal: Not possible to fast-forward, aborting.", Diverged),
            (
                " ! [rejected] master -> master (non-fast-forward)",
                Diverged,
            ),
            (
                "error: Your branch and 'origin/master' have diverged",
                Diverged,
            ),
            (
                "Updates were rejected because the tip of your current branch is behind \
                 (non-fast-forward)",
                Diverged,
            ),
            (
                "fatal: unable to access 'https://gitea.example.com/': Could not resolve host: \
                 gitea.example.com",
                Unreachable,
            ),
            (
                "ssh: connect to host gitea.example.com port 22: Connection refused",
                Unreachable,
            ),
            (
                "fatal: unable to access 'https://g/': Connection timed out",
                Unreachable,
            ),
            ("fatal: the remote end hung up unexpectedly", Unreachable),
            (
                "kex_exchange_identification: read: Connection reset by peer",
                Unreachable,
            ),
            (
                "Connection closed by 10.0.0.1 port 222\nfatal: Could not read from remote repository.",
                Unreachable,
            ),
            (
                "fatal: Unable to create '/srv/state/.git/index.lock': File exists.",
                Locked,
            ),
            (
                "error: cannot lock ref 'refs/remotes/origin/master': Unable to create \
                 '/srv/state/.git/refs/remotes/origin/master.lock': File exists.",
                Locked,
            ),
            (
                "error: Your local changes would be overwritten by merge.",
                Other,
            ),
            // A server-side refusal is not a divergence.
            (
                " ! [remote rejected] main -> main (pre-receive hook declined)",
                Other,
            ),
        ];
        for (stderr, want) in cases {
            assert_eq!(classify_pull_stderr(stderr), *want, "{stderr:?}");
        }
    }

    /// A clone, and an origin with one commit more than the clone.
    fn clone_behind_origin(tmp: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let origin = tmp.join("origin");
        std::fs::create_dir_all(&origin).unwrap();
        init_repo(&origin);
        let clone = tmp.join("clone");
        git_sync(
            tmp,
            &[
                "clone",
                "-q",
                origin.to_str().unwrap(),
                clone.to_str().unwrap(),
            ],
        );
        std::fs::write(origin.join("new.md"), "new").unwrap();
        git_sync(&origin, &["add", "new.md"]);
        git_sync(&origin, &["commit", "-q", "-m", "second"]);
        (origin, clone)
    }

    /// A pull classifies from git's own stderr: a left-behind index lock is
    /// `Locked`, keeping the git error whole as its source.
    #[tokio::test]
    async fn a_pull_blocked_by_a_lock_file_is_locked() {
        let tmp = tempfile::tempdir().unwrap();
        let (_origin, clone) = clone_behind_origin(tmp.path());
        std::fs::write(clone.join(".git/index.lock"), "").unwrap();

        let err = GitRepo::new(&clone).pull().await.unwrap_err();
        assert_eq!(err.kind, PullFailureKind::Locked, "{err:?}");
        assert_eq!(err.kind.code(), "locked");
        assert!(matches!(*err.error, HlError::Git(_)), "{err:?}");
        assert!(std::error::Error::source(&err).is_some());

        std::fs::remove_file(clone.join(".git/index.lock")).unwrap();
        GitRepo::new(&clone)
            .pull()
            .await
            .expect("pulls once removed");
    }

    #[tokio::test]
    async fn a_pull_from_a_missing_remote_is_other() {
        let tmp = tempfile::tempdir().unwrap();
        let (origin, clone) = clone_behind_origin(tmp.path());
        std::fs::remove_dir_all(origin).unwrap();
        let err = GitRepo::new(&clone).pull().await.unwrap_err();
        assert_eq!(err.kind, PullFailureKind::Other, "{err:?}");
        assert_eq!(err.kind.code(), "git");
    }

    // -----------------------------------------------------------------------
    // The tool write guard
    // -----------------------------------------------------------------------

    /// A bare origin and a clone of it holding the state repo's layout:
    /// configuration (`server.yaml`, `inventory/`, `nodes/`) beside the
    /// tool-owned `changes/` and `baseline/`.
    fn state_fixture(tmp: &std::path::Path) -> (std::path::PathBuf, GitRepo) {
        let bare = tmp.join("bare.git");
        let work = tmp.join("work");
        std::fs::create_dir_all(&bare).unwrap();
        git_sync(&bare, &["init", "--bare", "-b", "master"]);
        git_sync(tmp, &["clone", "-q", bare.to_str().unwrap(), "work"]);
        git_sync(&work, &["config", "user.email", "admin@example.com"]);
        git_sync(&work, &["config", "user.name", "Admin"]);
        for (path, body) in [
            ("server.yaml", "version: 1\n"),
            ("inventory/nodes.yaml", "nodes: {}\n"),
            ("nodes/a/policy.yaml", "version: 1\n"),
            ("changes/old.md", "old entry\n"),
            ("baseline/a/app.json", "{}\n"),
            ("proposals/p-old.md", "old proposal\n"),
        ] {
            let p = work.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        git_sync(&work, &["add", "-A"]);
        git_sync(&work, &["commit", "-q", "-m", "layout"]);
        git_sync(&work, &["push", "-q", "-u", "origin", "master"]);
        (bare, GitRepo::new(&work))
    }

    fn tip_of(bare: &std::path::Path) -> String {
        git_stdout(bare, &["rev-parse", "master"])
    }

    fn put(path: &str, blob: &str) -> StagedChange {
        StagedChange::Put {
            path: path.to_string(),
            blob: blob.to_string(),
        }
    }

    fn remove(path: &str) -> StagedChange {
        StagedChange::Remove {
            path: path.to_string(),
        }
    }

    /// Land `changes` under `allow` in one attempt.
    async fn land(repo: &GitRepo, allow: &[ToolArea], changes: Vec<StagedChange>) -> Result<()> {
        let mut changes = Some(changes);
        repo.land_tool_commit("master", allow, "m", 1, None, |_| {
            Ok((changes.take().unwrap_or_default(), ()))
        })
        .await
    }

    /// The write was refused at `path` for `code`, and the remote did not move.
    fn assert_refused(
        result: Result<()>,
        bare: &std::path::Path,
        tip: &str,
        path: &str,
        code: &str,
    ) {
        match result {
            Err(HlError::WriteRefused(r)) => {
                assert_eq!(r.path, path, "{r}");
                assert_eq!(r.reason.code(), code, "{r}");
            }
            other => panic!("expected write_refused at {path}, got {other:?}"),
        }
        assert_eq!(tip_of(bare), tip, "nothing may be pushed");
    }

    async fn blob(repo: &GitRepo, body: &str) -> String {
        let scratch = tempfile::tempdir().unwrap();
        let p = scratch.path().join("b");
        std::fs::write(&p, body).unwrap();
        repo.hash_object(&p).await.unwrap()
    }

    /// The object id of `path` in the origin's `master`.
    fn object_at(bare: &std::path::Path, path: &str) -> String {
        let oid = git_stdout(bare, &["rev-parse", &format!("master:{path}")]);
        oid.trim_end_matches('\n').to_string()
    }

    /// `blob_id_at` names the file in a revision (not the working tree),
    /// `None` for a path the revision lacks, an error for a directory; the
    /// blob reads back as written.
    #[tokio::test]
    async fn blob_id_at_reads_the_revision_and_read_blob_the_text() {
        let tmp = tempfile::tempdir().unwrap();
        let (_bare, repo) = state_fixture(tmp.path());
        let b = blob(&repo, "held\n").await;
        land(&repo, &ToolArea::ALL, vec![put("baseline/a/x.json", &b)])
            .await
            .unwrap();
        repo.fetch("master").await.unwrap();
        let tip = repo.rev_parse("origin/master").await.unwrap();
        assert_eq!(
            repo.blob_id_at(&tip, "baseline/a/x.json").await.unwrap(),
            Some(b.clone())
        );
        assert_eq!(
            repo.blob_id_at(&tip, "baseline/a/none.json").await.unwrap(),
            None
        );
        assert!(repo.blob_id_at(&tip, "baseline/a").await.is_err());
        assert_eq!(repo.read_blob(&b).await.unwrap(), "held");
    }

    #[tokio::test]
    async fn the_guard_lands_files_inside_the_allowed_areas_only() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, repo) = state_fixture(tmp.path());
        let b = blob(&repo, "new\n").await;

        land(
            &repo,
            &ToolArea::ALL,
            vec![
                put("changes/new.md", &b),
                put("baseline/a/new.json", &b),
                put("proposals/p-new.md", &b),
            ],
        )
        .await
        .unwrap();
        let files = git_stdout(&bare, &["ls-tree", "-r", "--name-only", "master"]);
        assert!(files.contains("changes/new.md") && files.contains("baseline/a/new.json"));
        assert!(files.contains("proposals/p-new.md"));

        // A proposal-index commit may write only `proposals/`.
        let tip = tip_of(&bare);
        let r = land(
            &repo,
            &[ToolArea::Proposals],
            vec![put("proposals/p-2.md", &b), put("changes/x.md", &b)],
        )
        .await;
        assert_refused(r, &bare, &tip, "changes/x.md", "outside_allowlist");

        // A changelog commit may not write the baseline area.
        let tip = tip_of(&bare);
        let r = land(
            &repo,
            &[ToolArea::Changelog],
            vec![put("baseline/a/other.json", &b)],
        )
        .await;
        assert_refused(r, &bare, &tip, "baseline/a/other.json", "outside_allowlist");
    }

    #[tokio::test]
    async fn the_guard_refuses_a_config_edit() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, repo) = state_fixture(tmp.path());
        let tip = tip_of(&bare);
        let b = blob(&repo, "version: 2\n").await;
        for path in [
            "server.yaml",
            "nodes/a/policy.yaml",
            "inventory/nodes.yaml",
            "new.md",
        ] {
            let r = land(
                &repo,
                &ToolArea::ALL,
                vec![put("changes/fine.md", &b), put(path, &b)],
            )
            .await;
            assert_refused(r, &bare, &tip, path, "outside_allowlist");
        }
    }

    /// A rename is a deletion and an addition: out of an allowed area into
    /// config is refused at the new path, from config into an allowed area
    /// at the old one.
    #[tokio::test]
    async fn the_guard_refuses_a_rename_across_the_allowlist() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, repo) = state_fixture(tmp.path());
        let tip = tip_of(&bare);
        let old_md = object_at(&bare, "changes/old.md");
        let r = land(
            &repo,
            &ToolArea::ALL,
            vec![remove("changes/old.md"), put("nodes/a/old.md", &old_md)],
        )
        .await;
        assert_refused(r, &bare, &tip, "nodes/a/old.md", "outside_allowlist");

        let server = object_at(&bare, "server.yaml");
        let r = land(
            &repo,
            &ToolArea::ALL,
            vec![remove("server.yaml"), put("changes/server.yaml", &server)],
        )
        .await;
        assert_refused(r, &bare, &tip, "server.yaml", "outside_allowlist");
    }

    #[tokio::test]
    async fn the_guard_refuses_deleting_config_and_allows_deleting_its_own_files() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, repo) = state_fixture(tmp.path());
        let tip = tip_of(&bare);
        let r = land(&repo, &ToolArea::ALL, vec![remove("nodes/a/policy.yaml")]).await;
        assert_refused(r, &bare, &tip, "nodes/a/policy.yaml", "outside_allowlist");

        land(&repo, &ToolArea::ALL, vec![remove("changes/old.md")])
            .await
            .unwrap();
        let files = git_stdout(&bare, &["ls-tree", "-r", "--name-only", "master"]);
        assert!(!files.contains("changes/old.md") && files.contains("nodes/a/policy.yaml"));
        land(
            &repo,
            &[ToolArea::Proposals],
            vec![remove("proposals/p-old.md")],
        )
        .await
        .unwrap();
        let files = git_stdout(&bare, &["ls-tree", "-r", "--name-only", "master"]);
        assert!(!files.contains("proposals/p-old.md"));
    }

    /// A `..` path never reaches the index: the plumbing refuses it, and the
    /// remote does not move.
    #[tokio::test]
    async fn a_dotdot_path_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, repo) = state_fixture(tmp.path());
        let tip = tip_of(&bare);
        let b = blob(&repo, "x\n").await;
        for path in [
            "changes/../server.yaml",
            "../escape.md",
            "changes/./a.md",
            "proposals/../server.yaml",
            "proposals/../nodes/a/policy.yaml",
        ] {
            let r = land(&repo, &ToolArea::ALL, vec![put(path, &b)]).await;
            assert!(r.is_err(), "{path}: {r:?}");
            assert_eq!(tip_of(&bare), tip, "nothing may be pushed");
        }
    }

    /// A symlink, even inside an allowed area, is not a regular file (an
    /// index holding one, staged around [`StagedChange`], which cannot
    /// express one); and a human-committed symlink standing in for an area
    /// cannot be written through.
    #[tokio::test]
    async fn the_guard_refuses_a_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, repo) = state_fixture(tmp.path());
        let target = blob(&repo, "../nodes/a/policy.yaml").await;
        let scratch = tempfile::tempdir().unwrap();
        let index = scratch.path().join("index");
        repo.fetch("master").await.unwrap();
        let tip = repo.rev_parse("origin/master").await.unwrap();
        for link in ["changes/link", "proposals/link.md"] {
            repo.read_tree_into(&index, &tip).await.unwrap();
            let info = format!("120000,{target},{link}");
            let st = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo.dir)
                .args(["update-index", "--add", "--cacheinfo", &info])
                .env("GIT_INDEX_FILE", &index)
                .status()
                .unwrap();
            assert!(st.success());
            match repo.commit_guarded(&index, &tip, "m", &ToolArea::ALL).await {
                Err(HlError::WriteRefused(r)) => {
                    assert_eq!(r.path, link);
                    assert_eq!(r.reason.code(), "not_regular_file");
                }
                other => panic!("expected write_refused, got {other:?}"),
            }
        }

        // The admin replaces `baseline/` with a symlink to `nodes`.
        let work = &repo.dir;
        git_sync(work, &["pull", "-q"]);
        git_sync(work, &["rm", "-q", "-r", "baseline"]);
        std::os::unix::fs::symlink("nodes", work.join("baseline")).unwrap();
        git_sync(work, &["add", "baseline"]);
        git_sync(work, &["commit", "-q", "-m", "baseline is nodes"]);
        git_sync(work, &["push", "-q"]);
        let tip = tip_of(&bare);
        let b = blob(&repo, "{}\n").await;
        let r = land(
            &repo,
            &ToolArea::ALL,
            vec![put("baseline/a/policy.yaml", &b)],
        )
        .await;
        assert!(
            r.is_err(),
            "a write through a symlinked area must fail: {r:?}"
        );
        assert_eq!(tip_of(&bare), tip, "nothing may be pushed");
    }

    /// The commit is built on the freshly fetched tip: a config commit the
    /// admin pushed after this clone last pulled stays, as the parent.
    #[tokio::test]
    async fn a_tool_commit_is_rebased_onto_the_admins_work() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, repo) = state_fixture(tmp.path());
        let admin = tmp.path().join("admin");
        git_sync(
            tmp.path(),
            &["clone", "-q", bare.to_str().unwrap(), "admin"],
        );
        git_sync(&admin, &["config", "user.email", "admin@example.com"]);
        git_sync(&admin, &["config", "user.name", "Admin"]);
        std::fs::write(admin.join("server.yaml"), "version: 1\n# edited\n").unwrap();
        git_sync(&admin, &["commit", "-q", "-am", "admin edit"]);
        git_sync(&admin, &["push", "-q"]);
        let admin_tip = tip_of(&bare);

        let b = blob(&repo, "entry\n").await;
        land(
            &repo,
            &[ToolArea::Changelog],
            vec![put("changes/after.md", &b)],
        )
        .await
        .unwrap();
        assert_eq!(git_stdout(&bare, &["rev-parse", "master^"]), admin_tip);
        assert_eq!(
            git_stdout(&bare, &["show", "master:server.yaml"]),
            "version: 1\n# edited\n"
        );
    }

    /// One raw `diff-tree` record.
    fn rec(src: &str, dst: &str, status: &str, path: &str) -> String {
        let z = "0".repeat(40);
        format!(":{src} {dst} {z} {z} {status}\0{path}\0")
    }

    #[test]
    fn judge_diff_refuses_malformed_paths_and_entries() {
        let all = &ToolArea::ALL;
        let code = |raw: &str| judge_diff(raw, all).unwrap_err().reason.code();
        assert!(judge_diff("", all).is_ok());
        assert!(judge_diff(&rec("000000", "100644", "A", "changes/a.md"), all).is_ok());
        assert!(judge_diff(&rec("100644", "000000", "D", "baseline/n/p.json"), all).is_ok());
        assert!(judge_diff(&rec("000000", "100644", "A", "proposals/p-1.md"), all).is_ok());
        assert!(judge_diff(&rec("100644", "100644", "M", "proposals/p-1.md"), all).is_ok());
        // Only the proposal area: the others are outside it.
        let only = &[ToolArea::Proposals];
        assert!(judge_diff(&rec("000000", "100644", "A", "proposals/p.md"), only).is_ok());
        for path in ["changes/a.md", "baseline/n/p.json", "server.yaml"] {
            assert_eq!(
                judge_diff(&rec("000000", "100644", "A", path), only)
                    .unwrap_err()
                    .reason
                    .code(),
                "outside_allowlist",
                "{path}"
            );
        }
        for path in [
            "changes/../server.yaml",
            "changes/./a.md",
            "changes//a.md",
            "/changes/a.md",
            "changes/.git/config",
            "changes/.GIT/hooks/x",
            ".git/config",
            "proposals/../server.yaml",
            "proposals/.git/config",
        ] {
            assert_eq!(
                code(&rec("000000", "100644", "A", path)),
                "malformed_path",
                "{path}"
            );
        }
        for path in [
            "changes",
            "changes-old/a.md",
            "baselines/a",
            "Changes/a.md",
            "nodes/a/p",
            "proposals",
            "proposal/a.md",
            "proposals-old/a.md",
            "Proposals/a.md",
        ] {
            assert_eq!(
                code(&rec("000000", "100644", "A", path)),
                "outside_allowlist",
                "{path}"
            );
        }
        for mode in ["120000", "160000", "100755", "040000"] {
            assert_eq!(
                code(&rec("000000", mode, "A", "changes/a")),
                "not_regular_file"
            );
        }
        assert_eq!(
            code(&rec("100644", "120000", "T", "changes/a")),
            "not_regular_file"
        );
        // A rename or copy record, or a truncated one, is not guessed at.
        assert_eq!(
            code(&rec("100644", "100644", "R100", "changes/a")),
            "malformed_diff"
        );
        assert_eq!(code(":100644 100644 x y M\0"), "malformed_diff");
        assert_eq!(code(":100644 M\0changes/a\0"), "malformed_diff");
        // The first offending record is the error, after allowed ones.
        let raw = rec("000000", "100644", "A", "changes/a.md")
            + &rec("100644", "100644", "M", "server.yaml");
        assert_eq!(judge_diff(&raw, all).unwrap_err().path, "server.yaml");
    }

    #[test]
    fn tool_owned_is_strictly_inside_an_area() {
        assert!(tool_owned("changes/a.md"));
        assert!(tool_owned("baseline/n/p.json"));
        assert!(tool_owned("proposals/p-1.md"));
        assert!(!tool_owned("proposals"));
        assert!(!tool_owned("proposals/"));
        assert!(!tool_owned("proposals-old/p.md"));
        assert!(!tool_owned("changes"));
        assert!(!tool_owned("changes/"));
        assert!(!tool_owned("server.yaml"));
        assert!(!tool_owned("nodes/a/policy.yaml"));
        assert!(!tool_owned("inventory/nodes.yaml"));
    }
}
