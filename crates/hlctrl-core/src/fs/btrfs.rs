//! Btrfs snapshot backend — async port of the legacy homelab-deployer `storage/btrfs.rs`.
//!
//! THE ROLLBACK SEQUENCE IS PRESERVED BYTE-FOR-BYTE.  Do not reorder steps.
//! The atomic-swap logic in `rollback_one` is safety-critical; any reordering
//! can leave the service live path in a corrupt or absent state.
//!
//! Every `self.ssh.run_remote(…)` call is replaced by
//! `self.runner.run_remote(&self.host, &self.user, …).await`.
//! All logic, safety checks, command strings, and error text are preserved exactly.
//!
//! Relocated from `hlctrl-deploy`'s `storage/btrfs.rs` by the filesystem
//! foundation build (see `docs/operation-safety-architecture.md`). Two things
//! changed in the move, both mechanical, and neither reaches `rollback_one`'s
//! three-step atomic swap or any of its cleanup branches:
//!
//! 1. The error type is [`crate::fs::error::FsError`] rather than
//!    `hlctrl_deploy::error::DeployError`, variant-for-variant with every
//!    `#[error(...)]` display string unchanged. `From<FsError> for
//!    DeployError` converts back at the `hlctrl-deploy` boundary, so callers
//!    there still match the same variants on the same text.
//! 2. The `output::log_*` calls — which print unconditionally to **stdout**
//!    and would corrupt `hlctrl -o json` — became [`FsObserver`] emissions
//!    through `emit_info`/`emit_step`/`emit_warn`. With no observer attached
//!    (the default) they go to `tracing`. `hlctrl-deploy` attaches an adapter
//!    that forwards to `output::log_*`, preserving its CLI narration exactly.
//!    See [`crate::fs::observer`].
//!
//! Neither touched a command string, a control-flow branch, or an ordering.
//! The golden command-sequence tests at the bottom of this file are the proof
//! of that.
//!
//! [`FsObserver`]: crate::fs::observer::FsObserver

use crate::frag;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;

use crate::error::SshError;
use crate::fs::btrfs_extras::{
    self, FilesystemShow, FilesystemUsage, SubvolumeInfo, SubvolumeList,
};
use crate::fs::error::{FsCause, FsError, FsFailure};
use crate::fs::guard::{Decision, DenySource, Operation, Outcome, PathGuard, Target};
use crate::fs::model::{Backend, SnapshotId};
use crate::fs::observer::{self, FsObserver};
use crate::fs::path::NormPath;
use crate::fs::spec::{SnapshotRetentionConfig, SubvolumeConfig};
use crate::fs::traits::{BtrfsExtras, FsBase, StorageManager};
use crate::privileges::{CHOWN, MKDIR, MV};
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

// ---------------------------------------------------------------------------
// Elevated commands
// ---------------------------------------------------------------------------

crate::elevated!(
    /// `btrfs subvolume snapshot`: deploy snapshots (`-r`) and restore staging.
    pub BTRFS_SUBVOLUME_SNAPSHOT,
    "read-only deploy / pre-operation snapshots and writable restore staging copies",
    Btrfs ["subvolume", "snapshot"] [Flags, Path, Path],
    scope Btrfs
);

crate::elevated!(
    /// `btrfs subvolume show`: is a path a subvolume?
    pub BTRFS_SUBVOLUME_SHOW,
    "subvolume existence checks before create, snapshot and restore",
    Btrfs ["subvolume", "show"] [Path],
    scope Btrfs
);

crate::elevated!(
    /// `btrfs subvolume create`: create a configured subvolume.
    pub BTRFS_SUBVOLUME_CREATE,
    "create a configured subvolume",
    Btrfs ["subvolume", "create"] [Path],
    scope Btrfs
);

crate::elevated!(
    /// `btrfs subvolume list`: enumerate snapshots and nested subvolumes.
    pub BTRFS_SUBVOLUME_LIST,
    "enumerate snapshots for rollback/retention and nested subvolumes before a delete",
    Btrfs ["subvolume", "list"] [Flags, Path],
    scope Btrfs
);

crate::elevated!(
    /// `btrfs subvolume delete`: reap snapshots and swapped-out subvolumes.
    pub BTRFS_SUBVOLUME_DELETE,
    "delete snapshots past retention and the subvolume a restore swapped out",
    Btrfs ["subvolume", "delete"] [Path],
    scope Btrfs
);

crate::elevated!(
    /// `btrfs filesystem show --raw`: enumerate btrfs filesystems.
    ///
    /// The whole command is fixed words and no holes: it is only ever run
    /// exactly so, which makes the grant an exact command line rather than a
    /// glob, and the probe lists that same line.
    pub BTRFS_FILESYSTEM_SHOW,
    "enumerate btrfs filesystems on a node",
    Btrfs ["filesystem", "show", "--raw"] [],
    scope Btrfs
);

/// Start a [`RemoteCmd`] for `program`, reporting a quoting failure as
/// [`FsError::Btrfs`].
///
/// Every command in this file is built through `RemoteCmd`: structure goes
/// through `push_literal` (`&'static str`, so a runtime value cannot be
/// injected as bare shell syntax) and every value goes through `arg`, which
/// shell-quotes it.  A value `shlex` refuses to quote (a null byte, say) is
/// an error rather than a silent unquoted fallback, and the error text is the
/// one this backend has always produced.
fn cmd(program: &str) -> Result<RemoteCmd, FsError> {
    RemoteCmd::new(program).map_err(quote_err)
}

/// Map a `RemoteCmd` quoting failure onto this backend's error text.
fn quote_err(e: SshError) -> FsError {
    FsError::btrfs_op("shell_quote: cannot safely quote value", e)
}

/// Map an SSH failure from a read/enumeration path onto [`FsError`], keeping a
/// node that was **never reached** structurally distinct from a command that
/// ran and failed.
///
/// [`SshError::Connection`] and [`SshError::Timeout`] become
/// [`FsError::Ssh`], which `From<FsError> for HlError` re-classifies as
/// `HlError::Unreachable` — the `unreachable` code `docs/TOOLS.md` documents
/// for exactly this case, and the one an agent branches on to skip a down node
/// and move to the next. Flattening them into `FsError::Btrfs` text, which is
/// what these call sites used to do, made that code unreachable itself: the
/// classification existed, was tested in `error.rs`, and nothing could ever
/// produce it. Everything else keeps this backend's own message.
fn read_err(e: SshError, context: &str) -> FsError {
    match e {
        e @ (SshError::Connection { .. } | SshError::Timeout { .. }) => FsError::Ssh(e),
        // `Signaled`, `Spawn`, `RemoteExit` and `Quote` keep their variant too:
        // the context is attached alongside the cause rather than in place of
        // it, so the rendered text is unchanged and the cause is still typed.
        other => FsError::btrfs_op(context, other),
    }
}

/// Turn a `run_remote` result that did **not** succeed into a typed cause.
///
/// The rollback sequence below decides what to do about a failed step by
/// looking at `step_ok`, then needs the reason for the error it returns. Each
/// step used to compute that reason as a `String` right there — `Ok(out) =>
/// format!("exit {}: {}", ..), Err(e) => e.to_string()` — which threw the
/// `SshError` away at the very moment the operator most needs to know whether
/// the node went away mid-swap or the `mv` itself was refused. Both shapes now
/// keep what they have: a transport failure keeps its `SshError`, and a
/// non-zero exit delivered as `Ok(SshOutput)` keeps the two fields that carry
/// the information instead of a sentence about them.
///
/// Callers pass this to [`FsFailure::new`] alongside the step's name, so the
/// per-step cause survives into `FsError::BtrfsMulti`.
fn step_cause(result: std::result::Result<crate::ssh::SshOutput, SshError>) -> FsCause {
    match result {
        Ok(out) => FsCause::Exit {
            code: out.exit_code,
            stderr: out.stderr,
        },
        Err(e) => FsCause::Ssh(e),
    }
}

/// Evaluate `target` for `op` and turn **any** denial into an error.
///
/// A local copy of [`crate::fs::model`]'s `require`, which is private to that
/// module, and it exists for the same reason: [`PathGuard::permits`] answers a
/// denial under [`Operation::Enumerate`] with `Ok(false)` rather than `Err`,
/// so `guard.permits(..)?;` *discards* that denial and the caller proceeds as
/// if permitted. Nothing in this file enumerates through a `permit_*` helper —
/// every one of them fronts a command that mutates or destroys — so a denial
/// here is always an error, whatever operation is named.
fn require(guard: &PathGuard, target: Target<'_>, op: Operation) -> Result<(), FsError> {
    match guard.apply(target, op) {
        Outcome::Allowed => Ok(()),
        Outcome::Skipped(reason) | Outcome::Refused(reason) => Err(reason.into()),
    }
}

/// The suffix the rollback swap moves the live subvolume aside to.
const SWAP_OLD_SUFFIX: &str = ".old";

/// The prefix of the staging name the rollback swap restores through; the
/// rest of the component is a timestamp nonce.
const SWAP_STAGING_PREFIX: &str = ".new-";

/// Authority over one rollback swap artifact, derived from the subvolume the
/// swap is rolling back.
///
/// The swap moves the live subvolume to `<subvol>.old` and stages the restore
/// at `<subvol>.new-<nonce>` — **siblings** of the subvolume, not descendants,
/// so an allow entry on the subvolume does not cover them and
/// [`BtrfsManager::delete_subvolume_tree`] would refuse its own cleanup. The
/// `.old` artifact would then survive, and the stale-artifact check at the top
/// of [`BtrfsManager::rollback_one`] would hard-fail every later rollback of
/// that subvolume — recovery permanently wedged by the guard.
///
/// The fix is *not* to widen the allow entry to the parent directory: that
/// grants every path under the parent — every other project's subvolume on the
/// same filesystem — to buy authority over two names. And `.new-<nonce>` cannot
/// be written as an entry at all, because [`crate::fs::guard::Segment`] has no
/// partial-wildcard segment (deliberately: that is the `/tank` vs `/tankX`
/// bug). So the two names are derived in code instead, from the subvolume
/// [`rollback_one`](BtrfsManager::rollback_one) has *already* been permitted to
/// [`Operation::Destroy`], and [`for_artifact`](Self::for_artifact) checks
/// component-wise that the path really is one of them.
///
/// Derived authority answers **default-deny only**. A configured block or an
/// [`ALWAYS_BLOCKED`] entry covering the artifact still refuses it — see
/// [`BtrfsManager::permit_derived`].
///
/// [`ALWAYS_BLOCKED`]: crate::fs::guard::ALWAYS_BLOCKED
#[derive(Debug, Clone)]
struct SwapScope {
    /// The artifact path itself; it and its descendants are in scope.
    root: NormPath,
}

impl SwapScope {
    /// The scope for `artifact`, if `artifact` really is a swap artifact of
    /// `live`.
    ///
    /// `artifact` must sit in the same directory as `live` and its final
    /// component must be `live`'s own name plus either `.old` or `.new-` and a
    /// non-empty nonce. Everything before the last component is compared
    /// component-wise, and the last component's remainder must equal a whole
    /// suffix — so `/data/myapp2.old` is not an artifact of `/data/myapp`, and
    /// neither is `/data/myapp.older`.
    fn for_artifact(live: &NormPath, artifact: &NormPath) -> Option<Self> {
        let (live_components, artifact_components) = (live.components(), artifact.components());
        if live_components.is_empty() || live_components.len() != artifact_components.len() {
            return None;
        }
        let last = live_components.len() - 1;
        if live_components[..last] != artifact_components[..last] {
            return None;
        }
        // Within a single component there is no separator to be fooled by, so
        // a string suffix here is exact, not a prefix match across components.
        let suffix = artifact_components[last].strip_prefix(&live_components[last])?;
        let is_artifact = suffix == SWAP_OLD_SUFFIX
            || (suffix.starts_with(SWAP_STAGING_PREFIX)
                && suffix.len() > SWAP_STAGING_PREFIX.len());
        is_artifact.then(|| Self {
            root: artifact.clone(),
        })
    }

    /// Whether `path` is the artifact or a descendant of it, component-wise.
    fn covers(&self, path: &NormPath) -> bool {
        let (root, path) = (self.root.components(), path.components());
        path.len() >= root.len() && path[..root.len()] == *root
    }
}

pub struct BtrfsManager {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    subvolumes: Vec<SubvolumeConfig>,
    snapshots: SnapshotRetentionConfig,
    /// Sink for progress narration. `None` — the default — routes it to
    /// `tracing` instead; see [`crate::fs::observer`].
    observer: Option<Arc<dyn FsObserver>>,
    /// Consulted by every [`SnapshotId`] this manager mints or accepts.
    /// [`PathGuard::new()`] — the default — is unconfigured: reads are broad
    /// and every mutating operation is refused.
    guard: PathGuard,
    /// Test-only fixed value for the rollback staging nonce; see
    /// [`BtrfsManager::staging_nonce`]. Compiled out entirely outside `cfg(test)`,
    /// so no production path can pin the nonce and no two concurrent rollbacks
    /// can be made to collide.
    #[cfg(test)]
    staging_nonce: Option<String>,
}

impl BtrfsManager {
    pub fn new(
        runner: Arc<dyn SshRunner>,
        host: impl Into<String>,
        user: impl Into<String>,
        subvolumes: Vec<SubvolumeConfig>,
        snapshots: Option<SnapshotRetentionConfig>,
    ) -> Self {
        Self {
            runner,
            host: host.into(),
            user: user.into(),
            subvolumes,
            snapshots: snapshots.unwrap_or_default(),
            observer: None,
            guard: PathGuard::new(),
            #[cfg(test)]
            staging_nonce: None,
        }
    }

    /// Install this manager's [`PathGuard`].
    ///
    /// Without one, the default is default-deny: nothing is allow-listed, so
    /// every snapshot, rollback and destroy is refused. The allow/block entries
    /// come from configuration — a node's `fs_rules:` block in `nodes.yaml`, or
    /// the storage a `deploy.json` declares.
    #[must_use]
    pub fn with_guard(mut self, guard: PathGuard) -> Self {
        self.guard = guard;
        self
    }

    /// Pin the rollback staging nonce. **Tests only** — compiled out of any
    /// non-`cfg(test)` build along with the field it sets.
    ///
    /// `{live}.new-{nonce}` is generated, so it cannot be written as a guard
    /// entry, and a test that wants to prove the guard is consulted *on that
    /// specific path* has nothing to name. Fixing the nonce gives it one. It
    /// exists for exactly one test — `a_blocked_staging_artifact_is_refused_
    /// before_any_command` — which would otherwise have to block a parent
    /// subtree, and a parent block is caught by the earlier
    /// `token_for(Destroy)` check so the staging check never runs.
    #[cfg(test)]
    #[must_use]
    fn with_staging_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.staging_nonce = Some(nonce.into());
        self
    }

    /// The nonce that makes a rollback's staging path unique.
    ///
    /// `%Y%m%dT%H%M%S%3f` off `Utc::now()` — the one part of the emitted
    /// rollback sequence that is not deterministic, which is why the test
    /// module's `normalize_nonce` exists. Under `cfg(test)` a fixed value may
    /// be installed first; see [`BtrfsManager::with_staging_nonce`].
    fn staging_nonce(&self) -> String {
        #[cfg(test)]
        if let Some(fixed) = &self.staging_nonce {
            return fixed.clone();
        }
        Utc::now().format("%Y%m%dT%H%M%S%3f").to_string()
    }

    /// Attach an [`FsObserver`] to receive this manager's progress narration.
    ///
    /// Without one — the default — the narration goes to `tracing`, never to
    /// stdout, which `hlctrl -o json` owns.
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn FsObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    fn emit_info(&self, message: &str) {
        observer::emit_info(self.observer.as_ref(), message);
    }

    fn emit_step(&self, message: &str) {
        observer::emit_step(self.observer.as_ref(), message);
    }

    fn emit_warn(&self, message: &str) {
        observer::emit_warn(self.observer.as_ref(), message);
    }

    /// Create a single read-only snapshot of `subvolume` using the given `snapshot_suffix`.
    ///
    /// Returns the full path of the created snapshot on success.
    async fn snapshot_one(
        &self,
        subvolume: &SubvolumeConfig,
        snapshot_suffix: &str,
    ) -> Result<String, FsError> {
        let snapshot_path = format!("{}/.snapshots/{}", subvolume.path, snapshot_suffix);
        let snap_cmd = BTRFS_SUBVOLUME_SNAPSHOT
            .cmd()
            .push_literal(frag!("-r"))
            .arg(&subvolume.path)
            .map_err(quote_err)?
            .arg(&snapshot_path)
            .map_err(quote_err)?;
        let out = self
            .runner
            .run_remote(&self.host, &self.user, &snap_cmd)
            .await
            .map_err(|e| {
                FsError::btrfs_op(format!("Failed to create snapshot {snapshot_path}"), e)
            })?;
        if out.exit_code != 0 {
            return Err(FsError::Btrfs(format!(
                "Failed to create snapshot {snapshot_path}: exit {}\nstderr: {}",
                out.exit_code, out.stderr
            )));
        }
        Ok(snapshot_path)
    }

    /// Guard-evaluate a path this backend *derived* from an object the caller
    /// has already been permitted to act on: the parent directory a subvolume
    /// has to be created in, or one of the two swap artifacts of a rollback
    /// (see [`SwapScope`]).
    ///
    /// Such a path is not something an operator declares. The parent directory
    /// is named by nothing in a `deploy.json`, and `<subvol>.new-<nonce>`
    /// cannot even be written as a guard entry. Requiring an allow entry to
    /// cover them therefore means widening the entry to the parent subtree —
    /// which grants everything under it, and is the over-widening this method
    /// exists to avoid.
    ///
    /// So it lifts **default-deny and nothing else**: a target no entry
    /// covers is admitted, because the authority came from the object it was
    /// derived from, but a configured block or an [`ALWAYS_BLOCKED`] entry
    /// covering it still refuses. An operator who blocked a subtree has said
    /// something about it; silence has not.
    ///
    /// [`ALWAYS_BLOCKED`]: crate::fs::guard::ALWAYS_BLOCKED
    fn permit_derived(&self, path: &NormPath, op: Operation) -> Result<(), FsError> {
        match self.guard.evaluate(Target::Path(path), op) {
            Decision::Allow => Ok(()),
            Decision::Deny(reason) if reason.source == DenySource::NotAllowed => Ok(()),
            Decision::Deny(reason) => Err(reason.into()),
        }
    }

    /// Guard-evaluate a raw path for [`Operation::Destroy`], with `scope`'s
    /// derived authority applied to the paths it covers.
    ///
    /// The delete paths take a `&str` rather than a [`SnapshotId`] — a staging
    /// path, a `.old` path, a snapshot directory read back off `btrfs
    /// subvolume list` — but have to answer the same question a `SnapshotId`
    /// answers through [`SnapshotId::token_for`], so they route through here.
    /// Every denial is an error, including an `Enumerate` one; see
    /// [`require`].
    fn permit_delete(&self, path: &str, scope: Option<&SwapScope>) -> Result<(), FsError> {
        let norm = NormPath::parse(path)?;
        match scope {
            Some(scope) if scope.covers(&norm) => self.permit_derived(&norm, Operation::Destroy),
            _ => require(&self.guard, Target::Path(&norm), Operation::Destroy),
        }
    }

    async fn subvolume_exists(&self, path: &str) -> Result<bool, FsError> {
        let show_cmd = BTRFS_SUBVOLUME_SHOW
            .cmd()
            .arg(path)
            .map_err(quote_err)?
            .push_literal(frag!("2>/dev/null"));
        match self
            .runner
            .run_remote(&self.host, &self.user, &show_cmd)
            .await
        {
            Ok(_) => Ok(true),
            // A non-zero remote exit is the expected "not found" signal from
            // `btrfs subvolume show`; treat it as "does not exist".
            Err(SshError::RemoteExit { .. }) => Ok(false),
            // Infrastructure failures (connection lost, signal, timeout, spawn,
            // quote) are NOT a "not found" — propagate them so callers do not
            // silently attempt a create on a broken host.
            Err(e) => Err(FsError::from(e)),
        }
    }

    /// Check whether any path matching a shell glob exists on the remote host.
    ///
    /// Uses `find <dir> -maxdepth 1 -name <pattern>` so the directory is shell-quoted
    /// safely while the glob pattern is passed as a separate `-name` argument — `find`
    /// performs its own pattern matching, bypassing shell glob expansion entirely.
    /// This is safe even when the directory path contains shell metacharacters.
    ///
    /// Returns Ok(true) if the glob matched at least one entry, Ok(false) if none.
    async fn glob_exists(&self, glob: &str) -> Result<bool, FsError> {
        // Split glob into the parent directory and the filename pattern.
        let (dir, pattern) = match glob.rfind('/') {
            Some(pos) => (&glob[..pos], &glob[pos + 1..]),
            None => (".", glob),
        };
        let find_cmd = cmd("find")?
            .arg(dir)
            .map_err(quote_err)?
            .push_literal(frag!("-maxdepth 1 -name"))
            .arg(pattern)
            .map_err(quote_err)?
            .push_literal(frag!("2>/dev/null | head -1"));
        match self
            .runner
            .run_remote(&self.host, &self.user, &find_cmd)
            .await
        {
            // `find` exits 0 even when nothing matches (empty stdout), so any
            // non-Ok result here is a genuine infrastructure failure, never an
            // expected "not found".  Propagate it rather than reporting the
            // stale-staging guard as clear on a broken host.
            Ok(out) => Ok(!out.stdout.trim().is_empty()),
            Err(e) => Err(FsError::from(e)),
        }
    }

    /// Guard-evaluate one [`SubvolumeConfig`] for [`Operation::Mutate`],
    /// covering every path this backend touches unconditionally for it.
    ///
    /// Split out of [`prepare_single_subvolume`](Self::prepare_single_subvolume)
    /// so [`StorageManager::prepare`] can run it over the whole declared set
    /// before the first command is built. Returns the parsed subvolume path so
    /// the caller does not re-parse it.
    ///
    /// The *parent* directory check stays in `prepare_single_subvolume`: the
    /// parent is only created — and so only evaluated — when the subvolume
    /// turns out not to exist, which is not known until the node has been
    /// asked. Hoisting it would evaluate a derived path on a run that never
    /// touches it.
    fn permit_subvolume_config(&self, subvolume: &SubvolumeConfig) -> Result<NormPath, FsError> {
        // `SubvolumeConfig::path` is a raw `String` off `deploy.json` and ends
        // up as the operand of `btrfs subvolume create`, `mkdir -p` and
        // `chown`. Config validation upstream checks only that it is absolute
        // and `..`-free; the guard is checked here, before any command.
        // This is the btrfs half of the same hole as `zfs.rs`'s
        // `prepare_single_dataset`.
        let subvolume_norm = NormPath::parse(&subvolume.path)?;
        require(
            &self.guard,
            Target::Path(&subvolume_norm),
            Operation::Mutate,
        )?;

        // F4: `{subvolume}/.snapshots` is created (`mkdir -p`) and `chown`ed
        // unconditionally further down, but is named by nothing in a
        // `deploy.json` — so it is evaluated as a *derived* path, like the
        // parent directory below: the allow entry on the subvolume authorises
        // it, a configured block covering it still refuses. Without this a
        // block on `/data/myapp/.snapshots` was never consulted at all and
        // both commands ran inside the blocked subtree. Evaluated here, before
        // the first command, so the refusal costs nothing.
        let snapshots_norm = NormPath::parse(&format!("{}/.snapshots", subvolume.path))?;
        self.permit_derived(&snapshots_norm, Operation::Mutate)?;

        Ok(subvolume_norm)
    }

    async fn prepare_single_subvolume(&self, subvolume: &SubvolumeConfig) -> Result<(), FsError> {
        // Before anything is emitted, including the existence probe: a denied
        // subvolume path must cost zero commands.
        let subvolume_norm = self.permit_subvolume_config(subvolume)?;

        self.emit_info(&format!("  Subvolume: {}", subvolume.path));

        let owner_group = format!("{}:{}", subvolume.owner, subvolume.group);

        if self.subvolume_exists(&subvolume.path).await? {
            self.emit_info("    Subvolume already exists, validating...");
        } else {
            // Create parent directory.
            //
            // Derived from the subvolume component-wise, not by string
            // surgery: `"/data".rsplit_once('/')` yields an *empty* parent,
            // and `sudo mkdir -p ''` is a command this backend has no business
            // emitting. `NormPath::parent()` answers `None` there instead —
            // and correctly so, since the parent of a depth-1 subvolume is the
            // filesystem root, which always exists and never needs creating.
            //
            // The parent is a directory no `deploy.json` declares, so it is
            // evaluated as a *derived* path: authorised by the allow entry on
            // the subvolume itself, still refused by any block covering it.
            // See `permit_derived`.
            if let Some(parent) = subvolume_norm.parent() {
                self.permit_derived(&parent, Operation::Mutate)?;
                let parent = parent.to_string();
                let mkdir_cmd = MKDIR
                    .cmd()
                    .push_literal(frag!("-p"))
                    .arg(&parent)
                    .map_err(quote_err)?;
                let out = self
                    .runner
                    .run_remote(&self.host, &self.user, &mkdir_cmd)
                    .await
                    .map_err(|e| {
                        FsError::btrfs_op(
                            format!("Failed to create parent dir for {}", subvolume.path),
                            e,
                        )
                    })?;
                if out.exit_code != 0 {
                    return Err(FsError::Btrfs(format!(
                        "Failed to create parent dir for {}: exit {}\nstderr: {}",
                        subvolume.path, out.exit_code, out.stderr
                    )));
                }
            }

            // Create subvolume
            self.emit_info("    Creating subvolume...");
            let out = self
                .runner
                .run_remote(
                    &self.host,
                    &self.user,
                    &BTRFS_SUBVOLUME_CREATE
                        .cmd()
                        .arg(&subvolume.path)
                        .map_err(quote_err)?,
                )
                .await
                .map_err(|e| {
                    FsError::btrfs_op(format!("Failed to create subvolume {}", subvolume.path), e)
                })?;
            if out.exit_code != 0 {
                return Err(FsError::Btrfs(format!(
                    "Failed to create subvolume {}: exit {}\nstderr: {}",
                    subvolume.path, out.exit_code, out.stderr
                )));
            }
            self.emit_info("    Subvolume created");

            // Set ownership
            let out = self
                .runner
                .run_remote(
                    &self.host,
                    &self.user,
                    &CHOWN
                        .cmd()
                        .arg(&owner_group)
                        .map_err(quote_err)?
                        .arg(&subvolume.path)
                        .map_err(quote_err)?,
                )
                .await
                .map_err(|e| {
                    FsError::btrfs_op(format!("chown failed for {}", subvolume.path), e)
                })?;
            if out.exit_code != 0 {
                return Err(FsError::Btrfs(format!(
                    "chown failed for {}: exit {}\nstderr: {}",
                    subvolume.path, out.exit_code, out.stderr
                )));
            }
            self.emit_info(&format!(
                "    Ownership set: {}:{}",
                subvolume.owner, subvolume.group
            ));
        }

        // Fix 5: Always create .snapshots/ directory regardless of whether the subvolume
        // was just created or already existed, so that snapshot() never fails on
        // pre-existing subvolumes that were added to config after initial deploy.
        let snapshots_dir = format!("{}/.snapshots", subvolume.path);
        let out = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &MKDIR
                    .cmd()
                    .push_literal(frag!("-p"))
                    .arg(&snapshots_dir)
                    .map_err(quote_err)?,
            )
            .await
            .map_err(|e| {
                FsError::btrfs_op(
                    format!("mkdir -p .snapshots failed for {}", subvolume.path),
                    e,
                )
            })?;
        if out.exit_code != 0 {
            return Err(FsError::Btrfs(format!(
                "mkdir -p .snapshots failed for {}: exit {}\nstderr: {}",
                subvolume.path, out.exit_code, out.stderr
            )));
        }
        let out = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &CHOWN
                    .cmd()
                    .arg(&owner_group)
                    .map_err(quote_err)?
                    .arg(&snapshots_dir)
                    .map_err(quote_err)?,
            )
            .await
            .map_err(|e| {
                FsError::btrfs_op(format!("chown .snapshots failed for {}", subvolume.path), e)
            })?;
        if out.exit_code != 0 {
            return Err(FsError::Btrfs(format!(
                "chown .snapshots failed for {}: exit {}\nstderr: {}",
                subvolume.path, out.exit_code, out.stderr
            )));
        }

        self.validate_subvolume(subvolume).await?;
        self.emit_info("    Validated");
        Ok(())
    }

    async fn validate_subvolume(&self, subvolume: &SubvolumeConfig) -> Result<(), FsError> {
        if !self.subvolume_exists(&subvolume.path).await? {
            return Err(FsError::Btrfs(format!(
                "Subvolume {} does not exist after creation!",
                subvolume.path
            )));
        }

        // Use `--printf` instead of `-c` so GNU stat emits a literal tab rather
        // than the two-character sequence `\t` that `-c` would produce when the
        // format string is passed through the shell.  No trailing newline is
        // added by `--printf`, so `.trim()` is still required.
        let stat_cmd = cmd("stat")?
            .push_literal(frag!("--printf '%U\\t%G'"))
            .arg(&subvolume.path)
            .map_err(quote_err)?
            .push_literal(frag!("2>/dev/null"));
        if let Ok(stat_out) = self
            .runner
            .run_remote(&self.host, &self.user, &stat_cmd)
            .await
            && stat_out.exit_code == 0
        {
            let parts: Vec<&str> = stat_out.stdout.trim().split('\t').collect();
            if parts.len() == 2 {
                if parts[0] != subvolume.owner {
                    self.emit_warn(&format!(
                        "    Owner mismatch: {} (config: {})",
                        parts[0], subvolume.owner
                    ));
                }
                if parts[1] != subvolume.group {
                    self.emit_warn(&format!(
                        "    Group mismatch: {} (config: {})",
                        parts[1], subvolume.group
                    ));
                }
            }
        }

        Ok(())
    }

    /// List snapshots under `{subvolume_path}/.snapshots/` that match `prefix-`,
    /// **oldest first** — which is what [`StorageManager::cleanup`] slices off
    /// the front of.
    ///
    /// Ordering is on the embedded `%Y%m%dT%H%M%S` timestamp alone, extracted
    /// by [`snapshot_timestamp`], never on the whole name. A name is
    /// `{prefix}-{build_id}-{timestamp}` (see [`StorageManager::snapshot`]), so
    /// the caller-supplied `build_id` sits *left* of the timestamp and a
    /// whole-string sort is dominated by it: with git SHAs as build ids,
    /// `deploy-aa1-20241231T235959` sorts before `deploy-zz9-20240101T000000`,
    /// and `keep = 1` destroys the newest snapshot while retaining the
    /// year-old one. Sorting on the timestamp is what makes the order
    /// chronological, and it stays immune to mtime perturbation by backup
    /// tools the way the original `ls -1t` was not.
    ///
    /// A name whose trailing field is not a timestamp cannot be placed in time
    /// at all, so it sorts **last**, with the full name breaking ties so the
    /// order is total. Sorting it last is a *display* decision only: it is
    /// still returned, so `list_snapshots_for_prefix` reports it, but
    /// [`StorageManager::cleanup`] takes it out of the retention window
    /// entirely — it is neither deleted nor counted toward `keep`. Sorting
    /// alone was not enough (F3): placed at the newest end it *occupied* a
    /// `keep` slot, so `.snapshots/` holding `deploy-handmade` plus three
    /// stamped snapshots with `keep = 1` retained the un-datable name and
    /// destroyed the newest genuine snapshot.
    ///
    /// Only direct entries of `{subvolume}/.snapshots` are returned. `btrfs
    /// subvolume list -o` reports descendants at *any* depth, and the reported
    /// path used to be flattened to its basename and re-prefixed as
    /// `{subvolume}/.snapshots/{name}` — so a subvolume nested one level
    /// deeper whose basename carried the prefix was mapped to a path at the
    /// wrong depth: a duplicate entry and a cleanup failure on a path that
    /// does not exist (F5).
    ///
    /// Fix 2: replaced `ls -1t` (mtime-based) with `btrfs subvolume list -o` + Rust sort.
    /// Fix 3: prefix filtering is done entirely in Rust to avoid regex metacharacter injection.
    async fn list_snapshots(
        &self,
        subvolume_path: &str,
        prefix: &str,
    ) -> Result<Vec<String>, FsError> {
        let snapshots_dir = format!("{subvolume_path}/.snapshots");

        // `btrfs subvolume list -o <parent>` lists only direct children of <parent>.
        // `--sort=gen` orders by btree generation (creation order), but we rely on our
        // embedded timestamp for a stable sort that survives any generation re-numbering.
        let list_cmd = BTRFS_SUBVOLUME_LIST
            .cmd()
            .push_literal(frag!("-o"))
            .arg(&snapshots_dir)
            .map_err(quote_err)?
            .push_literal(frag!("2>/dev/null"));

        let output = match self
            .runner
            .run_remote(&self.host, &self.user, &list_cmd)
            .await
        {
            Ok(o) => o.stdout,
            // A non-zero remote exit typically means "no .snapshots dir / no snapshots".
            Err(SshError::RemoteExit { .. }) => return Ok(Vec::new()),
            // Infrastructure failures must propagate so cleanup is not silently skipped.
            Err(e) => return Err(FsError::Ssh(e)),
        };

        // Each line from `btrfs subvolume list` looks like:
        //   ID 258 gen 42 top level 256 path .snapshots/deploy-abc-20240101T000000
        // We only care about the trailing path component (the snapshot name).
        let expected_prefix = format!("{prefix}-");

        // Fix 3: collect snapshot names and filter with starts_with in Rust —
        // no shell regex involved, so prefix metacharacters have no effect.
        let mut names: Vec<String> = output
            .lines()
            .filter_map(|line| {
                // The row comes off `lines()` with its line ending already
                // gone, and is not trimmed further: the path field is last on
                // the row and runs to end-of-line, so trimming the line
                // renames a subvolume that legitimately ends in whitespace.
                // These names become delete targets in `cleanup`. See
                // [`crate::line`].
                //
                // `btrfs subvolume list` output format:
                //   ID 258 gen 42 top level 256 path some/path with spaces
                // We split on the literal token " path " (with surrounding spaces) and
                // take everything after it.  This correctly handles subvolume paths that
                // contain spaces, unlike split_whitespace().last() which would only return
                // the last space-delimited word.
                //
                // Fix #157 R1#9: replace split_whitespace().last() with split_once(" path ")
                // The extracted path is taken verbatim — a `.trim()` here
                // would eat exactly the trailing whitespace the row preserved,
                // and `btrfs` emits exactly one space after `path`, so there is
                // no leading whitespace to strip.
                let reported = line.split_once(" path ").map(|(_, p)| p)?;
                // F5: keep only entries that are *directly* inside
                // `.snapshots`. `-o` reports descendants at any depth, and the
                // reported path is relative to the btrfs mount point, so the
                // only reliable test is that the component before the name is
                // `.snapshots`. Taking the basename unconditionally mapped a
                // deeper subvolume (`…/.snapshots/deploy-x/nested-deploy-y`)
                // onto `{subvolume}/.snapshots/nested-deploy-y`, a path that
                // does not exist. A reported path with no `/` at all is
                // already a direct entry (the mount point *is* the snapshots
                // directory), so it is kept as-is.
                let name = match reported.rsplit_once('/') {
                    Some((parent, name))
                        if parent == ".snapshots" || parent.ends_with("/.snapshots") =>
                    {
                        name
                    }
                    Some(_) => return None,
                    None => reported,
                };
                if name.starts_with(&expected_prefix) {
                    Some(name.to_string())
                } else {
                    None
                }
            })
            .collect();

        // Oldest first, on the timestamp alone — see this method's docs for
        // why the whole name is the wrong key. A name with no usable timestamp
        // sorts last (`None` is greater than every `Some`); `cleanup` excludes
        // it from the retention window outright rather than relying on this
        // position, which would otherwise spend a `keep` slot on it.
        names.sort_by(|a, b| {
            let (ta, tb) = (snapshot_timestamp(a), snapshot_timestamp(b));
            (ta.is_none(), ta)
                .cmp(&(tb.is_none(), tb))
                .then_with(|| a.cmp(b))
        });

        Ok(names
            .into_iter()
            .map(|name| format!("{snapshots_dir}/{name}"))
            .collect())
    }

    /// Delete all btrfs subvolumes rooted at `root_path`, deepest-first, then delete root.
    ///
    /// Fix 4: enumerates nested subvolumes with `btrfs subvolume list -o`, sorts by
    /// descending path depth (children before parents), propagates errors instead of
    /// swallowing them with `|| true`.
    ///
    /// Fix #93: queries the btrfs filesystem mount point via `findmnt` so that
    /// `reconstruct_abs_path` strips the correct prefix even when btrfs is mounted at
    /// a path other than `/`.
    async fn delete_subvolume_tree(&self, root_path: &str) -> Result<(), FsError> {
        self.delete_subvolume_tree_in_scope(root_path, None).await
    }

    /// [`delete_subvolume_tree`](Self::delete_subvolume_tree) with the
    /// rollback swap's derived authority ([`SwapScope`]) applied.
    ///
    /// `scope` is `Some` only for the two artifacts a rollback creates from a
    /// subvolume it was already permitted to destroy. Every path it covers —
    /// the artifact and the nested subvolumes underneath it — is evaluated
    /// through [`permit_derived`](Self::permit_derived) instead of the plain
    /// allow-list check, so the swap can clean up after itself without the
    /// allow entry being widened to the whole parent directory. Anything
    /// outside `scope`, and every call with `scope = None`, is unchanged.
    async fn delete_subvolume_tree_in_scope(
        &self,
        root_path: &str,
        scope: Option<&SwapScope>,
    ) -> Result<(), FsError> {
        // `btrfs subvolume delete` is irreversible; evaluate `Operation::Destroy`
        // before a single command — including the `findmnt` probe — is emitted.
        // Construction of a `SnapshotId` only ever asked `Operation::Read`, and
        // reads are broad, so without this the guard never ran on this path for
        // the operation actually about to happen.
        self.permit_delete(root_path, scope)?;

        // Fix #93: determine the actual mount point of the btrfs filesystem containing
        // root_path, so that rel_paths from `btrfs subvolume list` can be correctly
        // resolved to absolute paths.
        //
        // Theme 3.5 fix: distinguish a genuine "not a mountpoint" (RemoteExit) from
        // an SSH/transport failure (Connection, Signaled, Spawn, Timeout, Quote).
        // An infrastructure error must NOT be silently coerced to an empty mount point
        // because that would cause reconstruct_abs_path to operate on the wrong path,
        // potentially deleting the wrong subvolume.
        let findmnt_cmd = cmd("findmnt")?
            .push_literal(frag!("-n -o TARGET --target"))
            .arg(root_path)
            .map_err(quote_err)?
            .push_literal(frag!("2>/dev/null"));
        let mount_point = match self
            .runner
            .run_remote(&self.host, &self.user, &findmnt_cmd)
            .await
        {
            // `.trim()` on purpose, and it is not the row case. This is
            // whole-command stdout, not a row, and the transport has already
            // taken the line ending off it (see [`crate::line`]) — what is
            // left is a deliberate belt-and-braces normalisation of a value
            // that is only ever used in the prefix comparisons below.
            //
            // A mount point whose last component ends in whitespace is
            // therefore still truncated here — but unlike the listing rows, it
            // fails *closed*: `try_reconstruct_abs_path` compares
            // component-wise, a truncated mount point makes `root_rel` start
            // with a stray component, no listed row matches it, and each row
            // becomes a recorded `cannot reconstruct absolute path` failure
            // rather than a delete of anything. Nothing derived from this value
            // is ever a delete target on its own.
            Ok(out) => out.stdout.trim().to_string(),
            // A non-zero remote exit means "path is not a mountpoint" → use empty
            // string so reconstruct_abs_path falls back to the / mount-point logic.
            Err(SshError::RemoteExit { .. }) => String::new(),
            // Infrastructure failures must propagate — a connection drop here must
            // not silently turn into a wrong-path delete.
            Err(e) => return Err(FsError::Ssh(e)),
        };

        // List all subvolumes nested under root_path.
        //
        // Theme 3.5 fix: an infrastructure error here must NOT be swallowed into an
        // empty string — that would silently skip nested-subvolume deletes and cause
        // the root `btrfs subvolume delete` to fail with ENOTEMPTY, or worse skip
        // all nested deletes on a broken/unreachable host.
        let list_cmd = BTRFS_SUBVOLUME_LIST
            .cmd()
            .push_literal(frag!("-o"))
            .arg(root_path)
            .map_err(quote_err)?
            .push_literal(frag!("2>/dev/null"));
        let list_output = match self
            .runner
            .run_remote(&self.host, &self.user, &list_cmd)
            .await
        {
            Ok(out) => out.stdout,
            // A non-zero remote exit means "no nested subvolumes" → empty output,
            // same as list_snapshots.
            Err(SshError::RemoteExit { .. }) => String::new(),
            // Infrastructure failures must propagate so nested-subvolume cleanup
            // is not silently skipped.
            Err(e) => return Err(FsError::Ssh(e)),
        };

        // Collect nested subvolume paths (relative to the filesystem root).
        // Use split_once(" path ") instead of split_whitespace().last() so that subvolume
        // paths containing spaces are captured in full (Fix #157 R1#9).
        //
        // The path is taken verbatim — `lines()` removes the line ending and
        // nothing else, and no further trim is applied. A `.trim()` here
        // truncates a nested subvolume whose name ends in whitespace to a
        // *different* sibling's name, so the sweep deletes that sibling twice
        // and never deletes the real one, leaving the root delete to fail with
        // ENOTEMPTY. See [`crate::line`].
        let mut nested: Vec<String> = list_output
            .lines()
            .filter_map(|line| {
                let token = line.split_once(" path ").map(|(_, p)| p)?;
                if token.is_empty() {
                    None
                } else {
                    Some(token.to_string())
                }
            })
            .collect();

        // Sort by descending component count (depth) so children are deleted before
        // their parents, as btrfs requires.  Using path length as the sort key is
        // incorrect: a shallow subvol with a long name (e.g. "data/myapp.old/a-very-long-name",
        // depth 3) sorts before a deeper one (e.g. "data/myapp.old/x/y", depth 4) when the
        // long name exceeds the deeper path in raw byte length, causing a non-empty-parent
        // delete to fail.  Component count is the correct proxy for depth.
        nested.sort_by_key(|b| std::cmp::Reverse(b.split('/').count()));

        // One `FsFailure` per subvolume, not a list of bare paths: which
        // subvolume failed was recorded, but *why* went only to the observer,
        // so a caller holding the `Err` could not tell a busy subvolume from a
        // node that dropped mid-sweep. The cause now travels with the path.
        let mut failures: Vec<FsFailure> = Vec::new();

        for rel_path in &nested {
            // DS-3: use the fallible wrapper so a prefix-mismatch returns Err
            // rather than deleting a wrong path derived from only the last component.
            let abs_path = match try_reconstruct_abs_path(root_path, rel_path, &mount_point) {
                Ok(p) => p,
                Err(e) => {
                    self.emit_warn(&format!("  {e}"));
                    failures.push(FsFailure::new(
                        format!("path reconstruction failed for {rel_path}"),
                        e,
                    ));
                    continue;
                }
            };
            // Each reconstructed nested path is a delete target in its own
            // right; a denial is a recorded failure, never a silent skip.
            if let Err(e) = self.permit_delete(&abs_path, scope) {
                self.emit_warn(&format!(
                    "  Refused to delete nested subvolume {abs_path}: {e}"
                ));
                failures.push(FsFailure::new(abs_path.clone(), e));
                continue;
            }
            let del_cmd = BTRFS_SUBVOLUME_DELETE
                .cmd()
                .arg(&abs_path)
                .map_err(quote_err)?;
            match self
                .runner
                .run_remote(&self.host, &self.user, &del_cmd)
                .await
            {
                Ok(out) if out.exit_code == 0 => {}
                Ok(out) => {
                    self.emit_warn(&format!(
                        "  Failed to delete nested subvolume {abs_path}: exit {}\nstderr: {}",
                        out.exit_code, out.stderr
                    ));
                    failures.push(FsFailure::new(
                        abs_path.clone(),
                        FsCause::Exit {
                            code: out.exit_code,
                            stderr: out.stderr.clone(),
                        },
                    ));
                }
                Err(e) => {
                    self.emit_warn(&format!(
                        "  Failed to delete nested subvolume {abs_path}: {e}"
                    ));
                    failures.push(FsFailure::new(abs_path.clone(), e));
                }
            }
        }

        // Delete the root subvolume itself.
        let del_root_cmd = BTRFS_SUBVOLUME_DELETE
            .cmd()
            .arg(root_path)
            .map_err(quote_err)?;
        match self
            .runner
            .run_remote(&self.host, &self.user, &del_root_cmd)
            .await
        {
            Ok(out) if out.exit_code == 0 => {}
            Ok(out) => {
                self.emit_warn(&format!(
                    "  Failed to delete subvolume {root_path}: exit {}\nstderr: {}",
                    out.exit_code, out.stderr
                ));
                failures.push(FsFailure::new(
                    root_path.to_string(),
                    FsCause::Exit {
                        code: out.exit_code,
                        stderr: out.stderr.clone(),
                    },
                ));
            }
            Err(e) => {
                self.emit_warn(&format!("  Failed to delete subvolume {root_path}: {e}"));
                failures.push(FsFailure::new(root_path.to_string(), e));
            }
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(FsError::BtrfsMulti {
                summary: "Failed to delete subvolume(s)".to_string(),
                failures,
            })
        }
    }

    /// Atomically roll back a single subvolume to a given snapshot.
    ///
    /// THE ROLLBACK STEP ORDER IS SAFETY-CRITICAL — DO NOT REORDER.
    ///
    /// Fix 1: The rollback is now a single atomic rename over the live path:
    ///   1. Refuse if a stale staging path (`.old` or `.new-*`) already exists.
    ///   2. Create a writable snapshot at `{live}.new-{nonce}` from the read-only snapshot.
    ///   3. Move current live subvolume to `.old`  (`mv live → .old`).
    ///   4. Atomically rename staging over the (now-vacated) live path (`mv .new-{nonce} → live`).
    ///   5. Delete the old (formerly-live) subvolume tree after the swap succeeds.
    async fn rollback_one(&self, snapshot: &SnapshotId) -> Result<(), FsError> {
        // The `rsplitn(2, "/.snapshots/")` split that used to happen here now
        // happens once, in `SnapshotId::parse`, under the path guard — same
        // `rsplitn`, same error text (fix #150's ambiguity note lives there
        // now). By the time an id reaches this method it is already
        // well-formed and its subvolume is already guard-evaluated.
        //
        // Construction only asked `Operation::Read` ("may this be named?").
        // The swap below moves the live subvolume aside and then deletes it, so
        // this is `Operation::Destroy` — the class default-deny and the
        // hardcoded blocks key on. The check is made HERE, before the
        // first command of the sequence, so that when the guard permits, the
        // emitted sequence is byte-for-byte the one the goldens pin, and when
        // it denies, not one command reaches the host.
        //
        // The returned token is deliberately unused: every path in the
        // sequence below is rebuilt from `owner()` and `name()` exactly as it
        // was before, so the emitted bytes do not change. Going through
        // `token_for` is what performs the evaluation, and it is the same
        // route every other mutating site in this crate takes.
        snapshot.token_for(&self.guard, Operation::Destroy)?;

        let subvolume_path = snapshot.owner().to_string();
        let subvolume_path = subvolume_path.as_str();
        let snapshot_name = snapshot.name();
        self.emit_step(&format!("Rolling back {subvolume_path} to snapshot..."));

        let old_path = format!("{subvolume_path}.old");
        let new_glob = format!("{subvolume_path}.new-*");

        // Generate a short nonce from the current timestamp to make the staging name unique.
        let nonce = self.staging_nonce();
        let staging_path = format!("{subvolume_path}.new-{nonce}");

        // The swap's two artifacts are *siblings* of the subvolume, so an
        // allow entry on the subvolume alone does not cover them and every
        // cleanup branch below would be refused by the guard — leaving the
        // `.old` artifact on disk and wedging every later rollback of this
        // subvolume on the stale-artifact check below. `SwapScope` carries the
        // authority the `token_for(Destroy)` at the top of this method already
        // established, and re-derives each artifact from the subvolume
        // component-wise so it can only ever name these two. See `SwapScope`.
        let live_norm = NormPath::parse(subvolume_path)?;
        let old_norm = NormPath::parse(&old_path)?;
        let staging_norm = NormPath::parse(&staging_path)?;
        let staging_scope = SwapScope::for_artifact(&live_norm, &staging_norm);
        let old_scope = SwapScope::for_artifact(&live_norm, &old_norm);

        // F2: the artifacts are *created* by steps 1 and 2 — `btrfs subvolume
        // snapshot … {live}.new-{nonce}` and `mv {live} {live}.old` both write
        // into the sibling slot. Until now the guard only ever saw them on the
        // *delete* path (`permit_delete`, step 4), which is non-fatal: a block
        // covering `.old` was consulted for the first time after the `mv` had
        // already written into the blocked subtree, the denial was warned, and
        // the artifact was left permanently undeletable by this tool — wedging
        // every later rollback on the stale-artifact check below. That is the
        // exact wedge `SwapScope` exists to prevent, reintroduced through the
        // block path.
        //
        // So both artifact paths are evaluated for `Operation::Mutate` HERE,
        // before the first command of any kind: a denial costs zero commands,
        // as at every other guard site in this file. `permit_derived` is the
        // right evaluator — these names cannot be written as guard entries, so
        // default-deny is lifted, but a configured block still refuses.
        self.permit_derived(&old_norm, Operation::Mutate)?;
        self.permit_derived(&staging_norm, Operation::Mutate)?;

        // --- Fix 1: stale staging guard ---
        //
        // F1: probed with `find`, not `btrfs subvolume show`. `show` answers
        // "is this a subvolume?", and reports **absent** for a plain directory
        // or file — so an operator's `/data/myapp.old` archive directory read
        // as "clear", step 2's POSIX `mv` moved the live subvolume *inside* it
        // (`/data/myapp.old/myapp`), and step 4 then walked that directory and
        // deleted every subvolume under it, the operator's included.
        // `SwapScope` is shape-only by design, so its "this is the artifact we
        // just created" guarantee rests entirely on this check; it therefore
        // has to be entry-type-agnostic, exactly like the `.new-*` sibling
        // below.
        if self.glob_exists(&old_path).await? {
            return Err(FsError::Btrfs(format!(
                "Stale rollback artifact exists at {old_path}; \
                 investigate and remove it before retrying rollback"
            )));
        }

        if self.glob_exists(&new_glob).await? {
            return Err(FsError::Btrfs(format!(
                "Stale rollback staging path matching {new_glob} exists; \
                 investigate and remove it before retrying rollback"
            )));
        }

        // The snapshot is read-only; after we move the live subvolume it will be under
        // {live}.old/.snapshots/{name}.  We need its path relative to where it lives *now*
        // to create the writable snapshot.
        let snapshot_full_path = format!("{subvolume_path}/.snapshots/{snapshot_name}");

        // Step 1: Create writable snapshot at staging path.
        let out = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &BTRFS_SUBVOLUME_SNAPSHOT
                    .cmd()
                    .arg(&snapshot_full_path)
                    .map_err(quote_err)?
                    .arg(&staging_path)
                    .map_err(quote_err)?,
            )
            .await
            .map_err(|e| FsError::btrfs_op("Rollback step-1 failed", e))?;
        if out.exit_code != 0 {
            return Err(FsError::Btrfs(format!(
                "Rollback step-1 failed (exit {}): {}",
                out.exit_code, out.stderr
            )));
        }

        // Step 2: Move current live subvolume out of the way to .old.
        //
        // We must do this before the atomic rename so the live slot is vacated;
        // the rename below then fills it in one operation.
        //
        // Fix #94: if step 2 fails the staging subvolume is left on disk; clean it
        // up proactively so the next retry can proceed without hitting the stale
        // .new-* guard.
        let step2_result = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &MV.cmd()
                    .arg(subvolume_path)
                    .map_err(quote_err)?
                    .arg(&old_path)
                    .map_err(quote_err)?,
            )
            .await;

        let step2_ok = matches!(&step2_result, Ok(out) if out.exit_code == 0);

        if !step2_ok {
            // The step's own cause, kept typed. The summary below is operator
            // guidance — what state the node is in and whether a retry is
            // safe — and the causes ride under it as structured items rather
            // than being spliced into the sentence.
            let step2_failure = FsFailure::new("Rollback step-2", step_cause(step2_result));
            // Attempt to remove the staging subvolume we created in step 1.
            if let Err(cleanup_err) = self
                .delete_subvolume_tree_in_scope(&staging_path, staging_scope.as_ref())
                .await
            {
                return Err(FsError::BtrfsMulti {
                    summary: format!(
                        "Rollback step-2 failed; \
                         also failed to clean up staging subvolume at {staging_path}"
                    ),
                    failures: vec![
                        step2_failure,
                        FsFailure::new(format!("staging cleanup at {staging_path}"), cleanup_err),
                    ],
                });
            }
            return Err(FsError::BtrfsMulti {
                summary: format!(
                    "Rollback step-2 failed; \
                     staging subvolume {staging_path} has been cleaned up — safe to retry"
                ),
                failures: vec![step2_failure],
            });
        }

        // Step 3: Atomic rename of staging path over the (now-vacated) live path.
        // On btrfs a rename within the same filesystem is atomic.
        //
        // Fix #73: if step 3 fails, live is gone (it was moved to .old in step 2).
        // Attempt to undo step 2 by moving .old back to live so the service can
        // resume; this leaves a clear recoverable state instead of permanent downtime.
        let step3_result = self
            .runner
            .run_remote(
                &self.host,
                &self.user,
                &MV.cmd()
                    .arg(&staging_path)
                    .map_err(quote_err)?
                    .arg(subvolume_path)
                    .map_err(quote_err)?,
            )
            .await;

        let step3_ok = matches!(&step3_result, Ok(out) if out.exit_code == 0);

        if !step3_ok {
            let step3_failure = FsFailure::new("Rollback step-3", step_cause(step3_result));
            // Attempt to restore: mv .old → live
            let restore_result = self
                .runner
                .run_remote(
                    &self.host,
                    &self.user,
                    &MV.cmd()
                        .arg(&old_path)
                        .map_err(quote_err)?
                        .arg(subvolume_path)
                        .map_err(quote_err)?,
                )
                .await;

            let restore_ok = matches!(&restore_result, Ok(out) if out.exit_code == 0);

            if !restore_ok {
                return Err(FsError::BtrfsMulti {
                    summary: format!(
                        "Rollback step-3 failed; \
                         recovery (mv {old_path} → {subvolume_path}) also failed. \
                         Service is DOWN. Live slot is vacant; staging subvolume is at \
                         {staging_path}. Manual intervention required."
                    ),
                    failures: vec![
                        step3_failure,
                        FsFailure::new(
                            format!("recovery mv {old_path} → {subvolume_path}"),
                            step_cause(restore_result),
                        ),
                    ],
                });
            }
            // Service has been restored (live ← .old).  Best-effort: clean up the
            // staging subvolume so that the stale-.new-* guard does not block the
            // next retry.  Mirror the step-2 cleanup strategy: fold any cleanup
            // failure into the returned error rather than masking it.
            let mut failures = vec![step3_failure];
            let staging_cleanup_note = match self
                .delete_subvolume_tree_in_scope(&staging_path, staging_scope.as_ref())
                .await
            {
                Ok(()) => {
                    format!("Staging subvolume at {staging_path} was cleaned up — safe to retry.")
                }
                Err(cleanup_err) => {
                    // The cleanup failure becomes an item of its own rather
                    // than being spliced into the note: the operator still
                    // reads "remove it manually", and a caller can still see
                    // *why* the cleanup could not do it.
                    failures.push(FsFailure::new(
                        format!("staging cleanup at {staging_path}"),
                        cleanup_err,
                    ));
                    format!(
                        "Staging subvolume at {staging_path} could NOT be cleaned up \
                         — remove it manually before retrying rollback."
                    )
                }
            };
            return Err(FsError::BtrfsMulti {
                summary: format!(
                    "Rollback step-3 failed; \
                     the original live subvolume has been restored from {old_path} — \
                     service is running again. {staging_cleanup_note}"
                ),
                failures,
            });
        }

        self.emit_info(&format!("  Rolled back to {snapshot}"));

        // Step 4: Clean up the old subvolume tree (non-fatal — log but don't fail rollback).
        if let Err(e) = self
            .delete_subvolume_tree_in_scope(&old_path, old_scope.as_ref())
            .await
        {
            self.emit_warn(&format!(
                "  Rollback succeeded but cleanup of {old_path} failed: {e}"
            ));
        }

        Ok(())
    }
}

/// Read-only enumeration: the [`BtrfsExtras`] half of this backend, and what
/// [`FsBase::as_btrfs`] narrows to.
///
/// See [`crate::fs::btrfs_extras`] for the result types, the parsers, and the
/// capability-honesty notes (no per-subvolume space accounting without
/// qgroups, no auto-enabling qgroups, no ZFS-clone-origin reading of `Parent
/// UUID`). The trait is deliberately narrower than `ZfsExtras` — btrfs has no
/// user properties and no holds, so it declares no `get_properties` or
/// `list_holds` rather than stubbing them out with `NotSupported`.
///
/// These were inherent methods on [`BtrfsManager`] until `BtrfsExtras` grew a
/// method surface; the bodies and the commands they emit are unchanged.
#[async_trait]
impl BtrfsExtras for BtrfsManager {
    /// `btrfs filesystem show --raw` — every btrfs filesystem the node
    /// knows about.
    ///
    /// Takes no path argument, so there is nothing here for the path guard
    /// to evaluate; every filesystem the command reports is returned.
    ///
    /// Emitted **with** `sudo`. Unprivileged, `btrfs filesystem show --raw`
    /// exits **0 and prints nothing**: it enumerates by scanning block
    /// devices, and a caller that cannot open `/dev/vdc` simply finds no
    /// filesystems rather than reporting an error. An exit code is therefore
    /// not evidence that this command worked — only non-empty output is.
    /// Measured on kernel 6.8.0-137-generic / btrfs-progs v6.6.3; see
    /// `docs/filesystem-privileges.md` §1.1 and the VM integration test that
    /// pins the split (`hlctrl-deploy/tests/integration/fs_privileges.rs`).
    ///
    /// `filesystem usage` below is the genuine unprivileged case and keeps
    /// its plain invocation — it reads a mounted filesystem through a path,
    /// not by scanning devices.
    async fn filesystem_show(&self) -> Result<FilesystemShow, FsError> {
        let show_cmd = BTRFS_FILESYSTEM_SHOW.cmd();
        let out = self
            .runner
            .run_remote(&self.host, &self.user, &show_cmd)
            .await
            .map_err(|e| read_err(e, "Failed to run btrfs filesystem show"))?;
        if out.exit_code != 0 {
            return Err(FsError::Btrfs(format!(
                "btrfs filesystem show --raw failed: exit {}\nstderr: {}",
                out.exit_code, out.stderr
            )));
        }
        Ok(btrfs_extras::parse_filesystem_show(&out.stdout))
    }

    /// `btrfs filesystem usage --raw <mount>` — whole-filesystem space
    /// accounting for the filesystem mounted at `mount`.
    ///
    /// `mount` is guard-evaluated under [`Operation::Enumerate`] before the
    /// command runs; a denied mount is skipped (`Ok(None)`), never an error.
    /// This is filesystem-level usage, a different thing from
    /// per-subvolume usage — see [`crate::fs::btrfs_extras`]'s module docs.
    ///
    /// Emitted **without** `sudo`, for the same measured reason as
    /// [`BtrfsExtras::filesystem_show`]. The two *subvolume* commands below
    /// keep theirs: their ioctls do require elevation.
    async fn filesystem_usage(&self, mount: &str) -> Result<Option<FilesystemUsage>, FsError> {
        let mount_norm = NormPath::parse(mount)?;
        if !self.guard.permits_path(&mount_norm, Operation::Enumerate)? {
            return Ok(None);
        }

        let usage_cmd = cmd("btrfs")?
            .push_literal(frag!("filesystem usage --raw"))
            .arg(mount)
            .map_err(quote_err)?;
        let out = self
            .runner
            .run_remote(&self.host, &self.user, &usage_cmd)
            .await
            .map_err(|e| read_err(e, &format!("Failed to get filesystem usage for {mount}")))?;
        if out.exit_code != 0 {
            return Err(FsError::Btrfs(format!(
                "btrfs filesystem usage --raw {mount} failed: exit {}\nstderr: {}",
                out.exit_code, out.stderr
            )));
        }
        Ok(Some(btrfs_extras::parse_filesystem_usage(&out.stdout)))
    }

    /// `btrfs subvolume list -o <mount>` — direct children of `mount`.
    ///
    /// `mount` itself is guard-evaluated first; if it is denied, no command
    /// is run and an empty, fully-hidden [`SubvolumeList`] is returned. Each
    /// listed entry's reconstructed absolute path is then guard-evaluated
    /// individually under [`Operation::Enumerate`] — a denied entry is
    /// dropped from the result and counted in [`SubvolumeList::hidden`],
    /// never surfaced as an error for the whole listing. Per-subvolume
    /// `used`/`avail` are always `None`; see the module docs on qgroups.
    async fn list_subvolumes(&self, mount: &str) -> Result<SubvolumeList, FsError> {
        let mount_norm = NormPath::parse(mount)?;
        let mut filter = self.guard.enumeration();
        if !filter.admit(Target::Path(&mount_norm)) {
            return Ok(SubvolumeList {
                entries: Vec::new(),
                hidden: filter.hidden(),
            });
        }

        let list_cmd = BTRFS_SUBVOLUME_LIST
            .cmd()
            .push_literal(frag!("-o"))
            .arg(mount)
            .map_err(quote_err)?;
        let out = self
            .runner
            .run_remote(&self.host, &self.user, &list_cmd)
            .await
            .map_err(|e| read_err(e, &format!("Failed to list subvolumes under {mount}")))?;
        if out.exit_code != 0 {
            return Err(FsError::Btrfs(format!(
                "btrfs subvolume list -o {mount} failed: exit {}\nstderr: {}",
                out.exit_code, out.stderr
            )));
        }

        let mount_trimmed = mount.trim_end_matches('/');
        let mut entries = Vec::new();
        for line in out.stdout.lines() {
            let Some(entry) = btrfs_extras::parse_subvolume_list_line(line) else {
                continue;
            };
            let abs = format!("{mount_trimmed}/{}", entry.path);
            let Ok(abs_norm) = NormPath::parse(&abs) else {
                // Not a guard denial — an unparseable reconstructed path —
                // so it is skipped without affecting the guard's hidden
                // count, which is specifically about denied entries.
                continue;
            };
            if filter.admit(Target::Path(&abs_norm)) {
                entries.push(entry);
            }
        }

        Ok(SubvolumeList {
            entries,
            hidden: filter.hidden(),
        })
    }

    /// `btrfs subvolume show <path>` — the key/value block for one
    /// subvolume.
    ///
    /// `path` is guard-evaluated under [`Operation::Enumerate`] before the
    /// command runs; a denied path is skipped (`Ok(None)`), never an error.
    async fn subvolume_show(&self, path: &str) -> Result<Option<SubvolumeInfo>, FsError> {
        let path_norm = NormPath::parse(path)?;
        if !self.guard.permits_path(&path_norm, Operation::Enumerate)? {
            return Ok(None);
        }

        let show_cmd = BTRFS_SUBVOLUME_SHOW.cmd().arg(path).map_err(quote_err)?;
        let out = self
            .runner
            .run_remote(&self.host, &self.user, &show_cmd)
            .await
            .map_err(|e| read_err(e, &format!("Failed to show subvolume {path}")))?;
        if out.exit_code != 0 {
            return Err(FsError::Btrfs(format!(
                "btrfs subvolume show {path} failed: exit {}\nstderr: {}",
                out.exit_code, out.stderr
            )));
        }
        Ok(Some(btrfs_extras::parse_subvolume_show(&out.stdout)))
    }
}

/// The `%Y%m%dT%H%M%S` timestamp a snapshot name ends in, or `None` when the
/// trailing field is not one.
///
/// A snapshot name is `{prefix}-{build_id}-{timestamp}` (built in
/// [`StorageManager::snapshot`]), and the timestamp contains no `-`, so the
/// field after the last `-` is the whole timestamp and nothing else. The
/// shape is checked rather than assumed: only `8` digits, `T`, `6` digits
/// qualifies, so an operator-created subvolume that happens to share the
/// prefix does not get ordered as though its trailing text were a date.
///
/// Returning the field as a `&str` is enough for ordering — the format is
/// fixed-width and big-endian, so a lexicographic compare of two of these
/// *is* a chronological compare, which is the whole reason the naming scheme
/// uses it.
fn snapshot_timestamp(name: &str) -> Option<&str> {
    let (_, stamp) = name.rsplit_once('-')?;
    let bytes = stamp.as_bytes();
    let well_formed = bytes.len() == 15
        && bytes[8] == b'T'
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[9..].iter().all(u8::is_ascii_digit);
    well_formed.then_some(stamp)
}

/// Reconstruct the absolute path for a nested subvolume.
///
/// `btrfs subvolume list -o <root>` reports paths relative to the btrfs **filesystem
/// mount point**, not relative to `/`.  If the filesystem is mounted at `/mnt/ssd`,
/// a nested subvolume at `/mnt/ssd/myapp.old/.snapshots/deploy-abc` is reported as
/// `myapp.old/.snapshots/deploy-abc` (not `mnt/ssd/myapp.old/…`).
///
/// Fix #93: `mount_point` is the result of `findmnt -n -o TARGET --target {root_path}`.
/// We strip it from the *absolute* root path to get the part of `root_path` that is
/// relative to the mount point, then use that stripped component for the prefix match.
///
/// Returns `Err` when `rel_path` does not begin with the expected `root_rel` prefix.
/// DS-3: using only the last path component as a fallback produces a wrong absolute
/// path for nested subvolumes and can cause the wrong subvolume to be deleted.
///
/// Example (filesystem at /mnt/ssd):
///   root_path   = "/mnt/ssd/myapp.old"
///   mount_point = "/mnt/ssd"
///   rel_path    = "myapp.old/.snapshots/deploy-abc"   ← relative to /mnt/ssd
///   result      = Ok("/mnt/ssd/myapp.old/.snapshots/deploy-abc")
///
/// Example (filesystem at /):
///   root_path   = "/data/myapp.old"
///   mount_point = "/"  (or empty)
///   rel_path    = "data/myapp.old/.snapshots/deploy-abc"
///   result      = Ok("/data/myapp.old/.snapshots/deploy-abc")
fn try_reconstruct_abs_path(
    root_path: &str,
    rel_path: &str,
    mount_point: &str,
) -> Result<String, FsError> {
    // Build the path of root relative to the mount point.
    // e.g. root="/mnt/ssd/myapp.old", mount="/mnt/ssd"  →  root_rel="myapp.old"
    //      root="/data/myapp.old",    mount="/"          →  root_rel="data/myapp.old"
    let mount_stripped = mount_point.trim_end_matches('/');
    let root_rel = if mount_stripped.is_empty() || mount_stripped == "/" {
        root_path.trim_start_matches('/')
    } else {
        root_path
            .strip_prefix(mount_stripped)
            .map(|s| s.trim_start_matches('/'))
            .unwrap_or_else(|| root_path.trim_start_matches('/'))
    };

    // Containment is component-wise, never a string prefix.  `strip_prefix` on
    // the raw strings answers "yes" for a *sibling* whose name merely starts
    // with the root's: deleting `/data/myapp.old` (root_rel `data/myapp.old`)
    // would reconstruct the listed row `data/myapp.old2/.snapshots/s` to
    // `/data/myapp.old2/.snapshots/s`, which the guard then approves because it
    // sits in the same allowed subtree — and `btrfs subvolume delete` runs on a
    // subvolume that was never in the requested tree.  This is the `/tank` vs
    // `/tankX` bug that `fs::path` and `fs::guard` exist to eliminate, and it
    // has to be eliminated here too because this function decides what gets
    // deleted, not merely what gets named.
    let root_components: Vec<&str> = root_rel.split('/').filter(|c| !c.is_empty()).collect();
    let rel_components: Vec<&str> = rel_path.split('/').filter(|c| !c.is_empty()).collect();
    if rel_components.len() >= root_components.len()
        && rel_components[..root_components.len()] == root_components[..]
    {
        // rel_path is root_rel or a descendant; prepend mount_point to get the
        // absolute path.
        let mut abs = if mount_stripped.is_empty() || mount_stripped == "/" {
            String::from("/")
        } else {
            format!("{mount_stripped}/")
        };
        abs.push_str(root_rel);
        for component in &rel_components[root_components.len()..] {
            if !abs.ends_with('/') {
                abs.push('/');
            }
            abs.push_str(component);
        }
        return Ok(abs);
    }

    // DS-3 fix: reject rather than guessing from the last path component.
    Err(FsError::Btrfs(format!(
        "cannot reconstruct absolute path for subvolume: \
         rel_path {rel_path:?} does not start with expected prefix {root_rel:?} \
         (root_path={root_path:?}, mount_point={mount_point:?}); \
         skipping to avoid deleting the wrong subvolume"
    )))
}

/// Narrowing for [`BtrfsManager`].
///
/// Written out per-type rather than inherited from a blanket
/// `impl<T: StorageManager> FsBase for T` — that blanket used to exist and
/// made `as_btrfs()` unconditionally `None`, with no way to override it
/// (E0119, and Rust has no stable specialization). See `fs::traits`'s module
/// docs.
///
/// `supports_snapshots()` is left at [`FsBase`]'s default
/// (`as_snapshots().is_some()`, so `true` here), which matches the
/// hardcoded `true` in the [`StorageManager`] impl below.
impl FsBase for BtrfsManager {
    // `FsSnapshots` is referred to by full path rather than imported: the
    // legacy `StorageManager` impl below shares every method name with it,
    // so bringing `FsSnapshots` into this module's scope would make every
    // `mgr.prepare()` / `mgr.snapshot()` call in this file ambiguous
    // (E0034). The bridge in `fs::traits` supplies the impl either way.
    fn as_snapshots(&self) -> Option<&dyn crate::fs::traits::FsSnapshots> {
        Some(self)
    }

    fn as_btrfs(&self) -> Option<&dyn BtrfsExtras> {
        Some(self)
    }
}

#[async_trait]
impl StorageManager for BtrfsManager {
    async fn prepare(&self) -> Result<(), FsError> {
        if self.subvolumes.is_empty() {
            return Ok(());
        }

        // Every declared subvolume is guard-evaluated before the first command
        // is built, so a config naming one subvolume this run may touch and one
        // it may not does not get half-applied: the run is refused with nothing
        // done.
        //
        // Per-subvolume checking (the `permit_subvolume_config` call at the top
        // of `prepare_single_subvolume`) is not enough on its own: with
        // `subvolumes = [/data/app, /data/blocked]` the first is created,
        // `chown`ed and given its `.snapshots` directory on the node, and only
        // then is the second refused — leaving the node mutated behind an
        // `Err`. `DirectoryStorageManager::prepare` was given this treatment
        // first; this is the btrfs half of the same change.
        for subvolume in &self.subvolumes {
            self.permit_subvolume_config(subvolume)?;
        }

        self.emit_info(&format!(
            "Preparing {} Btrfs subvolume(s)...",
            self.subvolumes.len()
        ));

        for subvolume in &self.subvolumes {
            self.prepare_single_subvolume(subvolume).await?;
        }

        self.emit_step("Btrfs subvolumes prepared");
        Ok(())
    }

    async fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<SnapshotId>, FsError> {
        if self.subvolumes.is_empty() {
            return Ok(Vec::new());
        }

        let timestamp = Utc::now().format("%Y%m%dT%H%M%S");
        let build_id_safe = if build_id.is_empty() {
            "unknown"
        } else {
            build_id
        };
        let snapshot_suffix = format!("{prefix}-{build_id_safe}-{timestamp}");

        self.emit_step(&format!("Creating Btrfs snapshots ({snapshot_suffix})..."));

        // Fix #138: create-all-then-fail strategy for multi-subvolume snapshots.
        //
        // Instead of returning early (with `?`) on the first failure — which would orphan
        // any snapshots already created — we attempt all subvolumes, collect results, and
        // only then decide whether to succeed or roll back.  On failure we delete every
        // snapshot that was successfully created (best-effort compensating cleanup) before
        // returning a single error that names all failing subvolumes and their errors.
        let mut created: Vec<SnapshotId> = Vec::new();
        // One `FsFailure` per subvolume. The pair's second element used to be
        // `e.to_string()` — the cause flattened at the moment it was collected,
        // so nothing downstream could tell a guard refusal from a node that
        // dropped mid-run. The cause now rides along typed.
        let mut errors: Vec<FsFailure> = Vec::new();

        for subvolume in &self.subvolumes {
            match self.subvolume_exists(&subvolume.path).await {
                Ok(false) => {
                    self.emit_warn(&format!(
                        "  Subvolume {} does not exist, skipping snapshot",
                        subvolume.path
                    ));
                    continue;
                }
                Err(e) => {
                    errors.push(FsFailure::new(subvolume.path.clone(), e));
                    continue;
                }
                Ok(true) => {}
            }

            // Parse — and therefore guard-evaluate — the id `snapshot_one`
            // is about to create *before* creating it, so a subvolume the
            // guard refuses is never snapshotted rather than being
            // snapshotted and then rejected.
            let snapshot_id = match SnapshotId::parse(
                Backend::Btrfs,
                &format!("{}/.snapshots/{snapshot_suffix}", subvolume.path),
                &self.guard,
            )
            .and_then(|id| {
                // `Operation::Snapshot`, not `Read`: §8 gives a snapshot its
                // own denial semantics so a denied subvolume is never
                // left silently un-snapshotted while the caller believes it
                // has a rollback point.
                id.token_for(&self.guard, Operation::Snapshot)?;
                Ok(id)
            }) {
                Ok(id) => id,
                Err(e) => {
                    errors.push(FsFailure::new(subvolume.path.clone(), e));
                    continue;
                }
            };

            match self.snapshot_one(subvolume, &snapshot_suffix).await {
                Ok(path) => {
                    self.emit_info(&format!("  {path}"));
                    created.push(snapshot_id);
                }
                Err(e) => {
                    errors.push(FsFailure::new(subvolume.path.clone(), e));
                }
            }
        }

        if !errors.is_empty() {
            // Best-effort: delete snapshots we already created so they are not orphaned.
            for snap in &created {
                let token = match snap.token_for(&self.guard, Operation::Destroy) {
                    Ok(t) => t.to_string(),
                    Err(e) => {
                        self.emit_warn(&format!(
                            "  Snapshot cleanup refused for {snap} during error rollback: {e}"
                        ));
                        continue;
                    }
                };
                if let Err(e) = self.delete_subvolume_tree(&token).await {
                    self.emit_warn(&format!(
                        "  Snapshot cleanup failed for {snap} during error rollback: {e}"
                    ));
                }
            }
            return Err(FsError::BtrfsMulti {
                summary: format!(
                    "Snapshot failed for subvolume(s) [{}]; rolled back created [{}]",
                    errors
                        .iter()
                        .map(|f| f.context.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    created
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                failures: errors,
            });
        }

        Ok(created)
    }

    /// Roll back all given snapshots.
    ///
    /// Btrfs has no atomic multi-subvolume rollback primitive; each snapshot is
    /// attempted in order.  Errors are collected and returned as a combined `Err`
    /// that names which subvolumes succeeded and which failed, including the
    /// per-subvolume error details to aid operator diagnosis.
    async fn rollback(&self, snapshot_ids: &[SnapshotId]) -> Result<(), FsError> {
        let mut succeeded: Vec<String> = Vec::new();
        // One `FsFailure` per snapshot, not one joined string: the
        // per-subvolume cause is what a caller needs to decide whether to
        // retry, and joining them here would be the flatten-too-early the
        // *Errors Keep Their Structure* rule forbids. The indented list a
        // human reads is produced by `FsError`'s `Display`.
        let mut failures: Vec<FsFailure> = Vec::new();

        for snapshot_id in snapshot_ids {
            match self.rollback_one(snapshot_id).await {
                Ok(()) => succeeded.push(snapshot_id.to_string()),
                Err(e) => {
                    self.emit_warn(&format!("  Btrfs rollback failed for {snapshot_id}: {e}"));
                    failures.push(FsFailure::new(snapshot_id.to_string(), e));
                }
            }
        }

        if failures.is_empty() {
            return Ok(());
        }

        let succeeded_msg = if succeeded.is_empty() {
            "none".to_string()
        } else {
            succeeded.join(", ")
        };
        Err(FsError::BtrfsMulti {
            summary: format!(
                "Btrfs rollback partial failure — succeeded: [{succeeded_msg}]; failed"
            ),
            failures,
        })
    }

    async fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, FsError> {
        if self.subvolumes.is_empty() {
            return Ok(0);
        }

        let mut deleted = 0u32;
        // Collect per-snapshot delete failures so they are surfaced as an aggregated
        // error rather than silently swallowed (finding 3.5 — btrfs cleanup).
        //
        // Each entry keeps the snapshot it concerned *and* its typed cause,
        // rather than a pre-rendered sentence: a caller that wants to know
        // whether the node went away mid-sweep should not have to grep the
        // joined message.
        let mut delete_failures: Vec<FsFailure> = Vec::new();

        for subvolume in &self.subvolumes {
            // Propagate infra errors: a connection failure must abort cleanup, not be
            // silently read as "no snapshots" (which would skip cleanup entirely).
            let snapshots = self.list_snapshots(&subvolume.path, prefix).await?;

            // F3: a name whose trailing field is not a `%Y%m%dT%H%M%S` stamp
            // cannot be placed in time, so it is excluded from the retention
            // window altogether — neither deleted nor counted toward `keep`.
            // `list_snapshots` sorts such a name last, which kept it safe from
            // deletion but let it *occupy* a `keep` slot as if it were the
            // newest: with `keep = 1`, `[a, b, c, deploy-handmade]` deleted
            // `a`, `b` **and `c`**, destroying the newest real snapshot to
            // retain one nobody can date.
            let datable: Vec<&String> = snapshots
                .iter()
                .filter(|path| {
                    let name = path.rsplit('/').next().unwrap_or(path);
                    snapshot_timestamp(name).is_some()
                })
                .collect();
            let keep_usize = keep as usize;
            let to_delete = if datable.len() > keep_usize {
                &datable[..datable.len() - keep_usize]
            } else {
                &[]
            };

            for snapshot in to_delete {
                match self.delete_subvolume_tree(snapshot).await {
                    Ok(()) => {
                        self.emit_info(&format!("  Cleaned up old snapshot: {snapshot}"));
                        deleted += 1;
                    }
                    Err(e) => {
                        self.emit_warn(&format!("  Failed to delete snapshot {snapshot}: {e}"));
                        delete_failures.push(FsFailure::new(snapshot.to_string(), e));
                    }
                }
            }
        }

        if !delete_failures.is_empty() {
            return Err(FsError::BtrfsMulti {
                summary: format!(
                    "Btrfs cleanup: {} snapshot deletion(s) failed (deleted {deleted} successfully)",
                    delete_failures.len(),
                ),
                failures: delete_failures,
            });
        }

        Ok(deleted)
    }

    fn supports_snapshots(&self) -> bool {
        true
    }

    fn snapshot_prefix(&self) -> &str {
        &self.snapshots.prefix
    }

    async fn list_snapshots_for_prefix(&self, prefix: &str) -> Result<Vec<SnapshotId>, FsError> {
        let mut result = Vec::new();
        for sv in &self.subvolumes {
            let snaps = match self.list_snapshots(&sv.path, prefix).await {
                Ok(snaps) => snaps,
                // Whatever `list_snapshots` returned is propagated exactly as
                // received. Transport failures come back as `FsError::Ssh` (or
                // as a contextual `FsError::BtrfsOp` from `read_err`), which is
                // what `From<FsError> for HlError` routes through the SSH
                // classifier so a node that was never reached surfaces as
                // `HlError::Unreachable` — the code an agent branches on to
                // skip a down node; a path the parser or the guard refuses
                // comes back as `FsError::Parse` / `FsError::Denied`.
                // Re-wrapping either in `FsError::Btrfs` here threw the variant
                // away one frame up, and made this caller disagree with
                // `cleanup`, which calls the same helper with a bare `?` and
                // keeps it. The second arm additionally called a guard refusal
                // an "SSH error", which it never was.
                //
                // The subvolume the call was made for is not lost: it goes to
                // the observer as a warning, where the rest of this backend's
                // context lives.
                Err(e) => {
                    self.emit_warn(&format!(
                        "  Error listing snapshots for subvolume '{}': {e}",
                        sv.path
                    ));
                    return Err(e);
                }
            };
            for snap in snaps {
                result.push(SnapshotId::parse(Backend::Btrfs, &snap, &self.guard)?);
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::error::SshError;
    use crate::fs::spec::SubvolumeConfig;
    use crate::ssh::{MockSshRunner, SshOutput};

    fn ok(stdout: &str) -> Result<SshOutput, SshError> {
        Ok(SshOutput::ok(stdout))
    }

    fn fail(code: i32) -> Result<SshOutput, SshError> {
        if code == 255 {
            Err(SshError::Connection {
                node: "host".into(),
                message: "connection refused".into(),
            })
        } else {
            Err(SshError::RemoteExit {
                node: "host".into(),
                code,
                stderr: String::new(),
            })
        }
    }

    fn subvol() -> SubvolumeConfig {
        SubvolumeConfig {
            path: "/data/myapp".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        }
    }

    fn subvol2() -> SubvolumeConfig {
        SubvolumeConfig {
            path: "/data/otherapp".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        }
    }

    /// Parse a btrfs snapshot id the way production code does — through the
    /// guarded constructor. Reads are broad, so any subvolume these tests name
    /// parses; whether it may be *mutated* is a separate question the mutating
    /// call sites ask.
    fn sid(raw: &str) -> SnapshotId {
        SnapshotId::parse(Backend::Btrfs, raw, &PathGuard::new())
            .unwrap_or_else(|e| panic!("test snapshot id {raw:?} must parse: {e}"))
    }

    /// The guard every manager in these tests runs under.
    ///
    /// Reachability is configuration, so the tests configure it: the fixtures
    /// live under `/data`, and `/data/blocked` is blocked inside that allow to
    /// exercise a block overriding an allowing ancestor. Everything the tests
    /// expect to be refused — `/etc`, `/srv`, `/pool`, dockerd's own store —
    /// is refused simply because nothing allows it.
    fn test_guard() -> PathGuard {
        use crate::fs::guard::Namespace;
        PathGuard::builder()
            .allow(Namespace::Path, "/data")
            .unwrap()
            .block(Namespace::Path, "/data/blocked")
            .unwrap()
            .build()
    }

    fn mgr(runner: Arc<MockSshRunner>, subvolumes: Vec<SubvolumeConfig>) -> BtrfsManager {
        BtrfsManager::new(
            runner as Arc<dyn SshRunner>,
            "host",
            "deploy",
            subvolumes,
            None,
        )
        .with_guard(test_guard())
    }

    // --- the guard is evaluated for the operation about to run ---
    //
    // `SnapshotId::parse` asks only `Operation::Read`, and reads are broad, so
    // an unallowed subvolume is still nameable. Default-deny bites where a
    // call site names the mutating operation it is about to perform. These pin
    // that every mutating path here does, and that a denial costs zero
    // commands — the rollback sequence in particular must not have begun.

    /// No queued responses: any command that escaped would panic the mock
    /// rather than pass quietly.
    fn empty_runner() -> Arc<MockSshRunner> {
        Arc::new(MockSshRunner::new(vec![]))
    }

    fn recorded(runner: &MockSshRunner) -> Vec<String> {
        runner
            .recorded_calls()
            .into_iter()
            .map(|(_, _, cmd)| cmd)
            .collect()
    }

    #[tokio::test]
    async fn rollback_refuses_an_unallowed_subvolume_before_the_sequence_begins() {
        let runner = empty_runner();
        let m = mgr(Arc::clone(&runner), vec![]);
        // Nameable: reading and listing `/pool` is legitimate.
        let id = sid("/pool/.snapshots/deploy-abc123-20240101T000000");
        let err = m
            .rollback_one(&id)
            .await
            .expect_err("rollback of an unallowed subvolume must be refused");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("default deny")),
            "{err:?}"
        );
        assert!(
            recorded(&runner).is_empty(),
            "not even the stale-artifact guard may run: {:?}",
            recorded(&runner)
        );
    }

    /// A block entry inside an allowing ancestor is refused the same way, and
    /// just as early.
    #[tokio::test]
    async fn rollback_refuses_a_blocked_subvolume_before_any_command() {
        let runner = empty_runner();
        let m = mgr(Arc::clone(&runner), vec![]);
        let err = m
            .rollback_one(&sid(
                "/data/blocked/app/.snapshots/deploy-abc123-20240101T000000",
            ))
            .await
            .expect_err("rollback of a blocked subvolume must be refused");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("block entry")),
            "{err:?}"
        );
        assert!(recorded(&runner).is_empty());
    }

    #[tokio::test]
    async fn delete_subvolume_tree_refuses_a_denied_root_with_zero_commands() {
        for root in ["/pool", "/data/blocked/app", "/var/lib/docker/subvol/x"] {
            let runner = empty_runner();
            let m = mgr(Arc::clone(&runner), vec![]);
            let err = m.delete_subvolume_tree(root).await.unwrap_err();
            assert!(
                matches!(err, FsError::Denied(_)),
                "{root} must be refused, got {err:?}"
            );
            assert!(
                recorded(&runner).is_empty(),
                "{root}: not even the findmnt probe may run, got {:?}",
                recorded(&runner)
            );
        }
    }

    #[tokio::test]
    async fn prepare_refuses_a_denied_subvolume_path_with_zero_commands() {
        for path in [
            "/etc/myapp/data",
            "/srv",
            "/data/blocked/app",
            "/var/lib/docker/x",
        ] {
            let runner = empty_runner();
            let m = mgr(
                Arc::clone(&runner),
                vec![SubvolumeConfig {
                    path: path.into(),
                    owner: "deploy".into(),
                    group: "deploy".into(),
                }],
            );
            let err = m.prepare().await.unwrap_err();
            assert!(
                matches!(err, FsError::Denied(_)),
                "{path} must be refused, got {err:?}"
            );
            assert!(
                recorded(&runner).is_empty(),
                "{path}: not one command may be emitted, got {:?}",
                recorded(&runner)
            );
        }
    }

    /// F2: the whole declared set is guard-evaluated before the first command.
    ///
    /// `prepare` used to be a plain loop of `prepare_single_subvolume`, each
    /// checking its own guard immediately before its own commands — so with a
    /// permitted subvolume ahead of a refused one, the first was created,
    /// `chown`ed and given its `.snapshots` directory on the node, and only
    /// then was the second refused, returning `Err` over a half-mutated node.
    /// The runner is stocked with the six replies subvolume 1 would need to
    /// succeed end to end, so a regression shows as recorded commands rather
    /// than as a mock starvation panic.
    #[tokio::test]
    async fn prepare_refuses_a_mid_list_denial_with_zero_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1), // subvolume show → absent
            ok(""),  // mkdir -p parent
            ok(""),  // btrfs subvolume create
            ok(""),  // chown
            ok(""),  // mkdir -p .snapshots
            ok(""),  // chown .snapshots
        ]));
        let m = mgr(
            Arc::clone(&runner),
            vec![
                subvol(),
                SubvolumeConfig {
                    path: "/data/blocked/app".into(),
                    owner: "deploy".into(),
                    group: "deploy".into(),
                },
            ],
        );
        let err = m
            .prepare()
            .await
            .expect_err("a refused subvolume anywhere in the list must refuse the whole run");
        assert!(matches!(err, FsError::Denied(_)), "{err:?}");
        assert!(
            recorded(&runner).is_empty(),
            "subvolume 1 must not have been applied before subvolume 2 was refused: {:?}",
            recorded(&runner)
        );
    }

    /// The pre-pass is a pure guard evaluation: a fully-permitted run emits
    /// exactly the commands it always did, in the same order.
    #[tokio::test]
    async fn prepare_pre_validation_does_not_change_a_permitted_run() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.expect("a permitted subvolume must apply");
        assert_commands(
            &recorded(&runner),
            &[
                "sudo btrfs subvolume show /data/myapp 2>/dev/null",
                "sudo mkdir -p /data",
                "sudo btrfs subvolume create /data/myapp",
                "sudo chown deploy:deploy /data/myapp",
                "sudo mkdir -p /data/myapp/.snapshots",
                "sudo chown deploy:deploy /data/myapp/.snapshots",
                "sudo btrfs subvolume show /data/myapp 2>/dev/null",
                "stat --printf '%U\\t%G' /data/myapp 2>/dev/null",
            ],
        );
    }

    #[tokio::test]
    async fn snapshot_refuses_a_denied_subvolume_after_the_existence_probe() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(
            Arc::clone(&runner),
            vec![SubvolumeConfig {
                path: "/data/blocked/app".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
            }],
        );
        let err = m
            .snapshot("deploy", "abc123")
            .await
            .expect_err("snapshotting a blocked subvolume must be refused");
        // `snapshot` aggregates per-subvolume failures, so the refusal arrives
        // as one `BtrfsMulti` whose single item keeps the `Denied` whole.
        assert!(matches!(err, FsError::BtrfsMulti { .. }), "{err:?}");
        assert!(
            matches!(err.failures()[0].cause, FsCause::Fs(ref inner) if matches!(**inner, FsError::Denied(_))),
            "the guard refusal must survive as a typed cause: {err:?}"
        );
        assert!(err.to_string().contains("Denied"), "{err:?}");
        let cmds = recorded(&runner);
        assert_eq!(cmds.len(), 1, "only the existence probe may run: {cmds:?}");
        assert!(
            !cmds[0].contains("subvolume snapshot"),
            "no snapshot command may be emitted: {cmds:?}"
        );
    }

    // --- subvolume_exists ---

    #[tokio::test]
    async fn test_subvolume_exists_true_on_exit_0() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.subvolume_exists("/data/myapp").await.unwrap());
    }

    #[tokio::test]
    async fn test_subvolume_exists_false_on_exit_1() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(!m.subvolume_exists("/data/myapp").await.unwrap());
    }

    #[tokio::test]
    async fn test_subvolume_exists_false_on_exit_255() {
        // exit 255 → SshError::Connection → Err (not false)
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        // Connection error propagates as Err
        assert!(m.subvolume_exists("/data/myapp").await.is_err());
    }

    // --- prepare ---

    #[tokio::test]
    async fn test_prepare_empty_subvolumes_no_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![]);
        m.prepare().await.unwrap();
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn test_prepare_creates_when_missing() {
        // 1: subvolume_exists → exit 1 (doesn't exist)
        // 2: mkdir -p /data (parent) → exit 0
        // 3: btrfs subvolume create → exit 0
        // 4: chown → exit 0
        // 5: mkdir -p .snapshots (always) → exit 0
        // 6: chown .snapshots → exit 0
        // 7: validate subvolume_exists → exit 0
        // 8: validate stat → exit 0 "deploy\tdeploy"
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        assert_eq!(runner.recorded_calls().len(), 8);
    }

    /// Fix 5: Even when the subvolume already exists, prepare() must still issue
    /// mkdir -p .snapshots so that snapshot() never fails on pre-existing subvolumes.
    #[tokio::test]
    async fn test_prepare_existing_subvolume_still_creates_snapshots_dir() {
        // 1: subvolume_exists → exit 0 (already exists, skip creation block)
        // 2: mkdir -p .snapshots (always issued) → exit 0
        // 3: chown .snapshots → exit 0
        // 4: validate subvolume_exists → exit 0
        // 5: validate stat → exit 0
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            5,
            "expected 5 calls for pre-existing subvolume"
        );
        let mkdir_cmd = &recorded[1].2;
        assert!(
            mkdir_cmd.contains(".snapshots"),
            "expected .snapshots mkdir in call[1]: {mkdir_cmd}"
        );
    }

    #[tokio::test]
    async fn test_prepare_skips_existing_subvolume() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        assert_eq!(runner.recorded_calls().len(), 5);
    }

    #[tokio::test]
    async fn test_prepare_sets_ownership_on_creation() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        let chown_cmd = &recorded[3].2;
        assert!(
            chown_cmd.contains("chown"),
            "expected chown in 4th call: {chown_cmd}"
        );
        assert!(
            chown_cmd.contains("deploy:deploy"),
            "expected deploy:deploy in chown: {chown_cmd}"
        );
    }

    #[tokio::test]
    async fn test_prepare_creates_snapshots_directory() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.prepare().await.unwrap();
        let recorded = runner.recorded_calls();
        let snapshots_mkdir = &recorded[4].2;
        assert!(
            snapshots_mkdir.contains(".snapshots"),
            "expected .snapshots in mkdir call: {snapshots_mkdir}"
        );
    }

    // --- validate_subvolume ---

    #[tokio::test]
    async fn test_validate_subvolume_returns_ok_when_exists() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("deploy\tdeploy")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.validate_subvolume(&subvol()).await.is_ok());
    }

    #[tokio::test]
    async fn test_validate_subvolume_owner_mismatch_warns_but_ok() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("root\troot")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.validate_subvolume(&subvol()).await.is_ok());
    }

    // --- snapshot ---

    #[tokio::test]
    async fn test_snapshot_empty_subvolumes_returns_empty_vec() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_snapshot_command_contains_readonly_flag() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.snapshot("deploy", "abc123").await.unwrap();
        let recorded = runner.recorded_calls();
        let snap_cmd = &recorded[1].2;
        assert!(
            snap_cmd.contains("btrfs subvolume snapshot -r"),
            "expected 'btrfs subvolume snapshot -r' in: {snap_cmd}"
        );
    }

    #[tokio::test]
    async fn test_snapshot_skips_nonexistent_subvolume() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_snapshot_returns_created_paths() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0]
                .to_string()
                .starts_with("/data/myapp/.snapshots/deploy-abc123-"),
            "unexpected snapshot path: {}",
            result[0]
        );
    }

    // --- rollback (atomic sequence) ---

    /// A path with no `/.snapshots/` component used to reach `rollback_one`
    /// and be rejected there. It is now rejected one layer earlier — a
    /// `SnapshotId` for it cannot be constructed at all, so it can never be
    /// handed to `rollback`. Same refusal, same message, strictly earlier.
    #[tokio::test]
    async fn test_rollback_invalid_path_format_returns_error() {
        let err = SnapshotId::parse(
            Backend::Btrfs,
            "/data/myapp/deploy-abc123",
            &PathGuard::new(),
        )
        .expect_err("invalid path format must return Err");
        match err {
            FsError::Btrfs(msg) => {
                assert!(
                    msg.contains("/data/myapp/deploy-abc123"),
                    "error should name the rejected snapshot: {msg}"
                )
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    /// BTRFS ROLLBACK ORDER TEST — proves the 4-step atomic-swap sequence fires in
    /// the correct order (stale-guard, step-1 snapshot, step-2 mv live→.old,
    /// step-3 mv .new→live, step-4 cleanup .old).
    ///
    /// Call order:
    ///   0: subvolume_exists check for .old (→ exit 1, not stale)
    ///   1: glob_exists check for .new-* (→ exit 0 empty output, not stale)
    ///   2: btrfs subvolume snapshot (create writable at .new-{nonce})   [step 1]
    ///   3: mv live → .old                                                [step 2]
    ///   4: mv .new-{nonce} → live  ← THE atomic rename over live path   [step 3]
    ///   5: findmnt for .old (delete_subvolume_tree Fix #93)              [step 4 setup]
    ///   6: btrfs subvolume list -o .old (list nested for cleanup)        [step 4 setup]
    ///   7: btrfs subvolume delete .old                                   [step 4]
    #[tokio::test]
    async fn test_rollback_atomic_step_ordering() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old does not exist
            ok(""),  // .new-* glob: empty output → not stale
            ok(""),  // step 1: btrfs subvolume snapshot (writable, at .new-...)
            ok(""),  // step 2: mv live → .old
            ok(""),  // step 3: mv .new-... → live  (THE atomic rename)
            ok("/"), // step 4 setup: findmnt for .old (Fix #93)
            ok(""),  // step 4 setup: btrfs subvolume list -o .old (nested cleanup list)
            ok(""),  // step 4: btrfs subvolume delete .old
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.rollback(&[sid("/data/myapp/.snapshots/deploy-abc123-20240101T000000")])
            .await
            .unwrap();
        let recorded = runner.recorded_calls();

        // Verify the 8-call sequence
        assert_eq!(
            recorded.len(),
            8,
            "expected 8 calls for full rollback sequence"
        );

        // call[0]: stale .old guard (`find`, so it sees a plain directory too)
        let stale_old_check = &recorded[0].2;
        assert!(
            stale_old_check.contains("find /data -maxdepth 1 -name"),
            "call[0] must be stale .old check: {stale_old_check}"
        );
        assert!(
            stale_old_check.contains(".old"),
            "call[0] must reference .old: {stale_old_check}"
        );

        // call[1]: stale .new-* guard (glob_exists using find)
        let stale_new_check = &recorded[1].2;
        assert!(
            stale_new_check.contains("find"),
            "call[1] must use find for .new-* glob: {stale_new_check}"
        );

        // call[2]: step 1 — create writable snapshot at staging (.new-{nonce})
        let step1 = &recorded[2].2;
        assert!(
            step1.contains("btrfs subvolume snapshot"),
            "call[2] must be btrfs subvolume snapshot (step 1): {step1}"
        );
        assert!(
            !step1.contains("-r "),
            "step-1 snapshot must be writable (no -r flag): {step1}"
        );
        assert!(
            step1.contains(".new-"),
            "step-1 destination must be the staging (.new-) path: {step1}"
        );

        // call[3]: step 2 — mv live → .old
        let step2 = &recorded[3].2;
        assert!(step2.contains("mv"), "call[3] must be mv (step 2): {step2}");
        // destination is .old
        assert!(
            step2.ends_with(".old") || step2.contains(".old"),
            "call[3] mv destination must be .old: {step2}"
        );

        // call[4]: step 3 — atomic mv .new-{nonce} → live (the live slot is re-filled here)
        let step3 = &recorded[4].2;
        assert!(step3.contains("mv"), "call[4] must be mv (step 3): {step3}");
        let last_token = step3.split_whitespace().last().unwrap_or("");
        assert_eq!(
            last_token, "/data/myapp",
            "atomic mv destination (step 3) must be the bare live path: {step3}"
        );
        assert!(
            step3.contains(".new-"),
            "step-3 source must be the staging (.new-) path: {step3}"
        );

        // call[5]: findmnt for .old path (part of delete_subvolume_tree)
        let findmnt = &recorded[5].2;
        assert!(
            findmnt.contains("findmnt"),
            "call[5] must be findmnt: {findmnt}"
        );

        // call[6]: list nested subvolumes of .old
        let list_nested = &recorded[6].2;
        assert!(
            list_nested.contains("btrfs subvolume list"),
            "call[6] must be btrfs subvolume list: {list_nested}"
        );

        // call[7]: delete .old
        let delete_old = &recorded[7].2;
        assert!(
            delete_old.contains("btrfs subvolume delete"),
            "call[7] must be btrfs subvolume delete: {delete_old}"
        );
        assert!(
            delete_old.contains(".old"),
            "call[7] must delete .old: {delete_old}"
        );
    }

    /// Fix 1: Pre-existing stale .old path causes rollback refusal.
    #[tokio::test]
    async fn test_rollback_refuses_if_stale_old_exists() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&[sid("/data/myapp/.snapshots/deploy-abc123-20240101T000000")])
            .await;
        assert!(result.is_err(), "stale .old must cause rollback failure");
        match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("deploy-abc123-20240101T000000")
                        || msg.contains("partial failure"),
                    "error should identify the failed snapshot: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    /// Fix 1: Pre-existing stale .new-* path causes rollback refusal.
    #[tokio::test]
    async fn test_rollback_refuses_if_stale_new_exists() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),                                // .old not found
            ok("/data/myapp.new-20240101T000000"), // .new-* found
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&[sid("/data/myapp/.snapshots/deploy-abc123-20240101T000000")])
            .await;
        assert!(result.is_err(), "stale .new-* must cause rollback failure");
        match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("deploy-abc123-20240101T000000")
                        || msg.contains("partial failure"),
                    "error should identify the failed snapshot: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- glob_exists ---

    #[tokio::test]
    async fn test_glob_exists_uses_find_with_separate_pattern_arg() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let _ = m.glob_exists("/data/myapp.new-*").await;
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 1);
        let cmd = &recorded[0].2;
        assert!(cmd.contains("find"), "command should use find, got: {cmd}");
        assert!(
            cmd.contains("-maxdepth 1"),
            "command should limit depth: {cmd}"
        );
        assert!(cmd.contains("-name"), "command should use -name: {cmd}");
        assert!(
            !cmd.contains("/data/myapp.new-*"),
            "full glob must not appear verbatim: {cmd}"
        );
    }

    #[tokio::test]
    async fn test_glob_exists_returns_true_when_find_has_output() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "/data/myapp.new-20240101T000000",
        )]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.glob_exists("/data/myapp.new-*").await.unwrap());
    }

    #[tokio::test]
    async fn test_glob_exists_returns_false_when_find_has_no_output() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(!m.glob_exists("/data/myapp.new-*").await.unwrap());
    }

    /// THEME 3.x: non-Connection infra errors from run_remote now propagate as
    /// Err — previously RemoteExit was swallowed as Ok(false) (the bug).
    #[tokio::test]
    async fn test_glob_exists_remote_exit_propagates_as_err() {
        // exit code 1 → SshError::RemoteExit → must be Err, NOT Ok(false)
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.glob_exists("/data/myapp.new-*").await;
        assert!(
            result.is_err(),
            "RemoteExit from run_remote must propagate as Err (was previously swallowed as Ok(false)): {result:?}"
        );
    }

    /// Connection error (exit 255 → SshError::Connection) must also propagate as Err.
    #[tokio::test]
    async fn test_glob_exists_connection_error_propagates_as_err() {
        // exit code 255 → SshError::Connection → must be Err
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.glob_exists("/data/myapp.new-*").await;
        assert!(
            result.is_err(),
            "Connection error from run_remote must propagate as Err: {result:?}"
        );
    }

    /// Signaled (infra failure) → Err, not Ok(false).
    #[tokio::test]
    async fn test_glob_exists_signaled_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Signaled {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.glob_exists("/data/myapp.new-*").await;
        assert!(
            result.is_err(),
            "Signaled must propagate as Err, not be swallowed as Ok(false): {result:?}"
        );
    }

    // --- list_snapshots ---

    #[tokio::test]
    async fn test_list_snapshots_orders_by_embedded_timestamp() {
        let btrfs_output = "\
ID 260 gen 45 top level 256 path .snapshots/deploy-c-20240103T000000\n\
ID 258 gen 42 top level 256 path .snapshots/deploy-a-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/deploy-b-20240102T000000\n\
ID 261 gen 46 top level 256 path .snapshots/other-x-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snaps = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
        assert_eq!(snaps.len(), 3, "should have 3 deploy snapshots");
        assert!(
            snaps[0].ends_with("deploy-a-20240101T000000"),
            "oldest first: {}",
            snaps[0]
        );
        assert!(
            snaps[1].ends_with("deploy-b-20240102T000000"),
            "middle: {}",
            snaps[1]
        );
        assert!(
            snaps[2].ends_with("deploy-c-20240103T000000"),
            "newest last: {}",
            snaps[2]
        );
    }

    #[tokio::test]
    async fn test_list_snapshots_prefix_metacharacters_do_not_expand() {
        let btrfs_output = "\
ID 258 gen 42 top level 256 path .snapshots/app.v1-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/appXv1-20240101T000000\n\
ID 260 gen 44 top level 256 path .snapshots/app[0]-20240101T000000\n\
ID 261 gen 45 top level 256 path .snapshots/app0-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snaps_dot = m.list_snapshots("/data/myapp", "app.v1").await.unwrap();
        assert_eq!(
            snaps_dot.len(),
            1,
            "`.` must not match `appXv1`: {:?}",
            snaps_dot
        );
        assert!(snaps_dot[0].ends_with("app.v1-20240101T000000"));

        let runner2 = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m2 = mgr(Arc::clone(&runner2), vec![subvol()]);
        let snaps_bracket = m2.list_snapshots("/data/myapp", "app[0]").await.unwrap();
        assert_eq!(
            snaps_bracket.len(),
            1,
            "`[` must not match `app0`: {:?}",
            snaps_bracket
        );
        assert!(snaps_bracket[0].ends_with("app[0]-20240101T000000"));
    }

    #[tokio::test]
    async fn test_list_snapshots_remote_exit_returns_empty_ok() {
        // A non-zero remote exit means "no .snapshots / no snapshots" → Ok(empty).
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snaps = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
        assert!(snaps.is_empty());
    }

    #[tokio::test]
    async fn test_list_snapshots_connection_error_propagates_as_err() {
        // An SSH infrastructure failure must propagate so cleanup is not silently
        // skipped (treating an unreachable host as "no snapshots").
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(
            m.list_snapshots("/data/myapp", "deploy").await.is_err(),
            "a connection error must propagate, not be swallowed as empty"
        );
    }

    #[tokio::test]
    async fn test_cleanup_connection_error_in_list_propagates_to_caller() {
        // cleanup must abort (Err) when list_snapshots hits an infra error, rather
        // than silently treating the host as snapshot-free and returning Ok(0).
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert!(m.cleanup("deploy", 3).await.is_err());
    }

    #[tokio::test]
    async fn test_list_snapshots_path_with_spaces_parsed_correctly() {
        let btrfs_output = "ID 258 gen 42 top level 256 path .snapshots/deploy-a 20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snaps = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
        assert_eq!(snaps.len(), 1, "expected one snapshot: {:?}", snaps);
        assert!(
            snaps[0].ends_with("deploy-a 20240101T000000"),
            "full path including space should be captured: {}",
            snaps[0]
        );
    }

    // --- delete_subvolume_tree ---

    #[tokio::test]
    async fn test_delete_subvolume_tree_deepest_first() {
        let list_output = "\
ID 260 gen 45 top level 256 path data/myapp.old/.snapshots/deploy-a\n\
ID 261 gen 46 top level 256 path data/myapp.old/.snapshots\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"),         // findmnt: mount point is /
            ok(list_output), // list nested subvolumes
            ok(""),          // delete deepest: .snapshots/deploy-a
            ok(""),          // delete parent: .snapshots
            ok(""),          // delete root: /data/myapp.old
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.delete_subvolume_tree("/data/myapp.old").await.unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 5, "expected findmnt + list + 3 deletes");

        let first_delete = &recorded[2].2;
        assert!(
            first_delete.contains("deploy-a"),
            "deepest subvolume should be deleted first: {first_delete}"
        );
        let second_delete = &recorded[3].2;
        assert!(
            second_delete.contains(".snapshots"),
            ".snapshots should be deleted second: {second_delete}"
        );
        let root_delete = &recorded[4].2;
        assert!(
            root_delete.contains("myapp.old"),
            "root deleted last: {root_delete}"
        );
    }

    #[tokio::test]
    async fn test_delete_subvolume_tree_propagates_errors() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"), // findmnt: mount point is /
            ok(""),  // list → empty (no nested)
            fail(1), // delete root → fail
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.delete_subvolume_tree("/data/myapp.old").await;
        assert!(result.is_err(), "should propagate delete failure");
        match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("myapp.old"),
                    "error should name the failed subvolume: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- delete_subvolume_tree: Theme 3.5 SSH error propagation ---

    /// Theme 3.5: a connection/transport error from `findmnt` must propagate as Err
    /// rather than being coerced to an empty mount point.  An empty mount point would
    /// cause reconstruct_abs_path to produce a wrong absolute path, potentially
    /// deleting the wrong subvolume.
    #[tokio::test]
    async fn test_delete_subvolume_tree_findmnt_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![
            // findmnt → SSH connection failure (not just a non-zero exit)
            Err(SshError::Connection {
                node: "host".into(),
                message: "connection refused".into(),
            }),
            // btrfs subvolume list and all deletes must NOT be reached
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.delete_subvolume_tree("/data/myapp.old").await;
        assert!(
            result.is_err(),
            "findmnt connection error must propagate as Err, not proceed with wrong mount point: {result:?}"
        );
        // Only the findmnt call should have been issued — delete must not proceed.
        assert_eq!(
            runner.recorded_calls().len(),
            1,
            "only findmnt should be called before error propagation"
        );
    }

    /// Theme 3.5: a connection/transport error from `btrfs subvolume list -o` must
    /// propagate as Err rather than being coerced to empty output.  Empty output
    /// would silently skip all nested-subvolume deletes, causing the root
    /// `btrfs subvolume delete` to fail with ENOTEMPTY.
    #[tokio::test]
    async fn test_delete_subvolume_tree_list_connection_error_propagates() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"), // findmnt → ok (mount point is /)
            // btrfs subvolume list -o → SSH connection failure
            Err(SshError::Connection {
                node: "host".into(),
                message: "connection refused".into(),
            }),
            // delete root must NOT be reached
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.delete_subvolume_tree("/data/myapp.old").await;
        assert!(
            result.is_err(),
            "subvolume list connection error must propagate as Err, not proceed with skipped nested deletes: {result:?}"
        );
        // findmnt + list = 2 calls; the delete must not be reached.
        assert_eq!(
            runner.recorded_calls().len(),
            2,
            "only findmnt + list should be called before error propagation"
        );
    }

    /// Theme 3.5: a genuine RemoteExit (non-zero exit) from either `findmnt` or
    /// `btrfs subvolume list` is the legitimate "nothing found" case and must NOT
    /// block the delete — it should produce the same result as an empty response.
    #[tokio::test]
    async fn test_delete_subvolume_tree_remote_exit_treated_as_empty() {
        let runner = Arc::new(MockSshRunner::new(vec![
            // findmnt RemoteExit → treated as empty mount point (legitimate)
            Err(SshError::RemoteExit {
                node: "host".into(),
                code: 1,
                stderr: String::new(),
            }),
            // btrfs subvolume list RemoteExit → treated as no nested subvolumes
            Err(SshError::RemoteExit {
                node: "host".into(),
                code: 1,
                stderr: String::new(),
            }),
            // delete root → ok
            ok(""),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        // Must succeed: RemoteExit on findmnt/list is the "nothing found" path.
        m.delete_subvolume_tree("/data/myapp.old").await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            3,
            "expected findmnt + list + root delete = 3 calls"
        );
        let del_cmd = &recorded[2].2;
        assert!(
            del_cmd.contains("btrfs subvolume delete"),
            "call[2] must be the root subvolume delete: {del_cmd}"
        );
        assert!(
            del_cmd.contains("myapp.old"),
            "delete must target the root path: {del_cmd}"
        );
    }

    // --- cleanup ---

    #[tokio::test]
    async fn test_cleanup_deletes_oldest_over_keep_limit() {
        // The input is intentionally out-of-order (c, b, a by path but gen 45/42/43)
        // to exercise `list_snapshots`'s sort, which must sort by timestamp suffix so
        // that the oldest snapshot (deploy-a-20240101T000000) is correctly identified
        // and deleted, regardless of the order returned by `btrfs subvolume list`.
        let btrfs_output = "ID 260 gen 45 top level 256 path .snapshots/deploy-c-20240103T000000\nID 258 gen 42 top level 256 path .snapshots/deploy-b-20240102T000000\nID 259 gen 43 top level 256 path .snapshots/deploy-a-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(btrfs_output), // list_snapshots
            ok("/"),          // delete_subvolume_tree: findmnt (Fix #93)
            ok(""),           // delete_subvolume_tree: btrfs subvolume list -o (no nested)
            ok(""),           // delete_subvolume_tree: btrfs subvolume delete (root)
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let deleted = m.cleanup("deploy", 2).await.unwrap();
        assert_eq!(deleted, 1);
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 4);
        let del_cmd = &recorded[3].2;
        assert!(del_cmd.contains("btrfs subvolume delete"));
        assert!(
            del_cmd.contains("deploy-a-20240101T000000"),
            "expected oldest snapshot in delete cmd: {del_cmd}"
        );
    }

    #[tokio::test]
    async fn test_cleanup_keeps_all_when_under_limit() {
        let btrfs_output = "ID 258 gen 42 top level 256 path .snapshots/deploy-b-20240102T000000\nID 259 gen 43 top level 256 path .snapshots/deploy-a-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(btrfs_output)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let deleted = m.cleanup("deploy", 3).await.unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(runner.recorded_calls().len(), 1);
    }

    #[tokio::test]
    async fn test_cleanup_empty_subvolumes_returns_zero() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let deleted = m.cleanup("deploy", 5).await.unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn test_cleanup_uses_delete_subvolume_tree_for_nested_snapshots() {
        let list_snapshots_output =
            "ID 260 gen 45 top level 256 path .snapshots/deploy-a-20240101T000000\n";
        let nested_list_output = "ID 261 gen 46 top level 256 path data/myapp/.snapshots/deploy-a-20240101T000000/nested\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_snapshots_output), // list_snapshots
            ok("/"),                   // delete_subvolume_tree: findmnt (Fix #93)
            ok(nested_list_output),    // delete_subvolume_tree: list nested
            ok(""),                    // delete_subvolume_tree: delete nested child
            ok(""),                    // delete_subvolume_tree: delete root snapshot
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let deleted = m.cleanup("deploy", 0).await.unwrap();
        assert_eq!(deleted, 1);
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 5);
        let nested_del = &recorded[3].2;
        assert!(
            nested_del.contains("nested"),
            "nested child deleted first: {nested_del}"
        );
        let root_del = &recorded[4].2;
        assert!(
            root_del.contains("deploy-a-20240101T000000"),
            "root deleted last: {root_del}"
        );
    }

    /// REGRESSION — Finding 3.5 (btrfs cleanup): a persistent delete failure must
    /// surface as an aggregated error rather than being silently ignored, preventing
    /// unbounded snapshot accumulation.
    ///
    /// Three snapshots with keep=1 → 2 deletions attempted.
    /// First delete fails; second succeeds.  cleanup() must return Err naming the
    /// failed snapshot and report the count of successful deletions.
    #[tokio::test]
    async fn test_cleanup_delete_failure_returns_aggregated_error() {
        let btrfs_output = "\
ID 258 gen 42 top level 256 path .snapshots/deploy-a-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/deploy-b-20240102T000000\n\
ID 260 gen 44 top level 256 path .snapshots/deploy-c-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(btrfs_output), // list_snapshots
            ok("/"),          // delete snap-a: findmnt
            ok(""),           // delete snap-a: list nested → empty
            // delete snap-a root → FAIL (e.g. subvolume is busy)
            Err(SshError::RemoteExit {
                node: "host".into(),
                code: 1,
                stderr: "ERROR: cannot delete 'deploy-a-20240101T000000': Device or resource busy"
                    .into(),
            }),
            ok("/"), // delete snap-b: findmnt
            ok(""),  // delete snap-b: list nested → empty
            ok(""),  // delete snap-b root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.cleanup("deploy", 1).await;
        assert!(
            result.is_err(),
            "cleanup must return Err when any snapshot deletion fails: {result:?}"
        );
        let err_msg = match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                e.to_string()
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("deploy-a-20240101T000000"),
            "error must name the failed snapshot: {err_msg}"
        );
        // snap-b succeeded → 1 deletion counted before error is returned
        assert!(
            err_msg.contains("deleted 1") || err_msg.contains("(deleted 1"),
            "error should report 1 successful deletion: {err_msg}"
        );
    }

    /// REGRESSION — Finding 3.5: when ALL deletions fail, cleanup must still return Err
    /// naming every failed snapshot (no silent accumulation).
    #[tokio::test]
    async fn test_cleanup_all_deletes_fail_returns_aggregated_error() {
        let btrfs_output = "\
ID 258 gen 42 top level 256 path .snapshots/deploy-a-20240101T000000\n\
ID 259 gen 43 top level 256 path .snapshots/deploy-b-20240102T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(btrfs_output), // list_snapshots (keep=0 → both to delete)
            ok("/"),          // delete snap-a: findmnt
            ok(""),           // delete snap-a: list nested → empty
            fail(1),          // delete snap-a root → FAIL
            ok("/"),          // delete snap-b: findmnt
            ok(""),           // delete snap-b: list nested → empty
            fail(1),          // delete snap-b root → FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.cleanup("deploy", 0).await;
        assert!(
            result.is_err(),
            "cleanup must return Err when all deletions fail: {result:?}"
        );
        let err_msg = match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                e.to_string()
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("deploy-a-20240101T000000"),
            "error must name first failed snapshot: {err_msg}"
        );
        assert!(
            err_msg.contains("deploy-b-20240102T000000"),
            "error must name second failed snapshot: {err_msg}"
        );
    }

    // --- reconstruct_abs_path (now try_reconstruct_abs_path) ---

    #[test]
    fn test_reconstruct_abs_path_typical() {
        let abs =
            try_reconstruct_abs_path("/data/myapp.old", "data/myapp.old/.snapshots/deploy-a", "/")
                .unwrap();
        assert_eq!(abs, "/data/myapp.old/.snapshots/deploy-a");
    }

    #[test]
    fn test_reconstruct_abs_path_empty_mount() {
        let abs =
            try_reconstruct_abs_path("/data/myapp.old", "data/myapp.old/.snapshots/deploy-a", "")
                .unwrap();
        assert_eq!(abs, "/data/myapp.old/.snapshots/deploy-a");
    }

    /// DS-3 regression: when the prefix strip fails, `try_reconstruct_abs_path`
    /// must return Err rather than silently using the last path component.
    /// The old code would have returned `/data/myapp.old/deploy-a` (wrong for
    /// a nested subvolume like `some/other/deploy-a`).
    #[test]
    fn test_reconstruct_abs_path_fallback_returns_err() {
        let result = try_reconstruct_abs_path("/data/myapp.old", "some/other/deploy-a", "/");
        assert!(
            result.is_err(),
            "prefix mismatch must return Err to avoid deleting the wrong subvolume"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("does not start with"),
            "error must explain the prefix mismatch: {msg}"
        );
    }

    /// DS-3 regression: nested subvolume whose path does NOT share the expected
    /// root_rel prefix must not produce a dangerously wrong absolute path.
    #[test]
    fn test_reconstruct_abs_path_nested_prefix_mismatch_is_err() {
        // Scenario: btrfs is mounted at /mnt/ssd, root_path is /mnt/ssd/myapp.old
        // (root_rel = "myapp.old"), but btrfs lists a subvol from a different tree:
        // "otherapp/nested/data".  The old fallback would have produced
        // "/mnt/ssd/myapp.old/data" — wrong directory, potential data loss.
        let result =
            try_reconstruct_abs_path("/mnt/ssd/myapp.old", "otherapp/nested/data", "/mnt/ssd");
        assert!(
            result.is_err(),
            "nested prefix mismatch must Err not silently produce wrong path"
        );
    }

    #[test]
    fn test_reconstruct_abs_path_non_root_mount() {
        let abs = try_reconstruct_abs_path(
            "/mnt/ssd/myapp.old",
            "myapp.old/.snapshots/deploy-abc",
            "/mnt/ssd",
        )
        .unwrap();
        assert_eq!(abs, "/mnt/ssd/myapp.old/.snapshots/deploy-abc");
    }

    #[test]
    fn test_reconstruct_abs_path_non_root_mount_trailing_slash() {
        let abs = try_reconstruct_abs_path(
            "/mnt/ssd/myapp.old",
            "myapp.old/.snapshots/deploy-abc",
            "/mnt/ssd/",
        )
        .unwrap();
        assert_eq!(abs, "/mnt/ssd/myapp.old/.snapshots/deploy-abc");
    }

    #[test]
    fn test_reconstruct_abs_path_deep_mount() {
        let abs = try_reconstruct_abs_path(
            "/mnt/storage/btrfs/myapp.old",
            "myapp.old/.snapshots/snap-1",
            "/mnt/storage/btrfs",
        )
        .unwrap();
        assert_eq!(abs, "/mnt/storage/btrfs/myapp.old/.snapshots/snap-1");
    }

    // --- fix #94: step-2 failure cleans up staging subvolume ---

    #[tokio::test]
    async fn test_rollback_step2_failure_cleans_up_staging() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot → ok
            fail(1), // step 2: mv live → .old → FAIL
            ok("/"), // findmnt for staging cleanup (Fix #93)
            ok(""),  // list nested of staging → empty
            ok(""),  // delete staging root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&[sid("/data/myapp/.snapshots/deploy-abc123-20240101T000000")])
            .await;
        assert!(result.is_err(), "rollback should fail when step-2 fails");
        match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                let msg = e.to_string();
                assert!(msg.contains("step-2"), "error should mention step-2: {msg}");
                assert!(
                    msg.contains("safe to retry"),
                    "error should indicate cleanup succeeded: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            7,
            "expected 7 SSH calls total: {recorded:?}"
        );
        let del_cmd = &recorded[6].2;
        assert!(
            del_cmd.contains("btrfs subvolume delete"),
            "call[6] should delete staging"
        );
        assert!(
            del_cmd.contains(".new-"),
            "staging path contains .new-: {del_cmd}"
        );
    }

    #[tokio::test]
    async fn test_rollback_step2_failure_names_staging_on_cleanup_fail() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot → ok
            fail(1), // step 2: mv → FAIL
            ok("/"), // findmnt (Fix #93)
            ok(""),  // list nested of staging → empty
            fail(1), // delete staging → also FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&[sid("/data/myapp/.snapshots/deploy-abc123-20240101T000000")])
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                let msg = e.to_string();
                assert!(
                    msg.contains(".new-"),
                    "error must name the staging path: {msg}"
                );
                assert!(msg.contains("step-2"), "error must mention step-2: {msg}");
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- fix #73: step-3 failure restores live from .old ---

    #[tokio::test]
    async fn test_rollback_step3_failure_restores_service() {
        // After step-3 fails and the restore succeeds, FINDING 2.16 adds a best-effort
        // staging cleanup (3 extra calls: findmnt, list, delete-staging).
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            ok(""),  // recovery: mv .old → live ok
            ok("/"), // staging cleanup: findmnt (FINDING 2.16)
            ok(""),  // staging cleanup: list nested → empty
            ok(""),  // staging cleanup: delete staging root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&[sid("/data/myapp/.snapshots/deploy-abc123-20240101T000000")])
            .await;
        assert!(result.is_err(), "rollback should fail when step-3 fails");
        match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                let msg = e.to_string();
                assert!(msg.contains("step-3"), "error must mention step-3: {msg}");
                assert!(
                    msg.contains("service is running") || msg.contains("restored"),
                    "error must confirm service restoration: {msg}"
                );
                // Staging was cleaned up successfully, so error says "safe to retry".
                assert!(
                    msg.contains("safe to retry"),
                    "error must say safe to retry when staging cleanup succeeded: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_rollback_step3_failure_with_failed_recovery_names_both_paths() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            fail(1), // recovery: mv .old → live FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&[sid("/data/myapp/.snapshots/deploy-abc123-20240101T000000")])
            .await;
        assert!(result.is_err());
        match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                let msg = e.to_string();
                assert!(msg.contains("step-3"), "error must mention step-3: {msg}");
                assert!(msg.contains(".old"), "error must name .old path: {msg}");
                assert!(msg.contains(".new-"), "error must name staging path: {msg}");
                assert!(
                    msg.contains("DOWN") || msg.contains("Manual intervention"),
                    "error must declare service down: {msg}"
                );
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        }
    }

    // --- #138: multi-subvolume snapshot atomicity ---

    #[tokio::test]
    async fn test_snapshot_first_succeeds_second_fails_rolls_back_created() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // subvolume_exists /data/myapp → exists
            ok(""),  // snapshot /data/myapp → ok
            ok(""),  // subvolume_exists /data/otherapp → exists
            fail(1), // snapshot /data/otherapp → fail
            ok("/"), // findmnt for cleanup (Fix #93)
            ok(""),  // list nested of snap1 → empty
            ok(""),  // delete snap1 root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol(), subvol2()]);
        let result = m.snapshot("deploy", "abc123").await;
        assert!(result.is_err(), "should return Err when any subvol fails");
        let err_msg = match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                e.to_string()
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("/data/otherapp"),
            "error must name the failing subvolume: {err_msg}"
        );
        assert!(
            err_msg.contains("/data/myapp"),
            "error must name the rolled-back snapshot: {err_msg}"
        );
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 7, "expected 7 SSH calls: {recorded:?}");
        let cleanup_cmd = &recorded[6].2;
        assert!(
            cleanup_cmd.contains("btrfs subvolume delete"),
            "call[6] must be the compensating delete: {cleanup_cmd}"
        );
        assert!(
            cleanup_cmd.contains("/data/myapp/.snapshots/"),
            "compensating delete must target subvol 1's snapshot: {cleanup_cmd}"
        );
    }

    // --- FINDING 2.15: delete_subvolume_tree depth-sort regression ---

    /// Regression for FINDING 2.15: when path length and component depth disagree,
    /// the deeper path must still be deleted first.
    ///
    /// `data/myapp.old/a-subvol-with-a-long-name` — depth 3, length 41
    /// `data/myapp.old/x/y`                        — depth 4, length 20
    ///
    /// Sorting by length would put the depth-3 path first (length 41 > 20),
    /// causing a non-empty-parent delete to fail.  Sorting by component count
    /// puts depth-4 first (correct).
    #[test]
    fn test_delete_subvolume_tree_sort_depth_beats_length() {
        // Paths where byte-length ordering and depth ordering disagree.
        let mut paths = vec![
            "data/myapp.old/a-subvol-with-a-long-name".to_string(), // depth 3, len 41
            "data/myapp.old/x/y".to_string(),                       // depth 4, len 20
        ];
        paths.sort_by_key(|b| std::cmp::Reverse(b.split('/').count()));
        assert_eq!(
            paths[0], "data/myapp.old/x/y",
            "depth-4 path must sort first: {:?}",
            paths
        );
        assert_eq!(
            paths[1], "data/myapp.old/a-subvol-with-a-long-name",
            "depth-3 path must sort second: {:?}",
            paths
        );
    }

    /// Same regression via the full `delete_subvolume_tree` code path,
    /// asserting the emitted delete command order via `recorded_calls`.
    #[tokio::test]
    async fn test_delete_subvolume_tree_depth_order_emits_deeper_first() {
        // The long-name path (depth 3) is listed before the short deep path
        // (depth 4) by `btrfs subvolume list` output, which is the triggering
        // order for the bug.
        let list_output = "\
ID 260 gen 45 top level 256 path data/myapp.old/a-subvol-with-a-long-name\n\
ID 261 gen 46 top level 256 path data/myapp.old/x/y\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"),         // findmnt: mount point is /
            ok(list_output), // list nested subvolumes
            ok(""),          // delete depth-4 first: data/myapp.old/x/y
            ok(""),          // delete depth-3 next: data/myapp.old/a-subvol-with-a-long-name
            ok(""),          // delete root: /data/myapp.old
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.delete_subvolume_tree("/data/myapp.old").await.unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 5, "expected 5 calls");

        let first_delete = &recorded[2].2;
        assert!(
            first_delete.contains("myapp.old/x/y"),
            "depth-4 path ('x/y') must be deleted first: {first_delete}"
        );
        let second_delete = &recorded[3].2;
        assert!(
            second_delete.contains("a-subvol-with-a-long-name"),
            "depth-3 long-name path must be deleted second: {second_delete}"
        );
    }

    // --- FINDING 2.16: rollback step-3 failure cleans up staging ---

    /// Regression for FINDING 2.16: when step-3 fails but live was restored from
    /// .old, the staging subvolume must be cleaned up (best-effort) so the stale
    /// .new-* guard does not block the next retry.
    #[tokio::test]
    async fn test_rollback_step3_failure_attempts_staging_cleanup() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            ok(""),  // recovery: mv .old → live ok
            ok("/"), // findmnt for staging cleanup (Fix #93)
            ok(""),  // list nested of staging → empty
            ok(""),  // delete staging root → ok
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&[sid("/data/myapp/.snapshots/deploy-abc123-20240101T000000")])
            .await;
        assert!(result.is_err(), "rollback must fail when step-3 fails");

        let recorded = runner.recorded_calls();
        // 9 calls: stale-old, stale-new, step1, step2, step3, restore, findmnt, list, delete-staging
        assert_eq!(
            recorded.len(),
            9,
            "expected 9 SSH calls including staging cleanup: {recorded:?}"
        );

        // The staging delete must target a .new- path.
        let del_staging = &recorded[8].2;
        assert!(
            del_staging.contains("btrfs subvolume delete"),
            "call[8] must be btrfs subvolume delete: {del_staging}"
        );
        assert!(
            del_staging.contains(".new-"),
            "call[8] must delete the staging .new- path: {del_staging}"
        );

        // The error message must confirm staging was cleaned up (safe to retry).
        let err_msg = match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                e.to_string()
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("safe to retry"),
            "error must say safe to retry when staging cleanup succeeded: {err_msg}"
        );
        assert!(
            err_msg.contains("step-3"),
            "error must mention step-3: {err_msg}"
        );
    }

    /// When the step-3 best-effort staging cleanup itself fails, the error must
    /// mention the original step-3 failure and instruct manual intervention.
    #[tokio::test]
    async fn test_rollback_step3_failure_staging_cleanup_fail_reflected_in_error() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old not found
            ok(""),  // .new-* not found
            ok(""),  // step 1: snapshot ok
            ok(""),  // step 2: mv live → .old ok
            fail(1), // step 3: mv .new → live FAIL
            ok(""),  // recovery: mv .old → live ok
            ok("/"), // findmnt for staging cleanup
            ok(""),  // list nested of staging → empty
            fail(1), // delete staging root → FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m
            .rollback(&[sid("/data/myapp/.snapshots/deploy-abc123-20240101T000000")])
            .await;
        assert!(result.is_err());
        let err_msg = match result.unwrap_err() {
            ref e @ (FsError::Btrfs(_) | FsError::BtrfsOp { .. } | FsError::BtrfsMulti { .. }) => {
                e.to_string()
            }
            other => panic!("expected Btrfs error, got {other:?}"),
        };
        assert!(
            err_msg.contains("step-3"),
            "error must mention step-3: {err_msg}"
        );
        assert!(
            err_msg.contains("manually"),
            "error must instruct manual intervention for staging: {err_msg}"
        );
        assert!(
            err_msg.contains(".new-"),
            "error must name the staging path: {err_msg}"
        );
    }

    // --- THEME 3.5: subvolume_exists infra-error propagation ---

    /// RemoteExit (non-zero remote exit) → Ok(false): genuine "not found" path.
    #[tokio::test]
    async fn test_subvolume_exists_remote_exit_is_not_found() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::RemoteExit {
            node: "host".into(),
            code: 1,
            stderr: String::new(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.subvolume_exists("/data/myapp").await;
        assert!(
            result.is_ok(),
            "RemoteExit must map to Ok(false), not Err: {result:?}"
        );
        assert!(!result.unwrap(), "RemoteExit must map to Ok(false)");
    }

    /// Signaled (infrastructure failure) → Err, not Ok(false).
    #[tokio::test]
    async fn test_subvolume_exists_signaled_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Signaled {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.subvolume_exists("/data/myapp").await;
        assert!(
            result.is_err(),
            "Signaled must propagate as Err, not be swallowed as Ok(false): {result:?}"
        );
    }

    /// Spawn (infrastructure failure) → Err, not Ok(false).
    #[tokio::test]
    async fn test_subvolume_exists_spawn_error_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Spawn {
            node: "host".into(),
            reason: "ssh binary not found".into(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.subvolume_exists("/data/myapp").await;
        assert!(
            result.is_err(),
            "Spawn error must propagate as Err: {result:?}"
        );
    }

    /// Timeout (infrastructure failure) → Err, not Ok(false).
    #[tokio::test]
    async fn test_subvolume_exists_timeout_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let result = m.subvolume_exists("/data/myapp").await;
        assert!(result.is_err(), "Timeout must propagate as Err: {result:?}");
    }

    // --- THEME 3.6: stat --printf emits real tab ---

    /// Confirm that `validate_subvolume` emits `stat --printf` (not `stat -c`) so
    /// GNU stat writes a literal tab rather than the two-character sequence `\t`.
    #[tokio::test]
    async fn test_validate_subvolume_stat_uses_printf() {
        // Call 0: subvolume_exists (btrfs subvolume show) → exists
        // Call 1: stat --printf → owner\tgroup
        let runner = Arc::new(MockSshRunner::new(vec![ok(""), ok("deploy\tdeploy")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.validate_subvolume(&subvol()).await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2, "expected 2 calls");
        let stat_cmd = &recorded[1].2;
        assert!(
            stat_cmd.contains("--printf"),
            "stat command must use --printf, not -c: {stat_cmd}"
        );
        assert!(
            !stat_cmd.contains("stat -c"),
            "stat command must not use -c format flag: {stat_cmd}"
        );
    }

    // --- command construction ---

    /// A value `shlex` refuses to quote aborts command construction with this
    /// backend's own error text, and nothing reaches the wire — never an
    /// unquoted splice.
    #[tokio::test]
    async fn test_unquotable_value_errors_and_issues_no_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(
            Arc::clone(&runner),
            vec![SubvolumeConfig {
                path: "/data/bad\0path".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
            }],
        );
        let err = m
            .snapshot_one(&m.subvolumes[0], "deploy-abc-20240101T000000")
            .await
            .expect_err("a null byte in a subvolume path must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("shell_quote"),
            "error message should mention shell_quote: {msg}"
        );
        assert!(
            runner.recorded_calls().is_empty(),
            "no command may reach the wire for an unquotable value: {:?}",
            runner.recorded_calls()
        );
    }

    /// A value needing quotes reaches the command as one quoted token rather
    /// than as several shell words.
    #[tokio::test]
    async fn test_value_with_spaces_is_quoted_in_the_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(
            Arc::clone(&runner),
            vec![SubvolumeConfig {
                path: "/data/my app".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
            }],
        );
        m.snapshot_one(&m.subvolumes[0], "deploy-abc-20240101T000000")
            .await
            .expect("snapshot_one should succeed");
        let calls = runner.recorded_calls();
        assert_eq!(calls.len(), 1, "expected exactly one command: {calls:?}");
        assert!(
            calls[0].2.contains("'/data/my app'"),
            "spaced path must be single-quoted: {}",
            calls[0].2
        );
    }

    // ── GOLDEN COMMAND SEQUENCES ─────────────────────────────────────────────
    //
    // The tests above assert that command *fragments* appear.  The tests below
    // pin the EXACT ordered list of shell command strings `rollback_one` emits —
    // full strings, in order, including argument order and shell quoting.
    //
    // They exist for one reason: the rollback sequence in this file is
    // safety-critical and preserved byte-for-byte (see the module header).  Any
    // relocation or refactor of this backend must leave the SSH boundary
    // observably identical, and these goldens are the proof.  A reordered step,
    // a dropped cleanup branch, a changed flag, or a lost quote fails here.
    //
    // Safety invariants riding on these goldens:
    //   * The step-1 staging snapshot is WRITABLE — `btrfs subvolume snapshot`
    //     with no `-r`.  A read-only staging subvolume would be swapped over the
    //     live path and the service would come back read-only.
    //   * The stale-artifact guards run BEFORE anything mutating; when either
    //     trips, no `mv` and no `btrfs subvolume snapshot` reaches the host.
    //   * On a step-2 failure the live subvolume is never moved, and the staging
    //     subvolume created by step 1 is torn down.
    //   * On a step-3 failure the `.old → live` restore is attempted before the
    //     staging teardown, so the service comes back first.

    /// Placeholder substituted for the `%Y%m%dT%H%M%S%3f` staging nonce.
    const NONCE: &str = "<NONCE>";

    /// Number of characters in a `%Y%m%dT%H%M%S%3f` nonce: `20240101T000000123`.
    const NONCE_LEN: usize = 18;

    /// Replace the timestamp nonce in `{live}.new-{nonce}` staging paths with
    /// [`NONCE`] so golden command sequences compare deterministically.
    ///
    /// `rollback_one` derives the nonce from `Utc::now()`, so it is the one part
    /// of the emitted commands that cannot be pinned literally.  Only a full
    /// `.new-` + `%Y%m%dT%H%M%S%3f` match is rewritten: the `.new-*` glob in the
    /// stale-staging guard is deliberately left alone so that command is still
    /// compared verbatim.
    ///
    /// Written by hand rather than with a regex so the test module needs no new
    /// dependency; `normalize_nonce_*` below pins its behaviour.
    fn normalize_nonce(cmd: &str) -> String {
        const MARKER: &str = ".new-";
        let mut out = String::with_capacity(cmd.len());
        let mut rest = cmd;
        while let Some(pos) = rest.find(MARKER) {
            out.push_str(&rest[..pos]);
            out.push_str(MARKER);
            let after = &rest[pos + MARKER.len()..];
            let tail: Vec<char> = after.chars().take(NONCE_LEN).collect();
            let is_nonce = tail.len() == NONCE_LEN
                && tail[..8].iter().all(char::is_ascii_digit)
                && tail[8] == 'T'
                && tail[9..].iter().all(char::is_ascii_digit);
            if is_nonce {
                out.push_str(NONCE);
                rest = &after[NONCE_LEN..];
            } else {
                rest = after;
            }
        }
        out.push_str(rest);
        out
    }

    /// The exact ordered command strings issued to `runner`, nonce-normalised,
    /// asserting every call was addressed to the expected host and user.
    fn commands(runner: &MockSshRunner) -> Vec<String> {
        runner
            .recorded_calls()
            .into_iter()
            .map(|(host, user, cmd)| {
                assert_eq!(host, "host", "unexpected target host for `{cmd}`");
                assert_eq!(user, "deploy", "unexpected target user for `{cmd}`");
                normalize_nonce(&cmd)
            })
            .collect()
    }

    fn assert_commands(actual: &[String], expected: &[&str]) {
        let actual: Vec<&str> = actual.iter().map(String::as_str).collect();
        assert_eq!(actual, expected, "golden command sequence mismatch");
    }

    /// SAFETY: no code path may emit a recursive btrfs snapshot.
    fn assert_no_recursive_snapshot(actual: &[String]) {
        for cmd in actual {
            assert!(
                !cmd.contains("subvolume snapshot -r"),
                "rollback must never take a recursive snapshot: {cmd}"
            );
        }
    }

    const SNAP_ID: &str = "/data/myapp/.snapshots/deploy-abc123-20240101T000000";

    #[test]
    fn normalize_nonce_rewrites_a_full_timestamp_nonce() {
        assert_eq!(
            normalize_nonce("sudo mv /data/myapp.new-20240101T000000123 /data/myapp"),
            "sudo mv /data/myapp.new-<NONCE> /data/myapp"
        );
    }

    #[test]
    fn normalize_nonce_leaves_the_glob_guard_untouched() {
        // The stale-staging guard uses a literal `.new-*` glob, not a nonce; it
        // must survive normalisation so that command is compared verbatim.
        assert_eq!(
            normalize_nonce("find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1"),
            "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1"
        );
    }

    #[test]
    fn normalize_nonce_leaves_a_short_suffix_untouched() {
        assert_eq!(
            normalize_nonce("/data/myapp.new-2024"),
            "/data/myapp.new-2024"
        );
    }

    /// GOLDEN: the full 8-command happy-path rollback sequence.
    ///
    ///   0  stale `.old` guard
    ///   1  stale `.new-*` guard
    ///   2  step 1 — writable staging snapshot
    ///   3  step 2 — mv live → .old
    ///   4  step 3 — atomic mv staging → live
    ///   5  step 4 — findmnt for the .old teardown
    ///   6  step 4 — list nested subvolumes of .old
    ///   7  step 4 — delete .old
    #[tokio::test]
    async fn golden_rollback_happy_path_command_sequence() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old absent
            ok(""),  // .new-* glob: no match
            ok(""),  // step 1
            ok(""),  // step 2
            ok(""),  // step 3
            ok("/"), // step 4: findmnt
            ok(""),  // step 4: no nested subvolumes
            ok(""),  // step 4: delete .old
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.rollback_one(&sid(SNAP_ID)).await.unwrap();

        let actual = commands(&runner);
        assert_commands(
            &actual,
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "sudo mv /data/myapp.new-<NONCE> /data/myapp",
                "findmnt -n -o TARGET --target /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume list -o /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume delete /data/myapp.old",
            ],
        );
        assert_no_recursive_snapshot(&actual);
    }

    /// GOLDEN: the step-4 teardown of `.old` deletes nested subvolumes
    /// deepest-first, with fully reconstructed absolute paths, before the root.
    #[tokio::test]
    async fn golden_rollback_happy_path_nested_old_teardown_sequence() {
        // Reported relative to the filesystem mount point (`/` here).  The
        // `.snapshots/...` entry is one component deeper than `cache`, so it
        // must be deleted first.
        let nested = concat!(
            "ID 258 gen 42 top level 256 path data/myapp.old/cache\n",
            "ID 259 gen 43 top level 256 path \
             data/myapp.old/.snapshots/deploy-abc123-20240101T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),     // .old absent
            ok(""),     // .new-* glob: no match
            ok(""),     // step 1
            ok(""),     // step 2
            ok(""),     // step 3
            ok("/"),    // step 4: findmnt
            ok(nested), // step 4: two nested subvolumes
            ok(""),     // step 4: delete deepest nested
            ok(""),     // step 4: delete shallower nested
            ok(""),     // step 4: delete .old root
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.rollback_one(&sid(SNAP_ID)).await.unwrap();

        assert_commands(
            &commands(&runner),
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "sudo mv /data/myapp.new-<NONCE> /data/myapp",
                "findmnt -n -o TARGET --target /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume list -o /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume delete \
                 /data/myapp.old/.snapshots/deploy-abc123-20240101T000000",
                "sudo btrfs subvolume delete /data/myapp.old/cache",
                "sudo btrfs subvolume delete /data/myapp.old",
            ],
        );
    }

    /// GOLDEN: a step-4 teardown failure is non-fatal — the rollback still
    /// succeeds and no extra command is issued.
    #[tokio::test]
    async fn golden_rollback_step4_cleanup_failure_still_succeeds() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old absent
            ok(""),  // .new-* glob: no match
            ok(""),  // step 1
            ok(""),  // step 2
            ok(""),  // step 3
            ok("/"), // step 4: findmnt
            ok(""),  // step 4: no nested subvolumes
            fail(1), // step 4: delete .old → FAIL (non-fatal)
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.rollback_one(&sid(SNAP_ID))
            .await
            .expect("step-4 cleanup failure must not fail the rollback");

        assert_commands(
            &commands(&runner),
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "sudo mv /data/myapp.new-<NONCE> /data/myapp",
                "findmnt -n -o TARGET --target /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume list -o /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume delete /data/myapp.old",
            ],
        );
    }

    /// GOLDEN: an unparseable snapshot id is rejected before any SSH call.
    ///
    /// The rejection moved from `rollback_one` into `SnapshotId::parse`, which
    /// is stricter, not weaker: the id never becomes a value at all, so no
    /// caller can even reach `rollback_one` with it. The message is unchanged.
    #[tokio::test]
    async fn golden_rollback_invalid_snapshot_id_emits_no_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = SnapshotId::parse(
            Backend::Btrfs,
            "/data/myapp/deploy-abc123",
            &PathGuard::new(),
        )
        .expect_err("a snapshot id without /.snapshots/ must be rejected");
        assert!(
            matches!(&err, FsError::Btrfs(msg) if msg.contains("Invalid snapshot path format")),
            "unexpected error: {err:?}"
        );
        // `m` exists only to prove nothing reached the transport.
        let _ = &m;
        assert_commands(&commands(&runner), &[]);
    }

    /// GOLDEN: a stale `.old` artifact stops the rollback after the first guard.
    /// Nothing mutating is emitted.
    #[tokio::test]
    async fn golden_rollback_stale_old_guard_emits_one_command() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/data/myapp.old"), // .old EXISTS
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a stale .old artifact must refuse the rollback");
        assert!(
            matches!(&err, FsError::Btrfs(msg) if msg.contains("Stale rollback artifact exists at /data/myapp.old")),
            "unexpected error: {err:?}"
        );
        assert_commands(
            &commands(&runner),
            &["find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1"],
        );
    }

    /// GOLDEN: a stale `.new-*` staging path stops the rollback after the second
    /// guard.  Nothing mutating is emitted.
    #[tokio::test]
    async fn golden_rollback_stale_staging_guard_emits_two_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),                                   // .old absent
            ok("/data/myapp.new-20240101T000000123"), // .new-* glob MATCHES
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a stale staging path must refuse the rollback");
        assert!(
            matches!(&err, FsError::Btrfs(msg) if msg.contains("Stale rollback staging path matching /data/myapp.new-*")),
            "unexpected error: {err:?}"
        );
        assert_commands(
            &commands(&runner),
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
            ],
        );
    }

    /// GOLDEN: an infrastructure failure in the `.new-*` guard aborts before any
    /// mutation rather than being read as "no stale staging path".
    #[tokio::test]
    async fn golden_rollback_staging_guard_infra_error_emits_two_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),    // .old absent
            fail(255), // .new-* glob → SshError::Connection
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("an SSH failure in the staging guard must abort the rollback");
        assert!(matches!(err, FsError::Ssh(_)), "unexpected error: {err:?}");
        assert_commands(
            &commands(&runner),
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
            ],
        );
    }

    /// GOLDEN: a step-1 failure stops before the live subvolume is touched — no
    /// `mv` is emitted at all, and there is no staging subvolume to tear down.
    #[tokio::test]
    async fn golden_rollback_step1_failure_emits_no_mv() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old absent
            ok(""),  // .new-* glob: no match
            fail(1), // step 1 → FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a step-1 failure must fail the rollback");
        // The step-1 failure keeps the remote exit that caused it: the
        // rendered message is unchanged, and `source()` still reaches the
        // `SshError`.
        assert!(
            matches!(
                &err,
                FsError::BtrfsOp { context, source: SshError::RemoteExit { .. } }
                    if context == "Rollback step-1 failed"
            ),
            "unexpected error: {err:?}"
        );
        assert!(
            err.to_string().contains("Rollback step-1 failed"),
            "unexpected error text: {err}"
        );

        let actual = commands(&runner);
        assert_commands(
            &actual,
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
            ],
        );
        for cmd in &actual {
            assert!(
                !cmd.contains(" mv "),
                "step-1 failure must not move anything: {cmd}"
            );
        }
    }

    /// GOLDEN: a step-2 failure leaves the live subvolume in place and tears the
    /// staging subvolume down (fix #94).  Crucially, the step-3 atomic rename
    /// over the live path is never issued.
    #[tokio::test]
    async fn golden_rollback_step2_failure_command_sequence() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old absent
            ok(""),  // .new-* glob: no match
            ok(""),  // step 1
            fail(1), // step 2 → FAIL
            ok("/"), // staging teardown: findmnt
            ok(""),  // staging teardown: no nested subvolumes
            ok(""),  // staging teardown: delete staging
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a step-2 failure must fail the rollback");
        assert!(
            matches!(&err, FsError::BtrfsMulti { summary: msg, .. }
                if msg.contains("Rollback step-2 failed") && msg.contains("safe to retry")),
            "unexpected error: {err:?}"
        );
        // The step's own cause is kept rather than spliced into the sentence.
        assert!(
            matches!(
                err.failures()[0].ssh_cause(),
                Some(SshError::RemoteExit { .. })
            ),
            "step-2's cause must survive: {err:?}"
        );

        let actual = commands(&runner);
        assert_commands(
            &actual,
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "findmnt -n -o TARGET --target /data/myapp.new-<NONCE> 2>/dev/null",
                "sudo btrfs subvolume list -o /data/myapp.new-<NONCE> 2>/dev/null",
                "sudo btrfs subvolume delete /data/myapp.new-<NONCE>",
            ],
        );
        assert!(
            !actual.contains(&"sudo mv /data/myapp.new-<NONCE> /data/myapp".to_string()),
            "the atomic rename over the live path must never run after a step-2 \
             failure: {actual:?}"
        );
    }

    /// GOLDEN: when the step-2 staging teardown itself fails the command
    /// sequence is unchanged; only the returned error differs.
    #[tokio::test]
    async fn golden_rollback_step2_failure_with_failed_cleanup_command_sequence() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old absent
            ok(""),  // .new-* glob: no match
            ok(""),  // step 1
            fail(1), // step 2 → FAIL
            ok("/"), // staging teardown: findmnt
            ok(""),  // staging teardown: no nested subvolumes
            fail(1), // staging teardown: delete staging → FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a step-2 failure must fail the rollback");
        assert!(
            matches!(&err, FsError::BtrfsMulti { summary: msg, .. }
                if msg.contains("Rollback step-2 failed")
                    && msg.contains("also failed to clean up staging subvolume at /data/myapp.new-")),
            "unexpected error: {err:?}"
        );
        // Two independent failures, each keeping its own cause: the step, and
        // the cleanup that could not undo it.
        assert_eq!(err.failures().len(), 2, "{err:?}");
        assert_eq!(err.failures()[0].context, "Rollback step-2");
        assert!(
            err.failures()[1]
                .context
                .starts_with("staging cleanup at /data/myapp.new-"),
            "{err:?}"
        );

        assert_commands(
            &commands(&runner),
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "findmnt -n -o TARGET --target /data/myapp.new-<NONCE> 2>/dev/null",
                "sudo btrfs subvolume list -o /data/myapp.new-<NONCE> 2>/dev/null",
                "sudo btrfs subvolume delete /data/myapp.new-<NONCE>",
            ],
        );
    }

    /// GOLDEN: a step-3 failure restores the live path from `.old` FIRST (fix
    /// #73) and only then tears the staging subvolume down (finding 2.16).  The
    /// restore must be call 5 — the service comes back before any cleanup.
    #[tokio::test]
    async fn golden_rollback_step3_failure_restore_ok_command_sequence() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old absent
            ok(""),  // .new-* glob: no match
            ok(""),  // step 1
            ok(""),  // step 2
            fail(1), // step 3 → FAIL
            ok(""),  // recovery: mv .old → live
            ok("/"), // staging teardown: findmnt
            ok(""),  // staging teardown: no nested subvolumes
            ok(""),  // staging teardown: delete staging
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a step-3 failure must fail the rollback");
        assert!(
            matches!(&err, FsError::BtrfsMulti { summary: msg, .. }
                if msg.contains("Rollback step-3 failed")
                    && msg.contains("has been restored from /data/myapp.old")
                    && msg.contains("safe to retry")),
            "unexpected error: {err:?}"
        );
        assert_eq!(err.failures().len(), 1, "{err:?}");
        assert!(
            matches!(
                err.failures()[0].ssh_cause(),
                Some(SshError::RemoteExit { .. })
            ),
            "step-3's cause must survive: {err:?}"
        );

        assert_commands(
            &commands(&runner),
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "sudo mv /data/myapp.new-<NONCE> /data/myapp",
                "sudo mv /data/myapp.old /data/myapp",
                "findmnt -n -o TARGET --target /data/myapp.new-<NONCE> 2>/dev/null",
                "sudo btrfs subvolume list -o /data/myapp.new-<NONCE> 2>/dev/null",
                "sudo btrfs subvolume delete /data/myapp.new-<NONCE>",
            ],
        );
    }

    /// GOLDEN: when the step-3 staging teardown fails the sequence is unchanged;
    /// only the returned error differs (manual removal demanded).
    #[tokio::test]
    async fn golden_rollback_step3_failure_with_failed_cleanup_command_sequence() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old absent
            ok(""),  // .new-* glob: no match
            ok(""),  // step 1
            ok(""),  // step 2
            fail(1), // step 3 → FAIL
            ok(""),  // recovery: mv .old → live
            ok("/"), // staging teardown: findmnt
            ok(""),  // staging teardown: no nested subvolumes
            fail(1), // staging teardown: delete staging → FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a step-3 failure must fail the rollback");
        assert!(
            matches!(&err, FsError::BtrfsMulti { summary: msg, .. }
                if msg.contains("Rollback step-3 failed")
                    && msg.contains("could NOT be cleaned up")
                    && msg.contains("remove it manually")),
            "unexpected error: {err:?}"
        );
        // The cleanup failure is its own item, so *why* it could not be
        // removed is still inspectable, not just the instruction to do it
        // by hand.
        assert_eq!(err.failures().len(), 2, "{err:?}");
        assert!(
            err.failures()[1]
                .context
                .starts_with("staging cleanup at /data/myapp.new-"),
            "{err:?}"
        );

        assert_commands(
            &commands(&runner),
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "sudo mv /data/myapp.new-<NONCE> /data/myapp",
                "sudo mv /data/myapp.old /data/myapp",
                "findmnt -n -o TARGET --target /data/myapp.new-<NONCE> 2>/dev/null",
                "sudo btrfs subvolume list -o /data/myapp.new-<NONCE> 2>/dev/null",
                "sudo btrfs subvolume delete /data/myapp.new-<NONCE>",
            ],
        );
    }

    /// GOLDEN: when both step 3 AND the `.old → live` recovery fail, the
    /// sequence STOPS.  No staging teardown is attempted: the live slot is
    /// vacant and both artifacts must be left on disk for the operator.
    #[tokio::test]
    async fn golden_rollback_step3_failure_restore_fails_command_sequence() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old absent
            ok(""),  // .new-* glob: no match
            ok(""),  // step 1
            ok(""),  // step 2
            fail(1), // step 3 → FAIL
            fail(1), // recovery: mv .old → live → FAIL
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a failed recovery must fail the rollback");
        assert!(
            matches!(&err, FsError::BtrfsMulti { summary: msg, .. }
                if msg.contains("Rollback step-3 failed")
                    && msg.contains("Service is DOWN")
                    && msg.contains("Manual intervention required")),
            "unexpected error: {err:?}"
        );
        // Two failures with a cause each: the swap, and the recovery that
        // could not undo it. The worst state this backend can reach is also
        // the one where "why" matters most.
        assert_eq!(err.failures().len(), 2, "{err:?}");
        assert_eq!(err.failures()[0].context, "Rollback step-3");
        assert!(
            err.failures()[1].context.starts_with("recovery mv "),
            "{err:?}"
        );
        assert!(
            err.failures()
                .iter()
                .all(|f| matches!(f.ssh_cause(), Some(SshError::RemoteExit { .. }))),
            "both causes must survive: {err:?}"
        );

        let actual = commands(&runner);
        assert_commands(
            &actual,
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "sudo mv /data/myapp.new-<NONCE> /data/myapp",
                "sudo mv /data/myapp.old /data/myapp",
            ],
        );
        for cmd in &actual {
            assert!(
                !cmd.contains("subvolume delete"),
                "nothing may be deleted while the live slot is vacant: {cmd}"
            );
        }
    }

    /// GOLDEN: `rollback` over two snapshots runs the two per-subvolume
    /// sequences back to back, in the order given, with no interleaving.
    #[tokio::test]
    async fn golden_rollback_multi_snapshot_sequences_run_in_order() {
        let runner = Arc::new(MockSshRunner::new(vec![
            // /data/myapp
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("/"),
            ok(""),
            ok(""),
            // /data/otherapp
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("/"),
            ok(""),
            ok(""),
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol(), subvol2()]);
        m.rollback(&[
            sid(SNAP_ID),
            sid("/data/otherapp/.snapshots/deploy-abc123-20240101T000000"),
        ])
        .await
        .unwrap();

        assert_commands(
            &commands(&runner),
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "sudo mv /data/myapp.new-<NONCE> /data/myapp",
                "findmnt -n -o TARGET --target /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume list -o /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume delete /data/myapp.old",
                "find /data -maxdepth 1 -name otherapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'otherapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/otherapp/.snapshots/deploy-abc123-20240101T000000 \
                 /data/otherapp.new-<NONCE>",
                "sudo mv /data/otherapp /data/otherapp.old",
                "sudo mv /data/otherapp.new-<NONCE> /data/otherapp",
                "findmnt -n -o TARGET --target /data/otherapp.old 2>/dev/null",
                "sudo btrfs subvolume list -o /data/otherapp.old 2>/dev/null",
                "sudo btrfs subvolume delete /data/otherapp.old",
            ],
        );
    }

    // ── observer seam ────────────────────────────────────────────────────────
    //
    // This backend used to narrate through `output::log_*`, whose
    // `log_info`/`log_step` print unconditionally to stdout.  Now that it
    // lives in `hlctrl-core`, `hlctrl-cli` and `hlctrl-mcp` reach it too and
    // both put machine-readable results on stdout, so the narration goes
    // through `FsObserver` instead — and to `tracing`, never stdout, when no
    // observer is attached.

    /// Records every message the manager emits, tagged with its level.
    #[derive(Default)]
    struct RecordingObserver {
        events: std::sync::Mutex<Vec<(&'static str, String)>>,
    }

    impl RecordingObserver {
        fn events(&self) -> Vec<(&'static str, String)> {
            self.events.lock().unwrap().clone()
        }
    }

    impl FsObserver for RecordingObserver {
        fn info(&self, message: &str) {
            self.events.lock().unwrap().push(("info", message.into()));
        }
        fn step(&self, message: &str) {
            self.events.lock().unwrap().push(("step", message.into()));
        }
        fn warn(&self, message: &str) {
            self.events.lock().unwrap().push(("warn", message.into()));
        }
    }

    /// Two subvolumes, one present and one absent, so a single `snapshot()`
    /// call exercises all three observer levels: `step` for the phase
    /// banner, `info` for the created snapshot, `warn` for the missing
    /// subvolume.
    fn narrating_runner() -> Arc<MockSshRunner> {
        Arc::new(MockSshRunner::new(vec![
            ok(""),  // subvolume_exists(/data/myapp) → true
            ok(""),  // btrfs subvolume snapshot -r
            fail(1), // subvolume_exists(/data/otherapp) → false
        ]))
    }

    /// Substrings that appear in the narration and nowhere in libtest's own
    /// output — the needles the no-stdout probe looks for.
    const NARRATION_MARKERS: [&str; 3] = [
        "Creating Btrfs snapshots (",
        "does not exist, skipping snapshot",
        "/data/myapp/.snapshots/deploy-",
    ];

    #[test]
    fn manager_has_no_observer_by_default() {
        let m = mgr(Arc::new(MockSshRunner::new(vec![])), vec![subvol()]);
        assert!(
            m.observer.is_none(),
            "a freshly constructed manager must narrate to nobody"
        );
    }

    #[tokio::test]
    async fn observer_receives_step_info_and_warn() {
        let recorder = Arc::new(RecordingObserver::default());
        let runner = narrating_runner();
        let m = mgr(Arc::clone(&runner), vec![subvol(), subvol2()])
            .with_observer(recorder.clone() as Arc<dyn FsObserver>);

        let created = m.snapshot("deploy", "abc123").await.unwrap();
        assert_eq!(created.len(), 1);

        let events = recorder.events();
        assert_eq!(events.len(), 3, "unexpected narration: {events:?}");

        assert_eq!(events[0].0, "step");
        assert!(
            events[0]
                .1
                .starts_with("Creating Btrfs snapshots (deploy-abc123-"),
            "unexpected step: {}",
            events[0].1
        );

        assert_eq!(events[1].0, "info");
        assert!(
            events[1]
                .1
                .starts_with("  /data/myapp/.snapshots/deploy-abc123-"),
            "unexpected info: {}",
            events[1].1
        );

        assert_eq!(
            events[2],
            (
                "warn",
                "  Subvolume /data/otherapp does not exist, skipping snapshot".to_string()
            )
        );
    }

    /// A manager with no observer attached must put nothing on stdout —
    /// `hlctrl -o json` owns that stream.
    ///
    /// libtest captures `println!` inside its own process, so asserting this
    /// from here would prove nothing.  Instead this re-runs *this* test
    /// binary with `--nocapture`, pointed at the ignored child test below,
    /// and inspects the child's real stdout.  The only thing entitled to
    /// appear there is libtest's own progress output.
    #[test]
    fn manager_without_observer_writes_nothing_to_stdout() {
        let exe = std::env::current_exe().expect("path to this test binary");
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
                "fs::btrfs::tests::stdout_probe_child",
            ])
            .output()
            .expect("re-running this test binary for the stdout probe");

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "stdout probe child failed\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}"
        );
        assert!(
            stdout.contains("1 passed"),
            "stdout probe child did not run the narrating operation:\n{stdout}"
        );

        for marker in NARRATION_MARKERS {
            assert!(
                !stdout.contains(marker),
                "narration reached stdout with no observer attached: {marker:?} in:\n{stdout}"
            );
        }
        // The glyphs `output::log_{info,step,warn}` prefix their messages
        // with — a cheap catch-all if any of them is ever wired back in.
        for glyph in ['\u{2139}', '\u{25b6}', '\u{26a0}'] {
            assert!(
                !stdout.contains(glyph),
                "a human-log glyph reached stdout: {glyph:?} in:\n{stdout}"
            );
        }
    }

    /// Child half of [`manager_without_observer_writes_nothing_to_stdout`].
    ///
    /// `#[ignore]`d so it runs only when that test invokes it by name.  It
    /// drives the same three-level narration as
    /// `observer_receives_step_info_and_warn`, but with no observer attached,
    /// so every emission takes the `tracing` fallback path.
    #[tokio::test]
    #[ignore = "child process of manager_without_observer_writes_nothing_to_stdout"]
    async fn stdout_probe_child() {
        let runner = narrating_runner();
        let m = mgr(Arc::clone(&runner), vec![subvol(), subvol2()]);
        assert!(m.observer.is_none(), "the probe must run with no observer");

        let created = m.snapshot("deploy", "abc123").await.unwrap();
        assert_eq!(created.len(), 1, "the narrating snapshot must have run");
        assert_eq!(runner.recorded_calls().len(), 3);
    }

    /// Structural guard covering all of this file, not just the paths the
    /// probe above happens to walk: no line of code here may write to
    /// stdout.  Doc and `//` comments are exempt — they discuss the ban.
    #[test]
    fn source_has_no_stdout_writes_outside_comments() {
        let banned = [
            concat!("print", "ln!("),
            concat!("print", "!("),
            concat!("output::", "log_"),
            concat!("io::", "stdout"),
        ];
        for (n, line) in include_str!("btrfs.rs").lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            for needle in banned {
                assert!(
                    !code.contains(needle),
                    "fs/btrfs.rs:{} writes to stdout ({needle}): {code}",
                    n + 1
                );
            }
        }
    }

    // ── btrfs extras: filesystem_show / filesystem_usage / list_subvolumes /
    //    subvolume_show ─────────────────────────────────────────────────────

    // --- filesystem_show ---

    #[tokio::test]
    async fn test_filesystem_show_command_string() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![]);
        m.filesystem_show().await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 1);
        // `sudo` is load-bearing: unprivileged this command exits 0 and prints
        // nothing, so dropping it yields an empty filesystem list rather than
        // an error. See `BtrfsExtras::filesystem_show`.
        assert_eq!(recorded[0].2, "sudo btrfs filesystem show --raw");
    }

    #[tokio::test]
    async fn test_filesystem_show_parses_realistic_output() {
        let output = "\
Label: 'pool'  uuid: uuid-1
\tTotal devices 1 FS bytes used 100
\tdevid 1 size 200 used 100 path /dev/sda
";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.filesystem_show().await.unwrap();
        assert_eq!(result.filesystems.len(), 1);
        assert_eq!(result.filesystems[0].uuid, "uuid-1");
        assert_eq!(result.filesystems[0].devices[0].path, "/dev/sda");
    }

    #[tokio::test]
    async fn test_filesystem_show_empty_output_is_empty_result_not_error() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.filesystem_show().await.unwrap();
        assert!(result.filesystems.is_empty());
    }

    #[tokio::test]
    async fn test_filesystem_show_errors_on_nonzero_exit() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner), vec![]);
        assert!(m.filesystem_show().await.is_err());
    }

    // --- filesystem_usage ---

    #[tokio::test]
    async fn test_filesystem_usage_command_string() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![]);
        m.filesystem_usage("/data/myapp").await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].2, "btrfs filesystem usage --raw /data/myapp");
    }

    #[tokio::test]
    async fn test_filesystem_usage_quotes_a_hostile_mount() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![]);
        // Guard-evaluated as a path first, so this must be a legal absolute
        // path with no shell metacharacters for the guard to even parse —
        // spaces are the adversarial case that's still expressible.
        m.filesystem_usage("/data/my app").await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded[0].2, "btrfs filesystem usage --raw '/data/my app'");
    }

    #[tokio::test]
    async fn test_filesystem_usage_parses_overall_section() {
        let output = "\
Overall:
    Device size:\t\t\t  100
    Used:\t\t\t\t\t50

Data,single: Size:1, Used:1 (100%)
   /dev/sda1       1
";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.filesystem_usage("/data/myapp").await.unwrap().unwrap();
        assert_eq!(result.device_size, Some(100));
        assert_eq!(result.used, Some(50));
    }

    #[tokio::test]
    async fn test_filesystem_usage_empty_output_is_empty_result_not_error() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.filesystem_usage("/data/myapp").await.unwrap();
        assert_eq!(result, Some(FilesystemUsage::default()));
    }

    #[tokio::test]
    async fn test_filesystem_usage_denied_mount_skips_without_running_command() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![]);
        // A block entry applies to every operation, Enumerate included.
        let result = m.filesystem_usage("/data/blocked/x").await.unwrap();
        assert!(
            result.is_none(),
            "a denied mount must be skipped, not errored"
        );
        assert_eq!(
            runner.recorded_calls().len(),
            0,
            "a denied mount must never reach the remote shell"
        );
    }

    // --- list_subvolumes ---

    #[tokio::test]
    async fn test_list_subvolumes_command_string() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![]);
        m.list_subvolumes("/data").await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].2, "sudo btrfs subvolume list -o /data");
    }

    #[tokio::test]
    async fn test_list_subvolumes_parses_entries() {
        let output = "\
ID 258 gen 42 top level 256 path myapp
ID 259 gen 10 top level 256 path otherapp
";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.list_subvolumes("/data").await.unwrap();
        assert_eq!(result.entries.len(), 2);
        assert_eq!(result.entries[0].id, 258);
        assert_eq!(result.entries[0].path, "myapp");
        assert_eq!(result.entries[0].used, None);
        assert_eq!(result.entries[0].avail, None);
        assert_eq!(result.hidden, 0);
    }

    /// A dockerd-owned subvolume under a listed mount must be dropped from
    /// the result and counted, never surfaced as an error for the whole
    /// listing (`Operation::Enumerate`'s `Skip` semantics).
    #[tokio::test]
    async fn test_list_subvolumes_hides_dockerd_owned_entries_without_erroring() {
        let output = "\
ID 258 gen 42 top level 256 path myapp
ID 259 gen 10 top level 256 path docker/system/abcdef
";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.list_subvolumes("/data").await.unwrap();
        assert_eq!(
            result.entries.len(),
            1,
            "only the non-dockerd entry survives"
        );
        assert_eq!(result.entries[0].path, "myapp");
        assert_eq!(
            result.hidden, 1,
            "the dockerd-owned entry must be counted as hidden"
        );
    }

    #[tokio::test]
    async fn test_list_subvolumes_empty_output_is_empty_result_not_error() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.list_subvolumes("/data").await.unwrap();
        assert!(result.entries.is_empty());
        assert_eq!(result.hidden, 0);
    }

    #[tokio::test]
    async fn test_list_subvolumes_denied_mount_skips_without_running_command() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.list_subvolumes("/data/blocked/x").await.unwrap();
        assert!(result.entries.is_empty());
        assert_eq!(result.hidden, 1);
        assert_eq!(
            runner.recorded_calls().len(),
            0,
            "a denied mount must never reach the remote shell"
        );
    }

    // --- subvolume_show ---

    #[tokio::test]
    async fn test_subvolume_show_command_string() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![]);
        m.subvolume_show("/data/myapp").await.unwrap();
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].2, "sudo btrfs subvolume show /data/myapp");
    }

    #[tokio::test]
    async fn test_subvolume_show_parses_output_and_never_conflates_parent_uuid_with_a_clone_origin()
    {
        let output = "\
/data/myapp/.snapshots/deploy-abc-1
\tName: \t\t\tdeploy-abc-1
\tUUID: \t\t\tsnap-uuid
\tParent UUID: \t\tsource-subvol-uuid
\tSubvolume ID: \t\t300
";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let info = m
            .subvolume_show("/data/myapp/.snapshots/deploy-abc-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(info.uuid.as_deref(), Some("snap-uuid"));
        // This is the raw `Parent UUID` field, not a ZFS-style clone origin —
        // the type carries no separate "origin" concept, which is the point.
        assert_eq!(info.parent_uuid.as_deref(), Some("source-subvol-uuid"));
    }

    #[tokio::test]
    async fn test_subvolume_show_empty_output_is_empty_result_not_error() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.subvolume_show("/data/myapp").await.unwrap();
        assert_eq!(result, Some(SubvolumeInfo::default()));
    }

    #[tokio::test]
    async fn test_subvolume_show_denied_path_skips_without_running_command() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner), vec![]);
        let result = m.subvolume_show("/data/blocked/x").await.unwrap();
        assert!(result.is_none());
        assert_eq!(
            runner.recorded_calls().len(),
            0,
            "a denied path must never reach the remote shell"
        );
    }

    // --- capability honesty: qgroups are never auto-enabled ---

    /// No command emitted by any of the four enumeration methods may ever
    /// contain "quota" — qgroups carry a standing performance cost and are
    /// normally disabled; a read must never turn them on to answer itself.
    #[tokio::test]
    async fn no_emitted_command_ever_contains_quota() {
        let list_output = "ID 258 gen 42 top level 256 path myapp\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),          // filesystem_show
            ok(""),          // filesystem_usage
            ok(list_output), // list_subvolumes
            ok(""),          // subvolume_show
        ]));
        let m = mgr(Arc::clone(&runner), vec![]);

        m.filesystem_show().await.unwrap();
        m.filesystem_usage("/data/myapp").await.unwrap();
        m.list_subvolumes("/data").await.unwrap();
        m.subvolume_show("/data/myapp").await.unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            4,
            "sanity: all four methods must have run a command"
        );
        for (_, _, command) in recorded {
            assert!(
                !command.to_lowercase().contains("quota"),
                "no btrfs-extras command may ever mention quota/qgroups: {command:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Wave-2 review findings
    // -----------------------------------------------------------------------

    /// The narrow guard the wave-2 findings are about: it allows the subvolume
    /// `/data/myapp` and **nothing else**, which is what `hlctrl-deploy`'s
    /// `project_guard` now derives from a `deploy.json`. `/data`,
    /// `/data/myapp.old` and `/data/myapp.new-<nonce>` are all outside it.
    fn subvolume_only_guard() -> PathGuard {
        use crate::fs::guard::Namespace;
        PathGuard::builder()
            .allow(Namespace::Path, "/data/myapp")
            .unwrap()
            .build()
    }

    fn mgr_with(
        runner: Arc<MockSshRunner>,
        subvolumes: Vec<SubvolumeConfig>,
        guard: PathGuard,
    ) -> BtrfsManager {
        BtrfsManager::new(
            runner as Arc<dyn SshRunner>,
            "host",
            "deploy",
            subvolumes,
            None,
        )
        .with_guard(guard)
    }

    // --- `require` must honour an `Enumerate` denial ------------------------

    /// `PathGuard::permits` answers a denial under `Operation::Enumerate` with
    /// `Ok(false)`, so the old `self.guard.permits(..)?; Ok(())` shape dropped
    /// it and reported "permitted". Nothing here enumerates through a
    /// `permit_*` helper, so a denial has to be an error whatever the
    /// operation — the same `require` pattern `fs::model` uses.
    #[test]
    fn require_turns_an_enumerate_denial_into_an_error() {
        use crate::fs::guard::Namespace;
        let guard = PathGuard::builder()
            .block(Namespace::Path, "/data/secret")
            .unwrap()
            .build();
        let path = NormPath::parse("/data/secret/x").unwrap();
        assert!(
            guard
                .permits(Target::Path(&path), Operation::Enumerate)
                .is_ok(),
            "sanity: `permits` reports an Enumerate denial as Ok(false), not Err"
        );
        assert!(
            require(&guard, Target::Path(&path), Operation::Enumerate).is_err(),
            "`require` must turn any denial into an error, Enumerate included"
        );
    }

    // --- FINDING 2: nested-subvolume paths are contained component-wise ----

    /// The `/tank` vs `/tankX` bug, in the deletion path. `myapp.old2` is a
    /// *sibling* of `myapp.old`, and a raw `strip_prefix` on the relative
    /// paths says otherwise — after which the guard approves the
    /// reconstruction (same allowed subtree) and `btrfs subvolume delete` runs
    /// on a subvolume that was never in the requested tree.
    #[test]
    fn try_reconstruct_abs_path_rejects_a_sibling_with_a_shared_name_prefix() {
        let err = try_reconstruct_abs_path(
            "/data/myapp.old",
            "data/myapp.old2/.snapshots/deploy-abc123-20240101T000000",
            "/",
        )
        .expect_err("a sibling whose name merely starts with the root's is not in the tree");
        assert!(
            matches!(&err, FsError::Btrfs(msg)
                if msg.contains("does not start with expected prefix")),
            "{err:?}"
        );
    }

    #[test]
    fn try_reconstruct_abs_path_still_accepts_the_root_and_its_descendants() {
        assert_eq!(
            try_reconstruct_abs_path("/data/myapp.old", "data/myapp.old", "/").unwrap(),
            "/data/myapp.old"
        );
        assert_eq!(
            try_reconstruct_abs_path("/data/myapp.old", "data/myapp.old/.snapshots/s", "/")
                .unwrap(),
            "/data/myapp.old/.snapshots/s"
        );
        // Filesystem mounted somewhere other than `/`: rows are relative to
        // the mount point, and the mount prefix goes back on.
        assert_eq!(
            try_reconstruct_abs_path("/mnt/ssd/myapp.old", "myapp.old/cache", "/mnt/ssd").unwrap(),
            "/mnt/ssd/myapp.old/cache"
        );
        // Root path == mount point: every row is a descendant.
        assert_eq!(
            try_reconstruct_abs_path("/mnt/ssd", "data/x", "/mnt/ssd").unwrap(),
            "/mnt/ssd/data/x"
        );
    }

    /// End to end: the sibling row is refused by the reconstruction, recorded
    /// as a failure, and no `btrfs subvolume delete` is ever issued for it.
    #[tokio::test]
    async fn delete_subvolume_tree_never_deletes_a_name_prefix_sibling() {
        let nested = concat!(
            "ID 258 gen 42 top level 256 path data/myapp.old2/.snapshots/s\n",
            "ID 259 gen 43 top level 256 path data/myapp.old/cache\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"),    // findmnt
            ok(nested), // list nested
            ok(""),     // delete /data/myapp.old/cache
            ok(""),     // delete /data/myapp.old
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .delete_subvolume_tree("/data/myapp.old")
            .await
            .expect_err("the unreconstructable row is a recorded failure");
        assert!(
            err.to_string().contains("path reconstruction failed"),
            "{err}"
        );
        for command in commands(&runner) {
            assert!(
                !command.contains("myapp.old2"),
                "a sibling subvolume must never be deleted: {command}"
            );
        }
    }

    // --- FINDING 3: the parent `mkdir` is derived, never an empty operand ---

    /// `"/data".rsplit_once('/')` yields an empty parent, and `sudo mkdir -p ''`
    /// is not a command this backend may emit. `NormPath::parent()` answers
    /// `None` at depth 1 — correctly, since that parent is the filesystem root
    /// and always exists — so the mkdir is simply not issued.
    #[tokio::test]
    async fn prepare_of_a_depth_one_subvolume_emits_no_empty_mkdir() {
        use crate::fs::guard::Namespace;
        let subvolume = SubvolumeConfig {
            path: "/data".into(),
            owner: "deploy".into(),
            group: "deploy".into(),
        };
        let guard = PathGuard::builder()
            .allow(Namespace::Path, "/data")
            .unwrap()
            .build();
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),              // subvolume_exists → absent
            ok(""),               // btrfs subvolume create
            ok(""),               // chown
            ok(""),               // mkdir -p /data/.snapshots
            ok(""),               // chown .snapshots
            ok(""),               // validate: subvolume_exists
            ok("deploy\tdeploy"), // validate: stat
        ]));
        let m = mgr_with(Arc::clone(&runner), vec![subvolume], guard);
        m.prepare().await.unwrap();

        let actual = commands(&runner);
        for command in &actual {
            assert!(
                !command.contains("mkdir -p ''") && !command.ends_with("mkdir -p"),
                "an empty mkdir operand must never be emitted: {command}"
            );
        }
        assert_commands(
            &actual,
            &[
                "sudo btrfs subvolume show /data 2>/dev/null",
                "sudo btrfs subvolume create /data",
                "sudo chown deploy:deploy /data",
                "sudo mkdir -p /data/.snapshots",
                "sudo chown deploy:deploy /data/.snapshots",
                "sudo btrfs subvolume show /data 2>/dev/null",
                "stat --printf '%U\\t%G' /data 2>/dev/null",
            ],
        );
    }

    /// The parent of a *deeper* subvolume is still created, under a guard that
    /// allows only the subvolume itself — the allow entry on the child is what
    /// authorises it, so the entry does not have to be widened to the parent
    /// subtree (which would grant every other project's subvolume on the same
    /// filesystem).
    #[tokio::test]
    async fn prepare_creates_the_parent_under_a_subvolume_only_guard() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok(""),
            ok("deploy\tdeploy"),
        ]));
        let m = mgr_with(Arc::clone(&runner), vec![subvol()], subvolume_only_guard());
        m.prepare().await.unwrap();
        assert_eq!(
            commands(&runner)[1],
            "sudo mkdir -p /data",
            "the parent directory is still created"
        );
    }

    /// Derived authority lifts default-deny and nothing else: a *block*
    /// covering the subvolume still refuses, before any command.
    #[tokio::test]
    async fn prepare_is_refused_when_a_block_covers_the_subvolume() {
        use crate::fs::guard::Namespace;
        let guard = PathGuard::builder()
            .allow(Namespace::Path, "/data")
            .unwrap()
            .block(Namespace::Path, "/data/myapp")
            .unwrap()
            .build();
        let runner = empty_runner();
        let m = mgr_with(Arc::clone(&runner), vec![subvol()], guard);
        let err = m
            .prepare()
            .await
            .expect_err("a blocked subvolume is refused");
        assert!(matches!(err, FsError::Denied(_)), "{err:?}");
        assert_commands(&commands(&runner), &[]);
    }

    /// F4: `{subvolume}/.snapshots` is `mkdir -p`'d and `chown`ed on every
    /// `prepare`, but was never guard-evaluated — a configured block on it was
    /// simply never consulted and both commands ran inside the blocked
    /// subtree. It is a derived path, so the refusal must come from the block,
    /// and it must cost zero commands.
    #[tokio::test]
    async fn prepare_is_refused_when_a_block_covers_the_snapshots_dir() {
        use crate::fs::guard::Namespace;
        let guard = PathGuard::builder()
            .allow(Namespace::Path, "/data/myapp")
            .unwrap()
            .block(Namespace::Path, "/data/myapp/.snapshots")
            .unwrap()
            .build();
        let runner = empty_runner();
        let m = mgr_with(Arc::clone(&runner), vec![subvol()], guard);
        let err = m
            .prepare()
            .await
            .expect_err("a block on the .snapshots dir must refuse prepare");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("/data/myapp/.snapshots")),
            "unexpected error: {err:?}"
        );
        assert_commands(&commands(&runner), &[]);
    }

    // --- FINDING 4: the swap cleans up after itself under a narrow guard ---

    /// GOLDEN: the whole happy-path rollback, byte-for-byte, under a guard
    /// that allows only `/data/myapp`. The swap's `.old` and `.new-<nonce>`
    /// artifacts are *siblings* of the subvolume, so nothing in the allow-list
    /// covers them; before `SwapScope` the step-4 teardown refused itself, the
    /// `.old` artifact survived, and every later rollback of this subvolume
    /// died on the stale-artifact check at the top of `rollback_one`.
    #[tokio::test]
    async fn golden_rollback_under_a_subvolume_only_guard_cleans_up_its_own_artifacts() {
        let nested = "ID 258 gen 42 top level 256 path data/myapp.old/cache\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),     // .old absent
            ok(""),     // .new-* glob: no match
            ok(""),     // step 1
            ok(""),     // step 2
            ok(""),     // step 3
            ok("/"),    // step 4: findmnt
            ok(nested), // step 4: one nested subvolume
            ok(""),     // step 4: delete nested
            ok(""),     // step 4: delete .old
        ]));
        let m = mgr_with(Arc::clone(&runner), vec![subvol()], subvolume_only_guard());
        m.rollback_one(&sid(SNAP_ID)).await.unwrap();

        let actual = commands(&runner);
        assert_commands(
            &actual,
            &[
                "find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1",
                "find /data -maxdepth 1 -name 'myapp.new-*' 2>/dev/null | head -1",
                "sudo btrfs subvolume snapshot \
                 /data/myapp/.snapshots/deploy-abc123-20240101T000000 /data/myapp.new-<NONCE>",
                "sudo mv /data/myapp /data/myapp.old",
                "sudo mv /data/myapp.new-<NONCE> /data/myapp",
                "findmnt -n -o TARGET --target /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume list -o /data/myapp.old 2>/dev/null",
                "sudo btrfs subvolume delete /data/myapp.old/cache",
                "sudo btrfs subvolume delete /data/myapp.old",
            ],
        );
        assert_no_recursive_snapshot(&actual);
    }

    /// The step-2 failure branch cleans up the *staging* artifact, the other
    /// sibling, and is equally unreachable from the allow-list.
    #[tokio::test]
    async fn rollback_step2_failure_cleans_up_staging_under_a_subvolume_only_guard() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""),  // .old absent
            ok(""),  // .new-* glob: no match
            ok(""),  // step 1
            fail(1), // step 2 → FAIL
            ok("/"), // cleanup: findmnt
            ok(""),  // cleanup: no nested
            ok(""),  // cleanup: delete staging
        ]));
        let m = mgr_with(Arc::clone(&runner), vec![subvol()], subvolume_only_guard());
        let err = m.rollback_one(&sid(SNAP_ID)).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("has been cleaned up — safe to retry"),
            "the staging artifact must be reachable for cleanup: {err}"
        );
        assert_eq!(
            commands(&runner).last().unwrap(),
            "sudo btrfs subvolume delete /data/myapp.new-<NONCE>"
        );
    }

    /// The derivation is not "anything next to the subvolume": only the two
    /// swap names, matched component-wise, are in scope.
    #[test]
    fn swap_scope_admits_only_the_two_swap_siblings() {
        let live = NormPath::parse("/data/myapp").unwrap();
        let artifact = |p: &str| SwapScope::for_artifact(&live, &NormPath::parse(p).unwrap());

        assert!(artifact("/data/myapp.old").is_some());
        assert!(artifact("/data/myapp.new-20240101T000000123").is_some());

        assert!(
            artifact("/data/myapp").is_none(),
            "the subvolume is not an artifact"
        );
        assert!(artifact("/data/myapp.older").is_none());
        assert!(artifact("/data/myapp2.old").is_none());
        assert!(
            artifact("/data/myapp.new-").is_none(),
            "the nonce may not be empty"
        );
        assert!(artifact("/data/other.old").is_none());
        assert!(artifact("/elsewhere/myapp.old").is_none());
        assert!(
            artifact("/data/myapp.old/nested").is_none(),
            "a descendant is covered by the scope, but is not itself the artifact"
        );

        let scope = artifact("/data/myapp.old").unwrap();
        assert!(scope.covers(&NormPath::parse("/data/myapp.old").unwrap()));
        assert!(scope.covers(&NormPath::parse("/data/myapp.old/.snapshots/s").unwrap()));
        assert!(
            !scope.covers(&NormPath::parse("/data/myapp.old2/x").unwrap()),
            "containment is component-wise: a name-prefix sibling is outside the scope"
        );
        assert!(!scope.covers(&NormPath::parse("/data/myapp").unwrap()));
    }

    /// F2: derived authority never lifts a block, and the block is consulted
    /// **before the first command**, not at the step-4 teardown.
    ///
    /// This test used to pin the wedged state as correct: it asserted the
    /// teardown emitted nothing, but counted five commands — command index 3
    /// of which is `sudo mv /data/myapp /data/myapp.old`, already a write into
    /// the blocked subtree. The artifact was then undeletable by this tool
    /// (the teardown denial is only warned), so every later rollback of this
    /// subvolume hard-failed the stale-artifact pre-check. A blocked artifact
    /// must therefore refuse the whole rollback at zero cost.
    #[tokio::test]
    async fn a_blocked_swap_artifact_is_still_refused() {
        use crate::fs::guard::Namespace;
        let guard = PathGuard::builder()
            .allow(Namespace::Path, "/data/myapp")
            .unwrap()
            .block(Namespace::Path, "/data/myapp.old")
            .unwrap()
            .build();
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr_with(Arc::clone(&runner), vec![subvol()], guard);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a block covering the .old artifact must refuse the rollback");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("/data/myapp.old")),
            "unexpected error: {err:?}"
        );
        let actual = commands(&runner);
        assert!(
            actual.is_empty(),
            "a guard refusal must cost zero commands: {actual:?}"
        );
    }

    /// The same holds for the staging artifact: a block covering
    /// `{live}.new-{nonce}` refuses before step 1 rather than after the
    /// snapshot is taken.
    ///
    /// The block must name *only* the staging path. An earlier version of this
    /// test blocked `/data`, which also covers `/data/myapp/.snapshots/...` —
    /// so `token_for(Destroy)`, the pre-existing first check in `rollback_one`,
    /// denied and the staging check never ran. With a bare
    /// `matches!(err, FsError::Denied(_))` assertion the test stayed green with
    /// the staging check deleted, i.e. it pinned nothing it claimed to.
    /// `.new-<nonce>` cannot normally be written as a guard entry, so the nonce
    /// is pinned here (`with_staging_nonce`, test-only) and the denial message
    /// is asserted to name that exact path — the same discipline the `.old`
    /// half above already had.
    #[tokio::test]
    async fn a_blocked_staging_artifact_is_refused_before_any_command() {
        use crate::fs::guard::Namespace;
        const FIXED_NONCE: &str = "20240101T000000123";
        let staging = format!("/data/myapp.new-{FIXED_NONCE}");
        let guard = PathGuard::builder()
            .allow(Namespace::Path, "/data/myapp")
            .unwrap()
            // Neither the subvolume nor its `.old` sibling is covered by this
            // entry — only the staging path is — so the two checks ahead of the
            // staging one both pass and this test fails if it is removed.
            .block(Namespace::Path, &staging)
            .unwrap()
            .build();
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m =
            mgr_with(Arc::clone(&runner), vec![subvol()], guard).with_staging_nonce(FIXED_NONCE);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a block covering the staging artifact must refuse the rollback");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains(&staging)),
            "the denial must name the staging artifact, not some earlier check: {err:?}"
        );
        assert!(
            commands(&runner).is_empty(),
            "a guard refusal must cost zero commands"
        );
    }

    // --- FINDING 8 (btrfs half): an unreachable node keeps its class -------

    /// `homelab_dataset_list` serves btrfs nodes through these methods too,
    /// and `docs/TOOLS.md` documents `unreachable` for them. That code is
    /// produced by `From<FsError> for HlError` only from `FsError::Ssh`, so a
    /// connection or timeout failure must not be flattened into
    /// `FsError::Btrfs` text on the way out.
    #[tokio::test]
    async fn every_btrfs_enumeration_path_preserves_a_connection_failure() {
        fn assert_unreachable(err: FsError, what: &str) {
            assert!(
                matches!(err, FsError::Ssh(SshError::Connection { .. })),
                "{what}: {err:?}"
            );
            let hl: crate::error::HlError = err.into();
            assert!(
                matches!(hl, crate::error::HlError::Unreachable { .. }),
                "{what}: {hl:?}"
            );
        }
        let down = || mgr(Arc::new(MockSshRunner::new(vec![fail(255)])), vec![]);

        assert_unreachable(
            down().filesystem_show().await.unwrap_err(),
            "filesystem_show",
        );
        assert_unreachable(
            down().filesystem_usage("/data").await.unwrap_err(),
            "filesystem_usage",
        );
        assert_unreachable(
            down().list_subvolumes("/data").await.unwrap_err(),
            "list_subvolumes",
        );
        assert_unreachable(
            down().subvolume_show("/data/myapp").await.unwrap_err(),
            "subvolume_show",
        );
    }

    // --- FINDING 5: cleanup orders on the timestamp, not the whole name ----

    #[test]
    fn snapshot_timestamp_reads_only_a_well_formed_trailing_stamp() {
        assert_eq!(
            snapshot_timestamp("deploy-abc123-20240101T000000"),
            Some("20240101T000000")
        );
        assert_eq!(
            snapshot_timestamp("deploy-20240101T000000"),
            Some("20240101T000000")
        );
        assert_eq!(snapshot_timestamp("deploy-abc-notatimestamp"), None);
        assert_eq!(snapshot_timestamp("deploy-abc-2024010T0000000"), None);
        assert_eq!(snapshot_timestamp("nodashes"), None);
    }

    /// The bug: a name is `{prefix}-{build_id}-{timestamp}`, so a whole-string
    /// sort is dominated by the caller-supplied build id. With git SHAs as
    /// build ids, `deploy-aa1-<newest>` sorts before `deploy-zz9-<oldest>` and
    /// `keep = 1` destroys the newest snapshot while retaining the year-old one.
    #[tokio::test]
    async fn list_snapshots_orders_by_timestamp_not_by_build_id() {
        let listing = concat!(
            "ID 258 gen 42 top level 256 path .snapshots/deploy-aa1-20241231T235959\n",
            "ID 259 gen 43 top level 256 path .snapshots/deploy-zz9-20240101T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![ok(listing)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snapshots = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
        assert_eq!(
            snapshots,
            vec![
                "/data/myapp/.snapshots/deploy-zz9-20240101T000000".to_string(),
                "/data/myapp/.snapshots/deploy-aa1-20241231T235959".to_string(),
            ],
            "oldest first, on the timestamp — the build id must not decide the order"
        );
    }

    /// The same ordering, through `cleanup`: `keep = 1` must destroy the
    /// year-old snapshot and retain the newest one.
    #[tokio::test]
    async fn cleanup_keeps_the_newest_snapshot_when_build_ids_are_not_time_ordered() {
        let listing = concat!(
            "ID 258 gen 42 top level 256 path .snapshots/deploy-aa1-20241231T235959\n",
            "ID 259 gen 43 top level 256 path .snapshots/deploy-zz9-20240101T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(listing), // list_snapshots
            ok("/"),     // teardown: findmnt
            ok(""),      // teardown: no nested
            ok(""),      // teardown: delete
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert_eq!(m.cleanup("deploy", 1).await.unwrap(), 1);
        let deleted: Vec<String> = commands(&runner)
            .into_iter()
            .filter(|c| c.starts_with("sudo btrfs subvolume delete"))
            .collect();
        assert_eq!(
            deleted,
            vec![
                "sudo btrfs subvolume delete /data/myapp/.snapshots/deploy-zz9-20240101T000000"
                    .to_string()
            ],
            "the year-old snapshot is the one destroyed"
        );
    }

    /// A name whose trailing field is not a timestamp cannot be placed in
    /// time, so it sorts last and `keep` retains it rather than destroying a
    /// snapshot on a guess.
    #[tokio::test]
    async fn list_snapshots_sorts_an_untimestamped_name_last() {
        let listing = concat!(
            "ID 258 gen 42 top level 256 path .snapshots/deploy-handmade\n",
            "ID 259 gen 43 top level 256 path .snapshots/deploy-zz9-20240101T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![ok(listing)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snapshots = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
        assert_eq!(
            snapshots.last().unwrap(),
            "/data/myapp/.snapshots/deploy-handmade"
        );
    }
    /// F1: the `.old` pre-check has to see a **plain directory**, not just a
    /// subvolume.
    ///
    /// `btrfs subvolume show` reports absent for a directory, so an operator's
    /// `/data/myapp.old` archive read as "clear"; step 2's POSIX `mv` then
    /// moved the live subvolume *inside* it (`/data/myapp.old/myapp`) and the
    /// step-4 teardown walked that directory and deleted every subvolume under
    /// it. `SwapScope` is shape-only, so this pre-check is the entire basis for
    /// "this is the artifact we just created" — it must be entry-type-agnostic.
    #[tokio::test]
    async fn a_plain_directory_at_the_old_path_refuses_the_rollback() {
        // `find` reports the directory; `btrfs subvolume show` would not have.
        let runner = Arc::new(MockSshRunner::new(vec![ok("/data/myapp.old\n")]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .rollback_one(&sid(SNAP_ID))
            .await
            .expect_err("a plain directory at the .old path must refuse the rollback");
        assert!(
            matches!(&err, FsError::Btrfs(msg) if msg.contains("Stale rollback artifact exists at /data/myapp.old")),
            "unexpected error: {err:?}"
        );
        // One probe, and nothing mutating: no `mv` ever reaches the host, so
        // nothing is moved into the operator's directory and nothing under it
        // is enumerated or deleted.
        assert_commands(
            &commands(&runner),
            &["find /data -maxdepth 1 -name myapp.old 2>/dev/null | head -1"],
        );
    }

    /// F3: an untimestamped name must not occupy a retention slot.
    ///
    /// With `keep = 1` and `[a, b, c, deploy-handmade]`, sorting the un-datable
    /// name last made it look like the newest snapshot: `to_delete` became
    /// `[a, b, c]` and the newest genuine snapshot was destroyed. It is now
    /// excluded from the window entirely — neither deleted nor counted.
    #[tokio::test]
    async fn cleanup_does_not_spend_a_keep_slot_on_an_untimestamped_name() {
        let listing = concat!(
            "ID 257 gen 41 top level 256 path .snapshots/deploy-handmade\n",
            "ID 258 gen 42 top level 256 path .snapshots/deploy-a-20240101T000000\n",
            "ID 259 gen 43 top level 256 path .snapshots/deploy-b-20240601T000000\n",
            "ID 260 gen 44 top level 256 path .snapshots/deploy-c-20241201T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(listing), // list_snapshots
            ok("/"),     // findmnt for deploy-a
            ok(""),      // nested list for deploy-a
            ok(""),      // delete deploy-a
            ok("/"),     // findmnt for deploy-b
            ok(""),      // nested list for deploy-b
            ok(""),      // delete deploy-b
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        assert_eq!(m.cleanup("deploy", 1).await.unwrap(), 2);

        let deletes: Vec<String> = commands(&runner)
            .into_iter()
            .filter(|c| c.contains("subvolume delete"))
            .collect();
        assert_eq!(
            deletes,
            vec![
                "sudo btrfs subvolume delete /data/myapp/.snapshots/deploy-a-20240101T000000"
                    .to_string(),
                "sudo btrfs subvolume delete /data/myapp/.snapshots/deploy-b-20240601T000000"
                    .to_string(),
            ],
            "`keep = 1` must retain the newest genuine snapshot, and the \
             un-datable name must never be deleted either"
        );
    }

    /// F5: `btrfs subvolume list -o` reports descendants at any depth. Taking
    /// the basename and re-prefixing it as `{subvol}/.snapshots/{name}` mapped
    /// a deeper subvolume onto a path at the wrong depth — a duplicate entry
    /// and a cleanup failure on a path that does not exist.
    #[tokio::test]
    async fn list_snapshots_ignores_rows_below_the_snapshots_directory() {
        let listing = concat!(
            "ID 258 gen 42 top level 256 path .snapshots/deploy-a-20240101T000000\n",
            // One level deeper, and its basename carries the prefix.
            "ID 259 gen 43 top level 256 path \
             .snapshots/deploy-a-20240101T000000/deploy-b-20240601T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![ok(listing)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snaps = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
        assert_eq!(
            snaps,
            vec!["/data/myapp/.snapshots/deploy-a-20240101T000000".to_string()],
            "only direct entries of .snapshots are returned"
        );
    }

    // --- error classification survives `list_snapshots_for_prefix` ---------

    /// Both callers of `list_snapshots` must agree about what a transport
    /// failure is. `cleanup` propagates it with a bare `?` and keeps
    /// `FsError::Ssh`; `list_snapshots_for_prefix` used to re-wrap it in
    /// `FsError::Btrfs` for context, which is the one variant
    /// `From<FsError> for HlError` does *not* route through the SSH
    /// classifier — so the same down node reported as `unreachable` through
    /// one call and as a btrfs failure through the other.
    #[tokio::test]
    async fn list_snapshots_for_prefix_connection_error_stays_classifiable_as_unreachable() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let err = m
            .list_snapshots_for_prefix("deploy")
            .await
            .expect_err("a connection failure must not be swallowed");
        assert!(
            matches!(err, FsError::Ssh(SshError::Connection { .. })),
            "{err:?}"
        );
        let hl: crate::error::HlError = err.into();
        assert!(
            matches!(hl, crate::error::HlError::Unreachable { .. }),
            "{hl:?}"
        );
    }

    /// The same failure through `cleanup`, the other caller, classifies
    /// identically — which is the property that was broken.
    #[tokio::test]
    async fn cleanup_and_list_snapshots_for_prefix_classify_a_down_node_the_same_way() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let via_cleanup = m.cleanup("deploy", 1).await.unwrap_err();

        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let via_list = m.list_snapshots_for_prefix("deploy").await.unwrap_err();

        assert!(
            matches!(via_cleanup, FsError::Ssh(SshError::Connection { .. })),
            "cleanup: {via_cleanup:?}"
        );
        assert!(
            matches!(via_list, FsError::Ssh(SshError::Connection { .. })),
            "list_snapshots_for_prefix: {via_list:?}"
        );
    }

    /// Context is still attached to failures that are *not* transport
    /// failures: those keep the subvolume-naming wrap they always had.
    #[tokio::test]
    async fn list_snapshots_for_prefix_names_the_subvolume_on_a_non_transport_failure() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(
            Arc::clone(&runner),
            vec![SubvolumeConfig {
                path: "/data/bad\0path".into(),
                owner: "deploy".into(),
                group: "deploy".into(),
            }],
        );
        let err = m
            .list_snapshots_for_prefix("deploy")
            .await
            .expect_err("an unquotable subvolume path must be refused");
        // A quoting failure is a btrfs-class error, not a transport one — and
        // it now keeps the `SshError::Quote` that produced it rather than
        // flattening it into a sentence.
        assert!(
            matches!(
                err,
                FsError::Btrfs(_)
                    | FsError::BtrfsOp {
                        source: SshError::Quote(_),
                        ..
                    }
            ),
            "a non-transport failure keeps its btrfs class: {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("bad") && msg.contains("path"),
            "the subvolume must still be named: {msg}"
        );
        assert!(
            commands(&runner).is_empty(),
            "an unquotable path must cost zero commands"
        );
    }

    // ── the path field runs to end-of-line, whitespace included ─────────────
    //
    // `btrfs subvolume list` prints `ID … top level … path <path>` with the
    // path last and unquoted, so a `line.trim()` eats whitespace belonging to
    // the path. btrfs-progs `test_issubvolname()` refuses only an empty name,
    // `.`, `..` and anything containing `/`, and `NormPath` admits spaces, so
    // a subvolume whose name ends in a space is legal end to end — and these
    // names are delete targets. Trimming aliases one subvolume onto another.

    /// The listing records the path verbatim, so a space-suffixed snapshot
    /// stays distinct from its trimmed sibling.
    #[tokio::test]
    async fn list_snapshots_preserves_a_trailing_space_in_a_subvolume_path() {
        let listing = concat!(
            "ID 258 gen 42 top level 256 path .snapshots/deploy-ccc-20240103T000000 \n",
            "ID 259 gen 43 top level 256 path .snapshots/deploy-ccc-20240103T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![ok(listing)]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let snapshots = m.list_snapshots("/data/myapp", "deploy").await.unwrap();
        assert!(
            snapshots.contains(&"/data/myapp/.snapshots/deploy-ccc-20240103T000000 ".to_string()),
            "the space-suffixed snapshot must survive the parse: {snapshots:?}"
        );
        assert_eq!(
            snapshots.len(),
            2,
            "two distinct subvolumes, not one name twice: {snapshots:?}"
        );
    }

    /// SAFETY: the consequence through `cleanup`. A space-suffixed name has no
    /// parseable `%Y%m%dT%H%M%S` trailing field, so it is *outside* the
    /// retention window (`datable`) and must never be deleted — but trimming
    /// turned it into a second copy of a datable name, inflating the window's
    /// population and pushing a live snapshot off the end of it.
    #[tokio::test]
    async fn cleanup_does_not_destroy_a_live_snapshot_because_of_a_trimmed_duplicate() {
        let listing = concat!(
            "ID 258 gen 42 top level 256 path .snapshots/deploy-aaa-20240101T000000\n",
            "ID 259 gen 43 top level 256 path .snapshots/deploy-bbb-20240102T000000\n",
            "ID 260 gen 44 top level 256 path .snapshots/deploy-ccc-20240103T000000\n",
            // An operator-created subvolume whose name ends in a space. Not
            // datable, so retention leaves it alone; trimmed, it becomes a
            // fourth "datable" entry and `keep = 2` reaps one snapshot too many.
            "ID 261 gen 45 top level 256 path .snapshots/deploy-ccc-20240103T000000 \n",
        );
        // Two teardowns' worth of responses are queued even though only one
        // delete is correct, so an over-eager `cleanup` reaches the assertion
        // below with its extra delete recorded instead of dying on an
        // exhausted mock.
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(listing), // list_snapshots
            ok("/"),     // teardown 1: findmnt
            ok(""),      // teardown 1: no nested
            ok(""),      // teardown 1: delete
            ok("/"),     // teardown 2: findmnt — must never be used
            ok(""),      // teardown 2: no nested
            ok(""),      // teardown 2: delete
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        let deleted_count = m.cleanup("deploy", 2).await.unwrap();

        let deleted: Vec<String> = commands(&runner)
            .into_iter()
            .filter(|c| c.starts_with("sudo btrfs subvolume delete"))
            .collect();
        assert_eq!(
            deleted,
            vec![
                "sudo btrfs subvolume delete /data/myapp/.snapshots/deploy-aaa-20240101T000000"
                    .to_string()
            ],
            "only the oldest datable snapshot is destroyed"
        );
        assert!(
            !deleted.iter().any(|c| c.contains("deploy-bbb")),
            "a snapshot inside the retention window must survive: {deleted:?}"
        );
        assert_eq!(deleted_count, 1);
    }

    /// The nested sweep in `delete_subvolume_tree` reports each nested
    /// subvolume verbatim too. Trimming made it delete one sibling twice and
    /// never delete the space-suffixed one, so the root delete would then fail
    /// with ENOTEMPTY on a subvolume nothing had touched.
    #[tokio::test]
    async fn delete_subvolume_tree_deletes_a_trailing_space_nested_subvolume() {
        let nested = concat!(
            "ID 258 gen 42 top level 256 path data/myapp.old/cache \n",
            "ID 259 gen 43 top level 256 path data/myapp.old/cache\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("/"),    // findmnt
            ok(nested), // list nested
            ok(""),     // delete nested #1
            ok(""),     // delete nested #2
            ok(""),     // delete root
        ]));
        let m = mgr(Arc::clone(&runner), vec![subvol()]);
        m.delete_subvolume_tree("/data/myapp.old").await.unwrap();

        let deleted: Vec<String> = commands(&runner)
            .into_iter()
            .filter(|c| c.starts_with("sudo btrfs subvolume delete"))
            .collect();
        assert_eq!(
            deleted,
            vec![
                "sudo btrfs subvolume delete '/data/myapp.old/cache '".to_string(),
                "sudo btrfs subvolume delete /data/myapp.old/cache".to_string(),
                "sudo btrfs subvolume delete /data/myapp.old".to_string(),
            ],
            "both nested subvolumes are deleted, each exactly once"
        );
    }
}
