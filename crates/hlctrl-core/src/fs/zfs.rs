//! ZFS snapshot backend — async port of the legacy homelab-deployer `storage/zfs.rs`.
//!
//! Every `self.ssh.run_remote(…)` call is replaced by
//! `self.runner.run_remote(&self.host, &self.user, …).await`.
//! All logic, safety checks, command strings, and error text are preserved exactly.
//!
//! Relocated from `hlctrl-deploy`'s `storage/zfs.rs` by the filesystem
//! foundation build (see `docs/operation-safety-architecture.md`). Two things
//! changed in the move, both mechanical:
//!
//! 1. The error type is [`crate::fs::error::FsError`] rather than
//!    `hlctrl_deploy::error::DeployError`, variant-for-variant with every
//!    `#[error(...)]` display string unchanged. `From<FsError> for
//!    DeployError` converts back at the `hlctrl-deploy` boundary, so callers
//!    there still match the same variants on the same text.
//! 2. The `output::log_*` calls — which print unconditionally to **stdout**
//!    and would corrupt `hlctrl -o json` — became [`FsObserver`] emissions
//!    through `emit_info`/`emit_step`/`emit_warn`.
//!    With no observer attached (the default) they go to `tracing`.
//!    `hlctrl-deploy` attaches an adapter that forwards to `output::log_*`,
//!    preserving its CLI narration exactly. See [`crate::fs::observer`].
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
use crate::fs::error::{FsCause, FsError, FsFailure};
use crate::fs::guard::{Operation, PathGuard};
use crate::fs::model::{Backend, SnapshotId};
use crate::fs::observer::{self, FsObserver};
use crate::fs::path::{DatasetName, NormPath};
use crate::fs::spec::{DatasetConfig, SnapshotRetentionConfig};
use crate::fs::traits::{FsBase, StorageManager, ZfsExtras};
use crate::privileges::CHOWN;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

// ---------------------------------------------------------------------------
// Elevated commands
// ---------------------------------------------------------------------------

crate::elevated!(
    /// `zfs list`: dataset existence checks and snapshot enumeration.
    pub ZFS_LIST,
    "dataset existence checks and snapshot enumeration for rollback and retention",
    Zfs ["list"] [Flags, Dataset],
    scope Zfs
);

crate::elevated!(
    /// `zfs create`: create a configured dataset.
    pub ZFS_CREATE,
    "create a configured dataset with its mountpoint and properties",
    Zfs ["create"] [Flags, Property, Dataset],
    scope Zfs
);

crate::elevated!(
    /// `zfs get`: read back a dataset's properties after create.
    pub ZFS_GET,
    "verify a dataset's mountpoint and properties",
    Zfs ["get"] [Flags, Property, Dataset],
    scope Zfs
);

crate::elevated!(
    /// `zfs snapshot`: take a deploy / pre-operation snapshot.
    pub ZFS_SNAPSHOT,
    "deploy and pre-operation snapshots",
    Zfs ["snapshot"] [Snapshot],
    scope Zfs
);

crate::elevated!(
    /// `zfs rollback`: restore a deploy snapshot.
    pub ZFS_ROLLBACK,
    "roll a dataset back to a deploy snapshot",
    Zfs ["rollback"] [Flags, Snapshot],
    scope Zfs
);

crate::elevated!(
    /// `zfs destroy`: reap snapshots past retention.
    ///
    /// Private to this module, whose one use is the retention reaper: its
    /// prefix is a word-prefix of [`ZFS_DESTROY_RECURSIVE`]'s, so
    /// `ZFS_DESTROY.cmd()` with a pushed `-r` would render exactly as the
    /// recursive pattern and no check on the rendered text could tell. No
    /// other module can name it to try. A pushed `-R` or any other flag is
    /// refused by [`check_registered`](crate::privileges::check_registered):
    /// the pattern has no `Flags` hole. Those two are the guard; the grant is
    /// not. `zfs destroy *@*` scopes the verb and the operand shape, not
    /// flags, so it also admits `zfs destroy -R pool/a@x`, which destroys the
    /// snapshot's dependent clones.
    ZFS_DESTROY,
    "destroy deploy snapshots past retention",
    Zfs ["destroy"] [Snapshot],
    scope Zfs
);

crate::elevated!(
    /// `zfs destroy -r`: destroy a dataset with its descendants and their
    /// snapshots, and the same command's `-nv` dry run.
    ///
    /// `-r` is a fixed word of the pattern rather than a flag a call site
    /// chooses, so the grant (`zfs destroy -r *`) is distinct from
    /// [`ZFS_DESTROY`]'s `zfs destroy *@*`, and the recursive form exists
    /// only where this pattern is used: `crate::fs::destroy`. Neither grant
    /// constrains flags (sudo globs the joined argument string, so `*` admits
    /// `-R pool/a` too). The `Flags` hole admits only `-nv`, the dry run:
    /// [`check_registered`](crate::privileges::check_registered) refuses any
    /// other flag word, so `-R` (dependent clones outside the hierarchy) or
    /// `-f` cannot be added at a call site without a reviewed change here.
    pub ZFS_DESTROY_RECURSIVE,
    "dataset destroy: zfs destroy -r of a dataset and its descendants, and its -nv dry run",
    Zfs ["destroy", "-r"] [Flags, Dataset],
    flags ["-nv"],
    scope Zfs
);

crate::elevated!(
    /// `zfs unmount`: unmount a dataset as its own step before it is
    /// destroyed, so a busy dataset aborts the destroy before any snapshot is
    /// lost.
    pub ZFS_UNMOUNT,
    "dataset destroy: unmount the dataset and its mounted descendants before zfs destroy -r",
    Zfs ["unmount"] [Dataset],
    scope Zfs
);

crate::elevated!(
    /// `zfs release`: release a snapshot hold the operator named for a
    /// dataset destroy.
    pub ZFS_RELEASE,
    "dataset destroy: release a snapshot hold the operator explicitly named",
    Zfs ["release"] [Tag, Snapshot],
    scope Zfs
);

crate::elevated!(
    /// `zfs unshare`: withdraw a dataset's NFS export before its NFS clients
    /// are expired, so they cannot re-acquire state before the unmount. The
    /// `sharenfs` property is left as it is: the destroy removes it, and a
    /// failed run is restored with `zfs share`.
    pub ZFS_UNSHARE,
    "dataset destroy: unshare a dataset's NFS export before expiring its clients",
    Zfs ["unshare"] [Dataset],
    scope Zfs
);

pub struct ZfsManager {
    runner: Arc<dyn SshRunner>,
    host: String,
    user: String,
    datasets: Vec<DatasetConfig>,
    snapshots: SnapshotRetentionConfig,
    /// Sink for progress narration. `None` — the default — routes it to
    /// `tracing` instead; see [`crate::fs::observer`].
    observer: Option<Arc<dyn FsObserver>>,
    /// Consulted by every [`SnapshotId`] this manager mints or accepts.
    /// [`PathGuard::new()`] — the default — is unconfigured: reads are broad
    /// and every mutating operation is refused.
    guard: PathGuard,
}

impl ZfsManager {
    pub fn new(
        runner: Arc<dyn SshRunner>,
        host: impl Into<String>,
        user: impl Into<String>,
        datasets: Vec<DatasetConfig>,
        snapshots: Option<SnapshotRetentionConfig>,
    ) -> Self {
        Self {
            runner,
            host: host.into(),
            user: user.into(),
            datasets,
            snapshots: snapshots.unwrap_or_default(),
            observer: None,
            guard: PathGuard::new(),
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

    /// Attach an [`FsObserver`] to receive this manager's progress narration.
    ///
    /// Without one — the default — the narration goes to `tracing`, never to
    /// stdout, which `hlctrl -o json` owns.
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn FsObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// The transport this manager dispatches over.
    ///
    /// `pub(crate)` so sibling modules — `fs::zfs_extras`, specifically —
    /// can share the connection/host/user/guard without these fields
    /// becoming part of `ZfsManager`'s public API. `fs::zfs_extras` cannot
    /// reach `self.runner` etc. directly: it is a sibling module, not a
    /// descendant, so Rust's privacy rules block field access across that
    /// boundary even within the same crate.
    pub(crate) fn runner(&self) -> &Arc<dyn SshRunner> {
        &self.runner
    }

    /// The node this manager is bound to. See [`runner`](Self::runner).
    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    /// The SSH user this manager connects as. See [`runner`](Self::runner).
    pub(crate) fn user(&self) -> &str {
        &self.user
    }

    /// The guard every enumeration/read in `fs::zfs_extras` must consult.
    /// See [`runner`](Self::runner).
    pub(crate) fn guard(&self) -> &PathGuard {
        &self.guard
    }

    pub(crate) fn emit_info(&self, message: &str) {
        observer::emit_info(self.observer.as_ref(), message);
    }

    pub(crate) fn emit_step(&self, message: &str) {
        observer::emit_step(self.observer.as_ref(), message);
    }

    fn emit_warn(&self, message: &str) {
        observer::emit_warn(self.observer.as_ref(), message);
    }

    async fn dataset_exists(&self, name: &str) -> Result<bool, FsError> {
        let list_cmd = ZFS_LIST
            .cmd()
            .push_literal(frag!("-H -o name"))
            .arg(name)?
            .push_literal(frag!("2>/dev/null"));
        match self
            .runner
            .run_remote(&self.host, &self.user, &list_cmd)
            .await
        {
            Ok(_) => Ok(true),
            // Exit 1 from `zfs list` means the dataset is absent — not an error.
            // This is the one failure where the node genuinely answered, so it
            // is the one failure that may be read as "not there".
            Err(SshError::RemoteExit { code: 1, .. }) => Ok(false),
            // Transport/infrastructure failures must propagate — they must NOT be
            // misread as "dataset absent", which would cause a spurious `zfs create`
            // on a broken host.  DS-1: mirror the btrfs.rs subvolume_exists pattern.
            //
            // The variant is preserved rather than stringified. `FsError::Ssh`
            // is the only variant `From<FsError> for HlError` routes through
            // the SSH classifier, and it is what makes a node that was never
            // reached surface as `HlError::Unreachable` instead of as a ZFS
            // command failure. Flattening a `Connection` into
            // `FsError::Zfs("SSH connection failed to <host>")` also discarded
            // the `SshError`'s own `message`, which carries the actual cause.
            // `subvolume_exists` in `btrfs.rs` has always done it this way;
            // this is the existence check that was missed.
            Err(e) => Err(FsError::from(e)),
        }
    }

    /// Guard-evaluate one [`DatasetConfig`] for [`Operation::Mutate`], in
    /// **both** namespaces.
    ///
    /// `name` and `mountpoint` arrive as raw `String`s off `deploy.json`, and
    /// both end up in a command: `name` as the `zfs create` operand and
    /// `mountpoint` as `-o mountpoint=...` and then as the `chown` operand.
    /// Config-level validation upstream only checks that the mountpoint is
    /// absolute and free of `..` — it knows nothing about the guard, so on its
    /// own a `"mountpoint": "/etc"` reaches `chown deploy:deploy /etc`.
    ///
    /// The two namespaces are evaluated independently (§8): a dataset name is
    /// a [`Namespace::Dataset`] target and a mountpoint a [`Namespace::Path`]
    /// one, and neither substitutes for the other.
    ///
    /// [`Namespace::Dataset`]: crate::fs::guard::Namespace::Dataset
    /// [`Namespace::Path`]: crate::fs::guard::Namespace::Path
    fn permit_dataset_config(&self, dataset: &DatasetConfig) -> Result<(), FsError> {
        let name = DatasetName::parse(&dataset.name)?;
        self.guard.permits_dataset(&name, Operation::Mutate)?;
        let mountpoint = NormPath::parse(&dataset.mountpoint)?;
        self.guard.permits_path(&mountpoint, Operation::Mutate)?;
        Ok(())
    }

    async fn prepare_single_dataset(&self, dataset: &DatasetConfig) -> Result<(), FsError> {
        // Before anything is emitted, including the existence probe: a
        // denied name or mountpoint must cost zero commands.
        self.permit_dataset_config(dataset)?;

        self.emit_info(&format!(
            "  Dataset: {} -> {}",
            dataset.name, dataset.mountpoint
        ));

        if self.dataset_exists(&dataset.name).await? {
            self.emit_info("    Dataset already exists, validating...");
        } else {
            let mut create_cmd = ZFS_CREATE.cmd().push_literal(frag!("-o")).arg_glued(
                frag!("mountpoint="),
                &dataset.mountpoint,
                frag!(""),
            )?;

            for (key, value) in &dataset.properties {
                // `zfs create -o` takes one `key=value` token; quoting it whole
                // keeps `=` inside the quoted word rather than splitting it.
                create_cmd = create_cmd
                    .push_literal(frag!("-o"))
                    .arg(&format!("{key}={value}"))?;
            }

            let create_cmd = create_cmd.arg(&dataset.name)?;

            self.emit_info("    Creating dataset...");
            let out = self
                .runner
                .run_remote(&self.host, &self.user, &create_cmd)
                .await
                .map_err(|e| {
                    FsError::zfs_op(format!("Failed to create dataset {}", dataset.name), e)
                })?;
            if out.exit_code != 0 {
                return Err(FsError::Zfs(format!(
                    "Failed to create dataset {}: exit {}\nstderr: {}",
                    dataset.name, out.exit_code, out.stderr
                )));
            }
            self.emit_info("    Dataset created");

            // Set ownership
            let chown_cmd = CHOWN
                .cmd()
                .arg(&format!("{}:{}", dataset.owner, dataset.group))?
                .arg(&dataset.mountpoint)?;
            let out = self
                .runner
                .run_remote(&self.host, &self.user, &chown_cmd)
                .await
                .map_err(|e| FsError::zfs_op(format!("chown failed for {}", dataset.name), e))?;
            if out.exit_code != 0 {
                return Err(FsError::Zfs(format!(
                    "chown failed for {}: exit {}\nstderr: {}",
                    dataset.name, out.exit_code, out.stderr
                )));
            }
            self.emit_info(&format!(
                "    Ownership set: {}:{}",
                dataset.owner, dataset.group
            ));
        }

        self.validate_dataset(dataset).await?;
        self.emit_info("    Validated");
        Ok(())
    }

    async fn validate_dataset(&self, dataset: &DatasetConfig) -> Result<(), FsError> {
        if !self.dataset_exists(&dataset.name).await? {
            return Err(FsError::Zfs(format!(
                "Dataset {} does not exist after creation!",
                dataset.name
            )));
        }

        // Get properties
        let prop_names: Vec<&str> = std::iter::once("mountpoint")
            .chain(dataset.properties.keys().map(|k| k.as_str()))
            .collect();
        let prop_csv = prop_names.join(",");
        let get_cmd = ZFS_GET
            .cmd()
            .push_literal(frag!("-H -o property,value"))
            .arg(&prop_csv)?
            .arg(&dataset.name)?;

        // Fix 3: hard-error on empty/unparseable `zfs get` output
        let get_output = self
            .runner
            .run_remote(&self.host, &self.user, &get_cmd)
            .await
            .map_err(|e| {
                FsError::zfs_op(
                    format!("Failed to get properties for dataset {}", dataset.name),
                    e,
                )
            })?;

        if get_output.exit_code != 0 {
            return Err(FsError::Zfs(format!(
                "Failed to get properties for dataset {}: exit {}\nstderr: {}",
                dataset.name, get_output.exit_code, get_output.stderr
            )));
        }

        let mut properties = std::collections::HashMap::new();
        for line in get_output.stdout.lines() {
            if let Some((prop, value)) = line.split_once('\t') {
                properties.insert(prop.to_string(), value.to_string());
            }
        }

        if properties.is_empty() {
            return Err(FsError::Zfs(format!(
                "Dataset {}: `zfs get` returned no parseable output — cannot verify dataset properties",
                dataset.name
            )));
        }

        // Check mountpoint — a missing key means we cannot verify data lands in
        // the right place, which is a hard safety error (not a silent pass).
        match properties.remove("mountpoint") {
            Some(actual_mp) if actual_mp != dataset.mountpoint => {
                return Err(FsError::Zfs(format!(
                    "Dataset {} mountpoint mismatch!\n  Actual: {}\n  Config: {}\nData would be written to the wrong location.",
                    dataset.name, actual_mp, dataset.mountpoint
                )));
            }
            None => {
                return Err(FsError::Zfs(format!(
                    "Dataset {}: mountpoint property could not be read; \
                     the safety check cannot be performed",
                    dataset.name
                )));
            }
            Some(_) => {} // present and matches — ok
        }

        // Check properties (warnings only)
        for (prop, expected) in &dataset.properties {
            if let Some(actual) = properties.get(prop)
                && actual != expected
            {
                self.emit_warn(&format!(
                    "    Property mismatch: {prop}={actual} (config: {expected})"
                ));
            }
        }

        // Check ownership.
        // Use `stat --printf` instead of `stat -c`: GNU `stat -c` does NOT
        // interpret `\t` escape sequences (only `--printf` does), so `-c '%U\t%G'`
        // would emit a literal backslash-t and the split('\t') below would never
        // split.  `--printf` interprets `\t` → real tab regardless of quoting,
        // and emits no trailing newline (the existing .trim() handles that).
        let stat_cmd = RemoteCmd::new("stat")?
            .push_literal(frag!("--printf '%U\\t%G'"))
            .arg(&dataset.mountpoint)?
            .push_literal(frag!("2>/dev/null"));
        if let Ok(stat_out) = self
            .runner
            .run_remote(&self.host, &self.user, &stat_cmd)
            .await
            && stat_out.exit_code == 0
        {
            let parts: Vec<&str> = stat_out.stdout.trim().split('\t').collect();
            if parts.len() == 2 {
                if parts[0] != dataset.owner {
                    self.emit_warn(&format!(
                        "    Owner mismatch: {} (config: {})",
                        parts[0], dataset.owner
                    ));
                }
                if parts[1] != dataset.group {
                    self.emit_warn(&format!(
                        "    Group mismatch: {} (config: {})",
                        parts[1], dataset.group
                    ));
                }
            }
        }

        Ok(())
    }

    /// Perform a single ZFS dataset rollback with pre-check safety guard.
    ///
    /// Before issuing `zfs rollback -r`, enumerate snapshots that would be
    /// destroyed (those newer than the target). Refuse if any have a foreign prefix.
    ///
    /// #149: the pre-check SSH call matches the `dataset_exists` pattern: a
    /// transport failure propagates as `Err` (aborting the rollback), while a
    /// non-zero exit (dataset has no snapshots yet) is treated as empty output.
    /// "Transport failure" is every `SshError` bar `RemoteExit`, not only
    /// `Connection`: a timeout is equally a node that was never heard from,
    /// and treating it as an empty listing made the *next* check report
    /// "snapshot does not exist" for a node that was merely slow.
    async fn rollback_one(&self, snapshot: &SnapshotId) -> Result<(), FsError> {
        // The `dataset@name` split that used to happen here now happens once,
        // in `SnapshotId::parse`, under the path guard — so by the time a
        // snapshot id reaches this method it is already well-formed and its
        // dataset is already guard-evaluated. The error text that split
        // produced lives on in the parser, unchanged.
        //
        // Construction only asked `Operation::Read` ("may this be named?").
        // `zfs rollback -r` destroys every snapshot newer than the target and
        // reverts the dataset, so it is `Operation::Destroy` — which is what
        // default-deny keys on. Asking for the token here
        // is what evaluates them; a denial returns before the pre-check
        // listing, so a refused target costs zero commands.
        let snapshot_id = snapshot.token_for(&self.guard, Operation::Destroy)?;
        let dataset = snapshot.owner().to_string();
        let dataset = dataset.as_str();
        let target_snap_suffix = snapshot.name();

        self.emit_step(&format!("Rolling back to snapshot {snapshot_id}..."));

        let prefix = &self.snapshots.prefix;

        // List snapshots for the exact target dataset only (oldest-first via -s creation).
        // Do NOT use -r: that would recurse into child datasets and include their snapshots,
        // which are irrelevant to `zfs rollback -r` (which only destroys intermediate
        // snapshots of the same dataset, never child-dataset snapshots).
        //
        // #149: match the `dataset_exists` pattern — propagate connection errors; treat
        // non-zero exit (no snapshots on that dataset yet) as empty output.
        // `operand`, not `arg`: the same `zfs list -t snapshot` command that
        // `list_own_snapshots` builds, built the same way. The value derives
        // from an already-parsed `DatasetName` so it cannot lead with `-`
        // today, but the two sites disagreeing is how the next one gets it
        // wrong — and `operand` is the half that refuses a flag-shaped
        // operand rather than letting `zfs` read it as `-r`.
        let list_cmd = ZFS_LIST
            .cmd()
            .push_literal(frag!("-t snapshot -H -o name -s creation"))
            .operand(dataset)?;
        let list_output = match self
            .runner
            .run_remote(&self.host, &self.user, &list_cmd)
            .await
        {
            Ok(out) => out.stdout,
            // A non-zero remote exit is the *only* failure that means "this
            // dataset has no snapshots yet" — the node answered.
            Err(SshError::RemoteExit { .. }) => String::new(),
            // Everything else (connection, timeout, spawn, signal, quote) is a
            // node that was never reached, or an answer that never arrived. An
            // empty listing would then fail the membership check below and the
            // operator would be told the snapshot "does not exist" — a wrong
            // diagnosis for a node that timed out. Abort with the real cause
            // instead, and keep `FsError::Ssh` so the failure still classifies
            // as `unreachable` rather than as a ZFS command failure.
            Err(e) => {
                self.emit_warn(&format!(
                    "  SSH failure during rollback pre-check for {dataset}: \
                     aborting rollback to avoid split-state"
                ));
                return Err(FsError::Ssh(e));
            }
        };

        // Filter to exact target dataset in case ZFS returns unrelated lines.
        let target_dataset_prefix = format!("{dataset}@");
        // `lines()` and nothing further: each row is a snapshot name whose
        // last field is the name itself, so trimming invents a name the node
        // never reported. The membership test below would then answer
        // "present" for a snapshot that does not exist (the node has
        // `…@deploy-x `, the caller asked about `…@deploy-x`), and `zfs
        // rollback` — which uses the caller's own string — would fail remotely
        // with no hint that the pre-check was the thing that was wrong. See
        // [`crate::line`] for the splitter-owns-line-endings rule.
        let all_snapshots: Vec<&str> = list_output
            .lines()
            .filter(|l| !l.is_empty() && l.starts_with(target_dataset_prefix.as_str()))
            .collect();

        // Verify the target snapshot actually exists before proceeding.
        // If it is absent, `zfs rollback -r` would either fail opaquely or
        // behave unexpectedly — refuse early with a clear message instead.
        if !all_snapshots.contains(&snapshot_id) {
            return Err(FsError::Zfs(format!(
                "snapshot {snapshot_id} does not exist on dataset {dataset}; \
                 refusing to roll back"
            )));
        }

        // Find snapshots that appear *after* the target — these are the ones `-r` will destroy.
        let newer_snapshots: Vec<&str> = all_snapshots
            .iter()
            .skip_while(|&&s| s != snapshot_id)
            .skip(1) // skip the target itself
            .copied()
            .collect();

        if !newer_snapshots.is_empty() {
            let expected_prefix = format!("{prefix}-");
            let foreign: Vec<&str> = newer_snapshots
                .iter()
                .copied()
                .filter(|&s| {
                    s.split_once('@')
                        .map(|(_, sfx)| !sfx.starts_with(&expected_prefix))
                        // a line with no '@' that passed the prefix filter is malformed, not a foreign snapshot — ignore it
                        .unwrap_or(false)
                })
                .collect();

            if !foreign.is_empty() {
                return Err(FsError::Zfs(format!(
                    "Rollback to {snapshot_id} refused: `zfs rollback -r` would destroy \
                     snapshot(s) with a foreign prefix (not '{prefix}-'): {}",
                    foreign.join(", ")
                )));
            }

            self.emit_warn(&format!(
                "  rollback -r will destroy {} snapshot(s): {}",
                newer_snapshots.len(),
                newer_snapshots.join(", ")
            ));
        }

        // Validate target snapshot suffix uses our prefix (sanity check).
        let expected_prefix = format!("{prefix}-");
        if !target_snap_suffix.starts_with(&expected_prefix) {
            self.emit_warn(&format!(
                "  Rolling back to snapshot with non-standard prefix: {snapshot_id}"
            ));
        }

        let rollback_cmd = ZFS_ROLLBACK
            .cmd()
            .push_literal(frag!("-r"))
            .arg(snapshot_id)?;

        let out = self
            .runner
            .run_remote(&self.host, &self.user, &rollback_cmd)
            .await
            .map_err(|e| FsError::zfs_op(format!("Failed to rollback to {snapshot_id}"), e))?;

        if out.exit_code != 0 {
            return Err(FsError::Zfs(format!(
                "Failed to rollback to {snapshot_id}: exit {}\nstderr: {}",
                out.exit_code, out.stderr
            )));
        }

        self.emit_info(&format!("  Rolled back to {snapshot_id}"));
        Ok(())
    }

    /// List ZFS snapshots for `dataset` that match `prefix-`.
    ///
    /// "No snapshots" (non-zero remote exit / empty stdout) is represented as `Ok(Vec::new())`.
    /// Infrastructure errors (Connection / Spawn / Signaled / Timeout) are propagated as `Err`
    /// so that callers (snapshot cleanup) do not silently skip work on a broken host.
    ///
    /// Ordering is `-s creation`, so `zfs` itself returns the rows oldest
    /// first and nothing here re-sorts them. That is deliberate: the btrfs
    /// backend has to sort in Rust and had to be taught to key on the embedded
    /// timestamp rather than the whole snapshot name, whereas `creation` is a
    /// real ZFS property and is unaffected by what a caller puts in a
    /// `build_id`. [`StorageManager::cleanup`] slices the oldest off the front
    /// of this list, so the server-side order is load-bearing.
    ///
    /// `dataset` is validated as a [`DatasetName`] and emitted through
    /// [`RemoteCmd::operand`] before it reaches the command. It arrives from a
    /// `deploy.json`, whose own validator does not reject a leading `-`, and
    /// the command already carries flags: a dataset named `-r` would otherwise
    /// emit `sudo zfs list -t snapshot -H -o name -s creation -r`, which `zfs`
    /// reads as the *recursive* flag with no operand and which lists every
    /// snapshot on the node instead of this dataset's. Quoting does nothing
    /// about that — the option is parsed after the shell is done — so the
    /// value is refused instead, exactly as `prepare_single_dataset` refuses a
    /// name the guard or the parser rejects.
    async fn list_own_snapshots(
        &self,
        dataset: &str,
        prefix: &str,
    ) -> Result<Vec<String>, FsError> {
        DatasetName::parse(dataset)?;

        let list_cmd = ZFS_LIST
            .cmd()
            .push_literal(frag!("-t snapshot -H -o name -s creation"))
            .operand(dataset)?
            .push_literal(frag!("2>/dev/null"));

        let output = match self
            .runner
            .run_remote(&self.host, &self.user, &list_cmd)
            .await
        {
            Ok(o) => o.stdout,
            // Non-zero remote exit typically means "dataset has no snapshots".
            Err(SshError::RemoteExit { .. }) => return Ok(Vec::new()),
            // Infrastructure failures must propagate so cleanup is not silently skipped.
            Err(e) => return Err(FsError::Ssh(e)),
        };

        let snapshots = output
            .lines()
            .filter_map(|line| {
                // The row is taken verbatim from `lines()`, with no further
                // trim: it is the snapshot's whole name and it is what
                // `cleanup` hands to `zfs destroy`. Trimming it would rename
                // `pool/app@deploy-x ` to `pool/app@deploy-x` — a snapshot
                // that may itself exist — and destroy that one instead. See
                // [`crate::line`].
                if line.is_empty() {
                    return None;
                }
                if let Some((_ds, suffix)) = line.split_once('@')
                    && suffix.starts_with(&format!("{prefix}-"))
                {
                    return Some(line.to_string());
                }
                None
            })
            .collect();
        Ok(snapshots)
    }
}

/// Narrowing for [`ZfsManager`].
///
/// Written out per-type rather than inherited from a blanket
/// `impl<T: StorageManager> FsBase for T` — that blanket used to exist and
/// made `as_zfs()` unconditionally `None`, with no way to override it
/// (E0119, and Rust has no stable specialization). See `fs::traits`'s module
/// docs.
///
/// `supports_snapshots()` is left at [`FsBase`]'s default
/// (`as_snapshots().is_some()`, so `true` here), which matches the
/// hardcoded `true` in the [`StorageManager`] impl below.
impl FsBase for ZfsManager {
    // `FsSnapshots` is referred to by full path rather than imported: the
    // legacy `StorageManager` impl below shares every method name with it,
    // so bringing `FsSnapshots` into this module's scope would make every
    // `mgr.prepare()` / `mgr.snapshot()` call in this file ambiguous
    // (E0034). The bridge in `fs::traits` supplies the impl either way.
    fn as_snapshots(&self) -> Option<&dyn crate::fs::traits::FsSnapshots> {
        Some(self)
    }

    fn as_zfs(&self) -> Option<&dyn ZfsExtras> {
        Some(self)
    }
}

#[async_trait]
impl StorageManager for ZfsManager {
    async fn prepare(&self) -> Result<(), FsError> {
        if self.datasets.is_empty() {
            return Ok(());
        }

        // Every declared dataset is guard-evaluated — name *and* mountpoint,
        // in both namespaces — before the first command is built, so a config
        // naming one dataset this run may touch and one it may not does not
        // get half-applied: the run is refused with nothing done.
        //
        // Per-dataset checking (the `permit_dataset_config` call at the top of
        // `prepare_single_dataset`) is not enough on its own: with
        // `datasets = [tank/app, tank/docker/system/x]` the first is created
        // and chowned on the node and only then is the second refused, leaving
        // the node mutated behind an `Err`. The same hole is reachable without
        // any guard entry at all — `DatasetConfig::validate` checks absolute /
        // `..` / glob metacharacters but not control characters, so a
        // `"mountpoint": "/srv/app\n"` fails `NormPath::parse` inside
        // `permit_dataset_config` after earlier datasets have already been
        // applied.
        //
        // `DirectoryStorageManager::prepare` was given this treatment first;
        // this is the ZFS half of the same change. The per-dataset call stays
        // where it is: it is cheap, and it keeps `prepare_single_dataset`
        // correct for any future caller that does not come through here.
        for dataset in &self.datasets {
            self.permit_dataset_config(dataset)?;
        }

        self.emit_info(&format!(
            "Preparing {} ZFS dataset(s)...",
            self.datasets.len()
        ));

        for dataset in &self.datasets {
            self.prepare_single_dataset(dataset).await?;
        }

        self.emit_step("ZFS datasets prepared");
        Ok(())
    }

    async fn snapshot(&self, prefix: &str, build_id: &str) -> Result<Vec<SnapshotId>, FsError> {
        if self.datasets.is_empty() {
            return Ok(Vec::new());
        }

        let timestamp = Utc::now().format("%Y%m%dT%H%M%S");
        let build_id_safe = if build_id.is_empty() {
            "unknown"
        } else {
            build_id
        };
        let snapshot_suffix = format!("{prefix}-{build_id_safe}-{timestamp}");

        self.emit_step(&format!("Creating ZFS snapshots ({snapshot_suffix})..."));

        // Fix 4: collect existing datasets first, then issue a single atomic snapshot command.
        //
        // Each id is parsed — and therefore guard-evaluated — *before* the
        // command is built, so a dataset the guard refuses is never
        // snapshotted rather than being snapshotted and then rejected.
        let mut snapshot_ids: Vec<SnapshotId> = Vec::new();
        for dataset in &self.datasets {
            if !self.dataset_exists(&dataset.name).await? {
                self.emit_warn(&format!(
                    "  Dataset {} does not exist, skipping snapshot",
                    dataset.name
                ));
                continue;
            }
            snapshot_ids.push(SnapshotId::parse(
                Backend::Zfs,
                &format!("{}@{}", dataset.name, snapshot_suffix),
                &self.guard,
            )?);
        }

        if snapshot_ids.is_empty() {
            return Ok(Vec::new());
        }

        // `Operation::Snapshot`, not `Read`: taking a snapshot is a mutation
        // of the node, and §8 gives it its own denial semantics precisely so a
        // denied dataset is never left silently un-snapshotted while the
        // caller believes it has a rollback point.
        let snapshot_args: Vec<&str> = snapshot_ids
            .iter()
            .map(|id| id.token_for(&self.guard, Operation::Snapshot))
            .collect::<Result<_, _>>()?;

        // Build a single `zfs snapshot ds1@name ds2@name ...` command so all datasets
        // are snapshotted atomically (crash-consistent).
        // NOTE: no `-r`.  A recursive snapshot near a pool root fans out over
        // every descendant dataset; the prohibition is enforced by there being
        // no code path that can emit the flag.
        let snapshot_cmd = ZFS_SNAPSHOT.cmd().args(snapshot_args.iter().copied())?;

        let out = self
            .runner
            .run_remote(&self.host, &self.user, &snapshot_cmd)
            .await
            .map_err(|e| {
                FsError::zfs_op(
                    format!("Failed to create snapshots [{}]", snapshot_args.join(", ")),
                    e,
                )
            })?;

        if out.exit_code != 0 {
            return Err(FsError::Zfs(format!(
                "Failed to create snapshots [{}]: exit {}\nstderr: {}",
                snapshot_args.join(", "),
                out.exit_code,
                out.stderr
            )));
        }

        for name in &snapshot_args {
            self.emit_info(&format!("  {name}"));
        }

        Ok(snapshot_ids)
    }

    async fn rollback(&self, snapshot_ids: &[SnapshotId]) -> Result<(), FsError> {
        // #92: Accept a slice so all datasets are handled in one call.  ZFS has no
        // atomic multi-dataset rollback primitive; we collect all results and report
        // which datasets succeeded and which failed rather than stopping on first error.
        let mut succeeded: Vec<String> = Vec::new();
        // One `FsFailure` per snapshot, not one joined string: the per-dataset
        // cause is what a caller needs to decide whether to retry (a node that
        // went away mid-rollback is a different answer from `dataset is
        // busy`), and joining them here would be the flatten-too-early the
        // *Errors Keep Their Structure* rule forbids. The joined, indented
        // list a human reads is produced by `FsError`'s `Display`.
        let mut failures: Vec<FsFailure> = Vec::new();

        for snapshot_id in snapshot_ids {
            match self.rollback_one(snapshot_id).await {
                Ok(()) => succeeded.push(snapshot_id.to_string()),
                Err(e) => {
                    self.emit_warn(&format!("  ZFS rollback failed for {snapshot_id}: {e}"));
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
        Err(FsError::ZfsMulti {
            summary: format!("ZFS rollback partial failure — succeeded: [{succeeded_msg}]; failed"),
            failures,
        })
    }

    async fn cleanup(&self, prefix: &str, keep: u32) -> Result<u32, FsError> {
        if self.datasets.is_empty() {
            return Ok(0);
        }

        let mut deleted = 0u32;
        // DS-2: collect destroy failures so the caller can distinguish "nothing
        // to clean up" from "all deletes failed".  Accumulate errors rather than
        // short-circuiting so we still attempt every snapshot.
        //
        // Each entry keeps the snapshot it concerned *and* its typed cause
        // (`SshError`, a guard refusal, or a bare remote exit code), rather
        // than a pre-rendered sentence: a caller that wants to know whether
        // the node went away mid-sweep, or whether one snapshot was simply
        // busy, should not have to grep the joined message. The rendering is
        // `FsError`'s job — see `FsFailure`'s `Display`.
        let mut destroy_errors: Vec<FsFailure> = Vec::new();

        for dataset in &self.datasets {
            let snapshots = self.list_own_snapshots(&dataset.name, prefix).await?;
            let keep_usize = keep as usize;
            let to_delete = if snapshots.len() > keep_usize {
                &snapshots[..snapshots.len() - keep_usize]
            } else {
                &[]
            };

            for snapshot in to_delete {
                // `zfs destroy` is irreversible, so the id is re-evaluated for
                // `Operation::Destroy` before the command exists. The id is
                // reconstructed from the listing rather than trusted as a
                // string, so a row the parser does not understand becomes a
                // recorded failure instead of a destroy of something unparsed.
                let snapshot = match SnapshotId::parse(Backend::Zfs, snapshot, &self.guard)
                    .and_then(|id| {
                        id.token_for(&self.guard, Operation::Destroy)
                            .map(str::to_string)
                    }) {
                    Ok(token) => token,
                    Err(e) => {
                        self.emit_warn(&format!("  Refused to destroy snapshot {snapshot}: {e}"));
                        destroy_errors
                            .push(FsFailure::new(format!("destroy snapshot {snapshot}"), e));
                        continue;
                    }
                };
                let snapshot = snapshot.as_str();
                let destroy_cmd = ZFS_DESTROY.cmd().arg(snapshot)?;
                // Capture stderr/exit-code from failed destroy and surface it as a
                // structured WARN naming both the snapshot and the ZFS error message.
                match self
                    .runner
                    .run_remote(&self.host, &self.user, &destroy_cmd)
                    .await
                {
                    Ok(out) if out.exit_code == 0 => {
                        self.emit_info(&format!("  Cleaned up old snapshot: {snapshot}"));
                        deleted += 1;
                    }
                    // A non-zero exit delivered as `Ok(SshOutput)` has no
                    // `SshError` to keep, so the two fields that carry the
                    // information are kept instead of a sentence about them.
                    Ok(out) => {
                        let failure = FsFailure::new(
                            format!("destroy snapshot {snapshot}"),
                            FsCause::Exit {
                                code: out.exit_code,
                                stderr: out.stderr.clone(),
                            },
                        );
                        self.emit_warn(&format!("  Failed to {failure}"));
                        destroy_errors.push(failure);
                    }
                    // Every transport failure keeps its `SshError`, `RemoteExit`
                    // included: it is `FsFailure`'s `Display` that renders a
                    // remote exit compactly, not this call site that throws the
                    // variant away to do so.
                    Err(e) => {
                        let failure = FsFailure::new(format!("destroy snapshot {snapshot}"), e);
                        self.emit_warn(&format!("  Failed to {failure}"));
                        destroy_errors.push(failure);
                    }
                }
            }
        }

        if !destroy_errors.is_empty() {
            return Err(FsError::ZfsMulti {
                summary: format!(
                    "snapshot cleanup: {} destroy(s) failed (deleted {deleted} successfully)",
                    destroy_errors.len()
                ),
                failures: destroy_errors,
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
        for ds in &self.datasets {
            let snaps = match self.list_own_snapshots(&ds.name, prefix).await {
                Ok(snaps) => snaps,
                // Whatever `list_own_snapshots` returned is propagated exactly
                // as received. Transport failures come back as `FsError::Ssh`,
                // which is what `From<FsError> for HlError` routes through the
                // SSH classifier so a node that was never reached surfaces as
                // `HlError::Unreachable`; a name the parser or the guard
                // refuses comes back as `FsError::Parse` / `FsError::Denied`.
                // Re-wrapping either in `FsError::Zfs` here threw the variant
                // away one frame up — and made this caller disagree with
                // `cleanup`, which calls the same helper with a bare `?` and
                // keeps it. The second arm additionally called a guard refusal
                // an "SSH error", which it never was.
                //
                // The dataset the call was made for is not lost: it goes to
                // the observer as a warning, where the rest of this backend's
                // context lives.
                Err(e) => {
                    self.emit_warn(&format!(
                        "  Error listing snapshots for dataset '{}': {e}",
                        ds.name
                    ));
                    return Err(e);
                }
            };
            for snap in snaps {
                result.push(SnapshotId::parse(Backend::Zfs, &snap, &self.guard)?);
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;
    use crate::error::SshError;
    use crate::fs::spec::DatasetConfig;
    use crate::ssh::{MockSshRunner, SshOutput};

    fn ok(stdout: &str) -> Result<SshOutput, SshError> {
        Ok(SshOutput::ok(stdout))
    }

    fn fail(code: i32) -> Result<SshOutput, SshError> {
        if code == 255 {
            Err(SshError::connection("host", "connection refused"))
        } else {
            Err(SshError::RemoteExit {
                node: "host".into(),
                code,
                stderr: String::new(),
            })
        }
    }

    fn fail_with_stderr(code: i32, stderr: &str) -> Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "host".into(),
            code,
            stderr: stderr.to_string(),
        })
    }

    fn dataset(name: &str, mountpoint: &str) -> DatasetConfig {
        DatasetConfig {
            name: name.into(),
            mountpoint: mountpoint.into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: HashMap::new(),
        }
    }

    fn dataset_with_props(
        name: &str,
        mountpoint: &str,
        props: HashMap<String, String>,
    ) -> DatasetConfig {
        DatasetConfig {
            name: name.into(),
            mountpoint: mountpoint.into(),
            owner: "deploy".into(),
            group: "deploy".into(),
            properties: props,
        }
    }

    /// The guard every manager in these tests runs under.
    ///
    /// Reachability is configuration, so the tests configure it. The fixtures
    /// live one level under the `pool` dataset and mount under `/pool`,
    /// `/mnt` and `/srv`, so those subtrees are allowed; `pool/locked` is
    /// blocked inside the allowed `pool/*` to exercise a block overriding an
    /// allowing ancestor. Everything the tests expect to be refused — the
    /// `pool` root itself, `/etc`, `/srv` as a whole — is refused simply
    /// because nothing allows it.
    fn test_guard() -> PathGuard {
        use crate::fs::guard::Namespace;
        PathGuard::builder()
            .allow(Namespace::Dataset, "pool/*")
            .unwrap()
            .block(Namespace::Dataset, "pool/locked")
            .unwrap()
            .allow(Namespace::Path, "/pool/*")
            .unwrap()
            .allow(Namespace::Path, "/mnt/*")
            .unwrap()
            .allow(Namespace::Path, "/srv/*")
            .unwrap()
            .build()
    }

    fn mgr_with_runner(runner: Arc<MockSshRunner>, datasets: Vec<DatasetConfig>) -> ZfsManager {
        ZfsManager::new(
            runner as Arc<dyn SshRunner>,
            "host",
            "deploy",
            datasets,
            None,
        )
        .with_guard(test_guard())
    }

    fn mgr(runner: Arc<MockSshRunner>) -> ZfsManager {
        mgr_with_runner(runner, vec![])
    }

    /// Build a `SnapshotId` for a test through the same public,
    /// guard-evaluating parse the production code uses. There is no other
    /// constructor — not even for tests.
    fn sid(raw: &str) -> SnapshotId {
        SnapshotId::parse(Backend::Zfs, raw, &PathGuard::new())
            .unwrap_or_else(|e| panic!("test snapshot id {raw:?} must parse: {e}"))
    }

    // ── the guard is evaluated for the operation about to run ────────────────
    //
    // Construction of a `SnapshotId` asks only `Operation::Read` — "may this
    // object be named at all?" — and reads are broad, which is why an id for
    // an unallowed dataset still parses. Default-deny bites where a call site
    // names the mutating operation it is about to perform. These tests pin
    // that every mutating path does, and that a denial costs zero commands.

    /// `MockSshRunner` is given no responses at all: if any command escaped,
    /// the call would panic rather than quietly succeed.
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
    async fn rollback_refuses_an_unallowed_dataset_before_any_command() {
        let runner = empty_runner();
        let m = mgr(Arc::clone(&runner));
        // Nameable — construction evaluates `Read`, and reading is broad…
        let id = sid("pool@deploy-abc-20240101T000000");
        // …but `zfs rollback -r` is a destroy, and nothing allows the `pool`
        // root, so default-deny refuses it.
        let err = m
            .rollback_one(&id)
            .await
            .expect_err("rollback of an unallowed dataset must be refused");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("default deny")),
            "{err:?}"
        );
        assert!(
            recorded(&runner).is_empty(),
            "a refused rollback must emit no commands: {:?}",
            recorded(&runner)
        );
    }

    /// A block entry inside an allowing ancestor is refused the same way, and
    /// just as early.
    #[tokio::test]
    async fn rollback_refuses_a_blocked_dataset_before_any_command() {
        let runner = empty_runner();
        let m = mgr(Arc::clone(&runner));
        let err = m
            .rollback_one(&sid("pool/locked@deploy-abc-20240101T000000"))
            .await
            .expect_err("rollback of a blocked dataset must be refused");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("block entry")),
            "{err:?}"
        );
        assert!(recorded(&runner).is_empty());
    }

    #[tokio::test]
    async fn snapshot_refuses_a_dockerd_owned_dataset() {
        // The hardcoded dockerd block applies to every operation, reads
        // included, so it already stops the id being formed; the point here is
        // that `snapshot()` surfaces that as an error rather than snapshotting
        // something else.
        let err = SnapshotId::parse(
            Backend::Zfs,
            "pool/docker/system/9f8e7d6c@deploy-1",
            &PathGuard::new(),
        )
        .expect_err("a dockerd-owned dataset must not be nameable");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("dockerd-owned")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn snapshot_refuses_an_unallowed_dataset_after_the_existence_probe() {
        // The existence probe is a read and runs first; the `zfs snapshot`
        // command is never built.
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool\n")]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool", "/mnt/pool/data")]);
        let err = m
            .snapshot("deploy", "abc123")
            .await
            .expect_err("snapshotting an unallowed dataset must be refused");
        assert!(matches!(err, FsError::Denied(_)), "{err:?}");
        let cmds = recorded(&runner);
        assert_eq!(cmds.len(), 1, "only the existence probe may run: {cmds:?}");
        assert!(
            !cmds[0].contains("zfs snapshot"),
            "no snapshot command may be emitted: {cmds:?}"
        );
    }

    #[tokio::test]
    async fn cleanup_refuses_to_destroy_a_snapshot_of_an_unallowed_dataset() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "pool@deploy-aaa-20240101T000000\fast@deploy-bbb-20240102T000000\n",
        )]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool", "/mnt/pool/data")]);
        let err = m
            .cleanup("deploy", 1)
            .await
            .expect_err("destroying an unallowed dataset's snapshot must be refused");
        // `cleanup` aggregates per-snapshot failures, so the refusal arrives
        // as one `ZfsMulti` whose single item keeps the `Denied` whole rather
        // than as a sentence that happens to contain the word.
        assert!(matches!(&err, FsError::ZfsMulti { .. }), "{err:?}");
        assert!(
            matches!(err.failures()[0].cause, FsCause::Fs(ref inner) if matches!(**inner, FsError::Denied(_))),
            "the guard refusal must survive as a typed cause: {err:?}"
        );
        assert!(err.to_string().contains("Denied"), "{err:?}");
        let cmds = recorded(&runner);
        assert_eq!(cmds.len(), 1, "only the listing may run: {cmds:?}");
        assert!(!cmds[0].contains("zfs destroy"), "{cmds:?}");
    }

    // ── prepare evaluates the guard on config-supplied strings ──────────────

    /// `DatasetConfig::mountpoint` is a raw `String` off `deploy.json` and
    /// reaches both `zfs create -o mountpoint=…` and `chown owner:group …`.
    /// Upstream config validation only checks that it is absolute and
    /// `..`-free, so without a guard evaluation here a `"mountpoint": "/etc"`
    /// runs `chown deploy:deploy /etc` on the node.
    #[tokio::test]
    async fn prepare_refuses_an_unallowed_mountpoint_with_zero_commands() {
        for mountpoint in ["/etc", "/etc/myapp", "/etc/myapp/data"] {
            let runner = empty_runner();
            let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool/app", mountpoint)]);
            let err = m.prepare().await.unwrap_err();
            assert!(
                matches!(err, FsError::Denied(_)),
                "{mountpoint} must be refused, got {err:?}"
            );
            assert!(
                recorded(&runner).is_empty(),
                "{mountpoint}: not one command may be emitted, got {:?}",
                recorded(&runner)
            );
        }
    }

    /// The dataset name is allowed, so the denial can only have come from
    /// evaluating the mountpoint in the path namespace.
    #[tokio::test]
    async fn prepare_refuses_an_unallowed_mountpoint_by_name() {
        let runner = empty_runner();
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/app", "/etc/myapp/data")],
        );
        let err = m.prepare().await.unwrap_err();
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("path allow entry")),
            "denial should name the path namespace: {err:?}"
        );
        assert!(recorded(&runner).is_empty());
    }

    /// An allow entry covers its subtree, never its ancestors: `/srv/*`
    /// admits `/srv/locked/app` and says nothing about `/srv` itself.
    #[tokio::test]
    async fn prepare_refuses_an_ancestor_of_an_allowed_mountpoint() {
        let runner = empty_runner();
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool/app", "/srv")]);
        let err = m
            .prepare()
            .await
            .expect_err("/srv is above the allowed subtree");
        assert!(matches!(err, FsError::Denied(_)), "{err:?}");
        assert!(recorded(&runner).is_empty());
    }

    #[tokio::test]
    async fn prepare_refuses_a_hardcoded_blocked_dataset_name_with_zero_commands() {
        let runner = empty_runner();
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/docker/system/9f8e7d6c", "/mnt/pool/data")],
        );
        let err = m
            .prepare()
            .await
            .expect_err("a dockerd-owned dataset must be refused");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("dockerd-owned")),
            "{err:?}"
        );
        assert!(recorded(&runner).is_empty());
    }

    /// A block entry overrides the allow that would otherwise admit the
    /// mountpoint, and it too is consulted before the first command.
    #[tokio::test]
    async fn prepare_honours_a_configured_block_on_the_mountpoint() {
        let runner = empty_runner();
        let guard = PathGuard::builder()
            .allow(crate::fs::guard::Namespace::Path, "/srv/*")
            .unwrap()
            .block(crate::fs::guard::Namespace::Path, "/srv/locked")
            .unwrap()
            .build();
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/app", "/srv/locked/app")],
        )
        .with_guard(guard);
        assert!(matches!(m.prepare().await, Err(FsError::Denied(_))));
        assert!(recorded(&runner).is_empty());
    }

    // ── prepare is all-or-nothing across the declared set ───────────────────

    /// F2: the whole declared set is guard-evaluated before the first command.
    ///
    /// `prepare` used to be a plain loop of `prepare_single_dataset`, each
    /// checking its own guard immediately before its own commands — so with a
    /// permitted dataset ahead of a refused one, the first was created and
    /// `chown`ed on the node and only then was the second refused, returning
    /// `Err` over a half-mutated node. The runner here is stocked with the
    /// exact replies dataset 1 would need to succeed end to end, so a
    /// regression shows up as recorded commands rather than as a mock
    /// starvation panic.
    #[tokio::test]
    async fn prepare_refuses_a_mid_list_denial_with_zero_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),                      // dataset 1: zfs list → absent
            ok(""),                       // dataset 1: zfs create
            ok(""),                       // dataset 1: chown
            ok("pool/app\n"),             // dataset 1: validate → zfs list
            ok("mountpoint\t/srv/app\n"), // dataset 1: validate → zfs get
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![
                dataset("pool/app", "/srv/app"),
                // Refused by the hardcoded dockerd-owned block.
                dataset("pool/docker/system/9f8e7d6c", "/srv/x"),
            ],
        );
        let err = m
            .prepare()
            .await
            .expect_err("a refused dataset anywhere in the list must refuse the whole run");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("dockerd-owned")),
            "{err:?}"
        );
        assert!(
            recorded(&runner).is_empty(),
            "dataset 1 must not have been applied before dataset 2 was refused: {:?}",
            recorded(&runner)
        );
    }

    /// The same half-apply is reachable with no guard entry involved:
    /// `DatasetConfig::validate` checks absolute / `..` / glob metacharacters
    /// but not control characters, so a mountpoint carrying a newline first
    /// fails inside `permit_dataset_config`'s `NormPath::parse` — which used
    /// to happen after every earlier dataset had already been created.
    #[tokio::test]
    async fn prepare_refuses_a_mid_list_control_character_mountpoint_with_zero_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok("pool/app\n"),
            ok("mountpoint\t/srv/app\n"),
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![
                dataset("pool/app", "/srv/app"),
                dataset("pool/x", "/srv/x\n"),
            ],
        );
        let err = m
            .prepare()
            .await
            .expect_err("a control character must refuse");
        assert!(
            matches!(&err, FsError::Denied(msg) if msg.contains("control characters")),
            "{err:?}"
        );
        assert!(
            recorded(&runner).is_empty(),
            "nothing may be applied: {:?}",
            recorded(&runner)
        );
    }

    /// The pre-pass must not change what a fully-permitted run emits — it is
    /// a pure guard evaluation, so the command array is the same as ever.
    #[tokio::test]
    async fn prepare_pre_validation_does_not_change_a_permitted_run() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok("pool/app\n"),
            ok("mountpoint\t/srv/app\n"),
            ok("deploy\tdeploy\n"),
        ]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool/app", "/srv/app")]);
        m.prepare().await.expect("a permitted dataset must apply");
        assert_commands(
            &recorded(&runner),
            &[
                "sudo zfs list -H -o name pool/app 2>/dev/null",
                "sudo zfs create -o mountpoint=/srv/app pool/app",
                "sudo chown deploy:deploy /srv/app",
                "sudo zfs list -H -o name pool/app 2>/dev/null",
                "sudo zfs get -H -o property,value mountpoint pool/app",
                "stat --printf '%U\\t%G' /srv/app 2>/dev/null",
            ],
        );
    }

    // ── dataset_exists ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn dataset_exists_returns_true_on_exit_0() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/test\n")]));
        let m = mgr(Arc::clone(&runner));
        assert!(m.dataset_exists("pool/test").await.unwrap());
    }

    #[tokio::test]
    async fn dataset_exists_returns_false_on_exit_1() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        assert!(!m.dataset_exists("pool/test").await.unwrap());
    }

    /// `dataset_exists` is an *existence check*, so a node that was never
    /// reached must keep the classification that reports it as `unreachable`
    /// — the same contract the six enumeration paths already hold. It used to
    /// flatten `SshError::Connection` into `FsError::Zfs("SSH connection
    /// failed to <host>")`, which `From<FsError> for HlError` does not route
    /// through the SSH classifier; a deploy against a node whose SSH dropped
    /// during `prepare()` therefore surfaced as a ZFS command failure and
    /// `HlError::Unreachable` was never produced. This test used to assert
    /// that flattened shape and is what kept the site out of the earlier
    /// audits.
    #[tokio::test]
    async fn dataset_exists_connection_error_stays_classifiable_as_unreachable() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        // exit 255 → SshError::Connection → FsError::Ssh, variant preserved.
        let err = m
            .dataset_exists("pool/test")
            .await
            .expect_err("a connection failure must not be read as 'dataset absent'");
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

    /// The `Connection` arm also threw away the `SshError`'s own `message`,
    /// replacing it with a fixed `"SSH connection failed to <host>"`. The
    /// real cause now survives to the operator.
    #[tokio::test]
    async fn dataset_exists_connection_error_preserves_the_underlying_message() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        let err = m.dataset_exists("pool/test").await.unwrap_err();
        assert!(
            err.to_string().contains("connection refused"),
            "underlying SshError message must survive: {err}"
        );
    }

    /// `Timeout` is the other transport failure `prepare()` can hit, and it
    /// classifies the same way.
    #[tokio::test]
    async fn dataset_exists_timeout_stays_classifiable_as_unreachable() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let err = m.dataset_exists("pool/test").await.unwrap_err();
        assert!(
            matches!(err, FsError::Ssh(SshError::Timeout { .. })),
            "{err:?}"
        );
        let hl: crate::error::HlError = err.into();
        assert!(
            matches!(hl, crate::error::HlError::Unreachable { .. }),
            "{hl:?}"
        );
    }

    /// The two existence checks — `dataset_exists` here and
    /// `subvolume_exists` in `btrfs.rs` — must agree about what a down node
    /// is. `subvolume_exists` has always used `FsError::from(e)`; this is the
    /// property that had drifted.
    #[tokio::test]
    async fn dataset_exists_classifies_a_down_node_like_its_btrfs_counterpart() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        let via_zfs = m.dataset_exists("pool/test").await.unwrap_err();
        let via_btrfs: FsError = FsError::from(SshError::connection("host", "connection refused"));
        assert_eq!(
            std::mem::discriminant(&via_zfs),
            std::mem::discriminant(&via_btrfs),
            "zfs: {via_zfs:?}"
        );
    }

    /// DS-1 regression: `Signaled` must propagate as Err, not silently become
    /// `Ok(false)` which would trigger a spurious `zfs create` on a broken host.
    #[tokio::test]
    async fn dataset_exists_signaled_returns_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Signaled {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let result = m.dataset_exists("pool/test").await;
        assert!(
            result.is_err(),
            "DS-1: Signaled error must propagate as Err, not Ok(false)"
        );
    }

    /// DS-1 regression: `Timeout` must propagate as Err, not silently become
    /// `Ok(false)` which would trigger a spurious `zfs create` on a broken host.
    #[tokio::test]
    async fn dataset_exists_timeout_returns_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let result = m.dataset_exists("pool/test").await;
        assert!(
            result.is_err(),
            "DS-1: Timeout error must propagate as Err, not Ok(false)"
        );
    }

    /// DS-1 regression: `RemoteExit { code: 1 }` must still return `Ok(false)`
    /// (this is the "dataset not found" case from `zfs list`).
    #[tokio::test]
    async fn dataset_exists_remote_exit_1_returns_false() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.dataset_exists("pool/test").await;
        assert!(
            result.is_ok(),
            "DS-1: RemoteExit(1) is 'not found' and must return Ok(false)"
        );
        assert!(
            !result.unwrap(),
            "DS-1: RemoteExit(1) must return Ok(false)"
        );
    }

    // ── prepare ───────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn prepare_empty_datasets_ok_no_ssh_calls() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        m.prepare().await.unwrap();
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn prepare_creates_dataset_when_missing() {
        // Call sequence for one dataset that doesn't exist yet:
        // 1. dataset_exists (zfs list) → fail(1) → false
        // 2. zfs create ... → ok
        // 3. chown → ok
        // 4. validate: dataset_exists → ok → true
        // 5. validate: zfs get → ok, returns mountpoint
        // 6. validate: stat → ok, returns owner/group
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),                        // 1. dataset_exists → doesn't exist
            ok(""),                         // 2. zfs create
            ok(""),                         // 3. chown
            ok("pool/test\n"),              // 4. validate: dataset_exists
            ok("mountpoint\t/pool/test\n"), // 5. validate: zfs get
            ok("deploy\tdeploy\n"),         // 6. validate: stat
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 6);
        let create_cmd = &recorded[1].2;
        assert!(
            create_cmd.contains("zfs create"),
            "expected 'zfs create' in: {create_cmd}"
        );
        assert!(
            create_cmd.contains("mountpoint=/pool/test"),
            "expected mountpoint in create cmd: {create_cmd}"
        );
    }

    #[tokio::test]
    async fn prepare_skips_create_when_dataset_exists() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),              // 1. dataset_exists → exists
            ok("pool/test\n"),              // 2. validate dataset_exists
            ok("mountpoint\t/pool/test\n"), // 3. validate zfs get
            ok("deploy\tdeploy\n"),         // 4. validate stat
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 4);
        let first_cmd = &recorded[0].2;
        assert!(
            first_cmd.contains("zfs list"),
            "first call should be zfs list, got: {first_cmd}"
        );
    }

    #[tokio::test]
    async fn prepare_create_command_includes_mountpoint_property() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok("pool/data\n"),
            ok("mountpoint\t/mnt/pool/data\n"),
            ok("deploy\tdeploy\n"),
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/data", "/mnt/pool/data")],
        );
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        let create_cmd = &recorded[1].2;
        assert!(
            create_cmd.contains("-o") && create_cmd.contains("mountpoint=/mnt/pool/data"),
            "create cmd missing mountpoint property: {create_cmd}"
        );
    }

    #[tokio::test]
    async fn prepare_create_command_includes_custom_properties() {
        let mut props = HashMap::new();
        props.insert("recordsize".to_string(), "16K".to_string());
        let ds = dataset_with_props("pool/db", "/pool/db", props);

        let runner = Arc::new(MockSshRunner::new(vec![
            fail(1),
            ok(""),
            ok(""),
            ok("pool/db\n"),
            ok("mountpoint\t/pool/db\nrecordsize\t16K\n"),
            ok("deploy\tdeploy\n"),
        ]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![ds]);
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        let create_cmd = &recorded[1].2;
        assert!(
            create_cmd.contains("recordsize=16K"),
            "create cmd missing custom property: {create_cmd}"
        );
    }

    // ── validate_dataset (tested via prepare) ────────────────────────────────

    #[tokio::test]
    async fn validate_dataset_mountpoint_mismatch_returns_error() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),               // dataset_exists → exists
            ok("pool/test\n"),               // validate: dataset_exists
            ok("mountpoint\t/wrong/path\n"), // validate: zfs get → wrong mountpoint
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.prepare().await;
        assert!(result.is_err(), "expected Err due to mountpoint mismatch");
        assert!(matches!(result.unwrap_err(), FsError::Zfs(_)));
    }

    #[tokio::test]
    async fn validate_dataset_property_mismatch_only_warns_returns_ok() {
        let mut props = HashMap::new();
        props.insert("recordsize".to_string(), "16K".to_string());
        let ds = dataset_with_props("pool/test", "/pool/test", props);

        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),                                // dataset_exists
            ok("pool/test\n"),                                // validate dataset_exists
            ok("mountpoint\t/pool/test\nrecordsize\t128K\n"), // zfs get: wrong recordsize
            ok("deploy\tdeploy\n"),                           // stat
        ]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![ds]);
        let result = m.prepare().await;
        assert!(
            result.is_ok(),
            "property mismatch should only warn, not error: {result:?}"
        );
    }

    #[tokio::test]
    async fn validate_dataset_empty_zfs_get_output_returns_err() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"), // dataset_exists (prepare_single_dataset)
            ok("pool/test\n"), // validate: dataset_exists
            ok(""),            // validate: zfs get → empty output
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.prepare().await;
        assert!(
            result.is_err(),
            "empty `zfs get` output must be a hard error"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("no parseable output") || err_msg.contains("zfs get"),
            "error message should mention the zfs get failure: {err_msg}"
        );
    }

    /// REGRESSION — Finding 1: absent `mountpoint` key must be a hard error.
    ///
    /// Previously the `if let Some(actual_mp)` guard silently skipped the
    /// check when the key was missing, allowing deployment to proceed without
    /// verifying the data destination.  Now it returns `FsError::Zfs`.
    #[tokio::test]
    async fn validate_dataset_absent_mountpoint_key_returns_err() {
        // `zfs get` output that contains other properties but NOT mountpoint.
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),        // dataset_exists (prepare_single_dataset)
            ok("pool/test\n"),        // validate: dataset_exists
            ok("recordsize\t128K\n"), // validate: zfs get — no mountpoint row
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.prepare().await;
        assert!(
            result.is_err(),
            "absent mountpoint key must be a hard error, not a silent pass"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("mountpoint") && err_msg.contains("pool/test"),
            "error should name the dataset and mention mountpoint: {err_msg}"
        );
    }

    /// REGRESSION — Finding 3: `stat --printf` must be used, not `stat -c`.
    ///
    /// `stat -c '%U\t%G'` emits a literal backslash-t; only `stat --printf`
    /// interprets `\t` into a real tab that `split('\t')` can match.
    /// Asserts the emitted command contains `--printf` (and not `-c '%U`).
    #[tokio::test]
    async fn validate_dataset_stat_command_uses_printf_not_c_flag() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),              // dataset_exists
            ok("pool/test\n"),              // validate: dataset_exists
            ok("mountpoint\t/pool/test\n"), // validate: zfs get
            ok("deploy\tdeploy\n"),         // validate: stat (tab-separated output)
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        m.prepare().await.unwrap();

        let recorded = runner.recorded_calls();
        // The stat call is the 4th command (index 3).
        let stat_cmd = &recorded[3].2;
        assert!(
            stat_cmd.contains("--printf"),
            "stat must use --printf to interpret \\t, not -c: {stat_cmd}"
        );
        assert!(
            !stat_cmd.contains("-c '%U"),
            "stat must NOT use -c flag (does not interpret \\t): {stat_cmd}"
        );
    }

    /// REGRESSION — Finding 3 (ownership path reachable): verify that when
    /// `stat --printf` returns owner/group mismatches both warnings fire.
    /// This confirms the split('\t') parse actually splits the output.
    #[tokio::test]
    async fn validate_dataset_stat_printf_output_splits_on_tab() {
        // If split('\t') were broken (literal \t), parts.len() would be 1
        // and the mismatch checks below would silently not execute.  The
        // test verifies prepare() still returns Ok (mismatches are warnings),
        // proving the ownership branch was entered.
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"),              // dataset_exists
            ok("pool/test\n"),              // validate: dataset_exists
            ok("mountpoint\t/pool/test\n"), // validate: zfs get
            // Real tab in the mock output — mirrors what `stat --printf` emits.
            ok("root\troot\n"), // validate: stat → mismatched owner/group
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        // Ownership mismatches are warnings, not errors — prepare() must still succeed.
        let result = m.prepare().await;
        assert!(
            result.is_ok(),
            "ownership mismatch is a warning, not an error: {result:?}"
        );
    }

    /// Pure-string unit test locking the requirement that `split('\t')` on
    /// real-tab output yields 2 parts, while backslash-t (the `stat -c` bug)
    /// yields only 1 part.  This makes the split behaviour explicit and will
    /// catch any regression that swaps real tabs for escape sequences.
    #[test]
    fn stat_output_splits_on_real_tab() {
        // Real tab — what `stat --printf '%U\t%G'` actually emits.
        let parts: Vec<&str> = "root\tgroup".split('\t').collect();
        assert_eq!(
            parts.len(),
            2,
            "real tab must split into 2 parts; got: {parts:?}"
        );

        // Backslash-t — what the old broken `stat -c '%U\t%G'` form emitted.
        let backslash_t_parts: Vec<&str> = r"root\tgroup".split('\t').collect();
        assert_eq!(
            backslash_t_parts.len(),
            1,
            "backslash-t must NOT split on '\\t'; the stat --printf fix is required: {backslash_t_parts:?}"
        );
    }

    // ── snapshot ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn snapshot_empty_datasets_returns_empty_vec() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert!(result.is_empty());
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn snapshot_skips_nonexistent_dataset() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert!(result.is_empty(), "expected empty vec when dataset missing");
    }

    #[tokio::test]
    async fn snapshot_returns_created_snapshot_names() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/test\n"), ok("")]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.snapshot("deploy", "abc123").await.unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0].to_string().starts_with("pool/test@"),
            "snapshot name should start with 'pool/test@': {}",
            result[0]
        );
        assert!(
            result[0].to_string().contains("deploy-abc123-"),
            "snapshot name should contain prefix-buildid: {}",
            result[0]
        );
    }

    #[tokio::test]
    async fn snapshot_command_contains_zfs_snapshot() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/test\n"), ok("")]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        m.snapshot("deploy", "abc123").await.unwrap();

        let recorded = runner.recorded_calls();
        let snap_cmd = &recorded[1].2;
        assert!(
            snap_cmd.contains("zfs snapshot"),
            "expected 'zfs snapshot' in: {snap_cmd}"
        );
    }

    #[tokio::test]
    async fn snapshot_empty_build_id_uses_unknown() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/test\n"), ok("")]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.snapshot("deploy", "").await.unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0].to_string().contains("unknown"),
            "expected 'unknown' in snapshot name when build_id is empty: {}",
            result[0]
        );
    }

    #[tokio::test]
    async fn snapshot_multiple_datasets_issues_single_command() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/a\n"), // dataset_exists pool/a
            ok("pool/b\n"), // dataset_exists pool/b
            ok(""),         // single zfs snapshot pool/a@... pool/b@...
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
        );
        let result = m.snapshot("deploy", "build1").await.unwrap();
        assert_eq!(result.len(), 2, "should return 2 snapshot names");
        assert!(
            result[0].to_string().starts_with("pool/a@"),
            "first name: {}",
            result[0]
        );
        assert!(
            result[1].to_string().starts_with("pool/b@"),
            "second name: {}",
            result[1]
        );

        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            3,
            "expected 3 calls: 2 exists-checks + 1 snapshot"
        );
        let snap_cmd = &recorded[2].2;
        assert!(snap_cmd.contains("zfs snapshot"));
        assert!(
            snap_cmd.contains("pool/a@") && snap_cmd.contains("pool/b@"),
            "both datasets must appear in the single snapshot command: {snap_cmd}"
        );
    }

    #[tokio::test]
    async fn snapshot_one_dataset_exists_one_missing_only_snapshots_existing() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/a\n"), // dataset_exists pool/a → exists
            fail(1),        // dataset_exists pool/b → missing
            ok(""),         // zfs snapshot pool/a@...
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
        );
        let result = m.snapshot("deploy", "build1").await.unwrap();
        assert_eq!(result.len(), 1);
        assert!(
            result[0].to_string().starts_with("pool/a@"),
            "snapshot name: {}",
            result[0]
        );

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 3);
        let snap_cmd = &recorded[2].2;
        assert!(snap_cmd.contains("pool/a@"));
        assert!(!snap_cmd.contains("pool/b@"));
    }

    // ── rollback ─────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn rollback_uses_correct_command_format() {
        // call 1: zfs list -t snapshot (pre-check) — target snapshot is present, no newer ones
        // call 2: zfs rollback -r
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test@deploy-abc-20240101T000000\n"), // pre-check: target exists
            ok(""),                                       // zfs rollback -r
        ]));
        let m = mgr(Arc::clone(&runner));
        m.rollback(&[sid("pool/test@deploy-abc-20240101T000000")])
            .await
            .unwrap();

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2);
        let cmd = &recorded[1].2;
        assert!(
            cmd.contains("zfs rollback -r"),
            "expected 'zfs rollback -r' in: {cmd}"
        );
        assert!(
            cmd.contains("pool/test@deploy-abc-20240101T000000"),
            "expected snapshot name in cmd: {cmd}"
        );
    }

    #[tokio::test]
    async fn rollback_propagates_error_on_failure() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test@deploy-snap-20240101T000000\n"), // pre-check: target exists
            fail(1),                                       // zfs rollback -r fails
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&[sid("pool/test@deploy-snap-20240101T000000")])
            .await;
        assert!(result.is_err());
        // `rollback` aggregates per-snapshot failures; the single item keeps
        // `rollback_one`'s own contextual error, which in turn keeps the
        // remote exit — two levels of context, no string in between.
        let err = result.unwrap_err();
        assert!(matches!(&err, FsError::ZfsMulti { .. }), "{err:?}");
        let inner = match &err.failures()[0].cause {
            FsCause::Fs(inner) => inner,
            other => panic!("expected a nested FsError cause; got: {other:?}"),
        };
        assert!(
            matches!(inner.ssh_source(), Some(SshError::RemoteExit { .. })),
            "the remote exit must survive as a typed cause: {inner:?}"
        );
    }

    #[tokio::test]
    async fn rollback_precheck_ssh_connection_error_aborts_rollback() {
        // #149: exit code 255 on the pre-check list command is classified as
        // SshError::Connection and must propagate as Err rather than being swallowed.
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(255), // pre-check: SSH connection lost → SshError::Connection
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&[sid("pool/test@deploy-abc-20240101T000000")])
            .await;
        assert!(
            result.is_err(),
            "SSH connection error on pre-check must abort rollback"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("SSH connection") || err_msg.contains("connection"),
            "error should mention SSH connection failure: {err_msg}"
        );
        // Only the pre-check list was issued; no rollback command.
        assert_eq!(
            runner.recorded_calls().len(),
            1,
            "rollback command must NOT be issued after connection failure"
        );
    }

    /// A timeout on the pre-check used to fall into the `Err(_) =>
    /// String::new()` arm, and the empty listing then failed the membership
    /// check below it — so the operator was told the snapshot "does not
    /// exist" on a node that had merely stopped answering. The rollback was
    /// still refused (the failure mode was a wrong diagnosis, not an unsafe
    /// rollback), and it must stay refused, with the real cause.
    #[tokio::test]
    async fn rollback_precheck_timeout_reports_the_timeout_not_a_missing_snapshot() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let err_msg = m
            .rollback(&[sid("pool/test@deploy-abc-20240101T000000")])
            .await
            .expect_err("a timed-out pre-check must abort the rollback")
            .to_string();
        assert!(
            err_msg.contains("timed out"),
            "the timeout must be the reported cause: {err_msg}"
        );
        assert!(
            !err_msg.contains("does not exist"),
            "a timed-out node must not be reported as a missing snapshot: {err_msg}"
        );
        assert_eq!(
            commands(&runner).len(),
            1,
            "no `zfs rollback` may follow a failed pre-check"
        );
    }

    /// The same for a signal: every `SshError` bar `RemoteExit` means the
    /// listing never arrived, so none of them may be read as "no snapshots".
    #[tokio::test]
    async fn rollback_precheck_signaled_reports_the_signal_not_a_missing_snapshot() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Signaled {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let err_msg = m
            .rollback(&[sid("pool/test@deploy-abc-20240101T000000")])
            .await
            .expect_err("a signaled pre-check must abort the rollback")
            .to_string();
        assert!(
            err_msg.contains("signaled"),
            "the signal must be the reported cause: {err_msg}"
        );
        assert!(
            !err_msg.contains("does not exist"),
            "a signaled node must not be reported as a missing snapshot: {err_msg}"
        );
        assert_eq!(commands(&runner).len(), 1);
    }

    /// The one failure that still means "this dataset has no snapshots yet":
    /// the node answered, with a non-zero exit. That path must keep reaching
    /// the membership check and refusing there.
    #[tokio::test]
    async fn rollback_precheck_remote_exit_still_reads_as_no_snapshots() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        let err_msg = m
            .rollback(&[sid("pool/test@deploy-abc-20240101T000000")])
            .await
            .expect_err("an empty listing must still refuse the rollback")
            .to_string();
        assert!(
            err_msg.contains("does not exist"),
            "a node that answered 'no snapshots' keeps the old diagnosis: {err_msg}"
        );
        assert_eq!(commands(&runner).len(), 1);
    }

    #[tokio::test]
    async fn rollback_multi_snapshot_partial_failure_names_both_succeeded_and_failed() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/ds1@deploy-abc-20240101T000000\n"), // snap1 pre-check: target exists
            ok(""),                                      // snap1 rollback → ok
            ok("pool/ds2@deploy-abc-20240101T000000\n"), // snap2 pre-check: target exists
            fail(1),                                     // snap2 rollback → fails
            ok("pool/ds3@deploy-abc-20240101T000000\n"), // snap3 pre-check: target exists
            ok(""),                                      // snap3 rollback → ok
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&[
                sid("pool/ds1@deploy-abc-20240101T000000"),
                sid("pool/ds2@deploy-abc-20240101T000000"),
                sid("pool/ds3@deploy-abc-20240101T000000"),
            ])
            .await;
        assert!(result.is_err(), "partial failure must return Err");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("pool/ds2"),
            "error must name the failed dataset: {err_msg}"
        );
        assert!(
            err_msg.contains("pool/ds1") || err_msg.contains("succeeded"),
            "error must name succeeded datasets: {err_msg}"
        );
        assert!(
            err_msg.contains("partial failure"),
            "error should indicate partial failure: {err_msg}"
        );
    }

    // ── SAFETY TEST: foreign-prefix rollback guard ────────────────────────────
    //
    // This test proves that `cleanup` NEVER destroys a snapshot with a foreign
    // (non-deployer) prefix, and that `rollback` refuses when a newer foreign-prefix
    // snapshot exists.

    #[tokio::test]
    async fn rollback_foreign_prefix_newer_snapshot_returns_err_no_rollback_issued() {
        // Case 2: a newer snapshot has a foreign prefix → Err, no `zfs rollback` issued.
        let list_output =
            "pool/ds@deploy-abc-20240101T000000\fast/ds@backup-xyz-20240102T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // pre-check: list all snapshots
                             // No second response — rollback must NOT be issued.
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&[sid("pool/ds@deploy-abc-20240101T000000")])
            .await;
        assert!(
            result.is_err(),
            "foreign-prefix newer snapshot must cause refusal"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("backup-xyz-20240102T000000"),
            "error should name the foreign snapshot: {err_msg}"
        );
        // Only the pre-check list call; no rollback command issued.
        let recorded = runner.recorded_calls();
        assert_eq!(
            recorded.len(),
            1,
            "zfs rollback must NOT be issued when foreign snapshot found"
        );
    }

    #[tokio::test]
    async fn rollback_same_prefix_newer_snapshots_logs_warn_and_proceeds() {
        let list_output = "pool/ds@deploy-old-20240101T000000\fast/ds@deploy-abc-20240102T000000\fast/ds@deploy-new-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // pre-check: list all snapshots
            ok(""),          // zfs rollback -r
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&[sid("pool/ds@deploy-abc-20240102T000000")])
            .await;
        assert!(
            result.is_ok(),
            "same-prefix newer snapshots should allow rollback: {result:?}"
        );
    }

    #[tokio::test]
    async fn rollback_precheck_ignores_child_dataset_snapshots() {
        let list_output = concat!(
            "pool/app@deploy-abc-20240101T000000\n",
            // child dataset snapshot with foreign prefix — must be ignored:
            "pool/app/uploads@backup-daily-20240102T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // pre-check (no -r, but mock simulates old leaky output)
            ok(""),          // zfs rollback -r
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&[sid("pool/app@deploy-abc-20240101T000000")])
            .await;
        assert!(
            result.is_ok(),
            "child-dataset foreign-prefix snapshot must not block rollback: {result:?}"
        );
        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2);
        // Verify the list command does NOT contain -r
        let list_cmd = &recorded[0].2;
        assert!(
            !list_cmd.contains(" -r ") && !list_cmd.ends_with(" -r"),
            "pre-check list command must not use -r flag: {list_cmd}"
        );
    }

    /// REGRESSION — Finding 2: non-existent snapshot must be refused before
    /// issuing `zfs rollback -r`.
    ///
    /// Previously the `skip_while(|&&s| s != snapshot_id)` loop exhausted the
    /// iterator silently when the target wasn't present, `newer_snapshots` came
    /// out empty, and the rollback command was issued anyway — against a
    /// non-existent snapshot.  Now it returns `FsError::Zfs` immediately.
    #[tokio::test]
    async fn rollback_nonexistent_snapshot_returns_err_no_command_issued() {
        // Pre-check returns a list that does NOT contain the requested snapshot.
        let list_output = "pool/ds@deploy-other-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // pre-check: list snapshots — target absent
                             // No second response — rollback must NOT be issued.
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&[sid("pool/ds@deploy-missing-20240101T000000")])
            .await;
        assert!(
            result.is_err(),
            "rollback to a non-existent snapshot must return Err"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("pool/ds@deploy-missing-20240101T000000"),
            "error should name the missing snapshot: {err_msg}"
        );
        assert!(
            err_msg.contains("does not exist"),
            "error should say 'does not exist': {err_msg}"
        );
        // Only the pre-check list; no rollback command.
        assert_eq!(
            runner.recorded_calls().len(),
            1,
            "zfs rollback must NOT be issued when snapshot does not exist"
        );
    }

    /// REGRESSION — Finding 2 (empty snapshot list case): when a dataset has
    /// NO snapshots at all the target obviously cannot exist — must also refuse.
    #[tokio::test]
    async fn rollback_nonexistent_snapshot_empty_list_returns_err() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(""), // pre-check: no snapshots on dataset
                    // No second response — rollback must NOT be issued.
        ]));
        let m = mgr(Arc::clone(&runner));
        let result = m
            .rollback(&[sid("pool/ds@deploy-abc-20240101T000000")])
            .await;
        assert!(
            result.is_err(),
            "rollback with empty snapshot list must return Err"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("does not exist"),
            "error should say 'does not exist': {err_msg}"
        );
        assert_eq!(
            runner.recorded_calls().len(),
            1,
            "zfs rollback must NOT be issued when no snapshots exist"
        );
    }

    // ── list_snapshots ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn list_snapshots_filters_by_prefix() {
        let output = "pool/test@deploy-abc-20240101T000000\fast/test@deploy-def-20240102T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_own_snapshots("pool/test", "deploy").await.unwrap();
        assert_eq!(result.len(), 2);
        assert!(result[0].to_string().contains("deploy-abc"));
        assert!(result[1].to_string().contains("deploy-def"));
    }

    /// REGRESSION — Finding 3.5 (zfs list_snapshots): RemoteExit (non-zero exit, e.g. "dataset
    /// has no snapshots") is a genuine "no snapshots" signal and must return Ok(empty).
    #[tokio::test]
    async fn list_snapshots_remote_exit_returns_empty_ok() {
        // fail(1) → SshError::RemoteExit → Ok(Vec::new()), not Err.
        let runner = Arc::new(MockSshRunner::new(vec![fail(1)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_own_snapshots("pool/test", "deploy").await;
        assert!(
            result.is_ok(),
            "RemoteExit (no snapshots) must be Ok, not Err: {result:?}"
        );
        assert!(
            result.unwrap().is_empty(),
            "RemoteExit must yield empty vec"
        );
    }

    /// REGRESSION — Finding 3.5 (zfs list_snapshots): SSH Connection error must propagate as
    /// Err so cleanup is not silently skipped on a broken host.
    #[tokio::test]
    async fn list_snapshots_connection_error_propagates_as_err() {
        // fail(255) → SshError::Connection → must be Err (infra failure, not "no snapshots").
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_own_snapshots("pool/test", "deploy").await;
        assert!(
            result.is_err(),
            "SSH Connection error must propagate as Err, not return empty vec: {result:?}"
        );
    }

    /// REGRESSION — Finding 3.5: Signaled (infrastructure failure) must propagate as Err.
    #[tokio::test]
    async fn list_snapshots_signaled_propagates_as_err() {
        let runner = Arc::new(MockSshRunner::new(vec![Err(SshError::Signaled {
            node: "host".into(),
        })]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_own_snapshots("pool/test", "deploy").await;
        assert!(
            result.is_err(),
            "Signaled must propagate as Err, not be swallowed as empty vec: {result:?}"
        );
    }

    /// REGRESSION — Finding 3.5: cleanup must propagate a Connection error from list_snapshots
    /// rather than silently skipping snapshot deletion on a broken host.
    #[tokio::test]
    async fn cleanup_connection_error_in_list_propagates_to_caller() {
        let runner = Arc::new(MockSshRunner::new(vec![
            fail(255), // list_snapshots → SshError::Connection → must propagate
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.cleanup("deploy", 3).await;
        assert!(
            result.is_err(),
            "cleanup must fail when list_snapshots encounters a Connection error: {result:?}"
        );
    }

    #[tokio::test]
    async fn list_snapshots_excludes_wrong_prefix() {
        let output = "pool/test@deploy-abc-20240101T000000\fast/test@backup-xyz-20240101T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_own_snapshots("pool/test", "deploy").await.unwrap();
        assert_eq!(
            result.len(),
            1,
            "only 'deploy-' snapshot should be included"
        );
        assert!(result[0].to_string().contains("deploy-abc"));
    }

    #[tokio::test]
    async fn list_snapshots_preserves_oldest_first_ordering() {
        let output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(output)]));
        let m = mgr(Arc::clone(&runner));
        let result = m.list_own_snapshots("pool/test", "deploy").await.unwrap();
        assert_eq!(result.len(), 3);
        assert!(
            result[0].to_string().contains("aaa"),
            "oldest should be first"
        );
        assert!(result[1].to_string().contains("bbb"));
        assert!(
            result[2].to_string().contains("ccc"),
            "newest should be last"
        );
    }

    // ── cleanup ───────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn cleanup_empty_datasets_returns_zero() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        let deleted = m.cleanup("deploy", 5).await.unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(runner.recorded_calls().len(), 0);
    }

    #[tokio::test]
    async fn cleanup_keeps_all_when_under_limit() {
        let list_output =
            "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![ok(list_output)]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let deleted = m.cleanup("deploy", 3).await.unwrap();
        assert_eq!(deleted, 0);
        assert_eq!(runner.recorded_calls().len(), 1);
    }

    #[tokio::test]
    async fn cleanup_deletes_oldest_over_keep_limit() {
        let list_output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // list_snapshots
            ok(""),          // zfs destroy (oldest)
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let deleted = m.cleanup("deploy", 2).await.unwrap();
        assert_eq!(deleted, 1);

        let recorded = runner.recorded_calls();
        assert_eq!(recorded.len(), 2);
        let destroy_cmd = &recorded[1].2;
        assert!(destroy_cmd.contains("zfs destroy"));
        assert!(
            destroy_cmd.contains("deploy-aaa"),
            "should delete the oldest snapshot: {destroy_cmd}"
        );
    }

    /// SAFETY TEST: cleanup NEVER destroys a snapshot with a foreign prefix.
    ///
    /// This is guaranteed by `list_snapshots` which filters to `prefix-` only.
    /// This test verifies that a backup-prefixed snapshot is not present in the
    /// destroy commands even when it appears in the full list output.
    #[tokio::test]
    async fn cleanup_never_destroys_foreign_prefix_snapshot() {
        // list_snapshots will filter to deploy- only.
        // The backup- snapshot should NEVER appear in a destroy command.
        let list_output = concat!(
            "pool/test@deploy-aaa-20240101T000000\n",
            "pool/test@backup-xyz-20240101T000000\n", // foreign prefix — must be ignored
            "pool/test@deploy-bbb-20240102T000000\n",
            "pool/test@deploy-ccc-20240103T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // list_snapshots
            ok(""),          // zfs destroy deploy-aaa only
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        // keep=2: 3 deploy snapshots → delete 1 (oldest deploy snapshot, not the backup)
        let deleted = m.cleanup("deploy", 2).await.unwrap();
        assert_eq!(
            deleted, 1,
            "should delete exactly 1 (the oldest deploy snapshot)"
        );

        let recorded = runner.recorded_calls();
        // Only 2 calls: list + destroy
        assert_eq!(recorded.len(), 2);
        let destroy_cmd = &recorded[1].2;
        assert!(
            destroy_cmd.contains("deploy-aaa"),
            "must destroy the oldest deploy snapshot: {destroy_cmd}"
        );
        assert!(
            !destroy_cmd.contains("backup-xyz"),
            "must NEVER destroy the foreign-prefix snapshot: {destroy_cmd}"
        );
    }

    /// DS-2 regression: when any `zfs destroy` fails, `cleanup` must return
    /// `Err` so the caller can detect snapshot accumulation.  Previously cleanup
    /// always returned `Ok(deleted_count)` even when all destroys failed.
    #[tokio::test]
    async fn cleanup_destroy_failure_returns_err() {
        let list_output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output),                        // list_snapshots
            fail_with_stderr(1, "dataset is busy"), // destroy aaa → fails
            ok(""),                                 // destroy bbb → succeeds
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let result = m.cleanup("deploy", 1).await;
        // DS-2: must be Err so callers know cleanup was not fully successful.
        assert!(
            result.is_err(),
            "DS-2: cleanup must return Err when any destroy fails (got Ok)"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("deploy-aaa") || msg.contains("busy") || msg.contains("failed"),
            "DS-2: error should describe which destroy failed: {msg}"
        );
        // The error message should also report that 1 deletion succeeded.
        assert!(
            msg.contains("deleted 1") || msg.contains("(deleted 1"),
            "DS-2: error should report count of successful deletions: {msg}"
        );
    }

    #[tokio::test]
    async fn cleanup_destroy_happy_path_counts_all() {
        let list_output = "pool/test@deploy-aaa-20240101T000000\fast/test@deploy-bbb-20240102T000000\fast/test@deploy-ccc-20240103T000000\n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // list_snapshots
            ok(""),          // destroy aaa
            ok(""),          // destroy bbb
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let deleted = m.cleanup("deploy", 1).await.unwrap();
        assert_eq!(deleted, 2, "both successful deletions should be counted");
    }

    // ── GOLDEN COMMAND SEQUENCES ─────────────────────────────────────────────
    //
    // The tests above assert that command *fragments* appear.  The tests below
    // pin the EXACT ordered list of shell command strings each operation emits —
    // full strings, in order, including argument order and shell quoting.
    //
    // They are the regression proof that a later relocation or refactor of this
    // backend leaves the SSH boundary observably identical.  A reordered call, a
    // dropped guard, a changed flag, or a lost quote fails here.
    //
    // Safety invariants riding on these goldens:
    //   * `zfs snapshot` is NEVER emitted with `-r`.  A recursive snapshot taken
    //     near a pool root fans out across every descendant dataset.  All
    //     datasets are snapshotted by naming them explicitly in ONE command, so
    //     the set is crash-consistent without recursion.
    //   * A refused rollback emits the pre-check listing and NOTHING else — no
    //     `zfs rollback` reaches the host.  (`zfs rollback -r` is a different
    //     operation from `zfs snapshot -r` and is expected here.)
    //   * `zfs destroy` is only ever emitted for snapshots carrying our own
    //     prefix; a foreign-prefix snapshot never appears in the sequence.

    /// Placeholder substituted for a generated `%Y%m%dT%H%M%S` timestamp.
    const TS: &str = "<TS>";

    /// Number of characters in a `%Y%m%dT%H%M%S` timestamp: `20240101T000000`.
    const TS_LEN: usize = 15;

    /// Replace every embedded `%Y%m%dT%H%M%S` timestamp with [`TS`].
    ///
    /// `snapshot()` derives its suffix from `Utc::now()`, so that portion of the
    /// emitted command cannot be pinned literally.  Applied only to the
    /// `snapshot()` goldens — the rollback and cleanup goldens feed fixed
    /// snapshot names in and compare them verbatim.
    ///
    /// Written by hand rather than with a regex so the test module needs no new
    /// dependency; `normalize_ts_*` below pins its behaviour.
    fn normalize_ts(cmd: &str) -> String {
        let chars: Vec<char> = cmd.chars().collect();
        let mut out = String::with_capacity(cmd.len());
        let mut i = 0;
        while i < chars.len() {
            let is_ts = i + TS_LEN <= chars.len()
                && chars[i..i + 8].iter().all(char::is_ascii_digit)
                && chars[i + 8] == 'T'
                && chars[i + 9..i + TS_LEN].iter().all(char::is_ascii_digit);
            if is_ts {
                out.push_str(TS);
                i += TS_LEN;
            } else {
                out.push(chars[i]);
                i += 1;
            }
        }
        out
    }

    /// The exact ordered command strings issued to `runner`, asserting every
    /// call was addressed to the expected host and user.
    fn commands(runner: &MockSshRunner) -> Vec<String> {
        runner
            .recorded_calls()
            .into_iter()
            .map(|(host, user, cmd)| {
                assert_eq!(host, "host", "unexpected target host for `{cmd}`");
                assert_eq!(user, "deploy", "unexpected target user for `{cmd}`");
                cmd
            })
            .collect()
    }

    /// As [`commands`], with generated timestamps normalised to `<TS>`.
    fn normalized_commands(runner: &MockSshRunner) -> Vec<String> {
        commands(runner).iter().map(|c| normalize_ts(c)).collect()
    }

    fn assert_commands(actual: &[String], expected: &[&str]) {
        let actual: Vec<&str> = actual.iter().map(String::as_str).collect();
        assert_eq!(actual, expected, "golden command sequence mismatch");
    }

    /// SAFETY: no code path may emit `zfs snapshot -r`.
    fn assert_no_recursive_snapshot(actual: &[String]) {
        for cmd in actual {
            assert!(
                !cmd.contains("zfs snapshot -r"),
                "recursive snapshots fan out across every descendant dataset \
                 and must never be emitted: {cmd}"
            );
        }
    }

    #[test]
    fn normalize_ts_rewrites_a_full_timestamp() {
        assert_eq!(
            normalize_ts("sudo zfs snapshot pool/test@deploy-abc-20240101T000000"),
            "sudo zfs snapshot pool/test@deploy-abc-<TS>"
        );
    }

    #[test]
    fn normalize_ts_leaves_a_partial_timestamp_untouched() {
        assert_eq!(
            normalize_ts("pool/test@deploy-abc-2024T00"),
            "pool/test@deploy-abc-2024T00"
        );
    }

    // ── golden: snapshot ─────────────────────────────────────────────────────

    /// GOLDEN: one dataset — existence probe, then a single non-recursive
    /// `zfs snapshot`.
    #[tokio::test]
    async fn golden_snapshot_single_dataset_command_sequence() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"), // dataset_exists
            ok(""),            // zfs snapshot
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        m.snapshot("deploy", "abc123").await.unwrap();

        let actual = normalized_commands(&runner);
        assert_commands(
            &actual,
            &[
                "sudo zfs list -H -o name pool/test 2>/dev/null",
                "sudo zfs snapshot pool/test@deploy-abc123-<TS>",
            ],
        );
        assert_no_recursive_snapshot(&actual);
    }

    /// GOLDEN: several datasets are probed individually and then snapshotted by
    /// ONE command that names each of them — never `zfs snapshot -r`.
    #[tokio::test]
    async fn golden_snapshot_multi_dataset_is_one_non_recursive_command() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/a\n"), // dataset_exists pool/a
            ok("pool/b\n"), // dataset_exists pool/b
            ok(""),         // single zfs snapshot
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
        );
        m.snapshot("deploy", "build1").await.unwrap();

        let actual = normalized_commands(&runner);
        assert_commands(
            &actual,
            &[
                "sudo zfs list -H -o name pool/a 2>/dev/null",
                "sudo zfs list -H -o name pool/b 2>/dev/null",
                "sudo zfs snapshot pool/a@deploy-build1-<TS> pool/b@deploy-build1-<TS>",
            ],
        );
        assert_no_recursive_snapshot(&actual);
    }

    /// GOLDEN: an absent dataset is probed but excluded from the snapshot
    /// command; no snapshot is attempted for it.
    #[tokio::test]
    async fn golden_snapshot_absent_dataset_command_sequence() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/a\n"), // dataset_exists pool/a → present
            fail(1),        // dataset_exists pool/b → absent
            ok(""),         // zfs snapshot pool/a only
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
        );
        m.snapshot("deploy", "build1").await.unwrap();

        assert_commands(
            &normalized_commands(&runner),
            &[
                "sudo zfs list -H -o name pool/a 2>/dev/null",
                "sudo zfs list -H -o name pool/b 2>/dev/null",
                "sudo zfs snapshot pool/a@deploy-build1-<TS>",
            ],
        );
    }

    /// GOLDEN: when every dataset is absent, the probes run but no `zfs
    /// snapshot` is emitted at all.
    #[tokio::test]
    async fn golden_snapshot_all_datasets_absent_emits_probes_only() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(1), fail(1)]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
        );
        let created = m.snapshot("deploy", "build1").await.unwrap();
        assert!(created.is_empty(), "no snapshots should be reported");

        assert_commands(
            &normalized_commands(&runner),
            &[
                "sudo zfs list -H -o name pool/a 2>/dev/null",
                "sudo zfs list -H -o name pool/b 2>/dev/null",
            ],
        );
    }

    // ── golden: rollback ─────────────────────────────────────────────────────

    /// GOLDEN: the pre-check listing, then the rollback itself.  The pre-check
    /// deliberately omits `-r` so it never enumerates child-dataset snapshots.
    #[tokio::test]
    async fn golden_rollback_happy_path_command_sequence() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test@deploy-abc-20240101T000000\n"), // pre-check
            ok(""),                                       // zfs rollback -r
        ]));
        let m = mgr(Arc::clone(&runner));
        m.rollback_one(&sid("pool/test@deploy-abc-20240101T000000"))
            .await
            .unwrap();

        assert_commands(
            &commands(&runner),
            &[
                "sudo zfs list -t snapshot -H -o name -s creation pool/test",
                "sudo zfs rollback -r pool/test@deploy-abc-20240101T000000",
            ],
        );
    }

    /// GOLDEN: a snapshot id with no `@` is rejected before any SSH call.
    ///
    /// The rejection moved from `rollback_one` into `SnapshotId::parse`, which
    /// is stricter, not weaker: the id never becomes a value at all, so no
    /// caller can even reach `rollback_one` with it. The message is unchanged.
    #[tokio::test]
    async fn golden_rollback_invalid_snapshot_id_emits_no_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        let err = SnapshotId::parse(Backend::Zfs, "pool/test-no-at-sign", &PathGuard::new())
            .expect_err("a snapshot id without '@' must be rejected");
        assert!(
            matches!(&err, FsError::Zfs(msg) if msg.contains("Invalid snapshot identifier")),
            "unexpected error: {err:?}"
        );
        // `m` exists only to prove nothing reached the transport.
        let _ = &m;
        assert_commands(&commands(&runner), &[]);
    }

    /// GOLDEN: when the target snapshot is not in the listing, the pre-check is
    /// the ONLY command issued — no `zfs rollback` reaches the host.
    #[tokio::test]
    async fn golden_rollback_absent_target_emits_precheck_only() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "pool/test@deploy-other-20240102T000000\n",
        )]));
        let m = mgr(Arc::clone(&runner));
        let err = m
            .rollback_one(&sid("pool/test@deploy-abc-20240101T000000"))
            .await
            .expect_err("an absent target snapshot must refuse the rollback");
        assert!(
            matches!(&err, FsError::Zfs(msg) if msg.contains("does not exist on dataset")),
            "unexpected error: {err:?}"
        );

        let actual = commands(&runner);
        assert_commands(
            &actual,
            &["sudo zfs list -t snapshot -H -o name -s creation pool/test"],
        );
        for cmd in &actual {
            assert!(
                !cmd.contains("zfs rollback"),
                "no rollback may be issued for an absent snapshot: {cmd}"
            );
        }
    }

    /// GOLDEN SAFETY: a newer snapshot with a foreign prefix would be destroyed
    /// by `zfs rollback -r`, so the rollback is refused after the pre-check and
    /// nothing else is emitted.
    #[tokio::test]
    async fn golden_rollback_foreign_newer_snapshot_emits_precheck_only() {
        let list_output = concat!(
            "pool/test@deploy-abc-20240101T000000\n",
            "pool/test@backup-xyz-20240102T000000\n", // foreign, newer → would be destroyed
        );
        let runner = Arc::new(MockSshRunner::new(vec![ok(list_output)]));
        let m = mgr(Arc::clone(&runner));
        let err = m
            .rollback_one(&sid("pool/test@deploy-abc-20240101T000000"))
            .await
            .expect_err("a foreign newer snapshot must refuse the rollback");
        assert!(
            matches!(&err, FsError::Zfs(msg)
                if msg.contains("foreign prefix") && msg.contains("pool/test@backup-xyz-20240102T000000")),
            "unexpected error: {err:?}"
        );

        let actual = commands(&runner);
        assert_commands(
            &actual,
            &["sudo zfs list -t snapshot -H -o name -s creation pool/test"],
        );
        for cmd in &actual {
            assert!(
                !cmd.contains("zfs rollback"),
                "no rollback may be issued when a foreign snapshot is at risk: {cmd}"
            );
        }
    }

    /// GOLDEN: an SSH connection failure on the pre-check aborts before any
    /// mutation rather than being read as "this dataset has no snapshots".
    ///
    /// The command array is the golden part and is unchanged. The error is
    /// now `FsError::Ssh` rather than a stringified `FsError::Zfs`: the
    /// "aborting rollback to avoid split-state" wording moved to the observer
    /// warning, so that the failure keeps the classification that makes it
    /// report as `unreachable` instead of as a ZFS command failure.
    #[tokio::test]
    async fn golden_rollback_precheck_connection_error_emits_precheck_only() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr(Arc::clone(&runner));
        let err = m
            .rollback_one(&sid("pool/test@deploy-abc-20240101T000000"))
            .await
            .expect_err("a connection failure must abort the rollback");
        assert!(
            matches!(&err, FsError::Ssh(SshError::Connection { .. })),
            "unexpected error: {err:?}"
        );
        assert_commands(
            &commands(&runner),
            &["sudo zfs list -t snapshot -H -o name -s creation pool/test"],
        );
    }

    /// GOLDEN: a failing `zfs rollback` still emits exactly the two commands —
    /// no retry, no compensating action.
    #[tokio::test]
    async fn golden_rollback_failure_emits_exactly_two_commands() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/test@deploy-abc-20240101T000000\n"), // pre-check
            fail_with_stderr(1, "dataset is busy"),       // zfs rollback -r → FAIL
        ]));
        let m = mgr(Arc::clone(&runner));
        let err = m
            .rollback_one(&sid("pool/test@deploy-abc-20240101T000000"))
            .await
            .expect_err("a failing rollback must return Err");
        // The context names the snapshot and the cause is still the remote
        // exit, stderr included — neither replaces the other.
        assert!(
            matches!(
                &err,
                FsError::ZfsOp { context, source: SshError::RemoteExit { stderr, .. } }
                    if context == "Failed to rollback to pool/test@deploy-abc-20240101T000000"
                        && stderr == "dataset is busy"
            ),
            "unexpected error: {err:?}"
        );
        assert!(
            err.to_string()
                .contains("Failed to rollback to pool/test@deploy-abc-20240101T000000"),
            "unexpected error text: {err}"
        );
        assert_commands(
            &commands(&runner),
            &[
                "sudo zfs list -t snapshot -H -o name -s creation pool/test",
                "sudo zfs rollback -r pool/test@deploy-abc-20240101T000000",
            ],
        );
    }

    /// GOLDEN: `rollback` over several snapshots runs one complete
    /// pre-check/rollback pair per dataset, back to back, in the order given.
    #[tokio::test]
    async fn golden_rollback_multi_snapshot_sequences_run_in_order() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/a@deploy-abc-20240101T000000\n"), // pre-check pool/a
            ok(""),                                    // rollback pool/a
            ok("pool/b@deploy-abc-20240101T000000\n"), // pre-check pool/b
            ok(""),                                    // rollback pool/b
        ]));
        let m = mgr(Arc::clone(&runner));
        m.rollback(&[
            sid("pool/a@deploy-abc-20240101T000000"),
            sid("pool/b@deploy-abc-20240101T000000"),
        ])
        .await
        .unwrap();

        assert_commands(
            &commands(&runner),
            &[
                "sudo zfs list -t snapshot -H -o name -s creation pool/a",
                "sudo zfs rollback -r pool/a@deploy-abc-20240101T000000",
                "sudo zfs list -t snapshot -H -o name -s creation pool/b",
                "sudo zfs rollback -r pool/b@deploy-abc-20240101T000000",
            ],
        );
    }

    // ── golden: cleanup ──────────────────────────────────────────────────────

    /// GOLDEN: one listing per dataset, then one `zfs destroy` per
    /// over-retention snapshot, oldest first.
    #[tokio::test]
    async fn golden_cleanup_command_sequence() {
        let list_output = concat!(
            "pool/test@deploy-aaa-20240101T000000\n",
            "pool/test@deploy-bbb-20240102T000000\n",
            "pool/test@deploy-ccc-20240103T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // list_snapshots
            ok(""),          // destroy aaa
            ok(""),          // destroy bbb
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        assert_eq!(m.cleanup("deploy", 1).await.unwrap(), 2);

        assert_commands(
            &commands(&runner),
            &[
                "sudo zfs list -t snapshot -H -o name -s creation pool/test 2>/dev/null",
                "sudo zfs destroy pool/test@deploy-aaa-20240101T000000",
                "sudo zfs destroy pool/test@deploy-bbb-20240102T000000",
            ],
        );
    }

    /// GOLDEN SAFETY: a foreign-prefix snapshot in the listing never appears in
    /// a destroy command, and does not shift which of our own snapshots are
    /// retained.
    #[tokio::test]
    async fn golden_cleanup_never_destroys_foreign_prefix_snapshot() {
        let list_output = concat!(
            "pool/test@deploy-aaa-20240101T000000\n",
            "pool/test@backup-xyz-20240101T120000\n", // foreign prefix
            "pool/test@deploy-bbb-20240102T000000\n",
            "pool/test@deploy-ccc-20240103T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output), // list_snapshots
            ok(""),          // destroy aaa
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        assert_eq!(m.cleanup("deploy", 2).await.unwrap(), 1);

        assert_commands(
            &commands(&runner),
            &[
                "sudo zfs list -t snapshot -H -o name -s creation pool/test 2>/dev/null",
                "sudo zfs destroy pool/test@deploy-aaa-20240101T000000",
            ],
        );
    }

    /// GOLDEN: with fewer snapshots than the retention count, the listing is the
    /// only command issued.
    #[tokio::test]
    async fn golden_cleanup_under_retention_emits_list_only() {
        let runner = Arc::new(MockSshRunner::new(vec![ok(
            "pool/test@deploy-aaa-20240101T000000\n",
        )]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        assert_eq!(m.cleanup("deploy", 5).await.unwrap(), 0);

        assert_commands(
            &commands(&runner),
            &["sudo zfs list -t snapshot -H -o name -s creation pool/test 2>/dev/null"],
        );
    }

    /// GOLDEN: several datasets are cleaned one at a time — list, destroy, list,
    /// destroy — never interleaved.
    #[tokio::test]
    async fn golden_cleanup_multi_dataset_command_sequence() {
        let list_a = concat!(
            "pool/a@deploy-aaa-20240101T000000\n",
            "pool/a@deploy-bbb-20240102T000000\n",
        );
        let list_b = concat!(
            "pool/b@deploy-ccc-20240101T000000\n",
            "pool/b@deploy-ddd-20240102T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_a), // list pool/a
            ok(""),     // destroy pool/a@deploy-aaa
            ok(list_b), // list pool/b
            ok(""),     // destroy pool/b@deploy-ccc
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/a", "/pool/a"), dataset("pool/b", "/pool/b")],
        );
        assert_eq!(m.cleanup("deploy", 1).await.unwrap(), 2);

        assert_commands(
            &commands(&runner),
            &[
                "sudo zfs list -t snapshot -H -o name -s creation pool/a 2>/dev/null",
                "sudo zfs destroy pool/a@deploy-aaa-20240101T000000",
                "sudo zfs list -t snapshot -H -o name -s creation pool/b 2>/dev/null",
                "sudo zfs destroy pool/b@deploy-ccc-20240101T000000",
            ],
        );
    }

    /// GOLDEN: a failing destroy does not abort the sweep — every remaining
    /// over-retention snapshot is still attempted, and the error is aggregated.
    #[tokio::test]
    async fn golden_cleanup_destroy_failure_still_attempts_remaining() {
        let list_output = concat!(
            "pool/test@deploy-aaa-20240101T000000\n",
            "pool/test@deploy-bbb-20240102T000000\n",
            "pool/test@deploy-ccc-20240103T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(list_output),                        // list_snapshots
            fail_with_stderr(1, "dataset is busy"), // destroy aaa → FAIL
            ok(""),                                 // destroy bbb → ok
        ]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/test", "/pool/test")],
        );
        let err = m
            .cleanup("deploy", 1)
            .await
            .expect_err("a failing destroy must surface as Err");
        // The aggregate keeps one entry per failed destroy, each with the
        // snapshot it concerned and the remote exit that refused it; the
        // rendered text still names both.
        assert!(matches!(&err, FsError::ZfsMulti { .. }), "{err:?}");
        assert_eq!(err.failures().len(), 1, "{err:?}");
        assert_eq!(
            err.failures()[0].context,
            "destroy snapshot pool/test@deploy-aaa-20240101T000000"
        );
        assert!(
            matches!(
                err.failures()[0].ssh_cause(),
                Some(SshError::RemoteExit { stderr, .. }) if stderr == "dataset is busy"
            ),
            "the destroy's stderr must survive as a typed cause: {err:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("deploy-aaa") && msg.contains("deleted 1 successfully"),
            "unexpected error text: {msg}"
        );

        assert_commands(
            &commands(&runner),
            &[
                "sudo zfs list -t snapshot -H -o name -s creation pool/test 2>/dev/null",
                "sudo zfs destroy pool/test@deploy-aaa-20240101T000000",
                "sudo zfs destroy pool/test@deploy-bbb-20240102T000000",
            ],
        );
    }

    // ── observer seam ────────────────────────────────────────────────────────
    //
    // These backends used to narrate through `output::log_*`, whose
    // `log_info`/`log_step` print unconditionally to stdout.  Now that they
    // live in `hlctrl-core`, `hlctrl-cli` and `hlctrl-mcp` reach them too and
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

    /// Two datasets, one present and one absent, so a single `snapshot()`
    /// call exercises all three observer levels: `step` for the phase
    /// banner, `warn` for the missing dataset, `info` for the created
    /// snapshot.
    fn narrating_datasets() -> Vec<DatasetConfig> {
        vec![
            dataset("pool/test", "/pool/test"),
            dataset("pool/missing", "/pool/missing"),
        ]
    }

    fn narrating_runner() -> Arc<MockSshRunner> {
        Arc::new(MockSshRunner::new(vec![
            ok("pool/test\n"), // dataset_exists(pool/test) → true
            fail(1),           // dataset_exists(pool/missing) → false
            ok(""),            // zfs snapshot
        ]))
    }

    /// Substrings that appear in the narration and nowhere in libtest's own
    /// output — the needles the no-stdout probe looks for.
    const NARRATION_MARKERS: [&str; 3] = [
        "Creating ZFS snapshots (",
        "does not exist, skipping snapshot",
        "pool/test@deploy-",
    ];

    #[test]
    fn manager_has_no_observer_by_default() {
        let m = mgr(Arc::new(MockSshRunner::new(vec![])));
        assert!(
            m.observer.is_none(),
            "a freshly constructed manager must narrate to nobody"
        );
    }

    #[tokio::test]
    async fn observer_receives_step_warn_and_info() {
        let recorder = Arc::new(RecordingObserver::default());
        let runner = narrating_runner();
        let m = mgr_with_runner(Arc::clone(&runner), narrating_datasets())
            .with_observer(recorder.clone() as Arc<dyn FsObserver>);

        let created = m.snapshot("deploy", "abc123").await.unwrap();
        assert_eq!(created.len(), 1);

        let events = recorder.events();
        assert_eq!(events.len(), 3, "unexpected narration: {events:?}");

        assert_eq!(events[0].0, "step");
        assert!(
            events[0]
                .1
                .starts_with("Creating ZFS snapshots (deploy-abc123-"),
            "unexpected step: {}",
            events[0].1
        );

        assert_eq!(
            events[1],
            (
                "warn",
                "  Dataset pool/missing does not exist, skipping snapshot".to_string()
            )
        );

        assert_eq!(events[2].0, "info");
        assert!(
            events[2].1.starts_with("  pool/test@deploy-abc123-"),
            "unexpected info: {}",
            events[2].1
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
                "fs::zfs::tests::stdout_probe_child",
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
    /// `observer_receives_step_warn_and_info`, but with no observer attached,
    /// so every emission takes the `tracing` fallback path.
    #[tokio::test]
    #[ignore = "child process of manager_without_observer_writes_nothing_to_stdout"]
    async fn stdout_probe_child() {
        let runner = narrating_runner();
        let m = mgr_with_runner(Arc::clone(&runner), narrating_datasets());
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
        for (n, line) in include_str!("zfs.rs").lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            for needle in banned {
                assert!(
                    !code.contains(needle),
                    "fs/zfs.rs:{} writes to stdout ({needle}): {code}",
                    n + 1
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // Wave-2 review findings
    // -----------------------------------------------------------------------

    // --- FINDING 7: a dataset name may never reach the command as a flag ---

    /// `zfs list -t snapshot -H -o name -s creation` already carries flags, so
    /// a dataset named `-r` appended as a bare argument is read by `zfs` as the
    /// *recursive* flag with no operand — listing every snapshot on the node
    /// instead of this dataset's, which the caller then treats as this
    /// project's and starts destroying from. Quoting does nothing about that;
    /// the value is refused before the command exists.
    #[tokio::test]
    async fn list_own_snapshots_refuses_a_flag_shaped_dataset_name() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr(Arc::clone(&runner));
        for name in ["-r", "-o", "--recursive"] {
            let result = m.list_own_snapshots(name, "deploy").await;
            assert!(
                result.is_err(),
                "a flag-shaped dataset name must be refused: {name:?} gave {result:?}"
            );
        }
        assert!(
            commands(&runner).is_empty(),
            "a refused name must cost zero commands"
        );
    }

    /// `cleanup` and `list_snapshots_for_prefix` both route through
    /// `list_own_snapshots`, so both inherit the refusal — and neither reaches
    /// the transport.
    #[tokio::test]
    async fn cleanup_refuses_a_flag_shaped_dataset_name_before_any_command() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("-r", "/pool/x")]);
        assert!(m.cleanup("deploy", 1).await.is_err());
        assert!(m.list_snapshots_for_prefix("deploy").await.is_err());
        assert!(commands(&runner).is_empty());
    }

    /// Both callers of `list_own_snapshots` must agree about what a transport
    /// failure is. `cleanup` propagates it with a bare `?` and keeps
    /// `FsError::Ssh`; `list_snapshots_for_prefix` used to re-wrap it in
    /// `FsError::Zfs` for context, which is the one variant
    /// `From<FsError> for HlError` does *not* route through the SSH
    /// classifier — so the same down node reported as `unreachable` through
    /// one call and as a ZFS failure through the other.
    #[tokio::test]
    async fn list_snapshots_for_prefix_connection_error_stays_classifiable_as_unreachable() {
        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool/app", "/pool/app")]);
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
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool/app", "/pool/app")]);
        let via_cleanup = m.cleanup("deploy", 1).await.unwrap_err();

        let runner = Arc::new(MockSshRunner::new(vec![fail(255)]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool/app", "/pool/app")]);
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
    /// failures: those keep the dataset-naming wrap they always had.
    #[tokio::test]
    async fn list_snapshots_for_prefix_names_the_dataset_on_a_non_transport_failure() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let m = mgr_with_runner(
            Arc::clone(&runner),
            vec![dataset("pool/../evil", "/pool/evil")],
        );
        let err = m
            .list_snapshots_for_prefix("deploy")
            .await
            .expect_err("an unparseable dataset name must be refused");
        assert!(
            err.to_string().contains("pool/../evil"),
            "the dataset must still be named: {err}"
        );
        assert!(
            commands(&runner).is_empty(),
            "a refused dataset must cost zero commands"
        );
    }

    /// A well-formed name is unaffected: the emitted command is exactly what
    /// it always was.
    #[tokio::test]
    async fn list_own_snapshots_emits_the_unchanged_command_for_a_valid_name() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("")]));
        let m = mgr(Arc::clone(&runner));
        m.list_own_snapshots("pool/app", "deploy").await.unwrap();
        assert_commands(
            &commands(&runner),
            &["sudo zfs list -t snapshot -H -o name -s creation pool/app 2>/dev/null"],
        );
    }

    // --- FINDING 5 (ZFS half): ordering comes from the server ---------------

    /// The btrfs backend sorts snapshot names in Rust and had to be taught to
    /// key on the embedded timestamp rather than the whole name, which the
    /// caller-supplied `build_id` dominates. ZFS is not exposed to that: the
    /// listing is `-s creation`, a real ZFS property, and nothing here
    /// re-sorts the rows — so a build id that is not lexicographically
    /// time-ordered has no effect on which snapshot `cleanup` destroys.
    #[tokio::test]
    async fn list_own_snapshots_preserves_the_server_side_creation_order() {
        // Deliberately *not* lexicographic: `zz9` (oldest) comes back first
        // because `zfs` sorted it that way.
        let listing = concat!(
            "pool/app@deploy-zz9-20240101T000000\n",
            "pool/app@deploy-aa1-20241231T235959\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![ok(listing)]));
        let m = mgr(Arc::clone(&runner));
        let snapshots = m.list_own_snapshots("pool/app", "deploy").await.unwrap();
        assert_eq!(
            snapshots,
            vec![
                "pool/app@deploy-zz9-20240101T000000".to_string(),
                "pool/app@deploy-aa1-20241231T235959".to_string(),
            ],
            "rows must come back in the order `zfs -s creation` produced them"
        );
        assert!(
            commands(&runner)[0].contains("-s creation"),
            "the ordering must be asked of the server: {:?}",
            commands(&runner)[0]
        );
    }

    /// The consequence, through `cleanup`: `keep = 1` destroys the oldest row
    /// the server reported, not the lexicographically-first one.
    #[tokio::test]
    async fn cleanup_destroys_the_server_ordered_oldest_snapshot() {
        let listing = concat!(
            "pool/app@deploy-zz9-20240101T000000\n",
            "pool/app@deploy-aa1-20241231T235959\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![ok(listing), ok("")]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool/app", "/pool/app")]);
        assert_eq!(m.cleanup("deploy", 1).await.unwrap(), 1);
        assert_eq!(
            commands(&runner)[1],
            "sudo zfs destroy pool/app@deploy-zz9-20240101T000000"
        );
    }

    // ── a trailing space belongs to the name, not to the row ────────────────
    //
    // `zfs list -H -o name` emits one name per line with nothing after it, so
    // the row's trailing whitespace *is* the name's. OpenZFS `valid_char()`
    // permits a space, and since the charset widening so do
    // `DatasetName::parse` and `fs::model`'s snapshot-name validator — which
    // means a `line.trim()` here no longer fails loudly, it silently answers
    // with a *different, existing* snapshot's name. These tests pin the two
    // consequences: what the listing records, and what retention destroys.

    /// The name comes back with its space intact — nothing invents a name the
    /// node never reported.
    #[tokio::test]
    async fn list_own_snapshots_preserves_a_trailing_space_in_a_name() {
        // Two genuinely distinct snapshots: one whose name ends in a space,
        // one whose name is the same without it. Both are legal ZFS names and
        // both can exist on the same dataset at the same time.
        let listing = concat!(
            "pool/app@deploy-aaa-20240101T000000 \n",
            "pool/app@deploy-aaa-20240101T000000\n",
        );
        let runner = Arc::new(MockSshRunner::new(vec![ok(listing)]));
        let m = mgr(Arc::clone(&runner));
        let snapshots = m.list_own_snapshots("pool/app", "deploy").await.unwrap();
        assert_eq!(
            snapshots,
            vec![
                "pool/app@deploy-aaa-20240101T000000 ".to_string(),
                "pool/app@deploy-aaa-20240101T000000".to_string(),
            ],
            "each row must be recorded verbatim; trimming collapses two \
             distinct snapshots into one name"
        );
    }

    /// SAFETY: the consequence through `cleanup`, which feeds these names to
    /// `zfs destroy`. The oldest row is the space-suffixed snapshot; the
    /// trimmed sibling is *newer* and inside the retention window. Trimming
    /// makes retention destroy that sibling — irreversibly — and leave the
    /// snapshot it meant to reap in place.
    #[tokio::test]
    async fn cleanup_destroys_the_trailing_space_snapshot_not_its_trimmed_sibling() {
        let listing = concat!(
            "pool/app@deploy-aaa-20240101T000000 \n", // oldest — the one to reap
            "pool/app@deploy-aaa-20240101T000000\n",  // distinct snapshot, keep
            "pool/app@deploy-bbb-20240102T000000\n",  // newest, keep
        );
        let runner = Arc::new(MockSshRunner::new(vec![ok(listing), ok("")]));
        let m = mgr_with_runner(Arc::clone(&runner), vec![dataset("pool/app", "/pool/app")]);
        assert_eq!(m.cleanup("deploy", 2).await.unwrap(), 1);

        let cmds = commands(&runner);
        assert_eq!(cmds.len(), 2, "exactly one destroy: {cmds:?}");
        assert_eq!(
            cmds[1], "sudo zfs destroy 'pool/app@deploy-aaa-20240101T000000 '",
            "retention must destroy the snapshot whose name ends in a space"
        );
        assert_ne!(
            cmds[1], "sudo zfs destroy pool/app@deploy-aaa-20240101T000000",
            "destroying the trimmed sibling is the wrong-object destroy this \
             test exists to prevent"
        );
    }

    /// F2: the `rollback_one` pre-check must not report a trailing-space
    /// snapshot as present under its trimmed name. `zfs rollback` would then
    /// be issued with the caller's own (non-existent) string and fail
    /// remotely, with the pre-check — the thing that was actually wrong —
    /// giving no hint.
    #[tokio::test]
    async fn rollback_precheck_does_not_match_a_trailing_space_snapshot_by_its_trimmed_name() {
        // The node has *only* the space-suffixed snapshot.
        let listing = "pool/ds@deploy-aaa-20240101T000000 \n";
        let runner = Arc::new(MockSshRunner::new(vec![
            ok(listing), // pre-check list — no second response: no rollback
        ]));
        let m = mgr(Arc::clone(&runner));
        let err = m
            .rollback(&[sid("pool/ds@deploy-aaa-20240101T000000")])
            .await
            .expect_err("the requested snapshot does not exist on the node");
        let msg = err.to_string();
        assert!(
            msg.contains("does not exist"),
            "the pre-check must say the snapshot is absent: {msg}"
        );
        assert_eq!(
            commands(&runner).len(),
            1,
            "zfs rollback must not be issued for a snapshot the node never reported"
        );
    }
}
