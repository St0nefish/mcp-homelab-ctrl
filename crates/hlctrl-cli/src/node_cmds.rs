//! The node-helper commands that change or inspect what is under a service's
//! directory, a ZFS dataset, docker's images or the helper's locks:
//! `file-edit`, `file-write`, `file-attrs`, `file-remove`, `dir-create`, `dir-remove`, `file-rename`, `dataset-create`,
//! `dataset-set`, `dataset-inherit`, `dataset-share`, `dataset-rollback`,
//! `snapshot-destroy`, `docker-image-ls`, `docker-df`, `docker-image-prune`
//! and `lock-status`.
//!
//! Each is a thin edge over `hlctrl-core`: the arguments are parsed into the
//! helper's own types by the same functions the MCP tools use, the call goes
//! to the node's helper, and the result is printed as JSON (or a table).
//! [`execute`] returns the result as a [`Value`] and prints nothing, so the
//! commands are tested against a canned helper; [`run`] is the printing edge.
//!
//! The irreversible ones (`file-remove`, `dir-remove`, `dataset-rollback`,
//! `snapshot-destroy`, `docker-image-prune`) and the property changes
//! (`dataset-set`, `dataset-inherit`: a reservation can starve other
//! datasets, a user property can switch other tooling off) need the target
//! retyped, or `--yes`.
//!
//! `file-edit`, `file-write` and `file-attrs` run `hlctrl_core::files::change`,
//! the implementation behind the MCP tools of the same names, and take
//! `--reason`, which both holds the lock under that reason and writes the
//! changelog entry the tools write; without it no entry is written. The
//! content arguments are taken byte for byte (`--content-file -` is stdin).
//!
//! With `-o json` a failure is printed as the same JSON envelope the MCP
//! tools answer with ([`error_json`]), so its code, `kind`, `data.reason`
//! and the rest of the helper's data survive.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use clap::Subcommand;
use serde_json::{Value, json};

use hlctrl_core::HlError;
use hlctrl_core::config::Config;
use hlctrl_core::error::envelope;
use hlctrl_core::files::apply::{HolderTool, write_holder};
use hlctrl_core::files::attrs::AttrRequest;
use hlctrl_core::files::change::{self, FileTarget};
use hlctrl_core::files::edit::Edit;
use hlctrl_core::files::remove as file_remove;
use hlctrl_core::files::target::{FileSelector, ResolvedFile, resolve_file};
use hlctrl_core::fs::guard::Operation;
use hlctrl_core::fs::{resolve, zfs_mutate};
use hlctrl_core::git::GitRepo;
use hlctrl_core::inventory::{Inventory, NodeEntry};
use hlctrl_core::line::strip_line_ending;
use hlctrl_core::node_ops;
use hlctrl_core::ssh::SshRunner;

use crate::{OutputFormat, emit};

/// `--target` values for `file-edit`: well-known files a caller can name
/// without knowing their real path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FileTargetArg {
    Compose,
    Env,
}

impl From<FileTargetArg> for FileTarget {
    fn from(t: FileTargetArg) -> Self {
        match t {
            FileTargetArg::Compose => FileTarget::Compose,
            FileTargetArg::Env => FileTarget::Env,
        }
    }
}

/// One search/replace pair of an `--edits-file`: the MCP tool's `edits`
/// element.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EditArg {
    old: String,
    new: String,
    #[serde(default)]
    replace_all: bool,
}

/// The node-helper commands.
#[derive(Debug, Subcommand)]
pub enum NodeCmd {
    /// Edit an existing file under a service's directory, keeping its owner,
    /// group and mode unless `--owner`/`--group`/`--mode` are given.
    ///
    /// Either `--edits-file` (a JSON array of `{"old", "new", "replace_all"}`
    /// pairs, each `old` occurring exactly once unless `replace_all`; `-`
    /// reads it from stdin) or `--content`/`--content-file` (the whole new
    /// file; `-` reads stdin). Requires the sha256 from your last `file-read`.
    /// In a redacted file `old` is matched against the masked text, an edit
    /// may not touch a `<redacted>` value, and whole content and `replace_all`
    /// are refused. Takes the project lock and a `pre-` snapshot first.
    /// `--reason` is recorded in the changelog.
    #[command(name = "file-edit")]
    FileEdit {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File relative to the service directory (or use `--target`).
        #[arg(long)]
        path: Option<String>,
        /// `compose` or `env` instead of a path.
        #[arg(long, value_enum)]
        target: Option<FileTargetArg>,
        /// JSON file holding the replacements (`-` for stdin).
        #[arg(long, value_name = "FILE")]
        edits_file: Option<String>,
        /// The complete new contents, instead of replacements.
        #[arg(long)]
        content: Option<String>,
        /// Read the complete new contents from this file (`-` for stdin).
        #[arg(long, value_name = "FILE")]
        content_file: Option<String>,
        /// The sha256 `file-read` served for the content this edit is based on.
        #[arg(long)]
        read_sha256: String,
        /// New owner: a user name or a numeric uid.
        #[arg(long)]
        owner: Option<String>,
        /// New group: a group name or a numeric gid.
        #[arg(long)]
        group: Option<String>,
        /// New mode, three or four octal digits, at most 0777.
        #[arg(long)]
        mode: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
    },

    /// Write a file under a service's directory in full, creating it if
    /// needed.
    ///
    /// `--read-sha256` (from `file-read`) is required when the file exists
    /// and refused when it does not. Refused for a redacted file (use
    /// `file-edit`). Takes the project lock and a `pre-` snapshot first.
    /// `--reason` is recorded in the changelog.
    #[command(name = "file-write")]
    FileWrite {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File relative to the service directory.
        #[arg(long)]
        path: String,
        /// The complete new contents.
        #[arg(long)]
        content: Option<String>,
        /// Read the complete new contents from this file (`-` for stdin).
        #[arg(long, value_name = "FILE")]
        content_file: Option<String>,
        /// The sha256 from your last read; only for a file that exists.
        #[arg(long)]
        read_sha256: Option<String>,
        /// Owner: a user name or a numeric uid [default: the parent's for a
        /// new file, unchanged for an existing one].
        #[arg(long)]
        owner: Option<String>,
        /// Group: a group name or a numeric gid [default: as `--owner`].
        #[arg(long)]
        group: Option<String>,
        /// Mode, three or four octal digits, at most 2777 [default: as
        /// `--owner`].
        #[arg(long)]
        mode: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
    },

    /// Change the owner, group or mode of an existing file under a service's
    /// directory. At least one of them is required.
    #[command(name = "file-attrs")]
    FileAttrs {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File relative to the service directory.
        #[arg(long)]
        path: String,
        /// New owner: a user name or a numeric uid.
        #[arg(long)]
        owner: Option<String>,
        /// New group: a group name or a numeric gid.
        #[arg(long)]
        group: Option<String>,
        /// New mode, three or four octal digits, at most 2777.
        #[arg(long)]
        mode: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
    },

    /// Remove a regular file under a service's directory. IRREVERSIBLE except
    /// through the pre-removal snapshot it prints.
    ///
    /// Takes the project lock and a `pre-` snapshot first, as a write does.
    /// The path must be retyped to confirm, unless `--yes`.
    #[command(name = "file-remove")]
    FileRemove {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File to remove, relative to the service directory.
        #[arg(long)]
        path: String,
        /// Refuse unless the file still has the content this sha256 (from
        /// `file-read`) names.
        #[arg(long)]
        read_sha256: Option<String>,
        /// Skip the typed-path confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Create a directory under a service's directory; its parent must exist.
    ///
    /// Takes the project lock and a `pre-` snapshot first, as a write does. A
    /// directory that already exists is left untouched (`created: false`).
    #[command(name = "dir-create")]
    DirCreate {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Directory to create, relative to the service directory.
        #[arg(long)]
        path: String,
        /// Owner: a user name or a numeric uid [default: the parent's].
        #[arg(long)]
        owner: Option<String>,
        /// Group: a group name or a numeric gid [default: the parent's].
        #[arg(long)]
        group: Option<String>,
        /// Mode, three or four octal digits, at most 2777 [default: from the
        /// parent's].
        #[arg(long)]
        mode: Option<String>,
    },

    /// Remove an EMPTY directory under a service's directory. IRREVERSIBLE
    /// except through the pre-removal snapshot it prints.
    ///
    /// The path must be retyped to confirm, unless `--yes`.
    #[command(name = "dir-remove")]
    DirRemove {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Directory to remove, relative to the service directory.
        #[arg(long)]
        path: String,
        /// Skip the typed-path confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Rename a regular file within a service's directory. Never replaces an
    /// existing file.
    #[command(name = "file-rename")]
    FileRename {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File to rename, relative to the service directory.
        #[arg(long)]
        from: String,
        /// New path, relative to the service directory.
        #[arg(long)]
        to: String,
    },

    /// Create a ZFS dataset (`zfs create`; its parent must exist).
    #[command(name = "dataset-create")]
    DatasetCreate {
        /// Dataset to create, e.g. `tank/app`. Wildcards are rejected.
        dataset: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Absolute mountpoint [default: inherited from the parent].
        #[arg(long)]
        mountpoint: Option<String>,
        /// Owner of the new mountpoint directory.
        #[arg(long)]
        owner: Option<String>,
        /// Group of the new mountpoint directory.
        #[arg(long)]
        group: Option<String>,
        /// Mode of the new mountpoint directory (octal, at most 2777; 2770 sets setgid).
        #[arg(long)]
        mode: Option<String>,
        /// A property to create it with, `name=value` (repeatable, at most
        /// 16): compression, recordsize, atime, relatime, quota, refquota,
        /// reservation, refreservation, xattr, acltype, or `ns:name`.
        #[arg(long = "prop")]
        props: Vec<String>,
    },

    /// Set one ZFS property on a dataset (`zfs set`); prints it before and
    /// after.
    ///
    /// The dataset name must be retyped to confirm, unless `--yes`.
    #[command(name = "dataset-set")]
    DatasetSet {
        /// Dataset, e.g. `tank/app`. Wildcards are rejected.
        dataset: String,
        /// Property: compression, recordsize, atime, relatime, quota,
        /// refquota, reservation, refreservation, xattr, acltype, or `ns:name`.
        prop: String,
        /// New value (sizes in plain decimal bytes, or `none`).
        value: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Skip the typed-name confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Return one ZFS property of a dataset to its inherited value (`zfs
    /// inherit`, never recursive); prints it before and after.
    ///
    /// The dataset name must be retyped to confirm, unless `--yes`.
    #[command(name = "dataset-inherit")]
    DatasetInherit {
        /// Dataset, e.g. `tank/app`. Wildcards are rejected.
        dataset: String,
        /// Property; as for `dataset-set`.
        prop: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Skip the typed-name confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// NFS-share a ZFS dataset under its existing `sharenfs` (`zfs share`).
    #[command(name = "dataset-share")]
    DatasetShare {
        /// Dataset, e.g. `tank/app`. Wildcards are rejected.
        dataset: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
    },

    /// Roll a ZFS dataset back to a `pre-*` snapshot. IRREVERSIBLE:
    /// everything written since is lost and every newer snapshot is
    /// destroyed.
    ///
    /// A rollback past newer snapshots is refused, naming them, unless
    /// `--destroy-later`. Containers using the dataset are not stopped. The
    /// snapshot name must be retyped to confirm, unless `--yes`.
    #[command(name = "dataset-rollback")]
    DatasetRollback {
        /// Snapshot to roll back to, `pool/dataset@pre-...`.
        snapshot: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Agree to destroy the snapshots newer than the target (all must be
        /// `pre-*`, unheld and uncloned).
        #[arg(long)]
        destroy_later: bool,
        /// Skip the typed-name confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Destroy one `pre-*` ZFS snapshot. IRREVERSIBLE. The snapshot name must
    /// be retyped to confirm, unless `--yes`.
    #[command(name = "snapshot-destroy")]
    SnapshotDestroy {
        /// Snapshot to destroy, `pool/dataset@pre-...`.
        snapshot: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Skip the typed-name confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// List the docker images on a node.
    #[command(name = "docker-image-ls")]
    DockerImageLs {
        /// The inventory node to ask.
        node: String,
    },

    /// Show docker's disk usage on a node (`docker system df`).
    #[command(name = "docker-df")]
    DockerDf {
        /// The inventory node to ask.
        node: String,
    },

    /// Remove unused docker images on a node. IRREVERSIBLE. Images only.
    ///
    /// Dangling images only, unless `--unused-older-than-hours`. The node
    /// name must be retyped to confirm, unless `--yes`.
    #[command(name = "docker-image-prune")]
    DockerImagePrune {
        /// The inventory node to prune.
        node: String,
        /// Remove every unused image older than this many hours (1 to 8760).
        #[arg(long)]
        unused_older_than_hours: Option<u32>,
        /// Skip the typed-node confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Show the locks held on a node's helper (read-only).
    #[command(name = "lock-status")]
    LockStatus {
        /// The inventory node to ask.
        node: String,
        /// Only the locks on this project directory (repeatable).
        #[arg(long = "project")]
        projects: Vec<String>,
        /// Only the locks on this dataset (repeatable).
        #[arg(long = "dataset")]
        datasets: Vec<String>,
    },
}

/// What a command runs against.
pub struct Env<'a> {
    pub inv: &'a Inventory,
    pub cfg: &'a Config,
    pub runner: Arc<dyn SshRunner>,
}

/// Run `cmd` and print its result. With `-o json` a failure is printed too,
/// as [`error_json`], before it is returned.
///
/// # Errors
///
/// Whatever [`execute`] returns.
pub async fn run(cmd: NodeCmd, env: &Env<'_>, out: OutputFormat) -> Result<()> {
    match execute(cmd, env, &confirm_on_terminal).await {
        Ok(value) => {
            emit(out, &value);
            Ok(())
        }
        Err(e) => {
            if matches!(out, OutputFormat::Json) {
                emit(out, &error_json(&e));
            }
            Err(e)
        }
    }
}

/// A failed command as JSON: the [`HlError`]'s [`envelope`] — the `error`
/// code and every structured field (a helper error's `kind`, `code` and
/// `data`, a denial's `rule`) — or, for a failure of this command's own (a
/// declined confirmation), `{"error": "cli", "message"}`.
pub fn error_json(e: &anyhow::Error) -> Value {
    match e.downcast_ref::<HlError>() {
        Some(hl) => envelope(hl),
        None => json!({"error": "cli", "message": format!("{e:#}")}),
    }
}

/// Run `cmd` and return its result; nothing is printed. `confirm` is asked
/// for the target of an irreversible command given without `--yes`, and
/// returns an error to stop it.
///
/// # Errors
///
/// An argument that does not parse, a refused confirmation, or the helper's
/// error, kept as the [`hlctrl_core::HlError`] it is.
pub async fn execute(
    cmd: NodeCmd,
    env: &Env<'_>,
    confirm: &dyn Fn(&str) -> Result<()>,
) -> Result<Value> {
    match cmd {
        NodeCmd::FileEdit {
            service,
            node,
            path,
            target,
            edits_file,
            content,
            content_file,
            read_sha256,
            owner,
            group,
            mode,
            reason,
        } => {
            let selector = change::file_selector(path, target.map(FileTarget::from))?;
            let content = text_arg("content", content, content_file)?;
            let edits = edits_file.as_deref().map(read_edits).transpose()?;
            let edit = change::file_edit(edits, content)?;
            let attrs = AttrRequest::parse(owner.as_deref(), group.as_deref(), mode.as_deref())?;
            let resolved = file_selected(env, &service, node.as_deref(), &selector).await?;
            let entry = node_entry(env, &resolved)?;
            let holder = write_holder(HolderTool::Cli, "file.edit", reason.as_deref());
            let changed = change::edit_file(
                env.runner.as_ref(),
                entry,
                &resolved,
                &read_sha256,
                &edit,
                &attrs,
                holder,
            )
            .await?;
            let changelog = log_file_change(env, "file.edit", &resolved, reason.as_deref()).await;
            Ok(changed.to_edit_value(changelog))
        }

        NodeCmd::FileWrite {
            service,
            node,
            path,
            content,
            content_file,
            read_sha256,
            owner,
            group,
            mode,
            reason,
        } => {
            let content = text_arg("content", content, content_file)?
                .ok_or_else(|| anyhow!("supply --content or --content-file"))?;
            let attrs = AttrRequest::parse(owner.as_deref(), group.as_deref(), mode.as_deref())?;
            let resolved = file_target(env, &service, node.as_deref(), &path).await?;
            let entry = node_entry(env, &resolved)?;
            let holder = write_holder(HolderTool::Cli, "file.write", reason.as_deref());
            let changed = change::write_whole(
                env.runner.as_ref(),
                entry,
                &resolved,
                read_sha256.as_deref(),
                &content,
                &attrs,
                holder,
            )
            .await?;
            let changelog = log_file_change(env, "file.write", &resolved, reason.as_deref()).await;
            Ok(changed.to_value(changelog))
        }

        NodeCmd::FileAttrs {
            service,
            node,
            path,
            owner,
            group,
            mode,
            reason,
        } => {
            let attrs = AttrRequest::parse(owner.as_deref(), group.as_deref(), mode.as_deref())?;
            change::require_attrs(&attrs)?;
            let resolved = file_target(env, &service, node.as_deref(), &path).await?;
            let changed = change::change_attrs(env.runner.as_ref(), &resolved, &attrs).await?;
            let changelog = log_file_change(env, "file.attrs", &resolved, reason.as_deref()).await;
            Ok(changed.to_value(changelog))
        }

        NodeCmd::FileRemove {
            service,
            node,
            path,
            read_sha256,
            yes,
        } => {
            let expect = file_remove::remove_expectation(read_sha256.as_deref())?;
            let resolved = file_target(env, &service, node.as_deref(), &path).await?;
            confirmed(yes, &path, confirm)?;
            let entry = env
                .inv
                .get(&resolved.node)
                .ok_or_else(|| anyhow!("node {} left the inventory", resolved.node))?;
            let holder = write_holder(HolderTool::Cli, "file.remove", None);
            let change =
                file_remove::remove_file(env.runner.as_ref(), entry, &resolved, expect, holder)
                    .await?;
            Ok(change_value(
                &resolved.node,
                json!({"path": resolved.path}),
                &change,
            ))
        }

        NodeCmd::DirCreate {
            service,
            node,
            path,
            owner,
            group,
            mode,
        } => {
            let attrs = AttrRequest::parse(owner.as_deref(), group.as_deref(), mode.as_deref())?;
            let resolved = file_target(env, &service, node.as_deref(), &path).await?;
            let entry = env
                .inv
                .get(&resolved.node)
                .ok_or_else(|| anyhow!("node {} left the inventory", resolved.node))?;
            let holder = write_holder(HolderTool::Cli, "dir.create", None);
            let (change, created) =
                file_remove::create_dir(env.runner.as_ref(), entry, &resolved, &attrs, holder)
                    .await?;
            Ok(change_value(
                &resolved.node,
                json!({"path": resolved.path, "created": created}),
                &change,
            ))
        }

        NodeCmd::DirRemove {
            service,
            node,
            path,
            yes,
        } => {
            let resolved = file_target(env, &service, node.as_deref(), &path).await?;
            confirmed(yes, &path, confirm)?;
            let entry = env
                .inv
                .get(&resolved.node)
                .ok_or_else(|| anyhow!("node {} left the inventory", resolved.node))?;
            let holder = write_holder(HolderTool::Cli, "dir.remove", None);
            let change =
                file_remove::remove_dir(env.runner.as_ref(), entry, &resolved, holder).await?;
            Ok(change_value(
                &resolved.node,
                json!({"path": resolved.path}),
                &change,
            ))
        }

        NodeCmd::FileRename {
            service,
            node,
            from,
            to,
        } => {
            let from = file_target(env, &service, node.as_deref(), &from).await?;
            // The destination resolves on the node the source did.
            let to = file_target(env, &service, Some(&from.node), &to).await?;
            let entry = env
                .inv
                .get(&from.node)
                .ok_or_else(|| anyhow!("node {} left the inventory", from.node))?;
            let holder = write_holder(HolderTool::Cli, "file.rename", None);
            let change =
                file_remove::rename_file(env.runner.as_ref(), entry, &from, &to, holder).await?;
            Ok(change_value(
                &from.node,
                json!({"from": from.path, "to": to.path}),
                &change,
            ))
        }

        NodeCmd::DatasetCreate {
            dataset,
            node,
            mountpoint,
            owner,
            group,
            mode,
            props,
        } => {
            let props = parse_props(&props)?;
            let req = zfs_mutate::CreateRequest::parse(
                &dataset,
                mountpoint.as_deref(),
                owner.as_deref(),
                group.as_deref(),
                mode.as_deref(),
                &props,
            )?;
            let (_, mgr, node) =
                dataset_target(env, &req.dataset.to_string(), node.as_deref()).await?;
            let out = mgr.create_dataset(&req).await?;
            Ok(with_node(&node, &out))
        }

        NodeCmd::DatasetSet {
            dataset,
            prop,
            value,
            node,
            yes,
        } => {
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            let (prop, value) = zfs_mutate::parse_set(&prop, &value)?;
            let (_, mgr, node) = dataset_target(env, &dataset.to_string(), node.as_deref()).await?;
            confirmed(yes, &dataset.to_string(), confirm)?;
            let out = mgr.set_property(&dataset, prop, value).await?;
            Ok(with_node(&node, &out))
        }

        NodeCmd::DatasetInherit {
            dataset,
            prop,
            node,
            yes,
        } => {
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            let prop = zfs_mutate::parse_prop(&prop)?;
            let (_, mgr, node) = dataset_target(env, &dataset.to_string(), node.as_deref()).await?;
            confirmed(yes, &dataset.to_string(), confirm)?;
            let out = mgr.inherit_property(&dataset, prop).await?;
            Ok(with_node(&node, &out))
        }

        NodeCmd::DatasetShare { dataset, node } => {
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            let (_, mgr, node) = dataset_target(env, &dataset.to_string(), node.as_deref()).await?;
            let out = mgr.share_dataset(&dataset).await?;
            Ok(with_node(&node, &out))
        }

        NodeCmd::DatasetRollback {
            snapshot,
            node,
            destroy_later,
            yes,
        } => {
            let snapshot = zfs_mutate::parse_snapshot(&snapshot)?;
            let (_, mgr, node) =
                dataset_target(env, &snapshot.dataset().to_string(), node.as_deref()).await?;
            confirmed(yes, &snapshot.to_string(), confirm)?;
            let out = mgr.rollback_to(&snapshot, destroy_later).await?;
            Ok(with_node(&node, &out))
        }

        NodeCmd::SnapshotDestroy {
            snapshot,
            node,
            yes,
        } => {
            let snapshot = zfs_mutate::parse_snapshot(&snapshot)?;
            let (_, mgr, node) =
                dataset_target(env, &snapshot.dataset().to_string(), node.as_deref()).await?;
            confirmed(yes, &snapshot.to_string(), confirm)?;
            mgr.destroy_snapshot(&snapshot).await?;
            Ok(json!({"node": node, "snapshot": snapshot.to_string(), "destroyed": true}))
        }

        NodeCmd::DockerImageLs { node } => {
            let images = node_ops::docker_image_ls(
                env.runner.as_ref(),
                env.inv,
                &env.cfg.deploy_user,
                &node,
            )
            .await?;
            Ok(json!({"node": node, "images": images}))
        }

        NodeCmd::DockerDf { node } => {
            let df = node_ops::docker_df(env.runner.as_ref(), env.inv, &env.cfg.deploy_user, &node)
                .await?;
            Ok(with_node(&node, &df))
        }

        NodeCmd::DockerImagePrune {
            node,
            unused_older_than_hours,
            yes,
        } => {
            let mode = node_ops::prune_mode(unused_older_than_hours)?;
            confirmed(yes, &node, confirm)?;
            let out = node_ops::docker_image_prune(
                env.runner.as_ref(),
                env.inv,
                &env.cfg.deploy_user,
                &node,
                mode,
            )
            .await?;
            Ok(with_node(&node, &out))
        }

        NodeCmd::LockStatus {
            node,
            projects,
            datasets,
        } => {
            let filter = node_ops::lock_filter(&projects, &datasets)?;
            let locks = node_ops::lock_status(
                env.runner.as_ref(),
                env.inv,
                &env.cfg.deploy_user,
                &node,
                filter,
            )
            .await?;
            Ok(json!({"node": node, "locks": locks}))
        }
    }
}

async fn file_target(
    env: &Env<'_>,
    service: &str,
    node: Option<&str>,
    rel: &str,
) -> Result<ResolvedFile> {
    file_selected(env, service, node, &FileSelector::Relative(rel.to_string())).await
}

/// [`file_target`] for any [`FileSelector`] (a path, or `compose` / `env`).
async fn file_selected(
    env: &Env<'_>,
    service: &str,
    node: Option<&str>,
    selector: &FileSelector,
) -> Result<ResolvedFile> {
    Ok(resolve_file(
        env.runner.as_ref(),
        env.inv,
        env.cfg,
        service,
        node,
        selector,
        Operation::Mutate,
    )
    .await?)
}

/// The inventory entry of the node `resolved` is on.
fn node_entry<'a>(env: &'a Env<'_>, resolved: &ResolvedFile) -> Result<&'a NodeEntry> {
    env.inv
        .get(&resolved.node)
        .ok_or_else(|| anyhow!("node {} left the inventory", resolved.node))
}

/// The changelog outcome of a file change: the entry the MCP tools write for
/// the same `reason` ([`hlctrl_core::changelog::log_change`]), or
/// `{"logged": false}` when none was given. Never fails the change.
async fn log_file_change(
    env: &Env<'_>,
    op: &str,
    resolved: &ResolvedFile,
    reason: Option<&str>,
) -> Value {
    hlctrl_core::changelog::log_change(
        env.cfg,
        &GitRepo::new(&env.cfg.state_root),
        &tokio::sync::RwLock::new(()),
        "files",
        op,
        &resolved.node,
        &resolved.path,
        reason,
    )
    .await
}

/// A text argument given inline (`--content`) or from a file (`--content-file`,
/// `-` for stdin), byte for byte: the file's own line endings and trailing
/// whitespace are the content. `None` when neither was given.
fn text_arg(name: &str, inline: Option<String>, file: Option<String>) -> Result<Option<String>> {
    match (inline, file) {
        (Some(_), Some(_)) => bail!("supply either --{name} or --{name}-file, not both"),
        (Some(s), None) => Ok(Some(s)),
        (None, Some(f)) => Ok(Some(read_file_or_stdin(&f, name)?)),
        (None, None) => Ok(None),
    }
}

/// The text of `path`, or of stdin for `-`.
fn read_file_or_stdin(path: &str, what: &str) -> Result<String> {
    if path == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
            .with_context(|| format!("reading {what} from stdin"))?;
        Ok(s)
    } else {
        std::fs::read_to_string(path).with_context(|| format!("reading {what} from {path}"))
    }
}

/// The replacements of an `--edits-file`: a JSON array of `{old, new,
/// replace_all?}`.
fn read_edits(path: &str) -> Result<Vec<Edit>> {
    let text = read_file_or_stdin(path, "edits")?;
    let args: Vec<EditArg> = serde_json::from_str(&text).with_context(|| {
        format!("--edits-file {path}: expected a JSON array of {{old, new}} pairs")
    })?;
    Ok(args
        .into_iter()
        .map(|e| Edit {
            old: e.old,
            new: e.new,
            replace_all: e.replace_all,
        })
        .collect())
}

async fn dataset_target(
    env: &Env<'_>,
    dataset: &str,
    node: Option<&str>,
) -> Result<(
    hlctrl_core::fs::path::DatasetName,
    hlctrl_core::fs::zfs::ZfsManager,
    String,
)> {
    Ok(
        resolve::resolve_destroy_target(env.inv, &env.runner, &env.cfg.deploy_user, dataset, node)
            .await?,
    )
}

/// `name=value` pairs into a map; a repeated name is refused.
fn parse_props(props: &[String]) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for p in props {
        let (k, v) = p
            .split_once('=')
            .with_context(|| format!("--prop {p:?}: expected name=value"))?;
        if out.insert(k.to_string(), v.to_string()).is_some() {
            bail!("--prop {k}: given twice");
        }
    }
    Ok(out)
}

fn with_node<T: serde::Serialize>(node: &str, result: &T) -> Value {
    let mut body = match serde_json::to_value(result) {
        Ok(v @ Value::Object(_)) => v,
        Ok(other) => json!({"result": other}),
        Err(_) => json!({}),
    };
    body["node"] = json!(node);
    body
}

fn change_value(node: &str, subject: Value, change: &file_remove::Change) -> Value {
    let mut body = json!({"node": node});
    if let (Value::Object(b), Value::Object(s)) = (&mut body, subject) {
        b.extend(s);
    }
    body["before"] = json!(change.before);
    if change.after.is_some() {
        body["after"] = json!(change.after);
    }
    body["snapshot"] = json!(change.snapshot);
    body
}

/// Proceed when `--yes` was given; otherwise ask `confirm` for `target`.
fn confirmed(yes: bool, target: &str, confirm: &dyn Fn(&str) -> Result<()>) -> Result<()> {
    if yes { Ok(()) } else { confirm(target) }
}

/// Whether what was typed is the target, one line ending aside.
pub fn confirmation_matches(typed: &str, target: &str) -> bool {
    strip_line_ending(typed) == target
}

/// Ask the operator to retype `target`; refuse when stdin is not a terminal.
fn confirm_on_terminal(target: &str) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!("refusing to change {target} without --yes: stdin is not a terminal");
    }
    eprint!("Retype {target} to confirm: ");
    std::io::stderr().flush()?;
    let mut typed = String::new();
    std::io::stdin().read_line(&mut typed)?;
    if !confirmation_matches(&typed, target) {
        bail!("confirmation did not match {target}; nothing was changed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use clap::Parser;

    use hlctrl_core::priv_client::proto::docker_ops::{ContainerRow, DockerPs};
    use hlctrl_core::priv_client::proto::docker_ops::{
        DfResult, DockerDf, DockerImageLs, DockerImagePrune, ImagePruneResult, ImageRow,
    };
    use hlctrl_core::priv_client::proto::fs_ops::{DirRemove, FileRemove};
    use hlctrl_core::priv_client::proto::method::Method;
    use hlctrl_core::priv_client::proto::ops::{LockKind, LockRef, LockStatus};
    use hlctrl_core::priv_client::proto::types::{Kind, Mutated, Stat};
    use hlctrl_core::priv_client::proto::zfs_ops::{Pool, PoolsResult};
    use hlctrl_core::priv_client::proto::zfs_ops::{
        PropChangeResult, PropValue, SetProp, SnapshotName, SnapshotRow, ZfsCreate,
        ZfsCreateResult, ZfsDestroySnapshot, ZfsInherit, ZfsPools, ZfsRollback, ZfsRollbackResult,
        ZfsSet, ZfsSnapshots, ZfsSnapshotsResult,
    };
    use hlctrl_core::priv_client::proto::{ErrorKind, HelperError};
    use hlctrl_core::priv_client::testing::{FakeHelper, policy};

    use super::*;

    #[derive(Debug, Parser)]
    struct Harness {
        #[command(subcommand)]
        cmd: NodeCmd,
    }

    fn parse(args: &[&str]) -> NodeCmd {
        let mut argv = vec!["hlctrl"];
        argv.extend_from_slice(args);
        Harness::try_parse_from(argv).expect("parses").cmd
    }

    fn never_asked(_: &str) -> Result<()> {
        panic!("asked for confirmation");
    }

    fn declined(_: &str) -> Result<()> {
        bail!("declined")
    }

    // ---- parsing ---------------------------------------------------------------

    #[test]
    fn every_command_parses() {
        for args in [
            &[
                "file-edit",
                "myapp",
                "--target",
                "compose",
                "--edits-file",
                "-",
                "--read-sha256",
                "ab",
                "--reason",
                "why",
            ][..],
            &[
                "file-edit",
                "myapp",
                "--path",
                "a",
                "--content-file",
                "-",
                "--read-sha256",
                "ab",
                "--mode",
                "0640",
            ],
            &[
                "file-write",
                "myapp",
                "--path",
                "a",
                "--content",
                "x",
                "--owner",
                "app",
            ],
            &["file-attrs", "myapp", "--path", "a", "--group", "app"],
            &["file-remove", "myapp", "--path", "a.yml", "--yes"][..],
            &[
                "file-remove",
                "myapp",
                "--path",
                "a.yml",
                "--read-sha256",
                "ab",
            ],
            &["dir-remove", "myapp", "--path", "d", "-y"],
            &[
                "dir-create",
                "myapp",
                "--path",
                "d",
                "--mode",
                "0750",
                "--owner",
                "app",
            ],
            &[
                "file-rename",
                "myapp",
                "--from",
                "a",
                "--to",
                "b",
                "--node",
                "charlie",
            ],
            &[
                "dataset-create",
                "tank/app",
                "--prop",
                "atime=off",
                "--prop",
                "compression=lz4",
            ],
            &["dataset-set", "tank/app", "atime", "off", "--yes"],
            &["dataset-inherit", "tank/app", "atime", "-y"],
            &["dataset-share", "tank/app"],
            &[
                "dataset-rollback",
                "tank/app@pre-x",
                "--destroy-later",
                "--yes",
            ],
            &["snapshot-destroy", "tank/app@pre-x"],
            &["docker-image-ls", "charlie"],
            &["docker-df", "charlie"],
            &[
                "docker-image-prune",
                "charlie",
                "--unused-older-than-hours",
                "72",
            ],
            &[
                "lock-status",
                "charlie",
                "--project",
                "myapp",
                "--dataset",
                "tank/app",
            ],
        ] {
            let _ = parse(args);
        }
        assert!(Harness::try_parse_from(["hlctrl", "file-remove", "myapp"]).is_err());
        assert!(Harness::try_parse_from(["hlctrl", "dataset-set", "tank/app", "atime"]).is_err());
    }

    #[test]
    fn confirmation_requires_the_exact_target() {
        assert!(confirmation_matches("tank/app@pre-x\n", "tank/app@pre-x"));
        assert!(confirmation_matches("tank/app@pre-x\r\n", "tank/app@pre-x"));
        for bad in ["", "tank/app", " tank/app@pre-x", "tank/app@pre-x ", "y"] {
            assert!(!confirmation_matches(bad, "tank/app@pre-x"), "{bad:?}");
        }
    }

    #[test]
    fn props_are_name_value_pairs_without_repeats() {
        let ok = parse_props(&["a=b".into(), "c=d=e".into()]).unwrap();
        assert_eq!(ok["c"], "d=e");
        assert!(parse_props(&["novalue".into()]).is_err());
        assert!(parse_props(&["a=1".into(), "a=2".into()]).is_err());
    }

    // ---- zfs, docker and locks, against a canned helper --------------------------

    fn inventory() -> Inventory {
        Inventory::from_str(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    zfs: true\n    \
             filesystem: zfs\n    enabled: true\n",
        )
        .unwrap()
    }

    fn zfs_helper() -> FakeHelper {
        let h = FakeHelper::new();
        let mut p = policy(&[("docker", "/pool/docker", true)], Default::default());
        p.fs.allow_datasets = vec!["pool/*".into()];
        h.with_policy(p);
        h.on::<ZfsPools, _>(|_| {
            Ok(PoolsResult {
                pools: vec![Pool {
                    name: "pool".into(),
                    size: 100,
                    alloc: 50,
                    free: 50,
                    capacity: 50,
                    health: "ONLINE".into(),
                    fragmentation: None,
                }],
                hidden: 0,
            })
        });
        h
    }

    async fn run_cmd(
        h: &FakeHelper,
        args: &[&str],
        confirm: &dyn Fn(&str) -> Result<()>,
    ) -> Result<Value> {
        let inv = inventory();
        let cfg = Config::with_state_root("/nonexistent");
        let env = Env {
            inv: &inv,
            cfg: &cfg,
            runner: Arc::new(h.clone()),
        };
        execute(parse(args), &env, confirm).await
    }

    fn row(name: &str, txg: u64) -> SnapshotRow {
        SnapshotRow {
            name: SnapshotName::parse(name).unwrap(),
            userrefs: 0,
            clones: vec![],
            clones_hidden: 0,
            creation: txg,
            createtxg: txg,
        }
    }

    fn hl(e: &anyhow::Error) -> &HlError {
        e.downcast_ref::<HlError>().expect("an HlError")
    }

    #[tokio::test]
    async fn dataset_create_and_set_print_the_helpers_result_for_the_node() {
        let h = zfs_helper();
        h.on::<ZfsCreate, _>(|p| {
            assert_eq!(p.props.len(), 2);
            Ok(ZfsCreateResult {
                dataset: p.dataset.clone(),
                mountpoint: Some("/pool/new".into()),
                after: None,
                warnings: vec![],
            })
        });
        h.on::<ZfsSet, _>(|_| {
            let v = |s: &str| PropValue {
                value: s.into(),
                source: "local".into(),
            };
            Ok(PropChangeResult {
                prop: SetProp::parse("atime").unwrap(),
                before: v("on"),
                after: v("off"),
            })
        });
        let out = run_cmd(
            &h,
            &[
                "dataset-create",
                "pool/new",
                "--prop",
                "atime=off",
                "--prop",
                "compression=lz4",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "charlie");
        assert_eq!(out["mountpoint"], "/pool/new");
        let out = run_cmd(
            &h,
            &["dataset-set", "pool/new", "atime", "off", "--yes"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["after"]["value"], "off");
    }

    #[tokio::test]
    async fn bad_arguments_fail_before_the_helper_is_called() {
        let h = zfs_helper();
        for args in [
            &["dataset-create", "pool/*"][..],
            &["dataset-create", "pool/x", "--prop", "mountpoint=/x"],
            &["dataset-create", "pool/x", "--prop", "noequals"],
            &["dataset-create", "pool/x", "--mode", "4755"],
            &["dataset-set", "pool/x", "atime", "maybe"],
            &["dataset-set", "pool/x", "sharenfs", "on"],
            &["dataset-inherit", "pool/x", "canmount"],
            &["dataset-share", "pool//x"],
            &["dataset-rollback", "pool/x@", "--yes"],
            &["snapshot-destroy", "pool/x@pre-a,b", "--yes"],
            &[
                "docker-image-prune",
                "charlie",
                "--unused-older-than-hours",
                "0",
                "--yes",
            ],
            &["lock-status", "charlie", "--project", "*"],
        ] {
            let e = run_cmd(&h, args, &never_asked).await.unwrap_err();
            assert!(
                matches!(
                    e.downcast_ref::<HlError>(),
                    Some(HlError::InvalidInput { .. })
                ) || e.to_string().contains("--prop"),
                "{args:?}: {e:?}"
            );
        }
        assert!(h.calls().is_empty(), "{:?}", h.methods());
    }

    #[tokio::test]
    async fn irreversible_commands_ask_first_and_send_nothing_when_declined() {
        let h = zfs_helper();
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![row("pool/app@pre-a", 1)],
                hidden: 0,
            })
        });
        h.on::<ZfsRollback, _>(|_| panic!("rolled back without confirmation"));
        h.on::<ZfsDestroySnapshot, _>(|_| panic!("destroyed without confirmation"));
        h.on::<DockerImagePrune, _>(|_| panic!("pruned without confirmation"));
        h.on::<ZfsSet, _>(|_| panic!("set without confirmation"));
        h.on::<ZfsInherit, _>(|_| panic!("inherited without confirmation"));
        for args in [
            &["dataset-rollback", "pool/app@pre-a"][..],
            &["snapshot-destroy", "pool/app@pre-a"],
            &["docker-image-prune", "charlie"],
            &["dataset-set", "pool/app", "reservation", "1073741824"],
            &["dataset-inherit", "pool/app", "com.sun:auto-snapshot"],
        ] {
            let e = run_cmd(&h, args, &declined).await.unwrap_err();
            assert_eq!(e.to_string(), "declined", "{args:?}");
        }
    }

    /// A failure of the command's own (a declined confirmation) has no
    /// typed error to keep; it still prints as JSON.
    #[test]
    fn error_json_keeps_a_typed_error_and_wraps_a_plain_one() {
        let denied = anyhow::Error::new(HlError::Denied {
            message: "no".into(),
            data: serde_json::from_value(json!({"rule": "reserved_property"})).unwrap(),
        });
        let body = error_json(&denied);
        assert_eq!(body["error"], "denied");
        assert_eq!(body["rule"], "reserved_property");
        let body = error_json(&anyhow!("declined"));
        assert_eq!(body, json!({"error": "cli", "message": "declined"}));
    }

    #[tokio::test]
    async fn the_confirmation_is_asked_for_the_target() {
        let h = zfs_helper();
        h.on::<ZfsDestroySnapshot, _>(|_| Ok(Default::default()));
        let asked = AtomicUsize::new(0);
        let confirm = |target: &str| {
            assert_eq!(target, "pool/app@pre-a");
            asked.fetch_add(1, SeqCst);
            Ok(())
        };
        let out = run_cmd(&h, &["snapshot-destroy", "pool/app@pre-a"], &confirm)
            .await
            .unwrap();
        assert_eq!(out["destroyed"], true);
        assert_eq!(asked.load(SeqCst), 1);
        run_cmd(
            &h,
            &["snapshot-destroy", "pool/app@pre-a", "--yes"],
            &never_asked,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rollback_names_newer_snapshots_and_a_locked_dataset_stays_locked() {
        let h = zfs_helper();
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![row("pool/app@pre-a", 1), row("pool/app@pre-b", 2)],
                hidden: 0,
            })
        });
        h.on::<ZfsRollback, _>(|p| {
            Ok(ZfsRollbackResult {
                rolled_back_to: p.snapshot.clone(),
                destroyed: p.destroy_later.clone(),
            })
        });
        let e = run_cmd(
            &h,
            &["dataset-rollback", "pool/app@pre-a", "-y"],
            &never_asked,
        )
        .await
        .unwrap_err();
        match hl(&e) {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::Conflict);
                assert_eq!(error.data_str("reason"), Some("later_snapshots"));
                assert_eq!(error.data["later"], json!(["pool/app@pre-b"]));
            }
            other => panic!("{other:?}"),
        }
        // `-o json` keeps the helper's kind, reason and data.
        let body = error_json(&e);
        assert_eq!(body["error"], "helper");
        assert_eq!(body["node"], "charlie-host");
        assert_eq!(body["kind"], "conflict");
        assert_eq!(body["data"]["reason"], "later_snapshots");
        assert_eq!(body["data"]["later"], json!(["pool/app@pre-b"]));
        let out = run_cmd(
            &h,
            &[
                "dataset-rollback",
                "pool/app@pre-a",
                "-y",
                "--destroy-later",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["destroyed"], json!(["pool/app@pre-b"]));

        h.on::<ZfsRollback, _>(|_| Err(HelperError::new(ErrorKind::Locked, "pool/app is locked")));
        let e = run_cmd(
            &h,
            &[
                "dataset-rollback",
                "pool/app@pre-a",
                "-y",
                "--destroy-later",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::Locked { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn a_helper_denial_and_not_found_keep_their_types() {
        let h = zfs_helper();
        h.on::<ZfsCreate, _>(|_| Err(HelperError::new(ErrorKind::Denied, "not allowed")));
        h.on::<ZfsSet, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "gone")));
        let e = run_cmd(&h, &["dataset-create", "pool/x"], &never_asked)
            .await
            .unwrap_err();
        assert!(matches!(hl(&e), HlError::Denied { .. }), "{e:?}");
        let e = run_cmd(
            &h,
            &["dataset-set", "pool/x", "atime", "on", "-y"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn docker_commands_and_lock_status_name_the_node() {
        let h = FakeHelper::new();
        h.on::<DockerImageLs, _>(|_| {
            Ok(vec![ImageRow {
                id: "sha256:abc".into(),
                repository: "nginx".into(),
                tag: "1".into(),
                digest: "".into(),
                created_at: "".into(),
                size: "1MB".into(),
            }])
        });
        h.on::<DockerDf, _>(|_| Ok(DfResult::default()));
        h.on::<DockerImagePrune, _>(|p| {
            assert_eq!(
                serde_json::to_value(&p.mode).unwrap(),
                json!({"unused_older_than_hours": 24})
            );
            Ok(ImagePruneResult {
                deleted: vec![],
                untagged: vec![],
                space_reclaimed: "0B".into(),
            })
        });
        h.on::<LockStatus, _>(|p| {
            assert_eq!(
                p.keys,
                Some(vec![LockRef {
                    kind: LockKind::Project,
                    name: "myapp".into()
                }])
            );
            Ok(vec![])
        });
        let out = run_cmd(&h, &["docker-image-ls", "charlie"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["images"][0]["repository"], "nginx");
        let out = run_cmd(&h, &["docker-df", "charlie"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["node"], "charlie");
        let out = run_cmd(
            &h,
            &[
                "docker-image-prune",
                "charlie",
                "--unused-older-than-hours",
                "24",
                "-y",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["space_reclaimed"], "0B");
        let out = run_cmd(
            &h,
            &["lock-status", "charlie", "--project", "myapp"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["locks"], json!([]));
        let e = run_cmd(&h, &["docker-df", "nope"], &never_asked)
            .await
            .unwrap_err();
        assert!(matches!(hl(&e), HlError::UnknownNode { .. }), "{e:?}");
    }

    // ---- files, against a canned helper ---------------------------------------------

    /// A helper with one `projects = true` root at `/srv/apps`, every path
    /// under it allowed, `myapp` located at `/srv/apps/myapp`, and every path
    /// an existing regular file.
    fn file_helper() -> (FakeHelper, Inventory) {
        use hlctrl_core::priv_client::proto::docker_ops::{
            ComposeLocate, LocateResult, ProjectSource,
        };
        use hlctrl_core::priv_client::proto::fs_ops::{PathResolve, PathResolveResult};
        use hlctrl_core::priv_client::proto::types::{PathRef, RelPath, RootName};
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("apps", "/srv/apps", true)],
            hlctrl_priv::policy::schema::FsSection {
                allow_paths: vec!["/srv/apps/**".into()],
                ..Default::default()
            },
        ));
        h.on::<DockerPs, _>(|_| {
            Ok(vec![ContainerRow {
                id: "0".repeat(64),
                name: "myapp".into(),
                state: "running".into(),
                status: "Up".into(),
                image: "img".into(),
                project: Some("myapp".into()),
                service: Some("myapp".into()),
                working_dir: Some("/srv/apps/myapp".into()),
                config_files: Some(vec!["/srv/apps/myapp/compose.yaml".into()]),
                ports: vec![],
            }])
        });
        h.on::<ComposeLocate, _>(|_| {
            Ok(LocateResult {
                dir: PathRef {
                    root: RootName::parse("apps").unwrap(),
                    rel: RelPath::parse("myapp").unwrap(),
                },
                files: vec![RelPath::parse("compose.yaml").unwrap()],
                from: ProjectSource::Probe,
            })
        });
        h.on::<PathResolve, _>(|p| {
            Ok(PathResolveResult {
                exists: true,
                kind: Some(Kind::File),
                abs_path: format!("/srv/apps/{}", p.path.rel),
            })
        });
        let inv = Inventory::from_str(
            "nodes:\n  charlie:\n    ssh_host: charlie-host\n    ssh_user: admin\n    \
             docker_root: /srv/apps\n    zfs: false\n    enabled: true\n",
        )
        .unwrap();
        (h, inv)
    }

    fn stat() -> Stat {
        Stat {
            kind: Kind::File,
            size: 4,
            mtime_ns: 0,
            uid: 1,
            gid: 1,
            owner: Some("app".into()),
            group: Some("app".into()),
            mode: 0o100644,
            nlink: 1,
            dev: 1,
            ino: 1,
        }
    }

    async fn run_file_cmd(
        h: &FakeHelper,
        inv: &Inventory,
        args: &[&str],
        confirm: &dyn Fn(&str) -> Result<()>,
    ) -> Result<Value> {
        let cfg = Config::with_state_root("/nonexistent");
        let env = Env {
            inv,
            cfg: &cfg,
            runner: Arc::new(h.clone()),
        };
        execute(parse(args), &env, confirm).await
    }

    #[tokio::test]
    async fn file_remove_takes_the_lock_and_reports_the_stat() {
        let (h, inv) = file_helper();
        h.on::<FileRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat()),
                after: None,
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &["file-remove", "myapp", "--path", "conf/a.yml"],
            &|t| {
                assert_eq!(t, "conf/a.yml");
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(out["path"], "/srv/apps/myapp/conf/a.yml");
        assert_eq!(out["before"]["mode"], "0644");
        assert_eq!(h.sessions().len(), 1);
        assert_eq!(h.sessions()[0].params.holder.op, "file.remove");
        assert!(matches!(
            h.sessions()[0].params.holder.tool,
            hlctrl_core::priv_client::proto::ops::HolderTool::Cli
        ));
    }

    #[tokio::test]
    async fn file_remove_declined_or_invalid_takes_no_lock_and_a_refusal_is_typed() {
        let (h, inv) = file_helper();
        h.on::<FileRemove, _>(|_| panic!("removed"));
        let e = run_file_cmd(
            &h,
            &inv,
            &["file-remove", "myapp", "--path", "a"],
            &declined,
        )
        .await
        .unwrap_err();
        assert_eq!(e.to_string(), "declined");
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "file-remove",
                "myapp",
                "--path",
                "a",
                "--read-sha256",
                "xyz",
                "-y",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.sessions().is_empty());

        h.on::<FileRemove, _>(|_| Err(HelperError::new(ErrorKind::Denied, "floored")));
        let e = run_file_cmd(
            &h,
            &inv,
            &["file-remove", "myapp", "--path", "a", "-y"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::Denied { .. }), "{e:?}");

        h.fail_sessions(HelperError::new(ErrorKind::Locked, "locked"));
        let e = run_file_cmd(
            &h,
            &inv,
            &["file-remove", "myapp", "--path", "a", "-y"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::Locked { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn dir_create_sends_the_attrs_and_reports_created() {
        use hlctrl_core::priv_client::proto::fs_ops::{DirCreate, DirCreateResult};
        let (h, inv) = file_helper();
        h.on::<DirCreate, _>(|p| {
            assert_eq!(p.path.rel.as_str(), "myapp/build");
            assert!(!p.parents);
            assert_eq!(p.mode.map(|m| m.bits()), Some(0o750));
            Ok(DirCreateResult {
                created: vec![p.path.rel.clone()],
                before: None,
                after: Some(stat()),
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &["dir-create", "myapp", "--path", "build", "--mode", "0750"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["created"], true);
        assert!(out["after"].is_object());
        assert_eq!(h.sessions().len(), 1);

        // A bad mode is refused before the node is asked for anything.
        let (h, inv) = file_helper();
        let e = run_file_cmd(
            &h,
            &inv,
            &["dir-create", "myapp", "--path", "build", "--mode", "9999"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.sessions().is_empty());
    }

    /// The `(expectation, content)` of each `file.write` a helper received.
    type Writes = Arc<std::sync::Mutex<Vec<(String, String)>>>;

    /// `file_helper` that also serves `content` for `file.read` and records
    /// every `file.write` as `(expect, created?, written content)`.
    fn content_helper(content: &'static str, exists: bool) -> (FakeHelper, Inventory, Writes) {
        use hlctrl_core::priv_client::proto::fs_ops::{
            FileRead, FileReadResult, FileWrite, PathResolve, PathResolveResult,
        };
        use hlctrl_core::priv_client::proto::stream::{STREAM_OUT, Sha256Hex};
        let (h, inv) = file_helper();
        h.on::<PathResolve, _>(move |p| {
            Ok(PathResolveResult {
                exists,
                kind: exists.then_some(Kind::File),
                abs_path: format!("/srv/apps/{}", p.path.rel),
            })
        });
        h.on_ctx::<FileRead, _>(move |ctx, _| {
            ctx.write_output(STREAM_OUT, content.as_bytes())?;
            Ok(FileReadResult {
                stat: stat(),
                sha256: Sha256Hex::of(content.as_bytes()),
                size: content.len() as u64,
            })
        });
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = writes.clone();
        h.on_ctx::<FileWrite, _>(move |ctx, p| {
            let written = ctx.read_input(&p.content)?;
            seen.lock().unwrap().push((
                format!("{:?}", p.expect),
                String::from_utf8(written).unwrap(),
            ));
            Ok(hlctrl_core::priv_client::proto::fs_ops::FileWriteResult {
                created: !exists,
                sha256: p.content.sha256.clone(),
                before: exists.then(stat),
                after: Some(stat()),
            })
        });
        (h, inv, writes)
    }

    fn sha_of(content: &str) -> String {
        hlctrl_core::files::model::content_hash(content)
    }

    #[tokio::test]
    async fn file_edit_applies_the_edits_file_and_reports_what_the_tool_does() {
        let (h, inv, writes) = content_helper("a: 1\nb: 2\n", true);
        let dir = tempfile::tempdir().unwrap();
        let edits = dir.path().join("edits.json");
        std::fs::write(&edits, r#"[{"old": "b: 2", "new": "b: 3"}]"#).unwrap();
        let sha = sha_of("a: 1\nb: 2\n");
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-edit",
                "myapp",
                "--path",
                "conf/a.yml",
                "--edits-file",
                edits.to_str().unwrap(),
                "--read-sha256",
                &sha,
                "--reason",
                "bump b",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(writes.lock().unwrap()[0].1, "a: 1\nb: 3\n");
        assert_eq!(h.sessions().len(), 1);
        assert_eq!(h.sessions()[0].params.holder.op, "file.edit");
        assert_eq!(
            h.sessions()[0].params.holder.reason.as_deref(),
            Some("bump b")
        );
        assert_eq!(out["node"], "charlie");
        assert_eq!(out["path"], "/srv/apps/myapp/conf/a.yml");
        assert_eq!(out["replacements"], 1);
        assert_eq!(out["created"], false);
        assert_eq!(out["sha256"], sha_of("a: 1\nb: 3\n"));
        assert!(out["diff"].as_str().unwrap().contains("+b: 3"));
        assert!(out["attr_warnings"].as_array().unwrap().is_empty());
        for field in ["size", "attrs", "snapshot", "changelog"] {
            assert!(out.get(field).is_some(), "{field} missing from {out}");
        }
        // The reason was given, so a changelog entry was tried; the state
        // clone here does not exist, which is reported, not raised.
        assert_eq!(out["changelog"]["logged"], false);
        assert!(out["changelog"].get("error").is_some(), "{out}");
    }

    #[tokio::test]
    async fn file_edit_without_a_reason_writes_no_changelog_entry() {
        let (h, inv, _) = content_helper("x\n", true);
        let sha = sha_of("x\n");
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-edit",
                "myapp",
                "--path",
                "n.txt",
                "--content",
                "y\n",
                "--read-sha256",
                &sha,
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["changelog"]["reason"], "no reason");
        assert_eq!(out["replacements"], Value::Null);
    }

    #[tokio::test]
    async fn file_edit_refuses_bad_arguments_before_any_session() {
        let (h, inv, writes) = content_helper("x\n", true);
        let sha = sha_of("x\n");
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, "{not an array").unwrap();
        for args in [
            // neither path nor target; both
            vec![
                "file-edit",
                "myapp",
                "--content",
                "y",
                "--read-sha256",
                &sha,
            ],
            vec![
                "file-edit",
                "myapp",
                "--path",
                "a",
                "--target",
                "env",
                "--content",
                "y",
                "--read-sha256",
                &sha,
            ],
            // neither edits nor content
            vec!["file-edit", "myapp", "--path", "a", "--read-sha256", &sha],
            // content twice over
            vec![
                "file-edit",
                "myapp",
                "--path",
                "a",
                "--content",
                "y",
                "--content-file",
                "-",
                "--read-sha256",
                &sha,
            ],
            // unreadable edits
            vec![
                "file-edit",
                "myapp",
                "--path",
                "a",
                "--edits-file",
                bad.to_str().unwrap(),
                "--read-sha256",
                &sha,
            ],
            // a bad mode
            vec![
                "file-edit",
                "myapp",
                "--path",
                "a",
                "--content",
                "y",
                "--mode",
                "9999",
                "--read-sha256",
                &sha,
            ],
        ] {
            let e = run_file_cmd(&h, &inv, &args, &never_asked)
                .await
                .unwrap_err();
            let _ = e;
            assert!(h.sessions().is_empty(), "{args:?}");
            assert!(writes.lock().unwrap().is_empty(), "{args:?}");
        }
        // The same input is refused for the same reason as the tool's.
        let e = run_file_cmd(
            &h,
            &inv,
            &["file-edit", "myapp", "--path", "a", "--read-sha256", &sha],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        // A stale hash writes nothing.
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "file-edit",
                "myapp",
                "--path",
                "a",
                "--content",
                "y",
                "--read-sha256",
                &sha_of("other"),
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::StaleRead { .. }), "{e:?}");
        assert!(writes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn file_write_creates_and_overwrites_under_the_hash_rule() {
        // Creating: no hash, the write expects the file absent.
        let (h, inv, writes) = content_helper("", false);
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-write",
                "myapp",
                "--path",
                "new.txt",
                "--content",
                "brand new\n",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["created"], true);
        assert_eq!(out["path"], "/srv/apps/myapp/new.txt");
        assert_eq!(out["snapshot"], Value::Null);
        assert!(out.get("replacements").is_none());
        assert_eq!(out["changelog"]["reason"], "no reason");
        assert_eq!(writes.lock().unwrap()[0].1, "brand new\n");
        assert!(writes.lock().unwrap()[0].0.contains("Absent"));
        assert_eq!(h.sessions().len(), 1);

        // A hash for a file that does not exist is refused.
        let (h, inv, writes) = content_helper("", false);
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "file-write",
                "myapp",
                "--path",
                "new.txt",
                "--content",
                "x",
                "--read-sha256",
                "ab",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.sessions().is_empty() && writes.lock().unwrap().is_empty());

        // An existing file needs the hash.
        let (h, inv, writes) = content_helper("old\n", true);
        let e = run_file_cmd(
            &h,
            &inv,
            &["file-write", "myapp", "--path", "a.txt", "--content", "x"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.sessions().is_empty() && writes.lock().unwrap().is_empty());

        // With it, the file is rewritten, content taken verbatim from a file.
        let dir = tempfile::tempdir().unwrap();
        let body = dir.path().join("body.txt");
        std::fs::write(&body, "new \r\n\n").unwrap();
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-write",
                "myapp",
                "--path",
                "a.txt",
                "--content-file",
                body.to_str().unwrap(),
                "--read-sha256",
                &sha_of("old\n"),
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["created"], false);
        assert_eq!(writes.lock().unwrap()[0].1, "new \r\n\n");
        assert_eq!(out["sha256"], sha_of("new \r\n\n"));

        // No content at all is refused before any session.
        let (h, inv, _) = content_helper("", false);
        run_file_cmd(
            &h,
            &inv,
            &["file-write", "myapp", "--path", "n"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(h.sessions().is_empty());
    }

    #[tokio::test]
    async fn file_attrs_sends_the_request_and_refuses_an_empty_one() {
        use hlctrl_core::priv_client::proto::fs_ops::FileAttrs;
        let (h, inv) = file_helper();
        h.on::<FileAttrs, _>(|p| {
            assert_eq!(p.path.rel.as_str(), "myapp/a.conf");
            assert_eq!(p.mode.map(|m| m.bits()), Some(0o600));
            Ok(Mutated {
                before: Some(stat()),
                after: Some(Stat {
                    mode: 0o100600,
                    ..stat()
                }),
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &["file-attrs", "myapp", "--path", "a.conf", "--mode", "0600"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "charlie");
        assert_eq!(out["path"], "/srv/apps/myapp/a.conf");
        assert_eq!(out["owner"], "app");
        assert_eq!(out["group"], "app");
        assert_eq!(out["mode"], "0600");
        assert_eq!(out["changelog"]["reason"], "no reason");
        assert_eq!(h.calls_of(Method::FileAttrs).len(), 1);

        // Nothing to change, or a bad value: refused with no call.
        for args in [
            &["file-attrs", "myapp", "--path", "a.conf"][..],
            &["file-attrs", "myapp", "--path", "a.conf", "--mode", "9999"],
        ] {
            let (h, inv) = file_helper();
            let e = run_file_cmd(&h, &inv, args, &never_asked)
                .await
                .unwrap_err();
            assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
            assert!(h.calls_of(Method::FileAttrs).is_empty());
        }
        let (h, inv) = file_helper();
        let e = run_file_cmd(
            &h,
            &inv,
            &["file-attrs", "myapp", "--path", "a.conf"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            e.to_string()
                .contains("at least one of owner, group or mode")
        );
    }

    #[tokio::test]
    async fn dir_remove_and_rename_run_in_one_lock_session_each() {
        use hlctrl_core::priv_client::proto::fs_ops::FileRename;
        let (h, inv) = file_helper();
        h.on::<DirRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat()),
                after: None,
            })
        });
        h.on::<FileRename, _>(|p| {
            assert_eq!(p.to.rel.as_str(), "myapp/b");
            Ok(Mutated {
                before: Some(stat()),
                after: Some(stat()),
            })
        });
        run_file_cmd(
            &h,
            &inv,
            &["dir-remove", "myapp", "--path", "d", "-y"],
            &never_asked,
        )
        .await
        .unwrap();
        let out = run_file_cmd(
            &h,
            &inv,
            &["file-rename", "myapp", "--from", "a", "--to", "b"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["to"], "/srv/apps/myapp/b");
        assert!(out["after"].is_object());
        assert_eq!(h.sessions().len(), 2);
        assert!(h.calls_of(Method::FileRename).len() == 1);
    }
}
