//! The node-helper commands that change or inspect what is under a service's
//! directory, a ZFS dataset, docker's images or the helper's locks:
//! `file-edit`, `file-write`, `file-attrs`, `file-remove`, `dir-create`, `dir-remove`, `file-rename`, `dataset-create`,
//! `dataset-set`, `dataset-inherit`, `dataset-share`, `dataset-rollback`,
//! `snapshot-destroy`, `inspect`, `docker-image-ls`, `docker-df`, `node-stats`,
//! `docker-image-prune`, `lock-status`, and the Gitea-backed
//! `infra-issue-file` and `infra-issue-search`.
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
//! the implementation behind the MCP tools of the same names. Every command
//! here that changes something (all but the `*-list`, `*-ls`, `inspect`,
//! `docker-df`, `node-stats`, `lock-status` and `infra-issue-*` ones) takes `--reason`, which writes
//! the changelog entry the MCP twin writes (same area, op, node and subject),
//! after the change succeeded; without it no entry is written
//! (`changelog: {"logged": false, "reason": "no reason"}`), and a changelog
//! failure never fails the change. The file commands also take
//! `--no-changelog`, the MCP tools' `changelog: false`: no entry
//! (`changelog: {"logged": false, "reason": "suppressed"}`), `--reason`
//! unchanged. For the file commands, `--reason` also
//! names the lock holder. The content arguments are taken byte for byte
//! (`--content-file -` is stdin).
//!
//! `infra-issue-file` and `infra-issue-search` run `hlctrl_core::infra_issue`,
//! the implementation behind the MCP tools of the same names, against the
//! Gitea repository `HOMELAB_MCP_GITEA_URL`, `HOMELAB_MCP_INFRA_ISSUE_REPO`
//! and `HOMELAB_MCP_GITEA_TOKEN` (or `_FILE`) name ([`infra_issues_for`]);
//! unset, they fail as the tools do, with `infra_issues_unavailable`. They
//! touch no node.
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
use hlctrl_core::caller::CallerRole;
use hlctrl_core::changelog::{ChangeRecord, ChangelogRequest, EntryMode};
use hlctrl_core::config::Config;
use hlctrl_core::discovery::{NameMatch, exec_container, resolve_target, which, which_with};
use hlctrl_core::display_escape::escape_line;
use hlctrl_core::error::envelope;
use hlctrl_core::files::apply::{HolderTool, write_holder};
use hlctrl_core::files::attrs::AttrRequest;
use hlctrl_core::files::change::{self, FileTarget};
use hlctrl_core::files::edit::Edit;
use hlctrl_core::files::remove as file_remove;
use hlctrl_core::files::secret_check::secret_check;
use hlctrl_core::files::secrets::{
    CopyRequest, DeleteRequest, EnvKey, GenerateRequest, SecretAlphabet, SecretTarget, SecretWrite,
    check_copy_shape, check_delete_target, check_secret_name, secret_bytes, secret_copy_matched,
    secret_delete_matched, secret_delete_preflight, secret_generate_matched, secret_list,
    secret_set_matched, validate_secret_set_target,
};
use hlctrl_core::files::target::{FileAddress, FileSelector, ResolvedFile, resolve_addressed};
use hlctrl_core::files::wire::{WireRequest, Wiring, secret_wire_matched};
use hlctrl_core::fs::btrfs_target::{self, BtrfsSnapshotPath, SubvolumePath};
use hlctrl_core::fs::capability::Capability;
use hlctrl_core::fs::dataset_diff::DiffRequest;
use hlctrl_core::fs::guard::Operation;
use hlctrl_core::fs::{resolve, sanoid, zfs_mutate};
use hlctrl_core::git::GitRepo;
use hlctrl_core::infra_issue::{
    BacklinkKind, BacklinkParams, InfraError, InfraIssueFileParams, InfraIssueSearchParams,
    InfraIssues, Setup, StateFilter, resolve_node,
};
use hlctrl_core::inventory::{Inventory, NodeEntry};
use hlctrl_core::line::strip_line_ending;
use hlctrl_core::node_ops;
use hlctrl_core::priv_client::proto::docker_ops::ContainerRef;
use hlctrl_core::priv_client::proto::zfs_ops::Dataset;
use hlctrl_core::resolver::OpRef;
use hlctrl_core::resolver::op_cli::OpResolver;
use hlctrl_core::resolver::transform::SecretTransform;
use hlctrl_core::ssh::SshRunner;
use hlctrl_priv::proto::types::ServiceName;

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

/// `--backlink-kind` values for `infra-issue-file`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum BacklinkKindArg {
    Issue,
    Pull,
}

impl From<BacklinkKindArg> for BacklinkKind {
    fn from(k: BacklinkKindArg) -> Self {
        match k {
            BacklinkKindArg::Issue => BacklinkKind::Issue,
            BacklinkKindArg::Pull => BacklinkKind::Pull,
        }
    }
}

/// `--state` values for `infra-issue-search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum IssueStateArg {
    Open,
    Closed,
    All,
}

impl From<IssueStateArg> for StateFilter {
    fn from(k: IssueStateArg) -> Self {
        match k {
            IssueStateArg::Open => StateFilter::Open,
            IssueStateArg::Closed => StateFilter::Closed,
            IssueStateArg::All => StateFilter::All,
        }
    }
}

/// `--transform` values for `secret-set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SecretTransformArg {
    /// The value itself.
    None,
    /// An Argon2id PHC hash of the value.
    Argon2id,
}

impl From<SecretTransformArg> for SecretTransform {
    fn from(t: SecretTransformArg) -> Self {
        match t {
            SecretTransformArg::None => SecretTransform::None,
            SecretTransformArg::Argon2id => SecretTransform::Argon2id,
        }
    }
}

/// `--alphabet` values for `secret-generate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SecretAlphabetArg {
    /// Lowercase hex, two characters per byte.
    Hex,
    /// Unpadded URL-safe base64 (`A-Z a-z 0-9 - _`).
    Base64url,
}

impl From<SecretAlphabetArg> for SecretAlphabet {
    fn from(a: SecretAlphabetArg) -> Self {
        match a {
            SecretAlphabetArg::Hex => SecretAlphabet::Hex,
            SecretAlphabetArg::Base64url => SecretAlphabet::Base64url,
        }
    }
}

/// `secret-generate`'s arguments: a struct of their own, so the command
/// enum's derived parser stays small.
#[derive(Debug, clap::Args)]
pub struct SecretGenerateArgs {
    /// Service name.
    service: String,
    /// Limit to a single node.
    #[arg(long)]
    node: Option<String>,
    /// The secret file's name inside the service's `secrets/`.
    #[arg(long)]
    name: String,
    /// Set only this key of the env file `--name`, as `KEY='value'`.
    #[arg(long)]
    key: Option<String>,
    /// Random bytes to draw, 16 to 64 [default: 32].
    #[arg(long)]
    bytes: Option<u32>,
    /// How the bytes are written [default: hex].
    #[arg(long, value_enum)]
    alphabet: Option<SecretAlphabetArg>,
    /// Overwrite an existing value.
    #[arg(long)]
    replace: bool,
    /// Why; recorded in the changelog (the value never is).
    #[arg(long)]
    reason: Option<String>,
    /// Record this change in the changelog (with `--reason`), as it is by
    /// default.
    #[arg(long, conflicts_with = "no_changelog")]
    changelog: bool,
    /// Write no changelog entry for this change; `--reason` still names
    /// the lock holder. Without `--reason` no entry is written either.
    #[arg(long)]
    no_changelog: bool,
    /// Accepted for scripts and ignored: the command asks for no
    /// confirmation.
    #[arg(long, short = 'y')]
    yes: bool,
}

/// `compose-run`'s arguments, as [`SecretGenerateArgs`].
#[derive(Debug, clap::Args)]
pub struct ComposeRunArgs {
    /// The compose project: a project, service or container name, matched
    /// exactly.
    service: String,
    /// The compose service of that project to run the command in.
    compose_service: String,
    /// Limit to a single node.
    #[arg(long)]
    node: Option<String>,
    /// User to run as inside the container.
    #[arg(long)]
    user: Option<String>,
    /// Absolute working directory inside the container.
    #[arg(long)]
    workdir: Option<String>,
    /// Kill the run after this many seconds, 1 to 3600 (default 60).
    #[arg(long)]
    timeout_secs: Option<u32>,
    /// Kill the run once stdout and stderr together pass this many bytes,
    /// 1 to 16777216 (default 1048576).
    #[arg(long)]
    max_output_bytes: Option<u32>,
    /// Why; recorded in the changelog when given.
    #[arg(long)]
    reason: Option<String>,
    /// Record this run in the changelog (with `--reason`), as it is by
    /// default.
    #[arg(long, conflicts_with = "no_changelog")]
    changelog: bool,
    /// Write no changelog entry for this run.
    #[arg(long)]
    no_changelog: bool,
    /// Accepted for scripts and ignored: the command asks for no
    /// confirmation.
    #[arg(long, short = 'y')]
    yes: bool,
    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "ARGV")]
    argv: Vec<String>,
}

/// `job-start`'s arguments, as [`ComposeRunArgs`] without the run's bounds,
/// which a detached run does not have.
#[derive(Debug, clap::Args)]
pub struct JobStartArgs {
    /// The compose project: a project, service or container name, matched
    /// exactly.
    service: String,
    /// The compose service of that project the job runs in.
    compose_service: String,
    /// Limit to a single node.
    #[arg(long)]
    node: Option<String>,
    /// User to run as inside the container.
    #[arg(long)]
    user: Option<String>,
    /// Absolute working directory inside the container.
    #[arg(long)]
    workdir: Option<String>,
    /// Why; recorded in the changelog when given.
    #[arg(long)]
    reason: Option<String>,
    /// Record this job in the changelog (with `--reason`), as it is by
    /// default.
    #[arg(long, conflicts_with = "no_changelog")]
    changelog: bool,
    /// Write no changelog entry for this job; `--reason` still names the
    /// lock holder. Without `--reason` no entry is written either.
    #[arg(long)]
    no_changelog: bool,
    /// Accepted for scripts and ignored: the command asks for no
    /// confirmation.
    #[arg(long, short = 'y')]
    yes: bool,
    /// The command and its arguments, after `--`.
    #[arg(last = true, required = true, value_name = "ARGV")]
    argv: Vec<String>,
}

/// `job-status`'s arguments: the project, and optionally one job by id.
#[derive(Debug, clap::Args)]
pub struct JobStatusArgs {
    /// The compose project: a project, service or container name, matched
    /// exactly.
    service: String,
    /// One job by its id: 16 lowercase hex, as `job-start` printed. Without
    /// it, every job of the project.
    #[arg(long)]
    job: Option<String>,
    /// Limit to a single node.
    #[arg(long)]
    node: Option<String>,
}

/// `job-remove`'s arguments: the project, the job, and whether to stop it.
#[derive(Debug, clap::Args)]
pub struct JobRemoveArgs {
    /// The compose project: a project, service or container name, matched
    /// exactly.
    service: String,
    /// The job to remove: 16 lowercase hex, as `job-start` printed.
    job_id: String,
    /// Stop the job first if it is still running; without this a running job
    /// is refused and nothing is removed.
    #[arg(long)]
    stop: bool,
    /// Limit to a single node.
    #[arg(long)]
    node: Option<String>,
    /// Why; recorded in the changelog when given.
    #[arg(long)]
    reason: Option<String>,
    /// Record this removal in the changelog (with `--reason`), as it is by
    /// default.
    #[arg(long, conflicts_with = "no_changelog")]
    changelog: bool,
    /// Write no changelog entry for this removal; `--reason` still names the
    /// lock holder. Without `--reason` no entry is written either.
    #[arg(long)]
    no_changelog: bool,
}

/// `secret-copy`'s arguments, as [`SecretGenerateArgs`].
#[derive(Debug, clap::Args)]
pub struct SecretCopyArgs {
    /// The service whose secret is copied.
    from_service: String,
    /// The service the secret is copied to.
    to_service: String,
    /// The node both services run on [default: the one each runs on].
    #[arg(long)]
    node: Option<String>,
    /// The source secret's name inside `FROM_SERVICE`'s `secrets/`.
    #[arg(long)]
    from_name: String,
    /// The env-file key to copy (when `--from-name` ends `.env`).
    #[arg(long)]
    from_key: Option<String>,
    /// The destination secret's name inside `TO_SERVICE`'s `secrets/`.
    #[arg(long)]
    to_name: String,
    /// The env-file key to set (when `--to-name` ends `.env`).
    #[arg(long)]
    to_key: Option<String>,
    /// Overwrite an existing value.
    #[arg(long)]
    replace: bool,
    /// Why; recorded in the changelog (the value never is).
    #[arg(long)]
    reason: Option<String>,
    /// Record this change in the changelog (with `--reason`), as it is by
    /// default.
    #[arg(long, conflicts_with = "no_changelog")]
    changelog: bool,
    /// Write no changelog entry for this change; `--reason` still names
    /// the lock holder. Without `--reason` no entry is written either.
    #[arg(long)]
    no_changelog: bool,
    /// Accepted for scripts and ignored: the command asks for no
    /// confirmation.
    #[arg(long, short = 'y')]
    yes: bool,
}

/// `secret-wire`'s arguments, as [`SecretGenerateArgs`].
#[derive(Debug, clap::Args)]
pub struct SecretWireArgs {
    /// Service name: the compose project whose compose file is edited.
    service: String,
    /// Limit to a single node.
    #[arg(long)]
    node: Option<String>,
    /// The compose service to deliver the secret to [default: the file's
    /// only service].
    #[arg(long)]
    compose_service: Option<String>,
    /// One of the project's compose files, relative to its directory
    /// [default: the main compose file].
    #[arg(long)]
    file: Option<String>,
    /// Wire the env secret NAME (ending `.env`) as `env_file: ./secrets/NAME`.
    #[arg(long, value_name = "NAME")]
    env_file: Option<String>,
    /// Wire `--name` as compose `secrets:` with `VAR_FILE=/run/secrets/NAME`
    /// (give VAR without `_FILE`).
    #[arg(long, value_name = "VAR")]
    file_var: Option<String>,
    /// The secret `--file-var` delivers.
    #[arg(long)]
    name: Option<String>,
    /// Why; recorded in the changelog.
    #[arg(long)]
    reason: Option<String>,
    /// Record this change in the changelog (with `--reason`), as it is by
    /// default.
    #[arg(long, conflicts_with = "no_changelog")]
    changelog: bool,
    /// Write no changelog entry for this change; `--reason` still names
    /// the lock holder. Without `--reason` no entry is written either.
    #[arg(long)]
    no_changelog: bool,
    /// Accepted for scripts and ignored: the command asks for no
    /// confirmation.
    #[arg(long, short = 'y')]
    yes: bool,
}

/// `secret-delete`'s arguments, as [`SecretGenerateArgs`].
#[derive(Debug, clap::Args)]
pub struct SecretDeleteArgs {
    /// Service name.
    service: String,
    /// Limit to a single node.
    #[arg(long)]
    node: Option<String>,
    /// The secret file's name inside the service's `secrets/`.
    #[arg(long)]
    name: String,
    /// Delete only this key's line of the env file `--name` (ending `.env`).
    #[arg(long)]
    key: Option<String>,
    /// Report what the delete would do and change nothing: no lock, no
    /// snapshot, no changelog entry. The secret's path, kind and size, the env
    /// file's key names, and `would` come back instead — never a value. A
    /// secret or key that is not there is `would: nothing`; what the delete
    /// would refuse is `would: refuse`.
    #[arg(long)]
    preflight: bool,
    /// Why; recorded in the changelog (the value never is).
    #[arg(long)]
    reason: Option<String>,
    /// Record this change in the changelog (with `--reason`), as it is by
    /// default.
    #[arg(long, conflicts_with = "no_changelog")]
    changelog: bool,
    /// Write no changelog entry for this change; `--reason` still names
    /// the lock holder. Without `--reason` no entry is written either.
    #[arg(long)]
    no_changelog: bool,
    /// Accepted for scripts and ignored: the command asks for no
    /// confirmation (a `pre-` snapshot is taken first).
    #[arg(long, short = 'y')]
    yes: bool,
}

/// An optional `--key` / `--from-key` / `--to-key`, parsed as the MCP tools
/// parse theirs.
pub(crate) fn env_key_arg(key: Option<&str>) -> std::result::Result<Option<EnvKey>, HlError> {
    key.map(|k| EnvKey::parse(k).map_err(HlError::from))
        .transpose()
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

/// `hlctrl sanoid`: the node's `sanoid.conf`, one dataset's section at a
/// time.
#[derive(Debug, Subcommand)]
pub enum SanoidCmd {
    /// Show the node's sanoid configuration and what applies to a dataset:
    /// the sections and templates in file order, the file's sha256 (the
    /// `--expected-sha256` of `set` and `remove`), and the dataset's
    /// effective policy (the section that applies, the template chain,
    /// autosnap and autoprune).
    Get {
        /// Dataset, e.g. `tank/app`; it must exist on the node. Wildcards
        /// are rejected.
        dataset: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
    },

    /// Create or change a dataset's section so it holds exactly the managed
    /// keys given (`--use-template`, `--autosnap`, `--autoprune`,
    /// `--recursive`, `--process-children-only`); a managed key left out is
    /// removed from the section, other keys in it are kept, and at least one
    /// key is required. sanoid itself checks the result before it replaces
    /// the file; the file is otherwise kept byte for byte.
    ///
    /// `--reason` is recorded in the changelog with the section before and
    /// after.
    Set {
        /// Dataset, e.g. `tank/app`; it must exist on the node. Wildcards
        /// are rejected.
        dataset: String,
        /// The sha256 of your last `sanoid get`; a file that changed since
        /// is refused.
        #[arg(long)]
        expected_sha256: String,
        /// Existing `[template_NAME]` to use (repeatable, at most 8, in
        /// order; name without the `template_` prefix).
        #[arg(long = "use-template")]
        use_template: Vec<String>,
        /// `true` or `false`.
        #[arg(long)]
        autosnap: Option<bool>,
        /// `true` or `false`.
        #[arg(long)]
        autoprune: Option<bool>,
        /// `yes`, `zfs` or `no`. `zfs` makes sanoid turn autosnap off for
        /// every section under the dataset.
        #[arg(long)]
        recursive: Option<String>,
        /// `true` or `false`.
        #[arg(long)]
        process_children_only: Option<bool>,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Remove a dataset's section.
    ///
    /// `--reason` is recorded in the changelog with the section that was
    /// removed.
    Remove {
        /// Dataset, e.g. `tank/app`; it must exist on the node. Wildcards
        /// are rejected.
        dataset: String,
        /// The sha256 of your last `sanoid get`.
        #[arg(long)]
        expected_sha256: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// What a file command's path is relative to: a service's directory, or
/// (`--root`, which needs `--node`) a policy root of that node. With
/// neither, `--node` alone, the path is absolute on that node (`/etc/...`):
/// the admin's form for host files outside the roots.
#[derive(Debug, Clone, clap::Args)]
pub struct FileAddrArgs {
    /// Service name (or `--root`, or `--node` alone with an absolute path).
    #[arg(required_unless_present_any = ["root", "node"])]
    pub service: Option<String>,
    /// A policy root of `--node` instead of a service: paths are relative to
    /// that root, wherever in it they lie.
    #[arg(long, conflicts_with = "service", requires = "node")]
    pub root: Option<String>,
}

/// Where a `compose-baseline-set|add|remove` change lands.
#[derive(Debug, clap::Args)]
pub struct BaselineScopeArgs {
    /// The compose project, service or container name that locates the
    /// project; also the compose service unless `--compose-service` says.
    service: String,
    /// The compose service whose entry changes (default: SERVICE); for an
    /// item, leave out for a project item.
    #[arg(long)]
    compose_service: Option<String>,
    /// Needed only when the service exists on more than one node.
    #[arg(long)]
    node: Option<String>,
    /// Why; recorded in the changelog.
    #[arg(long)]
    reason: Option<String>,
    #[command(flatten)]
    log: ChangelogFlags,
}

/// The `--changelog` / `--no-changelog` pair of a command that records its
/// change, the MCP tool's tri-state `changelog` argument: neither flag is the
/// operation's default (recorded when `--reason` is given), `--changelog`
/// asks for the entry and `--no-changelog` writes none. The CLI reads no
/// `server.yaml` and requires no reason.
#[derive(Debug, Clone, Copy, Default, clap::Args)]
pub struct ChangelogFlags {
    /// Record this change in the changelog (with `--reason`), as it is by
    /// default.
    #[arg(long, conflicts_with = "no_changelog")]
    changelog: bool,
    /// Write no changelog entry for this change. Without `--reason` no entry
    /// is written either.
    #[arg(long)]
    no_changelog: bool,
}

impl ChangelogFlags {
    /// The entry mode the flags ask for
    /// ([`ChangelogRequest::from_flags`]).
    pub fn mode(self) -> EntryMode {
        EntryMode::request(ChangelogRequest::from_flags(
            self.changelog,
            self.no_changelog,
        ))
    }
}

/// [`BaselineScopeArgs`] and the item `compose-baseline-add|remove` takes.
#[derive(Debug, clap::Args)]
pub struct BaselineItemArgs {
    #[command(flatten)]
    scope: BaselineScopeArgs,
    /// The item, as JSON exactly as `compose-baseline -o json` reports it.
    #[arg(long)]
    item: String,
}

/// [`BaselineScopeArgs`] and the optional item `compose-baseline-remove`
/// takes: with no item, the whole record of a project that no longer exists
/// on `--node` is forgotten.
#[derive(Debug, clap::Args)]
pub struct BaselineRemoveArgs {
    #[command(flatten)]
    scope: BaselineScopeArgs,
    /// The item, as JSON exactly as `compose-baseline -o json` reports it.
    /// Leave it out, with `--node`, to forget the whole baseline record of a
    /// project that no longer exists (SERVICE is then the project name).
    #[arg(long)]
    item: Option<String>,
}

/// The node-helper commands. Several groups, flattened into one command set:
/// clap builds each enum's subcommands in one function whose debug-build
/// frame grows with the variant count, so one enum of all of them would
/// need more stack than a 2 MiB test thread has.
#[derive(Debug, Subcommand)]
pub enum NodeCmd {
    /// The sanoid configuration and the file edit, write and attribute commands.
    #[command(flatten)]
    Files(FilesCmd),

    /// File removal and rename, directories and the compose baseline.
    #[command(flatten)]
    FileTree(FileTreeCmd),

    /// The docker secrets.
    #[command(flatten)]
    Secrets(SecretsCmd),

    /// Listing and creating snapshots, and the dataset diff.
    #[command(flatten)]
    Storage(StorageCmd),

    /// Creating, changing, sharing and rolling back datasets, and removing a
    /// snapshot.
    #[command(flatten)]
    Datasets(DatasetCmd),

    /// Container inspection and exec, docker images and disk use, compose
    /// one-shots, infra issues and locks.
    #[command(flatten)]
    Runtime(RuntimeCmd),

    #[command(name = "k3s", subcommand)]
    K3s(crate::k3s_cmds::K3sCmd),
}

/// The sanoid, file-edit, file-write and file-attrs commands of [`NodeCmd`].
/// File removal and rename, directories and the compose baseline are
/// [`FileTreeCmd`]'s.
#[derive(Debug, Subcommand)]
pub enum FilesCmd {
    /// The node's sanoid configuration: `get`, `set` and `remove`.
    #[command(subcommand)]
    Sanoid(SanoidCmd),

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
        #[command(flatten)]
        addr: FileAddrArgs,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File relative to the service directory or root, or absolute with `--node` alone (or use `--target`).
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
        /// New mode, three or four octal digits, at most 2777 (2 = setgid,
        /// directories only).
        #[arg(long)]
        mode: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog (with `--reason`), as it is by
        /// default.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this change; `--reason` still names
        /// the lock holder. Without `--reason` no entry is written either.
        #[arg(long)]
        no_changelog: bool,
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
        #[command(flatten)]
        addr: FileAddrArgs,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File relative to the service directory or root, or absolute with `--node` alone.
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
        /// Owner: a user name or a numeric uid [default: the `file_rules` rule's
        /// for the path, else the parent's for a new file, unchanged for an
        /// existing one].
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
        /// Record this change in the changelog (with `--reason`), as it is by
        /// default.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this change; `--reason` still names
        /// the lock holder. Without `--reason` no entry is written either.
        #[arg(long)]
        no_changelog: bool,
    },

    /// Change the owner, group or mode of an existing file under a service's
    /// directory. At least one of them is required.
    #[command(name = "file-attrs")]
    FileAttrs {
        #[command(flatten)]
        addr: FileAddrArgs,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File relative to the service directory or root, or absolute with `--node` alone.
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
        /// Record this change in the changelog (with `--reason`), as it is by
        /// default.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this change; `--reason` still names
        /// the lock holder. Without `--reason` no entry is written either.
        #[arg(long)]
        no_changelog: bool,
    },
}

/// The file removal, rename, directory and compose-baseline commands of [`NodeCmd`].
#[derive(Debug, Subcommand)]
pub enum FileTreeCmd {
    /// Remove a regular file under a service's directory. IRREVERSIBLE except
    /// through the pre-removal snapshot it prints.
    ///
    /// Takes the project lock and a `pre-` snapshot first, as a write does.
    /// `--reason` is recorded in the changelog. `--preflight` reports what the
    /// removal would do and changes nothing.
    #[command(name = "file-remove")]
    FileRemove {
        #[command(flatten)]
        addr: FileAddrArgs,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File to remove, relative to the service directory or root, or absolute with `--node` alone.
        #[arg(long)]
        path: String,
        /// Refuse unless the file still has the content this sha256 (from
        /// `file-read`) names.
        #[arg(long)]
        read_sha256: Option<String>,
        /// Report what the removal would do and change nothing: no lock, no
        /// snapshot, no changelog entry. A refusal the removal would make is
        /// reported as `would_refuse`.
        #[arg(long)]
        preflight: bool,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog (with `--reason`), as it is by
        /// default.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this change; `--reason` still names
        /// the lock holder. Without `--reason` no entry is written either.
        #[arg(long)]
        no_changelog: bool,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Create a directory under a service's directory; its parent must exist.
    ///
    /// Takes the project lock and a `pre-` snapshot first, as a write does. A
    /// directory that already exists is left untouched (`created: false`) and
    /// not recorded. `--reason` is recorded in the changelog.
    #[command(name = "dir-create")]
    DirCreate {
        #[command(flatten)]
        addr: FileAddrArgs,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Directory to create, relative to the service directory or root, or absolute with `--node` alone.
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
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog (with `--reason`), as it is by
        /// default.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this change; `--reason` still names
        /// the lock holder. Without `--reason` no entry is written either.
        #[arg(long)]
        no_changelog: bool,
    },

    /// Remove an empty directory under a service's directory, or with
    /// `--recursive` a directory and everything in it. IRREVERSIBLE except
    /// through the pre-removal snapshot it prints.
    ///
    /// `--reason` is recorded in the changelog. `--preflight` reports what the
    /// removal would do and changes nothing; with `--recursive` it is the
    /// tree dry run.
    #[command(name = "dir-remove")]
    DirRemove {
        #[command(flatten)]
        addr: FileAddrArgs,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Directory to remove, relative to the service directory or root, or absolute with `--node` alone.
        #[arg(long)]
        path: String,
        /// Remove the directory and everything beneath it (`rm -r`, op
        /// `dir.remove_tree`). Every entry is judged first; one refused entry
        /// (a secret, a blocked path, a hard-linked file, a nested mount or
        /// dataset, a policy root, past the entry or depth bound) removes
        /// nothing. Symlinks are removed as links, never followed.
        #[arg(long, short = 'r')]
        recursive: bool,
        /// Report what the removal would do and change nothing: no lock, no
        /// snapshot, no changelog entry. With `--recursive` this is the tree
        /// dry run, and it reports `entry_count` and `bytes`. A refusal the
        /// removal would make is reported as `would_refuse`.
        #[arg(long)]
        preflight: bool,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog (with `--reason`), as it is by
        /// default.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this change; `--reason` still names
        /// the lock holder. Without `--reason` no entry is written either.
        #[arg(long)]
        no_changelog: bool,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Rename a regular file within a service's directory. Never replaces an
    /// existing file. `--reason` is recorded in the changelog.
    #[command(name = "file-rename")]
    FileRename {
        #[command(flatten)]
        addr: FileAddrArgs,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// File to rename, relative to the service directory or root, or absolute with `--node` alone.
        #[arg(long)]
        from: String,
        /// New path, relative to the service directory or root, or absolute with `--node` alone.
        #[arg(long)]
        to: String,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog (with `--reason`), as it is by
        /// default.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this change; `--reason` still names
        /// the lock holder. Without `--reason` no entry is written either.
        #[arg(long)]
        no_changelog: bool,
    },

    /// Show a compose project's baseline (`homelab_compose_baseline`): the
    /// out-of-scope items the owner established, per service, each marked
    /// when elevated; with no record yet, what seeding it from the running
    /// containers would record. Never writes.
    #[command(name = "compose-baseline")]
    ComposeBaseline {
        /// The compose project: a project, service or container name.
        service: String,
        /// Needed only when the service exists on more than one node.
        #[arg(long)]
        node: Option<String>,
    },

    /// Make a compose service's current rendered definition its baseline
    /// ceiling (`homelab_compose_baseline_set`): the service's entry is
    /// replaced by the out-of-scope items the project's compose files render
    /// for it now, and a service with an elevated item is pinned to today's
    /// definition. Nothing is run. Prints what was added and removed.
    #[command(name = "compose-baseline-set")]
    ComposeBaselineSet(BaselineScopeArgs),

    /// Add one item to a compose project's baseline ceiling
    /// (`homelab_compose_baseline_add`). ITEM is JSON as
    /// `hlctrl compose-baseline -o json` reports it, e.g.
    /// '{"kind":"cap","name":"NET_RAW"}'.
    #[command(name = "compose-baseline-add")]
    ComposeBaselineAdd(BaselineItemArgs),

    /// Drop one item from a compose project's baseline ceiling
    /// (`homelab_compose_baseline_remove`). ITEM is JSON exactly as
    /// `hlctrl compose-baseline -o json` reports it. Without --item and with
    /// --node, for a project that no longer exists on that node (a torn-down
    /// project's record outlives it), forget its whole baseline record on the
    /// node and in the baseline history.
    #[command(name = "compose-baseline-remove")]
    ComposeBaselineRemove(BaselineRemoveArgs),
}

/// The docker-secret commands of [`NodeCmd`].
#[derive(Debug, Subcommand)]
pub enum SecretsCmd {
    /// List a service's docker secrets without their values
    /// (`homelab_secret_list`): name, kind (`env`, `file`, `private_key`,
    /// `other`), size, mtime, owner, group, mode and value length, and the
    /// keys an env file assigns with each value's length. Never content,
    /// never a hash.
    #[command(name = "secret-list")]
    List {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
    },

    /// Check a 1Password reference without writing anything
    /// (`homelab_secret_check`).
    ///
    /// Resolves `--op-ref` with the service-account token in
    /// `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` (or `..._FILE`) and prints
    /// whether it resolved, its length in bytes and whether it is a single
    /// line; never the value. With `--key` and `--transform` it applies what
    /// `secret-set` would, so a passing check means that set will not fail
    /// on the value. Touches no node.
    #[command(name = "secret-check")]
    Check {
        /// The 1Password reference, `op://vault/item/field`.
        #[arg(long)]
        op_ref: String,
        /// The env-file key a later `secret-set` would set: the value is
        /// checked to be one that call can write as `KEY='value'`.
        #[arg(long)]
        key: Option<String>,
        /// The transform a later `secret-set` would apply.
        #[arg(long, value_enum)]
        transform: Option<SecretTransformArg>,
    },

    /// Write a docker secret from a 1Password reference (`op://vault/item/field`).
    ///
    /// Resolved with the service-account token in
    /// `HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN` (or `..._FILE`); without one the
    /// command fails with `secret_backend_unavailable`. The value is never
    /// printed, logged or recorded. With `--key`, sets that one key of the env
    /// file `--name` (ending `.env`). An existing secret is replaced.
    #[command(name = "secret-set")]
    Set {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// The secret file's name inside the service's `secrets/`.
        #[arg(long)]
        name: String,
        /// The 1Password reference, `op://vault/item/field`.
        #[arg(long)]
        op_ref: String,
        /// Set only this key of the env file `--name`, as `KEY='value'`.
        #[arg(long)]
        key: Option<String>,
        /// Store the value as it is (`none`) or an Argon2id PHC hash of it.
        #[arg(long, value_enum)]
        transform: Option<SecretTransformArg>,
        /// Owner: a user name or a numeric uid [default: the secret
        /// directory's].
        #[arg(long)]
        owner: Option<String>,
        /// Group: a group name or a numeric gid [default: the secret
        /// directory's].
        #[arg(long)]
        group: Option<String>,
        /// Why; recorded in the changelog (the reference and value never are).
        #[arg(long)]
        reason: Option<String>,
        /// Record this change in the changelog (with `--reason`), as it is by
        /// default.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this change; `--reason` still names
        /// the lock holder. Without `--reason` no entry is written either.
        #[arg(long)]
        no_changelog: bool,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Generate a random docker secret on the node (`homelab_secret_generate`).
    ///
    /// The node's helper draws `--bytes` random bytes and writes them as
    /// `--alphabet` to the secret `--name`, or with `--key` to that one key of
    /// the env file `--name` (ending `.env`). The value is never printed,
    /// logged or recorded, and never leaves the node. An existing secret or
    /// key is refused unless `--replace`.
    #[command(name = "secret-generate")]
    Generate(SecretGenerateArgs),

    /// Copy a docker secret's value from one service to another on the same
    /// node (`homelab_secret_copy`), inside the node's helper.
    ///
    /// Whole secret file to whole secret file, or with `--from-key` and
    /// `--to-key` env-file key to env-file key. The value is never printed,
    /// logged or recorded, and never leaves the node. An existing destination
    /// secret or key is refused unless `--replace`.
    #[command(name = "secret-copy")]
    Copy(SecretCopyArgs),

    /// Delete a docker secret of a service (`homelab_secret_delete`).
    ///
    /// The whole secret file `--name`, or with `--key` only that key's line
    /// of the env file `--name` (ending `.env`), rewritten in place. Takes
    /// the project lock and a `pre-` snapshot first; that snapshot is the
    /// only way back. Nothing of the value is read out or printed. A missing
    /// secret or key is `not_found`. `--preflight` reports what the delete
    /// would do and changes nothing.
    #[command(name = "secret-delete")]
    Delete(SecretDeleteArgs),

    /// Deliver a docker secret to a compose service without a value in the
    /// compose file (`homelab_secret_wire`).
    ///
    /// Edits the project's compose file, keeping its comments and layout:
    /// `--env-file NAME` adds `env_file: ./secrets/NAME`; `--file-var VAR
    /// --name NAME` adds the service's `secrets: [NAME]`, a top-level
    /// `secrets.NAME.file: ./secrets/NAME` and `VAR_FILE=/run/secrets/NAME`.
    /// The secret must exist. Already wired: nothing is written. Written
    /// under the project lock after a `pre-` snapshot; recreate the service
    /// with `hlctrl compose up` to apply it.
    #[command(name = "secret-wire")]
    Wire(SecretWireArgs),
}

/// The snapshot-list, snapshot-create and dataset-diff commands of [`NodeCmd`].
/// The commands that change a dataset, and the removal of a snapshot, are
/// [`DatasetCmd`]'s.
#[derive(Debug, Subcommand)]
pub enum StorageCmd {
    /// List a ZFS dataset's snapshots in creation order, with age, createtxg,
    /// userrefs and user holds (read-only).
    ///
    /// On a btrfs node name the subvolume by its absolute path: its
    /// read-only snapshots in its `.snapshots` directory (btrfs has no
    /// holds; `--recursive` is refused).
    #[command(name = "snapshot-list")]
    SnapshotList {
        /// Dataset, e.g. `tank/app`, or a btrfs subvolume's absolute path.
        /// Wildcards are rejected.
        dataset: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Include the snapshots of descendant datasets.
        #[arg(long)]
        recursive: bool,
    },

    /// List what changed in a ZFS dataset between two of its snapshots
    /// (`zfs diff`), read-only.
    ///
    /// Name each snapshot by the part after `@` (`golden`) or in full
    /// (`tank/app@golden`); `--from` must be the older. Only snapshots are
    /// compared, never the live filesystem. Changed paths the node's policy
    /// does not show are counted as hidden; past `--limit` entries the diff
    /// stops and says it was truncated.
    #[command(name = "dataset-diff")]
    DatasetDiff {
        /// Dataset, e.g. `tank/app`. Wildcards are rejected.
        dataset: String,
        /// The older snapshot.
        #[arg(long)]
        from: String,
        /// The newer snapshot.
        #[arg(long)]
        to: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// The most entries returned, 1 to 10000 [default: 1000].
        #[arg(long)]
        limit: Option<u32>,
    },

    /// Take a ZFS snapshot of one dataset (`zfs snapshot`, never recursive).
    ///
    /// The node names it `pre-<slug>-<UTC timestamp>`, so it is a rollback
    /// point for `dataset-rollback` and removable with `snapshot-destroy`. A
    /// pool root is refused. `--hold[=TAG]` also places a user hold on the
    /// new snapshot (tag `hlctrl` when none is given), so it cannot be
    /// destroyed until `snapshot-destroy --release-hold TAG`. With
    /// `--snapshot NAME` (and no dataset or `--slug`) nothing is created: the
    /// hold is placed on that existing snapshot, and `--hold` is required.
    /// `--reason` is recorded in the changelog.
    ///
    /// On a btrfs node name the subvolume by its absolute path: a read-only
    /// snapshot `<subvolume>/.snapshots/pre-<slug>-<timestamp>`; `--hold`,
    /// `--ttl` and `--snapshot` are refused.
    #[command(name = "snapshot-create")]
    SnapshotCreate {
        /// Dataset, e.g. `tank/app`, or a btrfs subvolume's absolute path.
        /// Wildcards are rejected. Required unless `--snapshot`.
        dataset: Option<String>,
        /// The slug of the snapshot name. Required unless `--snapshot`.
        #[arg(long)]
        slug: Option<String>,
        /// Place a user hold with this tag (`--hold=TAG`; `--hold` alone is
        /// tag `hlctrl`).
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = zfs_mutate::DEFAULT_HOLD_TAG
        )]
        hold: Option<String>,
        /// The new snapshot's retention TTL, e.g. `14d`, stamped in the
        /// node's TTL property (policy `snapshots.ttl_property`, `dredge:ttl`
        /// by default): 1 to 6 digits (no leading 0) and one unit of s, m, h,
        /// d, w or y; `never` and a bare number are refused. Stamped even when the dataset sets or inherits
        /// its own [default: the dataset's, else the node policy's
        /// `snapshots.pre_ttl`]. Not valid with `--snapshot`.
        #[arg(long)]
        ttl: Option<String>,
        /// An existing snapshot, `pool/dataset@name`, to hold instead of
        /// taking a new one.
        #[arg(long)]
        snapshot: Option<String>,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
    },
}

/// The commands of [`NodeCmd`] that create, change, share, roll back or remove
/// a dataset or a snapshot (`snapshot-destroy` lives here, not in
/// [`StorageCmd`]).
#[derive(Debug, Subcommand)]
pub enum DatasetCmd {
    /// Create a ZFS dataset (`zfs create`; its parent must exist).
    /// `--reason` is recorded in the changelog.
    ///
    /// On a btrfs node name the subvolume by its absolute path (`btrfs
    /// subvolume create`, never `-p`): it must lie within the node policy's
    /// `btrfs.subvolumes`, and it gets a root-owned `.snapshots` directory.
    /// `--mountpoint`, `--owner`, `--group`, `--mode` and `--prop` are
    /// refused.
    #[command(name = "dataset-create")]
    DatasetCreate {
        /// Dataset to create, e.g. `tank/app`, or a btrfs subvolume's
        /// absolute path. Wildcards are rejected.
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
        /// reservation, refreservation, xattr, acltype, sharenfs, readonly,
        /// canmount, snapdir, copies, sync, primarycache, volsize, or `ns:name`
        /// (the node's reserved retention namespace included), each value as
        /// `dataset-set` checks it. `mountpoint` is the option above.
        #[arg(long = "prop")]
        props: Vec<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
    },

    /// Set one ZFS property on a dataset (`zfs set`); prints it before and
    /// after.
    ///
    /// `--reason` is recorded in the changelog.
    #[command(name = "dataset-set")]
    DatasetSet {
        /// Dataset, e.g. `tank/app`. Wildcards are rejected.
        dataset: String,
        /// Property: compression, recordsize, atime, relatime, quota,
        /// refquota, reservation, refreservation, xattr, acltype, sharenfs,
        /// mountpoint (beneath a policy root, or none/legacy), readonly,
        /// canmount, snapdir, copies, sync, primarycache, volsize, or
        /// `ns:name` (the node's reserved retention namespace included: that
        /// of its TTL property, `dredge:ttl` by default).
        prop: String,
        /// New value (sizes in plain decimal bytes, or `none`; sharenfs `off`,
        /// `on` or NFS options such as `rw=@10.0.0.0/8,no_root_squash`; the
        /// TTL property a retention such as `30d`).
        value: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Return one ZFS property of a dataset to its inherited value (`zfs
    /// inherit`, never recursive); prints it before and after.
    ///
    /// `--reason` is recorded in the changelog.
    #[command(name = "dataset-inherit")]
    DatasetInherit {
        /// Dataset, e.g. `tank/app`. Wildcards are rejected.
        dataset: String,
        /// Property; as for `dataset-set`.
        prop: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// NFS-share a ZFS dataset under its existing `sharenfs` (`zfs share`).
    /// `--reason` is recorded in the changelog.
    #[command(name = "dataset-share")]
    DatasetShare {
        /// Dataset, e.g. `tank/app`. Wildcards are rejected.
        dataset: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
    },

    /// Roll a ZFS dataset back to any of its snapshots. IRREVERSIBLE:
    /// everything written since is lost and every newer snapshot is
    /// destroyed.
    ///
    /// A rollback past newer snapshots is refused, naming them, unless
    /// `--destroy-later`. Containers using the dataset are not stopped. The
    /// snapshot name must be retyped to confirm, unless `--yes`. `--reason` is
    /// recorded in the changelog.
    #[command(name = "dataset-rollback")]
    DatasetRollback {
        /// Snapshot to roll back to, `pool/dataset@...`.
        snapshot: String,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Agree to destroy the snapshots newer than the target (all must be
        /// unheld and uncloned).
        #[arg(long)]
        destroy_later: bool,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
        /// Skip the typed-name confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Destroy one ZFS snapshot (any, not only `pre-*`). IRREVERSIBLE. With
    /// `--release-hold TAG` nothing is destroyed: that one user hold is
    /// released from the snapshot. The
    /// snapshot name must be retyped to confirm, unless `--yes`. `--reason`
    /// is recorded in the changelog.
    ///
    /// On a btrfs node name the snapshot by its path,
    /// `<subvolume>/.snapshots/pre-...`: it must be a read-only snapshot of
    /// that subvolume that nothing mounts or uses. `--release-hold` is
    /// refused.
    #[command(name = "snapshot-destroy")]
    SnapshotDestroy {
        /// Snapshot to destroy, `pool/dataset@pre-...` or
        /// `<subvolume>/.snapshots/pre-...` (or to release a hold from,
        /// `pool/dataset@name`).
        snapshot: String,
        /// Release the user hold with this tag instead of destroying.
        #[arg(long)]
        release_hold: Option<String>,
        /// Node hosting the pool [default: the one node hosting it].
        #[arg(long)]
        node: Option<String>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
        /// Skip the typed-name confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// The container, docker image, compose one-shot, infra-issue and lock commands
/// of [`NodeCmd`].
#[derive(Debug, Subcommand)]
pub enum RuntimeCmd {
    /// Inspect one container (read-only): state, exit code, restart count,
    /// OOM kill, health and its last probes, env, mounts, networks, compose
    /// labels and restart policy.
    ///
    /// The MCP tool `homelab_inspect`, with the same JSON answer. Env values
    /// whose name or shape looks secret are shown as `<redacted>` (a
    /// heuristic). `service` is resolved as for `logs`: a project with several
    /// containers picks the one whose service name equals it, otherwise the
    /// command fails as ambiguous.
    Inspect {
        /// Service name; of a k3s container, its workload, pod or
        /// `<namespace>/<pod>/<container>` (the answer is then its pod).
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Which engine to read on a node that runs Docker and k3s, when both
        /// have the name.
        #[arg(long, value_enum)]
        engine: Option<crate::EngineArg>,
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

    /// Show a node's CPU, memory, swap and GPU use, and what holds the most
    /// memory and VRAM (read-only).
    ///
    /// The MCP tool `homelab_node_stats`. A longer window shows peaks. GTT is
    /// system memory an AMD GPU maps: what spilled out of VRAM, or where
    /// models live on an APU. The ZFS ARC counts as used but is reclaimable.
    #[command(name = "node-stats")]
    NodeStats {
        /// The inventory node to measure.
        node: String,
        /// How long to sample, in seconds (1 to 30; default 1).
        #[arg(long = "window-seconds", visible_alias = "window")]
        window: Option<u32>,
        /// How many processes each list holds (0 to 50; default 10).
        #[arg(long)]
        top: Option<u32>,
    },

    /// Remove unused docker images on a node. IRREVERSIBLE. Images only.
    ///
    /// Dangling images only, unless `--unused-older-than-hours`. `--reason`
    /// is recorded in the changelog.
    #[command(name = "docker-image-prune")]
    DockerImagePrune {
        /// The inventory node to prune.
        node: String,
        /// Remove every unused image older than this many hours (1 to 8760).
        #[arg(long)]
        unused_older_than_hours: Option<u32>,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Show which ZFS dataset owns an absolute path on a node (read-only):
    /// the inverse of a dataset's mountpoint.
    ///
    /// The MCP tool `homelab_dataset_for_path`, with the same JSON answer:
    /// `dataset` (null when the path is not on a ZFS dataset), `mountpoint`,
    /// `relative_path` and, under `.zfs/snapshot/<s>`, `snapshot`. The path
    /// must be at or under one of the node's policy roots. ZFS nodes only.
    #[command(name = "dataset-for-path")]
    DatasetForPath {
        /// The inventory node the path is on.
        node: String,
        /// An absolute path on that node.
        path: String,
    },

    /// List the docker volumes on a node (read-only): driver, compose
    /// project and volume labels, the containers that mount each (stopped
    /// ones too) and whether it is an orphan.
    ///
    /// The MCP tool `homelab_docker_volumes`, with the same JSON answer.
    /// Admin only (the operator's tool; a grant cannot call it).
    #[command(name = "docker-volumes")]
    DockerVolumes {
        /// The inventory node to ask.
        node: String,
        /// Only volumes no container references.
        #[arg(long)]
        orphans_only: bool,
        /// Only volumes labelled with this compose project.
        #[arg(long)]
        project: Option<String>,
        /// Also show each volume's size (slow with large volumes).
        #[arg(long)]
        include_size: bool,
    },

    /// Remove one docker volume on a node. IRREVERSIBLE: its data is gone.
    ///
    /// The MCP tool `homelab_docker_volume_remove`, with the same refusals.
    /// `name` is a lookup key into the node's own volume list. A volume any
    /// container mounts, running or stopped, is refused (`in_use`); remove
    /// those containers first. `--expect-project` refuses the removal when
    /// the volume's compose project label differs. `--reason` is recorded in
    /// the changelog. `--preflight` reports what the removal would do and
    /// changes nothing.
    #[command(name = "docker-volume-remove")]
    DockerVolumeRemove {
        /// The inventory node the volume is on.
        node: String,
        /// The volume's name, as `docker-volumes` lists it.
        name: String,
        /// Refuse unless the volume is labelled with this compose project.
        #[arg(long)]
        expect_project: Option<String>,
        /// Report what the removal would do and change nothing: no removal,
        /// no changelog entry. The volume's row as the node lists it, `would`,
        /// and any refusal the real call would make come back as
        /// `would_refuse`.
        #[arg(long)]
        preflight: bool,
        /// Why; recorded in the changelog.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: ChangelogFlags,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Run a command inside one container (`docker exec`, no TTY, no stdin).
    /// NOT undoable; known secret values in the output are replaced (the
    /// count is `redactions`).
    ///
    /// The command is the argv after `--`, never a shell string: for a
    /// pipeline pass `-- sh -c '...'`. `service` is resolved to one running
    /// container, matched exactly (a project, service or container name,
    /// never a substring); stopped containers are not candidates. A non-zero exit is a result (`exit_code`), not an error;
    /// the run is killed at `--timeout-secs` (default 60) or once stdout and
    /// stderr together pass `--max-output-bytes` (default 1 MiB), and then the
    /// command may still be running inside the container. An exec is
    /// routine: it is recorded in the changelog only with `--changelog` (and
    /// `--reason`).
    #[command(name = "docker-exec")]
    DockerExec {
        /// Service name: resolved, exactly, to one running container.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// User to run as inside the container.
        #[arg(long)]
        user: Option<String>,
        /// Absolute working directory inside the container.
        #[arg(long)]
        workdir: Option<String>,
        /// Kill the run after this many seconds, 1 to 3600 (default 60).
        #[arg(long)]
        timeout_secs: Option<u32>,
        /// Kill the run once stdout and stderr together pass this many bytes,
        /// 1 to 16777216 (default 1048576).
        #[arg(long)]
        max_output_bytes: Option<u32>,
        /// Why; recorded in the changelog with `--changelog`.
        #[arg(long)]
        reason: Option<String>,
        /// Record this exec in the changelog (with `--reason`): an exec is
        /// routine, recorded only on request. Pass it for a command that
        /// changes something.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this call (`suppressed`; without
        /// `--changelog` an exec writes none anyway, `routine`).
        #[arg(long)]
        no_changelog: bool,
        /// Accepted for scripts and ignored: the command asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "ARGV")]
        argv: Vec<String>,
    },

    /// Write one file into one running container
    /// (`homelab_docker_copy_in`: `docker cp` of bytes the command carries,
    /// through the node helper). NOT undoable: the file replaces whatever was
    /// at the path.
    ///
    /// The bytes come from `--from FILE` or `--stdin`, exactly one of them,
    /// at most 16 MiB; they are sent to the node as the call's own stream,
    /// never as a command argument. `service` is resolved to one running
    /// container, matched exactly (a project, service or container name,
    /// never a substring). A file already at `--path` needs `--overwrite`; a
    /// directory or a link is never replaced. The node reads the file back and
    /// hashes it, and a write it cannot read back is an error
    /// (`verify_failed`). `--reason` is recorded in the changelog when given.
    #[command(name = "docker-copy-in")]
    DockerCopyIn {
        /// Service name: resolved, exactly, to one running container.
        service: String,
        /// The path inside the container the file lands at (absolute).
        #[arg(long)]
        path: String,
        /// Read the file from this file. Not with --stdin.
        #[arg(long, value_name = "FILE", conflicts_with = "stdin")]
        from: Option<String>,
        /// Read the file from stdin. Not with --from.
        #[arg(long)]
        stdin: bool,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// The mode to give the file: three or four octal digits. Unnamed, a
        /// replaced file keeps its mode; a new file is 0644.
        #[arg(long)]
        mode: Option<String>,
        /// The owner to give the file, `uid:gid`, both decimal numbers.
        /// Unnamed, a replaced file keeps its owner; a new file is 0:0.
        #[arg(long)]
        owner: Option<String>,
        /// Replace a file that is already at the path.
        #[arg(long)]
        overwrite: bool,
        /// The sha256 the file must hash to, 64 lowercase hex; checked here,
        /// before anything is sent.
        #[arg(long)]
        sha256: Option<String>,
        /// Why; recorded in the changelog when given.
        #[arg(long)]
        reason: Option<String>,
        /// Record this copy in the changelog (with `--reason`), as it is by
        /// default.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,
        /// Write no changelog entry for this call.
        #[arg(long)]
        no_changelog: bool,
    },

    /// Run a one-shot command in a new container of one compose service
    /// (`homelab_compose_run`: `docker compose run --rm --no-deps -T --pull
    /// never`, no TTY, no stdin). NOT undoable; known secret values in the
    /// output are replaced (the count is `redactions`).
    ///
    /// `service` names the compose project, matched exactly (a project,
    /// service or container name, never a substring; a project with no
    /// container is found too); `compose_service` the service of it the
    /// command runs in, resolved by the node against the project's own
    /// compose config. The command is the argv after `--`, never a shell
    /// string. The container is the service as its definition renders it,
    /// which must pass the bind and capability checks `up` makes; the image
    /// is never pulled, and dependencies are not started. A non-zero exit is
    /// a result (`exit_code`), not an error; the run is killed at
    /// `--timeout-secs` (default 60) or once stdout and stderr together pass
    /// `--max-output-bytes` (default 1 MiB), and the node then removes the
    /// container (`container_left`: it could not). `--reason` is recorded in
    /// the changelog when given.
    #[command(name = "compose-run")]
    ComposeRun(ComposeRunArgs),

    /// Start a long-running job as a new detached container of one compose
    /// service and leave it (`homelab_job_start`: `docker compose run -d
    /// --no-deps -T --pull never`, no TTY, no stdin). NOT undoable.
    ///
    /// The job outlives this command: the call ends once the container has
    /// started, and the container is never removed automatically. Read its
    /// output with `hlctrl logs <container>` naming the `container` this
    /// prints. `service` names the compose project, matched exactly (a
    /// project, service or container name, never a substring; a project with
    /// no container is found too); `compose_service` the service of it the
    /// job runs in, resolved by the node against the project's own compose
    /// config. The command is the argv after `--`, never a shell string. The
    /// container is the service as its definition renders it, which must pass
    /// the bind and capability checks `up` makes; the image is never pulled,
    /// and dependencies are not started. A project may hold at most 16 job
    /// containers, running or not; past that the call is refused
    /// (`too_many_jobs`). `--reason` is recorded in the changelog when given.
    #[command(name = "job-start")]
    JobStart(JobStartArgs),

    /// List a project's jobs and what each one did (`homelab_job_status`:
    /// read-only).
    ///
    /// A job is a detached one-shot container `job-start` left behind, named
    /// `<project>-<service>-job-<16 hex>`. The listing is each job's state,
    /// exit code and the times it started and finished, as the node reports
    /// them. `service` names the compose project, matched exactly (a project,
    /// service or container name, never a substring; a project with no
    /// container is found too). Without `--job` every job of the project is
    /// listed; with it, the one with that id, and an id the project has no job
    /// for is an error. Read a job's output with `hlctrl logs <container>`
    /// naming its container; remove it with `hlctrl job-remove`.
    #[command(name = "job-status")]
    JobStatus(JobStatusArgs),

    /// Remove one job's container (`homelab_job_remove`:
    /// `docker.container_remove` kind `job`). NOT undoable: the container's
    /// logs and exit status go with it, so read them first with
    /// `hlctrl logs <container>`. The container's volumes are never removed.
    ///
    /// `service` names the compose project, matched exactly; `job_id` is the
    /// 16 hex `job-start` printed and is a lookup key into the project's own
    /// job containers, so an unknown id removes nothing. A job that is still
    /// running is refused unless `--stop` is given, which stops it with the
    /// node's own grace and removes it. `--reason` is recorded in the
    /// changelog when given.
    #[command(name = "job-remove")]
    JobRemove(JobRemoveArgs),

    /// File an infrastructure issue in the configured Gitea repository.
    ///
    /// The tool of the same name over MCP, with the same JSON answer: the
    /// issue (`created: true`, plus the `labels_created`), or the open issue
    /// that already has this title and these labels (`created: false`,
    /// `duplicate_of`) unless `--allow-duplicate`. Needs
    /// HOMELAB_MCP_GITEA_URL, HOMELAB_MCP_INFRA_ISSUE_REPO and
    /// HOMELAB_MCP_GITEA_TOKEN (or HOMELAB_MCP_GITEA_TOKEN_FILE). Missing
    /// labels (`node:<n>`, `service:<s>`) are created. The back-link is
    /// `--backlink-url` alone, or `--backlink-kind` with
    /// `--backlink-number` (and optionally `--backlink-repo`).
    #[command(name = "infra-issue-file")]
    InfraIssueFile {
        /// Title, 1-200 characters, no control character, no leading or
        /// trailing whitespace.
        #[arg(long)]
        title: String,
        /// Body (Markdown), 1 byte to 32 KiB.
        #[arg(long)]
        body: Option<String>,
        /// Read the body from this file (`-` for stdin).
        #[arg(long, value_name = "FILE")]
        body_file: Option<String>,
        /// Inventory node the issue concerns (exact name); labels the issue
        /// `node:<node>`.
        #[arg(long)]
        node: Option<String>,
        /// Compose service the issue concerns, 1-42 of [A-Za-z0-9_.-];
        /// labels the issue `service:<service>`.
        #[arg(long)]
        service: Option<String>,
        /// Back-link: `<gitea base>/<owner>/<repo>/issues/<n>` or
        /// `.../pulls/<n>`, exactly. Not with the other `--backlink-*`.
        #[arg(long)]
        backlink_url: Option<String>,
        /// Back-link: whether it is an issue or a pull request.
        #[arg(long, value_enum)]
        backlink_kind: Option<BacklinkKindArg>,
        /// Back-link: `owner/name` [default: the infra-issue repository].
        #[arg(long)]
        backlink_repo: Option<String>,
        /// Back-link: the issue or pull request number.
        #[arg(long)]
        backlink_number: Option<u64>,
        /// File even when an open issue with the same title and labels
        /// exists.
        #[arg(long)]
        allow_duplicate: bool,
    },

    /// Search the configured Gitea repository's issues (read-only).
    ///
    /// The tool of the same name over MCP, with the same JSON answer
    /// (`repo`, `issues`); pull requests are left out. Needs the same
    /// environment as `infra-issue-file`.
    #[command(name = "infra-issue-search")]
    InfraIssueSearch {
        /// Keywords, 1-256 characters (Gitea's issue search).
        #[arg(long)]
        query: String,
        /// Which issues: open, closed or all [default: open].
        #[arg(long, value_enum)]
        state: Option<IssueStateArg>,
        /// Results, 1 to 50 [default: 20].
        #[arg(long)]
        limit: Option<u32>,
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
    /// The 1Password resolver `secret-set` reads references with; `None`
    /// when no service-account token is configured. See
    /// [`op_resolver_for`].
    pub op_resolver: Option<Arc<OpResolver>>,
    /// The Gitea backend of `infra-issue-file` and `infra-issue-search`;
    /// `None` when it is not configured. See [`infra_issues_for`].
    pub infra_issues: Option<Arc<InfraIssues>>,
    /// The variables whose absence left `infra_issues` `None`, named in the
    /// `infra_issues_unavailable` error. Empty when unknown.
    pub infra_missing: Vec<&'static str>,
}

impl Env<'_> {
    /// Record a change in the changelog under `reason`
    /// ([`hlctrl_core::changelog::log_change`]): the state clone, with a
    /// guard of its own, because the CLI runs no concurrent pull. The
    /// outcome (`{"logged": ...}`); never fails the change. `mode` is the
    /// command's `--changelog` / `--no-changelog` ([`ChangelogFlags::mode`]).
    async fn log_as(
        &self,
        record: ChangeRecord<'_>,
        reason: Option<&str>,
        mode: EntryMode,
    ) -> Value {
        hlctrl_core::changelog::log_change(
            self.cfg,
            &GitRepo::new(&self.cfg.state_root),
            &tokio::sync::RwLock::new(()),
            record,
            reason,
            mode,
        )
        .await
    }
}

/// The infra-issue backend `cmd` needs: the one the environment configures
/// for `infra-issue-file` and `infra-issue-search`, and `None` for every
/// other command (so a misconfigured Gitea breaks nothing else) and for an
/// unconfigured or incompletely configured one, which those commands answer
/// with [`InfraError::Unavailable`].
///
/// # Errors
///
/// [`hlctrl_core::infra_issue::SetupError`] when a configured value is
/// invalid or the token's variables are unusable.
pub fn infra_issues_for(cmd: &NodeCmd) -> Result<InfraSetup> {
    if !matches!(
        cmd,
        NodeCmd::Runtime(RuntimeCmd::InfraIssueFile { .. } | RuntimeCmd::InfraIssueSearch { .. })
    ) {
        return Ok((None, Vec::new()));
    }
    match InfraIssues::from_env().context("invalid infra-issue configuration")? {
        Setup::Enabled(infra) => Ok((Some(Arc::new(infra)), Vec::new())),
        Setup::Disabled { missing } => Ok((None, missing)),
    }
}

/// [`infra_issues_for`]'s answer: the backend if configured, else the names
/// of the variables that are not set.
pub type InfraSetup = (Option<Arc<InfraIssues>>, Vec<&'static str>);

/// The configured infra-issue backend, or [`InfraError::Unavailable`] naming
/// the variables that are not set.
fn infra_backend<'a>(env: &'a Env<'_>) -> Result<&'a InfraIssues, InfraError> {
    env.infra_issues
        .as_deref()
        .ok_or_else(|| InfraError::Unavailable {
            missing: env.infra_missing.clone(),
        })
}

/// Who the CLI records as having filed an issue: `cli:<local user>`, or
/// `cli` when the user is unknown or not a plain name.
fn cli_identity() -> String {
    let user = std::env::var("USER")
        .ok()
        .or_else(|| std::env::var("LOGNAME").ok())
        .filter(|u| {
            !u.is_empty()
                && u.len() <= 64
                && u.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        });
    match user {
        Some(u) => format!("cli:{u}"),
        None => "cli".to_string(),
    }
}

/// The resolver `cmd` needs: the one the environment configures for
/// `secret-set` and `secret-check`, and `None` for every other command (so a misconfigured token
/// breaks nothing else).
///
/// # Errors
///
/// [`HlError::SecretBackendUnavailable`] when the token's variables are
/// unusable (set both ways, or an unreadable file).
pub fn op_resolver_for(cmd: &NodeCmd) -> Result<Option<Arc<OpResolver>>> {
    if !matches!(
        cmd,
        NodeCmd::Secrets(SecretsCmd::Set { .. } | SecretsCmd::Check { .. })
    ) {
        return Ok(None);
    }
    let resolver = OpResolver::from_env().map_err(|e| HlError::SecretBackendUnavailable {
        message: e.to_string(),
    })?;
    Ok(resolver.map(Arc::new))
}

/// Run `cmd` and print its result. With `-o json` a failure is printed too,
/// as [`error_json`], before it is returned (and the [`Failure`] says so).
///
/// # Errors
///
/// Whatever [`execute`] returns.
pub async fn run(cmd: NodeCmd, env: &Env<'_>, out: OutputFormat) -> Result<(), crate::Failure> {
    match execute(cmd, env, &confirm_on_terminal).await {
        Ok(value) => {
            emit(out, &value);
            Ok(())
        }
        Err(e) => {
            if matches!(out, OutputFormat::Json) {
                emit(out, &error_json(&e));
                return Err(crate::Failure::body_printed(e));
            }
            Err(e.into())
        }
    }
}

/// A failed command as JSON: an infra-issue failure's
/// [`InfraError::envelope`] (the tools' own, including `gitea` and
/// `infra_issues_unavailable`); the [`HlError`]'s [`envelope`] — the `error`
/// code and every structured field (a helper error's `kind`, `code` and
/// `data`, a denial's `rule`) — or, for a failure of this command's own (a
/// declined confirmation), `{"error": "cli", "message"}`.
pub fn error_json(e: &anyhow::Error) -> Value {
    if let Some(infra) = e.downcast_ref::<InfraError>() {
        return infra.envelope();
    }
    match e.downcast_ref::<HlError>() {
        Some(hl) => envelope(hl),
        None => json!({"error": "cli", "message": format!("{e:#}")}),
    }
}

/// The lines a terminal shows after an error whose body (an [`envelope`])
/// carries `hints`: its `hints_note`, then one `hint (<rule>): <text>`
/// line per hint naming the `hlctrl usage` section. Empty when it has none.
pub fn render_hints(body: &Value) -> String {
    let hints = body
        .get("hints")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    if hints.is_empty() {
        return String::new();
    }
    let field = |v: &Value, k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let mut out = format!("{}\n", field(body, "hints_note"));
    for h in hints {
        out.push_str(&format!(
            "hint ({}): {} (hlctrl usage --section {})\n",
            field(h, "rule"),
            field(h, "text"),
            field(h, "usage_section")
        ));
    }
    // The hint text can echo what a node reported: shown escaped.
    hlctrl_core::display_escape::escape_text(&out).into_owned()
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
        NodeCmd::Files(cmd) => execute_files(cmd, env).await,
        NodeCmd::FileTree(cmd) => execute_file_tree(cmd, env).await,
        NodeCmd::Secrets(cmd) => execute_secrets(cmd, env).await,
        NodeCmd::Storage(cmd) => execute_storage(cmd, env).await,
        NodeCmd::Datasets(cmd) => execute_datasets(cmd, env, confirm).await,
        NodeCmd::Runtime(cmd) => execute_runtime(cmd, env).await,
        NodeCmd::K3s(cmd) => Ok(Box::pin(crate::k3s_cmds::execute(cmd, env)).await?),
    }
}

/// [`execute`] for the sanoid, file-edit, file-write and file-attrs commands.
async fn execute_files(cmd: FilesCmd, env: &Env<'_>) -> Result<Value> {
    match cmd {
        FilesCmd::FileEdit {
            addr,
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
            changelog,
            no_changelog,
        } => {
            let selector = change::file_selector(path, target.map(FileTarget::from))?;
            // Exactly one of edits or content, decided before any file or
            // stdin is read (`-` for both would consume stdin twice).
            // The rule is `change::file_edit`'s, so the refusal is the MCP
            // tool's; only presence is passed, nothing is read.
            change::file_edit(
                edits_file.as_ref().map(|_| Vec::new()),
                (content.is_some() || content_file.is_some()).then(String::new),
            )?;
            let content = text_arg("content", content, content_file)?;
            let edits = edits_file.as_deref().map(read_edits).transpose()?;
            let edit = change::file_edit(edits, content)?;
            let attrs = AttrRequest::parse(owner.as_deref(), group.as_deref(), mode.as_deref())?;
            let resolved = file_selected(env, &file_address(&addr, &node)?, &selector).await?;
            let entry = node_entry(env, &resolved)?;
            let holder = write_holder(HolderTool::Cli, "file.edit", reason.as_deref());
            let standards = crate::load_standards(env.cfg)?;
            let file_rules = crate::load_file_rules(env.cfg)?;
            let changed = change::edit_file(
                env.runner.as_ref(),
                entry,
                &resolved,
                &read_sha256,
                &edit,
                &attrs,
                holder,
                // The CLI is the admin at a terminal: nothing to ask, and the
                // compose standards are warnings.
                hlctrl_core::approval_gate::ADMIN
                    .with_standards(standards.as_ref())
                    .with_file_rules(file_rules.as_ref()),
            )
            .await?;
            warn_standards(&resolved.path, changed.standards.as_ref());
            warn_rule_notices(&changed.rule_notices);
            let changelog = log_file_change(
                env,
                "file.edit",
                &resolved,
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
            )
            .await;
            Ok(changed.to_edit_value(changelog))
        }

        FilesCmd::FileWrite {
            addr,
            node,
            path,
            content,
            content_file,
            read_sha256,
            owner,
            group,
            mode,
            reason,
            changelog,
            no_changelog,
        } => {
            let content = text_arg("content", content, content_file)?
                .ok_or_else(|| anyhow!("supply --content or --content-file"))?;
            let attrs = AttrRequest::parse(owner.as_deref(), group.as_deref(), mode.as_deref())?;
            let resolved = file_target(env, &file_address(&addr, &node)?, &path).await?;
            let entry = node_entry(env, &resolved)?;
            let holder = write_holder(HolderTool::Cli, "file.write", reason.as_deref());
            let standards = crate::load_standards(env.cfg)?;
            let file_rules = crate::load_file_rules(env.cfg)?;
            let changed = change::write_whole(
                env.runner.as_ref(),
                entry,
                &resolved,
                read_sha256.as_deref(),
                &content,
                &attrs,
                holder,
                hlctrl_core::approval_gate::ADMIN
                    .with_standards(standards.as_ref())
                    .with_file_rules(file_rules.as_ref()),
                hlctrl_core::files::apply::MissingParents::Create,
            )
            .await?;
            warn_standards(&resolved.path, changed.standards.as_ref());
            warn_rule_notices(&changed.rule_notices);
            let changelog = log_file_change(
                env,
                "file.write",
                &resolved,
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
            )
            .await;
            Ok(changed.to_value(changelog))
        }

        FilesCmd::FileAttrs {
            addr,
            node,
            path,
            owner,
            group,
            mode,
            reason,
            changelog,
            no_changelog,
        } => {
            let attrs = AttrRequest::parse(owner.as_deref(), group.as_deref(), mode.as_deref())?;
            change::require_attrs(&attrs)?;
            let resolved = file_target(env, &file_address(&addr, &node)?, &path).await?;
            let changed = change::change_attrs(env.runner.as_ref(), &resolved, &attrs).await?;
            let changelog = log_file_change(
                env,
                "file.attrs",
                &resolved,
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
            )
            .await;
            Ok(changed.to_value(changelog))
        }

        FilesCmd::Sanoid(cmd) => sanoid_command(cmd, env).await,
    }
}

/// `--preflight` for `file-remove` and `dir-remove`: what the removal would
/// do, from the reads it would do first. Nothing is locked, snapshotted or
/// logged, and nothing is removed. A refusal the removal itself would answer
/// with is reported as `would_refuse`; anything else is the command's error.
async fn remove_preflight(
    env: &Env<'_>,
    address: &FileAddress,
    node: &Option<String>,
    path: &str,
    kind: hlctrl_core::files::model::EntryKind,
    recursive: bool,
) -> Result<Value> {
    let pre = match file_target(env, address, path).await {
        Ok(resolved) => {
            file_remove::preflight(env.runner.as_ref(), &resolved, kind, recursive).await?
        }
        Err(e) => match e.downcast_ref::<HlError>() {
            Some(hl) if file_remove::removal_refusal(hl).is_some() => {
                file_remove::Preflight::refused(node.as_deref(), path, kind, hl)
            }
            _ => return Err(e),
        },
    };
    let mut body = serde_json::to_value(&pre)?;
    if let Some(node) = pre.node.as_deref().filter(|_| pre.exists) {
        let admin = hlctrl_core::kube::Scope::Admin;
        let (runner, paths) = (env.runner.as_ref(), [pre.path.as_str()]);
        hlctrl_core::kube::note_path_users(
            runner, env.inv, env.cfg, &admin, node, &paths, &mut body,
        )
        .await;
    }
    Ok(body)
}

/// [`execute`] for the file removal, rename, directory and compose-baseline commands.
async fn execute_file_tree(cmd: FileTreeCmd, env: &Env<'_>) -> Result<Value> {
    match cmd {
        FileTreeCmd::FileRemove {
            addr,
            node,
            path,
            read_sha256,
            reason,
            changelog,
            no_changelog,
            preflight,
            yes: _,
        } => {
            let expect = file_remove::remove_expectation(read_sha256.as_deref())?;
            let address = file_address(&addr, &node)?;
            if preflight {
                return remove_preflight(
                    env,
                    &address,
                    &node,
                    &path,
                    hlctrl_core::files::model::EntryKind::File,
                    false,
                )
                .await;
            }
            let resolved = file_target(env, &address, &path).await?;
            let entry = env
                .inv
                .get(&resolved.node)
                .ok_or_else(|| anyhow!("node {} left the inventory", resolved.node))?;
            let holder = write_holder(HolderTool::Cli, "file.remove", reason.as_deref());
            let change =
                file_remove::remove_file(env.runner.as_ref(), entry, &resolved, expect, holder)
                    .await?;
            let changelog = log_file_change(
                env,
                "file.remove",
                &resolved,
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
            )
            .await;
            let mut body = change_value(&resolved.node, json!({"path": resolved.path}), &change);
            body["changelog"] = changelog;
            Ok(body)
        }

        FileTreeCmd::DirCreate {
            addr,
            node,
            path,
            owner,
            group,
            mode,
            reason,
            changelog,
            no_changelog,
        } => {
            let attrs = AttrRequest::parse(owner.as_deref(), group.as_deref(), mode.as_deref())?;
            let resolved = file_target(env, &file_address(&addr, &node)?, &path).await?;
            let entry = env
                .inv
                .get(&resolved.node)
                .ok_or_else(|| anyhow!("node {} left the inventory", resolved.node))?;
            let holder = write_holder(HolderTool::Cli, "dir.create", reason.as_deref());
            let (change, created) =
                file_remove::create_dir(env.runner.as_ref(), entry, &resolved, &attrs, holder)
                    .await?;
            // A directory that was already there changed nothing: no entry.
            let changelog = if created {
                log_file_change(
                    env,
                    "dir.create",
                    &resolved,
                    reason.as_deref(),
                    EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                )
                .await
            } else {
                Value::Null
            };
            let mut body = change_value(
                &resolved.node,
                json!({"path": resolved.path, "created": created}),
                &change,
            );
            body["changelog"] = changelog;
            Ok(body)
        }

        FileTreeCmd::DirRemove {
            addr,
            node,
            path,
            recursive,
            reason,
            changelog,
            no_changelog,
            preflight,
            yes: _,
        } => {
            let address = file_address(&addr, &node)?;
            if preflight {
                return remove_preflight(
                    env,
                    &address,
                    &node,
                    &path,
                    hlctrl_core::files::model::EntryKind::Dir,
                    recursive,
                )
                .await;
            }
            let resolved = file_target(env, &address, &path).await?;
            let entry = env
                .inv
                .get(&resolved.node)
                .ok_or_else(|| anyhow!("node {} left the inventory", resolved.node))?;
            let op = if recursive {
                "dir.remove_tree"
            } else {
                "dir.remove"
            };
            let holder = write_holder(HolderTool::Cli, op, reason.as_deref());
            let (change, extra) = if recursive {
                let (change, size) =
                    file_remove::remove_dir_tree(env.runner.as_ref(), entry, &resolved, holder)
                        .await?;
                (
                    change,
                    json!({"path": resolved.path, "entries": size.entries, "bytes": size.bytes}),
                )
            } else {
                let change =
                    file_remove::remove_dir(env.runner.as_ref(), entry, &resolved, holder).await?;
                (change, json!({"path": resolved.path}))
            };
            let changelog = log_file_change(
                env,
                op,
                &resolved,
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
            )
            .await;
            let mut body = change_value(&resolved.node, extra, &change);
            body["changelog"] = changelog;
            Ok(body)
        }

        FileTreeCmd::FileRename {
            addr,
            node,
            from,
            to,
            reason,
            changelog,
            no_changelog,
        } => {
            let address = file_address(&addr, &node)?;
            let from = file_target(env, &address, &from).await?;
            // The destination resolves on the node the source did.
            let address = match address {
                FileAddress::Service { service, .. } => FileAddress::Service {
                    service,
                    node: Some(from.node.clone()),
                },
                fixed @ (FileAddress::Root { .. } | FileAddress::Absolute { .. }) => fixed,
            };
            let to = file_target(env, &address, &to).await?;
            let entry = env
                .inv
                .get(&from.node)
                .ok_or_else(|| anyhow!("node {} left the inventory", from.node))?;
            let holder = write_holder(HolderTool::Cli, "file.rename", reason.as_deref());
            let change =
                file_remove::rename_file(env.runner.as_ref(), entry, &from, &to, holder).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "files",
                        op: "file.rename",
                        node: &from.node,
                        subject: &format!("{} -> {}", from.path, to.path),
                    },
                    reason.as_deref(),
                    EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                )
                .await;
            let mut body = change_value(
                &from.node,
                json!({"from": from.path, "to": to.path}),
                &change,
            );
            body["changelog"] = changelog;
            Ok(body)
        }

        FileTreeCmd::ComposeBaseline { service, node } => {
            let m = resolve_target(
                which_with(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    &service,
                    node.as_deref(),
                    NameMatch::Fuzzy,
                )
                .await?
                .matches,
                node.as_deref(),
            )?;
            let project = node_ops::oneshot_project(&m)?;
            let entry = env.inv.get(&m.node).ok_or_else(|| HlError::UnknownNode {
                node: m.node.clone(),
            })?;
            let view = hlctrl_core::compose_baseline::baseline(
                env.runner.as_ref(),
                &entry.ssh_host,
                &env.cfg.deploy_user,
                &project,
                crate::CLI_CALLER.role_for([&project]),
            )
            .await?;
            let mut body = serde_json::to_value(view).unwrap_or_else(|_| json!({}));
            body["node"] = json!(m.node);
            body["project"] = json!(m.project);
            Ok(body)
        }

        FileTreeCmd::ComposeBaselineSet(BaselineScopeArgs {
            service,
            compose_service,
            node,
            reason,
            log,
        }) => {
            let name = compose_service.as_deref().unwrap_or(&service);
            let compose_service = ServiceName::parse(name).map_err(|e| HlError::InvalidInput {
                message: format!("compose service {name:?}: {e}"),
            })?;
            baseline_change(
                env,
                &service,
                node.as_deref(),
                reason.as_deref(),
                log.mode(),
                BaselineChangeCmd::Set(compose_service),
            )
            .await
        }

        FileTreeCmd::ComposeBaselineAdd(BaselineItemArgs { scope, item }) => {
            let item = hlctrl_core::compose_baseline::parse_item_text(&item)?;
            let svc = hlctrl_core::compose_baseline::item_scope(
                &scope.service,
                scope.compose_service.as_deref(),
                &item,
            )?;
            baseline_change(
                env,
                &scope.service,
                scope.node.as_deref(),
                scope.reason.as_deref(),
                scope.log.mode(),
                BaselineChangeCmd::Add(svc, item),
            )
            .await
        }

        FileTreeCmd::ComposeBaselineRemove(BaselineRemoveArgs { scope, item }) => {
            baseline_remove(env, scope, item).await
        }
    }
}

/// [`execute`] for the docker-secret commands.
async fn execute_secrets(cmd: SecretsCmd, env: &Env<'_>) -> Result<Value> {
    match cmd {
        SecretsCmd::List { service, node } => {
            let listed = secret_list(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                crate::CLI_CALLER,
                &service,
                node.as_deref(),
            )
            .await?;
            Ok(serde_json::to_value(listed).unwrap_or_else(|_| json!({})))
        }

        SecretsCmd::Check {
            op_ref,
            key,
            transform,
        } => {
            let op_ref = OpRef::parse(&op_ref)?;
            let key = env_key_arg(key.as_deref())?;
            let resolver =
                env.op_resolver
                    .as_ref()
                    .ok_or_else(|| HlError::SecretBackendUnavailable {
                        message: "no 1Password service-account token is configured".to_string(),
                    })?;
            let checked = secret_check(
                resolver.as_ref(),
                &op_ref,
                key.as_ref(),
                transform.map_or(SecretTransform::None, SecretTransform::from),
            )
            .await?;
            Ok(serde_json::to_value(checked).unwrap_or_else(|_| json!({})))
        }

        SecretsCmd::Set {
            service,
            node,
            name,
            op_ref,
            key,
            transform,
            owner,
            group,
            reason,
            changelog,
            no_changelog,
            yes: _,
        } => {
            let op_ref = OpRef::parse(&op_ref)?;
            let attrs = AttrRequest::parse(owner.as_deref(), group.as_deref(), None)?;
            let key = key
                .as_deref()
                .map(|k| EnvKey::parse(k).map_err(HlError::from))
                .transpose()?;
            validate_secret_set_target(&name, key.as_ref())?;
            check_secret_name(&name)?;
            // The backend is checked before a node is touched or the
            // operator is asked anything.
            let resolver =
                env.op_resolver
                    .as_ref()
                    .ok_or_else(|| HlError::SecretBackendUnavailable {
                        message: "no 1Password service-account token is configured".to_string(),
                    })?;
            let matched = resolve_target(
                which(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    &service,
                    node.as_deref(),
                )
                .await?
                .matches,
                node.as_deref(),
            )?;
            let req = SecretWrite {
                name: &name,
                key: key.as_ref(),
                op_ref: &op_ref,
                resolver: resolver.as_ref(),
                transform: transform.map_or(SecretTransform::None, SecretTransform::from),
                owner: attrs.owner.as_ref(),
                group: attrs.group.as_ref(),
                holder: write_holder(HolderTool::Cli, "secret.set", reason.as_deref()),
            };
            let written = secret_set_matched(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                crate::CLI_CALLER,
                matched,
                req,
            )
            .await?;
            // The changelog records that a secret (or one env-file key) was
            // set, never which reference it came from or what it contained.
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "files",
                        op: "secret.set",
                        node: &written.result.node,
                        subject: &written.changelog_subject(),
                    },
                    reason.as_deref(),
                    EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                )
                .await;
            Ok(written.to_value(changelog))
        }

        SecretsCmd::Generate(SecretGenerateArgs {
            service,
            node,
            name,
            key,
            bytes,
            alphabet,
            replace,
            reason,
            changelog,
            no_changelog,
            yes: _,
        }) => {
            let key = env_key_arg(key.as_deref())?;
            let target = SecretTarget {
                name: &name,
                key: key.as_ref(),
            };
            target.check()?;
            let bytes = secret_bytes(bytes)?;
            let matched = resolve_target(
                which(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    &service,
                    node.as_deref(),
                )
                .await?
                .matches,
                node.as_deref(),
            )?;
            let req = GenerateRequest {
                target,
                bytes,
                alphabet: alphabet.map_or(SecretAlphabet::Hex, SecretAlphabet::from),
                replace,
                holder: write_holder(HolderTool::Cli, "secret.generate", reason.as_deref()),
            };
            let written = secret_generate_matched(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                crate::CLI_CALLER,
                matched,
                req,
            )
            .await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "files",
                        op: "secret.generate",
                        node: &written.result.node,
                        subject: &written.changelog_subject(),
                    },
                    reason.as_deref(),
                    EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                )
                .await;
            Ok(written.to_value(changelog))
        }

        SecretsCmd::Wire(SecretWireArgs {
            service,
            node,
            compose_service,
            file,
            env_file,
            file_var,
            name,
            reason,
            changelog,
            no_changelog,
            yes: _,
        }) => {
            let wiring = Wiring::parse(env_file.as_deref(), file_var.as_deref(), name.as_deref())?;
            let matched = resolve_target(
                which(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    &service,
                    node.as_deref(),
                )
                .await?
                .matches,
                node.as_deref(),
            )?;
            let req = WireRequest {
                wiring: &wiring,
                compose_service: compose_service.as_deref(),
                file: file.as_deref(),
                holder: write_holder(HolderTool::Cli, "secret.wire", reason.as_deref()),
            };
            let standards = crate::load_standards(env.cfg)?;
            let file_rules = crate::load_file_rules(env.cfg)?;
            let wired = secret_wire_matched(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                crate::CLI_CALLER,
                matched,
                req,
                hlctrl_core::approval_gate::ADMIN
                    .with_standards(standards.as_ref())
                    .with_file_rules(file_rules.as_ref()),
            )
            .await?;
            warn_standards(
                &wired.resolved.path,
                wired.change.as_ref().and_then(|c| c.standards.as_ref()),
            );
            let changelog = match wired.change {
                Some(_) => {
                    env.log_as(
                        ChangeRecord {
                            area: "files",
                            op: "secret.wire",
                            node: &wired.resolved.node,
                            subject: &wired.changelog_subject(),
                        },
                        reason.as_deref(),
                        EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                    )
                    .await
                }
                None => Value::Null,
            };
            Ok(wired.to_value(changelog))
        }

        SecretsCmd::Delete(SecretDeleteArgs {
            service,
            node,
            name,
            key,
            preflight,
            reason,
            changelog,
            no_changelog,
            yes: _,
        }) => {
            let key = env_key_arg(key.as_deref())?;
            check_delete_target(&name, key.as_ref())?;
            let matched = resolve_target(
                which(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    &service,
                    node.as_deref(),
                )
                .await?
                .matches,
                node.as_deref(),
            )?;
            if preflight {
                let pre = secret_delete_preflight(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    crate::CLI_CALLER,
                    matched,
                    &name,
                    key.as_ref(),
                )
                .await?;
                return Ok(serde_json::to_value(pre).expect("a preflight is plain data"));
            }
            let req = DeleteRequest {
                name: &name,
                key: key.as_ref(),
                holder: write_holder(HolderTool::Cli, "secret.delete", reason.as_deref()),
            };
            let deleted = secret_delete_matched(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                crate::CLI_CALLER,
                matched,
                req,
            )
            .await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "files",
                        op: "secret.delete",
                        node: &deleted.result.node,
                        subject: &deleted.changelog_subject(),
                    },
                    reason.as_deref(),
                    EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                )
                .await;
            Ok(deleted.to_value(changelog))
        }

        SecretsCmd::Copy(SecretCopyArgs {
            from_service,
            to_service,
            node,
            from_name,
            from_key,
            to_name,
            to_key,
            replace,
            reason,
            changelog,
            no_changelog,
            yes: _,
        }) => {
            let from_key = env_key_arg(from_key.as_deref())?;
            let to_key = env_key_arg(to_key.as_deref())?;
            let from = SecretTarget {
                name: &from_name,
                key: from_key.as_ref(),
            };
            let to = SecretTarget {
                name: &to_name,
                key: to_key.as_ref(),
            };
            from.check()?;
            to.check()?;
            check_copy_shape(&from, &to)?;
            let mut matched = Vec::with_capacity(2);
            for service in [&from_service, &to_service] {
                matched.push(resolve_target(
                    which(
                        env.runner.as_ref(),
                        env.inv,
                        env.cfg,
                        service,
                        node.as_deref(),
                    )
                    .await?
                    .matches,
                    node.as_deref(),
                )?);
            }
            let to_matched = matched.pop().expect("two services");
            let from_matched = matched.pop().expect("two services");
            let req = CopyRequest {
                from,
                to,
                replace,
                holder: write_holder(HolderTool::Cli, "secret.copy", reason.as_deref()),
            };
            let written = secret_copy_matched(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                crate::CLI_CALLER,
                from_matched,
                to_matched,
                req,
            )
            .await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "files",
                        op: "secret.copy",
                        node: &written.result.node,
                        subject: &written.changelog_subject(),
                    },
                    reason.as_deref(),
                    EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                )
                .await;
            Ok(written.to_value(changelog))
        }
    }
}

/// [`execute`] for the snapshot-list, snapshot-create and dataset-diff commands.
async fn execute_storage(cmd: StorageCmd, env: &Env<'_>) -> Result<Value> {
    match cmd {
        StorageCmd::SnapshotList {
            dataset,
            node,
            recursive,
        } if btrfs_target::is_btrfs_name(&dataset) => {
            if recursive {
                return Err(invalid(
                    "--recursive is ZFS-only: a btrfs subvolume's snapshots are the ones in its \
                     own `.snapshots` directory",
                ));
            }
            let path = SubvolumePath::parse(&dataset)?;
            let (mgr, node) =
                btrfs_node_target(env, node.as_deref(), Capability::Snapshots).await?;
            let listing = mgr.list_snapshots(&path).await?;
            Ok(with_node(&node, &listing))
        }

        StorageCmd::SnapshotList {
            dataset,
            node,
            recursive,
        } => {
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            let (name, mgr, node) = dataset_target(
                env,
                &dataset.to_string(),
                node.as_deref(),
                Capability::Snapshots,
            )
            .await?;
            let listing = mgr
                .list_snapshots_with_holds(&name, recursive, |_| true)
                .await?;
            Ok(with_node(&node, &listing))
        }

        StorageCmd::DatasetDiff {
            dataset,
            from,
            to,
            node,
            limit,
        } => {
            zfs_only(env, &dataset, node.as_deref(), Capability::Diff)?;
            let req = DiffRequest::parse(&dataset, &from, &to, limit)?;
            let (name, mgr, node) = dataset_target(
                env,
                &req.dataset.to_string(),
                node.as_deref(),
                Capability::Diff,
            )
            .await?;
            let diff = mgr.dataset_diff(&name, &req).await?;
            Ok(with_node(&node, &diff))
        }

        StorageCmd::SnapshotCreate {
            dataset,
            slug,
            hold,
            ttl,
            snapshot,
            node,
            reason,
            log,
        } if dataset.as_deref().is_some_and(btrfs_target::is_btrfs_name)
            || snapshot.as_deref().is_some_and(btrfs_target::is_btrfs_name) =>
        {
            btrfs_target::refuse_zfs_snapshot_extras(
                hold.as_deref(),
                ttl.as_deref(),
                snapshot.as_deref(),
            )?;
            let (Some(dataset), Some(slug)) = (dataset, slug) else {
                return Err(invalid(
                    "a dataset and --slug are required to take a snapshot",
                ));
            };
            let path = SubvolumePath::parse(&dataset)?;
            let slug = zfs_mutate::parse_slug(&slug)?;
            let (mgr, node) =
                btrfs_node_target(env, node.as_deref(), Capability::Snapshots).await?;
            let taken = mgr.create_snapshot(&path, &slug).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "btrfs",
                        op: "snapshot.create",
                        node: &node,
                        subject: &taken,
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            Ok(json!({
                "node": node,
                "backend": "btrfs",
                "dataset": path.to_string(),
                "snapshot": taken,
                "changelog": changelog,
            }))
        }

        StorageCmd::SnapshotCreate {
            dataset,
            slug,
            hold,
            ttl,
            snapshot,
            node,
            reason,
            log,
        } => {
            let req = zfs_mutate::SnapshotCreateRequest::parse(
                dataset.as_deref(),
                slug.as_deref(),
                hold.as_deref(),
                ttl.as_deref(),
                snapshot.as_deref(),
            )?;
            let op = req.op();
            let (subject, mut body, node) = match req {
                zfs_mutate::SnapshotCreateRequest::Create {
                    dataset,
                    slug,
                    hold,
                    ttl,
                } => {
                    let (name, mgr, node) = dataset_target(
                        env,
                        &dataset.to_string(),
                        node.as_deref(),
                        Capability::Snapshots,
                    )
                    .await?;
                    let out = match mgr
                        .create_snapshot(&Dataset::from(name), &slug, hold.as_ref(), ttl.as_ref())
                        .await
                    {
                        Ok(out) => out,
                        Err(e) => {
                            // Taken but not held: the snapshot exists, so it
                            // is recorded, and the hold's error is returned.
                            let Some(s) = zfs_mutate::unheld_snapshot(&e, &dataset) else {
                                return Err(e.into());
                            };
                            let changelog = env
                                .log_as(
                                    ChangeRecord {
                                        area: "zfs",
                                        op,
                                        node: &node,
                                        subject: &s.to_string(),
                                    },
                                    reason.as_deref(),
                                    log.mode(),
                                )
                                .await;
                            return Err(zfs_mutate::with_changelog(e, changelog).into());
                        }
                    };
                    let mut body = with_node(&node, &out);
                    if let Some(ttl) = &ttl {
                        body["ttl"] = json!(ttl.as_str());
                    }
                    let subject = match &hold {
                        Some(tag) => {
                            body["hold"] = json!(tag.as_str());
                            zfs_mutate::hold_subject(&out.snapshot, tag)
                        }
                        None => out.snapshot.to_string(),
                    };
                    (subject, body, node)
                }
                zfs_mutate::SnapshotCreateRequest::Hold { snapshot, tag } => {
                    let (_, mgr, node) = dataset_target(
                        env,
                        &snapshot.dataset().to_string(),
                        node.as_deref(),
                        Capability::Snapshots,
                    )
                    .await?;
                    let held = mgr.hold_snapshot(&snapshot, &tag).await?;
                    let body = json!({
                        "node": node,
                        "snapshot": held.to_string(),
                        "hold": tag.as_str(),
                    });
                    (zfs_mutate::hold_subject(&held, &tag), body, node)
                }
            };
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "zfs",
                        op,
                        node: &node,
                        subject: &subject,
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            body["changelog"] = changelog;
            Ok(body)
        }
    }
}

/// [`execute`] for the dataset commands and a snapshot's removal.
async fn execute_datasets(
    cmd: DatasetCmd,
    env: &Env<'_>,
    confirm: &dyn Fn(&str) -> Result<()>,
) -> Result<Value> {
    match cmd {
        DatasetCmd::DatasetCreate {
            dataset,
            node,
            mountpoint,
            owner,
            group,
            mode,
            props,
            reason,
            log,
        } if btrfs_target::is_btrfs_name(&dataset) => {
            for (arg, given) in [
                ("--mountpoint", mountpoint.is_some()),
                ("--owner", owner.is_some()),
                ("--group", group.is_some()),
                ("--mode", mode.is_some()),
                ("--prop", !props.is_empty()),
            ] {
                if given {
                    return Err(invalid(format!(
                        "{arg} is ZFS-only: a btrfs subvolume is created where its path is, owned \
                         by root, with no properties"
                    )));
                }
            }
            let path = SubvolumePath::parse(&dataset)?;
            let (mgr, node) = btrfs_node_target(env, node.as_deref(), Capability::Datasets).await?;
            let out = mgr.create_subvolume(&path).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "btrfs",
                        op: "dataset.create",
                        node: &node,
                        subject: &path.to_string(),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            let mut body = with_node(&node, &out);
            body["changelog"] = changelog;
            Ok(body)
        }

        DatasetCmd::DatasetCreate {
            dataset,
            node,
            mountpoint,
            owner,
            group,
            mode,
            props,
            reason,
            log,
        } => {
            let props = parse_props(&props)?;
            let req = zfs_mutate::CreateRequest::parse(
                &dataset,
                mountpoint.as_deref(),
                owner.as_deref(),
                group.as_deref(),
                mode.as_deref(),
                &props,
                crate::CLI_CALLER,
            )?;
            let (_, mgr, node) = dataset_target(
                env,
                &req.dataset.to_string(),
                node.as_deref(),
                Capability::Datasets,
            )
            .await?;
            let out = mgr.create_dataset(&req).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "zfs",
                        op: "dataset.create",
                        node: &node,
                        subject: &req.dataset.to_string(),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            let mut body = with_node(&node, &out);
            body["changelog"] = changelog;
            Ok(body)
        }

        DatasetCmd::DatasetSet {
            dataset,
            prop,
            value,
            node,
            reason,
            log,
            yes: _,
        } => {
            zfs_only(env, &dataset, node.as_deref(), Capability::Properties)?;
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            let (prop, parsed) = zfs_mutate::parse_set(&prop, &value, crate::CLI_CALLER.kind())?;
            let (_, mgr, node) = dataset_target(
                env,
                &dataset.to_string(),
                node.as_deref(),
                Capability::Properties,
            )
            .await?;
            let out = mgr.set_property(&dataset, prop, parsed).await?;
            // The raw value the caller gave, as the tool records it.
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "zfs",
                        op: "dataset.set",
                        node: &node,
                        subject: &format!("{dataset} {}={value}", out.prop),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            let mut body = with_node(&node, &out);
            body["changelog"] = changelog;
            Ok(body)
        }

        DatasetCmd::DatasetInherit {
            dataset,
            prop,
            node,
            reason,
            log,
            yes: _,
        } => {
            zfs_only(env, &dataset, node.as_deref(), Capability::Properties)?;
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            let prop = zfs_mutate::parse_prop(&prop, crate::CLI_CALLER.kind())?;
            let (_, mgr, node) = dataset_target(
                env,
                &dataset.to_string(),
                node.as_deref(),
                Capability::Properties,
            )
            .await?;
            let out = mgr.inherit_property(&dataset, prop).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "zfs",
                        op: "dataset.inherit",
                        node: &node,
                        subject: &format!("{dataset} {}", out.prop),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            let mut body = with_node(&node, &out);
            body["changelog"] = changelog;
            Ok(body)
        }

        DatasetCmd::DatasetShare {
            dataset,
            node,
            reason,
            log,
        } => {
            zfs_only(env, &dataset, node.as_deref(), Capability::Share)?;
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            let (_, mgr, node) = dataset_target(
                env,
                &dataset.to_string(),
                node.as_deref(),
                Capability::Share,
            )
            .await?;
            let out = mgr.share_dataset(&dataset).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "zfs",
                        op: "dataset.share",
                        node: &node,
                        subject: &dataset.to_string(),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            let mut body = with_node(&node, &out);
            body["changelog"] = changelog;
            Ok(body)
        }

        DatasetCmd::DatasetRollback {
            snapshot,
            node,
            destroy_later,
            reason,
            log,
            yes,
        } => {
            zfs_only(env, &snapshot, node.as_deref(), Capability::Rollback)?;
            let snapshot = zfs_mutate::parse_snapshot(&snapshot)?;
            let (_, mgr, node) = dataset_target(
                env,
                &snapshot.dataset().to_string(),
                node.as_deref(),
                Capability::Rollback,
            )
            .await?;
            // Said before the question: pods go on over the older data.
            let mut k3s = json!({});
            hlctrl_core::kube::note_dataset_users(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                &hlctrl_core::kube::Scope::Admin,
                &node,
                &snapshot.dataset().clone().into(),
                &mut k3s,
            )
            .await;
            for l in hlctrl_core::kube::path_users_lines(&k3s) {
                eprintln!("{}", hlctrl_core::display_escape::escape_line(&l));
            }
            confirmed(yes, &snapshot.to_string(), confirm)?;
            let out = mgr.rollback_to(&snapshot, destroy_later).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "zfs",
                        op: "dataset.rollback",
                        node: &node,
                        subject: &snapshot.to_string(),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            let mut body = with_node(&node, &out);
            if let (Some(b), Some(k)) = (body.as_object_mut(), k3s.as_object()) {
                b.extend(k.clone());
            }
            body["changelog"] = changelog;
            Ok(body)
        }

        DatasetCmd::SnapshotDestroy {
            snapshot,
            release_hold: Some(_),
            ..
        } if btrfs_target::is_btrfs_name(&snapshot) => Err(invalid(
            "--release-hold is ZFS-only: btrfs has no user holds",
        )),

        DatasetCmd::SnapshotDestroy {
            snapshot,
            release_hold: None,
            node,
            reason,
            log,
            yes,
        } if btrfs_target::is_btrfs_name(&snapshot) => {
            let snapshot = BtrfsSnapshotPath::parse(&snapshot)?;
            let (mgr, node) =
                btrfs_node_target(env, node.as_deref(), Capability::Snapshots).await?;
            confirmed(yes, &snapshot.to_string(), confirm)?;
            let (subvolume_id, exists) = mgr.destroy_snapshot_and_verify(&snapshot).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "btrfs",
                        op: "snapshot.destroy",
                        node: &node,
                        subject: &snapshot.to_string(),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            Ok(json!({
                "node": node,
                "backend": "btrfs",
                "snapshot": snapshot.to_string(),
                "subvolume_id": subvolume_id,
                "destroyed": true,
                "exists": exists.to_value(),
                "changelog": changelog,
            }))
        }

        DatasetCmd::SnapshotDestroy {
            snapshot,
            release_hold: Some(tag),
            node,
            reason,
            log,
            yes,
        } => {
            let snapshot = zfs_mutate::parse_snapshot(&snapshot)?;
            let tag = zfs_mutate::parse_hold_tag(&tag)?;
            let (_, mgr, node) = dataset_target(
                env,
                &snapshot.dataset().to_string(),
                node.as_deref(),
                Capability::Snapshots,
            )
            .await?;
            confirmed(yes, &snapshot.to_string(), confirm)?;
            let released = mgr.release_hold(&snapshot, &tag).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "zfs",
                        op: "snapshot.release",
                        node: &node,
                        subject: &zfs_mutate::hold_subject(&released, &tag),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            Ok(json!({
                "node": node,
                "snapshot": released.to_string(),
                "hold": tag.as_str(),
                "released": true,
                "changelog": changelog,
            }))
        }

        DatasetCmd::SnapshotDestroy {
            snapshot,
            release_hold: None,
            node,
            reason,
            log,
            yes,
        } => {
            let snapshot = zfs_mutate::parse_snapshot(&snapshot)?;
            let (_, mgr, node) = dataset_target(
                env,
                &snapshot.dataset().to_string(),
                node.as_deref(),
                Capability::Snapshots,
            )
            .await?;
            confirmed(yes, &snapshot.to_string(), confirm)?;
            let exists = mgr.destroy_snapshot_and_verify(&snapshot).await?;
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "zfs",
                        op: "snapshot.destroy",
                        node: &node,
                        subject: &snapshot.to_string(),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            Ok(json!({
                "node": node,
                "snapshot": snapshot.to_string(),
                "destroyed": true,
                "exists": exists.to_value(),
                "changelog": changelog,
            }))
        }
    }
}

/// [`execute`] for the container, docker image, compose one-shot, infra-issue and
/// lock commands.
async fn execute_runtime(cmd: RuntimeCmd, env: &Env<'_>) -> Result<Value> {
    match cmd {
        RuntimeCmd::DockerImageLs { node } => {
            let images = node_ops::docker_image_ls(
                env.runner.as_ref(),
                env.inv,
                &env.cfg.deploy_user,
                &node,
            )
            .await?;
            Ok(json!({"node": node, "images": images}))
        }

        RuntimeCmd::DockerDf { node } => {
            let df = node_ops::docker_df(env.runner.as_ref(), env.inv, &env.cfg.deploy_user, &node)
                .await?;
            Ok(with_node(&node, &df))
        }

        RuntimeCmd::NodeStats { node, window, top } => {
            let stats = node_ops::node_stats(
                env.runner.as_ref(),
                env.inv,
                &env.cfg.deploy_user,
                &node,
                window,
                top,
                crate::CLI_CALLER,
            )
            .await?;
            let stats = hlctrl_core::kube::with_stats(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                &hlctrl_core::kube::Scope::Admin,
                &node,
                stats,
            )
            .await;
            Ok(with_node(&node, &stats))
        }

        RuntimeCmd::DockerImagePrune {
            node,
            unused_older_than_hours,
            reason,
            log,
            yes: _,
        } => {
            let mode = node_ops::prune_mode(unused_older_than_hours)?;
            let out = node_ops::docker_image_prune(
                env.runner.as_ref(),
                env.inv,
                &env.cfg.deploy_user,
                &node,
                mode,
            )
            .await?;
            let subject = match unused_older_than_hours {
                Some(h) => format!("unused images older than {h}h"),
                None => "dangling images".to_string(),
            };
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "docker",
                        op: "image.prune",
                        node: &node,
                        subject: &subject,
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            let mut body = with_node(&node, &out);
            body["changelog"] = changelog;
            Ok(body)
        }

        RuntimeCmd::DatasetForPath { node, path } => {
            let out = hlctrl_core::fs::dataset_owner::dataset_for_path(
                Arc::clone(&env.runner),
                env.inv,
                env.cfg,
                CallerRole::Admin,
                &node,
                &path,
            )
            .await?;
            Ok(with_node(&node, &out))
        }

        RuntimeCmd::DockerVolumes {
            node,
            orphans_only,
            project,
            include_size,
        } => {
            let filter = node_ops::VolumeFilter::new(orphans_only, project.as_deref())?;
            let out = node_ops::docker_volume_ls(
                env.runner.as_ref(),
                env.inv,
                &env.cfg.deploy_user,
                &node,
                CallerRole::Admin,
                include_size,
                &filter,
            )
            .await?;
            Ok(with_node(&node, &out))
        }

        RuntimeCmd::DockerVolumeRemove {
            node,
            name,
            expect_project,
            reason,
            log,
            preflight,
            yes: _,
        } => {
            if preflight {
                let pre = node_ops::docker_volume_remove_preflight(
                    env.runner.as_ref(),
                    env.inv,
                    &env.cfg.deploy_user,
                    &node,
                    CallerRole::Admin,
                    &name,
                    expect_project.as_deref(),
                )
                .await?;
                return Ok(with_node(&node, &pre));
            }
            let out = node_ops::docker_volume_remove(
                env.runner.as_ref(),
                env.inv,
                &env.cfg.deploy_user,
                &node,
                CallerRole::Admin,
                &name,
                expect_project.as_deref(),
            )
            .await?;
            let subject = match &out.project {
                Some(project) => format!("volume {} (project {project})", out.name),
                None => format!("volume {}", out.name),
            };
            let changelog = env
                .log_as(
                    ChangeRecord {
                        area: "docker",
                        op: "volume.remove",
                        node: &node,
                        subject: &subject,
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            let mut body = with_node(&node, &out);
            body["changelog"] = changelog;
            Ok(body)
        }

        RuntimeCmd::DockerExec {
            service,
            node,
            user,
            workdir,
            timeout_secs,
            max_output_bytes,
            reason,
            changelog,
            no_changelog,
            yes: _,
            argv,
        } => {
            // The caller's values first, as the MCP tool does: a bad argv
            // costs no session.
            let req = node_ops::exec_request(
                &argv,
                user.as_deref(),
                workdir.as_deref(),
                timeout_secs,
                max_output_bytes,
            )?;
            // Exactly by name, to one service and then its running
            // container (as the MCP tool).
            let m = exec_container(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                &service,
                node.as_deref(),
            )
            .await?;
            let container =
                ContainerRef::parse(&m.container).map_err(|e| HlError::InvalidInput {
                    message: e.to_string(),
                })?;
            node_ops::run_recorded_exec(
                env.cfg,
                &GitRepo::new(&env.cfg.state_root),
                &tokio::sync::RwLock::new(()),
                node_ops::ExecSite::Container(&m),
                &argv,
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                node_ops::docker_exec(
                    env.runner.as_ref(),
                    env.inv,
                    &env.cfg.deploy_user,
                    &m.node,
                    crate::CLI_CALLER.role_for_label(&m.project),
                    container,
                    req,
                ),
            )
            .await
            .map_err(Into::into)
        }

        RuntimeCmd::DockerCopyIn {
            service,
            path,
            from,
            stdin,
            node,
            mode,
            owner,
            overwrite,
            sha256,
            reason,
            changelog,
            no_changelog,
        } => {
            // Exactly one source, and its bytes before any session: the same
            // order the MCP tool keeps them in.
            let bytes = match (from.as_deref(), stdin) {
                (Some(f), false) => read_bounded_file(f)?,
                (None, true) => read_bounded(std::io::stdin())?,
                (Some(_), true) => bail!("supply either --from or --stdin, not both"),
                (None, false) => bail!("supply --from FILE or --stdin"),
            };
            let req = node_ops::copy_in_request(
                &path,
                mode.as_deref(),
                owner.as_deref(),
                overwrite,
                &bytes,
                sha256.as_deref(),
            )?;
            // Exactly by name, to one service and then its running
            // container (as the MCP tool).
            let m = exec_container(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                &service,
                node.as_deref(),
            )
            .await?;
            let container =
                ContainerRef::parse(&m.container).map_err(|e| HlError::InvalidInput {
                    message: e.to_string(),
                })?;
            node_ops::run_recorded_copy_in(
                env.cfg,
                &GitRepo::new(&env.cfg.state_root),
                &tokio::sync::RwLock::new(()),
                "docker",
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                node_ops::docker_copy_in(
                    env.runner.as_ref(),
                    env.inv,
                    &env.cfg.deploy_user,
                    &m.node,
                    crate::CLI_CALLER.role_for_label(&m.project),
                    container,
                    req,
                    &bytes,
                ),
            )
            .await
            .map_err(Into::into)
        }

        RuntimeCmd::ComposeRun(ComposeRunArgs {
            service,
            compose_service,
            node,
            user,
            workdir,
            timeout_secs,
            max_output_bytes,
            reason,
            changelog,
            no_changelog,
            yes: _,
            argv,
        }) => {
            // The caller's values first, as the MCP tool does: a bad argv or
            // service name costs no session.
            let req = node_ops::exec_request(
                &argv,
                user.as_deref(),
                workdir.as_deref(),
                timeout_secs,
                max_output_bytes,
            )?;
            let compose_service = node_ops::oneshot_service(&compose_service)?;
            // Exactly by name, to one project (as the MCP tool).
            let m = resolve_target(
                which_with(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    &service,
                    node.as_deref(),
                    NameMatch::Exact,
                )
                .await?
                .matches,
                node.as_deref(),
            )?;
            let project = node_ops::oneshot_project(&m)?;
            node_ops::run_recorded_exec(
                env.cfg,
                &GitRepo::new(&env.cfg.state_root),
                &tokio::sync::RwLock::new(()),
                node_ops::ExecSite::Oneshot {
                    project: &m,
                    service: compose_service.as_str(),
                },
                &argv,
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                node_ops::compose_oneshot(
                    env.runner.as_ref(),
                    env.inv,
                    &env.cfg.deploy_user,
                    &m.node,
                    crate::CLI_CALLER,
                    project,
                    compose_service.clone(),
                    req,
                ),
            )
            .await
            .map_err(Into::into)
        }

        RuntimeCmd::JobStart(JobStartArgs {
            service,
            compose_service,
            node,
            user,
            workdir,
            reason,
            changelog,
            no_changelog,
            yes: _,
            argv,
        }) => {
            // The caller's values first, as the MCP tool does: a bad argv or
            // service name costs no session.
            let req = node_ops::job_request(&argv, user.as_deref(), workdir.as_deref())?;
            let compose_service = node_ops::oneshot_service(&compose_service)?;
            // Exactly by name, to one project (as the MCP tool).
            let m = resolve_target(
                which_with(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    &service,
                    node.as_deref(),
                    NameMatch::Exact,
                )
                .await?
                .matches,
                node.as_deref(),
            )?;
            let project = node_ops::oneshot_project(&m)?;
            node_ops::run_recorded_job(
                env.cfg,
                &GitRepo::new(&env.cfg.state_root),
                &tokio::sync::RwLock::new(()),
                node_ops::JobSite {
                    project: &m,
                    service: compose_service.as_str(),
                },
                &argv,
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                node_ops::job_start(
                    env.runner.as_ref(),
                    env.inv,
                    &env.cfg.deploy_user,
                    &m.node,
                    crate::CLI_CALLER,
                    project,
                    compose_service.clone(),
                    req,
                ),
            )
            .await
            .map_err(Into::into)
        }

        RuntimeCmd::JobStatus(JobStatusArgs { service, job, node }) => {
            // The id is the caller's value: a malformed one costs no session.
            let job_id = job.as_deref().map(node_ops::parse_job_id).transpose()?;
            let m = resolve_target(
                which_with(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    &service,
                    node.as_deref(),
                    NameMatch::Exact,
                )
                .await?
                .matches,
                node.as_deref(),
            )?;
            let project = node_ops::oneshot_project(&m)?;
            let jobs = node_ops::job_status(
                env.runner.as_ref(),
                env.inv,
                &env.cfg.deploy_user,
                &m.node,
                crate::CLI_CALLER,
                &project,
                job_id,
            )
            .await?;
            Ok(node_ops::job_status_response_body(
                &m.node, &m.project, &jobs,
            ))
        }

        RuntimeCmd::JobRemove(JobRemoveArgs {
            service,
            job_id,
            stop,
            node,
            reason,
            changelog,
            no_changelog,
        }) => {
            let job_id = node_ops::parse_job_id(&job_id)?;
            let m = resolve_target(
                which_with(
                    env.runner.as_ref(),
                    env.inv,
                    env.cfg,
                    &service,
                    node.as_deref(),
                    NameMatch::Exact,
                )
                .await?
                .matches,
                node.as_deref(),
            )?;
            let project = node_ops::oneshot_project(&m)?;
            node_ops::run_recorded_job_removal(
                env.cfg,
                &GitRepo::new(&env.cfg.state_root),
                &tokio::sync::RwLock::new(()),
                &m.node,
                &m.project,
                job_id,
                reason.as_deref(),
                EntryMode::request(ChangelogRequest::from_flags(changelog, no_changelog)),
                node_ops::job_remove(
                    env.runner.as_ref(),
                    env.inv,
                    &env.cfg.deploy_user,
                    &m.node,
                    crate::CLI_CALLER,
                    &project,
                    job_id,
                    stop,
                ),
            )
            .await
            .map_err(Into::into)
        }

        RuntimeCmd::InfraIssueFile {
            title,
            body,
            body_file,
            node,
            service,
            backlink_url,
            backlink_kind,
            backlink_repo,
            backlink_number,
            allow_duplicate,
        } => {
            let body = text_arg("body", body, body_file)?
                .ok_or_else(|| anyhow!("supply --body or --body-file"))?;
            let backlink = (backlink_url.is_some()
                || backlink_kind.is_some()
                || backlink_repo.is_some()
                || backlink_number.is_some())
            .then(|| BacklinkParams {
                url: backlink_url,
                kind: backlink_kind.map(BacklinkKind::from),
                repo: backlink_repo,
                number: backlink_number,
            });
            let infra = infra_backend(env)?;
            let draft = infra.check_file(&InfraIssueFileParams {
                title,
                body,
                node,
                service,
                backlink,
                allow_duplicate,
            })?;
            let node = draft.node().map(|n| resolve_node(env.inv, n)).transpose()?;
            Ok(infra
                .file_issue(draft.into_issue(node, cli_identity(), "hlctrl"))
                .await?)
        }

        RuntimeCmd::InfraIssueSearch {
            query,
            state,
            limit,
        } => {
            let infra = infra_backend(env)?;
            Ok(infra
                .search_issues(&InfraIssueSearchParams {
                    query,
                    state: state.map(StateFilter::from).unwrap_or_default(),
                    limit,
                })
                .await?)
        }

        RuntimeCmd::Inspect {
            service,
            node,
            engine,
        } => Ok(hlctrl_core::kube::inspect(
            env.runner.as_ref(),
            env.inv,
            env.cfg,
            &hlctrl_core::kube::Scope::Admin,
            crate::CLI_CALLER,
            &service,
            node.as_deref(),
            engine.map(Into::into),
        )
        .await?),

        RuntimeCmd::LockStatus {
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

/// The address a file command's `service`, `--root` and `--node` name: the
/// MCP file tools' rule ([`FileAddress::parse`]).
pub(crate) fn file_address(addr: &FileAddrArgs, node: &Option<String>) -> Result<FileAddress> {
    Ok(FileAddress::parse(
        addr.service.as_deref(),
        addr.root.as_deref(),
        node.as_deref(),
    )?)
}

async fn file_target(env: &Env<'_>, address: &FileAddress, rel: &str) -> Result<ResolvedFile> {
    file_selected(env, address, &FileSelector::Relative(rel.to_string())).await
}

/// [`file_target`] for any [`FileSelector`] (a path, or `compose` / `env`).
async fn file_selected(
    env: &Env<'_>,
    address: &FileAddress,
    selector: &FileSelector,
) -> Result<ResolvedFile> {
    Ok(resolve_addressed(
        env.runner.as_ref(),
        env.inv,
        env.cfg,
        crate::CLI_CALLER,
        address,
        selector,
        Operation::Mutate,
    )
    .await?)
}

/// The inventory entry of the node `resolved` is on.
fn node_entry<'a>(env: &'a Env<'_>, resolved: &ResolvedFile) -> Result<&'a NodeEntry> {
    env.inv.get(&resolved.node).ok_or_else(|| {
        HlError::UnknownNode {
            node: resolved.node.clone(),
        }
        .into()
    })
}

/// The changelog outcome of a file change: the entry the MCP tools write for
/// the same `reason` ([`hlctrl_core::changelog::log_change`]), or
/// `{"logged": false}` when none was given. Never fails the change.
async fn log_file_change(
    env: &Env<'_>,
    op: &str,
    resolved: &ResolvedFile,
    reason: Option<&str>,
    mode: EntryMode,
) -> Value {
    env.log_as(
        ChangeRecord {
            area: "files",
            op,
            node: &resolved.node,
            subject: &resolved.path,
        },
        reason,
        mode,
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

/// The bytes of `path`, refused when the file is bigger than
/// [`node_ops::COPY_IN_MAX_BYTES`]: both sizes are named. The limit is
/// enforced by the read, not by the size check — a special file's metadata
/// says 0 for whatever it likes (`/proc` does, and a fifo always), and a file
/// can grow between the stat and the open — so the same bounded reader
/// `--stdin` uses carries the limit here too.
pub(crate) fn read_bounded_file(path: &str) -> Result<Vec<u8>> {
    if let Ok(size) = std::fs::metadata(path).map(|m| m.len())
        && size > node_ops::COPY_IN_MAX_BYTES
    {
        return Err(anyhow!(
            "{path} is {size} bytes; the limit is {} bytes",
            node_ops::COPY_IN_MAX_BYTES
        ));
    }
    let file = std::fs::File::open(path).with_context(|| format!("reading {path}"))?;
    read_bounded(file).with_context(|| format!("reading {path}"))
}

/// At most [`node_ops::COPY_IN_MAX_BYTES`] of `r`, plus one byte to notice
/// there was more: the limit is enforced by reading no further, so an endless
/// or enormous source never fills memory.
pub(crate) fn read_bounded<R: std::io::Read>(r: R) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let limit = node_ops::COPY_IN_MAX_BYTES as usize;
    let mut buf = Vec::with_capacity(limit.min(64 * 1024));
    r.take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .context("reading the file")?;
    if buf.len() > limit {
        return Err(anyhow!(
            "the file is more than {limit} bytes; the limit is {limit} bytes"
        ));
    }
    Ok(buf)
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

/// `hlctrl sanoid get|set|remove`: the tools' own arguments and refusals
/// (`hlctrl_core::fs::sanoid`), run against the node's helper.
async fn sanoid_command(cmd: SanoidCmd, env: &Env<'_>) -> Result<Value> {
    match cmd {
        SanoidCmd::Get { dataset, node } => {
            zfs_only(env, &dataset, node.as_deref(), Capability::Retention)?;
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            let (_, mgr, node) = dataset_target(
                env,
                &dataset.to_string(),
                node.as_deref(),
                Capability::Retention,
            )
            .await?;
            let out = mgr.sanoid_get(&dataset).await?;
            Ok(with_node(&node, &out))
        }

        SanoidCmd::Set {
            dataset,
            expected_sha256,
            use_template,
            autosnap,
            autoprune,
            recursive,
            process_children_only,
            node,
            reason,
            log,
            yes: _,
        } => {
            zfs_only(env, &dataset, node.as_deref(), Capability::Retention)?;
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            let req = sanoid::SetRequest::parse(
                &dataset,
                &expected_sha256,
                (!use_template.is_empty()).then_some(use_template.as_slice()),
                autosnap,
                autoprune,
                recursive.as_deref(),
                process_children_only,
            )?;
            let (_, mgr, node) = dataset_target(
                env,
                &dataset.to_string(),
                node.as_deref(),
                Capability::Retention,
            )
            .await?;
            let out = mgr.sanoid_set(&req).await?;
            let changelog = sanoid_changelog(
                env,
                "sanoid.set",
                &node,
                &dataset,
                &out,
                reason.as_deref(),
                log.mode(),
            )
            .await;
            let mut body = with_node(&node, &out);
            body["changelog"] = changelog;
            Ok(body)
        }

        SanoidCmd::Remove {
            dataset,
            expected_sha256,
            node,
            reason,
            log,
            yes: _,
        } => {
            zfs_only(env, &dataset, node.as_deref(), Capability::Retention)?;
            let dataset = zfs_mutate::parse_dataset(&dataset)?;
            sanoid::parse_expected_sha256(&expected_sha256)?;
            let (_, mgr, node) = dataset_target(
                env,
                &dataset.to_string(),
                node.as_deref(),
                Capability::Retention,
            )
            .await?;
            let out = mgr.sanoid_remove(&dataset, &expected_sha256).await?;
            let changelog = sanoid_changelog(
                env,
                "sanoid.remove",
                &node,
                &dataset,
                &out,
                reason.as_deref(),
                log.mode(),
            )
            .await;
            let mut body = with_node(&node, &out);
            body["changelog"] = changelog;
            Ok(body)
        }
    }
}

/// The changelog entry of a sanoid change (none when nothing changed), as the
/// tools write it.
async fn sanoid_changelog(
    env: &Env<'_>,
    op: &str,
    node: &str,
    dataset: &hlctrl_core::priv_client::proto::zfs_ops::Dataset,
    change: &hlctrl_core::priv_client::proto::sanoid_ops::SanoidChangeResult,
    reason: Option<&str>,
    mode: EntryMode,
) -> Value {
    if !change.changed {
        return json!({"logged": false, "reason": "unchanged"});
    }
    env.log_as(
        ChangeRecord {
            area: "zfs",
            op,
            node,
            subject: &sanoid::changelog_subject(dataset, change),
        },
        reason,
        mode,
    )
    .await
}

/// The dataset a command acts on, its manager and node, for an operation
/// that needs `need`: a node whose filesystem cannot serve it is
/// `unsupported`, as it is for the matching tool.
async fn dataset_target(
    env: &Env<'_>,
    dataset: &str,
    node: Option<&str>,
    need: Capability,
) -> Result<(
    hlctrl_core::fs::path::DatasetName,
    hlctrl_core::fs::zfs::ZfsManager,
    String,
)> {
    Ok(resolve::resolve_destroy_target(
        env.inv,
        &env.runner,
        &env.cfg.deploy_user,
        dataset,
        node,
        need,
        crate::CLI_CALLER,
    )
    .await?)
}

/// Refuse a btrfs path (`name` starting with `/`) given to a command that
/// takes a ZFS name: `unsupported` on the btrfs node, or what resolving the
/// node refuses first, before anything is asked. As the tools do.
fn zfs_only(env: &Env<'_>, name: &str, node: Option<&str>, need: Capability) -> Result<()> {
    if btrfs_target::is_btrfs_name(name) {
        return Err(btrfs_target::refuse_btrfs_name(env.inv, node, need).into());
    }
    Ok(())
}

/// The btrfs node a subvolume path is on and its manager, for an operation
/// needing `need` ([`btrfs_target::resolve_btrfs_target`]).
async fn btrfs_node_target(
    env: &Env<'_>,
    node: Option<&str>,
    need: Capability,
) -> Result<(hlctrl_core::fs::btrfs::BtrfsManager, String)> {
    Ok(btrfs_target::resolve_btrfs_target(
        env.inv,
        &env.runner,
        &env.cfg.deploy_user,
        node,
        need,
        crate::CLI_CALLER,
    )
    .await?)
}

/// An `invalid_input` error, typed as the tools' is.
fn invalid(message: impl Into<String>) -> anyhow::Error {
    HlError::InvalidInput {
        message: message.into(),
    }
    .into()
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
    // The read-back after a removal (`false`, or `null` when the node could
    // not be asked); a rename and a create read nothing back and carry none.
    if let Some(exists) = change.exists_field() {
        body["exists"] = exists;
    }
    body
}

/// What a `compose-baseline-*` command changes.
enum BaselineChangeCmd {
    Set(ServiceName),
    Add(Option<ServiceName>, hlctrl_priv::baseline::item::Item),
    Remove(Option<ServiceName>, hlctrl_priv::baseline::item::Item),
}

/// `compose-baseline-set`, `-add` and `-remove`: locate the project, make the
/// admin's change through the same `hlctrl_core::compose_baseline` functions
/// as the MCP tools (the CLI asks nothing; the owner is at the terminal), and
/// log it to the changelog when a reason was given. The body is the tool's:
/// `node`, `project`, `created`, `changed` and `changes`.
async fn baseline_change(
    env: &Env<'_>,
    service: &str,
    node: Option<&str>,
    reason: Option<&str>,
    mode: EntryMode,
    cmd: BaselineChangeCmd,
) -> Result<Value> {
    use hlctrl_core::compose_baseline::{self, ChangeTarget, Run};
    let m = resolve_target(
        which_with(
            env.runner.as_ref(),
            env.inv,
            env.cfg,
            service,
            node,
            NameMatch::Fuzzy,
        )
        .await?
        .matches,
        node,
    )?;
    let project = node_ops::oneshot_project(&m)?;
    let entry = env.inv.get(&m.node).ok_or_else(|| HlError::UnknownNode {
        node: m.node.clone(),
    })?;
    let role = hlctrl_priv::proto::role::Role::Admin;
    let t = ChangeTarget {
        runner: env.runner.as_ref(),
        node: &m.node,
        host: &entry.ssh_host,
        user: &env.cfg.deploy_user,
        project: &project,
        role: &role,
        reason,
    };
    let (done, op, subject) = match cmd {
        BaselineChangeCmd::Set(svc) => {
            let subject = format!("{}/{}", m.project, svc.as_str());
            (
                compose_baseline::set(&t, &svc, Run::Apply).await?,
                "set",
                subject,
            )
        }
        BaselineChangeCmd::Add(svc, item) => {
            let subject = svc.as_ref().map_or_else(
                || m.project.clone(),
                |s| format!("{}/{}", m.project, s.as_str()),
            );
            (
                compose_baseline::add_item(&t, svc.as_ref(), item, Run::Apply).await?,
                "add",
                subject,
            )
        }
        BaselineChangeCmd::Remove(svc, item) => {
            let subject = svc.as_ref().map_or_else(
                || m.project.clone(),
                |s| format!("{}/{}", m.project, s.as_str()),
            );
            (
                compose_baseline::remove(&t, svc.as_ref(), item, Run::Apply).await?,
                "remove",
                subject,
            )
        }
    };
    let mut body = serde_json::to_value(&done).unwrap_or_else(|_| json!({}));
    body["changed"] = json!(!done.changes.is_empty());
    if !done.changes.is_empty() {
        body["changelog"] = env
            .log_as(
                ChangeRecord {
                    area: "baseline",
                    op,
                    node: &m.node,
                    subject: &subject,
                },
                reason,
                mode,
            )
            .await;
        // The record is then copied to the history in git (best effort: a
        // failure is `pending` here, and `hlctrl state sync-baselines`
        // commits it).
        body["history"] = crate::baseline_history::history_of(
            env.cfg,
            env.runner.as_ref(),
            &m.node,
            &entry.ssh_host,
            &project,
            &format!("hlctrl compose-baseline-{op}"),
            reason,
        )
        .await;
    }
    Ok(body)
}

/// `compose-baseline-remove`: with an item, the change `baseline_change`
/// makes; without one, the record of a project that no longer exists on
/// `--node` is forgotten (the tool's second form, with the same refusals:
/// an item for a gone project, or none for one that exists, is
/// `invalid_input`; without `--node` the locator's `not_found` stands).
async fn baseline_remove(
    env: &Env<'_>,
    scope: BaselineScopeArgs,
    item: Option<String>,
) -> Result<Value> {
    use hlctrl_core::compose_baseline::{self, ChangeTarget};
    let BaselineScopeArgs {
        service,
        compose_service,
        node,
        reason,
        log,
    } = scope;
    let parsed = match &item {
        Some(text) => {
            let item = compose_baseline::parse_item_text(text)?;
            let svc = compose_baseline::item_scope(&service, compose_service.as_deref(), &item)?;
            Some((svc, item))
        }
        None if compose_service.is_some() => {
            return Err(HlError::InvalidInput {
                message: "--compose-service is given without --item: an omitted item forgets \
                          the whole baseline record of a project that no longer exists"
                    .into(),
            }
            .into());
        }
        None => None,
    };
    // Whether a project of exactly that name exists on the named node: the
    // name is matched as a project label only, and a node that cannot be
    // asked is its error, never "gone". Without a node the locator's own
    // resolution (and its `not_found`) stands.
    let gone = match node.as_deref() {
        Some(n) => {
            hlctrl_core::discovery::locate_project_exact(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                &service,
                n,
            )
            .await?
        }
        None => Some(resolve_target(
            which_with(
                env.runner.as_ref(),
                env.inv,
                env.cfg,
                &service,
                None,
                NameMatch::Fuzzy,
            )
            .await?
            .matches,
            None,
        )?),
    };
    match (parsed, gone) {
        (Some((svc, item)), Some(_)) => {
            baseline_change(
                env,
                &service,
                node.as_deref(),
                reason.as_deref(),
                log.mode(),
                BaselineChangeCmd::Remove(svc, item),
            )
            .await
        }
        (Some(_), None) => {
            Err(compose_baseline::item_for_gone_project(node.as_deref().unwrap_or_default()).into())
        }
        (None, Some(m)) => {
            Err(compose_baseline::item_for_existing_project(&m.project, &m.node).into())
        }
        (None, None) => {
            let node = node.as_deref().unwrap_or_default();
            let project = compose_baseline::gone_project(&service, node)?;
            let entry = env.inv.get(node).ok_or_else(|| HlError::UnknownNode {
                node: node.to_string(),
            })?;
            let role = hlctrl_priv::proto::role::Role::Admin;
            let t = ChangeTarget {
                runner: env.runner.as_ref(),
                node,
                host: &entry.ssh_host,
                user: &env.cfg.deploy_user,
                project: &project,
                role: &role,
                reason: reason.as_deref(),
            };
            let forgotten = compose_baseline::forget(&t, None).await?;
            let mut body = serde_json::to_value(&forgotten).unwrap_or_else(|_| json!({}));
            body["changelog"] = env
                .log_as(
                    ChangeRecord {
                        area: "baseline",
                        op: "forget",
                        node,
                        subject: project.as_str(),
                    },
                    reason.as_deref(),
                    log.mode(),
                )
                .await;
            // Git's copy goes too (best effort: `pending` says a repeat of
            // this command settles it).
            body["history"] = crate::baseline_history::removed_of(
                env.cfg,
                node,
                &project,
                "hlctrl compose-baseline-remove",
                reason.as_deref(),
            )
            .await;
            Ok(body)
        }
    }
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
        bail!(
            "refusing to change {} without --yes: stdin is not a terminal",
            escape_line(target)
        );
    }
    eprint!("Retype {} to confirm: ", escape_line(target));
    std::io::stderr().flush()?;
    let mut typed = String::new();
    std::io::stdin().read_line(&mut typed)?;
    if !confirmation_matches(&typed, target) {
        bail!(
            "confirmation did not match {}; nothing was changed",
            escape_line(target)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use clap::Parser;

    use hlctrl_core::priv_client::proto::docker_ops::{
        ComposeJobStart, DfResult, DockerDf, DockerImageLs, DockerImagePrune, ImagePruneResult,
        ImageRow, JobStartResult,
    };
    use hlctrl_core::priv_client::proto::docker_ops::{ContainerRow, DockerPs};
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
            &["docker-volumes", "box4"][..],
            &[
                "docker-volumes",
                "box4",
                "--orphans-only",
                "--project",
                "web",
                "--include-size",
            ],
            &[
                "docker-volume-remove",
                "box4",
                "web_old",
                "--expect-project",
                "web",
                "--reason",
                "orphaned",
                "-y",
            ],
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
                "box4",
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
            &["sanoid", "get", "tank/app", "--node", "box4"],
            &[
                "sanoid",
                "set",
                "tank/app",
                "--expected-sha256",
                "abc",
                "--use-template",
                "production",
                "--use-template",
                "other",
                "--autosnap",
                "false",
                "--autoprune",
                "true",
                "--recursive",
                "yes",
                "--process-children-only",
                "false",
                "--reason",
                "r",
                "-y",
            ],
            &[
                "sanoid",
                "remove",
                "tank/app",
                "--expected-sha256",
                "abc",
                "--reason",
                "r",
            ],
            &["dataset-inherit", "tank/app", "atime", "-y"],
            &["dataset-share", "tank/app"],
            &[
                "dataset-rollback",
                "tank/app@pre-x",
                "--destroy-later",
                "--yes",
            ],
            &["snapshot-destroy", "tank/app@pre-x"],
            &["snapshot-list", "tank/app", "--recursive", "--node", "box4"],
            &[
                "dataset-diff",
                "tank/app",
                "--from",
                "golden",
                "--to",
                "tank/app@now",
                "--limit",
                "10",
            ],
            &[
                "snapshot-create",
                "tank/app",
                "--slug",
                "before-upgrade",
                "--ttl",
                "30d",
                "--reason",
                "why",
            ],
            &["compose-baseline", "myapp", "--node", "box4"],
            &["compose-baseline-set", "myapp", "--node", "box4"],
            &[
                "compose-baseline-add",
                "myapp",
                "--node",
                "box4",
                "--item",
                r#"{"kind":"privileged"}"#,
            ],
            &[
                "compose-baseline-remove",
                "myapp",
                "--node",
                "box4",
                "--item",
                r#"{"kind":"privileged"}"#,
            ],
            &["secret-list", "myapp", "--node", "box4"],
            &[
                "secret-check",
                "--op-ref",
                "op://v/i/f",
                "--key",
                "DB_PASSWORD",
                "--transform",
                "argon2id",
            ],
            &[
                "secret-wire",
                "myapp",
                "--node",
                "box4",
                "--compose-service",
                "db",
                "--file",
                "compose.override.yaml",
                "--file-var",
                "POSTGRES_PASSWORD",
                "--name",
                "db_password",
                "--reason",
                "why",
                "--no-changelog",
                "-y",
            ],
            &[
                "secret-delete",
                "myapp",
                "--node",
                "box4",
                "--name",
                "app.env",
                "--key",
                "K",
                "--reason",
                "why",
                "--no-changelog",
                "-y",
            ],
            &[
                "secret-generate",
                "myapp",
                "--node",
                "box4",
                "--name",
                "app.env",
                "--key",
                "K",
                "--bytes",
                "32",
                "--alphabet",
                "hex",
                "--replace",
                "--reason",
                "why",
                "--no-changelog",
                "-y",
            ],
            &[
                "secret-copy",
                "sonarr",
                "seerr",
                "--node",
                "box4",
                "--from-name",
                "sonarr.env",
                "--from-key",
                "API_KEY",
                "--to-name",
                "seerr.env",
                "--to-key",
                "SONARR_API_KEY",
                "--replace",
                "--reason",
                "why",
                "--no-changelog",
                "-y",
            ],
            &[
                "secret-set",
                "myapp",
                "--name",
                "app.env",
                "--op-ref",
                "op://v/i/f",
                "--key",
                "DB_PASSWORD",
                "--transform",
                "argon2id",
                "--owner",
                "app",
                "--group",
                "app",
                "--reason",
                "why",
                "-y",
            ],
            &["docker-image-ls", "box4"],
            &["docker-df", "box4"],
            &["node-stats", "box4", "--window-seconds", "5", "--top", "3"],
            &["inspect", "myapp", "--node", "box4"],
            &[
                "docker-exec",
                "myapp",
                "--node",
                "box4",
                "--user",
                "www-data",
                "--workdir",
                "/app",
                "--timeout-secs",
                "5",
                "--max-output-bytes",
                "4096",
                "--reason",
                "why",
                "-y",
                "--",
                "ls",
                "-la",
            ],
            &[
                "compose-run",
                "myapp",
                "migrate",
                "--node",
                "box4",
                "--user",
                "app",
                "--workdir",
                "/app",
                "--timeout-secs",
                "5",
                "--max-output-bytes",
                "4096",
                "--reason",
                "why",
                "-y",
                "--",
                "manage",
                "migrate",
            ],
            &[
                "job-start",
                "myapp",
                "migrate",
                "--node",
                "box4",
                "--user",
                "app",
                "--workdir",
                "/app",
                "--reason",
                "why",
                "--no-changelog",
                "-y",
                "--",
                "manage",
                "migrate",
            ],
            &[
                "docker-copy-in",
                "myapp",
                "--path",
                "/etc/app.conf",
                "--from",
                "/tmp/app.conf",
                "--node",
                "box4",
                "--mode",
                "0640",
                "--owner",
                "1000:1000",
                "--overwrite",
                "--sha256",
                "0".repeat(64).as_str(),
                "--reason",
                "why",
                "--no-changelog",
            ],
            &[
                "docker-copy-in",
                "myapp",
                "--path",
                "/etc/app.conf",
                "--stdin",
            ],
            &[
                "docker-image-prune",
                "box4",
                "--unused-older-than-hours",
                "72",
            ],
            &[
                "lock-status",
                "box4",
                "--project",
                "myapp",
                "--dataset",
                "tank/app",
            ],
        ] {
            let _ = parse(args);
        }
        assert!(Harness::try_parse_from(["hlctrl", "file-remove", "myapp"]).is_err());
        // `docker-exec` and `compose-run` need an argv after `--` (a reason
        // is optional), and `compose-run` a compose service.
        for ok in [
            &["docker-exec", "myapp", "--", "ls"][..],
            &["compose-run", "myapp", "migrate", "--", "ls"],
            &["job-start", "myapp", "migrate", "--", "ls"],
            &[
                "sanoid",
                "set",
                "tank/app",
                "--expected-sha256",
                "x",
                "--autosnap",
                "true",
            ],
            &["sanoid", "remove", "tank/app", "--expected-sha256", "x"],
            // Every command that records its change takes `--changelog` and
            // `--no-changelog`, as its tool takes `changelog`.
            &["dataset-create", "tank/app", "--changelog"],
            &["dataset-set", "tank/app", "atime", "off", "--no-changelog"],
            &["dataset-inherit", "tank/app", "atime", "--changelog"],
            &["dataset-share", "tank/app", "--no-changelog"],
            &["dataset-rollback", "tank/app@pre-x", "--changelog"],
            &[
                "snapshot-create",
                "tank/app",
                "--slug",
                "x",
                "--no-changelog",
            ],
            &["snapshot-destroy", "tank/app@pre-x", "--changelog"],
            &[
                "sanoid",
                "remove",
                "tank/app",
                "--expected-sha256",
                "x",
                "--no-changelog",
            ],
            &["docker-image-prune", "box4", "--changelog"],
            &["docker-volume-remove", "box4", "v", "--no-changelog"],
            &["compose-baseline-set", "myapp", "--changelog"],
            &[
                "compose-baseline-add",
                "myapp",
                "--item",
                "{}",
                "--no-changelog",
            ],
            &["job-start", "myapp", "migrate", "--changelog", "--", "ls"],
            &["job-remove", "myapp", "0123456789abcdef", "--changelog"],
            &["docker-copy-in", "myapp", "--path", "/x", "--changelog"],
            &[
                "file-rename",
                "myapp",
                "--from",
                "a",
                "--to",
                "b",
                "--changelog",
            ],
            &["secret-delete", "myapp", "--name", "app.env", "--changelog"],
        ] {
            let mut args = vec!["hlctrl"];
            args.extend_from_slice(ok);
            assert!(Harness::try_parse_from(args).is_ok(), "{ok:?}");
        }
        // The two flags conflict.
        for cmd in [
            &["dataset-share", "tank/app"][..],
            &["docker-image-prune", "box4"],
            &["compose-baseline-set", "myapp"],
            &["job-remove", "myapp", "0123456789abcdef"],
            &["docker-copy-in", "myapp", "--path", "/x"],
            &["file-remove", "myapp", "--path", "a"],
            &["secret-delete", "myapp", "--name", "app.env"],
        ] {
            let mut args = vec!["hlctrl"];
            args.extend_from_slice(cmd);
            args.extend(["--changelog", "--no-changelog"]);
            let err = Harness::try_parse_from(args).expect_err("conflicting flags");
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{cmd:?}"
            );
        }
        for bad in [
            &["docker-exec", "myapp", "--reason", "why"][..],
            &["docker-exec", "myapp", "--reason", "why", "--"],
            &["compose-run", "myapp", "migrate", "--reason", "why"],
            &["compose-run", "myapp", "--reason", "why", "--", "ls"],
            &["job-start", "myapp", "migrate", "--reason", "why"],
            &["job-start", "myapp", "--reason", "why", "--", "ls"],
            // `docker-copy-in` names its source: both at once is refused by
            // the parser (`conflicts_with`); neither is refused until the
            // command runs.
            &[
                "docker-copy-in",
                "myapp",
                "--path",
                "/etc/app.conf",
                "--from",
                "x",
                "--stdin",
            ],
        ] {
            let mut args = vec!["hlctrl"];
            args.extend_from_slice(bad);
            assert!(Harness::try_parse_from(args).is_err(), "{bad:?}");
        }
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
            "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n    \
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
            op_resolver: None,
            infra_issues: None,
            infra_missing: Vec::new(),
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
            guid: None,
        }
    }

    fn hl(e: &anyhow::Error) -> &HlError {
        e.downcast_ref::<HlError>().expect("an HlError")
    }

    /// The CLI answers a storage command on a node that cannot serve it as
    /// the tool does: `unsupported`, naming the node, its filesystem and the
    /// capability, before the helper is asked. Never hidden.
    #[tokio::test]
    async fn a_storage_command_on_a_directory_node_is_unsupported() {
        let inv = Inventory::from_str(
            "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n    \
             filesystem: zfs\n  host-b:\n    ssh_host: host-b\n    ssh_user: admin\n    \
             filesystem: directory\n",
        )
        .unwrap();
        let h = zfs_helper();
        let cfg = Config::with_state_root("/nonexistent");
        let env = Env {
            inv: &inv,
            cfg: &cfg,
            runner: Arc::new(h.clone()),
            op_resolver: None,
            infra_issues: None,
            infra_missing: Vec::new(),
        };
        for (args, capability) in [
            (
                &["snapshot-list", "pool/app", "--node", "host-b"][..],
                "snapshots",
            ),
            (
                &["dataset-rollback", "pool/app@pre-a", "--node", "host-b"][..],
                "rollback",
            ),
        ] {
            let err = execute(parse(args), &env, &never_asked).await.unwrap_err();
            let body = envelope(hl(&err));
            assert_eq!(body["error"], "unsupported", "{args:?}: {body}");
            assert_eq!(body["node"], "host-b");
            assert_eq!(body["filesystem"], "directory");
            assert_eq!(body["capability"], capability);
        }
        assert!(h.logged().is_empty(), "the helper was never asked");
    }

    /// `dataset-for-path` prints the tool's answer: the owning dataset, its
    /// mountpoint and the path relative to it; a path off ZFS gives a null
    /// dataset, and the helper is asked as the admin.
    #[tokio::test]
    async fn dataset_for_path_prints_the_owner_and_the_relative_path() {
        let h = zfs_helper();
        h.on::<hlctrl_core::priv_client::proto::zfs_ops::ZfsResolvePath, _>(|p| {
            assert_eq!(p.path.rel.to_string(), "web/conf");
            Ok(
                hlctrl_core::priv_client::proto::zfs_ops::ZfsResolvePathResult {
                    dataset: Some(
                        hlctrl_core::priv_client::proto::zfs_ops::Dataset::parse("pool/docker/web")
                            .unwrap(),
                    ),
                    snapshot: None,
                    mountpoint: Some("/pool/docker/web".into()),
                },
            )
        });
        let out = run_cmd(
            &h,
            &["dataset-for-path", "box4", "/pool/docker/web/conf"],
            &never_asked,
        )
        .await
        .expect("resolves");
        assert_eq!(out["node"], "box4");
        assert_eq!(out["dataset"], "pool/docker/web");
        assert_eq!(out["mountpoint"], "/pool/docker/web");
        assert_eq!(out["relative_path"], "conf");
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
        assert_eq!(out["node"], "box4");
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

    /// The CLI is the owner: a create takes the properties a tenant may not
    /// (the node's reserved retention namespace, the admin-only natives),
    /// asks nothing and
    /// asks the helper as the admin it is; a mountpoint is no property.
    #[tokio::test]
    async fn dataset_create_takes_the_owners_relaxed_properties() {
        let h = zfs_helper();
        h.on::<ZfsCreate, _>(|p| {
            Ok(ZfsCreateResult {
                dataset: p.dataset.clone(),
                mountpoint: Some("/pool/new".into()),
                after: None,
                warnings: vec![],
            })
        });
        let out = run_cmd(
            &h,
            &[
                "dataset-create",
                "pool/new",
                "--prop",
                "dredge:ttl=30d",
                "--prop",
                "readonly=on",
                "--prop",
                "sharenfs=on",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["mountpoint"], "/pool/new");
        let calls = h.calls_of(hlctrl_core::priv_client::proto::Method::ZfsCreate);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].params["role"], serde_json::json!("admin"));
        assert_eq!(calls[0].params["props"]["dredge:ttl"], "30d");
        assert_eq!(calls[0].params["props"]["readonly"], "on");
        for bad in ["mountpoint=/x", "encryption=on"] {
            let e = run_cmd(
                &h,
                &["dataset-create", "pool/new", "--prop", bad],
                &never_asked,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(
                    e.downcast_ref::<HlError>(),
                    Some(HlError::InvalidInput { .. })
                ),
                "{bad}: {e:?}"
            );
        }
        assert_eq!(
            h.calls_of(hlctrl_core::priv_client::proto::Method::ZfsCreate)
                .len(),
            1,
            "{:?}",
            h.methods()
        );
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
            // The CLI is the owner: its wider set still has a grammar.
            &["dataset-set", "pool/x", "sharenfs", "rw=a b"],
            &["dataset-set", "pool/x", "mountpoint", "/a/../b"],
            &["dataset-set", "pool/x", "encryption", "on"],
            &["dataset-inherit", "pool/x", "encryption"],
            &["dataset-share", "pool//x"],
            &["dataset-rollback", "pool/x@", "--yes"],
            &["snapshot-destroy", "pool/x@pre-a,b", "--yes"],
            &[
                "docker-image-prune",
                "box4",
                "--unused-older-than-hours",
                "0",
                "--yes",
            ],
            &["lock-status", "box4", "--project", "*"],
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

    // ---- sanoid ------------------------------------------------------------

    fn sha(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn sanoid_change(
        changed: bool,
        before: &str,
        after: &str,
    ) -> hlctrl_core::priv_client::proto::sanoid_ops::SanoidChangeResult {
        use hlctrl_core::priv_client::proto::stream::Sha256Hex;
        hlctrl_core::priv_client::proto::sanoid_ops::SanoidChangeResult {
            changed,
            sha256_before: Sha256Hex::parse(&sha('a')).unwrap(),
            sha256_after: Sha256Hex::parse(&sha('b')).unwrap(),
            before: before.into(),
            after: after.into(),
            kept_keys: vec![],
            warnings: vec![],
        }
    }

    /// The node lists exactly these datasets (each a leaf).
    fn list_only(h: &FakeHelper, names: &'static [&'static str]) {
        use hlctrl_core::priv_client::proto::zfs_ops::{
            DatasetRow, DatasetType, ZfsList, ZfsListResult,
        };
        h.on::<ZfsList, _>(move |p| {
            let root = p.root.to_string();
            let rows: Vec<DatasetRow> = names
                .iter()
                .filter(|n| **n == root)
                .map(|n| DatasetRow {
                    name: (*n).to_string(),
                    kind: Some(DatasetType::Filesystem),
                    used: Some(1),
                    refer: Some(1),
                    ..DatasetRow::default()
                })
                .collect();
            if rows.is_empty() {
                return Err(HelperError::new(ErrorKind::NotFound, "no such dataset"));
            }
            Ok(ZfsListResult { rows, hidden: 0 })
        });
    }

    /// The same resolution the tool applies: a set needs the dataset on the
    /// node, a remove also takes the name of a stale section.
    #[tokio::test]
    async fn sanoid_set_and_remove_resolve_the_dataset_as_the_tools_do() {
        use hlctrl_core::priv_client::proto::method::Method;
        use hlctrl_core::priv_client::proto::sanoid_ops::{
            ConfSection, SanoidGet, SanoidGetResult, SanoidRemove, SanoidSet,
        };
        let h = zfs_helper();
        list_only(&h, &["pool/app"]);
        h.on::<SanoidGet, _>(|_| {
            Ok(SanoidGetResult {
                sha256: hlctrl_core::priv_client::proto::stream::Sha256Hex::parse(&sha('a'))
                    .unwrap(),
                sections: vec![ConfSection {
                    name: "pool/stale".into(),
                    keys: vec![],
                }],
                templates: vec![],
                effective: None,
            })
        });
        h.on::<SanoidSet, _>(|_| Ok(sanoid_change(true, "", "[x]\n")));
        h.on::<SanoidRemove, _>(|p| {
            assert_eq!(p.dataset.to_string(), "pool/stale");
            Ok(sanoid_change(true, "[pool/stale]\n", ""))
        });
        let a = sha('a');
        let err = run_cmd(
            &h,
            &[
                "sanoid",
                "set",
                "pool/gone",
                "--expected-sha256",
                &a,
                "--autosnap",
                "false",
                "--reason",
                "r",
                "--yes",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("not found"), "{err:#}");
        assert!(h.calls_of(Method::SanoidSet).is_empty());
        let remove = |dataset: &'static str| {
            let a = a.clone();
            let h = h.clone();
            async move {
                run_cmd(
                    &h,
                    &[
                        "sanoid",
                        "remove",
                        dataset,
                        "--expected-sha256",
                        &a,
                        "--reason",
                        "r",
                        "--yes",
                    ],
                    &never_asked,
                )
                .await
            }
        };
        assert_eq!(remove("pool/stale").await.unwrap()["changed"], true);
        let err = remove("pool/nope").await.unwrap_err();
        assert!(format!("{err:#}").contains("not"), "{err:#}");
        assert_eq!(h.calls_of(Method::SanoidRemove).len(), 1);
    }

    #[tokio::test]
    async fn sanoid_get_set_and_remove_call_the_helper_with_the_tools_arguments() {
        use hlctrl_core::priv_client::proto::sanoid_ops::{
            Recursive, SanoidGet, SanoidGetResult, SanoidRemove, SanoidSet,
        };
        let h = zfs_helper();
        list_only(&h, &["pool/app"]);
        h.on::<SanoidGet, _>(|p| {
            assert_eq!(p.dataset.unwrap().to_string(), "pool/app");
            Ok(SanoidGetResult {
                sha256: hlctrl_core::priv_client::proto::stream::Sha256Hex::parse(&sha('a'))
                    .unwrap(),
                sections: vec![],
                templates: vec![],
                effective: None,
            })
        });
        h.on::<SanoidSet, _>(|p| {
            assert_eq!(p.dataset.to_string(), "pool/app");
            assert_eq!(p.expected_sha256.to_string(), sha('a'));
            assert_eq!(p.autosnap, Some(false));
            assert_eq!(p.recursive, Some(Recursive::Yes));
            let t: Vec<String> = p
                .use_template
                .unwrap()
                .iter()
                .map(|t| t.to_string())
                .collect();
            assert_eq!(t, ["a", "b"]);
            Ok(sanoid_change(true, "", "[pool/app]\nautosnap = no\n"))
        });
        h.on::<SanoidRemove, _>(|_| Ok(sanoid_change(false, "", "")));
        let out = run_cmd(&h, &["sanoid", "get", "pool/app"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["sha256"], sha('a'));
        assert_eq!(out["node"], "box4");
        let out = run_cmd(
            &h,
            &[
                "sanoid",
                "set",
                "pool/app",
                "--expected-sha256",
                &sha('a'),
                "--use-template",
                "a",
                "--use-template",
                "b",
                "--autosnap",
                "false",
                "--recursive",
                "yes",
                "--reason",
                "test",
                "--yes",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["changed"], true);
        assert_eq!(out["after"], "[pool/app]\nautosnap = no\n");
        assert!(out["changelog"].get("logged").is_some(), "{out}");
        let out = run_cmd(
            &h,
            &[
                "sanoid",
                "remove",
                "pool/app",
                "--expected-sha256",
                &sha('a'),
                "--reason",
                "test",
                "-y",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        // Nothing changed, so nothing is logged.
        assert_eq!(out["changelog"]["reason"], "unchanged");
    }

    #[tokio::test]
    async fn sanoid_bad_arguments_fail_before_the_helper_and_changes_ask_nothing() {
        use hlctrl_core::priv_client::proto::sanoid_ops::{SanoidRemove, SanoidSet};
        let h = zfs_helper();
        list_only(&h, &["pool/app"]);
        let refused = || Err(HelperError::new(ErrorKind::Conflict, "reached the helper"));
        h.on::<SanoidSet, _>(move |_| refused());
        h.on::<SanoidRemove, _>(move |_| refused());
        let a = sha('a');
        for args in [
            vec!["sanoid", "get", "pool/*"],
            vec![
                "sanoid",
                "set",
                "pool/app",
                "--expected-sha256",
                "x",
                "--autosnap",
                "true",
                "--reason",
                "r",
                "-y",
            ],
            vec![
                "sanoid",
                "set",
                "pool/app",
                "--expected-sha256",
                &a,
                "--reason",
                "r",
                "-y",
            ],
            vec![
                "sanoid",
                "set",
                "pool/app",
                "--expected-sha256",
                &a,
                "--recursive",
                "maybe",
                "--reason",
                "r",
                "-y",
            ],
            vec![
                "sanoid",
                "set",
                "pool/app",
                "--expected-sha256",
                &a,
                "--use-template",
                "a,b",
                "--reason",
                "r",
                "-y",
            ],
            vec![
                "sanoid",
                "remove",
                "pool/app",
                "--expected-sha256",
                "x",
                "--reason",
                "r",
                "-y",
            ],
        ] {
            let e = run_cmd(&h, &args, &never_asked).await.unwrap_err();
            assert!(
                matches!(
                    e.downcast_ref::<HlError>(),
                    Some(HlError::InvalidInput { .. })
                ),
                "{args:?}: {e:?}"
            );
        }
        assert!(h.calls_of(Method::SanoidSet).is_empty());
        assert!(h.calls_of(Method::SanoidRemove).is_empty());
        for args in [
            vec![
                "sanoid",
                "set",
                "pool/app",
                "--expected-sha256",
                &a,
                "--autosnap",
                "true",
            ],
            vec!["sanoid", "remove", "pool/app", "--expected-sha256", &a],
        ] {
            // No confirmation and no reason: the change reaches the helper.
            let e = run_cmd(&h, &args, &never_asked).await.unwrap_err();
            assert!(
                e.to_string().contains("reached the helper"),
                "{args:?}: {e:?}"
            );
        }
        assert_eq!(h.calls_of(Method::SanoidSet).len(), 1);
        assert_eq!(h.calls_of(Method::SanoidRemove).len(), 1);
    }

    #[tokio::test]
    async fn irreversible_commands_ask_first_and_send_nothing_when_declined() {
        // Reversible or re-pullable changes ask nothing.
        let h = zfs_helper();
        let refused = || HelperError::new(ErrorKind::Conflict, "reached the helper");
        h.on::<DockerImagePrune, _>(move |_| Err(refused()));
        h.on::<ZfsSet, _>(move |_| Err(refused()));
        h.on::<ZfsInherit, _>(move |_| Err(refused()));
        for args in [
            &["docker-image-prune", "box4"][..],
            &["dataset-set", "pool/app", "reservation", "1073741824"],
            &["dataset-inherit", "pool/app", "com.sun:auto-snapshot"],
        ] {
            let e = run_cmd(&h, args, &never_asked).await.unwrap_err();
            assert!(
                e.to_string().contains("reached the helper"),
                "{args:?}: {e:?}"
            );
        }

        let h = zfs_helper();
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![row("pool/app@pre-a", 1)],
                hidden: 0,
            })
        });
        h.on::<ZfsRollback, _>(|_| panic!("rolled back without confirmation"));
        h.on::<ZfsDestroySnapshot, _>(|_| panic!("destroyed without confirmation"));
        for args in [
            &["dataset-rollback", "pool/app@pre-a"][..],
            &["snapshot-destroy", "pool/app@pre-a"],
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

    /// A policy refusal prints the tool's `hints_note` once and a line per
    /// hint; `-o json` carries the tool's own `hints` and `hints_note`.
    #[test]
    fn a_refusal_with_hints_renders_them_and_keeps_them_in_json() {
        use hlctrl_core::hints::{POLICY_NOTE, Refusal, hint};
        let denied = anyhow::Error::new(HlError::denied_by("secret_dir", "a secret path"))
            .context("file read failed");
        let body = error_json(&denied);
        assert_eq!(body["rule"], "secret_dir");
        assert_eq!(body["hints"][0]["rule"], "secret_dir");
        assert_eq!(body["hints_note"], POLICY_NOTE);
        assert_eq!(
            body,
            envelope(&HlError::denied_by("secret_dir", "a secret path"))
        );
        let text = hint(Refusal::Denied, "secret_dir").unwrap().text;
        assert_eq!(
            render_hints(&body),
            format!("{POLICY_NOTE}\nhint (secret_dir): {text} (hlctrl usage --section secrets)\n")
        );
        assert_eq!(render_hints(&error_json(&anyhow!("declined"))), "");
        assert_eq!(render_hints(&envelope(&HlError::denied("x"))), "");
    }

    #[test]
    fn hints_are_escaped_for_the_terminal() {
        let body = json!({
            "hints_note": "note \u{1b}]52;c;aGk=\u{7}",
            "hints": [{"rule": "r", "text": "t\u{9b}2J", "usage_section": "s"}],
        });
        let shown = render_hints(&body);
        assert!(
            !shown.chars().any(|c| c.is_control() && c != '\n'),
            "{shown:?}"
        );
        assert!(shown.contains("\\u{1b}]52;c;aGk=") && shown.contains("t\\u{9b}2J"));
    }

    #[tokio::test]
    async fn the_confirmation_is_asked_for_the_target() {
        let h = zfs_helper();
        h.on::<ZfsDestroySnapshot, _>(|_| Ok(Default::default()));
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![],
                hidden: 0,
            })
        });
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
        // The read-back: the dataset's snapshot list no longer shows it.
        assert_eq!(out["exists"], false, "{out}");
        assert_eq!(asked.load(SeqCst), 1);
        run_cmd(
            &h,
            &["snapshot-destroy", "pool/app@pre-a", "--yes"],
            &never_asked,
        )
        .await
        .unwrap();
    }

    /// The destroy reported success and the dataset's list still shows the
    /// snapshot: `verify_failed`, naming it.
    #[tokio::test]
    async fn snapshot_destroy_reports_verify_failed_when_the_list_still_shows_it() {
        let h = zfs_helper();
        h.on::<ZfsDestroySnapshot, _>(|_| Ok(Default::default()));
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![row("pool/app@pre-a", 1)],
                hidden: 0,
            })
        });
        let e = run_cmd(
            &h,
            &["snapshot-destroy", "pool/app@pre-a", "-y"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::VerifyFailed { .. }), "{e:?}");
        let body = error_json(&e);
        assert_eq!(body["error"], "verify_failed");
        assert_eq!(body["data"]["snapshot"], "pool/app@pre-a");
        assert_eq!(body["data"]["exists"], true);
    }

    /// A list the node could not answer is not the destroy's failure: the
    /// snapshot is destroyed as far as the node said, and `exists` is null.
    #[tokio::test]
    async fn snapshot_destroy_reports_exists_null_when_the_list_fails() {
        let h = zfs_helper();
        h.on::<ZfsDestroySnapshot, _>(|_| Ok(Default::default()));
        h.on::<ZfsSnapshots, _>(|_| {
            Err(hlctrl_core::priv_client::proto::HelperError::new(
                hlctrl_core::priv_client::proto::ErrorKind::Internal,
                "zfs died",
            ))
        });
        let out = run_cmd(
            &h,
            &["snapshot-destroy", "pool/app@pre-a", "-y"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["destroyed"], true);
        assert!(out["exists"].is_null(), "{out}");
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
        assert_eq!(body["node"], "box4-host");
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

    /// `compose-baseline` resolves the project and reads `compose.baseline`
    /// for the admin, the view whole with its node and project.
    #[tokio::test]
    async fn compose_baseline_reads_the_resolved_projects_view() {
        use hlctrl_core::priv_client::proto::docker_ops::{
            BaselineOrigin, BaselineView, ComposeBaseline, ComposeLocate,
        };
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(|_| Ok(vec![myapp_row("myapp-web-1", "running")]));
        h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no project")));
        h.on::<ComposeBaseline, _>(|p| {
            assert_eq!(p.project.as_str(), "myapp");
            Ok(BaselineView {
                exists: false,
                origin: BaselineOrigin::Seed,
                updated: None,
                project_items: vec![],
                services: Default::default(),
            })
        });
        let out = run_cmd(&h, &["compose-baseline", "myapp"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["node"], "box4", "{out}");
        assert_eq!(out["project"], "myapp", "{out}");
        assert_eq!(out["exists"], false, "{out}");
        let calls = h.calls_of(Method::ComposeBaseline);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].params["role"], "admin");
    }

    /// `compose-baseline-set`, `-add` and `-remove` locate the project, ask
    /// the helper as the admin (no preview, no question: the owner is at the
    /// terminal) and print the tool's body: node, project, `changed` and the
    /// structured changes with the reason.
    #[tokio::test]
    async fn compose_baseline_set_add_and_remove_report_their_changes() {
        use hlctrl_core::priv_client::proto::docker_ops::{
            BaselineChange, BaselineItemView, ComposeLocate,
        };
        use hlctrl_priv::baseline::item::Item;
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(|_| Ok(vec![myapp_row("myapp-web-1", "running")]));
        h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no project")));
        h.with_baseline_set(vec![BaselineChange {
            project: hlctrl_priv::proto::types::ProjectName::parse("myapp").unwrap(),
            service: Some("web".into()),
            added: vec![BaselineItemView {
                item: Item::Privileged,
                elevated: true,
            }],
            removed: vec![],
            repinned: true,
            seeded: false,
        }]);
        h.with_baseline_add();
        h.with_baseline_remove();

        let out = run_cmd(
            &h,
            &["compose-baseline-set", "web", "--reason", "re-pin"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4", "{out}");
        assert_eq!(out["project"], "myapp", "{out}");
        assert_eq!(out["changed"], true, "{out}");
        let c = &out["changes"][0];
        assert_eq!(c["service"], "web");
        assert_eq!(c["node"], "box4");
        assert_eq!(c["reason"], "re-pin");
        assert_eq!(c["added"][0]["elevated"], true);
        // The record is copied to the history in git; there is no state clone
        // here, so it is pending, and the change stands.
        assert_eq!(out["history"]["status"], "pending", "{out}");
        let sent = h.calls_of(Method::ComposeBaselineSet);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].params["role"], "admin");
        assert_eq!(sent[0].params["service"], "web");
        assert_eq!(sent[0].params.get("dry_run"), None);

        let out = run_cmd(
            &h,
            &[
                "compose-baseline-add",
                "web",
                "--item",
                r#"{"kind":"cap","name":"NET_RAW"}"#,
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["changes"][0]["added"][0]["item"]["name"], "NET_RAW");
        let sent = h.calls_of(Method::ComposeBaselineAdd);
        assert_eq!(sent[0].params["items"][0]["service"], "web");

        // A project item is under no service; `--compose-service` names one.
        run_cmd(
            &h,
            &[
                "compose-baseline-remove",
                "web",
                "--item",
                r#"{"kind":"include","path":"/srv/x.yml"}"#,
            ],
            &never_asked,
        )
        .await
        .unwrap();
        run_cmd(
            &h,
            &[
                "compose-baseline-remove",
                "web",
                "--compose-service",
                "db",
                "--item",
                r#"{"kind":"privileged"}"#,
            ],
            &never_asked,
        )
        .await
        .unwrap();
        let sent = h.calls_of(Method::ComposeBaselineRemove);
        assert_eq!(sent[0].params.get("service"), None);
        assert_eq!(sent[1].params["service"], "db");
        assert_eq!(sent[1].params["role"], "admin");
    }

    /// A project item takes no `--compose-service`: `add` and `remove` refuse
    /// it as the MCP tools do, before the helper is called.
    #[tokio::test]
    async fn compose_baseline_refuses_a_compose_service_for_a_project_item() {
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(|_| Ok(vec![myapp_row("myapp-web-1", "running")]));
        h.with_baseline_add();
        h.with_baseline_remove();
        for cmd in ["compose-baseline-add", "compose-baseline-remove"] {
            let e = run_cmd(
                &h,
                &[
                    cmd,
                    "web",
                    "--compose-service",
                    "web",
                    "--item",
                    r#"{"kind":"include","path":"/srv/x.yml"}"#,
                ],
                &never_asked,
            )
            .await
            .unwrap_err();
            let msg = format!("{e:#}");
            assert!(msg.contains("--compose-service"), "{cmd}: {msg}");
            assert!(msg.contains("compose_service"), "{cmd}: {msg}");
        }
        assert!(h.calls_of(Method::ComposeBaselineAdd).is_empty());
        assert!(h.calls_of(Method::ComposeBaselineRemove).is_empty());
    }

    /// `compose-baseline-remove` without `--item`, for a project nothing
    /// matches on `--node` (a torn-down one), forgets the node's whole record
    /// as the admin and reports `removed` and its `history`; the arguments
    /// are the tool's: an item for a gone project, none for an existing one,
    /// no `--node`, and `--compose-service` without an item are refused before
    /// the helper is called.
    #[tokio::test]
    async fn compose_baseline_remove_without_an_item_forgets_a_gone_projects_record() {
        use hlctrl_core::priv_client::proto::docker_ops::{ComposeLocate, PsFilter};
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(|p| {
            Ok(match &p.filter {
                PsFilter::Service(s) if s.as_str() == "web" => {
                    vec![myapp_row("myapp-web-1", "running")]
                }
                PsFilter::Project(s) if s.as_str() == "myapp" => {
                    vec![myapp_row("myapp-web-1", "running")]
                }
                _ => vec![],
            })
        });
        h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no project")));
        h.with_baseline_forget();
        h.with_baseline_remove();

        let out = run_cmd(
            &h,
            &[
                "compose-baseline-remove",
                "oldproj",
                "--node",
                "box4",
                "--reason",
                "torn down",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4", "{out}");
        assert_eq!(out["project"], "oldproj", "{out}");
        assert_eq!(out["removed"], true, "{out}");
        // No state clone here: git's copy is pending, the forget stands.
        assert_eq!(out["history"]["status"], "pending", "{out}");
        let sent = h.calls_of(Method::ComposeBaselineForget);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].params["project"], "oldproj");
        assert_eq!(sent[0].params["role"], "admin");
        assert_eq!(sent[0].params.get("dir"), None);

        // A gone project named like another project's service is gone: only
        // the project label counts, so its record is forgotten (`web` is a
        // service of `myapp`).
        let out = run_cmd(
            &h,
            &["compose-baseline-remove", "web", "--node", "box4"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["project"], "web", "{out}");
        assert_eq!(out["removed"], true, "{out}");
        let sent = h.calls_of(Method::ComposeBaselineForget);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].params["project"], "web");

        let refused = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
            let h = &h;
            async move {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                format!("{:#}", run_cmd(h, &args, &never_asked).await.unwrap_err())
            }
        };
        let msg = refused(&[
            "compose-baseline-remove",
            "oldproj",
            "--node",
            "box4",
            "--item",
            r#"{"kind":"privileged"}"#,
        ])
        .await;
        assert!(msg.contains("omit item"), "{msg}");
        let msg = refused(&["compose-baseline-remove", "myapp", "--node", "box4"]).await;
        assert!(msg.contains("exists on box4"), "{msg}");
        let msg = refused(&["compose-baseline-remove", "oldproj"]).await;
        assert!(
            msg.contains("not found") || msg.contains("not_found"),
            "{msg}"
        );
        let msg = refused(&[
            "compose-baseline-remove",
            "oldproj",
            "--node",
            "box4",
            "--compose-service",
            "web",
        ])
        .await;
        assert!(msg.contains("--compose-service"), "{msg}");
        assert_eq!(h.calls_of(Method::ComposeBaselineForget).len(), 2);
        assert!(h.calls_of(Method::ComposeBaselineRemove).is_empty());
    }

    /// The project `web` exists on `--node` and `myapp` has a service named
    /// `web`: `compose-baseline-remove web` without an item refuses naming the
    /// project `web` (the project label is matched, so it is neither
    /// ambiguous nor `myapp`), and forgets nothing.
    #[tokio::test]
    async fn compose_baseline_remove_without_an_item_names_the_project_it_found() {
        use hlctrl_core::priv_client::proto::docker_ops::PsFilter;
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(|p| {
            let mut web_project = myapp_row("web-api-1", "running");
            web_project.project = Some("web".into());
            web_project.service = Some("api".into());
            let mut myapp_web = myapp_row("myapp-web-1", "running");
            myapp_web.service = Some("web".into());
            Ok(match &p.filter {
                PsFilter::Service(s) if s.as_str() == "web" => vec![myapp_web],
                PsFilter::Project(s) if s.as_str() == "web" => vec![web_project],
                _ => vec![],
            })
        });
        h.with_baseline_forget();
        let e = run_cmd(
            &h,
            &["compose-baseline-remove", "web", "--node", "box4"],
            &never_asked,
        )
        .await
        .unwrap_err();
        let msg = format!("{e:#}");
        assert!(msg.contains("project web exists on box4"), "{msg}");
        assert!(h.calls_of(Method::ComposeBaselineForget).is_empty());
    }

    /// A `--node` that cannot be reached is `unreachable`, never "the project
    /// is gone": no record is forgotten on a guess.
    #[tokio::test]
    async fn compose_baseline_remove_on_an_unreachable_node_is_unreachable() {
        let h = FakeHelper::new();
        h.with_baseline_forget();
        let runner = hlctrl_core::test_nodes::Nodes::new()
            .up("other-host", h.clone())
            .down("box4-host", "no route", "no route to host");
        let inv = inventory();
        let cfg = Config::with_state_root("/nonexistent");
        let env = Env {
            inv: &inv,
            cfg: &cfg,
            runner: Arc::new(runner),
            op_resolver: None,
            infra_issues: None,
            infra_missing: Vec::new(),
        };
        let e = execute(
            parse(&["compose-baseline-remove", "oldproj", "--node", "box4"]),
            &env,
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::Unreachable { .. }), "{e:#}");
        assert!(h.calls_of(Method::ComposeBaselineForget).is_empty());
    }

    /// Each change command copies the node's record to the history in the
    /// CLI's own state clone, naming the command and the reason in the
    /// commit, and reports it as `history`; a remote that refuses leaves the
    /// change standing as `pending`.
    #[tokio::test]
    async fn compose_baseline_changes_commit_the_history_through_the_cli_clone() {
        use crate::baseline_history::testing::{State, record_with, serve_record};
        use hlctrl_core::priv_client::proto::docker_ops::{
            BaselineChange, BaselineItemView, ComposeLocate,
        };
        use hlctrl_priv::baseline::item::Item;
        let s = State::new();
        let record = Arc::new(std::sync::Mutex::new(record_with(&["NET_RAW"])));
        let h = FakeHelper::new();
        serve_record(&h, &record);
        h.on::<DockerPs, _>(|_| Ok(vec![myapp_row("myapp-web-1", "running")]));
        h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no project")));
        h.with_baseline_set(vec![BaselineChange {
            project: hlctrl_priv::proto::types::ProjectName::parse("myapp").unwrap(),
            service: Some("web".into()),
            added: vec![BaselineItemView {
                item: Item::Cap {
                    name: "NET_RAW".into(),
                },
                elevated: false,
            }],
            removed: vec![],
            repinned: false,
            seeded: false,
        }]);
        h.with_baseline_add();
        let inv = inventory();
        let cfg = s.cfg();
        let env = Env {
            inv: &inv,
            cfg: &cfg,
            runner: Arc::new(h.clone()),
            op_resolver: None,
            infra_issues: None,
            infra_missing: Vec::new(),
        };

        let out = execute(
            parse(&["compose-baseline-set", "web", "--reason", "re-pin"]),
            &env,
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["history"]["status"], "committed", "{out}");
        let text = s.remote_file("baseline/box4/myapp.json").expect("in git");
        assert!(text.contains("NET_RAW"), "{text}");
        let msg = s.last_message();
        assert!(
            msg.starts_with("baseline(box4/myapp): record created"),
            "{msg}"
        );
        assert!(
            msg.contains("reason: re-pin\ntool: hlctrl compose-baseline-set\n"),
            "{msg}"
        );

        // A refused push: the change stands, the history is pending.
        *record.lock().unwrap() = record_with(&["NET_RAW", "SYS_NICE"]);
        s.refuse_pushes();
        let out = execute(
            parse(&[
                "compose-baseline-add",
                "web",
                "--item",
                r#"{"kind":"cap","name":"SYS_NICE"}"#,
            ]),
            &env,
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["changed"], true, "{out}");
        assert_eq!(out["history"]["status"], "pending", "{out}");
        assert_eq!(h.calls_of(Method::ComposeBaselineAdd).len(), 1);
        assert!(
            !s.remote_file("baseline/box4/myapp.json")
                .unwrap()
                .contains("SYS_NICE")
        );
    }

    /// A malformed item or service name is refused before the helper is
    /// asked, as the MCP tools refuse it.
    #[tokio::test]
    async fn compose_baseline_changes_refuse_bad_input_before_the_helper() {
        let h = FakeHelper::new();
        h.on::<DockerPs, _>(|_| Ok(vec![myapp_row("myapp-web-1", "running")]));
        h.with_baseline_add();
        h.with_baseline_remove();
        for item in [
            r#"{"kind":"cap"}"#,
            r#"{"kind":"cap","name":"X","rw":true}"#,
            "not json",
            r#""privileged""#,
        ] {
            for cmd in ["compose-baseline-add", "compose-baseline-remove"] {
                let e = run_cmd(&h, &[cmd, "web", "--item", item], &never_asked)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(hl(&e), HlError::InvalidInput { .. }),
                    "{item}: {e:?}"
                );
            }
        }
        let e = run_cmd(
            &h,
            &[
                "compose-baseline-add",
                "web",
                "--compose-service",
                "bad name!",
                "--item",
                r#"{"kind":"privileged"}"#,
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.calls_of(Method::ComposeBaselineAdd).is_empty());
        assert!(h.calls_of(Method::ComposeBaselineRemove).is_empty());
    }

    #[tokio::test]
    async fn node_stats_asks_as_the_admin_and_names_the_node() {
        use hlctrl_core::priv_client::proto::system_ops::{SystemStats, SystemStatsResult};
        let h = FakeHelper::new();
        h.on::<SystemStats, _>(|_| Ok(SystemStatsResult::default()));
        let args = ["node-stats", "box4", "--window", "5", "--top", "3"];
        let out = run_cmd(&h, &args, &never_asked).await.unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["processes"], Value::Null);
        assert_eq!(
            h.calls_of(Method::SystemStats)[0].params,
            json!({"role": "admin", "window_seconds": 5, "top": 3})
        );
        for bad in [["--window", "0"], ["--window", "31"], ["--top", "51"]] {
            let e = run_cmd(&h, &["node-stats", "box4", bad[0], bad[1]], &never_asked)
                .await
                .unwrap_err();
            assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        }
        let e = run_cmd(&h, &["node-stats", "nope"], &never_asked)
            .await
            .unwrap_err();
        assert!(matches!(hl(&e), HlError::UnknownNode { .. }), "{e:?}");
        assert_eq!(h.calls_of(Method::SystemStats).len(), 1);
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
        let out = run_cmd(&h, &["docker-image-ls", "box4"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["images"][0]["repository"], "nginx");
        let out = run_cmd(&h, &["docker-df", "box4"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["node"], "box4");
        let out = run_cmd(
            &h,
            &[
                "docker-image-prune",
                "box4",
                "--unused-older-than-hours",
                "24",
                "-y",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["space_reclaimed"], "0B");
        // `--no-changelog` withholds only the entry: the prune still runs.
        let out = run_cmd(
            &h,
            &[
                "docker-image-prune",
                "box4",
                "--unused-older-than-hours",
                "24",
                "--reason",
                "disk full",
                "--no-changelog",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["space_reclaimed"], "0B");
        assert_eq!(
            out["changelog"],
            json!({"logged": false, "reason": "suppressed"})
        );
        assert_eq!(h.calls_of(Method::DockerImagePrune).len(), 2);
        // `--changelog` asks for it (attempted: the test state clone does not
        // exist, so it is reported, not raised).
        let out = run_cmd(
            &h,
            &[
                "docker-image-prune",
                "box4",
                "--unused-older-than-hours",
                "24",
                "--reason",
                "disk full",
                "--changelog",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert!(out["changelog"].get("error").is_some(), "{out}");
        let out = run_cmd(
            &h,
            &["lock-status", "box4", "--project", "myapp"],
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

    fn volume(
        name: &str,
        project: Option<&str>,
        containers: &[(&str, bool)],
    ) -> hlctrl_priv::proto::docker_ops::VolumeDetail {
        use hlctrl_priv::proto::docker_ops::{VolumeDetail, VolumeUser};
        VolumeDetail {
            name: name.into(),
            driver: "local".into(),
            project: project.map(str::to_string),
            containers: containers
                .iter()
                .map(|(c, r)| VolumeUser {
                    container: (*c).into(),
                    running: *r,
                })
                .collect(),
            orphan: containers.is_empty(),
            ..Default::default()
        }
    }

    /// `docker-volumes` and `docker-volume-remove` answer as the MCP tools
    /// do: the same filters, the same refusals, the post-state, and no
    /// confirmation.
    #[tokio::test]
    async fn docker_volume_commands_share_the_tools_rules() {
        let h = FakeHelper::new();
        h.with_volume_store(vec![
            volume("web_data", Some("web"), &[("web-1", true)]),
            volume("web_old", Some("web"), &[]),
            volume("api_old", Some("api"), &[]),
        ]);
        let out = run_cmd(
            &h,
            &[
                "docker-volumes",
                "box4",
                "--orphans-only",
                "--project",
                "web",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["volumes"].as_array().unwrap().len(), 1);
        assert_eq!(out["volumes"][0]["name"], "web_old");
        let e = run_cmd(
            &h,
            &["docker-volumes", "box4", "--project", "we*"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");

        let e = run_cmd(
            &h,
            &["docker-volume-remove", "box4", "web_data"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::Helper { .. }), "{e:?}");
        for bad in ["web_*", "-x", "a/b"] {
            let e = run_cmd(
                &h,
                &["docker-volume-remove", "box4", "--", bad],
                &never_asked,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { .. }),
                "{bad}: {e:?}"
            );
        }
        assert_eq!(h.calls_of(Method::DockerVolumeRemove).len(), 1);
        let out = run_cmd(
            &h,
            &[
                "docker-volume-remove",
                "box4",
                "web_old",
                "--expect-project",
                "web",
                "-y",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["name"], "web_old");
        assert_eq!(out["exists"], false);
        assert_eq!(out["residual"][0]["name"], "web_data");
        assert_eq!(
            h.calls_of(Method::DockerVolumeRemove)[1].params["role"],
            "admin"
        );
    }

    /// `--preflight` parses on `docker-volume-remove`.
    #[test]
    fn volume_remove_preflight_parses() {
        assert!(matches!(
            parse(&[
                "docker-volume-remove",
                "box4",
                "web_old",
                "--preflight",
                "--expect-project",
                "web",
            ]),
            NodeCmd::Runtime(RuntimeCmd::DockerVolumeRemove {
                preflight: true,
                expect_project: Some(_),
                ..
            })
        ));
        assert!(matches!(
            parse(&["docker-volume-remove", "box4", "web_old"]),
            NodeCmd::Runtime(RuntimeCmd::DockerVolumeRemove {
                preflight: false,
                ..
            })
        ));
    }

    /// `--preflight` is the tool's preflight: the same row, the same refusals,
    /// and no `docker.volume_remove` reaches the node.
    #[tokio::test]
    async fn docker_volume_remove_preflight_reads_and_never_removes() {
        let h = FakeHelper::new();
        h.with_volume_store(vec![
            volume("web_data", Some("web"), &[("web-1", true)]),
            volume("web_old", Some("web"), &[]),
        ]);
        let out = run_cmd(
            &h,
            &[
                "docker-volume-remove",
                "box4",
                "web_old",
                "--preflight",
                "--expect-project",
                "web",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["name"], "web_old");
        assert_eq!(out["project"], "web");
        assert_eq!(out["would"], "remove");
        assert!(out.get("would_refuse").is_none(), "{out}");
        // Not a removal's result: no post-state, no changelog.
        assert!(out.get("exists").is_none(), "{out}");
        assert!(out.get("changelog").is_none(), "{out}");
        assert!(h.calls_of(Method::DockerVolumeRemove).is_empty());

        let out = run_cmd(
            &h,
            &["docker-volume-remove", "box4", "web_data", "--preflight"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["would"], "refuse", "{out}");
        assert_eq!(out["would_refuse"]["data"]["reason"], "in_use");
        assert_eq!(out["containers"][0]["container"], "web-1");
        assert!(h.calls_of(Method::DockerVolumeRemove).is_empty());

        // The call refusals are the removal's own.
        let e = run_cmd(
            &h,
            &["docker-volume-remove", "box4", "gone", "--preflight"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
        let e = run_cmd(
            &h,
            &["docker-volume-remove", "box4", "web_*", "--preflight"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.calls_of(Method::DockerVolumeRemove).is_empty());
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
                abs_path: format!("/srv/apps/{}", p.path.rel()),
            })
        });
        let inv = Inventory::from_str(
            "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n    \
             docker_root: /srv/apps\n    enabled: true\n",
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
            op_resolver: None,
            infra_issues: None,
            infra_missing: Vec::new(),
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
        h.on::<hlctrl_core::priv_client::proto::fs_ops::PathStat, _>(|_| {
            Err(HelperError::new(ErrorKind::NotFound, "no such file"))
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
        // The read-back: the node no longer has the path.
        assert_eq!(out["exists"], false, "{out}");
        assert_eq!(h.sessions().len(), 1);
        assert_eq!(h.sessions()[0].params.holder.op, "file.remove");
        assert!(matches!(
            h.sessions()[0].params.holder.tool,
            hlctrl_core::priv_client::proto::ops::HolderTool::Cli
        ));
    }

    #[tokio::test]
    async fn file_remove_invalid_takes_no_lock_and_a_refusal_is_typed() {
        let (h, inv) = file_helper();
        h.on::<FileRemove, _>(|_| panic!("removed"));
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

        // No `--yes` needed: nothing is asked.
        h.on::<FileRemove, _>(|_| Err(HelperError::new(ErrorKind::Denied, "floored")));
        let e = run_file_cmd(
            &h,
            &inv,
            &["file-remove", "myapp", "--path", "a"],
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

    // ---- `--preflight` -----------------------------------------------------
    //
    // A preflight reports what the removal would do, from the reads it would
    // do first. It opens no lock session, so nothing is locked, snapshotted,
    // asked or logged, and no removal op runs.

    fn dir_stat() -> Stat {
        Stat {
            kind: Kind::Dir,
            size: 4096,
            ..stat()
        }
    }

    fn list_entry(rel: &str) -> hlctrl_core::priv_client::proto::fs_ops::DirEntry {
        hlctrl_core::priv_client::proto::fs_ops::DirEntry {
            rel: rel.into(),
            kind: Kind::File,
            size: 4,
            mtime_ns: 1_700_000_000_500_000_000,
            uid: Some(1),
            gid: Some(1),
            owner: Some("app".into()),
            group: Some("app".into()),
            mode: Some(0o100644),
            nlink: Some(1),
            symlink_target: None,
        }
    }

    #[test]
    fn preflight_parses_on_both_removals() {
        assert!(matches!(
            parse(&["file-remove", "myapp", "--path", "a", "--preflight"]),
            NodeCmd::FileTree(FileTreeCmd::FileRemove {
                preflight: true,
                ..
            })
        ));
        assert!(matches!(
            parse(&[
                "dir-remove",
                "myapp",
                "--path",
                "d",
                "--preflight",
                "--recursive"
            ]),
            NodeCmd::FileTree(FileTreeCmd::DirRemove {
                preflight: true,
                recursive: true,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn file_remove_preflight_reports_the_target_and_touches_nothing() {
        use hlctrl_core::priv_client::proto::fs_ops::PathStat;
        let (h, inv) = file_helper();
        h.on::<FileRemove, _>(|_| panic!("removed"));
        h.on::<PathStat, _>(|_| Ok(stat()));
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-remove",
                "myapp",
                "--path",
                "conf/a.yml",
                "--preflight",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["kind"], "file", "{out}");
        assert_eq!(out["path"], "/srv/apps/myapp/conf/a.yml");
        assert_eq!(out["exists"], true);
        assert_eq!(out["before"]["mode"], "0644");
        assert_eq!(out["before"]["size"], 4);
        assert_eq!(out["would"], "remove");
        // Not a removal result: no applied change, no changelog, no read-back.
        assert!(out.get("applied").is_none(), "{out}");
        assert!(out.get("changelog").is_none(), "{out}");
        assert!(out.get("would_refuse").is_none(), "{out}");
        assert!(h.sessions().is_empty(), "a preflight takes no lock");
        assert!(h.calls_of(Method::FileRemove).is_empty());
    }

    #[tokio::test]
    async fn file_remove_preflight_of_a_missing_path_would_do_nothing() {
        use hlctrl_core::priv_client::proto::fs_ops::PathStat;
        let (h, inv) = file_helper();
        h.on::<FileRemove, _>(|_| panic!("removed"));
        h.on::<PathStat, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no such file")));
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-remove",
                "myapp",
                "--path",
                "conf/gone.yml",
                "--preflight",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["exists"], false, "{out}");
        assert_eq!(out["would"], "nothing");
        assert!(out.get("before").is_none(), "{out}");
        assert!(out.get("would_refuse").is_none(), "{out}");
        assert!(h.sessions().is_empty());
    }

    /// A non-empty directory is the removal's `not_empty`, reported as a
    /// refusal with the entries beside it, not as a failed command.
    #[tokio::test]
    async fn dir_remove_preflight_reports_a_refusal_and_the_entries() {
        use hlctrl_core::priv_client::proto::fs_ops::{DirList, DirListResult, PathStat};
        let (h, inv) = file_helper();
        h.on::<hlctrl_core::priv_client::proto::fs_ops::DirRemove, _>(|_| panic!("removed"));
        h.on::<PathStat, _>(|_| Ok(dir_stat()));
        h.on::<DirList, _>(|_| {
            Ok(DirListResult {
                entries: vec![list_entry("a.yml")],
                hidden: 0,
                truncated: false,
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &["dir-remove", "myapp", "--path", "conf", "--preflight"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["kind"], "dir", "{out}");
        assert_eq!(out["exists"], true);
        assert_eq!(out["entries"][0], "/srv/apps/myapp/conf/a.yml");
        assert_eq!(out["would_refuse"]["error"], "helper");
        assert_eq!(out["would_refuse"]["kind"], "conflict");
        assert_eq!(out["would_refuse"]["data"]["reason"], "not_empty");
        assert!(h.sessions().is_empty());
        assert!(h.calls_of(Method::DirRemove).is_empty());
    }

    /// `--recursive --preflight` is the tree removal's dry run: the counts
    /// come back, the tree stays where it is.
    #[tokio::test]
    async fn dir_remove_preflight_of_a_tree_is_the_helpers_dry_run() {
        use hlctrl_core::priv_client::proto::fs_ops::{
            DirRemoveTree, DirRemoveTreeResult, PathStat,
        };
        let (h, inv) = file_helper();
        h.on::<hlctrl_core::priv_client::proto::fs_ops::DirRemove, _>(|_| panic!("removed"));
        h.on::<PathStat, _>(|_| Ok(dir_stat()));
        h.on::<DirRemoveTree, _>(|p| {
            assert!(p.dry_run, "only the dry run");
            Ok(DirRemoveTreeResult {
                entries: 12,
                bytes: 3456,
                removed: false,
                before: Some(dir_stat()),
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "dir-remove",
                "myapp",
                "--path",
                "conf",
                "--recursive",
                "--preflight",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["entry_count"], 12, "{out}");
        assert_eq!(out["bytes"], 3456);
        assert_eq!(out["would"], "remove");
        assert!(h.sessions().is_empty());
        let calls = h.calls_of(Method::DirRemoveTree);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].params["dry_run"], true);
    }

    /// A target the node's floor refuses is a refusal the preflight reports,
    /// not a command that fails.
    #[tokio::test]
    async fn dir_remove_preflight_reports_a_denied_target() {
        use hlctrl_core::priv_client::proto::fs_ops::PathStat;
        let (h, inv) = file_helper();
        h.on::<PathStat, _>(|_| Err(HelperError::new(ErrorKind::Denied, "secret path")));
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-remove",
                "myapp",
                "--path",
                "secrets/api.key",
                "--preflight",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["would_refuse"]["error"], "denied", "{out}");
        assert_eq!(out["exists"], false);
        assert!(h.sessions().is_empty());
    }

    // ---- the read-back after a removal -------------------------------------
    //
    // The removal says what the node did; the read-back says whether the
    // thing is gone. The MCP tool and this command render the same `exists`,
    // from the same shared code, so neither caller can lose it.

    #[tokio::test]
    async fn file_remove_reports_verify_failed_when_the_path_is_still_there() {
        use hlctrl_core::priv_client::proto::fs_ops::PathStat;
        let (h, inv) = file_helper();
        h.on::<FileRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat()),
                after: None,
            })
        });
        h.on::<PathStat, _>(|_| Ok(stat()));
        let e = run_file_cmd(
            &h,
            &inv,
            &["file-remove", "myapp", "--path", "conf/a.yml", "-y"],
            &never_asked,
        )
        .await
        .unwrap_err();
        match hl(&e) {
            HlError::VerifyFailed { message, data } => {
                assert!(message.contains("conf/a.yml"), "{message}");
                assert_eq!(data["what"], "path");
                assert_eq!(data["exists"], true);
            }
            other => panic!("{other:?}"),
        }
        // The CLI's own error body keeps the code and the read-back.
        let body = error_json(&e);
        assert_eq!(body["error"], "verify_failed");
        assert_eq!(body["data"]["exists"], true);
    }

    /// A read-back the node could not answer is not the removal's failure: the
    /// file is gone as far as the node said, and `exists` is null.
    #[tokio::test]
    async fn file_remove_reports_exists_null_when_the_read_back_fails() {
        use hlctrl_core::priv_client::proto::fs_ops::PathStat;
        let (h, inv) = file_helper();
        h.on::<FileRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat()),
                after: None,
            })
        });
        h.on::<PathStat, _>(|_| Err(HelperError::new(ErrorKind::Internal, "helper died")));
        let out = run_file_cmd(
            &h,
            &inv,
            &["file-remove", "myapp", "--path", "conf/a.yml", "-y"],
            &never_asked,
        )
        .await
        .unwrap();
        assert!(out["exists"].is_null(), "{out}");
    }
    #[tokio::test]
    async fn dir_create_sends_the_attrs_and_reports_created() {
        use hlctrl_core::priv_client::proto::fs_ops::{DirCreate, DirCreateResult};
        let (h, inv) = file_helper();
        h.on::<DirCreate, _>(|p| {
            assert_eq!(p.path.rel().as_str(), "myapp/build");
            assert!(!p.parents);
            assert_eq!(p.mode.map(|m| m.bits()), Some(0o750));
            Ok(DirCreateResult {
                created: vec![p.path.rel().clone()],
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
                abs_path: format!("/srv/apps/{}", p.path.rel()),
            })
        });
        h.on_ctx::<FileRead, _>(move |ctx, _| {
            ctx.write_output(STREAM_OUT, content.as_bytes())?;
            Ok(FileReadResult {
                stat: stat(),
                sha256: Sha256Hex::of(content.as_bytes()),
                size: content.len() as u64,
                redactions: 0,
                scrub_incomplete: false,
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

    /// `secret-wire` edits the compose file through the write path, asks
    /// nothing, and sends no value anywhere.
    #[tokio::test]
    async fn secret_wire_writes_the_env_file_entry_under_the_lock() {
        use hlctrl_core::priv_client::proto::docker_ops::{ComposeConfig, ConfigReport};
        let (h, inv, writes) = content_helper("services:\n  myapp:\n    image: x\n", true);
        h.on_ctx::<ComposeConfig, _>(|ctx, p| {
            if let Some(c) = &p.candidate {
                ctx.read_input(&c.content)?;
            }
            Ok(ConfigReport {
                ok: true,
                ..ConfigReport::default()
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "secret-wire",
                "myapp",
                "--env-file",
                "app.env",
                "--no-changelog",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(
            writes.lock().unwrap()[0].1,
            "services:\n  myapp:\n    image: x\n    env_file:\n      - ./secrets/app.env\n"
        );
        assert_eq!(out["changed"], true);
        assert_eq!(out["service"], "myapp");
        assert_eq!(out["path"], "/srv/apps/myapp/compose.yaml");
        assert_eq!(h.sessions()[0].params.holder.op, "secret.wire");

        // One form only, a plain name: refused before any node is asked.
        let before = h.calls().len();
        for args in [
            &["secret-wire", "myapp"][..],
            &["secret-wire", "myapp", "--env-file", "pw"],
            &["secret-wire", "myapp", "--file-var", "PW"],
            &[
                "secret-wire",
                "myapp",
                "--file-var",
                "PW_FILE",
                "--name",
                "pw",
            ],
        ] {
            let e = run_file_cmd(&h, &inv, args, &never_asked)
                .await
                .unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { .. }),
                "{args:?}: {e:?}"
            );
        }
        assert_eq!(h.calls().len(), before);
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
        assert_eq!(out["node"], "box4");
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

    /// `--no-changelog` writes no entry although a reason was given, and the
    /// output says it was suppressed (#181).
    #[tokio::test]
    async fn file_edit_with_no_changelog_writes_no_entry() {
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
                "--reason",
                "comment typo",
                "--no-changelog",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(
            out["changelog"],
            json!({"logged": false, "reason": "suppressed"})
        );
    }

    #[tokio::test]
    async fn file_edit_with_edits_and_content_is_refused_before_reading_stdin() {
        let (h, inv, _writes) = content_helper("x\n", true);
        let sha = sha_of("x\n");
        // `-` for both would read stdin twice; the pair is refused unread,
        // with the MCP tool's message.
        for content_arg in ["--content-file", "--content"] {
            let e = run_file_cmd(
                &h,
                &inv,
                &[
                    "file-edit",
                    "myapp",
                    "--path",
                    "a",
                    "--edits-file",
                    "-",
                    content_arg,
                    "-",
                    "--read-sha256",
                    &sha,
                ],
                &never_asked,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { message }
                    if message == "supply either edits or content, not both"),
                "{e:?}"
            );
        }
        assert!(h.sessions().is_empty());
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

    /// `--root` with `--node` addresses a path by policy root, as the MCP
    /// tools' `root` does: a nested directory in no project, locked by its
    /// top-level directory; the same address rules refuse the same input.
    #[tokio::test]
    async fn file_write_by_root_writes_a_path_in_no_project() {
        use hlctrl_core::priv_client::proto::docker_ops::{ComposeDiscover, DiscoverResult};
        let (h, inv, writes) = content_helper("", false);
        h.on::<ComposeDiscover, _>(|_| {
            Ok(DiscoverResult {
                projects: vec![],
                skipped: vec![],
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-write",
                "--root",
                "apps",
                "--node",
                "box4",
                "--path",
                "corpus/case-1/out.txt",
                "--content",
                "out\n",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["created"], true);
        assert_eq!(out["path"], "/srv/apps/corpus/case-1/out.txt");
        assert_eq!(writes.lock().unwrap()[0].1, "out\n");
        let keys: Vec<String> = h.sessions()[0]
            .params
            .keys
            .iter()
            .map(|k| k.name.clone())
            .collect();
        assert_eq!(keys, ["corpus"]);

        // A compose file in no project could not be validated: refused.
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "file-write",
                "--root",
                "apps",
                "--node",
                "box4",
                "--path",
                "corpus/compose.yaml",
                "--content",
                "services: {}\n",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::Denied { .. }), "{e:?}");
        assert_eq!(writes.lock().unwrap().len(), 1);
    }

    /// `--node` alone takes an absolute path: a host file outside the roots
    /// is written as the admin the CLI is, with no lock, no snapshot and no
    /// question; a relative path with no service or root is refused by the
    /// shared parser before the node is asked.
    #[tokio::test]
    async fn file_write_by_absolute_path_writes_a_host_file() {
        use hlctrl_core::priv_client::proto::fs_ops::{FileWrite, PathResolve, PathResolveResult};
        use hlctrl_core::priv_client::proto::types::FsPathRef;
        let (h, inv, writes) = content_helper("", false);
        h.on::<PathResolve, _>(|p| {
            Ok(PathResolveResult {
                exists: false,
                kind: None,
                abs_path: p.path.to_string(),
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-write",
                "--node",
                "box4",
                "--path",
                "/etc/app.conf",
                "--content",
                "x\n",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["created"], true, "{out}");
        assert_eq!(out["path"], "/etc/app.conf");
        assert_eq!(out["snapshot"], Value::Null, "{out}");
        assert_eq!(writes.lock().unwrap()[0].1, "x\n");
        let sent = h.calls_of(Method::FileWrite);
        let p: <FileWrite as hlctrl_core::priv_client::proto::Op>::Params =
            serde_json::from_value(sent[0].params.clone()).unwrap();
        assert!(matches!(p.path, FsPathRef::Abs(ref a) if a.to_string() == "/etc/app.conf"));
        assert!(
            h.sessions().is_empty(),
            "no lock is taken outside the roots"
        );

        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "file-write",
                "--node",
                "box4",
                "--path",
                "etc/app.conf",
                "--content",
                "x\n",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert_eq!(writes.lock().unwrap().len(), 1);
    }

    /// An admin's absolute path outside the roots: a missing parent is made
    /// by `dir.create` on the absolute parent, and reported absolute.
    #[tokio::test]
    async fn file_write_by_absolute_path_creates_a_missing_parent() {
        use hlctrl_core::priv_client::proto::fs_ops::{
            DirCreate, DirCreateResult, PathResolve, PathResolveResult,
        };
        use hlctrl_core::priv_client::proto::types::{FsPathRef, RelPath};
        let (h, inv, writes) = content_helper("", false);
        h.on::<PathResolve, _>(|p| {
            let abs = p.path.to_string();
            if abs.starts_with("/etc/app/") {
                return Err(HelperError::new(
                    ErrorKind::NotFound,
                    "parent directory does not exist",
                )
                .with("target", abs.as_str()));
            }
            Ok(PathResolveResult {
                exists: false,
                kind: None,
                abs_path: abs,
            })
        });
        h.on::<DirCreate, _>(|p| {
            assert!(p.parents);
            assert!(matches!(&p.path, FsPathRef::Abs(a) if a.to_string() == "/etc/app/d"));
            Ok(DirCreateResult {
                created: vec![
                    RelPath::parse("etc/app").unwrap(),
                    RelPath::parse("etc/app/d").unwrap(),
                ],
                before: None,
                after: Some(stat()),
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-write",
                "--node",
                "box4",
                "--path",
                "/etc/app/d/x.conf",
                "--content",
                "x\n",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["created"], true, "{out}");
        assert_eq!(out["created_dirs"], json!(["/etc/app", "/etc/app/d"]));
        assert_eq!(writes.lock().unwrap()[0].1, "x\n");
        assert_eq!(h.calls_of(Method::DirCreate).len(), 1);
    }

    #[tokio::test]
    async fn file_write_creates_a_missing_parent_and_reports_it() {
        use hlctrl_core::priv_client::proto::fs_ops::{
            DirCreate, DirCreateResult, PathResolve, PathResolveResult,
        };
        let (h, inv, writes) = content_helper("", false);
        // The helper's `path.resolve`: `not_found` naming the path itself
        // while its parent is missing, as `locate` answers.
        h.on::<PathResolve, _>(|p| {
            let abs = format!("/srv/apps/{}", p.path.rel());
            if p.path.rel().as_str().starts_with("myapp/new/") {
                return Err(HelperError::new(
                    ErrorKind::NotFound,
                    "parent directory does not exist",
                )
                .with("target", abs.as_str()));
            }
            Ok(PathResolveResult {
                exists: false,
                kind: None,
                abs_path: abs,
            })
        });
        h.on::<DirCreate, _>(|p| {
            assert!(p.parents);
            assert_eq!(p.path.rel().as_str(), "myapp/new/deep");
            Ok(DirCreateResult {
                created: vec![
                    hlctrl_core::priv_client::proto::types::RelPath::parse("myapp/new").unwrap(),
                    hlctrl_core::priv_client::proto::types::RelPath::parse("myapp/new/deep")
                        .unwrap(),
                ],
                before: None,
                after: Some(stat()),
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "file-write",
                "myapp",
                "--path",
                "new/deep/x.txt",
                "--content",
                "x\n",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["created"], true);
        assert_eq!(out["path"], "/srv/apps/myapp/new/deep/x.txt");
        assert_eq!(
            out["created_dirs"],
            json!(["/srv/apps/myapp/new", "/srv/apps/myapp/new/deep"])
        );
        assert_eq!(writes.lock().unwrap()[0].1, "x\n");
        let order: Vec<_> = h
            .calls()
            .into_iter()
            .filter(|c| matches!(c.method, Method::DirCreate | Method::FileWrite))
            .map(|c| (c.method, c.in_session))
            .collect();
        assert_eq!(
            order,
            [(Method::DirCreate, true), (Method::FileWrite, true)]
        );

        // A directory is still one level per call.
        let e = run_file_cmd(
            &h,
            &inv,
            &["dir-create", "myapp", "--path", "new/deep/sub"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
        assert_eq!(h.calls_of(Method::DirCreate).len(), 1);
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
            assert_eq!(p.path.rel().as_str(), "myapp/a.conf");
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
        assert_eq!(out["node"], "box4");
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
            assert_eq!(p.to.rel().as_str(), "myapp/b");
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

    /// `dir-remove --recursive` is `dir.remove_tree` in one lock session,
    /// never a dry run, with no confirmation; the body counts what went.
    #[tokio::test]
    async fn dir_remove_recursive_removes_the_tree_in_one_lock_session() {
        use hlctrl_core::priv_client::proto::fs_ops::{DirRemoveTree, DirRemoveTreeResult};
        let (h, inv) = file_helper();
        h.on::<DirRemove, _>(|_| panic!("dir.remove ran for --recursive"));
        h.on::<DirRemoveTree, _>(|p| {
            assert!(!p.dry_run);
            assert_eq!(p.path.rel().as_str(), "myapp/d");
            Ok(DirRemoveTreeResult {
                entries: 7,
                bytes: 99,
                removed: true,
                before: Some(stat()),
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &["dir-remove", "myapp", "--path", "d", "--recursive"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["entries"], 7, "{out}");
        assert_eq!(out["bytes"], 99, "{out}");
        assert_eq!(out["path"], "/srv/apps/myapp/d");
        let sessions = h.sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].params.holder.op, "dir.remove_tree");
        assert!(h.calls_of(Method::DirRemoveTree)[0].in_session);
    }

    // ---- --reason and the changelog ---------------------------------------------

    /// The result tried a changelog entry (the test state clone does not
    /// exist, so it reports why it was not written).
    fn assert_logged_attempt(out: &Value, what: &str) {
        assert_eq!(out["changelog"]["logged"], false, "{what}: {out}");
        assert!(out["changelog"].get("error").is_some(), "{what}: {out}");
    }

    fn assert_no_reason(out: &Value, what: &str) {
        assert_eq!(out["changelog"]["reason"], "no reason", "{what}: {out}");
    }

    #[tokio::test]
    async fn file_commands_carry_the_reason_to_the_lock_and_the_changelog() {
        use hlctrl_core::priv_client::proto::fs_ops::{DirCreate, DirCreateResult, FileRename};
        let (h, inv) = file_helper();
        h.on::<FileRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat()),
                after: None,
            })
        });
        h.on::<DirRemove, _>(|_| {
            Ok(Mutated {
                before: Some(stat()),
                after: None,
            })
        });
        h.on::<FileRename, _>(|_| {
            Ok(Mutated {
                before: Some(stat()),
                after: Some(stat()),
            })
        });
        h.on::<DirCreate, _>(|p| {
            Ok(DirCreateResult {
                created: vec![p.path.rel().clone()],
                before: None,
                after: Some(stat()),
            })
        });
        let cases: [(&str, &[&str]); 4] = [
            (
                "file.remove",
                &["file-remove", "myapp", "--path", "a", "-y"],
            ),
            ("dir.create", &["dir-create", "myapp", "--path", "d"]),
            ("dir.remove", &["dir-remove", "myapp", "--path", "d", "-y"]),
            (
                "file.rename",
                &["file-rename", "myapp", "--from", "a", "--to", "b"],
            ),
        ];
        for (op, args) in cases {
            let out = run_file_cmd(&h, &inv, args, &never_asked).await.unwrap();
            assert_no_reason(&out, op);
            let mut with = args.to_vec();
            with.extend(["--reason", "because"]);
            let out = run_file_cmd(&h, &inv, &with, &never_asked).await.unwrap();
            assert_logged_attempt(&out, op);
        }
        let sessions = h.sessions();
        assert_eq!(sessions.len(), 8);
        for (i, (op, _)) in cases.iter().enumerate() {
            assert_eq!(sessions[2 * i].params.holder.op, *op);
            assert_eq!(sessions[2 * i].params.holder.reason, None);
            assert_eq!(
                sessions[2 * i + 1].params.holder.reason.as_deref(),
                Some("because"),
                "{op}"
            );
        }

        // A directory that was already there changed nothing: no attempt.
        h.on::<DirCreate, _>(|_| {
            Ok(DirCreateResult {
                created: vec![],
                before: Some(stat()),
                after: Some(stat()),
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &["dir-create", "myapp", "--path", "d", "--reason", "because"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["created"], false);
        assert!(out["changelog"].is_null(), "{out}");
    }

    #[tokio::test]
    async fn zfs_and_docker_changes_log_only_with_a_reason() {
        use hlctrl_core::priv_client::proto::zfs_ops::{ZfsShare, ZfsShareResult};
        let h = zfs_helper();
        let v = |s: &str| PropValue {
            value: s.into(),
            source: "local".into(),
        };
        h.on::<ZfsCreate, _>(|p| {
            Ok(ZfsCreateResult {
                dataset: p.dataset.clone(),
                mountpoint: None,
                after: None,
                warnings: vec![],
            })
        });
        h.on::<ZfsSet, _>(move |_| {
            Ok(PropChangeResult {
                prop: SetProp::parse("atime").unwrap(),
                before: v("on"),
                after: v("off"),
            })
        });
        h.on::<ZfsInherit, _>(move |_| {
            Ok(PropChangeResult {
                prop: SetProp::parse("atime").unwrap(),
                before: PropValue {
                    value: "off".into(),
                    source: "local".into(),
                },
                after: PropValue {
                    value: "on".into(),
                    source: "default".into(),
                },
            })
        });
        h.on::<ZfsShare, _>(|_| {
            Ok(ZfsShareResult {
                sharenfs: "on".into(),
            })
        });
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![row("pool/app@pre-a", 1)],
                hidden: 0,
            })
        });
        h.on::<ZfsRollback, _>(|p| {
            Ok(ZfsRollbackResult {
                rolled_back_to: p.snapshot.clone(),
                destroyed: vec![],
            })
        });
        h.on::<ZfsDestroySnapshot, _>(|_| Ok(Default::default()));
        h.on::<DockerImagePrune, _>(|_| {
            Ok(ImagePruneResult {
                deleted: vec![],
                untagged: vec![],
                space_reclaimed: "0B".into(),
            })
        });
        let cases: [&[&str]; 7] = [
            &["dataset-create", "pool/new"],
            &["dataset-set", "pool/app", "atime", "off", "-y"],
            &["dataset-inherit", "pool/app", "atime", "-y"],
            &["dataset-share", "pool/app"],
            &["dataset-rollback", "pool/app@pre-a", "-y"],
            // A snapshot the listing no longer shows once destroyed.
            &["snapshot-destroy", "pool/app@pre-b", "-y"],
            &["docker-image-prune", "box4", "-y"],
        ];
        for args in cases {
            let out = run_cmd(&h, args, &never_asked).await.unwrap();
            assert_no_reason(&out, args[0]);
            let mut with = args.to_vec();
            with.extend(["--reason", "because"]);
            let out = run_cmd(&h, &with, &never_asked).await.unwrap();
            assert_logged_attempt(&out, args[0]);
        }
    }

    #[tokio::test]
    async fn snapshot_list_prints_the_listing_for_the_node_with_holds() {
        use hlctrl_core::priv_client::proto::zfs_ops::{
            DatasetRow, HoldRow, ZfsHolds, ZfsList, ZfsListResult,
        };
        let h = zfs_helper();
        h.on::<ZfsList, _>(|_| {
            Ok(ZfsListResult {
                rows: ["pool/app", "pool/app/sub"]
                    .iter()
                    .map(|n| DatasetRow {
                        name: (*n).into(),
                        used: Some(1),
                        avail: Some(1),
                        refer: Some(1),
                        mountpoint: Some(format!("/{n}")),
                        mounted: Some(true),
                        ..DatasetRow::default()
                    })
                    .collect(),
                hidden: 0,
            })
        });
        h.on::<ZfsSnapshots, _>(|p| {
            let ds = p.root.to_string();
            let mut r = row(&format!("{ds}@pre-a"), 1);
            r.userrefs = 1;
            Ok(ZfsSnapshotsResult {
                snapshots: vec![r],
                hidden: 0,
            })
        });
        h.on::<ZfsHolds, _>(|p| {
            Ok(p.snapshots
                .iter()
                .map(|s| HoldRow {
                    snapshot: s.clone(),
                    tag: "keep".into(),
                    timestamp: "Mon Jan  1 00:00 2024".into(),
                })
                .collect())
        });
        let out = run_cmd(&h, &["snapshot-list", "pool/app"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["hidden"], 0);
        assert_eq!(out["snapshots"].as_array().unwrap().len(), 1);
        assert_eq!(out["snapshots"][0]["name"], "pool/app@pre-a");
        assert_eq!(out["snapshots"][0]["holds"][0]["tag"], "keep");
        assert!(out["snapshots"][0]["age_seconds"].is_u64());
        assert!(h.calls_of(Method::ZfsList).is_empty());

        let out = run_cmd(
            &h,
            &["snapshot-list", "pool/app", "--recursive"],
            &never_asked,
        )
        .await
        .unwrap();
        let names: Vec<&str> = out["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["pool/app@pre-a", "pool/app/sub@pre-a"]);
    }

    #[tokio::test]
    async fn dataset_diff_resolves_both_snapshots_and_carries_the_tools_fields() {
        use hlctrl_core::priv_client::proto::zfs_ops::{
            DiffChange, DiffEntry, DiffKind, ZfsDiff, ZfsDiffResult,
        };
        let h = zfs_helper();
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![row("pool/app@golden", 1), row("pool/app@now", 2)],
                hidden: 0,
            })
        });
        h.on::<ZfsDiff, _>(|p| {
            assert_eq!(p.limit, Some(5));
            Ok(ZfsDiffResult {
                entries: vec![DiffEntry {
                    change: DiffChange::Added,
                    kind: DiffKind::File,
                    path: "/pool/app/new".into(),
                    new_path: None,
                    link_delta: None,
                }],
                truncated: false,
                hidden: 0,
            })
        });
        let out = run_cmd(
            &h,
            &[
                "dataset-diff",
                "pool/app",
                "--from",
                "golden",
                "--to",
                "now",
                "--limit",
                "5",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["from"], "pool/app@golden");
        assert_eq!(out["to"], "pool/app@now");
        assert_eq!(out["entries"][0]["change"], "added");
        assert_eq!(out["truncated"], false);
        assert_eq!(out["hidden"], 0);
        assert_eq!(
            h.calls_of(Method::ZfsDiff)[0].params["from"],
            "pool/app@golden"
        );

        // The same refusals as the tool, before anything is asked.
        for args in [
            &[
                "dataset-diff",
                "pool/app",
                "--from",
                "now",
                "--to",
                "golden",
            ][..],
            &["dataset-diff", "pool/app", "--from", "g*", "--to", "now"],
            &[
                "dataset-diff",
                "pool/app",
                "--from",
                "pool/x@a",
                "--to",
                "now",
            ],
        ] {
            let e = run_cmd(&h, args, &never_asked).await.unwrap_err();
            assert!(
                matches!(
                    e.downcast_ref::<HlError>(),
                    Some(HlError::InvalidInput { .. })
                ),
                "{args:?}: {e:#}"
            );
        }
        let e = run_cmd(
            &h,
            &["dataset-diff", "pool/app", "--from", "gone", "--to", "now"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(e.downcast_ref::<HlError>(), Some(HlError::NotFound { .. })),
            "{e:#}"
        );
        assert_eq!(h.calls_of(Method::ZfsDiff).len(), 1);
    }

    #[tokio::test]
    async fn snapshot_create_sends_the_dataset_and_slug_and_logs_only_with_a_reason() {
        use hlctrl_core::priv_client::proto::zfs_ops::{ZfsSnapshot, ZfsSnapshotResult};
        let h = zfs_helper();
        h.on::<ZfsSnapshot, _>(|p| {
            assert_eq!(p.dataset.to_string(), "pool/app");
            assert_eq!(serde_json::to_value(&p.slug).unwrap(), "upgrade");
            Ok(ZfsSnapshotResult {
                snapshot: SnapshotName::parse("pool/app@pre-upgrade-20260101T000000").unwrap(),
            })
        });
        let out = run_cmd(
            &h,
            &["snapshot-create", "pool/app", "--slug", "upgrade"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["snapshot"], "pool/app@pre-upgrade-20260101T000000");
        assert_eq!(out["changelog"]["reason"], "no reason");

        // With a reason an entry is tried; the state clone here does not
        // exist, which is reported, not raised.
        let out = run_cmd(
            &h,
            &[
                "snapshot-create",
                "pool/app",
                "--slug",
                "upgrade",
                "--reason",
                "before the upgrade",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["changelog"]["logged"], false);
        assert!(out["changelog"].get("error").is_some(), "{out}");
        assert_eq!(h.calls_of(Method::ZfsSnapshot).len(), 2);
    }

    #[tokio::test]
    async fn snapshot_create_refuses_bad_input_and_a_pool_root_before_the_helper_snapshots() {
        use hlctrl_core::priv_client::proto::zfs_ops::ZfsSnapshot;
        let h = zfs_helper();
        h.on::<ZfsSnapshot, _>(|_| panic!("snapshotted"));
        for args in [
            &["snapshot-create", "pool/*", "--slug", "x"][..],
            &["snapshot-create", "pool//app", "--slug", "x"],
            &["snapshot-create", "pool/app", "--slug", ""],
            &["snapshot-create", "pool/app", "--slug", "has space"],
            &["snapshot-create", "pool/app", "--slug", "a/b"],
            // A pool root is refused by the shared create function.
            &["snapshot-create", "pool", "--slug", "x"],
        ] {
            let e = run_cmd(&h, args, &never_asked).await.unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { .. }),
                "{args:?}: {e:?}"
            );
        }
        assert!(h.calls_of(Method::ZfsSnapshot).is_empty());
    }

    /// `--ttl` is sent and reported; a bad one, or one with `--snapshot`,
    /// is refused before anything is asked, as the tool refuses it.
    #[tokio::test]
    async fn snapshot_create_ttl_is_sent_and_reported_and_a_bad_one_refused() {
        use hlctrl_core::priv_client::proto::zfs_ops::{ZfsSnapshot, ZfsSnapshotResult};
        let h = zfs_helper();
        h.on::<ZfsSnapshot, _>(|_| {
            Ok(ZfsSnapshotResult {
                snapshot: SnapshotName::parse("pool/app@pre-x-20260101T000000").unwrap(),
            })
        });
        let out = run_cmd(
            &h,
            &["snapshot-create", "pool/app", "--slug", "x", "--ttl", "90m"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["ttl"], "90m");
        let out = run_cmd(
            &h,
            &["snapshot-create", "pool/app", "--slug", "x"],
            &never_asked,
        )
        .await
        .unwrap();
        assert!(out.get("ttl").is_none(), "{out}");
        let calls = h.calls_of(Method::ZfsSnapshot);
        assert_eq!(calls[0].params["ttl"], "90m");
        assert!(calls[1].params.get("ttl").is_none(), "{calls:?}");

        for ttl in ["never", "14", "", "014d", "1234567d", "14d "] {
            let e = run_cmd(
                &h,
                &["snapshot-create", "pool/app", "--slug", "x", "--ttl", ttl],
                &never_asked,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { .. }),
                "{ttl:?}: {e:?}"
            );
        }
        let e = run_cmd(
            &h,
            &[
                "snapshot-create",
                "--snapshot",
                "pool/app@daily",
                "--hold=keep",
                "--ttl",
                "7d",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert_eq!(h.calls_of(Method::ZfsSnapshot).len(), 2);
    }

    /// `--hold` alone places the default tag, `--hold=TAG` that tag, and
    /// `--snapshot` holds an existing snapshot without taking one.
    #[tokio::test]
    async fn snapshot_create_hold_places_the_tag_and_holds_an_existing_snapshot() {
        use hlctrl_core::priv_client::proto::zfs_ops::{ZfsHold, ZfsSnapshot, ZfsSnapshotResult};
        let h = zfs_helper();
        h.on::<ZfsSnapshot, _>(|_| {
            Ok(ZfsSnapshotResult {
                snapshot: SnapshotName::parse("pool/app@pre-x-20260101T000000").unwrap(),
            })
        });
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![row("pool/app@daily", 1)],
                hidden: 0,
            })
        });
        h.on::<ZfsHold, _>(|p| {
            assert_eq!(p.snapshot.to_string(), "pool/app@daily");
            assert_eq!(p.tag.as_str(), "keep");
            Ok(Default::default())
        });

        let out = run_cmd(
            &h,
            &["snapshot-create", "pool/app", "--slug", "x", "--hold"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["hold"], zfs_mutate::DEFAULT_HOLD_TAG);
        let out = run_cmd(
            &h,
            &["snapshot-create", "pool/app", "--slug", "x", "--hold=keep"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["hold"], "keep");
        let sent: Vec<Value> = h
            .calls_of(Method::ZfsSnapshot)
            .into_iter()
            .map(|c| c.params["hold"].clone())
            .collect();
        assert_eq!(sent, [json!("hlctrl"), json!("keep")]);

        let out = run_cmd(
            &h,
            &[
                "snapshot-create",
                "--snapshot",
                "pool/app@daily",
                "--hold=keep",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["snapshot"], "pool/app@daily");
        assert_eq!(out["hold"], "keep");
        assert_eq!(h.calls_of(Method::ZfsHold).len(), 1);
        assert_eq!(h.calls_of(Method::ZfsSnapshot).len(), 2);

        // The tool's combination rules, refused before anything is asked.
        for args in [
            &["snapshot-create", "--snapshot", "pool/app@daily"][..],
            &[
                "snapshot-create",
                "pool/app",
                "--snapshot",
                "pool/app@daily",
                "--hold",
            ],
            &[
                "snapshot-create",
                "--slug",
                "x",
                "--snapshot",
                "pool/app@daily",
                "--hold",
            ],
            &["snapshot-create", "pool/app", "--hold"],
            &["snapshot-create", "pool/app", "--slug", "x", "--hold=-r"],
            &["snapshot-create", "pool/app", "--slug", "x", "--hold=a*"],
        ] {
            let e = run_cmd(&h, args, &never_asked).await.unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { .. }),
                "{args:?}: {e:?}"
            );
        }
        assert_eq!(h.calls_of(Method::ZfsHold).len(), 1);
        assert_eq!(h.calls_of(Method::ZfsSnapshot).len(), 2);
    }

    /// A hold that fails after the snapshot was taken: the snapshot is
    /// recorded (its bare name) and the hold's error is returned, carrying
    /// the changelog result.
    #[tokio::test]
    async fn snapshot_create_whose_hold_fails_records_the_snapshot() {
        use hlctrl_core::priv_client::proto::zfs_ops::ZfsSnapshot;
        let h = zfs_helper();
        h.on::<ZfsSnapshot, _>(|_| {
            Err(
                HelperError::new(ErrorKind::CommandFailed, "created but not held")
                    .with("snapshot", "pool/app@pre-x-20260101T000000")
                    .with("unheld", true),
            )
        });
        let e = run_cmd(
            &h,
            &[
                "snapshot-create",
                "pool/app",
                "--slug",
                "x",
                "--hold=keep",
                "--reason",
                "before the upgrade",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        let HlError::Helper { error, .. } = hl(&e) else {
            panic!("{e:?}");
        };
        assert_eq!(error.kind, ErrorKind::CommandFailed);
        assert_eq!(error.data["unheld"], true);
        // The state clone here does not exist: the entry was tried.
        assert_eq!(error.data["changelog"]["logged"], false, "{e:?}");
        assert!(error.data["changelog"].get("error").is_some(), "{e:?}");

        // Any other failure is returned untouched, with nothing recorded.
        h.on::<ZfsSnapshot, _>(|_| Err(HelperError::new(ErrorKind::CommandFailed, "out of space")));
        let e = run_cmd(
            &h,
            &["snapshot-create", "pool/app", "--slug", "x", "--hold=keep"],
            &never_asked,
        )
        .await
        .unwrap_err();
        let HlError::Helper { error, .. } = hl(&e) else {
            panic!("{e:?}");
        };
        assert!(error.data.get("changelog").is_none(), "{e:?}");
    }

    /// `--release-hold` releases instead of destroying, after the same
    /// typed-name confirmation.
    #[tokio::test]
    async fn snapshot_destroy_release_hold_releases_after_confirmation() {
        use hlctrl_core::priv_client::proto::zfs_ops::ZfsReleaseHold;
        let h = zfs_helper();
        h.on::<ZfsSnapshots, _>(|_| {
            Ok(ZfsSnapshotsResult {
                snapshots: vec![row("pool/app@daily", 1)],
                hidden: 0,
            })
        });
        h.on::<ZfsDestroySnapshot, _>(|_| panic!("destroyed"));
        h.on::<ZfsReleaseHold, _>(|p| {
            assert_eq!(p.tag.as_str(), "keep");
            Ok(Default::default())
        });
        let args = [
            "snapshot-destroy",
            "pool/app@daily",
            "--release-hold",
            "keep",
        ];
        let e = run_cmd(&h, &args, &declined).await.unwrap_err();
        assert_eq!(e.to_string(), "declined");
        assert!(h.calls_of(Method::ZfsReleaseHold).is_empty());

        let asked = AtomicUsize::new(0);
        let confirm = |target: &str| {
            assert_eq!(target, "pool/app@daily");
            asked.fetch_add(1, SeqCst);
            Ok(())
        };
        let out = run_cmd(&h, &args, &confirm).await.unwrap();
        assert_eq!(asked.load(SeqCst), 1);
        assert_eq!(out["released"], true);
        assert_eq!(out["hold"], "keep");
        assert!(out.get("destroyed").is_none(), "{out}");
        assert_eq!(h.calls_of(Method::ZfsReleaseHold).len(), 1);

        let e = run_cmd(
            &h,
            &[
                "snapshot-destroy",
                "pool/app@daily",
                "--release-hold=-r",
                "--yes",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
    }

    // ---- inspect, against a canned helper -------------------------------------------

    /// `inspect` resolves the service, sends our container name, and prints
    /// what the MCP tool answers: the detail with its secret env masked.
    #[tokio::test]
    async fn inspect_prints_the_detail_with_env_masked() {
        use hlctrl_core::priv_client::proto::docker_ops::{
            ContainerDetail, DetailState, DockerContainerDetail, EnvVar, PsFilter,
        };
        let (h, inv) = file_helper();
        h.on::<DockerPs, _>(|p| {
            let hit = match &p.filter {
                PsFilter::All => true,
                PsFilter::Project(n) => n.as_str() == "myapp",
                PsFilter::Service(n) => n.as_str() == "myapp",
                PsFilter::Name(n) => n.as_str() == "myapp",
            };
            Ok(if hit {
                vec![myapp_row("myapp", "exited")]
            } else {
                vec![]
            })
        });
        h.on::<DockerContainerDetail, _>(|p| {
            assert_eq!(p.container.as_str(), "myapp");
            let env = |name: &str, value: &str| EnvVar {
                name: name.into(),
                value: value.into(),
                truncated: false,
                withheld: false,
            };
            Ok(ContainerDetail {
                env_withheld: 0,
                id: "0".repeat(64),
                name: "myapp".into(),
                image_ref: "img".into(),
                state: DetailState {
                    status: "exited".into(),
                    exit_code: 137,
                    restart_count: 4,
                    started_at: "t".into(),
                    finished_at: "f".into(),
                    oom_killed: true,
                    error: String::new(),
                },
                health: None,
                env: vec![env("DB_PASSWORD", "hunter2"), env("TZ", "UTC")],
                mounts: vec![],
                networks: vec![],
                labels: Default::default(),
                restart_policy: "always".into(),
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
        let out = run_file_cmd(&h, &inv, &["inspect", "myapp"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["service"], "myapp");
        assert_eq!(out["node"], "box4");
        assert_eq!(out["state"]["exit_code"], 137);
        assert_eq!(out["state"]["oom_killed"], true);
        assert_eq!(
            out["env"],
            json!([
                {"name": "DB_PASSWORD", "value": "<redacted>"},
                {"name": "TZ", "value": "UTC"}
            ])
        );
        assert_eq!(out["env_masked"], 1);
        assert_eq!(h.calls_of(Method::DockerContainerDetail).len(), 1);
        assert!(h.sessions().is_empty(), "a read takes no lock");

        // A name nothing matches is not found, and nothing is inspected.
        let e = run_file_cmd(&h, &inv, &["inspect", "nothing"], &never_asked)
            .await
            .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
        assert_eq!(h.calls_of(Method::DockerContainerDetail).len(), 1);
    }

    // ---- docker-exec, against a canned helper --------------------------------------

    fn exec_helper() -> (FakeHelper, Inventory) {
        use hlctrl_core::priv_client::proto::docker_ops::{DockerExec, ExecResult};
        use hlctrl_core::priv_client::proto::stream::{STREAM_ERR, STREAM_OUT};
        let (h, inv) = file_helper();
        // `docker.exec` is preceded by a read of the container's env.
        h.with_container_env(&[]);
        h.on_ctx::<DockerExec, _>(|ctx, _| {
            ctx.write_output(STREAM_OUT, b"out \r\n\n")?;
            ctx.write_output(STREAM_ERR, b"err ")?;
            Ok(ExecResult {
                exit_code: 2,
                timed_out: false,
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
        (h, inv)
    }

    #[tokio::test]
    async fn docker_exec_sends_our_container_and_the_argv_verbatim() {
        use hlctrl_core::priv_client::proto::docker_ops::{DockerExec, ExecResult};
        let (h, inv) = exec_helper();
        h.on::<DockerExec, _>(|p| {
            assert_eq!(p.container.as_str(), "myapp");
            let argv: Vec<&str> = p.argv.iter().map(|a| a.as_str()).collect();
            assert_eq!(argv, ["sh", "-c", "--now", " -la ", "echo hi; ls"]);
            assert_eq!(p.user.as_ref().map(|u| u.as_str()), Some("www-data"));
            assert_eq!(p.workdir.as_ref().map(|w| w.as_str()), Some("/app"));
            assert_eq!(p.timeout_secs.map(|t| t.get()), Some(5));
            assert_eq!(p.max_output_bytes.map(|m| m.get()), Some(4096));
            assert!(!p.stdin);
            Ok(ExecResult {
                exit_code: 0,
                timed_out: true,
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "docker-exec",
                "myapp",
                "--user",
                "www-data",
                "--workdir",
                "/app",
                "--timeout-secs",
                "5",
                "--max-output-bytes",
                "4096",
                "--reason",
                "look around",
                "--yes",
                "--",
                "sh",
                "-c",
                "--now",
                " -la ",
                "echo hi; ls",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["service"], "myapp");
        assert_eq!(out["container"], "myapp");
        assert_eq!(out["timed_out"], true);
        assert_eq!(out["note"], node_ops::EXEC_KILLED_NOTE);
        // An exec is routine: not asked to record, it writes nothing.
        assert_eq!(
            out["changelog"],
            serde_json::json!({"logged": false, "reason": "routine"})
        );
        assert_eq!(h.calls_of(Method::DockerExec).len(), 1);
    }

    /// `--changelog` asks for an exec's entry (attempted: the test state
    /// clone does not exist, so it is reported, not raised); `--no-changelog`
    /// suppresses it, and the two conflict.
    #[tokio::test]
    async fn docker_exec_records_only_with_changelog() {
        let (h, inv) = exec_helper();
        let run = |flag: &'static str| {
            let h = &h;
            let inv = &inv;
            async move {
                run_file_cmd(
                    h,
                    inv,
                    &[
                        "docker-exec",
                        "myapp",
                        "--reason",
                        "rotate",
                        flag,
                        "--",
                        "id",
                    ],
                    &never_asked,
                )
                .await
            }
        };
        let out = run("--changelog").await.unwrap();
        assert_eq!(out["changelog"]["logged"], false, "{out}");
        assert!(out["changelog"].get("error").is_some(), "{out}");
        let out = run("--no-changelog").await.unwrap();
        assert_eq!(
            out["changelog"],
            serde_json::json!({"logged": false, "reason": "suppressed"})
        );
        assert!(
            Harness::try_parse_from([
                "hlctrl",
                "docker-exec",
                "myapp",
                "--changelog",
                "--no-changelog",
                "--",
                "id"
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn docker_exec_prints_the_bytes_the_command_wrote_and_its_exit_code() {
        let (h, inv) = exec_helper();
        let out = run_file_cmd(
            &h,
            &inv,
            &["docker-exec", "myapp", "--reason", "r", "-y", "--", "false"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["exit_code"], 2, "a non-zero exit is a result");
        assert_eq!(out["stdout"], "out \r\n\n", "nothing trimmed");
        assert_eq!(out["stderr"], "err ");
        assert!(out.get("note").is_none(), "{out}");
    }

    #[tokio::test]
    async fn docker_exec_refuses_bad_input_before_any_session() {
        let (h, inv) = exec_helper();
        for args in [
            &["docker-exec", "myapp", "--reason", "r", "-y", "--", ""][..],
            &[
                "docker-exec",
                "myapp",
                "--reason",
                "r",
                "--user",
                "",
                "-y",
                "--",
                "ls",
            ],
            &[
                "docker-exec",
                "myapp",
                "--reason",
                "r",
                "--timeout-secs",
                "0",
                "-y",
                "--",
                "ls",
            ],
        ] {
            let e = run_file_cmd(&h, &inv, args, &never_asked)
                .await
                .unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { .. }),
                "{args:?}: {e:?}"
            );
        }
        assert!(h.calls().is_empty(), "{:?}", h.methods());
        assert!(h.sessions().is_empty());
    }

    #[tokio::test]
    async fn docker_exec_asks_nothing_and_needs_no_reason() {
        let (h, inv) = exec_helper();
        let out = run_file_cmd(
            &h,
            &inv,
            &["docker-exec", "myapp", "--", "ls"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["container"], "myapp", "{out}");
        assert_eq!(out["changelog"]["reason"], "no reason", "{out}");
        assert_eq!(h.calls_of(Method::DockerExec).len(), 1);
    }

    /// A row as `docker.ps` reports it for project and service `myapp`.
    fn myapp_row(name: &str, state: &str) -> ContainerRow {
        ContainerRow {
            id: "0".repeat(64),
            name: name.into(),
            state: state.into(),
            status: "x".into(),
            image: "img".into(),
            project: Some("myapp".into()),
            service: Some("myapp".into()),
            working_dir: Some("/srv/apps/myapp".into()),
            config_files: Some(vec!["/srv/apps/myapp/compose.yaml".into()]),
            ports: vec![],
        }
    }

    /// The name is matched exactly: a part of a running container's name
    /// (which only the substring listing would find) is not found, and
    /// nothing runs.
    #[tokio::test]
    async fn docker_exec_never_resolves_a_substring() {
        use hlctrl_core::priv_client::proto::docker_ops::{DockerExec, PsFilter};
        let (h, inv) = exec_helper();
        h.on::<DockerPs, _>(|p| {
            Ok(match p.filter {
                PsFilter::All => vec![myapp_row("myapp", "running")],
                _ => vec![],
            })
        });
        h.on::<DockerExec, _>(|_| panic!("a substring resolved"));
        let e = run_file_cmd(
            &h,
            &inv,
            &["docker-exec", "myap", "--reason", "r", "-y", "--", "ls"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
        assert!(h.calls_of(Method::DockerExec).is_empty());
    }

    /// Only a running container is chosen: a stopped container of the same
    /// service is neither ambiguous nor chosen, and a stopped container
    /// alone is not found.
    #[tokio::test]
    async fn docker_exec_resolves_running_containers_only() {
        use hlctrl_core::priv_client::proto::docker_ops::DockerExec;
        let (h, inv) = exec_helper();
        h.on::<DockerPs, _>(|_| {
            Ok(vec![
                myapp_row("myapp-old", "exited"),
                myapp_row("myapp-1", "running"),
            ])
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &["docker-exec", "myapp", "--reason", "r", "-y", "--", "ls"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["container"], "myapp-1");
        let sent: Vec<Value> = h
            .calls_of(Method::DockerExec)
            .iter()
            .map(|c| c.params["container"].clone())
            .collect();
        assert_eq!(sent, [json!("myapp-1")]);

        h.on::<DockerPs, _>(|_| Ok(vec![myapp_row("myapp-old", "exited")]));
        h.on::<DockerExec, _>(|_| panic!("ran in a stopped container"));
        let e = run_file_cmd(
            &h,
            &inv,
            &["docker-exec", "myapp", "--reason", "r", "-y", "--", "ls"],
            &never_asked,
        )
        .await
        .unwrap_err();
        match hl(&e) {
            HlError::NotFound { message, .. } => {
                assert!(message.contains("no running container"), "{message}")
            }
            other => panic!("expected not_found; got {other:?}"),
        }
    }

    #[tokio::test]
    async fn docker_exec_keeps_a_helper_denial_and_not_found_typed() {
        use hlctrl_core::priv_client::proto::docker_ops::DockerExec;
        let (h, inv) = exec_helper();
        h.on::<DockerExec, _>(|_| Err(HelperError::new(ErrorKind::Denied, "privileged")));
        let e = run_file_cmd(
            &h,
            &inv,
            &["docker-exec", "myapp", "--reason", "r", "-y", "--", "ls"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::Denied { .. }), "{e:?}");

        h.on::<DockerExec, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "gone")));
        let e = run_file_cmd(
            &h,
            &inv,
            &["docker-exec", "myapp", "--reason", "r", "-y", "--", "ls"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
    }

    // ---- docker-copy-in, against a canned helper -----------------------------------

    fn copy_in_helper() -> (FakeHelper, Inventory) {
        use hlctrl_core::priv_client::proto::docker_ops::{CopyInResult, DockerCopyIn};
        use hlctrl_core::priv_client::proto::stream::StreamIn;
        let (h, inv) = file_helper();
        h.on_ctx::<DockerCopyIn, _>(|ctx, p| {
            ctx.read_input(&StreamIn::for_bytes(b"hello"))?;
            Ok(CopyInResult {
                path: p.path.clone(),
                size: p.size.get(),
                sha256: p.sha256.clone(),
                verified: true,
                replaced: false,
            })
        });
        (h, inv)
    }

    #[tokio::test]
    async fn docker_copy_in_sends_the_file_and_reports_the_write() {
        use hlctrl_core::priv_client::proto::stream::Sha256Hex;
        let (h, inv) = copy_in_helper();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("app.conf");
        std::fs::write(&file, b"hello").unwrap();
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "docker-copy-in",
                "myapp",
                "--path",
                "/etc/app.conf",
                "--from",
                file.to_str().unwrap(),
                "--mode",
                "640",
                "--owner",
                "1000:0",
                "--reason",
                "ship it",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["container"], "myapp");
        assert_eq!(out["path"], "/etc/app.conf");
        assert_eq!(out["size"], 5);
        assert_eq!(out["sha256"], Sha256Hex::of(b"hello").as_str());
        assert_eq!(out["verified"], true);
        assert_eq!(out["replaced"], false);
        assert!(out["changelog"].is_object(), "{out}");
        let sent = &h.calls_of(Method::DockerCopyIn)[0].params;
        assert_eq!(sent["container"], "myapp", "{sent}");
        assert_eq!(sent["path"], "/etc/app.conf", "{sent}");
        assert_eq!(sent["size"], 5, "{sent}");
        assert_eq!(sent["mode"], 0o640, "{sent}");
        assert_eq!(sent["uid"], 1000, "{sent}");
        assert_eq!(sent["gid"], 0, "{sent}");
        assert_eq!(sent["overwrite"], false, "{sent}");
        assert_eq!(sent["role"], "admin", "{sent}");
    }

    /// `--stdin` reads the bytes, and the reader stops one byte past the
    /// limit rather than filling memory.
    #[test]
    fn docker_copy_in_reads_stdin_up_to_the_limit() {
        assert_eq!(read_bounded(&b"hello"[..]).unwrap(), b"hello");
        let over = vec![b'x'; node_ops::COPY_IN_MAX_BYTES as usize + 1];
        let msg = read_bounded(&over[..]).unwrap_err().to_string();
        assert!(msg.contains("more than 16777216"), "{msg}");
        assert!(msg.contains("the limit is 16777216"), "{msg}");
    }

    /// A file whose own size is a lie — a fifo reports 0 bytes for whatever
    /// streams through it — is still stopped at the limit, because the limit
    /// is enforced by reading no further, not by the stat.
    #[test]
    fn docker_copy_in_bounds_a_file_that_reports_no_size() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("stream");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !made {
            eprintln!("skipping: mkfifo is not available");
            return;
        }
        let limit = node_ops::COPY_IN_MAX_BYTES as usize;
        let writer = {
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                use std::io::Write as _;
                let Ok(mut f) = std::fs::File::options().write(true).open(&fifo) else {
                    return;
                };
                let chunk = vec![b'x'; 64 * 1024];
                let mut left = limit + 2;
                while left > 0 {
                    let n = left.min(chunk.len());
                    // The reader stops at the limit and hangs up; the rest of
                    // the bytes have nowhere to go, and that is the answer.
                    if f.write_all(&chunk[..n]).is_err() {
                        return;
                    }
                    left -= n;
                }
            })
        };
        let msg = format!(
            "{:#}",
            read_bounded_file(fifo.to_str().unwrap()).unwrap_err()
        );
        writer.join().unwrap();
        assert!(msg.contains("more than 16777216"), "{msg}");
        assert!(msg.contains("the limit is 16777216"), "{msg}");
    }

    /// Neither source is refused before anything is read or sent; both at
    /// once is refused by the parser (`every_command_parses` covers that).
    #[tokio::test]
    async fn docker_copy_in_needs_a_source() {
        let (h, inv) = copy_in_helper();
        let e = run_file_cmd(
            &h,
            &inv,
            &["docker-copy-in", "myapp", "--path", "/etc/app.conf"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("--from"), "{e}");
        assert!(h.calls().is_empty(), "{:?}", h.methods());
    }

    /// A file over the limit is refused on its size before it is read, and a
    /// `--sha256` that is not the file's is refused before any node is asked.
    #[tokio::test]
    async fn docker_copy_in_refuses_an_oversize_file_and_a_bad_digest() {
        let (h, inv) = copy_in_helper();
        let dir = tempfile::tempdir().unwrap();
        // Sparse: the command reads the size, not the bytes on disk.
        let big = dir.path().join("big");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(node_ops::COPY_IN_MAX_BYTES + 1)
            .unwrap();
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "docker-copy-in",
                "myapp",
                "--path",
                "/etc/app.conf",
                "--from",
                big.to_str().unwrap(),
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("16777217"), "{msg}");
        assert!(msg.contains("16777216"), "{msg}");
        assert!(h.calls().is_empty(), "{:?}", h.methods());

        let file = dir.path().join("app.conf");
        std::fs::write(&file, b"hello").unwrap();
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "docker-copy-in",
                "myapp",
                "--path",
                "/etc/app.conf",
                "--from",
                file.to_str().unwrap(),
                "--sha256",
                &"0".repeat(64),
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert!(h.calls().is_empty(), "{:?}", h.methods());
    }

    /// A conflict the helper raises (`exists`) keeps its kind and its reason,
    /// and a write the container would not read back is `verify_failed`.
    /// Neither writes a changelog entry.
    #[tokio::test]
    async fn docker_copy_in_keeps_a_conflict_and_a_failed_verify_typed() {
        use hlctrl_core::priv_client::proto::docker_ops::{CopyInResult, DockerCopyIn};
        let (h, inv) = copy_in_helper();
        // From a file: a test must not wait for the end of its own stdin.
        let file = tempfile::NamedTempFile::new().unwrap();
        let args = [
            "docker-copy-in",
            "myapp",
            "--path",
            "/etc/app.conf",
            "--from",
            file.path().to_str().unwrap(),
        ];
        h.on::<DockerCopyIn, _>(|_| {
            Err(
                HelperError::new(ErrorKind::Conflict, "a file is already there")
                    .with("reason", "exists"),
            )
        });
        let e = run_file_cmd(&h, &inv, &args, &never_asked)
            .await
            .unwrap_err();
        let body = hlctrl_core::error::envelope(hl(&e));
        assert_eq!(body["error"], "helper", "{body}");
        assert_eq!(body["kind"], "conflict", "{body}");
        assert_eq!(body["data"]["reason"], "exists", "{body}");

        h.on::<DockerCopyIn, _>(|p| {
            Ok(CopyInResult {
                path: p.path.clone(),
                size: p.size.get(),
                sha256: p.sha256.clone(),
                verified: false,
                replaced: false,
            })
        });
        let e = run_file_cmd(&h, &inv, &args, &never_asked)
            .await
            .unwrap_err();
        let body = hlctrl_core::error::envelope(hl(&e));
        assert_eq!(body["error"], "verify_failed", "{body}");
        assert_eq!(body["data"]["what"], "upload", "{body}");
        assert_eq!(body["data"]["exists"], false, "{body}");
        assert_eq!(body["data"]["path"], "/etc/app.conf", "{body}");
        assert_eq!(h.calls_of(Method::DockerCopyIn).len(), 2);
    }

    // ---- compose-run, against a canned helper --------------------------------------

    fn oneshot_helper() -> (FakeHelper, Inventory) {
        use hlctrl_core::priv_client::proto::docker_ops::{ComposeOneshot, OneshotResult};
        use hlctrl_core::priv_client::proto::stream::{STREAM_ERR, STREAM_OUT};
        let (h, inv) = file_helper();
        h.on_ctx::<ComposeOneshot, _>(|ctx, _| {
            ctx.write_output(STREAM_OUT, b"out \r\n\n")?;
            ctx.write_output(STREAM_ERR, b"err ")?;
            Ok(OneshotResult {
                exit_code: 2,
                timed_out: false,
                truncated: false,
                redactions: 0,
                container_left: false,
            })
        });
        (h, inv)
    }

    #[tokio::test]
    async fn compose_run_sends_our_project_and_the_argv_verbatim() {
        use hlctrl_core::priv_client::proto::docker_ops::{ComposeOneshot, OneshotResult};
        let (h, inv) = oneshot_helper();
        h.on::<ComposeOneshot, _>(|p| {
            assert_eq!(p.project.as_str(), "myapp");
            assert_eq!(p.service.as_str(), "migrate");
            let argv: Vec<&str> = p.argv.iter().map(|a| a.as_str()).collect();
            assert_eq!(argv, ["sh", "-c", "--now", " -la "]);
            assert_eq!(p.user.as_ref().map(|u| u.as_str()), Some("app"));
            assert_eq!(p.workdir.as_ref().map(|w| w.as_str()), Some("/app"));
            assert_eq!(p.timeout_secs.map(|t| t.get()), Some(5));
            assert_eq!(p.max_output_bytes.map(|m| m.get()), Some(4096));
            Ok(OneshotResult {
                exit_code: 0,
                timed_out: true,
                truncated: false,
                redactions: 0,
                container_left: true,
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "compose-run",
                "myapp",
                "migrate",
                "--user",
                "app",
                "--workdir",
                "/app",
                "--timeout-secs",
                "5",
                "--max-output-bytes",
                "4096",
                "--reason",
                "migrate",
                "--yes",
                "--",
                "sh",
                "-c",
                "--now",
                " -la ",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["project"], "myapp");
        assert_eq!(out["service"], "migrate");
        assert_eq!(out["timed_out"], true);
        assert_eq!(out["container_left"], true);
        assert_eq!(out["note"], node_ops::ONESHOT_LEFT_NOTE);
        assert_eq!(out["changelog"]["logged"], false);
        assert_eq!(h.calls_of(Method::ComposeOneshot).len(), 1);
    }

    #[tokio::test]
    async fn compose_run_prints_the_bytes_the_command_wrote_and_its_exit_code() {
        let (h, inv) = oneshot_helper();
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "compose-run",
                "myapp",
                "myapp",
                "--reason",
                "r",
                "-y",
                "--",
                "false",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["exit_code"], 2, "a non-zero exit is a result");
        assert_eq!(out["stdout"], "out \r\n\n", "nothing trimmed");
        assert_eq!(out["stderr"], "err ");
        assert!(out.get("note").is_none(), "{out}");
    }

    #[tokio::test]
    async fn compose_run_refuses_bad_input_before_any_session() {
        let (h, inv) = oneshot_helper();
        for args in [
            &[
                "compose-run",
                "myapp",
                "myapp",
                "--reason",
                "r",
                "-y",
                "--",
                "",
            ][..],
            &[
                "compose-run",
                "myapp",
                "web*",
                "--reason",
                "r",
                "-y",
                "--",
                "ls",
            ],
            &[
                "compose-run",
                "myapp",
                "a/b",
                "--reason",
                "r",
                "-y",
                "--",
                "ls",
            ],
            &[
                "compose-run",
                "myapp",
                "myapp",
                "--reason",
                "r",
                "--timeout-secs",
                "0",
                "-y",
                "--",
                "ls",
            ],
        ] {
            let e = run_file_cmd(&h, &inv, args, &never_asked)
                .await
                .unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { .. }),
                "{args:?}: {e:?}"
            );
        }
        assert!(h.calls().is_empty(), "{:?}", h.methods());
        assert!(h.sessions().is_empty());
    }

    #[tokio::test]
    async fn compose_run_asks_nothing_and_never_resolves_a_substring() {
        use hlctrl_core::priv_client::proto::docker_ops::{ComposeLocate, PsFilter};
        let (h, inv) = oneshot_helper();
        let out = run_file_cmd(
            &h,
            &inv,
            &["compose-run", "myapp", "migrate", "--", "ls"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["service"], "migrate", "{out}");
        assert_eq!(h.calls_of(Method::ComposeOneshot).len(), 1);

        h.on::<DockerPs, _>(|p| {
            Ok(match p.filter {
                PsFilter::All => vec![myapp_row("myapp", "running")],
                _ => vec![],
            })
        });
        h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no project")));
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "compose-run",
                "myap",
                "myapp",
                "--reason",
                "r",
                "-y",
                "--",
                "ls",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
        assert_eq!(
            h.calls_of(Method::ComposeOneshot).len(),
            1,
            "the substring ran nothing"
        );
    }

    #[tokio::test]
    async fn compose_run_keeps_a_helper_refusal_typed() {
        use hlctrl_core::priv_client::proto::docker_ops::ComposeOneshot;
        let (h, inv) = oneshot_helper();
        h.on::<ComposeOneshot, _>(|_| Err(HelperError::new(ErrorKind::BindDenied, "no")));
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "compose-run",
                "myapp",
                "myapp",
                "--reason",
                "r",
                "-y",
                "--",
                "ls",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(hl(&e), HlError::Helper { error, .. } if error.kind == ErrorKind::BindDenied),
            "{e:?}"
        );
        h.on::<ComposeOneshot, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no service")));
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "compose-run",
                "myapp",
                "nope",
                "--reason",
                "r",
                "-y",
                "--",
                "ls",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
    }

    // ---- job-start, against a canned helper ----------------------------------------

    fn job_helper() -> (FakeHelper, Inventory) {
        let (h, inv) = file_helper();
        h.on::<ComposeJobStart, _>(|_| {
            Ok(JobStartResult {
                job_id: "0123456789abcdef".into(),
                container: "myapp-migrate-job-0123456789abcdef".into(),
                project: "myapp".into(),
                service: "migrate".into(),
            })
        });
        (h, inv)
    }

    #[tokio::test]
    async fn job_start_sends_our_project_and_the_argv_verbatim() {
        let (h, inv) = job_helper();
        h.on::<ComposeJobStart, _>(|p| {
            assert_eq!(p.project.as_str(), "myapp");
            assert_eq!(p.service.as_str(), "migrate");
            let argv: Vec<&str> = p.argv.iter().map(|a| a.as_str()).collect();
            assert_eq!(argv, ["sh", "-c", "--now", " -la "]);
            assert_eq!(p.user.as_ref().map(|u| u.as_str()), Some("app"));
            assert_eq!(p.workdir.as_ref().map(|w| w.as_str()), Some("/app"));
            Ok(JobStartResult {
                job_id: "0123456789abcdef".into(),
                container: "myapp-migrate-job-0123456789abcdef".into(),
                project: "myapp".into(),
                service: "migrate".into(),
            })
        });
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "job-start",
                "myapp",
                "migrate",
                "--user",
                "app",
                "--workdir",
                "/app",
                "--reason",
                "long job",
                "--yes",
                "--",
                "sh",
                "-c",
                "--now",
                " -la ",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["project"], "myapp");
        assert_eq!(out["service"], "migrate");
        assert_eq!(out["job_id"], "0123456789abcdef");
        assert_eq!(out["container"], "myapp-migrate-job-0123456789abcdef");
        assert_eq!(out["changelog"]["logged"], false);
        assert_eq!(
            out["next"][0],
            serde_json::json!({"tool": "homelab_logs",
                               "args": {"service": "myapp-migrate-job-0123456789abcdef",
                                        "node": "box4"},
                               "why": "what the job has written so far"})
        );
        assert_eq!(h.calls_of(Method::ComposeJobStart).len(), 1);
    }

    #[tokio::test]
    async fn job_start_refuses_bad_input_before_any_session() {
        let (h, inv) = job_helper();
        for args in [
            &["job-start", "myapp", "migrate", "-y", "--", ""][..],
            &["job-start", "myapp", "web*", "-y", "--", "ls"],
            &[
                "job-start",
                "myapp",
                "migrate",
                "--user=-u",
                "-y",
                "--",
                "ls",
            ],
            &[
                "job-start",
                "myapp",
                "migrate",
                "--workdir",
                "rel",
                "-y",
                "--",
                "ls",
            ],
        ] {
            let e = run_file_cmd(&h, &inv, args, &never_asked)
                .await
                .unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { .. }),
                "{args:?}: {e:?}"
            );
        }
        // No argv at all is refused by the parser, before anything runs.
        assert!(
            Harness::try_parse_from(["hlctrl", "job-start", "myapp", "migrate", "--"]).is_err()
        );
        assert!(h.calls().is_empty(), "{:?}", h.methods());
        assert!(h.sessions().is_empty());
    }

    /// The job cap passes through structured, and records nothing: no
    /// container was started.
    #[tokio::test]
    async fn job_start_keeps_a_helper_refusal_typed() {
        let (h, inv) = job_helper();
        h.on::<ComposeJobStart, _>(|_| {
            Err(HelperError::new(ErrorKind::Conflict, "16 jobs already")
                .with("reason", "too_many_jobs"))
        });
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "job-start",
                "myapp",
                "migrate",
                "--reason",
                "r",
                "-y",
                "--",
                "ls",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(hl(&e), HlError::Helper { error, .. }
                if error.kind == ErrorKind::Conflict
                    && error.data_str("reason") == Some("too_many_jobs")),
            "{e:?}"
        );
        h.on::<ComposeJobStart, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "no service")));
        let e = run_file_cmd(
            &h,
            &inv,
            &[
                "job-start",
                "myapp",
                "nope",
                "--reason",
                "r",
                "-y",
                "--",
                "ls",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
    }

    // ---- job-status and job-remove, against a canned helper ---------------

    use hlctrl_core::priv_client::proto::docker_ops::{
        ContainerDetail, ContainerRemoveResult, DetailState, DockerContainerDetail,
        DockerContainerRemove,
    };
    use std::sync::{Arc, Mutex};

    /// `myapp`'s containers plus two jobs (one running, one exited) and a
    /// look-alike name one hex short.
    fn cli_job_rows() -> Vec<ContainerRow> {
        let row = |name: &str, service: &str, state: &str| ContainerRow {
            id: "0".repeat(64),
            name: name.into(),
            state: state.into(),
            status: state.into(),
            image: "img".into(),
            project: Some("myapp".into()),
            service: Some(service.into()),
            working_dir: Some("/srv/apps/myapp".into()),
            config_files: Some(vec!["/srv/apps/myapp/compose.yaml".into()]),
            ports: vec![],
        };
        vec![
            row("myapp", "myapp", "running"),
            row("myapp-migrate-job-0123456789abcdef", "migrate", "running"),
            row("myapp-import-job-fedcba9876543210", "import", "exited"),
            row("myapp-migrate-job-0123456789abcde", "migrate", "exited"),
        ]
    }

    /// The canned helper for the two commands: the listing, a detail per name
    /// (exit 3 once exited, the one-off label always), and a removal that takes
    /// the container out of the listing.
    fn job_store_helper() -> (FakeHelper, Inventory) {
        let (h, inv) = file_helper();
        let store = Arc::new(Mutex::new(cli_job_rows()));
        {
            let store = Arc::clone(&store);
            h.on::<DockerPs, _>(move |_| Ok(store.lock().unwrap().clone()));
        }
        {
            let store = Arc::clone(&store);
            h.on::<DockerContainerDetail, _>(move |p| {
                let found = store
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|r| r.name == p.container.as_str())
                    .cloned();
                match found {
                    Some(r) => {
                        let mut labels = std::collections::BTreeMap::new();
                        labels.insert("com.docker.compose.oneoff".to_string(), "True".to_string());
                        Ok(ContainerDetail {
                            id: "0".repeat(64),
                            name: r.name,
                            image_ref: "img".into(),
                            state: DetailState {
                                status: r.state,
                                exit_code: 3,
                                restart_count: 0,
                                started_at: "2026-11-16T10:00:00Z".into(),
                                finished_at: "2026-11-16T10:05:00Z".into(),
                                oom_killed: false,
                                error: String::new(),
                            },
                            health: None,
                            env: Vec::new(),
                            env_withheld: 0,
                            mounts: Vec::new(),
                            networks: Vec::new(),
                            labels,
                            restart_policy: "no".into(),
                            truncated: false,
                            redactions: 0,
                            scrub_incomplete: false,
                        })
                    }
                    None => Err(HelperError::new(ErrorKind::NotFound, "no container")),
                }
            });
        }
        {
            let store = Arc::clone(&store);
            h.on::<DockerContainerRemove, _>(move |p| {
                let name = p.container.as_str().to_string();
                let mut rows = store.lock().unwrap();
                let before = rows.len();
                rows.retain(|r| r.name != name);
                if rows.len() == before {
                    return Err(HelperError::new(ErrorKind::NotFound, "no container"));
                }
                Ok(ContainerRemoveResult {
                    container: name,
                    id: "0".repeat(64),
                    project: "myapp".into(),
                    service: "migrate".into(),
                    removed: true,
                })
            });
        }
        (h, inv)
    }

    #[tokio::test]
    async fn job_status_lists_the_jobs_and_narrows_to_one() {
        let (h, inv) = job_store_helper();
        let out = run_file_cmd(&h, &inv, &["job-status", "myapp"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["project"], "myapp");
        assert_eq!(
            out["jobs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|j| j["job_id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["0123456789abcdef", "fedcba9876543210"]
        );
        assert_eq!(out["jobs"][0]["state"], "running");
        assert_eq!(out["jobs"][1]["exit_code"], 3);
        assert_eq!(
            out["next"][0],
            serde_json::json!({"tool": "homelab_logs",
                               "args": {"service": "myapp-migrate-job-0123456789abcdef",
                                        "node": "box4"},
                               "why": "what this job has written"})
        );
        assert!(h.calls_of(Method::DockerContainerRemove).is_empty());

        let out = run_file_cmd(
            &h,
            &inv,
            &["job-status", "myapp", "--job", "fedcba9876543210"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["jobs"].as_array().map(Vec::len), Some(1));
        assert_eq!(out["jobs"][0]["service"], "import");

        let e = run_file_cmd(
            &h,
            &inv,
            &["job-status", "myapp", "--job", "9999999999999999"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
        let e = run_file_cmd(
            &h,
            &inv,
            &["job-status", "myapp", "--job", "nope"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
    }

    #[tokio::test]
    async fn job_remove_removes_the_job_and_reads_it_back() {
        let (h, inv) = job_store_helper();
        let out = run_file_cmd(
            &h,
            &inv,
            &[
                "job-remove",
                "myapp",
                "0123456789abcdef",
                "--reason",
                "clean",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["project"], "myapp");
        assert_eq!(out["job_id"], "0123456789abcdef");
        assert_eq!(out["container"], "myapp-migrate-job-0123456789abcdef");
        assert_eq!(out["service"], "migrate");
        assert_eq!(out["removed"], true);
        assert_eq!(out["exists"], false);
        assert_eq!(out["changelog"]["logged"], false);
        let calls = h.calls_of(Method::DockerContainerRemove);
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].params["container"],
            serde_json::json!("myapp-migrate-job-0123456789abcdef")
        );
        assert_eq!(calls[0].params["kind"], serde_json::json!("job"));
        assert_eq!(calls[0].params["stop"], serde_json::json!(false));
    }

    #[tokio::test]
    async fn job_remove_stop_and_refusals() {
        let (h, inv) = job_store_helper();
        let out = run_file_cmd(
            &h,
            &inv,
            &["job-remove", "myapp", "0123456789abcdef", "--stop"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["exists"], false);
        let calls = h.calls_of(Method::DockerContainerRemove);
        assert_eq!(calls[0].params["stop"], serde_json::json!(true));

        h.on::<DockerContainerRemove, _>(|_| {
            Err(HelperError::new(ErrorKind::Conflict, "running").with("reason", "running"))
        });
        let e = run_file_cmd(
            &h,
            &inv,
            &["job-remove", "myapp", "fedcba9876543210"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(hl(&e), HlError::Helper { error, .. }
                if error.kind == ErrorKind::Conflict
                    && error.data_str("reason") == Some("running")),
            "{e:?}"
        );

        let e = run_file_cmd(
            &h,
            &inv,
            &["job-remove", "myapp", "9999999999999999"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::NotFound { .. }), "{e:?}");
        let e = run_file_cmd(&h, &inv, &["job-remove", "myapp", "nope"], &never_asked)
            .await
            .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
    }

    /// The two commands' own argument rules, from the parser.
    #[test]
    fn job_status_and_remove_parse_their_arguments() {
        match parse(&[
            "job-status",
            "myapp",
            "--job",
            "0123456789abcdef",
            "--node",
            "box4",
        ]) {
            NodeCmd::Runtime(RuntimeCmd::JobStatus(a)) => assert_eq!(
                (a.service.as_str(), a.job.as_deref(), a.node.as_deref()),
                ("myapp", Some("0123456789abcdef"), Some("box4"))
            ),
            other => panic!("not job-status: {other:?}"),
        }
        assert!(
            Harness::try_parse_from(["hlctrl", "job-status"]).is_err(),
            "job-status needs its service"
        );

        match parse(&[
            "job-remove",
            "myapp",
            "0123456789abcdef",
            "--stop",
            "--node",
            "box4",
            "--reason",
            "r",
            "--no-changelog",
        ]) {
            NodeCmd::Runtime(RuntimeCmd::JobRemove(a)) => {
                assert_eq!(a.service, "myapp");
                assert_eq!(a.job_id, "0123456789abcdef");
                assert!(a.stop && a.no_changelog && a.reason.as_deref() == Some("r"));
            }
            other => panic!("not job-remove: {other:?}"),
        }
        // The job id is required, and the two commands do not take each
        // other's flags.
        assert!(Harness::try_parse_from(["hlctrl", "job-remove", "myapp"]).is_err());
        assert!(Harness::try_parse_from(["hlctrl", "job-status", "myapp", "--stop"]).is_err());
    }

    /// A resolver whose `op` prints `value`, written into `dir`.
    fn stub_resolver(dir: &std::path::Path, value: &str) -> Arc<OpResolver> {
        Arc::new(hlctrl_core::resolver::test_stub::value_resolver(
            dir,
            Some(value),
        ))
    }

    async fn run_secret_cmd(
        h: &FakeHelper,
        inv: &Inventory,
        resolver: Option<Arc<OpResolver>>,
        args: &[&str],
        confirm: &dyn Fn(&str) -> Result<()>,
    ) -> Result<Value> {
        let cfg = Config::with_state_root("/nonexistent");
        let env = Env {
            inv,
            cfg: &cfg,
            runner: Arc::new(h.clone()),
            op_resolver: resolver,
            infra_issues: None,
            infra_missing: Vec::new(),
        };
        execute(parse(args), &env, confirm).await
    }

    #[tokio::test]
    async fn secret_list_prints_names_for_the_node_and_never_content() {
        use hlctrl_core::priv_client::proto::fs_ops::{SecretList, SecretListResult};
        let (h, inv) = file_helper();
        h.on::<SecretList, _>(|p| {
            assert_eq!(p.project.as_str(), "myapp");
            Ok(SecretListResult {
                entries: vec![
                    serde_json::from_value(json!({
                        "name": "app.env", "kind": "env", "size": 9,
                        "mtime_ns": 1_000_000_000i64, "uid": 0, "gid": 0, "owner": "root",
                        "mode": 0o100600,
                        "keys": [{"key": "A", "value_len": 7}, {"key": "M"}]
                    }))
                    .unwrap(),
                    serde_json::from_value(json!({
                        "name": "tok", "kind": "private_key", "size": 3,
                        "mtime_ns": 1_000_000_000i64, "uid": 1000, "gid": 1000,
                        "mode": 0o100400, "value_len": 2
                    }))
                    .unwrap(),
                ],
            })
        });
        let out = run_secret_cmd(&h, &inv, None, &["secret-list", "myapp"], &never_asked)
            .await
            .unwrap();
        assert_eq!(out["node"], "box4");
        assert_eq!(out["service"], "myapp");
        assert_eq!(out["path"], "/srv/apps/myapp/secrets");
        let env = &out["secrets"][0];
        assert_eq!(env["kind"], "env");
        assert_eq!(
            (env["owner"].clone(), env["group"].clone()),
            (json!("root"), json!("0"))
        );
        assert_eq!(env["mode"], "0600");
        assert_eq!(env["keys"], json!(["A", "M"]));
        assert_eq!(
            env["key_lengths"],
            json!([{"key": "A", "value_len": 7}, {"key": "M"}])
        );
        let tok = &out["secrets"][1];
        assert_eq!(tok["name"], "tok");
        assert_eq!(tok["kind"], "private_key");
        assert_eq!(
            (tok["size"].clone(), tok["value_len"].clone()),
            (json!(3), json!(2))
        );
        assert_eq!(tok["mode"], "0400");
        assert!(h.sessions().is_empty());
    }

    /// `secret-delete` asks no confirmation, sends the helper the name and
    /// key, and holds the project lock for the snapshot and the delete.
    #[tokio::test]
    async fn secret_delete_removes_one_key_under_the_lock_and_asks_nothing() {
        use hlctrl_core::priv_client::proto::fs_ops::{
            SecretDelete, SecretEnvKeys, SecretEnvKeysResult, SecretInfo, SecretKeyLen, SecretKind,
            SecretList, SecretListResult,
        };
        use hlctrl_core::priv_client::proto::types::Mutated;
        let (h, inv) = file_helper();
        h.on::<SecretEnvKeys, _>(|_| {
            Ok(SecretEnvKeysResult {
                keys: vec!["A".into(), "B".into()],
            })
        });
        // What the listing answers after the delete: the file, without the key.
        h.on::<SecretList, _>(|_| {
            Ok(SecretListResult {
                entries: vec![SecretInfo {
                    name: "app.env".into(),
                    kind: SecretKind::Env,
                    size: 6,
                    mtime_ns: 0,
                    uid: 1,
                    gid: 1,
                    owner: None,
                    group: None,
                    mode: 0o100600,
                    value_len: None,
                    keys: Some(vec![SecretKeyLen {
                        key: "A".into(),
                        value_len: Some(1),
                    }]),
                    keys_error: None,
                }],
            })
        });
        h.on::<SecretDelete, _>(|p| {
            assert_eq!(p.project.as_str(), "myapp");
            assert_eq!(p.name.as_str(), "app.env");
            assert_eq!(p.key.as_ref().map(|k| k.as_str()), Some("B"));
            Ok(Mutated {
                before: Some(stat()),
                after: Some(stat()),
            })
        });
        let out = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-delete",
                "myapp",
                "--name",
                "app.env",
                "--key",
                "B",
                "--no-changelog",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["key"], "B");
        assert_eq!(out["path"], "/srv/apps/myapp/secrets/app.env");
        assert!(out["size"].is_u64(), "{out}");
        // The read-back: the project's secret listing no longer shows the key.
        assert_eq!(out["key_present"], false, "{out}");
        assert_eq!(h.sessions().len(), 1);
        assert_eq!(h.sessions()[0].params.holder.op, "secret.delete");
        let delete = &h.calls_of(hlctrl_core::priv_client::proto::Method::SecretDelete)[0];
        assert!(delete.in_session);

        // A key the file does not set is not found, before the lock.
        let err = run_secret_cmd(
            &h,
            &inv,
            None,
            &["secret-delete", "myapp", "--name", "app.env", "--key", "C"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<HlError>(),
                Some(HlError::NotFound { .. })
            ),
            "{err:?}"
        );
        assert_eq!(h.sessions().len(), 1);

        // A key on a file that is not an env file is refused before any node.
        let before = h.calls().len();
        let err = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-delete",
                "myapp",
                "--name",
                "tok",
                "--key",
                "K",
                "-y",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<HlError>(),
                Some(HlError::InvalidInput { .. })
            ),
            "{err:?}"
        );
        assert_eq!(h.calls().len(), before);
    }

    /// `secret-delete --preflight` is the tool's preflight: the same answer the
    /// MCP tool gives, and no `secret.delete` reaches the node.
    #[tokio::test]
    async fn secret_delete_preflight_reads_and_deletes_nothing() {
        use hlctrl_core::priv_client::proto::ErrorKind;
        use hlctrl_core::priv_client::proto::HelperError;
        use hlctrl_core::priv_client::proto::fs_ops::{
            PathStat, SecretEnvKeys, SecretEnvKeysResult,
        };
        let (h, inv) = file_helper();
        h.on::<PathStat, _>(|p| {
            if p.path.to_string().ends_with("gone") {
                return Err(HelperError::new(
                    ErrorKind::NotFound,
                    "the secret does not exist",
                ));
            }
            Ok(stat())
        });
        h.on::<SecretEnvKeys, _>(|_| {
            Ok(SecretEnvKeysResult {
                keys: vec!["A".into(), "B".into()],
            })
        });
        let out = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-delete",
                "myapp",
                "--name",
                "app.env",
                "--key",
                "B",
                "--preflight",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["would"], "remove", "{out}");
        assert_eq!(out["key"], "B");
        assert_eq!(out["key_present"], true);
        assert_eq!(out["keys_removed"][0], "B");
        assert_eq!(out["keys"].as_array().unwrap().len(), 2);
        assert_eq!(out["kind"], "file");
        assert_eq!(out["size"], 4);
        assert_eq!(out["path"], "/srv/apps/myapp/secrets/app.env");
        // Not a delete's result: no snapshot, no changelog, no read-back.
        assert!(out.get("snapshot").is_none(), "{out}");
        assert!(out.get("changelog").is_none(), "{out}");
        assert!(h.sessions().is_empty(), "a preflight takes no lock");
        assert!(
            h.calls_of(hlctrl_core::priv_client::proto::Method::SecretDelete)
                .is_empty()
        );

        // A whole file: `would remove`, and no key fields.
        let out = run_secret_cmd(
            &h,
            &inv,
            None,
            &["secret-delete", "myapp", "--name", "tok", "--preflight"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["would"], "remove", "{out}");
        assert!(out.get("keys").is_none(), "{out}");
        assert!(out.get("key").is_none(), "{out}");

        // A secret that is not there is `nothing`, not the delete's `not_found`.
        let out = run_secret_cmd(
            &h,
            &inv,
            None,
            &["secret-delete", "myapp", "--name", "gone", "--preflight"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["would"], "nothing", "{out}");
        assert_eq!(out["exists"], false);
        assert!(out.get("kind").is_none(), "{out}");

        // The call refusals are the delete's own, before any node is asked.
        let before = h.calls().len();
        let err = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-delete",
                "myapp",
                "--name",
                "tok",
                "--key",
                "K",
                "--preflight",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<HlError>(),
                Some(HlError::InvalidInput { .. })
            ),
            "{err:?}"
        );
        assert_eq!(h.calls().len(), before);
    }

    /// `--preflight` parses on `secret-delete`.
    #[test]
    fn secret_delete_preflight_parses() {
        assert!(matches!(
            parse(&["secret-delete", "myapp", "--name", "tok", "--preflight"]),
            NodeCmd::Secrets(SecretsCmd::Delete(SecretDeleteArgs {
                preflight: true,
                ..
            }))
        ));
        assert!(matches!(
            parse(&["secret-delete", "myapp", "--name", "tok"]),
            NodeCmd::Secrets(SecretsCmd::Delete(SecretDeleteArgs {
                preflight: false,
                ..
            }))
        ));
    }

    /// The delete reported success and the listing still shows the key:
    /// `verify_failed`, naming the file and the key. The listing is the one
    /// `hlctrl secrets` shows, and it is read for either caller.
    #[tokio::test]
    async fn secret_delete_reports_verify_failed_when_the_listing_still_shows_the_key() {
        use hlctrl_core::priv_client::proto::fs_ops::{
            SecretDelete, SecretEnvKeys, SecretEnvKeysResult, SecretInfo, SecretKeyLen, SecretKind,
            SecretList, SecretListResult,
        };
        use hlctrl_core::priv_client::proto::types::Mutated;
        let (h, inv) = file_helper();
        h.on::<SecretEnvKeys, _>(|_| {
            Ok(SecretEnvKeysResult {
                keys: vec!["A".into(), "B".into()],
            })
        });
        h.on::<SecretDelete, _>(|_| {
            Ok(Mutated {
                before: Some(stat()),
                after: Some(stat()),
            })
        });
        h.on::<SecretList, _>(|_| {
            Ok(SecretListResult {
                entries: vec![SecretInfo {
                    name: "app.env".into(),
                    kind: SecretKind::Env,
                    size: 12,
                    mtime_ns: 0,
                    uid: 1,
                    gid: 1,
                    owner: None,
                    group: None,
                    mode: 0o100600,
                    value_len: None,
                    keys: Some(vec![
                        SecretKeyLen {
                            key: "A".into(),
                            value_len: Some(1),
                        },
                        SecretKeyLen {
                            key: "B".into(),
                            value_len: Some(1),
                        },
                    ]),
                    keys_error: None,
                }],
            })
        });
        let e = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-delete",
                "myapp",
                "--name",
                "app.env",
                "--key",
                "B",
                "--no-changelog",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::VerifyFailed { .. }), "{e:?}");
        let body = error_json(&e);
        assert_eq!(body["error"], "verify_failed");
        assert_eq!(body["data"]["what"], "secret key");
        assert_eq!(body["data"]["key"], "B");
        assert_eq!(body["data"]["key_present"], true);
    }

    /// A listing the node could not answer is not the delete's failure: the
    /// key is gone as far as the node said, and `key_present` is null.
    #[tokio::test]
    async fn secret_delete_reports_null_when_the_listing_cannot_be_read() {
        use hlctrl_core::priv_client::proto::fs_ops::{
            SecretDelete, SecretEnvKeys, SecretEnvKeysResult, SecretList,
        };
        use hlctrl_core::priv_client::proto::types::Mutated;
        let (h, inv) = file_helper();
        h.on::<SecretEnvKeys, _>(|_| {
            Ok(SecretEnvKeysResult {
                keys: vec!["A".into(), "B".into()],
            })
        });
        h.on::<SecretDelete, _>(|_| {
            Ok(Mutated {
                before: Some(stat()),
                after: Some(stat()),
            })
        });
        h.on::<SecretList, _>(|_| {
            Err(hlctrl_core::priv_client::proto::HelperError::new(
                hlctrl_core::priv_client::proto::ErrorKind::Internal,
                "helper died",
            ))
        });
        let out = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-delete",
                "myapp",
                "--name",
                "app.env",
                "--key",
                "B",
                "--no-changelog",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert!(out["key_present"].is_null(), "{out}");
        assert!(out.get("exists").is_none(), "{out}");
    }

    #[tokio::test]
    async fn secret_set_writes_the_resolved_value_and_reports_without_the_reference() {
        use hlctrl_core::priv_client::proto::fs_ops::{SecretSet, SecretSetResult};
        let (h, inv) = file_helper();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = seen.clone();
        h.on_ctx::<SecretSet, _>(move |ctx, p| {
            let value = ctx.read_input(&p.content)?;
            record
                .lock()
                .unwrap()
                .push((p.name.to_string(), String::from_utf8(value).unwrap()));
            Ok(SecretSetResult {
                created: false,
                size: p.content.length,
                mtime_ns: 0,
                before: Some(stat()),
                after: Some(stat()),
            })
        });
        let dir = tempfile::tempdir().unwrap();
        let resolver = stub_resolver(dir.path(), "s3cret");
        let out = run_secret_cmd(
            &h,
            &inv,
            Some(resolver),
            &[
                "secret-set",
                "myapp",
                "--name",
                "db-password",
                "--op-ref",
                "op://vault/item/field",
                "--reason",
                "rotate",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            vec![("db-password".to_string(), "s3cret".to_string())]
        );
        assert_eq!(out["node"], "box4");
        assert_eq!(out["name"], "db-password");
        assert_eq!(out["path"], "/srv/apps/myapp/secrets/db-password");
        for field in ["size", "attr_warnings", "snapshot", "changelog"] {
            assert!(out.get(field).is_some(), "{field} missing from {out}");
        }
        // The state clone does not exist: the entry is tried, not raised.
        assert_eq!(out["changelog"]["logged"], false);
        let rendered = out.to_string();
        assert!(
            !rendered.contains("op://") && !rendered.contains("s3cret"),
            "{rendered}"
        );
        assert_eq!(h.sessions().len(), 1);
        assert_eq!(h.sessions()[0].params.holder.op, "secret.set");
        assert_eq!(
            h.sessions()[0].params.holder.reason.as_deref(),
            Some("rotate")
        );
        assert!(matches!(
            h.sessions()[0].params.holder.tool,
            hlctrl_core::priv_client::proto::ops::HolderTool::Cli
        ));

        // --yes asks nothing.
        run_secret_cmd(
            &h,
            &inv,
            Some(stub_resolver(dir.path(), "again")),
            &[
                "secret-set",
                "myapp",
                "--name",
                "db-password",
                "--op-ref",
                "op://vault/item/field",
                "--yes",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn secret_check_reports_metadata_only_and_touches_no_node() {
        let (h, inv) = file_helper();
        let dir = tempfile::tempdir().unwrap();
        let resolver = stub_resolver(dir.path(), "CANARY-s3cret");
        let out = run_secret_cmd(
            &h,
            &inv,
            Some(resolver),
            &["secret-check", "--op-ref", "op://vault/item/field"],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(
            out,
            json!({"resolved": true, "length": 13, "single_line": true})
        );
        let rendered = out.to_string();
        assert!(
            !rendered.contains("CANARY") && !rendered.contains("op://"),
            "{rendered}"
        );
        assert!(h.sessions().is_empty());
        assert!(h.calls().is_empty());
        assert!(h.logged().is_empty());

        // The key and transform are judged as `secret-set` judges them.
        let multi = stub_resolver(dir.path(), "CANARY\nlines");
        let e = run_secret_cmd(
            &h,
            &inv,
            Some(multi.clone()),
            &[
                "secret-check",
                "--op-ref",
                "op://v/i/f",
                "--key",
                "DB_PASSWORD",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        assert!(!format!("{e:?}").contains("CANARY"), "{e:?}");
        let out = run_secret_cmd(
            &h,
            &inv,
            Some(multi),
            &[
                "secret-check",
                "--op-ref",
                "op://v/i/f",
                "--key",
                "DB_PASSWORD",
                "--transform",
                "argon2id",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["single_line"], false);
        assert_eq!(out["length"], 12);
    }

    #[tokio::test]
    async fn secret_check_without_a_token_or_with_bad_input_is_refused() {
        let (h, inv) = file_helper();
        let e = run_secret_cmd(
            &h,
            &inv,
            None,
            &["secret-check", "--op-ref", "op://v/i/f"],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert_eq!(error_json(&e)["error"], "secret_backend_unavailable");

        let dir = tempfile::tempdir().unwrap();
        for args in [
            &["secret-check", "--op-ref", "plain"][..],
            &["secret-check", "--op-ref", "op://v/i/f", "--key", "1BAD"],
        ] {
            let e = run_secret_cmd(
                &h,
                &inv,
                Some(stub_resolver(dir.path(), "x")),
                args,
                &never_asked,
            )
            .await
            .unwrap_err();
            assert!(matches!(hl(&e), HlError::InvalidInput { .. }), "{e:?}");
        }
        assert!(h.sessions().is_empty() && h.calls().is_empty());
    }

    #[tokio::test]
    async fn secret_set_without_a_token_or_with_bad_input_touches_no_node() {
        let (h, inv) = file_helper();
        let dir = tempfile::tempdir().unwrap();
        // No resolver: the backend error the MCP tool answers with.
        let e = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-set",
                "myapp",
                "--name",
                "tok",
                "--op-ref",
                "op://v/i/f",
                "--yes",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(hl(&e), HlError::SecretBackendUnavailable { .. }),
            "{e:?}"
        );
        assert_eq!(error_json(&e)["error"], "secret_backend_unavailable");

        for args in [
            // not an op reference
            &[
                "secret-set",
                "myapp",
                "--name",
                "tok",
                "--op-ref",
                "plain",
                "-y",
            ][..],
            // a name that is a path
            &[
                "secret-set",
                "myapp",
                "--name",
                "a/b",
                "--op-ref",
                "op://v/i/f",
                "-y",
            ],
            &[
                "secret-set",
                "myapp",
                "--name",
                "..",
                "--op-ref",
                "op://v/i/f",
                "-y",
            ],
            // an env file needs a key, and a key needs an env file
            &[
                "secret-set",
                "myapp",
                "--name",
                "app.env",
                "--op-ref",
                "op://v/i/f",
                "-y",
            ],
            &[
                "secret-set",
                "myapp",
                "--name",
                "tok",
                "--op-ref",
                "op://v/i/f",
                "--key",
                "K",
                "-y",
            ],
            // a bad key, owner and group
            &[
                "secret-set",
                "myapp",
                "--name",
                "app.env",
                "--op-ref",
                "op://v/i/f",
                "--key",
                "1bad",
                "-y",
            ],
            &[
                "secret-set",
                "myapp",
                "--name",
                "tok",
                "--op-ref",
                "op://v/i/f",
                "--owner=-evil",
                "-y",
            ],
        ] {
            let e = run_secret_cmd(
                &h,
                &inv,
                Some(stub_resolver(dir.path(), "v")),
                args,
                &never_asked,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(hl(&e), HlError::InvalidInput { .. }),
                "{args:?}: {e:?}"
            );
        }
        assert!(h.calls().is_empty(), "{:?}", h.methods());
        assert!(h.sessions().is_empty());
    }

    /// [`file_helper`] with a second project, `seerr`, beside `myapp`.
    fn two_project_helper() -> (FakeHelper, Inventory) {
        use hlctrl_core::priv_client::proto::docker_ops::{
            ComposeLocate, LocateResult, ProjectSource, PsFilter,
        };
        use hlctrl_core::priv_client::proto::types::{PathRef, RelPath, RootName};
        let (h, inv) = file_helper();
        let row = |p: &str| ContainerRow {
            id: format!("{:0>64}", p.len()),
            name: p.into(),
            state: "running".into(),
            status: "Up".into(),
            image: "img".into(),
            project: Some(p.into()),
            service: Some(p.into()),
            working_dir: Some(format!("/srv/apps/{p}")),
            config_files: Some(vec![format!("/srv/apps/{p}/compose.yaml")]),
            ports: vec![],
        };
        let rows = [row("myapp"), row("seerr")];
        h.on::<DockerPs, _>(move |p| {
            Ok(rows
                .iter()
                .filter(|r| match &p.filter {
                    PsFilter::All => true,
                    PsFilter::Project(x) => r.project.as_deref() == Some(x.as_str()),
                    PsFilter::Service(x) => r.service.as_deref() == Some(x.as_str()),
                    PsFilter::Name(x) => r.name == x.as_str(),
                })
                .cloned()
                .collect())
        });
        h.on::<ComposeLocate, _>(|p| {
            Ok(LocateResult {
                dir: PathRef {
                    root: RootName::parse("apps").unwrap(),
                    rel: RelPath::parse(p.project.as_str()).unwrap(),
                },
                files: vec![RelPath::parse("compose.yaml").unwrap()],
                from: ProjectSource::Probe,
            })
        });
        (h, inv)
    }

    fn put_result() -> hlctrl_core::priv_client::proto::fs_ops::SecretPutResult {
        hlctrl_core::priv_client::proto::fs_ops::SecretPutResult {
            created: true,
            replaced: false,
            before: None,
            after: Some(stat()),
        }
    }

    #[tokio::test]
    async fn secret_generate_asks_the_helper_for_a_value_and_no_confirmation() {
        use hlctrl_core::priv_client::proto::fs_ops::{SecretAlphabet, SecretGenerate};
        let (h, inv) = file_helper();
        h.on::<SecretGenerate, _>(|p| {
            assert_eq!(p.project.as_str(), "myapp");
            assert_eq!(p.name.as_str(), "app.env");
            assert_eq!(p.key.as_ref().map(|k| k.as_str()), Some("SECRET_KEY"));
            assert_eq!(p.bytes.get(), 48);
            assert_eq!(p.alphabet, SecretAlphabet::Base64url);
            assert!(p.replace);
            Ok(put_result())
        });
        let out = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-generate",
                "myapp",
                "--name",
                "app.env",
                "--key",
                "SECRET_KEY",
                "--bytes",
                "48",
                "--alphabet",
                "base64url",
                "--replace",
                "--no-changelog",
            ],
            &never_asked,
        )
        .await
        .unwrap();
        assert_eq!(out["key"], "SECRET_KEY");
        assert_eq!(out["created"], true);
        assert_eq!(out["path"], "/srv/apps/myapp/secrets/app.env");
        assert_eq!(h.sessions()[0].params.holder.op, "secret.generate");

        // Bounds and pairing are refused before any node is asked.
        let before = h.calls().len();
        for args in [
            &[
                "secret-generate",
                "myapp",
                "--name",
                "x",
                "--bytes",
                "8",
                "-y",
            ][..],
            &["secret-generate", "myapp", "--name", "x.env", "-y"],
            &[
                "secret-generate",
                "myapp",
                "--name",
                "x",
                "--key",
                "K",
                "-y",
            ],
        ] {
            let err = run_secret_cmd(&h, &inv, None, args, &never_asked)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err.downcast_ref::<HlError>(),
                    Some(HlError::InvalidInput { .. })
                ),
                "{args:?}: {err:?}"
            );
        }
        assert_eq!(h.calls().len(), before);
    }

    #[tokio::test]
    async fn secret_copy_names_both_sides_and_locks_both_projects() {
        use hlctrl_core::priv_client::proto::fs_ops::SecretCopy;
        let (h, inv) = two_project_helper();
        h.on::<SecretCopy, _>(|p| {
            assert_eq!(p.from.project.as_str(), "myapp");
            assert_eq!(p.from.name.as_str(), "myapp.env");
            assert_eq!(p.from.key.as_ref().map(|k| k.as_str()), Some("API_KEY"));
            assert_eq!(p.to.project.as_str(), "seerr");
            assert_eq!(
                p.to.key.as_ref().map(|k| k.as_str()),
                Some("SONARR_API_KEY")
            );
            assert!(!p.replace);
            Ok(put_result())
        });
        let out = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-copy",
                "myapp",
                "seerr",
                "--from-name",
                "myapp.env",
                "--from-key",
                "API_KEY",
                "--to-name",
                "seerr.env",
                "--to-key",
                "SONARR_API_KEY",
                "--no-changelog",
            ],
            &|target: &str| {
                assert_eq!(target, "seerr.env");
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(out["service"], "seerr");
        assert_eq!(out["from"]["service"], "myapp");
        assert_eq!(out["from"]["path"], "/srv/apps/myapp/secrets/myapp.env");
        let mut locked: Vec<String> = h.sessions()[0]
            .params
            .keys
            .iter()
            .map(|k| k.name.clone())
            .collect();
        locked.sort();
        assert_eq!(locked, ["myapp", "seerr"]);

        // Mixed shapes are refused before any node is asked.
        let before = h.calls().len();
        let err = run_secret_cmd(
            &h,
            &inv,
            None,
            &[
                "secret-copy",
                "myapp",
                "seerr",
                "--from-name",
                "pw",
                "--to-name",
                "seerr.env",
                "--to-key",
                "K",
                "-y",
            ],
            &never_asked,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<HlError>(),
                Some(HlError::InvalidInput { .. })
            ),
            "{err:?}"
        );
        assert_eq!(h.calls().len(), before);
    }

    // ---- infra issues, against the in-process fake Gitea ---------------------

    use hlctrl_core::infra_issue::fake::FakeGitea;

    async fn run_infra(infra: Option<InfraIssues>, args: &[&str]) -> Result<Value> {
        let missing = if infra.is_none() {
            vec!["HOMELAB_MCP_GITEA_URL", "HOMELAB_MCP_INFRA_ISSUE_REPO"]
        } else {
            Vec::new()
        };
        let inv = inventory();
        let cfg = Config::with_state_root("/nonexistent");
        let env = Env {
            inv: &inv,
            cfg: &cfg,
            runner: Arc::new(FakeHelper::new()),
            op_resolver: None,
            infra_issues: infra.map(Arc::new),
            infra_missing: missing,
        };
        execute(parse(args), &env, &never_asked).await
    }

    fn requests(g: &FakeGitea) -> Vec<String> {
        g.state.lock().unwrap().requests.clone()
    }

    #[test]
    fn infra_issue_commands_parse() {
        for args in [
            &["infra-issue-file", "--title", "T", "--body", "B"][..],
            &[
                "infra-issue-file",
                "--title",
                "T",
                "--body-file",
                "-",
                "--node",
                "box4",
                "--service",
                "jellyfin",
                "--backlink-kind",
                "pull",
                "--backlink-repo",
                "a/b",
                "--backlink-number",
                "3",
                "--allow-duplicate",
            ],
            &[
                "infra-issue-file",
                "--title",
                "T",
                "--body",
                "B",
                "--backlink-url",
                "https://git.example.org/a/b/issues/1",
            ],
            &["infra-issue-search", "--query", "disk"],
            &[
                "infra-issue-search",
                "--query",
                "disk",
                "--state",
                "all",
                "--limit",
                "5",
            ],
        ] {
            let _ = parse(args);
        }
        assert!(Harness::try_parse_from(["hlctrl", "infra-issue-file", "--body", "B"]).is_err());
        assert!(Harness::try_parse_from(["hlctrl", "infra-issue-search"]).is_err());
        assert!(
            Harness::try_parse_from([
                "hlctrl",
                "infra-issue-search",
                "--query",
                "q",
                "--state",
                "x"
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn infra_issue_file_sends_the_arguments_and_answers_as_the_tool_does() {
        let g = FakeGitea::start().await;
        let out = run_infra(
            Some(g.infra()),
            &[
                "infra-issue-file",
                "--title",
                "Disk full",
                "--body",
                "It is filling up.\n",
                "--node",
                "box4",
                "--service",
                "jellyfin",
            ],
        )
        .await
        .unwrap();
        assert_eq!(out["created"], true);
        assert_eq!(out["repo"], hlctrl_core::infra_issue::fake::REPO);
        assert_eq!(out["issue"]["title"], "Disk full");
        assert_eq!(
            out["issue"]["labels"],
            json!(["node:box4", "service:jellyfin"])
        );
        assert_eq!(
            out["labels_created"],
            json!(["node:box4", "service:jellyfin"])
        );
        let body = g.state.lock().unwrap().issues[0].body.clone();
        assert!(body.starts_with("It is filling up.\n"), "{body}");
        assert!(body.contains("via hlctrl."), "{body}");
        assert!(body.contains("Filed by `cli"), "{body}");

        // The same title and labels again: the existing issue, not a new one.
        let again = run_infra(
            Some(g.infra()),
            &[
                "infra-issue-file",
                "--title",
                "disk  FULL",
                "--body",
                "x",
                "--node",
                "box4",
                "--service",
                "jellyfin",
            ],
        )
        .await
        .unwrap();
        assert_eq!(again["created"], false);
        assert_eq!(again["duplicate_of"]["number"], 1);
    }

    #[tokio::test]
    async fn infra_issue_file_reads_the_body_file_byte_for_byte() {
        let g = FakeGitea::start().await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("body.md");
        std::fs::write(&path, "line one\r\nline two  \n").unwrap();
        run_infra(
            Some(g.infra()),
            &[
                "infra-issue-file",
                "--title",
                "T",
                "--body-file",
                path.to_str().unwrap(),
            ],
        )
        .await
        .unwrap();
        let body = g.state.lock().unwrap().issues[0].body.clone();
        assert!(
            body.starts_with("line one\r\nline two  \n\n\n---\n"),
            "{body:?}"
        );

        let e = run_infra(Some(g.infra()), &["infra-issue-file", "--title", "T"])
            .await
            .unwrap_err();
        assert!(e.to_string().contains("--body"), "{e}");
    }

    #[tokio::test]
    async fn infra_issue_file_refuses_bad_input_before_any_request() {
        let g = FakeGitea::start().await;
        for args in [
            &["infra-issue-file", "--title", " lead", "--body", "b"][..],
            &["infra-issue-file", "--title", "t", "--body", ""],
            &[
                "infra-issue-file",
                "--title",
                "t",
                "--body",
                "b",
                "--service",
                "a b",
            ],
            &[
                "infra-issue-file",
                "--title",
                "t",
                "--body",
                "b",
                "--node",
                "a:b",
            ],
            &[
                "infra-issue-file",
                "--title",
                "t",
                "--body",
                "b",
                "--backlink-kind",
                "pull",
            ],
            &[
                "infra-issue-file",
                "--title",
                "t",
                "--body",
                "b",
                "--backlink-url",
                "https://evil.example.org/a/b/issues/1",
            ],
        ] {
            let e = run_infra(Some(g.infra()), args).await.unwrap_err();
            assert_eq!(error_json(&e)["error"], "invalid_input", "{args:?}: {e}");
        }
        // A node outside the inventory is refused before Gitea is asked.
        let e = run_infra(
            Some(g.infra()),
            &[
                "infra-issue-file",
                "--title",
                "t",
                "--body",
                "b",
                "--node",
                "nodeZ",
            ],
        )
        .await
        .unwrap_err();
        assert_eq!(error_json(&e)["error"], "unknown_node", "{e}");
        assert!(requests(&g).is_empty(), "{:?}", requests(&g));
    }

    #[tokio::test]
    async fn infra_issue_commands_are_unavailable_without_a_backend() {
        for args in [
            &["infra-issue-file", "--title", "t", "--body", "b"][..],
            &["infra-issue-search", "--query", "q"],
        ] {
            let e = run_infra(None, args).await.unwrap_err();
            let j = error_json(&e);
            assert_eq!(j["error"], "infra_issues_unavailable", "{j}");
            assert_eq!(
                j["missing"],
                json!(["HOMELAB_MCP_GITEA_URL", "HOMELAB_MCP_INFRA_ISSUE_REPO"]),
                "{j}"
            );
            assert!(
                j["message"]
                    .as_str()
                    .unwrap()
                    .contains("not set: HOMELAB_MCP_GITEA_URL, HOMELAB_MCP_INFRA_ISSUE_REPO"),
                "{j}"
            );
            assert!(
                j["message"]
                    .as_str()
                    .unwrap()
                    .contains("HOMELAB_MCP_GITEA_URL"),
                "{j}"
            );
        }
        // Only these two read the environment.
        assert!(
            infra_issues_for(&parse(&["lock-status", "box4"]))
                .unwrap()
                .0
                .is_none()
        );
    }

    #[tokio::test]
    async fn infra_issue_search_filters_and_bounds_its_limit() {
        let g = FakeGitea::start().await;
        {
            let mut s = g.state.lock().unwrap();
            s.seed(
                hlctrl_core::infra_issue::fake::REPO,
                "Disk full on box4",
                &[],
                false,
            );
            s.seed(
                hlctrl_core::infra_issue::fake::REPO,
                "Disk full on box1",
                &[],
                false,
            );
            s.issues[1].state = "closed".into();
        }
        let open = run_infra(
            Some(g.infra()),
            &["infra-issue-search", "--query", "disk full"],
        )
        .await
        .unwrap();
        assert_eq!(open["repo"], hlctrl_core::infra_issue::fake::REPO);
        assert_eq!(open["issues"].as_array().unwrap().len(), 1);
        let all = run_infra(
            Some(g.infra()),
            &[
                "infra-issue-search",
                "--query",
                "disk full",
                "--state",
                "all",
            ],
        )
        .await
        .unwrap();
        assert_eq!(all["issues"].as_array().unwrap().len(), 2);
        let one = run_infra(
            Some(g.infra()),
            &[
                "infra-issue-search",
                "--query",
                "disk full",
                "--state",
                "all",
                "--limit",
                "1",
            ],
        )
        .await
        .unwrap();
        assert_eq!(one["issues"].as_array().unwrap().len(), 1);

        let before = requests(&g).len();
        for limit in ["0", "51"] {
            let e = run_infra(
                Some(g.infra()),
                &["infra-issue-search", "--query", "q", "--limit", limit],
            )
            .await
            .unwrap_err();
            let j = error_json(&e);
            assert_eq!(j["error"], "invalid_input", "{j}");
            assert!(j["message"].as_str().unwrap().contains("1 to 50"), "{j}");
        }
        let e = run_infra(Some(g.infra()), &["infra-issue-search", "--query", "  "])
            .await
            .unwrap_err();
        assert_eq!(error_json(&e)["error"], "invalid_input");
        assert_eq!(requests(&g).len(), before, "a refused search reached Gitea");
    }

    #[tokio::test]
    async fn a_gitea_failure_keeps_its_envelope() {
        let g = FakeGitea::start().await;
        let e = run_infra(
            Some(g.infra_with_token("wrong")),
            &["infra-issue-search", "--query", "disk"],
        )
        .await
        .unwrap_err();
        let j = error_json(&e);
        assert_eq!(j["error"], "gitea", "{j}");
        assert_eq!(j["kind"], "unauthorized");
        assert_eq!(j["status"], 401);
    }

    #[test]
    fn only_secret_set_builds_a_resolver() {
        let list = parse(&["secret-list", "myapp"]);
        assert!(op_resolver_for(&list).unwrap().is_none());
        let snap = parse(&["snapshot-list", "tank/app"]);
        assert!(op_resolver_for(&snap).unwrap().is_none());
    }
}

/// The dataset and snapshot commands on a btrfs node, against a fake helper
/// (fixture results, not captured from a live node).
#[cfg(test)]
mod btrfs_tests {
    use clap::Parser;

    use hlctrl_core::priv_client::proto::btrfs_ops::{
        BtrfsDeleteResult, BtrfsSnapshot, BtrfsSnapshotDelete, BtrfsSnapshotResult,
        BtrfsSubvolumeCreate, BtrfsSubvolumeCreateResult,
    };
    use hlctrl_core::priv_client::proto::method::Method;
    use hlctrl_core::priv_client::proto::types::PathRef;
    use hlctrl_core::priv_client::testing::{FakeHelper, policy};
    use hlctrl_priv::policy::schema::FsSection;

    use super::*;

    #[derive(Debug, Parser)]
    struct Harness {
        #[command(subcommand)]
        cmd: NodeCmd,
    }

    fn helper() -> FakeHelper {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("data", "/mnt/data", false)],
            FsSection {
                allow_paths: vec!["/mnt/data/**".into()],
                ..FsSection::default()
            },
        ));
        h
    }

    async fn run(h: &FakeHelper, args: &[&str]) -> Result<Value> {
        let inv = Inventory::from_str(
            "nodes:\n  desk:\n    ssh_host: desk-host\n    ssh_user: admin\n    \
             filesystem: btrfs\n    enabled: true\n",
        )
        .unwrap();
        let cfg = Config::with_state_root("/nonexistent");
        let env = Env {
            inv: &inv,
            cfg: &cfg,
            runner: Arc::new(h.clone()),
            op_resolver: None,
            infra_issues: None,
            infra_missing: Vec::new(),
        };
        let mut argv = vec!["hlctrl"];
        argv.extend_from_slice(args);
        let cmd = Harness::try_parse_from(argv).expect("parses").cmd;
        execute(cmd, &env, &|_| Ok(())).await
    }

    fn code(r: Result<Value>) -> Value {
        error_json(&r.expect_err("an error"))["error"].clone()
    }

    #[tokio::test]
    async fn dataset_create_makes_a_subvolume() {
        let h = helper();
        h.on::<BtrfsSubvolumeCreate, _>(|p| {
            Ok(BtrfsSubvolumeCreateResult {
                snapshot_dir: PathRef {
                    root: p.subvolume.root.clone(),
                    rel: p.subvolume.rel.join(".snapshots").unwrap(),
                },
                subvolume: p.subvolume,
                subvolume_id: Some(310),
                uuid: None,
                after: None,
            })
        });
        let out = run(&h, &["dataset-create", "/mnt/data/web"]).await.unwrap();
        assert_eq!(out["node"], "desk");
        assert_eq!(out["snapshot_dir"], "/mnt/data/web/.snapshots");
        assert_eq!(
            h.calls_of(Method::BtrfsSubvolumeCreate)[0].params,
            json!({"subvolume": {"root": "data", "rel": "web"}, "role": "admin"})
        );
    }

    #[tokio::test]
    async fn the_zfs_only_arguments_and_commands_are_refused_before_any_call() {
        let h = helper();
        for args in [
            &["dataset-create", "/mnt/data/web", "--mode", "0755"][..],
            &[
                "dataset-create",
                "/mnt/data/web",
                "--prop",
                "compression=zstd",
            ],
            &["snapshot-list", "/mnt/data/web", "--recursive"],
            &[
                "snapshot-create",
                "/mnt/data/web",
                "--slug",
                "x",
                "--ttl",
                "14d",
            ],
            &["snapshot-create", "/mnt/data/web", "--slug", "x", "--hold"],
            &[
                "snapshot-destroy",
                "/mnt/data/web/.snapshots/pre-x-20240101T000000",
                "--release-hold",
                "keep",
            ],
            &["snapshot-destroy", "/mnt/data/web/.snapshots/golden"],
        ] {
            assert_eq!(code(run(&h, args).await), "invalid_input", "{args:?}");
        }
        for args in [
            &[
                "dataset-set",
                "/mnt/data/web",
                "compression",
                "zstd",
                "--yes",
            ][..],
            &[
                "dataset-rollback",
                "/mnt/data/web/.snapshots/pre-x-20240101T000000",
                "--yes",
            ],
            &["dataset-diff", "/mnt/data/web", "--from", "a", "--to", "b"],
        ] {
            assert_eq!(code(run(&h, args).await), "unsupported", "{args:?}");
        }
        assert!(h.calls().is_empty(), "{:?}", h.methods());
    }

    #[tokio::test]
    async fn snapshot_create_and_destroy_by_path() {
        let h = helper();
        h.on::<BtrfsSnapshot, _>(|p| {
            Ok(BtrfsSnapshotResult {
                snapshot: PathRef {
                    root: p.subvolume.root.clone(),
                    rel: p
                        .subvolume
                        .rel
                        .join(".snapshots")
                        .unwrap()
                        .join(&format!("pre-{}-20240101T000000", p.slug))
                        .unwrap(),
                },
                before: None,
                after: None,
            })
        });
        h.on::<BtrfsSnapshotDelete, _>(|p| {
            Ok(BtrfsDeleteResult {
                deleted: p.snapshot,
                subvolume_id: 320,
                before: None,
            })
        });
        let out = run(
            &h,
            &["snapshot-create", "/mnt/data/web", "--slug", "upgrade"],
        )
        .await
        .unwrap();
        assert_eq!(
            out["snapshot"],
            "/mnt/data/web/.snapshots/pre-upgrade-20240101T000000"
        );
        let out = run(
            &h,
            &[
                "snapshot-destroy",
                "/mnt/data/web/.snapshots/pre-upgrade-20240101T000000",
                "--yes",
            ],
        )
        .await
        .unwrap();
        assert_eq!(out["destroyed"], true);
        assert_eq!(out["subvolume_id"], 320);
    }
}

/// Print where this write's explicit owner, group or mode overrode a file
/// rule (the body, which `-o json` prints whole, carries them as
/// `file_rule_notices`). The CLI is the admin: a rule never refuses it.
fn warn_rule_notices(notices: &[hlctrl_core::file_rules::RuleNotice]) {
    for n in notices {
        eprintln!(
            "warning: {}",
            hlctrl_core::display_escape::escape_line(&n.message)
        );
    }
}

/// Print a compose-file write's standards findings as warnings on stderr
/// (the body, which `-o json` prints whole, carries them as `standards`).
/// The CLI is the admin: they never refuse.
fn warn_standards(path: &str, report: Option<&hlctrl_core::standards::StandardsReport>) {
    if let Some(r) = report.filter(|r| !r.findings.is_empty() || !r.checked) {
        for l in crate::compose_ops::standards_lines(path, r) {
            eprintln!("{l}");
        }
    }
}
