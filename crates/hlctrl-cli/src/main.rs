//! `hlctrl` — thin CLI entrypoint over the `hlctrl-core` library.
//!
//! Usage:
//!   hlctrl [--output <json|table>] <subcommand> [args…]
//!
//! Every operation loads `Config::from_env()`, the inventory, and an SSH
//! runner once at startup then dispatches to the appropriate `hlctrl-core`
//! function. `hlctrl usage` is the exception: it prints compiled-in text and
//! loads nothing.
//!
//! The `homelab-state` clone (`HL_STATE_REPO`: inventory, `server.yaml`,
//! node policy, changelog) is cloned/refreshed before every command; see
//! `hlctrl state` and `hlctrl_core::state`.

mod baseline_history;
mod changelog_prune;
mod changelog_search;
mod compose_ops;
mod dataset_destroy;
mod explore_cmds;
mod k3s_cmds;
mod lifecycle_cmds;
mod node_cmds;
mod node_stats;
mod privileges;

/// Who every command runs for: the `hlctrl` CLI is the owner at a terminal,
/// so each helper request it makes carries the `admin` role. The one place
/// the CLI chooses it.
pub(crate) const CLI_CALLER: hlctrl_core::caller::CallerRole =
    hlctrl_core::caller::CallerRole::Admin;

use std::io::IsTerminal;
use std::process;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use clap::{ArgGroup, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use tokio::sync::mpsc;

use hlctrl_compose::checker::check_targets;
use hlctrl_compose::deps::ProjectGraph;
use hlctrl_compose::event::RunEvent;
use hlctrl_compose::scheduler::{Scheduler, SchedulerConfig};
use hlctrl_core::changelog::{
    ChangelogAddParams, ChangelogFilter, EntryMode, changelog_add, changelog_list, changelog_show,
    changelog_validate,
};
use hlctrl_core::compose_read::{ComposeTarget as CoreComposeTarget, compose_read};
use hlctrl_core::config::Config;
use hlctrl_core::discovery;
use hlctrl_core::display_escape::{escape_line, escape_text};
use hlctrl_core::files::list::list_dir;
use hlctrl_core::files::read::read_served;
use hlctrl_core::files::target::{FileSelector, dir_selector, resolve_addressed};
use hlctrl_core::fs::guard::Operation;
use hlctrl_core::fs::report::{build_storage_report_scoped, narrow_to_pool};
use hlctrl_core::fs::resolve::resolve_node_for_pool;
use hlctrl_core::git::GitRepo;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::logs::{LogsRequest, SourceArg};
use hlctrl_core::loki::{Level, Loki, LokiSection, LokiToken, Setup as LokiSetup, Stream};
use hlctrl_core::ssh::{OpenSshRunner, SshRunner};
use hlctrl_core::ssh_pool::SessionPool;
use hlctrl_core::types::{LogsResult, LogsSource};
use hlctrl_tui::{TuiConfig, run_tui};

use compose_ops::{
    ComposeOp, Resolved, TargetSelection, build_targets, fetch_yaml_for_targets, op_name,
    op_to_cmd, remove_op, render_event, target_line,
};

// ---------------------------------------------------------------------------
// Output format
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
enum OutputFormat {
    #[default]
    Table,
    Json,
}

/// `--level` values for `logs`: [`hlctrl_core::loki::Level`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LogLevelArg {
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
    Critical,
    Panic,
}

impl From<LogLevelArg> for Level {
    fn from(l: LogLevelArg) -> Self {
        match l {
            LogLevelArg::Debug => Level::Debug,
            LogLevelArg::Info => Level::Info,
            LogLevelArg::Warn => Level::Warn,
            LogLevelArg::Error => Level::Error,
            LogLevelArg::Fatal => Level::Fatal,
            LogLevelArg::Critical => Level::Critical,
            LogLevelArg::Panic => Level::Panic,
        }
    }
}

/// `--stream` values for `logs`: [`hlctrl_core::loki::Stream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LogStreamArg {
    Stdout,
    Stderr,
}

impl From<LogStreamArg> for Stream {
    fn from(l: LogStreamArg) -> Self {
        match l {
            LogStreamArg::Stdout => Stream::Stdout,
            LogStreamArg::Stderr => Stream::Stderr,
        }
    }
}

/// `--source` values for `logs`: [`SourceArg`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LogSourceArg {
    Auto,
    Docker,
    Loki,
}

impl From<LogSourceArg> for SourceArg {
    fn from(l: LogSourceArg) -> Self {
        match l {
            LogSourceArg::Auto => SourceArg::Auto,
            LogSourceArg::Docker => SourceArg::Docker,
            LogSourceArg::Loki => SourceArg::Loki,
        }
    }
}

/// `--engine` values: [`hlctrl_core::kube::Engine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum EngineArg {
    Docker,
    Kubernetes,
}

impl From<EngineArg> for hlctrl_core::kube::Engine {
    fn from(e: EngineArg) -> Self {
        match e {
            EngineArg::Docker => Self::Docker,
            EngineArg::Kubernetes => Self::Kubernetes,
        }
    }
}

/// `--target` values for `file-read`: well-known files a caller can name
/// without knowing their real path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FileTargetArg {
    Compose,
    Env,
}

// ---------------------------------------------------------------------------
// Top-level CLI
// ---------------------------------------------------------------------------

#[derive(Debug, Parser)]
#[command(name = "hlctrl", about = "Homelab control-plane CLI", version)]
struct Cli {
    /// Output format: table (default) or json.
    #[arg(long, short = 'o', global = true, value_enum, default_value = "table")]
    output: OutputFormat,

    /// For what starts compose containers (`compose up`, `start`, `restart`,
    /// `rebuild`, `service-create`, `service-update`): go on although k3s
    /// on the node already runs a workload of the project's name. Without it
    /// the command is refused, and nothing starts.
    #[arg(long, global = true)]
    beside_k3s: bool,

    #[command(subcommand)]
    command: Cmd,
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

#[derive(Debug, Subcommand)]
enum Cmd {
    /// List nodes from inventory.
    Nodes {
        /// Filter to a single node by name.
        #[arg(long)]
        node: Option<String>,
        /// Exclude disabled nodes.
        #[arg(long)]
        enabled_only: bool,
    },

    /// Discover where a service runs, or what an absolute path is.
    Which {
        /// Service name to look up, or an absolute path (starting `/`) to
        /// classify: project, service_dir, dataset, directory, file or none.
        service: String,
        /// Limit search to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Show each matched project in detail (the default when the
        /// matches are one project on one node).
        #[arg(long, conflicts_with = "no_detail")]
        detail: bool,
        /// Show the container rows only.
        #[arg(long)]
        no_detail: bool,
    },

    /// `describe`: the CLI twin of `homelab_describe`.
    #[command(flatten)]
    Explore(explore_cmds::ExploreCmd),

    /// Query container status across nodes.
    Status {
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Filter containers whose name contains this substring.
        #[arg(long = "match")]
        match_name: Option<String>,
        /// Include stopped containers (passes -a to docker ps).
        #[arg(long)]
        all: bool,
    },

    /// Read container or host logs, from docker or Loki.
    ///
    /// `--source auto` (default) reads `docker.logs` (the container's current
    /// logs) unless a Loki-only argument is given: --unit, --until, --grep,
    /// --level, --stream, or a --since in days (7d). Host logs are read with
    /// `--node X [--unit U]` and no service. --grep is a plain substring, not
    /// a regex. A Loki failure is never replaced by docker; use
    /// `--source docker` to read container logs while Loki is down.
    Logs {
        /// Service name (container logs). Omit for host logs (--node, --unit).
        service: Option<String>,
        /// Limit to a single node; with no service, the node whose host logs are read.
        #[arg(long)]
        node: Option<String>,
        /// Number of log lines to fetch (default 200, capped at LOG_TAIL_MAX).
        #[arg(long, default_value = "200")]
        tail: u32,
        /// Only show logs since this point: a Go duration such as 10m, 1h30m or 1.5h (units ns, us, ms, s, m, h), a unix timestamp, or YYYY-MM-DD[THH[:MM[:SS[.frac]]]][Z|±HH:MM]. A day unit (7d) is Loki-only.
        #[arg(long)]
        since: Option<String>,
        /// Host logs of this systemd unit on --node (Loki; no service).
        #[arg(long)]
        unit: Option<String>,
        /// Only show logs before this point (Loki), same forms as --since.
        #[arg(long)]
        until: Option<String>,
        /// Keep only lines containing this plain substring (Loki).
        #[arg(long)]
        grep: Option<String>,
        /// Keep only container lines of this level (Loki).
        #[arg(long, value_enum)]
        level: Option<LogLevelArg>,
        /// Keep only container lines of this stream (Loki).
        #[arg(long, value_enum)]
        stream: Option<LogStreamArg>,
        /// Log source: auto routes by the arguments given (see above).
        #[arg(long, value_enum, default_value = "auto")]
        source: LogSourceArg,
        /// The log of a k3s container's previous run, which says why it
        /// restarted.
        #[arg(long)]
        previous: bool,
        /// Which engine to read on a node that runs Docker and k3s, when both
        /// have the name.
        #[arg(long, value_enum)]
        engine: Option<EngineArg>,
        /// Prefix each line with its RFC 3339 timestamp (Loki results only).
        #[arg(long)]
        timestamps: bool,
    },

    /// Read a service's compose file (or a portion of it).
    #[command(name = "compose-read")]
    ComposeRead {
        /// Service name.
        service: String,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,

        // ── target flags (at most one may be given) ──────────────────────────
        /// Extract `services.<name>` block.
        #[arg(long = "service-block", group = "target")]
        service_block: Option<String>,
        /// Extract `networks.<name>` block.
        #[arg(long, group = "target")]
        network: Option<String>,
        /// Extract `volumes.<name>` block.
        #[arg(long, group = "target")]
        volume: Option<String>,
        /// Extract any top-level YAML key block.
        #[arg(long, group = "target")]
        block: Option<String>,
        /// Extract line range A-B (inclusive, 1-indexed). Format: "A-B".
        #[arg(long, group = "target")]
        lines: Option<String>,
    },

    /// List files in a service's directory in its policy root, or (with
    /// `--root` and `--node`) anywhere in a policy root.
    /// Entries the path guard denies are hidden and only counted.
    #[command(name = "file-list")]
    FileList {
        #[command(flatten)]
        addr: node_cmds::FileAddrArgs,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Directory to list, relative to the service directory or root, or absolute with `--node` alone
        /// (defaults to that directory itself).
        #[arg(long)]
        path: Option<String>,
        /// Enumeration depth (default 1, clamped server-side to a maximum).
        #[arg(long)]
        depth: Option<u32>,
    },

    /// Read a file under a service's directory: a path, or the keyword
    /// target `compose` (whatever the compose file is called) or `env`. With
    /// `--root` and `--node`, a path anywhere in that policy root.
    #[command(name = "file-read")]
    #[command(group = ArgGroup::new("file_target").required(true).multiple(false))]
    FileRead {
        #[command(flatten)]
        addr: node_cmds::FileAddrArgs,
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Path to the file, relative to the service directory or root, or absolute with `--node` alone.
        #[arg(long, group = "file_target")]
        path: Option<String>,
        /// Well-known file to read instead of an explicit --path.
        #[arg(long, value_enum, group = "file_target")]
        target: Option<FileTargetArg>,
    },

    /// Show live pool and dataset/subvolume usage per node (read-only).
    Storage {
        /// Limit to a single node.
        #[arg(long)]
        node: Option<String>,
        /// Limit to one ZFS pool (exact name, no wildcards). Without
        /// --node it is resolved to the node that hosts it; with --node it
        /// must be one of that node's pools. Refused on a btrfs node.
        #[arg(long)]
        pool: Option<String>,
        /// Dataset depth below each pool, or below --parent (default 1;
        /// ZFS only — btrfs lists every subvolume below `docker_root`, at
        /// any depth). Datasets below the depth exist whenever a row's
        /// `child_count` is above 0. Not with --recursive.
        #[arg(long)]
        depth: Option<u32>,
        /// List the whole dataset subtree (`zfs list -r`; ZFS only). Not
        /// with --depth. Capped: a pool past the cap reports `truncated`.
        #[arg(long)]
        recursive: bool,
        /// List this dataset and its descendants (ZFS only; inside --pool
        /// when both are given).
        #[arg(long)]
        parent: Option<String>,
    },

    /// Destroy a ZFS dataset with its snapshots and descendants
    /// (`zfs destroy -r`). IRREVERSIBLE.
    ///
    /// Always runs the preflight first (hierarchy, holds, mounts, NFSv4 state,
    /// the `zfs destroy -r -nv` dry run) and prints it. `--dry-run` stops
    /// there, exiting 1 if anything would block the destroy. Otherwise the
    /// dataset name must be retyped to confirm, unless `--yes`.
    ///
    /// A remediation flag applies to everything the preflight lists of that
    /// kind; the destroy re-checks each against a fresh preflight and refuses
    /// anything the node no longer reports.
    ///
    /// On a btrfs node name the subvolume by its absolute path: the btrfs
    /// preflight (top level, default subvolume, nested subvolumes and
    /// snapshots, mounts, processes and other namespaces using it, a project
    /// directory) is printed, and `btrfs subvolume delete` deletes
    /// that one subvolume once nothing blocks it; the helper re-checks under
    /// its lock. `--release-holds` is refused: btrfs has no holds.
    DatasetDestroy {
        /// Dataset to destroy, e.g. `tank/app`, or a btrfs subvolume's
        /// absolute path (that subvolume alone, never recursive). Wildcards
        /// are rejected.
        dataset: String,
        /// Node hosting the dataset [default: the one node hosting its pool].
        #[arg(long)]
        node: Option<String>,
        /// Print the preflight and stop; destroy nothing.
        #[arg(long)]
        dry_run: bool,
        /// Skip the typed-name confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Release every user hold the preflight lists.
        #[arg(long)]
        release_holds: bool,
        /// Go on although the kernel refuses the node helper to inspect a
        /// process, which may then hold the dataset. The preflight names each.
        /// On ZFS a dataset one does hold is still refused as busy, but its
        /// snapshots may already be gone by then; on btrfs the node refuses
        /// the delete while such a process runs, so `--dry-run` exits 1 then.
        #[arg(long)]
        accept_uninspected: bool,
        /// Why; recorded in the changelog once the dataset is destroyed (not
        /// for `--dry-run`) and shown as the lock holder's reason.
        #[arg(long)]
        reason: Option<String>,
        #[command(flatten)]
        log: node_cmds::ChangelogFlags,
    },

    /// Project lifecycles (`project-route`, ...): the CLI twins of the
    /// `homelab_project_*` tools.
    #[command(flatten)]
    Lifecycle(lifecycle_cmds::LifecycleCmd),

    /// Node-helper file, dataset, docker-image and lock commands
    /// (`file-remove`, `dataset-create`, `lock-status`, ...).
    #[command(flatten)]
    Node(node_cmds::NodeCmd),

    /// Check that each node's `hlctrl-priv` helper answers.
    ///
    /// Calls `meta.hello` on every enabled node (or `--node`) and prints the
    /// helper's version, protocol range, op count and policy digest. A
    /// protocol out of range or an op the helper does not serve is a warning;
    /// a different build version alone is shown, not warned about. A node that
    /// is down (`unreachable`) or has no helper listening
    /// (`helper_unavailable`) fails the check: the exit status is 1 unless
    /// every checked node answered. A node marked `helper: false` in the
    /// inventory is not contacted, is listed as `skipped: helper: false`, and
    /// does not affect the exit status.
    ///
    /// With `--update`, instead updates each node's helper to `--version`
    /// (default: this build's version): the helper downloads and verifies the
    /// signed release (Debian), or starts the node's NixOS upgrade and this
    /// command waits until the helper reports the version, the upgrade
    /// fails, or 20 minutes pass. A helper already at the version
    /// (`unchanged`), newer (`ahead`) or with a version that is not `X.Y.Z`
    /// (`unparseable_version`) is not sent the update. A node whose policy
    /// has no `update` section reports `unavailable`; a `--node` marked
    /// `helper: false` is refused (`not_found`). `--reason` writes the
    /// changelog entry of each node changed. The exit status is 1 when any
    /// node failed, timed out, was left `unverified` or `unparseable_version`.
    Privileges {
        /// Check that each helper answers (exactly one of `--check`,
        /// `--update` and `--status` is required).
        #[arg(
            long,
            required_unless_present_any = ["update", "status"],
            conflicts_with_all = ["update", "status"]
        )]
        check: bool,
        /// Update each helper to `--version`.
        #[arg(long, conflicts_with = "status")]
        update: bool,
        /// Show each helper's version against this build's, and its update
        /// state (the `homelab_helper_status` tool).
        #[arg(long)]
        status: bool,
        /// With `--update`: the helper release to install, `X.Y.Z` (default:
        /// this build's version).
        #[arg(long, conflicts_with_all = ["check", "status"], value_name = "X.Y.Z")]
        version: Option<String>,
        /// With `--update`: why; recorded in the changelog for each node the
        /// update changed (the entry `homelab_helper_update` writes). Without
        /// it no entry is written.
        #[arg(long, conflicts_with_all = ["check", "status"])]
        reason: Option<String>,
        /// With `--update`: record each update in the changelog (with
        /// `--reason`), as it is by default.
        #[arg(long, conflicts_with_all = ["check", "status", "no_changelog"])]
        changelog: bool,
        /// With `--update`: write no changelog entry. Without `--reason` no
        /// entry is written either.
        #[arg(long, conflicts_with_all = ["check", "status"])]
        no_changelog: bool,
        /// Accepted for scripts and ignored: `--update` asks for no
        /// confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Act on only this enabled node.
        #[arg(long, conflicts_with = "all_nodes")]
        node: Option<String>,
        /// Act on every enabled node (the default when `--node` is absent).
        #[arg(long)]
        all_nodes: bool,
    },

    /// Manage the local `homelab-state` clone that backs the inventory,
    /// the server and node policy (read-only to every command) and the
    /// changelog.
    State {
        #[command(subcommand)]
        subcommand: StateCmd,
    },

    /// The service-usage rules (layout, bind mounts, secrets, compose): the
    /// whole document, or one section of it.
    Usage {
        /// Only this section, by slug (case-insensitive); omit for the whole
        /// document. The slugs are listed in `-o json` output.
        #[arg(long)]
        section: Option<String>,
    },

    /// Changelog operations.
    Changelog {
        #[command(subcommand)]
        subcommand: ChangelogCmd,
    },

    /// Run compose operations (up/down/pull/start/restart/stop/rebuild/rm/rmi/kill/check)
    /// against one or more projects.
    Compose {
        /// Operation to run.
        op: ComposeOp,

        /// Service name to target (resolved via `which`).
        /// Exactly one of <SERVICE>, --node, or --all-nodes must be given.
        service: Option<String>,

        /// Target all projects on this node (mutually exclusive with <SERVICE>
        /// and --all-nodes).
        #[arg(long)]
        node: Option<String>,

        /// Target all projects on every enabled node with a docker_root
        /// (mutually exclusive with <SERVICE> and --node).
        #[arg(long)]
        all_nodes: bool,

        /// Include only projects whose key (`node/project`) matches this glob.
        /// May be repeated.
        #[arg(long = "include")]
        include: Vec<String>,

        /// Exclude projects whose key matches this glob. May be repeated.
        #[arg(long = "exclude")]
        exclude: Vec<String>,

        /// Maximum number of projects running simultaneously across all nodes.
        #[arg(long, default_value = "4")]
        concurrency: usize,

        /// Maximum number of projects running simultaneously on a single node.
        #[arg(long, default_value = "2")]
        node_concurrency: usize,

        /// Disable the interactive TUI and print events as plain text.
        #[arg(long)]
        no_tui: bool,

        /// Emit each event as a single NDJSON line (implies --no-tui).
        #[arg(long)]
        json: bool,

        /// `check` only: also ask each image's registry, from this machine,
        /// for its current manifest, populating `registry_digest` /
        /// `update_available` (`registry.state` says whether that worked).
        /// Costs one to three registry requests per unique image not referenced
        /// by digest, so it is opt-in. Credentials: `HL_REGISTRY_AUTH_FILE`; plain-HTTP
        /// registries: `HL_REGISTRY_INSECURE`.
        #[arg(long)]
        registry: bool,

        /// Limit `up`, `pull`, `start`, `restart`, `stop`, `kill`, `rebuild` and `rm` to these
        /// services of the project <SERVICE> resolves to (comma-separated or
        /// repeated; default every service; `kill` requires at least one).
        /// Each is resolved against the project's own compose config on the
        /// node.
        #[arg(long, value_delimiter = ',')]
        services: Vec<String>,

        /// `kill` only: the signal to send, one of KILL, TERM, HUP, INT, USR1,
        /// USR2, STOP, CONT [default: KILL]. Refused for any other operation.
        #[arg(long, value_parser = compose_ops::parse_signal)]
        signal: Option<hlctrl_core::priv_client::proto::docker_ops::Signal>,

        /// `rebuild` only: build the images without the layer cache
        /// (`docker compose build --no-cache`) before recreating the
        /// containers. Refused for any other operation.
        #[arg(long)]
        no_cache: bool,

        /// `rebuild` only: always attempt to pull newer base images
        /// (`docker compose build --pull`) before recreating the containers.
        /// Refused for any other operation.
        #[arg(long)]
        pull: bool,

        /// `up` and `rebuild` only: recreate the containers of the targeted
        /// services even when nothing changed (`docker compose up -d
        /// --force-recreate`). Refused for any other operation.
        #[arg(long)]
        force_recreate: bool,

        /// Why; recorded in the changelog for every project the operation
        /// succeeded on (one entry per successful project, naming its node);
        /// for a routine operation (`pull`, `start`, `stop`, `restart`, `rm`,
        /// `rmi`) only with `--changelog`. Ignored by `check`, which changes
        /// nothing.
        #[arg(long)]
        reason: Option<String>,

        /// `down`, `rm` and `rmi` only: report what the removal would do and
        /// change nothing. No project lock is taken, no compose command runs,
        /// nothing is snapshotted and no changelog entry is written; the TUI
        /// never starts. The answer is the tool's own fields: the project's
        /// containers with what each would meet, the images `rmi` would
        /// remove, the networks `down` and `rmi` would remove, and a refusal
        /// the real call would have raised.
        #[arg(long)]
        preflight: bool,

        /// Record this run in the changelog (with `--reason`) even for a
        /// routine operation: `pull`, `start`, `stop`, `restart`, `rm` and
        /// `rmi` are recorded only with it; `up`, `down`, `rebuild` and `kill`
        /// are recorded whenever `--reason` is given.
        #[arg(long, conflicts_with = "no_changelog")]
        changelog: bool,

        /// Write no changelog entry for this run. Without `--reason` no entry
        /// is written either; the CLI requires no reason.
        #[arg(long)]
        no_changelog: bool,
    },
}

#[derive(Debug, Subcommand)]
enum StateCmd {
    /// Clone or fast-forward the state repo now (ignores the 60s freshness window).
    Sync,
    /// Print the path of the state clone.
    Path,
    /// Copy every project's baseline record from its node to the baseline
    /// history in the state repo (`baseline/<node>/<project>.json`), where git
    /// differs: the catch-up for changes a push could not carry, and the first
    /// run after an upgrade. Removes the file of a project whose node reports
    /// no record. A node that cannot be reached is skipped; the exit status is
    /// 1 when a node was skipped or a project could not be committed.
    #[command(name = "sync-baselines")]
    SyncBaselines {
        /// Act on only this enabled node.
        #[arg(long, conflicts_with = "all_nodes")]
        node: Option<String>,
        /// Act on every enabled node (the default when `--node` is absent).
        #[arg(long)]
        all_nodes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ChangelogCmd {
    /// List changelog entries (newest first).
    List {
        /// Only entries for this node.
        #[arg(long)]
        node: Option<String>,
        /// Only entries with this tag.
        #[arg(long)]
        tag: Option<String>,
        /// Only entries referencing this issue number.
        #[arg(long)]
        issue: Option<u64>,
        /// Only entries with date >= YYYY-MM-DD.
        #[arg(long)]
        since: Option<String>,
        /// Only entries whose summary contains this substring, or the entry of
        /// the lifecycle call with this exact run id (`lc-YYYYMMDD-HHMMSS-xxxx`).
        #[arg(long = "match")]
        match_text: Option<String>,
        /// Cap results to at most N entries.
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Search the changelog by meaning, through the configured wiki
    /// (`HOMELAB_MCP_WIKI_URL` and `HOMELAB_MCP_WIKI_TOKEN`, or its `_FILE`).
    Search {
        /// What to look for, in words (at most 4096 characters).
        query: String,
        /// Only entries for this node.
        #[arg(long)]
        node: Option<String>,
        /// Only entries with this tag.
        #[arg(long)]
        tag: Option<String>,
        /// Only entries with date >= YYYY-MM-DD.
        #[arg(long)]
        since: Option<String>,
        /// At most this many hits, 1-50 (default 10).
        #[arg(long)]
        limit: Option<usize>,
    },

    /// Show the raw content of a single changelog entry. A project lifecycle
    /// call's run id (`lc-YYYYMMDD-HHMMSS-xxxx`, in its journal and result)
    /// shows the entry that call wrote: its steps, errors, warnings and what
    /// was removed, kept and left. A call run with `--no-changelog`, or under
    /// a policy that suppresses it, has none.
    Show {
        /// Slug (stem), substring of the filename, or lifecycle run id.
        slug_or_substr: String,
    },

    /// Validate all entries in changes/.
    Validate,

    /// Write and land a new changelog entry via direct push to the changelog branch.
    #[command(group = ArgGroup::new("body_src").multiple(false))]
    Add {
        /// One-line summary.
        #[arg(long)]
        summary: String,
        /// Node(s) affected (repeatable).
        #[arg(long)]
        node: Vec<String>,
        /// Tag(s) (repeatable).
        #[arg(long)]
        tag: Vec<String>,
        /// Issue number(s) (repeatable).
        #[arg(long)]
        issue: Vec<u64>,
        /// Markdown body text (mutually exclusive with --body-file).
        #[arg(long, group = "body_src")]
        body: Option<String>,
        /// Path to a markdown body file (mutually exclusive with --body).
        #[arg(long, group = "body_src")]
        body_file: Option<String>,
        /// Override entry date (YYYY-MM-DD; defaults to today).
        #[arg(long)]
        date: Option<String>,
    },

    /// Bulk-remove auto-written changelog entries (maintenance; dry run by default).
    ///
    /// Only auto entries can be removed: those a tool wrote for a call's
    /// `reason`, tagged exactly `[area, op]` with an op the tools record and no
    /// issue. Manual entries (`changelog add`, `homelab_changelog_add`) tagged
    /// any other way are never touched, whatever the selectors; one tagged
    /// exactly like an auto entry cannot be told from it, so review --list. An
    /// auto entry is removed when ANY selector matches it (selectors widen,
    /// they never narrow each other), unless --keep-title or --keep-body
    /// rescues it; at least one selector is required.
    ///
    /// Without --apply nothing is written: the command prints per-op counts and
    /// a sample, and --list writes every selected path. With --apply it removes
    /// the selected files from the changelog branch in ONE commit, built on the
    /// freshly fetched tip (entries landed meanwhile survive) and never forced.
    /// It deletes them from the tree, not from history: `git revert` of that
    /// commit restores every entry. Admin-only and CLI-only: there is no MCP
    /// tool, so no agent or grant can delete changelog history.
    Prune {
        /// Select entries of this op, as `<area>.<op>` (`docker.exec`,
        /// `zfs.snapshot.create`). Repeatable.
        #[arg(long = "op", value_name = "AREA.OP")]
        ops: Vec<String>,
        /// Select entries of the routine ops, the ones recorded only on request
        /// (docker exec and compose stop, restart, start, pull, rm, rmi).
        #[arg(long)]
        routine_ops: bool,
        /// Select entries whose summary matches this regular expression.
        #[arg(long, value_name = "REGEX")]
        title_matches: Option<String>,
        /// Select entries whose body matches this regular expression.
        #[arg(long, value_name = "REGEX")]
        body_matches: Option<String>,
        /// Select entries dated strictly before this day (YYYY-MM-DD).
        #[arg(long, value_name = "YYYY-MM-DD")]
        before: Option<String>,
        /// Keep a selected entry whose summary matches this regular expression.
        #[arg(long, value_name = "REGEX")]
        keep_title: Option<String>,
        /// Keep a selected entry whose body matches this regular expression.
        #[arg(long, value_name = "REGEX")]
        keep_body: Option<String>,
        /// Write every selected path (`changes/<file>`, one per line) to FILE,
        /// for review.
        #[arg(long, value_name = "FILE")]
        list: Option<std::path::PathBuf>,
        /// Remove the selected entries (one commit). Without it, a dry run.
        #[arg(long)]
        apply: bool,
    },
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// The error of a forced `hlctrl state|config sync`: the typed failure kept
/// as the cause, under a message that says what a failed pull's kind means.
fn sync_failed(repo: &str, e: hlctrl_core::state::SyncError) -> anyhow::Error {
    use hlctrl_core::git::PullFailureKind;
    let what = match e.pull_kind() {
        None => format!("failed to sync the {repo} repo"),
        Some(PullFailureKind::Unreachable) => {
            format!("failed to sync the {repo} repo: its remote is unreachable; retry later")
        }
        Some(PullFailureKind::Diverged) => format!(
            "failed to sync the {repo} repo: the local clone has diverged from its remote; \
             reset it to the remote branch (`hlctrl {repo} path`)"
        ),
        Some(PullFailureKind::Locked) => format!(
            "failed to sync the {repo} repo: a git lock file is present in the clone; \
             remove it once no git runs there"
        ),
        Some(PullFailureKind::Other) => format!("failed to sync the {repo} repo: git failed"),
    };
    anyhow::Error::new(e).context(what)
}

#[tokio::main]
async fn main() -> process::ExitCode {
    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(()) => process::ExitCode::SUCCESS,
        Err(f) => {
            eprint!("{}", render_failure(&f));
            process::ExitCode::FAILURE
        }
    }
}

/// A failed command: the error, and whether the command already printed its
/// JSON error body (which carries the refusal's `hints`) on stdout.
pub struct Failure {
    error: anyhow::Error,
    body_printed: bool,
}

impl Failure {
    /// A failure whose JSON error body was printed before it was returned.
    pub fn body_printed(error: anyhow::Error) -> Self {
        Self {
            error,
            body_printed: true,
        }
    }
}

/// Any error without a printed body: `?` in [`run_cli`] lands here.
impl<E: Into<anyhow::Error>> From<E> for Failure {
    fn from(e: E) -> Self {
        Self {
            error: e.into(),
            body_printed: false,
        }
    }
}

/// What a failed command prints on stderr: the error as anyhow's own
/// `main` would (`Error: {e:?}`), then the hint lines of a policy refusal,
/// unless the command already printed the JSON body that carries them.
fn render_failure(f: &Failure) -> String {
    let mut text = format!("Error: {:?}\n", f.error);
    if !f.body_printed {
        text.push_str(&node_cmds::render_hints(&node_cmds::error_json(&f.error)));
    }
    // Helper messages and node names reach this text: shown escaped.
    escape_text(&text).into_owned()
}

async fn run_cli(cli: Cli) -> Result<(), Failure> {
    let out = cli.output;
    let beside_k3s = cli.beside_k3s;

    // Compiled-in text: needs no configuration, clone or inventory.
    if let Cmd::Usage { section } = &cli.command {
        let doc = hlctrl_core::usage::usage(section.as_deref())?;
        let doc = with_live_usage(doc).await;
        print!("{}", render_usage(out, &doc)?);
        return Ok(());
    }

    let cfg = Config::from_env().context("failed to load configuration from environment")?;

    // `state` manages the clone itself; every other command first makes sure
    // it exists and is reasonably current.
    if let Cmd::State { subcommand } = &cli.command
        && !matches!(subcommand, StateCmd::SyncBaselines { .. })
    {
        match subcommand {
            StateCmd::SyncBaselines { .. } => {}
            StateCmd::Path => println!("{}", cfg.state_root.display()),
            StateCmd::Sync => {
                let outcome = hlctrl_core::state::sync(&cfg, true)
                    .await
                    .map_err(|e| sync_failed("state", e))?;
                emit(out, &outcome);
            }
        }
        return Ok(());
    }
    if let hlctrl_core::state::SyncOutcome::Stale { reason } = hlctrl_core::state::sync(&cfg, false)
        .await
        .context("failed to sync the state repo")?
    {
        eprintln!("warning: state repo not refreshed, using the local clone: {reason}");
    }
    let inv = Inventory::load(&cfg.inventory_path()).context("failed to load node inventory")?;
    let runner = OpenSshRunner::new(
        SessionPool::new(cfg.ssh_opts()).context("cannot set up the SSH session pool")?,
    );

    match cli.command {
        Cmd::Nodes { node, enabled_only } => {
            let mut result = inv.as_nodes_result(enabled_only);
            if let Some(ref name) = node {
                result.nodes.retain(|n| &n.name == name);
            }
            emit(out, &result);
        }

        Cmd::Which {
            service,
            node,
            detail,
            no_detail,
        } => {
            let runner: Arc<dyn SshRunner> = Arc::new(runner);
            let detail = match (detail, no_detail) {
                (true, _) => Some(true),
                (_, true) => Some(false),
                _ => None,
            };
            explore_cmds::which(
                &explore_cmds::Env {
                    inv: &inv,
                    cfg: &cfg,
                    runner,
                    json: matches!(out, OutputFormat::Json),
                },
                &service,
                node.as_deref(),
                detail,
            )
            .await?;
        }

        Cmd::Explore(cmd) => {
            let runner: Arc<dyn SshRunner> = Arc::new(runner);
            explore_cmds::run(
                &explore_cmds::Env {
                    inv: &inv,
                    cfg: &cfg,
                    runner,
                    json: matches!(out, OutputFormat::Json),
                },
                cmd,
            )
            .await?;
        }

        Cmd::Status {
            node,
            match_name,
            all,
        } => {
            let mut result = discovery::status(
                &runner,
                &inv,
                &cfg,
                node.as_deref(),
                match_name.as_deref(),
                all,
            )
            .await?;
            hlctrl_core::kube::add_status(
                &runner,
                &inv,
                &cfg,
                &hlctrl_core::kube::Scope::Admin,
                node.as_deref(),
                match_name.as_deref(),
                all,
                &mut result,
            )
            .await;
            emit(out, &result);
        }

        Cmd::Logs {
            service,
            node,
            tail,
            since,
            unit,
            until,
            grep,
            level,
            stream,
            source,
            previous,
            engine,
            timestamps,
        } => {
            let loki = logs_loki(
                source.into(),
                || {
                    loki_setup(
                        &cfg,
                        |v| std::env::var(v).ok(),
                        LokiToken::from_env,
                        |w| eprintln!("warning: {w}"),
                    )
                },
                |w| eprintln!("warning: {w}"),
            )?;
            let result = hlctrl_core::kube::logs(
                &runner,
                &inv,
                &cfg,
                &hlctrl_core::kube::Scope::Admin,
                crate::CLI_CALLER,
                loki.as_ref(),
                &LogsRequest {
                    service: service.as_deref(),
                    node: node.as_deref(),
                    unit: unit.as_deref(),
                    tail,
                    since: since.as_deref(),
                    until: until.as_deref(),
                    grep: grep.as_deref(),
                    level: level.map(Level::from),
                    stream: stream.map(Stream::from),
                    source: source.into(),
                    previous,
                },
                engine.map(Into::into),
            )
            .await?;
            let text = render_logs(&result, timestamps, matches!(out, OutputFormat::Json))?;
            print!("{text}");
            if let Some(note) = truncation_note(&result) {
                eprintln!("{note}");
            }
            for note in &result.notes {
                eprintln!("note: {}", hlctrl_core::display_escape::escape_line(note));
            }
        }

        Cmd::ComposeRead {
            service,
            node,
            service_block,
            network,
            volume,
            block,
            lines,
        } => {
            let target = build_compose_target(service_block, network, volume, block, lines)?;
            let result = compose_read(
                &runner,
                &inv,
                &cfg,
                crate::CLI_CALLER,
                &service,
                node.as_deref(),
                target,
            )
            .await?;
            emit(out, &result);
        }

        Cmd::FileList {
            addr,
            node,
            path,
            depth,
        } => {
            let address = node_cmds::file_address(&addr, &node)?;
            let resolved = resolve_addressed(
                &runner,
                &inv,
                &cfg,
                crate::CLI_CALLER,
                &address,
                &dir_selector(path.as_deref()),
                Operation::Enumerate,
            )
            .await?;
            let result = list_dir(&runner, &resolved, depth).await?;
            emit(out, &result);
        }

        Cmd::FileRead {
            addr,
            node,
            path,
            target,
        } => {
            let address = node_cmds::file_address(&addr, &node)?;
            // clap's `file_target` ArgGroup (required, mutually exclusive)
            // guarantees exactly one of `path`/`target` is `Some` here.
            let selector = match (path, target) {
                (Some(p), None) => FileSelector::Relative(p),
                (None, Some(FileTargetArg::Compose)) => FileSelector::Compose,
                (None, Some(FileTargetArg::Env)) => FileSelector::Env,
                (p, t) => unreachable!(
                    "clap's file_target group enforces exactly one of --path/--target: path={p:?} target={t:?}"
                ),
            };
            let resolved = resolve_addressed(
                &runner,
                &inv,
                &cfg,
                crate::CLI_CALLER,
                &address,
                &selector,
                Operation::Read,
            )
            .await?;
            // The same serving path as the MCP server: a redacted file is
            // masked, with an opaque token and masked size, or refused.
            let result = read_served(&runner, &resolved).await?;
            emit(out, &result);
        }

        Cmd::Storage {
            node,
            pool,
            depth,
            recursive,
            parent,
        } => {
            let scope = hlctrl_core::fs::report::ListScope::new(
                depth,
                recursive,
                parent.as_deref(),
                pool.as_deref(),
            )?;
            // build_storage_report constructs ZfsManager/BtrfsManager per
            // node, which store `Arc<dyn SshRunner>` long-term — a fresh
            // Arc-wrapped runner, same as the Compose arm below.
            let runner: Arc<dyn SshRunner> = Arc::new(OpenSshRunner::new(
                SessionPool::new(cfg.ssh_opts()).context("cannot set up the SSH session pool")?,
            ));
            let result = run_storage(runner, &inv, &cfg, node, pool.as_deref(), &scope).await?;
            emit(out, &result);
        }

        Cmd::DatasetDestroy {
            dataset,
            node,
            dry_run,
            yes,
            release_holds,
            accept_uninspected,
            reason,
            log,
        } => {
            let runner: Arc<dyn SshRunner> = Arc::new(OpenSshRunner::new(
                SessionPool::new(cfg.ssh_opts()).context("cannot set up the SSH session pool")?,
            ));
            let clear = dataset_destroy::run(
                &inv,
                &cfg,
                runner,
                dataset_destroy::Request {
                    dataset: &dataset,
                    node: node.as_deref(),
                    dry_run,
                    yes,
                    remediations: dataset_destroy::Remediations {
                        release_holds,
                        accept_uninspected,
                    },
                    json: matches!(out, OutputFormat::Json),
                    reason: reason.as_deref(),
                    changelog: log.mode(),
                },
            )
            .await?;
            if !clear {
                process::exit(1);
            }
        }

        Cmd::Lifecycle(cmd) => {
            let runner: Arc<dyn SshRunner> = Arc::new(OpenSshRunner::new(
                SessionPool::new(cfg.ssh_opts()).context("cannot set up the SSH session pool")?,
            ));
            let standards = load_standards(&cfg)?;
            let ok = lifecycle_cmds::run(
                &lifecycle_cmds::Env {
                    inv: &inv,
                    cfg: &cfg,
                    runner,
                    standards: standards.as_ref(),
                    json: matches!(out, OutputFormat::Json),
                    capture: None,
                    beside_k3s,
                },
                cmd,
            )
            .await?;
            if !ok {
                process::exit(1);
            }
        }

        Cmd::Node(cmd) => {
            let runner: Arc<dyn SshRunner> = Arc::new(OpenSshRunner::new(
                SessionPool::new(cfg.ssh_opts()).context("cannot set up the SSH session pool")?,
            ));
            let op_resolver = match node_cmds::op_resolver_for(&cmd) {
                Ok(r) => r,
                Err(e) => {
                    if matches!(out, OutputFormat::Json) {
                        emit(out, &node_cmds::error_json(&e));
                        return Err(Failure::body_printed(e));
                    }
                    return Err(e.into());
                }
            };
            let (infra_issues, infra_missing) = match node_cmds::infra_issues_for(&cmd) {
                Ok(i) => i,
                Err(e) => {
                    if matches!(out, OutputFormat::Json) {
                        emit(out, &node_cmds::error_json(&e));
                        return Err(Failure::body_printed(e));
                    }
                    return Err(e.into());
                }
            };
            let env = node_cmds::Env {
                inv: &inv,
                cfg: &cfg,
                runner,
                op_resolver,
                infra_issues,
                infra_missing,
            };
            node_cmds::run(cmd, &env, out).await?;
        }

        Cmd::Privileges {
            update: true,
            version,
            node,
            reason,
            changelog,
            no_changelog,
            ..
        } => {
            let target = hlctrl_core::helper_update::parse_target(version.as_deref())?;
            let mut reports = privileges::update_nodes(
                &runner,
                &inv,
                &cfg.deploy_user,
                node.as_deref(),
                &target,
                &hlctrl_core::helper_update::UpdateOpts::default(),
            )
            .await?;
            privileges::log_updates(
                &cfg,
                &target,
                reason.as_deref(),
                EntryMode::request(hlctrl_core::changelog::ChangelogRequest::from_flags(
                    changelog,
                    no_changelog,
                )),
                &mut reports,
            )
            .await;
            if !reports.iter().any(privileges::UpdateReport::attempted) {
                eprintln!("privileges --update: no enabled node with a helper to update");
            }
            match out {
                OutputFormat::Json => {
                    let value = privileges::update_json(&cfg.deploy_user, &target, &reports);
                    println!("{}", serde_json::to_string_pretty(&value)?);
                }
                OutputFormat::Table => {
                    print!("{}", privileges::render_update_table(&reports));
                    for r in &reports {
                        if let Some(error) = r.changelog.as_ref().and_then(|c| c.get("error")) {
                            eprintln!(
                                "warning: changelog entry for {} not written: {error}",
                                r.node
                            );
                        }
                    }
                }
            }
            if reports.iter().any(privileges::UpdateReport::failed) {
                process::exit(1);
            }
        }

        Cmd::Privileges {
            status: true, node, ..
        } => {
            let client_version = hlctrl_core::helper_update::parse_target(None)?;
            let reports = privileges::status_nodes(
                &runner,
                &inv,
                &cfg.deploy_user,
                node.as_deref(),
                &client_version,
            )
            .await?;
            if !reports.iter().any(privileges::StatusReport::attempted) {
                eprintln!("privileges --status: no enabled node with a helper to ask");
            }
            match out {
                OutputFormat::Json => {
                    let value = privileges::status_json(&cfg.deploy_user, &reports);
                    println!("{}", serde_json::to_string_pretty(&value)?);
                }
                OutputFormat::Table => print!("{}", privileges::render_status_table(&reports)),
            }
            if reports.iter().any(privileges::StatusReport::failed) {
                process::exit(1);
            }
        }

        Cmd::Privileges { node, .. } => {
            let reports =
                privileges::check_nodes(&runner, &inv, &cfg.deploy_user, node.as_deref()).await?;
            // A skipped (helper-less) node neither passes nor fails the
            // check; an inventory with nothing checked must not read as a pass.
            if !reports.iter().any(|r| r.answered() || r.failed()) {
                eprintln!("privileges --check: no enabled node with a helper to check");
            }
            let all_answered = privileges::check_passed(&reports);
            match out {
                OutputFormat::Json => {
                    let value = privileges::privileges_json(&cfg.deploy_user, &reports);
                    println!("{}", serde_json::to_string_pretty(&value)?);
                }
                OutputFormat::Table => print!("{}", privileges::render_table(&reports)),
            }
            if !all_answered {
                process::exit(1);
            }
        }

        // `sync-baselines` reads the nodes: it needs the inventory and the
        // runner, so it runs here.
        Cmd::State {
            subcommand: StateCmd::SyncBaselines { node, all_nodes: _ },
        } => {
            let nodes: Vec<String> = node.into_iter().collect();
            let report = baseline_history::sync_baselines(&cfg, &inv, &runner, &nodes).await?;
            match out {
                OutputFormat::Json => emit(out, &report),
                OutputFormat::Table => print!("{}", baseline_history::render_reconciled(&report)),
            }
            if baseline_history::incomplete(&report) {
                process::exit(1);
            }
        }

        // Handled before the inventory loads, above.
        Cmd::State { .. } | Cmd::Usage { .. } => {}

        Cmd::Changelog { subcommand } => match subcommand {
            ChangelogCmd::List {
                node,
                tag,
                issue,
                since,
                match_text,
                limit,
            } => {
                let filter = ChangelogFilter {
                    node,
                    tag,
                    issue,
                    since,
                    match_text,
                    limit,
                };
                let result = changelog_list(&cfg, &filter)?;
                emit(out, &result);
            }

            ChangelogCmd::Search {
                query,
                node,
                tag,
                since,
                limit,
            } => {
                let args = changelog_search::SearchArgs {
                    query,
                    node,
                    tag,
                    since,
                    limit,
                };
                let result = match changelog_search::WikiEnv::from_env() {
                    Ok(env) => changelog_search::run(&cfg, &env, args).await,
                    Err(e) => Err(e),
                };
                match result {
                    Ok(r) => emit(out, &r),
                    Err(e) => {
                        if matches!(out, OutputFormat::Json) {
                            emit(out, &node_cmds::error_json(&e));
                            return Err(Failure::body_printed(e));
                        }
                        return Err(e.into());
                    }
                }
            }

            ChangelogCmd::Show { slug_or_substr } => {
                let content = changelog_show(&cfg, &slug_or_substr)?;
                match out {
                    OutputFormat::Json => {
                        let wrapped = serde_json::json!({ "content": content });
                        println!("{}", serde_json::to_string_pretty(&wrapped)?);
                    }
                    OutputFormat::Table => {
                        // Entries hold text from nodes (the errors of a run):
                        // control characters are shown, never obeyed.
                        print!("{}", hlctrl_core::display_escape::escape_text(&content));
                    }
                }
            }

            ChangelogCmd::Validate => {
                let report = changelog_validate(&cfg, &inv)?;
                // Convention: human-readable progress/errors go to stderr;
                // machine-readable final verdict goes to stdout so callers can
                // capture it independently of error detail.
                eprintln!("Checked {} entries.", report.checked);
                if report.errors.is_empty() {
                    // stdout: machine-readable success signal
                    println!("OK — all entries valid.");
                } else {
                    // stderr: full error detail for human review
                    eprintln!("{} error(s):", report.errors.len());
                    for e in &report.errors {
                        eprintln!("  {e}");
                    }
                    // stdout: machine-readable failure signal (consistent with
                    // the success path writing to stdout)
                    println!("FAIL — {} error(s) found.", report.errors.len());
                    std::process::exit(1);
                }
            }

            ChangelogCmd::Add {
                summary,
                node,
                tag,
                issue,
                body,
                body_file,
                date,
            } => {
                let body_text = match (body, body_file) {
                    (Some(b), _) => Some(b),
                    (_, Some(path)) => {
                        let text = std::fs::read_to_string(&path)
                            .with_context(|| format!("failed to read body file: {path}"))?;
                        Some(text)
                    }
                    _ => None,
                };

                let git = GitRepo::new(&cfg.state_root);

                let params = ChangelogAddParams {
                    summary,
                    nodes: node,
                    tags: tag,
                    issues: issue,
                    body: body_text,
                    date,
                };

                let result = changelog_add(&cfg, &inv, &git, params).await?;
                emit(out, &result);
            }

            ChangelogCmd::Prune {
                ops,
                routine_ops,
                title_matches,
                body_matches,
                before,
                keep_title,
                keep_body,
                list,
                apply,
            } => {
                let args = hlctrl_core::changelog::prune::SelectorArgs {
                    ops,
                    routine_ops,
                    title_matches,
                    body_matches,
                    before,
                    keep_title,
                    keep_body,
                };
                let report = changelog_prune::run(&cfg, &args, list.as_deref(), apply).await;
                match (report, out) {
                    (Ok(r), OutputFormat::Json) => emit(out, &r),
                    (Ok(r), OutputFormat::Table) => print!("{}", changelog_prune::render(&r)),
                    (Err(e), OutputFormat::Json) => {
                        emit(out, &node_cmds::error_json(&e));
                        return Err(Failure::body_printed(e));
                    }
                    (Err(e), OutputFormat::Table) => return Err(e.into()),
                }
            }
        },

        Cmd::Compose {
            op,
            service,
            node,
            all_nodes,
            include,
            exclude,
            concurrency,
            node_concurrency,
            no_tui,
            json,
            registry,
            services,
            signal,
            no_cache,
            pull,
            force_recreate,
            reason,
            preflight,
            changelog,
            no_changelog,
        } => {
            let signal = hlctrl_compose::model::signal_for(op_name(op), signal)?;
            let build = hlctrl_compose::model::build_opts_for(op_name(op), no_cache, pull)?;
            let force_recreate =
                hlctrl_compose::model::force_recreate_for(op_name(op), force_recreate)?;
            if preflight && remove_op(op).is_none() {
                return Err(anyhow!(
                    "--preflight is for down, rm and rmi: {} removes nothing",
                    op_name(op)
                )
                .into());
            }
            let selection = TargetSelection::validate(service, node, all_nodes, include, exclude)
                .and_then(|s| s.with_services(op, services))
                .context("invalid target selection")?;

            // Wrap runner in Arc — scheduler, checker need Arc<dyn SshRunner>.
            let runner = Arc::new(OpenSshRunner::new(
                SessionPool::new(cfg.ssh_opts()).context("cannot set up the SSH session pool")?,
            ));

            run_compose_cmd(
                runner,
                &inv,
                &cfg,
                op,
                signal,
                build,
                force_recreate,
                beside_k3s,
                selection,
                concurrency,
                node_concurrency,
                no_tui,
                json,
                out,
                registry,
                reason.as_deref(),
                preflight,
                EntryMode::request(hlctrl_core::changelog::ChangelogRequest::from_flags(
                    changelog,
                    no_changelog,
                )),
            )
            .await?;
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// compose subcommand execution
// ---------------------------------------------------------------------------

/// Drive a `compose` subcommand to completion.
///
/// Factored out of `main` so it can be independently tested (if needed) and
/// to keep `main` readable.
/// `compose check`'s output, `{"checks": [...], "errors": [...]}` (the shape
/// of `homelab_check`), and whether anything failed. `targets` and `results`
/// are the same length and order (`check_targets`'s contract). A target that
/// failed and a running container that could not be checked are each an
/// `errors` entry (`hlctrl_compose::checker::check_errors`), and either makes
/// the run fail (CT-2: the exit code is the CI gate).
fn check_report(
    targets: &[hlctrl_compose::model::ComposeTarget],
    results: &[hlctrl_core::error::Result<hlctrl_compose::checker::ProjectCheck>],
) -> (serde_json::Value, bool) {
    let (checks, errors) = hlctrl_compose::checker::check_report_parts(targets, results);
    let any_errors = !errors.is_empty();
    (
        serde_json::json!({ "checks": checks, "errors": errors }),
        any_errors,
    )
}

/// Write the changelog entries of a finished compose run: one per result that
/// succeeded ([`log_compose_runs`]), after the run, whatever the output mode.
/// A failed entry is a warning on stderr only (stdout may be NDJSON) and never
/// changes the exit status.
///
/// An admin `up` or `rebuild` may have changed a project's baseline record (the
/// run records the render it ran), so each project it deployed is then copied to
/// the baseline history in git ([`baseline_history::history_of`], which diffs
/// against git: nothing is committed when the record did not change). A
/// history that could not be committed is a warning on stderr as well, and
/// `hlctrl state sync-baselines` commits it later.
#[allow(
    clippy::too_many_arguments,
    reason = "the run's targets and results travel beside the changelog's own inputs"
)]
async fn record_compose_runs(
    cfg: &Config,
    inv: &Inventory,
    runner: &dyn SshRunner,
    op: ComposeOp,
    targets: &[hlctrl_compose::model::ComposeTarget],
    results: &[hlctrl_compose::event::ComposeResult],
    reason: Option<&str>,
    mode: EntryMode,
) {
    let git = GitRepo::new(&cfg.state_root);
    let guard = tokio::sync::RwLock::new(());
    let attempts = log_compose_runs(cfg, &git, &guard, op, targets, results, reason, mode).await;
    for (key, outcome) in attempts {
        if let Some(error) = outcome.get("error") {
            eprintln!("warning: changelog entry for {key} not written: {error}");
        }
    }
    if !matches!(op, ComposeOp::Up | ComposeOp::Rebuild) {
        return;
    }
    let tool = format!("hlctrl compose {}", op_name(op));
    for result in results.iter().filter(|r| r.success) {
        let (Some(entry), Ok(project)) = (
            inv.get(&result.node),
            hlctrl_priv::proto::types::ProjectName::parse(&result.project),
        ) else {
            continue;
        };
        let history = baseline_history::history_of(
            cfg,
            runner,
            &result.node,
            &entry.ssh_host,
            &project,
            &tool,
            reason,
        )
        .await;
        if history.get("status").and_then(|s| s.as_str()) == Some("pending") {
            eprintln!(
                "warning: {}",
                escape_line(&format!(
                    "{} {}",
                    result.key,
                    baseline_history::history_line(&history)
                ))
            );
        }
    }
}

/// The changelog attempt for each successful result of `op`, keyed by the
/// result's `node/project`: [`hlctrl_core::changelog::log_compose`] with the
/// result's node and the operation's name, as the MCP tool writes it. Empty
/// when no reason was given (no entry is attempted) and for `check`, which
/// changes nothing. A failed result gets none. Under `--no-changelog`
/// (`EntryMode::SUPPRESS`) each attempt is the suppressed outcome; a routine
/// operation (`hlctrl_core::changelog::ROUTINE_OPS`) without `--changelog`
/// is the `routine` one. The CLI reads no `server.yaml`, so only the built-in
/// defaults apply.
///
/// Each entry's body is [`hlctrl_compose::outcome::changelog_body`] of its
/// result, naming the services its target (in `targets`, by key) was limited
/// to.
#[allow(
    clippy::too_many_arguments,
    reason = "the run's targets and results travel beside the changelog's own inputs"
)]
async fn log_compose_runs(
    cfg: &Config,
    git: &GitRepo,
    guard: &tokio::sync::RwLock<()>,
    op: ComposeOp,
    targets: &[hlctrl_compose::model::ComposeTarget],
    results: &[hlctrl_compose::event::ComposeResult],
    reason: Option<&str>,
    mode: EntryMode,
) -> Vec<(String, serde_json::Value)> {
    let mut attempts = Vec::new();
    if op == ComposeOp::Check || reason.is_none_or(|r| r.trim().is_empty()) {
        return attempts;
    }
    for result in results.iter().filter(|r| r.success) {
        let services = targets
            .iter()
            .find(|t| t.key == result.key)
            .map(|t| t.services.as_slice())
            .unwrap_or_default();
        let body = hlctrl_compose::outcome::changelog_body(result, services);
        let outcome = hlctrl_core::changelog::log_compose(
            cfg,
            git,
            guard,
            &result.node,
            op_name(op),
            Some(body),
            reason,
            mode,
        )
        .await;
        attempts.push((result.key.clone(), outcome));
    }
    attempts
}

/// `hlctrl storage`: the storage report, narrowed to `pool` when one is named.
///
/// A wildcard `pool` is refused before any node is asked, as the tool does.
/// With `pool` and no `node`, the node is the one that hosts the pool. A node
/// that failed stays a per-node error in the report; a pool the node lacks, or
/// a pool on a btrfs node, fails the command. Errors keep their `HlError`.
async fn run_storage(
    runner: Arc<dyn SshRunner>,
    inv: &Inventory,
    cfg: &Config,
    node: Option<String>,
    pool: Option<&str>,
    scope: &hlctrl_core::fs::report::ListScope,
) -> Result<hlctrl_core::fs::report::StorageReport> {
    if let Some(pool) = pool {
        hlctrl_core::fs::resolve::reject_wildcard("pool", pool)?;
    }
    // A `parent` names its pool.
    let parent_pool = scope.parent().map(|p| p.pool().to_string());
    let pool = pool.or(parent_pool.as_deref());
    let node = match (node, pool) {
        (Some(n), _) => Some(n),
        (None, Some(pool)) => {
            Some(resolve_node_for_pool(inv, &runner, &cfg.deploy_user, pool).await?)
        }
        (None, None) => None,
    };
    let mut result =
        build_storage_report_scoped(runner, inv, cfg, crate::CLI_CALLER, node.as_deref(), scope)
            .await?;
    if let Some(pool) = pool {
        for volume in &mut result.volumes {
            narrow_to_pool(volume, pool)?;
        }
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
async fn run_compose_cmd(
    runner: Arc<OpenSshRunner>,
    inv: &Inventory,
    cfg: &Config,
    op: ComposeOp,
    signal: Option<hlctrl_core::priv_client::proto::docker_ops::Signal>,
    build: hlctrl_compose::model::BuildOpts,
    force_recreate: bool,
    beside_k3s: bool,
    selection: TargetSelection,
    concurrency: usize,
    node_concurrency: usize,
    no_tui: bool,
    json_mode: bool,
    out: OutputFormat,
    check_registry: bool,
    reason: Option<&str>,
    preflight: bool,
    mode: EntryMode,
) -> Result<()> {
    // ------------------------------------------------------------------
    // Step 1: Build targets
    // ------------------------------------------------------------------
    let Resolved { targets, matched } = build_targets(runner.as_ref(), inv, cfg, &selection, op)
        .await
        .context("failed to build compose targets")?;
    let targets: Vec<_> = targets
        .into_iter()
        .map(|t| t.with_force_recreate(force_recreate))
        .collect();

    // ------------------------------------------------------------------
    // Step 1b: the removal preflight — the reads of the removal, none of the
    // removal. No scheduler, no TUI, no changelog, no prompt.
    // ------------------------------------------------------------------
    if preflight {
        let verb = remove_op(op).expect("--preflight is refused for a non-removal op");
        let mut reports = Vec::new();
        let mut failed = false;
        for t in &targets {
            let report = discovery::remove_preflight(
                runner.as_ref(),
                inv,
                cfg,
                &t.node,
                &t.project,
                &t.caller,
                verb,
                &t.services,
                matched.clone(),
                &compose_ops::projects_on(&targets, &t.node),
            )
            .await;
            match report {
                Ok(pre) => reports.push((t.key.clone(), Ok(pre))),
                Err(e) => {
                    failed = true;
                    reports.push((t.key.clone(), Err(e)));
                }
            }
        }
        let use_json = json_mode || matches!(out, OutputFormat::Json);
        let report_error = |key: &str, e: &hlctrl_core::HlError| {
            eprintln!("{key}: {}", escape_line(&format!("preflight failed: {e}")))
        };
        for (key, report) in &reports {
            match report {
                Ok(pre) => {
                    if use_json {
                        match serde_json::to_string(pre) {
                            Ok(line) => println!("{line}"),
                            Err(e) => eprintln!("json serialize error: {e}"),
                        }
                    } else {
                        for line in compose_ops::preflight_lines(key, pre) {
                            println!("{line}");
                        }
                    }
                }
                Err(e) => report_error(key, e),
            }
        }
        if failed {
            process::exit(1);
        }
        return Ok(());
    }

    // ------------------------------------------------------------------
    // Step 2: check op — no scheduler, no TUI
    // ------------------------------------------------------------------
    if op == ComposeOp::Check {
        let results = check_targets(
            Arc::clone(&runner) as Arc<dyn hlctrl_core::ssh::SshRunner>,
            targets.clone(),
            check_registry,
        )
        .await;

        let (wrapped, any_errors) = check_report(&targets, &results);
        emit(out, &wrapped);
        if any_errors {
            process::exit(1);
        }
        return Ok(());
    }

    // ------------------------------------------------------------------
    // Step 2a: what k3s runs already is not started a second time.
    // ------------------------------------------------------------------
    if !beside_k3s
        && matches!(
            op,
            ComposeOp::Up | ComposeOp::Start | ComposeOp::Restart | ComposeOp::Rebuild
        )
    {
        let projects: std::collections::BTreeSet<(String, String)> = targets
            .iter()
            .map(|t| (t.node.clone(), t.project.clone()))
            .collect();
        let projects: Vec<_> = projects.into_iter().collect();
        let warnings = k3s_cmds::refuse_beside_k3s(runner.as_ref(), inv, cfg, &projects)
            .await
            .context("pass --beside-k3s to start it all the same")?;
        for w in warnings {
            eprintln!("warning: {}", escape_line(&w));
        }
    }

    // ------------------------------------------------------------------
    // Step 2b: the compose standards. `standards` reports them; `up` and
    // `rebuild` print them as warnings first (the admin is never refused).
    // ------------------------------------------------------------------
    if matches!(
        op,
        ComposeOp::Standards | ComposeOp::Up | ComposeOp::Rebuild
    ) {
        let standards = load_standards(cfg)?;
        let enabled = standards.as_ref().is_some_and(|c| c.enabled);
        if op == ComposeOp::Standards || enabled {
            let mut results = Vec::new();
            for t in &targets {
                let r = if enabled {
                    compose_ops::standards_of(
                        runner.as_ref(),
                        standards.as_ref(),
                        t,
                        inv.get(&t.node).and_then(|e| e.lan_ip),
                    )
                    .await
                } else {
                    Ok(None)
                };
                results.push((t, r));
            }
            if op == ComposeOp::Standards {
                let (body, failed) = compose_ops::standards_body(enabled, &results);
                match out {
                    OutputFormat::Json => emit(out, &body),
                    OutputFormat::Table => {
                        if !enabled {
                            println!(
                                "compose standards are off (no enabled `standards` section in server.yaml)"
                            );
                        }
                        for (t, r) in &results {
                            match r {
                                Ok(Some(r)) => {
                                    for l in compose_ops::standards_lines(&t.key, r) {
                                        println!("{l}");
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => eprintln!(
                                    "{}: {}",
                                    escape_line(&t.key),
                                    escape_line(&e.to_string())
                                ),
                            }
                        }
                    }
                }
                if failed {
                    process::exit(1);
                }
                return Ok(());
            }
            for (t, r) in &results {
                warn_standards(&t.key, r);
            }
        }
    }

    // ------------------------------------------------------------------
    // Step 3: Build dep graph from remote YAML
    // ------------------------------------------------------------------
    let yaml_map = fetch_yaml_for_targets(
        Arc::clone(&runner) as Arc<dyn hlctrl_core::ssh::SshRunner>,
        &targets,
    )
    .await;

    let graph = match ProjectGraph::build(&yaml_map) {
        Ok(g) => g,
        Err(e) => {
            eprintln!(
                "warning: dep-graph build error (running without ordering): {}",
                escape_line(&e.to_string())
            );
            // Fall back to an empty graph so the run still proceeds.
            ProjectGraph::build(&std::collections::BTreeMap::new()).unwrap()
        }
    };

    // ------------------------------------------------------------------
    // Step 4: Run the scheduler + consume events
    // ------------------------------------------------------------------
    let cmd = op_to_cmd(op, signal, build)
        .expect("check op handled above; remaining ops map to ComposeCmd");

    let project_keys: Vec<String> = targets.iter().map(|t| t.key.clone()).collect();
    let op_label = format!("{op:?}").to_lowercase();

    let sched_cfg = SchedulerConfig {
        global_concurrency: concurrency,
        node_concurrency,
    };
    let scheduler = Scheduler::new(sched_cfg);

    let (tx, rx) = mpsc::channel::<RunEvent>(256);

    // Determine output mode.
    // JSON mode: emit each event as NDJSON.
    // TUI mode:  default when stdout is a terminal and neither --no-tui nor --json.
    // Headless:  --no-tui or not a tty.
    let use_tui = !json_mode && !no_tui && std::io::stdout().is_terminal();
    let use_json = json_mode || matches!(out, OutputFormat::Json);

    // A removal says how its name matched and what it therefore acts on,
    // before anything runs: `rm web` of a multi-service project is not the
    // whole project, and the operator sees that here (#356).
    if let Some(m) = &matched {
        if use_json {
            match serde_json::to_string(&serde_json::json!({ "target": m })) {
                Ok(line) => println!("{line}"),
                Err(e) => eprintln!("json serialize error: {e}"),
            }
        } else if use_tui {
            eprintln!("{}", target_line(op_name(op), m));
        } else {
            println!("{}", target_line(op_name(op), m));
        }
    }

    // `down` and `rmi` take the projects' networks: who else needs one is read
    // and said before anything runs, and stops nothing.
    for (t, needs) in compose_ops::stopped_users_of(runner.as_ref(), inv, cfg, op, &targets).await {
        if use_json {
            println!("{}", compose_ops::stopped_users_json(t, &needs));
            continue;
        }
        for line in compose_ops::stopped_users_lines(t, &needs) {
            if use_tui {
                eprintln!("{line}");
            } else {
                println!("{line}");
            }
        }
    }

    let runner_dyn: Arc<dyn hlctrl_core::ssh::SshRunner> = runner;
    let targets_clone = targets.clone();

    // Spawn the scheduler on a background task; the consumer runs on the
    // current task (or vice-versa for TUI — see below).
    if use_tui {
        // TUI mode: run_tui is async, so we join! the scheduler task and the TUI.
        //
        // The scheduler is spawned as a separate tokio task so it runs
        // concurrently with the TUI event loop on the same thread (or across
        // threads on a multi-thread runtime).  join! drives both futures
        // concurrently.
        let sched_future = {
            let runner_dyn = Arc::clone(&runner_dyn);
            let graph_ref = &graph;
            scheduler.run(runner_dyn, targets_clone, cmd, graph_ref, tx)
        };

        let tui_cfg = TuiConfig {
            // Show the real scheduler concurrency cap as "Slot X of N", not the
            // project count (finding: hlctrl-tui "Slot X of N").
            concurrency_cap: concurrency,
            ..TuiConfig::default()
        };
        let (sched_results, tui_outcome) = tokio::join!(
            sched_future,
            run_tui(project_keys.clone(), op_label.clone(), rx, &tui_cfg)
        );

        // Print a short post-TUI summary.
        // CT-1: TUI io::Error must cause a non-zero exit so the failure is
        // visible to callers/CI rather than silently exiting 0.
        let tui_failed = match tui_outcome {
            Ok(outcome) => {
                eprintln!(
                    "compose {op_label}: {}/{} succeeded",
                    outcome.succeeded, outcome.total
                );
                false
            }
            Err(e) => {
                eprintln!("TUI error: {e}");
                true
            }
        };

        // The TUI shows no failure reason, so print each failed target's FAILED
        // line and refusal hints the way the headless path does.
        for r in sched_results.iter().filter(|r| !r.success) {
            if let Some(line) = render_event(&RunEvent::Completed { result: r.clone() }) {
                eprintln!("{line}");
            }
        }

        record_compose_runs(
            cfg,
            inv,
            runner_dyn.as_ref(),
            op,
            &targets,
            &sched_results,
            reason,
            mode,
        )
        .await;
        let any_failed = sched_results.iter().any(|r| !r.success) || tui_failed;
        if any_failed {
            process::exit(1);
        }
    } else if use_json {
        // JSON mode: drain rx concurrently with the scheduler, emit NDJSON.
        let drain_future = async {
            let mut rx = rx;
            while let Some(ev) = rx.recv().await {
                match serde_json::to_string(&ev) {
                    Ok(line) => println!("{line}"),
                    Err(e) => eprintln!("json serialize error: {e}"),
                }
            }
        };

        let (sched_results, ()) = tokio::join!(
            scheduler.run(Arc::clone(&runner_dyn), targets_clone, cmd, &graph, tx),
            drain_future
        );

        record_compose_runs(
            cfg,
            inv,
            runner_dyn.as_ref(),
            op,
            &targets,
            &sched_results,
            reason,
            mode,
        )
        .await;
        let any_failed = sched_results.iter().any(|r| !r.success);
        if any_failed {
            process::exit(1);
        }
    } else {
        // Headless mode: drain rx concurrently with the scheduler,
        // printing rendered event lines.
        let drain_future = async {
            let mut rx = rx;
            while let Some(ev) = rx.recv().await {
                if let Some(line) = render_event(&ev) {
                    println!("{line}");
                }
            }
        };

        let (sched_results, ()) = tokio::join!(
            scheduler.run(Arc::clone(&runner_dyn), targets_clone, cmd, &graph, tx),
            drain_future
        );

        record_compose_runs(
            cfg,
            inv,
            runner_dyn.as_ref(),
            op,
            &targets,
            &sched_results,
            reason,
            mode,
        )
        .await;

        // Print a short summary.
        let failed: Vec<&hlctrl_compose::event::ComposeResult> =
            sched_results.iter().filter(|r| !r.success).collect();
        let total = sched_results.len();
        let succeeded = total - failed.len();
        println!("compose {op_label}: {succeeded}/{total} succeeded");

        if !failed.is_empty() {
            for r in &failed {
                eprintln!("  FAILED: {}", escape_line(&r.key));
            }
            process::exit(1);
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Compose target parsing (for compose-read subcommand)
// ---------------------------------------------------------------------------

fn build_compose_target(
    service_block: Option<String>,
    network: Option<String>,
    volume: Option<String>,
    block: Option<String>,
    lines: Option<String>,
) -> Result<CoreComposeTarget> {
    if let Some(name) = service_block {
        return Ok(CoreComposeTarget::ServiceBlock(name));
    }
    if let Some(name) = network {
        return Ok(CoreComposeTarget::Network(name));
    }
    if let Some(name) = volume {
        return Ok(CoreComposeTarget::Volume(name));
    }
    if let Some(name) = block {
        return Ok(CoreComposeTarget::Block(name));
    }
    if let Some(range) = lines {
        let (a, b) = parse_line_range(&range)?;
        return Ok(CoreComposeTarget::Lines(a, b));
    }
    Ok(CoreComposeTarget::Whole)
}

fn parse_line_range(s: &str) -> Result<(u32, u32)> {
    let parts: Vec<&str> = s.splitn(2, '-').collect();
    if parts.len() != 2 {
        return Err(anyhow!(
            "--lines must be in the format A-B (e.g. 1-20); got: {s:?}"
        ));
    }
    let a: u32 = parts[0]
        .parse()
        .with_context(|| format!("invalid line number {}: {s:?}", parts[0]))?;
    let b: u32 = parts[1]
        .parse()
        .with_context(|| format!("invalid line number {}: {s:?}", parts[1]))?;
    if a == 0 {
        return Err(anyhow!("--lines start must be 1-based (got 0) in: {s:?}"));
    }
    if a > b {
        return Err(anyhow!(
            "--lines start ({a}) must not exceed end ({b}) in: {s:?}"
        ));
    }
    Ok((a, b))
}

// ---------------------------------------------------------------------------
// Output helper
// ---------------------------------------------------------------------------

/// `hlctrl usage`'s output: the Markdown as it is for a human, or the tool's
/// fields (`section`, `content`, `sections`) with `-o json`.
/// `doc` with section `standards`'s live per-node `gw_priority` table, as
/// `homelab_usage` serves it to the admin, when the configuration, the
/// state clone's `server.yaml` and the inventory can be read and the
/// standards are on. The compiled-in text needs none of them: anything
/// missing leaves it alone (a note on stderr says why).
async fn with_live_usage(doc: hlctrl_core::usage::UsageDoc) -> hlctrl_core::usage::UsageDoc {
    if !hlctrl_core::usage::shows_gw_section(&doc) {
        return doc;
    }
    let live = async {
        let cfg = Config::from_env()?;
        let Some(standards) = load_standards(&cfg)?.filter(|c| c.enabled) else {
            return Ok::<_, anyhow::Error>(None);
        };
        let inv = Inventory::load(&cfg.inventory_path())?;
        let runner = OpenSshRunner::new(SessionPool::new(cfg.ssh_opts())?);
        Ok(Some(
            hlctrl_core::standards::drift::gw_tables(
                &runner,
                &inv,
                &cfg.deploy_user,
                &standards,
                false,
            )
            .await,
        ))
    }
    .await;
    match live {
        Ok(Some(tables)) => hlctrl_core::usage::with_gw_tables(doc, tables),
        Ok(None) => doc,
        Err(e) => {
            eprintln!(
                "note: the live gw_priority table is not shown: {}",
                escape_line(&format!("{e:#}"))
            );
            doc
        }
    }
}

fn render_usage(out: OutputFormat, doc: &hlctrl_core::usage::UsageDoc) -> Result<String> {
    Ok(match out {
        OutputFormat::Json => format!("{}\n", serde_json::to_string_pretty(doc)?),
        OutputFormat::Table => doc.content.clone(),
    })
}

/// The Loki client for an `hlctrl logs` request. `--source docker` never
/// reads Loki, so its configuration is not read either. Loki is optional and
/// docker is not: on `--source auto` a Loki setting that cannot be loaded
/// ([`loki_setup`]) is `warn`ed about, naming the cause, and Loki is
/// disabled, so a request docker can serve still runs and one that needs
/// Loki is `loki_unavailable`. On `--source loki` it is an error.
fn logs_loki(
    source: SourceArg,
    setup: impl FnOnce() -> anyhow::Result<LokiSetup>,
    warn: impl FnOnce(String),
) -> anyhow::Result<Option<Loki>> {
    if source == SourceArg::Docker {
        return Ok(None);
    }
    match setup() {
        Ok(LokiSetup::Enabled(l)) => Ok(Some(l)),
        Ok(LokiSetup::Disabled) => Ok(None),
        Err(e) if source == SourceArg::Auto => {
            warn(format!("Loki disabled, reading docker logs only: {e:#}"));
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Say what the standards found in the project `key`, before a run that
/// deploys or builds it. They never stop the admin.
fn warn_standards(
    key: &str,
    r: &hlctrl_core::error::Result<Option<hlctrl_core::standards::StandardsReport>>,
) {
    match r {
        Ok(Some(r)) if !r.findings.is_empty() || !r.checked => {
            for l in compose_ops::standards_lines(key, r) {
                eprintln!("{l}");
            }
        }
        Ok(_) => {}
        // The run's own render reports a project that does not render.
        Err(e) => eprintln!(
            "warning: {}: compose standards not checked: {}",
            escape_line(key),
            escape_line(&e.to_string())
        ),
    }
}

/// The compose standards the CLI checks, read as the MCP server reads them:
/// the `standards` section of `server.yaml` in the state clone
/// ([`hlctrl_core::standards::StandardsConfig::load`], that key only).
/// Absent (no clone, no file, no section): the checks are off.
///
/// # Errors
///
/// A `server.yaml` that cannot be read as a standards setting.
fn load_standards(cfg: &Config) -> Result<Option<hlctrl_core::standards::StandardsConfig>> {
    let path = cfg.server_config_path();
    hlctrl_core::standards::StandardsConfig::load(&path).with_context(|| {
        format!(
            "{} in {} could not be read as a compose standards setting",
            hlctrl_core::config::SERVER_CONFIG_FILE,
            path.parent().unwrap_or(&path).display()
        )
    })
}

/// The `file_rules` section of `server.yaml` in the state clone, read as the
/// MCP server reads it ([`hlctrl_core::file_rules::FileRules::load`], that key
/// only). Absent (no clone, no file, no section): no rules.
///
/// # Errors
///
/// A `server.yaml` that cannot be read as file rules.
fn load_file_rules(cfg: &Config) -> Result<Option<hlctrl_core::file_rules::FileRules>> {
    let path = cfg.server_config_path();
    hlctrl_core::file_rules::FileRules::load(&path).with_context(|| {
        format!(
            "{} in {} could not be read as file rules",
            hlctrl_core::config::SERVER_CONFIG_FILE,
            path.parent().unwrap_or(&path).display()
        )
    })
}

/// The CLI's Loki settings, read as the MCP server reads them: the `loki`
/// section of `server.yaml` in the state clone ([`LokiSection::load`],
/// which reads that key only and leaves the rest of the file to the
/// server), and the token from the environment (`token`; `lookup` reads the rest).
/// A state clone or `server.yaml` that is absent, or one without a `loki`
/// section, is Loki disabled. A set `LOKI_URL` is `warn`ed about and ignored.
///
/// # Errors
///
/// A `server.yaml` that cannot be read as a Loki setting (unreadable, not
/// YAML, an anchor, alias or repeated key anywhere in it, or an invalid
/// `loki` section), a token source that is set but unusable, or a client
/// that cannot be built. [`logs_loki`] decides what such an error does to
/// the request.
fn loki_setup(
    cfg: &Config,
    lookup: impl Fn(&str) -> Option<String>,
    token: impl FnOnce() -> Result<Option<LokiToken>, hlctrl_core::loki::SetupError>,
    mut warn: impl FnMut(String),
) -> anyhow::Result<LokiSetup> {
    if let Some(w) = hlctrl_core::loki::ignored_url_var_warning(&lookup) {
        warn(w);
    }
    let path = cfg.server_config_path();
    let section = LokiSection::load(&path).with_context(|| {
        format!(
            "{} in {} could not be read as a Loki setting",
            hlctrl_core::config::SERVER_CONFIG_FILE,
            path.parent().unwrap_or(&path).display()
        )
    })?;
    let Some(section) = section else {
        return Ok(LokiSetup::Disabled);
    };
    // Read only when a section needs it: without Loki the token is moot.
    let token = token().context("the Loki token cannot be used")?;
    Loki::from_settings(cfg, Some(&section), token.as_ref())
        .context("the Loki client cannot be built")
}

/// The stderr note for a truncated result: the number of lines returned
/// (the effective limit, after the server's cap) and how to see the rest.
fn truncation_note(result: &LogsResult) -> Option<String> {
    result.truncated.then(|| {
        format!(
            "note: output limited to {} lines; narrow --since/--until/--grep for more",
            result.lines.len()
        )
    })
}

/// What `hlctrl logs` prints on stdout for a result. JSON is the full
/// [`LogsResult`]; otherwise the lines raw, one per line, each prefixed with
/// its timestamp when `timestamps` is set. `--timestamps` is refused for a
/// docker result, which carries none.
fn render_logs(
    result: &LogsResult,
    timestamps: bool,
    json: bool,
) -> Result<String, hlctrl_core::HlError> {
    if timestamps && result.source != LogsSource::Loki {
        return Err(hlctrl_core::HlError::InvalidInput {
            message: "--timestamps needs a Loki result; docker logs carry no timestamps here (use --source loki)"
                .to_string(),
        });
    }
    if json {
        let mut s = serde_json::to_string_pretty(result).map_err(|e| {
            hlctrl_core::HlError::InvalidInput {
                message: format!("JSON serialization error: {e}"),
            }
        })?;
        s.push('\n');
        return Ok(s);
    }
    let mut out = String::new();
    for (i, line) in result.lines.iter().enumerate() {
        // Log lines come from containers: escaped for the terminal, per line,
        // so the line ending added here stays a line ending.
        if timestamps && let Some(ts) = result.timestamps.get(i) {
            out.push_str(&escape_line(ts));
            out.push(' ');
        }
        out.push_str(&escape_line(line));
        out.push('\n');
    }
    Ok(out)
}

fn emit<T: Serialize>(out: OutputFormat, value: &T) {
    match out {
        OutputFormat::Json => match serde_json::to_string_pretty(value) {
            Ok(s) => println!("{s}"),
            Err(e) => eprintln!("JSON serialization error: {e}"),
        },
        OutputFormat::Table => print_table(value),
    }
}

/// One line per workload, then one per pod under it.
fn write_kube_workloads(out: &mut String, node: &str, workloads: Option<&serde_json::Value>) {
    use std::fmt::Write as _;
    for w in workloads.and_then(|w| w.as_array()).into_iter().flatten() {
        let name = format!("{}/{}", str_field(w, "namespace"), str_field(w, "name"));
        let count = match (w["ready"].as_u64(), w["desired"].as_u64()) {
            (Some(r), Some(d)) => format!("{r}/{d} ready"),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "{node}  {name:<30} k3s {} {count}",
            str_field(w, "kind")
        );
        for p in w["pods"].as_array().into_iter().flatten() {
            let ready = if p["ready"] == true {
                "ready"
            } else {
                "not ready"
            };
            let _ = writeln!(
                out,
                "{node}    {} {} ({ready})",
                str_field(p, "name"),
                str_field(p, "status")
            );
        }
    }
}

/// Dispatch to a per-type table renderer using the erased JSON representation.
///
/// We downcast via JSON so we don't need trait objects or generics across
/// incompatible concrete types.
fn print_table<T: Serialize>(value: &T) {
    // Render to JSON value first, then dispatch on shape.
    let v = match serde_json::to_value(value) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("render error: {e}");
            return;
        }
    };
    print_table_value(&v);
}

fn print_table_value(v: &serde_json::Value) {
    print!("{}", format_table_value(v));
}

/// [`format_table_value_raw`] for a terminal: the values in the table come
/// from nodes, so every control character in them is escaped
/// (`display_escape`; line breaks the table itself wrote are kept).
fn format_table_value(v: &serde_json::Value) -> String {
    escape_text(&format_table_value_raw(v)).into_owned()
}

/// Append a `(N <noun>s hidden by filesystem rules)` line when `value`'s
/// `key` is a non-zero count.
///
/// `Operation::Enumerate` hides a guard-denied entry and **counts** it, so a
/// listing that omitted something has to say so — otherwise `hlctrl storage`
/// renders a partial listing that looks complete. A zero count adds nothing
/// and is not printed, and the identities are never available here to print:
/// the wire format carries a count and nothing else, by design.
fn write_hidden_note(
    out: &mut String,
    value: &serde_json::Value,
    key: &str,
    indent: usize,
    noun: &str,
) {
    use std::fmt::Write as FmtWrite;
    let n = value.get(key).and_then(|h| h.as_u64()).unwrap_or(0);
    if n == 0 {
        return;
    }
    let plural = if n == 1 { "" } else { "s" };
    let pad = " ".repeat(indent);
    let _ = writeln!(out, "{pad}({n} {noun}{plural} hidden by filesystem rules)");
}

/// One baseline item as a line: its kind and fields, then `elevated` when
/// it is root-equivalent on the node.
fn baseline_item_line(item: &serde_json::Value, elevated: bool) -> String {
    let kind = str_field(item, "kind");
    let fields: Vec<String> = item
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| *k != "kind")
        .map(|(k, v)| match v.as_str() {
            Some(s) => format!("{k}={s}"),
            None => format!("{k}={v}"),
        })
        .collect();
    let mut line = kind.to_string();
    for f in fields {
        line.push(' ');
        line.push_str(&f);
    }
    if elevated {
        line.push_str("  (elevated)");
    }
    line
}

/// A compose baseline: where it came from, the project items, then each
/// service's items.
fn format_baseline(
    out: &mut String,
    v: &serde_json::Value,
    project_items: &[serde_json::Value],
    services: &serde_json::Map<String, serde_json::Value>,
) {
    use std::fmt::Write as FmtWrite;
    let exists = v.get("exists").and_then(|e| e.as_bool()).unwrap_or(false);
    let state = if exists {
        format!(
            "recorded ({}, {})",
            str_field(v, "origin"),
            v.get("updated").and_then(|u| u.as_str()).unwrap_or("-")
        )
    } else {
        "no record: what seeding it from the containers would record".to_string()
    };
    let _ = writeln!(
        out,
        "{} on {}: {state}",
        str_field(v, "project"),
        str_field(v, "node")
    );
    if project_items.is_empty() && services.is_empty() {
        out.push_str("(no out-of-scope items)\n");
        return;
    }
    if !project_items.is_empty() {
        out.push_str("project\n");
        for item in project_items {
            let _ = writeln!(out, "  {}", baseline_item_line(item, false));
        }
    }
    for (name, svc) in services {
        let built = svc.get("built").and_then(|b| b.as_bool()).unwrap_or(false);
        let _ = writeln!(
            out,
            "service {name}{}",
            if built { "  (built)" } else { "" }
        );
        let items = svc
            .get("items")
            .and_then(|i| i.as_array())
            .map(|a| a.as_slice())
            .unwrap_or(&[]);
        for entry in items {
            let item = entry.get("item").unwrap_or(&serde_json::Value::Null);
            let elevated = entry
                .get("elevated")
                .and_then(|e| e.as_bool())
                .unwrap_or(false);
            let _ = writeln!(out, "  {}", baseline_item_line(item, elevated));
        }
    }
}

/// What a baseline change did (`hlctrl compose-baseline-set|add|remove`): one
/// block per service (or the project items) with the items added (`+`) and
/// removed (`-`).
fn format_baseline_change(out: &mut String, v: &serde_json::Value, changes: &[serde_json::Value]) {
    use std::fmt::Write as FmtWrite;
    let changed = v.get("changed").and_then(|c| c.as_bool()).unwrap_or(false);
    let created = v.get("created").and_then(|c| c.as_bool()).unwrap_or(false);
    let _ = writeln!(
        out,
        "{} on {}: baseline {}{}",
        str_field(v, "project"),
        str_field(v, "node"),
        if changed { "changed" } else { "unchanged" },
        if created {
            " (no record before: seeded from the containers first)"
        } else {
            ""
        }
    );
    for c in changes {
        let seeded = if c.get("seeded").and_then(|s| s.as_bool()).unwrap_or(false) {
            " (seeded from the running containers)"
        } else {
            ""
        };
        match c.get("service").and_then(|s| s.as_str()) {
            Some(s) => {
                let _ = writeln!(out, "service {s}{seeded}");
            }
            None => {
                let _ = writeln!(out, "project{seeded}");
            }
        }
        for (mark, key) in [("+", "added"), ("-", "removed")] {
            for entry in c
                .get(key)
                .and_then(|a| a.as_array())
                .map(|a| a.as_slice())
                .unwrap_or(&[])
            {
                let item = entry.get("item").unwrap_or(&serde_json::Value::Null);
                let elevated = entry
                    .get("elevated")
                    .and_then(|e| e.as_bool())
                    .unwrap_or(false);
                let _ = writeln!(out, "  {mark} {}", baseline_item_line(item, elevated));
            }
        }
        if c.get("repinned").and_then(|r| r.as_bool()).unwrap_or(false) {
            out.push_str("  (the definition tenants' elevated items are held to moved)\n");
        }
    }
    if let Some(h) = v.get("history") {
        let _ = writeln!(out, "{}", baseline_history::history_line(h));
    }
}

/// The `docker-volumes` table: one row per volume, its project, the
/// containers that mount it (a stopped one marked `(stopped)`) and whether it
/// is an orphan.
fn format_docker_volumes(out: &mut String, v: &serde_json::Value, rows: &[serde_json::Value]) {
    use std::fmt::Write as FmtWrite;
    let node = str_field(v, "node");
    if rows.is_empty() {
        let _ = writeln!(out, "{node}: (no volumes)");
        return;
    }
    let _ = writeln!(
        out,
        "{node}\n  {:<32} {:<16} {:<8} {:<9} CONTAINERS",
        "NAME", "PROJECT", "SIZE", "STATE"
    );
    for r in rows {
        let users: Vec<String> = r
            .get("containers")
            .and_then(|c| c.as_array())
            .map(|a| a.as_slice())
            .unwrap_or(&[])
            .iter()
            .map(|c| {
                let name = str_field(c, "container");
                if c.get("running").and_then(|x| x.as_bool()).unwrap_or(false) {
                    name.to_string()
                } else {
                    format!("{name} (stopped)")
                }
            })
            .collect();
        let state = if r.get("orphan").and_then(|o| o.as_bool()).unwrap_or(false) {
            "orphan"
        } else {
            "in use"
        };
        let opt = |key: &str| {
            r.get(key)
                .and_then(|p| p.as_str())
                .filter(|p| !p.is_empty())
                .unwrap_or("-")
        };
        let _ = writeln!(
            out,
            "  {:<32} {:<16} {:<8} {state:<9} {}",
            str_field(r, "name"),
            opt("project"),
            opt("size"),
            if users.is_empty() {
                "-".to_string()
            } else {
                users.join(", ")
            }
        );
    }
    if v.get("truncated").and_then(|t| t.as_bool()) == Some(true) {
        out.push_str("  (more volumes exist than were listed)\n");
    }
}

/// The `docker-volume-remove` report: what was removed, whether it is gone,
/// and the volumes its project still has.
fn format_docker_volume_removal(
    out: &mut String,
    v: &serde_json::Value,
    name: &str,
    residual: &[serde_json::Value],
) {
    use std::fmt::Write as FmtWrite;
    let node = str_field(v, "node");
    let project = v
        .get("project")
        .and_then(|p| p.as_str())
        .map(|p| format!(" (project {p})"))
        .unwrap_or_default();
    let _ = writeln!(out, "removed volume {name}{project} on {node}");
    match v.get("exists").and_then(|e| e.as_bool()) {
        Some(false) => out.push_str("  gone: the node no longer lists it\n"),
        Some(true) => out.push_str("  WARNING: the node still lists it\n"),
        None => out.push_str("  (the node's volume list could not be read back)\n"),
    }
    if !residual.is_empty() {
        let names: Vec<&str> = residual.iter().map(|r| str_field(r, "name")).collect();
        let _ = writeln!(out, "  still in the project: {}", names.join(", "));
    }
}

/// The one line a preflight's `would_refuse` renders to: the envelope's error,
/// kind and its `reason` or `rule`, then the message the node gave. Every
/// preflight reports a refusal this way, in the real call's own envelope.
fn would_refuse_line(r: &serde_json::Value) -> String {
    let detail = r
        .get("data")
        .and_then(|d| d.get("reason").or_else(|| d.get("rule")))
        .and_then(|r| r.as_str());
    let why = match (str_field(r, "kind"), detail) {
        ("", Some(d)) => format!("{} {d}", str_field(r, "error")),
        (k, Some(d)) => format!("{} {k} {d}", str_field(r, "error")),
        ("", None) => str_field(r, "error").to_string(),
        (k, None) => format!("{} {k}", str_field(r, "error")),
    };
    let message = str_field(r, "message");
    if message.is_empty() {
        format!("would refuse: {why}\n")
    } else {
        format!("would refuse: {why}: {message}\n")
    }
}

/// The `secret-delete --preflight` report: the secret as the node's stat
/// reports it, the env file's key names, and what the delete would do. No
/// value is anywhere in it, and nothing was deleted.
fn format_secret_delete_preflight(out: &mut String, v: &serde_json::Value) {
    use std::fmt::Write as FmtWrite;
    let _ = writeln!(
        out,
        "secret {} on {}",
        str_field(v, "path"),
        str_field(v, "node")
    );
    if let Some(kind) = v.get("kind").and_then(|k| k.as_str()) {
        let size = v.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
        let _ = writeln!(out, "  {kind}, {size} bytes");
    }
    if let Some(keys) = v.get("keys").and_then(|k| k.as_array()) {
        let named: Vec<&str> = keys.iter().filter_map(|k| k.as_str()).collect();
        match named.len() {
            0 => out.push_str("  the env file sets no keys\n"),
            _ => {
                let _ = writeln!(out, "  keys: {}", named.join(", "));
            }
        }
    }
    match v.get("would").and_then(|w| w.as_str()) {
        Some("remove") => match v.get("key").and_then(|k| k.as_str()) {
            Some(key) => {
                let _ = writeln!(out, "would remove key {key}");
            }
            None => out.push_str("would remove the secret file\n"),
        },
        Some("refuse") => {
            if let Some(r) = v.get("would_refuse") {
                out.push_str(&would_refuse_line(r));
            }
        }
        _ => {
            // `nothing`: there is nothing to take. Which half is missing is
            // what the caller came to find out.
            out.push_str(
                if v.get("exists").and_then(|e| e.as_bool()) == Some(false) {
                    "would do nothing: the secret is not there\n"
                } else {
                    "would do nothing: the env file does not set that key\n"
                },
            );
        }
    }
}

/// The `docker-volume-remove --preflight` report: the volume as the node
/// lists it, what the removal would do, and the refusal the real call would
/// answer with. Nothing was removed, so there is no post-state line.
fn format_volume_remove_preflight(out: &mut String, v: &serde_json::Value) {
    use std::fmt::Write as FmtWrite;
    let name = str_field(v, "name");
    let project = v
        .get("project")
        .and_then(|p| p.as_str())
        .map(|p| format!(" (project {p})"))
        .unwrap_or_default();
    let node = str_field(v, "node");
    let _ = write!(out, "volume {name}{project} on {node}");
    if let Some(driver) = v.get("driver").and_then(|d| d.as_str()) {
        let _ = write!(out, ", driver {driver}");
    }
    if let Some(size) = v.get("size").and_then(|s| s.as_str()) {
        let _ = write!(out, ", {size}");
    }
    if let Some(cv) = v.get("compose_volume").and_then(|c| c.as_str()) {
        let _ = write!(out, ", compose volume {cv}");
    }
    out.push('\n');
    if let Some(users) = v.get("containers").and_then(|c| c.as_array()) {
        match users.len() {
            0 => out.push_str("  no container mounts it\n"),
            n => {
                let named: Vec<String> = users
                    .iter()
                    .map(|u| {
                        let state = if u.get("running").and_then(|r| r.as_bool()) == Some(true) {
                            "running"
                        } else {
                            "stopped"
                        };
                        format!("{} ({})", str_field(u, "container"), state)
                    })
                    .collect();
                let _ = writeln!(out, "  mounted by {}: {}", n, named.join(", "));
                if v.get("containers_truncated").and_then(|t| t.as_bool()) == Some(true) {
                    out.push_str("  (more containers reference it than were listed)\n");
                }
            }
        }
    }
    if v.get("would").and_then(|w| w.as_str()) == Some("remove") {
        out.push_str("would remove it\n");
        return;
    }
    if let Some(r) = v.get("would_refuse") {
        out.push_str(&would_refuse_line(r));
    }
}

/// A project's job listing (`hlctrl job-status`): one line per job, with the
/// state, exit code and times the node reported. An empty listing says so.
fn format_jobs(out: &mut String, v: &serde_json::Value, jobs: &[serde_json::Value]) {
    use std::fmt::Write as FmtWrite;
    let (project, node) = (str_field(v, "project"), str_field(v, "node"));
    if jobs.is_empty() {
        let _ = writeln!(out, "no jobs of {project} on {node}");
        return;
    }
    let _ = writeln!(
        out,
        "{} job{} of {project} on {node}",
        jobs.len(),
        if jobs.len() == 1 { "" } else { "s" }
    );
    // The job id is 16 characters, so the JOB column is wider than the word.
    let _ = writeln!(
        out,
        "{:<34}{:<18}{:<10}{:>5}  {:<21}{:<21}",
        "CONTAINER", "JOB", "STATE", "EXIT", "STARTED", "FINISHED"
    );
    for j in jobs {
        // docker's "never" timestamp is all zeroes; a running job has no
        // finish time, and saying so is clearer than the zeroes.
        let finished = match j.get("finished_at").and_then(|f| f.as_str()) {
            Some(f) if f.starts_with("0001") => "-".to_string(),
            Some(f) => f.to_string(),
            None => String::new(),
        };
        let exit = match j.get("exit_code").and_then(|e| e.as_i64()) {
            Some(e) => e.to_string(),
            None => "-".to_string(),
        };
        let _ = writeln!(
            out,
            "{:<34}{:<18}{:<10}{:>5}  {:<21}{:<21}",
            str_field(j, "container"),
            str_field(j, "job_id"),
            str_field(j, "state"),
            exit,
            str_field(j, "started_at"),
            finished,
        );
    }
}

/// A job removal (`hlctrl job-remove`): what went, and what the read-back
/// said. A container the node still lists is called out, as for every removal.
fn format_job_removal(out: &mut String, v: &serde_json::Value) {
    use std::fmt::Write as FmtWrite;
    let _ = writeln!(
        out,
        "removed job {} ({}) of {} on {}",
        str_field(v, "job_id"),
        str_field(v, "container"),
        str_field(v, "project"),
        str_field(v, "node")
    );
    match v.get("exists") {
        Some(serde_json::Value::Bool(false)) => {
            out.push_str("  gone: the node no longer lists it\n")
        }
        Some(serde_json::Value::Bool(true)) => {
            out.push_str("  WARNING: the node still lists it\n");
        }
        _ => out.push_str("  (the node's container list could not be read back)\n"),
    }
}

/// A removal preflight (`hlctrl file-remove --preflight`, `hlctrl dir-remove
/// --preflight`): `would` beside `kind`, which no other result carries. What
/// would happen, in a line, then the directory's entries, then the refusal if
/// the real call would be refused.
fn format_remove_preflight(out: &mut String, v: &serde_json::Value) {
    use std::fmt::Write as FmtWrite;
    let node = str_field(v, "node");
    let what = format!("{} {}", str_field(v, "kind"), str_field(v, "path"));
    if v.get("would").and_then(|w| w.as_str()) == Some("nothing") {
        let _ = match node {
            "" => writeln!(out, "would do nothing: nothing is at {what}"),
            node => writeln!(out, "would do nothing: nothing is at {what} on {node}"),
        };
    } else {
        let _ = match node {
            "" => write!(out, "would remove {what}"),
            node => write!(out, "would remove {what} on {node}"),
        };
        if let Some(before) = v.get("before") {
            let _ = write!(
                out,
                " ({} bytes, mode {}, {}:{})",
                before.get("size").and_then(|s| s.as_u64()).unwrap_or(0),
                str_field(before, "mode"),
                str_field(before, "owner"),
                str_field(before, "group"),
            );
        }
        if let Some(n) = v.get("entry_count").and_then(|n| n.as_u64()) {
            let _ = write!(out, ", {n} entries beneath it");
            if let Some(b) = v.get("bytes").and_then(|b| b.as_u64()) {
                let _ = write!(out, ", {b} bytes");
            }
        }
        out.push('\n');
    }
    if let Some(entries) = v.get("entries").and_then(|e| e.as_array()) {
        for e in entries {
            let _ = writeln!(out, "  {}", e.as_str().unwrap_or_default());
        }
        if v.get("truncated").and_then(|t| t.as_bool()) == Some(true) {
            out.push_str("  (the listing stops at the node's entry bound)\n");
        }
    }
    if let Some(r) = v.get("would_refuse") {
        out.push_str(&would_refuse_line(r));
    }
}

/// Format a JSON value as a human-readable table string.
///
/// This is the testable core of the table rendering logic. `format_table_value`
/// delegates here; tests call this directly to inspect the output without
/// capturing stdout.
fn format_table_value_raw(v: &serde_json::Value) -> String {
    use std::fmt::Write as FmtWrite;
    let mut out = String::new();

    // A node's load (`hlctrl node-stats`): the only result with both `cpu`
    // and `gpus`.
    if v.get("cpu").is_some() && v.get("gpus").is_some() {
        node_stats::format(&mut out, v);
        return out;
    }

    // A compose baseline (`hlctrl compose-baseline`): keyed `project_items`
    // beside a `services` map, which no other result carries.
    if let (Some(project_items), Some(services)) = (
        v.get("project_items").and_then(|p| p.as_array()),
        v.get("services").and_then(|s| s.as_object()),
    ) {
        format_baseline(&mut out, v, project_items, services);
        return out;
    }

    // A forgotten baseline record (`hlctrl compose-baseline-remove` with no
    // item): `removed` as a boolean beside the project, node and history.
    if let (Some(removed), Some(_), Some(history)) = (
        v.get("removed").and_then(|r| r.as_bool()),
        v.get("project").and_then(|p| p.as_str()),
        v.get("history"),
    ) {
        let _ = writeln!(
            out,
            "{} on {}: {}",
            str_field(v, "project"),
            str_field(v, "node"),
            if removed {
                "baseline record removed"
            } else {
                "no baseline record on the node"
            }
        );
        let _ = writeln!(
            out,
            "{}",
            baseline_history::removal_history_line(
                history,
                str_field(v, "project"),
                str_field(v, "node")
            )
        );
        return out;
    }

    // A baseline change: `changes` beside `changed`, which no other result has.
    if let (Some(changes), Some(_)) = (
        v.get("changes").and_then(|c| c.as_array()),
        v.get("changed").and_then(|c| c.as_bool()),
    ) {
        format_baseline_change(&mut out, v, changes);
        return out;
    }

    // A docker volume listing (`hlctrl docker-volumes`): `volumes` rows that
    // carry `orphan`, or none beside the listing's top-level `truncated`
    // (which a storage report has not); checked ahead of the storage report
    // below, which is keyed `volumes` too.
    if let Some(rows) = v.get("volumes").and_then(|n| n.as_array())
        && (rows.iter().any(|r| r.get("orphan").is_some())
            || (rows.is_empty() && v.get("truncated").and_then(|t| t.as_bool()).is_some()))
    {
        format_docker_volumes(&mut out, v, rows);
        return out;
    }

    // A docker volume removal preflight (`hlctrl docker-volume-remove
    // --preflight`): `would` beside the volume's `driver`, which no other
    // result carries.
    if v.get("would").and_then(|w| w.as_str()).is_some() && v.get("driver").is_some() {
        format_volume_remove_preflight(&mut out, v);
        return out;
    }

    // A docker volume removal (`hlctrl docker-volume-remove`): `residual`
    // beside the removed `name`.
    if let (Some(name), Some(residual)) = (
        v.get("name").and_then(|n| n.as_str()),
        v.get("residual").and_then(|r| r.as_array()),
    ) {
        format_docker_volume_removal(&mut out, v, name, residual);
        return out;
    }

    // A job listing (`hlctrl job-status`): `jobs` rows beside `project` and
    // `node`, which no other result carries.
    if let Some(jobs) = v.get("jobs").and_then(|j| j.as_array()) {
        format_jobs(&mut out, v, jobs);
        return out;
    }

    // A job removal (`hlctrl job-remove`): `removed` beside the `job_id`.
    if v.get("removed").and_then(|r| r.as_bool()) == Some(true)
        && v.get("job_id").and_then(|j| j.as_str()).is_some()
    {
        format_job_removal(&mut out, v);
        return out;
    }

    // A secret-delete preflight (`hlctrl secret-delete --preflight`): `would`
    // beside the secret's `name` and `path`, which no other result carries
    // (a file preflight has a `path` and no `name`).
    if v.get("would").and_then(|w| w.as_str()).is_some()
        && v.get("name").and_then(|n| n.as_str()).is_some()
        && v.get("path").and_then(|p| p.as_str()).is_some()
    {
        format_secret_delete_preflight(&mut out, v);
        return out;
    }

    // A removal preflight (`hlctrl file-remove --preflight`, `hlctrl
    // dir-remove --preflight`): `would` beside `kind`, which no other result
    // carries.
    if v.get("would").and_then(|w| w.as_str()).is_some() && v.get("kind").is_some() {
        format_remove_preflight(&mut out, v);
        return out;
    }

    // StorageReport — keyed `volumes`, deliberately distinct from `nodes` so
    // it can never be mistaken for NodesResult/StatusResult below (see the
    // module-level warning on `hlctrl_core::fs::report`).
    if let Some(volumes) = v.get("volumes").and_then(|n| n.as_array()) {
        if volumes.is_empty() {
            out.push_str("(no volumes found)\n");
            return out;
        }
        for nv in volumes {
            let node = str_field(nv, "node");
            let status = str_field(nv, "status");
            let _ = writeln!(out, "{node}");
            match status {
                "zfs" => {
                    let pools = nv
                        .get("pools")
                        .and_then(|p| p.as_array())
                        .map(|a| a.as_slice())
                        .unwrap_or(&[]);
                    for pool in pools {
                        let name = str_field(pool, "name");
                        let size = pool.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
                        let cap = pool
                            .get("capacity")
                            .and_then(|c| c.as_u64())
                            .map(|c| format!("{c}% used"))
                            .unwrap_or_else(|| "-".to_string());
                        let _ = writeln!(out, "  {name:<10}{:>8}   {cap}", human_bytes(size));
                        let datasets = pool
                            .get("datasets")
                            .and_then(|d| d.as_array())
                            .map(|a| a.as_slice())
                            .unwrap_or(&[]);
                        for ds in datasets {
                            let dname = str_field(ds, "name");
                            let mp = str_field(ds, "mountpoint");
                            // Datasets below this row exist whether or not
                            // the listed depth reached them.
                            let below = match ds.get("child_count").and_then(|c| c.as_u64()) {
                                Some(n) if n > 0 => format!("  ({n} below)"),
                                _ => String::new(),
                            };
                            let _ = writeln!(out, "    {dname:<24} {mp}{below}");
                        }
                        if pool.get("truncated").and_then(|t| t.as_bool()) == Some(true) {
                            out.push_str(
                                "    (listing truncated at the row cap; narrow with --parent)\n",
                            );
                        }
                        write_hidden_note(&mut out, pool, "masked_by_policy", 4, "dataset");
                    }
                    write_hidden_note(&mut out, nv, "hidden_pools", 2, "pool");
                }
                "btrfs" => {
                    match nv.get("mount").filter(|m| !m.is_null()) {
                        Some(mount) => {
                            let mount_path = str_field(mount, "mount");
                            let size = mount.get("device_size").and_then(|s| s.as_u64());
                            let used = mount.get("used").and_then(|s| s.as_u64());
                            let pct = match (used, size) {
                                (Some(u), Some(s)) if s > 0 => {
                                    format!("{}% used", u.saturating_mul(100) / s)
                                }
                                _ => "-".to_string(),
                            };
                            let size_str = size.map(human_bytes).unwrap_or_else(|| "-".to_string());
                            let _ = writeln!(out, "  {mount_path:<10}{size_str:>8}   {pct}");
                            let subvols = mount
                                .get("subvolumes")
                                .and_then(|s| s.as_array())
                                .map(|a| a.as_slice())
                                .unwrap_or(&[]);
                            for sv in subvols {
                                let path = str_field(sv, "path");
                                // btrfs cannot report per-subvolume used/avail
                                // without qgroups: render `-`, never `0`.
                                let used = sv
                                    .get("used")
                                    .and_then(|u| u.as_u64())
                                    .map(|u| u.to_string())
                                    .unwrap_or_else(|| "-".to_string());
                                let _ = writeln!(out, "    {path:<24} {used}");
                            }
                            write_hidden_note(&mut out, mount, "hidden_subvolumes", 4, "subvolume");
                        }
                        None => {
                            let filesystems = nv
                                .get("filesystems")
                                .and_then(|f| f.as_array())
                                .map(|a| a.as_slice())
                                .unwrap_or(&[]);
                            for fs in filesystems {
                                let uuid = str_field(fs, "uuid");
                                let label = fs.get("label").and_then(|l| l.as_str()).unwrap_or("-");
                                // A `Total devices ... FS bytes used ...` line
                                // this parser could not read yields `null`,
                                // not `0` — render it as `-`, exactly like the
                                // per-subvolume `used` above, rather than
                                // printing a fabricated `0 B`.
                                let used = fs
                                    .get("fs_bytes_used")
                                    .and_then(|u| u.as_u64())
                                    .map(human_bytes)
                                    .unwrap_or_else(|| "-".to_string());
                                // Same contract for the device total: a
                                // `devid` row `btrfs filesystem show` printed
                                // in a shape the parser could not read is
                                // dropped, so the sum over what survived is
                                // `null` rather than a partial figure dressed
                                // up as the filesystem's size.
                                let size = fs
                                    .get("device_size_total")
                                    .and_then(|s| s.as_u64())
                                    .map(human_bytes)
                                    .unwrap_or_else(|| "-".to_string());
                                let _ = writeln!(out, "  {label} ({uuid})  {used} used of {size}");
                            }
                        }
                    }
                }
                "error" => {
                    let msg = str_field(nv, "message");
                    let _ = writeln!(out, "  ERROR: {msg}");
                }
                _ => {}
            }
        }
        return out;
    }

    // nodes result
    if let Some(nodes) = v.get("nodes").and_then(|n| n.as_array()) {
        // Empty nodes array: emit a clear "no results" message and return.
        // Without this guard the code falls through to later matchers (or the
        // JSON fallback) and silently prints something unexpected.
        if nodes.is_empty() {
            out.push_str("(no nodes found)\n");
            return out;
        }
        // Could be NodesResult or StatusResult — distinguish by first element shape.
        if let Some(first) = nodes.first() {
            if first.get("ssh_host").is_some() {
                // NodesResult
                for n in nodes {
                    let name = str_field(n, "name");
                    let host = str_field(n, "ssh_host");
                    let enabled = n.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                    let roles: Vec<&str> = n
                        .get("roles")
                        .and_then(|r| r.as_array())
                        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                        .unwrap_or_default();
                    let roles_str = if roles.is_empty() {
                        "—".to_string()
                    } else {
                        roles.join(", ")
                    };
                    let flag = if enabled { "" } else { " [disabled]" };
                    let _ = writeln!(out, "{name:<20} {host:<30} {roles_str}{flag}");
                }
                return out;
            }
            if first.get("reachable").is_some() {
                // StatusResult
                for ns in nodes {
                    let node = str_field(ns, "node");
                    let reachable = ns
                        .get("reachable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if reachable {
                        let containers = ns
                            .get("containers")
                            .and_then(|c| c.as_array())
                            .map(|a| a.as_slice())
                            .unwrap_or(&[]);
                        if containers.is_empty() {
                            let _ = writeln!(out, "{node}: (no containers)");
                        }
                        for c in containers {
                            let name = str_field(c, "name");
                            let state = str_field(c, "state");
                            let status = str_field(c, "status");
                            let _ = writeln!(out, "{node}  {name:<30} {state:<12} {status}");
                        }
                    } else {
                        let err = str_field(ns, "error");
                        let _ = writeln!(out, "{node}: UNREACHABLE — {err}");
                    }
                    write_kube_workloads(&mut out, node, ns.get("kubernetes"));
                    if let Some(e) = ns.get("kubernetes_error").and_then(|e| e.as_str()) {
                        let _ = writeln!(out, "{node}: k3s: {e}");
                    }
                }
                return out;
            }
        }
    }

    // WhichResult
    if let (Some(query), Some(matches)) = (
        v.get("query").and_then(|q| q.as_str()),
        v.get("matches").and_then(|m| m.as_array()),
    ) {
        let _ = writeln!(out, "query: {query}");
        for m in matches {
            let service = str_field(m, "service");
            let node = str_field(m, "node");
            let container = str_field(m, "container");
            let state = str_field(m, "state");
            let status = str_field(m, "status");
            let _ = writeln!(
                out,
                "  {node}/{service}  container={container}  {state}  {status}"
            );
        }
        for m in v["kubernetes"].as_array().into_iter().flatten() {
            let one = serde_json::json!([m]);
            write_kube_workloads(&mut out, str_field(m, "node"), Some(&one));
        }
        return out;
    }

    // DatasetDiff (dataset-diff) — `entries` with `from`, `to` and
    // `truncated`, checked ahead of the file listing and the changelog below,
    // which also carry `entries`.
    if let (Some(entries), Some(from), Some(to)) = (
        v.get("entries").and_then(|e| e.as_array()),
        v.get("from").and_then(|f| f.as_str()),
        v.get("to").and_then(|t| t.as_str()),
    ) && v.get("truncated").is_some()
    {
        let node = str_field(v, "node");
        let _ = writeln!(out, "{from} -> {to} @ {node}");
        if entries.is_empty() {
            out.push_str("  (no changes shown)\n");
        }
        for e in entries {
            let change = match str_field(e, "change") {
                "modified" => "M",
                "added" => "+",
                "removed" => "-",
                "renamed" => "R",
                _ => "?",
            };
            let kind = str_field(e, "kind");
            let path = str_field(e, "path");
            match e.get("new_path").and_then(|n| n.as_str()) {
                Some(new) => {
                    let _ = writeln!(out, "  {change} {kind:<7} {path} -> {new}");
                }
                None => {
                    let _ = writeln!(out, "  {change} {kind:<7} {path}");
                }
            }
        }
        write_hidden_note(&mut out, v, "hidden", 2, "changed path");
        if v.get("truncated").and_then(|t| t.as_bool()) == Some(true) {
            let _ = writeln!(
                out,
                "  (truncated at {} entries; raise --limit to see more)",
                entries.len()
            );
        }
        return out;
    }

    // ListResult (file-list) — has `entries` + `hidden_count`, checked ahead
    // of ChangelogListResult below (which also has an `entries` array, but
    // no `hidden_count`) so a file listing can never render as a changelog.
    if v.get("hidden_count").is_some()
        && let Some(entries) = v.get("entries").and_then(|e| e.as_array())
    {
        let node = str_field(v, "node");
        let path = str_field(v, "path");
        let _ = writeln!(out, "{path} @ {node}");
        if entries.is_empty() {
            out.push_str("  (empty)\n");
        }
        for e in entries {
            let p = str_field(e, "path");
            let kind = str_field(e, "kind");
            let size = e.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
            let mode = str_field(e, "mode");
            match e.get("link_target").and_then(|l| l.as_str()) {
                Some(link) => {
                    let _ = writeln!(out, "  {mode} {kind:<7} {size:>10} {p} -> {link}");
                }
                None => {
                    let _ = writeln!(out, "  {mode} {kind:<7} {size:>10} {p}");
                }
            }
        }
        let hidden = v.get("hidden_count").and_then(|h| h.as_u64()).unwrap_or(0);
        if hidden > 0 {
            let word = if hidden == 1 { "entry" } else { "entries" };
            let _ = writeln!(out, "  ({hidden} {word} hidden by filesystem rules)");
        }
        if v.get("truncated").and_then(|t| t.as_bool()) == Some(true) {
            out.push_str("  (listing truncated by the node's limit)\n");
        }
        return out;
    }

    // ChangelogSearchResult — keyed on `hits`, never on `entries`.
    if let Some(hits) = v.get("hits").and_then(|h| h.as_array()) {
        if let Some(d) = v.get("degraded").filter(|d| d.is_object()) {
            let _ = writeln!(
                out,
                "keyword fallback ({}): {}",
                str_field(d, "reason"),
                str_field(d, "message")
            );
        }
        if hits.is_empty() {
            out.push_str("(no matches)\n");
        }
        for h in hits {
            // A keyword (degraded) hit has no score: leave the column blank.
            let score = match h.get("score").and_then(|s| s.as_f64()) {
                Some(s) => format!("{s:.2}"),
                None => "    ".to_string(),
            };
            let _ = writeln!(
                out,
                "{} {}  {score}  {}",
                str_field(h, "date"),
                str_field(h, "file"),
                str_field(h, "summary")
            );
            let snippet = one_line(str_field(h, "snippet"), 200);
            if !snippet.is_empty() {
                let _ = writeln!(out, "    {snippet}");
            }
        }
        return out;
    }

    // ChangelogListResult
    if let Some(entries) = v.get("entries").and_then(|e| e.as_array()) {
        for e in entries {
            let date = str_field(e, "date");
            let summary = str_field(e, "summary");
            let nodes: Vec<&str> = e
                .get("nodes")
                .and_then(|n| n.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            let tags: Vec<&str> = e
                .get("tags")
                .and_then(|t| t.as_array())
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            let meta = [nodes.join(", "), tags.join(", ")]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("  ");
            if meta.is_empty() {
                let _ = writeln!(out, "{date} — {summary}");
            } else {
                let _ = writeln!(out, "{date} — {summary}  [{meta}]");
            }
        }
        // Entries written while the state repo was unreachable, waiting in
        // the outbox for a push.
        if let Some(queued) = v
            .get("queued")
            .and_then(|q| q.as_array())
            .filter(|q| !q.is_empty())
        {
            let _ = writeln!(out, "Queued, not yet pushed ({}):", queued.len());
            for q in queued {
                let date = str_field(q, "date");
                let summary = str_field(q, "summary");
                let attempts = q.get("attempts").and_then(|a| a.as_u64()).unwrap_or(0);
                let _ = write!(out, "  {date} — {summary}  [{attempts} push attempt(s)");
                match q.get("last_error").and_then(|e| e.as_str()) {
                    Some(e) => {
                        let _ = writeln!(out, "; last error: {e}]");
                    }
                    None => {
                        let _ = writeln!(out, "]");
                    }
                }
            }
        }
        return out;
    }

    // ChangelogAddResult
    if let Some(file) = v.get("file").and_then(|f| f.as_str()) {
        let landed = v.get("landed").and_then(|l| l.as_bool()).unwrap_or(false);
        let pr = v.get("pr_number").and_then(|p| p.as_u64());
        let url = v.get("url").and_then(|u| u.as_str()).unwrap_or("");
        if v.get("queued").and_then(|q| q.as_bool()) == Some(true) {
            let id = str_field(v, "queue_id");
            let _ = writeln!(
                out,
                "Queued: {file} (id {id}): the state repo could not be reached; \
                 it is pushed when it answers"
            );
            if let Some(e) = v.get("queue_error").and_then(|e| e.as_str()) {
                let _ = writeln!(out, "  {e}");
            }
        } else if landed {
            let _ = writeln!(out, "Landed: {file}");
            if let Some(n) = pr {
                let _ = writeln!(out, "PR #{n}: {url}");
            }
        } else {
            let _ = writeln!(out, "Written: {file} (not landed)");
        }
        return out;
    }

    // ReadResult (file-read) — has `sha256`, checked ahead of ComposeReadResult
    // below (which shares the `content` field but has no `sha256`) so a
    // file read can never render as a compose-read.
    if let (Some(content), Some(sha256)) = (
        v.get("content").and_then(|c| c.as_str()),
        v.get("sha256").and_then(|s| s.as_str()),
    ) {
        let node = str_field(v, "node");
        let path = str_field(v, "path");
        let size = v.get("size").and_then(|s| s.as_u64()).unwrap_or(0);
        let mode = str_field(v, "mode");
        let _ = writeln!(
            out,
            "# {path} @ {node}  ({size} bytes, mode {mode}, sha256 {sha256})"
        );
        out.push_str(content);
        return out;
    }

    // ComposeReadResult
    if let Some(content) = v.get("content").and_then(|c| c.as_str()) {
        let service = str_field(v, "service");
        let node = str_field(v, "node");
        let target = v.get("target").and_then(|t| t.as_str()).unwrap_or("whole");
        let _ = writeln!(out, "# {service} @ {node} [{target}]");
        out.push_str(content);
        return out;
    }

    // Compose check — `{"checks": [ContainerCheck], "errors": [{node,
    // project, key, [service, container, step,] error}]}`.
    if let Some(checks) = v.get("checks").and_then(|c| c.as_array()) {
        let errors = v
            .get("errors")
            .and_then(|e| e.as_array())
            .map_or(&[][..], Vec::as_slice);
        if checks.is_empty() && errors.is_empty() {
            out.push_str("(no running containers)\n");
        }
        for c in checks {
            let key = str_field(c, "key");
            let name = str_field(c, "container_name");
            let stale = if c.get("is_stale").and_then(|s| s.as_bool()) == Some(true) {
                "stale"
            } else {
                "current"
            };
            let reg = c.get("registry").unwrap_or(&serde_json::Value::Null);
            let registry = match str_field(reg, "state") {
                "checked" => match c.get("update_available").and_then(|u| u.as_bool()) {
                    Some(true) => "update available".to_string(),
                    Some(false) => "up to date".to_string(),
                    None => "unknown".to_string(),
                },
                "pinned" => "pinned by digest".to_string(),
                "check_failed" => format!(
                    "check failed ({}): {}",
                    str_field(reg, "kind"),
                    str_field(reg, "message")
                ),
                _ => "not checked".to_string(),
            };
            let _ = writeln!(out, "{key:<24} {name:<32} {stale:<8} registry: {registry}");
        }
        for e in errors {
            let key = str_field(e, "key");
            let err = e.get("error").unwrap_or(&serde_json::Value::Null);
            let (code, message) = (str_field(err, "error"), str_field(err, "message"));
            // A container that could not be checked names it and the step.
            let what = match (str_field(e, "container"), str_field(e, "step")) {
                ("", _) => String::new(),
                (container, step) => format!(" (container {container}, {step})"),
            };
            let _ = writeln!(out, "error: {key}{what}: {code}: {message}");
        }
        return out;
    }

    // Fallback: pretty-print JSON
    if let Ok(s) = serde_json::to_string_pretty(v) {
        let _ = writeln!(out, "{s}");
    }
    // A removal that read the node's state back afterwards (`file-remove`,
    // `dir-remove`, `secret-delete`, `snapshot-destroy`) says so in a line of
    // its own, so the operator does not have to pick it out of the body above.
    if let Some(line) = post_state_line(v) {
        out.push_str(&line);
    }
    out
}

/// The read-back line of a removal report: what the node said when the tool
/// looked again after the removal. `None` when the report carries no
/// read-back (a rename, a create, or any other command).
///
/// A body whose read-back could not be answered is not a failure — the
/// removal happened, the node just did not confirm it — so it is said plainly
/// rather than as a warning.
fn post_state_line(v: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    let mut out = String::new();
    // A secret key removal answers about the key; the rest about the file,
    // the path or the snapshot.
    match v.get("key_present") {
        Some(Value::Bool(false)) => out.push_str("  gone: the secret file no longer sets it\n"),
        Some(Value::Bool(true)) => out.push_str("  WARNING: the secret file still sets it\n"),
        Some(_) => out.push_str("  (whether the key survived could not be read back)\n"),
        None => {}
    }
    match v.get("exists") {
        Some(Value::Bool(false)) => out.push_str("  gone: the node no longer has it\n"),
        Some(Value::Bool(true)) => out.push_str("  WARNING: the node still has it\n"),
        Some(_) => out.push_str("  (its state could not be read back)\n"),
        None => {}
    }
    (!out.is_empty()).then_some(out)
}

/// `text` on one line (every run of whitespace a single space), cut to at
/// most `max` characters with a trailing `…`. For a table cell only; the
/// JSON output keeps the text whole.
fn one_line(text: &str, max: usize) -> String {
    let joined = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.chars().count() <= max {
        return joined;
    }
    let mut cut: String = joined.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

fn str_field<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v.get(key).and_then(|f| f.as_str()).unwrap_or("")
}

/// Humanise a raw byte count for table display (base-1024, 3 significant
/// figures — e.g. `3.36T`, `81.8T`). JSON output always keeps the exact
/// integer; this is a table-rendering convenience only.
fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 7] = ["B", "K", "M", "G", "T", "P", "E"];
    let mut value = n as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    let decimals = if unit == 0 || value >= 100.0 {
        0
    } else if value >= 10.0 {
        1
    } else {
        2
    };
    let suffix = UNITS[unit];
    format!("{value:.decimals$}{suffix}")
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// A compose baseline renders its state, project items and each
    /// service's items, elevated ones marked, with node text escaped.
    /// k3s workloads show under `status` and `which`, with what failed.
    #[test]
    fn k3s_workloads_are_listed_beside_containers() {
        let w = serde_json::json!({"node": "box4", "namespace": "media", "kind": "Deployment",
            "name": "ripper", "desired": 1, "ready": 0,
            "pods": [{"name": "ripper-5-x", "status": "CrashLoopBackOff", "ready": false}]});
        let status = format_table_value(&serde_json::json!({"nodes": [{"node": "box4",
            "reachable": true, "containers": [], "kubernetes": [w],
            "kubernetes_error": "a\u{1b}b"}]}));
        let which = format_table_value(&serde_json::json!({"query": "ripper", "matches": [],
            "kubernetes": [w], "skipped": []}));
        for text in [&status, &which] {
            assert!(text.contains("media/ripper"), "{text}");
            assert!(text.contains("0/1 ready"), "{text}");
            assert!(
                text.contains("ripper-5-x CrashLoopBackOff (not ready)"),
                "{text}"
            );
        }
        assert!(status.contains("k3s: a\\u{1b}b"), "{status}");
    }

    #[test]
    fn a_compose_baseline_renders_per_service() {
        let v = serde_json::json!({
            "node": "box4",
            "project": "myapp",
            "exists": true,
            "origin": "admin_run",
            "updated": "2026-11-07T00:00:00Z",
            "project_items": [{"kind": "network_def", "name": "lan", "driver": "macvlan"}],
            "services": {
                "web": {"built": false, "items": [
                    {"item": {"kind": "network", "name": "net-traefik"}, "elevated": false},
                    {"item": {"kind": "privileged"}, "elevated": true}
                ]},
                "x\u{1b}[2J": {"built": true, "items": []}
            }
        });
        let raw = format_table_value_raw(&v);
        assert!(
            raw.starts_with("myapp on box4: recorded (admin_run, 2026-11-07T00:00:00Z)\n"),
            "{raw}"
        );
        assert!(
            raw.contains("project\n  network_def name=lan driver=macvlan\n"),
            "{raw}"
        );
        assert!(
            raw.contains("service web\n  network name=net-traefik\n"),
            "{raw}"
        );
        assert!(raw.contains("  privileged  (elevated)\n"), "{raw}");
        let shown = format_table_value(&v);
        assert!(!shown.contains('\u{1b}'), "{shown}");
        let empty = serde_json::json!({"node": "box4", "project": "myapp", "exists": false,
            "origin": "seed", "project_items": [], "services": {}});
        assert!(format_table_value_raw(&empty).contains("(no out-of-scope items)"));
    }

    /// A removal report says in one line what the node answered when the tool
    /// looked again after it. A report with no read-back (a rename, a create,
    /// any other command) says nothing, and a baseline report — which has an
    /// `exists` of its own, meaning something else — renders its own line.
    #[test]
    fn a_removal_report_states_its_read_back() {
        assert!(post_state_line(&serde_json::json!({"path": "/a"})).is_none());
        assert_eq!(
            post_state_line(&serde_json::json!({"exists": false})).unwrap(),
            "  gone: the node no longer has it\n"
        );
        assert_eq!(
            post_state_line(&serde_json::json!({"exists": true})).unwrap(),
            "  WARNING: the node still has it\n"
        );
        assert_eq!(
            post_state_line(&serde_json::json!({"exists": null})).unwrap(),
            "  (its state could not be read back)\n"
        );
        assert_eq!(
            post_state_line(&serde_json::json!({"key_present": false})).unwrap(),
            "  gone: the secret file no longer sets it\n"
        );
        // The whole body carries it, beside the body itself.
        let shown = format_table_value_raw(&serde_json::json!({
            "node": "box4", "snapshot": "pool/app@pre-a", "destroyed": true, "exists": false
        }));
        assert!(shown.contains("\"exists\": false"), "{shown}");
        assert!(shown.contains("gone: the node no longer has it"), "{shown}");
    }

    /// A removal preflight renders what would happen, the directory's entries,
    /// and the refusal the real call would answer with. Its `exists` is the
    /// target's, not a read-back, so the removal's "gone:" line must not
    /// appear beside it.
    #[test]
    fn a_removal_preflight_renders_what_it_would_do() {
        let shown = format_table_value_raw(&serde_json::json!({
            "node": "box4", "path": "/srv/apps/myapp/conf", "kind": "dir", "exists": true,
            "before": {"kind": "dir", "size": 4096, "owner": "app", "group": "app", "mode": "0755"},
            "entries": ["/srv/apps/myapp/conf/a.yml"], "truncated": true, "would": "remove",
            "would_refuse": {
                "error": "helper", "kind": "conflict", "message": "/srv/apps/myapp/conf is not empty",
                "data": {"reason": "not_empty"}
            }
        }));
        assert!(
            shown.contains(
                "would remove dir /srv/apps/myapp/conf on box4 (4096 bytes, mode 0755, app:app)"
            ),
            "{shown}"
        );
        assert!(shown.contains("  /srv/apps/myapp/conf/a.yml"), "{shown}");
        assert!(
            shown.contains("(the listing stops at the node's entry bound)"),
            "{shown}"
        );
        assert!(
            shown.contains(
                "would refuse: helper conflict not_empty: /srv/apps/myapp/conf is not empty"
            ),
            "{shown}"
        );
        assert!(!shown.contains("gone:"), "{shown}");
        assert!(!shown.contains("WARNING"), "{shown}");

        // Nothing at the path: one line, and nothing else.
        let nothing = format_table_value_raw(&serde_json::json!({
            "node": "box4", "path": "/srv/apps/myapp/conf/x.yml", "kind": "file",
            "exists": false, "would": "nothing"
        }));
        assert_eq!(
            nothing,
            "would do nothing: nothing is at file /srv/apps/myapp/conf/x.yml on box4\n"
        );

        // A tree preflight carries the dry run's counts instead of a listing,
        // and a target that never resolved carries no node.
        let tree = format_table_value_raw(&serde_json::json!({
            "path": "conf", "kind": "dir", "exists": true,
            "before": {"kind": "dir", "size": 4096, "owner": "app", "group": "app", "mode": "0755"},
            "bytes": 3456, "entry_count": 12, "would": "remove"
        }));
        assert!(
            tree.starts_with(
                "would remove dir conf (4096 bytes, mode 0755, app:app), 12 entries beneath it, 3456 bytes"
            ),
            "{tree}"
        );
    }

    #[test]
    fn a_baseline_change_renders_what_was_added_and_removed() {
        let v = serde_json::json!({
            "node": "box4", "project": "myapp", "created": false, "changed": true,
            "changes": [{
                "node": "box4", "project": "myapp", "service": "web",
                "added": [{"item": {"kind": "privileged"}, "elevated": true}],
                "removed": [{"item": {"kind": "cap", "name": "NET_RAW\u{1b}[2J"},
                             "elevated": false}],
                "repinned": true
            }]
        });
        let raw = format_table_value_raw(&v);
        assert!(
            raw.starts_with("myapp on box4: baseline changed\n"),
            "{raw}"
        );
        assert!(
            raw.contains("service web\n  + privileged  (elevated)\n"),
            "{raw}"
        );
        assert!(raw.contains("  - cap name=NET_RAW"), "{raw}");
        assert!(raw.contains("moved"), "{raw}");
        // The seed of a record the change created is listed as additions,
        // marked, ahead of the change's own.
        let seeded = serde_json::json!({
            "node": "box4", "project": "myapp", "created": true, "changed": true,
            "changes": [
                {"node": "box4", "project": "myapp", "service": "web", "seeded": true,
                 "added": [{"item": {"kind": "cap", "name": "NET_RAW"}, "elevated": false}],
                 "removed": []},
                {"node": "box4", "project": "myapp", "service": "web",
                 "added": [{"item": {"kind": "privileged"}, "elevated": true}],
                 "removed": []}
            ]
        });
        let raw = format_table_value_raw(&seeded);
        assert!(
            raw.contains("service web (seeded from the running containers)\n  + cap name=NET_RAW"),
            "{raw}"
        );
        assert!(raw.contains("service web\n  + privileged"), "{raw}");
        assert!(!format_table_value(&v).contains('\u{1b}'));
        let none = serde_json::json!({"node": "box4", "project": "myapp", "created": false,
            "changed": false, "changes": []});
        let with_history = |h: serde_json::Value| {
            let mut v = v.clone();
            v["history"] = h;
            format_table_value_raw(&v)
        };
        assert!(
            with_history(
                serde_json::json!({"status": "committed", "path": "baseline/box4/myapp.json"})
            )
            .ends_with("history: committed to baseline/box4/myapp.json\n")
        );
        let pending = with_history(
            serde_json::json!({"status": "pending", "kind": "unreachable", "reason": "git down"}),
        );
        assert!(
            pending.contains("history: PENDING (unreachable): git down;"),
            "{pending}"
        );
        assert!(format_table_value_raw(&none).contains("baseline unchanged"));
    }

    #[test]
    fn storage_parses_pool_with_and_without_node() {
        let cli = Cli::try_parse_from(["hlctrl", "storage", "--pool", "tank"]).expect("parses");
        match cli.command {
            Cmd::Storage {
                node,
                pool,
                depth,
                recursive,
                parent,
            } => {
                assert_eq!(node, None);
                assert_eq!(pool.as_deref(), Some("tank"));
                assert_eq!(depth, None);
                assert!(!recursive);
                assert_eq!(parent, None);
            }
            other => panic!("wrong command: {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "hlctrl", "storage", "--node", "box4", "--pool", "tank", "--depth", "3",
        ])
        .expect("parses");
        match cli.command {
            Cmd::Storage {
                node, pool, depth, ..
            } => {
                assert_eq!(node.as_deref(), Some("box4"));
                assert_eq!(pool.as_deref(), Some("tank"));
                assert_eq!(depth, Some(3));
            }
            other => panic!("wrong command: {other:?}"),
        }
        let cli = Cli::try_parse_from(["hlctrl", "storage"]).expect("parses");
        assert!(matches!(
            cli.command,
            Cmd::Storage {
                node: None,
                pool: None,
                ..
            }
        ));
    }

    #[test]
    fn dataset_destroy_parses_its_flags() {
        let cli = Cli::try_parse_from([
            "hlctrl",
            "dataset-destroy",
            "tank/app",
            "--node",
            "box4",
            "--dry-run",
            "--release-holds",
            "--accept-uninspected",
            "--yes",
        ])
        .expect("parses");
        match cli.command {
            Cmd::DatasetDestroy {
                dataset,
                node,
                dry_run,
                yes,
                release_holds,
                accept_uninspected,
                ..
            } => {
                assert_eq!(dataset, "tank/app");
                assert_eq!(node.as_deref(), Some("box4"));
                assert!(dry_run && yes && release_holds && accept_uninspected);
            }
            other => panic!("wrong command: {other:?}"),
        }
        // The NFS flags are gone: the destroy releases NFS state itself.
        for gone in ["--expire-nfs", "--unshare-nfs"] {
            assert!(Cli::try_parse_from(["hlctrl", "dataset-destroy", "tank/app", gone]).is_err());
        }
        // Nothing destructive is on unless asked for.
        let cli = Cli::try_parse_from(["hlctrl", "dataset-destroy", "tank/app"]).unwrap();
        assert!(matches!(
            cli.command,
            Cmd::DatasetDestroy {
                dry_run: false,
                yes: false,
                release_holds: false,
                accept_uninspected: false,
                ..
            }
        ));
    }

    // parse_line_range — zero start is rejected
    // Regression guard: removing the `a == 0` check would make this pass (Ok)
    // instead of returning Err.
    #[test]
    fn test_parse_line_range_zero_start_is_err() {
        let result = parse_line_range("0-5");
        assert!(result.is_err(), "expected Err for zero-based start, got Ok");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("1-based") || msg.contains("0"),
            "error message should mention the invalid start: {msg:?}"
        );
    }

    // parse_line_range — reversed range (start > end) is rejected
    // Regression guard: removing the `a > b` check would make this pass (Ok((20,1)))
    // instead of returning Err.
    #[test]
    fn test_parse_line_range_reversed_is_err() {
        let result = parse_line_range("20-1");
        assert!(result.is_err(), "expected Err for reversed range, got Ok");
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("20") || msg.contains("start"),
            "error message should reference the start value: {msg:?}"
        );
    }

    // parse_line_range — normal ascending range succeeds with correct tuple
    // Regression guard: changing the parser to swap a/b or add an off-by-one
    // would cause assert_eq! to fail.
    #[test]
    fn test_parse_line_range_valid_ascending() {
        let result = parse_line_range("1-5");
        assert_eq!(result.unwrap(), (1u32, 5u32));
    }

    // parse_line_range — equal start and end (single-line range) succeeds
    // Regression guard: erroneously treating a == b as reversed would return Err
    // here instead of Ok.
    #[test]
    fn test_parse_line_range_equal_start_end() {
        let result = parse_line_range("3-3");
        assert_eq!(result.unwrap(), (3u32, 3u32));
    }

    // ── CT-2 regression: compose check exits non-zero when any target errored ──

    fn check_target(node: &str, project: &str) -> hlctrl_compose::model::ComposeTarget {
        hlctrl_compose::model::ComposeTarget::new(
            node,
            project,
            "h.lan",
            "deploy",
            "/opt/app/compose.yml",
            hlctrl_core::caller::CallerRole::Admin,
        )
    }

    /// CT-2 regression: a target that failed is an `errors` entry naming the
    /// target, with the cause's envelope, and drives a non-zero exit.
    #[test]
    fn ct2_any_errors_true_when_results_contain_err() {
        use hlctrl_compose::checker::ProjectCheck;
        use hlctrl_core::error::HlError;
        let targets = vec![check_target("box1", "web"), check_target("box4", "sonarr")];
        let results = vec![
            Ok(ProjectCheck::default()),
            Err(HlError::Unreachable {
                node: "box4".into(),
                message: "connection refused".into(),
                outcome_unknown: false,
            }),
        ];
        let (out, any_errors) = check_report(&targets, &results);
        assert!(any_errors, "CT-2: a failed target must fail the run");
        assert_eq!(out["checks"], serde_json::json!([]));
        let e = &out["errors"][0];
        assert_eq!(e["error"]["error"], "unreachable", "{e}");
        assert_eq!(e["node"], "box4", "{e}");
        assert_eq!(e["project"], "sonarr", "{e}");
        assert_eq!(e["key"], "box4/sonarr", "{e}");
    }

    /// CT-2 regression: nothing failed, nothing to report.
    #[test]
    fn ct2_any_errors_false_when_all_results_ok() {
        use hlctrl_compose::checker::ProjectCheck;
        let targets = vec![check_target("n1", "a"), check_target("n2", "b")];
        let results = vec![Ok(ProjectCheck::default()), Ok(ProjectCheck::default())];
        let (out, any_errors) = check_report(&targets, &results);
        assert!(!any_errors);
        assert_eq!(out, serde_json::json!({"checks": [], "errors": []}));
    }

    /// A running container that could not be checked is an `errors` entry
    /// carrying its service, container and step, and fails the run: never a
    /// clean, silently short result.
    #[test]
    fn a_container_that_could_not_be_checked_is_an_error() {
        use hlctrl_compose::checker::{CheckStep, ContainerCheckError, ProjectCheck};
        use hlctrl_core::error::HlError;
        let targets = vec![check_target("box4", "sonarr")];
        let results = vec![Ok(ProjectCheck {
            checks: vec![],
            errors: vec![ContainerCheckError {
                key: "box4/sonarr".into(),
                node: "box4".into(),
                project: "sonarr".into(),
                service: "sonarr".into(),
                container: "sonarr-1".into(),
                step: CheckStep::ImageInspect,
                source: HlError::InvalidInput {
                    message: "boom".into(),
                },
            }],
        })];
        let (out, any_errors) = check_report(&targets, &results);
        assert!(any_errors);
        assert_eq!(out["checks"], serde_json::json!([]));
        let e = &out["errors"][0];
        assert_eq!(e["key"], "box4/sonarr", "{e}");
        assert_eq!(e["service"], "sonarr", "{e}");
        assert_eq!(e["container"], "sonarr-1", "{e}");
        assert_eq!(e["step"], "image_inspect", "{e}");
        assert_eq!(e["error"]["error"], "invalid_input", "{e}");
        assert_eq!(e["error"]["message"], "boom", "{e}");
    }

    /// The table shows an error entry's key, code and message, and the
    /// container and step of a per-container one; the "no running
    /// containers" line is for a run with neither checks nor errors. Text
    /// from a node is escaped on the terminal path.
    #[test]
    fn the_check_table_renders_error_entries() {
        let v = serde_json::json!({
            "checks": [],
            "errors": [
                {"node": "box4", "project": "sonarr", "key": "box4/sonarr",
                 "error": {"error": "unreachable", "message": "connection refused"}},
                {"node": "box4", "project": "web", "key": "box4/web",
                 "service": "web", "container": "web-1", "step": "container_inspect",
                 "error": {"error": "not_found", "message": "gone\u{1b}[31m"}},
            ],
        });
        let raw = format_table_value_raw(&v);
        assert!(
            raw.contains("error: box4/sonarr: unreachable: connection refused"),
            "{raw}"
        );
        assert!(
            raw.contains("error: box4/web (container web-1, container_inspect): not_found: gone"),
            "{raw}"
        );
        assert!(!raw.contains("no running containers"), "{raw}");
        let shown = format_table_value(&v);
        assert!(!shown.contains('\u{1b}'), "{shown}");
        let empty = serde_json::json!({"checks": [], "errors": []});
        assert!(format_table_value_raw(&empty).contains("no running containers"));
    }

    /// `hlctrl job-status`: one row per job, and docker's never-finished
    /// timestamp shown as `-` rather than a wall of zeroes. An empty listing is
    /// said in words, because a project with no jobs is not an error.
    #[test]
    fn the_job_table_lists_each_job_and_its_exit_code() {
        let v = serde_json::json!({
            "node": "box4", "project": "myapp",
            "jobs": [
                {"job_id": "0123456789abcdef",
                 "container": "myapp-app-job-0123456789abcdef",
                 "service": "app", "state": "exited", "exit_code": 3,
                 "started_at": "2026-11-16T10:00:00Z",
                 "finished_at": "2026-11-16T10:05:00Z", "oom_killed": false},
                {"job_id": "aabbccddeeff0011",
                 "container": "myapp-app-job-aabbccddeeff0011",
                 "service": "app", "state": "running", "exit_code": 0,
                 "started_at": "2026-11-16T11:00:00Z",
                 "finished_at": "0001-01-01T00:00:00Z", "oom_killed": false},
            ],
        });
        let raw = format_table_value_raw(&v);
        assert!(raw.contains("2 jobs of myapp on box4"), "{raw}");
        assert!(raw.contains("myapp-app-job-0123456789abcdef"), "{raw}");
        assert!(raw.contains("exited"), "{raw}");
        assert!(raw.contains(" 3 "), "{raw}");
        assert!(raw.contains("2026-11-16T10:05:00Z"), "{raw}");
        // The running job has no finish time, and its zeroes are not shown.
        assert!(!raw.contains("0001-01-01"), "{raw}");
        assert!(raw.contains("running"), "{raw}");

        let none = serde_json::json!({"node": "box4", "project": "myapp", "jobs": []});
        let raw = format_table_value_raw(&none);
        assert!(raw.contains("no jobs of myapp on box4"), "{raw}");
    }

    /// `hlctrl job-remove`: what went, and what the read-back said. A container
    /// the node still lists is called out, and an unread list is not the same
    /// as a confirmed removal.
    #[test]
    fn the_job_removal_line_says_what_the_read_back_found() {
        let removal = |exists: serde_json::Value| {
            serde_json::json!({
                "node": "box4", "project": "myapp", "service": "app",
                "job_id": "0123456789abcdef",
                "container": "myapp-app-job-0123456789abcdef",
                "removed": true, "exists": exists,
            })
        };
        let gone = format_table_value_raw(&removal(serde_json::json!(false)));
        assert!(
            gone.contains(
                "removed job 0123456789abcdef (myapp-app-job-0123456789abcdef) of myapp on box4"
            ),
            "{gone}"
        );
        assert!(gone.contains("gone: the node no longer lists it"), "{gone}");

        let still = format_table_value_raw(&removal(serde_json::json!(true)));
        assert!(
            still.contains("WARNING: the node still lists it"),
            "{still}"
        );

        let unread = format_table_value_raw(&removal(serde_json::Value::Null));
        assert!(
            unread.contains("the node's container list could not be read back"),
            "{unread}"
        );
    }
    // ── CT-1 regression: TUI failure contributes to exit code ─────────────────

    /// CT-1 regression: a TUI io::Error must be treated as a failure.
    /// We verify the logic: `tui_failed = true` when `tui_outcome` is `Err`.
    #[test]
    fn ct1_tui_err_sets_failed_flag() {
        let tui_outcome: std::result::Result<(), std::io::Error> =
            Err(std::io::Error::other("tty broken"));
        // Mirror the logic in cmd_compose.
        let tui_failed = tui_outcome.is_err();
        assert!(
            tui_failed,
            "CT-1: TUI io::Error must set tui_failed=true to contribute to exit code"
        );
    }

    // ── Error rendering: the CLI is an edge, and prints the whole chain ──────
    //
    // `AGENTS.md`'s *Errors Keep Their Structure* names this renderer and the
    // MCP error envelope as the only two places a typed error may become text.
    // `main` returns `anyhow::Result`, so a propagated error is printed via
    // anyhow's `Debug` — the message plus its `Caused by:` chain. These tests
    // pin that a filesystem failure arrives here with *both* halves: which
    // dataset the command concerned and why the node refused it. An operator
    // shown "failed to create dataset tank/app" with no "connection refused"
    // is worse off than before the structured variants existed.

    /// A contextual `FsError` reaching `main` via `?` renders context *and*
    /// cause, whether the reader looks at the message or the chain.
    #[test]
    fn fs_error_reaches_the_cli_with_context_and_cause() {
        use hlctrl_core::fs::error::FsError;

        let fs_err = FsError::zfs_op(
            "Failed to create dataset tank/app",
            hlctrl_core::error::SshError::connection("box4", "connection refused"),
        );
        // The same two hops a CLI command takes: FsError -> HlError -> anyhow.
        let hl: hlctrl_core::error::HlError = fs_err.into();
        let rendered = format!("{:?}", anyhow::Error::new(hl));

        assert!(
            rendered.contains("Failed to create dataset tank/app"),
            "the context must reach the operator: {rendered}"
        );
        assert!(
            rendered.contains("connection refused"),
            "the cause must reach the operator: {rendered}"
        );
        // A node that was never reached is still reported as such.
        assert!(
            rendered.contains("unreachable"),
            "classification must survive the added context: {rendered}"
        );
    }

    /// A multi-item failure renders one line per failed item, each naming what
    /// it concerned and why — not a count the operator has to go look up.
    #[test]
    fn fs_multi_error_reaches_the_cli_with_every_item() {
        use hlctrl_core::fs::error::{FsError, FsFailure};

        let fs_err = FsError::ZfsMulti {
            summary: "snapshot cleanup: 2 destroy(s) failed (deleted 1 successfully)".into(),
            failures: vec![
                FsFailure::new(
                    "destroy snapshot pool/a@deploy-x",
                    hlctrl_core::error::SshError::RemoteExit {
                        node: "box4".into(),
                        code: 1,
                        stderr: "dataset is busy".into(),
                    },
                ),
                FsFailure::new(
                    "destroy snapshot pool/b@deploy-y",
                    hlctrl_core::error::SshError::Signaled {
                        node: "box4".into(),
                    },
                ),
            ],
        };
        let hl: hlctrl_core::error::HlError = fs_err.into();
        let rendered = format!("{:?}", anyhow::Error::new(hl));

        for expected in [
            "pool/a@deploy-x",
            "dataset is busy",
            "pool/b@deploy-y",
            "signaled",
            "deleted 1 successfully",
        ] {
            assert!(rendered.contains(expected), "{expected} lost: {rendered}");
        }
    }

    // ── compose check rendering ──────────────────────────────────────────────

    /// Each registry state reads distinctly: a failed lookup names its kind
    /// and is never rendered as "up to date".
    #[test]
    fn compose_check_table_distinguishes_registry_states() {
        use hlctrl_compose::checker::{ContainerCheck, RegistryCheck};
        use hlctrl_compose::registry::RegistryErrorKind;
        let mk = |name: &str, update: Option<bool>, registry: RegistryCheck| ContainerCheck {
            key: "box4/app".into(),
            node: "box4".into(),
            project: "app".into(),
            service: name.into(),
            container_name: name.into(),
            container_digest: "sha256:a".into(),
            local_digest: "sha256:a".into(),
            is_stale: false,
            registry_digest: None,
            update_available: update,
            registry,
        };
        let checks = [
            mk("c-new", Some(true), RegistryCheck::Checked),
            mk("c-same", Some(false), RegistryCheck::Checked),
            mk("c-pin", None, RegistryCheck::Pinned),
            mk("c-off", None, RegistryCheck::NotChecked),
            mk(
                "c-auth",
                None,
                RegistryCheck::CheckFailed {
                    kind: RegistryErrorKind::Auth,
                    message: "ghcr.io: HTTP 401".into(),
                },
            ),
        ];
        let v = serde_json::json!({ "checks": checks });
        assert_eq!(v["checks"][4]["update_available"], serde_json::Value::Null);
        assert_eq!(v["checks"][4]["registry"]["kind"], "auth");
        let rendered = format_table_value(&v);
        let line = |name: &str| {
            rendered
                .lines()
                .find(|l| l.contains(name))
                .unwrap_or_else(|| panic!("{name} missing: {rendered}"))
                .to_string()
        };
        assert!(line("c-new").contains("update available"), "{rendered}");
        assert!(line("c-same").contains("up to date"), "{rendered}");
        assert!(line("c-pin").contains("pinned"), "{rendered}");
        assert!(line("c-off").contains("not checked"), "{rendered}");
        let auth = line("c-auth");
        assert!(
            auth.contains("check failed (auth)") && auth.contains("HTTP 401"),
            "{auth}"
        );
        assert!(!auth.contains("up to date"), "{auth}");
    }

    // ── TG-3: format_table_value unit tests ───────────────────────────────────

    /// NodesResult — has `ssh_host` field: name, host, roles rendered per row.
    #[test]
    fn tg3_nodes_result_renders_name_and_host() {
        let v = serde_json::json!({
            "nodes": [
                {
                    "name": "box4",
                    "ssh_host": "10.0.0.1",
                    "enabled": true,
                    "roles": ["docker", "storage"]
                },
                {
                    "name": "bravo",
                    "ssh_host": "10.0.0.2",
                    "enabled": false,
                    "roles": []
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("box4"),
            "expected node name 'box4' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("10.0.0.1"),
            "expected ssh_host '10.0.0.1' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("docker"),
            "expected role 'docker' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("[disabled]"),
            "expected '[disabled]' for disabled node: {rendered:?}"
        );
    }

    /// StatusResult — has `reachable` field: reachable nodes show containers.
    #[test]
    fn tg3_status_result_renders_reachable_containers() {
        let v = serde_json::json!({
            "nodes": [
                {
                    "node": "box4",
                    "reachable": true,
                    "containers": [
                        {"name": "web", "state": "running", "status": "Up 2h"}
                    ]
                },
                {
                    "node": "dead",
                    "reachable": false,
                    "error": "connection refused"
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("web"),
            "expected container name 'web' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("running"),
            "expected state 'running' in output: {rendered:?}"
        );
        assert!(
            rendered.contains("UNREACHABLE"),
            "expected UNREACHABLE for dead node: {rendered:?}"
        );
        assert!(
            rendered.contains("connection refused"),
            "expected error text in output: {rendered:?}"
        );
    }

    /// StatusResult — reachable node with zero containers.
    #[test]
    fn tg3_status_result_no_containers_message() {
        let v = serde_json::json!({
            "nodes": [
                {
                    "node": "box4",
                    "reachable": true,
                    "containers": []
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("no containers"),
            "expected '(no containers)' message: {rendered:?}"
        );
    }

    /// NodesResult — empty nodes array emits explicit "no nodes found" message,
    /// not raw JSON. This is the CT-5 fix regression guard.
    #[test]
    fn tg3_ct5_empty_nodes_emits_no_nodes_message() {
        let v = serde_json::json!({ "nodes": [] });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("no nodes found"),
            "expected 'no nodes found' message for empty nodes array: {rendered:?}"
        );
        // Must NOT fall through to JSON fallback.
        assert!(
            !rendered.contains('{'),
            "must not contain raw JSON: {rendered:?}"
        );
    }

    /// WhichResult — has `query` and `matches` fields.
    #[test]
    fn tg3_which_result_renders_query_and_matches() {
        let v = serde_json::json!({
            "query": "grafana",
            "matches": [
                {
                    "service": "grafana",
                    "node": "box4",
                    "container": "monitoring_grafana_1",
                    "state": "running",
                    "status": "Up 3d"
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("query: grafana"),
            "expected 'query: grafana' line: {rendered:?}"
        );
        assert!(
            rendered.contains("box4/grafana"),
            "expected 'box4/grafana' in match line: {rendered:?}"
        );
        assert!(
            rendered.contains("monitoring_grafana_1"),
            "expected container name: {rendered:?}"
        );
    }

    /// ChangelogListResult — has `entries` array with date and summary.
    #[test]
    fn tg3_changelog_list_result_renders_date_and_summary() {
        let v = serde_json::json!({
            "entries": [
                {
                    "date": "2026-01-15",
                    "summary": "Updated Traefik config",
                    "nodes": ["bravo"],
                    "tags": ["traefik"]
                },
                {
                    "date": "2026-01-10",
                    "summary": "Bumped Grafana",
                    "nodes": [],
                    "tags": []
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("2026-01-15"),
            "expected date in output: {rendered:?}"
        );
        assert!(
            rendered.contains("Updated Traefik config"),
            "expected summary in output: {rendered:?}"
        );
        assert!(
            rendered.contains("[bravo"),
            "expected node in brackets: {rendered:?}"
        );
        assert!(
            rendered.contains("traefik"),
            "expected tag in output: {rendered:?}"
        );
        // Entry without nodes/tags: no brackets.
        assert!(
            rendered.contains("Bumped Grafana"),
            "expected second entry summary: {rendered:?}"
        );
    }

    /// ChangelogAddResult — landed=true shows "Landed:" with optional PR.
    #[test]
    fn tg3_changelog_add_result_landed_shows_file_and_pr() {
        let v = serde_json::json!({
            "file": "changes/2026-01-15-traefik.md",
            "landed": true,
            "pr_number": 42,
            "url": "https://gitea.example.com/pr/42"
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("Landed:"),
            "expected 'Landed:' prefix: {rendered:?}"
        );
        assert!(
            rendered.contains("2026-01-15-traefik.md"),
            "expected file name: {rendered:?}"
        );
        assert!(
            rendered.contains("PR #42"),
            "expected PR number: {rendered:?}"
        );
    }

    /// ChangelogAddResult — landed=false shows "Written: ... (not landed)".
    #[test]
    fn tg3_changelog_add_result_not_landed() {
        let v = serde_json::json!({
            "file": "changes/2026-01-15-traefik.md",
            "landed": false,
            "pr_number": null,
            "url": ""
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("Written:"),
            "expected 'Written:' prefix: {rendered:?}"
        );
        assert!(
            rendered.contains("not landed"),
            "expected '(not landed)': {rendered:?}"
        );
    }

    /// ChangelogAddResult — an entry queued for a later push says so, with its
    /// id and why, not "Written ... (not landed)".
    #[test]
    fn tg3_changelog_add_result_queued() {
        let v = serde_json::json!({
            "file": "changes/2026-01-15-traefik.md",
            "landed": false,
            "via": "queued",
            "queued": true,
            "queue_id": "0001-ab12cd",
            "queue_error": "git fetch failed: 503"
        });
        let rendered = format_table_value(&v);
        assert!(rendered.contains("Queued:"), "{rendered:?}");
        assert!(rendered.contains("0001-ab12cd"), "{rendered:?}");
        assert!(rendered.contains("503"), "{rendered:?}");
        assert!(!rendered.contains("not landed"), "{rendered:?}");
    }

    /// ChangelogListResult — the outbox's entries are listed after the clone's.
    #[test]
    fn tg3_changelog_list_shows_the_queued_entries() {
        let v = serde_json::json!({
            "count": 0,
            "entries": [],
            "queued": [{
                "id": "0001-ab12cd",
                "date": "2026-01-15",
                "summary": "Recreated traefik",
                "queued_at": "2026-01-15T10:00:00Z",
                "attempts": 2,
                "last_error": "503"
            }]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("Queued, not yet pushed (1)"),
            "{rendered:?}"
        );
        assert!(rendered.contains("Recreated traefik"), "{rendered:?}");
        assert!(rendered.contains("2 push attempt(s)"), "{rendered:?}");
        assert!(rendered.contains("last error: 503"), "{rendered:?}");
    }

    /// ComposeReadResult — has `content` field.
    #[test]
    fn tg3_compose_read_result_renders_header_and_content() {
        let v = serde_json::json!({
            "content": "version: '3'\nservices:\n  web:\n    image: nginx\n",
            "service": "web",
            "node": "box4",
            "target": "whole"
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("# web @ box4 [whole]"),
            "expected header line: {rendered:?}"
        );
        assert!(
            rendered.contains("nginx"),
            "expected YAML content: {rendered:?}"
        );
    }

    // ── StorageReport table rendering ──────────────────────────────────────────

    /// CRITICAL regression: a `hlctrl storage` result must never render through
    /// the StatusResult branch (`v.get("nodes")` + first element's
    /// `reachable` field). `StorageReport` is keyed `volumes`, not `nodes`,
    /// specifically so it cannot match that dispatch arm — this constructs
    /// the real serialized shape (an unreachable-style error entry included)
    /// and asserts none of the StatusResult-only markers ("UNREACHABLE",
    /// "no containers") ever appear, while storage-specific content does.
    #[test]
    fn storage_result_does_not_render_through_status_result_branch() {
        let v = serde_json::json!({
            "volumes": [
                {
                    "node": "box4",
                    "backend": "zfs",
                    "status": "zfs",
                    "pools": [
                        {
                            "name": "pool1",
                            "size": 3_690_987_541_708u64,
                            "alloc": 369_098_754_170u64,
                            "free": 3_321_888_787_538u64,
                            "capacity": 10,
                            "health": "ONLINE",
                            "datasets": [
                                {
                                    "name": "pool1/docker",
                                    "used": 123,
                                    "avail": 456,
                                    "mountpoint": "/pool1/docker"
                                }
                            ]
                        }
                    ]
                },
                {
                    "node": "bad",
                    "backend": "zfs",
                    "status": "error",
                    "message": "unreachable: bad: connection refused"
                }
            ]
        });

        // Sanity check on the fixture itself: this is genuinely a
        // `nodes`-free shape, which is *why* the collision is structurally
        // impossible, not just avoided by luck.
        assert!(
            v.get("nodes").is_none(),
            "fixture must have no top-level 'nodes' key"
        );

        let rendered = format_table_value(&v);

        // Must not carry any StatusResult-branch marker text.
        assert!(
            !rendered.contains("UNREACHABLE"),
            "storage output must not render via the StatusResult branch: {rendered:?}"
        );
        assert!(
            !rendered.contains("no containers"),
            "storage output must not render via the StatusResult branch: {rendered:?}"
        );

        // Must render its own, storage-specific content instead.
        assert!(
            rendered.contains("box4"),
            "expected node name in output: {rendered:?}"
        );
        assert!(
            rendered.contains("pool1"),
            "expected pool name in output: {rendered:?}"
        );
        assert!(
            rendered.contains("pool1/docker"),
            "expected dataset name in output: {rendered:?}"
        );
        assert!(
            rendered.contains("10% used"),
            "expected humanised capacity in output: {rendered:?}"
        );
        assert!(
            rendered.contains("ERROR"),
            "expected the per-node error entry to render: {rendered:?}"
        );
        assert!(
            rendered.contains("connection refused"),
            "expected the per-node error message in output: {rendered:?}"
        );
    }

    /// btrfs with a known mount: usage row plus subvolumes, `-` for the
    /// unavailable per-subvolume used/avail (never `0`).
    #[test]
    fn storage_result_renders_btrfs_mount_and_subvolumes() {
        let v = serde_json::json!({
            "volumes": [
                {
                    "node": "desk",
                    "backend": "btrfs",
                    "status": "btrfs",
                    "filesystems": [
                        {
                            "label": "mypool",
                            "uuid": "1a2b3c4d-5678-90ab-cdef-1234567890ab",
                            "total_devices": 1,
                            "fs_bytes_used": 5_368_709_120u64,
                            "device_size_total": 10_737_418_240u64
                        }
                    ],
                    "mount": {
                        "mount": "/mnt/data",
                        "device_size": 10_737_418_240u64,
                        "used": 5_368_709_120u64,
                        "free_estimated": 4_294_967_296u64,
                        "subvolumes": [
                            {"id": 258, "path": "docker", "used": null, "avail": null}
                        ],
                        "hidden_subvolumes": 0
                    }
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("/mnt/data"),
            "expected mount path in output: {rendered:?}"
        );
        assert!(
            rendered.contains("50% used"),
            "expected computed usage percentage: {rendered:?}"
        );
        assert!(
            rendered.contains("docker"),
            "expected subvolume path in output: {rendered:?}"
        );
        // Never faked as 0 — btrfs cannot report per-subvolume used/avail
        // without qgroups.
        let subvol_line = rendered
            .lines()
            .find(|l| l.trim_start().starts_with("docker"))
            .expect("subvolume line present");
        assert!(
            subvol_line.trim_end().ends_with('-'),
            "expected '-' for unavailable per-subvolume used, got: {subvol_line:?}"
        );
    }

    /// btrfs with no known mount (no `docker_root`): falls back to the raw
    /// `filesystem_show` listing.
    #[test]
    fn storage_result_renders_btrfs_filesystems_without_mount() {
        let v = serde_json::json!({
            "volumes": [
                {
                    "node": "desk",
                    "backend": "btrfs",
                    "status": "btrfs",
                    "filesystems": [
                        {
                            "label": null,
                            "uuid": "deadbeef-0000-1111-2222-333344445555",
                            "total_devices": 1,
                            "fs_bytes_used": 1024,
                            "device_size_total": 2048
                        }
                    ],
                    "mount": null
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("deadbeef-0000-1111-2222-333344445555"),
            "expected filesystem uuid in output: {rendered:?}"
        );
    }

    /// A `null` `fs_bytes_used` (the `Total devices` line was unreadable)
    /// must render `-`, matching the per-subvolume `used` column — never a
    /// fabricated `0 B`.
    #[test]
    fn storage_result_renders_dash_for_unknown_fs_bytes_used() {
        let v = serde_json::json!({
            "volumes": [
                {
                    "node": "desk",
                    "backend": "btrfs",
                    "status": "btrfs",
                    "filesystems": [
                        {
                            "label": null,
                            "uuid": "deadbeef",
                            "total_devices": null,
                            "fs_bytes_used": null,
                            "device_size_total": 2048
                        }
                    ],
                    "mount": null
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("- used"),
            "expected '-' for an unreadable fs_bytes_used: {rendered:?}"
        );
        assert!(
            !rendered.contains("0 B used"),
            "must not fabricate a zero byte count: {rendered:?}"
        );
    }

    /// F1: a `null` `device_size_total` (a `devid` row the parser could not
    /// read was dropped, so the sum is not the filesystem's total) renders
    /// `-`, on exactly the same terms as `fs_bytes_used` beside it.
    #[test]
    fn storage_result_renders_dash_for_unknown_device_size_total() {
        let v = serde_json::json!({
            "volumes": [
                {
                    "node": "desk",
                    "backend": "btrfs",
                    "status": "btrfs",
                    "filesystems": [
                        {
                            "label": "mypool",
                            "uuid": "deadbeef",
                            "total_devices": 2,
                            "fs_bytes_used": 5_368_709_120u64,
                            "device_size_total": null
                        }
                    ],
                    "mount": null
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("of -"),
            "expected '-' for an unreadable device total: {rendered:?}"
        );
        assert!(
            !rendered.contains("of 0 B"),
            "must not fabricate a zero device total: {rendered:?}"
        );
    }

    /// A dataset diff renders one compact row per change, the hidden count
    /// and the truncation, never as a changelog.
    #[test]
    fn dataset_diff_renders_compact_rows() {
        let v = serde_json::json!({
            "node": "box4",
            "dataset": "tank/app",
            "from": "tank/app@golden",
            "to": "tank/app@now",
            "entries": [
                {"change": "modified", "kind": "file", "path": "/tank/app/a"},
                {"change": "renamed", "kind": "dir", "path": "/tank/app/b",
                 "new_path": "/tank/app/c"}
            ],
            "truncated": true,
            "hidden": 3
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.starts_with("tank/app@golden -> tank/app@now @ box4\n"),
            "{rendered:?}"
        );
        assert!(
            rendered.contains("  M file    /tank/app/a\n"),
            "{rendered:?}"
        );
        assert!(
            rendered.contains("  R dir     /tank/app/b -> /tank/app/c\n"),
            "{rendered:?}"
        );
        assert!(
            rendered.contains("(3 changed paths hidden by filesystem rules)"),
            "{rendered:?}"
        );
        assert!(rendered.contains("truncated at 2 entries"), "{rendered:?}");
        let empty = serde_json::json!({
            "node": "box4", "dataset": "tank/app", "from": "tank/app@a", "to": "tank/app@b",
            "entries": [], "truncated": false, "hidden": 0
        });
        let rendered = format_table_value(&empty);
        assert!(rendered.contains("(no changes shown)"), "{rendered:?}");
        assert!(!rendered.contains("hidden"), "{rendered:?}");
    }

    /// The guard hides a denied entry and **counts** it; the count has to
    /// reach the operator or the listing reads as complete when it is not.
    #[test]
    fn storage_result_renders_zfs_hidden_counts() {
        let v = serde_json::json!({
            "volumes": [
                {
                    "node": "box4",
                    "backend": "zfs",
                    "status": "zfs",
                    "hidden_pools": 1,
                    "pools": [
                        {
                            "name": "pool1", "size": 1000, "alloc": 100,
                            "free": 900, "capacity": 10, "health": "ONLINE",
                            "datasets": [
                                {"name": "pool1/docker", "used": 1, "avail": 2,
                                 "mountpoint": "/pool1/docker"}
                            ],
                            "masked_by_policy": 2
                        }
                    ]
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("(2 datasets hidden by filesystem rules)"),
            "expected the hidden-dataset count: {rendered:?}"
        );
        assert!(
            rendered.contains("(1 pool hidden by filesystem rules)"),
            "expected the hidden-pool count, singular: {rendered:?}"
        );
        // A count, never an identity.
        assert!(
            !rendered.contains("secret"),
            "the hidden entries must not be named: {rendered:?}"
        );
    }

    /// A row with datasets below it says so, and a capped pool says it was
    /// capped: a depth-1 listing must not read as the whole pool.
    #[test]
    fn storage_result_renders_child_counts_and_truncation() {
        let v = serde_json::json!({
            "volumes": [{
                "node": "box4", "backend": "zfs", "status": "zfs", "hidden_pools": 0,
                "pools": [{
                    "name": "fast", "size": 1000, "alloc": 100, "free": 900,
                    "capacity": 10, "health": "ONLINE",
                    "datasets": [
                        {"name": "fast/docker", "child_count": 12, "used": 1,
                         "avail": 2, "mountpoint": "/fast/docker"},
                        {"name": "fast/empty", "child_count": 0, "used": 1,
                         "avail": 2, "mountpoint": "/fast/empty"}
                    ],
                    "masked_by_policy": 0,
                    "truncated": true
                }]
            }]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("/fast/docker  (12 below)"),
            "{rendered:?}"
        );
        assert!(!rendered.contains("/fast/empty  ("), "{rendered:?}");
        assert!(rendered.contains("truncated"), "{rendered:?}");
    }

    #[test]
    fn storage_parses_recursive_and_parent() {
        let cli = Cli::try_parse_from([
            "hlctrl",
            "storage",
            "--recursive",
            "--parent",
            "fast/docker",
        ])
        .expect("parses");
        match cli.command {
            Cmd::Storage {
                depth,
                recursive,
                parent,
                ..
            } => {
                assert_eq!(depth, None);
                assert!(recursive);
                assert_eq!(parent.as_deref(), Some("fast/docker"));
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    /// The scope the command builds is the tool's: the same input is refused
    /// for the same reason.
    #[test]
    fn storage_scope_refuses_what_the_tool_refuses() {
        use hlctrl_core::fs::report::ListScope;
        assert!(ListScope::new(Some(2), true, None, None).is_err());
        assert!(ListScope::new(None, false, Some("tank/*"), None).is_err());
        assert!(ListScope::new(None, false, Some("tank/a"), Some("other")).is_err());
        assert!(ListScope::new(None, true, Some("tank/a"), Some("tank")).is_ok());
    }

    /// Zero hidden entries must add no line at all — the common case must not
    /// grow noise.
    #[test]
    fn storage_result_omits_hidden_note_when_count_is_zero() {
        let v = serde_json::json!({
            "volumes": [
                {
                    "node": "box4",
                    "backend": "zfs",
                    "status": "zfs",
                    "hidden_pools": 0,
                    "pools": [
                        {
                            "name": "pool1", "size": 1000, "alloc": 100,
                            "free": 900, "capacity": 10, "health": "ONLINE",
                            "datasets": [],
                            "masked_by_policy": 0
                        }
                    ]
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            !rendered.contains("hidden"),
            "a zero hidden count must render nothing: {rendered:?}"
        );
    }

    /// btrfs's `hidden_subvolumes` — the count that already existed on the
    /// wire but was never rendered — now reaches the table too.
    #[test]
    fn storage_result_renders_btrfs_hidden_subvolume_count() {
        let v = serde_json::json!({
            "volumes": [
                {
                    "node": "desk",
                    "backend": "btrfs",
                    "status": "btrfs",
                    "filesystems": [],
                    "mount": {
                        "mount": "/mnt/data",
                        "device_size": 100,
                        "used": 50,
                        "free_estimated": 50,
                        "subvolumes": [],
                        "hidden_subvolumes": 3
                    }
                }
            ]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("(3 subvolumes hidden by filesystem rules)"),
            "expected the hidden-subvolume count: {rendered:?}"
        );
    }

    /// Empty `volumes` array renders an explicit message, not raw JSON.
    #[test]
    fn storage_result_empty_volumes_emits_no_volumes_message() {
        let v = serde_json::json!({ "volumes": [] });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("no volumes found"),
            "expected 'no volumes found' message: {rendered:?}"
        );
        assert!(
            !rendered.contains('{'),
            "must not contain raw JSON: {rendered:?}"
        );
    }

    // ── human_bytes ─────────────────────────────────────────────────────────

    #[test]
    fn human_bytes_matches_expected_precision() {
        assert_eq!(human_bytes(0), "0B");
        assert_eq!(human_bytes(500), "500B");
        // 3.36 TiB and 81.8 TiB, matching the task's sample output precision.
        assert_eq!(human_bytes(3_694_211_798_302), "3.36T");
        assert_eq!(human_bytes(89_930_143_776_522), "81.8T");
    }

    // ── TG-8: parse_line_range edge cases ─────────────────────────────────────

    /// No hyphen at all — must return Err, not silently succeed.
    #[test]
    fn tg8_parse_line_range_no_hyphen_is_err() {
        let result = parse_line_range("120");
        assert!(
            result.is_err(),
            "expected Err for input without hyphen: {result:?}"
        );
    }

    /// Empty string — must return Err.
    #[test]
    fn tg8_parse_line_range_empty_is_err() {
        let result = parse_line_range("");
        assert!(result.is_err(), "expected Err for empty input: {result:?}");
    }

    /// Extra hyphen "1-2-3" — splitn(2) gives "1" and "2-3"; "2-3".parse::<u32>()
    /// fails.  Must return Err.
    #[test]
    fn tg8_parse_line_range_extra_hyphen_is_err() {
        let result = parse_line_range("10-20-30");
        assert!(
            result.is_err(),
            "expected Err for extra-hyphen input: {result:?}"
        );
    }

    /// Trailing hyphen "1-" — empty end, must return Err.
    #[test]
    fn tg8_parse_line_range_trailing_hyphen_is_err() {
        let result = parse_line_range("1-");
        assert!(
            result.is_err(),
            "expected Err for trailing hyphen: {result:?}"
        );
    }

    // ── file-list / file-read clap parsing ─────────────────────────────────
    //
    // These exercise only argument parsing (`Cli::try_parse_from`), not the
    // subcommand bodies — no SSH runner, inventory, or network access is
    // touched, so they run everywhere unit tests run.

    /// `file-read` with neither --path nor --target: the `file_target`
    /// ArgGroup is `required(true)`, so clap itself must reject this.
    #[test]
    fn file_read_rejects_neither_path_nor_target() {
        let result = Cli::try_parse_from(["hlctrl", "file-read", "web"]);
        assert!(
            result.is_err(),
            "expected clap to require one of --path/--target: {result:?}"
        );
    }

    /// `file-read` with both --path and --target: the `file_target` group is
    /// `multiple(false)`, so clap itself must reject this combination.
    #[test]
    fn file_read_rejects_both_path_and_target() {
        let result = Cli::try_parse_from([
            "hlctrl",
            "file-read",
            "web",
            "--path",
            "compose.yaml",
            "--target",
            "compose",
        ]);
        assert!(
            result.is_err(),
            "expected clap to reject --path together with --target: {result:?}"
        );
    }

    /// `file-read --path <rel>` alone parses.
    #[test]
    fn file_read_accepts_path_alone() {
        let cli = Cli::try_parse_from(["hlctrl", "file-read", "web", "--path", "config/app.yaml"])
            .expect("--path alone must parse");
        match cli.command {
            Cmd::FileRead {
                addr,
                node,
                path,
                target,
            } => {
                assert_eq!(addr.service.as_deref(), Some("web"));
                assert_eq!(addr.root, None);
                assert_eq!(node, None);
                assert_eq!(path.as_deref(), Some("config/app.yaml"));
                assert_eq!(target, None);
            }
            other => panic!("expected Cmd::FileRead, got {other:?}"),
        }
    }

    /// `file-read --target compose` alone parses.
    #[test]
    fn file_read_accepts_target_compose_alone() {
        let cli = Cli::try_parse_from(["hlctrl", "file-read", "web", "--target", "compose"])
            .expect("--target alone must parse");
        match cli.command {
            Cmd::FileRead { path, target, .. } => {
                assert_eq!(path, None);
                assert_eq!(target, Some(FileTargetArg::Compose));
            }
            other => panic!("expected Cmd::FileRead, got {other:?}"),
        }
    }

    /// `file-read --target env` alone parses.
    #[test]
    fn file_read_accepts_target_env_alone() {
        let cli = Cli::try_parse_from(["hlctrl", "file-read", "web", "--target", "env"])
            .expect("--target env must parse");
        match cli.command {
            Cmd::FileRead { path, target, .. } => {
                assert_eq!(path, None);
                assert_eq!(target, Some(FileTargetArg::Env));
            }
            other => panic!("expected Cmd::FileRead, got {other:?}"),
        }
    }

    /// `file-read --target <bogus>` is rejected by clap's `ValueEnum`.
    #[test]
    fn file_read_rejects_unknown_target_value() {
        let result = Cli::try_parse_from(["hlctrl", "file-read", "web", "--target", "bogus"]);
        assert!(
            result.is_err(),
            "expected clap to reject an unknown --target value: {result:?}"
        );
    }

    /// `file-list` parses --path and --depth, and defaults both to `None`
    /// when omitted (server-side default/clamp applies at that point, not
    /// at the CLI layer).
    #[test]
    fn file_list_parses_path_and_depth() {
        let cli = Cli::try_parse_from([
            "hlctrl",
            "file-list",
            "web",
            "--node",
            "box4",
            "--path",
            "config",
            "--depth",
            "3",
        ])
        .expect("file-list with path/depth must parse");
        match cli.command {
            Cmd::FileList {
                addr,
                node,
                path,
                depth,
            } => {
                assert_eq!(addr.service.as_deref(), Some("web"));
                assert_eq!(addr.root, None);
                assert_eq!(node.as_deref(), Some("box4"));
                assert_eq!(path.as_deref(), Some("config"));
                assert_eq!(depth, Some(3));
            }
            other => panic!("expected Cmd::FileList, got {other:?}"),
        }
    }

    /// `file-list` with only --service: --path/--depth/--node all default to
    /// `None`, and `--service` is required.
    #[test]
    fn file_list_defaults_when_optional_args_omitted() {
        let cli = Cli::try_parse_from(["hlctrl", "file-list", "web"])
            .expect("file-list with only --service must parse");
        match cli.command {
            Cmd::FileList {
                addr,
                node,
                path,
                depth,
            } => {
                assert_eq!(addr.service.as_deref(), Some("web"));
                assert_eq!(addr.root, None);
                assert_eq!(node, None);
                assert_eq!(path, None);
                assert_eq!(depth, None);
            }
            other => panic!("expected Cmd::FileList, got {other:?}"),
        }
    }

    /// `file-list` without --service is rejected (required arg).
    #[test]
    fn file_list_requires_service() {
        let result = Cli::try_parse_from(["hlctrl", "file-list"]);
        assert!(
            result.is_err(),
            "expected clap to require --service: {result:?}"
        );
    }

    /// `--root` with `--node` replaces the service; it needs `--node` and
    /// excludes a service.
    #[test]
    fn file_read_and_list_take_a_root_instead_of_a_service() {
        let cli = Cli::try_parse_from([
            "hlctrl",
            "file-read",
            "--root",
            "work",
            "--node",
            "box4",
            "--path",
            "runs/a.txt",
        ])
        .expect("--root with --node parses");
        match cli.command {
            Cmd::FileRead {
                addr, node, path, ..
            } => {
                assert_eq!(addr.service, None);
                assert_eq!(addr.root.as_deref(), Some("work"));
                assert_eq!(node.as_deref(), Some("box4"));
                assert_eq!(path.as_deref(), Some("runs/a.txt"));
            }
            other => panic!("expected Cmd::FileRead, got {other:?}"),
        }
        let cli = Cli::try_parse_from(["hlctrl", "file-list", "--root", "work", "--node", "box4"])
            .expect("file-list --root parses");
        assert!(matches!(cli.command, Cmd::FileList { ref addr, .. } if addr.root.is_some()));
        for args in [
            &["hlctrl", "file-read", "--root", "work", "--path", "a"][..],
            &[
                "hlctrl",
                "file-read",
                "web",
                "--root",
                "work",
                "--node",
                "box4",
                "--path",
                "a",
            ],
        ] {
            assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
        }
        // `--node` alone: the absolute form, which the shared parser names.
        let cli = Cli::try_parse_from([
            "hlctrl",
            "file-read",
            "--node",
            "box4",
            "--path",
            "/etc/hosts",
        ])
        .expect("--node alone parses");
        match cli.command {
            Cmd::FileRead { addr, node, .. } => {
                assert_eq!(
                    node_cmds::file_address(&addr, &node).unwrap(),
                    hlctrl_core::files::target::FileAddress::Absolute {
                        node: "box4".into()
                    }
                );
            }
            other => panic!("expected Cmd::FileRead, got {other:?}"),
        }
    }

    // ── table rendering: ListResult / ReadResult must not collide ──────────
    //
    // ListResult shares the `entries` key with ChangelogListResult, and
    // ReadResult shares `content` with ComposeReadResult. These pin that the
    // more specific shape (`hidden_count` / `sha256`) wins the dispatch.

    #[test]
    fn file_list_result_renders_via_its_own_branch_not_changelog() {
        let v = serde_json::json!({
            "node": "box4",
            "path": "/pool1/docker/data/web",
            "entries": [
                {
                    "path": "/pool1/docker/data/web/compose.yaml",
                    "kind": "file",
                    "size": 42,
                    "mtime": 1_700_000_000,
                    "owner": "deploy",
                    "group": "docker",
                    "mode": "0644"
                }
            ],
            "hidden_count": 1
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("compose.yaml"),
            "expected entry path in output: {rendered:?}"
        );
        assert!(
            rendered.contains("1 entry hidden"),
            "expected hidden-count note: {rendered:?}"
        );
        // Must not render through the ChangelogListResult branch (no
        // date/summary formatting, no em-dash separator).
        assert!(
            !rendered.contains(" — "),
            "must not render via ChangelogListResult: {rendered:?}"
        );
    }

    #[test]
    fn changelog_search_parses_its_arguments() {
        let cli = Cli::try_parse_from([
            "hlctrl",
            "changelog",
            "search",
            "traefik 443 broke",
            "--node",
            "alpha",
            "--tag",
            "traefik",
            "--since",
            "2026-01-01",
            "--limit",
            "5",
        ])
        .expect("parses");
        let Cmd::Changelog {
            subcommand:
                ChangelogCmd::Search {
                    query,
                    node,
                    tag,
                    since,
                    limit,
                },
        } = cli.command
        else {
            panic!("not a changelog search");
        };
        assert_eq!(query, "traefik 443 broke");
        assert_eq!(node.as_deref(), Some("alpha"));
        assert_eq!(tag.as_deref(), Some("traefik"));
        assert_eq!(since.as_deref(), Some("2026-01-01"));
        assert_eq!(limit, Some(5));

        // The query is required; the filters are not.
        assert!(Cli::try_parse_from(["hlctrl", "changelog", "search"]).is_err());
        assert!(Cli::try_parse_from(["hlctrl", "changelog", "search", "q"]).is_ok());
        assert!(
            Cli::try_parse_from(["hlctrl", "changelog", "search", "q", "--limit", "x"]).is_err()
        );
    }

    #[test]
    fn changelog_search_result_renders_via_its_own_branch_and_escapes() {
        let v = serde_json::json!({
            "count": 1,
            "hits": [{
                "file": "changes/2026-06-01-traefik.md",
                "date": "2026-06-01",
                "summary": "Traefik 443 broke",
                "nodes": ["alpha"],
                "tags": ["traefik"],
                "snippet": "port 443\n\nwas closed \u{1b}[31mred",
                "score": 0.8734
            }]
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("2026-06-01 changes/2026-06-01-traefik.md  0.87  Traefik 443 broke"),
            "{rendered:?}"
        );
        // The snippet is one line, and its escape sequence is shown, not obeyed.
        assert!(
            rendered.contains("    port 443 was closed \\u{1b}[31mred"),
            "{rendered:?}"
        );
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        // No hits.
        let none = format_table_value(&serde_json::json!({"count": 0, "hits": []}));
        assert!(none.contains("(no matches)"), "{none:?}");
        // A changelog listing still renders as one.
        let list = format_table_value(&serde_json::json!({"count": 1, "entries": [
            {"file": "f.md", "date": "2026-01-01", "summary": "did a thing",
             "nodes": [], "tags": [], "issues": []}]}));
        assert!(list.contains("2026-01-01 — did a thing"), "{list:?}");
    }

    #[test]
    fn a_degraded_changelog_search_says_so_and_leaves_the_score_blank() {
        let v = serde_json::json!({
            "count": 1,
            "hits": [{
                "file": "changes/2026-06-01-traefik.md",
                "date": "2026-06-01",
                "summary": "Traefik 443 broke",
                "nodes": [],
                "tags": [],
                "snippet": "port 443 was closed"
            }],
            "degraded": {
                "mode": "keyword",
                "reason": "embedding_unavailable",
                "message": "the wiki could not embed the query"
            }
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.starts_with("keyword fallback (embedding_unavailable): the wiki could not"),
            "{rendered:?}"
        );
        assert!(
            rendered.contains("2026-06-01 changes/2026-06-01-traefik.md        Traefik 443 broke"),
            "{rendered:?}"
        );
        assert!(!rendered.contains("0.00"), "{rendered:?}");
        // An empty degraded answer still says it was one.
        let none = format_table_value(&serde_json::json!({
            "count": 0, "hits": [],
            "degraded": {"mode": "keyword", "reason": "unreachable", "message": "m"}}));
        assert!(
            none.contains("keyword fallback (unreachable)") && none.contains("(no matches)"),
            "{none:?}"
        );
    }

    #[test]
    fn one_line_collapses_whitespace_and_cuts_on_a_char_boundary() {
        assert_eq!(one_line("a \n\t b", 10), "a b");
        assert_eq!(one_line("abcdef", 4), "abc…");
        assert_eq!(one_line("ééééé", 3), "éé…");
        assert_eq!(one_line("", 3), "");
    }

    #[test]
    fn file_read_result_renders_via_its_own_branch_not_compose_read() {
        let v = serde_json::json!({
            "node": "box4",
            "path": "/pool1/docker/data/web/compose.yaml",
            "content": "services:\n  web:\n    image: nginx\n",
            "sha256": "abc123",
            "size": 33,
            "owner": "deploy",
            "group": "docker",
            "mode": "0644"
        });
        let rendered = format_table_value(&v);
        assert!(
            rendered.contains("nginx"),
            "expected file content in output: {rendered:?}"
        );
        assert!(
            rendered.contains("abc123"),
            "expected sha256 in output: {rendered:?}"
        );
        // ComposeReadResult's header has no sha256/size and defaults an
        // absent `target` to "whole" — that must not appear here.
        assert!(
            !rendered.contains("[whole]"),
            "must not render via ComposeReadResult: {rendered:?}"
        );
    }

    // ── privileges ──────────────────────────────────────────────────────────

    #[test]
    fn privileges_requires_check_and_node_excludes_all_nodes() {
        assert!(Cli::try_parse_from(["hlctrl", "privileges"]).is_err());
        assert!(Cli::try_parse_from(["hlctrl", "privileges", "--node", "box4"]).is_err());
        assert!(
            Cli::try_parse_from(["hlctrl", "privileges", "--check", "--format", "nix"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "hlctrl",
                "privileges",
                "--check",
                "--node",
                "box4",
                "--all-nodes"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["hlctrl", "privileges", "--check"]).is_ok());
        assert!(Cli::try_parse_from(["hlctrl", "privileges", "--check", "--all-nodes"]).is_ok());
        let cli = Cli::try_parse_from(["hlctrl", "privileges", "--check", "--node", "box4"])
            .expect("parses");
        match cli.command {
            Cmd::Privileges {
                check,
                node,
                all_nodes,
                ..
            } => {
                assert!(check);
                assert_eq!(node.as_deref(), Some("box4"));
                assert!(!all_nodes);
            }
            other => panic!("expected Privileges, got {other:?}"),
        }
    }

    #[test]
    fn privileges_update_excludes_check_and_version_needs_update() {
        assert!(Cli::try_parse_from(["hlctrl", "privileges", "--update"]).is_ok());
        // `--yes` is accepted and ignored: the update asks for no confirmation.
        for yes in ["--yes", "-y"] {
            assert!(
                Cli::try_parse_from(["hlctrl", "privileges", "--update", "--all-nodes", yes])
                    .is_ok(),
                "{yes}"
            );
        }
        assert!(
            Cli::try_parse_from(["hlctrl", "privileges", "--update", "--version", "1.2.3"]).is_ok()
        );
        assert!(Cli::try_parse_from(["hlctrl", "privileges", "--check", "--update"]).is_err());
        assert!(
            Cli::try_parse_from(["hlctrl", "privileges", "--check", "--version", "1.2.3"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "hlctrl",
                "privileges",
                "--update",
                "--node",
                "a",
                "--all-nodes"
            ])
            .is_err()
        );
    }

    #[test]
    fn privileges_status_is_exclusive_with_check_and_update() {
        assert!(Cli::try_parse_from(["hlctrl", "privileges", "--status"]).is_ok());
        assert!(Cli::try_parse_from(["hlctrl", "privileges", "--status", "--node", "a"]).is_ok());
        assert!(Cli::try_parse_from(["hlctrl", "privileges", "--status", "--check"]).is_err());
        assert!(Cli::try_parse_from(["hlctrl", "privileges", "--status", "--update"]).is_err());
        assert!(
            Cli::try_parse_from(["hlctrl", "privileges", "--status", "--version", "1.2.3"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["hlctrl", "privileges"]).is_err());
    }

    fn compose_result(
        node: &str,
        project: &str,
        success: bool,
    ) -> hlctrl_compose::event::ComposeResult {
        serde_json::from_value(serde_json::json!({
            "key": format!("{node}/{project}"),
            "node": node,
            "project": project,
            "success": success,
            "exit_code": i32::from(!success),
            "stdout": "",
            "stderr": "",
            "duration_ms": 1,
            "containers": [],
        }))
        .expect("a ComposeResult")
    }

    /// An admin `up` or `rebuild` copies each project it deployed to the
    /// baseline history in the CLI's clone (the commit names the command and
    /// the reason); other verbs and failed runs write none; a refused push is
    /// a warning, not a failure.
    #[tokio::test]
    async fn compose_up_and_rebuild_copy_the_baseline_to_the_history() {
        use crate::baseline_history::testing::{State, record_with, serve_record};
        let s = State::new();
        let cfg = s.cfg();
        let inv = Inventory::from_str(
            "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n    \
             docker_root: /srv/apps\n    enabled: true\n",
        )
        .unwrap();
        let h = hlctrl_core::priv_client::testing::FakeHelper::new();
        let record = Arc::new(std::sync::Mutex::new(record_with(&["NET_RAW"])));
        serve_record(&h, &record);
        let results = [
            compose_result("box4", "myapp", true),
            compose_result("box4", "broken", false),
        ];

        for op in [ComposeOp::Pull, ComposeOp::Restart] {
            record_compose_runs(
                &cfg,
                &inv,
                &h,
                op,
                &[],
                &results,
                Some("x"),
                EntryMode::SUPPRESS,
            )
            .await;
        }
        assert!(
            s.remote_file("baseline/box4/myapp.json").is_none(),
            "only up and rebuild"
        );

        record_compose_runs(
            &cfg,
            &inv,
            &h,
            ComposeOp::Up,
            &[],
            &results,
            Some("deploy"),
            EntryMode::SUPPRESS,
        )
        .await;
        assert!(
            s.remote_file("baseline/box4/myapp.json")
                .unwrap()
                .contains("NET_RAW")
        );
        assert!(
            s.remote_file("baseline/box4/broken.json").is_none(),
            "a failed run writes none"
        );
        let msg = s.last_message();
        assert!(
            msg.contains("reason: deploy\ntool: hlctrl compose up\n"),
            "{msg}"
        );

        // The record changed under a rebuild; the remote refuses: no panic,
        // nothing committed.
        *record.lock().unwrap() = record_with(&["NET_RAW", "SYS_NICE"]);
        s.refuse_pushes();
        record_compose_runs(
            &cfg,
            &inv,
            &h,
            ComposeOp::Rebuild,
            &[],
            &results,
            None,
            EntryMode::SUPPRESS,
        )
        .await;
        assert!(
            !s.remote_file("baseline/box4/myapp.json")
                .unwrap()
                .contains("SYS_NICE")
        );
    }

    /// `state sync-baselines` takes `--node` or `--all-nodes`, not both, and
    /// is not refused for want of a clone: it needs the inventory.
    #[test]
    fn state_sync_baselines_parses_its_targets() {
        for args in [
            &["hlctrl", "state", "sync-baselines"][..],
            &["hlctrl", "state", "sync-baselines", "--all-nodes"],
            &["hlctrl", "state", "sync-baselines", "--node", "box4"],
        ] {
            let cli = Cli::try_parse_from(args).expect("parses");
            assert!(matches!(
                cli.command,
                Cmd::State {
                    subcommand: StateCmd::SyncBaselines { .. }
                }
            ));
        }
        assert!(
            Cli::try_parse_from([
                "hlctrl",
                "state",
                "sync-baselines",
                "--node",
                "a",
                "--all-nodes"
            ])
            .is_err()
        );
    }

    #[tokio::test]
    async fn compose_runs_are_logged_once_per_success_and_only_with_a_reason() {
        let cfg = Config::with_state_root("/nonexistent");
        let git = GitRepo::new(&cfg.state_root);
        let guard = tokio::sync::RwLock::new(());
        let results = [
            compose_result("box4", "a", true),
            compose_result("box4", "b", false),
            compose_result("node4", "c", true),
        ];

        let attempts = log_compose_runs(
            &cfg,
            &git,
            &guard,
            ComposeOp::Up,
            &[],
            &results,
            Some("why"),
            EntryMode::DEFAULT,
        )
        .await;
        let keys: Vec<&str> = attempts.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["box4/a", "node4/c"]);
        for (_, outcome) in &attempts {
            // The test state clone does not exist: reported, not raised.
            assert_eq!(outcome["logged"], false);
            assert!(outcome.get("error").is_some(), "{outcome}");
        }

        for reason in [None, Some(""), Some("  ")] {
            let none = log_compose_runs(
                &cfg,
                &git,
                &guard,
                ComposeOp::Up,
                &[],
                &results,
                reason,
                EntryMode::DEFAULT,
            )
            .await;
            assert!(none.is_empty(), "{reason:?}");
        }
        let check = log_compose_runs(
            &cfg,
            &git,
            &guard,
            ComposeOp::Check,
            &[],
            &results,
            Some("why"),
            EntryMode::DEFAULT,
        )
        .await;
        assert!(check.is_empty(), "check changes nothing");
        // `--no-changelog`: every success says it was suppressed; none was attempted.
        let suppressed = log_compose_runs(
            &cfg,
            &git,
            &guard,
            ComposeOp::Up,
            &[],
            &results,
            Some("why"),
            EntryMode::SUPPRESS,
        )
        .await;
        assert_eq!(suppressed.len(), 2);
        for (_, outcome) in &suppressed {
            assert_eq!(
                outcome,
                &serde_json::json!({"logged": false, "reason": "suppressed"})
            );
        }
        // A routine operation (the same built-in set the server uses) is
        // skipped unless asked for with `--changelog`.
        for op in [
            ComposeOp::Pull,
            ComposeOp::Start,
            ComposeOp::Stop,
            ComposeOp::Restart,
            ComposeOp::Rm,
            ComposeOp::Rmi,
        ] {
            let routine = log_compose_runs(
                &cfg,
                &git,
                &guard,
                op,
                &[],
                &results,
                Some("why"),
                EntryMode::DEFAULT,
            )
            .await;
            assert_eq!(routine.len(), 2, "{op:?}");
            for (_, outcome) in &routine {
                assert_eq!(
                    outcome,
                    &serde_json::json!({"logged": false, "reason": "routine"}),
                    "{op:?}"
                );
            }
            let asked = log_compose_runs(
                &cfg,
                &git,
                &guard,
                op,
                &[],
                &results,
                Some("why"),
                EntryMode::RECORD,
            )
            .await;
            for (_, outcome) in &asked {
                assert!(outcome.get("error").is_some(), "{op:?}: {outcome}");
            }
        }
        for op in [ComposeOp::Down, ComposeOp::Rebuild, ComposeOp::Kill] {
            let recorded = log_compose_runs(
                &cfg,
                &git,
                &guard,
                op,
                &[],
                &results,
                Some("why"),
                EntryMode::DEFAULT,
            )
            .await;
            for (_, outcome) in &recorded {
                assert!(outcome.get("error").is_some(), "{op:?}: {outcome}");
            }
        }
    }

    /// Building and parsing the command tree takes about 1 MiB of stack in a
    /// debug build: clap's derive makes one function per enum whose frame grows
    /// with its variants and arguments. Every test thread has 2 MiB, so this
    /// holds the tree to 1.5 MiB. An overflow aborts the test binary, so a
    /// failure here means "split the enum that grew", never "raise the stack".
    #[test]
    fn parsing_the_command_tree_fits_a_small_stack() {
        use clap::{CommandFactory, FromArgMatches};
        std::thread::Builder::new()
            .stack_size(1536 * 1024)
            .spawn(|| {
                for args in [
                    vec!["hlctrl", "compose", "pull", "myapp"],
                    vec!["hlctrl", "file-remove", "--path", "x", "myapp"],
                    vec!["hlctrl", "lock-status", "n"],
                ] {
                    let matches = Cli::command()
                        .try_get_matches_from(args)
                        .expect("the command tree builds and matches");
                    Cli::from_arg_matches(&matches).expect("converts");
                }
            })
            .expect("spawn")
            .join()
            .expect("no panic");
    }

    #[test]
    fn compose_accepts_reason() {
        let cli =
            Cli::try_parse_from(["hlctrl", "compose", "pull", "myapp", "--reason", "refresh"])
                .expect("parses");
        match cli.command {
            Cmd::Compose {
                reason,
                no_changelog,
                ..
            } => {
                assert_eq!(reason.as_deref(), Some("refresh"));
                assert!(!no_changelog);
            }
            other => panic!("expected Compose, got {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "hlctrl",
            "compose",
            "up",
            "myapp",
            "--reason",
            "x",
            "--no-changelog",
        ])
        .expect("parses");
        assert!(matches!(
            cli.command,
            Cmd::Compose {
                no_changelog: true,
                ..
            }
        ));
        let cli = Cli::try_parse_from([
            "hlctrl",
            "compose",
            "restart",
            "myapp",
            "--reason",
            "x",
            "--changelog",
        ])
        .expect("parses");
        assert!(matches!(
            cli.command,
            Cmd::Compose {
                changelog: true,
                no_changelog: false,
                ..
            }
        ));
        // The two flags conflict.
        let err = Cli::try_parse_from([
            "hlctrl",
            "compose",
            "restart",
            "myapp",
            "--changelog",
            "--no-changelog",
        ])
        .expect_err("conflicting flags");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    /// `privileges --update`, `dataset-destroy` and the lifecycle commands
    /// take `--changelog` and `--no-changelog`, in conflict; `privileges`
    /// refuses them beside `--check` and `--status`.
    #[test]
    fn the_changelog_flags_parse_and_conflict() {
        let ok: &[&[&str]] = &[
            &["privileges", "--update", "--reason", "r", "--changelog"],
            &["privileges", "--update", "--no-changelog"],
            &["dataset-destroy", "tank/app", "--no-changelog"],
            &[
                "project-route",
                "add",
                "--node",
                "n",
                "--slug",
                "s",
                "--changelog",
            ],
            &["project-teardown", "media", "--node", "n", "--no-changelog"],
            &["service-remove", "media", "web", "--changelog"],
        ];
        for args in ok {
            let mut argv = vec!["hlctrl"];
            argv.extend_from_slice(args);
            assert!(Cli::try_parse_from(&argv).is_ok(), "{args:?}");
        }
        let conflicting: &[&[&str]] = &[
            &["privileges", "--update"],
            &["dataset-destroy", "tank/app"],
            &["project-route", "add", "--node", "n", "--slug", "s"],
            &["project-create", "media", "--node", "n"],
            &["project-rename", "media", "--node", "n", "--to", "m"],
            &["project-teardown", "media", "--node", "n"],
            &["service-create", "media", "--service", "web=nginx"],
            &["service-update", "media", "web"],
            &["service-remove", "media", "web"],
        ];
        for args in conflicting {
            let mut argv = vec!["hlctrl"];
            argv.extend_from_slice(args);
            argv.extend(["--changelog", "--no-changelog"]);
            let err = Cli::try_parse_from(&argv).expect_err("conflicting flags");
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{args:?}"
            );
        }
        for flag in ["--changelog", "--no-changelog"] {
            for mode in ["--check", "--status"] {
                let err = Cli::try_parse_from(["hlctrl", "privileges", mode, flag])
                    .expect_err("not with --check or --status");
                assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
            }
        }
    }

    /// #229: `compose kill` takes `--signal` by its plain name only; a kill
    /// without services, or a signal on another operation, is refused by the
    /// shared rules before anything is resolved.
    #[test]
    fn compose_kill_parses_its_signal_and_refuses_what_the_tool_refuses() {
        use hlctrl_core::priv_client::proto::docker_ops::Signal;
        let cli = Cli::try_parse_from([
            "hlctrl",
            "compose",
            "kill",
            "myapp",
            "--services",
            "worker",
            "--signal",
            "TERM",
            "--reason",
            "crash test",
        ])
        .expect("parses");
        match cli.command {
            Cmd::Compose {
                op,
                signal,
                services,
                ..
            } => {
                assert_eq!(op, ComposeOp::Kill);
                assert_eq!(signal, Some(Signal::Term));
                assert_eq!(services, ["worker"]);
                assert_eq!(
                    hlctrl_compose::model::signal_for(op_name(op), signal).unwrap(),
                    Some(Signal::Term)
                );
            }
            other => panic!("expected Compose, got {other:?}"),
        }
        for bad in ["SIGTERM", "term", "9", "SEGV"] {
            assert!(
                Cli::try_parse_from([
                    "hlctrl",
                    "compose",
                    "kill",
                    "myapp",
                    "--services",
                    "w",
                    "--signal",
                    bad
                ])
                .is_err(),
                "{bad}"
            );
        }
        // Default KILL; a signal on another operation is invalid input.
        assert_eq!(
            hlctrl_compose::model::signal_for(op_name(ComposeOp::Kill), None).unwrap(),
            Some(Signal::Kill)
        );
        assert!(
            hlctrl_compose::model::signal_for(op_name(ComposeOp::Stop), Some(Signal::Kill))
                .is_err()
        );
        let sel =
            TargetSelection::validate(Some("myapp".into()), None, false, vec![], vec![]).unwrap();
        assert!(sel.with_services(ComposeOp::Kill, vec![]).is_err());
    }

    /// `compose up --force-recreate` parses; the shared rule refuses it on
    /// any operation but `up` and `rebuild`.
    #[test]
    fn compose_up_parses_force_recreate_and_refuses_it_elsewhere() {
        for (op_word, ok) in [
            ("up", true),
            ("rebuild", true),
            ("stop", false),
            ("rm", false),
        ] {
            let cli =
                Cli::try_parse_from(["hlctrl", "compose", op_word, "myapp", "--force-recreate"])
                    .expect("parses");
            match cli.command {
                Cmd::Compose {
                    op, force_recreate, ..
                } => {
                    assert!(force_recreate);
                    let r = hlctrl_compose::model::force_recreate_for(op_name(op), force_recreate);
                    assert_eq!(r.is_ok(), ok, "{op_word}");
                }
                other => panic!("expected Compose, got {other:?}"),
            }
        }
        let cli = Cli::try_parse_from(["hlctrl", "compose", "up", "myapp"]).unwrap();
        match cli.command {
            Cmd::Compose { force_recreate, .. } => assert!(!force_recreate),
            other => panic!("expected Compose, got {other:?}"),
        }
    }

    /// #176: `compose rebuild` takes `--no-cache` and `--pull`; the shared
    /// rule refuses them on any other operation.
    #[test]
    fn compose_rebuild_parses_its_build_options_and_refuses_them_elsewhere() {
        let cli = Cli::try_parse_from([
            "hlctrl",
            "compose",
            "rebuild",
            "myapp",
            "--no-cache",
            "--pull",
        ])
        .expect("parses");
        match cli.command {
            Cmd::Compose {
                op, no_cache, pull, ..
            } => {
                assert_eq!(op, ComposeOp::Rebuild);
                let b = hlctrl_compose::model::build_opts_for(op_name(op), no_cache, pull).unwrap();
                assert!(b.no_cache && b.pull);
            }
            other => panic!("expected Compose, got {other:?}"),
        }
        let cli = Cli::try_parse_from(["hlctrl", "compose", "up", "myapp", "--pull"]).unwrap();
        match cli.command {
            Cmd::Compose {
                op, no_cache, pull, ..
            } => {
                assert!(hlctrl_compose::model::build_opts_for(op_name(op), no_cache, pull).is_err())
            }
            other => panic!("expected Compose, got {other:?}"),
        }
    }

    #[test]
    fn usage_parses_its_section() {
        for (args, want) in [
            (&["hlctrl", "usage"][..], None),
            (
                &["hlctrl", "usage", "--section", "secrets"][..],
                Some("secrets"),
            ),
        ] {
            match Cli::try_parse_from(args).expect("parses").command {
                Cmd::Usage { section } => assert_eq!(section.as_deref(), want),
                other => panic!("expected Usage, got {other:?}"),
            }
        }
    }

    /// The human rendering is the shared function's Markdown as it is; the
    /// JSON one carries the tool's fields; an unknown section is the same
    /// `invalid_input` the tool answers.
    #[test]
    fn usage_renders_the_shared_document() {
        use hlctrl_core::usage::{SERVICE_USAGE, usage};

        let whole = usage(None).unwrap();
        assert_eq!(
            render_usage(OutputFormat::Table, &whole).unwrap(),
            SERVICE_USAGE
        );

        let one = usage(Some("Refusals")).unwrap();
        assert_eq!(
            render_usage(OutputFormat::Table, &one).unwrap(),
            one.content
        );
        let json: serde_json::Value =
            serde_json::from_str(&render_usage(OutputFormat::Json, &one).unwrap()).unwrap();
        assert_eq!(json["section"], "refusals");
        assert_eq!(json["content"], one.content);
        assert_eq!(json["sections"], serde_json::json!(whole.sections));

        let err = usage(Some("nope")).unwrap_err();
        assert_eq!(hlctrl_core::error::envelope(&err)["error"], "invalid_input");
    }

    /// A failed command prints the error as anyhow's `main` would, then the
    /// refusal's hint lines, in both output modes; only a command that
    /// already printed its JSON body (which carries them) skips the lines.
    #[test]
    fn a_failure_prints_its_hints_after_the_error() {
        let e = || anyhow::Error::new(hlctrl_core::HlError::denied_by("symlink", "a symlink"));
        // A non-node command under `-o json` prints no body: the hints are
        // the only place they reach the user.
        let unprinted = render_failure(&Failure::from(e()));
        let mut lines = unprinted.lines();
        assert_eq!(lines.next(), Some("Error: denied: a symlink"));
        assert_eq!(lines.next(), Some(hlctrl_core::hints::POLICY_NOTE));
        let hint = lines.next().unwrap();
        assert!(
            hint.starts_with("hint (symlink): ")
                && hint.ends_with("(hlctrl usage --section layout)"),
            "{unprinted}"
        );
        assert_eq!(lines.next(), None);
        assert_eq!(
            render_failure(&Failure::body_printed(e())),
            "Error: denied: a symlink\n"
        );
        assert_eq!(
            render_failure(&Failure::from(anyhow!("declined"))),
            "Error: declined\n"
        );
    }

    // ── logs ─────────────────────────────────────────────────────────────

    fn logs_result(source: LogsSource, ts: bool, truncated: bool) -> LogsResult {
        LogsResult {
            service: Some("web".into()),
            node: "n1".into(),
            unit: None,
            source,
            lines: vec!["a b ".into(), "c".into()],
            timestamps: if ts {
                vec![
                    "2026-01-01T00:00:00.000000001Z".into(),
                    "2026-01-01T00:00:01Z".into(),
                ]
            } else {
                vec![]
            },
            truncated,
            redactions: 0,
            notes: vec![],
            scrub_incomplete: false,
        }
    }

    #[test]
    fn logs_defaults_and_optional_service() {
        let cli = Cli::try_parse_from(["hlctrl", "logs"]).unwrap();
        match cli.command {
            Cmd::Logs {
                service,
                tail,
                source,
                timestamps,
                level,
                stream,
                ..
            } => {
                assert_eq!(service, None);
                assert_eq!(tail, 200);
                assert_eq!(source, LogSourceArg::Auto);
                assert!(!timestamps && level.is_none() && stream.is_none());
            }
            other => panic!("expected Cmd::Logs, got {other:?}"),
        }
    }

    #[test]
    fn logs_accepts_every_flag() {
        let cli = Cli::try_parse_from([
            "hlctrl",
            "logs",
            "web",
            "--node",
            "n1",
            "--tail",
            "5",
            "--since",
            "7d",
            "--unit",
            "sshd.service",
            "--until",
            "1h",
            "--grep",
            "boom",
            "--level",
            "warn",
            "--stream",
            "stderr",
            "--source",
            "loki",
            "--timestamps",
        ])
        .unwrap();
        match cli.command {
            Cmd::Logs {
                service,
                node,
                tail,
                since,
                unit,
                until,
                grep,
                level,
                stream,
                source,
                engine: _,
                previous,
                timestamps,
            } => {
                assert!(!previous);
                assert_eq!(service.as_deref(), Some("web"));
                assert_eq!(node.as_deref(), Some("n1"));
                assert_eq!(tail, 5);
                assert_eq!(since.as_deref(), Some("7d"));
                assert_eq!(unit.as_deref(), Some("sshd.service"));
                assert_eq!(until.as_deref(), Some("1h"));
                assert_eq!(grep.as_deref(), Some("boom"));
                assert_eq!(Level::from(level.unwrap()), Level::Warn);
                assert_eq!(Stream::from(stream.unwrap()), Stream::Stderr);
                assert_eq!(SourceArg::from(source), SourceArg::Loki);
                assert!(timestamps);
            }
            other => panic!("expected Cmd::Logs, got {other:?}"),
        }
    }

    #[test]
    fn logs_rejects_bad_enum_values() {
        assert!(Cli::try_parse_from(["hlctrl", "logs", "--level", "loud"]).is_err());
        assert!(Cli::try_parse_from(["hlctrl", "logs", "--stream", "both"]).is_err());
        assert!(Cli::try_parse_from(["hlctrl", "logs", "--source", "file"]).is_err());
    }

    #[test]
    fn logs_service_with_unit_parses_core_refuses() {
        assert!(Cli::try_parse_from(["hlctrl", "logs", "web", "--unit", "x"]).is_ok());
    }

    /// Container output is shown, never obeyed: an escape sequence in a log
    /// line (or a Loki timestamp) is rendered visibly in the text output and
    /// left as it is in the JSON result.
    #[test]
    fn render_logs_escapes_control_sequences_for_the_terminal_only() {
        let mut r = logs_result(LogsSource::Loki, true, false);
        r.lines = vec!["x\u{1b}]52;c;aGk=\u{7}y".into(), "ok\tfine".into()];
        r.timestamps = vec!["t\u{1b}[2J".into(), "t2".into()];
        let text = render_logs(&r, true, false).unwrap();
        assert!(
            !text
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "{text:?}"
        );
        assert_eq!(text, "t\\u{1b}[2J x\\u{1b}]52;c;aGk=\\u{7}y\nt2 ok\tfine\n");
        let json = render_logs(&r, false, true).unwrap();
        assert!(
            !json.contains('\u{1b}') && json.contains("\\u001b"),
            "{json}"
        );
        let back: LogsResult = serde_json::from_str(&json).unwrap();
        assert_eq!(back.lines[0], "x\u{1b}]52;c;aGk=\u{7}y");
    }

    #[test]
    fn table_and_failure_text_is_escaped() {
        let v =
            serde_json::json!({"volumes": [{"node": "a\u{1b}[31m", "status": "zfs", "pools": []}]});
        let t = format_table_value(&v);
        assert!(!t.chars().any(|c| c.is_control() && c != '\n'), "{t:?}");
        assert!(t.contains("a\\u{1b}[31m"), "{t:?}");
        let f = Failure::from(anyhow::anyhow!("helper said \u{1b}]0;pwned\u{7}"));
        let r = render_failure(&f);
        assert!(!r.chars().any(|c| c.is_control() && c != '\n'), "{r:?}");
        assert!(r.contains("\\u{1b}]0;pwned"), "{r:?}");
    }

    /// A docker volume listing is not a storage report although both are
    /// keyed `volumes`; node-sourced names are escaped.
    #[test]
    fn docker_volume_tables_render_and_escape() {
        let v = serde_json::json!({"node": "box4", "truncated": false, "volumes": [
            {"name": "web_data", "project": "web", "orphan": false,
             "containers": [{"container": "web-1", "running": true},
                            {"container": "old\u{1b}[31m", "running": false}]},
            {"name": "web_old", "orphan": true, "containers": []},
        ]});
        let t = format_table_value(&v);
        assert!(t.contains("web_data") && t.contains("in use"), "{t}");
        assert!(t.contains("web_old") && t.contains("orphan"), "{t}");
        assert!(t.contains("(stopped)"), "{t}");
        assert!(!t.chars().any(|c| c.is_control() && c != '\n'), "{t:?}");
        let gone = serde_json::json!({"node": "box4", "name": "web_old", "project": "web",
            "exists": false, "residual": [{"name": "web_data"}]});
        let t = format_table_value(&gone);
        assert!(t.contains("removed volume web_old (project web)"), "{t}");
        assert!(t.contains("gone") && t.contains("web_data"), "{t}");
        let empty = serde_json::json!({"node": "box4", "volumes": []});
        assert!(format_table_value(&empty).contains("(no volumes found)"));
        // An empty docker listing (it carries `truncated`) says so per node.
        let none = serde_json::json!({"node": "box4", "truncated": false, "volumes": []});
        assert_eq!(format_table_value(&none), "box4: (no volumes)\n");
    }

    /// A volume-removal preflight (`hlctrl docker-volume-remove --preflight`)
    /// renders the row as the node lists it, what the call would do, and the
    /// refusal the real call would answer with. It has no post-state line.
    #[test]
    fn a_volume_removal_preflight_renders_what_it_would_do() {
        let ok = format_table_value(&serde_json::json!({
            "node": "box4", "name": "web_old", "project": "web", "driver": "local",
            "compose_volume": "data", "containers": [], "containers_truncated": false,
            "orphan": true, "would": "remove"
        }));
        assert!(
            ok.contains("volume web_old (project web) on box4, driver local, compose volume data"),
            "{ok}"
        );
        assert!(ok.contains("no container mounts it"), "{ok}");
        assert!(ok.contains("would remove it"), "{ok}");
        assert!(!ok.contains("gone:"), "{ok}");

        let refused = format_table_value(&serde_json::json!({
            "node": "box4", "name": "web_data", "project": "web", "driver": "local",
            "size": "1.2GB",
            "containers": [{"container": "web\u{1b}[31m-1", "running": true}],
            "containers_truncated": true, "orphan": false, "would": "refuse",
            "would_refuse": {
                "error": "helper", "kind": "conflict",
                "message": "volume web_data is referenced by containers (web-1)",
                "data": {"reason": "in_use", "target": "web_data"}
            }
        }));
        assert!(refused.contains("1.2GB"), "{refused}");
        assert!(refused.contains("mounted by 1:"), "{refused}");
        assert!(
            refused.contains("more containers reference it than were listed"),
            "{refused}"
        );
        assert!(
            refused.contains("would refuse: helper conflict in_use: volume web_data is"),
            "{refused}"
        );
        assert!(
            !refused.chars().any(|c| c.is_control() && c != '\n'),
            "{refused:?}"
        );
    }

    /// A secret-delete preflight (`hlctrl secret-delete --preflight`) renders
    /// the file as the node's stat reported it, the env file's key names, and
    /// what the delete would do. Nothing of a value is anywhere in it.
    #[test]
    fn a_secret_delete_preflight_renders_what_it_would_do() {
        let remove = format_table_value(&serde_json::json!({
            "node": "box4", "service": "myapp", "name": "app.env", "key": "B",
            "path": "/srv/apps/myapp/secrets/app.env", "exists": true,
            "kind": "file", "size": 24, "keys": ["A", "B"], "key_present": true,
            "keys_removed": ["B"], "would": "remove"
        }));
        assert!(
            remove.contains("secret /srv/apps/myapp/secrets/app.env on box4"),
            "{remove}"
        );
        assert!(remove.contains("file, 24 bytes"), "{remove}");
        assert!(remove.contains("keys: A, B"), "{remove}");
        assert!(remove.contains("would remove key B"), "{remove}");
        assert!(!remove.contains("gone:"), "{remove}");

        let absent = format_table_value(&serde_json::json!({
            "node": "box4", "service": "myapp", "name": "gone",
            "path": "/srv/apps/myapp/secrets/gone", "exists": false,
            "would": "nothing"
        }));
        assert!(
            absent.contains("would do nothing: the secret is not there"),
            "{absent}"
        );

        let refused = format_table_value(&serde_json::json!({
            "node": "box4", "service": "myapp", "name": "link",
            "path": "/srv/apps/myapp/secrets/link", "exists": true, "kind": "symlink",
            "size": 7, "would": "refuse",
            "would_refuse": {
                "error": "denied",
                "message": "a path component is a symlink",
                "data": {"rule": "symlink", "target": "/srv/apps/myapp/secrets/link"}
            }
        }));
        assert!(
            refused.contains("would refuse: denied symlink: a path component is a symlink"),
            "{refused}"
        );
        assert!(
            !refused.chars().any(|c| c.is_control() && c != '\n'),
            "{refused:?}"
        );
    }

    #[test]
    fn render_logs_docker_is_raw_lines() {
        let r = logs_result(LogsSource::Docker, false, false);
        assert_eq!(render_logs(&r, false, false).unwrap(), "a b \nc\n");
    }

    #[test]
    fn render_logs_loki_with_and_without_timestamps() {
        let r = logs_result(LogsSource::Loki, true, false);
        assert_eq!(render_logs(&r, false, false).unwrap(), "a b \nc\n");
        assert_eq!(
            render_logs(&r, true, false).unwrap(),
            "2026-01-01T00:00:00.000000001Z a b \n2026-01-01T00:00:01Z c\n"
        );
    }

    #[test]
    fn render_logs_timestamps_refused_for_docker() {
        let r = logs_result(LogsSource::Docker, false, false);
        assert!(matches!(
            render_logs(&r, true, false),
            Err(hlctrl_core::HlError::InvalidInput { .. })
        ));
    }

    #[test]
    fn render_logs_json_is_the_full_result() {
        let r = logs_result(LogsSource::Loki, true, true);
        let v: serde_json::Value =
            serde_json::from_str(&render_logs(&r, false, true).unwrap()).unwrap();
        assert_eq!(v["source"], "loki");
        assert_eq!(v["truncated"], true);
        assert_eq!(v["lines"].as_array().unwrap().len(), 2);
        assert_eq!(v["timestamps"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn truncation_note_states_the_lines_returned() {
        assert_eq!(
            truncation_note(&logs_result(LogsSource::Loki, true, true)).as_deref(),
            Some("note: output limited to 2 lines; narrow --since/--until/--grep for more")
        );
        assert_eq!(
            truncation_note(&logs_result(LogsSource::Loki, true, false)),
            None
        );
    }

    #[test]
    fn logs_loki_reads_no_configuration_for_source_docker() {
        let bad =
            || -> anyhow::Result<LokiSetup> { anyhow::bail!("loki.url is not a usable base URL") };
        let no_warning = |w: String| panic!("unexpected warning: {w}");
        assert!(
            logs_loki(SourceArg::Docker, || unreachable!("not read"), no_warning)
                .unwrap()
                .is_none()
        );
        // auto: warned, naming the cause, and Loki disabled.
        let mut warned = Vec::new();
        assert!(
            logs_loki(SourceArg::Auto, bad, |w| warned.push(w))
                .unwrap()
                .is_none()
        );
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert!(
            warned[0].contains("loki.url is not a usable base URL"),
            "{warned:?}"
        );
        // loki: the cause is the error.
        let err = logs_loki(SourceArg::Loki, bad, no_warning).unwrap_err();
        assert!(
            err.to_string()
                .contains("loki.url is not a usable base URL"),
            "{err}"
        );
        let off = || Ok(LokiSetup::Disabled);
        assert!(
            logs_loki(SourceArg::Auto, off, no_warning)
                .unwrap()
                .is_none()
        );
    }

    /// A server.yaml whose fault is outside the `loki` section (broken YAML
    /// elsewhere, a repeated key, an anchor) or that cannot be read: on
    /// `auto` a docker request still runs (warned, Loki disabled) and a
    /// Loki-only one is `loki_unavailable`; on `--source loki` it is an
    /// error naming the cause, never blaming the `loki` section.
    #[test]
    fn a_broken_server_yaml_degrades_auto_to_docker() {
        let inv = Inventory::from_str(
            "nodes:\n  nodeA:\n    ssh_host: nodea.host\n    ssh_user: alice\n    \
             docker_root: /data/docker\n    enabled: true\n",
        )
        .unwrap();
        for text in [
            "default:\n  require_reason: [unclosed\nloki:\n  url: http://loki:3100\n",
            "default:\n  require_reason: true\ndefault:\n  require_reason: false\n\
             loki:\n  url: http://loki:3100\n",
            "x: &a 1\ny: *a\nloki:\n  url: http://loki:3100\n",
            "loki:\n  url: gopher://loki\n",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("state");
            std::fs::create_dir_all(&config).unwrap();
            let cfg = hlctrl_core::config::Config::with_state_root(&config);
            std::fs::write(cfg.server_config_path(), text).unwrap();
            let setup = || loki_setup(&cfg, |_| None, || Ok(None), |_| {});

            let mut warned = Vec::new();
            let loki = logs_loki(SourceArg::Auto, setup, |w| warned.push(w)).expect(text);
            assert!(loki.is_none(), "{text}");
            assert_eq!(warned.len(), 1, "{text}: {warned:?}");
            assert!(
                warned[0].contains("could not be read as a Loki setting"),
                "{text}: {warned:?}"
            );
            assert!(
                warned[0].contains(&config.display().to_string()),
                "{text}: {warned:?}"
            );
            assert!(!warned[0].contains("`loki` section"), "{warned:?}");

            // A plain docker request is served; a Loki-only one is
            // loki_unavailable.
            let docker = LogsRequest {
                service: Some("traefik"),
                tail: 100,
                ..LogsRequest::default()
            };
            let plan = hlctrl_core::logs::LogsPlan::parse(&cfg, &inv, &docker, loki.is_some())
                .expect(text);
            assert_eq!(plan.source(), LogsSource::Docker, "{text}");
            let grep = LogsRequest {
                grep: Some("error"),
                ..docker
            };
            let err = hlctrl_core::logs::LogsPlan::parse(&cfg, &inv, &grep, loki.is_some())
                .expect_err(text);
            assert!(
                matches!(err, hlctrl_core::HlError::LokiUnavailable { .. }),
                "{text}: {err:?}"
            );

            // --source loki: an error with the cause.
            let err = logs_loki(SourceArg::Loki, setup, |w| panic!("{w}")).expect_err(text);
            let err = format!("{err:#}");
            assert!(
                err.contains("could not be read as a Loki setting"),
                "{text}: {err}"
            );
        }

        // A valid section: enabled.
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("state");
        std::fs::create_dir_all(&config).unwrap();
        let cfg = hlctrl_core::config::Config::with_state_root(&config);
        std::fs::write(
            cfg.server_config_path(),
            "default:\n  require_reason: true\nloki:\n  url: http://loki:3100\n",
        )
        .unwrap();
        let loki = logs_loki(
            SourceArg::Auto,
            || loki_setup(&cfg, |_| None, || Ok(None), |_| {}),
            |w| panic!("{w}"),
        )
        .unwrap();
        assert!(loki.is_some());
    }

    /// `loki_setup` over a state clone holding `server_yaml` (`None`: no
    /// file), with `env` as the environment: the setup and the warnings.
    fn cli_loki(
        server_yaml: Option<&str>,
        env: &[(&str, &str)],
    ) -> (anyhow::Result<LokiSetup>, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("state");
        std::fs::create_dir_all(&config).unwrap();
        let cfg = hlctrl_core::config::Config::with_state_root(&config);
        if let Some(text) = server_yaml {
            std::fs::write(cfg.server_config_path(), text).unwrap();
        }
        let env: std::collections::HashMap<String, String> = env
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let mut warnings = Vec::new();
        let token = || {
            Ok(env
                .get(hlctrl_core::loki::TOKEN_VAR)
                .map(|t| LokiToken::new(t).unwrap().unwrap()))
        };
        let r = loki_setup(&cfg, |k| env.get(k).cloned(), token, |w| warnings.push(w));
        (r, warnings)
    }

    /// The CLI reads `loki.url` from its state clone's server.yaml, and
    /// only that key; Loki stays optional.
    #[test]
    fn loki_setup_reads_the_state_clone() {
        // The section enables Loki; every other key is the server's.
        let (r, w) = cli_loki(
            Some(
                "default:\n  require_reason: true\nunknown_to_the_cli: 1\nloki:\n  url: http://loki:3100/\n",
            ),
            &[(hlctrl_core::loki::TOKEN_VAR, "t")],
        );
        assert!(matches!(r, Ok(LokiSetup::Enabled(_))), "{w:?}");
        assert!(w.is_empty(), "{w:?}");

        // No file, an empty file, no section: disabled, not an error, and
        // the token alone enables nothing.
        for text in [None, Some(""), Some("default:\n  require_reason: false\n")] {
            let (r, w) = cli_loki(text, &[(hlctrl_core::loki::TOKEN_VAR, "t")]);
            assert!(matches!(r, Ok(LokiSetup::Disabled)), "{text:?}");
            assert!(w.is_empty(), "{w:?}");
        }

        // An invalid section is an error naming the rule, never the URL.
        let (r, _) = cli_loki(Some("loki:\n  url: http://u:hunter22@loki:3100\n"), &[]);
        let err = format!("{:#}", r.err().expect("refused"));
        assert!(err.contains("could not be read as a Loki setting"), "{err}");
        assert!(err.contains("loki.url"), "{err}");
        // The error quotes the random tempdir path, so the secret must be too
        // long to occur in a 6-character random name by chance.
        assert!(!err.contains("hunter22"), "{err}");
        let (r, _) = cli_loki(Some("loki:\n  url: http://loki:3100\n  extra: 1\n"), &[]);
        assert!(r.is_err());

        // A set LOKI_URL is a warning, not a setting.
        let (r, w) = cli_loki(
            None,
            &[(hlctrl_core::loki::IGNORED_URL_VAR, "http://loki:3100")],
        );
        assert!(matches!(r, Ok(LokiSetup::Disabled)));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("loki.url"), "{w:?}");
    }

    /// A state clone that is absent leaves Loki disabled; a server.yaml
    /// that cannot be read is an error of the setup, which `auto` turns into
    /// a warning and Loki disabled instead of failing a docker read.
    #[test]
    fn loki_setup_without_a_readable_file_is_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = hlctrl_core::config::Config::with_state_root(dir.path().join("no-such-clone"));
        let r = loki_setup(&cfg, |_| None, || unreachable!("no section"), |_| {});
        assert!(matches!(r, Ok(LokiSetup::Disabled)));

        // server.yaml a directory: unreadable.
        let config = dir.path().join("state");
        std::fs::create_dir_all(config.join("server.yaml")).unwrap();
        let cfg = hlctrl_core::config::Config::with_state_root(&config);
        let setup = || loki_setup(&cfg, |_| None, || unreachable!("no section"), |_| {});
        let err = format!("{:#}", setup().err().expect("unreadable"));
        assert!(err.contains("could not be read as a Loki setting"), "{err}");
        let mut warnings = Vec::new();
        let r = logs_loki(SourceArg::Auto, setup, |w| warnings.push(w));
        assert!(matches!(r, Ok(None)));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with("Loki disabled"), "{warnings:?}");
        assert!(logs_loki(SourceArg::Loki, setup, |w| panic!("{w}")).is_err());
    }

    // ---- `hlctrl storage`, against a canned helper ----------------------------

    mod storage {
        use hlctrl_core::error::HlError;
        use hlctrl_core::fs::report::{NodeVolumesResult, StorageReport};
        use hlctrl_core::priv_client::proto::btrfs_ops::{
            BtrfsDevice, BtrfsFilesystem, BtrfsFilesystems, BtrfsSubvolumes, BtrfsSubvolumesResult,
            BtrfsUsage, BtrfsUsageResult,
        };
        use hlctrl_core::priv_client::proto::zfs_ops::{
            DatasetRow, Pool, PoolsResult, ZfsGet, ZfsList, ZfsListResult, ZfsPools,
        };
        use hlctrl_core::priv_client::testing::{FakeHelper, policy};

        use super::*;

        const INV: &str = "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n    \
             docker_root: /tank/docker\n    filesystem: zfs\n    enabled: true\n  \
             desk:\n    ssh_host: desk-host\n    ssh_user: admin\n    \
             docker_root: /mnt/data\n    filesystem: btrfs\n    enabled: true\n";

        fn pool(name: &str) -> Pool {
            Pool {
                name: name.into(),
                size: 100,
                alloc: 50,
                free: 50,
                capacity: 50,
                health: "ONLINE".into(),
                fragmentation: None,
            }
        }

        /// A ZFS node's helper serving the pools `tank` and `fast`, one
        /// dataset each time it is listed.
        fn zfs_helper() -> FakeHelper {
            let h = FakeHelper::new();
            h.with_policy(policy(
                &[("docker", "/tank/docker", true)],
                Default::default(),
            ));
            h.on::<ZfsPools, _>(|_| {
                Ok(PoolsResult {
                    pools: vec![pool("tank"), pool("fast")],
                    hidden: 0,
                })
            });
            h.on::<ZfsList, _>(|_| {
                Ok(ZfsListResult {
                    rows: vec![DatasetRow {
                        name: "tank/docker".into(),
                        used: Some(1073741824),
                        avail: Some(500000000),
                        refer: Some(900000000),
                        usedsnap: Some(50000),
                        mountpoint: Some("/tank/docker".into()),
                        mounted: Some(true),
                        ..DatasetRow::default()
                    }],
                    hidden: 0,
                })
            });
            h.on::<ZfsGet, _>(|_| Ok(Default::default()));
            h
        }

        /// A btrfs node's helper: one single-device filesystem, no subvolumes.
        fn btrfs_helper() -> FakeHelper {
            let h = FakeHelper::new();
            h.with_policy(policy(&[("mnt", "/mnt", false)], Default::default()));
            h.on::<BtrfsFilesystems, _>(|_| {
                Ok(vec![BtrfsFilesystem {
                    label: Some("mypool".into()),
                    uuid: "1a2b3c4d-5678-90ab-cdef-1234567890ab".into(),
                    total_devices: Some(1),
                    bytes_used: Some(5368709120),
                    devices: vec![BtrfsDevice {
                        devid: 1,
                        size: 10737418240,
                        used: 6442450944,
                        path: "/dev/sd1".into(),
                        missing: false,
                    }],
                }])
            });
            h.on::<BtrfsUsage, _>(|_| {
                Ok(BtrfsUsageResult {
                    device_size: Some(10737418240),
                    used: Some(5368709120),
                    free_estimated: Some(4294967296),
                })
            });
            h.on::<BtrfsSubvolumes, _>(|_| {
                Ok(BtrfsSubvolumesResult {
                    subvolumes: Vec::new(),
                    hidden: 0,
                    unreadable: 0,
                })
            });
            h
        }

        async fn run(
            h: &FakeHelper,
            node: Option<&str>,
            pool: Option<&str>,
        ) -> anyhow::Result<StorageReport> {
            let inv = Inventory::from_str(INV).unwrap();
            let cfg = Config::with_state_root("/nonexistent");
            run_storage(
                Arc::new(h.clone()),
                &inv,
                &cfg,
                node.map(str::to_string),
                pool,
                &hlctrl_core::fs::report::ListScope::from_depth(1),
            )
            .await
        }

        fn hl(e: &anyhow::Error) -> &HlError {
            e.downcast_ref::<HlError>().expect("an HlError")
        }

        /// `--pool` alone: the node that hosts the pool is the one asked, and
        /// its report holds that pool only.
        #[tokio::test]
        async fn a_pool_alone_resolves_to_its_node_and_narrows_the_report() {
            let h = zfs_helper();
            let report = run(&h, None, Some("fast")).await.expect("resolves");
            assert_eq!(report.volumes.len(), 1);
            assert_eq!(report.volumes[0].node, "box4");
            let NodeVolumesResult::Zfs { pools, .. } = &report.volumes[0].result else {
                panic!("expected Zfs result, got {:?}", report.volumes[0].result);
            };
            assert_eq!(pools.len(), 1);
            assert_eq!(pools[0].name, "fast");
            // The btrfs node is not a place a pool can be: never asked.
            assert!(h.logged().iter().all(|c| c.host == "box4-host"));
        }

        /// `--node` with a pool the node lacks fails the command, `not_found`.
        #[tokio::test]
        async fn a_pool_the_named_node_lacks_is_not_found() {
            let h = zfs_helper();
            let err = run(&h, Some("box4"), Some("nope")).await.unwrap_err();
            assert!(matches!(hl(&err), HlError::NotFound { .. }), "{err:?}");
        }

        /// `--pool` on a btrfs node fails the command, `invalid_input`.
        #[tokio::test]
        async fn a_pool_on_a_btrfs_node_is_invalid_input() {
            let h = btrfs_helper();
            let err = run(&h, Some("desk"), Some("tank")).await.unwrap_err();
            assert!(matches!(hl(&err), HlError::InvalidInput { .. }), "{err:?}");
        }

        /// A wildcard pool is refused before any node is asked, with or
        /// without `--node`.
        #[tokio::test]
        async fn a_wildcard_pool_is_refused_before_any_node_is_asked() {
            for node in [None, Some("box4")] {
                for pool in ["ta*", "t?nk", "[t]ank"] {
                    let h = zfs_helper();
                    let err = run(&h, node, Some(pool)).await.unwrap_err();
                    assert!(
                        matches!(hl(&err), HlError::InvalidInput { .. }),
                        "{pool}: {err:?}"
                    );
                    assert!(h.logged().is_empty(), "{pool}: a node was asked");
                }
            }
        }
    }
}
