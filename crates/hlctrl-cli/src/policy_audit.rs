//! `hlctrl policy audit`: draft a node's `bind:` policy from what its
//! projects mount today.
//!
//! The helper's bind check (`compose::bind::check`, §10.3) is the only judge
//! of a host path. This module never re-implements it: it asks the helper to
//! render every project (`compose.config`, which reports each path's verdict
//! and never refuses) and reads the verdicts back. A path the helper refused
//! for a reason a policy *can* fix is drafted; every other refusal is a hard
//! rule, or a path this tool will not grant on its own, and is listed as
//! "cannot be granted: change the compose file".
//!
//! Node-level settings come first. A `not_allowed` path that a compiled-in
//! bind class covers (`hlctrl_priv::policy::classes`, matched on the path as
//! the helper reported it) suggests that class in `classes`; a vetted socket
//! proxy refused `socket_proxy_write_not_allowed` suggests its
//! `project/service` in `write_proxies`. Neither is drafted as a grant. Once
//! installed, the helper's own verdict decides: a path the class does not in
//! fact admit (a symlink resolving elsewhere) shows up again on the next audit.
//!
//! Every other grantable path gets the narrowest draft: no `bind.allow`, one
//! exact-path entry per path, granted to the `project/service` that mounts it
//! (a bare `project` only for project-level entries such as a top-level
//! secret). A path mounted by several projects becomes one named shared
//! profile, unless it is bespoke (a raw block device or the docker socket):
//! that is always drafted per service, and flagged.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use futures::StreamExt;
use hlctrl_core::HlError;
use hlctrl_core::error::envelope;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::ssh::SshRunner;
use hlctrl_priv::path::NormPath;
use hlctrl_priv::policy::classes::BindClass;
use hlctrl_priv::policy::schema::GrantKey;
use hlctrl_priv::policy::{HostPathEntry, is_docker_state_path};
use hlctrl_priv::proto::docker_ops::{
    ComposeConfig, ComposeDiscover, ConfigParams, DiscoverParams, HostPathKind, HostPathReport,
    SkipReason, SkippedDir,
};
use serde::Serialize;

/// `hlctrl policy ...`.
#[derive(Debug, clap::Subcommand)]
pub enum PolicyCmd {
    /// Draft a node's `bind:` policy from what its projects mount today.
    ///
    /// Asks each node's helper to render every project and report which host
    /// paths its bind policy refuses (`compose.config`; nothing is changed).
    /// Prints a draft `bind:` YAML on stdout and a summary on stderr. Paths
    /// under `secrets/` and paths a hard rule refuses are never drafted: they
    /// are listed as "cannot be granted". The audit never writes a policy.
    ///
    /// Exit status: 0 when everything refused can be granted, 2 when
    /// something cannot, 1 when a node could not be audited.
    #[command(group(clap::ArgGroup::new("target").required(true).args(["node", "all_nodes"])))]
    Audit {
        /// Audit this enabled node.
        #[arg(long)]
        node: Option<String>,
        /// Audit every enabled node, one section each.
        #[arg(long)]
        all_nodes: bool,
        /// A structured report on stdout instead of YAML.
        #[arg(long)]
        json: bool,
    },
}

/// Run `policy audit`; the returned value is the process exit status.
///
/// # Errors
///
/// [`HlError::UnknownNode`] for a `--node` that is not an enabled node.
pub async fn run(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    cmd: &PolicyCmd,
    json_output: bool,
) -> Result<i32, HlError> {
    let PolicyCmd::Audit {
        node,
        all_nodes: _,
        json,
    } = cmd;
    let outcomes = audit_nodes(runner, inv, user, node.as_deref()).await?;
    for o in &outcomes {
        eprint!("{}", render_summary(o));
    }
    if *json || json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&report_json(&outcomes)).expect("the report serializes")
        );
    } else {
        let many = outcomes.len() > 1;
        for o in &outcomes {
            if let Ok(a) = &o.result {
                if many {
                    println!("# ===== node {} =====", a.node);
                }
                print!("{}", render_yaml(a));
                if many {
                    println!();
                }
            }
        }
    }
    Ok(exit_code(&outcomes))
}

/// Projects audited at once on one node (each is a `docker compose config`).
const CONCURRENCY: usize = 4;

/// The exit status when something cannot be granted.
pub const EXIT_UNGRANTABLE: i32 = 2;

// ---------------------------------------------------------------------------
// Report types
// ---------------------------------------------------------------------------

/// One host path the current policy refuses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Refusal {
    pub project: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub kind: HostPathKind,
    pub path: String,
    pub read_only: bool,
    pub rule: String,
}

impl Refusal {
    /// `project/service`, or `project` for a project-level entry.
    fn key(&self) -> String {
        match &self.service {
            Some(s) => format!("{}/{s}", self.project),
            None => self.project.clone(),
        }
    }
}

/// What the helper said about one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectAudit {
    pub project: String,
    /// Compose rendered the project. Refusals are still listed when it did not
    /// (the helper's pre-check refused).
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The typed error code when the helper call itself failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// The full error envelope when the helper call itself failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_envelope: Option<serde_json::Value>,
    /// Why the project's verdicts may be incomplete: set when compose did not
    /// render it, the helper call failed, or a path could not be judged (`io`).
    /// Such a project makes the run exit 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_audited: Option<String>,
    /// The services compose rendered.
    pub services: Vec<String>,
    pub host_paths: usize,
    pub allowed: usize,
    pub refused: Vec<Refusal>,
}

/// A path the draft does not grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Ungrantable {
    #[serde(flatten)]
    pub refusal: Refusal,
    /// Why this tool will not grant it.
    pub reason: String,
}

/// A path in a drafted profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DraftEntry {
    pub path: String,
    /// Set for a known-risky source: what it exposes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<&'static str>,
    /// A raw block device or the docker socket: a single-service exception,
    /// never shared.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub bespoke: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DraftProfile {
    pub devices: Vec<DraftEntry>,
    pub sources: Vec<DraftEntry>,
    pub read_only: bool,
    /// Docker's own image or container state, past the `docker_system`
    /// floor (always read-only, one `project/service`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub docker_state: bool,
}

/// The drafted `bind:` mapping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Draft {
    /// Bind classes that would admit refused paths (`bind.classes`).
    pub classes: BTreeSet<String>,
    /// Vetted write-tier socket proxies refused for want of an opt-in
    /// (`bind.write_proxies`).
    pub write_proxies: BTreeSet<String>,
    pub profiles: BTreeMap<String, DraftProfile>,
    pub grants: BTreeMap<String, Vec<String>>,
    pub ungrantable: Vec<Ungrantable>,
}

/// One node's audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeAudit {
    pub node: String,
    pub host: String,
    pub projects: Vec<ProjectAudit>,
    /// Directories discovery did not probe, each with its reason.
    pub skipped: Vec<SkippedDir>,
    pub draft: Draft,
}

/// Skips that are expected: dot-directories and the built-in ignored names.
/// Any other reason means a project was not audited.
fn skip_is_informational(s: &SkippedDir) -> bool {
    matches!(s.reason, SkipReason::Hidden | SkipReason::Ignored)
}

impl NodeAudit {
    /// Whether anything on the node was not audited.
    fn incomplete(&self) -> bool {
        self.projects.iter().any(|p| p.not_audited.is_some())
            || self.skipped.iter().any(|s| !skip_is_informational(s))
    }
}

/// A node's audit, or why it could not be made.
#[derive(Debug)]
pub struct NodeOutcome {
    pub node: String,
    pub result: Result<NodeAudit, HlError>,
}

// ---------------------------------------------------------------------------
// Gathering
// ---------------------------------------------------------------------------

/// Audit `node` (or every enabled node with a helper): `compose.discover`, then
/// `compose.config` for each project.
///
/// # Errors
///
/// [`HlError::UnknownNode`] when `node` is not an enabled inventory entry. A
/// node that fails is an `Err` inside its [`NodeOutcome`], so the others are
/// still audited.
pub async fn audit_nodes(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: Option<&str>,
) -> Result<Vec<NodeOutcome>, HlError> {
    let targets: Vec<(String, String)> = match node {
        Some(name) => {
            let entry =
                inv.get(name)
                    .filter(|e| e.enabled)
                    .ok_or_else(|| HlError::UnknownNode {
                        node: name.to_string(),
                    })?;
            vec![(name.to_string(), entry.ssh_host.clone())]
        }
        // Only nodes with a helper are audited; one marked `helper: false`
        // is not contacted.
        None => inv
            .helper_nodes()
            .map(|(name, e)| (name.to_string(), e.ssh_host.clone()))
            .collect(),
    };
    let audits = targets.into_iter().map(|(node, host)| async move {
        let result = audit_node(runner, &node, &host, user).await;
        NodeOutcome { node, result }
    });
    Ok(futures::future::join_all(audits).await)
}

async fn audit_node(
    runner: &dyn SshRunner,
    node: &str,
    host: &str,
    user: &str,
) -> Result<NodeAudit, HlError> {
    let client = runner.priv_client(host, user);
    let found = client
        .call::<ComposeDiscover>(&DiscoverParams { root: None })
        .await?;
    let skipped = found.skipped;
    let client = &client;
    // A project directory with no compose file yet has nothing to render.
    let projects = found.projects.into_iter().filter(|p| !p.files.is_empty());
    let results: Vec<Result<ProjectAudit, HlError>> = futures::stream::iter(projects)
        .map(|p| async move {
            let name = p.project.as_str().to_string();
            let params = ConfigParams {
                role: crate::CLI_CALLER.role_for([&p.project]),
                project: p.project,
                candidate: None,
            };
            match client.call::<ComposeConfig>(&params).await {
                Ok(report) => {
                    let mut a = project_audit(&name, report.ok, report.error, report.host_paths);
                    a.services = report.services;
                    Ok(a)
                }
                // A node that cannot be reached fails the node; any other
                // helper answer fails only this project, with its code.
                Err(e @ HlError::Unreachable { .. }) => Err(e),
                Err(e) => Ok(ProjectAudit {
                    project: name,
                    ok: false,
                    error: Some(e.to_string()),
                    error_code: envelope(&e)["error"].as_str().map(str::to_string),
                    error_envelope: Some(envelope(&e)),
                    not_audited: Some(format!("the helper call failed: {e}")),
                    services: Vec::new(),
                    host_paths: 0,
                    allowed: 0,
                    refused: Vec::new(),
                }),
            }
        })
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await;
    let mut projects = results.into_iter().collect::<Result<Vec<_>, _>>()?;
    projects.sort_by(|a, b| a.project.cmp(&b.project));
    let draft = build_draft(&projects);
    Ok(NodeAudit {
        node: node.to_string(),
        host: host.to_string(),
        projects,
        skipped,
        draft,
    })
}

fn project_audit(
    project: &str,
    ok: bool,
    error: Option<String>,
    host_paths: Vec<HostPathReport>,
) -> ProjectAudit {
    let total = host_paths.len();
    let io_path = host_paths
        .iter()
        .find(|h| !h.allowed && h.rule == "io")
        .map(|h| h.path.clone());
    let refused: Vec<Refusal> = host_paths
        .into_iter()
        .filter(|h| !h.allowed)
        .map(|h| Refusal {
            project: project.to_string(),
            service: h.service,
            kind: h.kind,
            path: h.path,
            read_only: h.read_only,
            rule: h.rule,
        })
        .collect();
    let not_audited = if !ok {
        Some(match &error {
            Some(e) => format!(
                "compose did not render the project: {}",
                e.lines().next().unwrap_or_default()
            ),
            None => "compose did not render the project".to_string(),
        })
    } else {
        io_path.map(|p| format!("a transient I/O error stopped the helper judging {p:?}"))
    };
    ProjectAudit {
        project: project.to_string(),
        ok,
        error,
        error_code: None,
        error_envelope: None,
        not_audited,
        services: Vec::new(),
        host_paths: total,
        allowed: total - refused.len(),
        refused,
    }
}

// ---------------------------------------------------------------------------
// Drafting
// ---------------------------------------------------------------------------

/// [`risk`] of the docker socket.
const RISK_DOCKER_SOCKET: &str = "the docker socket: root on the node";
/// [`risk`] of a raw block device.
const RISK_RAW_DISK: &str = "a raw block device: the data under every filesystem on it";

/// Whether a path is a bespoke exception: a raw block device or the docker
/// socket. No class covers one; it is drafted per service only.
pub fn bespoke(path: &str) -> bool {
    matches!(risk(path), Some(RISK_DOCKER_SOCKET | RISK_RAW_DISK))
}

/// The bind class that would admit a refused path as reported, if any: the
/// class's kind and read-only rule fit, and it names the path.
pub fn covering_class(kind: HostPathKind, path: &str, read_only: bool) -> Option<BindClass> {
    let p = NormPath::parse(path).ok()?;
    if p.to_string() != path {
        return None;
    }
    BindClass::ALL.into_iter().find(|c| {
        let fits = if c.is_device() {
            kind == HostPathKind::Device
        } else {
            kind.is_mount() && kind != HostPathKind::Device && (read_only || !c.read_only())
        };
        fits && c.matches(&p)
    })
}

/// What a source exposes when it is a known-risky one, else `None`.
pub fn risk(path: &str) -> Option<&'static str> {
    let at_or_under =
        |base: &str| path == base || path.strip_prefix(base).is_some_and(|r| r.starts_with('/'));
    if path == "/" {
        return Some("the whole host filesystem");
    }
    if at_or_under("/var/run/docker.sock") || at_or_under("/run/docker.sock") {
        return Some(RISK_DOCKER_SOCKET);
    }
    if matches!(path, "/run" | "/var/run" | "/var" | "/var/lib") {
        return Some("contains the docker socket or docker's state");
    }
    if at_or_under("/run/containerd/containerd.sock")
        || at_or_under("/run/podman/podman.sock")
        || at_or_under("/var/run/containerd/containerd.sock")
        || at_or_under("/var/run/podman/podman.sock")
    {
        return Some("a container runtime socket: root on the node");
    }
    if (at_or_under("/var/run") || at_or_under("/run"))
        && path
            .rsplit('/')
            .next()
            .is_some_and(|f| f.ends_with(".sock") || f.ends_with(".socket"))
    {
        return Some("a runtime socket under /run");
    }
    if let Some(dev) = path.strip_prefix("/dev/") {
        let first = dev.split('/').next().unwrap_or_default();
        if ["sd", "nvme", "vd", "xvd", "hd", "dm-", "md"]
            .iter()
            .any(|p| first.starts_with(p))
            || matches!(first, "disk" | "mapper")
        {
            return Some(RISK_RAW_DISK);
        }
    }
    for (base, why) in [
        ("/etc", "host configuration, including /etc/shadow"),
        ("/proc", "kernel and process interfaces"),
        ("/sys", "kernel and device interfaces"),
        ("/root", "root's home, including its SSH keys"),
        ("/boot", "the boot partition"),
        ("/var/lib/docker", "docker's own state"),
        ("/var/lib/containerd", "containerd's own state"),
        ("/home", "every user's home, including SSH keys"),
        ("/usr", "the host's binaries and libraries"),
        ("/lib/modules", "kernel modules"),
        ("/dev/mem", "raw physical memory"),
        ("/dev/kmem", "raw kernel memory"),
    ] {
        if at_or_under(base) {
            return Some(why);
        }
    }
    if path == "/dev" {
        return Some("every device node");
    }
    None
}

/// [`risk`]-style note on a docker-state entry.
const RISK_DOCKER_STATE: &str =
    "docker's own image or container state, past the docker_system floor";

/// The path of a `floor:docker_system` refusal a `docker_state` profile
/// could admit (a mount kind other than a device, docker's image or
/// container state, a service), whether or not it is read-only.
fn docker_state_candidate(r: &Refusal) -> Option<NormPath> {
    if r.rule != "floor:docker_system"
        || r.service.is_none()
        || !r.kind.is_mount()
        || r.kind == HostPathKind::Device
        || r.path.chars().any(char::is_control)
    {
        return None;
    }
    let p = NormPath::parse(&r.path).ok()?;
    (p.to_string() == r.path && is_docker_state_path(&p) && GrantKey::parse(&r.key()).is_ok())
        .then_some(p)
}

/// Why `r` is not drafted as a grant, or `None` when it is grantable.
fn ungrantable_reason(r: &Refusal) -> Option<String> {
    match r.rule.as_str() {
        "not_allowed" => {}
        rule if rule.starts_with("read_only_required:") => {
            return Some(format!(
                "`{rule}`: needs a read-only mount, or a read-write profile granted explicitly (not drafted)"
            ));
        }
        "io" => {
            return Some("transient I/O error while judging the path: not audited".to_string());
        }
        rule if r.kind == HostPathKind::Capability => {
            return Some(format!(
                "`{rule}`: a container capability, admitted only by a `compose.grants` entry \
                 for this project/service (not drafted)"
            ));
        }
        rule @ "floor:docker_system" if docker_state_candidate(r).is_some() => {
            return Some(format!(
                "`{rule}`: docker's image or container state is grantable only to one service, \
                 mounted read-only, through a docker_state profile"
            ));
        }
        rule => {
            return Some(format!(
                "refused by the hard rule `{rule}`, which no policy overrides"
            ));
        }
    }
    if r.path.chars().any(char::is_control) {
        return Some("the path holds a control character".to_string());
    }
    if r.path.split('/').any(|c| c.eq_ignore_ascii_case("secrets")) {
        return Some("under a `secrets/` directory: never granted automatically".to_string());
    }
    if let Err(e) = GrantKey::parse(&r.key()) {
        return Some(format!("`{}` is not a valid grant key: {e}", r.key()));
    }
    if r.path.rsplit('/').next() == Some("**") {
        return Some("the last component is `**`, a profile wildcard".to_string());
    }
    match HostPathEntry::parse(&r.path) {
        Ok(HostPathEntry::Exact(_)) => {}
        Ok(HostPathEntry::Subtree(_)) => {
            return Some("not expressible as an exact profile entry".to_string());
        }
        Err(e) => return Some(format!("not expressible as a profile entry: {e}")),
    }
    if r.kind == HostPathKind::Device && !r.path.starts_with("/dev/") {
        return Some("a device outside /dev cannot be a profile device".to_string());
    }
    None
}

/// Where a path is drafted, which fixes the profile's `read_only`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    Dev,
    Ro,
    Rw,
}

/// `[a-z0-9_-]` slug of `s`, never empty, not starting with `-` or `_`.
fn slug(s: &str) -> String {
    let mapped: String = s
        .chars()
        .map(|c| match c.to_ascii_lowercase() {
            c @ ('a'..='z' | '0'..='9') => c,
            _ => '-',
        })
        .collect();
    let mut out = String::new();
    for c in mapped.chars() {
        if c == '-' && (out.is_empty() || out.ends_with('-')) {
            continue;
        }
        out.push(c);
    }
    let out = out.trim_end_matches('-');
    if out.is_empty() {
        "root".to_string()
    } else {
        out.to_string()
    }
}

/// A profile name from `base` (at most 64 bytes, unused so far).
fn unique_name(base: &str, used: &mut BTreeSet<String>) -> String {
    let base: String = base.chars().take(56).collect();
    let base = base.trim_end_matches('-').to_string();
    let mut name = base.clone();
    let mut n = 2;
    while !used.insert(name.clone()) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

/// Draft profiles and grants for every grantable refusal.
pub fn build_draft(projects: &[ProjectAudit]) -> Draft {
    let mut draft = Draft::default();
    // (key, path) -> mount kinds all read-only so far, and whether a device.
    #[derive(Default)]
    struct Seen {
        /// Mounted as a source: whether every such mount is read-only.
        src_ro: Option<bool>,
        device: bool,
    }
    let mut seen: BTreeMap<(String, String), Seen> = BTreeMap::new();
    // project/service -> docker-state paths it mounts read-only.
    let mut docker_state: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // Top-level secrets and configs are checked once per project and again per
    // service; the bare project grant covers all of them.
    let project_level: BTreeSet<(&str, &str)> = projects
        .iter()
        .flat_map(|p| &p.refused)
        .filter(|r| r.service.is_none())
        .map(|r| (r.project.as_str(), r.path.as_str()))
        .collect();
    for r in projects.iter().flat_map(|p| &p.refused) {
        if r.service.is_some()
            && matches!(r.kind, HostPathKind::SecretFile | HostPathKind::ConfigFile)
            && project_level.contains(&(r.project.as_str(), r.path.as_str()))
        {
            continue;
        }
        // Node-level settings first: a class, or a write-proxy opt-in.
        if r.rule == "not_allowed"
            && let Some(class) = covering_class(r.kind, &r.path, r.read_only)
        {
            draft.classes.insert(class.name().to_string());
            continue;
        }
        if r.rule == "socket_proxy_write_not_allowed" && GrantKey::parse(&r.key()).is_ok() {
            draft.write_proxies.insert(r.key());
            continue;
        }
        // Docker's image or container state, read-only: a bespoke
        // docker_state profile for this one service.
        if r.read_only
            && let Some(p) = docker_state_candidate(r)
        {
            docker_state
                .entry(r.key())
                .or_default()
                .insert(p.to_string());
            continue;
        }
        if let Some(reason) = ungrantable_reason(r) {
            draft.ungrantable.push(Ungrantable {
                refusal: r.clone(),
                reason,
            });
            continue;
        }
        let s = seen.entry((r.key(), r.path.clone())).or_default();
        if r.kind == HostPathKind::Device {
            s.device = true;
        } else {
            let ro = !r.kind.is_mount() || r.read_only;
            s.src_ro = Some(s.src_ro.unwrap_or(true) && ro);
        }
    }

    // (path, class) -> keys that need it.
    let mut needs: BTreeMap<(String, Class), BTreeSet<String>> = BTreeMap::new();
    for ((key, path), s) in seen {
        if s.device {
            needs
                .entry((path.clone(), Class::Dev))
                .or_default()
                .insert(key.clone());
        }
        if let Some(ro) = s.src_ro {
            let class = if ro { Class::Ro } else { Class::Rw };
            needs.entry((path, class)).or_default().insert(key);
        }
    }

    let mut used = BTreeSet::new();
    let grant = |draft: &mut Draft, key: &str, profile: &str| {
        let g = draft.grants.entry(key.to_string()).or_default();
        if !g.iter().any(|p| p == profile) {
            g.push(profile.to_string());
        }
    };
    let add = |p: &mut DraftProfile, path: &str, class: Class| {
        let entry = DraftEntry {
            path: path.to_string(),
            risk: risk(path),
            bespoke: bespoke(path),
        };
        match class {
            Class::Dev => p.devices.push(entry),
            Class::Ro | Class::Rw => p.sources.push(entry),
        }
        p.read_only = class == Class::Ro;
    };

    // Several projects: one shared profile per path, unless it is bespoke.
    // One project: a profile per (key, class).
    let mut per_key: BTreeMap<(String, Class), Vec<String>> = BTreeMap::new();
    for ((path, class), keys) in &needs {
        let projects: BTreeSet<&str> = keys
            .iter()
            .map(|k| k.split('/').next().unwrap_or(k))
            .collect();
        if projects.len() > 1 && !bespoke(path) {
            let tag = match class {
                Class::Dev => "dev",
                Class::Ro => "ro",
                Class::Rw => "rw",
            };
            let name = unique_name(&format!("shared-{tag}-{}", slug(path)), &mut used);
            let mut p = DraftProfile::default();
            add(&mut p, path, *class);
            draft.profiles.insert(name.clone(), p);
            for k in keys {
                grant(&mut draft, k, &name);
            }
        } else {
            for k in keys {
                per_key
                    .entry((k.clone(), *class))
                    .or_default()
                    .push(path.clone());
            }
        }
    }
    for ((key, class), paths) in per_key {
        let suffix = match class {
            Class::Dev => "-dev",
            Class::Ro => "-ro",
            Class::Rw => "",
        };
        let name = unique_name(&format!("{}{suffix}", slug(&key)), &mut used);
        let mut p = DraftProfile::default();
        for path in &paths {
            add(&mut p, path, class);
        }
        draft.profiles.insert(name.clone(), p);
        grant(&mut draft, &key, &name);
    }
    for (key, paths) in docker_state {
        let name = unique_name(&format!("{}-docker-state", slug(&key)), &mut used);
        let p = DraftProfile {
            sources: paths
                .into_iter()
                .map(|path| DraftEntry {
                    path,
                    risk: Some(RISK_DOCKER_STATE),
                    bespoke: true,
                })
                .collect(),
            read_only: true,
            docker_state: true,
            ..DraftProfile::default()
        };
        draft.profiles.insert(name.clone(), p);
        grant(&mut draft, &key, &name);
    }
    for g in draft.grants.values_mut() {
        g.sort();
    }
    draft
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// A YAML double-quoted scalar. Control characters never reach it (they make a
/// path ungrantable); JSON's escapes are a subset of YAML's.
///
/// `&` and `*` are written as `\u0026` and `\u002A`: the policy loader refuses a
/// word that begins with either (a YAML anchor or alias), strings included, and a
/// path such as `/srv/Q &A` is a valid bind source. The escapes decode to the
/// same characters.
fn q(s: &str) -> String {
    serde_json::to_string(s)
        .expect("a string always serializes")
        .replace('&', "\\u0026")
        .replace('*', "\\u002A")
}

/// Text for a `#` comment. The policy loader refuses any word that begins with
/// `&` or `*` (a YAML anchor or alias), comments included, so those characters
/// are backslash-escaped here: the comment stays readable and the draft loads.
fn comment(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
        .replace('&', "\\&")
        .replace('*', "\\*")
}

/// A block list `field:` with one `- "entry"` per path, a trailing comment on
/// the risky ones.
fn list(out: &mut String, indent: &str, field: &str, entries: &[DraftEntry]) {
    let _ = writeln!(out, "{indent}{field}:");
    for e in entries {
        match e.risk {
            Some(why) if e.bespoke => {
                let _ = writeln!(
                    out,
                    "{indent}  - {} # BESPOKE: a single-service exception, no class covers it. RISKY: {}",
                    q(&e.path),
                    comment(why)
                );
            }
            Some(why) => {
                let _ = writeln!(out, "{indent}  - {} # RISKY: {}", q(&e.path), comment(why));
            }
            None => {
                let _ = writeln!(out, "{indent}  - {}", q(&e.path));
            }
        }
    }
}

/// The node's draft `bind:` mapping as YAML, with the paths it cannot grant as
/// trailing comments.
///
/// With a `bind:` already installed, merge by hand: profile names here may
/// clash with existing ones.
pub fn render_yaml(a: &NodeAudit) -> String {
    let d = &a.draft;
    let mut out = format!(
        "# hlctrl policy audit: node {}. A DRAFT: review every entry before installing.\n\
         # RISKY flags are judged on the paths as written, not on where symlinks resolve.\n",
        q(&a.node)
    );
    if d.classes.is_empty() && d.write_proxies.is_empty() && d.profiles.is_empty() {
        out.push_str("# Nothing to grant.\n");
    }
    let has_bind = !d.classes.is_empty()
        || !d.write_proxies.is_empty()
        || !d.profiles.is_empty()
        || !d.grants.is_empty();
    if has_bind {
        out.push_str("\nbind:\n");
    }
    if !d.classes.is_empty() || !d.write_proxies.is_empty() {
        out.push_str("  # Node-level settings: they apply to every project on the node.\n");
        if !d.classes.is_empty() {
            out.push_str("  classes:\n");
            for c in &d.classes {
                let _ = writeln!(out, "    - {}", q(c));
            }
        }
        if !d.write_proxies.is_empty() {
            out.push_str(
                "  # Vetted socket proxies that forward writes (POST and the like) to the docker socket.\n  write_proxies:\n",
            );
            for w in &d.write_proxies {
                let _ = writeln!(out, "    - {}", q(w));
            }
        }
    }
    if !d.profiles.is_empty() {
        out.push_str("\n  profiles:\n");
    }
    for (name, p) in &d.profiles {
        let _ = writeln!(out, "    {}:", q(name));
        if !p.devices.is_empty() {
            list(&mut out, "      ", "devices", &p.devices);
        }
        if !p.sources.is_empty() {
            list(&mut out, "      ", "sources", &p.sources);
        }
        if p.read_only {
            out.push_str("      read_only: true\n");
        }
        if p.docker_state {
            out.push_str(
                "      # BESPOKE: the only way past the docker_system floor; image and container state only.\n\
                 \x20     docker_state: true\n",
            );
        }
    }
    if !d.grants.is_empty() {
        out.push_str("\n  grants:\n");
        for (key, profiles) in &d.grants {
            let _ = writeln!(out, "    {}:", q(key));
            for p in profiles {
                let _ = writeln!(out, "      - {}", q(p));
            }
        }
    }
    if !d.ungrantable.is_empty() {
        out.push_str("\n# CANNOT BE GRANTED: change the compose file.\n");
        for u in &d.ungrantable {
            let _ = writeln!(
                out,
                "#   {} {} {}: {} ({})",
                comment(&u.refusal.key()),
                u.refusal.kind,
                comment(&format!("{:?}", u.refusal.path)),
                comment(&u.refusal.rule),
                comment(&u.reason)
            );
        }
    }
    out
}

/// How many exceptions a node's draft makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exceptions {
    /// Grants keyed `project/service`.
    pub service_grants: usize,
    /// Grants keyed by a bare `project`.
    pub project_grants: usize,
    /// Services the audit rendered (each a candidate for one grant key).
    pub services: usize,
    /// Drafted `docker_state` profiles (each granted to one service).
    pub docker_state: usize,
}

impl Exceptions {
    /// The share of audited services that need a single-service grant, in
    /// percent.
    pub fn percent(&self) -> f64 {
        if self.services == 0 {
            0.0
        } else {
            100.0 * self.service_grants as f64 / self.services as f64
        }
    }
}

/// Count `a`'s exceptions.
pub fn exceptions(a: &NodeAudit) -> Exceptions {
    let service_grants = a.draft.grants.keys().filter(|k| k.contains('/')).count();
    Exceptions {
        service_grants,
        project_grants: a.draft.grants.len() - service_grants,
        services: a.projects.iter().map(|p| p.services.len()).sum(),
        docker_state: a.draft.profiles.values().filter(|p| p.docker_state).count(),
    }
}

/// The human summary of one outcome.
pub fn render_summary(o: &NodeOutcome) -> String {
    let a = match &o.result {
        Ok(a) => a,
        Err(e) => {
            let body = envelope(e);
            return format!(
                "{}: {}: {}\n",
                o.node,
                body["error"].as_str().unwrap_or("error"),
                body["message"].as_str().unwrap_or_default()
            );
        }
    };
    let paths: usize = a.projects.iter().map(|p| p.host_paths).sum();
    let refused: usize = a.projects.iter().map(|p| p.refused.len()).sum();
    let risky = a
        .draft
        .profiles
        .values()
        .flat_map(|p| p.devices.iter().chain(&p.sources))
        .filter(|e| e.risk.is_some())
        .count();
    let mut out = format!(
        "{}: {} projects, {paths} host paths, {} allowed, {refused} refused \
         ({} grantable, {} cannot be granted); {} profiles, {risky} risky entries\n",
        a.node,
        a.projects.len(),
        paths - refused,
        refused - a.draft.ungrantable.len(),
        a.draft.ungrantable.len(),
        a.draft.profiles.len(),
    );
    let x = exceptions(a);
    let _ = writeln!(
        out,
        "  exceptions: {} node-level settings ({} classes, {} write proxies), \
         {} single-service grants ({} docker_state), {} project-level grants; \
         {} of {} audited services ({:.1}%) need a single-service grant",
        a.draft.classes.len() + a.draft.write_proxies.len(),
        a.draft.classes.len(),
        a.draft.write_proxies.len(),
        x.service_grants,
        x.docker_state,
        x.project_grants,
        x.service_grants,
        x.services,
        x.percent(),
    );
    for p in &a.projects {
        if let Some(why) = &p.not_audited {
            let _ = writeln!(
                out,
                "  NOT AUDITED {}{}: {}",
                p.project,
                p.error_code
                    .as_deref()
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default(),
                why.lines().next().unwrap_or_default()
            );
        }
    }
    for s in &a.skipped {
        let _ = writeln!(
            out,
            "  {} {}/{}: skipped ({})",
            if skip_is_informational(s) {
                "note:"
            } else {
                "NOT AUDITED"
            },
            s.root,
            s.name,
            serde_json::to_value(s.reason)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default()
        );
    }
    for u in &a.draft.ungrantable {
        let _ = writeln!(
            out,
            "  cannot be granted: {} {} {:?} ({})",
            u.refusal.key(),
            u.refusal.kind,
            u.refusal.path,
            u.refusal.rule
        );
    }
    out
}

/// The `--json` report.
pub fn report_json(outcomes: &[NodeOutcome]) -> serde_json::Value {
    let nodes: Vec<serde_json::Value> = outcomes
        .iter()
        .map(|o| match &o.result {
            Ok(a) => serde_json::to_value(a).expect("the audit serializes"),
            Err(e) => serde_json::json!({ "node": o.node, "error": envelope(e) }),
        })
        .collect();
    serde_json::json!({ "nodes": nodes })
}

/// The process exit status: 1 when a node or a project could not be audited, 2 when
/// something cannot be granted, else 0.
pub fn exit_code(outcomes: &[NodeOutcome]) -> i32 {
    if outcomes.is_empty()
        || outcomes
            .iter()
            .any(|o| o.result.as_ref().map_or(true, NodeAudit::incomplete))
    {
        return 1;
    }
    let ungrantable = outcomes
        .iter()
        .filter_map(|o| o.result.as_ref().ok())
        .any(|a| !a.draft.ungrantable.is_empty());
    if ungrantable { EXIT_UNGRANTABLE } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::priv_client::testing::FakeHelper;
    use hlctrl_priv::policy::load::parse_policy;
    use hlctrl_priv::proto::docker_ops::{
        ConfigReport, DiscoverResult, DiscoveredProject, ProjectSource,
    };
    use hlctrl_priv::proto::error::{ErrorKind, HelperError};
    use hlctrl_priv::proto::types::{PathRef, ProjectName, RelPath, RootName};

    fn inventory() -> Inventory {
        Inventory::from_str(
            "nodes:\n  box4:\n    ssh_host: box4-host\n    ssh_user: admin\n    \
             docker_root: /srv/docker\n    enabled: true\n  \
             firewall:\n    ssh_host: fw-host\n    ssh_user: admin\n    docker_root: null\n    helper: false\n    \
             enabled: true\n",
        )
        .expect("inventory parses")
    }

    /// An enabled node marked `helper: false` is not audited.
    #[tokio::test]
    async fn a_docker_less_node_is_not_audited() {
        let outcomes = audit(&helper(Vec::new())).await;
        let nodes: Vec<&str> = outcomes.iter().map(|o| o.node.as_str()).collect();
        assert_eq!(nodes, ["box4"]);
    }

    fn hp(
        service: Option<&str>,
        kind: HostPathKind,
        path: &str,
        read_only: bool,
        rule: &str,
    ) -> HostPathReport {
        HostPathReport {
            service: service.map(str::to_string),
            kind,
            path: path.to_string(),
            read_only,
            allowed: matches!(rule, "project_local" | "bind_allow" | "secrets_delivery")
                || ["profile:", "class:", "socket_proxy:"]
                    .iter()
                    .any(|p| rule.starts_with(p)),
            rule: rule.to_string(),
        }
    }

    fn helper(projects: Vec<(&'static str, Vec<HostPathReport>)>) -> FakeHelper {
        helper_ex(projects, Vec::new(), &[], &[])
    }

    /// `skipped` dirs from discovery; `unrendered` projects answer `ok:false`;
    /// `failing` projects answer a helper error.
    fn helper_ex(
        projects: Vec<(&'static str, Vec<HostPathReport>)>,
        skipped: Vec<SkippedDir>,
        unrendered: &[&'static str],
        failing: &[&'static str],
    ) -> FakeHelper {
        let h = FakeHelper::new();
        let discovered: Vec<DiscoveredProject> = projects
            .iter()
            .map(|(name, _)| DiscoveredProject {
                project: ProjectName::parse(name).unwrap(),
                root: RootName::parse("docker").unwrap(),
                dir: PathRef {
                    root: RootName::parse("docker").unwrap(),
                    rel: RelPath::parse(name).unwrap(),
                },
                files: vec![RelPath::parse("compose.yaml").unwrap()],
                from: ProjectSource::Probe,
            })
            .collect();
        h.on::<ComposeDiscover, _>(move |_| {
            Ok(DiscoverResult {
                projects: discovered.clone(),
                skipped: skipped.clone(),
            })
        });
        let by_name: BTreeMap<String, Vec<HostPathReport>> = projects
            .into_iter()
            .map(|(n, p)| (n.to_string(), p))
            .collect();
        let unrendered: Vec<&str> = unrendered.to_vec();
        let failing: Vec<&str> = failing.to_vec();
        h.on::<ComposeConfig, _>(move |p| {
            if failing.contains(&p.project.as_str()) {
                return Err(HelperError::new(ErrorKind::NotFound, "no such project"));
            }
            let bad = unrendered.contains(&p.project.as_str());
            let host_paths = by_name[p.project.as_str()].clone();
            let services: BTreeSet<String> = host_paths
                .iter()
                .filter_map(|h| h.service.clone())
                .collect();
            Ok(ConfigReport {
                ok: !bad,
                error: bad.then(|| "services.web: invalid".to_string()),
                services: services.into_iter().collect(),
                host_paths,
            })
        });
        h
    }

    async fn audit(h: &FakeHelper) -> Vec<NodeOutcome> {
        audit_nodes(h, &inventory(), "admin", None).await.unwrap()
    }

    fn prof<'a>(
        bind: &'a hlctrl_priv::policy::schema::BindSection,
        name: &str,
    ) -> &'a hlctrl_priv::policy::schema::BindProfile {
        &bind.profiles[&hlctrl_priv::proto::types::ProfileName::parse(name).unwrap()]
    }

    fn parse(a: &NodeAudit) -> hlctrl_priv::policy::Policy {
        let text = format!("version: 1\npeer_uid: 1000\n\n{}", render_yaml(a));
        parse_policy(&text).unwrap_or_else(|e| panic!("draft does not parse: {e}\n{text}"))
    }

    #[tokio::test]
    async fn drafts_narrow_grants_shared_and_device_profiles() {
        use HostPathKind::*;
        let h = helper(vec![
            (
                "media",
                vec![
                    hp(
                        Some("plex"),
                        VolumeBind,
                        "/pool1/media",
                        true,
                        "not_allowed",
                    ),
                    hp(Some("plex"), Device, "/dev/snd", false, "not_allowed"),
                    hp(
                        Some("plex"),
                        VolumeBind,
                        "/docker/media/config",
                        false,
                        "project_local",
                    ),
                    hp(
                        Some("sonarr"),
                        VolumeBind,
                        "/pool1/downloads",
                        false,
                        "not_allowed",
                    ),
                ],
            ),
            (
                "tools",
                vec![
                    hp(
                        Some("agent"),
                        VolumeBind,
                        "/pool1/media",
                        true,
                        "not_allowed",
                    ),
                    hp(Some("agent"), Device, "/dev/snd", false, "not_allowed"),
                ],
            ),
        ]);
        let outcomes = audit(&h).await;
        assert_eq!(exit_code(&outcomes), 0);
        let a = outcomes[0].result.as_ref().unwrap();
        assert!(a.draft.ungrantable.is_empty());
        // Shared paths are named profiles granted to both services.
        assert_eq!(
            a.draft.grants["media/plex"],
            vec!["shared-dev-dev-snd", "shared-ro-pool1-media"]
        );
        assert_eq!(
            a.draft.grants["tools/agent"],
            vec!["shared-dev-dev-snd", "shared-ro-pool1-media"]
        );
        // The unshared path is granted to its own service only.
        assert_eq!(a.draft.grants["media/sonarr"], vec!["media-sonarr"]);
        assert_eq!(
            a.draft.profiles["media-sonarr"].sources[0].path,
            "/pool1/downloads"
        );
        assert!(!a.draft.profiles["media-sonarr"].read_only);

        let policy = parse(a);
        let bind = &policy.file().bind;
        assert!(bind.allow.is_empty(), "the draft widens nothing globally");
        assert_eq!(prof(bind, "shared-dev-dev-snd").devices, ["/dev/snd"]);
        assert!(prof(bind, "shared-ro-pool1-media").read_only);
        assert_eq!(bind.grants.len(), 3);
    }

    #[tokio::test]
    async fn secrets_and_hard_rules_are_listed_not_granted() {
        use HostPathKind::*;
        let h = helper(vec![(
            "app",
            vec![
                hp(
                    Some("web"),
                    VolumeBind,
                    "/docker/other/secrets",
                    true,
                    "floor:secret_dir",
                ),
                hp(
                    Some("web"),
                    VolumeBind,
                    "/mnt/vault/secrets/keys",
                    false,
                    "not_allowed",
                ),
                hp(
                    Some("web"),
                    VolumeBind,
                    "/docker/other",
                    false,
                    "floor:other_project",
                ),
                hp(
                    Some("web"),
                    VolumeBind,
                    "/docker/app",
                    false,
                    "floor:project_dir",
                ),
                hp(Some("web"), EnvFile, "/data/env", false, "symlink"),
                hp(
                    Some("web"),
                    VolumeBind,
                    "/ro/only",
                    false,
                    "read_only_required:ro-prof",
                ),
                hp(Some("web"), VolumeBind, "/pool1/ok", false, "not_allowed"),
            ],
        )]);
        let outcomes = audit(&h).await;
        assert_eq!(exit_code(&outcomes), EXIT_UNGRANTABLE);
        let a = outcomes[0].result.as_ref().unwrap();
        assert_eq!(a.draft.ungrantable.len(), 6);
        let yaml = render_yaml(a);
        for forbidden in ["secrets", "other", "/docker/app", "/data/env", "/ro/only"] {
            let granted: Vec<_> = yaml
                .lines()
                .filter(|l| !l.starts_with('#') && l.contains(forbidden))
                .collect();
            assert!(granted.is_empty(), "{forbidden} was granted: {granted:?}");
        }
        assert!(yaml.contains("# CANNOT BE GRANTED: change the compose file."));
        assert!(yaml.contains("floor:secret_dir"));
        assert!(yaml.contains("web") && yaml.contains("app/web"));
        // Only the grantable path is drafted, and the draft parses.
        let policy = parse(a);
        assert_eq!(policy.file().bind.profiles.len(), 1);
        assert_eq!(prof(&policy.file().bind, "app-web").sources, ["/pool1/ok"]);
        assert!(render_summary(&outcomes[0]).contains("6 cannot be granted"));
    }

    #[tokio::test]
    async fn risky_sources_are_flagged_beside_the_grant() {
        use HostPathKind::*;
        let h = helper(vec![(
            "monitoring",
            vec![
                hp(
                    Some("agent"),
                    VolumeBind,
                    "/var/run/docker.sock",
                    true,
                    "not_allowed",
                ),
                hp(Some("agent"), VolumeBind, "/", true, "not_allowed"),
                hp(Some("agent"), VolumeBind, "/etc/hosts", true, "not_allowed"),
                hp(Some("agent"), VolumeBind, "/proc/1", true, "not_allowed"),
                hp(Some("agent"), VolumeBind, "/sys/class", true, "not_allowed"),
                hp(
                    Some("agent"),
                    VolumeBind,
                    "/pool1/safe",
                    true,
                    "not_allowed",
                ),
            ],
        )]);
        let outcomes = audit(&h).await;
        let a = outcomes[0].result.as_ref().unwrap();
        let yaml = render_yaml(a);
        for p in [
            "\"/var/run/docker.sock\"",
            "\"/\"",
            "\"/etc/hosts\"",
            "\"/proc/1\"",
            "\"/sys/class\"",
        ] {
            let line = yaml
                .lines()
                .find(|l| l.trim_start().starts_with(&format!("- {p}")))
                .unwrap_or_else(|| panic!("{p} missing:\n{yaml}"));
            assert!(line.contains("RISKY:"), "{line}");
        }
        let safe = yaml.lines().find(|l| l.contains("/pool1/safe")).unwrap();
        assert!(!safe.contains("RISKY"));
        // Comments do not disturb the parse.
        let policy = parse(a);
        assert_eq!(
            prof(&policy.file().bind, "monitoring-agent-ro")
                .sources
                .len(),
            6
        );
        assert!(render_summary(&outcomes[0]).contains("5 risky entries"));
    }

    #[tokio::test]
    async fn read_write_and_read_only_mounts_of_one_service_split() {
        use HostPathKind::*;
        let h = helper(vec![(
            "app",
            vec![
                hp(Some("web"), VolumeBind, "/pool1/a", true, "not_allowed"),
                hp(Some("web"), VolumeBind, "/pool1/b", false, "not_allowed"),
                hp(None, SecretFile, "/mnt/x/secret.txt", false, "not_allowed"),
            ],
        )]);
        let outcomes = audit(&h).await;
        let a = outcomes[0].result.as_ref().unwrap();
        assert_eq!(a.draft.grants["app/web"], vec!["app-web", "app-web-ro"]);
        assert_eq!(a.draft.grants["app"], vec!["app-ro"]);
        parse(a);
    }

    #[tokio::test]
    async fn an_unknown_node_is_an_error_and_a_clean_node_exits_zero() {
        let h = helper(vec![(
            "app",
            vec![hp(
                Some("web"),
                HostPathKind::VolumeBind,
                "/docker/app/data",
                false,
                "project_local",
            )],
        )]);
        assert!(matches!(
            audit_nodes(&h, &inventory(), "admin", Some("nope")).await,
            Err(HlError::UnknownNode { .. })
        ));
        let outcomes = audit(&h).await;
        assert_eq!(exit_code(&outcomes), 0);
        let a = outcomes[0].result.as_ref().unwrap();
        assert!(a.draft.profiles.is_empty());
        assert_eq!(report_json(&outcomes)["nodes"][0]["node"], "box4");
        parse(a);
    }

    #[tokio::test]
    async fn unrendered_failing_and_skipped_projects_are_not_audited() {
        use HostPathKind::*;
        let paths = || {
            vec![hp(
                Some("web"),
                VolumeBind,
                "/pool1/a",
                false,
                "not_allowed",
            )]
        };
        let skip = |name: &str, reason| SkippedDir {
            root: RootName::parse("docker").unwrap(),
            name: name.to_string(),
            reason,
        };
        // ok:false.
        let h = helper_ex(vec![("a", paths())], Vec::new(), &["a"], &[]);
        let outcomes = audit(&h).await;
        assert_eq!(exit_code(&outcomes), 1);
        let a = outcomes[0].result.as_ref().unwrap();
        assert!(
            a.projects[0]
                .not_audited
                .as_ref()
                .unwrap()
                .contains("invalid")
        );
        assert!(render_summary(&outcomes[0]).contains("NOT AUDITED a"));
        let j = report_json(&outcomes);
        assert!(j["nodes"][0]["projects"][0]["not_audited"].is_string());
        // A helper error carries the full envelope.
        let h = helper_ex(vec![("a", paths())], Vec::new(), &[], &["a"]);
        let outcomes = audit(&h).await;
        assert_eq!(exit_code(&outcomes), 1);
        let j = report_json(&outcomes);
        assert_eq!(
            j["nodes"][0]["projects"][0]["error_envelope"]["error"],
            "not_found"
        );
        assert!(j["nodes"][0]["projects"][0]["error_envelope"]["message"].is_string());
        // io is transient.
        let io = vec![hp(Some("web"), VolumeBind, "/pool1/a", false, "io")];
        let outcomes = audit(&helper(vec![("a", io)])).await;
        assert_eq!(exit_code(&outcomes), 1);
        let a = outcomes[0].result.as_ref().unwrap();
        assert!(a.draft.ungrantable[0].reason.contains("not audited"));
        // Skips: informational ones pass, others fail and are in the JSON.
        let info = vec![
            skip(".trash", SkipReason::Hidden),
            skip("archive", SkipReason::Ignored),
        ];
        let outcomes = audit(&helper_ex(vec![("a", Vec::new())], info, &[], &[])).await;
        assert_eq!(exit_code(&outcomes), 0);
        assert!(render_summary(&outcomes[0]).contains("note: docker/.trash"));
        let bad = vec![skip("odd dir", SkipReason::Unopenable)];
        let outcomes = audit(&helper_ex(vec![("a", Vec::new())], bad, &[], &[])).await;
        assert_eq!(exit_code(&outcomes), 1);
        assert!(render_summary(&outcomes[0]).contains("NOT AUDITED docker/odd dir"));
        let j = report_json(&outcomes);
        assert_eq!(j["nodes"][0]["skipped"][0]["reason"], "unopenable");
    }

    #[tokio::test]
    async fn a_path_used_as_device_and_as_bind_is_drafted_both_ways() {
        use HostPathKind::*;
        let h = helper(vec![(
            "app",
            vec![
                hp(Some("web"), Device, "/dev/snd", false, "not_allowed"),
                hp(Some("web"), VolumeBind, "/dev/snd", false, "not_allowed"),
            ],
        )]);
        let outcomes = audit(&h).await;
        let a = outcomes[0].result.as_ref().unwrap();
        assert_eq!(a.draft.grants["app/web"], vec!["app-web", "app-web-dev"]);
        assert_eq!(a.draft.profiles["app-web"].sources[0].path, "/dev/snd");
        assert_eq!(a.draft.profiles["app-web-dev"].devices[0].path, "/dev/snd");
        parse(a);
    }

    #[tokio::test]
    async fn top_level_secrets_are_granted_to_the_bare_project_only() {
        use HostPathKind::*;
        let h = helper(vec![(
            "app",
            vec![
                hp(None, SecretFile, "/mnt/x/s.txt", false, "not_allowed"),
                hp(
                    Some("web"),
                    SecretFile,
                    "/mnt/x/s.txt",
                    false,
                    "not_allowed",
                ),
                hp(Some("db"), SecretFile, "/mnt/x/s.txt", false, "not_allowed"),
            ],
        )]);
        let outcomes = audit(&h).await;
        let a = outcomes[0].result.as_ref().unwrap();
        assert_eq!(a.draft.grants.keys().collect::<Vec<_>>(), ["app"]);
        parse(a);
    }

    #[tokio::test]
    async fn wildcard_paths_and_reason_texts() {
        use HostPathKind::*;
        let h = helper(vec![(
            "app",
            vec![
                hp(Some("web"), VolumeBind, "/pool1/**", false, "not_allowed"),
                hp(Some("web"), VolumeBind, "/a/b/**", false, "not_allowed"),
                hp(Some("web"), VolumeBind, "/x", false, "read_only_required:p"),
            ],
        )]);
        let outcomes = audit(&h).await;
        let a = outcomes[0].result.as_ref().unwrap();
        assert!(a.draft.profiles.is_empty());
        assert_eq!(a.draft.ungrantable.len(), 3);
        assert!(a.draft.ungrantable[0].reason.contains("`**`"));
        assert!(
            a.draft.ungrantable[2]
                .reason
                .contains("read-write profile granted explicitly")
        );
    }

    #[test]
    fn more_risky_sources_and_the_symlink_note() {
        for p in [
            "/run/containerd/containerd.sock",
            "/run/podman/podman.sock",
            "/var/run/foo.sock",
            "/var/lib/containerd",
            "/dev/sda1",
            "/dev/nvme0n1",
            "/dev/vdb",
            "/dev/disk/by-id/x",
            "/dev/mapper/vg-lv",
            "/home/me",
            "/usr/lib",
            "/lib/modules",
        ] {
            assert!(risk(p).is_some(), "{p}");
        }
        for p in ["/pool1/media", "/dev/dri", "/dev/snd"] {
            assert!(risk(p).is_none(), "{p}");
        }
        let a = NodeAudit {
            node: "n".into(),
            host: "h".into(),
            projects: Vec::new(),
            skipped: Vec::new(),
            draft: Draft::default(),
        };
        assert!(render_yaml(&a).contains("not on where symlinks resolve"));
    }

    /// Paths a class covers suggest the class, a write-tier proxy suggests
    /// its opt-in, neither is drafted as a grant; raw disks and the socket
    /// are drafted per service and flagged bespoke; the summary counts the
    /// exceptions.
    #[tokio::test]
    async fn classes_and_proxies_come_first_and_bespoke_entries_are_flagged() {
        use HostPathKind::*;
        let h = helper(vec![
            (
                "media",
                vec![
                    hp(Some("plex"), Device, "/dev/dri", false, "not_allowed"),
                    hp(Some("plex"), Device, "/dev/nvidia0", false, "not_allowed"),
                    hp(
                        Some("plex"),
                        VolumeBind,
                        "/pool1/media",
                        true,
                        "not_allowed",
                    ),
                    hp(
                        Some("jellyfin"),
                        Device,
                        "/dev/dri/renderD128",
                        false,
                        "not_allowed",
                    ),
                    hp(
                        Some("sonarr"),
                        VolumeBind,
                        "/pool1/docker/data/media/x",
                        false,
                        "project_local",
                    ),
                ],
            ),
            (
                "monitoring",
                vec![
                    hp(
                        Some("node-exporter"),
                        VolumeBind,
                        "/proc",
                        true,
                        "not_allowed",
                    ),
                    hp(
                        Some("node-exporter"),
                        VolumeBind,
                        "/sys",
                        true,
                        "not_allowed",
                    ),
                    // Read-write: no class admits it, so it is drafted.
                    hp(Some("cadvisor"), VolumeBind, "/sys", false, "not_allowed"),
                    hp(
                        Some("promtail"),
                        VolumeBind,
                        "/var/log/journal",
                        true,
                        "not_allowed",
                    ),
                    hp(
                        Some("socket-proxy"),
                        VolumeBind,
                        "/var/run/docker.sock",
                        false,
                        "socket_proxy_write_not_allowed",
                    ),
                    hp(
                        Some("ro-proxy"),
                        VolumeBind,
                        "/var/run/docker.sock",
                        true,
                        "socket_proxy:read",
                    ),
                    hp(
                        Some("agent"),
                        VolumeBind,
                        "/var/run/docker.sock",
                        false,
                        "not_allowed",
                    ),
                    hp(Some("scrutiny"), Device, "/dev/sda", false, "not_allowed"),
                ],
            ),
            (
                "tools",
                vec![hp(
                    Some("dozzle"),
                    VolumeBind,
                    "/var/run/docker.sock",
                    true,
                    "not_allowed",
                )],
            ),
        ]);
        let outcomes = audit(&h).await;
        let a = outcomes[0].result.as_ref().unwrap();
        assert_eq!(
            a.draft.classes.iter().collect::<Vec<_>>(),
            ["gpu", "host-logs", "host-metrics"]
        );
        assert_eq!(
            a.draft.write_proxies.iter().collect::<Vec<_>>(),
            ["monitoring/socket-proxy"]
        );
        // No grant for what a class or the proxy rule admits.
        let granted: BTreeSet<&str> = a.draft.grants.keys().map(String::as_str).collect();
        assert_eq!(
            granted,
            [
                "media/plex",
                "monitoring/agent",
                "monitoring/cadvisor",
                "monitoring/scrutiny",
                "tools/dozzle"
            ]
            .into()
        );
        // The socket, mounted by two projects, is still drafted per service.
        assert!(
            !a.draft.profiles.keys().any(|k| k.starts_with("shared-")),
            "{:?}",
            a.draft.profiles.keys()
        );
        let yaml = render_yaml(a);
        let bind_at = yaml.find("\nbind:\n").expect("a bind mapping");
        let profiles_at = yaml.find("  profiles:\n").unwrap();
        assert!(bind_at < profiles_at, "node-level settings first:\n{yaml}");
        assert!(
            yaml.contains(
                "  classes:\n    - \"gpu\"\n    - \"host-logs\"\n    - \"host-metrics\"\n"
            )
        );
        assert!(yaml.contains("  write_proxies:\n    - \"monitoring/socket-proxy\"\n"));
        for p in ["\"/var/run/docker.sock\"", "\"/dev/sda\""] {
            for line in yaml
                .lines()
                .filter(|l| l.trim_start().starts_with(&format!("- {p}")))
            {
                assert!(line.contains("# BESPOKE"), "{line}");
            }
        }
        let sys = yaml
            .lines()
            .find(|l| l.trim_start().starts_with("- \"/sys\""))
            .unwrap();
        assert!(!sys.contains("BESPOKE"), "{sys}");
        // The draft round-trips through the helper's own parser.
        let policy = parse(a);
        assert_eq!(policy.bind().classes.len(), 3);
        assert_eq!(policy.bind().write_proxies.len(), 1);

        let x = exceptions(a);
        assert_eq!(x.service_grants, 5);
        assert_eq!(x.project_grants, 0);
        assert_eq!(x.services, 11);
        assert_eq!(x.docker_state, 0);
        let summary = render_summary(&outcomes[0]);
        assert!(
            summary.contains(
                "exceptions: 4 node-level settings (3 classes, 1 write proxies), \
                 5 single-service grants (0 docker_state), 0 project-level grants; \
                 5 of 11 audited services (45.5%) need a single-service grant"
            ),
            "{summary}"
        );
    }

    /// Docker's image or container state, mounted read-only by a service,
    /// is drafted as that service's `docker_state` profile; anything else
    /// under `docker/system`, or a read-write mount of it, cannot be granted.
    #[tokio::test]
    async fn docker_state_is_drafted_per_service_and_flagged() {
        use HostPathKind::*;
        let image = "/pool1/docker/system/image/zfs/layerdb";
        let containers = "/pool1/docker/system/containers";
        let floor = "floor:docker_system";
        let h = helper(vec![(
            "monitoring",
            vec![
                hp(Some("cadvisor"), VolumeBind, image, true, floor),
                hp(Some("cadvisor"), VolumeBind, containers, true, floor),
                hp(Some("cadvisor"), VolumeBind, "/proc", true, "not_allowed"),
                hp(Some("alloy"), VolumeBind, containers, false, floor),
                hp(
                    Some("alloy"),
                    VolumeBind,
                    "/pool1/docker/system/volumes",
                    true,
                    floor,
                ),
                hp(Some("alloy"), Device, image, false, floor),
                hp(None, ConfigFile, image, true, floor),
            ],
        )]);
        let outcomes = audit(&h).await;
        let a = outcomes[0].result.as_ref().unwrap();
        assert_eq!(
            a.draft.grants.keys().collect::<Vec<_>>(),
            ["monitoring/cadvisor"]
        );
        let p = &a.draft.profiles["monitoring-cadvisor-docker-state"];
        assert!(p.docker_state && p.read_only);
        let paths: Vec<&str> = p.sources.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, [containers, image]);
        assert!(p.sources.iter().all(|e| e.bespoke));
        assert_eq!(a.draft.ungrantable.len(), 4);
        let rw = a
            .draft
            .ungrantable
            .iter()
            .find(|u| u.refusal.path == containers)
            .unwrap();
        assert!(rw.reason.contains("docker_state profile"), "{}", rw.reason);
        let yaml = render_yaml(a);
        assert!(yaml.contains("docker_state: true"), "{yaml}");
        for line in yaml
            .lines()
            .filter(|l| !l.starts_with('#') && l.contains("/pool1/docker/system/image"))
        {
            assert!(line.contains("# BESPOKE"), "{line}");
        }
        let policy = parse(a);
        assert!(
            policy.bind().profiles[&hlctrl_priv::proto::types::ProfileName::parse(
                "monitoring-cadvisor-docker-state"
            )
            .unwrap()]
                .docker_state
        );
        assert_eq!(exceptions(a).docker_state, 1);
        assert!(render_summary(&outcomes[0]).contains("1 single-service grants (1 docker_state)"));
    }

    #[test]
    fn a_path_with_an_ampersand_is_quoted_so_the_policy_loads() {
        let doc = format!(
            "version: 1\npeer_uid: 1000\nbind:\n  allow:\n    - {}\n",
            q("/srv/Q &A")
        );
        assert!(
            hlctrl_priv::yaml_guard::find_anchor_or_alias(&doc).is_none(),
            "{doc}"
        );
        let policy = hlctrl_priv::policy::load::parse_policy(&doc).expect("the draft loads");
        assert!(
            format!("{:?}", policy.file().bind.allow).contains("/srv/Q &A"),
            "{:?}",
            policy.file().bind.allow
        );
    }

    #[test]
    fn comments_cannot_start_a_word_with_an_anchor_or_alias_character() {
        let c = comment("a path like *.sock, & more\nnext line");
        assert_eq!(c, "a path like \\*.sock, \\& more next line");
        let doc = format!("version: 1\npeer_uid: 1000\n# {c}\n");
        assert!(
            hlctrl_priv::yaml_guard::find_anchor_or_alias(&doc).is_none(),
            "{doc}"
        );
    }

    #[test]
    fn covering_classes_follow_kind_and_read_only() {
        use HostPathKind::*;
        assert_eq!(
            covering_class(Device, "/dev/dri/card0", false),
            Some(BindClass::Gpu)
        );
        assert_eq!(covering_class(VolumeBind, "/dev/dri", false), None);
        assert_eq!(
            covering_class(VolumeBind, "/proc", true),
            Some(BindClass::HostMetrics)
        );
        assert_eq!(covering_class(VolumeBind, "/proc", false), None);
        assert_eq!(covering_class(EnvFile, "/etc/os-release", true), None);
        assert_eq!(covering_class(Device, "/dev/sda", false), None);
        assert_eq!(covering_class(VolumeBind, "/proc/", true), None);
        assert!(bespoke("/dev/nvme0n1") && bespoke("/run/docker.sock"));
        assert!(!bespoke("/dev/dri") && !bespoke("/proc"));
    }

    #[test]
    fn slugs_and_names_are_valid_profile_names() {
        assert_eq!(slug("Proj/Svc.1"), "proj-svc-1");
        assert_eq!(slug("/"), "root");
        let mut used = BTreeSet::new();
        assert_eq!(unique_name("a", &mut used), "a");
        assert_eq!(unique_name("a", &mut used), "a-2");
        assert!(unique_name(&"x".repeat(100), &mut used).len() <= 64);
    }
}
