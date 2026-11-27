//! logs — read a container's or a node's logs, from the source the request
//! needs.
//!
//! Two sources:
//!
//! - **docker**: the helper op `docker.logs` (§11.9 of
//!   `docs/decisions/node-privileged-helper.md`), which streams the
//!   container's stdout and stderr back as streams 1 and 2 ([`logs_of`]). The
//!   container's current logs only; `tail` and a `since` in the helper's
//!   grammar ([`Since`]).
//! - **Loki** ([`crate::loki`]): container history and the nodes' host
//!   journals, with `until`, `grep`, `level`, `stream` and a day-unit `since`
//!   (`7d`).
//!
//! # Phases
//!
//! [`LogsPlan::parse`] validates every value of a [`LogsRequest`] and picks
//! the route before any node or Loki is asked. A [`LogsPlan::Container`] is
//! then resolved to one container ([`resolve_logs_container`], `docker.ps`
//! only) and read ([`read_container_logs`]); a [`LogsPlan::Host`] names its
//! inventory node ([`HostLogs::node`]) and is read by [`read_host_logs`]. The
//! phases are separate so a caller can authorize the resolved target before
//! anything is read; [`logs`] runs them all.
//!
//! # Routing
//!
//! - `unit` set: host logs of that unit on `node` (required; `service` must
//!   be absent). Neither `service` nor `unit`, but `node`: the node's whole
//!   journal. Host logs come from Loki only and take neither `level` nor
//!   `stream` (container labels).
//! - `service` set: container logs. `source=auto` reads Loki when the
//!   request has a Loki-only value (`until`, `grep`, `level`, `stream`, or a
//!   `since` only Loki's grammar accepts, [`LokiTime`]) and `docker.logs`
//!   when it has none. `source=docker` refuses a Loki-only value;
//!   `source=loki` always reads Loki.
//! - Loki needed but not configured: [`HlError::LokiUnavailable`].
//! - Loki's `limit` is `tail`; its window is `since..until`, `until`
//!   defaulting to now and `since` to [`crate::loki::DEFAULT_SINCE`] before
//!   it, also when `auto` chose Loki for a `grep` alone. The window is
//!   validated when the plan is made and placed at the time of the read: a
//!   duration (and the default `until`) counts back from the moment Loki is
//!   asked, so lines logged while the container was resolved are inside it.
//! - Alloy does not ship the logs of the containers in
//!   [`LOKI_UNCOLLECTED_CONTAINERS`] (matched against the resolved container
//!   name or its compose service name): on `auto` they are read from
//!   `docker.logs` when the request is expressible there, and refused naming
//!   the Loki-only value otherwise; `source=loki` queries Loki anyway.
//! - A Loki failure is returned as it is, never silently replaced by
//!   `docker.logs`: an unreachable Loki is [`HlError::Unreachable`].
//!   `source=docker` is the explicit way to read container logs while Loki
//!   is down.
//!
//! The container a Loki selector names is the one discovery resolved
//! ([`ServiceMatch::container`] on [`ServiceMatch::node`]), never the
//! caller's string; a host selector's node is the inventory's name.

use crate::caller::CallerRole;
use std::time::SystemTime;

use hlctrl_priv::proto::docker_ops::{ContainerRef, DockerLogs, LogTail, LogsParams, Since};
use hlctrl_priv::proto::role::Role;
use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::discovery::{NameMatch, resolve_container, which_with};
use crate::error::{HlError, Result};
use crate::inventory::Inventory;
use crate::loki::{Direction, Level, Loki, LokiArgs, LokiQuery, LokiTime, Selector, Stream, Unit};
use crate::ssh::SshRunner;
use crate::stream_lines::LineSink;
use crate::types::{LogsResult, LogsSource, ServiceMatch};

/// Containers whose logs Alloy does not ship to Loki: a container whose name
/// or compose service name is exactly one of these.
pub const LOKI_UNCOLLECTED_CONTAINERS: [&str; 2] = ["alloy", "loki"];

/// The most line text [`logs_of`] returns, in bytes. Lines past it are
/// dropped and `LogsResult::truncated` is set.
pub const DOCKER_LOGS_MAX_BYTES: usize = 8 * 1024 * 1024;

fn invalid(message: impl Into<String>) -> HlError {
    HlError::InvalidInput {
        message: message.into(),
    }
}

fn loki_unavailable(what: &str) -> HlError {
    HlError::LokiUnavailable {
        message: format!(
            "{what} needs Loki, and none is configured (set `{}.url` in {} in the state repo)",
            crate::loki::SECTION_KEY,
            crate::config::SERVER_CONFIG_FILE
        ),
    }
}

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

/// Which source a request asks for.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SourceArg {
    /// Loki when the request needs it, `docker.logs` otherwise.
    #[default]
    Auto,
    /// `docker.logs` only; a Loki-only value is refused.
    Docker,
    /// Loki only.
    Loki,
}

/// A logs request as the caller sent it, unvalidated: what
/// [`LogsPlan::parse`] checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct LogsRequest<'a> {
    /// A service, resolved as `homelab_which` does: container logs.
    pub service: Option<&'a str>,
    /// The node: a constraint for a service, the target of host logs.
    pub node: Option<&'a str>,
    /// A systemd unit: host logs of that unit on `node`.
    pub unit: Option<&'a str>,
    /// Lines to return; capped at `Config::log_tail_max`.
    pub tail: u32,
    pub since: Option<&'a str>,
    pub until: Option<&'a str>,
    pub grep: Option<&'a str>,
    pub level: Option<Level>,
    pub stream: Option<Stream>,
    pub source: SourceArg,
}

impl LogsRequest<'_> {
    /// The name of the first value only Loki can serve, if any.
    fn loki_only_arg(&self, since_needs_loki: bool) -> Option<&'static str> {
        [
            ("until", self.until.is_some()),
            ("grep", self.grep.is_some()),
            ("level", self.level.is_some()),
            ("stream", self.stream.is_some()),
            ("since", since_needs_loki),
        ]
        .into_iter()
        .find_map(|(name, set)| set.then_some(name))
    }
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

/// A validated request and its route.
#[derive(Debug, Clone)]
pub enum LogsPlan {
    /// A service's container logs.
    Container(ContainerLogs),
    /// A node's host journal, or one unit's.
    Host(HostLogs),
}

/// A container read: the service to resolve and how to read it.
#[derive(Debug, Clone)]
pub struct ContainerLogs {
    service: String,
    node: Option<String>,
    route: ContainerRoute,
}

#[derive(Debug, Clone)]
enum ContainerRoute {
    Docker(LogsQuery),
    Loki {
        parts: LokiParts,
        loki_only: Option<&'static str>,
        auto: bool,
    },
}

/// A host read: the inventory node and its query, validated at plan time
/// and placed at the time of the read ([`LokiQuery::at`]).
#[derive(Debug, Clone)]
pub struct HostLogs {
    node: String,
    unit: Option<Unit>,
    query: LokiQuery,
}

/// The Loki values of a container read, validated at plan time against a
/// probe selector and rendered again, at the time of the read, against the
/// resolved container.
#[derive(Debug, Clone)]
struct LokiParts {
    grep: Option<String>,
    level: Option<Level>,
    stream: Option<Stream>,
    since: Option<String>,
    until: Option<String>,
    limit: u32,
}

impl LokiParts {
    fn new(req: &LogsRequest<'_>) -> Self {
        Self {
            grep: req.grep.map(str::to_string),
            level: req.level,
            stream: req.stream,
            since: req.since.map(str::to_string),
            until: req.until.map(str::to_string),
            limit: req.tail,
        }
    }

    /// The query for `selector`, its window placed at `now`.
    fn query(&self, cfg: &Config, selector: &Selector, now: SystemTime) -> Result<LokiQuery> {
        LokiQuery::parse(
            cfg,
            selector,
            &LokiArgs {
                grep: self.grep.as_deref(),
                level: self.level,
                stream: self.stream,
                since: self.since.as_deref(),
                until: self.until.as_deref(),
                limit: self.limit,
                direction: Direction::Newest,
            },
            now,
        )
    }
}

impl LogsPlan {
    /// Validate `req` and choose its route, at the current time. `loki_enabled`
    /// is whether a Loki client is configured.
    ///
    /// # Errors
    ///
    /// Before anything is asked of a node or of Loki:
    /// [`HlError::InvalidInput`] for a refused value or combination,
    /// [`HlError::UnknownNode`] for a host read naming a node the inventory
    /// lacks, [`HlError::LokiUnavailable`] when the route needs Loki and
    /// `loki_enabled` is false.
    pub fn parse(
        cfg: &Config,
        inv: &Inventory,
        req: &LogsRequest<'_>,
        loki_enabled: bool,
    ) -> Result<Self> {
        Self::parse_at(cfg, inv, req, loki_enabled, SystemTime::now())
    }

    /// [`Self::parse`] at `now`: the Loki window is validated as placed at
    /// `now` (the read places it again at its own time).
    ///
    /// # Errors
    ///
    /// As [`Self::parse`].
    pub fn parse_at(
        cfg: &Config,
        inv: &Inventory,
        req: &LogsRequest<'_>,
        loki_enabled: bool,
        now: SystemTime,
    ) -> Result<Self> {
        match (req.service, req.unit, req.node) {
            (Some(_), Some(_), _) => Err(invalid(
                "name a service (container logs) or a unit (host logs), not both",
            )),
            (None, Some(_), None) => {
                Err(invalid("unit needs node: host logs are read from one node"))
            }
            (None, None, None) => Err(invalid(
                "name a service for container logs, or a node (and optionally a unit) for host \
                 logs",
            )),
            (Some(service), None, node) => {
                ContainerLogs::parse(cfg, service, node, req, loki_enabled, now)
                    .map(LogsPlan::Container)
            }
            (None, unit, Some(node)) => {
                HostLogs::parse(cfg, inv, node, unit, req, loki_enabled, now).map(LogsPlan::Host)
            }
        }
    }

    /// The source the plan reads (a container read on `auto` may still
    /// end on `docker.logs`, [`read_container_logs`]).
    pub fn source(&self) -> LogsSource {
        match self {
            LogsPlan::Container(c) => c.source(),
            LogsPlan::Host(_) => LogsSource::Loki,
        }
    }
}

impl ContainerLogs {
    fn parse(
        cfg: &Config,
        service: &str,
        node: Option<&str>,
        req: &LogsRequest<'_>,
        loki_enabled: bool,
        now: SystemTime,
    ) -> Result<Self> {
        // Which grammar `since` is in: docker's, Loki's only, or neither.
        let since_needs_loki = match req.since.map(|s| (s, Since::parse(s))) {
            None | Some((_, Ok(_))) => false,
            Some((s, Err(docker))) => match LokiTime::parse("since", s) {
                Ok(_) => true,
                Err(_) if req.source == SourceArg::Docker => {
                    return Err(invalid(docker.to_string()));
                }
                Err(loki) => return Err(loki),
            },
        };
        let loki_only = req.loki_only_arg(since_needs_loki);
        let docker = match loki_only {
            None => Some(LogsQuery::parse(cfg, req.tail, req.since)?),
            Some(_) => None,
        };

        let route = match (req.source, docker) {
            (SourceArg::Docker, Some(q)) => ContainerRoute::Docker(q),
            (SourceArg::Docker, None) => {
                let arg = loki_only.unwrap_or("since");
                return Err(invalid(format!(
                    "{arg} is served by Loki only; source=docker reads docker.logs, which takes \
                     tail and since (a Go duration, a unix timestamp or a date)"
                )));
            }
            (SourceArg::Auto, Some(q)) => ContainerRoute::Docker(q),
            (source, _) => {
                let parts = LokiParts::new(req);
                // Every Loki value, checked before anything is resolved; the
                // names and the window are checked again at the read.
                parts.query(
                    cfg,
                    &Selector::Container {
                        node: "probe".into(),
                        container: "probe".into(),
                    },
                    now,
                )?;
                if !loki_enabled {
                    return Err(loki_unavailable(loki_only.unwrap_or("source=loki")));
                }
                let auto = source == SourceArg::Auto;
                ContainerRoute::Loki {
                    parts,
                    loki_only,
                    auto,
                }
            }
        };
        Ok(Self {
            service: service.to_string(),
            node: node.map(str::to_string),
            route,
        })
    }

    /// The service to resolve ([`resolve_logs_container`]).
    pub fn service(&self) -> &str {
        &self.service
    }

    /// The node constraint for the resolution.
    pub fn node(&self) -> Option<&str> {
        self.node.as_deref()
    }

    /// The source the plan reads.
    pub fn source(&self) -> LogsSource {
        match self.route {
            ContainerRoute::Docker(_) => LogsSource::Docker,
            ContainerRoute::Loki { .. } => LogsSource::Loki,
        }
    }
}

impl HostLogs {
    fn parse(
        cfg: &Config,
        inv: &Inventory,
        node: &str,
        unit: Option<&str>,
        req: &LogsRequest<'_>,
        loki_enabled: bool,
        now: SystemTime,
    ) -> Result<Self> {
        if req.level.is_some() || req.stream.is_some() {
            return Err(invalid(
                "level and stream select container logs; a host journal has neither",
            ));
        }
        if req.source == SourceArg::Docker {
            return Err(invalid(
                "host logs (node or unit without service) are served by Loki only; \
                 source=docker reads a service's container logs",
            ));
        }
        let unit = unit.map(Unit::parse).transpose()?;
        let (name, entry) = inv
            .all_nodes()
            .find(|(name, _)| *name == node)
            .ok_or_else(|| HlError::UnknownNode {
                node: node.to_string(),
            })?;
        if !entry.enabled {
            return Err(invalid(format!(
                "node {node:?} is disabled in the inventory"
            )));
        }
        let selector = Selector::Host {
            node: name.to_string(),
            unit: unit.clone(),
        };
        let query = LokiParts::new(req).query(cfg, &selector, now)?;
        if !loki_enabled {
            return Err(loki_unavailable("host logs"));
        }
        Ok(Self {
            node: name.to_string(),
            unit,
            query,
        })
    }

    /// The inventory node the read targets.
    pub fn node(&self) -> &str {
        &self.node
    }

    /// The unit, when the read names one (else the whole journal).
    pub fn unit(&self) -> Option<&Unit> {
        self.unit.as_ref()
    }
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

/// Run every phase: plan, resolve (container reads), read.
///
/// # Errors
///
/// [`LogsPlan::parse`]'s, then [`resolve_logs_container`]'s, then
/// [`read_container_logs`]' or [`read_host_logs`]'.
pub async fn logs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    loki: Option<&Loki>,
    req: &LogsRequest<'_>,
) -> Result<LogsResult> {
    match LogsPlan::parse(cfg, inv, req, loki.is_some())? {
        LogsPlan::Container(plan) => {
            let m = resolve_logs_container(
                runner,
                inv,
                cfg,
                plan.service(),
                plan.node(),
                NameMatch::Fuzzy,
            )
            .await?;
            read_container_logs(runner, inv, cfg, caller, loki, m, &plan).await
        }
        LogsPlan::Host(plan) => read_host_logs(runner, inv, cfg, caller, loki, &plan).await,
    }
}

/// Read the logs of the container `m` ([`resolve_logs_container`]) as
/// `plan` routes them.
///
/// # Errors
///
/// [`logs_of`]'s on the docker route. On the Loki route:
/// [`HlError::LokiUnavailable`] when `loki` is `None`;
/// [`HlError::InvalidInput`] on `auto` for a container Loki does not collect
/// ([`LOKI_UNCOLLECTED_CONTAINERS`]) with a Loki-only value; Loki's errors
/// ([`Loki::query`]); [`HlError::InvalidInput`] when the window, placed at
/// the time of the read, breaks a window rule.
pub async fn read_container_logs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    loki: Option<&Loki>,
    m: ServiceMatch,
    plan: &ContainerLogs,
) -> Result<LogsResult> {
    read_container_logs_at(runner, inv, cfg, caller, loki, m, plan, SystemTime::now()).await
}

/// [`read_container_logs`] with the Loki window placed at `now`.
#[allow(
    clippy::too_many_arguments,
    reason = "the caller's role is one of the call's own inputs, beside the rest"
)]
async fn read_container_logs_at(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    loki: Option<&Loki>,
    m: ServiceMatch,
    plan: &ContainerLogs,
    now: SystemTime,
) -> Result<LogsResult> {
    let (parts, loki_only, auto) = match &plan.route {
        ContainerRoute::Docker(q) => return logs_of(runner, inv, cfg, caller, m, q.clone()).await,
        ContainerRoute::Loki {
            parts,
            loki_only,
            auto,
        } => (parts, *loki_only, *auto),
    };
    let uncollected = LOKI_UNCOLLECTED_CONTAINERS
        .iter()
        .any(|c| *c == m.container || *c == m.service);
    if auto && uncollected {
        return Err(invalid(format!(
            "Loki does not collect the logs of container {:?}, and docker.logs cannot \
                 apply {}; pass source=loki to query Loki anyway",
            m.container,
            loki_only.unwrap_or("this request")
        )));
    }
    let Some(loki) = loki else {
        return Err(loki_unavailable(loki_only.unwrap_or("source=loki")));
    };
    let query = parts.query(
        cfg,
        &Selector::Container {
            node: m.node.clone(),
            container: m.container.clone(),
        },
        now,
    )?;
    let out = loki.query(&query).await?;
    // Loki history never passed through a helper op: the node scrubs it
    // with the container's set (its project's, and what it gets from beyond
    // it) before a line is returned, and only then is `grep` matched.
    let project = hlctrl_priv::proto::types::ProjectName::parse(&m.project).ok();
    let container = ContainerRef::parse(&m.container).ok();
    let scrubbed = scrub_lines(
        runner,
        inv,
        cfg,
        &m.node,
        project,
        container,
        caller.role_for_label(&m.project),
        out,
    )
    .await?;
    let (out, scrub) = filter_scrubbed(&query, scrubbed);
    Ok(LogsResult {
        service: Some(m.service),
        node: m.node,
        unit: None,
        source: LogsSource::Loki,
        lines: out.lines,
        timestamps: out.timestamps,
        truncated: out.truncated,
        redactions: scrub.redactions,
        scrub_incomplete: scrub.incomplete,
    })
}

/// Read a node's host journal, or one unit's, from Loki. A Loki failure is the error.
///
/// The journal belongs to no project, so the node scrubs it with the
/// node-wide set, which its helper builds only for the admin role. The
/// scrub is the server's own step on lines the caller was already authorized
/// to read (the ingress authorizes `logs.host_read` on the node before this
/// runs, and the CLI is the admin), so it is sent as [`Role::Admin`] for every
/// caller, a grant included; `caller` decides only what is returned.
///
/// Residual exposure of a grant: the journal can hold text the grant's own
/// processes wrote, so the grant can learn whether such text equals a value
/// some project on the node holds in `secrets/` (it comes back `<redacted>`,
/// or does not). A grant gets nothing from an incomplete scrub: the node-wide
/// set is built leniently, and when the node says `scrub_incomplete` a value
/// may remain in clear, so a grant's read is `scrub_unavailable` then. An
/// operator or the CLI gets the lines with `scrub_incomplete: true`.
///
/// # Errors
///
/// [`HlError::LokiUnavailable`] when `loki` is `None`; Loki's errors
/// ([`Loki::query`]); [`HlError::ScrubUnavailable`] when the node cannot scrub
/// the lines, or, for a grant, scrubbed them with an incomplete set;
/// [`HlError::InvalidInput`] when the window, placed at the time of the read,
/// breaks a window rule.
pub async fn read_host_logs(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    loki: Option<&Loki>,
    plan: &HostLogs,
) -> Result<LogsResult> {
    read_host_logs_at(runner, inv, cfg, caller, loki, plan, SystemTime::now()).await
}

/// [`read_host_logs`] with the window placed at `now`.
#[allow(
    clippy::too_many_arguments,
    reason = "the caller's role is one of the call's own inputs, beside the rest"
)]
async fn read_host_logs_at(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    loki: Option<&Loki>,
    plan: &HostLogs,
    now: SystemTime,
) -> Result<LogsResult> {
    let loki = loki.ok_or_else(|| loki_unavailable("host logs"))?;
    let query = plan.query.at(now)?;
    let out = loki.query(&query).await?;
    // The node-wide set is the admin's, so the server asks as itself (see
    // above); `caller` only decides whether an incomplete scrub is served.
    let scrubbed = scrub_lines(runner, inv, cfg, &plan.node, None, None, Role::Admin, out).await?;
    if matches!(caller, CallerRole::Tenant(_)) && scrubbed.1.incomplete {
        return Err(HlError::ScrubUnavailable {
            node: plan.node.clone(),
            message: "the Loki lines could not be scrubbed of the node's secret values, so none \
                      are returned"
                .into(),
            source: Box::new(HlError::denied(
                "the node-wide secret set is incomplete (a project's secrets could not be \
                 read on the node), so a value may remain in the journal lines and none are \
                 returned to a grant; the owner has to fix the unreadable secrets entry",
            )),
        });
    }
    let (out, scrub) = filter_scrubbed(&query, scrubbed);
    Ok(LogsResult {
        service: None,
        node: plan.node.clone(),
        unit: plan.unit.as_ref().map(|u| u.as_str().to_string()),
        source: LogsSource::Loki,
        lines: out.lines,
        timestamps: out.timestamps,
        truncated: out.truncated,
        redactions: scrub.redactions,
        scrub_incomplete: scrub.incomplete,
    })
}

// ---------------------------------------------------------------------------
// secret.scrub
// ---------------------------------------------------------------------------

/// What the node's scrub said of a batch of Loki lines.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ScrubReport {
    /// How many values were replaced.
    pub redactions: u32,
    /// Some batch was scrubbed with an incomplete set (`scrub_incomplete`).
    pub incomplete: bool,
}

/// `scrubbed` with the query's `grep` applied to the scrubbed lines and cut
/// to its `limit` ([`crate::loki::LokiLines::grep`]); unchanged without one.
fn filter_scrubbed(
    query: &LokiQuery,
    (lines, report): (crate::loki::LokiLines, ScrubReport),
) -> (crate::loki::LokiLines, ScrubReport) {
    match query.grep() {
        Some(g) => (lines.grep(g, query.limit(), query.direction()), report),
        None => (lines, report),
    }
}

/// `out`'s lines scrubbed by `node`'s helper (`secret.scrub`) with the set
/// of `container` (when named), of `project`, or the node-wide one; and
/// what the scrub said. Sent in batches within the op's bounds. No line is
/// returned unless every batch was scrubbed.
///
/// # Errors
///
/// [`HlError::ScrubUnavailable`], the cause kept as its source: the node is
/// not in the inventory, the helper call failed, or a line is past the op's
/// byte bound alone.
#[allow(
    clippy::too_many_arguments,
    reason = "the scrub's scope (node, project, container, role) is the call's own input"
)]
pub(crate) async fn scrub_lines(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
    project: Option<hlctrl_priv::proto::types::ProjectName>,
    container: Option<ContainerRef>,
    role: hlctrl_priv::proto::role::Role,
    out: crate::loki::LokiLines,
) -> Result<(crate::loki::LokiLines, ScrubReport)> {
    let crate::loki::LokiLines {
        lines,
        timestamps,
        truncated,
    } = out;
    let (lines, report) =
        scrub_text_lines(runner, inv, cfg, node, project, container, role, lines).await?;
    Ok((
        crate::loki::LokiLines {
            lines,
            timestamps,
            truncated,
        },
        report,
    ))
}

/// [`scrub_lines`] on bare lines.
#[allow(
    clippy::too_many_arguments,
    reason = "the scrub's scope (node, project, container, role) is the call's own input"
)]
async fn scrub_text_lines(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    node: &str,
    project: Option<hlctrl_priv::proto::types::ProjectName>,
    container: Option<ContainerRef>,
    role: hlctrl_priv::proto::role::Role,
    lines: Vec<String>,
) -> Result<(Vec<String>, ScrubReport)> {
    use hlctrl_priv::proto::fs_ops::{
        SECRET_SCRUB_BYTES_MAX, SECRET_SCRUB_LINES_MAX, SecretScrub, SecretScrubParams,
    };
    if lines.is_empty() {
        return Ok((lines, ScrubReport::default()));
    }
    let unavailable = |source: HlError| HlError::ScrubUnavailable {
        node: node.to_string(),
        message: "the Loki lines could not be scrubbed of the node's secret values, so none \
                  are returned"
            .into(),
        source: Box::new(source),
    };
    let entry = inv.get(node).ok_or_else(|| {
        unavailable(HlError::NotFound {
            data: Default::default(),
            message: format!("node '{node}' not found in inventory"),
        })
    })?;
    let client = runner.priv_client(&entry.ssh_host, &cfg.deploy_user);
    let mut out = Vec::with_capacity(lines.len());
    let mut report = ScrubReport::default();
    let mut batch: Vec<String> = Vec::new();
    let mut bytes = 0usize;
    let mut rest = lines.into_iter().peekable();
    while rest.peek().is_some() || !batch.is_empty() {
        let full = rest.peek().is_none_or(|l| {
            batch.len() >= SECRET_SCRUB_LINES_MAX
                || (!batch.is_empty() && bytes + l.len() > SECRET_SCRUB_BYTES_MAX)
        });
        if !full {
            if let Some(l) = rest.next() {
                bytes += l.len();
                batch.push(l);
            }
            continue;
        }
        let r = client
            .call::<SecretScrub>(&SecretScrubParams {
                project: project.clone(),
                container: container.clone(),
                lines: std::mem::take(&mut batch),
                role: role.clone(),
            })
            .await
            .map_err(unavailable)?;
        out.extend(r.lines);
        report.redactions = report.redactions.saturating_add(r.redactions);
        report.incomplete |= r.scrub_incomplete;
        bytes = 0;
    }
    Ok((out, report))
}

// ---------------------------------------------------------------------------
// docker.logs
// ---------------------------------------------------------------------------

/// The caller's `tail` and `since`, validated: what [`logs_of`] asks for.
#[derive(Debug, Clone)]
pub struct LogsQuery {
    tail: LogTail,
    since: Option<Since>,
}

impl LogsQuery {
    /// `since` in the helper's grammar; `tail` capped at `cfg.log_tail_max`
    /// (and at the helper's own bound).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a `since` outside that grammar.
    pub fn parse(cfg: &Config, tail: u32, since: Option<&str>) -> Result<Self> {
        let since = since
            .map(Since::parse)
            .transpose()
            .map_err(|e| invalid(e.to_string()))?;
        let tail = LogTail::parse(tail.clamp(1, cfg.log_tail_max.max(1)))
            .map_err(|e| invalid(e.to_string()))?;
        Ok(Self { tail, since })
    }
}

/// Resolve `service` to the one container whose logs [`logs_of`] reads (and
/// which `inspect::inspect_of` reads).
///
/// Logs are per container, not per project, so a multi-service project must
/// not collapse to an arbitrary member — [`resolve_container`] prefers the
/// service sharing the queried name and otherwise reports the choice as
/// ambiguous. Read-only: only `docker.ps` is asked.
pub async fn resolve_logs_container(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    mode: NameMatch,
) -> Result<ServiceMatch> {
    let w = which_with(runner, inv, cfg, service, node, mode).await?;
    resolve_container(w.matches, node, service)
}

/// Read the logs of the container `m` (from [`resolve_logs_container`])
/// through the helper's `docker.logs`.
///
/// Both of the container's streams are returned, as `docker logs … 2>&1`
/// did: each line whole, in the order the helper read it. A line split across
/// chunks, or interleaved with the other stream, is never spliced.
///
/// # Errors
///
/// [`HlError::NotFound`] when `m`'s node is missing from the inventory; the
/// helper call's error, or `Unreachable`.
pub async fn logs_of(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    m: ServiceMatch,
    query: LogsQuery,
) -> Result<LogsResult> {
    let entry = inv.get(&m.node).ok_or_else(|| HlError::NotFound {
        data: Default::default(),
        message: format!("node '{}' not found in inventory", m.node),
    })?;
    let container = ContainerRef::parse(&m.container).map_err(|e| invalid(e.to_string()))?;

    let params = LogsParams {
        container,
        tail: query.tail,
        since: query.since,
        follow: false,
        role: caller.role_for_label(&m.project),
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut sink = LineSink::new(tx).with_total_budget(DOCKER_LOGS_MAX_BYTES);
    let read = runner
        .priv_client(&entry.ssh_host, &cfg.deploy_user)
        .call_streaming::<DockerLogs>(&params, None, &mut sink)
        .await?;
    sink.finish();
    let truncated = sink.truncated();
    drop(sink);
    let mut lines = Vec::new();
    while let Ok(l) = rx.try_recv() {
        lines.push(l.line);
    }

    Ok(LogsResult {
        service: Some(m.service),
        node: m.node,
        unit: None,
        source: LogsSource::Docker,
        lines,
        timestamps: Vec::new(),
        // Cut short by the helper (its time limit or its output cap) or by
        // this sink (its line cap or its total budget).
        truncated: truncated || read.truncated || read.timed_out,
        redactions: read.redactions,
        scrub_incomplete: read.scrub_incomplete,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Inventory;
    use crate::priv_client::testing::FakeHelper;
    use crate::test_nodes::Nodes;
    use hlctrl_priv::proto::docker_ops::{ContainerRow, DockerPs, PsFilter};
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::stream::{STREAM_ERR, STREAM_OUT};

    const INV_ONE_NODE: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        enabled: true
"#;

    const INV_TWO_NODES: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        enabled: true
    nodeB:
        ssh_host: nodeb.host
        ssh_user: bob
        docker_root: /srv/docker
        enabled: true
"#;

    /// [`logs`] on `auto` with no Loki configured: the `docker.logs` route.
    async fn docker_logs(
        runner: &dyn SshRunner,
        inv: &Inventory,
        cfg: &Config,
        service: &str,
        node: Option<&str>,
        tail: u32,
        since: Option<&str>,
    ) -> Result<LogsResult> {
        logs(
            runner,
            inv,
            cfg,
            crate::caller::CallerRole::Admin,
            None,
            &LogsRequest {
                service: Some(service),
                node,
                tail,
                since,
                ..LogsRequest::default()
            },
        )
        .await
    }

    fn inv(yaml: &str) -> Inventory {
        Inventory::from_str(yaml).expect("fixture must parse")
    }

    fn test_cfg() -> Config {
        Config::with_state_root("/data/homelab-state")
    }

    fn row(name: &str, project: &str, service: &str) -> ContainerRow {
        ContainerRow {
            id: "0".repeat(64),
            name: name.to_string(),
            state: "running".into(),
            status: "Up 1 day".into(),
            image: "img:latest".into(),
            project: Some(project.into()),
            service: Some(service.into()),
            working_dir: Some(format!("/data/docker/{project}")),
            config_files: None,
            ports: vec![],
        }
    }

    /// A helper listing `rows` for the project filter `project`, and
    /// answering `docker.logs` with `chunks` on streams 1/2.
    /// The value [`with_scrub`]'s fake `secret.scrub` treats as secret.
    const FAKE_SECRET: &str = "hunter22";

    /// Answer `secret.scrub` as the helper would for a set holding
    /// [`FAKE_SECRET`].
    fn with_scrub(h: &FakeHelper) {
        use hlctrl_priv::proto::fs_ops::{SecretScrub, SecretScrubResult};
        h.on::<SecretScrub, _>(|p| {
            let redactions = p
                .lines
                .iter()
                .map(|l| l.matches(FAKE_SECRET).count())
                .sum::<usize>();
            Ok(SecretScrubResult {
                lines: p
                    .lines
                    .iter()
                    .map(|l| l.replace(FAKE_SECRET, "<redacted>"))
                    .collect(),
                redactions: u32::try_from(redactions).unwrap(),
                scrub_incomplete: false,
            })
        });
    }

    /// `nodea.host` up, answering `secret.scrub` only.
    fn scrubbing_runner() -> Nodes {
        let h = FakeHelper::new();
        with_scrub(&h);
        Nodes::new().up("nodea.host", h)
    }

    /// Loki lines are scrubbed by the container's node with its project's
    /// set before they are returned, and the count is reported.
    #[tokio::test]
    async fn loki_container_lines_are_scrubbed_by_the_node() {
        let fake = FakeLoki::start().await;
        fake.push(
            &[("container", "traefik")],
            &[
                (now_ns() - 6_000_000_000, "login hunter22 ok"),
                (now_ns() - 5_000_000_000, "plain"),
            ],
        );
        let loki = fake.loki();
        let h = traefik_helper();
        let runner = Nodes::new().up("nodea.host", h.clone());
        let mut req = svc("traefik");
        req.grep = Some("o");
        let out = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &req,
        )
        .await
        .unwrap();
        assert_eq!(out.source, LogsSource::Loki);
        assert!(
            out.lines.iter().all(|l| !l.contains(FAKE_SECRET)),
            "{:?}",
            out.lines
        );
        assert!(
            out.lines.contains(&"login <redacted> ok".to_string()),
            "{:?}",
            out.lines
        );
        assert_eq!(out.redactions, 1);
        let scrub = &h.calls_of(Method::SecretScrub)[0];
        assert_eq!(scrub.params["project"], "traefik");
        assert_eq!(scrub.params["container"], "traefik");
    }

    /// MED-S2: `grep` is matched on the scrubbed lines, never by Loki on the
    /// raw ones, so a guess at a scrubbed value matches nothing, whatever
    /// the guess; the substring the caller sees still matches. `tail` cuts
    /// the matches, and the node's `scrub_incomplete` is passed on.
    #[tokio::test]
    async fn grep_cannot_probe_a_scrubbed_value() {
        let fake = FakeLoki::start().await;
        fake.push(
            &[("container", "traefik")],
            &[
                (now_ns() - 6_000_000_000, "password=hunter22"),
                (now_ns() - 5_000_000_000, "password=<other> 1"),
                (now_ns() - 4_000_000_000, "password=<other> 2"),
            ],
        );
        let loki = fake.loki();
        let h = traefik_helper();
        let runner = Nodes::new().up("nodea.host", h.clone());
        let read = |grep: &'static str, tail: u32| {
            let mut req = svc("traefik");
            req.grep = Some(grep);
            req.tail = tail;
            let (runner, loki) = (&runner, &loki);
            async move {
                logs(
                    runner,
                    &inv(INV_ONE_NODE),
                    &test_cfg(),
                    crate::caller::CallerRole::Admin,
                    Some(loki),
                    &req,
                )
                .await
                .unwrap()
            }
        };
        for guess in ["password=h", "password=hu", "hunter22", "=hunter2"] {
            let out = read(guess, 10).await;
            assert!(out.lines.is_empty(), "{guess}: {:?}", out.lines);
        }
        let out = read("password=<redacted>", 10).await;
        assert_eq!(out.lines, ["password=<redacted>"]);
        let out = read("<other>", 1).await;
        assert_eq!(out.lines, ["password=<other> 2"]);
        assert!(out.truncated);
        assert!(!out.scrub_incomplete);
        for r in fake.requests() {
            assert!(!r.params["query"].contains("|="), "{:?}", r.params);
            assert!(!r.params["query"].contains("password"), "{:?}", r.params);
        }
    }

    /// A failed scrub returns no line: `scrub_unavailable`, the cause kept.
    #[tokio::test]
    async fn a_failed_scrub_returns_no_loki_lines() {
        let fake = FakeLoki::start().await;
        fake.push(
            &[("unit", "docker.service")],
            &[(now_ns() - 5_000_000_000, "hunter22 in the journal")],
        );
        let loki = fake.loki();
        // A helper with no `secret.scrub` handler, and one refusing it.
        let refusing = FakeHelper::new();
        refusing.on::<hlctrl_priv::proto::fs_ops::SecretScrub, _>(|_| {
            Err(hlctrl_priv::proto::error::HelperError::new(
                hlctrl_priv::proto::error::ErrorKind::Denied,
                "tenant",
            )
            .with("rule", "tenant_scope"))
        });
        for h in [FakeHelper::new(), refusing] {
            let runner = Nodes::new().up("nodea.host", h);
            let err = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                Some(&loki),
                &host("nodeA", Some("docker")),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, HlError::ScrubUnavailable { node, .. } if node == "nodeA"),
                "{err:?}"
            );
            let body = crate::error::envelope(&err);
            assert_eq!(body["error"], "scrub_unavailable", "{body}");
            assert!(!body.to_string().contains(FAKE_SECRET), "{body}");
        }
        // A node that is down: the same, with `unreachable` as the cause.
        let runner = Nodes::new().down("nodea.host", "connection refused", "refused");
        let err = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &host("nodeA", Some("docker")),
        )
        .await
        .unwrap_err();
        let HlError::ScrubUnavailable { source, .. } = &err else {
            panic!("{err:?}");
        };
        assert!(
            matches!(**source, HlError::Unreachable { .. }),
            "{source:?}"
        );
    }

    fn helper(
        project: &'static str,
        rows: Vec<ContainerRow>,
        chunks: Vec<(u8, &'static [u8])>,
    ) -> FakeHelper {
        let h = FakeHelper::new();
        with_scrub(&h);
        h.on::<DockerPs, _>(move |p| {
            Ok(match &p.filter {
                PsFilter::Project(n) if n.as_str() == project => rows.clone(),
                _ => vec![],
            })
        });
        h.on_ctx::<DockerLogs, _>(move |ctx, _p| {
            for (s, b) in &chunks {
                ctx.write_output(*s, b)?;
            }
            Ok(Default::default())
        });
        h
    }

    /// A read the helper cut short (its output cap or its time limit) is
    /// reported `truncated`; a complete one is not.
    #[tokio::test]
    async fn a_read_the_helper_cut_short_is_truncated() {
        use hlctrl_priv::proto::docker_ops::LogsResult;
        for (cut, want) in [
            (LogsResult::default(), false),
            (
                LogsResult {
                    truncated: true,
                    ..LogsResult::default()
                },
                true,
            ),
            (
                LogsResult {
                    timed_out: true,
                    ..LogsResult::default()
                },
                true,
            ),
        ] {
            let h = helper(
                "jellyfin",
                vec![row("jellyfin", "jellyfin", "jellyfin")],
                vec![],
            );
            h.on_ctx::<DockerLogs, _>(move |ctx, _p| {
                ctx.write_output(STREAM_OUT, b"line\n")?;
                Ok(cut)
            });
            let runner = Nodes::new().up("nodea.host", h);
            let result = docker_logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                "jellyfin",
                None,
                100,
                None,
            )
            .await
            .expect("logs must succeed");
            assert_eq!(result.lines, ["line"]);
            assert_eq!(result.truncated, want, "{cut:?}");
        }
    }

    #[tokio::test]
    async fn returns_both_streams_as_whole_lines() {
        let h = helper(
            "jellyfin",
            vec![row("jellyfin", "jellyfin", "jellyfin")],
            vec![
                (
                    STREAM_OUT,
                    b"2026-06-06T00:00:01Z line one\n2026-06-06T00:00:02Z li",
                ),
                (STREAM_ERR, b"an error\n"),
                (STREAM_OUT, b"ne two\nline three"),
            ],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let result = docker_logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "jellyfin",
            None,
            100,
            None,
        )
        .await
        .expect("logs must succeed");

        assert_eq!(result.service.as_deref(), Some("jellyfin"));
        assert_eq!(result.source, LogsSource::Docker);
        assert_eq!(result.node, "nodeA");
        assert_eq!(
            result.lines,
            [
                "2026-06-06T00:00:01Z line one",
                "an error",
                "2026-06-06T00:00:02Z line two",
                "line three"
            ]
        );
        let call = &h.calls_of(Method::DockerLogs)[0];
        assert_eq!(call.params["container"], "jellyfin");
        assert_eq!(call.params["tail"], 100);
        assert_eq!(call.params["follow"], false);
        assert!(call.params.get("since").is_none());
    }

    /// More line text than `DOCKER_LOGS_MAX_BYTES` is not all collected, and
    /// the result says so.
    #[tokio::test]
    async fn docker_logs_are_bounded_and_flagged_truncated() {
        let line: &'static [u8] = Box::leak(vec![b'y'; 1023].into_boxed_slice());
        let block: &'static [u8] = Box::leak(
            line.iter()
                .copied()
                .chain(std::iter::once(b'\n'))
                .cycle()
                .take(1024 * 64)
                .collect::<Vec<u8>>()
                .into_boxed_slice(),
        );
        let chunks = vec![(STREAM_OUT, block); (DOCKER_LOGS_MAX_BYTES / block.len()) + 8];
        let h = helper("svc", vec![row("svc", "svc", "svc")], chunks);
        let runner = Nodes::new().up("nodea.host", h);
        let result = docker_logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "svc",
            None,
            100,
            None,
        )
        .await
        .unwrap();
        assert!(result.truncated);
        let held: usize = result.lines.iter().map(String::len).sum();
        assert!(held <= DOCKER_LOGS_MAX_BYTES, "{held}");
        assert!(!result.lines.is_empty());
    }

    #[tokio::test]
    async fn tail_capped_at_log_tail_max() {
        let h = helper("svc", vec![row("svc", "svc", "svc")], vec![]);
        let runner = Nodes::new().up("nodea.host", h.clone());
        let cfg = test_cfg();
        assert_eq!(cfg.log_tail_max, 500);
        docker_logs(&runner, &inv(INV_ONE_NODE), &cfg, "svc", None, 10_000, None)
            .await
            .unwrap();
        assert_eq!(h.calls_of(Method::DockerLogs)[0].params["tail"], 500);
    }

    #[tokio::test]
    async fn since_is_passed_through() {
        let h = helper(
            "traefik",
            vec![row("traefik", "traefik", "traefik")],
            vec![],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        docker_logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "traefik",
            None,
            100,
            Some("10m"),
        )
        .await
        .unwrap();
        assert_eq!(h.calls_of(Method::DockerLogs)[0].params["since"], "10m");
    }

    /// A `since` that is neither an age nor a timestamp is refused before
    /// any node is asked.
    #[tokio::test]
    async fn an_invalid_since_is_refused_before_any_call() {
        let h = helper(
            "traefik",
            vec![row("traefik", "traefik", "traefik")],
            vec![],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let err = docker_logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "traefik",
            None,
            100,
            Some("10m;x"),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        assert!(h.calls().is_empty());
    }

    /// On `source=docker` the grammar is the helper's (`Since`): Go
    /// durations, unix timestamps and dates are sent; a day unit is refused
    /// before any node is asked.
    #[tokio::test]
    async fn since_follows_the_helpers_grammar() {
        for (since, ok) in [
            ("1h30m", true),
            ("1.5h", true),
            ("1700000000", true),
            ("2026-10-06", true),
            ("2026-10-06T12:00:00Z", true),
            ("7d", false),
            ("-10m", false),
        ] {
            let h = helper(
                "traefik",
                vec![row("traefik", "traefik", "traefik")],
                vec![],
            );
            let runner = Nodes::new().up("nodea.host", h.clone());
            let r = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                None,
                &LogsRequest {
                    service: Some("traefik"),
                    tail: 100,
                    since: Some(since),
                    source: SourceArg::Docker,
                    ..LogsRequest::default()
                },
            )
            .await;
            if ok {
                assert!(r.is_ok(), "{since}: {r:?}");
            } else {
                assert!(
                    matches!(r, Err(HlError::InvalidInput { .. })),
                    "{since}: {r:?}"
                );
                assert!(h.calls_of(Method::DockerLogs).is_empty(), "{since}");
            }
        }
    }

    #[tokio::test]
    async fn ambiguous_service_returns_err() {
        let mk = || helper("myapp", vec![row("myapp", "myapp", "myapp")], vec![]);
        let runner = Nodes::new().up("nodea.host", mk()).up("nodeb.host", mk());
        let result = docker_logs(
            &runner,
            &inv(INV_TWO_NODES),
            &test_cfg(),
            "myapp",
            None,
            100,
            None,
        )
        .await;
        assert!(
            matches!(result, Err(HlError::Ambiguous { .. })),
            "{result:?}"
        );
    }

    /// A multi-service project picks the container whose service name
    /// matches the query, not an arbitrary one.
    #[tokio::test]
    async fn multi_service_project_picks_matching_service() {
        let h = helper(
            "myapp",
            vec![
                row("myapp", "myapp", "myapp"),
                row("myapp-worker", "myapp", "worker"),
            ],
            vec![(STREAM_OUT, b"a log line\n")],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let result = docker_logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "myapp",
            None,
            100,
            None,
        )
        .await
        .unwrap();
        assert_eq!(result.service.as_deref(), Some("myapp"));
        assert_eq!(
            h.calls_of(Method::DockerLogs)[0].params["container"],
            "myapp"
        );
    }

    /// Resolution asks only `docker.ps`; the logs are read by the second step
    /// alone, so a caller can refuse the resolved container in between.
    #[tokio::test]
    async fn resolution_reads_no_logs() {
        let h = helper(
            "jellyfin",
            vec![row("jellyfin", "jellyfin", "jellyfin")],
            vec![(STREAM_OUT, b"x\n")],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let (inv, cfg) = (inv(INV_ONE_NODE), test_cfg());
        let query = LogsQuery::parse(&cfg, 10, None).unwrap();
        let m = resolve_logs_container(&runner, &inv, &cfg, "jellyfin", None, NameMatch::Exact)
            .await
            .unwrap();
        assert_eq!(
            (m.node.as_str(), m.container.as_str()),
            ("nodeA", "jellyfin")
        );
        assert!(h.calls_of(Method::DockerLogs).is_empty());
        let out = logs_of(
            &runner,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            m,
            query,
        )
        .await
        .unwrap();
        assert_eq!(out.lines, ["x"]);
        assert_eq!(h.calls_of(Method::DockerLogs).len(), 1);
    }

    #[tokio::test]
    async fn an_unreachable_node_is_unreachable() {
        let runner = Nodes::new().down("nodea.host", "refused", "cause");
        let err = docker_logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            "svc",
            None,
            10,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, HlError::Unreachable { .. }), "{err:?}");
    }

    // -----------------------------------------------------------------------
    // Routing: docker.logs or Loki
    // -----------------------------------------------------------------------

    use crate::loki::fake::{FakeLoki, client, refused_base};
    use std::time::UNIX_EPOCH;

    const INV_WITH_DISABLED: &str = r#"
nodes:
    nodeA:
        ssh_host: nodea.host
        ssh_user: alice
        docker_root: /data/docker
        enabled: true
    nodeC:
        ssh_host: nodec.host
        ssh_user: carol
        docker_root: /data/docker
        enabled: false
"#;

    fn now_ns() -> i128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as i128
    }

    /// A container request for `service` with `tail` 100.
    fn svc(service: &str) -> LogsRequest<'_> {
        LogsRequest {
            service: Some(service),
            tail: 100,
            ..LogsRequest::default()
        }
    }

    /// A host request for `node` (and `unit`).
    fn host<'a>(node: &'a str, unit: Option<&'a str>) -> LogsRequest<'a> {
        LogsRequest {
            node: Some(node),
            unit,
            tail: 100,
            ..LogsRequest::default()
        }
    }

    fn traefik_helper() -> FakeHelper {
        helper(
            "traefik",
            vec![row("traefik", "traefik", "traefik")],
            vec![(STREAM_OUT, b"from docker\n")],
        )
    }

    /// Every container-route combination on `auto`, `docker` and `loki`,
    /// with Loki configured: which backend was asked, and how often.
    #[tokio::test]
    async fn the_container_route_follows_the_arguments() {
        type Edit = fn(&mut LogsRequest<'static>);
        let cases: [(&str, Edit, LogsSource); 12] = [
            ("plain", |_| {}, LogsSource::Docker),
            (
                "docker since",
                |r| r.since = Some("10m"),
                LogsSource::Docker,
            ),
            (
                "date since",
                |r| r.since = Some("2026-10-06"),
                LogsSource::Docker,
            ),
            ("day since", |r| r.since = Some("7d"), LogsSource::Loki),
            ("day+h since", |r| r.since = Some("1d12h"), LogsSource::Loki),
            ("until", |r| r.until = Some("1m"), LogsSource::Loki),
            ("grep", |r| r.grep = Some("loki"), LogsSource::Loki),
            ("level", |r| r.level = Some(Level::Error), LogsSource::Loki),
            (
                "stream",
                |r| r.stream = Some(Stream::Stderr),
                LogsSource::Loki,
            ),
            (
                "source=loki",
                |r| r.source = SourceArg::Loki,
                LogsSource::Loki,
            ),
            (
                "source=loki since",
                |r| {
                    r.source = SourceArg::Loki;
                    r.since = Some("10m");
                },
                LogsSource::Loki,
            ),
            (
                "source=docker since",
                |r| {
                    r.source = SourceArg::Docker;
                    r.since = Some("10m");
                },
                LogsSource::Docker,
            ),
        ];
        for (name, edit, want) in cases {
            let fake = FakeLoki::start().await;
            fake.push(
                &[("container", "traefik")],
                &[(now_ns() - 300_000_000_000, "from loki")],
            );
            let loki = fake.loki();
            let h = traefik_helper();
            let runner = Nodes::new().up("nodea.host", h.clone());
            let mut req = svc("traefik");
            edit(&mut req);
            let out = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                Some(&loki),
                &req,
            )
            .await
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(out.source, want, "{name}");
            let (docker, loki_reqs) = (h.calls_of(Method::DockerLogs).len(), fake.requests().len());
            match want {
                LogsSource::Docker => {
                    assert_eq!((docker, loki_reqs), (1, 0), "{name}");
                    assert_eq!(out.lines, ["from docker"], "{name}");
                    assert!(out.timestamps.is_empty(), "{name}");
                }
                LogsSource::Loki => {
                    assert_eq!((docker, loki_reqs), (0, 1), "{name}");
                    assert_eq!(out.lines, ["from loki"], "{name}");
                    assert_eq!(out.timestamps.len(), 1, "{name}");
                }
            }
            assert_eq!(out.service.as_deref(), Some("traefik"), "{name}");
            let plan = LogsPlan::parse(&test_cfg(), &inv(INV_ONE_NODE), &req, true).expect(name);
            assert_eq!(plan.source(), want, "{name}");
        }
    }

    /// Without Loki, `auto` reads `docker.logs` for a request it can serve.
    #[tokio::test]
    async fn auto_without_loki_stays_on_docker() {
        let h = traefik_helper();
        let runner = Nodes::new().up("nodea.host", h.clone());
        let mut req = svc("traefik");
        req.since = Some("10m");
        let out = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            None,
            &req,
        )
        .await
        .unwrap();
        assert_eq!(out.source, LogsSource::Docker);
        assert_eq!(h.calls_of(Method::DockerLogs).len(), 1);
    }

    /// Every refused combination fails before any node is asked (not even
    /// `docker.ps`) and before any request reaches Loki.
    #[tokio::test]
    async fn invalid_requests_are_refused_before_any_call() {
        type Edit = fn(&mut LogsRequest<'static>);
        fn kind(e: &HlError) -> &'static str {
            match e {
                HlError::InvalidInput { .. } => "invalid_input",
                HlError::UnknownNode { .. } => "unknown_node",
                HlError::LokiUnavailable { .. } => "loki_unavailable",
                _ => "other",
            }
        }
        let cases: Vec<(&str, Edit, &str, &str)> = vec![
            (
                "service+unit",
                |r| {
                    r.service = Some("traefik");
                    r.node = Some("nodeA");
                    r.unit = Some("docker");
                },
                "invalid_input",
                "not both",
            ),
            (
                "unit, no node",
                |r| r.unit = Some("docker"),
                "invalid_input",
                "unit needs node",
            ),
            ("nothing", |_| {}, "invalid_input", "name a service"),
            (
                "host level",
                |r| {
                    r.node = Some("nodeA");
                    r.level = Some(Level::Error);
                },
                "invalid_input",
                "level and stream",
            ),
            (
                "host stream",
                |r| {
                    r.node = Some("nodeA");
                    r.unit = Some("docker");
                    r.stream = Some(Stream::Stdout);
                },
                "invalid_input",
                "level and stream",
            ),
            (
                "host docker",
                |r| {
                    r.node = Some("nodeA");
                    r.source = SourceArg::Docker;
                },
                "invalid_input",
                "Loki only",
            ),
            (
                "host wildcard unit",
                |r| {
                    r.node = Some("nodeA");
                    r.unit = Some("docker*");
                },
                "invalid_input",
                "wildcards",
            ),
            (
                "host unknown node",
                |r| r.node = Some("nodeZ"),
                "unknown_node",
                "",
            ),
            (
                "host disabled node",
                |r| r.node = Some("nodeC"),
                "invalid_input",
                "disabled",
            ),
            (
                "docker until",
                |r| {
                    r.service = Some("traefik");
                    r.source = SourceArg::Docker;
                    r.until = Some("5m");
                },
                "invalid_input",
                "until is served by Loki only",
            ),
            (
                "docker grep",
                |r| {
                    r.service = Some("traefik");
                    r.source = SourceArg::Docker;
                    r.grep = Some("x");
                },
                "invalid_input",
                "grep is served by Loki only",
            ),
            (
                "docker level",
                |r| {
                    r.service = Some("traefik");
                    r.source = SourceArg::Docker;
                    r.level = Some(Level::Warn);
                },
                "invalid_input",
                "level is served by Loki only",
            ),
            (
                "docker stream",
                |r| {
                    r.service = Some("traefik");
                    r.source = SourceArg::Docker;
                    r.stream = Some(Stream::Stderr);
                },
                "invalid_input",
                "stream is served by Loki only",
            ),
            (
                "docker day since",
                |r| {
                    r.service = Some("traefik");
                    r.source = SourceArg::Docker;
                    r.since = Some("7d");
                },
                "invalid_input",
                "since is served by Loki only",
            ),
            (
                "since in no grammar",
                |r| {
                    r.service = Some("traefik");
                    r.since = Some("10m;x");
                },
                "invalid_input",
                "since must be",
            ),
            (
                "empty grep",
                |r| {
                    r.service = Some("traefik");
                    r.grep = Some("");
                },
                "invalid_input",
                "grep",
            ),
            (
                "grep with a newline",
                |r| {
                    r.service = Some("traefik");
                    r.grep = Some("a\nb");
                },
                "invalid_input",
                "control character",
            ),
            (
                "since after until",
                |r| {
                    r.service = Some("traefik");
                    r.since = Some("1h");
                    r.until = Some("2h");
                },
                "invalid_input",
                "before until",
            ),
            (
                "window too wide",
                |r| {
                    r.service = Some("traefik");
                    r.since = Some("30d");
                },
                "invalid_input",
                "wider than",
            ),
        ];
        for (name, edit, want, text) in cases {
            let fake = FakeLoki::start().await;
            let loki = fake.loki();
            let h = traefik_helper();
            let runner = Nodes::new().up("nodea.host", h.clone());
            let mut req = LogsRequest {
                tail: 100,
                ..LogsRequest::default()
            };
            edit(&mut req);
            let err = logs(
                &runner,
                &inv(INV_WITH_DISABLED),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                Some(&loki),
                &req,
            )
            .await
            .expect_err(name);
            assert_eq!(kind(&err), want, "{name}: {err:?}");
            assert!(err.to_string().contains(text), "{name}: {err}");
            assert!(h.calls().is_empty(), "{name}");
            assert!(fake.requests().is_empty(), "{name}");
        }
    }

    /// Loki needed but not configured: `loki_unavailable`, before any call.
    #[tokio::test]
    async fn loki_needed_but_disabled_is_unavailable() {
        type Edit = fn(&mut LogsRequest<'static>);
        let cases: [(&str, Edit); 5] = [
            ("source=loki", |r| {
                r.service = Some("traefik");
                r.source = SourceArg::Loki;
            }),
            ("auto grep", |r| {
                r.service = Some("traefik");
                r.grep = Some("error");
            }),
            ("auto day since", |r| {
                r.service = Some("traefik");
                r.since = Some("2d");
            }),
            ("host unit", |r| {
                r.node = Some("nodeA");
                r.unit = Some("docker");
            }),
            ("whole journal", |r| r.node = Some("nodeA")),
        ];
        for (name, edit) in cases {
            let h = traefik_helper();
            let runner = Nodes::new().up("nodea.host", h.clone());
            let mut req = LogsRequest {
                tail: 100,
                ..LogsRequest::default()
            };
            edit(&mut req);
            let err = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                None,
                &req,
            )
            .await
            .expect_err(name);
            assert!(
                matches!(err, HlError::LokiUnavailable { .. }),
                "{name}: {err:?}"
            );
            assert_eq!(
                crate::error::envelope(&err)["error"],
                "loki_unavailable",
                "{name}"
            );
            let message = err.to_string();
            assert!(
                message.contains("`loki.url` in server.yaml"),
                "{name}: {message}"
            );
            assert!(h.calls().is_empty(), "{name}");
        }
    }

    /// The selector names the container and node discovery resolved, never
    /// the caller's string; `tail` is Loki's `limit`.
    #[tokio::test]
    async fn the_loki_selector_carries_the_resolved_container() {
        let fake = FakeLoki::start().await;
        let loki = fake.loki();
        let h = helper(
            "myapp",
            vec![
                row("myapp-app-1", "myapp", "myapp"),
                row("myapp-worker-1", "myapp", "worker"),
            ],
            vec![],
        );
        let runner = Nodes::new().up("nodea.host", h.clone());
        let mut req = svc("myapp");
        req.grep = Some(r#"say "hi""#);
        req.tail = 42;
        let out = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &req,
        )
        .await
        .unwrap();
        assert_eq!(out.source, LogsSource::Loki);
        assert_eq!(out.service.as_deref(), Some("myapp"));
        assert_eq!(out.node, "nodeA");
        let r = &fake.requests()[0];
        // The `grep` is never sent: it is matched on the scrubbed lines.
        assert_eq!(
            r.params["query"],
            r#"{job="docker",node="nodeA",container="myapp-app-1"}"#
        );
        // Loki is asked for one more than the fetch cap a `grep` read takes,
        // to tell a full window from a truncated one: 5000, the most a
        // default Loki answers (a literal, not derived from the constants).
        assert_eq!(r.params["limit"], "5000");
        assert_eq!(r.params["direction"], "backward");
        // The default window: an hour back from now.
        let start: i128 = r.params["start"].parse().unwrap();
        let end: i128 = r.params["end"].parse().unwrap();
        assert_eq!(end - start, crate::loki::DEFAULT_SINCE.as_nanos() as i128);
        assert!(h.calls_of(Method::DockerLogs).is_empty());
    }

    /// A day-unit `since` goes to Loki as that window.
    #[tokio::test]
    async fn a_day_since_goes_to_loki() {
        let fake = FakeLoki::start().await;
        let loki = fake.loki();
        let h = traefik_helper();
        let runner = Nodes::new().up("nodea.host", h.clone());
        let mut req = svc("traefik");
        req.since = Some("7d");
        let out = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &req,
        )
        .await
        .unwrap();
        assert_eq!(out.source, LogsSource::Loki);
        let r = &fake.requests()[0];
        let start: i128 = r.params["start"].parse().unwrap();
        let end: i128 = r.params["end"].parse().unwrap();
        assert_eq!(end - start, 7 * 86_400 * 1_000_000_000);
        assert!(h.calls().iter().all(|c| c.method != Method::DockerLogs));
    }

    /// Lines come back oldest first and byte for byte, each with its
    /// timestamp at the same index.
    #[tokio::test]
    async fn loki_lines_keep_their_order_and_whitespace() {
        let fake = FakeLoki::start().await;
        let base = now_ns() - 600_000_000_000;
        fake.push(
            &[("stream", "stdout")],
            &[(base + 3, "third\t"), (base + 1, "  first  ")],
        );
        fake.push(&[("stream", "stderr")], &[(base + 2, "second ")]);
        let loki = fake.loki();
        let runner = Nodes::new().up("nodea.host", traefik_helper());
        let mut req = svc("traefik");
        req.source = SourceArg::Loki;
        let out = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &req,
        )
        .await
        .unwrap();
        assert_eq!(out.lines, ["  first  ", "second ", "third\t"]);
        assert_eq!(out.timestamps.len(), 3);
        assert!(out.timestamps.windows(2).all(|w| w[0] < w[1]));
        assert!(!out.truncated);
    }

    /// A unit's host journal: the inventory node and the expanded unit, no
    /// node asked at all.
    #[tokio::test]
    async fn host_unit_logs_read_the_journal() {
        let fake = FakeLoki::start().await;
        fake.push(
            &[("unit", "docker.service")],
            &[(now_ns() - 5_000_000_000, "Started docker.service.")],
        );
        let loki = fake.loki();
        let h = FakeHelper::new();
        with_scrub(&h);
        let runner = Nodes::new().up("nodea.host", h.clone());
        let out = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &host("nodeA", Some("docker")),
        )
        .await
        .unwrap();
        assert_eq!(out.source, LogsSource::Loki);
        assert_eq!(out.service, None);
        assert_eq!(out.node, "nodeA");
        assert_eq!(out.unit.as_deref(), Some("docker.service"));
        assert_eq!(out.lines, ["Started docker.service."]);
        assert_eq!(
            fake.requests()[0].params["query"],
            r#"{job="journald",node="nodeA",unit="docker.service"}"#
        );
        // The node is asked only to scrub the lines.
        assert!(h.calls().iter().all(|c| c.method == Method::SecretScrub));
        assert_eq!(
            h.calls_of(Method::SecretScrub)[0].params["project"],
            serde_json::Value::Null
        );
        let json = serde_json::to_value(&out).unwrap();
        assert!(json.get("service").is_none(), "{json}");
    }

    /// A node without service or unit reads its whole journal.
    #[tokio::test]
    async fn a_node_alone_reads_the_whole_journal() {
        let fake = FakeLoki::start().await;
        let loki = fake.loki();
        let req = host("nodeA", None);
        let plan = LogsPlan::parse(&test_cfg(), &inv(INV_ONE_NODE), &req, true).unwrap();
        let LogsPlan::Host(plan) = plan else {
            panic!("a host plan");
        };
        assert_eq!((plan.node(), plan.unit()), ("nodeA", None));
        let out = read_host_logs(
            &scrubbing_runner(),
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &plan,
        )
        .await
        .unwrap();
        assert_eq!(out.unit, None);
        assert_eq!(out.service, None);
        assert_eq!(
            fake.requests()[0].params["query"],
            r#"{job="journald",node="nodeA"}"#
        );
    }

    /// A tenant's host read is scrubbed by the node as the server itself
    /// (the admin role, no project: the node-wide set), so the grant reads
    /// the journal, redacted, where the helper would refuse its own role.
    #[tokio::test]
    async fn a_tenants_host_read_is_scrubbed_as_the_server() {
        use crate::caller::{CallerRole, TenantAllowance};
        let fake = FakeLoki::start().await;
        fake.push(
            &[("unit", "docker.service")],
            &[(
                now_ns() - 5_000_000_000,
                &format!("token {FAKE_SECRET} seen"),
            )],
        );
        let loki = fake.loki();
        let h = FakeHelper::new();
        with_scrub(&h);
        let runner = Nodes::new().up("nodea.host", h.clone());
        let out = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            CallerRole::Tenant(TenantAllowance::none()),
            Some(&loki),
            &host("nodeA", Some("docker")),
        )
        .await
        .unwrap();
        assert_eq!(out.lines, ["token <redacted> seen"]);
        assert_eq!(out.redactions, 1);
        let calls = h.calls_of(Method::SecretScrub);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].params["project"], serde_json::Value::Null);
        assert_eq!(
            calls[0].params["role"],
            serde_json::to_value(Role::Admin).unwrap()
        );
    }

    /// The node-wide set is lenient: when the node says `scrub_incomplete` a
    /// value may remain in the lines. A grant then gets no line
    /// (`scrub_unavailable`); an operator gets them with the flag.
    #[tokio::test]
    async fn an_incomplete_journal_scrub_is_refused_to_a_tenant_only() {
        use crate::caller::{CallerRole, TenantAllowance};
        use hlctrl_priv::proto::fs_ops::{SecretScrub, SecretScrubResult};
        for (caller, served) in [
            (CallerRole::Tenant(TenantAllowance::none()), false),
            (CallerRole::Admin, true),
        ] {
            let fake = FakeLoki::start().await;
            fake.push(
                &[("unit", "docker.service")],
                &[(now_ns() - 5_000_000_000, "a journal line")],
            );
            let loki = fake.loki();
            let h = FakeHelper::new();
            h.on::<SecretScrub, _>(|p| {
                Ok(SecretScrubResult {
                    lines: p.lines,
                    redactions: 0,
                    scrub_incomplete: true,
                })
            });
            let runner = Nodes::new().up("nodea.host", h);
            let res = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                caller,
                Some(&loki),
                &host("nodeA", Some("docker")),
            )
            .await;
            if served {
                let out = res.unwrap();
                assert_eq!(out.lines, ["a journal line"]);
                assert!(out.scrub_incomplete);
            } else {
                let err = res.unwrap_err();
                assert!(
                    matches!(&err, HlError::ScrubUnavailable { node, .. } if node == "nodeA"),
                    "{err:?}"
                );
            }
        }
    }

    /// A host read never falls back: an unreachable Loki is the error.
    #[tokio::test]
    async fn a_host_read_does_not_fall_back() {
        let refused = refused_base();
        let loki = client(&refused.base(), None);
        let h = FakeHelper::new();
        let runner = Nodes::new().up("nodea.host", h.clone());
        let err = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &host("nodeA", Some("sshd")),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, HlError::Unreachable { node, .. } if node == crate::loki::UNREACHABLE_NODE),
            "{err:?}"
        );
        assert!(h.calls().is_empty());
    }

    /// `auto` routed to Loki by a value docker cannot serve: an unreachable
    /// Loki is the error, returned as it is, and `docker.logs` is not asked.
    #[tokio::test]
    async fn an_unreachable_loki_on_auto_is_the_error() {
        let refused = refused_base();
        let loki = client(&refused.base(), None);
        let h = traefik_helper();
        let runner = Nodes::new().up("nodea.host", h.clone());
        let mut req = svc("traefik");
        req.grep = Some("error");
        let err = logs(
            &runner,
            &inv(INV_ONE_NODE),
            &test_cfg(),
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &req,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, HlError::Unreachable { node, .. } if node == crate::loki::UNREACHABLE_NODE),
            "{err:?}"
        );
        assert!(h.calls_of(Method::DockerLogs).is_empty());
    }

    /// Alloy does not ship the `alloy` and `loki` containers: on `auto`
    /// they are read from docker, a Loki-only value is refused naming it,
    /// and `source=loki` queries Loki anyway.
    #[tokio::test]
    async fn uncollected_containers_stay_on_docker_on_auto() {
        for c in LOKI_UNCOLLECTED_CONTAINERS {
            let leak: &'static str = Box::leak(c.to_string().into_boxed_str());
            let mk = || {
                helper(
                    leak,
                    vec![row(leak, leak, leak)],
                    vec![(STREAM_OUT, b"d\n")],
                )
            };

            // Plain auto: docker.
            let fake = FakeLoki::start().await;
            let loki = fake.loki();
            let h = mk();
            let runner = Nodes::new().up("nodea.host", h.clone());
            let out = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                Some(&loki),
                &svc(c),
            )
            .await
            .unwrap();
            assert_eq!(out.source, LogsSource::Docker, "{c}");
            assert!(fake.requests().is_empty(), "{c}");

            // auto + grep: refused, nothing read.
            let h = mk();
            let runner = Nodes::new().up("nodea.host", h.clone());
            let mut req = svc(c);
            req.grep = Some("x");
            let err = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                Some(&loki),
                &req,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, HlError::InvalidInput { message } if message.contains("grep")),
                "{c}: {err:?}"
            );
            assert!(h.calls_of(Method::DockerLogs).is_empty(), "{c}");
            assert!(fake.requests().is_empty(), "{c}");

            // source=loki: Loki, as asked.
            let h = mk();
            let runner = Nodes::new().up("nodea.host", h.clone());
            let mut req = svc(c);
            req.source = SourceArg::Loki;
            req.grep = Some("x");
            let out = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                Some(&loki),
                &req,
            )
            .await
            .unwrap();
            assert_eq!(out.source, LogsSource::Loki, "{c}");
            assert_eq!(fake.requests().len(), 1, "{c}");
            assert!(h.calls_of(Method::DockerLogs).is_empty(), "{c}");
        }
    }

    /// A compose-named container (`monitoring-alloy-1`) is recognised by its
    /// compose service name.
    #[tokio::test]
    async fn uncollected_containers_match_by_compose_service() {
        for (project, container, service) in [
            ("monitoring", "monitoring-alloy-1", "alloy"),
            ("loki", "loki-loki-1", "loki"),
        ] {
            let mk = || {
                helper(
                    project,
                    vec![row(container, project, service)],
                    vec![(STREAM_OUT, b"d\n")],
                )
            };
            let fake = FakeLoki::start().await;
            let loki = fake.loki();

            let h = mk();
            let runner = Nodes::new().up("nodea.host", h.clone());
            let mut req = svc(project);
            req.grep = Some("x");
            let err = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                Some(&loki),
                &req,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, HlError::InvalidInput { message }
                    if message.contains("grep") && message.contains(container)),
                "{container}: {err:?}"
            );
            assert!(fake.requests().is_empty(), "{container}");

            let h = mk();
            let runner = Nodes::new().up("nodea.host", h.clone());
            let out = logs(
                &runner,
                &inv(INV_ONE_NODE),
                &test_cfg(),
                crate::caller::CallerRole::Admin,
                Some(&loki),
                &svc(project),
            )
            .await
            .unwrap();
            assert_eq!(out.source, LogsSource::Docker, "{container}");
            assert!(fake.requests().is_empty(), "{container}");
        }
    }

    /// The Loki window is placed at the time of the read, not of the plan: a
    /// plan made an hour earlier still reads up to the read's now.
    #[tokio::test]
    async fn the_window_follows_the_time_of_the_read() {
        let fake = FakeLoki::start().await;
        let loki = fake.loki();
        let (inv, cfg) = (inv(INV_ONE_NODE), test_cfg());
        let plan_now = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let read_now = plan_now + std::time::Duration::from_secs(3_600);
        let read_ns = 1_700_003_600 * 1_000_000_000_i128;

        // Container read.
        let h = traefik_helper();
        let runner = Nodes::new().up("nodea.host", h.clone());
        let mut req = svc("traefik");
        req.grep = Some("x");
        let LogsPlan::Container(plan) =
            LogsPlan::parse_at(&cfg, &inv, &req, true, plan_now).unwrap()
        else {
            panic!("a container plan");
        };
        let m = resolve_logs_container(&runner, &inv, &cfg, "traefik", None, NameMatch::Exact)
            .await
            .unwrap();
        read_container_logs_at(
            &runner,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            Some(&loki),
            m,
            &plan,
            read_now,
        )
        .await
        .unwrap();

        // Host read.
        let LogsPlan::Host(plan) =
            LogsPlan::parse_at(&cfg, &inv, &host("nodeA", None), true, plan_now).unwrap()
        else {
            panic!("a host plan");
        };
        read_host_logs_at(
            &runner,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            Some(&loki),
            &plan,
            read_now,
        )
        .await
        .unwrap();

        for r in fake.requests() {
            let start: i128 = r.params["start"].parse().unwrap();
            let end: i128 = r.params["end"].parse().unwrap();
            assert_eq!(end, read_ns);
            assert_eq!(end - start, crate::loki::DEFAULT_SINCE.as_nanos() as i128);
        }
        assert_eq!(fake.requests().len(), 2);
    }

    /// The phases are separate: a plan asks nothing, resolution asks only
    /// `docker.ps`, and the read is the only Loki request.
    #[tokio::test]
    async fn the_phases_ask_in_order() {
        let fake = FakeLoki::start().await;
        let loki = fake.loki();
        let h = traefik_helper();
        let runner = Nodes::new().up("nodea.host", h.clone());
        let (inv, cfg) = (inv(INV_ONE_NODE), test_cfg());
        let mut req = svc("traefik");
        req.level = Some(Level::Warn);
        let LogsPlan::Container(plan) = LogsPlan::parse(&cfg, &inv, &req, true).unwrap() else {
            panic!("a container plan");
        };
        assert!(h.calls().is_empty() && fake.requests().is_empty());
        assert_eq!((plan.service(), plan.node()), ("traefik", None));
        let m = resolve_logs_container(
            &runner,
            &inv,
            &cfg,
            plan.service(),
            plan.node(),
            NameMatch::Exact,
        )
        .await
        .unwrap();
        assert!(fake.requests().is_empty());
        assert!(h.calls_of(Method::DockerLogs).is_empty());
        read_container_logs(
            &runner,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            Some(&loki),
            m,
            &plan,
        )
        .await
        .unwrap();
        assert_eq!(fake.requests().len(), 1);
        assert_eq!(
            fake.requests()[0].params["query"],
            r#"{job="docker",node="nodeA",container="traefik",level=~"warn|warning"}"#
        );
    }
}
