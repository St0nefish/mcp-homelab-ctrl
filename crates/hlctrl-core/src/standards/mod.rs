//! The homelab compose standards: house rules every compose project follows
//! beyond what the helper's checks refuse (absolute paths written with
//! `${PROJECT_BASE_PATH}`, `net-*` networks, internal inner networks, the
//! egress and reverse-proxy network model, pinned addressing, the docker
//! socket behind a hardened proxy, `latest` image tags and no digests).
//!
//! One shared function decides the findings for every surface: [`check`],
//! over a `compose.config` report's [`StandardsSources`] (the raw compose
//! files and the render, from the helper), its render items (what the
//! project's baseline holds) and the `server.yaml` `standards` section
//! ([`StandardsConfig`]). What a finding does is the caller's role
//! ([`judge`]), never node policy:
//!
//! - **a tenant** (grant token) is refused (`denied`, rule `standards`, the
//!   findings in `data.findings`) when any finding of error severity is not
//!   covered by an exception;
//! - **the admin** (operator session, CLI) is never refused: every finding
//!   comes back in the response as a warning, so a migration can pass
//!   through non-compliant states.
//!
//! A finding an exception covers is reported `excepted` with the exception's
//! reason: it never refuses and never disappears.
//!
//! Modules: [`config`] (the section), [`manifests`] (the same for k3s), [`yaml`] (the raw files with line
//! numbers), [`rules`] (the checks).

pub mod config;
pub mod drift;
pub mod gw;
pub mod manifests;
pub mod rules;
pub mod yaml;

use hlctrl_priv::proto::docker_ops::{RenderItem, StandardsSources};
use hlctrl_priv::proto::role::CallerKind;
use serde::Serialize;
use serde_json::Value;

pub use config::{
    Cidr, Exception, NodeDatasets, NodeStandards, Replica, SectionError, StandardsConfig,
    TRAEFIK_SERVICE,
};
pub use gw::{GwPolicy, GwSource, expected_gw_priority};

use crate::error::{ErrorData, HlError};
use crate::files::validate::RenderCheck;

/// Every network name starts with this.
pub const NET_PREFIX: &str = "net-";
/// The reverse-proxy networks, `net-rp-<slug>`.
pub const RP_PREFIX: &str = "net-rp-";
/// The longest reverse-proxy slug.
pub const RP_SLUG_MAX: usize = 16;
/// The legacy shared reverse-proxy network.
pub const NET_TRAEFIK: &str = "net-traefik";
/// The traefik project's socket-proxy network.
pub const NET_SOCKET_PROXY: &str = "net-socket-proxy";
/// The variable every project path is written with.
pub const BASE_PATH_VAR: &str = "PROJECT_BASE_PATH";
/// The `data.rule` of a tenant's refusal.
pub const REFUSAL_RULE: &str = "standards";

/// A standards rule. The id ([`Rule::id`]) is stable: exceptions, hints and
/// clients key on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// A bind source, `secrets:`/`configs:` `file:`, build context,
    /// `env_file`, `include` or `extends` path written relative.
    PathsRelative,
    /// A bind, secret or build-context source inside the project written as
    /// a literal path rather than `${PROJECT_BASE_PATH}/...`.
    PathsBaseVar,
    /// The project `.env` does not set `PROJECT_BASE_PATH` to the project
    /// directory.
    BasePathEnv,
    /// A network declared or joined is not named `net-*`.
    NetworkName,
    /// A project's own network declared without `name:`.
    NetworkUnnamed,
    /// A service on the implicit (or an explicit) `default` network.
    NetworkDefault,
    /// A project's own bridge network that is not `internal: true`.
    NetworkInternal,
    /// An egress network declared (not `external`) by a project other than
    /// its configured owner.
    EgressOwner,
    /// An attachment to a network that expects a `gw_priority`
    /// ([`gw::expected_gw_priority`]: its label, or `-1` derived for a
    /// non-internal bridge) without it, or with another value; as a drift
    /// finding, a running container whose live endpoint differs.
    GwPriority,
    /// A network's `gw_priority` label whose value is not an integer.
    GwPriorityLabel,
    /// A `traefik.enable=true` service without a valid
    /// `traefik.docker.network=net-rp-<slug>` label.
    RpLabel,
    /// A routed service that does not join its `net-rp-*` network, or a
    /// project that declares it other than `external: true`.
    RpJoin,
    /// A service without `traefik.enable=true` on a `net-rp-*` network.
    RpUnrouted,
    /// A `net-rp-*` slug longer than [`RP_SLUG_MAX`] characters.
    RpSlug,
    /// A service that joins `net-traefik` and the baseline does not hold
    /// it there.
    NetTraefik,
    /// `net-rp-*`, `net-socket-proxy` or `net-traefik` declared (not
    /// `external`) by a project other than the traefik project.
    ReservedNetwork,
    /// An `ipam` subnet or an `ipv4_address` pin outside the node's pinned
    /// range.
    AddressRange,
    /// A pinned subnet or address with no comment on its line.
    AddressComment,
    /// A service that mounts the docker socket (a socket proxy, whatever its
    /// image) and is not hardened.
    SocketProxy,
    /// An image pinned by digest.
    ImageDigest,
    /// An image on a tag other than `latest` (a major, a version, a build)
    /// with no line comment saying why it is pinned.
    ImagePin,
    /// A published port on every interface (no host address) with no line
    /// comment.
    PortBind,
    /// A published port bound to an address other than the node's LAN
    /// address (or loopback) with no line comment.
    PortBindAddress,
    /// A service without an explicit `no-new-privileges` in `security_opt`,
    /// or with `no-new-privileges:false` and no line comment.
    NoNewPrivileges,
    /// A `cap_add` entry with no line comment saying why.
    CapAddReason,
    /// A `cap_add` of `SYS_ADMIN`, `NET_ADMIN` or `SYS_PTRACE`, commented or
    /// not.
    CapAddDangerous,
    /// `privileged: true`.
    Privileged,
    /// A service with no `healthcheck` of its own, or one disabled with no
    /// line comment; as a drift finding, a running container that is
    /// unhealthy or reports no health.
    Healthcheck,
    /// A healthcheck disabled with a comment: an opt-out only a throwaway
    /// test endpoint may make.
    HealthcheckDisabled,
}

/// How bad a finding is for a tenant. The admin is never refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Refuses a tenant (unless excepted).
    Error,
    /// Reported only.
    Warning,
}

impl Rule {
    pub const ALL: &'static [Rule] = &[
        Rule::PathsRelative,
        Rule::PathsBaseVar,
        Rule::BasePathEnv,
        Rule::NetworkName,
        Rule::NetworkUnnamed,
        Rule::NetworkDefault,
        Rule::NetworkInternal,
        Rule::EgressOwner,
        Rule::GwPriority,
        Rule::GwPriorityLabel,
        Rule::RpLabel,
        Rule::RpJoin,
        Rule::RpUnrouted,
        Rule::RpSlug,
        Rule::NetTraefik,
        Rule::ReservedNetwork,
        Rule::AddressRange,
        Rule::AddressComment,
        Rule::SocketProxy,
        Rule::ImageDigest,
        Rule::ImagePin,
        Rule::PortBind,
        Rule::PortBindAddress,
        Rule::NoNewPrivileges,
        Rule::CapAddReason,
        Rule::CapAddDangerous,
        Rule::Privileged,
        Rule::Healthcheck,
        Rule::HealthcheckDisabled,
    ];

    /// The stable id, `standards:<name>`.
    pub const fn id(self) -> &'static str {
        match self {
            Rule::PathsRelative => "standards:paths_relative",
            Rule::PathsBaseVar => "standards:paths_base_var",
            Rule::BasePathEnv => "standards:base_path_env",
            Rule::NetworkName => "standards:network_name",
            Rule::NetworkUnnamed => "standards:network_unnamed",
            Rule::NetworkDefault => "standards:network_default",
            Rule::NetworkInternal => "standards:network_internal",
            Rule::EgressOwner => "standards:egress_owner",
            Rule::GwPriority => "standards:gw_priority",
            Rule::GwPriorityLabel => "standards:gw_priority_label",
            Rule::RpLabel => "standards:rp_label",
            Rule::RpJoin => "standards:rp_join",
            Rule::RpUnrouted => "standards:rp_unrouted",
            Rule::RpSlug => "standards:rp_slug",
            Rule::NetTraefik => "standards:net_traefik",
            Rule::ReservedNetwork => "standards:reserved_network",
            Rule::AddressRange => "standards:address_range",
            Rule::AddressComment => "standards:address_comment",
            Rule::SocketProxy => "standards:socket_proxy",
            Rule::ImageDigest => "standards:image_digest",
            Rule::ImagePin => "standards:image_pin",
            Rule::PortBind => "standards:port_bind",
            Rule::PortBindAddress => "standards:port_bind_address",
            Rule::NoNewPrivileges => "standards:no_new_privileges",
            Rule::CapAddReason => "standards:cap_add_reason",
            Rule::CapAddDangerous => "standards:cap_add_dangerous",
            Rule::Privileged => "standards:privileged",
            Rule::Healthcheck => "standards:healthcheck",
            Rule::HealthcheckDisabled => "standards:healthcheck_disabled",
        }
    }

    /// The rule of `id`.
    pub fn parse(id: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.id() == id)
    }

    /// The rule's severity for a tenant.
    pub const fn severity(self) -> Severity {
        match self {
            Rule::AddressComment
            | Rule::GwPriorityLabel
            | Rule::PortBindAddress
            | Rule::CapAddDangerous
            | Rule::Privileged
            | Rule::HealthcheckDisabled => Severity::Warning,
            _ => Severity::Error,
        }
    }
}

impl Serialize for Rule {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.id())
    }
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule: Rule,
    pub severity: Severity,
    /// The service it concerns; absent for a project-wide finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// The compose file (absolute) it was found in, when the raw files place
    /// it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The 1-based line in `file`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// That line, without its indentation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quote: Option<String>,
    /// What is wrong.
    pub message: String,
    /// The fix, in one line.
    pub fix: String,
    /// The reason of the exception that covers it: an excepted finding
    /// never refuses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excepted: Option<String>,
    /// `file`: found in the compose files. `drift`: a running container
    /// differs from what is expected (only the standards report reads
    /// containers; drift never refuses).
    pub kind: FindingKind,
    /// The `gw_priority` facts of a [`Rule::GwPriority`] or
    /// [`Rule::GwPriorityLabel`] finding.
    #[serde(flatten)]
    pub gw: Option<GwDetail>,
    /// What to add, as YAML: an image's own HEALTHCHECK as the service's
    /// `healthcheck:` block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

/// What a finding was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    #[default]
    File,
    Drift,
}

/// The `gw_priority` facts of a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GwDetail {
    /// The network's docker name.
    pub network: String,
    /// What attachments to it must carry; absent for a bad label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<gw::GwSource>,
    /// The value the compose file sets (`file`) or the live endpoint has
    /// (`drift`); absent when none is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<i64>,
    /// A drift finding's container.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// The YAML to add, exactly as it goes in the file (indented), or the
    /// attachment list converted to the map form that can carry it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yaml: Option<String>,
}

impl Finding {
    /// Whether it refuses a tenant: an error no exception covers.
    pub fn refuses_tenant(&self) -> bool {
        self.kind == FindingKind::File
            && self.severity == Severity::Error
            && self.excepted.is_none()
    }

    /// The finding on one line, for a terminal or a log.
    pub fn line_text(&self) -> String {
        let mut s = format!("{} {}", self.rule.id(), self.message);
        if let Some(svc) = &self.service {
            s = format!("{s} (service {svc})");
        }
        if let (Some(f), Some(l)) = (&self.file, self.line) {
            s = format!("{s} at {f}:{l}");
        }
        if let Some(r) = &self.excepted {
            s = format!("{s} [excepted: {r}]");
        }
        format!("{s}; fix: {}", self.fix)
    }
}

/// The standards verdict on one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StandardsReport {
    /// The check ran. `false`: the node's helper did not report the sources
    /// (it predates them), and nothing was checked.
    pub checked: bool,
    pub findings: Vec<Finding>,
    /// One line: the counts, or why nothing was checked.
    pub summary: String,
    /// Why the running containers could not be read for drift, when they
    /// could not (the report's own read; its file findings stand).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drift_error: Option<String>,
}

impl StandardsReport {
    fn new(findings: Vec<Finding>) -> Self {
        Self::of(COMPOSE, findings)
    }

    fn of(what: &str, findings: Vec<Finding>) -> Self {
        let summary = summary_of(what, &findings);
        Self {
            checked: true,
            findings,
            summary,
            drift_error: None,
        }
    }

    fn unchecked() -> Self {
        Self {
            checked: false,
            findings: Vec::new(),
            summary: "compose standards not checked: the node's helper does not report the \
                      project's compose sources; update it with homelab_helper_update"
                .into(),
            drift_error: None,
        }
    }

    /// The findings as the response's `standards` value.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

/// What the compose standards are called.
const COMPOSE: &str = "compose";

/// The one-line summary of `findings`.
pub fn summary(findings: &[Finding]) -> String {
    summary_of(COMPOSE, findings)
}

fn summary_of(what: &str, findings: &[Finding]) -> String {
    if findings.is_empty() {
        return format!("{what} standards: no findings");
    }
    let drift = findings
        .iter()
        .filter(|f| f.kind == FindingKind::Drift)
        .count();
    let excepted = findings
        .iter()
        .filter(|f| f.kind == FindingKind::File && f.excepted.is_some())
        .count();
    let errors = findings.iter().filter(|f| f.refuses_tenant()).count();
    let warnings = findings.len() - drift - excepted - errors;
    let mut out = format!(
        "{what} standards: {} finding(s): {errors} error(s) a tenant would be refused for, \
         {warnings} warning(s), {excepted} excepted",
        findings.len()
    );
    if drift > 0 {
        out.push_str(&format!(", {drift} drift"));
    }
    out
}

/// Where a check runs: the node and project the findings are for.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    pub node: &'a str,
    pub project: &'a str,
    /// The node's LAN address (the inventory's `lan_ip`): what a published
    /// port should bind. `None`: a port's address is not compared.
    pub lan_ip: Option<std::net::IpAddr>,
}

/// Every finding of `sources` for `target`, with the exceptions of `cfg`
/// applied. `items` are the render's items (their `status` says what the
/// baseline holds).
pub fn check(
    cfg: &StandardsConfig,
    target: Target<'_>,
    sources: &StandardsSources,
    items: &[RenderItem],
) -> Vec<Finding> {
    let mut findings = rules::all(cfg, target, sources, items);
    for f in &mut findings {
        f.excepted = cfg
            .exception(target.node, target.project, f.service.as_deref(), f.rule)
            .map(str::to_string);
    }
    findings
}

/// The standards verdict on a render of `target`'s project by a caller of
/// `kind`: `None` when the checks are off (no section, or `enabled: false`);
/// otherwise the report.
///
/// # Errors
///
/// For a tenant whose render has a finding that refuses it
/// ([`Finding::refuses_tenant`]): [`refusal`]. The admin is never refused.
pub fn judge(
    cfg: Option<&StandardsConfig>,
    kind: CallerKind,
    target: Target<'_>,
    check_: &RenderCheck,
) -> Result<Option<StandardsReport>, HlError> {
    let Some(report) = report(cfg, target, check_) else {
        return Ok(None);
    };
    if kind == CallerKind::Tenant && report.findings.iter().any(Finding::refuses_tenant) {
        return Err(refusal(target, &report.findings));
    }
    Ok(Some(report))
}

/// The standards report on a render of `target`'s project, refusing no
/// one (the read of `homelab_compose_standards` / `hlctrl compose
/// standards`): `None` when the checks are off.
pub fn report(
    cfg: Option<&StandardsConfig>,
    target: Target<'_>,
    check_: &RenderCheck,
) -> Option<StandardsReport> {
    let cfg = cfg.filter(|c| c.enabled)?;
    let Some(sources) = &check_.standards else {
        return Some(StandardsReport::unchecked());
    };
    Some(StandardsReport::new(check(
        cfg,
        target,
        sources,
        &check_.items,
    )))
}

/// The standards report on `project` as it stands on the node at `host`
/// (inventory node `node`): its dry run (`compose.config`, judged for
/// `role`), then [`report`]. Refuses no one. `None` when the checks are off
/// (no node is asked).
///
/// # Errors
///
/// The dry run's: [`HlError::ValidationFailed`] when compose cannot render
/// the project, the helper's error or a transport failure as it came.
#[allow(clippy::too_many_arguments)]
pub async fn project_report(
    runner: &dyn crate::ssh::SshRunner,
    cfg: Option<&StandardsConfig>,
    node: &str,
    lan_ip: Option<std::net::IpAddr>,
    host: &str,
    user: &str,
    project: &hlctrl_priv::proto::types::ProjectName,
    role: hlctrl_priv::proto::role::Role,
) -> Result<Option<StandardsReport>, HlError> {
    let Some(c) = cfg.filter(|c| c.enabled) else {
        return Ok(None);
    };
    let mut check_ =
        crate::files::validate::dry_run(runner, host, user, project, role.clone(), None).await?;
    drift::complete_networks(runner, c, node, host, user, project.as_str(), &mut check_).await;
    let Some(mut r) = report(
        cfg,
        Target {
            node,
            project: project.as_str(),
            lan_ip,
        },
        &check_,
    ) else {
        return Ok(None);
    };
    if r.checked {
        let networks = check_
            .standards
            .as_ref()
            .map(|s| s.networks.clone())
            .unwrap_or_default();
        // A commented opt-out runs with no health status by design.
        let opted_out: std::collections::BTreeSet<String> = r
            .findings
            .iter()
            .filter(|f| f.rule == Rule::HealthcheckDisabled)
            .filter_map(|f| f.service.clone())
            .collect();
        match drift::container_drift(runner, c, &networks, &opted_out, host, user, project, role)
            .await
        {
            Ok(found) if !found.is_empty() => {
                r.findings.extend(found);
                r.summary = summary(&r.findings);
            }
            Ok(_) => {}
            Err(e) => r.drift_error = Some(e.to_string()),
        }
    }
    Ok(Some(r))
}

/// At most this many findings are shown in an approval prompt.
pub const PROMPT_FINDINGS_MAX: usize = 8;

/// The lines an admin's approval prompt shows for `report` (never why it
/// asks): its summary, then up to [`PROMPT_FINDINGS_MAX`] findings, one
/// line each.
pub fn prompt_lines(report: &StandardsReport) -> Vec<String> {
    let mut out = vec![report.summary.clone()];
    for f in report.findings.iter().take(PROMPT_FINDINGS_MAX) {
        out.push(f.line_text());
    }
    let more = report.findings.len().saturating_sub(PROMPT_FINDINGS_MAX);
    if more > 0 {
        out.push(format!(
            "… and {more} more (homelab_compose_standards lists them)"
        ));
    }
    out
}

/// A tenant's refusal for `findings` of `target`: `denied` with rule
/// [`REFUSAL_RULE`], every finding in `data.findings` (so the hints name
/// each rule's fix) and the project in `data.project`.
pub fn refusal(target: Target<'_>, findings: &[Finding]) -> HlError {
    refusal_of("compose project", COMPOSE, target, findings)
}

fn refusal_of(unit: &str, what: &str, target: Target<'_>, findings: &[Finding]) -> HlError {
    let refusing: Vec<&Finding> = findings.iter().filter(|f| f.refuses_tenant()).collect();
    let mut data = ErrorData::new();
    data.insert("rule".into(), REFUSAL_RULE.into());
    data.insert("node".into(), target.node.into());
    data.insert("project".into(), target.project.into());
    data.insert(
        "findings".into(),
        serde_json::to_value(findings).unwrap_or(Value::Null),
    );
    let ids: Vec<&str> = refusing
        .iter()
        .map(|f| f.rule.id())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    HlError::Denied {
        message: format!(
            "the {unit} {} breaks the homelab {what} standards ({}); nothing was \
             changed. Fix each finding (data.findings, with its line and fix) and retry",
            target.project,
            ids.join(", ")
        ),
        data,
    }
}

/// The rules of the findings a `denied` error with rule [`REFUSAL_RULE`]
/// carries, in order, each once (for the hints).
pub fn refusal_rules(data: &ErrorData) -> Vec<Rule> {
    let mut out = Vec::new();
    if data.get("rule").and_then(Value::as_str) != Some(REFUSAL_RULE) {
        return out;
    }
    for f in data
        .get("findings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(r) = f.get("rule").and_then(Value::as_str).and_then(Rule::parse)
            && !out.contains(&r)
        {
            out.push(r);
        }
    }
    out
}

/// An image reference's repository: no digest, no tag, no `docker.io/`
/// or `library/` prefix (`wollomatic/socket-proxy:1` →
/// `wollomatic/socket-proxy`).
pub fn image_repo(image: &str) -> String {
    let no_digest = image.split('@').next().unwrap_or(image);
    let slash = no_digest.rfind('/').map_or(0, |i| i + 1);
    let repo = match no_digest[slash..].find(':') {
        Some(i) => &no_digest[..slash + i],
        None => no_digest,
    };
    let repo = repo.strip_prefix("docker.io/").unwrap_or(repo);
    let repo = repo.strip_prefix("index.docker.io/").unwrap_or(repo);
    repo.strip_prefix("library/").unwrap_or(repo).to_string()
}

#[cfg(test)]
mod tests;
