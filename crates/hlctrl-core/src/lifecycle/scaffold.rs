//! The compose service the lifecycles write: each service of the compose
//! file `homelab_project_create` scaffolds for a new project ([`compose`]),
//! and the one service `homelab_service_create` adds to an existing project
//! ([`render_service`], through [`super::service`]). The homelab's network
//! model, nothing else: each service joins the project's own internal
//! network; a routed one also its `net-rp-<slug>` with the traefik labels;
//! an egress one `net-internet` in mapping form with `gw_priority: -1`.
//! Every service has `no-new-privileges`, a healthcheck (the caller's
//! command, or a disable carrying the caller's reason as its comment: one of
//! the two is required), its published ports on the node's `lan_ip`, and a
//! tag other than `latest` commented with the caller's reason. No relative
//! path: a mount names a named volume or an absolute path, and a service's
//! data directories are bound through `${PROJECT_BASE_PATH}`. A scaffold
//! passes the compose standards with no error finding (the test holds it to
//! that).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Deserialize;

use super::rp;
use crate::error::{HlError, Result};
use crate::standards::NET_PREFIX;

/// The image a scaffold `probe` mounts its static busybox from.
///
/// A service whose image has no shell, `wget` or `curl` (a scratch or
/// distroless image) cannot run an in-container healthcheck. The probe mounts
/// this image's `bin` directory read-only at `/probe` (a compose `image`
/// volume), so the healthcheck can run `/probe/busybox wget ...` without
/// adding anything to the service's own image.
///
/// The tag is not `latest` on purpose: the `musl` variant's busybox is a single
/// static binary that runs where there is no libc, which the default build is
/// not relied on to be. A non-`latest` tag is allowed when its line
/// says why, which the emitted `source:` line does (the `standards:image_pin`
/// rule reads that comment). It is a tag, never a digest (`standards:image_digest`
/// refuses one).
pub const PROBE_IMAGE: &str = "busybox:musl";

/// The egress network a scaffolded service joins.
pub const NET_INTERNET: &str = "net-internet";

/// The label that marks a service temporary (`temporary: true`): what
/// `homelab_service_list` reports as `temporary`.
pub const TEMPORARY_LABEL: &str = "hlctrl.temporary";

/// One service of a scaffold, or the service `homelab_service_create` adds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScaffoldService {
    /// The compose service name (`[a-z0-9][a-z0-9_-]*`).
    pub name: String,
    /// The image: `:latest` (or no tag), or another tag with `pin_reason`.
    /// A digest is refused.
    pub image: String,
    /// Why the image's tag is not `latest`, written as a comment on the
    /// `image:` line (one line, at most 200 characters). Required for any
    /// other tag.
    #[serde(default)]
    pub pin_reason: Option<String>,
    /// The healthcheck's test: a string runs in the container's shell
    /// (`CMD-SHELL`), an array is exec'd without one (`CMD`, for an image
    /// with no shell: `["/app", "healthcheck"]`, the app's own subcommand).
    /// Each part one line, at most 512 characters. This or `no_healthcheck`
    /// is required.
    #[serde(default)]
    pub healthcheck: Option<HealthcheckTest>,
    /// Why the service has no healthcheck: written as the comment on its
    /// `healthcheck: {disable: true}` line (one line, at most 200
    /// characters). Given in place of `healthcheck`.
    #[serde(default)]
    pub no_healthcheck: Option<String>,
    /// Mount the static `busybox` of `busybox:musl` at `/probe` (an image
    /// mount, Docker Engine 28 or newer), for a healthcheck of an image with
    /// no shell or HTTP client: `["/probe/busybox", "wget", ...]`. The
    /// container fails to start after a dockerd restart or a reboot on a
    /// node whose Docker uses the zfs graph driver: use it on overlayfs
    /// nodes only.
    #[serde(default)]
    pub probe: bool,
    /// Ports published on the node's `lan_ip` (the node needs one).
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub publish: Vec<PublishPort>,
    /// Behind traefik, on the project's `net-rp-<slug>` (a scaffold needs
    /// `route`; an added service the project's own `net-rp-*` network).
    #[serde(default)]
    pub routed: bool,
    /// On `net-internet`, for outbound traffic.
    #[serde(default)]
    pub egress: bool,
    /// The port traefik forwards to (routed services).
    #[serde(default)]
    pub port: Option<u16>,
    /// The container's command: a string compose splits like a shell
    /// would, or an argv array (1 to 32 parts, each one line).
    #[serde(default)]
    pub command: Option<CommandSpec>,
    /// Environment variables, `NAME: value` (`[A-Za-z_][A-Za-z0-9_]*`, one
    /// line each). A secret belongs in the project's `secrets/`
    /// (homelab_secret_set, homelab_secret_wire), not here.
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub environment: BTreeMap<String, String>,
    /// More networks to join, by their key in the project's top-level
    /// `networks` (or one this call declares). A scaffold joins each as an
    /// external network.
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub networks: Vec<String>,
    /// The restart policy (default `unless-stopped`).
    #[serde(default)]
    pub restart: Option<Restart>,
    /// Services of the project it starts after.
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub depends_on: Vec<String>,
    /// Mounts beyond its data directories: a named volume by its key, or an
    /// absolute host path (a bind). A relative path is refused: a directory
    /// of the project is a `data` entry.
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub mounts: Vec<MountSpec>,
    /// Labels, `key: value` (one line each).
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    pub labels: BTreeMap<String, String>,
    /// Mark the service temporary (label `hlctrl.temporary: "true"`), for
    /// a service meant to be removed again.
    #[serde(default)]
    pub temporary: bool,
}

/// A scaffolded healthcheck's test.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum HealthcheckTest {
    /// `["CMD-SHELL", <command>]`.
    Shell(String),
    /// `["CMD", <argv>...]`: at most 32 arguments.
    Exec(Vec<String>),
}

/// A service's command.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum CommandSpec {
    /// One string, which compose splits into words as a shell would.
    Shell(String),
    /// An argv array, run as given.
    Exec(Vec<String>),
}

/// A restart policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Restart {
    No,
    Always,
    OnFailure,
    UnlessStopped,
}

impl Restart {
    /// The value as written in the compose file.
    pub const fn as_yaml(self) -> &'static str {
        match self {
            Restart::No => "\"no\"",
            Restart::Always => "always",
            Restart::OnFailure => "on-failure",
            Restart::UnlessStopped => "unless-stopped",
        }
    }
}

/// One mount of a service beyond its data directories.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MountSpec {
    /// A named volume's key (`[a-z0-9][a-z0-9_-]*`), or an absolute host
    /// path.
    pub source: String,
    /// The absolute path in the container.
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

/// What a mount's source is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountSource {
    /// A named volume, by its key.
    Volume(String),
    /// A host path (absolute, normalized).
    Bind(String),
}

/// The refusal of a service with neither a healthcheck nor a reason for
/// none (rule `lifecycle:healthcheck_required`).
fn healthcheck_required(service: &str) -> HlError {
    let mut data = crate::error::ErrorData::new();
    data.insert("rule".into(), "lifecycle:healthcheck_required".into());
    data.insert("service".into(), service.into());
    HlError::Denied {
        message: format!(
            "service {service}: give its healthcheck (a command, or an argv array for an image \
             without a shell), or no_healthcheck with the reason it has none"
        ),
        data,
    }
}

/// One published port: `<lan_ip>:<host>:<container>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublishPort {
    /// The port on the node.
    pub host: u16,
    /// The port in the container.
    pub container: u16,
}

fn invalid(m: impl Into<String>) -> HlError {
    HlError::InvalidInput { message: m.into() }
}

/// A control character (C0, DEL, C1, NEL among them) or U+2028/U+2029,
/// which compose's YAML parser reads as a line break and a document read
/// refuses raw.
fn breaks_a_line(c: char) -> bool {
    c.is_control() || c == '\u{2028}' || c == '\u{2029}'
}

/// The text the comment-borne fields may hold: one line (no control
/// character, U+2028 or U+2029), not blank, at most `max` bytes.
pub(crate) fn one_line(what: &str, s: &str, max: usize) -> Result<()> {
    let ok = !s.trim().is_empty() && s.len() <= max && !s.chars().any(breaks_a_line);
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what} must be one non-blank line, at most {max} bytes"
        )))
    }
}

/// A caller's value as compose reads it literally: every `$` doubled, so
/// compose interpolates nothing in it (`pa$$word` stays `pa$$word`, `${X}`
/// stays `${X}`). Generated values that are meant to interpolate (the
/// `${PROJECT_BASE_PATH}` of a data bind) are written without it.
pub(crate) fn literal(s: &str) -> String {
    s.replace('$', "$$")
}

/// A caller's value written quoted and literal ([`literal`]): one line (it
/// may be blank), no control character, U+2028 or U+2029, at most `max`
/// bytes.
pub(crate) fn quoted_value(what: &str, s: &str, max: usize) -> Result<String> {
    if s.len() > max || s.chars().any(breaks_a_line) {
        return Err(invalid(format!(
            "{what} must be one line, at most {max} bytes"
        )));
    }
    Ok(serde_json::to_string(&literal(s)).unwrap_or_default())
}

/// The tag of image reference `s` (`None`: no tag, so `latest`).
fn tag_of(s: &str) -> Option<&str> {
    let last = s.rsplit('/').next().unwrap_or(s);
    last.split_once(':').map(|(_, t)| t)
}

/// A name in the project grammar: `[a-z0-9][a-z0-9_-]*`, at most 64
/// characters.
///
/// # Errors
///
/// [`HlError::InvalidInput`] naming `what`.
pub fn plain(what: &str, s: &str) -> Result<()> {
    let ok = s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what} {s:?} must be [a-z0-9][a-z0-9_-]*, at most 64 characters"
        )))
    }
}

fn image_ok(s: &str) -> Result<()> {
    let ok = !s.is_empty()
        && s.len() <= 255
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "./:_-@".contains(c));
    if ok {
        Ok(())
    } else {
        Err(invalid(format!("image {s:?} is not an image reference")))
    }
}

pub(crate) fn env_key_ok(k: &str) -> Result<()> {
    let ok = k.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && k.len() <= 128
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "environment name {k:?} must be [A-Za-z_][A-Za-z0-9_]*"
        )))
    }
}

pub(crate) fn label_key_ok(k: &str) -> Result<()> {
    let ok = k.starts_with(|c: char| c.is_ascii_alphanumeric())
        && k.len() <= 128
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c));
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "label {k:?} must be [A-Za-z0-9][A-Za-z0-9._/-]*"
        )))
    }
}

/// An absolute container or host path, normalized.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: relative, `..`, a control character or `:`.
pub fn abs_path(what: &str, s: &str) -> Result<String> {
    if s.chars().any(|c| c.is_control() || c == ':') {
        return Err(invalid(format!(
            "{what} {s:?} may hold no control character or `:`"
        )));
    }
    let p =
        crate::fs::path::NormPath::parse(s).map_err(|e| invalid(format!("{what} {s:?}: {e}")))?;
    Ok(p.to_string())
}

impl MountSpec {
    /// The source, checked: a volume key or an absolute path.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a relative path or a bad name.
    pub fn parsed_source(&self) -> Result<MountSource> {
        if self.source.starts_with('/') {
            return Ok(MountSource::Bind(abs_path("mount source", &self.source)?));
        }
        if self.source.contains('/') || self.source.starts_with('.') {
            return Err(invalid(format!(
                "mount source {:?} is relative: a directory of the project is a `data` entry; \
                 any other host path is absolute",
                self.source
            )));
        }
        plain("volume", &self.source)?;
        Ok(MountSource::Volume(self.source.clone()))
    }
}

/// One long-syntax entry of a service's `volumes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeEntry {
    /// `bind` or `volume`.
    pub kind: &'static str,
    /// The source as written (an absolute path, `${PROJECT_BASE_PATH}/x`,
    /// a volume key).
    pub source: String,
    pub target: String,
    pub read_only: bool,
}

/// Where a service is rendered: the networks the call knows, the node's
/// `lan_ip`, the mounts the caller adds (a service's data directories), and
/// the services `depends_on` may name.
#[derive(Debug, Clone, Default)]
pub struct Layout<'a> {
    /// The project's own internal network key (`net-<project>`), when the
    /// service joins it.
    pub own: Option<&'a str>,
    /// The project's reverse-proxy network key (`net-rp-<slug>`), for a
    /// routed service.
    pub rp_net: Option<&'a str>,
    pub lan_ip: Option<std::net::IpAddr>,
    /// Mounts rendered before the service's own `mounts`.
    pub volumes: Vec<VolumeEntry>,
    /// Services `depends_on` may name besides the service itself.
    pub known_services: Vec<String>,
}

/// The healthcheck lines of `s`.
fn healthcheck_lines(out: &mut String, s: &ScaffoldService) -> Result<()> {
    match (&s.healthcheck, &s.no_healthcheck) {
        (Some(t), None) => {
            let test: Vec<String> = match t {
                HealthcheckTest::Shell(cmd) => {
                    one_line("healthcheck", cmd, 512)?;
                    vec!["CMD-SHELL".to_string(), cmd.clone()]
                }
                HealthcheckTest::Exec(argv) => {
                    if argv.is_empty() || argv.len() > 32 {
                        return Err(invalid(format!(
                            "service {}: a healthcheck argv has 1 to 32 parts",
                            s.name
                        )));
                    }
                    for a in argv {
                        one_line("healthcheck argument", a, 512)?;
                    }
                    std::iter::once("CMD".to_string())
                        .chain(argv.iter().cloned())
                        .collect()
                }
            };
            // The caller's words are literal, as `quoted_value` writes them.
            let test: Vec<String> = test.iter().map(|t| literal(t)).collect();
            let quoted = serde_json::to_string(&test).unwrap_or_default();
            let _ = writeln!(out, "    healthcheck:");
            let _ = writeln!(out, "      test: {quoted}");
            let _ = writeln!(out, "      interval: 30s");
            Ok(())
        }
        (None, Some(why)) => {
            one_line("no_healthcheck", why, 200)?;
            let _ = writeln!(out, "    healthcheck: {{disable: true}}  # {why}");
            Ok(())
        }
        (Some(_), Some(_)) => Err(invalid(format!(
            "service {}: give healthcheck or no_healthcheck, not both",
            s.name
        ))),
        (None, None) => Err(healthcheck_required(&s.name)),
    }
}

/// The `volumes` lines of `s`: the probe, the layout's, then its own.
fn volume_lines(out: &mut String, s: &ScaffoldService, l: &Layout<'_>) -> Result<()> {
    let mut volumes: Vec<VolumeEntry> = l.volumes.clone();
    for m in &s.mounts {
        let target = abs_path("mount target", &m.target)?;
        let (kind, source) = match m.parsed_source()? {
            MountSource::Volume(v) => ("volume", v),
            MountSource::Bind(p) => ("bind", p),
        };
        volumes.push(VolumeEntry {
            kind,
            source,
            target,
            read_only: m.read_only,
        });
    }
    let mut targets = std::collections::BTreeSet::new();
    if s.probe {
        targets.insert("/probe");
    }
    for v in &volumes {
        if !targets.insert(v.target.as_str()) {
            return Err(invalid(format!(
                "service {}: two mounts at {}",
                s.name, v.target
            )));
        }
    }
    if s.probe || !volumes.is_empty() {
        let _ = writeln!(out, "    volumes:");
    }
    if s.probe {
        let _ = writeln!(out, "      - type: image");
        let _ = writeln!(
            out,
            "        source: {PROBE_IMAGE}  # single static binary; runs in a scratch image"
        );
        let _ = writeln!(out, "        target: /probe");
        let _ = writeln!(out, "        read_only: true");
        let _ = writeln!(out, "        image:");
        let _ = writeln!(out, "          subpath: bin");
    }
    for v in &volumes {
        let _ = writeln!(out, "      - type: {}", v.kind);
        let _ = writeln!(
            out,
            "        source: {}",
            serde_json::to_string(&v.source).unwrap_or_default()
        );
        let _ = writeln!(
            out,
            "        target: {}",
            serde_json::to_string(&v.target).unwrap_or_default()
        );
        if v.read_only {
            let _ = writeln!(out, "        read_only: true");
        }
    }
    Ok(())
}

/// The `networks` and `labels` lines of `s`.
fn network_and_label_lines(out: &mut String, s: &ScaffoldService, l: &Layout<'_>) -> Result<()> {
    let mut nets: Vec<String> = Vec::new();
    if let Some(own) = l.own {
        nets.push(format!("      {own}: {{}}"));
    }
    if s.routed
        && let Some(n) = l.rp_net
    {
        nets.push(format!("      {n}: {{}}"));
    }
    for n in &s.networks {
        plain("network", n)?;
        let line = format!("      {n}: {{}}");
        let special = (s.egress && n == NET_INTERNET) || Some(n.as_str()) == l.own;
        if !special && !nets.contains(&line) {
            nets.push(line);
        }
    }
    if s.egress {
        nets.push(format!("      {NET_INTERNET}:\n        gw_priority: -1"));
    }
    if !nets.is_empty() {
        let _ = writeln!(out, "    networks:");
        for n in nets {
            let _ = writeln!(out, "{n}");
        }
    }
    let mut labels: Vec<(String, String)> = Vec::new();
    if s.routed
        && let Some(n) = l.rp_net
    {
        labels.push(("traefik.enable".into(), "\"true\"".into()));
        labels.push(("traefik.docker.network".into(), n.to_string()));
        if let Some(p) = s.port {
            labels.push((
                format!("traefik.http.services.{}.loadbalancer.server.port", s.name),
                format!("\"{p}\""),
            ));
        }
    }
    if s.temporary {
        labels.push((TEMPORARY_LABEL.into(), "\"true\"".into()));
    }
    for (k, v) in &s.labels {
        label_key_ok(k)?;
        if labels.iter().any(|(l, _)| l == k) {
            return Err(invalid(format!(
                "service {}: label {k} is the tool's own",
                s.name
            )));
        }
        labels.push((k.clone(), quoted_value("label value", v, 1024)?));
    }
    if !labels.is_empty() {
        let _ = writeln!(out, "    labels:");
        for (k, v) in labels {
            let _ = writeln!(out, "      {k}: {v}");
        }
    }
    Ok(())
}

/// Check `s` and write its block to `out`: the `  <name>:` line at indent
/// 2 and its body, 2 spaces per level.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: a bad name, image, reason, healthcheck,
/// command, environment, label or mount, a digest, a pinned tag without a
/// reason, both a healthcheck and `no_healthcheck`, a routed service
/// without a reverse-proxy network, a port on an unrouted one, a published
/// port without a `lan_ip`, a `depends_on` naming an unknown service or
/// itself, two mounts at one target. [`HlError::Denied`]
/// (`lifecycle:healthcheck_required`): neither a healthcheck nor a reason
/// for none.
pub fn render_service(out: &mut String, s: &ScaffoldService, l: &Layout<'_>) -> Result<()> {
    plain("service", &s.name)?;
    image_ok(&s.image)?;
    if s.routed && l.rp_net.is_none() {
        return Err(invalid(format!(
            "service {} is routed, but there is no reverse-proxy network (a scaffold's \
             `route`, or the project's net-rp-* network from homelab_project_route)",
            s.name
        )));
    }
    if s.port.is_some() && !s.routed {
        return Err(invalid(format!(
            "service {}: a port is for a routed service",
            s.name
        )));
    }
    if s.image.contains('@') {
        return Err(invalid(format!(
            "service {}: a digest is refused; use :latest",
            s.name
        )));
    }
    let pinned = tag_of(&s.image).is_some_and(|t| t != "latest");
    let image_line = match (&s.pin_reason, pinned) {
        (Some(r), _) => {
            one_line("pin_reason", r, 200)?;
            format!("    image: {}  # {r}", s.image)
        }
        (None, false) => format!("    image: {}", s.image),
        (None, true) => {
            return Err(invalid(format!(
                "service {}: image {} is pinned; give pin_reason, or use :latest",
                s.name, s.image
            )));
        }
    };
    let ip = match (s.publish.is_empty(), l.lan_ip) {
        (true, _) => None,
        (false, Some(ip)) => Some(ip),
        (false, None) => {
            return Err(invalid(format!(
                "service {}: the node has no lan_ip in the inventory to publish on",
                s.name
            )));
        }
    };
    let _ = writeln!(out, "  {}:", s.name);
    let _ = writeln!(out, "{image_line}");
    let _ = writeln!(
        out,
        "    restart: {}",
        s.restart.unwrap_or(Restart::UnlessStopped).as_yaml()
    );
    let _ = writeln!(out, "    security_opt: [no-new-privileges:true]");
    match &s.command {
        None => {}
        Some(CommandSpec::Shell(c)) => {
            one_line("command", c, 4096)?;
            let _ = writeln!(out, "    command: {}", quoted_value("command", c, 4096)?);
        }
        Some(CommandSpec::Exec(argv)) => {
            if argv.is_empty() || argv.len() > 32 {
                return Err(invalid(format!(
                    "service {}: a command argv has 1 to 32 parts",
                    s.name
                )));
            }
            let parts = argv
                .iter()
                .map(|a| quoted_value("command argument", a, 1024))
                .collect::<Result<Vec<_>>>()?;
            let _ = writeln!(out, "    command: [{}]", parts.join(", "));
        }
    }
    if !s.environment.is_empty() {
        let _ = writeln!(out, "    environment:");
        for (k, v) in &s.environment {
            env_key_ok(k)?;
            let _ = writeln!(
                out,
                "      {k}: {}",
                quoted_value("environment value", v, 4096)?
            );
        }
    }
    if !s.depends_on.is_empty() {
        let _ = writeln!(out, "    depends_on:");
        let mut seen = std::collections::BTreeSet::new();
        for d in &s.depends_on {
            plain("depends_on", d)?;
            if d == &s.name || !l.known_services.contains(d) {
                return Err(invalid(format!(
                    "service {}: depends_on {d:?} is not another service of the project",
                    s.name
                )));
            }
            if seen.insert(d.as_str()) {
                let _ = writeln!(out, "      - {d}");
            }
        }
    }
    volume_lines(out, s, l)?;
    healthcheck_lines(out, s)?;
    if let Some(ip) = ip {
        let _ = writeln!(out, "    ports:");
        for p in &s.publish {
            let host = match ip {
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
                std::net::IpAddr::V4(v4) => v4.to_string(),
            };
            let _ = writeln!(out, "      - \"{host}:{}:{}\"", p.host, p.container);
        }
    }
    network_and_label_lines(out, s, l)
}

/// The compose file of project `project` with `services`, routed through
/// `slug` when given; ports are published on `lan_ip`. A network a service
/// joins beyond the project's own, its route and `net-internet` is declared
/// external; a named volume a service mounts is declared.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: no service, a duplicate name, and everything
/// [`render_service`] refuses. [`HlError::Denied`]
/// (`lifecycle:healthcheck_required`): a service with neither a healthcheck
/// nor a reason for none.
pub fn compose(
    project: &str,
    slug: Option<&str>,
    lan_ip: Option<std::net::IpAddr>,
    services: &[ScaffoldService],
) -> Result<String> {
    if services.is_empty() {
        return Err(invalid("a scaffold needs at least one service"));
    }
    let own = format!("{NET_PREFIX}{project}");
    let rp_net = slug.map(rp::network);
    let mut seen = std::collections::BTreeSet::new();
    let names: Vec<String> = services.iter().map(|s| s.name.clone()).collect();
    let mut out = format!("name: {project}\n\nservices:\n");
    let mut joined: Vec<String> = Vec::new();
    let mut named_volumes: Vec<String> = Vec::new();
    for s in services {
        if !seen.insert(s.name.as_str()) {
            return Err(invalid(format!("service {} is named twice", s.name)));
        }
        let layout = Layout {
            own: Some(&own),
            rp_net: rp_net.as_deref(),
            lan_ip,
            volumes: Vec::new(),
            known_services: names.clone(),
        };
        render_service(&mut out, s, &layout)?;
        for n in &s.networks {
            let special = *n == own || Some(n) == rp_net.as_ref() || n == NET_INTERNET;
            if !special && !joined.contains(n) {
                joined.push(n.clone());
            }
        }
        for m in &s.mounts {
            if let MountSource::Volume(v) = m.parsed_source()?
                && !named_volumes.contains(&v)
            {
                named_volumes.push(v);
            }
        }
    }
    let _ = writeln!(out, "\nnetworks:");
    let _ = writeln!(out, "  {own}:\n    name: {own}\n    internal: true");
    let routed = services.iter().any(|s| s.routed)
        || services
            .iter()
            .any(|s| rp_net.as_ref().is_some_and(|n| s.networks.contains(n)));
    if let Some(n) = &rp_net
        && routed
    {
        let _ = writeln!(out, "  {n}:\n    name: {n}\n    external: true");
    }
    if services
        .iter()
        .any(|s| s.egress || s.networks.iter().any(|n| n == NET_INTERNET))
    {
        let _ = writeln!(
            out,
            "  {NET_INTERNET}:\n    name: {NET_INTERNET}\n    external: true"
        );
    }
    for n in &joined {
        let _ = writeln!(out, "  {n}:\n    name: {n}\n    external: true");
    }
    if !named_volumes.is_empty() {
        let _ = writeln!(out, "\nvolumes:");
        for v in &named_volumes {
            let _ = writeln!(out, "  {v}: {{}}");
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use hlctrl_priv::proto::docker_ops::{StandardsFile, StandardsSources};

    use super::*;
    use crate::standards::{Severity, Target};

    fn svc(name: &str, routed: bool, egress: bool) -> ScaffoldService {
        ScaffoldService {
            name: name.into(),
            image: "nginx:1".into(),
            pin_reason: Some("major pin".into()),
            healthcheck: Some(HealthcheckTest::Shell("true".into())),
            routed,
            egress,
            port: routed.then_some(80),
            ..ScaffoldService::default()
        }
    }

    /// The scaffold, as compose would render it (the template is explicit:
    /// every network named, nothing interpolated).
    fn sources(text: &str) -> StandardsSources {
        let yaml: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(text).unwrap();
        StandardsSources {
            project_dir: "/srv/app".into(),
            files: vec![StandardsFile {
                path: "/srv/app/compose.yaml".into(),
                text: text.into(),
                // The `.env` the create's `env` step writes.
                base_path: Some("/srv/app".into()),
                ..StandardsFile::default()
            }],
            render: serde_json::to_value(yaml).unwrap(),
            omitted: vec![],
            networks: Default::default(),
            image_healthchecks: Default::default(),
            image_tools: Default::default(),
        }
    }

    /// A Unicode line break (NEL, U+2028, U+2029) is refused in a caller's
    /// one-line field and quoted value, as a control character is: compose
    /// would break the line there.
    #[test]
    fn unicode_line_breaks_are_refused_in_caller_values() {
        for sep in ['\u{85}', '\u{2028}', '\u{2029}', '\u{1b}'] {
            let s = format!("a{sep}b");
            assert!(one_line("x", &s, 100).is_err(), "{sep:?}");
            assert!(quoted_value("x", &s, 100).is_err(), "{sep:?}");
        }
        one_line("x", "a\u{a0}b", 100).unwrap();
        quoted_value("x", "a\u{a0}b", 100).unwrap();
    }

    /// A caller's environment, label, command and healthcheck values are
    /// literal: written with every `$` doubled, so the file interpolates
    /// nothing in them, and compose's `$$` -> `$` gives back what was asked;
    /// the generated `${PROJECT_BASE_PATH}` of a data bind still
    /// interpolates.
    #[test]
    fn caller_values_are_literal_to_compose() {
        let values = ["pa$$word", "$apr1$hash", "${X}"];
        let mut s = svc("web", false, false);
        s.healthcheck = Some(HealthcheckTest::Exec(vec!["check".into(), "${X}".into()]));
        s.command = Some(CommandSpec::Exec(
            values.iter().map(|v| (*v).to_string()).collect(),
        ));
        for (i, v) in values.iter().enumerate() {
            s.environment.insert(format!("V{i}"), (*v).to_string());
            s.labels.insert(format!("x.v{i}"), (*v).to_string());
        }
        // A data bind, as `homelab_service_create` adds one.
        let layout = Layout {
            volumes: vec![VolumeEntry {
                kind: "bind",
                source: "${PROJECT_BASE_PATH}/data".into(),
                target: "/data".into(),
                read_only: false,
            }],
            ..Layout::default()
        };
        let mut text = String::from("services:\n");
        render_service(&mut text, &s, &layout).unwrap();
        let y: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&text).unwrap();
        let web = &y["services"]["web"];
        let compose_reads = |v: &hlctrl_priv::yaml::Value| {
            let raw = v.as_str().unwrap();
            assert!(
                crate::lifecycle::service::interpolated_vars(raw).is_empty(),
                "{raw:?} interpolates: {text}"
            );
            raw.replace("$$", "$")
        };
        for (i, v) in values.iter().enumerate() {
            assert_eq!(compose_reads(&web["environment"][format!("V{i}")]), *v);
            assert_eq!(compose_reads(&web["labels"][format!("x.v{i}")]), *v);
            assert_eq!(compose_reads(&web["command"][i]), *v);
        }
        assert_eq!(compose_reads(&web["healthcheck"]["test"][2]), "${X}");
        let source = web["volumes"][0]["source"].as_str().unwrap();
        assert_eq!(
            crate::lifecycle::service::interpolated_vars(source),
            std::collections::BTreeSet::from(["PROJECT_BASE_PATH".to_string()]),
            "{text}"
        );
    }

    /// The whole-file scaffold (`homelab_project_create`) writes caller
    /// values literal too.
    #[test]
    fn a_project_scaffold_writes_caller_dollars_doubled() {
        let mut s = svc("web", false, false);
        s.environment.insert("PW".into(), "pa$word".into());
        s.healthcheck = Some(HealthcheckTest::Shell("test \"$X\" = 1".into()));
        let text = compose("app", None, None, &[s]).unwrap();
        let y: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&text).unwrap();
        let web = &y["services"]["web"];
        assert_eq!(web["environment"]["PW"].as_str(), Some("pa$$word"));
        assert_eq!(
            web["healthcheck"]["test"][1].as_str(),
            Some("test \"$$X\" = 1")
        );
    }

    #[test]
    fn the_scaffold_passes_the_compose_standards() {
        let cfg = crate::lifecycle::testing::standards();
        let mut web = svc("web", true, false);
        web.healthcheck = Some(HealthcheckTest::Shell(
            "wget -qO- http://127.0.0.1/ \"x\" || exit 1".into(),
        ));
        web.publish = vec![PublishPort {
            host: 8080,
            container: 80,
        }];
        let mut worker = svc("worker", false, true);
        worker.image = "busybox".into();
        worker.pin_reason = None;
        worker.healthcheck = None;
        worker.no_healthcheck = Some("a one-shot worker: nothing listens".into());
        worker.command = Some(CommandSpec::Exec(vec!["sleep".into(), "1".into()]));
        worker.environment = [("TZ".to_string(), "UTC".to_string())].into();
        worker.depends_on = vec!["web".into()];
        worker.temporary = true;
        let mut probe = svc("probe", false, false);
        probe.probe = true;
        probe.healthcheck = Some(HealthcheckTest::Exec(vec![
            "/probe/busybox".into(),
            "wget".into(),
            "-qO-".into(),
            "http://127.0.0.1/".into(),
        ]));
        let lan: std::net::IpAddr = "192.168.1.10".parse().unwrap();
        let text = compose("app", Some("app"), Some(lan), &[web, worker, probe]).unwrap();
        let findings = crate::standards::check(
            &cfg,
            Target {
                node: "box4",
                project: "app",
                lan_ip: Some(lan),
            },
            &sources(&text),
            &[],
        );
        let errors: Vec<String> = findings
            .iter()
            .filter(|f| {
                f.severity == Severity::Error || f.rule == crate::standards::Rule::PortBindAddress
            })
            .map(crate::standards::Finding::line_text)
            .collect();
        assert!(errors.is_empty(), "{text}\n{errors:#?}");
        assert!(text.contains("traefik.docker.network: net-rp-app"));
        assert!(text.contains("      net-internet:\n        gw_priority: -1\n"));
        assert!(!text.contains("./"));
        assert!(text.contains("    image: nginx:1  # major pin\n"));
        assert!(text.contains("      - \"192.168.1.10:8080:80\"\n"));
        assert!(text.contains("    command: [\"sleep\", \"1\"]\n"), "{text}");
        assert!(text.contains("      TZ: \"UTC\"\n"), "{text}");
        assert!(
            text.contains("      hlctrl.temporary: \"true\"\n"),
            "{text}"
        );
        assert!(text.contains("    depends_on:\n      - web\n"), "{text}");
        assert!(
            text.contains(
                "    healthcheck: {disable: true}  # a one-shot worker: nothing listens\n"
            )
        );
        assert!(
            text.contains(
                "      test: [\"CMD\",\"/probe/busybox\",\"wget\",\"-qO-\",\"http://127.0.0.1/\"]\n"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "      test: [\"CMD-SHELL\",\"wget -qO- http://127.0.0.1/ \\\"x\\\" || exit 1\"]\n"
            ),
            "{text}"
        );
        // It parses as the compose it says it is.
        let v: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&text).unwrap();
        assert_eq!(
            v["services"]["worker"]["labels"][TEMPORARY_LABEL],
            hlctrl_priv::yaml::Value::String("true".into())
        );
    }

    #[test]
    fn mounts_name_a_volume_or_an_absolute_path() {
        let mut s = svc("web", false, false);
        s.mounts = vec![
            MountSpec {
                source: "cache".into(),
                target: "/cache".into(),
                read_only: false,
            },
            MountSpec {
                source: "/srv/media".into(),
                target: "/media".into(),
                read_only: true,
            },
        ];
        let text = compose("app", None, None, std::slice::from_ref(&s)).unwrap();
        let v: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&text).unwrap();
        let vols = v["services"]["web"]["volumes"].as_sequence().unwrap();
        assert_eq!(vols[0]["type"].as_str(), Some("volume"));
        assert_eq!(vols[1]["source"].as_str(), Some("/srv/media"));
        assert_eq!(vols[1]["read_only"].as_bool(), Some(true));
        assert!(v["volumes"]["cache"].is_mapping(), "{text}");
        for bad in ["./data", "data/x", "/a/../b", "/a:b"] {
            s.mounts[0].source = bad.into();
            assert!(
                compose("app", None, None, std::slice::from_ref(&s)).is_err(),
                "{bad}"
            );
        }
        s.mounts[0].source = "cache".into();
        s.mounts[1].target = "/cache".into();
        assert!(compose("app", None, None, &[s]).is_err(), "two at /cache");
    }

    #[test]
    fn a_service_needs_a_healthcheck_or_the_reason_it_has_none() {
        let c = |svcs: &[ScaffoldService]| compose("app", None, None, svcs);
        let mut s = svc("web", false, false);
        s.healthcheck = None;
        let e = c(std::slice::from_ref(&s)).unwrap_err();
        let env = crate::error::envelope(&e);
        assert_eq!(env["rule"], "lifecycle:healthcheck_required", "{env}");
        assert_eq!(env["hints"][0]["usage_section"], "standards", "{env}");
        s.no_healthcheck = Some(String::new());
        assert!(matches!(
            c(std::slice::from_ref(&s)),
            Err(HlError::InvalidInput { .. })
        ));
        s.healthcheck = Some(HealthcheckTest::Shell("true".into()));
        s.no_healthcheck = Some("both".into());
        assert!(matches!(
            c(std::slice::from_ref(&s)),
            Err(HlError::InvalidInput { .. })
        ));
        s.no_healthcheck = None;
        s.healthcheck = Some(HealthcheckTest::Exec(vec![]));
        assert!(matches!(c(&[s]), Err(HlError::InvalidInput { .. })));
        // The wire forms: a string or an array.
        let v: ScaffoldService = serde_json::from_value(serde_json::json!({
            "name": "a", "image": "x", "healthcheck": ["/probe/busybox", "true"]
        }))
        .unwrap();
        assert!(matches!(v.healthcheck, Some(HealthcheckTest::Exec(_))));
    }

    #[test]
    fn bad_scaffolds_are_refused() {
        let c = |svcs: &[ScaffoldService]| compose("app", None, None, svcs);
        assert!(c(&[]).is_err());
        assert!(c(&[svc("web", true, false)]).is_err());
        assert!(c(&[svc("web", false, false), svc("web", false, false)]).is_err());
        let mut s = svc("web", false, false);
        s.port = Some(80);
        assert!(c(&[s]).is_err());
        let mut s = svc("web", false, false);
        s.image = "x y".into();
        assert!(c(&[s]).is_err());
        assert!(c(&[svc("Web", false, false)]).is_err());
        let mut s = svc("web", false, false);
        s.pin_reason = None;
        assert!(c(&[s]).is_err(), "a pinned tag needs a reason");
        let mut s = svc("web", false, false);
        s.image = "nginx@sha256:abc".into();
        assert!(c(&[s]).is_err(), "a digest");
        let mut s = svc("web", false, false);
        s.pin_reason = Some("two\nlines".into());
        assert!(c(&[s]).is_err());
        let mut s = svc("web", false, false);
        s.publish = vec![PublishPort {
            host: 80,
            container: 80,
        }];
        assert!(c(&[s]).is_err(), "no lan_ip to publish on");
        let mut s = svc("web", false, false);
        s.depends_on = vec!["db".into()];
        assert!(c(&[s]).is_err(), "depends_on an unknown service");
        let mut s = svc("web", false, false);
        s.environment = [("1BAD".to_string(), "x".to_string())].into();
        assert!(c(&[s]).is_err(), "a bad environment name");
        let mut s = svc("web", false, false);
        s.labels = [("traefik.enable".to_string(), "x".to_string())].into();
        s.routed = false;
        assert!(c(&[s.clone()]).is_ok(), "a user label on an unrouted one");
        s.temporary = true;
        s.labels = [(TEMPORARY_LABEL.to_string(), "x".to_string())].into();
        assert!(c(&[s]).is_err(), "the tool's own label");
    }
}
