//! The compose file `homelab_project_create` writes for a new project: the
//! homelab's network model, nothing else. Each service joins the project's
//! own internal network; a routed one also its `net-rp-<slug>` with the
//! traefik labels; an egress one `net-internet` in mapping form with
//! `gw_priority: -1`. Every service has `no-new-privileges`, a healthcheck
//! (the caller's command, or a disable carrying the caller's reason as its
//! comment: one of the two is required), its published ports on the node's
//! `lan_ip`, and a tag other than `latest` commented with the caller's
//! reason. No relative path. It passes the compose standards with no error
//! finding (the test holds it to that).

use std::fmt::Write as _;

use serde::Deserialize;

use super::rp;
use crate::error::{HlError, Result};
use crate::standards::NET_PREFIX;

/// The image a scaffold `probe` mounts its static busybox from.
pub const PROBE_IMAGE: &str = "busybox:musl";

/// The egress network a scaffolded service joins.
pub const NET_INTERNET: &str = "net-internet";

/// One service of a scaffold.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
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
    /// with no shell: `["/probe/busybox", "wget", "-qO-", "http://127.0.0.1/"]`).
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
    /// no shell or HTTP client: `["/probe/busybox", "wget", ...]`.
    #[serde(default)]
    pub probe: bool,
    /// Ports published on the node's `lan_ip` (the node needs one).
    #[serde(default)]
    pub publish: Vec<PublishPort>,
    /// Behind traefik, on the project's `net-rp-<slug>` (needs `route`).
    #[serde(default)]
    pub routed: bool,
    /// On `net-internet`, for outbound traffic.
    #[serde(default)]
    pub egress: bool,
    /// The port traefik forwards to (routed services).
    #[serde(default)]
    pub port: Option<u16>,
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

/// The text the comment-borne fields may hold: one line, no control
/// character, not blank, at most `max` bytes.
fn one_line(what: &str, s: &str, max: usize) -> Result<()> {
    let ok = !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control);
    if ok {
        Ok(())
    } else {
        Err(HlError::InvalidInput {
            message: format!("{what} must be one non-blank line, at most {max} bytes"),
        })
    }
}

/// The tag of image reference `s` (`None`: no tag, so `latest`).
fn tag_of(s: &str) -> Option<&str> {
    let last = s.rsplit('/').next().unwrap_or(s);
    last.split_once(':').map(|(_, t)| t)
}

fn plain(what: &str, s: &str) -> Result<()> {
    let ok = s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err(HlError::InvalidInput {
            message: format!("{what} {s:?} must be [a-z0-9][a-z0-9_-]*, at most 64 characters"),
        })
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
        Err(HlError::InvalidInput {
            message: format!("image {s:?} is not an image reference"),
        })
    }
}

/// The compose file of project `project` with `services`, routed through
/// `slug` when given; ports are published on `lan_ip`.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: no service, a duplicate or bad name, a bad
/// image, a digest, a tag other than `latest` without a reason, a bad
/// reason or healthcheck, both a healthcheck and `no_healthcheck`, a routed
/// service without a slug, a port on an unrouted one, a published port
/// without a `lan_ip`. [`HlError::Denied`] (`lifecycle:healthcheck_required`):
/// a service with neither.
pub fn compose(
    project: &str,
    slug: Option<&str>,
    lan_ip: Option<std::net::IpAddr>,
    services: &[ScaffoldService],
) -> Result<String> {
    if services.is_empty() {
        return Err(HlError::InvalidInput {
            message: "a scaffold needs at least one service".into(),
        });
    }
    let own = format!("{NET_PREFIX}{project}");
    let rp_net = slug.map(rp::network);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = format!("name: {project}\n\nservices:\n");
    for s in services {
        plain("service", &s.name)?;
        image_ok(&s.image)?;
        if !seen.insert(s.name.as_str()) {
            return Err(HlError::InvalidInput {
                message: format!("service {} is named twice", s.name),
            });
        }
        if s.routed && rp_net.is_none() {
            return Err(HlError::InvalidInput {
                message: format!("service {} is routed, but the call has no route", s.name),
            });
        }
        if s.port.is_some() && !s.routed {
            return Err(HlError::InvalidInput {
                message: format!("service {}: a port is for a routed service", s.name),
            });
        }
        if s.image.contains('@') {
            return Err(HlError::InvalidInput {
                message: format!("service {}: a digest is refused; use :latest", s.name),
            });
        }
        let pinned = tag_of(&s.image).is_some_and(|t| t != "latest");
        let image_line = match (&s.pin_reason, pinned) {
            (Some(r), _) => {
                one_line("pin_reason", r, 200)?;
                format!("    image: {}  # {r}", s.image)
            }
            (None, false) => format!("    image: {}", s.image),
            (None, true) => {
                return Err(HlError::InvalidInput {
                    message: format!(
                        "service {}: image {} is pinned; give pin_reason, or use :latest",
                        s.name, s.image
                    ),
                });
            }
        };
        let ip = match (s.publish.is_empty(), lan_ip) {
            (true, _) => None,
            (false, Some(ip)) => Some(ip),
            (false, None) => {
                return Err(HlError::InvalidInput {
                    message: format!(
                        "service {}: the node has no lan_ip in the inventory to publish on",
                        s.name
                    ),
                });
            }
        };
        let _ = writeln!(out, "  {}:", s.name);
        let _ = writeln!(out, "{image_line}");
        let _ = writeln!(out, "    restart: unless-stopped");
        let _ = writeln!(out, "    security_opt: [no-new-privileges:true]");
        if s.probe {
            let _ = writeln!(out, "    volumes:");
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
        match (&s.healthcheck, &s.no_healthcheck) {
            (Some(t), None) => {
                let test: Vec<String> = match t {
                    HealthcheckTest::Shell(cmd) => {
                        one_line("healthcheck", cmd, 512)?;
                        vec!["CMD-SHELL".to_string(), cmd.clone()]
                    }
                    HealthcheckTest::Exec(argv) => {
                        if argv.is_empty() || argv.len() > 32 {
                            return Err(HlError::InvalidInput {
                                message: format!(
                                    "service {}: a healthcheck argv has 1 to 32 parts",
                                    s.name
                                ),
                            });
                        }
                        for a in argv {
                            one_line("healthcheck argument", a, 512)?;
                        }
                        std::iter::once("CMD".to_string())
                            .chain(argv.iter().cloned())
                            .collect()
                    }
                };
                let quoted = serde_json::to_string(&test).unwrap_or_default();
                let _ = writeln!(out, "    healthcheck:");
                let _ = writeln!(out, "      test: {quoted}");
                let _ = writeln!(out, "      interval: 30s");
            }
            (None, Some(why)) => {
                one_line("no_healthcheck", why, 200)?;
                let _ = writeln!(out, "    healthcheck: {{disable: true}}  # {why}");
            }
            (Some(_), Some(_)) => {
                return Err(HlError::InvalidInput {
                    message: format!(
                        "service {}: give healthcheck or no_healthcheck, not both",
                        s.name
                    ),
                });
            }
            (None, None) => return Err(healthcheck_required(&s.name)),
        }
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
        let _ = writeln!(out, "    networks:");
        let _ = writeln!(out, "      {own}: {{}}");
        if s.routed
            && let Some(n) = &rp_net
        {
            let _ = writeln!(out, "      {n}: {{}}");
        }
        if s.egress {
            let _ = writeln!(out, "      {NET_INTERNET}:");
            let _ = writeln!(out, "        gw_priority: -1");
        }
        if s.routed
            && let Some(n) = &rp_net
        {
            let _ = writeln!(out, "    labels:");
            let _ = writeln!(out, "      traefik.enable: \"true\"");
            let _ = writeln!(out, "      traefik.docker.network: {n}");
            if let Some(p) = s.port {
                let _ = writeln!(
                    out,
                    "      traefik.http.services.{}.loadbalancer.server.port: \"{p}\"",
                    s.name
                );
            }
        }
    }
    let _ = writeln!(out, "\nnetworks:");
    let _ = writeln!(out, "  {own}:\n    name: {own}\n    internal: true");
    if let Some(n) = &rp_net
        && services.iter().any(|s| s.routed)
    {
        let _ = writeln!(out, "  {n}:\n    name: {n}\n    external: true");
    }
    if services.iter().any(|s| s.egress) {
        let _ = writeln!(
            out,
            "  {NET_INTERNET}:\n    name: {NET_INTERNET}\n    external: true"
        );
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
            no_healthcheck: None,
            probe: false,
            publish: vec![],
            routed,
            egress,
            port: routed.then_some(80),
        }
    }

    /// The scaffold, as compose would render it (the template is explicit:
    /// every network named, nothing interpolated).
    fn sources(text: &str) -> StandardsSources {
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).unwrap();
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
    }
}
