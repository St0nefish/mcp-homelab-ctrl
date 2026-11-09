//! The compose file `homelab_project_create` writes for a new project: the
//! homelab's network model, nothing else. Each service joins the project's
//! own internal network; a routed one also its `net-rp-<slug>` with the
//! traefik labels; an egress one `net-internet` in mapping form with
//! `gw_priority: -1`. No relative path, no published port. It passes the
//! compose standards with no error finding (the test holds it to that).

use std::fmt::Write as _;

use serde::Deserialize;

use super::rp;
use crate::error::{HlError, Result};
use crate::standards::NET_PREFIX;

/// The egress network a scaffolded service joins.
pub const NET_INTERNET: &str = "net-internet";

/// One service of a scaffold.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScaffoldService {
    /// The compose service name (`[a-z0-9][a-z0-9_-]*`).
    pub name: String,
    /// The image, a tag a major version pins (`nginx:1`).
    pub image: String,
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
/// `slug` when given.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: no service, a duplicate or bad name, a bad
/// image, a routed service without a slug, a port on an unrouted one.
pub fn compose(project: &str, slug: Option<&str>, services: &[ScaffoldService]) -> Result<String> {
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
        let _ = writeln!(out, "  {}:", s.name);
        let _ = writeln!(out, "    image: {}", s.image);
        let _ = writeln!(out, "    restart: unless-stopped");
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
        }
    }

    #[test]
    fn the_scaffold_passes_the_compose_standards() {
        let cfg = crate::lifecycle::testing::standards();
        let text = compose(
            "app",
            Some("app"),
            &[svc("web", true, false), svc("worker", false, true)],
        )
        .unwrap();
        let findings = crate::standards::check(
            &cfg,
            Target {
                node: "box4",
                project: "app",
            },
            &sources(&text),
            &[],
        );
        let errors: Vec<String> = findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .map(crate::standards::Finding::line_text)
            .collect();
        assert!(errors.is_empty(), "{text}\n{errors:#?}");
        assert!(text.contains("traefik.docker.network: net-rp-app"));
        assert!(text.contains("      net-internet:\n        gw_priority: -1\n"));
        assert!(!text.contains("./"));
    }

    #[test]
    fn bad_scaffolds_are_refused() {
        assert!(compose("app", None, &[]).is_err());
        assert!(compose("app", None, &[svc("web", true, false)]).is_err());
        assert!(
            compose(
                "app",
                None,
                &[svc("web", false, false), svc("web", false, false)]
            )
            .is_err()
        );
        let mut s = svc("web", false, false);
        s.port = Some(80);
        assert!(compose("app", None, &[s]).is_err());
        let mut s = svc("web", false, false);
        s.image = "x y".into();
        assert!(compose("app", None, &[s]).is_err());
        assert!(compose("app", None, &[svc("Web", false, false)]).is_err());
    }
}
