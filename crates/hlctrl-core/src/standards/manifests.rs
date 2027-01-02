//! The standards on a k3s application's manifests: the rules of
//! [`super::Rule`] that say something of a pod, under the same `server.yaml`
//! section, exceptions (`project` is the application, `service` the workload)
//! and roles as the compose ones.
//!
//! Two differ. A container without a probe is a warning
//! ([`Rule::Healthcheck`]): a manifest has no place to say why there is none.
//! And a comment counts for every container that the line it explains sets the
//! image or the capability of.

use hlctrl_priv::proto::kube_write::{KubeApp, KubeSources, RenderedContainer, SourceLine};
use hlctrl_priv::proto::role::CallerKind;

use super::{
    Finding, FindingKind, Rule, Severity, StandardsConfig, StandardsReport, Target, refusal_of,
};
use crate::error::HlError;

/// What a finding, a summary and a refusal call these.
const WHAT: &str = "manifest";

/// The kinds whose pods are to stay up, and so are probed.
const SERVING: &[&str] = &["Deployment", "StatefulSet", "DaemonSet"];

/// The report on `app` of `node`, refusing no one. `None` when the checks are
/// off, or the helper did not say what they need.
pub fn report(
    cfg: Option<&StandardsConfig>,
    node: &str,
    app: &KubeApp,
    sources: Option<&KubeSources>,
) -> Option<StandardsReport> {
    let cfg = cfg.filter(|c| c.enabled)?;
    let mut findings = check(sources?);
    for f in &mut findings {
        f.excepted = cfg
            .exception(node, app.as_str(), f.service.as_deref(), f.rule)
            .map(str::to_string);
    }
    Some(StandardsReport::of(WHAT, findings))
}

/// [`report`], for an apply by a caller of `kind`.
///
/// # Errors
///
/// As [`super::judge`]: a tenant's, when a finding refuses it.
pub fn judge(
    cfg: Option<&StandardsConfig>,
    kind: CallerKind,
    node: &str,
    app: &KubeApp,
    sources: Option<&KubeSources>,
) -> Result<Option<StandardsReport>, HlError> {
    let report = report(cfg, node, app, sources);
    if let Some(r) = &report
        && kind == CallerKind::Tenant
        && r.findings.iter().any(Finding::refuses_tenant)
    {
        let target = Target {
            node,
            project: app.as_str(),
            lan_ip: None,
        };
        return Err(refusal_of("k3s application", WHAT, target, &r.findings));
    }
    Ok(report)
}

fn commented(l: &SourceLine) -> bool {
    match &l.above {
        Some(a) => super::yaml::has_comment(&format!("{a}\n{}", l.text), 2),
        None => super::yaml::has_comment(&l.text, 1),
    }
}

/// The value of `key` on the line `l`, without its quotes and comment.
fn value<'a>(l: &'a SourceLine, key: &str) -> Option<&'a str> {
    let text = l.text.trim_start().trim_start_matches("- ").trim_start();
    let v = text.strip_prefix(key)?.strip_prefix(':')?;
    let v = v.split(" #").next().unwrap_or(v).trim();
    Some(v.trim_matches(['"', '\'']))
}

struct Check<'a> {
    c: &'a RenderedContainer,
    out: &'a mut Vec<Finding>,
}

impl Check<'_> {
    fn push(&mut self, rule: Rule, at: Option<&SourceLine>, message: String, fix: String) {
        let severity = match rule {
            Rule::Healthcheck => Severity::Warning,
            r => r.severity(),
        };
        self.out.push(Finding {
            rule,
            severity,
            service: Some(self.c.workload.name.clone()),
            file: at.map(|l| l.file.clone()),
            line: at.and_then(|l| usize::try_from(l.line).ok()),
            quote: at.map(|l| l.text.trim_start().to_string()),
            message: format!(
                "container {} of {}: {message}",
                self.c.name, self.c.workload
            ),
            fix,
            excepted: None,
            kind: FindingKind::File,
            gw: None,
            suggestion: None,
        });
    }
}

fn check(s: &KubeSources) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in &s.containers {
        let mut at = Check { c, out: &mut out };
        image(&mut at, &s.lines);
        if c.privileged {
            at.push(
                Rule::Privileged,
                None,
                "it is privileged".into(),
                "add the one capability or device it needs instead".into(),
            );
        } else if !c.no_new_privileges {
            at.push(
                Rule::NoNewPrivileges,
                None,
                "it may gain privileges".into(),
                "set `securityContext: {allowPrivilegeEscalation: false}` on the container".into(),
            );
        }
        for cap in &c.cap_add {
            let lines = || {
                s.lines.iter().filter(|l| {
                    value(l, "image").is_none()
                        && l.text
                            .split(|x: char| !x.is_ascii_alphanumeric() && x != '_')
                            .any(|w| w == cap)
                })
            };
            let bare = lines().find(|l| !commented(l));
            let short = cap.strip_prefix("CAP_").unwrap_or(cap);
            if matches!(short, "SYS_ADMIN" | "NET_ADMIN" | "SYS_PTRACE" | "ALL") {
                at.push(
                    Rule::CapAddDangerous,
                    bare.or_else(|| lines().next()),
                    format!("it adds {cap}"),
                    "drop it unless the service cannot work without it".into(),
                );
            }
            if bare.is_some() || lines().next().is_none() {
                at.push(
                    Rule::CapAddReason,
                    bare,
                    format!("it adds {cap} with no comment saying why"),
                    format!("say why on its line: `- {cap}  # <why>`"),
                );
            }
        }
        if !c.probed && !c.init && SERVING.contains(&c.workload.kind.as_str()) {
            at.push(
                Rule::Healthcheck,
                None,
                "it has no probe".into(),
                "add a `readinessProbe` that asks the service itself".into(),
            );
        }
    }
    out
}

/// An image runs `latest`. Another tag needs a comment where the manifests
/// write it, or where a kustomization's `images` sets it.
fn image(at: &mut Check<'_>, lines: &[SourceLine]) {
    let image = at.c.image.as_str();
    let repo = super::image_repo(image);
    if image.contains('@') {
        let line = lines.iter().find(|l| value(l, "image") == Some(image));
        at.push(
            Rule::ImageDigest,
            line,
            format!("image {image} is pinned by digest"),
            format!("use {repo}:latest, or a major tag where a major update can break it"),
        );
        return;
    }
    let slash = image.rfind('/').map_or(0, |i| i + 1);
    let Some((_, tag)) = image[slash..].split_once(':') else {
        return;
    };
    if tag == "latest" {
        return;
    }
    let mut written: Vec<&SourceLine> = lines
        .iter()
        .filter(|l| value(l, "image") == Some(image))
        .collect();
    if written.is_empty() {
        written.extend(lines.iter().filter(|l| value(l, "newTag") == Some(tag)));
    }
    let bare = written.iter().find(|l| !commented(l)).copied();
    if bare.is_none() && !written.is_empty() {
        return;
    }
    at.push(
        Rule::ImagePin,
        bare,
        format!("image {image} is pinned to {tag:?} with no comment saying why"),
        format!(
            "use {repo}:latest, or keep the tag and say why on its line: \
             `image: {image}  # <why this tag>`"
        ),
    );
}

#[cfg(test)]
mod tests {
    use hlctrl_priv::proto::kube_write::ObjectRef;

    use super::*;

    fn container(image: &str) -> RenderedContainer {
        RenderedContainer {
            workload: ObjectRef {
                kind: "Deployment".into(),
                namespace: "media".into(),
                name: "web".into(),
            },
            name: "web".into(),
            image: image.into(),
            init: false,
            probed: true,
            privileged: false,
            no_new_privileges: true,
            cap_add: Vec::new(),
        }
    }

    fn line(text: &str, above: Option<&str>) -> SourceLine {
        SourceLine {
            file: "app.yaml".into(),
            line: 7,
            text: text.into(),
            above: above.map(Into::into),
        }
    }

    fn rules(c: RenderedContainer, lines: Vec<SourceLine>) -> Vec<&'static str> {
        check(&KubeSources {
            containers: vec![c],
            lines,
        })
        .iter()
        .map(|f| f.rule.id())
        .collect()
    }

    #[test]
    fn an_image_runs_latest_or_says_why_not() {
        for (image, text, above, want) in [
            ("nginx", "- image: nginx", None, &[][..]),
            ("r.io:5000/a/nginx", "image: x", None, &[]),
            ("nginx:latest", "image: nginx:latest", None, &[]),
            (
                "postgres:16",
                "image: postgres:16",
                None,
                &["standards:image_pin"],
            ),
            (
                "postgres:16",
                "- image: \"postgres:16\"  # a major breaks it",
                None,
                &[],
            ),
            (
                "postgres:16",
                "image: postgres:16",
                Some("  # a major breaks it"),
                &[],
            ),
            (
                "postgres:16",
                "newTag: \"16\" # a major breaks it",
                None,
                &[],
            ),
            (
                "postgres:16",
                "newTag: '16'",
                None,
                &["standards:image_pin"],
            ),
            // Set where no line shows it.
            (
                "postgres:16",
                "image: postgres",
                None,
                &["standards:image_pin"],
            ),
            (
                "a@sha256:00",
                "image: a@sha256:00 # why",
                None,
                &["standards:image_digest"],
            ),
        ] {
            assert_eq!(
                rules(container(image), vec![line(text, above)]),
                want,
                "{image} {text}"
            );
        }
    }

    #[test]
    fn what_a_container_may_do() {
        let mut c = container("a");
        c.no_new_privileges = false;
        c.probed = false;
        assert_eq!(
            rules(c.clone(), vec![]),
            ["standards:no_new_privileges", "standards:healthcheck"]
        );
        c.init = true;
        c.privileged = true;
        assert_eq!(rules(c, vec![]), ["standards:privileged"]);

        let mut c = container("a");
        c.cap_add = vec!["NET_RAW".into()];
        assert_eq!(
            rules(c.clone(), vec![line("- NET_RAW", None)]),
            ["standards:cap_add_reason"]
        );
        let why = || vec![line("- NET_RAW # pings", None)];
        assert!(rules(c.clone(), why()).is_empty());
        c.cap_add = vec!["NET_ADMIN".into()];
        assert_eq!(
            rules(c, vec![line("add: [NET_ADMIN] # a tunnel", None)]),
            ["standards:cap_add_dangerous"]
        );
    }

    /// The admin is told, a tenant refused, and an exception covers both.
    #[test]
    fn who_is_refused() {
        let parse = |exceptions: &str| {
            StandardsConfig::from_server_yaml(&format!(
                "standards:\n  enabled: true\n  traefik_project: traefik\n{exceptions}"
            ))
            .unwrap()
            .unwrap()
        };
        let app = KubeApp::parse("media").unwrap();
        let mut c = container("postgres:16");
        c.probed = false;
        let s = KubeSources {
            containers: vec![c],
            lines: vec![line("image: postgres:16", None)],
        };
        let run = |cfg: &StandardsConfig, kind| judge(Some(cfg), kind, "box4", &app, Some(&s));
        let plain = parse("");
        let r = run(&plain, CallerKind::Admin).unwrap().unwrap();
        assert_eq!(r.findings[0].line, Some(7));
        assert!(
            r.summary
                .starts_with("manifest standards: 2 finding(s): 1 error(s)")
        );
        let HlError::Denied { message, data } = run(&plain, CallerKind::Tenant).unwrap_err() else {
            panic!("not denied");
        };
        assert!(message.contains("the k3s application media"), "{message}");
        assert_eq!(super::super::refusal_rules(&data)[0], Rule::ImagePin);
        let excepted = parse(
            "  exceptions:\n    - {node: box4, project: media, service: web, \
             rules: [standards:image_pin], reason: r}\n",
        );
        assert!(run(&excepted, CallerKind::Tenant).is_ok());
        assert_eq!(
            judge(None, CallerKind::Tenant, "box4", &app, Some(&s)).unwrap(),
            None
        );
    }
}
