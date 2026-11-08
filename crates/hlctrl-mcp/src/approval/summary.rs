//! The text the human approves: built by the server from what the call
//! resolved to, never from the agent's prose. Every value is quoted (as
//! JSON) and passed through `hlctrl_core::display_escape::escape_line`, so a
//! value cannot add a line or a terminal control; each item is cut at
//! [`ITEM_MAX`] bytes and the whole at [`SUMMARY_MAX`] bytes, marked where
//! cut. The same request always builds the same text, which is what
//! `homelab_approve` compares byte for byte.

use hlctrl_core::display_escape::escape_line;

use hlctrl_priv::proto::docker_ops::RenderItem;

use super::{ApprovalRequest, Reason};

/// Most bytes of one item line.
pub const ITEM_MAX: usize = 256;
/// Most bytes of the whole summary.
pub const SUMMARY_MAX: usize = 4096;

const CUT: &str = " …(cut)";

/// `s` cut at a character boundary to at most `max` bytes, marked when cut.
fn capped(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max.saturating_sub(CUT.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{CUT}", &s[..end])
}

/// A value quoted and escaped.
fn quoted(v: &serde_json::Value) -> String {
    escape_line(&v.to_string()).into_owned()
}

/// One reason's lines: one, or for [`Reason::NewItems`] a heading and one
/// line per distinct item (an item several services carry is one line
/// naming them all).
fn reason_lines(r: &Reason) -> Vec<String> {
    let one = match r {
        Reason::AlwaysTool => "every call of this tool asks for approval".to_string(),
        Reason::ExecPrivileged { container } => format!(
            "the command runs in container {}, which is privileged: root-equivalent on the node",
            quoted(&serde_json::Value::String(container.clone()))
        ),
        Reason::SelfTarget { what } => format!(
            "it acts on this server's own compose project: {}",
            escape_line(what)
        ),
        Reason::WriteOutsideRoots { path } => format!(
            "it writes {}, outside every policy root: a host file, not a project's",
            quoted(&serde_json::Value::String(path.clone()))
        ),
        Reason::RootItself { path } => format!(
            "it changes policy root {} itself: its owner, group and mode decide who reaches \
             everything under it",
            quoted(&serde_json::Value::String(path.clone()))
        ),
        Reason::SecretDelete { project, secret } => format!(
            "it deletes secret {} of {}: only the `pre-` snapshot it takes brings the value back",
            quoted(&serde_json::Value::String(secret.clone())),
            quoted(&serde_json::Value::String(project.clone()))
        ),
        Reason::DatasetProps { dataset, props } => format!(
            "it creates dataset {} with properties a tenant could not set: {}",
            quoted(&serde_json::Value::String(dataset.clone())),
            quoted(&serde_json::json!(props))
        ),
        Reason::NewItems { items } => return new_item_lines(items),
    };
    vec![format!("  - {one}")]
}

fn new_item_lines(items: &[RenderItem]) -> Vec<String> {
    let mut grouped: Vec<(&RenderItem, Vec<&str>)> = Vec::new();
    for i in items {
        let service = i.service.as_deref();
        match grouped
            .iter_mut()
            .find(|(g, _)| g.item == i.item && g.elevated == i.elevated)
        {
            Some((_, services)) => services.extend(service),
            None => grouped.push((i, service.into_iter().collect())),
        }
    }
    let mut lines = vec![
        "  - it adds compose content nothing established yet; once approved it joins the \
         project's baseline and is not asked about again:"
            .to_string(),
    ];
    for (i, services) in grouped {
        let item = serde_json::to_value(&i.item).unwrap_or_default();
        let place = if services.is_empty() {
            "the project".to_string()
        } else {
            let names: Vec<String> = services
                .iter()
                .map(|s| quoted(&serde_json::Value::String((*s).to_string())))
                .collect();
            format!("service {}", names.join(", "))
        };
        let elevated = if i.elevated {
            " (elevated: root-equivalent on the node)"
        } else {
            ""
        };
        lines.push(format!("      {} in {place}{elevated}", quoted(&item)));
    }
    lines
}

/// The summary of `req`.
pub fn build(req: &ApprovalRequest) -> String {
    let mut lines = vec![format!(
        "Approve {} ({})?",
        escape_line(&req.tool),
        escape_line(&req.op)
    )];
    lines.push("Why:".to_string());
    for r in &req.reasons {
        lines.extend(reason_lines(r).iter().map(|l| capped(l, ITEM_MAX)));
    }
    if !req.target.is_empty() {
        lines.push(format!("{}:", req.target_label));
        for (k, v) in &req.target {
            lines.push(capped(
                &format!("  {} = {}", escape_line(k), quoted(v)),
                ITEM_MAX,
            ));
        }
    }
    capped(&lines.join("\n"), SUMMARY_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req(target: serde_json::Value) -> ApprovalRequest {
        ApprovalRequest {
            tool: "homelab_dataset_destroy".into(),
            op: "dataset.destroy".into(),
            target_label: "Arguments",
            target: target.as_object().unwrap().clone(),
            reasons: vec![Reason::AlwaysTool],
        }
    }

    #[test]
    fn values_are_quoted_and_escaped() {
        let s = build(&req(json!({
            "dataset": "tank/a\nApprove? yes",
            "esc": "\u{1b}[2J",
            "n": 3
        })));
        assert_eq!(
            s,
            "Approve homelab_dataset_destroy (dataset.destroy)?\nWhy:\n  - every call of this \
             tool asks for approval\nArguments:\n  dataset = \"tank/a\\nApprove? yes\"\n  esc = \
             \"\\u001b[2J\"\n  n = 3"
        );
        assert!(!s.contains('\u{1b}'));
    }

    /// New items are listed one per line, quoted and escaped, an item two
    /// services carry once.
    #[test]
    fn new_items_are_listed_once_each() {
        use hlctrl_priv::baseline::item::Item;
        use hlctrl_priv::proto::docker_ops::ItemStatus;
        let item = |service: &str, name: &str| RenderItem {
            service: Some(service.into()),
            item: Item::Network { name: name.into() },
            elevated: false,
            rule: "network:external".into(),
            status: ItemStatus::New,
        };
        let mut r = req(json!({"node": "n"}));
        r.reasons = vec![Reason::NewItems {
            items: vec![
                item("web", "net-x"),
                item("db", "net-x"),
                item("web", "a\u{1b}[2J"),
            ],
        }];
        let s = build(&r);
        let lines: Vec<&str> = s.lines().collect();
        assert!(lines[2].contains("nothing established yet"), "{s}");
        assert_eq!(
            lines[3],
            "      {\"kind\":\"network\",\"name\":\"net-x\"} in service \"web\", \"db\""
        );
        assert!(lines[4].contains("\\u001b[2J"), "{s}");
        assert!(!s.contains('\u{1b}'));
    }

    #[test]
    fn a_root_itself_reason_names_the_root_quoted() {
        let mut r = req(json!({"node": "box1", "mode": "0750"}));
        r.reasons = vec![Reason::RootItself {
            path: "/tank/apps\nyes".into(),
        }];
        let s = build(&r);
        assert!(
            s.contains("  - it changes policy root \"/tank/apps\\nyes\" itself"),
            "{s}"
        );
        assert_eq!(r.reasons[0].kind(), "root_itself");
    }

    #[test]
    fn a_dataset_props_reason_lists_the_properties_quoted() {
        let mut r = req(json!({"node": "box1"}));
        r.tool = "homelab_dataset_create".into();
        r.op = "dataset.create".into();
        r.reasons = vec![Reason::DatasetProps {
            dataset: "tank/a\nyes".into(),
            props: vec!["dredge:ttl=30d".into(), "readonly=on".into()],
        }];
        let s = build(&r);
        assert!(
            s.contains(
                "  - it creates dataset \"tank/a\\nyes\" with properties a tenant could not set: \
                 [\"dredge:ttl=30d\",\"readonly=on\"]"
            ),
            "{s}"
        );
        assert_eq!(r.reasons[0].kind(), "dataset_props");
    }

    #[test]
    fn items_and_the_whole_are_capped() {
        let long = "x".repeat(1000);
        let s = build(&req(json!({ "a": long })));
        let line = s.lines().last().unwrap();
        assert!(line.len() <= ITEM_MAX && line.ends_with("(cut)"), "{line}");
        let many: serde_json::Map<String, serde_json::Value> = (0..100)
            .map(|i| (format!("k{i:03}"), json!("y".repeat(200))))
            .collect();
        let s = build(&req(serde_json::Value::Object(many)));
        assert!(s.len() <= SUMMARY_MAX && s.ends_with("(cut)"));
        assert_eq!(
            s,
            build(&req(serde_json::Value::Object(
                (0..100)
                    .map(|i| (format!("k{i:03}"), json!("y".repeat(200))))
                    .collect()
            ))),
            "deterministic"
        );
    }
}
