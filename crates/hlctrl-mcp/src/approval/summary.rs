//! The text the human approves: built by the server from what the call
//! resolved to, never from the agent's prose. Every value is quoted (as
//! JSON) and passed through `hlctrl_core::display_escape::escape_line`, so a
//! value cannot add a line or a terminal control; each item is cut at
//! [`ITEM_MAX`] bytes and the whole at [`SUMMARY_MAX`] bytes, marked where
//! cut. The same request always builds the same text, which is what
//! `homelab_approve` compares byte for byte.
//!
//! An approval covers exactly what its summary showed, so a request is
//! [`fit`] before it is asked: the new compose items, elevated ones first,
//! that cannot be shown in full (a line over [`ITEM_MAX`], or past
//! [`SUMMARY_MAX`]) leave the request and are counted in a closing line;
//! they stay unapproved. An elevated item that would be left out refuses
//! the request instead ([`TooMany`]).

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
        Reason::NewItems { items, omitted } => return new_item_lines(items, *omitted),
    };
    vec![format!("  - {one}")]
}

/// `items` grouped as their lines list them: an item several services
/// carry is one group. Each group is the indices of its items, in first
/// appearance order.
fn groups(items: &[RenderItem]) -> Vec<Vec<usize>> {
    let mut grouped: Vec<Vec<usize>> = Vec::new();
    for (n, i) in items.iter().enumerate() {
        match grouped
            .iter_mut()
            .find(|g| items[g[0]].item == i.item && items[g[0]].elevated == i.elevated)
        {
            Some(g) => g.push(n),
            None => grouped.push(vec![n]),
        }
    }
    grouped
}

/// The line of one group of [`groups`].
fn group_line(items: &[RenderItem], group: &[usize]) -> String {
    let i = &items[group[0]];
    let services: Vec<&str> = group
        .iter()
        .filter_map(|n| items[*n].service.as_deref())
        .collect();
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
    format!("      {} in {place}{elevated}", quoted(&item))
}

fn new_item_lines(items: &[RenderItem], omitted: usize) -> Vec<String> {
    let mut lines = vec![
        "  - it adds compose content nothing established yet; once approved it joins the \
         project's baseline and is not asked about again:"
            .to_string(),
    ];
    for g in groups(items) {
        lines.push(group_line(items, &g));
    }
    if omitted > 0 {
        lines.push(format!(
            "      … and {omitted} more new item(s) this summary has no room to show: this \
             answer does not approve them, and they are asked about again"
        ));
    }
    lines
}

/// A request whose summary cannot show one of its elevated new items in
/// full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooMany {
    /// Every new item of the request.
    pub total: usize,
    /// The elevated ones that could not be shown.
    pub elevated_left_out: usize,
}

impl TooMany {
    /// The `approval_unavailable` message.
    pub fn message(&self) -> String {
        format!(
            "this change adds more new compose content ({} items) than one approval can show, \
             and {} elevated (root-equivalent) item(s) would not be shown; nothing ran. Split \
             the change into smaller ones, so each approval shows every elevated item",
            self.total, self.elevated_left_out
        )
    }
}

/// `req` with each [`Reason::NewItems`] holding the items `kept` marks out
/// of `all` (one list per such reason, in order), the rest counted.
fn keep(req: &mut ApprovalRequest, all: &[Vec<RenderItem>], kept: &[Vec<bool>]) {
    let mut n = 0;
    for r in &mut req.reasons {
        if let Reason::NewItems { items, omitted } = r {
            *items = all[n]
                .iter()
                .zip(&kept[n])
                .filter(|(_, k)| **k)
                .map(|(i, _)| i.clone())
                .collect();
            *omitted = all[n].len() - items.len();
            n += 1;
        }
    }
}

/// Fit `req` to its summary: every [`Reason::NewItems`] keeps exactly the
/// items the summary shows in full, elevated first, and counts the rest in
/// `omitted`. An elevated item that cannot be shown is [`TooMany`]. The same
/// request always fits the same way.
pub fn fit(req: &mut ApprovalRequest) -> Result<(), TooMany> {
    let mut all: Vec<Vec<RenderItem>> = Vec::new();
    for r in &mut req.reasons {
        if let Reason::NewItems { items, omitted } = r {
            let mut list = std::mem::take(items);
            // Stable: report order within elevated and within the rest.
            list.sort_by_key(|i| !i.elevated);
            *omitted = 0;
            all.push(list);
        }
    }
    if all.is_empty() {
        return Ok(());
    }
    let total = all.iter().map(Vec::len).sum();
    let mut kept: Vec<Vec<bool>> = all.iter().map(|l| vec![false; l.len()]).collect();
    let mut elevated_left_out = 0;
    for (n, list) in all.iter().enumerate() {
        for g in groups(list) {
            for &i in &g {
                kept[n][i] = true;
            }
            keep(req, &all, &kept);
            if group_line(list, &g).len() > ITEM_MAX || full_len(req) > SUMMARY_MAX {
                for &i in &g {
                    kept[n][i] = false;
                }
                if list[g[0]].elevated {
                    elevated_left_out += g.len();
                }
            }
        }
    }
    keep(req, &all, &kept);
    if elevated_left_out > 0 {
        return Err(TooMany {
            total,
            elevated_left_out,
        });
    }
    Ok(())
}

/// The summary's lines, each capped at [`ITEM_MAX`] (once [`fit`] ran, no
/// new item's line is: one that would be is left out).
fn lines(req: &ApprovalRequest) -> Vec<String> {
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
    lines
}

/// The length of `req`'s summary before the whole is capped.
fn full_len(req: &ApprovalRequest) -> usize {
    let l = lines(req);
    l.iter().map(String::len).sum::<usize>() + l.len().saturating_sub(1)
}

/// The summary of `req`.
pub fn build(req: &ApprovalRequest) -> String {
    capped(&lines(req).join("\n"), SUMMARY_MAX)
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
            omitted: 0,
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

    fn render(
        service: &str,
        item: hlctrl_priv::baseline::item::Item,
        elevated: bool,
    ) -> RenderItem {
        RenderItem {
            service: Some(service.into()),
            item,
            elevated,
            rule: "r".into(),
            status: hlctrl_priv::proto::docker_ops::ItemStatus::New,
        }
    }

    fn network(n: usize) -> RenderItem {
        render(
            "web",
            hlctrl_priv::baseline::item::Item::Network {
                name: format!("net-{n:03}-{}", "x".repeat(60)),
            },
            false,
        )
    }

    fn new_items(items: Vec<RenderItem>) -> ApprovalRequest {
        let mut r = req(json!({"node": "n"}));
        r.reasons = vec![Reason::AlwaysTool, Reason::NewItems { items, omitted: 0 }];
        r
    }

    fn fitted_items(r: &ApprovalRequest) -> (&[RenderItem], usize) {
        match &r.reasons[1] {
            Reason::NewItems { items, omitted } => (items, *omitted),
            other => panic!("{other:?}"),
        }
    }

    /// MED-B: the items past the 4 KiB cap leave the request and are
    /// counted; an elevated one listed last in the report is shown first;
    /// every item kept appears in full, and the whole is not cut.
    #[test]
    fn fit_keeps_only_what_the_summary_shows_elevated_first() {
        use hlctrl_priv::baseline::item::Item;
        let mut items: Vec<RenderItem> = (0..80).map(network).collect();
        items.push(render("db", Item::Privileged, true));
        let mut r = new_items(items);
        fit(&mut r).unwrap();
        let s = build(&r);
        assert!(s.len() <= SUMMARY_MAX, "{}", s.len());
        assert!(!s.ends_with("(cut)"), "{s}");
        let (kept, omitted) = fitted_items(&r);
        assert!(kept[0].elevated, "elevated first");
        assert!(kept.len() > 1 && kept.len() < 81, "{}", kept.len());
        assert_eq!(kept.len() + omitted, 81);
        assert!(
            s.contains(&format!("and {omitted} more new item(s)")),
            "{s}"
        );
        for (n, i) in kept.iter().enumerate() {
            let line = group_line(kept, &[n]);
            assert!(s.lines().any(|l| l == line), "{} not shown", line);
            if let Item::Network { name } = &i.item {
                assert!(s.contains(name.as_str()));
            }
        }
        // The same request fits the same way (what a replay digests).
        let mut again = new_items({
            let mut v: Vec<RenderItem> = (0..80).map(network).collect();
            v.push(render("db", Item::Privileged, true));
            v
        });
        fit(&mut again).unwrap();
        assert_eq!(again.digest(), r.digest());
        // A request that fits whole is left as it is.
        let mut small = new_items(vec![network(1)]);
        let before = small.clone();
        fit(&mut small).unwrap();
        assert_eq!(small, before);
    }

    /// MED-B: an item whose line passes the 256-byte cap (a long bind
    /// source, which would hide `rw`) is left out; an elevated one refuses.
    #[test]
    fn fit_leaves_out_a_long_line_and_refuses_an_elevated_one() {
        use hlctrl_priv::baseline::item::Item;
        let long = |rw| Item::Bind {
            source: format!("/srv/{}", "d".repeat(300)),
            rw,
        };
        let mut r = new_items(vec![network(1), render("web", long(true), false)]);
        fit(&mut r).unwrap();
        let (kept, omitted) = fitted_items(&r);
        assert_eq!((kept.len(), omitted), (1, 1));
        assert!(!build(&r).contains("ddd"), "{}", build(&r));

        let mut r = new_items(vec![network(1), render("web", long(true), true)]);
        assert_eq!(
            fit(&mut r),
            Err(TooMany {
                total: 2,
                elevated_left_out: 1
            })
        );
        let many: Vec<RenderItem> = (0..80)
            .map(|n| {
                render(
                    "web",
                    Item::Cap {
                        name: format!("CAP_{n:03}_{}", "Y".repeat(60)),
                    },
                    true,
                )
            })
            .collect();
        let err = fit(&mut new_items(many)).unwrap_err();
        assert_eq!(err.total, 80);
        assert!(err.elevated_left_out > 0);
        assert!(err.message().contains("Split"), "{}", err.message());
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
