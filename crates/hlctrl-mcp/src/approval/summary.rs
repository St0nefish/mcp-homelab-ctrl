//! The text the human approves: built by the server from what the call
//! resolved to, never from the agent's prose (the agent's `reason` is shown
//! last, labelled as the agent's words). The same request always builds the
//! same text, which is what `homelab_approve` compares byte for byte.
//!
//! **Where it is read.** Claude Code's elicitation dialog shows the first
//! three lines of the message only, each cut at the terminal width, and
//! renders no markdown; the `homelab_approve` prompt shows the whole text,
//! wrapped and scrollable. So the first three lines carry the decision:
//!
//! 1. the headline: what happens, to what, on which node;
//! 2. `Why it asks:` and each reason in a few words;
//! 3. the gist of the change (the diff's size, the elevated items, the
//!    command, the rule changes), when there is one.
//!
//! A blank line, then the details as plain indented text: `Reasons:` (one
//! bullet per reason, in full), the target as `key: value` lines, and per
//! kind a `Command:` line (exec argv, shell-quoted), `Properties:`
//! (dataset), `Rules:` / `Rule changes:` (grants), `New compose items`
//! (grouped per service, elevated ones marked), the owner, group and mode
//! a file write sets (`chown` / `chmod` lines, also in the gist), the `Diff`
//! of a file write (raw unified-diff lines), the agent's reason and the
//! tool.
//!
//! A call can add a [`Notice`]: what it does beyond its target that the human
//! should know and that is no reason to ask (the stopped containers that lose
//! a network to an admin's compose `down` or `rmi`). Its gist takes line 3
//! when the change has none, its lines follow the reasons.
//!
//! **Escaping.** The renderer's own newlines are the only line breaks: every
//! value from a caller or a node goes through
//! `hlctrl_core::display_escape::escape_line` (C0, C1, DEL, bidi and
//! zero-width characters, line feeds shown as escapes), a diff line by line.
//! A value that is not plain (empty, surrounding whitespace, a backslash, a
//! character the escape changes) is shown JSON-quoted, so what it holds is
//! unambiguous.
//!
//! **What an approval covers is what it showed** ([`fit`] runs before the
//! summary is built):
//!
//! - new compose items: each line at most [`ITEM_MAX`] bytes, the section
//!   at most [`ITEMS_MAX`]; the items that do not fit (the non-elevated
//!   ones last) leave the request, are counted in a closing line and stay
//!   unapproved. An elevated item that cannot be shown refuses the request
//!   ([`Unshowable::TooMany`]);
//! - everything else but the diff (the target, the command, grant rules and
//!   rule changes) is shown whole, a long value wrapped onto continuation
//!   lines; a request whose summary would pass [`SUMMARY_MAX`] refuses
//!   ([`Unshowable::TooLarge`]);
//! - a [`Notice`] is not covered (it is outside the digest) and never refuses
//!   a request: past [`NOTICE_MAX`] bytes, or what the total leaves, it is
//!   cut, and says so;
//! - a file write's diff gets at most [`DIFF_LINES`] lines and [`DIFF_MAX`]
//!   bytes (and what the total leaves). Past that it is cut, and the summary
//!   says so plainly: how many lines are not shown, how large the change is
//!   in all, and that approving approves all of it. The approval's digest
//!   covers the whole diff, so a replay that would write anything else is
//!   `approval_stale`. A write is the admin's own, and reversible through its
//!   `pre-` snapshot; the content that is never cut is the content that
//!   cannot be undone or that elevates (compose items, grant rules).

use std::borrow::Cow;

use hlctrl_core::display_escape::escape_line;
use hlctrl_priv::proto::docker_ops::RenderItem;
use serde_json::Value;

use super::gate::{DIALOG_WIDTH, dialog_columns};
use super::{ApprovalRequest, Reason};

/// Most bytes of one item line (and of a cut line of a diff).
pub const ITEM_MAX: usize = 256;
/// Most bytes of the new compose items section.
pub const ITEMS_MAX: usize = 2560;
/// Most lines of a diff shown.
pub const DIFF_LINES: usize = 40;
/// Most bytes of a diff shown.
pub const DIFF_MAX: usize = 2560;
/// Most bytes of a [`Notice`]'s lines.
pub const NOTICE_MAX: usize = 2048;
/// Most bytes of the whole summary.
pub const SUMMARY_MAX: usize = 6144;

/// The target key a file write's unified diff travels in (`null`: a
/// redacted file whose masked diff could not be built).
pub const DIFF: &str = "diff";
/// The target key the grant update's rule changes travel in
/// (`grants::diff_specs` of the stored spec and the one it would write).
pub const RULE_CHANGES: &str = "rule_changes";

/// The target key the owner, group and mode a file write sets travel in
/// (`{owner?, group?, mode?}`; absent when the write sets none).
pub const ATTRS: &str = "attrs";

/// The target keys of a recursive removal's count (`homelab_file_remove`
/// with `recursive`): the entries beneath the directory and their size in
/// bytes, from the helper's dry run. Shown in the gist.
pub const TREE_ENTRIES: &str = "entries";
pub const TREE_BYTES: &str = "bytes";

/// What a prompt also says, that is no reason to ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// In a few words, for line 3.
    gist: &'static str,
    heading: &'static str,
    lines: Vec<String>,
}

impl Notice {
    /// The stopped containers that need a network the call removes; `None`
    /// when there is nothing to say.
    pub fn of_network_needs(
        n: &hlctrl_core::lifecycle::network_users::NetworkNeeds,
    ) -> Option<Self> {
        let lines = n.lines();
        (!lines.is_empty()).then_some(Self {
            gist: if n.needs.is_empty() {
                "whether stopped containers need a network it removes was not fully checked"
            } else {
                "stopped containers need a network it removes, and cannot start without it"
            },
            heading: "Networks it removes (not why it asks):",
            lines,
        })
    }

    /// The section within `room` bytes: cut past it, and said so.
    fn render(&self, room: usize) -> Vec<String> {
        const CUT_LINE: &str = "  … cut here; the call's `preflight` lists all of it";
        let room = room.min(NOTICE_MAX);
        let mut out = vec![self.heading.to_string()];
        let lines = self.lines.iter();
        out.extend(lines.flat_map(|l| wrapped("  - ", &shown_str(l, false))));
        if section_len(&out) > room {
            while !out.is_empty() && section_len(&out) + CUT_LINE.len() + 1 > room {
                out.pop();
            }
            // No room even for the heading: line 3 still says it.
            if !out.is_empty() {
                out.push(CUT_LINE.to_string());
            }
        }
        out
    }
}

/// `bytes` for a reader: the exact count, with a binary-unit size beside it
/// from 1 KiB up.
fn size_text(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    #[allow(
        clippy::cast_precision_loss,
        reason = "a size shown to one decimal place"
    )]
    let mut v = bytes as f64 / 1024.0;
    let mut unit = UNITS[0];
    for u in &UNITS[1..] {
        if v < 1024.0 {
            break;
        }
        v /= 1024.0;
        unit = u;
    }
    format!("{v:.1} {unit} ({bytes} bytes)")
}

/// Target keys a section of their own shows.
/// The target key of the compose standards lines an admin's prompt shows
/// (`hlctrl_core::standards::prompt_lines`): shown, never a reason to ask.
pub const STANDARDS: &str = "standards";

const SECTION_KEYS: &[&str] = &[
    DIFF,
    RULE_CHANGES,
    ATTRS,
    STANDARDS,
    "argv",
    "props",
    "reason",
];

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

/// A string as shown: itself when plain, JSON-quoted (and escaped)
/// otherwise. `list` also quotes one holding a `,`, which would read as two.
fn shown_str(s: &str, list: bool) -> String {
    let plain = !s.is_empty()
        && s.trim() == s
        && !s.contains('\\')
        && !s.starts_with('"')
        && !(list && s.contains(','))
        && matches!(escape_line(s), Cow::Borrowed(_));
    if plain {
        s.to_string()
    } else {
        escape_line(&Value::String(s.to_string()).to_string()).into_owned()
    }
}

/// A value as shown: a string plain or quoted, a list of scalars joined by
/// `, `, anything else compact JSON, escaped.
fn shown(v: &Value) -> String {
    match v {
        Value::String(s) => shown_str(s, false),
        Value::Array(a) if a.is_empty() => "(none)".to_string(),
        Value::Array(a) if a.iter().all(|x| !x.is_array() && !x.is_object()) => a
            .iter()
            .map(|x| match x {
                Value::String(s) => shown_str(s, true),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", "),
        Value::Array(_) | Value::Object(_) => escape_line(&v.to_string()).into_owned(),
        other => other.to_string(),
    }
}

/// `prefix` + `text` as lines of at most [`ITEM_MAX`] bytes: nothing is
/// cut, a long text goes on onto continuation lines.
fn wrapped(prefix: &str, text: &str) -> Vec<String> {
    let first = format!("{prefix}{text}");
    if first.len() <= ITEM_MAX {
        return vec![first];
    }
    let cont = format!("{}  ", " ".repeat(prefix.len().min(8)));
    let mut out = Vec::new();
    let mut rest = text;
    let mut lead = prefix.to_string();
    while !rest.is_empty() {
        let room = ITEM_MAX.saturating_sub(lead.len()).max(16);
        let mut end = room.min(rest.len());
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        out.push(format!("{lead}{}", &rest[..end]));
        rest = &rest[end..];
        lead.clone_from(&cont);
    }
    out
}

/// One argument as a POSIX shell would read it back.
fn shell_word(arg: &str) -> String {
    let safe = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./=:,+@%-".contains(c));
    if safe {
        return arg.to_string();
    }
    let visible = arg
        .chars()
        .all(|c| matches!(escape_line(c.encode_utf8(&mut [0; 4])), Cow::Borrowed(_)));
    if visible {
        return format!("'{}'", arg.replace('\'', r"'\''"));
    }
    // ANSI-C quoting: every invisible character as an escape bash reads back.
    let mut s = String::from("$'");
    for c in arg.chars() {
        match c {
            '\\' => s.push_str(r"\\"),
            '\'' => s.push_str(r"\'"),
            '\n' => s.push_str(r"\n"),
            '\t' => s.push_str(r"\t"),
            '\r' => s.push_str(r"\r"),
            c if matches!(escape_line(c.encode_utf8(&mut [0; 4])), Cow::Owned(_)) => {
                s.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            c => s.push(c),
        }
    }
    s.push('\'');
    s
}

/// `argv` as one shell-like line; `None` when it is not a list of strings.
fn command_line(argv: &Value) -> Option<String> {
    let words: Option<Vec<String>> = argv
        .as_array()?
        .iter()
        .map(|a| a.as_str().map(shell_word))
        .collect();
    Some(words?.join(" "))
}

/// One compose item: its kind and its fields (`bind source=/srv rw=true`).
fn item_text(i: &RenderItem) -> String {
    baseline_item_text(&i.item)
}

/// [`item_text`] of an item itself.
fn baseline_item_text(item: &hlctrl_priv::baseline::item::Item) -> String {
    let v = serde_json::to_value(item).unwrap_or_default();
    let Value::Object(m) = v else {
        return escape_line(&v.to_string()).into_owned();
    };
    let kind = m.get("kind").and_then(Value::as_str).unwrap_or("item");
    let mut s = escape_line(&kind.replace('_', " ")).into_owned();
    for (k, val) in m.iter().filter(|(k, _)| *k != "kind") {
        s.push_str(&format!(" {}={}", escape_line(k), shown(val)));
    }
    s
}

const ELEVATED: &str = "  [ELEVATED: root-equivalent on the node]";

/// The `rule` of an item a baseline change seeds from the project's running
/// containers when it creates the record.
pub const SEEDED_RULE: &str = "baseline_seed";

const SEEDED: &str = "  [seeded from the running containers]";

fn item_line(i: &RenderItem) -> String {
    format!(
        "    - {}{}{}",
        item_text(i),
        if i.rule == SEEDED_RULE { SEEDED } else { "" },
        if i.elevated { ELEVATED } else { "" }
    )
}

/// A grant rule target: its type, then its fields (`project node=box1 project=web`).
fn target_text(t: &Value) -> String {
    let Some(m) = t.as_object() else {
        return shown(t);
    };
    let mut s = m.get("type").map(shown).unwrap_or_else(|| "target".into());
    for (k, v) in m.iter().filter(|(k, _)| *k != "type") {
        s.push_str(&format!(" {}={}", escape_line(k), shown(v)));
    }
    s
}

/// A grant rule: its ops on its target, then what else it allows.
fn rule_text(r: &Value) -> String {
    let Some(m) = r.as_object() else {
        return shown(r);
    };
    let mut s = format!(
        "{} on {}",
        m.get("ops").map(shown).unwrap_or_else(|| "?".into()),
        m.get("target")
            .map(target_text)
            .unwrap_or_else(|| "?".into())
    );
    for (k, v) in m
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "ops" | "target"))
    {
        match (k.as_str(), v) {
            ("exec_privileged", Value::Bool(true)) => {
                s.push_str(" · exec_privileged (root-equivalent exec)");
            }
            ("approval", Value::Object(o)) if o.is_empty() => {}
            _ => s.push_str(&format!(" · {}: {}", escape_line(k), shown(v))),
        }
    }
    s
}

/// A grant deny rule: its ops (every op when it names none) on its target.
fn deny_text(r: &Value) -> String {
    let Some(m) = r.as_object() else {
        return shown(r);
    };
    let ops = match m.get("ops") {
        Some(Value::Array(a)) if !a.is_empty() => shown(&Value::Array(a.clone())),
        _ => "every op".to_string(),
    };
    format!(
        "{ops} on {}",
        m.get("target")
            .map(target_text)
            .unwrap_or_else(|| "?".into())
    )
}

/// An approval setting before or after (`null`: the default).
fn setting(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "default".to_string(),
        Some(v) => shown(v),
    }
}

/// The lines of a grant update's rule changes.
fn rule_change_lines(c: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let list = |k: &str| {
        c.get(k)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    for r in list("added") {
        out.extend(wrapped("  + ", &rule_text(&r)));
    }
    for r in list("removed") {
        out.extend(wrapped("  - ", &rule_text(&r)));
    }
    for r in list("deny_added") {
        out.extend(wrapped("  + deny ", &deny_text(&r)));
    }
    for r in list("deny_removed") {
        out.extend(wrapped("  - deny ", &deny_text(&r)));
    }
    for a in list("approval_changes") {
        out.extend(wrapped(
            "  ~ ",
            &format!(
                "approval of {}: {} -> {}",
                a.get("tool").map(shown).unwrap_or_default(),
                setting(a.get("before")),
                setting(a.get("after"))
            ),
        ));
    }
    for a in list("rule_approval_changes") {
        out.extend(wrapped(
            "  ~ ",
            &format!(
                "approval of {} on {}: {} -> {}",
                a.get("key").map(shown).unwrap_or_default(),
                a.get("target").map(target_text).unwrap_or_default(),
                setting(a.get("before")),
                setting(a.get("after"))
            ),
        ));
    }
    for a in list("allowance_changes") {
        out.extend(wrapped(
            "  ~ ",
            &format!(
                "allowance on {}: {} -> {}",
                a.get("target").map(target_text).unwrap_or_default(),
                a.get("before").map(shown).unwrap_or_default(),
                a.get("after").map(shown).unwrap_or_default()
            ),
        ));
    }
    if out.is_empty() {
        out.push("  (none: the spec stays as it is)".to_string());
    }
    out
}

/// The `+` and `-` lines of a unified diff (not its `+++`/`---` headers).
fn diff_counts(diff: &str) -> (usize, usize) {
    let mut add = 0;
    let mut del = 0;
    for l in diff.split('\n') {
        if l.starts_with('+') && !l.starts_with("+++") {
            add += 1;
        } else if l.starts_with('-') && !l.starts_with("---") {
            del += 1;
        }
    }
    (add, del)
}

/// The diff section within `budget` bytes: raw lines, each escaped (a
/// line of the file is data) and cut at [`ITEM_MAX`], at most
/// [`DIFF_LINES`], then the note of what was not shown.
fn diff_lines(diff: Option<&str>, budget: usize) -> Vec<String> {
    let Some(diff) = diff else {
        return vec![
            "Diff: not shown. The file is redacted and its masked form could not be built; \
             approving approves a change you cannot see"
                .to_string(),
        ];
    };
    // The diff's own line ending is the renderer's `\n`; a `\r` before it
    // belongs to the file's line and is shown escaped.
    let all: Vec<&str> = diff
        .strip_suffix('\n')
        .unwrap_or(diff)
        .split('\n')
        .collect();
    let (add, del) = diff_counts(diff);
    let mut out = vec![format!("Diff (+{add} -{del}):")];
    if diff.is_empty() {
        out.push("  (no change to the content)".to_string());
        return out;
    }
    let mut used = 0;
    let mut cut_short = 0;
    let mut shown_n = 0;
    for l in &all {
        let line = format!("  {}", escape_line(l));
        let line = if line.len() > ITEM_MAX {
            cut_short += 1;
            capped(&line, ITEM_MAX)
        } else {
            line
        };
        if shown_n == DIFF_LINES || used + line.len() + 1 > budget {
            break;
        }
        used += line.len() + 1;
        out.push(line);
        shown_n += 1;
    }
    let hidden = all.len() - shown_n;
    if hidden > 0 {
        out.push(format!(
            "  … diff truncated: {hidden} more line(s) not shown. The change is +{add} -{del} \
             lines in all, and approving approves all of it"
        ));
    } else if cut_short > 0 {
        out.push(format!(
            "  … {cut_short} long line(s) cut short above; approving approves them in full"
        ));
    }
    out
}

/// A reason in a few words, for line 2.
fn reason_short(r: &Reason) -> String {
    match r {
        Reason::AlwaysTool => "this tool always asks".to_string(),
        Reason::ExecPrivileged { .. } => "privileged container".to_string(),
        Reason::SelfTarget { .. } => "this server's own project".to_string(),
        Reason::NewItems { items, .. } => {
            let elevated = items.iter().filter(|i| i.elevated).count();
            if elevated > 0 {
                format!(
                    "new compose content ({} items, {elevated} elevated)",
                    items.len()
                )
            } else {
                format!("new compose content ({} items)", items.len())
            }
        }
        Reason::RootItself { .. } => "changes a policy root itself".to_string(),
        Reason::WriteUnlistedPath { .. } => "writes a path no allow_paths entry covers".to_string(),
        Reason::WriteUnlistedDataset { .. } => {
            "creates a dataset no allow_datasets entry covers".to_string()
        }
        Reason::SecretDelete { .. } => "deletes a secret".to_string(),
        Reason::DatasetProps { .. } => "admin-only dataset properties".to_string(),
        Reason::LifecycleSteps { steps, .. } => format!("{} steps, listed", steps.len()),
        Reason::RpChange { add: true, .. } => "adds a reverse-proxy network".to_string(),
        Reason::RpChange { add: false, .. } => "removes a reverse-proxy network".to_string(),
        Reason::BaselineChange { .. } => "changes what tenants may run".to_string(),
        Reason::K3sDelete { objects, .. } => format!("deletes {} k3s object(s)", objects.len()),
        Reason::RunsOnK3s { .. } => "k3s already runs it".to_string(),
        Reason::RunsInCompose { .. } => "compose already runs it".to_string(),
    }
}

/// A reason in full, for the `Reasons:` section.
fn reason_long(r: &Reason) -> String {
    match r {
        Reason::AlwaysTool => "every call of this tool asks for approval".to_string(),
        Reason::ExecPrivileged { container } => format!(
            "container {} is privileged: the command runs root-equivalent on the node",
            shown_str(container, false)
        ),
        Reason::SelfTarget { what } => format!(
            "it acts on this server's own compose project: {}",
            escape_line(what)
        ),
        Reason::NewItems { items, .. } if items.iter().any(|i| i.rule.starts_with("kube:")) => {
            "its pods would newly reach out of their namespace (listed below); once applied it \
             is what runs, and is not asked about again"
                .to_string()
        }
        Reason::K3sDelete { node, objects } => format!(
            "it deletes from k3s on {}: {}",
            shown_str(node, false),
            objects
                .iter()
                .map(|o| shown_str(o, false))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Reason::RunsInCompose { node, projects } => format!(
            "compose on {} already runs {}; k3s runs it twice",
            shown_str(node, false),
            projects
                .iter()
                .map(|p| shown_str(p, false))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Reason::RunsOnK3s {
            node,
            project,
            workloads,
        } => format!(
            "k3s on {} already runs {}: {}; starting the compose project runs it twice",
            shown_str(node, false),
            shown_str(project, false),
            workloads
                .iter()
                .map(|w| shown_str(w, false))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Reason::NewItems { .. } => "it adds compose content nothing established yet (listed \
                                    below); once approved it joins the project's baseline and \
                                    is not asked about again"
            .to_string(),
        Reason::RootItself { path } => format!(
            "it changes policy root {} itself: its owner, group and mode decide who reaches \
             everything under it",
            shown_str(path, false)
        ),
        Reason::WriteUnlistedPath { path } => format!(
            "it writes {}, which no fs.allow_paths entry covers: a host file outside every \
             policy root, or one in a root the entries leave out",
            shown_str(path, false)
        ),
        Reason::WriteUnlistedDataset { dataset } => format!(
            "it creates dataset {}, which no fs.allow_datasets entry covers",
            shown_str(dataset, false)
        ),
        Reason::SecretDelete { project, secret } => format!(
            "it deletes secret {} of {}: only the `pre-` snapshot it takes brings the value back",
            shown_str(secret, false),
            shown_str(project, false)
        ),
        Reason::DatasetProps { dataset, .. } => format!(
            "it creates dataset {} with properties a tenant could not set (listed below)",
            shown_str(dataset, false)
        ),
        Reason::LifecycleSteps { op, .. } => format!(
            "{} runs the steps listed above, in order; a failed step stops it, and re-running \
             the same call finishes it",
            escape_line(op)
        ),
        Reason::RpChange { node, network, add } => format!(
            "it {} {} on {}'s traefik; an edit of its file recreates traefik (about 2 s without \
             any route)",
            if *add { "adds" } else { "removes" },
            shown_str(network, false),
            shown_str(node, false)
        ),
        Reason::BaselineChange {
            project,
            service,
            removed,
            repinned,
        } => {
            let whose = match service {
                Some(s) => format!(
                    "service {} of {}",
                    shown_str(s, false),
                    shown_str(project, false)
                ),
                None => format!("the project items of {}", shown_str(project, false)),
            };
            let mut parts = Vec::new();
            if !removed.is_empty() {
                parts.push(format!(
                    "it removes {} item(s) (listed below) from the baseline of {whose}: a \
                     tenant is admitted them no more and cannot put them back until an admin \
                     adds them again",
                    removed.len()
                ));
            }
            if *repinned {
                parts.push(format!(
                    "it pins {whose} to its definition as it is now: a tenant keeps an \
                     elevated item of it only while the definition stays this one"
                ));
            }
            parts.join("; ")
        }
    }
}

/// Whose baseline a baseline tool changes, for its headline.
fn baseline_scope(service: Option<String>, project: &str) -> String {
    match service {
        Some(s) => format!("service {s} of {project}"),
        None => format!("the project items of {project}"),
    }
}

/// Line 1: what happens, to what, where.
fn headline(req: &ApprovalRequest) -> String {
    let t = &req.target;
    let g = |k: &str| t.get(k).filter(|v| !v.is_null()).map(shown);
    let gs = |k: &str| g(k).unwrap_or_else(|| "?".to_string());
    let at = |s: String| match g("node") {
        Some(n) => format!("{s} on {n}"),
        None => s,
    };
    let of = || {
        g("project")
            .or_else(|| g("service"))
            .map(|p| format!(" of {p}"))
            .unwrap_or_default()
    };
    let path = || {
        g("path")
            .or_else(|| g("paths"))
            .unwrap_or_else(|| "?".to_string())
    };
    let key = || g("key").map(|k| format!(" key {k}")).unwrap_or_default();
    let verb = || {
        g("operation").unwrap_or_else(|| {
            let op = req.op.split(',').next().unwrap_or_default();
            shown_str(op.rsplit('.').next().unwrap_or(op), false)
        })
    };
    let dataset = || g("dataset").unwrap_or_else(|| "?".to_string());
    match req.tool.as_str() {
        "homelab_dataset_destroy" => at(format!("Destroy dataset {}", dataset())),
        "homelab_dataset_rollback" => at(format!("Roll back to snapshot {}", gs("snapshot"))),
        "homelab_snapshot_destroy" => at(format!("Destroy snapshot {}", gs("snapshot"))),
        "homelab_dataset_create" => at(format!("Create dataset {}", dataset())),
        "homelab_dataset_set" => at(format!(
            "Set property {} of dataset {}",
            gs("prop"),
            dataset()
        )),
        "homelab_dataset_share" => at(format!("Share dataset {}", dataset())),
        "homelab_project_route" => at(format!(
            "Change the reverse-proxy networks of {}",
            gs("project")
        )),
        "homelab_project_create" => at(format!("Create project {}", gs("project"))),
        "homelab_service_create" => at(format!("Add a service to project {}", gs("project"))),
        "homelab_service_update" => at(format!(
            "Change service {} of project {}",
            gs("service"),
            gs("project")
        )),
        "homelab_service_remove" => at(format!(
            "Remove service {} from project {}",
            gs("service"),
            gs("project")
        )),
        "homelab_project_teardown" => at(format!("Tear down project {}", gs("project"))),
        "homelab_project_rename" => at(format!("Rename project {}", gs("project"))),
        "homelab_compose_baseline_set" => at(format!(
            "Set the baseline of {} from its current definition",
            baseline_scope(g("service"), &gs("project"))
        )),
        "homelab_compose_baseline_add" => at(format!(
            "Add to the baseline of {}",
            baseline_scope(g("service"), &gs("project"))
        )),
        "homelab_compose_baseline_remove" => at(format!(
            "Remove from the baseline of {}",
            baseline_scope(g("service"), &gs("project"))
        )),
        "homelab_sanoid_set" => at(format!("Set the sanoid policy of {}", dataset())),
        "homelab_sanoid_remove" => at(format!("Remove the sanoid policy of {}", dataset())),
        "homelab_secret_set" => at(format!("Set secret {}{}{}", gs("name"), key(), of())),
        "homelab_secret_generate" => at(format!("Generate secret {}{}{}", gs("name"), key(), of())),
        "homelab_secret_copy" => at(format!("Copy a secret{}", of())),
        "homelab_secret_delete" => at(format!("Delete secret {}{}{}", gs("name"), key(), of())),
        "homelab_secret_wire" => at(format!(
            "Wire a secret into {}",
            g("project")
                .or_else(|| g("service"))
                .unwrap_or_else(|| "?".to_string())
        )),
        "homelab_grant_create" => format!("Create grant {}", gs("label")),
        "homelab_grant_update" => format!("Update grant {}", gs("id")),
        "homelab_grant_extend" => {
            format!("Extend grant {} by {} minutes", gs("id"), gs("by_minutes"))
        }
        "homelab_grant_revoke" => format!("Revoke grant {}", gs("id")),
        "homelab_helper_update" => at(format!(
            "Update the node helper{}",
            g("version").map(|v| format!(" to {v}")).unwrap_or_default()
        )),
        "homelab_docker_image_prune" => at("Prune unused images".to_string()),
        "homelab_docker_volume_remove" => at(format!(
            "Remove docker volume {}",
            g("name").unwrap_or_else(|| "?".to_string())
        )),
        "homelab_compose_remove" | "homelab_compose" => at(format!(
            "Compose {} {}",
            verb(),
            g("project")
                .or_else(|| g("service"))
                .unwrap_or_else(|| "?".to_string())
        )),
        "homelab_compose_run" => at(format!(
            "Run a one-shot command in service {}{}",
            gs("compose_service"),
            of()
        )),
        "homelab_job_start" => at(format!(
            "Start a detached job in service {}{}",
            gs("compose_service"),
            of()
        )),
        "homelab_job_remove" => at(format!("Remove job {}{}", gs("job_id"), of())),
        "homelab_k3s_apply" => at(format!("Apply k3s application {}", gs("app"))),
        "homelab_k3s_remove" => at(format!("Remove k3s application {}", gs("app"))),
        "homelab_k3s_scale" => at(format!("Scale k3s {} ({})", gs("workload"), gs("action"))),
        "homelab_k3s_exec" => at(format!("Run a command in k3s pod {}", gs("pod"))),
        "homelab_k3s_create" => at(format!(
            "Create k3s application {} in {}",
            gs("app"),
            gs("namespace")
        )),
        "homelab_k3s_pull" => at(format!("Pull the images of k3s {}", gs("workload"))),
        "homelab_k3s_build" => at(format!(
            "Build the images of k3s {} from compose project {}",
            gs("workload"),
            gs("project")
        )),
        "homelab_k3s_copy_in" => at(format!("Write {} into k3s pod {}", gs("path"), gs("pod"))),
        "homelab_k3s_job_start" => at(format!("Start a k3s job as {}", gs("workload"))),
        "homelab_k3s_job_remove" => at(format!("Remove k3s job {}", gs("job"))),
        "homelab_docker_exec" => at(format!("Run a command in container {}", gs("container"))),
        "homelab_docker_copy_in" => at(format!(
            "Write {} into container {}{}",
            gs("path"),
            gs("container"),
            of()
        )),
        "homelab_file_write" => at(format!("Write {}{}", path(), of())),
        "homelab_file_edit" => at(format!("Edit {}{}", path(), of())),
        "homelab_file_remove" if t.get("recursive") == Some(&Value::Bool(true)) => at(format!(
            "Remove directory {} and everything in it{}",
            path(),
            of()
        )),
        "homelab_file_remove" => at(format!(
            "Remove {} {}{}",
            g("kind").unwrap_or_else(|| "file".to_string()),
            path(),
            of()
        )),
        "homelab_file_attrs" => at(format!("Change owner, group or mode of {}", path())),
        "homelab_file_rename" => at(format!("Rename {}{}", path(), of())),
        other => at(format!("Run {}", escape_line(other))),
    }
}

/// Line 3: the gist of the change, if it has one.
fn gist(req: &ApprovalRequest) -> Option<String> {
    let t = &req.target;
    let mut parts = Vec::new();
    match t.get(DIFF) {
        Some(Value::String(d)) => {
            let (a, r) = diff_counts(d);
            parts.push(format!("change +{a} -{r} lines"));
        }
        Some(Value::Null) => parts.push("change not shown (redacted file)".to_string()),
        _ => {}
    }
    let elevated: Vec<String> = req
        .reasons
        .iter()
        .filter_map(|r| match r {
            Reason::NewItems { items, .. } => Some(items),
            _ => None,
        })
        .flatten()
        .filter(|i| i.elevated)
        .map(|i| match &i.service {
            Some(s) => format!("{} ({})", item_text(i), shown_str(s, false)),
            None => item_text(i),
        })
        .collect();
    if !elevated.is_empty() {
        parts.push(format!("ELEVATED: {}", elevated.join(", ")));
    }
    let removed: Vec<String> = req
        .reasons
        .iter()
        .filter_map(|r| match r {
            Reason::BaselineChange { removed, .. } => Some(removed),
            _ => None,
        })
        .flatten()
        .map(|i| baseline_item_text(&i.item))
        .collect();
    if !removed.is_empty() {
        parts.push(format!("REMOVES: {}", removed.join(", ")));
    }
    if let (Some(entries), Some(bytes)) = (
        t.get(TREE_ENTRIES).and_then(Value::as_u64),
        t.get(TREE_BYTES).and_then(Value::as_u64),
    ) {
        parts.push(format!(
            "removes {entries} entries beneath it, {}",
            size_text(bytes)
        ));
    }
    if let Some(cmd) = t.get("argv").and_then(command_line) {
        parts.push(format!("command: {cmd}"));
    }
    if let Some(a) = t.get(ATTRS) {
        let lines = attrs_lines(a);
        if !lines.is_empty() {
            parts.push(lines.join(", "));
        }
    }
    if let Some(Value::Array(p)) = t.get("props") {
        parts.push(format!("properties: {}", shown(&Value::Array(p.clone()))));
    }
    if let Some(c) = t.get(RULE_CHANGES) {
        let n = |k: &str| c.get(k).and_then(Value::as_array).map_or(0, Vec::len);
        let mut changes = format!(
            "rule changes: +{} -{} ~{}",
            n("added"),
            n("removed"),
            n("approval_changes") + n("rule_approval_changes") + n("allowance_changes")
        );
        if n("deny_added") + n("deny_removed") > 0 {
            changes.push_str(&format!(
                ", deny +{} -{}",
                n("deny_added"),
                n("deny_removed")
            ));
        }
        parts.push(changes);
    } else if req.tool == "homelab_grant_create"
        && let Some(rules) = t
            .get("spec")
            .and_then(|s| s.get("allow"))
            .and_then(Value::as_array)
    {
        let privileged = rules
            .iter()
            .filter(|r| r.get("exec_privileged") == Some(&Value::Bool(true)))
            .count();
        parts.push(if privileged > 0 {
            format!("{} rules, {privileged} with exec_privileged", rules.len())
        } else {
            format!("{} rules", rules.len())
        });
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// The [`ATTRS`] of a file write as the commands that would set them: a
/// `chown owner:group` (`chown owner`, `chown :group`) line and a
/// `chmod mode` line, each only when the write sets it.
fn attrs_lines(attrs: &Value) -> Vec<String> {
    let get = |k: &str| {
        attrs
            .get(k)
            .and_then(Value::as_str)
            .map(|s| shown_str(s, false))
    };
    let mut out = Vec::new();
    match (get("owner"), get("group")) {
        (Some(o), Some(g)) => out.push(format!("chown {o}:{g}")),
        (Some(o), None) => out.push(format!("chown {o}")),
        (None, Some(g)) => out.push(format!("chown :{g}")),
        (None, None) => {}
    }
    if let Some(m) = get("mode") {
        out.push(format!("chmod {m}"));
    }
    out
}

/// The grant-create section: one bullet per rule, the approval overrides.
fn grant_create_lines(spec: &Value) -> Option<Vec<String>> {
    let rules = spec.get("allow")?.as_array()?;
    let mut out = vec!["Rules:".to_string()];
    for r in rules {
        out.extend(wrapped("  - ", &rule_text(r)));
    }
    if let Some(Value::Object(a)) = spec.get("approval")
        && !a.is_empty()
    {
        out.push("Approval overrides:".to_string());
        for (tool, v) in a {
            out.extend(wrapped(
                "  - ",
                &format!("{}: {}", escape_line(tool), shown(v)),
            ));
        }
    }
    if let Some(Value::Array(d)) = spec.get("deny")
        && !d.is_empty()
    {
        out.push("Deny rules (refused whatever an allow rule says):".to_string());
        for r in d {
            out.extend(wrapped("  - ", &deny_text(r)));
        }
    }
    if let Value::Object(m) = spec {
        for (k, v) in m
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "allow" | "approval" | "deny"))
        {
            out.extend(wrapped("  ", &format!("{}: {}", escape_line(k), shown(v))));
        }
    }
    Some(out)
}

/// The items section of each [`Reason::NewItems`], grouped per service in
/// order of first appearance (project-wide items under `project:`).
fn items_lines(items: &[RenderItem], omitted: usize) -> Vec<String> {
    let mut out = vec!["New compose items (nothing established them yet):".to_string()];
    let mut services: Vec<Option<&str>> = Vec::new();
    for i in items {
        if !services.contains(&i.service.as_deref()) {
            services.push(i.service.as_deref());
        }
    }
    for s in services {
        out.push(match s {
            Some(s) => format!("  service {}:", shown_str(s, false)),
            None => "  project-wide:".to_string(),
        });
        for i in items.iter().filter(|i| i.service.as_deref() == s) {
            out.push(item_line(i));
        }
    }
    if omitted > 0 {
        out.push(format!(
            "  … and {omitted} more new item(s) this summary has no room to show: this answer \
             does not approve them, and they are asked about again"
        ));
    }
    out
}

fn section_len(lines: &[String]) -> usize {
    lines.iter().map(|l| l.len() + 1).sum()
}

/// Every line of `req`'s summary, the diff within `diff_budget` bytes, with
/// `notice` (its gist and its rendered section).
fn render(
    req: &ApprovalRequest,
    diff_budget: usize,
    notice: Option<(&str, &[String])>,
) -> Vec<String> {
    let t = &req.target;
    let mut out = vec![capped(&headline(req), ITEM_MAX)];
    let mut short: Vec<String> = Vec::new();
    for r in &req.reasons {
        let s = reason_short(r);
        if !short.contains(&s) {
            short.push(s);
        }
    }
    out.push(capped(
        &format!("Why it asks: {}", short.join("; ")),
        ITEM_MAX,
    ));
    if let Some(g) = gist(req).or_else(|| notice.map(|(g, _)| g.to_string())) {
        out.push(capped(&g, ITEM_MAX));
    }
    out.push(String::new());
    for r in &req.reasons {
        if let Reason::LifecycleSteps { steps, .. } = r {
            out.push("Steps:".to_string());
            for (i, s) in steps.iter().enumerate() {
                // Whole: a step can name what it breaks at its end.
                out.extend(wrapped(&format!("  {}. ", i + 1), &shown_str(s, false)));
            }
        }
    }
    out.push("Reasons:".to_string());
    for r in &req.reasons {
        out.extend(wrapped("  - ", &reason_long(r)));
    }
    if let Some((_, lines)) = notice {
        out.extend_from_slice(lines);
    }
    let grant_create = (req.tool == "homelab_grant_create")
        .then(|| t.get("spec").and_then(grant_create_lines))
        .flatten();
    let grant_update = req.tool == "homelab_grant_update" && t.contains_key(RULE_CHANGES);
    let skip = |k: &str| {
        SECTION_KEYS.contains(&k)
            || (k == "spec" && grant_create.is_some())
            || (matches!(k, "spec" | "patch") && grant_update)
    };
    let fields: Vec<(&String, &Value)> =
        t.iter().filter(|(k, v)| !skip(k) && !v.is_null()).collect();
    if !fields.is_empty() {
        out.push(if req.target_label == "Arguments" {
            "Arguments (as given):".to_string()
        } else {
            format!("{} (as the server resolved it):", req.target_label)
        });
        for (k, v) in fields {
            out.extend(wrapped(&format!("  {}: ", escape_line(k)), &shown(v)));
        }
    }
    if let Some(argv) = t.get("argv") {
        out.push("Command:".to_string());
        match command_line(argv) {
            Some(cmd) => out.extend(wrapped("  $ ", &cmd)),
            None => out.extend(wrapped("  argv: ", &shown(argv))),
        }
    }
    if let Some(a) = t.get(ATTRS) {
        let lines = attrs_lines(a);
        if !lines.is_empty() {
            out.push("Owner, group and mode it sets:".to_string());
            for l in lines {
                out.extend(wrapped("  $ ", &l));
            }
        }
    }
    if let Some(Value::Array(props)) = t.get("props") {
        out.push("Properties:".to_string());
        for p in props {
            out.extend(wrapped("  ", &shown(p)));
        }
    }
    if let Some(lines) = grant_create {
        out.extend(lines);
    }
    if grant_update {
        out.push("Rule changes (stored spec -> new spec):".to_string());
        out.extend(rule_change_lines(&t[RULE_CHANGES]));
    }
    for r in &req.reasons {
        if let Reason::NewItems { items, omitted } = r {
            out.extend(items_lines(items, *omitted));
        }
    }
    for r in &req.reasons {
        if let Reason::BaselineChange {
            service, removed, ..
        } = r
            && !removed.is_empty()
        {
            out.push(match service {
                Some(s) => format!("Baseline items removed (service {}):", shown_str(s, false)),
                None => "Baseline items removed (project-wide):".to_string(),
            });
            for i in removed {
                out.push(format!(
                    "    - {}{}",
                    baseline_item_text(&i.item),
                    if i.elevated { ELEVATED } else { "" }
                ));
            }
        }
    }
    if let Some(Value::Array(lines)) = t.get(STANDARDS)
        && !lines.is_empty()
    {
        out.push("Compose standards (warnings; not why it asks):".to_string());
        for l in lines {
            let text = l.as_str().map_or_else(|| shown(l), |s| shown_str(s, false));
            out.push(capped(&format!("  - {text}"), ITEM_MAX));
        }
    }
    if let Some(d) = t.get(DIFF) {
        out.extend(diff_lines(d.as_str(), diff_budget));
    }
    if let Some(r) = t.get("reason").filter(|r| !r.is_null()) {
        out.push(capped(&format!("Agent's reason: {}", shown(r)), ITEM_MAX));
    }
    out.extend(tool_lines(&escape_line(&req.tool), &escape_line(&req.op)));
    out
}

/// The summary's closing line: the tool and its op keys. A tool of several
/// ops names more than the elicitation dialog shows whole, and a summary the
/// dialog cannot show is never elicited ([`DIALOG_WIDTH`], D20) — so the list
/// continues onto further lines instead of pushing the ask to
/// `homelab_approve`. Nothing is cut: a single key wider than the dialog
/// stands on its own line.
fn tool_lines(tool: &str, op: &str) -> Vec<String> {
    let whole = format!("Tool: {tool} ({op})");
    if dialog_columns(&whole) <= DIALOG_WIDTH {
        return vec![whole];
    }
    // Continuation lines align under the first op key.
    let lead = |first: bool| {
        if first {
            format!("Tool: {tool} (")
        } else {
            " ".repeat(6)
        }
    };
    let mut out: Vec<String> = Vec::new();
    let mut line = String::new();
    for key in op.split(',') {
        if line.is_empty() {
            line.push_str(key);
            continue;
        }
        let joined = format!("{line},{key}");
        if dialog_columns(&format!("{}{joined})", lead(out.is_empty()))) > DIALOG_WIDTH {
            out.push(format!("{}{line},", lead(out.is_empty())));
            line = key.to_string();
        } else {
            line = joined;
        }
    }
    out.push(format!("{}{line})", lead(out.is_empty())));
    out
}

/// The length of `req`'s summary with its diff at the smallest (its
/// heading and the truncation note): everything [`fit`] must fit whole.
fn rest_len(req: &ApprovalRequest) -> usize {
    section_len(&render(req, 0, None))
}

/// What a request's summary cannot show, so it is not asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unshowable {
    /// An elevated new compose item cannot be shown in full.
    TooMany {
        /// Every new item of the request.
        total: usize,
        /// The elevated ones that could not be shown.
        elevated_left_out: usize,
    },
    /// The summary without its diff is over [`SUMMARY_MAX`] bytes: a
    /// target, command or grant rule set too large to show whole.
    TooLarge { len: usize },
}

impl Unshowable {
    /// The `approval_unavailable` reason.
    pub const fn reason(&self) -> &'static str {
        match self {
            Unshowable::TooMany { .. } => "too_many_items",
            Unshowable::TooLarge { .. } => "too_large_to_show",
        }
    }

    /// The `approval_unavailable` message.
    pub fn message(&self) -> String {
        match self {
            Unshowable::TooMany {
                total,
                elevated_left_out,
            } => format!(
                "this change adds more new compose content ({total} items) than one approval \
                 can show, and {elevated_left_out} elevated (root-equivalent) item(s) would not \
                 be shown; nothing ran. Split the change into smaller ones, so each approval \
                 shows every elevated item"
            ),
            Unshowable::TooLarge { len } => format!(
                "what this call would do takes {len} bytes to show, more than one approval can \
                 show ({SUMMARY_MAX}); nothing ran. Split the change into smaller ones (fewer \
                 grant rules, a shorter command or fewer paths per call)"
            ),
        }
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

/// The bytes of every new-items section of `req`.
fn items_len(req: &ApprovalRequest) -> usize {
    req.reasons
        .iter()
        .map(|r| match r {
            Reason::NewItems { items, omitted } => section_len(&items_lines(items, *omitted)),
            _ => 0,
        })
        .sum()
}

/// Fit `req` to its summary: every [`Reason::NewItems`] keeps exactly the
/// items the summary shows in full, elevated first, and counts the rest in
/// `omitted` (an elevated one that cannot be shown is
/// [`Unshowable::TooMany`]); then everything but the diff must fit
/// [`SUMMARY_MAX`] ([`Unshowable::TooLarge`]). The same request always
/// fits the same way.
pub fn fit(req: &mut ApprovalRequest) -> Result<(), Unshowable> {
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
    if !all.is_empty() {
        let total = all.iter().map(Vec::len).sum();
        let mut kept: Vec<Vec<bool>> = all.iter().map(|l| vec![false; l.len()]).collect();
        let mut elevated_left_out = 0;
        for (n, list) in all.iter().enumerate() {
            for (i, item) in list.iter().enumerate() {
                kept[n][i] = true;
                keep(req, &all, &kept);
                if item_line(item).len() > ITEM_MAX
                    || items_len(req) > ITEMS_MAX
                    || rest_len(req) > SUMMARY_MAX
                {
                    kept[n][i] = false;
                    if item.elevated {
                        elevated_left_out += 1;
                    }
                }
            }
        }
        keep(req, &all, &kept);
        if elevated_left_out > 0 {
            return Err(Unshowable::TooMany {
                total,
                elevated_left_out,
            });
        }
    }
    let len = rest_len(req);
    if len > SUMMARY_MAX {
        return Err(Unshowable::TooLarge { len });
    }
    Ok(())
}

/// The summary of `req`: everything but the diff whole, the diff in what
/// is left of [`SUMMARY_MAX`] (at most [`DIFF_MAX`]). Cut at
/// [`SUMMARY_MAX`] only for a request [`fit`] did not pass.
#[cfg(test)]
pub fn build(req: &ApprovalRequest) -> String {
    build_with(req, None)
}

/// [`build`], with `notice` in what the request leaves of [`SUMMARY_MAX`].
pub fn build_with(req: &ApprovalRequest, notice: Option<&Notice>) -> String {
    let mut room = SUMMARY_MAX.saturating_sub(rest_len(req));
    let section = notice.map(|n| {
        room = room.saturating_sub(n.gist.len() + 1);
        let lines = n.render(room);
        room = room.saturating_sub(section_len(&lines));
        (n.gist, lines)
    });
    let notice = section.as_ref().map(|(g, l)| (*g, l.as_slice()));
    capped(
        &render(req, DIFF_MAX.min(room), notice).join("\n"),
        SUMMARY_MAX,
    )
}

#[cfg(test)]
#[path = "summary_examples.rs"]
mod examples;

#[cfg(test)]
#[path = "summary_tests.rs"]
mod tests;
