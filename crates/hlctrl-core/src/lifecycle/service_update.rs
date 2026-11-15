// One service, one change to it: the plan and the run.
//
// The compose file is edited as text, so its comments, its key order and its
// indentation stay where they were. The editor is not trusted on its own: the
// edited text is parsed and has to come out as the old text plus this change
// and nothing else, or nothing is written.
//
// What a change adds is judged the way a create judges it: the same image
// rules (through `scaffold::render_service`), the same compose render, the
// same standards. Maps (`environment`, and `labels` beyond the temporary
// marker) are not here yet: a change to one is left to `homelab_file_edit`.

use std::collections::BTreeSet;

use hlctrl_priv::proto::docker_ops::{ComposeVerb, PsFilter, RenderItem};
use hlctrl_priv::proto::role::CallerKind;
use hlctrl_priv::proto::types::ServiceName;
use serde::Deserialize;
use serde_json::{Value, json};
use serde_yaml_ng::Value as Yaml;

use crate::approval_gate::bind_denied;
use crate::error::{HlError, Result};
use crate::files::attrs::AttrRequest;
use crate::files::yaml_edit::{self, Change, Doc, Form, Mismatch, check_layout, render, spaces};
use crate::lifecycle::judge::ApprovalAsk;
use crate::lifecycle::{Journal, Lifecycle, PlannedStep, Run, StepEnd};

use super::ctx::LifecycleCtx;
use super::scaffold::{self, CommandSpec, HealthcheckTest, Restart, ScaffoldService};
use super::service::{
    FileWrite, ProjectCompose, RenderedProject, edit_by_hand, indent_lines, parse_for_edit,
    plan_digest, refusal, seed_file, service_containers, top_block,
};

/// What the steps are called, and what the approval and the audit call the op.
pub const UPDATE_OP: &str = "service.update";

/// The service's own keys, and the two keys of a healthcheck this tool writes.
const SERVICES: &str = "services";
const HEALTHCHECK: &str = "healthcheck";
const LABELS: &str = "labels";
const HC_KEYS: [&str; 2] = ["test", "interval"];

/// The scalar changes one call makes to one service.
///
/// A field that is `None` changes nothing. The maps (`environment`, `labels`)
/// are not here: a change to one is `lifecycle:edit_by_hand`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceChanges {
    /// The image: `:latest`, or another tag with `pin_reason`. A digest is
    /// refused.
    #[serde(default)]
    pub image: Option<String>,
    /// Why the image's tag is not `latest`, as the comment on its line.
    #[serde(default)]
    pub pin_reason: Option<String>,
    /// The command: one string compose splits as a shell would, or an argv
    /// array.
    #[serde(default)]
    pub command: Option<CommandSpec>,
    /// Take the command out, leaving the image's own.
    #[serde(default)]
    pub clear_command: bool,
    /// The restart policy.
    #[serde(default)]
    pub restart: Option<Restart>,
    /// The healthcheck's test: a string runs in the container's shell, an
    /// array is exec'd without one.
    #[serde(default)]
    pub healthcheck: Option<HealthcheckTest>,
    /// Why the service has no healthcheck, as the comment on its
    /// `healthcheck: {disable: true}` line.
    #[serde(default)]
    pub no_healthcheck: Option<String>,
    /// Mark the service temporary (the `hlctrl.temporary` label), or clear it.
    #[serde(default)]
    pub temporary: Option<bool>,
    /// The CPU limit, as a decimal (`"1.5"`).
    #[serde(default)]
    pub cpus: Option<String>,
    /// The memory limit with its unit (`"512m"`).
    #[serde(default)]
    pub mem_limit: Option<String>,
}

impl ServiceChanges {
    /// Whether the call asks for anything.
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// One call: which service, what to change, and whether to run it.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceUpdateReq {
    pub node: String,
    pub project: String,
    pub service: String,
    pub changes: ServiceChanges,
    /// Whether to start the service afterwards. `false` changes the file and
    /// leaves the node's containers alone.
    #[serde(default = "always")]
    pub apply: bool,
    /// The `plan_digest` the caller was shown. A mismatch is `plan_changed`.
    #[serde(default)]
    pub plan_digest: Option<String>,
}

fn always() -> bool {
    true
}

// `Default` by hand: `apply` is true unless the caller says otherwise, which
// `serde(default)` on the field does not give a derived `Default`.
impl Default for ServiceUpdateReq {
    fn default() -> Self {
        Self {
            node: String::new(),
            project: String::new(),
            service: String::new(),
            changes: ServiceChanges::default(),
            apply: true,
            plan_digest: None,
        }
    }
}

/// One change to a service's block.
///
/// `lines` are written at the standard 2-space step, the key line with no
/// indent; the edit re-indents them to the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    /// The service's `key`, written as `lines` and holding `value`.
    Set {
        key: &'static str,
        lines: Vec<String>,
        value: Yaml,
    },
    /// The service's `key` and its block, taken out.
    Clear { key: &'static str },
    /// The temporary label, written (`on`) or cleared.
    Temporary { on: bool },
}

impl Edit {
    /// The change in one line, for the journal and the ask.
    pub fn describe(&self) -> String {
        match self {
            Edit::Set { lines, .. } => lines
                .first()
                .map(|l| l.trim().to_string())
                .unwrap_or_default(),
            Edit::Clear { key } => format!("{key} removed"),
            Edit::Temporary { on } => {
                if *on {
                    format!("{}: \"true\"", scaffold::TEMPORARY_LABEL)
                } else {
                    format!("{} removed", scaffold::TEMPORARY_LABEL)
                }
            }
        }
    }
}

fn invalid(m: impl Into<String>) -> HlError {
    HlError::InvalidInput { message: m.into() }
}

/// The value of one of the service's keys, as the file holds it.
fn held(service: &Yaml, key: &str) -> Option<Yaml> {
    service.get(key).filter(|v| !v.is_null()).cloned()
}

/// The label's value, as the service's `labels` holds it.
fn held_label(service: &Yaml, label: &str) -> Option<Yaml> {
    service.get(LABELS).and_then(|l| l.get(label)).cloned()
}

/// The image, command, healthcheck and restart the call asks for, rendered by
/// `scaffold::render_service`: the same text a create writes, so a change the
/// tool would not create with is refused here for the same reason.
fn probe(service: &str, c: &ServiceChanges) -> Result<(String, Yaml)> {
    let name = if scaffold::plain("service", service).is_ok() {
        service.to_string()
    } else {
        "svc".into()
    };
    let mut s = ScaffoldService {
        name,
        image: c.image.clone().unwrap_or_else(|| "busybox:latest".into()),
        pin_reason: c.pin_reason.clone(),
        healthcheck: c.healthcheck.clone(),
        no_healthcheck: c.no_healthcheck.clone(),
        command: c.command.clone(),
        restart: c.restart,
        temporary: c.temporary.unwrap_or(false),
        ..Default::default()
    };
    // The render needs a healthcheck to be a whole service; only the one the
    // call asks for is ever read back out of it.
    if s.healthcheck.is_none() && s.no_healthcheck.is_none() {
        s.healthcheck = Some(HealthcheckTest::Shell("true".into()));
    }
    let mut out = String::new();
    scaffold::render_service(&mut out, &s, &scaffold::Layout::default())?;
    let parsed = parse_rendered(&out)?;
    Ok((out, parsed))
}

fn parse_rendered(text: &str) -> Result<Yaml> {
    serde_yaml_ng::from_str(text).map_err(|e| invalid(format!("the rendered service: {e}")))
}

/// The lines of one key of the rendered service block (dedented to a 2-space
/// step) and the value it parses to.
fn rendered_key(
    doc: &Doc<'_>,
    keys: &[usize],
    ind: usize,
    service: &Yaml,
    key: &'static str,
) -> Option<Edit> {
    let (at, _) = doc.find_key(keys, ind, key)?;
    let end = doc.block_end(at, ind);
    let lines = (at..end)
        .map(|l| doc.body(l).get(ind..).unwrap_or("").to_string())
        .collect();
    Some(Edit::Set {
        key,
        lines,
        value: service.get(key)?.clone(),
    })
}

/// The CPU limit as the file holds it: a quoted decimal, so compose reads it
/// as a string and `1.50` survives the round trip.
fn cpus_value(s: &str) -> Result<String> {
    let ok = !s.is_empty()
        && s.chars().all(|c| c.is_ascii_digit() || c == '.')
        && s.matches('.').count() <= 1
        && s.chars().any(|c| c.is_ascii_digit())
        && s.parse::<f64>().is_ok_and(|n| n > 0.0);
    if ok {
        Ok(format!("\"{s}\""))
    } else {
        Err(invalid(format!(
            "cpus {s:?} is a number of CPUs, such as 1.5"
        )))
    }
}

/// The memory limit as the file holds it: a number and its unit.
fn mem_value(s: &str) -> Result<String> {
    let digits: String = s.chars().take_while(char::is_ascii_digit).collect();
    let unit = s[digits.len()..].to_ascii_lowercase();
    let ok = !digits.is_empty()
        && !unit.is_empty()
        && matches!(unit.as_str(), "b" | "k" | "m" | "g" | "kb" | "mb" | "gb");
    if ok {
        Ok(s.to_string())
    } else {
        Err(invalid(format!(
            "mem_limit {s:?} is a number and one of b, k, m or g, such as 512m"
        )))
    }
}

/// The keys of the healthcheck the file holds, beyond the ones this writes.
///
/// `disable` is allowed when the call writes a test: taking a disabled
/// healthcheck back is what re-enabling it is.
fn other_hc_keys(have: &Yaml, writing_test: bool) -> Vec<String> {
    let Some(hc) = held(have, HEALTHCHECK) else {
        return Vec::new();
    };
    let allowed = |k: &str| HC_KEYS.contains(&k) || (writing_test && k == "disable");
    hc.as_mapping()
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str())
                .filter(|k| !allowed(k))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The edits the changes ask for, in the order they are written, with the ones
/// the file already satisfies left out: a change that asks for what the file
/// says leaves no edits at all.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: a change that asks for two things at once, or a
/// value the tool would not create with. [`HlError::Denied`]
/// (`lifecycle:edit_by_hand`): a healthcheck holding more than a test and an
/// interval, which this would have to drop.
pub fn edits(c: &ServiceChanges, file: &str, service: &str, have: &Yaml) -> Result<Vec<Edit>> {
    if c.pin_reason.is_some() && c.image.is_none() {
        return Err(invalid(
            "pin_reason goes with image: it is the comment on the image's line",
        ));
    }
    if c.command.is_some() && c.clear_command {
        return Err(invalid("give command or clear_command, not both"));
    }
    if c.healthcheck.is_some() && c.no_healthcheck.is_some() {
        return Err(invalid("give healthcheck or no_healthcheck, not both"));
    }
    let (text, value) = probe(service, c)?;
    let doc = Doc::new(&text);
    let ind = 4;
    let keys: Vec<usize> = (0..doc.len())
        .filter(|&i| !doc.noise(i) && doc.indent(i) == ind)
        .collect();
    let rendered = value
        .as_mapping()
        .and_then(|m| m.values().next())
        .cloned()
        .unwrap_or(Yaml::Null);
    let mut out: Vec<Edit> = Vec::new();
    let push = |out: &mut Vec<Edit>, e: Option<Edit>| {
        let Some(e) = e else { return };
        // The file already says it: nothing to write.
        let same = match &e {
            Edit::Set { key, value, .. } => held(have, key).is_some_and(|h| &h == value),
            Edit::Clear { key } => held(have, key).is_none(),
            Edit::Temporary { on } => held_label(have, scaffold::TEMPORARY_LABEL).is_some() == *on,
        };
        if !same {
            out.push(e);
        }
    };
    if c.image.is_some() {
        push(&mut out, rendered_key(&doc, &keys, ind, &rendered, "image"));
    }
    if c.restart.is_some() {
        push(
            &mut out,
            rendered_key(&doc, &keys, ind, &rendered, "restart"),
        );
    }
    if c.command.is_some() {
        push(
            &mut out,
            rendered_key(&doc, &keys, ind, &rendered, "command"),
        );
    }
    if c.clear_command {
        push(&mut out, Some(Edit::Clear { key: "command" }));
    }
    if c.healthcheck.is_some() || c.no_healthcheck.is_some() {
        let writing_test = c.healthcheck.is_some();
        let extra = other_hc_keys(have, writing_test);
        if !extra.is_empty() {
            return Err(edit_by_hand(
                file,
                format!(
                    "its healthcheck also holds {}; this tool writes a healthcheck's test and \
                     interval only",
                    extra.join(", ")
                ),
            ));
        }
        push(
            &mut out,
            rendered_key(&doc, &keys, ind, &rendered, HEALTHCHECK),
        );
    }
    if let Some(cpus) = &c.cpus {
        let value = cpus_value(cpus)?;
        push(
            &mut out,
            Some(Edit::Set {
                key: "cpus",
                lines: vec![format!("cpus: {value}")],
                value: Yaml::String(cpus.clone()),
            }),
        );
    }
    if let Some(mem) = &c.mem_limit {
        let value = mem_value(mem)?;
        push(
            &mut out,
            Some(Edit::Set {
                key: "mem_limit",
                lines: vec![format!("mem_limit: {value}")],
                value: Yaml::String(mem.clone()),
            }),
        );
    }
    if let Some(on) = c.temporary {
        push(&mut out, Some(Edit::Temporary { on }));
    }
    Ok(out)
}

/// The file text with the service's block holding every edit, and the value it
/// has to parse to.
///
/// # Errors
///
/// [`HlError::Denied`] (`lifecycle:edit_by_hand`): the file or the service is
/// written a way this does not edit, or the edited text is not the old text
/// plus these edits.
pub fn apply(
    file: &str,
    before: &str,
    parsed: &Yaml,
    service: &str,
    edits: &[Edit],
) -> Result<String> {
    let doc = Doc::new(before);
    check_layout(&doc).map_err(|why| edit_by_hand(file, why))?;
    let Some((_, unit, svc_lines)) = top_block(&doc, file, SERVICES)? else {
        return Err(edit_by_hand(
            file,
            "it has no top-level `services` key line",
        ));
    };
    let unit = if svc_lines.is_empty() { 2 } else { unit };
    if unit == 0 {
        return Err(edit_by_hand(file, "its services are not indented"));
    }
    let Some((at, form)) = doc.find_key(&svc_lines, unit, service) else {
        return Err(edit_by_hand(
            file,
            format!("service {service} is not where it was read"),
        ));
    };
    if form != Form::Block {
        return Err(edit_by_hand(
            file,
            format!("service {service} is not in block style"),
        ));
    }
    let end = doc.block_end(at, unit);
    let (ind, keys) = doc.children(at, end).unwrap_or((unit + 2, Vec::new()));
    let step = ind.saturating_sub(unit).max(1);
    let mut changes: Vec<Change> = Vec::new();
    let mut expected = parsed.clone();
    let svc = expected
        .get_mut(SERVICES)
        .and_then(Yaml::as_mapping_mut)
        .and_then(|m| m.get_mut(Yaml::String(service.to_string())))
        .ok_or_else(|| edit_by_hand(file, format!("`{service}` is not a service")))?;
    if svc.is_null() {
        *svc = Yaml::Mapping(Default::default());
    }
    let svc = svc
        .as_mapping_mut()
        .ok_or_else(|| edit_by_hand(file, format!("service {service} is not a mapping")))?;
    for (order, e) in edits.iter().enumerate() {
        let order = u8::try_from(order).unwrap_or(u8::MAX);
        match e {
            Edit::Set { key, lines, value } => {
                let body = indent_lines(lines, ind, step);
                match doc.find_key(&keys, ind, key) {
                    Some((k, _)) => changes.push(Change {
                        at: k,
                        remove: doc.block_end(k, ind) - k,
                        lines: body,
                        order,
                    }),
                    None => changes.push(doc.append_to_block(at, body, order)),
                }
                svc.insert(Yaml::String(key.to_string()), (*value).clone());
            }
            Edit::Clear { key } => {
                if let Some((k, _)) = doc.find_key(&keys, ind, key) {
                    changes.push(doc.remove_block(k).0);
                }
                svc.remove(Yaml::String(key.to_string()));
            }
            Edit::Temporary { on } => {
                let label = scaffold::TEMPORARY_LABEL;
                let key = Yaml::String(label.to_string());
                let top = Yaml::String(LABELS.to_string());
                match doc.find_key(&keys, ind, LABELS) {
                    None => {
                        if *on {
                            let body = indent_lines(
                                &[format!("{LABELS}:"), format!("  {label}: \"true\"")],
                                ind,
                                step,
                            );
                            changes.push(doc.append_to_block(at, body, order));
                            let mut m = serde_yaml_ng::Mapping::default();
                            m.insert(key, Yaml::String("true".into()));
                            svc.insert(top, Yaml::Mapping(m));
                        }
                    }
                    Some((k, Form::Block)) => {
                        let (lind, lkeys) = doc
                            .children(k, doc.block_end(k, ind))
                            .unwrap_or((ind + step, Vec::new()));
                        let at_label = doc.find_key(&lkeys, lind, label).map(|(i, _)| i);
                        match (at_label, lkeys.len(), on) {
                            (Some(j), _, true) => {
                                changes.push(Change::replace(
                                    j,
                                    vec![format!("{}{label}: \"true\"", spaces(lind))],
                                    order,
                                ));
                                if let Some(m) = svc.get_mut(&top).and_then(Yaml::as_mapping_mut) {
                                    m.insert(key, Yaml::String("true".into()));
                                }
                            }
                            (Some(_), 1, false) => {
                                // The label was the only one: the block goes with it.
                                changes.push(doc.remove_block(k).0);
                                svc.remove(&top);
                            }
                            (Some(j), _, false) => {
                                changes.push(doc.remove_block(j).0);
                                if let Some(m) = svc.get_mut(&top).and_then(Yaml::as_mapping_mut) {
                                    m.remove(&key);
                                }
                            }
                            (None, _, true) => {
                                changes.push(doc.append_to_block(
                                    k,
                                    vec![format!("{}{label}: \"true\"", spaces(lind))],
                                    order,
                                ));
                                match svc.get_mut(&top).and_then(Yaml::as_mapping_mut) {
                                    Some(m) => {
                                        m.insert(key, Yaml::String("true".into()));
                                    }
                                    None => {
                                        let mut m = serde_yaml_ng::Mapping::default();
                                        m.insert(key, Yaml::String("true".into()));
                                        svc.insert(top, Yaml::Mapping(m));
                                    }
                                }
                            }
                            (None, _, false) => {}
                        }
                    }
                    Some((_, _)) => {
                        return Err(edit_by_hand(file, "its labels are written in one line"));
                    }
                }
            }
        }
    }
    let after = render(&doc, changes);
    match yaml_edit::verify(&after, &expected) {
        Ok(()) => Ok(after),
        Err(Mismatch::Unparsable(e)) => Err(edit_by_hand(
            file,
            format!("the edited file would not parse ({e})"),
        )),
        Err(Mismatch::Differs) => Err(edit_by_hand(
            file,
            "the edit would change more than the service (an unusual layout)",
        )),
    }
}

/// A planned change to one service, and what running it takes.
pub struct ServiceUpdatePlan {
    pub req: ServiceUpdateReq,
    pub project: ProjectCompose,
    pub service: ServiceName,
    /// The compose file that defines the service, and the write it would make.
    pub file: FileWrite,
    /// The edits left to make. Empty: the file already says this.
    pub edits: Vec<Edit>,
    /// Whether a container of the service runs now.
    pub running: bool,
    pub steps: Vec<PlannedStep>,
    pub warnings: Vec<String>,
    pub ask: ApprovalAsk,
    pub digest: String,
}

impl ServiceUpdatePlan {
    /// The plan as a journal of steps not run, with its warnings and digest.
    pub fn journal(&self) -> Journal {
        let mut j = Journal::planned(
            Lifecycle::ServiceUpdate,
            &self.project.node,
            self.project.project.as_str(),
            &self.steps,
        );
        j.warnings = self.warnings.clone();
        j.plan_digest = Some(self.digest.clone());
        j
    }

    /// Whether the run writes nothing, because the file already says this.
    pub fn no_change(&self) -> bool {
        self.edits.is_empty()
    }

    /// What the change writes, in words, for the journal's post state.
    pub fn changed(&self) -> Vec<String> {
        self.edits.iter().map(Edit::describe).collect()
    }
}

/// Read the project, find the service in the one compose file that defines it,
/// make the edits and check the text. Nothing is written and nothing runs.
///
/// # Errors
///
/// [`HlError::NotFound`]: no such node, project or service (the project's
/// services are named). [`HlError::Denied`] (`lifecycle:edit_by_hand`): a
/// file or a service this does not edit, or a service two of the project's
/// files define. [`HlError::InvalidInput`]: a change the tool would not
/// create with. The render's and the standards' refusals, for a tenant.
pub async fn plan_update(
    ctx: &LifecycleCtx<'_>,
    req: ServiceUpdateReq,
) -> Result<ServiceUpdatePlan> {
    if req.changes.is_empty() {
        return Err(invalid("give at least one change to make"));
    }
    if req.service.contains(['*', '?', '[']) {
        return Err(invalid(format!(
            "service {:?}: wildcards are not expanded; name the service",
            req.service
        )));
    }
    let service = ServiceName::parse(&req.service).map_err(|e| invalid(e.to_string()))?;
    let s = service.as_str().to_string();
    let p = super::service::load_project(ctx, &req.node, &req.project).await?;
    let node = p.node.clone();
    if !p.rendered.services().contains_key(&s) {
        return Err(HlError::NotFound {
            message: format!(
                "{node}:{} has no service {s:?}. Its services: {}",
                p.project,
                p.rendered
                    .services()
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            data: Default::default(),
        });
    }

    // The one file that defines the service. Which of several to edit is not
    // this tool's to guess.
    let mut defined: Vec<(FileWrite, Yaml)> = Vec::new();
    for (path, _, _) in &p.rendered.files {
        let (resolved, text) = if *path == p.resolved.path {
            (p.resolved.clone(), p.text.clone())
        } else {
            match crate::explore::relative_to(&p.dir, path).filter(|r| !r.is_empty()) {
                Some(rel) => {
                    let resolved = seed_file(ctx, &p, &rel).await?;
                    let text = crate::files::read::read_write_base(ctx.runner.as_ref(), &resolved)
                        .await?
                        .content;
                    (resolved, text)
                }
                None => continue,
            }
        };
        let parsed = parse_for_edit(path, &text)?;
        if parsed
            .get(SERVICES)
            .and_then(|svcs| svcs.get(Yaml::String(s.clone())))
            .is_some()
        {
            defined.push((
                FileWrite {
                    resolved,
                    before: text,
                    after: String::new(),
                },
                parsed,
            ));
        }
    }
    let (mut file, parsed) = match defined.len() {
        0 => {
            return Err(HlError::NotFound {
                message: format!(
                    "none of {node}:{}'s compose files defines service {s:?}",
                    p.project
                ),
                data: Default::default(),
            });
        }
        1 => defined.remove(0),
        _ => {
            let where_: Vec<String> = defined
                .iter()
                .map(|(f, _)| f.resolved.path.clone())
                .collect();
            return Err(edit_by_hand(
                &s,
                format!(
                    "it is defined in {} of the project's compose files: {}",
                    where_.len(),
                    where_.join(", ")
                ),
            ));
        }
    };
    let have = parsed
        .get(SERVICES)
        .and_then(|svcs| svcs.get(Yaml::String(s.clone())))
        .cloned()
        .unwrap_or(Yaml::Null);
    let path = file.resolved.path.clone();
    let edits = edits(&req.changes, &path, &s, &have)?;
    file.after = if edits.is_empty() {
        file.before.clone()
    } else {
        apply(&path, &file.before, &parsed, &s, &edits)?
    };
    let main = file.resolved.path == p.resolved.path;
    let running = !service_containers(ctx, &node, &p.project, &s)
        .await?
        .is_empty();

    // What the change adds, judged as a create judges it: the render for the
    // caller, then the standards. A fragment is judged by the write gate and
    // by `verify`, which render the project with the fragment in place.
    let mut warnings = Vec::new();
    let mut new_items: Vec<RenderItem> = Vec::new();
    if main {
        let report_shared = ctx.judge.report_shared(&node);
        let candidate = crate::files::validate::validate_compose_shared(
            ctx.runner.as_ref(),
            &file.resolved,
            &file.after,
            report_shared.as_ref(),
        )
        .await?
        .ok_or_else(|| {
            invalid(format!(
                "{path} is not one of {}'s compose files",
                p.project
            ))
        })?;
        if ctx.caller.kind() == CallerKind::Tenant && !candidate.refusals.is_empty() {
            return Err(bind_denied(&node, candidate.refusals.clone()));
        }
        let gate = ctx.judge.write_gate().with_standards(ctx.standards);
        if let Some(report) = gate
            .standards(
                ctx.runner.as_ref(),
                &file.resolved,
                ctx.entry(&node)?.lan_ip,
                &candidate,
            )
            .await?
        {
            let key =
                |f: &crate::standards::Finding| (f.rule.id(), f.service.clone(), f.message.clone());
            let had: BTreeSet<_> = match gate
                .standards(
                    ctx.runner.as_ref(),
                    &file.resolved,
                    ctx.entry(&node)?.lan_ip,
                    &p.check,
                )
                .await
            {
                Ok(Some(r)) => r.findings.iter().map(key).collect(),
                _ => BTreeSet::new(),
            };
            for f in report
                .findings
                .iter()
                .filter(|f| f.excepted.is_none() && !had.contains(&key(f)))
            {
                warnings.push(format!("compose standards: {}", f.line_text()));
            }
        }
        let had: BTreeSet<_> = p
            .check
            .new_items()
            .map(crate::approval_gate::item_key)
            .collect();
        new_items = candidate
            .new_items()
            .filter(|i| {
                !had.contains(&crate::approval_gate::item_key(i))
                    || i.service.as_deref() == Some(s.as_str())
            })
            .cloned()
            .collect();
    }

    // Steps. The digest is of the change, not of how far this call takes it:
    // a preflight's plan is run with `apply`.
    let file_steps = vec![
        PlannedStep::new(
            "compose",
            if edits.is_empty() {
                format!("{path} already says this for {s}")
            } else {
                format!(
                    "write {}: {}",
                    path,
                    edits
                        .iter()
                        .map(Edit::describe)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            },
        ),
        PlannedStep::new("up", format!("compose up {} {} on {node}", p.project, s)),
        PlannedStep::new(
            "verify",
            format!("check {} renders {} and its container runs", p.project, s),
        ),
    ];
    let mut steps = vec![file_steps[0].clone()];
    if req.apply {
        steps.push(file_steps[1].clone());
    }
    steps.push(file_steps[2].clone());
    let ask = ApprovalAsk {
        op: UPDATE_OP.to_string(),
        node: node.clone(),
        project: p.project.to_string(),
        steps: steps.iter().map(|s| s.action.clone()).collect(),
        destructive: false,
        rp_change: None,
        unlisted_datasets: Vec::new(),
        props: Vec::new(),
        self_target: None,
        new_items,
        project_dir: Some(p.dir.clone()),
        service: Some(s.clone()),
    };
    let digest = plan_digest(&file_steps, &[&file.before, &file.after]);
    Ok(ServiceUpdatePlan {
        req,
        project: p,
        service,
        file,
        edits,
        running,
        steps,
        warnings,
        ask,
        digest,
    })
}

/// The ask, then the steps.
///
/// The approval is part of the run: a call that only changes the file
/// (`apply: false`) is judged by the write gate alone.
///
/// # Errors
///
/// [`HlError::Denied`] (`lifecycle:plan_changed`): the plan is not the one the
/// caller was shown. The approval's (nothing ran); [`HlError::Lifecycle`] for
/// a step that failed, with the journal.
pub async fn run_update(ctx: &LifecycleCtx<'_>, plan: ServiceUpdatePlan) -> Result<Journal> {
    if let Some(given) = &plan.req.plan_digest
        && given != &plan.digest
    {
        return Err(refusal(
            "plan_changed",
            format!(
                "the plan is not the one you were shown: plan again, and run with digest {}",
                plan.digest
            ),
        ));
    }
    if plan.req.apply {
        ctx.judge.approve(&plan.ask).await?;
    }
    let mut run = Run::new(plan.journal());
    let mut wrote = false;
    run.step("compose", async {
        if plan.edits.is_empty() {
            return Ok(StepEnd::Skipped(format!(
                "{} already says this for {}",
                plan.file.resolved.path, plan.service
            )));
        }
        let entry = ctx.entry(&plan.project.node)?;
        let change = crate::files::change::write_validated(
            ctx.runner.as_ref(),
            entry,
            &plan.file.resolved,
            &plan.file.before,
            &plan.file.after,
            &AttrRequest::default(),
            ctx.holder(UPDATE_OP),
            None,
            ctx.judge.write_gate().with_standards(ctx.standards),
        )
        .await?;
        wrote = true;
        let v = change.to_value(Value::Null);
        Ok(StepEnd::Done(json!({
            "path": plan.file.resolved.path, "diff": v["diff"], "snapshot": v["snapshot"],
        })))
    })
    .await;
    // Bring the service up to what the file now says. Skipped when nothing was
    // written and a container of it is already running: the service is up to
    // the file. Otherwise it runs, so a re-run after a failed `up` finishes
    // the start the first one did not.
    let mut started = false;
    if plan.req.apply {
        run.step("up", async {
            if !wrote && plan.running {
                return Ok(StepEnd::Skipped(format!(
                    "nothing was written and a container of {} is running",
                    plan.service
                )));
            }
            ctx.judge
                .self_network(
                    &plan.project.node,
                    plan.project.project.as_str(),
                    "compose.up",
                )
                .await?;
            let d = ctx
                .compose
                .run(
                    &plan.project.node,
                    &plan.project.project,
                    ComposeVerb::Up,
                    std::slice::from_ref(&plan.service),
                )
                .await?;
            started = true;
            Ok(StepEnd::Done(d))
        })
        .await;
    }
    let mut post = Value::Null;
    run.step("verify", async {
        if !wrote && !started {
            return Ok(StepEnd::Skipped(
                "nothing was written and nothing was started".into(),
            ));
        }
        let v = post_state(ctx, &plan, started).await?;
        post = v.clone();
        Ok(StepEnd::Done(v))
    })
    .await;
    run.journal_mut().post_state = post;
    run.finish()
}

/// The service after the run: the file holds the change, the project renders
/// the service, and (when it was started) a container of it runs.
///
/// # Errors
///
/// [`HlError::Compose`] when the render lacks the service or a started one
/// runs no container; the reads'.
async fn post_state(
    ctx: &LifecycleCtx<'_>,
    plan: &ServiceUpdatePlan,
    started: bool,
) -> Result<Value> {
    let entry = ctx.entry(&plan.project.node)?;
    let text = crate::files::read::read_write_base(ctx.runner.as_ref(), &plan.file.resolved)
        .await?
        .content;
    if text != plan.file.after {
        return Err(HlError::Compose(format!(
            "{} is not what the run wrote",
            plan.file.resolved.path
        )));
    }
    let check = crate::files::validate::dry_run(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        &plan.project.project,
        ctx.role_for(&plan.project.project),
        None,
    )
    .await?;
    let rendered = check
        .standards
        .as_ref()
        .map(RenderedProject::from_sources)
        .is_some_and(|r| r.services().contains_key(plan.service.as_str()));
    if !rendered {
        return Err(HlError::Compose(format!(
            "{} does not render service {} after the write",
            plan.project.project, plan.service
        )));
    }
    let containers: Vec<Value> = crate::discovery::ps_on_node(
        ctx.runner.as_ref(),
        &entry.ssh_host,
        &ctx.cfg.deploy_user,
        PsFilter::Project(plan.project.project.clone()),
        true,
    )
    .await?
    .into_iter()
    .filter(|c| {
        c.project.as_deref() == Some(plan.project.project.as_str())
            && c.service.as_deref() == Some(plan.service.as_str())
    })
    .map(|c| json!({"name": c.name, "state": c.state}))
    .collect();
    if started
        && !containers
            .iter()
            .any(|c| c["state"] == crate::discovery::STATE_RUNNING)
    {
        return Err(HlError::Compose(format!(
            "service {} of {} has no running container after the up",
            plan.service, plan.project.project
        )));
    }
    Ok(json!({
        "service": plan.service.as_str(),
        "rendered": true,
        "containers": containers,
        "changed": plan.changed(),
    }))
}

/// Plan, ask, run: the whole call.
///
/// # Errors
///
/// [`plan_update`]'s and [`run_update`]'s.
pub async fn update(ctx: &LifecycleCtx<'_>, req: ServiceUpdateReq) -> Result<Journal> {
    let plan = plan_update(ctx, req).await?;
    run_update(ctx, plan).await
}

/// The plan alone, as a journal of steps not run, with its `plan_digest`.
/// Nothing is written, nothing runs, and nothing is asked.
///
/// # Errors
///
/// As [`plan_update`].
pub async fn update_preflight(ctx: &LifecycleCtx<'_>, req: ServiceUpdateReq) -> Result<Journal> {
    Ok(plan_update(ctx, req).await?.journal())
}
