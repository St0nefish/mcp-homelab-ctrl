// One service, one change to it: the plan and the run.
//
// The compose file is edited as text, so its comments, its key order and its
// indentation stay where they were. The editor is not trusted on its own: the
// edited text is parsed and has to come out as the old text plus this change
// and nothing else, or nothing is written.
//
// What a change adds is judged the way a create judges it: the same image
// rules (through `scaffold::render_service`), the same compose render, the
// same standards. The two maps (`environment` and `labels`) are edited
// key by key, in whichever of the two spellings the file already uses, and
// with the name and value rules a create applies.

use std::collections::{BTreeMap, BTreeSet};

use hlctrl_priv::proto::docker_ops::{ComposeVerb, PsFilter, RenderItem};
use hlctrl_priv::proto::role::CallerKind;
use hlctrl_priv::proto::types::ServiceName;
use hlctrl_priv::yaml::Value as Yaml;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::approval_gate::bind_denied_of;
use crate::error::{HlError, Result};
use crate::files::attrs::AttrRequest;
use crate::files::yaml_edit::{
    self, Change, Doc, Form, Mismatch, check_layout, key_line, render, spaces,
};
use crate::lifecycle::judge::ApprovalAsk;
use crate::lifecycle::{Journal, Lifecycle, PlannedStep, Run, StepEnd};

use super::ctx::LifecycleCtx;
use super::scaffold::{
    self, CommandSpec, HealthcheckTest, Restart, ScaffoldService, env_key_ok, label_key_ok,
    literal, quoted_value,
};
use super::service::{
    FileWrite, ProjectCompose, RenderedProject, edit_by_hand, indent_lines, parse_for_edit,
    plan_digest, refusal, seed_file, top_block,
};

/// What the steps are called, and what the approval and the audit call the op.
pub const UPDATE_OP: &str = "service.update";

/// The service's own keys, and the two keys of a healthcheck this tool writes.
const SERVICES: &str = "services";
const HEALTHCHECK: &str = "healthcheck";
const LABELS: &str = "labels";
const ENVIRONMENT: &str = "environment";
const HC_KEYS: [&str; 2] = ["test", "interval"];

/// The scalar changes one call makes to one service.
///
/// A field that is `None` changes nothing. The two maps set a key (a string
/// value) or take one out (`null`); an empty map asks for nothing.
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
    /// The `environment` entries to set (a value) or remove (`null`). Every
    /// `$` is written doubled, so compose hands the container the text as
    /// given.
    #[serde(default)]
    pub environment: Option<BTreeMap<String, Option<String>>>,
    /// The `labels` entries to set (a value) or remove (`null`). The tool's
    /// own `hlctrl.temporary` label is the `temporary` change's, not this
    /// one's.
    #[serde(default)]
    pub labels: Option<BTreeMap<String, Option<String>>>,
}

impl ServiceChanges {
    /// `text` as YAML (JSON is YAML), as `hlctrl service-update --file`
    /// holds it. An empty document (or a null one) is the empty change.
    ///
    /// # Errors
    ///
    /// `InvalidInput` naming what did not parse.
    pub fn parse(text: &str) -> Result<Self> {
        hlctrl_priv::yaml::from_str_opt(text, hlctrl_priv::yaml::Profile::Config)
            .map(Option::unwrap_or_default)
            .map_err(|e| HlError::InvalidInput {
                message: format!("the service change does not parse: {e}"),
            })
    }

    /// Whether the call asks for anything. An empty map asks for nothing.
    pub fn is_empty(&self) -> bool {
        let none =
            |m: &Option<BTreeMap<String, Option<String>>>| m.as_ref().is_none_or(|m| m.is_empty());
        self.image.is_none()
            && self.pin_reason.is_none()
            && self.command.is_none()
            && !self.clear_command
            && self.restart.is_none()
            && self.healthcheck.is_none()
            && self.no_healthcheck.is_none()
            && self.temporary.is_none()
            && self.cpus.is_none()
            && self.mem_limit.is_none()
            && none(&self.environment)
            && none(&self.labels)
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

/// One `environment` or `labels` entry the call writes.
///
/// `value` is the value as the file holds it: the caller's text with every
/// `$` doubled, so compose interpolates nothing and hands the container what
/// was asked. `mapping` and `item` are the entry in the two spellings a
/// compose file uses for these sections, and the file's own spelling is the
/// one written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub value: String,
    /// `KEY: "value"`.
    pub mapping: String,
    /// `- "KEY=value"`.
    pub item: String,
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
    /// The service's `environment` or `labels`: `set` written, `unset` taken
    /// out. A key the section does not hold is not in either.
    Map {
        section: &'static str,
        set: Vec<Entry>,
        unset: Vec<String>,
    },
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
            Edit::Map {
                section,
                set,
                unset,
            } => {
                let mut keys: Vec<String> = set.iter().map(|e| e.key.clone()).collect();
                keys.extend(unset.iter().map(|k| format!("{k} removed")));
                format!("{section}: {}", keys.join(", "))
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
    hlctrl_priv::yaml::value(text).map_err(|e| invalid(format!("the rendered service: {e}")))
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
/// `test`, `interval` and `disable` are this tool's own: a healthcheck of
/// `{disable: true}` is what a `no_healthcheck` call writes, so the call again
/// finds nothing it would have to drop, whichever of the two it is now writing.
fn other_hc_keys(have: &Yaml) -> Vec<String> {
    let Some(hc) = held(have, HEALTHCHECK) else {
        return Vec::new();
    };
    let allowed = |k: &str| HC_KEYS.contains(&k) || k == "disable";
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

/// One of the two map sections a service holds: the key it is written under,
/// and the name and value rules a create applies to it.
#[derive(Debug, Clone, Copy)]
struct Section {
    /// The service's key: `environment` or `labels`.
    key: &'static str,
    /// What one of its values is called in a refusal.
    what: &'static str,
    /// The longest value a create writes.
    max: usize,
    /// Its name rule.
    name: fn(&str) -> Result<()>,
}

const SECTIONS: [Section; 2] = [
    Section {
        key: ENVIRONMENT,
        what: "environment value",
        max: 4096,
        name: env_key_ok,
    },
    Section {
        key: LABELS,
        what: "label value",
        max: 1024,
        name: label_key_ok,
    },
];

impl Section {
    /// The entry the call writes for `key`=`value`, checked by the section's
    /// rules: the value as the file holds it and the entry in each of the two
    /// spellings.
    fn entry(&self, key: &str, value: &str) -> Result<Entry> {
        (self.name)(key)?;
        let held = literal(value);
        let mapping = format!("{key}: {}", quoted_value(self.what, value, self.max)?);
        let item = serde_json::to_string(&format!("{key}={held}"))
            .map_err(|e| invalid(format!("{} {key}: {e}", self.key)))?;
        Ok(Entry {
            key: key.to_string(),
            value: held,
            mapping,
            item,
        })
    }
}

/// The section's entries as the file holds them, by name: each value as the
/// file holds it, or `Null` for an entry with no value of its own (a bare
/// `- KEY` item, a `KEY:` with nothing after it).
///
/// A section that is not there holds nothing, and so does one written a way
/// this does not read: `apply` refuses those as `lifecycle:edit_by_hand`, so
/// a name this does not see is never quietly left behind.
fn held_entries(have: &Yaml, section: &str) -> BTreeMap<String, Yaml> {
    let Some(value) = have.get(section).filter(|v| !v.is_null()) else {
        return BTreeMap::new();
    };
    if let Some(m) = value.as_mapping() {
        return m
            .iter()
            .map(|(k, v)| Some((k.as_str()?.to_string(), v.clone())))
            .collect::<Option<BTreeMap<String, Yaml>>>()
            .unwrap_or_default();
    }
    let mut out = BTreeMap::new();
    for item in value.as_sequence().into_iter().flatten() {
        let Some(raw) = item.as_str() else {
            return BTreeMap::new();
        };
        let (name, value) = match raw.split_once('=') {
            Some((name, value)) => (name, Yaml::String(value.to_string())),
            None => (raw, Yaml::Null),
        };
        out.insert(name.to_string(), value);
    }
    out
}

/// The edit one map change makes to one section: the entries to write and the
/// names to take out, with what the file already says left out. A name the
/// section does not hold is no change at all, so a call that asks only for
/// those leaves no edits.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: a name or a value the section's rules refuse.
fn map_edit(
    sec: &Section,
    want: &BTreeMap<String, Option<String>>,
    have: &Yaml,
) -> Result<Option<Edit>> {
    let current = held_entries(have, sec.key);
    let mut set: Vec<Entry> = Vec::new();
    let mut unset: Vec<String> = Vec::new();
    for (name, value) in want {
        match value {
            Some(value) => {
                let entry = sec.entry(name, value)?;
                if current.get(name) != Some(&Yaml::String(entry.value.clone())) {
                    set.push(entry);
                }
            }
            None => {
                (sec.name)(name)?;
                if current.contains_key(name) {
                    unset.push(name.clone());
                }
            }
        }
    }
    if set.is_empty() && unset.is_empty() {
        return Ok(None);
    }
    Ok(Some(Edit::Map {
        section: sec.key,
        set,
        unset,
    }))
}

/// The `labels` map the call writes, or `None` when it changes no labels.
///
/// The temporary marker is an entry of this map whether or not the call also
/// names `labels`, so it is written by the same edit as a label is: both
/// spellings of the section, and a marker the file holds as a `- key=value`
/// item, are that edit's to read. Naming the marker both ways is one question
/// with two answers, and refused.
fn wanted_labels(c: &ServiceChanges) -> Result<Option<BTreeMap<String, Option<String>>>> {
    if c.labels.is_none() && c.temporary.is_none() {
        return Ok(None);
    }
    let mut merged = c.labels.clone().unwrap_or_default();
    if let Some(on) = c.temporary {
        if merged.contains_key(scaffold::TEMPORARY_LABEL) {
            return Err(invalid(format!(
                "give temporary or the {} label, not both: they are the same change",
                scaffold::TEMPORARY_LABEL
            )));
        }
        merged.insert(
            scaffold::TEMPORARY_LABEL.to_string(),
            if on { Some("true".into()) } else { None },
        );
    }
    Ok(Some(merged))
}

/// The edits the changes ask for, in the order they are written, with the ones
/// the file already satisfies left out: a change that asks for what the file
/// says leaves no edits at all.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: a change that asks for two things at once, a
/// value the tool would not create with, or a name or value the `environment`
/// or `labels` rules refuse. [`HlError::Denied`] (`lifecycle:edit_by_hand`): a
/// healthcheck holding more than a test and an interval, which this would have
/// to drop.
pub fn edits(c: &ServiceChanges, file: &str, service: &str, have: &Yaml) -> Result<Vec<Edit>> {
    let labels = wanted_labels(c)?;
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
            // A map edit has already left out every key the file says.
            Edit::Map { .. } => false,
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
        let extra = other_hc_keys(have);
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
    // A `labels` change and the temporary marker are one map edit: `wanted_labels`
    // has already put the marker in the map, whichever of the two the call named.
    for sec in SECTIONS {
        let want = if sec.key == ENVIRONMENT {
            c.environment.as_ref()
        } else {
            labels.as_ref()
        };
        if let Some(want) = want
            && let Some(e) = map_edit(&sec, want, have)?
        {
            out.push(e);
        }
    }
    Ok(out)
}

/// The service's `environment` or `labels` as the file writes it.
struct MapBlock {
    /// The section's own key line.
    at: usize,
    /// The indent of its entries.
    ind: usize,
    /// Whether the entries are `- KEY=value` items rather than `KEY: value`.
    list: bool,
    /// The entry lines, in the file's order.
    lines: Vec<usize>,
    /// Which entry line each name is on.
    names: BTreeMap<String, usize>,
}

/// The service's `section`, read from the text and checked against the value
/// the file parses to. `Ok(None)`: the service has no such key line.
///
/// A section written in one line, an entry whose value is a block of text or
/// spread over lines, and a list whose items the parse does not read back one
/// per line are `lifecycle:edit_by_hand`: the parse check could not say what
/// such an edit changed.
fn map_block(
    doc: &Doc<'_>,
    file: &str,
    keys: &[usize],
    ind: usize,
    section: &str,
    value: Option<&Yaml>,
) -> Result<Option<MapBlock>> {
    let Some((at, form)) = doc.find_key(keys, ind, section) else {
        return Ok(None);
    };
    if form != Form::Block {
        return Err(edit_by_hand(
            file,
            format!("its {section} is written in one line"),
        ));
    }
    let end = doc.block_end(at, ind);
    let lind = doc.child_indent(at, ind + 2);
    let list = doc.first_content(at, end).is_some_and(|f| {
        let entry = &doc.body(f)[lind..];
        entry == "-" || entry.starts_with("- ")
    });
    let mut lines: Vec<usize> = Vec::new();
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    for i in at + 1..end {
        if doc.noise(i) {
            continue;
        }
        if doc.indent(i) != lind {
            return Err(edit_by_hand(
                file,
                format!("its {section} is not one entry per line"),
            ));
        }
        let entry = &doc.body(i)[lind..];
        if list {
            if entry != "-" && !entry.starts_with("- ") {
                return Err(edit_by_hand(
                    file,
                    format!("its {section} mixes items and keys"),
                ));
            }
            lines.push(i);
            continue;
        }
        let Some(key) = key_line(doc.body(i), lind) else {
            return Err(edit_by_hand(
                file,
                format!("an entry of its {section} is not a `KEY: value` line"),
            ));
        };
        if matches!(key.form, Form::Flow | Form::BlockScalar) {
            return Err(edit_by_hand(
                file,
                format!("an entry of its {section} is not one line"),
            ));
        }
        if names.insert(key.key.to_string(), lines.len()).is_some() {
            return Err(edit_by_hand(
                file,
                format!("its {section} names one entry twice"),
            ));
        }
        lines.push(i);
    }
    if list {
        let Some(seq) = value.and_then(Yaml::as_sequence) else {
            return Err(edit_by_hand(
                file,
                format!("its {section} is not a list of entries"),
            ));
        };
        if seq.len() != lines.len() {
            return Err(edit_by_hand(
                file,
                format!("its {section} items are not one per line"),
            ));
        }
        for (i, item) in seq.iter().enumerate() {
            let Some(raw) = item.as_str() else {
                return Err(edit_by_hand(
                    file,
                    format!("an entry of its {section} is not `NAME=value`"),
                ));
            };
            let name = raw.split_once('=').map_or(raw, |(name, _)| name);
            if names.insert(name.to_string(), i).is_some() {
                return Err(edit_by_hand(
                    file,
                    format!("its {section} names one entry twice"),
                ));
            }
        }
    }
    Ok(Some(MapBlock {
        at,
        ind: lind,
        list,
        lines,
        names,
    }))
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
            Edit::Map {
                section,
                set,
                unset,
            } => {
                let top = Yaml::String(section.to_string());
                let block = map_block(&doc, file, &keys, ind, section, svc.get(&top))?;
                let Some(block) = block else {
                    // The service has no such section: it goes in at the end of
                    // its block, in mapping form.
                    if set.is_empty() {
                        continue;
                    }
                    let mut lines = vec![format!("{section}:")];
                    let mut m = hlctrl_priv::yaml::Mapping::default();
                    for e in set {
                        lines.push(format!("  {}", e.mapping));
                        m.insert(Yaml::String(e.key.clone()), Yaml::String(e.value.clone()));
                    }
                    changes.push(doc.append_to_block(at, indent_lines(&lines, ind, step), order));
                    svc.insert(top, Yaml::Mapping(m));
                    continue;
                };
                // Which entries the call takes out, rewrites, and adds.
                let entry = |e: &Entry| {
                    if block.list {
                        format!("{}- {}", spaces(block.ind), e.item)
                    } else {
                        format!("{}{}", spaces(block.ind), e.mapping)
                    }
                };
                let mut drops: Vec<usize> = Vec::new();
                for name in unset {
                    if let Some(&i) = block.names.get(name) {
                        drops.push(i);
                    }
                }
                let mut rewrites: Vec<(usize, &Entry)> = Vec::new();
                let mut adds: Vec<&Entry> = Vec::new();
                for e in set {
                    match block.names.get(&e.key) {
                        Some(&i) => rewrites.push((i, e)),
                        None => adds.push(e),
                    }
                }
                drops.sort_unstable();
                if adds.is_empty() && drops.len() == block.lines.len() {
                    // Nothing is left in it: the section goes, key line and all.
                    changes.push(doc.remove_block(block.at).0);
                    svc.remove(&top);
                    continue;
                }
                if svc.get(&top).is_none_or(|v| v.is_null()) {
                    svc.insert(
                        top.clone(),
                        if block.list {
                            Yaml::Sequence(Vec::new())
                        } else {
                            Yaml::Mapping(Default::default())
                        },
                    );
                }
                if block.list {
                    let seq = svc
                        .get_mut(&top)
                        .and_then(Yaml::as_sequence_mut)
                        .ok_or_else(|| {
                            edit_by_hand(file, format!("its {section} is not a list of entries"))
                        })?;
                    for &(i, e) in &rewrites {
                        seq[i] = Yaml::String(format!("{}={}", e.key, e.value));
                        changes.push(Change::replace(block.lines[i], vec![entry(e)], order));
                    }
                    for &i in drops.iter().rev() {
                        seq.remove(i);
                        changes.push(doc.remove_item(block.lines[i]).0);
                    }
                    for e in &adds {
                        seq.push(Yaml::String(format!("{}={}", e.key, e.value)));
                    }
                } else {
                    let m = svc
                        .get_mut(&top)
                        .and_then(Yaml::as_mapping_mut)
                        .ok_or_else(|| {
                            edit_by_hand(file, format!("its {section} is not a mapping"))
                        })?;
                    for &(i, e) in &rewrites {
                        changes.push(Change::replace(block.lines[i], vec![entry(e)], order));
                    }
                    for &i in &drops {
                        changes.push(doc.remove_block(block.lines[i]).0);
                    }
                    for e in set {
                        m.insert(Yaml::String(e.key.clone()), Yaml::String(e.value.clone()));
                    }
                    for name in unset {
                        m.remove(Yaml::String(name.clone()));
                    }
                }
                if !adds.is_empty() {
                    changes.push(doc.append_to_block(
                        block.at,
                        adds.iter().map(|e| entry(e)).collect(),
                        order,
                    ));
                }
            }
        }
    }
    let after = render(&doc, changes);
    match yaml_edit::verify(doc.text(), &after, &expected) {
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
            return Err(bind_denied_of(&file.resolved, candidate.refusals.clone()));
        }
        let gate = ctx
            .judge
            .write_gate()
            .with_standards(ctx.standards)
            .with_file_rules(ctx.file_rules);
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
        starts: req.apply,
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
        steps,
        warnings,
        ask,
        digest,
    })
}

/// The ask, then the steps.
///
/// A plan that does something is asked whatever `apply` says: a plan that only
/// changes the file is the same change to the compose file, and what the
/// server asks about is what the change adds, not how far this call takes it.
/// A plan that does nothing — no edit, and no `up` because `apply` is false —
/// is asked nothing: every step skips, and an approval for a call that writes
/// and runs nothing is friction that protects nothing.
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
    // Something to approve: an edit to the compose file, or an `up` that
    // changes what a running service is. Neither, and the call writes and runs
    // nothing, so the owner is not stopped for it.
    if !plan.edits.is_empty() || plan.req.apply {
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
            ctx.judge
                .write_gate()
                .with_standards(ctx.standards)
                .with_file_rules(ctx.file_rules),
            crate::files::apply::MissingParents::Refuse,
        )
        .await?;
        wrote = true;
        let v = change.to_value(Value::Null);
        Ok(StepEnd::Done(json!({
            "path": plan.file.resolved.path, "diff": v["diff"], "snapshot": v["snapshot"],
        })))
    })
    .await;
    // Bring the service up to what the file now says. With `apply` this always
    // runs: `compose up` of a service the file already describes is a no-op,
    // and what the plan cannot tell from the file is whether the container it
    // finds is the one this file describes. A stopped or created container,
    // the old one of a change applied with `apply: false`, and the leftover of
    // a run that failed here are all cases where the service is not up to the
    // file, and guessing from "a container exists" would leave it that way.
    let mut started = false;
    if plan.req.apply {
        run.step("up", async {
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::lifecycle::scaffold::{CommandSpec, HealthcheckTest, Restart};

    fn parse(text: &str) -> ServiceChanges {
        ServiceChanges::parse(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
    }

    fn refused(text: &str) -> String {
        match ServiceChanges::parse(text).expect_err(text) {
            HlError::InvalidInput { message } => message,
            e => panic!("{text:?}: expected InvalidInput, got {e:?}"),
        }
    }

    #[test]
    fn empty_input_is_an_empty_change() {
        // characterized: an empty or comment-only document reads as every field at
        // its default, not as a refusal.
        for text in ["", "---\n", "# c\n"] {
            assert!(parse(text).is_empty(), "{text:?}");
        }
        assert!(parse("{}\n").is_empty());
        assert!(parse("environment: {}\n").is_empty());
        assert!(parse("image: ~\n").is_empty());
    }

    #[test]
    fn json_and_yaml_read_alike() {
        let y = parse("image: nginx:latest\nrestart: always\ntemporary: true\ncpus: '1.5'\n");
        let j = parse(
            "{\"image\": \"nginx:latest\", \"restart\": \"always\", \"temporary\": true, \"cpus\": \"1.5\"}",
        );
        assert_eq!(y, j);
        assert_eq!(y.restart, Some(Restart::Always));
        assert_eq!(y.temporary, Some(true));
    }

    #[test]
    fn unknown_and_misspelt_fields_are_named() {
        let m = refused("image: x\nbogus: 1\n");
        assert!(m.contains("unknown field"), "{m}");
        assert!(m.contains("bogus"), "{m}");
        let m = refused("pin-reason: x\n");
        assert!(m.contains("unknown field"), "{m}");
        assert!(m.starts_with("the service change does not parse"), "{m}");
    }

    #[test]
    fn restart_is_read_by_name_and_no_is_not_a_boolean() {
        // characterized: `no` is a plain string under YAML 1.2, so it names the
        // policy; a real boolean does not.
        for (text, want) in [
            ("restart: no\n", Restart::No),
            ("restart: \"no\"\n", Restart::No),
            ("restart: 'no'\n", Restart::No),
            ("restart: always\n", Restart::Always),
            ("restart: on-failure\n", Restart::OnFailure),
            ("restart: unless-stopped\n", Restart::UnlessStopped),
        ] {
            assert_eq!(parse(text).restart, Some(want), "{text:?}");
        }
        for text in [
            "restart: false\n",
            "restart: true\n",
            "restart: 0\n",
            "restart: Always\n",
            "restart: sometimes\n",
        ] {
            let m = refused(text);
            assert!(
                m.contains("unknown variant") || m.contains("invalid type"),
                "{text:?}: {m}"
            );
        }
    }

    #[test]
    fn command_is_a_string_or_an_argv_and_nothing_else() {
        assert_eq!(
            parse("command: echo hi\n").command,
            Some(CommandSpec::Shell("echo hi".into()))
        );
        assert_eq!(
            parse("command: ['echo', 'hi']\n").command,
            Some(CommandSpec::Exec(vec!["echo".into(), "hi".into()]))
        );
        assert_eq!(
            parse("command:\n  - echo\n  - hi\n").command,
            Some(CommandSpec::Exec(vec!["echo".into(), "hi".into()]))
        );
        // characterized: an untagged enum sees the typed value, so a bare number
        // or boolean is refused even though a plain `String` field takes its text.
        for text in ["command: 5\n", "command: true\n", "command: {a: b}\n"] {
            assert!(ServiceChanges::parse(text).is_err(), "{text:?}");
        }
        assert_eq!(
            parse("command: '5'\n").command,
            Some(CommandSpec::Shell("5".into()))
        );
        // An explicit null is no command.
        assert_eq!(parse("command: ~\n").command, None);
        // Items of an argv must be strings too: a bare number is refused.
        assert!(ServiceChanges::parse("command: [sleep, 5]\n").is_err());
        assert!(ServiceChanges::parse("command: [sleep, true]\n").is_err());
        assert!(ServiceChanges::parse("command: [sleep, null]\n").is_err());
    }

    #[test]
    fn healthcheck_is_a_shell_string_or_an_exec_array() {
        assert_eq!(
            parse("healthcheck: 'true'\n").healthcheck,
            Some(HealthcheckTest::Shell("true".into()))
        );
        assert_eq!(
            parse("healthcheck: [CMD, curl, -f]\n").healthcheck,
            Some(HealthcheckTest::Exec(vec![
                "CMD".into(),
                "curl".into(),
                "-f".into()
            ]))
        );
        // A bare `true` is a boolean to an untagged enum.
        assert!(ServiceChanges::parse("healthcheck: true\n").is_err());
    }

    #[test]
    fn strings_take_the_spelling_of_a_scalar() {
        let c =
            parse("image: 5\ncpus: 1.5\nmem_limit: 512m\npin_reason: yes\nno_healthcheck: 0644\n");
        assert_eq!(c.image.as_deref(), Some("5"));
        assert_eq!(c.cpus.as_deref(), Some("1.5"));
        assert_eq!(c.mem_limit.as_deref(), Some("512m"));
        assert_eq!(c.pin_reason.as_deref(), Some("yes"));
        assert_eq!(c.no_healthcheck.as_deref(), Some("0644"));
        // characterized: a bare `~` or `null` in an `Option<String>` is absent.
        let c = parse("image: ~\ncpus: null\nmem_limit:\n");
        assert_eq!((c.image, c.cpus, c.mem_limit), (None, None, None));
    }

    #[test]
    fn environment_and_labels_set_a_value_or_take_a_key_out() {
        let c = parse(
            "environment:\n  A: b\n  N: 1\n  F: true\n  GONE: ~\n  ALSO:\n  Q: '1'\n  EMPTY: ''\nlabels: {x: y, z: null}\n",
        );
        let env = c.environment.unwrap();
        assert_eq!(env["A"].as_deref(), Some("b"));
        assert_eq!(env["N"].as_deref(), Some("1"));
        assert_eq!(env["F"].as_deref(), Some("true"));
        assert_eq!(env["GONE"], None);
        assert_eq!(env["ALSO"], None);
        assert_eq!(env["Q"].as_deref(), Some("1"));
        assert_eq!(env["EMPTY"].as_deref(), Some(""));
        let labels = c.labels.unwrap();
        assert_eq!(labels["x"].as_deref(), Some("y"));
        assert_eq!(labels["z"], None);
    }

    #[test]
    fn environment_values_of_the_wrong_shape_are_refused() {
        for text in [
            "environment: [A=b]\n",
            "environment: x\n",
            "environment: {A: [b]}\n",
            "environment: {A: {b: c}}\n",
            "labels: [a]\n",
        ] {
            assert!(ServiceChanges::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn environment_keys_that_are_not_strings_read_as_text() {
        // characterized: integer and boolean keys of a string-keyed map keep
        // their spelling.
        let c = parse("environment: {1: a, true: b}\n");
        let env = c.environment.unwrap();
        assert_eq!(env["1"].as_deref(), Some("a"));
        assert_eq!(env["true"].as_deref(), Some("b"));
    }

    #[test]
    fn a_dollar_and_special_characters_in_a_value_are_kept_verbatim() {
        let c = parse(
            "environment:\n  A: ${B}\n  C: 'a: b # c'\n  D: \"x\\ty\"\n  E: |\n    l1\n    l2\n",
        );
        let env = c.environment.unwrap();
        assert_eq!(env["A"].as_deref(), Some("${B}"));
        assert_eq!(env["C"].as_deref(), Some("a: b # c"));
        assert_eq!(env["D"].as_deref(), Some("x\ty"));
        assert_eq!(env["E"].as_deref(), Some("l1\nl2\n"));
    }

    #[test]
    fn booleans_are_strict() {
        assert_eq!(parse("temporary: true\n").temporary, Some(true));
        assert_eq!(parse("temporary: false\n").temporary, Some(false));
        assert_eq!(parse("temporary: ~\n").temporary, None);
        for text in ["temporary: yes\n", "temporary: 1\n", "clear_command: on\n"] {
            assert!(ServiceChanges::parse(text).is_err(), "{text:?}");
        }
        // characterized: a typed boolean ignores quoting, so a quoted `'true'` is `true`.
        assert_eq!(parse("temporary: 'true'\n").temporary, Some(true));
        assert!(parse("clear_command: true\n").clear_command);
    }

    #[test]
    fn a_merge_key_a_tag_and_an_alias() {
        // An alias is expanded.
        let c = parse("environment: &e {A: b}\nlabels: *e\n");
        assert_eq!(c.labels, c.environment);
        // characterized: `<<` is an unknown field, not a merge.
        let m = refused("x: &d {image: nginx}\n<<: *d\n");
        assert!(m.contains("unknown field"), "{m}");
        // A custom tag on a value is dropped.
        assert_eq!(
            parse("image: !custom nginx\n").image.as_deref(),
            Some("nginx")
        );
    }

    #[test]
    fn bad_yaml_and_duplicate_keys_are_refused() {
        for text in [
            "image: [\n",
            "image: a\nimage: b\n",
            "image: a\n---\nimage: b\n",
            "- a\n",
            "just text\n",
        ] {
            let m = refused(text);
            assert!(
                m.starts_with("the service change does not parse"),
                "{text:?}: {m}"
            );
        }
    }
}
