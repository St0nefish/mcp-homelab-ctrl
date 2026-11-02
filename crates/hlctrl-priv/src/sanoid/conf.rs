//! `sanoid.conf`: reading it, working out what applies to a dataset, and
//! editing one dataset's section without touching a byte elsewhere (§11.12).
//!
//! # Lines and whitespace
//!
//! The file is split into lines with `split_inclusive('\n')`, which keeps
//! every terminator, so an edit is a splice of byte ranges and everything
//! outside the spliced lines is copied unchanged (CRLF files stay CRLF). The
//! one rule for what a line ending is lives in [`crate::line`]:
//! [`strip_line_ending`] removes exactly one terminator from a segment, and
//! nothing here removes a second.
//!
//! What this module does call `.trim()` on is a **value**, never a stream: a
//! line of a configuration file (an INI grammar line, whose padding around
//! `[`, `]` and `=` Config::IniFiles, the parser sanoid uses, ignores), a key
//! and a value read from one. That is sanoid's own reading of the file, so
//! the controller sees what sanoid sees. The bytes written back for a line
//! this module did not change are the original bytes.
//!
//! # Sections
//!
//! A section runs from its `[header]` line to the line before the next
//! header, **less** the trailing blank and comment lines of that range: those
//! are the next section's preamble (or the file's tail) and are never part of
//! a section's text, so removing a section leaves them in place.

use std::collections::BTreeMap;

use crate::line::strip_line_ending;
use crate::proto::sanoid_ops::{
    ConfKey, ConfSection, ConfTemplate, Effective, EffectiveSource, Recursive, TemplateName,
};
use crate::proto::zfs_ops::Dataset;

/// The keys `sanoid.set` manages, in the order a new section lists them.
pub const MANAGED_KEYS: [&str; 5] = [
    "use_template",
    "autosnap",
    "autoprune",
    "recursive",
    "process_children_only",
];

/// What a managed section holds after `sanoid.set`: `None` removes the key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spec {
    pub use_template: Option<Vec<TemplateName>>,
    pub autosnap: Option<bool>,
    pub autoprune: Option<bool>,
    pub recursive: Option<Recursive>,
    pub process_children_only: Option<bool>,
}

impl Spec {
    /// The value to write for a managed key.
    fn value(&self, key: &str) -> Option<String> {
        let yn = |b: bool| (if b { "yes" } else { "no" }).to_string();
        match key {
            "use_template" => self.use_template.as_ref().map(|t| {
                t.iter()
                    .map(TemplateName::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            }),
            "autosnap" => self.autosnap.map(yn),
            "autoprune" => self.autoprune.map(yn),
            "recursive" => self.recursive.map(|r| r.as_str().to_string()),
            "process_children_only" => self.process_children_only.map(yn),
            _ => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        MANAGED_KEYS.iter().all(|k| self.value(k).is_none())
    }
}

/// Why an edit was refused. Each is a property of the file or the request,
/// not of an I/O call; the op turns it into one `denied`/`conflict`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    #[error("the section [{section}] appears {count} times in sanoid.conf; edit it by hand first")]
    Duplicate { section: String, count: usize },
    #[error("[{section}] sets `{key}`, which this op cannot edit around; edit it by hand")]
    Unsupported { section: String, key: String },
    #[error(
        "[{section}] uses a continuation line or `<<` block; this op cannot edit it; edit it by hand"
    )]
    Syntax { section: String },
    #[error(
        "a dataset name with a space at the start or end of a component cannot be a section name"
    )]
    NotRepresentable { dataset: String },
    #[error("{dataset} starts with `template_`, so sanoid reads its section as a template")]
    TemplateName { dataset: String },
    #[error("template_{template} is not a section of sanoid.conf")]
    NoSuchTemplate { template: String },
    #[error(
        "[{ancestor}] has recursive = zfs, which makes sanoid turn autosnap off for any section \
         under it (it still prunes by their values); {dataset} cannot have its own"
    )]
    UnderZfsRecursive { dataset: String, ancestor: String },
    #[error(
        "recursive = zfs on {dataset} would make sanoid turn autosnap off for the sections under \
         it ({}); remove them first",
        .descendants.join(", ")
    )]
    ZfsOverDescendants {
        dataset: String,
        descendants: Vec<String>,
    },
    #[error(
        "a section needs at least one of use_template, autosnap, autoprune, recursive, process_children_only"
    )]
    Empty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Blank,
    Comment,
    Header(String),
    Entry {
        key: String,
        value: String,
    },
    /// Anything else: not a header, a comment, or `key = value`.
    Other,
}

#[derive(Debug, Clone)]
struct Line {
    /// Byte range in the text, terminator included.
    start: usize,
    end: usize,
    /// The terminator: `""`, `"\n"` or `"\r\n"`.
    eol: &'static str,
    kind: Kind,
}

fn classify(raw: &str) -> Kind {
    // One line ending off; the `.trim()` is a value trim of a grammar line
    // (see the module docs), not of a stream.
    let t = strip_line_ending(raw).trim();
    if t.is_empty() {
        Kind::Blank
    } else if t.starts_with('#') || t.starts_with(';') {
        Kind::Comment
    } else if t.len() >= 2 && t.starts_with('[') && t.ends_with(']') {
        Kind::Header(t[1..t.len() - 1].trim().to_string())
    } else if let Some((k, v)) = t.split_once('=') {
        Kind::Entry {
            key: k.trim().to_string(),
            value: v.trim().to_string(),
        }
    } else {
        Kind::Other
    }
}

fn eol_of(raw: &str) -> &'static str {
    let body = strip_line_ending(raw);
    match &raw[body.len()..] {
        "\r\n" => "\r\n",
        "\n" => "\n",
        _ => "",
    }
}

#[derive(Debug, Clone)]
struct Sec {
    name: String,
    header: usize,
    /// One past the last line of the section (trailing blanks and comments
    /// excluded).
    end: usize,
}

/// A parsed `sanoid.conf`.
#[derive(Debug, Clone)]
pub struct Conf<'a> {
    text: &'a str,
    lines: Vec<Line>,
    secs: Vec<Sec>,
}

impl<'a> Conf<'a> {
    pub fn parse(text: &'a str) -> Self {
        let mut lines = Vec::new();
        let mut pos = 0;
        for raw in text.split_inclusive('\n') {
            lines.push(Line {
                start: pos,
                end: pos + raw.len(),
                eol: eol_of(raw),
                kind: classify(raw),
            });
            pos += raw.len();
        }
        let headers: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, l)| matches!(l.kind, Kind::Header(_)))
            .map(|(i, _)| i)
            .collect();
        let mut secs = Vec::new();
        for (n, &h) in headers.iter().enumerate() {
            let limit = headers.get(n + 1).copied().unwrap_or(lines.len());
            let mut end = limit;
            while end > h + 1 && matches!(lines[end - 1].kind, Kind::Blank | Kind::Comment) {
                end -= 1;
            }
            let Kind::Header(name) = &lines[h].kind else {
                continue;
            };
            secs.push(Sec {
                name: name.clone(),
                header: h,
                end,
            });
        }
        Self { text, lines, secs }
    }

    fn entries(&self, sec: &Sec) -> impl Iterator<Item = (usize, &str, &str)> {
        self.lines[sec.header + 1..sec.end]
            .iter()
            .enumerate()
            .filter_map(move |(i, l)| match &l.kind {
                Kind::Entry { key, value } => {
                    Some((sec.header + 1 + i, key.as_str(), value.as_str()))
                }
                _ => None,
            })
    }

    fn keys(&self, sec: &Sec) -> Vec<ConfKey> {
        self.entries(sec)
            .map(|(_, k, v)| ConfKey {
                key: k.to_string(),
                value: v.to_string(),
            })
            .collect()
    }

    fn first_value(&self, sec: &Sec, key: &str) -> Option<&str> {
        self.entries(sec)
            .find(|(_, k, _)| *k == key)
            .map(|(_, _, v)| v)
    }

    /// Every non-template section, in file order.
    pub fn sections(&self) -> Vec<ConfSection> {
        self.secs
            .iter()
            .filter(|s| !s.name.starts_with("template_"))
            .map(|s| ConfSection {
                name: s.name.clone(),
                keys: self.keys(s),
            })
            .collect()
    }

    /// Every `[template_NAME]` section, in file order.
    pub fn templates(&self) -> Vec<ConfTemplate> {
        self.secs
            .iter()
            .filter_map(|s| {
                s.name.strip_prefix("template_").map(|n| ConfTemplate {
                    name: n.to_string(),
                    keys: self.keys(s),
                })
            })
            .collect()
    }

    fn all_named(&self, name: &str) -> Vec<&Sec> {
        self.secs.iter().filter(|s| s.name == name).collect()
    }

    /// The text of the section `name` exactly as in the file, or `""` when
    /// there is none (or more than one: use [`Conf::section_checked`]).
    pub fn section_text(&self, name: &str) -> &'a str {
        match self.all_named(name).as_slice() {
            [s] => &self.text[self.lines[s.header].start..self.lines[s.end - 1].end],
            _ => "",
        }
    }

    /// The one section called `name`, `None` when there is none.
    ///
    /// # Errors
    ///
    /// [`EditError::Duplicate`] for more than one;
    /// [`EditError::Unsupported`] for a section with a `path` key (sanoid
    /// then names the dataset by it, not by the header);
    /// [`EditError::Syntax`] for a continuation line or `<<` block.
    fn section_checked(&self, name: &str) -> Result<Option<&Sec>, EditError> {
        let found = self.all_named(name);
        match found.as_slice() {
            [] => Ok(None),
            [s] => {
                if self.first_value(s, "path").is_some() {
                    return Err(EditError::Unsupported {
                        section: name.to_string(),
                        key: "path".to_string(),
                    });
                }
                let tricky = self.lines[s.header + 1..s.end].iter().any(|l| {
                    matches!(&l.kind, Kind::Other)
                        || matches!(&l.kind, Kind::Entry { value, .. }
                            if value.ends_with('\\') || value.starts_with("<<"))
                });
                if tricky {
                    return Err(EditError::Syntax {
                        section: name.to_string(),
                    });
                }
                Ok(Some(s))
            }
            many => Err(EditError::Duplicate {
                section: name.to_string(),
                count: many.len(),
            }),
        }
    }

    /// The keys of the section `name` that this op does not manage.
    pub fn unmanaged_keys(&self, name: &str) -> Vec<String> {
        match self.all_named(name).as_slice() {
            [s] => self
                .entries(s)
                .map(|(_, k, _)| k.to_string())
                .filter(|k| !MANAGED_KEYS.contains(&k.as_str()))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn has_template(&self, name: &str) -> bool {
        let want = format!("template_{name}");
        self.secs.iter().any(|s| s.name == want)
    }

    /// The terminator new lines in the section starting at `header` use: its
    /// header's, else the first one in the file, else `\n`.
    fn eol_for(&self, header: Option<usize>) -> &'static str {
        header
            .map(|h| self.lines[h].eol)
            .filter(|e| !e.is_empty())
            .or_else(|| self.lines.iter().map(|l| l.eol).find(|e| !e.is_empty()))
            .unwrap_or("\n")
    }

    // -----------------------------------------------------------------------
    // Validation shared by set
    // -----------------------------------------------------------------------

    fn check_set(&self, dataset: &str, spec: &Spec) -> Result<(), EditError> {
        if spec.is_empty() {
            return Err(EditError::Empty);
        }
        if dataset.split('/').any(|c| c != c.trim()) {
            return Err(EditError::NotRepresentable {
                dataset: dataset.to_string(),
            });
        }
        if dataset.starts_with("template_") {
            return Err(EditError::TemplateName {
                dataset: dataset.to_string(),
            });
        }
        for t in spec.use_template.iter().flatten() {
            if !self.has_template(t.as_str()) {
                return Err(EditError::NoSuchTemplate {
                    template: t.to_string(),
                });
            }
        }
        // Not under a `recursive = zfs` ancestor.
        for s in self.secs.iter().filter(|s| is_ancestor(&s.name, dataset)) {
            if self.recursive_of(s) == Some(Recursive::Zfs) {
                return Err(EditError::UnderZfsRecursive {
                    dataset: dataset.to_string(),
                    ancestor: s.name.clone(),
                });
            }
        }
        if spec.recursive == Some(Recursive::Zfs) {
            let mut below: Vec<String> = self
                .secs
                .iter()
                .filter(|s| is_ancestor(dataset, &s.name) && !s.name.starts_with("template_"))
                .map(|s| s.name.clone())
                .collect();
            below.dedup();
            if !below.is_empty() {
                return Err(EditError::ZfsOverDescendants {
                    dataset: dataset.to_string(),
                    descendants: below,
                });
            }
        }
        Ok(())
    }

    /// The section's own `recursive` value as sanoid reads it: `zfs` when the
    /// value contains `zfs` (any case), `yes` for a true value, else `no`.
    fn recursive_of(&self, s: &Sec) -> Option<Recursive> {
        self.first_value(s, "recursive").map(recursive_value)
    }

    // -----------------------------------------------------------------------
    // Edits
    // -----------------------------------------------------------------------

    /// The file with `dataset`'s section holding exactly `spec`'s managed
    /// keys (see the proto docs for `sanoid.set`).
    ///
    /// # Errors
    ///
    /// An [`EditError`].
    pub fn set(&self, dataset: &str, spec: &Spec) -> Result<String, EditError> {
        self.check_set(dataset, spec)?;
        let Some(sec) = self.section_checked(dataset)? else {
            return Ok(self.append(dataset, spec));
        };
        let eol = self.eol_for(Some(sec.header));
        // Existing lines, in order, as replacement text.
        let mut out = String::with_capacity(self.text.len() + 128);
        let mut handled: Vec<&str> = Vec::new();
        let last_entry = self.entries(sec).map(|(i, _, _)| i).last();
        let mut i = 0;
        while i < self.lines.len() {
            if i < sec.header || i >= sec.end {
                out.push_str(&self.text[self.lines[i].start..self.lines[i].end]);
                i += 1;
                continue;
            }
            let l = &self.lines[i];
            let raw = &self.text[l.start..l.end];
            let mut keep_raw = true;
            if let Kind::Entry { key, .. } = &l.kind
                && let Some(managed) = MANAGED_KEYS.iter().find(|m| **m == key)
            {
                keep_raw = false;
                if !handled.contains(managed)
                    && let Some(v) = spec.value(managed)
                {
                    out.push_str(&format!("{managed} = {v}{}", l.eol));
                    handled.push(managed);
                }
                // A later duplicate of a managed key, or a key being removed,
                // is dropped.
            }
            if keep_raw {
                out.push_str(raw);
            }
            // New keys go after the section's last `key = value` line, or
            // directly after the header when it has none.
            let insert_here = match last_entry {
                Some(e) => i == e,
                None => i == sec.header,
            };
            if insert_here {
                let missing: Vec<&str> = MANAGED_KEYS
                    .iter()
                    .copied()
                    .filter(|k| !handled.contains(k) && spec.value(k).is_some())
                    .collect();
                // Keys not yet handled may still be rewritten by a later
                // line of the section; only add those with no line at all.
                let present: Vec<&str> = self.entries(sec).map(|(_, k, _)| k).collect();
                let new: Vec<&str> = missing
                    .into_iter()
                    .filter(|k| !present.contains(k))
                    .collect();
                if !new.is_empty() {
                    let mut tail_fix = false;
                    if l.eol.is_empty() {
                        // The file ended on this line without a terminator.
                        out.push_str(eol);
                        tail_fix = true;
                    }
                    for (n, k) in new.iter().enumerate() {
                        let v = spec.value(k).unwrap_or_default();
                        out.push_str(&format!("{k} = {v}"));
                        if !(tail_fix && n + 1 == new.len()) {
                            out.push_str(eol);
                        }
                    }
                }
            }
            i += 1;
        }
        Ok(out)
    }

    fn append(&self, dataset: &str, spec: &Spec) -> String {
        let eol = self.eol_for(None);
        let mut out = self.text.to_string();
        if !out.is_empty() {
            if !out.ends_with('\n') {
                out.push_str(eol);
            }
            let last_blank = self
                .lines
                .last()
                .is_some_and(|l| matches!(l.kind, Kind::Blank));
            if !last_blank {
                out.push_str(eol);
            }
        }
        out.push_str(&format!("[{dataset}]{eol}"));
        for k in MANAGED_KEYS {
            if let Some(v) = spec.value(k) {
                out.push_str(&format!("{k} = {v}{eol}"));
            }
        }
        out
    }

    /// The file without `dataset`'s section; `None` when it has none.
    ///
    /// # Errors
    ///
    /// An [`EditError`].
    pub fn remove(&self, dataset: &str) -> Result<Option<String>, EditError> {
        let Some(sec) = self.section_checked(dataset)? else {
            return Ok(None);
        };
        let cut_from = self.lines[sec.header].start;
        let cut_to = self.lines[sec.end - 1].end;
        let mut out = String::with_capacity(self.text.len());
        out.push_str(&self.text[..cut_from]);
        out.push_str(&self.text[cut_to..]);
        Ok(Some(out))
    }

    // -----------------------------------------------------------------------
    // Effective policy
    // -----------------------------------------------------------------------

    /// What applies to `dataset`, replaying sanoid's own configuration pass
    /// (`init` in the `sanoid` script) over the file's sections in order, for
    /// the keys `autosnap` and `autoprune`. `defaults` is the text of
    /// `sanoid.defaults.conf`, or why it could not be used (named in a note).
    pub fn effective(&self, ds: &Dataset, defaults: Result<&str, &str>) -> Effective {
        let dataset_name = ds.to_string();
        let dataset = dataset_name.as_str();
        let mut notes = Vec::new();
        let base = {
            let mut cfg = Cfg::default();
            match defaults {
                Ok(text) => {
                    let d = Conf::parse(text);
                    if let Some(s) = d.all_named("template_default").first() {
                        cfg.take_keys(
                            d.entries(s)
                                .filter(|(_, k, _)| {
                                    !k.contains("template")
                                        && !k.contains("recursive")
                                        && !k.contains("children_only")
                                })
                                .map(|(_, k, v)| (k, v)),
                        );
                    } else {
                        notes.push("sanoid.defaults.conf has no [template_default]".to_string());
                    }
                }
                Err(why) => notes.push(format!(
                    "sanoid.defaults.conf was not used ({why}); its defaults are not applied"
                )),
            }
            if let Some(s) = self.all_named("template_default").first() {
                // A user-defined default template overrides the defaults;
                // its template and recursive keys are ignored.
                cfg.take_keys(
                    self.entries(s)
                        .filter(|(_, k, _)| !k.contains("template") && !k.contains("recursive"))
                        .map(|(_, k, v)| (k, v)),
                );
            }
            cfg
        };

        // Every dataset the replay tracks: each section, and the target.
        let mut names: Vec<&str> = self
            .secs
            .iter()
            .filter(|s| !s.name.starts_with("template_"))
            .map(|s| s.name.as_str())
            .collect();
        names.push(dataset);
        names.sort_unstable();
        names.dedup();
        let mut state: BTreeMap<&str, Cfg> = BTreeMap::new();
        let mut contributors: Vec<String> = Vec::new();
        let mut source: Option<EffectiveSource> = None;
        let mut template_chain: Vec<String> = Vec::new();

        for sec in self
            .secs
            .iter()
            .filter(|s| !s.name.starts_with("template_"))
        {
            let cfg = state
                .entry(sec.name.as_str())
                .or_insert_with(|| base.clone());
            let uses: Vec<String> = self
                .first_value(sec, "use_template")
                .map(|v| {
                    v.split(',')
                        .map(|t| t.trim().to_string())
                        .filter(|t| !t.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            for t in &uses {
                if let Some(ts) = self.all_named(&format!("template_{t}")).first() {
                    cfg.take_keys(
                        self.entries(ts)
                            .filter(|(_, k, _)| !k.contains("template") && !k.contains("recursive"))
                            .map(|(_, k, v)| (k, v)),
                    );
                }
            }
            cfg.take_keys(
                self.entries(sec)
                    .filter(|(_, k, _)| {
                        !k.contains("template")
                            && !k.contains("recursive")
                            && !k.contains("skip_children")
                    })
                    .map(|(_, k, v)| (k, v)),
            );
            cfg.normalize();
            if sec.name == dataset {
                contributors.push(sec.name.clone());
                source = Some(EffectiveSource {
                    section: sec.name.clone(),
                    inherited: false,
                    recursive: self.recursive_of(sec),
                });
                template_chain = uses.clone();
            }
            // sanoid ignores `autosnap` of a dataset in a zfs recursion.
            if cfg.zfs_recursion && cfg.autosnap.as_deref() == Some("1") {
                cfg.autosnap = Some("0".to_string());
            }
            let rec = self.recursive_of(sec);
            let skip = self.first_value(sec, "skip_children").is_some_and(is_true);
            if skip && is_ancestor(&sec.name, dataset) {
                notes.push(format!(
                    "[{}] sets skip_children, which this replay does not model",
                    sec.name
                ));
            }
            if matches!(rec, Some(Recursive::Yes | Recursive::Zfs)) {
                let parent = cfg.clone();
                let zfs = rec == Some(Recursive::Zfs);
                if zfs {
                    state
                        .get_mut(sec.name.as_str())
                        .expect("just inserted")
                        .zfs_recursion = true;
                }
                let parent = if zfs {
                    Cfg {
                        zfs_recursion: true,
                        ..parent
                    }
                } else {
                    parent
                };
                for d in names.iter().copied().filter(|d| is_ancestor(&sec.name, d)) {
                    let child = state.entry(d).or_insert_with(|| base.clone());
                    if zfs {
                        child.autosnap = Some("0".to_string());
                        child.autoprune = parent.autoprune.clone();
                    } else {
                        child.autosnap = parent.autosnap.clone();
                        child.autoprune = parent.autoprune.clone();
                    }
                    if parent.zfs_recursion {
                        child.zfs_recursion = true;
                    }
                    if d == dataset {
                        contributors.push(sec.name.clone());
                        source = Some(EffectiveSource {
                            section: sec.name.clone(),
                            inherited: true,
                            recursive: rec,
                        });
                        template_chain = uses.clone();
                    }
                }
            }
        }

        let touched = !contributors.is_empty();
        let (mut autosnap, mut autoprune) = match state.get(dataset) {
            Some(c) if touched => (
                c.autosnap.as_deref().and_then(truth),
                c.autoprune.as_deref().and_then(truth),
            ),
            _ => (None, None),
        };
        // sanoid's take_snapshots and prune_snapshots both skip a section
        // whose own `process_children_only` is true: the dataset itself is
        // neither snapshotted nor pruned, only what lies under it. The key is
        // never passed down to the children.
        if touched && state.get(dataset).is_some_and(|c| c.children_only) {
            autosnap = Some(false);
            autoprune = Some(false);
            notes.push(
                "process_children_only is set on this dataset's own section: sanoid neither \
                 snapshots nor prunes the dataset itself, only the datasets under it"
                    .to_string(),
            );
        }
        if !touched {
            notes.push("no section of sanoid.conf reaches this dataset".to_string());
        }
        Effective {
            dataset: ds.clone(),
            source,
            contributors,
            template_chain,
            autosnap,
            autoprune,
            notes,
        }
    }
}

/// The values sanoid reads as true and as false.
const TRUE: [&str; 10] = [
    "1", "true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON",
];
const FALSE: [&str; 10] = [
    "0", "false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF",
];

fn is_true(v: &str) -> bool {
    TRUE.contains(&v)
}

fn truth(v: &str) -> Option<bool> {
    if TRUE.contains(&v) {
        Some(true)
    } else if FALSE.contains(&v) {
        Some(false)
    } else {
        None
    }
}

/// `recursive` as sanoid reads it: a value containing `zfs` (any case) is
/// zfs-recursive, a true value is recursive, anything else is not.
fn recursive_value(v: &str) -> Recursive {
    if v.to_ascii_lowercase().contains("zfs") {
        Recursive::Zfs
    } else if is_true(v) {
        Recursive::Yes
    } else {
        Recursive::No
    }
}

/// Whether `ancestor` is a proper ancestor of `dataset`.
fn is_ancestor(ancestor: &str, dataset: &str) -> bool {
    dataset
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// The two keys the replay follows, as sanoid holds them: the raw value, or
/// `1`/`0` after sanoid's toggle normalisation.
#[derive(Debug, Clone, Default)]
struct Cfg {
    autosnap: Option<String>,
    autoprune: Option<String>,
    zfs_recursion: bool,
    /// The raw `process_children_only` of this section, then `1`/`0`.
    children_only_raw: Option<String>,
    /// Whether sanoid reads `process_children_only` as true (Perl truth: any
    /// value but empty and `0` after the toggle normalisation).
    children_only: bool,
}

impl Cfg {
    fn take_keys<'k>(&mut self, kv: impl Iterator<Item = (&'k str, &'k str)>) {
        for (k, v) in kv {
            match k {
                "autosnap" => self.autosnap = Some(v.to_string()),
                "autoprune" => self.autoprune = Some(v.to_string()),
                "process_children_only" => self.children_only_raw = Some(v.to_string()),
                _ => {}
            }
        }
    }

    fn normalize(&mut self) {
        if let Some(v) = self.children_only_raw.as_deref() {
            self.children_only = if TRUE.contains(&v) {
                true
            } else {
                !(FALSE.contains(&v) || v.is_empty())
            };
        }
        for slot in [&mut self.autosnap, &mut self.autoprune] {
            if let Some(v) = slot.as_deref() {
                if TRUE.contains(&v) {
                    *slot = Some("1".to_string());
                } else if FALSE.contains(&v) {
                    *slot = Some("0".to_string());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
