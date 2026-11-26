//! `secret.wire`: deliver a project's secret to one of its compose services
//! by editing the compose file, so no value is ever written into it or
//! interpolated by compose.
//!
//! Two forms ([`Wiring`]):
//!
//! - **`env_file`**: `./secrets/<name>` is added to the service's `env_file`
//!   list, for an env secret (a name ending `.env`).
//! - **`file_var`**: the service gets `secrets: [<name>]`, the file gets a
//!   top-level `secrets.<name>.file: ./secrets/<name>`, and the service's
//!   environment gets `<VAR>_FILE: /run/secrets/<name>`, for an image that
//!   reads a `*_FILE` variable.
//!
//! The edit is textual, on block-style YAML, so every comment, blank line and
//! formatting choice of the file stays as it was: lines are only inserted
//! (and a one-line `env_file: x` becomes a list). Flow style (`{...}`,
//! `[...]`) on a node the edit must touch, anchors and aliases, several
//! documents and tab indentation are refused (`invalid_input`, "edit by
//! hand"). What to add is decided from the parsed file; the result is then
//! parsed again and must equal the parsed original with exactly those
//! additions ([`plan_wiring`]), or nothing is written.
//!
//! [`secret_wire_matched`] then checks the secret exists, renders the
//! project before and after (the result may add no compose item the
//! original did not have) and writes through the file-edit path: the project
//! lock, the `pre-` snapshot, a compare-and-swap on the content read, and the
//! write gate (an admin's content approval through the server, a tenant's
//! refusals).

use hlctrl_priv::yaml::{Mapping, Value};
use serde_json::json;

use crate::approval_gate::{ItemKey, WriteGate, item_key};
use crate::caller::CallerRole;
use crate::config::Config;
use crate::error::{HlError, Result};
use crate::files::attrs::AttrRequest;
use crate::files::change::FileChange;
use crate::files::read::read_write_base;
use crate::files::secrets::{EnvKey, SECRETS_DIR, is_env_secret_name, secrets_dir};
use crate::files::target::{
    FileSelector, ResolvedFile, check_path_in_secret_area, resolve_matched,
};
use crate::files::validate::validate_compose_shared;
use crate::files::yaml_edit::{self, Change, Doc, Form, Mismatch, check_layout, render, spaces};
use crate::fs::guard::Operation;
use crate::inventory::Inventory;
use crate::ssh::SshRunner;
use crate::types::ServiceMatch;
use hlctrl_priv::proto::fs_ops::{PathResolve, PathResolveParams};
use hlctrl_priv::proto::ops::Holder;

/// Where a compose service delivers a secret from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wiring {
    /// `env_file: [./secrets/<name>]`; `name` ends `.env`.
    EnvFile { name: String },
    /// `secrets: [<name>]`, top-level `secrets.<name>.file`, and
    /// `<var>_FILE=/run/secrets/<name>`.
    FileVar { var: EnvKey, name: String },
}

impl Wiring {
    /// The wiring a call names: `env_file` alone, or `file_var` with `name`.
    /// The same parser serves the MCP tool and the CLI.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for any other combination, a secret name a
    /// compose file cannot name plainly (`[A-Za-z0-9._-]`, not starting with
    /// `-` or `.`), an `env_file` name not ending `.env`, a `file_var` name
    /// that does (an env file is delivered with `env_file`), and a variable
    /// that is not `[A-Za-z_][A-Za-z0-9_]*` or already ends `_FILE`.
    pub fn parse(
        env_file: Option<&str>,
        file_var: Option<&str>,
        name: Option<&str>,
    ) -> Result<Self> {
        match (env_file, file_var, name) {
            (Some(name), None, None) => {
                wire_name(name)?;
                if !is_env_secret_name(name) {
                    return Err(invalid(format!(
                        "env_file wiring needs an env secret, a name ending `.env`; {name:?} is \
                         a whole file: wire it with file_var"
                    )));
                }
                Ok(Wiring::EnvFile {
                    name: name.to_string(),
                })
            }
            (None, Some(var), Some(name)) => {
                wire_name(name)?;
                if is_env_secret_name(name) {
                    return Err(invalid(format!(
                        "{name:?} is an env secret: wire it with env_file, not file_var"
                    )));
                }
                if var.ends_with("_FILE") {
                    return Err(invalid(format!(
                        "give the variable without `_FILE`: file_var {var:?} would set \
                         {var}_FILE"
                    )));
                }
                let var = EnvKey::parse(var).map_err(HlError::from)?;
                Ok(Wiring::FileVar {
                    var,
                    name: name.to_string(),
                })
            }
            _ => Err(invalid(
                "give env_file NAME, or file_var VAR with name NAME".to_string(),
            )),
        }
    }

    /// The secret's file name in the project's `secrets/`.
    pub fn name(&self) -> &str {
        match self {
            Wiring::EnvFile { name } | Wiring::FileVar { name, .. } => name,
        }
    }

    /// The wiring as a response and the changelog show it.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Wiring::EnvFile { name } => json!({"env_file": name}),
            Wiring::FileVar { var, name } => json!({
                "file_var": format!("{var}_FILE"),
                "name": name,
                "target": format!("/run/secrets/{name}"),
            }),
        }
    }

    fn describe(&self) -> String {
        match self {
            Wiring::EnvFile { name } => format!("env_file ./{SECRETS_DIR}/{name}"),
            Wiring::FileVar { var, name } => {
                format!("{var}_FILE=/run/secrets/{name}")
            }
        }
    }
}

fn invalid(message: String) -> HlError {
    HlError::InvalidInput { message }
}

/// A secret name the wiring can write as a plain YAML scalar and a compose
/// secret key.
fn wire_name(name: &str) -> Result<()> {
    crate::files::secrets::check_secret_name(name)?;
    let plain = !name.starts_with(['-', '.'])
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !plain {
        return Err(invalid(format!(
            "secret {name:?} cannot be wired by this tool: a wired secret's name is \
             [A-Za-z0-9._-], not starting with `-` or `.`; edit the compose file by hand"
        )));
    }
    Ok(())
}

/// The scalar `s` as YAML: plain when it reads back as that string, else
/// double-quoted (a wired name holds no character a double quote escapes).
fn scalar(s: &str) -> String {
    match hlctrl_priv::yaml::value(s) {
        Ok(Value::String(v)) if v == s => s.to_string(),
        _ => format!("\"{s}\""),
    }
}

// ---------------------------------------------------------------------------
// The text edit
// ---------------------------------------------------------------------------

/// What [`plan_wiring`] does to a compose file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirePlan {
    /// The compose service wired: the one asked for, or the file's only
    /// service.
    pub service: String,
    /// The new content; `None` when the service is already wired so.
    pub after: Option<String>,
}

/// "edit by hand" refusals of the text edit.
fn by_hand(why: impl std::fmt::Display) -> HlError {
    invalid(format!(
        "the compose file cannot be wired by this tool: {why}; edit it by hand with \
         homelab_file_edit"
    ))
}

/// A path value naming `./secrets/<name>` (with or without `./`).
fn names_secret_path(v: &str, name: &str) -> bool {
    let v = v.strip_prefix("./").unwrap_or(v);
    v == format!("{SECRETS_DIR}/{name}")
}

/// How `compose_service` is wired with `wiring` in `before`, as a plan:
/// which service, and the new content (`None` when nothing is missing).
///
/// `compose_service` may be omitted for a file with one service.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: a file that does not parse, a service the file
/// does not define (or several and none named), a conflict with what the
/// file already says (the variable set directly, `<VAR>_FILE` or the
/// top-level secret pointing elsewhere), and every "edit by hand" refusal
/// (flow style where the edit goes, anchors or aliases, several documents,
/// tab indentation, or an edit whose result is not exactly the intended
/// addition).
pub fn plan_wiring(
    before: &str,
    compose_service: Option<&str>,
    wiring: &Wiring,
) -> Result<WirePlan> {
    if let Some(at) = hlctrl_priv::yaml::scan::anchor_or_alias(before) {
        return Err(by_hand(at));
    }
    let parsed: Value = hlctrl_priv::yaml::value(before)
        .map_err(|e| invalid(format!("the compose file does not parse as YAML: {e}")))?;
    let services = parsed
        .get("services")
        .and_then(Value::as_mapping)
        .ok_or_else(|| invalid("the compose file has no `services` mapping".to_string()))?;
    let names: Vec<&str> = services.keys().filter_map(Value::as_str).collect();
    let service = match compose_service {
        Some(s) if names.contains(&s) => s.to_string(),
        Some(s) => {
            return Err(invalid(format!(
                "the compose file defines no service {s:?}; it has {}",
                names.join(", ")
            )));
        }
        None if names.len() == 1 => names[0].to_string(),
        None => {
            return Err(invalid(format!(
                "the compose file defines several services ({}): name the one to wire",
                names.join(", ")
            )));
        }
    };
    let svc = services
        .get(service.as_str())
        .ok_or_else(|| invalid(format!("the compose file defines no service {service:?}")))?;
    let need = needs(&parsed, svc, wiring)?;
    if need.is_empty() {
        return Ok(WirePlan {
            service,
            after: None,
        });
    }

    let doc = Doc::new(before);
    check_layout(&doc).map_err(by_hand)?;
    let changes = text_changes(&doc, &service, wiring, &need)?;
    let after = render(&doc, changes);

    // The result must be the original plus exactly the intended additions.
    let expected = with_additions(parsed, &service, wiring, &need)?;
    match yaml_edit::verify(doc.text(), &after, &expected) {
        Ok(()) => {}
        Err(Mismatch::Unparsable(e)) => {
            return Err(by_hand(format!("the edited file would not parse ({e})")));
        }
        Err(Mismatch::Differs) => {
            return Err(by_hand(
                "the edit would change more than the wiring (an unusual layout)",
            ));
        }
    }
    Ok(WirePlan {
        service,
        after: Some(after),
    })
}

/// What a wiring still has to add.
#[derive(Debug, Default, PartialEq, Eq)]
struct Needs {
    env_file: bool,
    service_secret: bool,
    file_var: bool,
    top_secret: bool,
}

impl Needs {
    fn is_empty(&self) -> bool {
        *self == Needs::default()
    }
}

fn needs(parsed: &Value, svc: &Value, wiring: &Wiring) -> Result<Needs> {
    let mut need = Needs::default();
    match wiring {
        Wiring::EnvFile { name } => {
            let present = match svc.get("env_file") {
                None | Some(Value::Null) => false,
                Some(Value::String(s)) => names_secret_path(s, name),
                Some(Value::Sequence(items)) => items.iter().any(|i| match i {
                    Value::String(s) => names_secret_path(s, name),
                    m => m
                        .get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|s| names_secret_path(s, name)),
                }),
                Some(_) => return Err(by_hand("the service's env_file is not a list")),
            };
            need.env_file = !present;
        }
        Wiring::FileVar { var, name } => {
            need.service_secret = match svc.get("secrets") {
                None | Some(Value::Null) => true,
                Some(Value::Sequence(items)) => !items.iter().any(|i| match i {
                    Value::String(s) => s == name,
                    m => m.get("source").and_then(Value::as_str) == Some(name),
                }),
                Some(_) => return Err(by_hand("the service's secrets is not a list")),
            };
            let file_var = format!("{var}_FILE");
            let target = format!("/run/secrets/{name}");
            let (direct, current) = env_entries(svc, var.as_str(), &file_var)?;
            if direct {
                return Err(invalid(format!(
                    "the service already sets {var}; with {file_var} too the image decides \
                     which wins. Remove {var} first"
                )));
            }
            need.file_var = match current {
                None => true,
                Some(v) if v == target => false,
                Some(v) => {
                    return Err(invalid(format!(
                        "the service already sets {file_var} to {v:?}, not {target:?}"
                    )));
                }
            };
            need.top_secret = match parsed.get("secrets") {
                None | Some(Value::Null) => true,
                Some(Value::Mapping(m)) => match m.get(name.as_str()) {
                    None => true,
                    Some(def) => {
                        let file = def.get("file").and_then(Value::as_str);
                        if file.is_some_and(|f| names_secret_path(f, name)) {
                            false
                        } else {
                            return Err(invalid(format!(
                                "the top-level secret {name} is defined, but not as \
                                 `file: ./{SECRETS_DIR}/{name}`"
                            )));
                        }
                    }
                },
                Some(_) => return Err(by_hand("the top-level secrets is not a mapping")),
            };
        }
    }
    Ok(need)
}

/// Whether the service's environment sets `var` itself, and what it sets
/// `file_var` to.
fn env_entries(svc: &Value, var: &str, file_var: &str) -> Result<(bool, Option<String>)> {
    let text = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => hlctrl_priv::yaml::to_string(other)
            .ok()
            .map(|s| s.trim_end().to_string()),
    };
    match svc.get("environment") {
        None | Some(Value::Null) => Ok((false, None)),
        Some(Value::Mapping(m)) => Ok((
            m.contains_key(var),
            m.get(file_var)
                .and_then(text)
                .or_else(|| m.contains_key(file_var).then(String::new)),
        )),
        Some(Value::Sequence(items)) => {
            let mut direct = false;
            let mut current = None;
            for i in items.iter().filter_map(Value::as_str) {
                let (k, v) = i.split_once('=').unwrap_or((i, ""));
                if k == var {
                    direct = true;
                } else if k == file_var {
                    current = Some(v.to_string());
                }
            }
            Ok((direct, current))
        }
        Some(_) => Err(by_hand(
            "the service's environment is neither a mapping nor a list",
        )),
    }
}

/// The lines to insert for `need`.
fn text_changes(
    doc: &Doc<'_>,
    service: &str,
    wiring: &Wiring,
    need: &Needs,
) -> Result<Vec<Change>> {
    let top = doc.top_level();
    let (svcs_line, form) = doc
        .find_key(&top, 0, "services")
        .ok_or_else(|| by_hand("`services` is not a top-level key line"))?;
    if form != Form::Block {
        return Err(by_hand("`services` is not in block style"));
    }
    let svcs_end = doc.block_end(svcs_line, 0);
    let (unit, svc_lines) = doc
        .children(svcs_line, svcs_end)
        .ok_or_else(|| by_hand("`services` has no block of services"))?;
    let (svc_line, form) = doc
        .find_key(&svc_lines, unit, service)
        .ok_or_else(|| by_hand(format!("service {service} is not a plain key line")))?;
    if form != Form::Block {
        return Err(by_hand(format!("service {service} is not in block style")));
    }
    let svc_end = doc.block_end(svc_line, unit);
    let (body_indent, keys) = doc
        .children(svc_line, svc_end)
        .unwrap_or((unit * 2, Vec::new()));
    let item_indent = body_indent + unit;
    // A new key goes at the end of the service's body, after any item
    // appended to a block that ends there too (an item must stay in its
    // block): new keys order from `NEW_KEY`, appends from 0.
    const NEW_KEY: u8 = 100;
    let body_end = svc_end;
    let mut changes = Vec::new();
    let mut order = 0u8;
    let add_to_list =
        |changes: &mut Vec<Change>, key: &str, item: String, order: &mut u8| -> Result<()> {
            match doc.find_key(&keys, body_indent, key) {
                None => {
                    changes.push(Change::insert(
                        body_end,
                        vec![
                            format!("{}{key}:", spaces(body_indent)),
                            format!("{}- {item}", spaces(item_indent)),
                        ],
                        NEW_KEY + *order,
                    ));
                    *order += 1;
                }
                Some((line, Form::Block)) => {
                    let ind = doc.child_indent(line, item_indent);
                    changes.push(doc.append_to_block(
                        line,
                        vec![format!("{}- {item}", spaces(ind))],
                        *order,
                    ));
                    *order += 1;
                }
                Some((line, Form::Scalar(s, e))) if key == "env_file" => {
                    let body = doc.body(line);
                    let comment = body[e..].trim_start_matches(' ');
                    let head = if comment.is_empty() {
                        format!("{}{key}:", spaces(body_indent))
                    } else {
                        format!("{}{key}: {comment}", spaces(body_indent))
                    };
                    changes.push(Change::replace(
                        line,
                        vec![
                            head,
                            format!("{}- {}", spaces(item_indent), &body[s..e]),
                            format!("{}- {item}", spaces(item_indent)),
                        ],
                        *order,
                    ));
                    *order += 1;
                }
                Some(_) => {
                    return Err(by_hand(format!(
                        "the service's {key} is not a block-style list"
                    )));
                }
            }
            Ok(())
        };
    match wiring {
        Wiring::EnvFile { name } => {
            if need.env_file {
                add_to_list(
                    &mut changes,
                    "env_file",
                    format!("./{SECRETS_DIR}/{name}"),
                    &mut order,
                )?;
            }
        }
        Wiring::FileVar { var, name } => {
            if need.service_secret {
                add_to_list(&mut changes, "secrets", scalar(name), &mut order)?;
            }
            if need.file_var {
                let target = format!("/run/secrets/{name}");
                match doc.find_key(&keys, body_indent, "environment") {
                    None => {
                        changes.push(Change::insert(
                            body_end,
                            vec![
                                format!("{}environment:", spaces(body_indent)),
                                format!("{}{var}_FILE: {target}", spaces(item_indent)),
                            ],
                            NEW_KEY + order,
                        ));
                    }
                    Some((line, Form::Block)) => {
                        let end = doc.block_end(line, body_indent);
                        let first = doc.first_content(line, end);
                        let ind = doc.child_indent(line, item_indent);
                        let list = first.is_some_and(|f| doc.body(f)[ind..].starts_with('-'));
                        let entry = if list {
                            format!("{}- {var}_FILE={target}", spaces(ind))
                        } else {
                            format!("{}{var}_FILE: {target}", spaces(ind))
                        };
                        changes.push(doc.append_to_block(line, vec![entry], order));
                    }
                    Some(_) => {
                        return Err(by_hand("the service's environment is not in block style"));
                    }
                }
            }
            if need.top_secret {
                let def = vec![
                    format!("{}{}:", spaces(unit), scalar(name)),
                    format!("{}file: ./{SECRETS_DIR}/{name}", spaces(unit * 2)),
                ];
                match doc.find_key(&top, 0, "secrets") {
                    None => {
                        let mut lines = vec!["secrets:".to_string()];
                        lines.extend(def);
                        changes.push(Change::insert(doc.len(), lines, u8::MAX));
                    }
                    Some((line, Form::Block)) => {
                        let ind = doc.child_indent(line, unit);
                        changes.push(doc.append_to_block(
                            line,
                            vec![
                                format!("{}{}:", spaces(ind), scalar(name)),
                                format!("{}file: ./{SECRETS_DIR}/{name}", spaces(ind + unit)),
                            ],
                            u8::MAX,
                        ));
                    }
                    Some(_) => {
                        return Err(by_hand("the top-level secrets is not in block style"));
                    }
                }
            }
        }
    }
    Ok(changes)
}

/// `parsed` with the additions `need` names, as the text edit must produce
/// them.
fn with_additions(
    mut parsed: Value,
    service: &str,
    wiring: &Wiring,
    need: &Needs,
) -> Result<Value> {
    let broken = || by_hand("the file changed shape while it was being planned");
    let svc = parsed
        .get_mut("services")
        .and_then(|s| s.get_mut(service))
        .ok_or_else(broken)?;
    if matches!(svc, Value::Null) {
        *svc = Value::Mapping(Mapping::new());
    }
    let svc = svc.as_mapping_mut().ok_or_else(broken)?;
    let push = |svc: &mut Mapping, key: &str, item: Value| -> Result<()> {
        let k = Value::String(key.to_string());
        let slot = svc.entry(k).or_insert(Value::Null);
        match slot {
            Value::Null => *slot = Value::Sequence(vec![item]),
            Value::String(s) => *slot = Value::Sequence(vec![Value::String(s.clone()), item]),
            Value::Sequence(items) => items.push(item),
            _ => return Err(broken()),
        }
        Ok(())
    };
    match wiring {
        Wiring::EnvFile { name } => {
            if need.env_file {
                push(
                    svc,
                    "env_file",
                    Value::String(format!("./{SECRETS_DIR}/{name}")),
                )?;
            }
        }
        Wiring::FileVar { var, name } => {
            if need.service_secret {
                push(svc, "secrets", Value::String(name.clone()))?;
            }
            if need.file_var {
                let file_var = format!("{var}_FILE");
                let target = format!("/run/secrets/{name}");
                let k = Value::String("environment".to_string());
                let env = svc.entry(k).or_insert(Value::Null);
                match env {
                    Value::Null => {
                        let mut m = Mapping::new();
                        m.insert(Value::String(file_var), Value::String(target));
                        *env = Value::Mapping(m);
                    }
                    Value::Mapping(m) => {
                        m.insert(Value::String(file_var), Value::String(target));
                    }
                    Value::Sequence(items) => {
                        items.push(Value::String(format!("{file_var}={target}")));
                    }
                    _ => return Err(broken()),
                }
            }
            if need.top_secret {
                let root = parsed.as_mapping_mut().ok_or_else(broken)?;
                let slot = root
                    .entry(Value::String("secrets".to_string()))
                    .or_insert(Value::Null);
                if matches!(slot, Value::Null) {
                    *slot = Value::Mapping(Mapping::new());
                }
                let mut def = Mapping::new();
                def.insert(
                    Value::String("file".to_string()),
                    Value::String(format!("./{SECRETS_DIR}/{name}")),
                );
                slot.as_mapping_mut()
                    .ok_or_else(broken)?
                    .insert(Value::String(name.clone()), Value::Mapping(def));
            }
        }
    }
    Ok(parsed)
}

// ---------------------------------------------------------------------------
// The write
// ---------------------------------------------------------------------------

/// What [`secret_wire_matched`] wires.
#[derive(Debug)]
pub struct WireRequest<'a> {
    pub wiring: &'a Wiring,
    /// The compose service to wire; the file's only service when `None`.
    pub compose_service: Option<&'a str>,
    /// One of the project's compose files, relative to its directory; the
    /// project's main compose file when `None`.
    pub file: Option<&'a str>,
    /// Who holds the project lock while the compose file is written.
    pub holder: Holder,
}

/// A wiring done (or found already in place).
#[derive(Debug)]
pub struct Wired {
    /// The compose file, resolved: what an approval was asked for.
    pub resolved: ResolvedFile,
    pub service: String,
    pub wiring: Wiring,
    /// The write; `None` when the service was already wired so.
    pub change: Option<FileChange>,
}

impl Wired {
    /// The changelog subject: the compose file and what was wired.
    pub fn changelog_subject(&self) -> String {
        format!(
            "{} (service {}: {})",
            self.resolved.path,
            self.service,
            self.wiring.describe()
        )
    }

    /// The response of `secret.wire`, for the MCP tool and the CLI alike:
    /// the file change (as `homelab_file_edit` reports one), plus `service`,
    /// `wiring` and `changed`.
    pub fn to_value(&self, changelog: serde_json::Value) -> serde_json::Value {
        let mut body = match &self.change {
            Some(c) => c.to_value(changelog),
            None => json!({
                "node": self.resolved.node,
                "path": self.resolved.path,
                "changelog": serde_json::Value::Null,
            }),
        };
        body["service"] = json!(self.service);
        body["wiring"] = self.wiring.to_json();
        body["changed"] = json!(self.change.is_some());
        body
    }
}

/// Wire a secret of `matched`'s project into one of its compose services
/// ([`Wiring`]), editing a compose file of the project.
///
/// In order: the compose file is resolved for a mutation (refused,
/// `allow_paths`, an admin's too, when no `fs.allow_paths` entry covers it);
/// the secret must exist in the project's `secrets/` (`not_found`: set it
/// first); the file is read and the edit planned ([`plan_wiring`]); a
/// service already wired so writes nothing. Then the project is rendered as
/// it is and as edited (`compose.config`): the edit may add no compose item
/// the original did not have. Last, the file-edit write: `gate` (the
/// out-of-lock render, an admin's approval or a tenant's refusals), then
/// under the project lock the `pre-` snapshot, the render again, and a
/// compare-and-swap on the content read.
///
/// # Errors
///
/// [`HlError::InvalidInput`] as [`plan_wiring`], for a file that is not one
/// of the project's compose files, a redacted compose file, or an edit that
/// would add a compose item; [`HlError::NotFound`] for a missing secret;
/// [`HlError::ValidationFailed`] when the project does not render; and every
/// error of the write path ([`HlError::StaleRead`] when the file changed
/// meanwhile, [`HlError::Locked`], the gate's).
pub async fn secret_wire_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    matched: ServiceMatch,
    req: WireRequest<'_>,
    gate: WriteGate<'_>,
) -> Result<Wired> {
    let WireRequest {
        wiring,
        compose_service,
        file,
        holder,
    } = req;
    let selector = match file {
        Some(f) => FileSelector::Relative(f.to_string()),
        None => FileSelector::Compose,
    };
    let resolved = resolve_matched(
        runner,
        inv,
        cfg,
        caller,
        matched,
        &selector,
        Operation::Mutate,
        false,
    )
    .await?;
    // The wiring asks no approval of its own, so a compose file no
    // `fs.allow_paths` entry covers stays refused here, for an admin too.
    if resolved.unlisted() {
        return Err(HlError::denied_by(
            "allow_paths",
            format!(
                "{} is covered by no fs.allow_paths entry; edit it with homelab_file_edit, \
                 which asks approval for that",
                resolved.path
            ),
        ));
    }
    if resolved.compose_file().is_none() || !resolved.exists {
        return Err(invalid(format!(
            "{} is not one of the project's compose files",
            resolved.path
        )));
    }
    if resolved.redaction.is_some() {
        return Err(invalid(format!(
            "{} is a redacted file: wire the secret by hand with homelab_file_edit",
            resolved.path
        )));
    }

    // The secret must be there to deliver: check, set, then wire.
    let secret = format!("{}/{}", secrets_dir(&resolved.service_dir), wiring.name());
    check_path_in_secret_area(
        resolved.guard(),
        &resolved.project_root,
        &secret,
        Operation::Enumerate,
        resolved.caller.kind(),
    )?;
    let client = runner.priv_client(&resolved.host, &resolved.user);
    let exists = match client
        .call::<PathResolve>(&PathResolveParams {
            role: resolved.role(),
            path: resolved.policy.path_ref_str(&secret)?.into(),
        })
        .await
    {
        Ok(r) => r.exists,
        Err(HlError::NotFound { .. }) => false,
        Err(e) => return Err(e),
    };
    if !exists {
        return Err(HlError::NotFound {
            message: format!(
                "no secret {secret}: set it first (homelab_secret_set, _generate or _copy)"
            ),
            data: Default::default(),
        });
    }

    let before = read_write_base(runner, &resolved).await?.content;
    let plan = plan_wiring(&before, compose_service, wiring)?;
    let Some(after) = plan.after else {
        return Ok(Wired {
            resolved,
            service: plan.service,
            wiring: wiring.clone(),
            change: None,
        });
    };

    // The dry run before and after: a wiring delivers the project's own
    // secret, which no compose item names, so it may add none.
    let shared = gate.report_shared();
    let rendered = |content: String| {
        let resolved = &resolved;
        async move {
            validate_compose_shared(runner, resolved, &content, shared)
                .await
                .map(|c| c.map(|c| c.items.iter().map(item_key).collect::<Vec<ItemKey>>()))
        }
    };
    let had = rendered(before.clone()).await?.unwrap_or_default();
    let has = rendered(after.clone()).await?.unwrap_or_default();
    let added: Vec<String> = has
        .iter()
        .filter(|k| !had.contains(k))
        .map(|(service, item)| match service {
            Some(s) => format!("service {s}: {item:?}"),
            None => format!("{item:?}"),
        })
        .collect();
    if !added.is_empty() {
        return Err(invalid(format!(
            "wiring the secret would add compose items ({}); nothing was written. Edit the \
             compose file by hand",
            added.join("; ")
        )));
    }

    let entry = inv
        .get(&resolved.node)
        .cloned()
        .ok_or_else(|| HlError::UnknownNode {
            node: resolved.node.clone(),
        })?;
    let change = crate::files::change::write_validated(
        runner,
        &entry,
        &resolved,
        &before,
        &after,
        &AttrRequest::default(),
        holder,
        None,
        gate,
        crate::files::apply::MissingParents::Refuse,
    )
    .await?;
    Ok(Wired {
        resolved,
        service: plan.service,
        wiring: wiring.clone(),
        change: Some(change),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Wiring {
        Wiring::parse(Some(name), None, None).unwrap()
    }

    fn file_var(var: &str, name: &str) -> Wiring {
        Wiring::parse(None, Some(var), Some(name)).unwrap()
    }

    fn wired(before: &str, service: Option<&str>, w: &Wiring) -> String {
        plan_wiring(before, service, w)
            .unwrap()
            .after
            .expect("a change")
    }

    fn refused(before: &str, service: Option<&str>, w: &Wiring) -> String {
        match plan_wiring(before, service, w).unwrap_err() {
            HlError::InvalidInput { message } => message,
            e => panic!("expected invalid_input, got {e:?}"),
        }
    }

    const APP: &str = "\
# The app stack.
name: app

services:
  # The web front end.
  web:
    image: nginx:1.27   # pinned
    environment:
      TZ: Europe/Paris  # local time
    ports:
      - \"8080:80\"

  # The database.
  db:
    image: postgres:16
    environment:
      - POSTGRES_USER=app
    volumes:
      - ./data:/var/lib/postgresql/data

volumes: {}
";

    #[test]
    fn an_env_file_is_added_at_the_end_of_the_service_keeping_every_comment() {
        let after = wired(APP, Some("web"), &env("web.env"));
        assert_eq!(
            after,
            APP.replace(
                "      - \"8080:80\"\n",
                "      - \"8080:80\"\n    env_file:\n      - ./secrets/web.env\n"
            )
        );
        // Wiring again changes nothing.
        let again = plan_wiring(&after, Some("web"), &env("web.env")).unwrap();
        assert_eq!(again.after, None);
    }

    #[test]
    fn an_existing_env_file_list_or_scalar_gains_the_secret() {
        let list = "services:\n  web:\n    env_file:\n    - .env  # base\n    image: x\n";
        assert_eq!(
            wired(list, None, &env("a.env")),
            "services:\n  web:\n    env_file:\n    - .env  # base\n    - ./secrets/a.env\n    image: x\n"
        );
        let scalar = "services:\n  web:\n    env_file: .env # base\n    image: x\n";
        assert_eq!(
            wired(scalar, None, &env("a.env")),
            "services:\n  web:\n    env_file: # base\n      - .env\n      - ./secrets/a.env\n    image: x\n"
        );
        // The secret named in long syntax or without `./` is already there.
        for present in [
            "services:\n  web:\n    env_file:\n      - path: ./secrets/a.env\n        required: true\n",
            "services:\n  web:\n    env_file: secrets/a.env\n",
        ] {
            let plan = plan_wiring(present, None, &env("a.env")).unwrap();
            assert_eq!(plan.after, None, "{present}");
        }
    }

    #[test]
    fn a_file_var_adds_the_service_secret_the_variable_and_the_top_level_secret() {
        let after = wired(
            APP,
            Some("db"),
            &file_var("POSTGRES_PASSWORD", "db_password"),
        );
        assert_eq!(
            after,
            APP.replace(
                "      - POSTGRES_USER=app\n",
                "      - POSTGRES_USER=app\n      - POSTGRES_PASSWORD_FILE=/run/secrets/db_password\n"
            )
            .replace(
                "      - ./data:/var/lib/postgresql/data\n",
                "      - ./data:/var/lib/postgresql/data\n    secrets:\n      - db_password\n"
            )
            .replace(
                "volumes: {}\n",
                "volumes: {}\nsecrets:\n  db_password:\n    file: ./secrets/db_password\n"
            )
        );
        let again = plan_wiring(
            &after,
            Some("db"),
            &file_var("POSTGRES_PASSWORD", "db_password"),
        );
        assert_eq!(again.unwrap().after, None);
    }

    #[test]
    fn a_file_var_joins_existing_blocks_and_crlf_files() {
        let before = "secrets:\r\n  other:\r\n    file: ./secrets/other\r\nservices:\r\n  api:\r\n    image: x\r\n    environment:\r\n      A: \"1\"\r\n    secrets:\r\n      - other\r\n";
        let after = wired(before, None, &file_var("TOKEN", "123"));
        assert_eq!(
            after,
            "secrets:\r\n  other:\r\n    file: ./secrets/other\r\n  \"123\":\r\n    file: ./secrets/123\r\nservices:\r\n  api:\r\n    image: x\r\n    environment:\r\n      A: \"1\"\r\n      TOKEN_FILE: /run/secrets/123\r\n    secrets:\r\n      - other\r\n      - \"123\"\r\n"
        );
    }

    /// An item appended to the service's last block stays in it when a new
    /// key follows the service.
    #[test]
    fn a_new_key_goes_after_an_item_appended_to_the_last_block() {
        let before = "services:\n  db:\n    image: x\n    environment:\n      A: 1\n# end\n";
        assert_eq!(
            wired(before, None, &file_var("PW", "pw")),
            "services:\n  db:\n    image: x\n    environment:\n      A: 1\n      PW_FILE: /run/secrets/pw\n    secrets:\n      - pw\n# end\nsecrets:\n  pw:\n    file: ./secrets/pw\n"
        );
    }

    #[test]
    fn a_service_without_a_body_or_a_final_newline_is_wired() {
        assert_eq!(
            wired("services:\n  web:\n    image: x", None, &env("a.env")),
            "services:\n  web:\n    image: x\n    env_file:\n      - ./secrets/a.env\n"
        );
        assert_eq!(
            wired("services:\n    web:\n", None, &file_var("K", "k")),
            "services:\n    web:\n        secrets:\n            - k\n        environment:\n            K_FILE: /run/secrets/k\nsecrets:\n    k:\n        file: ./secrets/k\n"
        );
    }

    #[test]
    fn flow_style_anchors_and_several_documents_are_edited_by_hand() {
        for (before, why) in [
            ("services: {web: {image: x}}\n", "block style"),
            ("services:\n  web: {image: x}\n", "block style"),
            (
                "services:\n  web:\n    env_file: [.env]\n",
                "block-style list",
            ),
            (
                "x: &base\n  image: x\nservices:\n  web:\n    <<: *base\n",
                "anchor",
            ),
            (
                "services:\n  web:\n    image: x\n---\nservices: {}\n",
                "document",
            ),
            ("services:\n  web:\n\timage: x\n", "parse"),
        ] {
            let e = refused(before, None, &env("a.env"));
            assert!(e.contains(why), "{before:?}: {e}");
        }
        let e = refused(
            "secrets: {}\nservices:\n  web:\n    image: x\n",
            None,
            &file_var("K", "k"),
        );
        assert!(e.contains("edit it by hand"), "{e}");
    }

    #[test]
    fn conflicts_are_refused_not_overwritten() {
        let both = "services:\n  db:\n    environment:\n      PW: x\n";
        assert!(refused(both, None, &file_var("PW", "pw")).contains("already sets PW"));
        let other = "services:\n  db:\n    environment:\n      - PW_FILE=/run/secrets/old\n";
        assert!(refused(other, None, &file_var("PW", "pw")).contains("already sets PW_FILE"));
        let elsewhere = "services:\n  db:\n    image: x\nsecrets:\n  pw:\n    file: /etc/pw\n";
        assert!(refused(elsewhere, None, &file_var("PW", "pw")).contains("top-level secret pw"));
        let e = refused(APP, None, &env("a.env"));
        assert!(e.contains("several services"), "{e}");
        let e = refused(APP, Some("cache"), &env("a.env"));
        assert!(e.contains("no service \"cache\""), "{e}");
    }

    /// An edit the text engine would get wrong is caught by the structural
    /// check: a block scalar whose last lines look like comments ends where
    /// the engine would insert.
    #[test]
    fn an_edit_that_changes_more_than_the_wiring_is_refused() {
        let before =
            "services:\n  web:\n    command: |\n      echo hi\n      # part of the script\n";
        let e = refused(before, None, &env("a.env"));
        assert!(e.contains("more than the wiring"), "{e}");
    }

    #[test]
    fn the_wiring_arguments_are_one_form_with_a_plain_name() {
        for (e, f, n) in [
            (None, None, None),
            (Some("a.env"), Some("V"), Some("x")),
            (None, Some("V"), None),
            (Some("a.env"), None, Some("x")),
            (Some("pw"), None, None),
            (None, Some("V"), Some("a.env")),
            (None, Some("V_FILE"), Some("x")),
            (None, Some("V-1"), Some("x")),
            (None, Some("V"), Some("my secret")),
            (None, Some("V"), Some(".hidden")),
            (Some("../x.env"), None, None),
        ] {
            assert!(
                matches!(Wiring::parse(e, f, n), Err(HlError::InvalidInput { .. })),
                "{e:?} {f:?} {n:?}"
            );
        }
        assert_eq!(env("a.env").to_json(), json!({"env_file": "a.env"}));
        assert_eq!(
            file_var("PW", "pw").to_json(),
            json!({"file_var": "PW_FILE", "name": "pw", "target": "/run/secrets/pw"})
        );
    }

    // ── YAML characterization ────────────────────────────────────────────────

    /// The message of the refusal for `PW_FILE: <value>` in a mapping
    /// environment.
    fn conflict_with(value: &str) -> String {
        let before =
            format!("services:\n  web:\n    image: x\n    environment:\n      PW_FILE: {value}\n");
        refused(&before, None, &file_var("PW", "pw"))
    }

    #[test]
    fn a_non_string_file_var_in_the_environment_is_shown_as_its_yaml_text() {
        assert!(
            conflict_with("1").contains("already sets PW_FILE to \"1\""),
            "{}",
            conflict_with("1")
        );
        assert!(conflict_with("true").contains("already sets PW_FILE to \"true\""));
        assert!(conflict_with("1.5").contains("already sets PW_FILE to \"1.5\""));
        assert!(conflict_with("[a, b]").contains("already sets PW_FILE to \"- a\\n- b\""));
        assert!(conflict_with("{a: b}").contains("already sets PW_FILE to \"a: b\""));
        // A string that only looks like another type is the string itself.
        assert!(conflict_with("'1'").contains("already sets PW_FILE to \"1\""));
        assert!(conflict_with("'true'").contains("already sets PW_FILE to \"true\""));
    }

    #[test]
    fn a_null_file_var_in_the_environment_reads_as_an_empty_value() {
        for v in ["null", "~", ""] {
            let m = conflict_with(v);
            assert!(m.contains("already sets PW_FILE to \"\""), "{v:?}: {m}");
        }
    }

    #[test]
    fn a_direct_variable_of_any_type_is_a_conflict() {
        for v in ["1", "true", "1.5", "[a]", "null", "x"] {
            let before =
                format!("services:\n  web:\n    image: x\n    environment:\n      PW: {v}\n");
            let m = refused(&before, None, &file_var("PW", "pw"));
            assert!(m.contains("already sets PW;"), "{v:?}: {m}");
        }
    }

    #[test]
    fn a_list_environment_ignores_non_string_items() {
        // characterized: `- 1` and `- true` are not strings, so they are skipped;
        // the string `PW=x` is a direct setting.
        let before = "services:\n  web:\n    image: x\n    environment:\n      - 1\n      - true\n      - PW=x\n";
        let m = refused(before, None, &file_var("PW", "pw"));
        assert!(m.contains("already sets PW;"), "{m}");
        let before = "services:\n  web:\n    image: x\n    environment:\n      - 1\n      - true\n      - OTHER=x\n";
        let after = wired(before, None, &file_var("PW", "pw"));
        assert!(
            after.contains("      - PW_FILE=/run/secrets/pw\n"),
            "{after}"
        );
    }

    #[test]
    fn an_environment_that_is_a_scalar_is_edited_by_hand() {
        let before = "services:\n  web:\n    image: x\n    environment: 3\n";
        let m = refused(before, None, &file_var("PW", "pw"));
        assert!(m.contains("neither a mapping nor a list"), "{m}");
    }

    #[test]
    fn a_wired_name_is_written_plain_when_it_reads_back_as_that_string() {
        // characterized: names that read back as another YAML type are
        // double-quoted; `on` and `yes` are strings under YAML 1.2 and stay plain.
        for (name, item) in [
            ("pw", "pw"),
            ("on", "on"),
            ("yes", "yes"),
            ("true", "\"true\""),
            ("false", "\"false\""),
            ("null", "\"null\""),
            ("123", "\"123\""),
            ("1.5", "\"1.5\""),
            ("1e3", "\"1e3\""),
            // characterized: the YAML layer reads `0644` as a string, so it stays plain
            // (YAML 1.2 would read it as the integer 644).
            ("0644", "0644"),
            ("0x1F", "\"0x1F\""),
            ("0o17", "\"0o17\""),
            ("a.b-c_d", "a.b-c_d"),
        ] {
            let before = "services:\n  web:\n    image: x\n";
            let after = wired(before, None, &file_var("PW", name));
            assert!(
                after.contains(&format!("    secrets:\n      - {item}\n")),
                "{name}: {after}"
            );
        }
    }

    #[test]
    fn an_unparsable_compose_file_is_invalid_input() {
        for before in [
            "services: [\n",
            "services:\n  web:\n\tx: 1\n",
            "a: 1\na: 2\n",
        ] {
            let m = refused(before, None, &env("a.env"));
            assert!(!m.is_empty(), "{before:?}");
        }
    }

    #[test]
    fn a_compose_file_with_anchors_or_aliases_is_edited_by_hand() {
        let before = "x-c: &c\n  image: x\nservices:\n  web:\n    <<: *c\n";
        let m = refused(before, None, &env("a.env"));
        assert!(m.contains("edit it by hand"), "{m}");
    }

    /// A `*` or `&` the parser reads as data is no anchor or alias.
    #[test]
    fn stars_and_ampersands_in_comments_and_scalars_are_data() {
        let before = "# the *arr stack\nservices:\n  web:\n    image: x\n    environment:\n      \
                      - S=0 */6 * * *\n      - R=contains(groups[*], 'a') && 'b'\n";
        let after = wired(before, None, &env("a.env"));
        assert!(
            after.contains("*/6 * * *") && after.contains("groups[*]"),
            "{after}"
        );
    }

    #[test]
    fn a_tagged_value_where_the_wiring_reads_is_refused_or_ignored() {
        // characterized: a custom tag on env_file makes the wiring refuse
        // rather than guess.
        // characterized: the value is read as the list it holds, and the edit is
        // refused by the check that the edit keeps every tag where it was
        // (`yaml_edit::verify`).
        let before = "services:\n  web:\n    image: x\n    env_file: !override\n      - .env\n";
        let m = refused(before, None, &env("a.env"));
        assert!(m.contains("edit it by hand"), "{m}");
    }

    #[test]
    fn an_empty_or_service_less_file_is_refused() {
        for before in ["", "name: p\n", "services:\n", "services: ~\n"] {
            let m = refused(before, None, &env("a.env"));
            assert!(m.contains("services"), "{before:?}: {m}");
        }
    }

    #[test]
    fn a_numeric_service_name_is_not_found_by_its_string() {
        // characterized: `1:` is an integer key, so it is not a name the file
        // defines (services are matched by string keys only).
        let before = "services:\n  1:\n    image: x\n  web:\n    image: x\n";
        let m = refused(before, Some("1"), &env("a.env"));
        assert!(m.contains("defines no service"), "{m}");
    }
}

/// `secret_wire_matched` against the helper's real file ops over a tempdir,
/// with `compose.config` canned (the fixture has no docker).
#[cfg(test)]
mod helper_tests {
    use super::*;
    use crate::approval_gate::ADMIN;
    use crate::files::testing::{self, APPS, fixture};
    use crate::priv_client::testing::{FakeHelper, RuntimeFixture};
    use hlctrl_priv::baseline::item::Item;
    use hlctrl_priv::proto::Method;
    use hlctrl_priv::proto::docker_ops::{ComposeConfig, ConfigReport, ItemStatus, RenderItem};
    use hlctrl_priv::proto::ops::HolderTool;

    const COMPOSE: &str = "services:\n  # front\n  web:\n    image: nginx\n";

    fn node(with_secret: bool) -> Option<RuntimeFixture> {
        fixture(|t| {
            let app = t.join(APPS).join("myapp");
            std::fs::write(app.join("compose.yaml"), COMPOSE).unwrap();
            if with_secret {
                std::fs::create_dir_all(app.join("secrets")).unwrap();
                std::fs::write(app.join("secrets/app.env"), "K=CANARY\n").unwrap();
            }
        })
    }

    /// `compose.config` renders anything; a candidate naming `marker` adds
    /// a bind item.
    fn renders(h: &FakeHelper, marker: Option<&'static str>) {
        h.on_ctx::<ComposeConfig, _>(move |ctx, p| {
            let content = match &p.candidate {
                Some(c) => String::from_utf8(ctx.read_input(&c.content)?).unwrap(),
                None => String::new(),
            };
            let items = match marker {
                Some(m) if content.contains(m) => vec![RenderItem {
                    service: Some("web".into()),
                    item: Item::Bind {
                        source: "/etc".into(),
                        rw: false,
                    },
                    elevated: false,
                    rule: "bind:outside_project".into(),
                    status: ItemStatus::New,
                }],
                _ => Vec::new(),
            };
            Ok(ConfigReport {
                ok: true,
                items,
                ..ConfigReport::default()
            })
        });
    }

    async fn wire(h: &FakeHelper, fx: &RuntimeFixture, w: &Wiring) -> Result<Wired> {
        let inv = testing::inventory(&format!("{}/{APPS}", fx.path().display()), None);
        secret_wire_matched(
            h,
            &inv,
            &testing::cfg(),
            CallerRole::Admin,
            testing::matched(),
            WireRequest {
                wiring: w,
                compose_service: None,
                file: None,
                holder: crate::files::apply::write_holder(HolderTool::Cli, "secret.wire", None),
            },
            ADMIN,
        )
        .await
    }

    fn compose(fx: &RuntimeFixture) -> String {
        std::fs::read_to_string(fx.path().join(APPS).join("myapp/compose.yaml")).unwrap()
    }

    #[tokio::test]
    async fn a_secret_is_wired_through_the_write_path_once() {
        let Some(fx) = node(true) else { return };
        let h = fx.helper();
        renders(&h, None);
        let w = Wiring::parse(Some("app.env"), None, None).unwrap();
        let done = wire(&h, &fx, &w).await.unwrap();
        assert_eq!(done.service, "web");
        assert_eq!(
            compose(&fx),
            "services:\n  # front\n  web:\n    image: nginx\n    env_file:\n      - ./secrets/app.env\n"
        );
        let body = done.to_value(json!(null));
        assert_eq!(body["changed"], true);
        assert_eq!(body["wiring"], json!({"env_file": "app.env"}));
        assert!(
            body["diff"]
                .as_str()
                .unwrap()
                .contains("+      - ./secrets/app.env")
        );
        assert!(!body.to_string().contains("CANARY"));
        assert!(
            done.changelog_subject()
                .contains("service web: env_file ./secrets/app.env")
        );
        assert_eq!(h.sessions().len(), 1);
        assert_eq!(h.sessions()[0].params.holder.op, "secret.wire");
        // Before, after, and again under the lock.
        assert_eq!(h.calls_of(Method::ComposeConfig).len(), 4);

        let again = wire(&h, &fx, &w).await.unwrap();
        assert!(again.change.is_none());
        assert_eq!(again.to_value(json!(null))["changed"], false);
        assert_eq!(h.sessions().len(), 1, "nothing to write takes no lock");
    }

    #[tokio::test]
    async fn a_missing_secret_is_not_found_and_nothing_is_written() {
        let Some(fx) = node(false) else { return };
        let h = fx.helper();
        renders(&h, None);
        let w = Wiring::parse(None, Some("TOKEN"), Some("token")).unwrap();
        let err = wire(&h, &fx, &w).await.unwrap_err();
        let HlError::NotFound { message, .. } = &err else {
            panic!("{err:?}");
        };
        assert!(message.contains("set it first"), "{message}");
        assert_eq!(compose(&fx), COMPOSE);
        assert!(h.sessions().is_empty());
    }

    /// The dry run of the result may add no compose item the original did
    /// not have.
    #[tokio::test]
    async fn an_edit_that_adds_a_compose_item_is_refused() {
        let Some(fx) = node(true) else { return };
        let h = fx.helper();
        renders(&h, Some("secrets/app.env"));
        let w = Wiring::parse(Some("app.env"), None, None).unwrap();
        let err = wire(&h, &fx, &w).await.unwrap_err();
        let HlError::InvalidInput { message } = &err else {
            panic!("{err:?}");
        };
        assert!(message.contains("would add compose items"), "{message}");
        assert_eq!(compose(&fx), COMPOSE);
        assert!(h.sessions().is_empty());
    }
}
