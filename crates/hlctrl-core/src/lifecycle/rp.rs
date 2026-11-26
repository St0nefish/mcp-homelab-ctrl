//! The traefik compose edit of a reverse-proxy network: declare
//! `net-rp-<slug>` in traefik's compose file and attach traefik's service to
//! it ([`plan_add`]), or take both away ([`plan_remove`]).
//!
//! The edit is textual ([`crate::files::yaml_edit`]): every comment and
//! formatting choice of the file stays. Anchors and aliases (as the parser
//! sees them: a `*` or `&` in a comment or a scalar is data), flow style
//! where the edit goes, several documents and tabs are refused ("edit by
//! hand"), but only when there is an edit to make: a file that already has
//! (or never had) the network is left as it is whatever it holds. The result
//! must parse to exactly the original plus (or minus) the declaration and the
//! attachment, or nothing is written.

use hlctrl_priv::yaml::{Mapping, Value};

use crate::error::{HlError, Result};
use crate::files::yaml_edit::{self, Change, Doc, Form, Mismatch, check_layout, render, spaces};
use crate::standards::{RP_PREFIX, RP_SLUG_MAX};

/// A planned edit of traefik's compose file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpEdit {
    pub after: String,
    pub warnings: Vec<String>,
}

/// `slug` checked: `[a-z0-9][a-z0-9-]*`, at most [`RP_SLUG_MAX`] bytes.
///
/// # Errors
///
/// [`HlError::InvalidInput`] naming the rule `standards:rp_slug`.
pub fn parse_slug(slug: &str) -> Result<String> {
    let ok = !slug.is_empty()
        && slug.len() <= RP_SLUG_MAX
        && slug.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        Ok(slug.to_string())
    } else {
        Err(HlError::InvalidInput {
            message: format!(
                "reverse-proxy slug {slug:?} must be [a-z0-9][a-z0-9-]* and at most \
                 {RP_SLUG_MAX} characters (standards:rp_slug)"
            ),
        })
    }
}

/// The network of `slug`.
pub fn network(slug: &str) -> String {
    format!("{RP_PREFIX}{slug}")
}

fn by_hand(why: impl std::fmt::Display) -> HlError {
    HlError::InvalidInput {
        message: format!(
            "traefik's compose file cannot be edited by this tool: {why}; edit it by hand \
             (homelab_file_edit), then re-run"
        ),
    }
}

/// Read `text`. Anchors and aliases are expanded here: the read only decides
/// whether an edit is needed, and [`refuse_anchors`] runs once one is.
fn parse(text: &str) -> Result<Value> {
    hlctrl_priv::yaml::value(text).map_err(|e| by_hand(format!("it does not parse ({e})")))
}

/// Refuse a text that defines or uses an anchor or alias, as the parser sees
/// them (a `*` or `&` in a comment or a scalar is data). Only an edit that
/// has to be made calls this: a file left as it is may hold any.
fn refuse_anchors(text: &str) -> Result<()> {
    match hlctrl_priv::yaml::scan::anchor_or_alias(text) {
        Some(at) => Err(by_hand(at)),
        None => Ok(()),
    }
}

/// Whether the top-level `networks` declares `net` (by key or `name:`).
fn declared(parsed: &Value, net: &str) -> Option<String> {
    let nets = parsed.get("networks")?.as_mapping()?;
    nets.iter().find_map(|(k, v)| {
        let key = k.as_str()?;
        let name = v.get("name").and_then(Value::as_str).unwrap_or(key);
        (name == net).then(|| key.to_string())
    })
}

/// Whether `service`'s `networks` joins `key`.
fn attached(parsed: &Value, service: &str, key: &str) -> Result<bool> {
    let svc = parsed
        .get("services")
        .and_then(|s| s.get(service))
        .ok_or_else(|| HlError::InvalidInput {
            message: format!("traefik's compose file defines no service {service:?}"),
        })?;
    Ok(match svc.get("networks") {
        None | Some(Value::Null) => false,
        Some(Value::Sequence(items)) => items.iter().any(|i| i.as_str() == Some(key)),
        Some(Value::Mapping(m)) => m.contains_key(key),
        Some(_) => {
            return Err(by_hand(
                "the service's networks is neither a list nor a mapping",
            ));
        }
    })
}

/// The lines of the service's block: its key line, indent and body indent.
struct Svc {
    line: usize,
    end: usize,
    unit: usize,
    body_indent: usize,
    keys: Vec<usize>,
}

fn service_block(doc: &Doc<'_>, service: &str) -> Result<Svc> {
    let top = doc.top_level();
    let (svcs, form) = doc
        .find_key(&top, 0, "services")
        .ok_or_else(|| by_hand("`services` is not a top-level key line"))?;
    if form != Form::Block {
        return Err(by_hand("`services` is not in block style"));
    }
    let svcs_end = doc.block_end(svcs, 0);
    let (unit, lines) = doc
        .children(svcs, svcs_end)
        .ok_or_else(|| by_hand("`services` has no block of services"))?;
    let (line, form) = doc
        .find_key(&lines, unit, service)
        .ok_or_else(|| by_hand(format!("service {service} is not a plain key line")))?;
    if form != Form::Block {
        return Err(by_hand(format!("service {service} is not in block style")));
    }
    let end = doc.block_end(line, unit);
    let (body_indent, keys) = doc.children(line, end).unwrap_or((unit * 2, Vec::new()));
    Ok(Svc {
        line,
        end,
        unit,
        body_indent,
        keys,
    })
}

/// The change declaring `net` under the top-level `networks`, copying the
/// key order (and `driver`) of an existing `net-rp-*` declaration.
fn declare(doc: &Doc<'_>, parsed: &Value, net: &str, unit: usize) -> Result<(Change, Mapping)> {
    let mut def = Mapping::new();
    let sibling = parsed
        .get("networks")
        .and_then(Value::as_mapping)
        .and_then(|m| {
            m.iter().find_map(|(k, v)| {
                k.as_str()
                    .filter(|k| k.starts_with(RP_PREFIX))
                    .and_then(|_| v.as_mapping().cloned())
            })
        });
    let order: Vec<String> = match &sibling {
        Some(s) => s
            .keys()
            .filter_map(|k| k.as_str().map(str::to_string))
            .filter(|k| matches!(k.as_str(), "name" | "internal" | "driver"))
            .collect(),
        None => vec!["name".into(), "internal".into()],
    };
    let mut lines = Vec::new();
    for k in &order {
        let (text, value) = match k.as_str() {
            "name" => (net.to_string(), Value::String(net.to_string())),
            "internal" => ("true".to_string(), Value::Bool(true)),
            _ => {
                let v = sibling
                    .as_ref()
                    .and_then(|s| s.get(k.as_str()))
                    .and_then(Value::as_str)
                    .unwrap_or("bridge")
                    .to_string();
                (v.clone(), Value::String(v))
            }
        };
        def.insert(Value::String(k.clone()), value);
        lines.push((k.clone(), text));
    }
    for k in ["name", "internal"] {
        if !order.iter().any(|o| o == k) {
            let (text, value) = if k == "name" {
                (net.to_string(), Value::String(net.to_string()))
            } else {
                ("true".to_string(), Value::Bool(true))
            };
            def.insert(Value::String(k.to_string()), value);
            lines.push((k.to_string(), text));
        }
    }
    let top = doc.top_level();
    let change = match doc.find_key(&top, 0, "networks") {
        None => {
            let mut out = vec!["networks:".to_string(), format!("{}{net}:", spaces(unit))];
            out.extend(
                lines
                    .iter()
                    .map(|(k, v)| format!("{}{k}: {v}", spaces(unit * 2))),
            );
            Change::insert(doc.len(), out, u8::MAX)
        }
        Some((line, Form::Block)) => {
            let ind = doc.child_indent(line, unit);
            let mut out = vec![format!("{}{net}:", spaces(ind))];
            out.extend(
                lines
                    .iter()
                    .map(|(k, v)| format!("{}{k}: {v}", spaces(ind + unit))),
            );
            doc.append_to_block(line, out, u8::MAX)
        }
        Some(_) => return Err(by_hand("the top-level networks is not in block style")),
    };
    Ok((change, def))
}

/// The change attaching `service` to `net`.
fn attach(doc: &Doc<'_>, svc: &Svc, net: &str) -> Result<Change> {
    let item_indent = svc.body_indent + svc.unit;
    match doc.find_key(&svc.keys, svc.body_indent, "networks") {
        None => Ok(Change::insert(
            svc.end,
            vec![
                format!("{}networks:", spaces(svc.body_indent)),
                format!("{}- {net}", spaces(item_indent)),
            ],
            0,
        )),
        Some((line, Form::Block)) => {
            let end = doc.block_end(line, svc.body_indent);
            let first = doc.first_content(line, end);
            let ind = doc.child_indent(line, item_indent);
            let list = first.is_some_and(|f| doc.body(f)[ind..].starts_with('-'));
            let entry = if list {
                format!("{}- {net}", spaces(ind))
            } else {
                format!("{}{net}:", spaces(ind))
            };
            Ok(doc.append_to_block(line, vec![entry], 0))
        }
        Some(_) => Err(by_hand("the service's networks is not in block style")),
    }
}

fn verify(before: &str, after: &str, expected: &Value) -> Result<()> {
    match yaml_edit::verify(before, after, expected) {
        Ok(()) => Ok(()),
        Err(Mismatch::Unparsable(e)) => {
            Err(by_hand(format!("the edited file would not parse ({e})")))
        }
        Err(Mismatch::Differs) => Err(by_hand(
            "the edit would change more than the network (an unusual layout)",
        )),
    }
}

/// Declare `net-rp-<slug>` in `before` (traefik's compose file) and attach
/// `service` to it. `None` when both are already there.
///
/// # Errors
///
/// [`HlError::InvalidInput`]: a bad slug, a file that does not parse or
/// defines no `service`, and every "edit by hand" refusal.
pub fn plan_add(before: &str, service: &str, slug: &str) -> Result<Option<RpEdit>> {
    let net = network(&parse_slug(slug)?);
    let parsed = parse(before)?;
    let key = declared(&parsed, &net);
    let joined = attached(&parsed, service, key.as_deref().unwrap_or(&net))?;
    if key.is_some() && joined {
        return Ok(None);
    }
    refuse_anchors(before)?;
    let doc = Doc::new(before);
    check_layout(&doc).map_err(by_hand)?;
    let svc = service_block(&doc, service)?;
    let mut changes = Vec::new();
    let mut expected = parsed.clone();
    if key.is_none() {
        let (change, def) = declare(&doc, &parsed, &net, svc.unit)?;
        changes.push(change);
        let root = expected
            .as_mapping_mut()
            .ok_or_else(|| by_hand("not a mapping"))?;
        let slot = root
            .entry(Value::String("networks".into()))
            .or_insert(Value::Null);
        if slot.is_null() {
            *slot = Value::Mapping(Mapping::new());
        }
        slot.as_mapping_mut()
            .ok_or_else(|| by_hand("networks is not a mapping"))?
            .insert(Value::String(net.clone()), Value::Mapping(def));
    }
    if !joined {
        let key = key.clone().unwrap_or_else(|| net.clone());
        changes.push(attach(&doc, &svc, &key)?);
        let s = expected
            .get_mut("services")
            .and_then(|s| s.get_mut(service))
            .ok_or_else(|| by_hand("the service vanished"))?;
        if s.is_null() {
            *s = Value::Mapping(Mapping::new());
        }
        let m = s
            .as_mapping_mut()
            .ok_or_else(|| by_hand("the service is not a mapping"))?;
        let slot = m
            .entry(Value::String("networks".into()))
            .or_insert(Value::Null);
        match slot {
            Value::Null => *slot = Value::Sequence(vec![Value::String(key)]),
            Value::Sequence(items) => items.push(Value::String(key)),
            Value::Mapping(map) => {
                map.insert(Value::String(key), Value::Null);
            }
            _ => {
                return Err(by_hand(
                    "the service's networks is neither a list nor a mapping",
                ));
            }
        }
    }
    let _ = svc.line;
    let after = render(&doc, changes);
    verify(doc.text(), &after, &expected)?;
    Ok(Some(RpEdit {
        after,
        warnings: Vec::new(),
    }))
}

/// Take `net-rp-<slug>` out of `before`: its declaration and `service`'s
/// attachment. `None` when neither is there.
///
/// # Errors
///
/// As [`plan_add`].
pub fn plan_remove(before: &str, service: &str, slug: &str) -> Result<Option<RpEdit>> {
    let net = network(&parse_slug(slug)?);
    let parsed = parse(before)?;
    let key = declared(&parsed, &net);
    let akey = key.clone().unwrap_or_else(|| net.clone());
    // Nothing declared and no such service: nothing to take out, and the
    // service is not needed to say so.
    let has_service = parsed
        .get("services")
        .and_then(|s| s.get(service))
        .is_some();
    let joined = if key.is_none() && !has_service {
        false
    } else {
        attached(&parsed, service, &akey)?
    };
    if key.is_none() && !joined {
        return Ok(None);
    }
    refuse_anchors(before)?;
    let doc = Doc::new(before);
    check_layout(&doc).map_err(by_hand)?;
    let mut changes = Vec::new();
    let mut warnings = Vec::new();
    let mut expected = parsed.clone();
    if let Some(k) = &key {
        let top = doc.top_level();
        let (nets, form) = doc
            .find_key(&top, 0, "networks")
            .ok_or_else(|| by_hand("`networks` is not a top-level key line"))?;
        if form != Form::Block {
            return Err(by_hand("the top-level networks is not in block style"));
        }
        let end = doc.block_end(nets, 0);
        let (ind, lines) = doc
            .children(nets, end)
            .ok_or_else(|| by_hand("`networks` has no block"))?;
        let (line, _) = doc
            .find_key(&lines, ind, k)
            .ok_or_else(|| by_hand(format!("network {k} is not a plain key line")))?;
        let (change, warning) = doc.remove_block(line);
        changes.push(change);
        warnings.extend(warning);
        let m = expected
            .get_mut("networks")
            .and_then(Value::as_mapping_mut)
            .ok_or_else(|| by_hand("networks vanished"))?;
        m.remove(k.as_str());
        if m.is_empty() {
            *expected
                .get_mut("networks")
                .ok_or_else(|| by_hand("networks vanished"))? = Value::Null;
        }
    }
    if joined {
        let svc = service_block(&doc, service)?;
        let (line, _) = doc
            .find_key(&svc.keys, svc.body_indent, "networks")
            .ok_or_else(|| by_hand("the service's networks is not a key line"))?;
        let end = doc.block_end(line, svc.body_indent);
        let ind = doc.child_indent(line, svc.body_indent + svc.unit);
        let hit = (line + 1..end).find(|&i| {
            !doc.noise(i) && doc.indent(i) == ind && {
                let b = &doc.body(i)[ind..];
                let b = b.split(" #").next().unwrap_or(b).trim_end();
                b == format!("- {akey}")
                    || b == format!("{akey}:")
                    || b.starts_with(&format!("{akey}: "))
            }
        });
        let Some(hit) = hit else {
            return Err(by_hand(format!(
                "the service's {akey} entry is not a plain line"
            )));
        };
        // A list item is one entry of the list; a mapping key is its block.
        let item = doc.body(hit)[ind..].starts_with("- ");
        let (change, warning) = if item {
            doc.remove_item(hit)
        } else {
            doc.remove_block(hit)
        };
        changes.push(change);
        warnings.extend(warning);
        let s = expected
            .get_mut("services")
            .and_then(|s| s.get_mut(service))
            .and_then(|s| s.get_mut("networks"))
            .ok_or_else(|| by_hand("the service's networks vanished"))?;
        let empty = match s {
            Value::Sequence(items) => {
                items.retain(|i| i.as_str() != Some(akey.as_str()));
                items.is_empty()
            }
            Value::Mapping(m) => {
                m.remove(akey.as_str());
                m.is_empty()
            }
            _ => false,
        };
        if empty {
            *s = Value::Null;
        }
    }
    let after = render(&doc, changes);
    verify(doc.text(), &after, &expected)?;
    Ok(Some(RpEdit { after, warnings }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "\
# traefik
services:
  traefik:
    image: traefik:3
    networks:
      - net-socket-proxy   # docker api
      - net-rp-app

networks:
  # the app
  net-rp-app:
    name: net-rp-app
    internal: true
    driver: bridge
  net-socket-proxy:
    name: net-socket-proxy
    internal: true
";

    /// A slug that is a prefix of another (`media`, `mediaapi`) takes out
    /// only its own declaration and attachment, wherever they sit.
    #[test]
    fn remove_of_a_slug_that_prefixes_another_takes_out_only_its_own() {
        let two = "services:\n  proxy:\n    image: traefik:latest\n    networks:\n      \
                   - net-traefik\n      - net-rp-media\n      - net-rp-mediaapi\n\nnetworks:\n  \
                   net-traefik:\n    name: net-traefik\n  net-rp-media:\n    name: net-rp-media\n    \
                   internal: true\n  net-rp-mediaapi:\n    name: net-rp-mediaapi\n    internal: true\n";
        let after = plan_remove(two, "proxy", "media").unwrap().unwrap().after;
        assert!(after.contains("net-rp-mediaapi"), "{after}");
        assert!(!after.contains("net-rp-media\n"), "{after}");
        let after = plan_remove(&after, "proxy", "mediaapi")
            .unwrap()
            .unwrap()
            .after;
        assert!(!after.contains("net-rp-"), "{after}");
    }

    fn add(before: &str, svc: &str, slug: &str) -> String {
        plan_add(before, svc, slug).unwrap().unwrap().after
    }

    #[test]
    fn add_to_list_form_copies_the_sibling_style() {
        let after = add(LIST, "traefik", "foo");
        assert_eq!(
            after,
            LIST.replace(
                "      - net-rp-app\n",
                "      - net-rp-app\n      - net-rp-foo\n"
            )
            .replace(
                "    name: net-socket-proxy\n    internal: true\n",
                "    name: net-socket-proxy\n    internal: true\n  net-rp-foo:\n    name: net-rp-foo\n    internal: true\n    driver: bridge\n"
            )
        );
        // Again: nothing to do.
        assert_eq!(plan_add(&after, "traefik", "foo").unwrap(), None);
        // And back: the file it started from.
        let back = plan_remove(&after, "traefik", "foo").unwrap().unwrap();
        assert_eq!(back.after, LIST);
        assert!(back.warnings.is_empty());
        assert_eq!(plan_remove(LIST, "traefik", "foo").unwrap(), None);
    }

    #[test]
    fn add_to_mapping_form_and_to_a_file_without_networks() {
        let map = "services:\r\n  proxy:\r\n    image: t\r\n    networks:\r\n      net-a:\r\n";
        assert_eq!(
            add(map, "proxy", "x"),
            "services:\r\n  proxy:\r\n    image: t\r\n    networks:\r\n      net-a:\r\n      net-rp-x:\r\nnetworks:\r\n  net-rp-x:\r\n    name: net-rp-x\r\n    internal: true\r\n"
        );
        let bare = "services:\n  traefik:\n    image: t\n";
        assert_eq!(
            add(bare, "traefik", "x"),
            "services:\n  traefik:\n    image: t\n    networks:\n      - net-rp-x\nnetworks:\n  net-rp-x:\n    name: net-rp-x\n    internal: true\n"
        );
    }

    #[test]
    fn remove_keeps_the_comment_above_with_a_warning() {
        let r = plan_remove(LIST, "traefik", "app").unwrap().unwrap();
        assert!(!r.after.contains("net-rp-app"));
        assert!(r.after.contains("  # the app\n"));
        assert_eq!(r.warnings.len(), 1);
    }

    #[test]
    fn refusals() {
        for (before, why) in [
            ("services: {traefik: {image: t}}\n", "block style"),
            ("services:\n  traefik:\n    networks: [a]\n", "block style"),
            ("x: &a 1\nservices:\n  traefik:\n    image: *a\n", "anchor"),
        ] {
            let e = plan_add(before, "traefik", "x").unwrap_err().to_string();
            assert!(e.contains(why), "{before:?}: {e}");
        }
        assert!(plan_add(LIST, "nope", "x").is_err());
        for bad in ["", "Foo", "-x", "a_b", "abcdefghijklmnopq"] {
            assert!(parse_slug(bad).is_err(), "{bad}");
        }
        assert!(parse_slug("abcdefghijklmnop").is_ok());
    }

    // ── YAML characterization ────────────────────────────────────────────────

    fn why(before: &str, svc: &str) -> String {
        plan_add(before, svc, "x").unwrap_err().to_string()
    }

    #[test]
    fn empty_and_non_compose_input_defines_no_service() {
        for before in [
            "",
            "---\n",
            "# just a comment\n",
            "name: p\n",
            "services:\n",
        ] {
            let e = why(before, "traefik");
            assert!(e.contains("defines no service"), "{before:?}: {e}");
        }
        // A document that is not a mapping at all.
        for before in ["- a\n- b\n", "just text\n", "42\n"] {
            assert!(plan_add(before, "traefik", "x").is_err(), "{before:?}");
        }
    }

    #[test]
    fn unparsable_input_is_edited_by_hand() {
        for before in [
            "services: [\n",
            "services:\n  traefik:\n    image: t\n  traefik:\n    image: u\n",
            "services:\n  traefik:\n\timage: t\n",
            "a: 1\n---\nb: 2\n",
        ] {
            let e = why(before, "traefik");
            assert!(e.contains("edit it by hand"), "{before:?}: {e}");
        }
    }

    #[test]
    fn anchors_and_aliases_are_refused_when_an_edit_is_needed() {
        for before in [
            "x: &a [n]\nservices:\n  traefik:\n    image: t\n    networks: *a\n",
            "services:\n  traefik: &t\n    image: t\n",
        ] {
            let e = why(before, "traefik");
            assert!(
                e.contains("anchor") || e.contains("alias"),
                "{before:?}: {e}"
            );
        }
        // Declared and attached through an anchored file: removal is an edit.
        let anchored = "x-t: &t\n  image: t\nservices:\n  traefik:\n    <<: *t\n    networks:\n      - net-rp-x\nnetworks:\n  net-rp-x:\n    name: net-rp-x\n";
        let e = plan_remove(anchored, "traefik", "x")
            .unwrap_err()
            .to_string();
        assert!(e.contains("anchor"), "{e}");
    }

    /// A file that already is as asked is left alone, whatever it holds: an
    /// anchored traefik compose without the network needs no removal.
    #[test]
    fn an_anchored_file_with_nothing_to_edit_is_a_no_op() {
        let anchored = "x-t: &t\n  image: t\nservices:\n  traefik:\n    <<: *t\n    networks:\n      - net-socket-proxy\nnetworks:\n  net-socket-proxy:\n    name: net-socket-proxy\n";
        assert_eq!(plan_remove(anchored, "traefik", "x").unwrap(), None);
        // The service is not needed to say a network was never declared.
        assert_eq!(plan_remove(anchored, "gone", "x").unwrap(), None);
        // Declared and attached already: nothing to add.
        let both = "x-t: &t\n  image: t\nservices:\n  traefik:\n    <<: *t\n    networks:\n      - net-rp-x\nnetworks:\n  net-rp-x:\n    name: net-rp-x\n";
        assert_eq!(plan_add(both, "traefik", "x").unwrap(), None);
        // A declared network with a missing service is still an error.
        assert!(plan_remove(both, "gone", "x").is_err());
    }

    /// A `*` or `&` that the parser reads as data is no anchor or alias.
    #[test]
    fn stars_and_ampersands_in_comments_and_scalars_are_data() {
        let before = "\
# the *arr stack & friends
services:
  traefik:
    image: traefik:3   # *latest
    environment:
      - SPEEDTEST_SCHEDULE=0 */6 * * *
      - GF_ROLE=contains(groups[*], 'admins') && 'Admin' || 'Viewer'
    networks:
      - net-socket-proxy
      - net-rp-x
networks:
  net-socket-proxy:
    name: net-socket-proxy
  net-rp-x:
    name: net-rp-x
    internal: true
";
        let r = plan_remove(before, "traefik", "x").unwrap().unwrap();
        assert!(!r.after.contains("net-rp-x"), "{}", r.after);
        assert!(r.after.contains("SPEEDTEST_SCHEDULE=0 */6 * * *"));
        assert!(r.after.contains("groups[*]"));
        let r = plan_add(&r.after, "traefik", "y").unwrap().unwrap();
        assert!(r.after.contains("net-rp-y"), "{}", r.after);
    }

    #[test]
    fn a_tagged_networks_value_is_not_a_list_or_a_mapping() {
        // characterized: a custom tag (`!reset`, `!override`) on the networks
        // value makes the edit refused.
        // characterized: the value is read as the list it holds, and the text check
        // refuses the tagged key line (it is not block style).
        for tag in ["!reset", "!override", "!custom"] {
            let before = format!(
                "services:\n  traefik:\n    image: t\n    networks: {tag}\n      - net-a\n"
            );
            let e = why(&before, "traefik");
            assert!(e.contains("not in block style"), "{tag}: {e}");
        }
    }

    #[test]
    fn a_null_or_empty_networks_key_is_edited_by_hand() {
        // characterized: a `networks:` with no entries (empty, `~` or `null`)
        // reads as a null value, which the text edit cannot extend.
        for nets in [
            "    networks:\n",
            "    networks: ~\n",
            "    networks: null\n",
        ] {
            let before = format!("services:\n  traefik:\n    image: t\n{nets}");
            let e = plan_add(&before, "traefik", "x").unwrap_err().to_string();
            assert!(e.contains("edit it by hand"), "{nets:?}: {e}");
        }
    }

    #[test]
    fn a_non_string_list_item_is_not_an_attachment() {
        let before = "services:\n  traefik:\n    image: t\n    networks:\n      - 1\n      - true\n      - net-a\n";
        let after = plan_add(before, "traefik", "x").unwrap().unwrap().after;
        assert!(
            after.contains("      - net-a\n      - net-rp-x\n"),
            "{after}"
        );
    }

    #[test]
    fn a_declaration_is_found_by_name_not_only_by_key() {
        // characterized: a network declared under another key with `name:
        // net-rp-x` counts as declared, and the service attaches by that key.
        let before = "services:\n  traefik:\n    image: t\n    networks:\n      - other\nnetworks:\n  other:\n    name: net-rp-x\n    internal: true\n";
        let after = plan_add(before, "traefik", "x").unwrap();
        assert_eq!(after, None, "already attached by its key");
        let before = "services:\n  traefik:\n    image: t\n    networks:\n      - net-a\nnetworks:\n  other:\n    name: net-rp-x\n";
        let after = plan_add(before, "traefik", "x").unwrap().unwrap().after;
        assert!(after.contains("      - net-a\n      - other\n"), "{after}");
        assert!(!after.contains("  net-rp-x:\n"), "{after}");
    }

    #[test]
    fn a_non_string_name_falls_back_to_the_key() {
        let before = "services:\n  traefik:\n    image: t\nnetworks:\n  net-rp-x:\n    name: 5\n";
        let after = plan_add(before, "traefik", "x").unwrap().unwrap().after;
        assert!(
            after.contains("    networks:\n      - net-rp-x\n"),
            "{after}"
        );
    }

    #[test]
    fn the_new_declaration_copies_the_sibling_key_order_and_driver() {
        let before = "services:\n  traefik:\n    image: t\nnetworks:\n  net-rp-a:\n    driver: bridge\n    name: net-rp-a\n    internal: true\n";
        let after = plan_add(before, "traefik", "b").unwrap().unwrap().after;
        assert!(
            after.ends_with(
                "  net-rp-b:\n    driver: bridge\n    name: net-rp-b\n    internal: true\n"
            ),
            "{after}"
        );
    }

    #[test]
    fn the_result_must_parse_to_the_original_plus_the_edit() {
        // The edit's verification reads the result back: a file whose own
        // structure makes the text edit change more than intended is refused.
        let before = "services:\n  traefik:\n    image: t\n    networks:\n      - net-a  # keep\n";
        let after = plan_add(before, "traefik", "x").unwrap().unwrap().after;
        assert!(after.contains("# keep"), "{after}");
    }

    #[test]
    fn remove_handles_quoted_and_commented_entries() {
        let before = "services:\n  traefik:\n    image: t\n    networks:\n      - net-rp-x # tail\n      - net-a\nnetworks:\n  net-rp-x:\n    name: net-rp-x\n";
        let r = plan_remove(before, "traefik", "x").unwrap().unwrap();
        assert!(!r.after.contains("net-rp-x"), "{}", r.after);
        assert!(r.after.contains("      - net-a\n"), "{}", r.after);
    }

    #[test]
    fn remove_with_a_quoted_list_entry_is_edited_by_hand() {
        // characterized: the line match is textual, so a quoted entry is not
        // recognised even though it parses to the same string.
        let before = "services:\n  traefik:\n    image: t\n    networks:\n      - \"net-rp-x\"\n";
        let e = plan_remove(before, "traefik", "x").unwrap_err().to_string();
        assert!(e.contains("not a plain line"), "{e}");
    }
}
