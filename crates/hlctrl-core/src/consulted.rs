//! What a tenant's content refusal says it consulted: the grant allowance the
//! server resolved for the call, by shape only.
//!
//! A tenant (a grant token) refused by the compose check (`bind_denied`) or
//! the compose standards (`denied`, rule `standards`) is told which
//! allowance entries the call carried for the project, as
//! [`Consulted`]: per entry, how many services it applies to (or every
//! service) and, per field it sets, how many values it holds. Never a value
//! and never a service name: the caller may not see what another rule or the
//! server's `shared` set names. An entry carries no rule id
//! (`hlctrl_priv::proto::role::AllowanceEntry`), so entries are numbered in
//! the order the server resolved them. When the owner put the project in
//! trusted mode (`server.yaml` `trusted_projects`), it says so, with the
//! mode's end when there is one (`trusted`, `trusted_until`).
//!
//! [`annotate`] adds it to the error as `data.allowance` and to the message,
//! with the documented fix of every violation nothing lifts (`lift: floor`)
//! and a note on any violation the allowance lists yet refused (`lift:
//! listed`). An admin is never annotated: the admin is admitted or warned,
//! not refused by these checks.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::HlError;
use crate::caller::{CallerRole, TenantAllowance};
use crate::hints::{Refusal, hint};
use hlctrl_priv::proto::error::ErrorKind;
use hlctrl_priv::proto::role::AllowanceFields;

/// The key of the summary in a refusal's `data`.
pub const DATA_KEY: &str = "allowance";

/// The allowance a tenant's call carried for one project, by shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Consulted {
    pub node: String,
    pub project: String,
    /// Each entry, in the order the server resolved them.
    pub entries: Vec<EntryShape>,
    /// The project's trusted mode is on for the call (the owner's
    /// `server.yaml` `trusted_projects`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub trusted: bool,
    /// When that mode ends (RFC 3339); absent when it is off or has no end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_until: Option<String>,
    /// [`Consulted::text`].
    pub text: String,
}

/// One allowance entry, by shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EntryShape {
    /// How many services it applies to; `None`: every service.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<usize>,
    /// Each field it sets, with how many values it holds (1 for a flag).
    pub fields: BTreeMap<String, usize>,
}

impl EntryShape {
    fn of(services: usize, fields: &AllowanceFields) -> Self {
        Self {
            services: (services > 0).then_some(services),
            fields: field_counts(fields),
        }
    }
}

/// The fields `f` sets, each with its count: a list's length, 1 for a set
/// flag. Read from the fields' own serialized form, which omits every field
/// left empty, so a new field is counted without a change here.
fn field_counts(f: &AllowanceFields) -> BTreeMap<String, usize> {
    let Ok(Value::Object(map)) = serde_json::to_value(f) else {
        return BTreeMap::new();
    };
    map.into_iter()
        .filter_map(|(k, v)| {
            let n = match v {
                Value::Array(a) => a.len(),
                Value::Bool(true) => 1,
                Value::Bool(false) | Value::Null => return None,
                _ => 1,
            };
            (n > 0).then_some((k, n))
        })
        .collect()
}

impl Consulted {
    /// What `allowance` holds for `project` on `node`.
    pub fn of(allowance: &TenantAllowance, node: &str, project: &str) -> Self {
        let entries: Vec<EntryShape> = allowance
            .allowance()
            .entries
            .iter()
            .filter(|e| !e.fields.is_empty())
            .map(|e| EntryShape::of(e.services.len(), &e.fields))
            .collect();
        let trusted = allowance.allowance().trusted;
        let trusted_until = allowance.trusted_end().map(str::to_string);
        let mut text = text(&entries, node, project);
        if trusted {
            text.push_str("; trusted mode: on");
            if let Some(until) = &trusted_until {
                text.push_str(&format!(" until {until}"));
            }
        }
        Self {
            node: node.to_string(),
            project: project.to_string(),
            entries,
            trusted,
            trusted_until,
            text,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// `allowance: empty (no rule with a compose allowance covers
/// <node>/<project>)`, or `allowance: 2 entries; entry 1 (every service):
/// binds=1, devices=9; entry 2 (1 service): networks=1`. [`Consulted::of`]
/// adds `; trusted mode: on` (and ` until <time>`) when the call carries the
/// project's trusted mode.
fn text(entries: &[EntryShape], node: &str, project: &str) -> String {
    if entries.is_empty() {
        return format!(
            "allowance: empty (no rule with a compose allowance covers {node}/{project})"
        );
    }
    let mut out = format!(
        "allowance: {} entr{}",
        entries.len(),
        if entries.len() == 1 { "y" } else { "ies" }
    );
    for (i, e) in entries.iter().enumerate() {
        let applies = match e.services {
            None => "every service".to_string(),
            Some(1) => "1 service".to_string(),
            Some(n) => format!("{n} services"),
        };
        let fields: Vec<String> = e.fields.iter().map(|(k, n)| format!("{k}={n}")).collect();
        out.push_str(&format!(
            "; entry {} ({applies}): {}",
            i + 1,
            fields.join(", ")
        ));
    }
    out
}

/// Whether `e` is a refusal by the compose content checks: `bind_denied`, or
/// `denied` with rule `standards`.
pub fn is_content_refusal(e: &HlError) -> bool {
    match e {
        HlError::Helper { error, .. } => error.kind == ErrorKind::BindDenied,
        HlError::Denied { data, .. } => {
            data.get("rule").and_then(Value::as_str) == Some(crate::standards::REFUSAL_RULE)
        }
        _ => false,
    }
}

/// Add to `e`, a tenant's content refusal on `node`'s `project`, what the
/// call consulted ([`Consulted`], as `data.allowance`) and, in its message,
/// that summary, the fix of each rule nothing lifts and a note on a listed
/// item. Anything else (an admin's error, another kind, one already
/// annotated) is left as it is.
pub fn annotate(e: &mut HlError, caller: &CallerRole, node: &str, project: &str) {
    let CallerRole::Tenant(allowance) = caller else {
        return;
    };
    if !is_content_refusal(e) {
        return;
    }
    let consulted = Consulted::of(allowance, node, project);
    let value = serde_json::to_value(&consulted).unwrap_or(Value::Null);
    match e {
        HlError::Helper { error, .. } => {
            if error.data.contains_key(DATA_KEY) {
                return;
            }
            let tail = violations_tail(error.data.get("violations"));
            error.data.insert(DATA_KEY.into(), value);
            error.message = format!("{}. {}{tail}", error.message, consulted.text);
        }
        HlError::Denied { message, data } => {
            if data.contains_key(DATA_KEY) {
                return;
            }
            data.insert(DATA_KEY.into(), value);
            *message = format!("{message}. {}", consulted.text);
        }
        _ => {}
    }
}

/// [`annotate`], on an error a call returns.
pub fn annotated<T>(
    r: crate::error::Result<T>,
    caller: &CallerRole,
    node: &str,
    project: &str,
) -> crate::error::Result<T> {
    r.map_err(|mut e| {
        annotate(&mut e, caller, node, project);
        e
    })
}

/// The message tail of a `bind_denied`'s violations: the documented fix of
/// each distinct rule that is a `floor:*` rule or that a violation marked
/// `lift: floor` names (`<rule> (no grant or baseline lifts it): <fix>` for
/// the latter, `<rule>: <fix>` for the rest), then a note when one is
/// marked `listed`.
fn violations_tail(violations: Option<&Value>) -> String {
    let all = violations.and_then(Value::as_array).into_iter().flatten();
    // Each rule once, in order, and whether a violation of it is a floor.
    let mut fixes: Vec<(&str, bool)> = Vec::new();
    let mut listed = false;
    for v in all {
        let lift = v.get("lift").and_then(Value::as_str);
        listed |= lift == Some("listed");
        let Some(rule) = v.get("rule").and_then(Value::as_str) else {
            continue;
        };
        let floor = lift == Some("floor");
        // A `floor:*` id: the bind floors and the fixed rules spelled so
        // (`floor:secret_dir`, `floor:foreign_secret`, ...).
        if !floor && !rule.starts_with("floor:") {
            continue;
        }
        match fixes.iter_mut().find(|(r, _)| *r == rule) {
            Some((_, f)) => *f |= floor,
            None => fixes.push((rule, floor)),
        }
    }
    let mut out = String::new();
    for (rule, floor) in fixes {
        if let Some(h) = hint(Refusal::BindDenied, rule) {
            // The hint is one sentence; this tail joins sentences itself.
            let fix = h.text.strip_suffix('.').unwrap_or(h.text);
            let unliftable = if floor {
                " (no grant or baseline lifts it)"
            } else {
                ""
            };
            out.push_str(&format!(". {rule}{unliftable}: {fix}"));
        }
    }
    if listed {
        out.push_str(&format!(". {LISTED_NOTE}"));
    }
    out
}

/// The refusal reason of an error envelope ([`crate::error::envelope`]) that
/// is a content refusal: `bind_denied: <rule>, ...` (each violation's rule
/// once, in order), `denied: standards:<rule>, ...` (each finding's rule
/// once) or `scrub_unavailable: <cause>` (Loki lines the node could not
/// scrub, so none were returned; `<cause>` is the underlying rule, kind or
/// error);
/// `None` for any other answer. What an audit row of the refused call
/// records.
pub fn refusal_reason(body: &Value) -> Option<String> {
    let data = body.get("data").and_then(Value::as_object);
    let (label, rules): (&str, Vec<String>) = match (
        body.get("error").and_then(Value::as_str),
        body.get("kind").and_then(Value::as_str),
    ) {
        (Some("helper"), Some("bind_denied")) => {
            let mut rules: Vec<String> = Vec::new();
            for v in data
                .and_then(|d| d.get("violations"))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(r) = v.get("rule").and_then(Value::as_str)
                    && !rules.iter().any(|x| x == r)
                {
                    rules.push(r.to_string());
                }
            }
            ("bind_denied", rules)
        }
        (Some("denied"), _)
            if body.get("rule").and_then(Value::as_str) == Some(crate::standards::REFUSAL_RULE) =>
        {
            let rules = data
                .map(crate::standards::refusal_rules)
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.id().to_string())
                .collect();
            ("denied", rules)
        }
        // Lines the node could not scrub, so none are returned: the cause's
        // rule when it names one (`tenant_scope`), else its kind or error
        // (`unreachable`, `limit_exceeded`, `denied`).
        (Some("scrub_unavailable"), _) => {
            let cause = body.get("cause");
            let field = |name: &str| {
                cause
                    .and_then(|c| c.get(name))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            };
            let why = field("rule")
                .or_else(|| field("kind"))
                .or_else(|| field("error"));
            ("scrub_unavailable", why.into_iter().collect())
        }
        _ => return None,
    };
    Some(if rules.is_empty() {
        label.to_string()
    } else {
        format!("{label}: {}", rules.join(", "))
    })
}

/// Said in the message of a refusal with a violation marked `listed`.
pub const LISTED_NOTE: &str = "A violation marked `lift: listed` names an item an allowance \
     entry of this call lists under the field that would admit it (possibly for another \
     service), yet it was refused: report it to the owner as a mismatch";

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_priv::proto::role::{
        AbsPath, Allowance, AllowanceEntry, BindGrant, DeviceName, Mode, NetworkName,
    };
    use hlctrl_priv::proto::types::ServiceName;
    use serde_json::json;

    fn allowance() -> TenantAllowance {
        let devices = (0..9)
            .map(|i| DeviceName::parse(&format!("/dev/video{i}")).unwrap())
            .collect();
        TenantAllowance::new(Allowance {
            entries: vec![
                AllowanceEntry::all(AllowanceFields {
                    binds: vec![BindGrant {
                        source: AbsPath::parse("/srv/secret-place").unwrap(),
                        mode: Mode::Ro,
                    }],
                    devices,
                    gpu: true,
                    ..AllowanceFields::default()
                }),
                AllowanceEntry::services(
                    vec![ServiceName::parse("web").unwrap()],
                    AllowanceFields {
                        networks: vec![NetworkName::parse("net-hidden").unwrap()],
                        ..AllowanceFields::default()
                    },
                ),
            ],
            exec_privileged: false,
            trusted: false,
        })
    }

    /// The trusted mode is named in the summary, with its end when the
    /// server knows one; off, nothing is said.
    #[test]
    fn the_summary_names_the_trusted_mode() {
        let on = |until: Option<&str>| {
            TenantAllowance::new(Allowance {
                trusted: true,
                ..Allowance::default()
            })
            .trusted_until(until.map(str::to_string))
        };
        let c = Consulted::of(&on(None), "box4", "app");
        assert_eq!(
            c.text,
            "allowance: empty (no rule with a compose allowance covers box4/app); \
             trusted mode: on"
        );
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["trusted"], true);
        assert!(v.get("trusted_until").is_none());
        let c = Consulted::of(&on(Some("2026-12-01T00:00:00Z")), "box4", "app");
        assert!(
            c.text
                .ends_with("; trusted mode: on until 2026-12-01T00:00:00Z"),
            "{}",
            c.text
        );
        assert_eq!(
            serde_json::to_value(&c).unwrap()["trusted_until"],
            "2026-12-01T00:00:00Z"
        );
        // An end without the flag is never shown.
        let off = TenantAllowance::none().trusted_until(Some("2026-12-01T00:00:00Z".into()));
        let c = Consulted::of(&off, "box4", "app");
        assert!(!c.text.contains("trusted"), "{}", c.text);
        let v = serde_json::to_value(&c).unwrap();
        assert!(v.get("trusted").is_none() && v.get("trusted_until").is_none());
    }

    /// Field names and counts, never a value or a service name.
    #[test]
    fn the_summary_carries_counts_and_field_names_only() {
        let c = Consulted::of(&allowance(), "box4", "app");
        assert_eq!(
            c.text,
            "allowance: 2 entries; entry 1 (every service): binds=1, devices=9, gpu=1; \
             entry 2 (1 service): networks=1"
        );
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(
            v["entries"][0]["fields"],
            json!({"binds": 1, "devices": 9, "gpu": 1})
        );
        assert_eq!(v["entries"][1]["services"], 1);
        assert!(v["entries"][0].get("services").is_none());
        let all = v.to_string();
        for secret in ["secret-place", "video", "net-hidden", "web"] {
            assert!(!all.contains(secret), "{secret} leaked: {all}");
        }
    }

    #[test]
    fn an_empty_allowance_says_no_rule_covers_the_project() {
        let c = Consulted::of(&TenantAllowance::none(), "box4", "app");
        assert!(c.is_empty());
        assert_eq!(
            c.text,
            "allowance: empty (no rule with a compose allowance covers box4/app)"
        );
    }

    fn bind_denied(violations: Value) -> HlError {
        HlError::Helper {
            node: "box4".into(),
            error: Box::new(
                hlctrl_priv::proto::HelperError::new(
                    ErrorKind::BindDenied,
                    "the compose check refuses: x",
                )
                .with("violations", violations),
            ),
        }
    }

    /// A tenant's `bind_denied` gains the summary in `data.allowance` and
    /// the message, the fix of a floor rule and the note on a listed item;
    /// an admin's is untouched; annotating twice adds nothing.
    #[test]
    fn a_tenant_bind_denied_is_annotated_and_an_admins_is_not() {
        let v = json!([
            {"kind": "bind", "path": "/p", "rule": "floor:foreign_secret", "lift": "floor"},
            {"kind": "bind", "path": "/q", "rule": "not_allowed", "lift": "allowance:binds"},
            {"kind": "bind", "path": "/r", "rule": "floor:secret_dir", "lift": "listed"},
        ]);
        let mut admin = bind_denied(v.clone());
        annotate(&mut admin, &CallerRole::Admin, "box4", "app");
        assert_eq!(admin.to_string(), bind_denied(v.clone()).to_string());

        let tenant = CallerRole::Tenant(TenantAllowance::none());
        let mut e = bind_denied(v);
        annotate(&mut e, &tenant, "box4", "app");
        let once = e.to_string();
        annotate(&mut e, &tenant, "box4", "app");
        assert_eq!(e.to_string(), once);
        let HlError::Helper { error, .. } = &e else {
            panic!("{e:?}")
        };
        assert_eq!(
            error.data[DATA_KEY]["text"],
            "allowance: empty (no rule with a compose allowance covers box4/app)"
        );
        assert!(
            error.message.contains("allowance: empty"),
            "{}",
            error.message
        );
        let fix = hint(Refusal::BindDenied, "floor:foreign_secret")
            .unwrap()
            .text
            .trim_end_matches('.');
        assert!(
            error.message.contains(&format!(
                "floor:foreign_secret (no grant or baseline lifts it): {fix}"
            )),
            "{}",
            error.message
        );
        assert!(error.message.contains(LISTED_NOTE), "{}", error.message);
        // A `floor:*` rule a grant field could lift gets its fix, unlabelled.
        let secret = hint(Refusal::BindDenied, "floor:secret_dir")
            .unwrap()
            .text
            .trim_end_matches('.');
        assert!(
            error
                .message
                .contains(&format!("floor:secret_dir: {secret}")),
            "{}",
            error.message
        );
        assert!(
            !error
                .message
                .contains(hint(Refusal::BindDenied, "not_allowed").unwrap().text),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_tenant_standards_refusal_is_annotated_without_a_lift() {
        let mut data = crate::error::ErrorData::new();
        data.insert("rule".into(), crate::standards::REFUSAL_RULE.into());
        let mut e = HlError::Denied {
            message: "breaks the standards".into(),
            data,
        };
        annotate(&mut e, &CallerRole::Tenant(allowance()), "box4", "app");
        let body = crate::error::envelope(&e);
        assert_eq!(
            body["data"][DATA_KEY]["entries"].as_array().unwrap().len(),
            2
        );
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("allowance: 2 entries")
        );
        // Any other denial is left alone.
        let mut other = HlError::denied_by("secret_dir", "x");
        annotate(&mut other, &CallerRole::Tenant(allowance()), "box4", "app");
        assert!(
            crate::error::envelope(&other)
                .get("data")
                .unwrap()
                .get(DATA_KEY)
                .is_none()
        );
    }

    /// The audit reason of a content refusal names its kind and each rule
    /// once; any other answer has none.
    #[test]
    fn a_content_refusal_has_an_audit_reason() {
        let e = bind_denied(json!([
            {"kind": "bind", "path": "/p", "rule": "not_allowed"},
            {"kind": "bind", "path": "/q", "rule": "floor:foreign_secret"},
            {"kind": "bind", "path": "/r", "rule": "not_allowed"},
        ]));
        assert_eq!(
            refusal_reason(&crate::error::envelope(&e)).as_deref(),
            Some("bind_denied: not_allowed, floor:foreign_secret")
        );
        let mut data = crate::error::ErrorData::new();
        data.insert("rule".into(), crate::standards::REFUSAL_RULE.into());
        data.insert(
            "findings".into(),
            json!([{"rule": "standards:image_pin"}, {"rule": "standards:image_pin"}]),
        );
        let standards = HlError::Denied {
            message: "x".into(),
            data,
        };
        assert_eq!(
            refusal_reason(&crate::error::envelope(&standards)).as_deref(),
            Some("denied: standards:image_pin")
        );
        for other in [
            HlError::denied_by("secret_dir", "x"),
            HlError::not_found("x"),
        ] {
            assert_eq!(refusal_reason(&crate::error::envelope(&other)), None);
        }
        assert_eq!(refusal_reason(&json!({"ok": true})), None);
    }

    /// Loki lines the node could not scrub are a refusal of the answer: the
    /// reason names the cause's rule, else its error.
    #[test]
    fn an_unavailable_scrub_has_an_audit_reason() {
        let scrub = |source: HlError| HlError::ScrubUnavailable {
            node: "box1".into(),
            message: "m".into(),
            source: Box::new(source),
        };
        assert_eq!(
            refusal_reason(&crate::error::envelope(&scrub(HlError::denied_by(
                "tenant_scope",
                "x"
            ))))
            .as_deref(),
            Some("scrub_unavailable: tenant_scope")
        );
        assert_eq!(
            refusal_reason(&crate::error::envelope(&scrub(HlError::not_found("x")))).as_deref(),
            Some("scrub_unavailable: not_found")
        );
    }
}
