//! The `gw_priority` an attachment to a network must carry
//! (`services.<svc>.networks.<net>.gw_priority`, Docker's endpoint
//! `GwPriority`, Engine 28 and newer): the one resolver
//! ([`expected_gw_priority`]) every check, the drift read and the usage
//! table ask.
//!
//! In order:
//!
//! 1. **Not checked:** an internal network, or a driver other than
//!    `bridge` (macvlan, ipvlan, host, none, overlay): no default route
//!    rides it the way an egress bridge's does.
//! 2. **Label:** the network carries the deployment's label
//!    (`standards.gw_priority_label`, e.g. `com.example.gw-priority:
//!    "-1"`), whose value is the expected integer. A value that is not one is
//!    [`GwPolicy::BadLabel`]: a finding on the network, never a skip.
//! 3. **Derived:** an unlabelled non-internal bridge network expects
//!    [`DERIVED_GW_PRIORITY`]; labelling it makes that explicit.
//!
//! The network's definition comes from the live docker network when it
//! exists, else from the compose file that declares it (this project's own
//! `networks:` block, or its owner project's).

use std::collections::BTreeMap;

use hlctrl_priv::proto::docker_ops::NetworkSpec;
use serde::Serialize;
use serde_json::Value;

/// The note of a [`GwRow`] whose network is not checked.
pub const NOT_CHECKED: &str = "not checked";

/// What an unlabelled non-internal bridge network expects.
pub const DERIVED_GW_PRIORITY: i64 = -1;

/// Where an expected value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GwSource {
    /// The network's label.
    Label,
    /// No label: a non-internal bridge network.
    Derived,
}

impl GwSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            GwSource::Label => "label",
            GwSource::Derived => "derived",
        }
    }
}

/// The `gw_priority` attachments to a network must carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GwPolicy {
    Expect {
        value: i64,
        source: GwSource,
    },
    /// The label is there but its value is not an integer.
    BadLabel {
        key: String,
        value: String,
    },
    /// An internal or non-bridge network: nothing is checked.
    Unchecked,
}

/// The `gw_priority` attachments to the network defined by `spec` must
/// carry, the label `label_key` (if any) read from it.
pub fn expected_gw_priority(label_key: Option<&str>, spec: &NetworkSpec) -> GwPolicy {
    let driver = spec.driver.as_deref().unwrap_or("bridge");
    if spec.internal == Some(true) || driver != "bridge" {
        return GwPolicy::Unchecked;
    }
    if let Some(key) = label_key
        && let Some(v) = spec.labels.get(key)
    {
        // A label value is configured text: surrounding whitespace is noise.
        return match v.trim().parse::<i64>() {
            Ok(value) => GwPolicy::Expect {
                value,
                source: GwSource::Label,
            },
            Err(_) => GwPolicy::BadLabel {
                key: key.to_string(),
                value: v.clone(),
            },
        };
    }
    GwPolicy::Expect {
        value: DERIVED_GW_PRIORITY,
        source: GwSource::Derived,
    }
}

/// A network's definition as a compose render declares it
/// (`networks.<key>`): its driver, `internal` and labels (a mapping or a
/// `k=v` list).
pub fn spec_from_render(def: &Value) -> NetworkSpec {
    let labels: BTreeMap<String, String> = match def.get("labels") {
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.as_str().map_or_else(|| v.to_string(), str::to_string),
                )
            })
            .collect(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(|l| match l.split_once('=') {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (l.to_string(), String::new()),
            })
            .collect(),
        _ => BTreeMap::new(),
    };
    let internal = match def.get("internal") {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) => Some(s.eq_ignore_ascii_case("true")),
        _ => None,
    };
    NetworkSpec {
        driver: def
            .get("driver")
            .and_then(Value::as_str)
            .map(str::to_string),
        internal,
        labels,
        ..NetworkSpec::default()
    }
}

/// One row of the per-node table `homelab_usage` serves: a live network
/// and what attachments to it must carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GwRow {
    pub network: String,
    pub driver: String,
    pub internal: bool,
    /// `None`: not checked (internal or not a bridge), or a bad label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<GwSource>,
    /// Why there is no expected value, when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The table row of network `name` defined by `spec`.
pub fn row(label_key: Option<&str>, name: &str, spec: &NetworkSpec) -> GwRow {
    let (expected, source, note) = match expected_gw_priority(label_key, spec) {
        GwPolicy::Expect { value, source } => (Some(value), Some(source), None),
        GwPolicy::BadLabel { key, value } => (
            None,
            None,
            Some(format!("label {key}={value:?} is not an integer")),
        ),
        GwPolicy::Unchecked => (None, None, Some(NOT_CHECKED.into())),
    };
    GwRow {
        network: name.to_string(),
        driver: spec.driver.clone().unwrap_or_else(|| "bridge".into()),
        internal: spec.internal == Some(true),
        expected,
        source,
        note,
    }
}

/// The table as markdown: one row per network, for the usage text.
pub fn table_markdown(node: &str, rows: &[GwRow]) -> String {
    let mut out = format!(
        "#### {node}\n\n| network | driver | internal | expected gw_priority | source |\n\
         |---|---|---|---|---|\n"
    );
    for r in rows {
        let expected = match (r.expected, &r.note) {
            (Some(v), _) => v.to_string(),
            (None, Some(n)) => n.clone(),
            (None, None) => String::new(),
        };
        out.push_str(&format!(
            "| `{}` | {} | {} | {} | {} |\n",
            r.network,
            r.driver,
            r.internal,
            expected,
            r.source.map_or("", GwSource::as_str)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: Option<&str> = Some("com.example.gw-priority");

    fn spec(driver: Option<&str>, internal: Option<bool>, label: Option<&str>) -> NetworkSpec {
        NetworkSpec {
            driver: driver.map(str::to_string),
            internal,
            labels: label
                .map(|v| [(KEY.unwrap().to_string(), v.to_string())].into())
                .unwrap_or_default(),
            ..NetworkSpec::default()
        }
    }

    #[test]
    fn the_label_then_the_derived_value_then_nothing() {
        assert_eq!(
            expected_gw_priority(KEY, &spec(Some("bridge"), Some(false), Some("-1"))),
            GwPolicy::Expect {
                value: -1,
                source: GwSource::Label
            }
        );
        assert_eq!(
            expected_gw_priority(KEY, &spec(None, None, Some(" 10 "))),
            GwPolicy::Expect {
                value: 10,
                source: GwSource::Label
            }
        );
        assert_eq!(
            expected_gw_priority(KEY, &spec(Some("bridge"), Some(false), None)),
            GwPolicy::Expect {
                value: -1,
                source: GwSource::Derived
            }
        );
        // Without a configured key every bridge is derived.
        assert_eq!(
            expected_gw_priority(None, &spec(None, None, Some("5"))),
            GwPolicy::Expect {
                value: -1,
                source: GwSource::Derived
            }
        );
        assert_eq!(
            expected_gw_priority(KEY, &spec(None, None, Some("low"))),
            GwPolicy::BadLabel {
                key: KEY.unwrap().into(),
                value: "low".into()
            }
        );
        for unchecked in [
            spec(Some("bridge"), Some(true), Some("-1")),
            spec(Some("macvlan"), None, None),
            spec(Some("ipvlan"), None, None),
            spec(Some("host"), None, None),
            spec(Some("none"), None, None),
            spec(Some("overlay"), None, None),
        ] {
            assert_eq!(expected_gw_priority(KEY, &unchecked), GwPolicy::Unchecked);
        }
    }

    #[test]
    fn a_render_declaration_reads_as_a_spec() {
        let s = spec_from_render(&json!({"name": "n", "internal": "true",
            "labels": ["com.example.gw-priority=-1"]}));
        assert_eq!(s.internal, Some(true));
        assert_eq!(s.labels[KEY.unwrap()], "-1");
        let s = spec_from_render(&json!({"driver": "macvlan",
            "labels": {"com.example.gw-priority": "-1"}}));
        assert_eq!(s.driver.as_deref(), Some("macvlan"));
        assert_eq!(s.labels[KEY.unwrap()], "-1");
    }

    #[test]
    fn the_table_rows_carry_value_and_source() {
        let rows = vec![
            row(
                KEY,
                "net-internet",
                &spec(Some("bridge"), Some(false), Some("-1")),
            ),
            row(KEY, "net-old", &spec(Some("bridge"), Some(false), None)),
            row(KEY, "net-web", &spec(Some("bridge"), Some(true), None)),
            row(
                KEY,
                "net-bad",
                &spec(Some("bridge"), Some(false), Some("x")),
            ),
        ];
        let md = table_markdown("charlie", &rows);
        assert!(
            md.contains("| `net-internet` | bridge | false | -1 | label |"),
            "{md}"
        );
        assert!(
            md.contains("| `net-old` | bridge | false | -1 | derived |"),
            "{md}"
        );
        assert!(
            md.contains("| `net-web` | bridge | true | not checked |  |"),
            "{md}"
        );
        assert!(md.contains("is not an integer"), "{md}");
    }
}
