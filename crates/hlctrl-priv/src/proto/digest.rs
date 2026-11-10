//! Per-op schema digests (§4.6).
//!
//! `proto-schema.json` at the crate root holds, for every op of
//! [`Method::ALL`](super::method::Method::ALL), the JSON Schema of its params
//! and of its result as each side decodes them; the `proto_schema_snapshot`
//! test (module `proto::schema`) keeps it equal to the types this build was
//! compiled from. The file is embedded here, and each op's `params` and
//! `result` schema is hashed separately: SHA-256 over its canonical JSON
//! (object keys sorted, no whitespace), as lowercase hex.
//!
//! The helper reports the digests of the ops it serves in `meta.hello`
//! ([`HelloResult::op_digests`](super::ops::HelloResult::op_digests)); a client
//! compares them with its own ([`skew`](super::version::skew)). Two builds
//! whose digests for an op are equal decode that op's params and result
//! identically, whatever their version numbers.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::method::Method;
use super::stream::Sha256Hex;

/// The protocol schema snapshot this build was compiled with.
const SNAPSHOT: &str = include_str!("../../proto-schema.json");

/// The digests of one op's params and result schemas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct OpDigest {
    /// SHA-256 hex of the canonical JSON of the params schema.
    pub params: String,
    /// SHA-256 hex of the canonical JSON of the result schema.
    pub result: String,
}

struct Catalogue {
    digests: BTreeMap<String, OpDigest>,
    /// Ops whose result schema refuses unknown members somewhere
    /// (`additionalProperties: false`).
    strict_results: Vec<String>,
}

fn catalogue() -> &'static Catalogue {
    static CATALOGUE: OnceLock<Catalogue> = OnceLock::new();
    CATALOGUE.get_or_init(|| {
        // The snapshot is a compiled-in constant whose shape a unit test
        // checks; an unparseable one yields no digests, which a client
        // reports as a helper without digests rather than a crash here.
        let doc: Value = serde_json::from_str(SNAPSHOT).unwrap_or(Value::Null);
        build(&doc)
    })
}

fn build(doc: &Value) -> Catalogue {
    let mut digests = BTreeMap::new();
    let mut strict_results = Vec::new();
    if let Some(ops) = doc.get("ops").and_then(Value::as_object) {
        for (name, op) in ops {
            let (Some(params), Some(result)) = (op.get("params"), op.get("result")) else {
                continue;
            };
            digests.insert(
                name.clone(),
                OpDigest {
                    params: digest_of(params),
                    result: digest_of(result),
                },
            );
            if rejects_unknown_members(result) {
                strict_results.push(name.clone());
            }
        }
    }
    strict_results.sort();
    Catalogue {
        digests,
        strict_results,
    }
}

/// Every op of the embedded snapshot, by wire name, with its digests.
pub fn op_digests() -> &'static BTreeMap<String, OpDigest> {
    &catalogue().digests
}

/// `m`'s digests in this build.
pub fn op_digest(m: Method) -> Option<&'static OpDigest> {
    op_digests().get(m.as_str())
}

/// Whether this build's decoder of `m`'s result refuses a member it does not
/// know, anywhere in the result. A result whose schema differs from the
/// helper's can then fail to decode even when the difference is additive.
pub fn result_is_strict(m: Method) -> bool {
    catalogue()
        .strict_results
        .binary_search_by(|n| n.as_str().cmp(m.as_str()))
        .is_ok()
}

/// SHA-256 hex of `v`'s canonical JSON.
pub fn digest_of(v: &Value) -> String {
    Sha256Hex::of(canonical_json(v).as_bytes()).to_string()
}

/// `v` as canonical JSON: compact, every object's keys in byte order.
pub fn canonical_json(v: &Value) -> String {
    let mut s = String::new();
    write_canonical(v, &mut s);
    s
}

/// `v` as compact JSON with every object's keys in byte order, whatever
/// order the map holds them in.
fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_canonical(v, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

fn rejects_unknown_members(schema: &Value) -> bool {
    match schema {
        Value::Object(map) => {
            map.get("additionalProperties") == Some(&Value::Bool(false))
                || map.values().any(rejects_unknown_members)
        }
        Value::Array(items) => items.iter().any(rejects_unknown_members),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_catalogue_op_has_a_digest() {
        let d = op_digests();
        assert_eq!(d.len(), Method::ALL.len());
        for m in Method::ALL {
            let o = op_digest(*m).unwrap_or_else(|| panic!("{m} has no digest"));
            assert_eq!(o.params.len(), 64, "{m}");
            assert_eq!(o.result.len(), 64, "{m}");
        }
    }

    #[test]
    fn digest_is_deterministic() {
        let v = json!({"type": "object", "properties": {"a": {"type": "string"}}});
        assert_eq!(digest_of(&v), digest_of(&v.clone()));
        assert_eq!(op_digests(), op_digests());
    }

    #[test]
    fn digest_ignores_key_order() {
        let mut a = serde_json::Map::new();
        a.insert("type".into(), json!("object"));
        a.insert("required".into(), json!(["x"]));
        a.insert("properties".into(), json!({"x": {"type": "string"}}));
        let mut b = serde_json::Map::new();
        b.insert("properties".into(), json!({"x": {"type": "string"}}));
        b.insert("required".into(), json!(["x"]));
        b.insert("type".into(), json!("object"));
        assert_eq!(digest_of(&Value::Object(a)), digest_of(&Value::Object(b)));
    }

    #[test]
    fn canonical_form_is_compact_and_sorted() {
        let mut s = String::new();
        write_canonical(&json!({"b": [1, {"d": null, "c": "x"}], "a": true}), &mut s);
        assert_eq!(s, r#"{"a":true,"b":[1,{"c":"x","d":null}]}"#);
    }

    #[test]
    fn adding_or_removing_a_param_changes_the_digest() {
        let base = json!({
            "type": "object", "additionalProperties": false,
            "properties": {"name": {"type": "string"}}, "required": ["name"]
        });
        let mut added = base.clone();
        added["properties"]["devs"] = json!({"type": "array", "items": {"type": "string"}});
        let mut removed = base.clone();
        removed["properties"] = json!({});
        removed["required"] = json!([]);
        assert_ne!(digest_of(&base), digest_of(&added));
        assert_ne!(digest_of(&base), digest_of(&removed));
        assert_ne!(digest_of(&added), digest_of(&removed));
    }

    #[test]
    fn params_and_result_are_digested_separately() {
        let doc = json!({"ops": {"a.get": {
            "params": {"type": "object"},
            "result": {"type": "object", "properties": {"x": {"additionalProperties": false}}}
        }, "b.get": {"params": {"type": "object"}, "result": {"type": "integer"}}}});
        let c = build(&doc);
        assert_eq!(c.digests["a.get"].params, c.digests["b.get"].params);
        assert_ne!(c.digests["a.get"].result, c.digests["b.get"].result);
        assert_eq!(c.strict_results, vec!["a.get".to_string()]);
    }

    /// Strictness is read from the result schema: `meta.policy_get`'s
    /// sections refuse unknown keys; `meta.hello`'s result does not.
    #[test]
    fn result_strictness_follows_the_schema() {
        assert!(result_is_strict(Method::MetaPolicyGet));
        assert!(!result_is_strict(Method::MetaHello));
    }
}
