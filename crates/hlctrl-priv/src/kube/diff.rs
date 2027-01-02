//! What changes between the live object and what an apply would leave, field
//! by field.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::proto::kube_write::{FieldChange, KUBE_FIELDS_MAX, KUBE_VALUE_MAX, canonical};

/// Metadata the API server writes, which every apply changes.
const SERVER: &[&str] = &[
    "creationTimestamp",
    "generation",
    "managedFields",
    "resourceVersion",
    "selfLink",
    "uid",
];
const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";

/// `v` without what the API server keeps of its own.
fn own(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("status");
    }
    if let Some(m) = v.get_mut("metadata").and_then(Value::as_object_mut) {
        for k in SERVER {
            m.remove(*k);
        }
        let emptied = m
            .get_mut("annotations")
            .and_then(Value::as_object_mut)
            .is_some_and(|a| {
                a.remove(LAST_APPLIED);
                a.is_empty()
            });
        if emptied {
            m.remove("annotations");
        }
    }
    v
}

/// The fields that differ, at most [`KUBE_FIELDS_MAX`], and how many more.
/// Each value goes through `scrub` before it is cut, so a cut cannot leave
/// half a secret.
pub fn fields(live: &Value, next: &Value, scrub: &dyn Fn(&mut String)) -> (Vec<FieldChange>, u32) {
    let mut out = Vec::new();
    walk("", Some(&own(live)), Some(&own(next)), &mut out);
    let more = out.len().saturating_sub(KUBE_FIELDS_MAX);
    out.truncate(KUBE_FIELDS_MAX);
    let values = out.iter_mut().flat_map(|c| [&mut c.before, &mut c.after]);
    for s in values.flatten() {
        scrub(s);
        *s = cut(s);
    }
    (out, u32::try_from(more).unwrap_or(u32::MAX))
}

fn cut(s: &str) -> String {
    match s.char_indices().nth(KUBE_VALUE_MAX) {
        Some((at, _)) => format!("{}…", &s[..at]),
        None => s.to_string(),
    }
}

/// The elements of a list by their `name`, when each has one of its own.
fn named(v: &[Value]) -> Option<BTreeMap<&str, &Value>> {
    let out: BTreeMap<&str, &Value> = v
        .iter()
        .map(|e| Some((e.get("name")?.as_str()?, e)))
        .collect::<Option<_>>()?;
    (out.len() == v.len()).then_some(out)
}

fn walk(path: &str, a: Option<&Value>, b: Option<&Value>, out: &mut Vec<FieldChange>) {
    if a == b {
        return;
    }
    match (a, b) {
        (Some(Value::Object(x)), Some(Value::Object(y))) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                walk(&p, x.get(k), y.get(k), out);
            }
        }
        (Some(Value::Array(x)), Some(Value::Array(y))) => match (named(x), named(y)) {
            (Some(x), Some(y)) => {
                let keys: std::collections::BTreeSet<&&str> = x.keys().chain(y.keys()).collect();
                for k in keys {
                    let p = format!("{path}[{k}]");
                    walk(&p, x.get(*k).copied(), y.get(*k).copied(), out);
                }
            }
            _ if x.len() == y.len() => {
                for (i, (x, y)) in x.iter().zip(y).enumerate() {
                    walk(&format!("{path}[{i}]"), Some(x), Some(y), out);
                }
            }
            _ => out.push(change(path, a, b)),
        },
        _ => out.push(change(path, a, b)),
    }
}

fn change(path: &str, a: Option<&Value>, b: Option<&Value>) -> FieldChange {
    FieldChange {
        path: path.to_string(),
        before: a.map(canonical),
        after: b.map(canonical),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_what_changes_is_listed() {
        let live = json!({
            "metadata": {"name": "a", "uid": "1", "resourceVersion": "5",
                "annotations": {LAST_APPLIED: "{}"}},
            "spec": {"replicas": 1, "x": [1, 2],
                "containers": [{"name": "a", "image": "a:1"}, {"name": "b"}]},
            "status": {"ready": 1}});
        let next = json!({
            "metadata": {"name": "a", "resourceVersion": "6"},
            "spec": {"replicas": 2, "x": [1, 2, 3],
                "containers": [{"name": "c"}, {"name": "a", "image": "a:2"}]}});
        let (got, more) = fields(&live, &next, &|_| ());
        let got: Vec<(&str, Option<&str>, Option<&str>)> = got
            .iter()
            .map(|c| (c.path.as_str(), c.before.as_deref(), c.after.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("spec.containers[a].image", Some("\"a:1\""), Some("\"a:2\"")),
                ("spec.containers[b]", Some("{\"name\":\"b\"}"), None),
                ("spec.containers[c]", None, Some("{\"name\":\"c\"}")),
                ("spec.replicas", Some("1"), Some("2")),
                ("spec.x", Some("[1,2]"), Some("[1,2,3]")),
            ]
        );
        assert_eq!(more, 0);
        assert_eq!(fields(&live, &live, &|_| ()), (vec![], 0));
    }

    #[test]
    fn a_long_change_is_cut_and_counted() {
        let many = |n: usize, v: &str| {
            let m: serde_json::Map<String, Value> =
                (0..n).map(|i| (format!("k{i:03}"), json!(v))).collect();
            json!({"data": m})
        };
        let long = "é".repeat(KUBE_VALUE_MAX * 2);
        let (got, more) = fields(&many(50, "x"), &many(50, &long), &|_| ());
        assert_eq!((got.len(), more), (KUBE_FIELDS_MAX, 10));
        assert!(got[0].after.as_ref().unwrap().chars().count() <= KUBE_VALUE_MAX + 1);
    }
}
