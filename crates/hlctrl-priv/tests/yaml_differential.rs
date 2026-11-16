//! TEMPORARY differential test of `hlctrl_priv::yaml` against
//! `serde_yaml_ng`, the library it replaces (issue #347). It goes away with
//! `serde_yaml_ng`.
//!
//! Every text of a corpus (each YAML file in the repository, each `yaml`
//! fenced block of its docs, and an inline list of edge cases) is read with
//! both libraries into a document value, as written and with merge keys
//! applied, and the outcomes compared: both refuse, or both read the same
//! value (tags dropped from `serde_yaml_ng`'s value, since the new model has
//! none). A difference fails the test unless it is in [`ALLOWED`], with the
//! reason it is accepted.

#![allow(
    clippy::disallowed_methods,
    reason = "the corpus is read from the repository with plain paths"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use hlctrl_priv::yaml::{self, Mapping, Value};
use serde_yaml_ng as ng;

/// Which read is compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Mode {
    /// `yaml::value` against `serde_yaml_ng::from_str::<Value>`.
    AsWritten,
    /// `yaml::value_merged` against the same, then `Value::apply_merge`.
    Merged,
}

const BOTH: &[Mode] = &[Mode::AsWritten, Mode::Merged];
const MERGED: &[Mode] = &[Mode::Merged];

/// Known differences: (the modes it differs in, the input text or the corpus
/// file's path, why it is accepted). Each listed difference must still occur
/// (a stale entry fails the test too).
const ALLOWED: &[(&[Mode], &str, &str)] = &[
    (
        BOTH,
        "crates/hlctrl-core/tests/fixtures/redact/edge.yaml",
        "library: a `|` block that ends the file without a line break gains a \\n (serde_yaml_ng: none)",
    ),
    (
        BOTH,
        "...\n",
        "a lone document-end marker is an empty document (serde_yaml_ng: a syntax error)",
    ),
    (
        BOTH,
        ": : :",
        "library: a compact nested empty-key mapping parses (serde_yaml_ng: a syntax error)",
    ),
    (
        BOTH,
        "a: 1e3\nb: 1.5\nc: .5\nd: 1.\ne: -1.5e-7\nf: 1E3\ng: 6.8523015e+5\nh: 01.5\ni: 1e400\n",
        "a float literal past f64 (`1e400`) is .inf (serde_yaml_ng: the string)",
    ),
    (
        BOTH,
        "a: !!timestamp 2001-12-14\n",
        "a `!!timestamp` node is refused (serde_yaml_ng: its text)",
    ),
    (
        BOTH,
        "{!foo a: 1, a: 2}",
        "tags are dropped, so a tagged key and its untagged twin are a duplicate (serde_yaml_ng: two keys)",
    ),
    (
        BOTH,
        "%TAG !e! tag:example.com,2000:\n---\na: !e!x 1\n",
        "a global tag is ignored, so `1` is the integer (serde_yaml_ng: the string)",
    ),
    (
        BOTH,
        "{true: a, \"true\": b}",
        "library: a non-integer scalar key is compared by its text, so these are duplicates (stricter)",
    ),
    (
        BOTH,
        "{1.0: a, \"1.0\": b}",
        "library: a non-integer scalar key is compared by its text, so these are duplicates (stricter)",
    ),
    (
        BOTH,
        "a: \"a\u{85}b\"\n",
        "YAML 1.2: NEL is a character, kept (serde_yaml_ng, YAML 1.1: a line break folded to a space)",
    ),
    (
        BOTH,
        "a: 'a\u{85}b'\n",
        "YAML 1.2: NEL is a character, kept (serde_yaml_ng, YAML 1.1: a line break folded to a space)",
    ),
    (
        BOTH,
        "a: a\u{85}b\n",
        "YAML 1.2: NEL is a character, kept (serde_yaml_ng, YAML 1.1: a line break, then a syntax error)",
    ),
    (
        BOTH,
        "a: \" \u{2028}\"\n",
        "YAML 1.2: the space before U+2028 is kept (serde_yaml_ng: dropped)",
    ),
    (
        BOTH,
        "a: \u{feff}x\n",
        "library: a BOM inside the document is refused (serde_yaml_ng: part of the scalar)",
    ),
    (
        MERGED,
        "m:\n  <<: {a: 1}\n  <<: {b: 2}\n",
        "library: two merge keys in one mapping both merge (serde_yaml_ng: a duplicate key)",
    ),
    (
        MERGED,
        "m:\n  '<<': {a: 1}\n",
        "only a plain `<<` is a merge key, as in YAML and compose (serde_yaml_ng: a quoted one too)",
    ),
    (
        MERGED,
        "m:\n  \"<<\": {a: 1}\n",
        "only a plain `<<` is a merge key, as in YAML and compose (serde_yaml_ng: a quoted one too)",
    ),
    (
        MERGED,
        "b: &b\n  <<: {inner: 1}\n  own: 2\nm:\n  <<: *b\n",
        "a merge inside a merged anchor is applied (serde_yaml_ng's apply_merge left it as a `<<` key)",
    ),
    (
        MERGED,
        "a: &a {x: 1}\nb: &b {<<: *a}\nc: {<<: *b}\n",
        "a merge inside a merged anchor is applied (serde_yaml_ng's apply_merge left it as a `<<` key)",
    ),
];

fn from_ng(v: ng::Value) -> Value {
    match v {
        ng::Value::Null => Value::Null,
        ng::Value::Bool(b) => Value::Bool(b),
        ng::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Value::from(u)
            } else if let Some(i) = n.as_i64() {
                Value::from(i)
            } else {
                Value::from(n.as_f64().expect("a float"))
            }
        }
        ng::Value::String(s) => Value::String(s),
        ng::Value::Sequence(s) => Value::Sequence(s.into_iter().map(from_ng).collect()),
        ng::Value::Mapping(m) => {
            let mut out = Mapping::new();
            for (k, v) in m {
                out.insert(from_ng(k), from_ng(v));
            }
            Value::Mapping(out)
        }
        // The new model has no tagged node: compare the content.
        ng::Value::Tagged(t) => from_ng(t.value),
    }
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Read(Value),
    Refused(String),
}

fn old(text: &str, mode: Mode) -> Outcome {
    let parsed: Result<ng::Value, ng::Error> = ng::from_str(text);
    let parsed = match mode {
        Mode::AsWritten => parsed,
        Mode::Merged => parsed.and_then(|mut v| v.apply_merge().map(|()| v)),
    };
    match parsed {
        Ok(v) => Outcome::Read(from_ng(v)),
        Err(e) => Outcome::Refused(e.to_string()),
    }
}

fn new(text: &str, mode: Mode) -> Outcome {
    let parsed = match mode {
        Mode::AsWritten => yaml::value(text),
        Mode::Merged => yaml::value_merged(text),
    };
    match parsed {
        Ok(v) => Outcome::Read(v),
        Err(e) => Outcome::Refused(e.to_string()),
    }
}

/// Same outcome: equal values, or both refused (for any reason).
fn agree(a: &Outcome, b: &Outcome) -> bool {
    match (a, b) {
        (Outcome::Read(x), Outcome::Read(y)) => x == y,
        (Outcome::Refused(_), Outcome::Refused(_)) => true,
        _ => false,
    }
}

const EDGE_CASES: &[&str] = &[
    // empty and content-free documents
    "",
    "\n",
    "   \n",
    "# only a comment\n",
    "---",
    "---\n",
    "--- # c\n",
    "...\n",
    "a: 1\n...\n",
    "~",
    "null",
    // multi-document
    "a: 1\n---\nb: 2\n",
    "---\na: 1\n---\n",
    // BOM and line endings
    "\u{feff}a: 1\n",
    "a: 1\r\nb: [x, y]\r\n",
    "a: 1\rb: 2\r",
    // scalars
    "a: 1\nb: -7\nc: +1\nd: 0x1F\ne: 0o17\nf: 0b101\ng: 1_000\nh: 0644\ni: -007\nj: 00\n",
    "a: 1e3\nb: 1.5\nc: .5\nd: 1.\ne: -1.5e-7\nf: 1E3\ng: 6.8523015e+5\nh: 01.5\ni: 1e400\n",
    "a: .inf\nb: -.inf\nc: +.inf\nd: .nan\ne: .NaN\nf: .Inf\ng: .INF\nh: inf\ni: nan\n",
    "a: true\nb: True\nc: TRUE\nd: false\ne: False\nf: FALSE\ng: tRUE\n",
    "a: yes\nb: no\nc: on\nd: off\ne: y\nf: n\ng: Yes\nh: ON\n",
    "a: null\nb: Null\nc: NULL\nd: ~\ne:\nf: nULL\n",
    "a: 1:30\nb: 190:20:30\nc: 2001-12-14t21:59:43.10-05:00\nd: 2024-01-02\n",
    "a: '1'\nb: \"true\"\nc: 'null'\nd: \"~\"\ne: ''\nf: \"\"\n",
    "a: 18446744073709551615\nb: -9223372036854775808\n",
    "a: 18446744073709551616\n",
    "a: -9223372036854775809\n",
    "a: 0x10000000000000000\n",
    "a: 99999999999999999999999\n",
    "a: 9223372036854775808\n",
    // tags
    "a: !foo 1\nb: !!str 1\nc: !!int 5\nd: !!float 1\ne: !!bool true\nf: !!null ~\n",
    "a: !reset []\nb: !override {x: 1}\nc: !!map {}\nd: !!seq []\n",
    "a: !!binary aGVsbG8=\n",
    "a: !!timestamp 2001-12-14\n",
    "!foo\na: 1\n",
    "{!foo a: 1, a: 2}",
    "a: ! x\n",
    "a: !<tag:yaml.org,2002:str> 5\n",
    "%TAG !e! tag:example.com,2000:\n---\na: !e!x 1\n",
    // typed keys
    "{true: a, \"true\": b}",
    "{1: a, \"1\": b}",
    "{~: a, \"null\": b}",
    "{1.0: a, \"1.0\": b}",
    "{1: a, 1.0: b}",
    "{0x1F: a, 31: b}",
    "{0x1F: a, \"0x1F\": b}",
    "{yes: a, true: b}",
    "{yes: a, \"yes\": b}",
    "{.nan: a, .nan: b}",
    "{null: a, ~: b}",
    "{\"\": a, ~: b}",
    "{1: a, 01: b}",
    "{1_000: a, \"1000\": b}",
    "? [a, b]\n: complex\n",
    "? {a: 1}\n: complex\n",
    "{[1]: a, [1]: b}",
    "1: one\ntrue: t\n2.5: f\n~: n\n'2': s\n",
    // duplicates
    "a: 1\na: 2\n",
    "a:\n  b: 1\n  b: 2\n",
    "l:\n  - x: 1\n    x: 2\n",
    // anchors, aliases and merge keys
    "a: &x [1, 2]\nb: *x\n",
    "a: &x\n  k: v\nb: *x\n",
    "a: *undefined\n",
    "base: &b {x: 1, y: 1}\nm:\n  <<: *b\n  y: 2\n",
    "base: &b {x: 1}\nm:\n  y: 2\n  <<: *b\n",
    "b1: &b1 {x: 1, p: 1}\nb2: &b2 {x: 2, q: 2}\nm:\n  <<: [*b1, *b2]\n",
    "b1: &b1 {x: 1}\nb2: &b2 {x: 2}\nm:\n  <<: [*b2, *b1]\n",
    "<<: {a: 1}\n",
    "m:\n  <<: {a: 1}\n  <<: {b: 2}\n",
    "m:\n  <<: 5\n",
    "m:\n  <<: [1]\n",
    "m:\n  <<: x\n",
    "m:\n  <<: ~\n",
    "m:\n  <<:\n",
    "m:\n  <<: [~]\n",
    "m:\n  <<: [[{a: 1}]]\n",
    "m:\n  '<<': {a: 1}\n",
    "m:\n  \"<<\": {a: 1}\n",
    "b: &b {x: {deep: 1}}\nm:\n  <<: *b\n  x: {other: 2}\n",
    "b: &b\n  <<: {inner: 1}\n  own: 2\nm:\n  <<: *b\n",
    "a: &a {x: 1}\nb: &b {<<: *a}\nc: {<<: *b}\n",
    // strings
    "a: \"line one\\nline two\\n\"\nb: |\n  first\n  second\nc: |-\n  x\nd: >\n  folded\n  text\n\ne: |+\n  keep\n\n",
    "a: |2\n    indented\n",
    "a: \"\\x01\\t\\u00e9\\U0001F600\\\\\"\n",
    "a: 'it''s'\nb: \"say \\\"hi\\\"\"\n",
    "a: plain # comment\nb: \"q # not comment\"\n",
    "a: multi\n  line\n  plain\n",
    "a: \"multi\n  line\n  quoted\"\n",
    "a: \"a\u{85}b\"\n",
    "a: 'a\u{85}b'\n",
    "a: a\u{85}b\n",
    "a: \"a\u{2028}b\"\n",
    "a: \" \u{2028}\"\n",
    "a: \"a\u{2029}b\"\n",
    "a: \"a\tb\"\n",
    "a: \"a\u{a0}b\"\n",
    "a: \"a\u{1}b\"\n",
    "a: a\u{1}b\n",
    "a: a\u{7f}b\n",
    "a: \"a\u{7f}b\"\n",
    "a: \u{feff}x\n",
    "a: ${X}.env\n",
    "a: http://x/y?z=1#f\n",
    "a: -x\nb: :x\nc: ?x\nd: x:y\n",
    // flow collections
    "a: [1, [2, 3], {b: c}]\n",
    "a: {b: 1, c: [d, e]}\n",
    "a: [a, b, ]\n",
    "a: {b, c}\n",
    "a: [b: c]\n",
    "{a: 1, b: 2}",
    "[1, 2]",
    "- a\n- b\n",
    "just a string\n",
    "42\n",
    // malformed
    "a: [",
    "a: {",
    ": : :",
    "a: b: c\n",
    "a:\n\t- b\n",
    "a: 'x\n",
    "- a\nb: c\n",
    "a: 1\n  b: 2\n",
];

/// Every YAML file of the repository (by extension), outside build output.
fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == "target" || name == ".git" || name == "node_modules" {
            continue;
        }
        if path.is_dir() {
            yaml_files(&path, out);
        } else if name.ends_with(".yaml") || name.ends_with(".yml") {
            out.push(path);
        }
    }
}

/// Every Markdown file of the repository.
fn md_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == "target" || name == ".git" || name == "node_modules" {
            continue;
        }
        if path.is_dir() {
            md_files(&path, out);
        } else if name.ends_with(".md") {
            out.push(path);
        }
    }
}

/// The bodies of the ```yaml / ```yml fences of a Markdown text.
fn yaml_fences(md: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in md.lines() {
        let trimmed = line.trim_start();
        match &mut current {
            None => {
                if trimmed == "```yaml" || trimmed == "```yml" {
                    current = Some(String::new());
                }
            }
            Some(body) => {
                if trimmed.starts_with("```") {
                    out.push(std::mem::take(body));
                    current = None;
                } else {
                    body.push_str(line);
                    body.push('\n');
                }
            }
        }
    }
    out
}

fn corpus() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    yaml_files(&root, &mut files);
    files.sort();
    let mut out: Vec<(String, String)> = Vec::new();
    for path in &files {
        if let Ok(text) = std::fs::read_to_string(path) {
            out.push((
                path.strip_prefix(&root)
                    .unwrap_or(path)
                    .display()
                    .to_string(),
                text,
            ));
        }
    }
    let mut mds = Vec::new();
    md_files(&root, &mut mds);
    mds.sort();
    for path in &mds {
        if let Ok(md) = std::fs::read_to_string(path) {
            let name = path
                .strip_prefix(&root)
                .unwrap_or(path)
                .display()
                .to_string();
            for (i, body) in yaml_fences(&md).into_iter().enumerate() {
                out.push((format!("{name}#yaml{i}"), body));
            }
        }
    }
    assert!(
        out.len() > 20,
        "the corpus should hold the repository's YAML files, found {}",
        out.len()
    );
    for (i, text) in EDGE_CASES.iter().enumerate() {
        out.push((format!("edge#{i}"), (*text).to_string()));
    }
    out
}

#[test]
fn the_new_layer_reads_what_serde_yaml_ng_reads() {
    // (mode, key) -> reason, a key being an input text or a corpus name.
    let allowed: BTreeMap<(Mode, &str), &str> = ALLOWED
        .iter()
        .flat_map(|(modes, key, why)| modes.iter().map(move |m| ((*m, *key), *why)))
        .collect();
    let mut unexpected = Vec::new();
    let mut still_differ = BTreeSet::new();
    let mut agreed = 0usize;
    for (name, text) in corpus() {
        for mode in [Mode::AsWritten, Mode::Merged] {
            let (a, b) = (old(&text, mode), new(&text, mode));
            if agree(&a, &b) {
                agreed += 1;
                continue;
            }
            let listed = [name.as_str(), text.as_str()]
                .into_iter()
                .find(|key| allowed.contains_key(&(mode, *key)));
            if let Some(key) = listed {
                still_differ.insert((mode, key.to_string()));
                continue;
            }
            unexpected.push(format!(
                "{name} {mode:?}\n  text: {text:?}\n  serde_yaml_ng: {a:?}\n  yaml:          {b:?}"
            ));
        }
    }
    let stale: Vec<String> = allowed
        .keys()
        .filter(|(m, key)| !still_differ.contains(&(*m, (*key).to_string())))
        .map(|(m, key)| format!("{m:?} {key:?}"))
        .collect();
    assert!(
        unexpected.is_empty() && stale.is_empty(),
        "{agreed} agreed; {} unlisted differences:\n{}\n\nallowlist entries that no longer differ (or are not in the corpus):\n{}",
        unexpected.len(),
        unexpected.join("\n"),
        stale.join("\n")
    );
}
