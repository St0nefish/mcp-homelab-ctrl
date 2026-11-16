//! Regression suite of `hlctrl_priv::yaml` over a corpus.
//!
//! - [`EDGE_CASES`]: inputs at the edges of the YAML grammar and of the
//!   layer's rules, each with the document value expected of a read as
//!   written ([`yaml::value`]) and with merge keys applied
//!   ([`yaml::value_merged`]), or `refused`. The rules behind them are the
//!   layer's module docs ("Behaviour").
//! - Every YAML file of the repository reads in both modes, except the
//!   fixtures of a parse refusal ([`NOT_YAML`]), which are refused in both.
//! - Every `yaml` fenced block of the repository's docs is read, or refused,
//!   alike in both modes (a fence may be a fragment).
//!
//! A value is compared through [`show`], a canonical text that keeps what
//! equality alone would not show: key order, and an integer apart from a
//! float (`f:1.0`).

#![allow(
    clippy::disallowed_methods,
    reason = "the corpus is read from the repository with plain paths"
)]

use std::path::{Path, PathBuf};

use hlctrl_priv::yaml::{self, Value};

/// Which read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// [`yaml::value`].
    AsWritten,
    /// [`yaml::value_merged`].
    Merged,
}

/// The merged read's expectation is the as-written one.
const SAME: &str = "=";

/// The canonical text of a value: `~` null, `true`, an integer as written in
/// decimal, `f:<shortest round trip>` a float, a string as Rust's `{:?}`,
/// `[a, b]` a sequence, `{k: v}` a mapping in its order.
fn show(v: &Value) -> String {
    match v {
        Value::Null => "~".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) if n.is_f64() => format!("f:{n}"),
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("{s:?}"),
        Value::Sequence(s) => format!("[{}]", s.iter().map(show).collect::<Vec<_>>().join(", ")),
        Value::Mapping(m) => format!(
            "{{{}}}",
            m.iter()
                .map(|(k, v)| format!("{}: {}", show(k), show(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// The outcome of reading `text` in `mode`: [`show`] of the value, or
/// `refused`.
fn outcome(text: &str, mode: Mode) -> String {
    let read = match mode {
        Mode::AsWritten => yaml::value(text),
        Mode::Merged => yaml::value_merged(text),
    };
    match read {
        Ok(v) => show(&v),
        Err(_) => "refused".into(),
    }
}

/// (input, as written, merged or [`SAME`]).
const EDGE_CASES: &[(&str, &str, &str)] = &[
    // empty and content-free documents
    ("", "~", SAME),
    ("\n", "~", SAME),
    ("   \n", "~", SAME),
    ("# only a comment\n", "~", SAME),
    ("---", "~", SAME),
    ("---\n", "~", SAME),
    ("--- # c\n", "~", SAME),
    // a lone document-end marker is an empty document
    ("...\n", "~", SAME),
    ("a: 1\n...\n", "{\"a\": 1}", SAME),
    ("~", "~", SAME),
    ("null", "~", SAME),
    // multi-document
    ("a: 1\n---\nb: 2\n", "refused", SAME),
    ("---\na: 1\n---\n", "refused", SAME),
    // BOM and line endings
    ("\u{feff}a: 1\n", "{\"a\": 1}", SAME),
    (
        "a: 1\r\nb: [x, y]\r\n",
        "{\"a\": 1, \"b\": [\"x\", \"y\"]}",
        SAME,
    ),
    ("a: 1\rb: 2\r", "{\"a\": 1, \"b\": 2}", SAME),
    // scalars
    (
        "a: 1\nb: -7\nc: +1\nd: 0x1F\ne: 0o17\nf: 0b101\ng: 1_000\nh: 0644\ni: -007\nj: 00\n",
        "{\"a\": 1, \"b\": -7, \"c\": 1, \"d\": 31, \"e\": 15, \"f\": 5, \"g\": \"1_000\", \"h\": \"0644\", \"i\": \"-007\", \"j\": \"00\"}",
        SAME,
    ),
    // a float literal past f64 (`1e400`) is .inf
    (
        "a: 1e3\nb: 1.5\nc: .5\nd: 1.\ne: -1.5e-7\nf: 1E3\ng: 6.8523015e+5\nh: 01.5\ni: 1e400\n",
        "{\"a\": f:1000.0, \"b\": f:1.5, \"c\": f:0.5, \"d\": f:1.0, \"e\": f:-1.5e-7, \"f\": f:1000.0, \"g\": f:685230.15, \"h\": f:1.5, \"i\": f:.inf}",
        SAME,
    ),
    (
        "a: .inf\nb: -.inf\nc: +.inf\nd: .nan\ne: .NaN\nf: .Inf\ng: .INF\nh: inf\ni: nan\n",
        "{\"a\": f:.inf, \"b\": f:-.inf, \"c\": f:.inf, \"d\": f:.nan, \"e\": f:.nan, \"f\": f:.inf, \"g\": f:.inf, \"h\": \"inf\", \"i\": \"nan\"}",
        SAME,
    ),
    (
        "a: true\nb: True\nc: TRUE\nd: false\ne: False\nf: FALSE\ng: tRUE\n",
        "{\"a\": true, \"b\": true, \"c\": true, \"d\": false, \"e\": false, \"f\": false, \"g\": \"tRUE\"}",
        SAME,
    ),
    (
        "a: yes\nb: no\nc: on\nd: off\ne: y\nf: n\ng: Yes\nh: ON\n",
        "{\"a\": \"yes\", \"b\": \"no\", \"c\": \"on\", \"d\": \"off\", \"e\": \"y\", \"f\": \"n\", \"g\": \"Yes\", \"h\": \"ON\"}",
        SAME,
    ),
    (
        "a: null\nb: Null\nc: NULL\nd: ~\ne:\nf: nULL\n",
        "{\"a\": ~, \"b\": ~, \"c\": ~, \"d\": ~, \"e\": ~, \"f\": \"nULL\"}",
        SAME,
    ),
    (
        "a: 1:30\nb: 190:20:30\nc: 2001-12-14t21:59:43.10-05:00\nd: 2024-01-02\n",
        "{\"a\": \"1:30\", \"b\": \"190:20:30\", \"c\": \"2001-12-14t21:59:43.10-05:00\", \"d\": \"2024-01-02\"}",
        SAME,
    ),
    (
        "a: '1'\nb: \"true\"\nc: 'null'\nd: \"~\"\ne: ''\nf: \"\"\n",
        "{\"a\": \"1\", \"b\": \"true\", \"c\": \"null\", \"d\": \"~\", \"e\": \"\", \"f\": \"\"}",
        SAME,
    ),
    (
        "a: 18446744073709551615\nb: -9223372036854775808\n",
        "{\"a\": 18446744073709551615, \"b\": -9223372036854775808}",
        SAME,
    ),
    ("a: 18446744073709551616\n", "refused", SAME),
    ("a: -9223372036854775809\n", "refused", SAME),
    ("a: 0x10000000000000000\n", "refused", SAME),
    ("a: 99999999999999999999999\n", "refused", SAME),
    (
        "a: 9223372036854775808\n",
        "{\"a\": 9223372036854775808}",
        SAME,
    ),
    // tags
    (
        "a: !foo 1\nb: !!str 1\nc: !!int 5\nd: !!float 1\ne: !!bool true\nf: !!null ~\n",
        "{\"a\": 1, \"b\": \"1\", \"c\": 5, \"d\": f:1.0, \"e\": true, \"f\": ~}",
        SAME,
    ),
    (
        "a: !reset []\nb: !override {x: 1}\nc: !!map {}\nd: !!seq []\n",
        "{\"a\": [], \"b\": {\"x\": 1}, \"c\": {}, \"d\": []}",
        SAME,
    ),
    ("a: !!binary aGVsbG8=\n", "{\"a\": \"aGVsbG8=\"}", SAME),
    // a `!!timestamp` node is refused
    ("a: !!timestamp 2001-12-14\n", "refused", SAME),
    ("!foo\na: 1\n", "{\"a\": 1}", SAME),
    // tags are dropped, so a tagged key and its untagged twin are a duplicate
    ("{!foo a: 1, a: 2}", "refused", SAME),
    ("a: ! x\n", "{\"a\": \"x\"}", SAME),
    ("a: !<tag:yaml.org,2002:str> 5\n", "{\"a\": \"5\"}", SAME),
    // a global tag is ignored: `1` is the integer
    (
        "%TAG !e! tag:example.com,2000:\n---\na: !e!x 1\n",
        "{\"a\": 1}",
        SAME,
    ),
    // typed keys
    // a non-integer scalar key is compared by its text
    ("{true: a, \"true\": b}", "refused", SAME),
    ("{1: a, \"1\": b}", "{1: \"a\", \"1\": \"b\"}", SAME),
    ("{~: a, \"null\": b}", "{~: \"a\", \"null\": \"b\"}", SAME),
    // a non-integer scalar key is compared by its text
    ("{1.0: a, \"1.0\": b}", "refused", SAME),
    ("{1: a, 1.0: b}", "{1: \"a\", f:1.0: \"b\"}", SAME),
    ("{0x1F: a, 31: b}", "refused", SAME),
    (
        "{0x1F: a, \"0x1F\": b}",
        "{31: \"a\", \"0x1F\": \"b\"}",
        SAME,
    ),
    ("{yes: a, true: b}", "{\"yes\": \"a\", true: \"b\"}", SAME),
    ("{yes: a, \"yes\": b}", "refused", SAME),
    ("{.nan: a, .nan: b}", "refused", SAME),
    ("{null: a, ~: b}", "refused", SAME),
    ("{\"\": a, ~: b}", "{\"\": \"a\", ~: \"b\"}", SAME),
    ("{1: a, 01: b}", "{1: \"a\", \"01\": \"b\"}", SAME),
    (
        "{1_000: a, \"1000\": b}",
        "{\"1_000\": \"a\", \"1000\": \"b\"}",
        SAME,
    ),
    (
        "? [a, b]\n: complex\n",
        "{[\"a\", \"b\"]: \"complex\"}",
        SAME,
    ),
    ("? {a: 1}\n: complex\n", "{{\"a\": 1}: \"complex\"}", SAME),
    ("{[1]: a, [1]: b}", "refused", SAME),
    (
        "1: one\ntrue: t\n2.5: f\n~: n\n'2': s\n",
        "{1: \"one\", true: \"t\", f:2.5: \"f\", ~: \"n\", \"2\": \"s\"}",
        SAME,
    ),
    // duplicates
    ("a: 1\na: 2\n", "refused", SAME),
    ("a:\n  b: 1\n  b: 2\n", "refused", SAME),
    ("l:\n  - x: 1\n    x: 2\n", "refused", SAME),
    // anchors, aliases and merge keys
    (
        "a: &x [1, 2]\nb: *x\n",
        "{\"a\": [1, 2], \"b\": [1, 2]}",
        SAME,
    ),
    (
        "a: &x\n  k: v\nb: *x\n",
        "{\"a\": {\"k\": \"v\"}, \"b\": {\"k\": \"v\"}}",
        SAME,
    ),
    ("a: *undefined\n", "refused", SAME),
    (
        "base: &b {x: 1, y: 1}\nm:\n  <<: *b\n  y: 2\n",
        "{\"base\": {\"x\": 1, \"y\": 1}, \"m\": {\"<<\": {\"x\": 1, \"y\": 1}, \"y\": 2}}",
        "{\"base\": {\"x\": 1, \"y\": 1}, \"m\": {\"y\": 2, \"x\": 1}}",
    ),
    (
        "base: &b {x: 1}\nm:\n  y: 2\n  <<: *b\n",
        "{\"base\": {\"x\": 1}, \"m\": {\"y\": 2, \"<<\": {\"x\": 1}}}",
        "{\"base\": {\"x\": 1}, \"m\": {\"y\": 2, \"x\": 1}}",
    ),
    (
        "b1: &b1 {x: 1, p: 1}\nb2: &b2 {x: 2, q: 2}\nm:\n  <<: [*b1, *b2]\n",
        "{\"b1\": {\"x\": 1, \"p\": 1}, \"b2\": {\"x\": 2, \"q\": 2}, \"m\": {\"<<\": [{\"x\": 1, \"p\": 1}, {\"x\": 2, \"q\": 2}]}}",
        "{\"b1\": {\"x\": 1, \"p\": 1}, \"b2\": {\"x\": 2, \"q\": 2}, \"m\": {\"x\": 1, \"p\": 1, \"q\": 2}}",
    ),
    (
        "b1: &b1 {x: 1}\nb2: &b2 {x: 2}\nm:\n  <<: [*b2, *b1]\n",
        "{\"b1\": {\"x\": 1}, \"b2\": {\"x\": 2}, \"m\": {\"<<\": [{\"x\": 2}, {\"x\": 1}]}}",
        "{\"b1\": {\"x\": 1}, \"b2\": {\"x\": 2}, \"m\": {\"x\": 2}}",
    ),
    ("<<: {a: 1}\n", "{\"<<\": {\"a\": 1}}", "{\"a\": 1}"),
    // two merge keys in one mapping both merge
    (
        "m:\n  <<: {a: 1}\n  <<: {b: 2}\n",
        "refused",
        "{\"m\": {\"a\": 1, \"b\": 2}}",
    ),
    ("m:\n  <<: 5\n", "{\"m\": {\"<<\": 5}}", "refused"),
    ("m:\n  <<: [1]\n", "{\"m\": {\"<<\": [1]}}", "refused"),
    ("m:\n  <<: x\n", "{\"m\": {\"<<\": \"x\"}}", "refused"),
    ("m:\n  <<: ~\n", "{\"m\": {\"<<\": ~}}", "refused"),
    ("m:\n  <<:\n", "{\"m\": {\"<<\": ~}}", "refused"),
    ("m:\n  <<: [~]\n", "{\"m\": {\"<<\": [~]}}", "refused"),
    (
        "m:\n  <<: [[{a: 1}]]\n",
        "{\"m\": {\"<<\": [[{\"a\": 1}]]}}",
        "refused",
    ),
    // only a plain `<<` is a merge key
    (
        "m:\n  '<<': {a: 1}\n",
        "{\"m\": {\"<<\": {\"a\": 1}}}",
        SAME,
    ),
    (
        "m:\n  \"<<\": {a: 1}\n",
        "{\"m\": {\"<<\": {\"a\": 1}}}",
        SAME,
    ),
    (
        "b: &b {x: {deep: 1}}\nm:\n  <<: *b\n  x: {other: 2}\n",
        "{\"b\": {\"x\": {\"deep\": 1}}, \"m\": {\"<<\": {\"x\": {\"deep\": 1}}, \"x\": {\"other\": 2}}}",
        "{\"b\": {\"x\": {\"deep\": 1}}, \"m\": {\"x\": {\"other\": 2}}}",
    ),
    // a merge inside a merged anchor is applied
    (
        "b: &b\n  <<: {inner: 1}\n  own: 2\nm:\n  <<: *b\n",
        "{\"b\": {\"<<\": {\"inner\": 1}, \"own\": 2}, \"m\": {\"<<\": {\"<<\": {\"inner\": 1}, \"own\": 2}}}",
        "{\"b\": {\"own\": 2, \"inner\": 1}, \"m\": {\"own\": 2, \"inner\": 1}}",
    ),
    // a merge inside a merged anchor is applied
    (
        "a: &a {x: 1}\nb: &b {<<: *a}\nc: {<<: *b}\n",
        "{\"a\": {\"x\": 1}, \"b\": {\"<<\": {\"x\": 1}}, \"c\": {\"<<\": {\"<<\": {\"x\": 1}}}}",
        "{\"a\": {\"x\": 1}, \"b\": {\"x\": 1}, \"c\": {\"x\": 1}}",
    ),
    // strings
    (
        "a: \"line one\\nline two\\n\"\nb: |\n  first\n  second\nc: |-\n  x\nd: >\n  folded\n  text\n\ne: |+\n  keep\n\n",
        "{\"a\": \"line one\\nline two\\n\", \"b\": \"first\\nsecond\\n\", \"c\": \"x\", \"d\": \"folded text\\n\", \"e\": \"keep\\n\\n\"}",
        SAME,
    ),
    ("a: |2\n    indented\n", "{\"a\": \"  indented\\n\"}", SAME),
    (
        "a: \"\\x01\\t\\u00e9\\U0001F600\\\\\"\n",
        "{\"a\": \"\\u{1}\\té😀\\\\\"}",
        SAME,
    ),
    (
        "a: 'it''s'\nb: \"say \\\"hi\\\"\"\n",
        "{\"a\": \"it's\", \"b\": \"say \\\"hi\\\"\"}",
        SAME,
    ),
    (
        "a: plain # comment\nb: \"q # not comment\"\n",
        "{\"a\": \"plain\", \"b\": \"q # not comment\"}",
        SAME,
    ),
    (
        "a: multi\n  line\n  plain\n",
        "{\"a\": \"multi line plain\"}",
        SAME,
    ),
    (
        "a: \"multi\n  line\n  quoted\"\n",
        "{\"a\": \"multi line quoted\"}",
        SAME,
    ),
    // a raw NEL, U+2028 or U+2029 is refused (compose reads a line break
    // there), in every scalar style and in a comment
    ("a: \"a\u{85}b\"\n", "refused", SAME),
    ("a: 'a\u{85}b'\n", "refused", SAME),
    ("a: a\u{85}b\n", "refused", SAME),
    ("a: \"a\u{2028}b\"\n", "refused", SAME),
    ("a: \" \u{2028}\"\n", "refused", SAME),
    ("a: \"a\u{2029}b\"\n", "refused", SAME),
    (
        "image: x # c\u{2028}env_file: /etc/shadow\n",
        "refused",
        SAME,
    ),
    // written as escapes they read as the characters
    (
        "a: \"a\\x85b\\u2028c\\u2029\"\n",
        "{\"a\": \"a\\u{85}b\\u{2028}c\\u{2029}\"}",
        SAME,
    ),
    ("a: \"a\tb\"\n", "{\"a\": \"a\\tb\"}", SAME),
    ("a: \"a\u{a0}b\"\n", "{\"a\": \"a\\u{a0}b\"}", SAME),
    ("a: \"a\u{1}b\"\n", "refused", SAME),
    ("a: a\u{1}b\n", "refused", SAME),
    ("a: a\u{7f}b\n", "refused", SAME),
    ("a: \"a\u{7f}b\"\n", "refused", SAME),
    // a byte order mark inside the document is refused
    ("a: \u{feff}x\n", "refused", SAME),
    ("a: ${X}.env\n", "{\"a\": \"${X}.env\"}", SAME),
    (
        "a: http://x/y?z=1#f\n",
        "{\"a\": \"http://x/y?z=1#f\"}",
        SAME,
    ),
    (
        "a: -x\nb: :x\nc: ?x\nd: x:y\n",
        "{\"a\": \"-x\", \"b\": \":x\", \"c\": \"?x\", \"d\": \"x:y\"}",
        SAME,
    ),
    // flow collections
    (
        "a: [1, [2, 3], {b: c}]\n",
        "{\"a\": [1, [2, 3], {\"b\": \"c\"}]}",
        SAME,
    ),
    (
        "a: {b: 1, c: [d, e]}\n",
        "{\"a\": {\"b\": 1, \"c\": [\"d\", \"e\"]}}",
        SAME,
    ),
    ("a: [a, b, ]\n", "{\"a\": [\"a\", \"b\"]}", SAME),
    ("a: {b, c}\n", "{\"a\": {\"b\": ~, \"c\": ~}}", SAME),
    ("a: [b: c]\n", "{\"a\": [{\"b\": \"c\"}]}", SAME),
    ("{a: 1, b: 2}", "{\"a\": 1, \"b\": 2}", SAME),
    ("[1, 2]", "[1, 2]", SAME),
    ("- a\n- b\n", "[\"a\", \"b\"]", SAME),
    ("just a string\n", "\"just a string\"", SAME),
    ("42\n", "42", SAME),
    // malformed
    ("a: [", "refused", SAME),
    ("a: {", "refused", SAME),
    // the library's parser reads nested empty-key mappings
    (": : :", "{~: {~: {~: ~}}}", SAME),
    ("a: b: c\n", "refused", SAME),
    ("a:\n\t- b\n", "refused", SAME),
    ("a: 'x\n", "refused", SAME),
    ("- a\nb: c\n", "refused", SAME),
    ("a: 1\n  b: 2\n", "refused", SAME),
];

#[test]
fn the_edge_cases_read_as_expected() {
    let mut wrong = Vec::new();
    for (text, as_written, merged) in EDGE_CASES {
        let merged = if *merged == SAME { as_written } else { merged };
        for (mode, want) in [(Mode::AsWritten, as_written), (Mode::Merged, merged)] {
            let got = outcome(text, mode);
            if got != *want {
                wrong.push(format!("{text:?} {mode:?}\n  want: {want}\n  got:  {got}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} unexpected outcomes:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// Whether the walk leaves out the entry `name` at `path` under the root:
/// build output, git's own directory, `node_modules`, and a directory that
/// holds its own `.git` entry (a nested checkout or a worktree such as
/// `.claude/worktrees/*`, whose files are another tree's). Other
/// dot-directories (`.gitea`) are walked.
fn skipped(path: &Path, name: &str) -> bool {
    name == "target"
        || name == ".git"
        || name == "node_modules"
        || (path.is_dir() && path.join(".git").symlink_metadata().is_ok())
}

/// Every file under `dir` (recursively, outside what [`skipped`] leaves
/// out) whose name `keep` accepts.
fn files(dir: &Path, keep: &dyn Fn(&str) -> bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if skipped(&path, &name) {
            continue;
        }
        if path.is_dir() {
            files(&path, keep, out);
        } else if keep(&name) {
            out.push(path);
        }
    }
}

#[test]
fn the_walk_leaves_out_nested_checkouts_but_not_dot_directories() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    // the root itself is a checkout (a `.git` file, as in a worktree)
    std::fs::write(r.join(".git"), "gitdir: elsewhere\n").unwrap();
    for dir in [
        ".gitea/workflows",
        ".claude/worktrees/w",
        "nested",
        "target",
        "a/node_modules",
    ] {
        std::fs::create_dir_all(r.join(dir)).unwrap();
    }
    std::fs::write(r.join(".claude/worktrees/w/.git"), "gitdir: x\n").unwrap();
    std::fs::create_dir(r.join("nested/.git")).unwrap();
    for file in [
        "top.yaml",
        ".gitea/workflows/ci.yml",
        ".claude/worktrees/w/x.yaml",
        "nested/y.yaml",
        "target/z.yaml",
        "a/node_modules/m.yaml",
        "a/kept.yml",
    ] {
        std::fs::write(r.join(file), "a: 1\n").unwrap();
    }
    let mut found = Vec::new();
    files(
        r,
        &|n| n.ends_with(".yaml") || n.ends_with(".yml"),
        &mut found,
    );
    let mut found: Vec<String> = found
        .iter()
        .map(|p| p.strip_prefix(r).unwrap().display().to_string())
        .collect();
    found.sort();
    assert_eq!(found, [".gitea/workflows/ci.yml", "a/kept.yml", "top.yaml"]);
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

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The repository's YAML files that are fixtures of a parse refusal: each is
/// refused in both modes.
const NOT_YAML: &[&str] = &[
    "crates/hlctrl-core/tests/fixtures/redact/refuse/bad-template.yaml",
    "crates/hlctrl-core/tests/fixtures/redact/refuse/duplicate.yaml",
    "crates/hlctrl-core/tests/fixtures/redact/refuse/malformed.yaml",
    "crates/hlctrl-core/tests/fixtures/redact/refuse/multi-doc.yaml",
    "crates/hlctrl-core/tests/fixtures/redact/refuse/reserved-char.yaml",
];

#[test]
fn every_yaml_file_of_the_repository_reads_unless_it_is_a_refusal_fixture() {
    let root = root();
    let mut paths = Vec::new();
    files(
        &root,
        &|n| n.ends_with(".yaml") || n.ends_with(".yml"),
        &mut paths,
    );
    paths.sort();
    assert!(
        paths.len() > 20,
        "the corpus should hold the repository's YAML files, found {}",
        paths.len()
    );
    let mut wrong = Vec::new();
    for path in &paths {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        let name = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        let refusal = NOT_YAML.contains(&name.as_str());
        for mode in [Mode::AsWritten, Mode::Merged] {
            let refused = outcome(&text, mode) == "refused";
            if refused != refusal {
                wrong.push(format!("{name} {mode:?}: refused = {refused}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn every_yaml_fence_of_the_docs_reads_alike_as_written_and_merged() {
    let root = root();
    let mut paths = Vec::new();
    files(&root, &|n| n.ends_with(".md"), &mut paths);
    paths.sort();
    let mut fences = 0usize;
    let mut wrong = Vec::new();
    for path in &paths {
        let Ok(md) = std::fs::read_to_string(path) else {
            continue;
        };
        let name = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        for (i, body) in yaml_fences(&md).into_iter().enumerate() {
            fences += 1;
            let refused = |mode| matches!(outcome(&body, mode).as_str(), "refused");
            if refused(Mode::AsWritten) != refused(Mode::Merged) {
                wrong.push(format!("{name} fence {i}"));
            }
        }
    }
    assert!(
        fences > 20,
        "the docs should hold yaml fences, found {fences}"
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
