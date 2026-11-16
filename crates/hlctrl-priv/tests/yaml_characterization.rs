//! Characterization of how the YAML loaders of this crate read text, through
//! their public functions (issue #347). It pins today's behaviour before the
//! YAML library is replaced: a case marked `characterized:` is one where the
//! behaviour is not what the loader's docs would suggest. Messages are matched
//! by substring (`unknown field`, `missing field`, ...), never whole, and never
//! by a parser's line or column.

use hlctrl_priv::compose::extract::{RawRef, raw_refs};
use hlctrl_priv::compose::hlctrl::{self, Discover, Marker};
use hlctrl_priv::policy::load::{LoadError, parse_policy};
use hlctrl_priv::proto::docker_ops::HostPathKind;
use hlctrl_priv::proto::types::{RelPath, RootName};
use hlctrl_priv::yaml_guard::{KeyCheckError, check_duplicate_keys, find_anchor_or_alias};

// ---------------------------------------------------------------- policy

const BASE: &str = "version: 1\npeer_uid: 1000\n";

fn policy_ok(text: &str) -> hlctrl_priv::policy::Policy {
    match parse_policy(text) {
        Ok(p) => p,
        Err(e) => panic!("{text:?} should load: {e}"),
    }
}

/// The message of a refused policy text, after checking the error is a parse
/// error (not a retired key, an anchor or a policy-rule refusal).
fn policy_parse_err(text: &str) -> String {
    match parse_policy(text) {
        Err(LoadError::Parse { message }) => message,
        other => panic!("{text:?} should be a parse error, got {other:?}"),
    }
}

fn with_root(extra: &str) -> String {
    format!("{BASE}roots:\n  r:\n    path: /srv\n{extra}")
}

#[test]
fn policy_minimal_forms_load() {
    assert_eq!(policy_ok(BASE).peer_uid(), 1000);
    assert_eq!(policy_ok("{version: 1, peer_uid: 1000}").peer_uid(), 1000);
    assert_eq!(
        policy_ok("version: 1\r\npeer_uid: 1000\r\n").peer_uid(),
        1000
    );
    // An explicit document end marker is fine.
    assert_eq!(
        policy_ok("version: 1\npeer_uid: 1000\n...\n").peer_uid(),
        1000
    );
    // An empty collection written as a bare key is the default.
    policy_ok(&format!("{BASE}roots:\n"));
    policy_ok(&format!("{BASE}fs:\n  allow_paths:\n"));
    // A null optional section is the same as an absent one.
    policy_ok(&format!("{BASE}update: ~\n"));
}

#[test]
fn policy_empty_and_content_free_inputs_are_refused() {
    // characterized (serde-saphyr): an empty text is refused as an empty
    // document (it was read as an empty mapping missing its first field)
    assert!(policy_parse_err("").contains("empty YAML document"));
    assert!(policy_parse_err("# only a comment\n").contains("empty YAML document"));
    assert!(policy_parse_err("---").contains("empty YAML document"));
    assert!(policy_parse_err("---\n").contains("empty YAML document"));
    assert!(policy_parse_err("\n\n").contains("empty YAML document"));
    // a null document is a type error, not an empty one
    // characterized (serde-saphyr): worded `expected mapping`, not `invalid type`
    assert!(policy_parse_err("~").contains("expected mapping"));
    assert!(policy_parse_err("null").contains("expected mapping"));
    // so are other non-mapping roots
    assert!(policy_parse_err("[1]").contains("expected mapping"));
    assert!(policy_parse_err("just a string").contains("expected mapping"));
    // a syntax error before the first node is not an empty document
    assert!(!policy_parse_err("[").contains("empty YAML document"));
}

#[test]
fn policy_two_documents_are_refused() {
    // characterized (serde-saphyr): worded `multiple found`, not `more than
    // one document`
    let two = format!("{BASE}---\n{BASE}");
    assert!(policy_parse_err(&two).contains("multiple found"));
    // characterized: a trailing empty second document counts as a second one
    let trailing = format!("---\n{BASE}---\n");
    assert!(policy_parse_err(&trailing).contains("multiple found"));
}

#[test]
fn policy_byte_order_mark_is_refused() {
    // characterized: a leading BOM fails, although the typed loaders of
    // `raw_refs` and `.hlctrl.yaml` accept a BOM
    // characterized (serde-saphyr): the YAML library skips a leading BOM, so
    // the policy loader refuses it by an explicit check, naming it
    let text = format!("\u{feff}{BASE}");
    match parse_policy(&text) {
        Err(LoadError::Parse { message }) => {
            assert!(message.contains("byte order mark"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn policy_unknown_field_is_refused() {
    let m = policy_parse_err(&format!("{BASE}bogus: 1\n"));
    assert!(m.contains("unknown field"), "{m}");
    assert!(m.contains("bogus"), "{m}");
    // in a nested table as well
    let m = policy_parse_err(&format!("{BASE}fs:\n  nope: []\n"));
    assert!(m.contains("unknown field"), "{m}");
    let m = policy_parse_err(&with_root("    nope: 1\n"));
    assert!(m.contains("unknown field"), "{m}");
    // characterized: an unknown key under a retired parent that is not itself
    // retired stays a plain unknown field
    let m = policy_parse_err(&format!("{BASE}compose: {{other: 1}}\n"));
    assert!(m.contains("unknown field"), "{m}");
    let m = policy_parse_err(&format!("{BASE}compose: ~\n"));
    assert!(m.contains("unknown field"), "{m}");
}

#[test]
fn policy_retired_keys_are_named() {
    let key_of = |text: &str| match parse_policy(text) {
        Err(LoadError::RetiredKey { key, .. }) => key,
        other => panic!("{text:?} should be a retired key, got {other:?}"),
    };
    assert_eq!(key_of(&format!("{BASE}bind: {{}}\n")), "bind");
    assert_eq!(key_of(&format!("{BASE}bind:\n")), "bind");
    assert_eq!(
        key_of(&format!("{BASE}compose:\n  grants: {{}}\n")),
        "compose.grants"
    );
    assert_eq!(
        key_of(&format!("{BASE}compose: {{networks: []}}\n")),
        "compose.networks"
    );
    assert_eq!(
        key_of(&format!("{BASE}compose: {{pull_budget_secs: 1}}\n")),
        "compose.pull_budget_secs"
    );
    // The first retired key in the table's order wins over a later one.
    assert_eq!(
        key_of(&format!("{BASE}compose: {{grants: {{}}}}\nbind: 1\n")),
        "bind"
    );
    // A retired key is named although the file also has another unknown key,
    // and although the required fields are missing.
    assert_eq!(key_of(&format!("{BASE}bogus: 1\nbind: 1\n")), "bind");
    assert_eq!(key_of("bind: {}\n"), "bind");
    assert_eq!(key_of("bind: ~\n"), "bind");
    // characterized: a tag on an unrelated value does not stop the retired
    // key from being named
    assert_eq!(key_of("version: !x 1\nbind: {}\n"), "bind");
}

#[test]
fn policy_retired_key_is_only_a_top_level_dotted_path() {
    // characterized: a retired key reached through a merge key is not found
    // (the merge is not applied), so the file fails on its `<<`
    // characterized (serde-saphyr): refused as a merge key (`merge key not
    // allowed`), where it was an unknown field
    let m = policy_parse_err(&format!("{BASE}<<: {{bind: 1}}\n"));
    assert!(m.contains("merge key not allowed"), "{m}");
}

#[test]
fn policy_tags_on_values_are_ignored() {
    // characterized: a tag on a scalar is accepted and the value read as if
    // untagged, whatever the tag says
    assert_eq!(
        policy_ok("version: !foo 1\npeer_uid: 1000\n").peer_uid(),
        1000
    );
    assert_eq!(
        policy_ok("version: 1\npeer_uid: !!int 1000\n").peer_uid(),
        1000
    );
    // characterized (serde-saphyr): a core-schema tag types its node, so
    // `!!str 1000` is the string "1000", refused for the integer field (it
    // was read as the number)
    let m = policy_parse_err("version: 1\npeer_uid: !!str 1000\n");
    assert!(m.contains("invalid u32"), "{m}");
    policy_ok(&format!("{BASE}fs: !foo {{}}\n"));
}

#[test]
fn policy_merge_key_is_an_unknown_field() {
    // characterized: `<<` is not applied
    // characterized (serde-saphyr): the configuration profile refuses a merge
    // key as such (`merge key not allowed`), where it was an unknown field
    for text in [
        format!("{BASE}<<: {{fs: {{}}}}\n"),
        "version: 1\n<<: {peer_uid: 1000}\n".to_string(),
    ] {
        let m = policy_parse_err(&text);
        assert!(m.contains("merge key not allowed"), "{text:?}: {m}");
    }
}

#[test]
fn policy_anchors_and_aliases_are_refused_before_parsing() {
    let text = format!("{BASE}roots:\n  r: &a {{path: /s}}\n");
    match parse_policy(&text) {
        Err(LoadError::Anchor { at }) => {
            assert_eq!((at.line, at.column, at.mark), (4, 6, '&'));
        }
        other => panic!("{other:?}"),
    }
    // Refused even in a comment.
    assert!(matches!(
        parse_policy(&format!("{BASE}# the *arr stack\n")),
        Err(LoadError::Anchor { .. })
    ));
}

#[test]
fn policy_integer_spellings() {
    // Decimal, hex, octal (`0o`) and a leading plus are integers.
    assert_eq!(policy_ok("version: 1\npeer_uid: 0x3e8\n").peer_uid(), 1000);
    assert_eq!(policy_ok("version: 1\npeer_uid: 0o1750\n").peer_uid(), 1000);
    assert_eq!(policy_ok("version: 1\npeer_uid: +1000\n").peer_uid(), 1000);
    assert_eq!(
        policy_ok("version: 1\npeer_uid: 4294967295\n").peer_uid(),
        u32::MAX
    );
    // characterized: a leading-zero integer is refused (it is not read as
    // octal, nor as decimal)
    // characterized (serde-saphyr): worded `invalid u32` at its position,
    // where it was `invalid type` naming the field
    let m = policy_parse_err("version: 1\npeer_uid: 01000\n");
    assert!(m.contains("invalid u32"), "{m}");
    // characterized (serde-saphyr): a typed integer accepts an underscore
    // and a quoted spelling (both were type errors)
    assert_eq!(policy_ok("version: 1\npeer_uid: 1_000\n").peer_uid(), 1000);
    assert_eq!(
        policy_ok("version: 1\npeer_uid: \"1000\"\n").peer_uid(),
        1000
    );
    // a float and a negative number are not a u32
    // characterized (serde-saphyr): worded `invalid u32`, not `invalid type`
    assert!(policy_parse_err("version: 1\npeer_uid: 1000.0\n").contains("invalid u32"));
    assert!(policy_parse_err("version: 1\npeer_uid: -1\n").contains("invalid u32"));
    // past the range is a refusal too
    assert!(policy_parse_err("version: 1\npeer_uid: 4294967296\n").contains("u32"));
}

#[test]
fn policy_version_is_a_number_not_a_string() {
    assert_eq!(policy_ok(BASE).peer_uid(), 1000);
    // characterized (serde-saphyr): a quoted number is read into the typed
    // field (it was a type error naming `version`)
    assert_eq!(
        policy_ok("version: \"1\"\npeer_uid: 1000\n").peer_uid(),
        1000
    );
    // characterized (serde-saphyr): worded `invalid u32`, not `invalid type`
    assert!(policy_parse_err("version: 1.0\npeer_uid: 1000\n").contains("invalid u32"));
    // a wrong number is a policy-rule refusal, after a successful parse
    assert!(matches!(
        parse_policy("version: 2\npeer_uid: 1000\n"),
        Err(LoadError::Policy { .. })
    ));
}

#[test]
fn policy_booleans_are_only_true_and_false() {
    let projects = |v: &str| {
        let text = with_root(&format!("    projects: {v}\n"));
        match parse_policy(&text) {
            Ok(p) => Ok(p.root(&RootName::parse("r").unwrap()).unwrap().projects),
            Err(LoadError::Parse { message }) => Err(message),
            Err(e) => panic!("{v}: {e}"),
        }
    };
    assert_eq!(projects("true"), Ok(true));
    assert_eq!(projects("false"), Ok(false));
    // characterized: the capitalized spellings are booleans too
    assert_eq!(projects("True"), Ok(true));
    assert_eq!(projects("TRUE"), Ok(true));
    assert_eq!(projects("False"), Ok(false));
    // YAML 1.1 spellings, a number and a null are not
    // characterized (serde-saphyr): worded `invalid boolean`, not `invalid
    // type`
    for bad in ["yes", "on", "y", "no", "off", "1", "~"] {
        let m = projects(bad).expect_err(bad);
        assert!(m.contains("invalid boolean"), "{bad}: {m}");
    }
    // characterized (serde-saphyr): a quoted boolean is read into the typed
    // field (it was a type error)
    assert_eq!(projects("\"true\""), Ok(true));
}

#[test]
fn policy_string_fields_take_any_scalar_as_its_text() {
    // characterized: a number and a boolean for a String field are not
    // type errors: the scalar's own spelling is the string, and it is then
    // refused by the field's own rule (here: not an absolute path)
    for (value, spelled) in [("5", "5"), ("true", "true")] {
        let text = with_root("").replace("/srv", value);
        match parse_policy(&text) {
            Err(LoadError::Policy { source }) => {
                let m = source.to_string();
                assert!(m.contains("absolute"), "{value}: {m}");
                assert!(m.contains(spelled), "{value}: {m}");
            }
            other => panic!("{value}: {other:?}"),
        }
    }
    // characterized (serde-saphyr): a null (`~`, or an empty value) for a
    // String field is a parse error; it was the text `~` or the empty
    // string, refused by the field's rule
    for text in [
        with_root("").replace("/srv", "~"),
        format!("{BASE}roots:\n  r:\n    path:\n"),
    ] {
        let m = policy_parse_err(&text);
        assert!(m.contains("null is not allowed"), "{text:?}: {m}");
    }
    // the same for a plain string field
    match parse_policy(&format!("{BASE}snapshots:\n  pre_ttl: 5\n")) {
        Err(LoadError::Policy { .. }) => {}
        other => panic!("{other:?}"),
    }
    policy_ok(&format!("{BASE}snapshots:\n  pre_ttl: 1d\n"));
}

#[test]
fn policy_null_for_a_collection_or_table_is_the_default() {
    // characterized (serde-saphyr): an explicit `~` for a table or list is
    // its default, as a bare key is (`~` was a type error; the library gives
    // a bare key no other reading, so both are read through the schema's
    // `null_default`, keeping a bare key loading)
    for text in [
        format!("{BASE}roots: ~\n"),
        format!("{BASE}fs: ~\n"),
        format!("{BASE}fs:\n  allow_paths: ~\n"),
        format!("{BASE}fs:\n"),
    ] {
        policy_ok(&text);
    }
    // a null for a scalar field is still refused
    let m = policy_parse_err("version: ~\npeer_uid: 1000\n");
    assert!(m.contains("u32"), "{m}");
}

#[test]
fn policy_duplicate_keys_are_refused() {
    for text in [
        "version: 1\nversion: 1\npeer_uid: 1000\n".to_string(),
        format!("{BASE}roots:\n  r:\n    path: /srv\n  r:\n    path: /b\n"),
        format!("{BASE}fs:\n  allow_paths: []\n  allow_paths: []\n"),
    ] {
        let m = policy_parse_err(&text);
        assert!(m.contains("duplicate"), "{text:?}: {m}");
    }
}

#[test]
fn policy_a_root_name_must_be_a_valid_name() {
    // characterized: a number as a map key is read as the text "1" and then
    // refused by the name's own rule
    let m = policy_parse_err(&format!("{BASE}roots:\n  1:\n    path: /srv\n"));
    assert!(m.contains("invalid root name"), "{m}");
    // a sequence key is not a string
    // characterized (serde-saphyr): worded `expected string scalar`, not
    // `invalid type`
    let m = policy_parse_err(&format!("{BASE}roots:\n  ? [a]\n  : {{path: /s}}\n"));
    assert!(m.contains("expected string scalar"), "{m}");
}

#[test]
fn policy_malformed_yaml_is_a_parse_error() {
    let _ = policy_parse_err(&format!("{BASE}roots: ["));
    let _ = policy_parse_err("a: [");
}

// ------------------------------------------------------------ yaml_guard

fn dup_key(text: &str) -> String {
    match check_duplicate_keys(text) {
        Err(KeyCheckError::Duplicate { key }) => key,
        other => panic!("{text:?} should be a duplicate by text, got {other:?}"),
    }
}

/// Refused, whichever of the guard's own check or the parser's finds it.
fn refused(text: &str) {
    assert!(check_duplicate_keys(text).is_err(), "{text:?}");
}

fn accepted(text: &str) {
    if let Err(e) = check_duplicate_keys(text) {
        panic!("{text:?} should pass: {e}");
    }
}

#[test]
fn guard_keys_that_differ_only_in_scalar_type_are_the_same_key() {
    assert_eq!(dup_key("{true: a, \"true\": b}"), "true");
    assert_eq!(dup_key("{false: a, \"false\": b}"), "false");
    assert_eq!(dup_key("{123: a, \"123\": b}"), "123");
    assert_eq!(dup_key("{1: a, \"1\": b}"), "1");
    assert_eq!(dup_key("{~: a, \"null\": b}"), "null");
    assert_eq!(dup_key("{Null: a, \"null\": b}"), "null");
    assert_eq!(dup_key("{1.0: a, \"1.0\": b}"), "1.0");
    assert_eq!(dup_key("{-1: a, \"-1\": b}"), "-1");
    // the number's canonical text, not its spelling, is compared
    assert_eq!(dup_key("{0x1F: a, \"31\": b}"), "31");
    assert_eq!(dup_key("{+1: a, \"1\": b}"), "1");
    assert_eq!(dup_key("{1e3: a, \"1000.0\": b}"), "1000.0");
    assert_eq!(dup_key("{.inf: a, \".inf\": b}"), ".inf");
    assert_eq!(dup_key("{.nan: a, \".nan\": b}"), ".nan");
    // a nested map's key counts in its own map
    assert_eq!(dup_key("g: {true: [], \"true\": []}\n"), "true");
}

#[test]
fn guard_a_repeated_key_of_one_type_is_refused() {
    // characterized: these are found by the parser itself, not by the
    // guard's text comparison, so the error is `KeyCheckError::Parse`;
    // only that they are refused is pinned
    refused("a: 1\na: 2\n");
    refused("{a: 1, \"a\": 2}");
    refused("{a: 1, 'a': 2}");
    refused("{yes: a, \"yes\": b}");
    refused("{0x1F: a, 31: b}");
    refused("{0x1F: a, 0x1f: b}");
    refused("{1.0: a, 1.00: b}");
    refused("{1: a, 0o1: b}");
    refused("{True: a, true: b}");
    refused("{null: a, ~: b}");
}

#[test]
fn guard_nested_duplicates_are_refused() {
    refused("a:\n  b: 1\n  b: 2\n");
    refused("l:\n  - x: 1\n    x: 2\n");
    refused("a: !foo {x: 1, x: 2}\n");
    // the same key in different maps is fine
    accepted("a: 1\nb:\n  a: 2\n");
    accepted("l:\n  - x: 1\n  - x: 2\n");
}

#[test]
fn guard_complex_keys() {
    refused("{[1]: a, [1]: b}");
    refused("{? [1]: a, ? [1]: b}");
    refused("{{a: 1}: a, {a: 1}: b}");
    accepted("{[1]: a, [2]: b}");
    // characterized: a sequence key is not the same as the string of its
    // flow spelling
    accepted("{[1]: a, \"[1]\": b}");
}

#[test]
fn guard_scalars_that_are_not_the_same_text_are_different_keys() {
    // characterized: none of these collide, though a looser reader might
    // think so
    accepted("{0x1F: a, \"0x1F\": b}"); // the number is 31, the string is its spelling
    accepted("{1: a, 1.0: b}"); // an integer and a float
    accepted("{1.0: a, \"1\": b}");
    accepted("{yes: a, true: b}"); // `yes` is a string
    // characterized (serde-saphyr): the parser compares a non-integer scalar
    // key by its text, quoted or not, so `True` and `"True"` are refused as
    // one key (the guard's own walk reads `True` as `true` and passes it)
    refused("{True: a, \"True\": b}");
    accepted("{\"\": a, ~: b}"); // empty string and null
    accepted("{1: a, 01: b}"); // a leading zero makes a string
    accepted("{1_000: a, \"1000\": b}");
    // characterized: a merge key is an ordinary key to the guard
    accepted("<<: {a: 1}\na: 2\n");
}

#[test]
fn guard_a_tagged_key_is_the_untagged_key() {
    // characterized (serde-saphyr): a tag on a key is ignored, as every read
    // ignores it, so `{!foo a: 1, a: 2}` repeats `a` (a tag made the keys
    // differ, and the guard passed it)
    assert_eq!(dup_key("{!foo a: 1, a: 2}"), "a");
    assert_eq!(dup_key("{!foo a: 1, !bar a: 2}"), "a");
}

#[test]
fn guard_empty_and_unparsable_text() {
    accepted("");
    accepted("~");
    accepted("# only a comment\n");
    refused("a: [");
    // characterized: more than one document is a refusal
    refused("a: 1\n---\na: 2\n");
    accepted("a: 1\n");
}

#[test]
fn guard_anchor_and_alias_positions() {
    let at = |text: &str| find_anchor_or_alias(text).map(|a| (a.line, a.column, a.mark));
    assert_eq!(at("a: &x 1\nb: *x\n"), Some((1, 4, '&')));
    assert_eq!(at("a: 1\nb: *x\n"), Some((2, 4, '*')));
    assert_eq!(at("  &a 1"), Some((1, 3, '&')));
    assert_eq!(at("\t*a"), Some((1, 2, '*')));
    assert_eq!(at("a:\n  - &z 1\n"), Some((2, 5, '&')));
    assert_eq!(at("&a"), Some((1, 1, '&')));
    assert_eq!(at("*"), Some((1, 1, '*')));
    assert_eq!(at("a\n\n&b"), Some((3, 1, '&')));
    assert_eq!(at("a: b\n\n\n  *c"), Some((4, 3, '*')));
    // the column counts characters, not bytes
    assert_eq!(at("é: &x 1"), Some((1, 4, '&')));
    assert_eq!(at("日本: *x"), Some((1, 5, '*')));
    assert_eq!(at("éé &x"), Some((1, 4, '&')));
    // a CRLF line ending is one line break
    assert_eq!(at("a: 1\r\nb: *x"), Some((2, 4, '*')));
    // after a flow indicator, a quote or a tag
    assert_eq!(at("k: [*a]"), Some((1, 5, '*')));
    assert_eq!(at("k: {a: *b}"), Some((1, 8, '*')));
    assert_eq!(at("k: a,*b"), Some((1, 6, '*')));
    assert_eq!(at("x: !!str &a 1"), Some((1, 10, '&')));
    assert_eq!(at("x: ?&a"), Some((1, 5, '&')));
    // text, not syntax: comments and quoted strings are refused as well
    assert_eq!(at("a: b # &c"), Some((1, 8, '&')));
    assert_eq!(at("x: \"*a\""), Some((1, 5, '*')));
    assert_eq!(at("x: '&a'"), Some((1, 5, '&')));
    // a mark inside a word is data
    assert_eq!(at("a: b&c"), None);
    assert_eq!(at("a&b: 1"), None);
    assert_eq!(at("p: /**/x"), None);
    assert_eq!(at(""), None);
}

// ------------------------------------------------------------- raw_refs

/// `(kind, service, path, follow, optional)` of every ref, in order.
fn refs(text: &str) -> Vec<(String, Option<String>, String, bool, bool)> {
    let v: Vec<RawRef> = match raw_refs(text, "/b") {
        Ok(v) => v,
        Err(e) => panic!("{text:?} should read: {e}"),
    };
    v.into_iter()
        .map(|r| {
            (
                format!("{:?}", r.path.kind),
                r.path.service,
                r.path.path,
                r.follow,
                r.path.optional,
            )
        })
        .collect()
}

/// `(service, path)` of the refs of one kind.
fn of_kind(text: &str, kind: HostPathKind) -> Vec<(String, String)> {
    let want = format!("{kind:?}");
    refs(text)
        .into_iter()
        .filter(|r| r.0 == want)
        .map(|r| (r.1.unwrap_or_default(), r.2))
        .collect()
}

fn refs_err(text: &str) -> String {
    match raw_refs(text, "/b") {
        Err(e) => e.to_string(),
        Ok(v) => panic!("{text:?} should be refused, got {} refs", v.len()),
    }
}

fn pair(s: &str, p: &str) -> (String, String) {
    (s.to_string(), p.to_string())
}

#[test]
fn refs_override_and_reset_tags_are_unwrapped() {
    let env = |t: &str| {
        of_kind(
            &format!("services:\n  a:\n    env_file: {t}\n"),
            HostPathKind::EnvFile,
        )
    };
    assert_eq!(env("!override [x.env]"), [pair("a", "x.env")]);
    assert_eq!(env("!override x.env"), [pair("a", "x.env")]);
    assert_eq!(env("!reset []"), []);
    assert_eq!(env("!reset null"), []);
    // a tag inside a list, and on a nested value
    let text = "services:\n  a:\n    env_file:\n      - !override x.env\n      - !reset y.env\n";
    assert_eq!(
        of_kind(text, HostPathKind::EnvFile),
        [pair("a", "x.env"), pair("a", "y.env")]
    );
    let text = "services:\n  a:\n    env_file:\n      - path: !override x.env\n        required: !reset false\n";
    let r = refs(text);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].2, "x.env");
    assert!(r[0].4, "optional");
    // on a whole section, a service and a top-level list
    assert_eq!(
        of_kind(
            "services: !override\n  a:\n    env_file: x\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x")]
    );
    assert_eq!(
        of_kind(
            "services:\n  a: !override\n    env_file: x\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x")]
    );
    assert_eq!(
        of_kind("include: !override\n  - a.yml\n", HostPathKind::Include),
        [pair("", "a.yml")]
    );
    let text = "include:\n  - !override a.yml\n  - !reset b.yml\n  - path: c.yml\n";
    assert_eq!(
        of_kind(text, HostPathKind::Include),
        [pair("", "a.yml"), pair("", "b.yml"), pair("", "c.yml")]
    );
    // on a nested value of an `extends`
    assert_eq!(
        of_kind(
            "services:\n  a:\n    extends: {file: !override e.yml}\n",
            HostPathKind::Extends
        ),
        [pair("a", "e.yml")]
    );
    assert!(refs("services:\n  a:\n    extends: !reset null\n").is_empty());
}

#[test]
fn refs_another_tag_is_refused_wherever_it_is() {
    for text in [
        "services:\n  a:\n    env_file: !foo x.env\n",
        "!foo\nservices: {}\n",
        "services:\n  !foo a:\n    env_file: x\n",
        "services:\n  a:\n    env_file: [!foo x.env]\n",
    ] {
        assert!(refs_err(text).contains("unsupported YAML tag"), "{text:?}");
    }
    // The tag's name is in the message.
    assert!(refs_err("a: !foo 1\n").contains("foo"));
}

#[test]
fn refs_core_schema_tags_are_read_through() {
    // characterized: `!!str`, `!!seq` and `!!map` are not "another tag": the
    // parser resolves them before the tag check
    let env = |t: &str| {
        of_kind(
            &format!("services:\n  a:\n    env_file: {t}\n"),
            HostPathKind::EnvFile,
        )
    };
    assert_eq!(env("!!str x.env"), [pair("a", "x.env")]);
    assert_eq!(env("!!seq [x.env]"), [pair("a", "x.env")]);
    assert_eq!(env("!!map {path: x.env}"), [pair("a", "x.env")]);
    // and `!!int 5` is the number 5, which is no path
    assert_eq!(env("!!int 5"), []);
    assert_eq!(
        of_kind(
            "services: !!map\n  a:\n    env_file: x\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x")]
    );
}

#[test]
fn refs_merge_key_supplies_extends_and_env_files() {
    let base = "x-base: &b\n  env_file: [x.env]\n  extends: {file: e.yml, service: s}\n";
    let text = format!("{base}services:\n  a:\n    <<: *b\n");
    assert_eq!(of_kind(&text, HostPathKind::Extends), [pair("a", "e.yml")]);
    assert_eq!(of_kind(&text, HostPathKind::EnvFile), [pair("a", "x.env")]);
    // the extends ref is followed, the env file is not
    let r = refs(&text);
    assert_eq!(r[0].0, "Extends");
    assert!(r[0].3);
    assert!(!r[1].3);
    // every service that merges it gets the refs
    let text = "x-base: &b\n  env_file: [x.env]\nservices:\n  a:\n    <<: *b\n  c:\n    <<: *b\n";
    assert_eq!(
        of_kind(text, HostPathKind::EnvFile),
        [pair("a", "x.env"), pair("c", "x.env")]
    );
    // an inline map is merged too, and so is one at the top level
    assert_eq!(
        of_kind(
            "services:\n  a:\n    <<: {env_file: [x.env]}\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x.env")]
    );
    assert_eq!(
        of_kind(
            "<<: {services: {a: {env_file: x}}}\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x")]
    );
    // a tag inside the anchored value is unwrapped before the merge
    assert_eq!(
        of_kind(
            "x-base: &b\n  env_file: !override [x.env]\nservices:\n  a:\n    <<: *b\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x.env")]
    );
    assert_eq!(
        of_kind(
            "x-base: &b\n  env_file: [x.env]\nservices:\n  a: !override\n    <<: *b\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x.env")]
    );
}

#[test]
fn refs_a_local_key_overrides_the_merged_one() {
    let text =
        "x-base: &b\n  env_file: [x.env]\nservices:\n  a:\n    <<: *b\n    env_file: [y.env]\n";
    assert_eq!(of_kind(text, HostPathKind::EnvFile), [pair("a", "y.env")]);
    let text = "services:\n  a:\n    <<: {env_file: [x.env]}\n    env_file: [y.env]\n";
    assert_eq!(of_kind(text, HostPathKind::EnvFile), [pair("a", "y.env")]);
    let text = "x-base: &b\n  extends: {file: e.yml, service: s}\nservices:\n  a:\n    <<: *b\n    extends: {file: own.yml, service: t}\n";
    assert_eq!(of_kind(text, HostPathKind::Extends), [pair("a", "own.yml")]);
    // the local key wins whole: nothing of the merged list is added to it
    let text = "x-b1: &b1\n  env_file: [x.env]\nx-b2: &b2\n  env_file: [z.env]\nservices:\n  a:\n    <<: [*b1, *b2]\n    env_file: [own.env]\n";
    assert_eq!(of_kind(text, HostPathKind::EnvFile), [pair("a", "own.env")]);
}

#[test]
fn refs_a_merge_list_takes_the_earlier_map_first() {
    let defs = "x-b1: &b1\n  env_file: [x.env]\n  extends: {file: e1.yml, service: s}\nx-b2: &b2\n  env_file: [z.env]\n  extends: {file: e2.yml, service: s}\n  label_file: [l.yml]\n";
    // the first map wins a key both have; a key only the later one has is added
    let text = format!("{defs}services:\n  a:\n    <<: [*b1, *b2]\n");
    assert_eq!(of_kind(&text, HostPathKind::EnvFile), [pair("a", "x.env")]);
    assert_eq!(of_kind(&text, HostPathKind::Extends), [pair("a", "e1.yml")]);
    assert_eq!(
        of_kind(&text, HostPathKind::LabelFile),
        [pair("a", "l.yml")]
    );
    let text = format!("{defs}services:\n  a:\n    <<: [*b2, *b1]\n");
    assert_eq!(of_kind(&text, HostPathKind::EnvFile), [pair("a", "z.env")]);
    assert_eq!(of_kind(&text, HostPathKind::Extends), [pair("a", "e2.yml")]);
}

#[test]
fn refs_merge_key_with_a_non_map_is_refused() {
    for text in [
        "services:\n  a:\n    <<: 5\n",
        "services:\n  a:\n    <<: [1]\n",
        "services:\n  a:\n    <<: x\n",
        "services:\n  a:\n    <<: ~\n",
    ] {
        assert!(refs_err(text).contains("merging"), "{text:?}");
    }
    // characterized: a tag between `<<:` and an alias is a syntax error
    for tag in ["!override", "!foo"] {
        let text = format!("x-base: &b\n  env_file: [x.env]\nservices:\n  a:\n    <<: {tag} *b\n");
        let _ = refs_err(&text);
    }
}

#[test]
fn refs_plain_anchors_and_aliases_are_expanded() {
    let text = "x-e: &e [x.env]\nservices:\n  a:\n    env_file: *e\n  b:\n    env_file: *e\n";
    assert_eq!(
        of_kind(text, HostPathKind::EnvFile),
        [pair("a", "x.env"), pair("b", "x.env")]
    );
    assert_eq!(
        of_kind(
            "x-e: &e x.env\nservices:\n  a:\n    env_file: *e\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x.env")]
    );
    // a whole service aliased
    let text = "services:\n  a: &a\n    env_file: x\n  b: *a\n";
    assert_eq!(
        of_kind(text, HostPathKind::EnvFile),
        [pair("a", "x"), pair("b", "x")]
    );
    let text = "services:\n  a: &a\n    env_file: x\n  b:\n    <<: *a\n    label_file: l\n";
    assert_eq!(
        of_kind(text, HostPathKind::EnvFile),
        [pair("a", "x"), pair("b", "x")]
    );
    assert_eq!(of_kind(text, HostPathKind::LabelFile), [pair("b", "l")]);
    // an aliased `extends` is a ref for each service
    let text = "services:\n  base: &b\n    extends: {file: e.yml, service: s}\n  a: *b\n";
    assert_eq!(
        of_kind(text, HostPathKind::Extends),
        [pair("base", "e.yml"), pair("a", "e.yml")]
    );
    assert_eq!(
        of_kind("x: &i [a.yml]\ninclude: *i\n", HostPathKind::Include),
        [pair("", "a.yml")]
    );
    // an alias of an undefined anchor is refused
    // characterized (serde-saphyr): worded `reference to unknown value`, not
    // naming an anchor
    assert!(
        refs_err("services:\n  a:\n    env_file: *undefined\n")
            .contains("reference to unknown value")
    );
}

#[test]
fn refs_required_false_marks_an_env_file_optional() {
    let opt = |v: &str| {
        let text =
            format!("services:\n  a:\n    env_file:\n      - path: x.env\n        required: {v}\n");
        refs(&text)[0].4
    };
    assert!(opt("false"));
    assert!(opt("False"));
    assert!(!opt("true"));
    // characterized: YAML 1.1 and quoted spellings are not booleans
    assert!(!opt("\"false\""));
    assert!(!opt("no"));
    assert!(!opt("off"));
}

#[test]
fn refs_scalar_spellings_of_a_path() {
    let env = |t: &str| {
        of_kind(
            &format!("services:\n  a:\n    env_file: {t}\n"),
            HostPathKind::EnvFile,
        )
    };
    assert_eq!(env("[5, x.env]"), [pair("a", "x.env")]);
    assert_eq!(env("[true, x.env]"), [pair("a", "x.env")]);
    assert_eq!(env("[~, x.env]"), [pair("a", "x.env")]);
    // a number, a null and a hex number are no path
    assert_eq!(env("5"), []);
    assert_eq!(env("null"), []);
    assert_eq!(env("0x1F"), []);
    // characterized: `yes` and a leading-zero number are strings, so they
    // are paths
    assert_eq!(env("yes"), [pair("a", "yes")]);
    assert_eq!(env("010"), [pair("a", "010")]);
    // quoting and block scalars
    assert_eq!(env("'it''s.env'"), [pair("a", "it's.env")]);
    assert_eq!(env("\"x\\u00e9.env\""), [pair("a", "x\u{e9}.env")]);
    assert_eq!(env("|\n      x.env\n"), [pair("a", "x.env\n")]);
    // a variable stays as written for the caller to resolve
    assert_eq!(env("${X}.env"), [pair("a", "${X}.env")]);
    // a non-string `extends.file` is no ref, and nor is a string `extends`
    assert!(refs("services:\n  a:\n    extends: {file: 5}\n").is_empty());
    assert!(refs("services:\n  a:\n    extends: e.yml\n").is_empty());
}

#[test]
fn refs_include_forms() {
    let text =
        "include:\n  - path: [a.yml, b.yml]\n    env_file: e.env\n    project_directory: pd\n";
    let kinds: Vec<(String, String)> = refs(text).into_iter().map(|r| (r.0, r.2)).collect();
    assert_eq!(
        kinds,
        [
            ("Include", "a.yml"),
            ("Include", "b.yml"),
            ("IncludeEnvFile", "e.env"),
            ("Include", "pd"),
            ("Dotenv", "pd/.env"),
        ]
        .map(|(k, p)| (k.to_string(), p.to_string()))
    );
}

#[test]
fn refs_empty_and_odd_documents() {
    for text in [
        "",
        "~",
        "---",
        "# comment only\n",
        "services: 5\n",
        "- a\n- b\n",
    ] {
        assert!(refs(text).is_empty(), "{text:?}");
    }
    // characterized: an integer key is not a service name
    assert!(refs("services:\n  1:\n    env_file: x\n").is_empty());
    // a BOM and CRLF line endings are accepted
    assert_eq!(
        of_kind(
            "\u{feff}services:\n  a:\n    env_file: x\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x")]
    );
    assert_eq!(
        of_kind(
            "services:\r\n  a:\r\n    env_file: x\r\n",
            HostPathKind::EnvFile
        ),
        [pair("a", "x")]
    );
}

#[test]
fn refs_syntax_duplicates_and_extra_documents_are_refused() {
    assert!(refs_err("[").contains("unparsable"));
    // a duplicate key is refused by the parser here too
    assert!(
        refs_err("services:\n  a:\n    env_file: x\n  a:\n    env_file: y\n").contains("duplicate")
    );
    assert!(refs_err("services:\n  a:\n    env_file: x\n    env_file: y\n").contains("duplicate"));
    // characterized: a second document is refused, not ignored
    // characterized (serde-saphyr): worded `multiple found`
    assert!(
        refs_err("services:\n  a:\n    env_file: x\n---\nservices:\n  b:\n    env_file: y\n")
            .contains("multiple found")
    );
}

// ------------------------------------------------------------ .hlctrl.yaml

fn marker_discover(text: &str) -> Discover {
    match hlctrl::parse(text) {
        Marker::Present(d) => d,
        m => panic!("{text:?}: {m:?}"),
    }
}

fn marker_bad(text: &str) -> String {
    match hlctrl::parse(text) {
        Marker::Bad(m) => m,
        m => panic!("{text:?} should be refused: {m:?}"),
    }
}

fn rel(s: &str) -> RelPath {
    RelPath::parse(s).unwrap()
}

#[test]
fn hlctrl_content_free_files_search_nothing() {
    for text in [
        "",
        "---",
        "# c\n",
        "discover: ~\n",
        "discover:\n",
        "bogus: 1\n",
    ] {
        assert_eq!(marker_discover(text), Discover::default(), "{text:?}");
    }
    // characterized: a bare null document is refused though an empty one is not
    // characterized (serde-saphyr): worded `expected mapping`, not `invalid
    // type`
    for text in ["~", "null"] {
        assert!(marker_bad(text).contains("expected mapping"), "{text:?}");
    }
    // so are other non-mapping roots
    for text in ["[1]\n", "x\n", "5\n"] {
        assert!(marker_bad(text).contains("expected mapping"), "{text:?}");
    }
}

#[test]
fn hlctrl_unknown_keys_are_ignored_but_not_unknown_types() {
    assert_eq!(marker_discover("version: 1\n"), Discover::default());
    // characterized: the ignored `version` may hold anything
    assert_eq!(marker_discover("version: \"1\"\n"), Discover::default());
    assert_eq!(marker_discover("version: [1]\n"), Discover::default());
    // an unknown key inside `discover` leaves the default search
    assert_eq!(
        marker_discover("discover: {bogus: 1}\n").search,
        [hlctrl::Search {
            path: RelPath::root(),
            depth: hlctrl::DEFAULT_DEPTH
        }]
    );
    // characterized: a merge key is never applied
    // characterized (serde-saphyr): the configuration profile refuses it
    // (`merge key not allowed`), where it was an ignored unknown key
    assert!(marker_bad("<<: {discover: {}}\n").contains("merge key not allowed"));
}

#[test]
fn hlctrl_wrong_types_are_refused() {
    for text in [
        "discover: []\n",
        "discover: 5\n",
        "discover: x\n",
        "discover: {search: [a]}\n",
        "discover: {search: [{path: a}, ~]}\n",
        "discover: {ignore: ~}\n",
    ] {
        // characterized (serde-saphyr): worded `expected mapping` or
        // `expected sequence`, not `invalid type`
        assert!(marker_bad(text).contains("expected"), "{text:?}");
    }
    // characterized (serde-saphyr): worded `invalid i64` at its position, no
    // longer naming `depth`
    for text in [
        "discover: {search: [{depth: 1.5}]}\n",
        "discover: {search: [{depth: yes}]}\n",
        "discover: {search: [{depth: 99999999999999999999}]}\n",
    ] {
        let m = marker_bad(text);
        assert!(m.contains("invalid i64"), "{text:?}: {m}");
    }
    // characterized (serde-saphyr): a quoted depth is read into the integer
    // (it was a type error)
    assert_eq!(
        marker_discover("discover: {search: [{depth: \"2\"}]}\n").search[0].depth,
        2
    );
    // characterized: a leading-zero depth is refused
    assert!(marker_bad("discover: {search: [{depth: 02}]}\n").contains("invalid i64"));
    // hex is an integer
    assert_eq!(
        marker_discover("discover: {search: [{depth: 0x2}]}\n").search[0].depth,
        2
    );
}

#[test]
fn hlctrl_nulls_are_the_default() {
    let one = |t: &str| marker_discover(t).search;
    let default = [hlctrl::Search {
        path: RelPath::root(),
        depth: hlctrl::DEFAULT_DEPTH,
    }];
    assert_eq!(one("discover: {search: ~}\n"), default);
    assert_eq!(one("discover: {search: [{path: ~}]}\n"), default);
    assert_eq!(one("discover: {search: [{depth: ~}]}\n"), default);
    assert!(one("discover: {search: []}\n").is_empty());
}

#[test]
fn hlctrl_string_fields_take_a_scalar_as_its_text() {
    // characterized: a number and a boolean in a list of strings are taken
    // as their spelling, then judged as a path
    let d = marker_discover("discover: {ignore: [1, true]}\n");
    assert_eq!(d.ignore, [rel("1"), rel("true")]);
    // characterized (serde-saphyr): a null in it is refused (it was the path
    // `~`)
    assert!(marker_bad("discover: {ignore: [1, true, ~]}\n").contains("null is not allowed"));
    assert_eq!(
        marker_discover("discover: {search: [{path: 5}]}\n").search[0].path,
        rel("5")
    );
    // an entry that is not a plain relative path is refused
    assert!(marker_bad("discover:\n  ignore: [a/]\n").contains("relative path"));
    assert!(marker_bad("discover:\n  ignore: [\"..\"]\n").contains("relative path"));
}

#[test]
fn hlctrl_tags_are_ignored() {
    // characterized: a tag on a value, or on the document, is accepted
    assert_eq!(
        marker_discover("discover: !foo {}\n").search.len(),
        1,
        "tag on the section"
    );
    assert_eq!(marker_discover("!foo\ndiscover: {}\n").search.len(), 1);
    assert_eq!(
        marker_discover("discover: {search: [{path: !foo a}]}\n").search[0].path,
        rel("a")
    );
}

#[test]
fn hlctrl_duplicate_keys_and_second_documents_are_refused() {
    for text in [
        "discover: {}\ndiscover: {}\n",
        "discover: {search: [{depth: 1, depth: 2}]}\n",
        "discover: {search: [{path: a, path: b}]}\n",
    ] {
        assert!(marker_bad(text).contains("duplicate"), "{text:?}");
    }
    // characterized (serde-saphyr): worded `multiple found`
    assert!(marker_bad("discover: {}\n---\ndiscover: {search: []}\n").contains("multiple found"));
}

#[test]
fn hlctrl_anchors_are_refused_before_parsing_and_bom_is_accepted() {
    assert!(marker_bad("a: &x [1]\ndiscover: {}\n").contains("anchor"));
    // characterized: unlike the policy, a BOM and CRLF are accepted
    assert_eq!(marker_discover("\u{feff}discover: {}\n").search.len(), 1);
    assert_eq!(marker_discover("discover: {}\r\n").search.len(), 1);
    // an entry repeated in `ignore` is kept twice
    assert_eq!(
        marker_discover("discover:\n  ignore: [a, a]\n").ignore,
        [rel("a"), rel("a")]
    );
    // a space in a name is data
    assert_eq!(
        marker_discover("discover:\n  ignore: [\"a b\"]\n").ignore,
        [rel("a b")]
    );
}
