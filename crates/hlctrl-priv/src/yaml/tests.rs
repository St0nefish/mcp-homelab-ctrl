//! The profiles' reading rules and the writer's layout, through the public
//! functions.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::*;

fn v(text: &str) -> Value {
    value(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
}

fn s(x: &str) -> Value {
    Value::from(x)
}

fn n(x: u64) -> Value {
    Value::from(x)
}

fn map(pairs: Vec<(Value, Value)>) -> Value {
    Value::Mapping(pairs.into_iter().collect())
}

/// The one scalar of `a: <scalar>`.
fn scalar(text: &str) -> Value {
    v(&format!("a: {text}\n"))["a"].clone()
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Conf {
    n: u32,
    #[serde(default)]
    s: Option<String>,
    #[serde(default)]
    b: Option<bool>,
}

fn conf(text: &str) -> Result<Conf, Error> {
    from_str(text, Profile::Config)
}

fn conf_err(text: &str) -> String {
    match conf(text) {
        Err(e) => e.to_string(),
        Ok(c) => panic!("{text:?} should be refused, got {c:?}"),
    }
}

// ------------------------------------------------------------ scalars

#[test]
fn untyped_scalars_follow_the_core_schema() {
    assert_eq!(scalar("1"), n(1));
    assert_eq!(scalar("-7"), Value::from(-7i64));
    assert_eq!(scalar("+1"), n(1));
    assert_eq!(scalar("0x1F"), n(31));
    assert_eq!(scalar("0o17"), n(15));
    assert_eq!(scalar("1e3"), Value::from(1000.0));
    assert_eq!(scalar("1.5"), Value::from(1.5));
    assert!(
        scalar(".inf")
            .as_f64()
            .is_some_and(|f| f.is_infinite() && f > 0.0)
    );
    assert!(
        scalar("-.inf")
            .as_f64()
            .is_some_and(|f| f.is_infinite() && f < 0.0)
    );
    assert!(scalar(".nan").as_f64().is_some_and(f64::is_nan));
    for t in ["true", "True", "TRUE"] {
        assert_eq!(scalar(t), Value::Bool(true), "{t}");
    }
    for t in ["false", "False", "FALSE"] {
        assert_eq!(scalar(t), Value::Bool(false), "{t}");
    }
    for t in ["null", "Null", "NULL", "~", ""] {
        assert_eq!(scalar(t), Value::Null, "{t:?}");
    }
    // strings: YAML 1.1 booleans, leading zeros, underscores, sexagesimal
    for t in [
        "yes",
        "no",
        "on",
        "off",
        "y",
        "n",
        "0644",
        "-007",
        "1_000",
        "1:30",
        "2024-01-02",
    ] {
        assert_eq!(scalar(t), s(t), "{t}");
    }
    // quoting and block scalars always make a string
    assert_eq!(scalar("'1'"), s("1"));
    assert_eq!(scalar("\"true\""), s("true"));
    assert_eq!(scalar("|\n  x\n"), s("x\n"));
    assert_eq!(scalar("''"), s(""));
}

#[test]
fn core_tags_type_their_node_and_other_tags_are_ignored() {
    assert_eq!(scalar("!!str 1"), s("1"));
    assert_eq!(scalar("!!int 5"), n(5));
    assert_eq!(scalar("!!float 1"), Value::from(1.0));
    assert_eq!(scalar("!foo 1"), n(1));
    assert_eq!(scalar("!reset []"), Value::Sequence(vec![]));
    assert_eq!(scalar("!override {b: 1}"), map(vec![(s("b"), n(1))]));
    // `!!binary` is read as its text, not decoded
    assert_eq!(scalar("!!binary aGVsbG8="), s("aGVsbG8="));
}

#[test]
fn integers_past_64_bits_are_refused_into_a_value() {
    assert_eq!(scalar("18446744073709551615"), n(u64::MAX));
    assert_eq!(scalar("-9223372036854775808"), Value::from(i64::MIN));
    for t in [
        "18446744073709551616",
        "-9223372036854775809",
        "0x10000000000000000",
        "0b10000000000000000000000000000000000000000000000000000000000000000",
    ] {
        assert!(
            matches!(
                value(&format!("a: {t}\n")),
                Err(Error::IntOutOfRange { .. })
            ),
            "{t}"
        );
    }
    // a typed u64 refuses it too, and a string field takes it as text
    assert!(
        from_str::<BTreeMap<String, u64>>("a: 18446744073709551616\n", Profile::Config).is_err()
    );
    let m: BTreeMap<String, String> =
        from_str("a: 18446744073709551616\n", Profile::Config).unwrap();
    assert_eq!(m["a"], "18446744073709551616");
}

#[test]
fn an_integer_past_64_bits_that_nobody_reads_is_tolerated() {
    #[derive(Debug, Deserialize)]
    struct Flat {
        n: u32,
        #[serde(default)]
        s: Option<String>,
        #[serde(flatten)]
        rest: BTreeMap<String, serde::de::IgnoredAny>,
    }
    let read = |t: &str| from_str::<Flat>(t, Profile::Config);
    let big = "18446744073709551616";
    let flat = read(&format!(
        "n: 1\ns: x\nbig: {big}\nneg: -{big}\nl: [{{x: [{big}]}}, 0x1{}, ~, a, 1.5, true]\n",
        "0".repeat(16)
    ))
    .unwrap();
    assert_eq!((flat.n, flat.s.as_deref()), (1, Some("x")));
    assert_eq!(flat.rest.len(), 3);
    // a field that is read still refuses one, and a non-mapping is refused
    assert!(read(&format!("n: {big}\n")).is_err());
    assert!(read("[1]\n").is_err());
    // an untyped field and an enum's payload take one; a `Value` read does not
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Kind {
        One(Flat),
        Two { n: u8, x: Value },
    }
    let kinds: Vec<Kind> = from_str(
        &format!("- one: {{n: 1, x: {big}}}\n- two: {{n: 2, x: {big}}}\n"),
        Profile::DocumentMerged,
    )
    .unwrap();
    assert!(matches!(&kinds[0], Kind::One(f) if f.n == 1));
    assert!(matches!(
        &kinds[1],
        Kind::Two {
            n: 2,
            x: Value::Number(_)
        }
    ));
    for t in [format!("a: {big}\n"), format!("a: !foo {big}\n")] {
        assert!(value(&t).is_err(), "{t}");
    }
}

#[test]
fn typed_integers() {
    for (t, want) in [
        ("0x3e8", 1000),
        ("0o1750", 1000),
        ("+1000", 1000),
        ("4294967295", u32::MAX),
    ] {
        assert_eq!(conf(&format!("n: {t}\n")).unwrap().n, want, "{t}");
    }
    for t in [
        "01000",
        "-01",
        "1000.0",
        "-1",
        "4294967296",
        "~",
        "true",
        "!!str 5",
    ] {
        let _ = conf_err(&format!("n: {t}\n"));
    }
    // a typed integer accepts an underscore and a quoted spelling
    for (t, want) in [("1_000", 1000), ("\"1000\"", 1000), ("'1_0'", 10)] {
        assert_eq!(conf(&format!("n: {t}\n")).unwrap().n, want, "{t}");
    }
}

#[test]
fn typed_booleans_are_the_core_spellings_only() {
    for (t, want) in [
        ("true", true),
        ("True", true),
        ("TRUE", true),
        ("false", false),
        ("False", false),
    ] {
        assert_eq!(
            conf(&format!("n: 1\nb: {t}\n")).unwrap().b,
            Some(want),
            "{t}"
        );
    }
    for t in ["yes", "on", "y", "no", "off", "1"] {
        let _ = conf_err(&format!("n: 1\nb: {t}\n"));
    }
    // a quoted boolean is a boolean to a typed field
    assert_eq!(conf("n: 1\nb: \"true\"\n").unwrap().b, Some(true));
    assert_eq!(conf("n: 1\nb: 'False'\n").unwrap().b, Some(false));
}

#[test]
fn a_string_field_takes_a_number_or_boolean_as_its_text_but_not_null() {
    for (t, want) in [
        ("5", "5"),
        ("true", "true"),
        ("0x1F", "0x1F"),
        ("0644", "0644"),
        ("1.50", "1.50"),
    ] {
        assert_eq!(
            conf(&format!("n: 1\ns: {t}\n")).unwrap().s.as_deref(),
            Some(want),
            "{t}"
        );
    }
    // null into an Option<String> is None
    assert_eq!(conf("n: 1\ns: ~\n").unwrap().s, None);
    assert_eq!(conf("n: 1\ns:\n").unwrap().s, None);
    // null into a String is refused
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct Plain {
        s: String,
    }
    for t in ["s: ~\n", "s: null\n", "s:\n"] {
        let e = from_str::<Plain>(t, Profile::Config).unwrap_err();
        assert!(e.to_string().contains("null"), "{t:?}: {e}");
    }
    assert_eq!(from_str::<Plain>("s: ''\n", Profile::Config).unwrap().s, "");
}

/// The library reads `1_000` and `0X1F` one way for typed and untyped
/// targets; the layer keeps them strings for one and numbers for the other.
#[test]
fn underscores_and_upper_case_prefixes_are_strings_untyped_and_numbers_typed() {
    for t in [
        "1_000", "0x1_0", "0b1_0", "1_000.5", "0X1F", "0O17", "0B11", "-0X1F",
    ] {
        assert_eq!(scalar(t), s(t), "{t}");
        assert_eq!(scalar(&format!("!foo {t}")), s(t), "{t}");
        for profile in [Profile::Config, Profile::DocumentMerged] {
            let text = format!("a: {t}\n");
            assert_eq!(from_str::<Value>(&text, profile).unwrap()["a"], s(t), "{t}");
        }
        assert_eq!(out(&format!("a: {t}\n")), format!("a: \"{t}\"\n"));
    }
    for (t, want) in [
        ("0X1F", 31),
        ("0O17", 15),
        ("0B11", 3),
        ("0x1_0", 16),
        ("'0X1F'", 31),
    ] {
        assert_eq!(conf(&format!("n: {t}\n")).unwrap().n, want, "{t}");
    }
    // a string beside a number so spelled keeps its text
    assert_eq!(
        conf("n: 1_000\ns: 2_000\n").unwrap(),
        Conf {
            n: 1000,
            s: Some("2_000".into()),
            b: None
        }
    );
    // what still is no number is refused with the ordinary message
    assert_eq!(
        conf_err("n: 1_000_000_000_000\n"),
        "invalid u32 at line 1, column 4"
    );
    // as a key, such a spelling is a string and not the integer
    assert_eq!(
        v("{0X1F: a, 31: b}"),
        map(vec![(s("0X1F"), s("a")), (n(31), s("b"))])
    );
    assert_eq!(
        v("{1_000: a, 1000: b}"),
        map(vec![(s("1_000"), s("a")), (n(1000), s("b"))])
    );
}

#[test]
fn typed_floats() {
    let f = |t: &str| {
        from_str::<BTreeMap<String, f64>>(&format!("a: {t}\n"), Profile::Config).map(|m| m["a"])
    };
    for (t, want) in [
        ("1", 1.0),
        ("1.5", 1.5),
        ("01.5", 1.5),
        ("1e3", 1000.0),
        ("\"2.5\"", 2.5),
        ("0x10", 16.0),
        (".inf", f64::INFINITY),
    ] {
        assert_eq!(f(t).unwrap(), want, "{t}");
    }
    for t in ["01", "0644", "x", "~", "true", "! 1", "!!str 1"] {
        assert!(f(t).is_err(), "{t}");
    }
}

/// A local tag that shares a core tag's name is a local tag: ignored.
#[test]
fn a_local_tag_is_not_the_core_tag_of_its_name() {
    assert_eq!(scalar("!str 1"), n(1));
    assert_eq!(scalar("!int x"), s("x"));
    assert_eq!(scalar("!null x"), s("x"));
    assert_eq!(scalar("!bool"), Value::Null);
    assert_eq!(scalar("!seq {b: 1}"), map(vec![(s("b"), n(1))]));
    assert_eq!(conf("n: !str 5\ns: !int x\n").unwrap().n, 5);
    // on a field name too
    assert_eq!(conf("!foo n: 5\n").unwrap().n, 5);
    // the standalone `!` makes a string, and a core tag must fit its text
    assert_eq!(scalar("! 1"), s("1"));
    let _ = conf_err("n: ! 5\n");
    for t in ["!!null x", "!!int x", "!!bool yes", "!!float 01"] {
        assert!(value(&format!("a: {t}\n")).is_err(), "{t}");
    }
}

#[test]
fn a_tagged_null_is_a_null_to_a_typed_read() {
    type Map = BTreeMap<String, Option<String>>;
    let read = |t: &str| {
        from_str::<Map>(t, Profile::DocumentMerged).unwrap_or_else(|e| panic!("{t:?}: {e}"))
    };
    let of = |pairs: &[(&str, Option<&str>)]| -> Map {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.map(str::to_owned)))
            .collect()
    };
    for t in [
        "a: !foo ~\nb: x\n",
        "a: !reset null\nb: x\n",
        "a: !reset\nb: x\n",
        "a: !null NULL\nb: x\n",
        "a: !!l\nb: x\n",
        "%TAG !y! tag:y,2000:\n---\na: !y!z ~\nb: x\n",
        "a: !foo &k ~\nb: x\n",
        "a: &k !foo ~\nb: x\n",
        "a: !f\n  &longname ~\nb: x\n",
        "a: !foo # é\n  # c\n  ~\nb: x\n",
        "{a: !foo , b: x}\n",
        "\u{feff}# é\na: !foo ~ # é\nb: x\n",
    ] {
        assert_eq!(read(t), of(&[("a", None), ("b", Some("x"))]), "{t:?}");
    }
    // in a list, through an alias, and as an empty collection
    assert_eq!(
        from_str::<Vec<Option<u8>>>("[!foo , 1, !foo null]", Profile::Config).unwrap(),
        [None, Some(1), None]
    );
    assert_eq!(
        read("a: !foo &k ~\nb: *k\n"),
        of(&[("a", None), ("b", None)])
    );
    #[derive(Debug, Deserialize)]
    struct Empty {
        #[serde(deserialize_with = "null_default")]
        m: Map,
    }
    let e: Empty = from_str("m: !reset\n", Profile::Config).unwrap();
    assert!(e.m.is_empty());
    assert_eq!(
        from_str_opt::<Map>("!foo ~", Profile::Config).unwrap(),
        None
    );
    // a text that does not parse is still refused
    for t in ["!!x *k\n", "a: !foo ~\nb: [\n", "a: !foo *k\nb: !foo ~\n"] {
        assert!(from_str::<Value>(t, Profile::Config).is_err(), "{t:?}");
    }
    // what is a string stays one, and a value keeps its place in an error
    assert_eq!(read("a: ! ~\n"), of(&[("a", Some("~"))]));
    assert_eq!(read("a: !foo '~'\n"), of(&[("a", Some("~"))]));
    assert_eq!(
        conf_err("{s: !foo ~, n: é}\n"),
        "invalid u32 at line 1, column 16"
    );
}

#[test]
fn how_one_number_is_spelled_changes_no_other_scalar() {
    let wide = "99_999_999_999_999_999_999";
    let text = format!("a: !!int 1_000\nb: 1_000\nc: 0X1F\nd: {wide}\ne: !!int -0X1_F # é\n");
    let want = map(vec![
        (s("a"), n(1000)),
        (s("b"), s("1_000")),
        (s("c"), s("0X1F")),
        (s("d"), s(wide)),
        (s("e"), Value::Number((-31i64).into())),
    ]);
    assert_eq!(v(&text), want);
    assert_eq!(value_merged(&text).unwrap(), want);
    assert_eq!(from_str::<Value>(&text, Profile::Config).unwrap(), want);
    crate::yaml_guard::check_duplicate_keys(&text).unwrap();
    assert_eq!(
        v("{!!int 0X1F: a, 0O17: b, x: 1_0}"),
        map(vec![
            (n(31), s("a")),
            (s("0O17"), s("b")),
            (s("x"), s("1_0"))
        ])
    );

    // an untyped field beside a typed number
    #[derive(Debug, Deserialize)]
    struct Mixed {
        n: i64,
        q: u64,
        m: BTreeMap<i64, Value>,
        x: Value,
    }
    let m: Mixed = from_str(
        "n: -0X1_F\nq: '1_000'\nm: {1_0: 1_0, 2_0: 0B11}\nx: [1_000, 0X1F]\n",
        Profile::Config,
    )
    .unwrap();
    assert_eq!((m.n, m.q), (-31, 1000));
    assert_eq!(m.m, BTreeMap::from([(10, s("1_0")), (20, s("0B11"))]));
    assert_eq!(m.x, Value::Sequence(vec![s("1_000"), s("0X1F")]));
    // an error after one keeps its position
    assert_eq!(
        conf_err("{n: 1_0, b: é}\n"),
        "invalid boolean (true or false expected) at line 1, column 13"
    );
}

#[test]
fn rereading_a_text_for_its_numbers_is_bounded() {
    let many = |n: usize| "- 1_0\n".repeat(n);
    let read = |n: usize| from_str::<Vec<u8>>(&many(n), Profile::Config);
    assert_eq!(read(500).unwrap(), vec![10; 500]);
    assert!(read(20_000).is_err());
}

#[test]
fn a_timestamp_scalar_is_refused_by_every_read() {
    for t in [
        "n: 1\ns: !!timestamp 2001-01-01\n",
        "n: 1\ns: !<tag:yaml.org,2002:timestamp> 2001-01-01\n",
        "%TAG !y! tag:yaml.org,2002:\n---\nn: 1\ns: !y!timestamp 2001-01-01\n",
        "n: 1\n!!timestamp s: x\n",
    ] {
        assert!(matches!(conf(t), Err(Error::Tag { .. })), "{t:?}");
        assert!(matches!(value(t), Err(Error::Tag { .. })), "{t:?}");
        assert!(matches!(value_merged(t), Err(Error::Tag { .. })), "{t:?}");
        assert!(
            from_str_opt::<BTreeMap<String, String>>(t, Profile::Generic).is_err(),
            "{t:?}"
        );
    }
    // the local tag of that name is ignored
    assert_eq!(scalar("!timestamp 2001-01-01"), s("2001-01-01"));
}

// ------------------------------------------------------- document shape

#[test]
fn empty_and_null_documents() {
    for t in ["", "\n", "# c\n", "---", "---\n", "\u{feff}"] {
        assert_eq!(v(t), Value::Null, "{t:?}");
        assert!(matches!(conf(t), Err(Error::Empty)), "{t:?}");
        assert_eq!(
            from_str_opt::<Conf>(t, Profile::Config).unwrap(),
            None,
            "{t:?}"
        );
    }
    for t in ["~", "null"] {
        assert_eq!(v(t), Value::Null);
        assert_eq!(
            from_str_opt::<Conf>(t, Profile::Config).unwrap(),
            None,
            "{t:?}"
        );
        assert!(conf(t).is_err());
    }
    // a syntax error before the first node is not an empty document
    for t in ["[", "{", "[a", "]"] {
        assert!(matches!(value(t), Err(Error::Parse(_))), "{t:?}");
        assert!(matches!(conf(t), Err(Error::Parse(_))), "{t:?}");
        assert!(from_str_opt::<Conf>(t, Profile::Config).is_err(), "{t:?}");
    }
    assert_eq!(
        from_str_opt::<Conf>("n: 3\n", Profile::Config).unwrap(),
        Some(Conf {
            n: 3,
            s: None,
            b: None
        })
    );
    // a non-mapping root into a struct is a type error
    for t in ["[1]", "x", "5"] {
        assert!(conf(t).is_err(), "{t}");
    }
}

#[test]
fn more_than_one_document_is_refused() {
    for t in [
        "a: 1\n---\na: 2\n",
        "---\na: 1\n---\n",
        "a: 1\n...\n---\nb: 2\n",
    ] {
        assert!(value(t).is_err(), "{t:?}");
        assert!(from_str::<Value>(t, Profile::Config).is_err(), "{t:?}");
    }
    // an explicit document end alone is one document
    assert_eq!(v("a: 1\n...\n"), map(vec![(s("a"), n(1))]));
}

#[test]
fn bom_and_crlf_are_accepted() {
    assert_eq!(v("\u{feff}a: 1\n"), map(vec![(s("a"), n(1))]));
    assert_eq!(conf("\u{feff}n: 2\n").unwrap().n, 2);
    assert_eq!(
        v("a: 1\r\nb: x\r\n"),
        map(vec![(s("a"), n(1)), (s("b"), s("x"))])
    );
}

#[test]
fn duplicate_keys_are_refused_everywhere() {
    for t in [
        "a: 1\na: 2\n",
        "{a: 1, \"a\": 2}",
        "{0x1F: a, 31: b}",
        "{True: a, true: b}",
        "{null: a, ~: b}",
        "x:\n  - y: 1\n    y: 2\n",
        "a: !foo {x: 1, x: 2}\n",
    ] {
        assert!(value(t).is_err(), "{t:?}");
    }
    let e = conf_err("n: 1\nn: 2\n");
    assert!(e.contains("duplicate"), "{e}");
    assert!(from_str::<BTreeMap<String, u8>>("a: 1\na: 2\n", Profile::Config).is_err());
    // an integer key and its quoted spelling are different keys, and so are
    // the null forms and the empty string
    let m = v("{1: a, \"1\": b, 1.0: c, true: d, ~: f, \"\": g, \"null\": h, \"~\": i}");
    assert_eq!(m.as_mapping().map(Mapping::len), Some(8));
    // any other scalar key is compared by its text, quoted or not, so these
    // are duplicates
    for t in [
        "{true: a, \"true\": b}",
        "{1.0: a, \"1.0\": b}",
        "{yes: a, \"yes\": b}",
        "{.nan: a, .nan: b}",
        "{!foo a: 1, a: 2}",
    ] {
        assert!(value(t).is_err(), "{t:?}");
    }
    // and the order of a mapping is the document's
    let keys: Vec<String> = v("z: 1\na: 2\nm: 3\n")
        .as_mapping()
        .unwrap()
        .keys()
        .map(|k| k.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(keys, ["z", "a", "m"]);
}

/// The library takes a key with a local tag and its untagged twin for two
/// keys; a typed map would keep the last value.
#[test]
fn a_tagged_key_repeats_its_untagged_twin() {
    type Map = BTreeMap<String, u8>;
    for t in [
        "{!foo a: 1, a: 2}",
        "{a: 1, !foo a: 2}",
        "{!foo a: 1, !bar a: 2}",
        "{!str a: 1, a: 2}",
        "{!int 0x1F: 1, 31: 2}",
        "{!foo true: 1, \"true\": 2}",
    ] {
        for profile in [Profile::Config, Profile::Document, Profile::DocumentMerged] {
            let e = from_str::<Map>(t, profile).unwrap_err().to_string();
            assert!(e.contains("duplicate mapping key"), "{t:?}: {e}");
            assert!(from_str_opt::<Map>(t, profile).is_err(), "{t:?}");
        }
        assert!(value(t).is_err(), "{t:?}");
        assert!(value_merged(t).is_err(), "{t:?}");
    }
    // nested, below a mapping that is fine
    assert!(
        from_str::<BTreeMap<String, Map>>("x: {b: 1}\ny: {!foo a: 1, a: 2}\n", Profile::Config)
            .is_err()
    );
    // a key the standalone `!` makes a string is not the integer
    assert_eq!(
        v("{! 1: a, 1: b}"),
        map(vec![(s("1"), s("a")), (n(1), s("b"))])
    );
    assert!(value("{! 1: a, \"1\": b}").is_err());
    // an integer or null key is not its quoted spelling, tagged or not, and
    // two merge keys may stand in one mapping
    let m = from_str::<BTreeMap<String, Option<u8>>>("{!foo a: 1, b: 2, ~: 3}", Profile::Config);
    assert!(m.is_err(), "a null into a String key");
    assert_eq!(
        from_str::<Value>("{!foo 1: a, \"1\": b, ~: c, \"null\": d}", Profile::Config)
            .unwrap()
            .as_mapping()
            .map(Mapping::len),
        Some(4)
    );
    let merged: Map = from_str(
        "{!foo a: 1, <<: {b: 2}, <<: {c: 3}}",
        Profile::DocumentMerged,
    )
    .unwrap();
    assert_eq!(merged.len(), 3);
}

/// The node budget is the layer's own number, not the library's default.
#[test]
fn a_document_past_the_node_budget_is_refused() {
    let list = |items: usize| "- 1\n".repeat(items);
    // the list itself is a node
    assert!(value(&list(MAX_NODES - 1)).is_ok());
    assert!(value(&list(MAX_NODES)).is_err());
    assert!(from_str::<Value>(&list(CONFIG_MAX_NODES), Profile::Config).is_err());
}

#[test]
fn aliases_are_expanded() {
    let d = v("a: &x [1, 2]\nb: *x\n");
    assert_eq!(d["a"], d["b"]);
    assert!(value("a: *nope\n").is_err());
}

// ----------------------------------------------------------- merge keys

#[test]
fn a_merge_key_is_an_ordinary_key_in_the_document_profile() {
    let d = v("base: &b {x: 1}\nm:\n  <<: *b\n  y: 2\n");
    assert_eq!(
        d["m"],
        map(vec![(s("<<"), map(vec![(s("x"), n(1))])), (s("y"), n(2))])
    );
}

#[test]
fn a_merge_key_is_refused_by_the_config_profile() {
    assert!(from_str::<Value>("<<: {n: 1}\n", Profile::Config).is_err());
    assert!(conf("n: 1\n<<: {s: x}\n").is_err());
}

#[test]
fn merged_documents_follow_yaml_merge_precedence() {
    let m = |t: &str| value_merged(t).unwrap_or_else(|e| panic!("{t:?}: {e}"));
    // the merged keys are added
    let d = m("b: &b {x: 1, y: 1}\nm:\n  <<: *b\n  z: 2\n");
    assert_eq!(d["m"]["x"], n(1));
    assert_eq!(d["m"]["z"], n(2));
    assert!(d["m"].get("<<").is_none());
    // a local key beats a merged one, before or after the `<<`
    let d = m("b: &b {x: 1}\nm:\n  <<: *b\n  x: 2\n");
    assert_eq!(d["m"]["x"], n(2));
    let d = m("b: &b {x: 1}\nm:\n  x: 2\n  <<: *b\n");
    assert_eq!(d["m"]["x"], n(2));
    // in a list, the earlier map wins
    let defs = "b1: &b1 {x: 1, only1: 1}\nb2: &b2 {x: 2, only2: 2}\n";
    let d = m(&format!("{defs}m:\n  <<: [*b1, *b2]\n"));
    assert_eq!(d["m"]["x"], n(1));
    assert_eq!(d["m"]["only1"], n(1));
    assert_eq!(d["m"]["only2"], n(2));
    let d = m(&format!("{defs}m:\n  <<: [*b2, *b1]\n"));
    assert_eq!(d["m"]["x"], n(2));
    // an inline map merges too, at any level
    assert_eq!(m("<<: {a: 1}\n")["a"], n(1));
    // a local key wins whole: the merged list is not added to it
    let d = m("b: &b {l: [1]}\nm:\n  <<: *b\n  l: [2]\n");
    assert_eq!(d["m"]["l"], Value::from(vec![2u8]));
    // a merge of anything but a mapping or a list of mappings is refused
    for t in [
        "m:\n  <<: 5\n",
        "m:\n  <<: [1]\n",
        "m:\n  <<: x\n",
        "m:\n  <<: ~\n",
        "m:\n  <<:\n  a: 1\n",
        "m:\n  <<: null\n",
        "m:\n  <<: [~]\n",
        "m:\n  <<: [[{a: 1}]]\n",
    ] {
        assert!(value_merged(t).is_err(), "{t:?}");
    }
    // the null merge is the pre-pass's refusal, named as such
    assert!(matches!(
        value_merged("m:\n  <<: ~\n"),
        Err(Error::BadMerge { line: 2, .. })
    ));
    // a merge key nested deeper, or as a sequence item's key, is found too
    assert!(value_merged("l:\n- a: 1\n  <<: ~\n").is_err());
    // a `<<` value that is not the key is not a merge
    assert_eq!(m("a: <<\nb: ~\n")["a"], s("<<"));
    assert_eq!(
        m("l: [<<, ~]\n")["l"],
        Value::from(vec![s("<<"), Value::Null])
    );
    // the document profile keeps a null merge as an ordinary entry
    assert_eq!(v("<<: ~\n")["<<"], Value::Null);
}

#[test]
fn many_aliases_of_few_anchors_read() {
    // three anchors, three hundred services merging them
    let mut merged = String::from(
        "x-a: &a {restart: always}\nx-b: &b {init: true}\nx-c: &c {tty: false}\nservices:\n",
    );
    let mut plain = String::from("x-a: &a {restart: always}\nx-b: &b [1]\nx-c: &c z\nl:\n");
    for i in 0..300 {
        let anchor = ["a", "b", "c"][i % 3];
        merged.push_str(&format!("  s{i}:\n    <<: *{anchor}\n    image: x\n"));
        plain.push_str(&format!("- *{anchor}\n"));
    }
    let d = value_merged(&merged).unwrap();
    assert_eq!(d["services"]["s299"]["tty"], Value::Bool(false));
    assert_eq!(d["services"]["s0"]["restart"], s("always"));
    let d = value(&plain).unwrap();
    assert_eq!(d["l"].as_sequence().map(Vec::len), Some(300));
    // a config read takes the same aliases
    assert!(from_str::<BTreeMap<String, Value>>(&plain, Profile::Config).is_ok());
}

#[test]
fn an_alias_bomb_is_refused() {
    let mut text = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
    let names = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    for w in names.windows(2) {
        let (prev, cur) = (w[0], w[1]);
        text.push_str(&format!(
            "{cur}: &{cur} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"
        ));
    }
    assert!(value(&text).is_err());
    assert!(value_merged(&text).is_err());
    assert!(from_str::<BTreeMap<String, Value>>(&text, Profile::Config).is_err());
}

// ------------------------------------------------------------ line breaks

#[test]
fn unicode_line_breaks_and_control_characters() {
    // a raw NEL, LS or PS is refused by a document read, in every scalar
    // style and in a comment, naming the code point and its position
    for (ch, cp) in [('\u{85}', 0x85), ('\u{2028}', 0x2028), ('\u{2029}', 0x2029)] {
        for text in [
            format!("x: 1\na: \"a{ch}b\"\n"),
            format!("x: 1\na: 'a{ch}b'\n"),
            format!("x: 1\na: a{ch}b\n"),
            format!("x: 1\na: b # c{ch}d\n"),
        ] {
            for read in [value, value_merged] {
                match read(&text) {
                    Err(
                        e @ Error::LineSeparator {
                            code_point,
                            line: 2,
                            ..
                        },
                    ) => {
                        assert_eq!(code_point, cp);
                        let m = e.to_string();
                        assert!(m.contains(&format!("U+{cp:04X}")), "{m}");
                        assert!(!m.contains(ch) && !m.contains("a: "), "{m}");
                    }
                    other => panic!("{text:?}: {other:?}"),
                }
            }
        }
        assert_eq!(
            value(&format!("a: \"a{ch}b\"\n")).unwrap_err().column(),
            Some(6)
        );
        // a typed read of a document profile refuses it too
        assert!(matches!(
            from_str::<BTreeMap<String, String>>(&format!("a: a{ch}b\n"), Profile::DocumentMerged),
            Err(Error::LineSeparator { .. })
        ));
        // a config read keeps it as a character (YAML 1.2)
        let c: BTreeMap<String, String> =
            from_str(&format!("a: \" {ch}b\"\n"), Profile::Config).unwrap();
        assert_eq!(c["a"], format!(" {ch}b"));
        // so does a read of a YAML file compose does not read, a comment
        // included
        for profile in [Profile::Generic, Profile::Config] {
            let g =
                parse_value(&format!("a: x{ch}y # c{ch}d\n"), profile, &Rules::default()).unwrap();
            assert_eq!(g["a"], Value::String(format!("x{ch}y")), "{profile:?}");
        }
    }
    // an escape is not raw: it reads as the character
    assert_eq!(
        scalar("\"a\\x85b\\u2028c\\u2029d\\Ne\\Lf\\Pg\""),
        s("a\u{85}b\u{2028}c\u{2029}d\u{85}e\u{2028}f\u{2029}g")
    );
    // raw C0 controls and DEL are refused in every style; tab is kept
    for ch in ['\u{1}', '\u{1b}', '\u{7f}'] {
        for style in ["\"a{}b\"", "'a{}b'", "a{}b"] {
            let t = format!("a: {}\n", style.replace("{}", &ch.to_string()));
            assert!(value(&t).is_err(), "{t:?}");
        }
    }
    assert_eq!(scalar("\"a\tb\""), s("a\tb"));
    // escapes decode
    assert_eq!(scalar("\"\\x01\\u00e9\\n\""), s("\u{1}\u{e9}\n"));
}

// ---------------------------------------------------------------- errors

#[test]
fn errors_are_one_line_with_a_position_and_do_not_quote_the_value() {
    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct Loki {
        url: u32,
    }
    let e = from_str::<Loki>("url: http://user:secret@host/\n", Profile::Config).unwrap_err();
    let m = e.to_string();
    assert!(!m.contains("secret"), "{m}");
    assert!(!m.contains('\n'), "{m}");
    assert_eq!((e.line(), e.column()), (Some(1), Some(6)));
    let e = value("a: 1\nb: [\n").unwrap_err();
    assert!(matches!(e, Error::Parse(_)));
    assert!(!e.to_string().contains('\n'), "{e}");
    assert!(e.line().is_some());
    let e = value("a: 1\na: 2\n").unwrap_err();
    assert_eq!(e.line(), Some(2));
    // the library's user wording, with no hint about its own options
    let cases = [
        (
            "n: 1\nn: 2\n",
            "duplicate mapping key `n` is not allowed here at line 2, column 1",
        ),
        ("n: x\n", "invalid u32 at line 1, column 4"),
        (
            "n: 1\nzz: 1\n",
            "unknown field `zz`, expected one of `n`, `s`, `b` at line 2, column 1",
        ),
        ("s: x\n", "missing field `n` at line 1, column 1"),
        (
            "n: 1\n---\nn: 2\n",
            "only single YAML document expected but multiple found at line 3, column 1",
        ),
        // a syntax error inside a value the target reads
        // typed is reported as the type it expected
        ("n: [", "expected string scalar at line 1, column 4"),
        ("n: [1]\n", "expected string scalar at line 1, column 4"),
        (
            "n: 1\n<<: {s: x}\n",
            "merge key not allowed here at line 2, column 1",
        ),
        (
            "n: 1\nb: yes\n",
            "invalid boolean (true or false expected) at line 2, column 4",
        ),
        // a type error names what was expected, never the value found
        (
            "http://user:secret@host/",
            "expected mapping start at line 1, column 1",
        ),
        (
            "n: 1\nb: {x: http://user:secret@host/}\n",
            "expected string scalar at line 2, column 4",
        ),
    ];
    let got: Vec<(&str, String)> = cases
        .iter()
        .map(|(text, _)| (*text, conf(text).map(drop).unwrap_err().to_string()))
        .collect();
    let want: Vec<(&str, String)> = cases.iter().map(|(t, w)| (*t, w.to_string())).collect();
    assert_eq!(got, want);
}

// --------------------------------------------------------- the pre-pass

#[test]
fn rules_refuse_before_parsing() {
    let tags = Rules {
        tags: Some(&["override", "reset"]),
        ..Rules::default()
    };
    assert!(matches!(
        parse_value("a: !foo x\n", Profile::DocumentMerged, &tags),
        Err(Error::Tag { .. })
    ));
    assert_eq!(
        parse_value("a: !reset []\n", Profile::DocumentMerged, &tags).unwrap()["a"],
        Value::Sequence(vec![])
    );
    let zeros = Rules {
        leading_zero_ints: true,
        ..Rules::default()
    };
    assert!(matches!(
        from_str_with::<Conf>("n: 0644\n", Profile::Config, &zeros),
        Err(Error::AmbiguousNumber { .. })
    ));
    assert_eq!(
        from_str_opt_with::<Conf>("", Profile::Config, &zeros).unwrap(),
        None
    );
}

#[test]
fn from_slice_wants_utf8() {
    assert_eq!(from_slice::<Conf>(b"n: 4\n", Profile::Config).unwrap().n, 4);
    assert!(matches!(
        from_slice::<Conf>(b"n: \xff\n", Profile::Config),
        Err(Error::Encoding(_))
    ));
}

// -------------------------------------------------------------- from_value

#[derive(Debug, Deserialize, PartialEq)]
enum Shape {
    Unit,
    New(u8),
    Tuple(u8, u8),
    Struct { a: String },
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Typed {
    name: String,
    port: Option<u16>,
    tags: Vec<String>,
    shapes: Vec<Shape>,
}

#[test]
fn from_value_reads_structs_options_and_enums() {
    let d = v(
        "name: x\nport: 80\ntags: [a, b]\nshapes: [Unit, {New: 1}, {Tuple: [1, 2]}, {Struct: {a: z}}]\n",
    );
    let t: Typed = from_value(d).unwrap();
    assert_eq!(
        t,
        Typed {
            name: "x".into(),
            port: Some(80),
            tags: vec!["a".into(), "b".into()],
            shapes: vec![
                Shape::Unit,
                Shape::New(1),
                Shape::Tuple(1, 2),
                Shape::Struct { a: "z".into() }
            ],
        }
    );
    let t: Typed = from_value(v("name: x\nport: ~\ntags: []\nshapes: []\n")).unwrap();
    assert_eq!(t.port, None);
    for bad in [
        "name: x\ntags: []\nshapes: []\nother: 1\n",
        "name: x\nport: 70000\ntags: []\nshapes: []\n",
        "name: x\ntags: []\nshapes: [Nope]\n",
        "name: x\ntags: []\nshapes: [{New: 1, Unit: ~}]\n",
        "tags: []\nshapes: []\n",
    ] {
        assert!(from_value::<Typed>(v(bad)).is_err(), "{bad:?}");
    }
}

// ---------------------------------------------------------------- output

fn out(text: &str) -> String {
    to_string(&v(text)).unwrap()
}

#[test]
fn output_is_block_style_with_compact_sequences() {
    let doc = "image: nginx\nports:\n  - \"80:80\"\n  - \"443:443\"\nenvironment:\n  A: b\ndeploy:\n  resources:\n    limits:\n      cpus: '0.5'\nnested_list:\n  - - y\n    - z\n  - k: v\n    k2: v2\n";
    assert_eq!(
        out(doc),
        "image: nginx\nports:\n- 80:80\n- 443:443\nenvironment:\n  A: b\ndeploy:\n  resources:\n    limits:\n      cpus: \"0.5\"\nnested_list:\n- - \"y\"\n  - z\n- k: v\n  k2: v2\n"
    );
    assert_eq!(
        out("zebra: 1\nalpha: 2\nmid: 3\n"),
        "zebra: 1\nalpha: 2\nmid: 3\n"
    );
    assert_eq!(
        out("config:\n  - subnet: 10.0.0.0/24\n    gateway: 10.0.0.1\n"),
        "config:\n- subnet: 10.0.0.0/24\n  gateway: \"10.0.0.1\"\n"
    );
}

#[test]
fn output_of_multiline_and_long_strings() {
    let doc = "a: \"line one\\nline two\\n\"\nb: |\n  first\n  second\nc: |-\n  first\n  second\nd: \"no trailing\\nnewline\"\ne: >\n  folded\n  text\n";
    assert_eq!(
        out(doc),
        "a: |\n  line one\n  line two\nb: |\n  first\n  second\nc: |-\n  first\n  second\nd: |-\n  no trailing\n  newline\ne: |\n  folded text\n"
    );
    let long = "a".repeat(150);
    let spaced = format!("{} bbb ccc ddd", "a".repeat(110));
    assert_eq!(
        out(&format!("long: \"{long}\"\nspaced: \"{spaced}\"\n")),
        format!("long: {long}\nspaced: {spaced}\n")
    );
}

#[test]
fn output_quotes_strings_that_would_read_back_as_another_type() {
    let doc = "a: \"on\"\nb: \"yes\"\nc: \"0644\"\nd: \"1.0\"\ne: \"null\"\nf: \"true\"\ng: \"~\"\nh: \"\"\ni: \"a: b\"\nj: \"a #b\"\nk: \" lead\"\nl: \"@x\"\nm: \"*x\"\nn: \"- x\"\no: \"!x\"\np: \"&x\"\nq: \"%x\"\nr: \"{x\"\ns: \"42\"\nt: \"false\"\nu: \"-1\"\nv: \"1e3\"\nw: \".inf\"\nx: \"0x1F\"\ny: \"1:30\"\nz: plain\n";
    assert_eq!(
        out(doc),
        "a: \"on\"\nb: \"yes\"\nc: \"0644\"\nd: \"1.0\"\ne: \"null\"\nf: \"true\"\ng: \"~\"\nh: \"\"\ni: \"a: b\"\nj: \"a #b\"\nk: \" lead\"\nl: \"@x\"\nm: \"*x\"\n\"n\": \"- x\"\no: \"!x\"\np: \"&x\"\nq: \"%x\"\nr: \"{x\"\ns: \"42\"\nt: \"false\"\nu: \"-1\"\nv: \"1e3\"\nw: \".inf\"\nx: \"0x1F\"\n\"y\": \"1:30\"\nz: plain\n"
    );
    // every quoted string reads back as the same string
    assert_eq!(v(&out(doc)), v(doc));
}

#[test]
fn output_of_control_and_non_ascii_characters() {
    assert_eq!(
        out("u: \"héllo ✓\"\nt: \"a\\tb\"\nsq: 'it''s'\ndq: \"say \\\"hi\\\"\"\n"),
        "u: héllo ✓\nt: \"a\\tb\"\nsq: it's\ndq: say \"hi\"\n"
    );
}

#[test]
fn output_of_numbers_booleans_and_nulls() {
    assert_eq!(
        out(
            "i: 42\nneg: -7\nf: 1.5\nexp: 1e3\nhex: 0x1F\noct: 0o17\ninf: .inf\nninf: -.inf\nnan: .nan\nbig: 18446744073709551615\nlead_zero: 0777\n"
        ),
        "i: 42\nneg: -7\nf: 1.5\nexp: 1000.0\nhex: 31\noct: 15\n\"inf\": .inf\nninf: -.inf\n\"nan\": .nan\nbig: 18446744073709551615\nlead_zero: \"0777\"\n"
    );
    assert_eq!(
        out("t: true\nf: false\na: null\nb: ~\nc:\n"),
        "t: true\nf: false\na: null\nb: null\nc: null\n"
    );
}

#[test]
fn output_of_empty_collections_and_scalar_roots() {
    assert_eq!(
        out("m: {}\nl: []\nnested:\n  m: {}\n"),
        "m: {}\nl: []\nnested:\n  m: {}\n"
    );
    assert_eq!(to_string(&Value::Mapping(Mapping::new())).unwrap(), "{}\n");
    assert_eq!(to_string(&Value::Sequence(vec![])).unwrap(), "[]\n");
    assert_eq!(to_string(&Value::Null).unwrap(), "null\n");
    assert_eq!(to_string(&s("hello")).unwrap(), "hello\n");
    assert_eq!(to_string(&n(3)).unwrap(), "3\n");
    assert_eq!(to_string(&s("on")).unwrap(), "\"on\"\n");
    assert_eq!(to_string(&s("1.0")).unwrap(), "\"1.0\"\n");
    assert_eq!(to_string(&Value::Bool(true)).unwrap(), "true\n");
}

#[test]
fn output_of_typed_keys() {
    assert_eq!(
        out("1: one\ntrue: tkey\n2.5: fkey\n~: nullkey\n'2': strkey\n"),
        "1: one\ntrue: tkey\n2.5: fkey\nnull: nullkey\n\"2\": strkey\n"
    );
}

#[test]
fn output_of_a_typed_struct() {
    #[derive(Serialize)]
    struct Out {
        name: &'static str,
        list: Vec<u8>,
        empty: BTreeMap<String, u8>,
        none: Option<u8>,
    }
    assert_eq!(
        to_string(&Out {
            name: "x",
            list: vec![1, 2],
            empty: BTreeMap::new(),
            none: None,
        })
        .unwrap(),
        "name: x\nlist:\n- 1\n- 2\nempty: {}\nnone: null\n"
    );
}

#[test]
fn output_round_trips() {
    for doc in [
        "a:\n  b: [1, 2.5, x, 'on', '', ~, true]\n  c: {d: \"multi\\nline\"}\n",
        "- - a\n  - b\n- {}\n- []\n",
        "k: \" spaced \"\nl: \"tab\\there\"\nm: \"trailing\\n\\n\"\n",
        // the writer escapes NEL, LS and PS, so a document read takes its
        // output back
        "s: \"a\\x85b\\u2028c\\u2029\"\n",
        "? [a, b]\n: complex\n{x: 1}: map key\n",
        "a: \"  leading\\n  indented\\n\"\n",
    ] {
        let first = v(doc);
        let text = to_string(&first).unwrap();
        assert_eq!(v(&text), first, "{doc:?} -> {text:?}");
    }
    // a hand-built mapping with the keys "true" and true writes text a read
    // refuses as a duplicate
    let built = map(vec![(s("true"), n(1)), (Value::Bool(true), n(2))]);
    assert!(value(&to_string(&built).unwrap()).is_err());
}

#[test]
fn layer_edge_behaviours() {
    // `0b` is an integer when untyped
    assert_eq!(scalar("0b101"), n(5));
    // a `|` block that ends the text without a line break gains one
    assert_eq!(v("a: |\n  x")["a"], s("x\n"));
    // a lone document end is an empty document
    assert_eq!(v("...\n"), Value::Null);
    // a float literal past f64 is .inf
    assert!(scalar("1e400").as_f64().is_some_and(f64::is_infinite));
    // only a plain `<<` merges
    assert_eq!(
        value_merged("m:\n  '<<': {a: 1}\n").unwrap()["m"]["<<"]["a"],
        n(1)
    );
    // two merge keys both merge
    let d = value_merged("m:\n  <<: {a: 1}\n  <<: {b: 2}\n").unwrap();
    assert_eq!((&d["m"]["a"], &d["m"]["b"]), (&n(1), &n(2)));
    // a merge inside a merged anchor is applied
    let d = value_merged("b: &b\n  <<: {inner: 1}\n  own: 2\nm:\n  <<: *b\n").unwrap();
    assert_eq!(d["m"]["inner"], n(1));
    // a global tag is ignored; a `!!timestamp` node is refused
    assert_eq!(
        v("%TAG !e! tag:example.com,2000:\n---\na: !e!x 1\n")["a"],
        n(1)
    );
    assert!(value("a: !!timestamp 2001-12-14\n").is_err());
    // a BOM inside the document is refused
    assert!(value("a: \u{feff}x\n").is_err());
    // a float past the plain range is written in exponent form
    assert_eq!(to_string(&Value::from(1e16)).unwrap(), "1.0e+16\n");
    assert_eq!(Number::from(1e16).to_string(), "1e16");
}

#[test]
fn tag_sites_name_each_custom_tag_by_its_path() {
    let sites = |text: &str| -> Vec<(Vec<String>, String)> {
        scan::tag_sites(text)
            .into_iter()
            .map(|s| (s.path, s.tag))
            .collect()
    };
    let p = |steps: &[&str]| steps.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        sites("services:\n  web:\n    ports: !override\n      - 80\n    env: !reset []\n"),
        [
            (
                p(&["s\"services\"", "s\"web\"", "s\"ports\""]),
                "!override".to_string()
            ),
            (
                p(&["s\"services\"", "s\"web\"", "s\"env\""]),
                "!reset".to_string()
            ),
        ]
    );
    // A list item, a key, the root; core-schema tags are not listed.
    assert_eq!(
        sites("a: [x, !t y]\n!k b: !!str 1\n"),
        [
            (p(&["s\"a\"", "[1]"]), "!t".to_string()),
            (p(&["s\"b\"", "?"]), "!k".to_string()),
        ]
    );
    assert_eq!(sites("!root {a: 1}\n"), [(p(&[]), "!root".to_string())]);
    // A key is named by its kind and text as the reader types it.
    assert_eq!(sites("1: !t x\n")[0].0, p(&["i\"1\""]));
    // Nodes inside a collection key are not visited; a syntax error ends
    // the walk.
    assert!(sites("? [!t a]\n: b\n").is_empty());
    assert_eq!(sites("a: !t x\nb: [\n").len(), 1);
}

#[test]
fn a_tag_site_exists_in_a_value_that_has_its_node() {
    let site = |text: &str| scan::tag_sites(text).remove(0);
    let ports = site("services:\n  web:\n    ports: !override [80]\n");
    assert!(ports.exists_in(&v("services: {web: {ports: [80, 443]}}\n")));
    assert!(!ports.exists_in(&v("services: {web: {image: x}}\n")));
    assert!(!ports.exists_in(&v("services: [web]\n")));
    let item = site("a: [x, !t y]\n");
    assert!(item.exists_in(&v("a: [x, z]\n")));
    assert!(!item.exists_in(&v("a: [x]\n")));
    let key = site("!k b: 1\n");
    assert!(key.exists_in(&v("b: 2\n")));
    assert!(!key.exists_in(&v("c: 2\n")));
    assert!(site("1: !t x\n").exists_in(&v("1: y\n")));
    assert!(!site("1: !t x\n").exists_in(&v("'1': y\n")));
}

// ------------------------------------------------------------ comments

/// `count` comment lines, each indented by `indent`.
fn comment_run(count: usize, indent: &str) -> String {
    (0..count)
        .map(|i| format!("{indent}# note {i}\n"))
        .collect()
}

/// More comment lines than the parser's cap on buffered comments, which is a
/// default of the library and may change on an upgrade: re-check that this
/// stays above it.
const LONG_RUN: usize = 2000;

/// Documents holding a long run of comments where the parser looks ahead:
/// between a key and its block value, before a key, between entries, between
/// a nested block and the next key, and at the end.
fn commented_documents() -> Vec<String> {
    let run = |indent| comment_run(LONG_RUN, indent);
    vec![
        format!("a:\n{}  b: 2\n", run("  ")),
        format!("a:\n{}  - x\n", run("  ")),
        format!("a:\n  - x\n{}  - y\n", run("  ")),
        format!("a:\n  - x\n{}b: 2\n", run("")),
        format!("a: 1\n{}b: 2\n", run("")),
        format!("{}a: 1\n", run("")),
        format!("a:\n  b:\n    c: x\n{}  d: 2\n", run("    ")),
        format!("a: 1\n{}", run("")),
        format!("a:\n- x\n{}- y\n", run("")),
        format!("a: [1,\n{}  2]\n", run("  ")),
    ]
}

#[test]
fn a_long_run_of_comments_never_refuses_a_document() {
    for text in commented_documents() {
        for profile in [
            Profile::Config,
            Profile::Document,
            Profile::DocumentMerged,
            Profile::Generic,
        ] {
            parse_value(&text, profile, &Rules::default())
                .unwrap_or_else(|e| panic!("{profile:?} {}: {e}", &text[..text.len().min(40)]));
        }
    }
}

#[test]
fn a_document_with_a_long_run_of_comments_reads_as_without_them() {
    let run = comment_run(LONG_RUN, "  ");
    assert_eq!(
        v(&format!("a:\n{run}  b: 2\n")),
        v("a:\n  b: 2\n"),
        "between a key and its block mapping"
    );
    assert_eq!(v(&format!("a:\n{run}  - x\n")), v("a:\n  - x\n"));
    assert_eq!(
        conf(&format!("n: 1\n{}s: x\n", comment_run(LONG_RUN, ""))).unwrap(),
        Conf {
            n: 1,
            s: Some("x".into()),
            b: None
        }
    );
}
