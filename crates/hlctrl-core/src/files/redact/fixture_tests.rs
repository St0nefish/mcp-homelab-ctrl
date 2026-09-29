//! Fixture-driven tests for the masking engine.
//!
//! Fixtures live in `tests/fixtures/redact/`. Each input `<name>.<ext>` is
//! paired with:
//!
//! - `<name>.masked.<ext>` — the exact masked output under the default spec;
//! - `<name>.<ext>.classes` — one `<class>\t<path>` line per value node.
//!
//! Adding a case is adding those files. `REDACT_BLESS=1 cargo test -p
//! hlctrl-core fixture` (re)writes the golden files from the current output;
//! review the diff before committing it.
//!
//! Every fake secret carries the marker `CANARY`; no masked output and no
//! refusal message may contain it. Files in `refuse/` must fail analysis.

use std::path::{Path, PathBuf};

use super::*;
use crate::inventory::InlineSecrets;

const CANARY: &str = "CANARY";

/// A replacement secret: random-looking (so a node masked only by the value
/// test stays masked) and full of characters that need escaping.
const NEW_SECRET: &str = "CANARY-NEW-9fQ2xLr7Vb3kZp8Wq\"é\\x\u{1}#:'";

const REFERENCE: &str = "{{ secret \"/run/secrets/rotated\" }}";

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/redact")
}

fn spec() -> RedactSpec {
    RedactSpec {
        mask_keys: vec![],
        mask_paths: vec![],
        unmask_keys: vec![],
        unmask_paths: vec![],
        inline_secrets: InlineSecrets::Allow,
        reference: None,
    }
}

struct Fixture {
    name: String,
    input: String,
    golden_path: PathBuf,
    classes_path: PathBuf,
}

fn fixtures() -> Vec<Fixture> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir()).expect("fixture dir") {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if !path.is_file() || name.contains(".masked.") || name.ends_with(".classes") {
            continue;
        }
        let (stem, ext) = name.rsplit_once('.').expect("fixture has an extension");
        out.push(Fixture {
            input: std::fs::read_to_string(&path).expect("read fixture"),
            golden_path: dir().join(format!("{stem}.masked.{ext}")),
            classes_path: dir().join(format!("{name}.classes")),
            name,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    assert!(out.len() >= 5, "fixtures missing");
    out
}

fn crlf(s: &str) -> String {
    s.replace('\n', "\r\n")
}

fn is_yaml(name: &str) -> bool {
    name.ends_with(".yml") || name.ends_with(".yaml")
}

/// One line per value node, then one per alias (`masked-alias` when it
/// refers to a masked value or reference, else `alias`).
fn classes_text(a: &Analysis) -> String {
    let nodes = a.nodes().iter().map(|n| {
        let class = match n.class {
            Class::Masked => "masked",
            Class::Reference => "reference",
            Class::Visible => "visible",
        };
        format!("{class}\t{}\n", format_path(&n.node.path))
    });
    let aliases = a.aliases().iter().map(|al| {
        let class = if al.masked { "masked-alias" } else { "alias" };
        format!("{class}\t{}\n", format_path(&al.alias.path))
    });
    nodes.chain(aliases).collect()
}

fn bless() -> bool {
    std::env::var_os("REDACT_BLESS").is_some()
}

fn read_golden(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e} (run with REDACT_BLESS=1)", path.display()))
}

/// No run of 8+ characters of any masked value appears in the masked output,
/// unless that run also appears in the input outside every masked value (a
/// key, a comment, a visible value) — text the agent is shown anyway.
fn assert_no_fragments(name: &str, input: &str, a: &Analysis, masked: &str) {
    let mut outside = String::new();
    let mut pos = 0;
    for r in a.masked_ranges() {
        outside.push_str(&input[pos..r.start]);
        outside.push('\u{0}');
        pos = r.end;
    }
    outside.push_str(&input[pos..]);
    for n in a.nodes().iter().filter(|n| n.class == Class::Masked) {
        let chars: Vec<char> = n.node.value.chars().collect();
        for w in chars.windows(8) {
            let frag: String = w.iter().collect();
            assert!(
                !masked.contains(&frag) || outside.contains(&frag),
                "{name}: fragment {frag:?} of masked {} leaked",
                format_path(&n.node.path)
            );
        }
    }
}

#[test]
fn fixture_masks_to_golden() {
    for f in fixtures() {
        let a = analyze(&f.name, &f.input, &spec()).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        let masked = mask(&f.input, &a).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        let classes = classes_text(&a);
        if bless() {
            std::fs::write(&f.golden_path, &masked).unwrap();
            std::fs::write(&f.classes_path, &classes).unwrap();
        }
        assert_eq!(
            masked,
            read_golden(&f.golden_path),
            "{}: masked output",
            f.name
        );
        assert_eq!(classes, read_golden(&f.classes_path), "{}: classes", f.name);
        assert!(!masked.contains(CANARY), "{}: canary leaked", f.name);
        assert_no_fragments(&f.name, &f.input, &a, &masked);
        assert!(
            !format!("{a:?}").contains(CANARY),
            "{}: Debug leaks",
            f.name
        );
    }
}

#[test]
fn fixture_masks_to_golden_with_crlf() {
    for f in fixtures().into_iter().filter(|f| is_yaml(&f.name)) {
        let input = crlf(&f.input);
        let a = analyze(&f.name, &input, &spec()).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        let masked = mask(&input, &a).unwrap_or_else(|e| panic!("{}: {e}", f.name));
        assert_eq!(
            masked,
            crlf(&read_golden(&f.golden_path)),
            "{} (CRLF)",
            f.name
        );
        assert_eq!(
            classes_text(&a),
            read_golden(&f.classes_path),
            "{} (CRLF)",
            f.name
        );
        assert!(!masked.contains(CANARY));
    }
}

/// Every fixture must hide something and show something (except the
/// all-visible control), so a fixture cannot pass by masking nothing or
/// everything.
#[test]
fn fixtures_exercise_both_classes() {
    for f in fixtures() {
        let a = analyze(&f.name, &f.input, &spec()).unwrap();
        let masked = a
            .nodes()
            .iter()
            .filter(|n| n.class == Class::Masked)
            .count();
        let visible = a
            .nodes()
            .iter()
            .filter(|n| n.class == Class::Visible)
            .count();
        if f.name.starts_with("no-secrets") {
            assert_eq!(masked, 0);
            assert_eq!(mask(&f.input, &a).unwrap(), f.input, "round trip");
        } else {
            assert!(masked > 0 && visible > 0, "{}", f.name);
        }
    }
}

fn check_only_target_changed(name: &str, before: &Analysis, after: &Analysis, target: usize) {
    assert_eq!(before.nodes().len(), after.nodes().len(), "{name}");
    for (i, (b, a)) in before.nodes().iter().zip(after.nodes()).enumerate() {
        assert_eq!(b.node.path, a.node.path, "{name}");
        if i != target {
            let at = format_path(&b.node.path);
            assert_eq!(b.node.value, a.node.value, "{name}: {at}");
            assert_eq!(b.class, a.class, "{name}: {at}");
        }
    }
}

#[test]
fn fixture_splice_every_masked_node() {
    for f in fixtures() {
        let mut variants = vec![(f.input.clone(), read_golden(&f.golden_path))];
        if is_yaml(&f.name) {
            variants.push((crlf(&f.input), crlf(&read_golden(&f.golden_path))));
        }
        for (input, golden) in variants {
            let a = analyze(&f.name, &input, &spec()).unwrap();
            for (i, n) in a.nodes().iter().enumerate() {
                if n.class != Class::Masked {
                    continue;
                }
                let at = format_path(&n.node.path);
                let out = splice(&input, &a, &n.node.path, NEW_SECRET)
                    .unwrap_or_else(|e| panic!("{} {at}: {e}", f.name));
                let b = analyze(&f.name, &out, &spec()).unwrap();
                check_only_target_changed(&f.name, &a, &b, i);
                assert_eq!(b.nodes()[i].node.value, NEW_SECRET, "{} {at}", f.name);
                assert_eq!(b.nodes()[i].class, Class::Masked, "{} {at}", f.name);
                // Rotating a secret does not change the masked view.
                assert_eq!(mask(&out, &b).unwrap(), golden, "{} {at}", f.name);
                if f.name.ends_with(".json") {
                    serde_json::from_str::<serde_json::Value>(&out).expect("still JSON");
                }
            }
        }
    }
}

#[test]
fn fixture_reference_every_masked_node() {
    for f in fixtures() {
        let a = analyze(&f.name, &f.input, &spec()).unwrap();
        for (i, n) in a.nodes().iter().enumerate() {
            if n.class != Class::Masked {
                continue;
            }
            let at = format_path(&n.node.path);
            let out = replace_with_reference(&f.input, &a, &n.node.path, REFERENCE)
                .unwrap_or_else(|e| panic!("{} {at}: {e}", f.name));
            let b = analyze(&f.name, &out, &spec()).unwrap();
            check_only_target_changed(&f.name, &a, &b, i);
            assert_eq!(b.nodes()[i].class, Class::Reference, "{} {at}", f.name);
            assert_eq!(b.nodes()[i].node.value, REFERENCE);
            // The reference is shown as written; the rest stays masked.
            let masked = mask(&out, &b).unwrap();
            let written = if f.name.ends_with(".json") {
                serde_json::to_string(REFERENCE).unwrap()
            } else {
                format!("'{REFERENCE}'")
            };
            assert!(masked.contains(&written), "{} {at}", f.name);
            assert!(!masked.contains(CANARY), "{} {at}", f.name);
        }
    }
}

#[test]
fn refusals_do_not_leak() {
    let mut count = 0;
    for entry in std::fs::read_dir(dir().join("refuse")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.contains(CANARY),
            "{name}: refusal fixture needs a canary"
        );
        let err = analyze(&name, &content, &spec()).expect_err(&name);
        assert!(matches!(err, HlError::Denied { .. }), "{name}: {err:?}");
        let text = format!("{err} {err:?}");
        assert!(!text.contains(CANARY), "{name}: refusal leaks: {text}");
        count += 1;
    }
    assert!(count >= 8);
}

fn authelia() -> (String, Analysis) {
    let content = std::fs::read_to_string(dir().join("authelia.yml")).unwrap();
    let a = analyze("configuration.yml", &content, &spec()).unwrap();
    (content, a)
}

fn p(s: &str) -> Vec<PathPart> {
    parse_path(s).unwrap()
}

#[test]
fn rewrite_refusals_do_not_leak() {
    let (content, a) = authelia();
    let secret = "identity_providers.oidc.clients[0].client_secret";
    let cases: Vec<(&str, HlError)> = vec![
        (
            "visible target",
            splice(
                &content,
                &a,
                &p("identity_providers.oidc.clients[0].client_id"),
                "x",
            )
            .unwrap_err(),
        ),
        (
            "reference target",
            splice(&content, &a, &p("identity_providers.oidc.jwks[0].key"), "x").unwrap_err(),
        ),
        (
            "missing target",
            splice(&content, &a, &p("nope.client_secret"), "x").unwrap_err(),
        ),
        (
            "mapping target",
            splice(&content, &a, &p("identity_providers.oidc"), "x").unwrap_err(),
        ),
        (
            "stale analysis",
            splice(&format!("{content}\n"), &a, &p(secret), "x").unwrap_err(),
        ),
        (
            "reference with quote",
            replace_with_reference(&content, &a, &p(secret), "{{ secret '/x' }}").unwrap_err(),
        ),
        (
            "reference not a template",
            replace_with_reference(&content, &a, &p(secret), "CANARY-plain").unwrap_err(),
        ),
        (
            "reference with extra braces",
            replace_with_reference(&content, &a, &p(secret), "{{ a }}CANARY{{ b }}").unwrap_err(),
        ),
        (
            "reference to visible",
            replace_with_reference(&content, &a, &p("totp.secret_size"), REFERENCE).unwrap_err(),
        ),
        (
            "mask with stale analysis",
            mask("other: 1\n", &a).unwrap_err(),
        ),
    ];
    for (what, err) in cases {
        let text = format!("{err} {err:?}");
        assert!(!text.contains(CANARY), "{what}: {text}");
        match what {
            "missing target" | "mapping target" => {
                assert!(matches!(err, HlError::NotFound { .. }), "{what}: {err:?}")
            }
            _ => assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{what}: {err:?}"
            ),
        }
    }
}

#[test]
fn splice_each_style_changes_only_that_value() {
    let (content, a) = authelia();
    let cases = [
        (
            "identity_validation.reset_password.jwt_secret",
            ScalarStyle::SingleQuoted,
        ),
        (
            "authentication_backend.ldap.password",
            ScalarStyle::DoubleQuoted,
        ),
        ("session.secret", ScalarStyle::Plain),
        ("storage.encryption_key", ScalarStyle::Folded),
        ("storage.postgres.password", ScalarStyle::Literal),
        (
            "identity_providers.oidc.clients[3].client_secret",
            ScalarStyle::Literal,
        ),
        ("last_key", ScalarStyle::Plain),
    ];
    for (path, style) in cases {
        let n = find(&a, &p(path)).expect(path);
        assert_eq!(n.node.kind, NodeKind::Scalar(style), "{path}");
        let value = "rotated value\nwith a newline";
        let out = splice(&content, &a, &p(path), value).unwrap();
        let b = analyze("c.yml", &out, &spec()).unwrap();
        assert_eq!(find(&b, &p(path)).unwrap().node.value, value);
        let changed: Vec<_> = a
            .nodes()
            .iter()
            .zip(b.nodes())
            .filter(|(x, y)| x.node.value != y.node.value)
            .map(|(x, _)| format_path(&x.node.path))
            .collect();
        assert_eq!(changed, vec![path.to_string()]);
        // Comments and layout around the value survive.
        assert!(out.contains("# comment after a single-quoted secret"));
        assert!(out.contains("# comment after a double-quoted secret"));
    }
}

#[test]
fn rewrites_are_byte_exact() {
    let src = "a_key: |  # hdr\n  CANARY-x\n  more\n\nb_key: 'CANARY-y'   # c\nc: 1\n";
    let a = analyze("f.yaml", src, &spec()).unwrap();
    assert_eq!(
        splice(src, &a, &p("a_key"), "new").unwrap(),
        "a_key: \"new\"  # hdr\n\nb_key: 'CANARY-y'   # c\nc: 1\n"
    );
    assert_eq!(
        splice(src, &a, &p("b_key"), "new").unwrap(),
        "a_key: |  # hdr\n  CANARY-x\n  more\n\nb_key: \"new\"   # c\nc: 1\n"
    );
    assert_eq!(
        replace_with_reference(src, &a, &p("b_key"), REFERENCE).unwrap(),
        format!("a_key: |  # hdr\n  CANARY-x\n  more\n\nb_key: '{REFERENCE}'   # c\nc: 1\n")
    );
    assert_eq!(
        mask(src, &a).unwrap(),
        "a_key: <redacted>  # hdr\n\nb_key: <redacted>   # c\nc: 1\n"
    );
    assert_eq!(
        a.masked_ranges()
            .iter()
            .map(|r| &src[r.clone()])
            .collect::<Vec<_>>(),
        vec!["CANARY-x\n  more", "'CANARY-y'"]
    );
}

#[test]
fn spec_options() {
    let src = "\
db:
  host: db.example.test
  conn: CANARY-a
radarr:
  - url: http://radarr
    auth: CANARY-b
  - url: http://radarr2
    auth: CANARY-c
oidc:
  token_endpoint_auth_method: client_secret_basic
  client_secret: CANARY-d
  lifespans:
    access_token: 1h
";
    let class = |spec: &RedactSpec, path: &str| {
        let a = analyze("f.yaml", src, spec).unwrap();
        find(&a, &p(path)).unwrap().class
    };
    let base = spec();
    assert_eq!(class(&base, "db.conn"), Class::Visible);
    assert_eq!(class(&base, "radarr[1].auth"), Class::Visible);
    assert_eq!(
        class(&base, "oidc.token_endpoint_auth_method"),
        Class::Visible,
        "TOKEN mid-key is not a suffix"
    );
    // Known over-mask: the suffix rule masks a duration named access_token.
    assert_eq!(class(&base, "oidc.lifespans.access_token"), Class::Masked);

    let mut s = spec();
    s.mask_keys = vec![KeyGlob::new("CONN").unwrap()];
    assert_eq!(class(&s, "db.conn"), Class::Masked);
    assert_eq!(class(&s, "db.host"), Class::Visible);

    let mut s = spec();
    s.mask_paths = vec![PathGlob::parse("radarr[*].auth").unwrap()];
    assert_eq!(class(&s, "radarr[0].auth"), Class::Masked);
    assert_eq!(class(&s, "radarr[1].auth"), Class::Masked);
    assert_eq!(class(&s, "radarr[0].url"), Class::Visible);

    let mut s = spec();
    s.unmask_keys = vec![KeyGlob::new("access_token").unwrap()];
    assert_eq!(class(&s, "oidc.lifespans.access_token"), Class::Visible);
    assert_eq!(class(&s, "oidc.client_secret"), Class::Masked);
}

/// The Authelia hashing-parameter block is masked by the ancestor rule by
/// default, and shown only when the rule opts its subtree out — even then a
/// hash under it stays masked.
#[test]
fn unmask_paths_opts_a_subtree_out_of_the_key_test_only() {
    let (content, a) = authelia();
    let base = "authentication_backend.file.password";
    for leaf in ["algorithm", "argon2.variant", "seed_hash"] {
        let path = format!("{base}.{leaf}");
        assert_eq!(find(&a, &p(&path)).unwrap().class, Class::Masked, "{path}");
    }

    let mut s = spec();
    s.unmask_paths = vec![PathGlob::parse(base).unwrap()];
    let b = analyze("configuration.yml", &content, &s).unwrap();
    let class = |path: &str| find(&b, &p(path)).unwrap().class;
    assert_eq!(class(&format!("{base}.algorithm")), Class::Visible);
    assert_eq!(class(&format!("{base}.argon2.variant")), Class::Visible);
    assert_eq!(
        class(&format!("{base}.seed_hash")),
        Class::Masked,
        "the value test is never lifted"
    );
    // Only that subtree: the LDAP password is still a secret.
    assert_eq!(class("authentication_backend.ldap.password"), Class::Masked);
    let masked = mask(&content, &b).unwrap();
    assert!(masked.contains("algorithm: argon2\n"));
    assert!(!masked.contains(CANARY));
}

#[test]
fn ancestor_keys_mask_nested_values() {
    let src = "\
secrets:
  jwt: CANARY-a
password:
  value: CANARY-b
  enabled: true
  length: 32
api_keys:
  - CANARY-c
  - name: CANARY-d
db_credentials:
  user: CANARY-e
public:
  name: visible
";
    let a = analyze("f.yml", src, &spec()).unwrap();
    for (path, class) in [
        ("secrets.jwt", Class::Masked),
        ("password.value", Class::Masked),
        ("password.enabled", Class::Visible),
        ("password.length", Class::Visible),
        ("api_keys[0]", Class::Masked),
        ("api_keys[1].name", Class::Masked),
        ("db_credentials.user", Class::Masked),
        ("public.name", Class::Visible),
    ] {
        assert_eq!(find(&a, &p(path)).unwrap().class, class, "{path}");
    }
}

#[test]
fn unmask_keys_never_lift_the_value_test() {
    let src = "\
lifespans:
  access_token: 1h
other:
  access_token: $argon2id$v=19$m=65536,t=3,p=4$CANARY$aGFzaA
  refresh_token: Zq8Lx2Vb9Pw4Kd7Mf3Hr6TyCANARY
password:
  access_token: 1h
";
    let mut s = spec();
    s.unmask_keys = vec![
        KeyGlob::new("access_token").unwrap(),
        KeyGlob::new("refresh_token").unwrap(),
    ];
    let a = analyze("f.yml", src, &s).unwrap();
    for (path, class) in [
        ("lifespans.access_token", Class::Visible),
        ("other.access_token", Class::Masked),
        ("other.refresh_token", Class::Masked),
        // An unmasked leaf does not lift a secret-named ancestor.
        ("password.access_token", Class::Masked),
    ] {
        assert_eq!(find(&a, &p(path)).unwrap().class, class, "{path}");
    }
    assert!(!mask(src, &a).unwrap().contains(CANARY));
}

#[test]
fn credential_shaped_values_are_masked_under_any_key() {
    for (value, masked) in [
        ("postgres://u:CANARY@db/x", true),
        ("redis://:CANARY@redis:6379", true),
        ("mysql://app:CAN/ARY@db/app", true),
        ("DSN=amqp://u:CANARY@mq", true),
        ("Bearer CANARY", true),
        ("bearer CANARY", true),
        ("Basic Q0FOQVJZ", true),
        ("Token CANARY", true),
        ("Bot CANARY", true),
        ("https://example.test:8443/path", false),
        ("tcp://:9091/", false),
        ("redis://redis:6379/0", false),
        ("Bearer", false),
        ("Tokenized words", false),
    ] {
        let src = format!("url: {}\n", serde_json::to_string(value).unwrap());
        let a = analyze("f.yml", &src, &spec()).unwrap();
        let class = find(&a, &p("url")).unwrap().class;
        assert_eq!(class == Class::Masked, masked, "{value}");
    }
}

#[test]
fn reference_grammar_is_strict() {
    let refs = [
        r#"{{ secret "/run/secrets/x" }}"#,
        r#"{{secret "/x"}}"#,
        r#"{{ fileContent "/config/x.pem" }}"#,
        r#"{{- secret "/x" -}}"#,
        r#"{{ secret "/x" | mindent 10 "|" | msquote }}"#,
        r#"{{ secret "/x" | mindent 2 ">-" }}"#,
        r#"{{ secret "/x" | nindent 4 | indent 2 | trim | quote | squote | mquote }}"#,
        r#"{{ env "SMTP_PASSWORD" }}"#,
        r#"{{ mustEnv "SMTP_PASSWORD" }}"#,
    ];
    let not_refs = [
        r#"{{ "CANARY" }}"#,
        r#"{{ env "X" | default "CANARY" }}"#,
        r#"{{ secret "/x" | default "CANARY" }}"#,
        r#"{{ printf "%s" "CANARY" }}"#,
        r#"{{ secret "/x" }} tail"#,
        r#"{{ secret "/x" "CANARY" }}"#,
        r#"{{ secret }}"#,
        r#"{{ secret "" }}"#,
        r#"{{ secret "/x" | mindent 10 "CANARY" }}"#,
        r#"{{ secret "/x" | mindent "|" }}"#,
        r#"{{ secret "/x\"CANARY" }}"#,
        r#"{{ secret ( "/x" ) }}"#,
        r#"{{ $x := "CANARY" }}"#,
        r#"{{-secret "/x"}}"#,
        r#"{{ secret "Zq8Lx2Vb9Pw4Kd7Mf3Hr6TyCANARY" }}"#,
    ];
    for r in refs {
        assert!(classify::is_reference_text(r), "{r}");
    }
    for r in not_refs {
        assert!(!classify::is_reference_text(r), "{r}");
    }
}

#[test]
fn key_test_spares_numbers_bools_nulls_but_value_test_does_not() {
    let src = "\
secret_size: 32
secret_ratio: 1.5
token_enabled: true
password: null
api_key: ~
pin_password: 12345678
quoted_secret: \"32\"
hash_under_innocuous: $argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA
random_under_innocuous: Zq8Lx2Vb9Pw4Kd7Mf3Hr6Ty
pem_under_innocuous: \"-----BEGIN KEY-----\"
word_under_innocuous: hello
";
    let a = analyze("f.yml", src, &spec()).unwrap();
    let want = [
        ("secret_size", Class::Visible),
        ("secret_ratio", Class::Visible),
        ("token_enabled", Class::Visible),
        ("password", Class::Visible),
        ("api_key", Class::Visible),
        ("pin_password", Class::Masked),
        ("quoted_secret", Class::Masked),
        ("hash_under_innocuous", Class::Masked),
        ("random_under_innocuous", Class::Masked),
        ("pem_under_innocuous", Class::Masked),
        ("word_under_innocuous", Class::Visible),
    ];
    for (path, class) in want {
        assert_eq!(find(&a, &p(path)).unwrap().class, class, "{path}");
    }
}

#[test]
fn unsupported_extensions_refused() {
    for name in ["x.toml", "x.env", "x", "dir.yaml/x.conf", "x.yaml.bak"] {
        let err = analyze(name, "a: 1\n", &spec()).unwrap_err();
        assert!(matches!(err, HlError::Denied { .. }), "{name}");
        assert!(err.to_string().contains("unsupported format"), "{name}");
    }
    assert!(analyze("X.YML", "a: 1\n", &spec()).is_ok());
    assert!(analyze("/a/b.json", "{}", &spec()).is_ok());
}

#[test]
fn templates_are_references_only_when_strict() {
    let src = "\
a: '{{ secret \"/x\" }}'
b: \"prefix {{ secret \\\"/x\\\" }}\"
c_secret: \"{{ secret \\\"/x\\\" }} tail\"
d: {{ secret \"/x\" | mindent 10 \"|\" | msquote }}
e_secret: '{{ \"$argon2id$v=19$abc\" }}'
f_key: |
  {{ secret \"/x\" | mindent 10 \"|\" | msquote }}
";
    let a = analyze("f.yml", src, &spec()).unwrap();
    let want = [
        ("a", Class::Reference),
        ("b", Class::Visible),
        ("c_secret", Class::Masked),
        ("d", Class::Reference),
        ("e_secret", Class::Masked),
        ("f_key", Class::Reference),
    ];
    for (path, class) in want {
        assert_eq!(find(&a, &p(path)).unwrap().class, class, "{path}");
    }
    assert_eq!(find(&a, &p("d")).unwrap().node.kind, NodeKind::BareTemplate);
    // A reference can itself be replaced with another reference.
    let out = replace_with_reference(src, &a, &p("d"), REFERENCE).unwrap();
    assert!(out.contains(&format!("d: '{REFERENCE}'\n")));
}

/// Every prefix of every fixture either is refused or masks cleanly: no
/// panic, and no recognisable part of a planted secret leaks.
#[test]
fn truncated_fixtures_never_panic_or_leak() {
    for f in fixtures() {
        for input in [f.input.clone(), crlf(&f.input)] {
            let cuts: Vec<usize> = (0..=input.len())
                .filter(|&i| input.is_char_boundary(i))
                .collect();
            for cut in cuts {
                let prefix = &input[..cut];
                let Ok(a) = analyze(&f.name, prefix, &spec()) else {
                    continue;
                };
                let Ok(masked) = mask(prefix, &a) else {
                    continue;
                };
                assert_no_fragments(&format!("{}[..{cut}]", f.name), prefix, &a, &masked);
            }
        }
    }
}

#[test]
fn byte_order_mark_and_tabs() {
    for src in [
        "\u{feff}password: CANARY-bom-Qz1\nx: 1\n",
        "x:\t1\npassword:\tCANARY-tab-Qz2\n",
    ] {
        match analyze("f.yaml", src, &spec()) {
            Ok(a) => {
                let masked = mask(src, &a).unwrap();
                assert!(!masked.contains(CANARY), "{src:?} -> {masked:?}");
            }
            Err(e) => assert!(!e.to_string().contains(CANARY)),
        }
    }
}

#[test]
fn hostnames_and_anchored_regexes_are_not_random_looking() {
    let (content, a) = authelia();
    for path in [
        "access_control.rules.0.domain.0",
        "access_control.rules.0.domain.1",
        "access_control.rules.0.domain.2",
        "access_control.rules.1.domain",
        "access_control.rules.1.resources.0",
    ] {
        let parts: Vec<PathPart> = path
            .split('.')
            .map(|s| {
                s.parse()
                    .map_or_else(|_| PathPart::Key(s.into()), PathPart::Index)
            })
            .collect();
        assert_eq!(find(&a, &parts).unwrap().class, Class::Visible, "{path}");
    }
    assert!(
        mask(&content, &a)
            .unwrap()
            .contains("very-long-service-name-for-chat.node.example.test")
    );

    for (src, masked) in [
        // A long base64 token under an innocuous key is still random-looking.
        (
            "note: aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldCB0b2tlbg9Zq3Xk\n",
            true,
        ),
        // Key tests still win over the hostname exemption.
        ("password: app.example.test\n", true),
        ("api_key: '*.example.test'\n", true),
        ("x: token.aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldA\n", true),
    ] {
        let a = analyze("f.yml", src, &spec()).unwrap();
        let key = src.split(':').next().unwrap();
        assert_eq!(
            find(&a, &p(key)).unwrap().class == Class::Masked,
            masked,
            "{src}"
        );
    }
}

#[test]
fn block_narrowing_slices_masked_text_verbatim() {
    use crate::compose_read::{ComposeTarget, extract_text};
    let (content, a) = authelia();
    let m = mask(&content, &a).unwrap();
    let block = |k: &str| extract_text(&m, &ComposeTarget::Block(k.into()), "/x/authelia.yml");
    let (got, label) = block("identity_providers").unwrap();
    let start = m.find("identity_providers:").unwrap();
    let end = m.find("access_control:").unwrap();
    assert_eq!(got, &m[start..end]);
    assert_eq!(label.as_deref(), Some("block:identity_providers"));
    assert!(got.contains("{{ secret"));
    assert!(!got.contains("CANARY"));
    let (last, _) = block("last_key").unwrap();
    assert!(m.ends_with(&last));
    assert!(block("nope").is_err());
}
