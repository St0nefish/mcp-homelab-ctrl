use super::*;

const SAMPLE: &str = "\
# managed by hand
[tank/data]
\tuse_template = production
\trecursive = yes
# keep the rest

[tank/data/scratch]
autosnap = no
autoprune = no

; templates
[template_production]
frequently = 0
hourly = 36
autosnap = yes
autoprune = yes
";

fn ds(s: &str) -> Dataset {
    Dataset::parse(s).unwrap()
}

fn spec() -> Spec {
    Spec::default()
}

fn tpl(n: &str) -> TemplateName {
    TemplateName::parse(n).unwrap()
}

#[test]
fn sections_and_templates_are_listed_in_file_order() {
    let c = Conf::parse(SAMPLE);
    let s = c.sections();
    assert_eq!(
        s.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
        ["tank/data", "tank/data/scratch"]
    );
    assert_eq!(s[0].keys[0].key, "use_template");
    assert_eq!(s[0].keys[0].value, "production");
    let t = c.templates();
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].name, "production");
    assert_eq!(t[0].keys.len(), 4);
}

#[test]
fn a_section_ends_before_the_comments_that_belong_to_the_next() {
    let c = Conf::parse(SAMPLE);
    assert_eq!(
        c.section_text("tank/data"),
        "[tank/data]\n\tuse_template = production\n\trecursive = yes\n"
    );
    assert_eq!(
        c.section_text("tank/data/scratch"),
        "[tank/data/scratch]\nautosnap = no\nautoprune = no\n"
    );
    assert_eq!(c.section_text("tank/none"), "");
}

#[test]
fn removing_a_section_keeps_every_other_byte() {
    let out = Conf::parse(SAMPLE)
        .remove("tank/data/scratch")
        .unwrap()
        .unwrap();
    let expect = SAMPLE.replace("[tank/data/scratch]\nautosnap = no\nautoprune = no\n", "");
    assert_eq!(out, expect);
    assert!(Conf::parse(SAMPLE).remove("tank/none").unwrap().is_none());
}

#[test]
fn setting_a_new_section_appends_after_one_blank_line() {
    let out = Conf::parse(SAMPLE)
        .set(
            "tank/new",
            &Spec {
                autosnap: Some(false),
                autoprune: Some(true),
                ..spec()
            },
        )
        .unwrap();
    assert_eq!(
        out,
        format!("{SAMPLE}\n[tank/new]\nautosnap = no\nautoprune = yes\n")
    );
}

#[test]
fn appending_to_a_file_without_a_final_newline_adds_one() {
    let out = Conf::parse("[a]\nautosnap = yes")
        .set(
            "b",
            &Spec {
                autosnap: Some(false),
                ..spec()
            },
        )
        .unwrap();
    assert_eq!(out, "[a]\nautosnap = yes\n\n[b]\nautosnap = no\n");
    let out = Conf::parse("")
        .set(
            "b",
            &Spec {
                autosnap: Some(false),
                ..spec()
            },
        )
        .unwrap();
    assert_eq!(out, "[b]\nautosnap = no\n");
}

#[test]
fn crlf_files_stay_crlf() {
    let text = "[a]\r\nautosnap = yes\r\n\r\n[b]\r\nautosnap = no\r\n";
    let c = Conf::parse(text);
    assert_eq!(c.section_text("a"), "[a]\r\nautosnap = yes\r\n");
    let out = c
        .set(
            "a",
            &Spec {
                autosnap: Some(false),
                autoprune: Some(true),
                ..spec()
            },
        )
        .unwrap();
    assert_eq!(
        out,
        "[a]\r\nautosnap = no\r\nautoprune = yes\r\n\r\n[b]\r\nautosnap = no\r\n"
    );
    let out = c
        .set(
            "c",
            &Spec {
                autosnap: Some(true),
                ..spec()
            },
        )
        .unwrap();
    assert!(
        out.ends_with("\r\n\r\n[c]\r\nautosnap = yes\r\n"),
        "{out:?}"
    );
    // Exactly one `\r` is part of the terminator: a second one is data.
    let odd = Conf::parse("[a]\nautosnap = yes\r\r\n");
    assert_eq!(odd.sections()[0].keys[0].value, "yes");
}

#[test]
fn replacing_keeps_unmanaged_keys_comments_and_other_sections() {
    let text = "\
[tank/a]
# why
hourly = 5
autosnap = yes
autosnap = no
use_template = old
daily = 7

[other]
autosnap = yes
";
    let c = Conf::parse(text);
    let out = c
        .set(
            "tank/a",
            &Spec {
                autosnap: Some(false),
                recursive: Some(Recursive::Yes),
                ..spec()
            },
        )
        .unwrap();
    assert_eq!(
        out,
        "\
[tank/a]
# why
hourly = 5
autosnap = no
daily = 7
recursive = yes

[other]
autosnap = yes
"
    );
    assert_eq!(c.unmanaged_keys("tank/a"), ["hourly", "daily"]);
}

#[test]
fn a_new_key_in_a_section_with_no_entries_goes_after_the_header() {
    let out = Conf::parse("[a]\n\n[b]\nautosnap = no\n")
        .set(
            "a",
            &Spec {
                autoprune: Some(false),
                ..spec()
            },
        )
        .unwrap();
    assert_eq!(out, "[a]\nautoprune = no\n\n[b]\nautosnap = no\n");
}

#[test]
fn inserting_after_a_last_line_without_a_terminator() {
    let out = Conf::parse("[a]\nautosnap = yes")
        .set(
            "a",
            &Spec {
                autosnap: Some(true),
                autoprune: Some(false),
                ..spec()
            },
        )
        .unwrap();
    assert_eq!(out, "[a]\nautosnap = yes\nautoprune = no");
}

#[test]
fn an_unchanged_request_reproduces_the_file() {
    let text = "[a]\nautosnap = no\nautoprune = yes\n";
    let out = Conf::parse(text)
        .set(
            "a",
            &Spec {
                autosnap: Some(false),
                autoprune: Some(true),
                ..spec()
            },
        )
        .unwrap();
    assert_eq!(out, text);
}

#[test]
fn use_template_must_name_an_existing_template() {
    let c = Conf::parse(SAMPLE);
    let ok = c
        .set(
            "tank/x",
            &Spec {
                use_template: Some(vec![tpl("production")]),
                ..spec()
            },
        )
        .unwrap();
    assert!(ok.ends_with("[tank/x]\nuse_template = production\n"));
    let e = c
        .set(
            "tank/x",
            &Spec {
                use_template: Some(vec![tpl("production"), tpl("nope")]),
                ..spec()
            },
        )
        .unwrap_err();
    assert_eq!(
        e,
        EditError::NoSuchTemplate {
            template: "nope".into()
        }
    );
}

#[test]
fn defaults_missing_name_the_reason_in_the_note() {
    let c = Conf::parse("[tank/a]\nhourly = 3\n");
    let e = c.effective(&ds("tank/a"), Err("mode 0664"));
    assert!(
        e.notes.iter().any(|n| n.contains("mode 0664")),
        "{:?}",
        e.notes
    );
}

#[test]
fn process_children_only_on_the_dataset_itself_turns_both_off() {
    let c = Conf::parse(
        "[tank/a]\nrecursive = yes\nprocess_children_only = yes\nautosnap = yes\nautoprune = yes\n",
    );
    let e = c.effective(&ds("tank/a"), Ok(DEFAULTS));
    assert_eq!((e.autosnap, e.autoprune), (Some(false), Some(false)));
    assert!(
        e.notes.iter().any(|n| n.contains("process_children_only")),
        "{:?}",
        e.notes
    );
    // The key is not passed down to the children.
    let e = c.effective(&ds("tank/a/b"), Ok(DEFAULTS));
    assert_eq!((e.autosnap, e.autoprune), (Some(true), Some(true)));
    assert!(e.notes.is_empty(), "{:?}", e.notes);
    // A false value changes nothing.
    let c = Conf::parse("[tank/a]\nprocess_children_only = no\nautosnap = yes\n");
    let e = c.effective(&ds("tank/a"), Ok(DEFAULTS));
    assert_eq!(e.autosnap, Some(true));
}

#[test]
fn a_section_under_a_zfs_recursive_parent_is_refused() {
    let text = "[tank/a]\nrecursive = zfs\nautosnap = yes\n";
    let e = Conf::parse(text)
        .set(
            "tank/a/b",
            &Spec {
                autosnap: Some(false),
                ..spec()
            },
        )
        .unwrap_err();
    assert!(matches!(e, EditError::UnderZfsRecursive { .. }), "{e}");
    // A sibling whose name merely starts the same is not a descendant.
    assert!(
        Conf::parse(text)
            .set(
                "tank/ab",
                &Spec {
                    autosnap: Some(false),
                    ..spec()
                },
            )
            .is_ok()
    );
    // `yes` is not `zfs`.
    assert!(
        Conf::parse("[tank/a]\nrecursive = yes\n")
            .set(
                "tank/a/b",
                &Spec {
                    autosnap: Some(false),
                    ..spec()
                },
            )
            .is_ok()
    );
}

#[test]
fn zfs_recursion_over_descendant_sections_is_refused() {
    let c = Conf::parse(SAMPLE);
    let e = c
        .set(
            "tank/data",
            &Spec {
                recursive: Some(Recursive::Zfs),
                ..spec()
            },
        )
        .unwrap_err();
    assert_eq!(
        e,
        EditError::ZfsOverDescendants {
            dataset: "tank/data".into(),
            descendants: vec!["tank/data/scratch".into()],
        }
    );
    assert!(
        c.set(
            "tank/other",
            &Spec {
                recursive: Some(Recursive::Zfs),
                ..spec()
            },
        )
        .is_ok()
    );
}

#[test]
fn unrepresentable_and_ambiguous_targets_are_refused() {
    let one = Spec {
        autosnap: Some(true),
        ..spec()
    };
    let c = Conf::parse("[a]\nautosnap = yes\n[a]\nautosnap = no\n");
    assert!(matches!(
        c.set("a", &one),
        Err(EditError::Duplicate { count: 2, .. })
    ));
    assert!(matches!(c.remove("a"), Err(EditError::Duplicate { .. })));
    let c = Conf::parse("");
    assert!(matches!(c.set("a", &spec()), Err(EditError::Empty)));
    assert!(matches!(
        c.set("tank/a ", &one),
        Err(EditError::NotRepresentable { .. })
    ));
    assert!(matches!(
        c.set("tank/ a", &one),
        Err(EditError::NotRepresentable { .. })
    ));
    assert!(c.set("tank/a b", &one).is_ok());
    assert!(matches!(
        c.set("template_x", &one),
        Err(EditError::TemplateName { .. })
    ));
    let c = Conf::parse("[a]\npath = other\n");
    assert!(matches!(
        c.set("a", &one),
        Err(EditError::Unsupported { .. })
    ));
    let c = Conf::parse("[a]\nautosnap = yes\\\n   more\n");
    assert!(matches!(c.set("a", &one), Err(EditError::Syntax { .. })));
}

#[test]
fn a_value_keeps_its_inner_whitespace_and_loses_only_padding() {
    let c = Conf::parse("[tank/a b]\n  pre_snapshot_script =   /bin/x  y  \n");
    let s = &c.sections()[0];
    assert_eq!(s.name, "tank/a b");
    assert_eq!(s.keys[0].value, "/bin/x  y");
}

// ---------------------------------------------------------------------------
// Effective policy
// ---------------------------------------------------------------------------

#[test]
fn an_edit_in_a_later_section_keeps_everything_before_it_once() {
    let out = Conf::parse(SAMPLE)
        .set(
            "tank/data/scratch",
            &Spec {
                autosnap: Some(true),
                autoprune: Some(false),
                ..spec()
            },
        )
        .unwrap();
    assert_eq!(
        out,
        SAMPLE.replace(
            "autosnap = no\nautoprune = no\n",
            "autosnap = yes\nautoprune = no\n"
        )
    );
}

const DEFAULTS: &str = "[template_default]\nautosnap = yes\nautoprune = yes\nhourly = 36\n";

#[test]
fn the_exact_section_wins_with_its_templates() {
    let c = Conf::parse(SAMPLE);
    let e = c.effective(&ds("tank/data/scratch"), Ok(DEFAULTS));
    let src = e.source.unwrap();
    assert_eq!(src.section, "tank/data/scratch");
    // The parent is listed first, so the child's own keys win.
    assert!(!src.inherited);
    assert_eq!(e.contributors, ["tank/data", "tank/data/scratch"]);
    assert_eq!((e.autosnap, e.autoprune), (Some(false), Some(false)));

    let e = c.effective(&ds("tank/data"), Ok(DEFAULTS));
    assert_eq!(e.template_chain, ["production"]);
    assert_eq!((e.autosnap, e.autoprune), (Some(true), Some(true)));
    assert_eq!(e.source.unwrap().recursive, Some(Recursive::Yes));
}

#[test]
fn a_recursive_yes_ancestor_reaches_an_unlisted_descendant() {
    let c = Conf::parse(SAMPLE);
    let e = c.effective(&ds("tank/data/deep/er"), Ok(DEFAULTS));
    let src = e.source.unwrap();
    assert!(src.inherited);
    assert_eq!(src.section, "tank/data");
    assert_eq!(e.template_chain, ["production"]);
    assert_eq!((e.autosnap, e.autoprune), (Some(true), Some(true)));
    // A dataset no section reaches.
    let e = c.effective(&ds("tank/elsewhere"), Ok(DEFAULTS));
    assert!(e.source.is_none());
    assert_eq!((e.autosnap, e.autoprune), (None, None));
    assert!(!e.notes.is_empty());
}

#[test]
fn a_zfs_recursive_ancestor_never_snapshots_a_descendant_itself() {
    let c = Conf::parse("[tank]\nrecursive = zfs\nautosnap = yes\nautoprune = yes\n");
    let e = c.effective(&ds("tank/a/b"), Ok(DEFAULTS));
    assert!(e.source.as_ref().unwrap().inherited);
    assert_eq!(e.source.unwrap().recursive, Some(Recursive::Zfs));
    assert_eq!((e.autosnap, e.autoprune), (Some(false), Some(true)));
}

#[test]
fn file_order_decides_between_a_child_and_a_recursive_parent() {
    // The child first: the parent's recursion then overwrites it.
    let c = Conf::parse("[tank/a/b]\nautosnap = no\n[tank/a]\nrecursive = yes\nautosnap = yes\n");
    let e = c.effective(&ds("tank/a/b"), Ok(DEFAULTS));
    assert_eq!(e.source.unwrap().section, "tank/a");
    assert_eq!(e.autosnap, Some(true));
    // The parent first: the child's own key wins.
    let c = Conf::parse("[tank/a]\nrecursive = yes\nautosnap = yes\n[tank/a/b]\nautosnap = no\n");
    let e = c.effective(&ds("tank/a/b"), Ok(DEFAULTS));
    assert_eq!(e.source.unwrap().section, "tank/a/b");
    assert_eq!(e.autosnap, Some(false));
}

#[test]
fn defaults_missing_leave_unset_values_unknown() {
    let c = Conf::parse("[tank/a]\nhourly = 3\n");
    let e = c.effective(&ds("tank/a"), Err("mode 0664"));
    assert_eq!((e.autosnap, e.autoprune), (None, None));
    assert!(e.notes.iter().any(|n| n.contains("defaults")));
}

#[test]
fn a_user_default_template_and_templates_layer_in_sanoids_order() {
    let c = Conf::parse(
        "[template_default]\nautoprune = no\n[template_a]\nautosnap = no\n[template_b]\nautosnap = yes\n[x]\nuse_template = a, b\n",
    );
    let e = c.effective(&ds("x"), Ok(DEFAULTS));
    assert_eq!(e.template_chain, ["a", "b"]);
    assert_eq!((e.autosnap, e.autoprune), (Some(true), Some(false)));
}
